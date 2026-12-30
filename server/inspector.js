import dns from 'node:dns/promises';
import tls from 'node:tls';
import {
  BRAND_TARGETS,
  TRUSTED_DOMAINS,
  calculateRiskScore,
  getRootDomain
} from '../shared/heuristics.js';
import { SSRFError, validateTargetForSSRF } from './ssrfGuard.js';
import { checkThreatFeeds } from './threatFeeds.js';
import { lookupRdap, scoreRdapAge } from './rdap.js';

const MAX_REDIRECTS = 5;
const HTTP_TIMEOUT_MS = 6000;
const MAX_NON_HTML_BYTES = 64 * 1024;
const MAX_HTML_BYTES = 256 * 1024;
const TRUSTED_DOMAIN_SET = new Set(TRUSTED_DOMAINS);

function decodeBasicHtmlEntities(str) {
  return str
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ');
}

/**
 * Safely read up to maxBytes from response body and optionally return decoded UTF-8 text.
 */
async function readBoundedBody(response, maxBytes = MAX_NON_HTML_BYTES, returnText = false) {
  if (!response.body) return returnText ? '' : undefined;
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      const remaining = maxBytes - total;
      if (remaining <= 0) {
        await reader.cancel();
        break;
      }

      if (value.byteLength > remaining) {
        if (returnText) chunks.push(value.subarray(0, remaining));
        total += remaining;
        await reader.cancel();
        break;
      }

      if (returnText) chunks.push(value);
      total += value.byteLength;
    }
  } catch {
    // Ignore stream cancellation or abort errors
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore release errors
    }
  }

  if (!returnText) return undefined;
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

/**
 * Safe read-only HTML content analyzer (no script execution).
 */
export function inspectHtmlContent(html, pageUrl) {
  const safeUrl = pageUrl || 'http://example.invalid/';
  let pageHost = '';
  let pageRoot = '';
  try {
    pageHost = new URL(safeUrl).hostname.toLowerCase();
    pageRoot = getRootDomain(pageHost);
  } catch {
    pageHost = '';
    pageRoot = '';
  }

  const contentSignals = {
    title: null,
    hasPasswordForm: false,
    externalFormAction: null,
    hasMetaRefresh: false,
    metaRefreshTarget: null,
    brandTitleMismatch: null
  };

  if (!html || typeof html !== 'string') {
    return contentSignals;
  }

  // 1. Extract plain-text <title> (trimmed, max 120 chars)
  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  if (titleMatch && titleMatch[1]) {
    const cleanedTitle = decodeBasicHtmlEntities(titleMatch[1])
      .replace(/<[^>]+>/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 120);
    if (cleanedTitle) {
      contentSignals.title = cleanedTitle;
    }
  }

  // 2. Detect <meta http-equiv="refresh" content="...url=..."> pointing to different root domain
  const metaTags = html.match(/<meta\b[^>]*>/gi) || [];
  for (const tag of metaTags) {
    if (!/http-equiv\s*=\s*["']?\s*refresh\s*["']?/i.test(tag)) continue;
    const contentMatch = tag.match(/content\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    const contentVal = contentMatch ? (contentMatch[1] || contentMatch[2] || contentMatch[3] || '') : '';
    const urlMatch = contentVal.match(/url\s*=\s*['"]?([^'">\s;]+)/i);
    if (urlMatch && urlMatch[1]) {
      try {
        const resolved = new URL(urlMatch[1].trim(), safeUrl);
        const targetRoot = getRootDomain(resolved.hostname.toLowerCase());
        if (targetRoot && pageRoot && targetRoot !== pageRoot) {
          contentSignals.hasMetaRefresh = true;
          contentSignals.metaRefreshTarget = resolved.href;
          break;
        }
      } catch {
        // Ignore unparseable refresh URLs
      }
    }
  }

  // 3. Detect credential-harvesting password forms & cross-domain form actions
  const inputTags = html.match(/<input\b[^>]*>/gi) || [];
  contentSignals.hasPasswordForm = inputTags.some((tag) =>
    /\btype\s*=\s*(?:"password"|'password'|password\b)/i.test(tag)
  );

  if (contentSignals.hasPasswordForm) {
    const formTags = html.match(/<form\b[^>]*>/gi) || [];
    for (const formTag of formTags) {
      const actionMatch = formTag.match(/\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
      const rawAction = actionMatch ? (actionMatch[1] ?? actionMatch[2] ?? actionMatch[3] ?? '') : '';
      const trimmedAction = rawAction.trim();
      if (!trimmedAction || trimmedAction.startsWith('#') || /^javascript:/i.test(trimmedAction)) continue;

      try {
        const resolvedAction = new URL(trimmedAction, safeUrl);
        const actionHost = resolvedAction.hostname.toLowerCase();
        const actionRoot = getRootDomain(actionHost);
        if (actionRoot && pageRoot && actionRoot !== pageRoot && !TRUSTED_DOMAIN_SET.has(actionRoot)) {
          contentSignals.externalFormAction = actionHost;
          break;
        }
      } catch {
        // Ignore invalid action URLs
      }
    }
  }

  // 4. Detect Brand-Title Mismatch on untrusted domains
  if (contentSignals.title && pageRoot && !TRUSTED_DOMAIN_SET.has(pageRoot)) {
    const mainLabel = pageRoot.split('.')[0];
    const mismatchedBrand = BRAND_TARGETS.find((brand) => {
      if (mainLabel === brand) return false;
      return new RegExp(`\\b${brand}\\b`, 'i').test(contentSignals.title);
    });
    if (mismatchedBrand) {
      contentSignals.brandTitleMismatch = mismatchedBrand;
    }
  }

  return contentSignals;
}

function parseSanNames(subjectaltname) {
  if (!subjectaltname || typeof subjectaltname !== 'string') return [];
  return subjectaltname
    .split(',')
    .map((part) => part.trim())
    .map((entry) => {
      if (entry.startsWith('DNS:')) return entry.slice(4).trim().toLowerCase();
      if (entry.startsWith('IP Address:')) return entry.slice(11).trim().toLowerCase();
      return null;
    })
    .filter(Boolean);
}

function hostnameMatchesCertPattern(hostname, pattern) {
  const host = hostname.toLowerCase();
  const pat = pattern.toLowerCase();
  if (host === pat) return true;
  if (pat.startsWith('*.')) {
    const suffix = pat.slice(1); // '.example.com'
    const firstDot = host.indexOf('.');
    if (firstDot <= 0) return false;
    return host.slice(firstDot) === suffix;
  }
  return false;
}

function verifySanHostnameMatch(hostname, sans, subjectCn) {
  const cleanedHost = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!cleanedHost) return false;
  if (sans.length > 0) {
    return sans.some((san) => hostnameMatchesCertPattern(cleanedHost, san));
  }
  if (subjectCn) {
    return hostnameMatchesCertPattern(cleanedHost, subjectCn);
  }
  return false;
}

/**
 * Perform real-time TLS handshake to extract live certificate metadata
 */
async function inspectTLS(hostname, port = 443, timeoutMs = 3500) {
  return new Promise((resolve) => {
    let resolved = false;
    let socket = null;
    const finish = (result) => {
      if (!resolved) {
        resolved = true;
        resolve(result);
      }
    };

    const timer = setTimeout(() => {
      try {
        socket?.destroy();
      } catch {
        // Ignore socket cleanup errors
      }
      finish({
        hasSSL: false,
        valid: false,
        selfSigned: false,
        sans: [],
        sanMatch: null,
        error: 'TLS Handshake Timeout (>3.5s)'
      });
    }, timeoutMs);

    try {
      socket = tls.connect(
        {
          host: hostname,
          port,
          servername: hostname,
          rejectUnauthorized: false
        },
        () => {
          clearTimeout(timer);
          const cert = socket.getPeerCertificate(true);
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();

          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            return finish({
              hasSSL: false,
              valid: false,
              selfSigned: false,
              sans: [],
              sanMatch: null,
              error: 'No certificate presented'
            });
          }

          const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validTo
            ? Math.round((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : null;
          const sans = parseSanNames(cert.subjectaltname);
          const subjectCn = cert.subject?.CN || hostname;
          const sanMatch = verifySanHostnameMatch(hostname, sans, subjectCn);
          const selfSigned = !authorized && /SELF_SIGNED|UNABLE_TO_VERIFY|CERT_UNTRUSTED/i.test(String(authError || ''));

          const sslData = {
            hasSSL: true,
            valid: authorized,
            selfSigned,
            authorizationError: authError,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown CA',
            subject: subjectCn,
            sans: sans.slice(0, 15),
            sanMatch,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            daysUntilExpiry: daysRemaining,
            isExpired: daysRemaining !== null && daysRemaining <= 0,
            protocol: protocol || 'TLS',
            cipher: cipher?.name || 'Unknown'
          };

          socket.destroy();
          finish(sslData);
        }
      );

      socket.on('error', (err) => {
        clearTimeout(timer);
        finish({
          hasSSL: false,
          valid: false,
          selfSigned: false,
          sans: [],
          sanMatch: null,
          error: err.message || 'Connection Refused'
        });
      });
    } catch (err) {
      clearTimeout(timer);
      finish({
        hasSSL: false,
        valid: false,
        selfSigned: false,
        sans: [],
        sanMatch: null,
        error: err.message
      });
    }
  });
}

/**
 * Perform real-time DNS resolution (A, AAAA, MX, NS, TXT, SPF, DMARC, CAA)
 */
async function inspectDNS(hostname) {
  const rootDomain = getRootDomain(hostname);

  const dnsReport = {
    resolved: false,
    aRecords: [],
    aaaaRecords: [],
    mxRecords: [],
    nsRecords: [],
    txtRecords: [],
    spf: { hasSpf: false, record: null },
    dmarc: { hasDmarc: false, policy: null, record: null },
    caa: { hasCaa: false, records: [] },
    error: null
  };

  try {
    const [aRes, aaaaRes, mxRes, nsRes, txtRes, rootTxtRes, dmarcTxtRes, caaRes] = await Promise.allSettled([
      dns.resolve4(hostname),
      dns.resolve6(hostname),
      dns.resolveMx(hostname),
      dns.resolveNs(hostname),
      dns.resolveTxt(hostname),
      rootDomain === hostname ? Promise.resolve(null) : dns.resolveTxt(rootDomain),
      dns.resolveTxt(`_dmarc.${rootDomain}`),
      dns.resolveCaa(rootDomain)
    ]);

    dnsReport.aRecords = aRes.status === 'fulfilled' ? aRes.value : [];
    dnsReport.aaaaRecords = aaaaRes.status === 'fulfilled' ? aaaaRes.value : [];
    dnsReport.mxRecords = mxRes.status === 'fulfilled'
      ? mxRes.value.map((m) => `${m.exchange} (pri: ${m.priority})`)
      : [];
    dnsReport.nsRecords = nsRes.status === 'fulfilled' ? nsRes.value : [];

    const hostTxts = txtRes.status === 'fulfilled' ? txtRes.value.map((chunks) => chunks.join('')) : [];
    dnsReport.txtRecords = hostTxts;

    const rootTxts = rootTxtRes.status === 'fulfilled' && rootTxtRes.value !== null
      ? rootTxtRes.value.map((chunks) => chunks.join(''))
      : hostTxts;

    const spfRecord = rootTxts.find((txt) => /v=spf1/i.test(txt)) || null;
    dnsReport.spf = { hasSpf: Boolean(spfRecord), record: spfRecord };

    const dmarcTxts = dmarcTxtRes.status === 'fulfilled' ? dmarcTxtRes.value.map((chunks) => chunks.join('')) : [];
    const dmarcRecord = dmarcTxts.find((txt) => /v=DMARC1/i.test(txt)) || null;
    const policyMatch = dmarcRecord ? dmarcRecord.match(/\bp\s*=\s*(reject|quarantine|none)\b/i) : null;
    dnsReport.dmarc = {
      hasDmarc: Boolean(dmarcRecord),
      policy: policyMatch ? policyMatch[1].toLowerCase() : null,
      record: dmarcRecord
    };

    const caaList = caaRes.status === 'fulfilled' ? caaRes.value : [];
    dnsReport.caa = {
      hasCaa: caaList.length > 0,
      records: caaList.map((c) => `${c.issue || c.issuewild || c.iodef || 'caa'}`.trim())
    };

    dnsReport.resolved = dnsReport.aRecords.length > 0 || dnsReport.aaaaRecords.length > 0;
  } catch (err) {
    dnsReport.error = err.code || err.message;
  }

  return dnsReport;
}

/**
 * Perform hardened HTTP headers, structured redirect chain, and read-only HTML inspection
 */
export async function inspectHTTP(initialUrl, { lookupFn, fetchFn = fetch } = {}) {
  const httpReport = {
    online: false,
    statusCode: null,
    finalUrl: initialUrl,
    redirected: false,
    redirectChain: [],
    server: 'Unknown',
    securityHeaders: {
      hsts: false,
      hstsValue: null,
      csp: false,
      xFrameOptions: false,
      xContentTypeOptions: false,
      referrerPolicy: null
    },
    contentSignals: null,
    error: null
  };

  let currentUrl = initialUrl;

  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      // Validate every hop through SSRF guard before issuing request
      const hopGuard = await validateTargetForSSRF(currentUrl, lookupFn);
      if (!hopGuard.resolved) {
        httpReport.online = false;
        httpReport.error = 'Target host did not resolve in DNS';
        return httpReport;
      }

      const response = await fetchFn(hopGuard.parsed.href, {
        method: 'GET',
        headers: {
          'User-Agent': 'LinkShield-Security-Auditor/3.0 (Forensic Analysis Bot)'
        },
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
        redirect: 'manual'
      });

      httpReport.redirectChain.push({
        step: hop + 1,
        url: hopGuard.parsed.href,
        status: response.status,
        hostname: hopGuard.hostname
      });

      const isRedirect = response.status >= 300 && response.status < 400;
      const location = response.headers.get('location');

      if (isRedirect && location) {
        await response.body?.cancel().catch(() => {});

        if (hop === MAX_REDIRECTS) {
          httpReport.online = true;
          httpReport.statusCode = response.status;
          httpReport.finalUrl = hopGuard.parsed.href;
          httpReport.redirected = httpReport.redirectChain.length > 1;
          httpReport.error = `Exceeded maximum redirect hops (${MAX_REDIRECTS})`;
          return httpReport;
        }

        const nextUrl = new URL(location, hopGuard.parsed.href).href;
        // Validate destination immediately so blocked redirect targets abort the scan
        await validateTargetForSSRF(nextUrl, lookupFn);

        httpReport.redirected = true;
        currentUrl = nextUrl;
        continue;
      }

      httpReport.online = true;
      httpReport.statusCode = response.status;
      httpReport.finalUrl = hopGuard.parsed.href;
      httpReport.redirected = httpReport.redirectChain.length > 1;

      const headers = response.headers;
      httpReport.server = headers.get('server') || 'Protected / Hidden';

      const hsts = headers.get('strict-transport-security');
      httpReport.securityHeaders.hsts = Boolean(hsts);
      httpReport.securityHeaders.hstsValue = hsts;

      httpReport.securityHeaders.csp = Boolean(headers.get('content-security-policy'));
      httpReport.securityHeaders.xFrameOptions = Boolean(headers.get('x-frame-options'));
      httpReport.securityHeaders.xContentTypeOptions = Boolean(headers.get('x-content-type-options'));
      httpReport.securityHeaders.referrerPolicy = headers.get('referrer-policy');

      const contentType = (headers.get('content-type') || '').toLowerCase();
      if (contentType.includes('text/html')) {
        const htmlText = await readBoundedBody(response, MAX_HTML_BYTES, true);
        httpReport.contentSignals = inspectHtmlContent(htmlText, hopGuard.parsed.href);
      } else {
        await readBoundedBody(response, MAX_NON_HTML_BYTES, false);
      }

      return httpReport;
    }
  } catch (err) {
    if (err instanceof SSRFError) {
      throw err;
    }
    httpReport.online = false;
    httpReport.error = err.name === 'TimeoutError' || err.name === 'AbortError'
      ? 'HTTP Request Timed Out'
      : (err.message || 'Offline');
  }

  return httpReport;
}

/**
 * Comprehensive Real-Time Inspection & Threat Scoring
 * Combines canonical heuristics, external threat feeds, RDAP age, DNS/TLS depth,
 * structured redirect chain, and read-only HTML content signals.
 */
export async function performDeepScan(inputUrl) {
  // Pre-validate protocol, hostname, IP ranges, and DNS resolution before any probe
  const guard = await validateTargetForSSRF(inputUrl);
  const { parsed, hostname } = guard;
  const tlsPort = parsed.port ? parseInt(parsed.port, 10) : 443;

  // Deterministic canonical heuristic baseline
  const heuristics = calculateRiskScore(parsed.href);

  // Run network probes, external threat feeds, and RDAP concurrently
  const [dnsData, sslData, httpData, threatFeedsData, rdapData] = await Promise.all([
    inspectDNS(hostname),
    guard.resolved
      ? inspectTLS(hostname, tlsPort)
      : Promise.resolve({
          hasSSL: false,
          valid: false,
          selfSigned: false,
          sans: [],
          sanMatch: null,
          error: 'Host does not resolve in DNS'
        }),
    guard.resolved
      ? inspectHTTP(parsed.href)
      : Promise.resolve({
          online: false,
          statusCode: null,
          finalUrl: parsed.href,
          redirected: false,
          redirectChain: [{ step: 1, url: parsed.href, status: null, hostname }],
          server: 'Unknown',
          securityHeaders: {
            hsts: false,
            hstsValue: null,
            csp: false,
            xFrameOptions: false,
            xContentTypeOptions: false,
            referrerPolicy: null
          },
          contentSignals: null,
          error: 'Host does not resolve in DNS'
        }),
    checkThreatFeeds(parsed.href, { hostname }),
    lookupRdap(hostname)
  ]);

  const resolvedIp = dnsData.aRecords[0] || guard.ips[0] || 'Unresolved';
  const redirectChain = httpData.redirectChain || [];
  const contentSignals = httpData.contentSignals || null;

  // Allowlist short-circuit only if external feeds also report clean
  if (heuristics.isTrustedBypass && !threatFeedsData.matched) {
    const rdapScore = scoreRdapAge(rdapData);
    const notes = [...heuristics.notes];
    if (rdapScore.note) notes.push(rdapScore.note);

    return {
      url: parsed.href,
      hostname,
      score: 0,
      riskLevel: 'CLEAN',
      entropy: heuristics.entropy,
      isHomograph: false,
      ip: resolvedIp,
      sslData,
      dnsData,
      headersData: httpData,
      rdapData,
      threatFeedsData,
      redirectChain,
      contentSignals,
      breakdown: [],
      notes
    };
  }

  let score = heuristics.score;
  const breakdown = [...heuristics.breakdown];
  const notes = [...heuristics.notes];

  // 1. External Threat Feed Matches (forces CRITICAL verdict)
  if (threatFeedsData.matched) {
    for (const match of threatFeedsData.matches) {
      score += match.scorePenalty;
      breakdown.push({
        factor: `External Threat Feed Match (${match.source})`,
        value: `+${match.scorePenalty}`,
        severity: 'CRITICAL'
      });
    }
    score = Math.max(score, 75);
  }

  // 2. RDAP Domain Age Scoring
  const rdapEvaluation = scoreRdapAge(rdapData);
  if (rdapEvaluation.penalty > 0 && rdapEvaluation.breakdownItem) {
    score += rdapEvaluation.penalty;
    breakdown.push(rdapEvaluation.breakdownItem);
  }
  if (rdapEvaluation.note) {
    notes.push(rdapEvaluation.note);
  }

  // 3. Deeper TLS Analysis
  if (!sslData.hasSSL) {
    score += 25;
    breakdown.push({ factor: 'Missing or Invalid SSL/TLS', value: '+25', severity: 'HIGH' });
  } else {
    if (!sslData.valid) {
      score += 25;
      breakdown.push({
        factor: sslData.selfSigned
          ? 'Self-Signed / Untrusted Certificate Chain'
          : `Untrusted TLS Certificate (${sslData.authorizationError || 'Invalid Chain'})`,
        value: '+25',
        severity: 'HIGH'
      });
    }

    if (sslData.isExpired) {
      score += 35;
      breakdown.push({ factor: 'Expired SSL Certificate', value: '+35', severity: 'CRITICAL' });
    } else if (sslData.daysRemaining !== null && sslData.daysRemaining < 14) {
      score += 10;
      breakdown.push({
        factor: `Expiring SSL Certificate (${sslData.daysRemaining} days left)`,
        value: '+10',
        severity: 'LOW'
      });
    }

    if (sslData.sanMatch === false) {
      score += 20;
      breakdown.push({ factor: 'TLS Certificate SAN/Hostname Mismatch', value: '+20', severity: 'HIGH' });
    }
  }

  // 4. DNS Resolution Finding
  if (!dnsData.resolved) {
    score += 20;
    breakdown.push({ factor: 'Unresolved DNS / Non-Existent Host', value: '+20', severity: 'MEDIUM' });
  }

  // 5. Redirect Chain Findings
  const redirectCount = Math.max(0, redirectChain.length - 1);
  if (redirectCount >= 3) {
    score += 10;
    breakdown.push({ factor: `Excessive Redirects (${redirectCount} hops)`, value: '+10', severity: 'MEDIUM' });
  }

  if (redirectCount > 0) {
    const initialRoot = getRootDomain(hostname);
    const finalHop = redirectChain[redirectChain.length - 1];
    const finalRoot = getRootDomain(finalHop?.hostname || '');
    if (finalRoot && initialRoot && finalRoot !== initialRoot && !TRUSTED_DOMAIN_SET.has(finalRoot)) {
      const destScore = calculateRiskScore(finalHop.url).score;
      if (destScore >= 20 || heuristics.breakdown.some((b) => b.factor.includes('URL Shortener'))) {
        score += 15;
        breakdown.push({
          factor: `Cross-Domain Redirect to Untrusted Host (${finalRoot})`,
          value: '+15',
          severity: 'HIGH'
        });
      }
    }
  }

  // 6. Safe HTML Content Signals
  if (contentSignals) {
    let finalHost = hostname;
    if (httpData.finalUrl) {
      try {
        finalHost = new URL(httpData.finalUrl).hostname;
      } catch {
        finalHost = hostname;
      }
    }
    const finalRoot = getRootDomain(finalHost);
    const isFinalTrusted = TRUSTED_DOMAIN_SET.has(finalRoot);

    if (contentSignals.hasMetaRefresh) {
      score += 15;
      breakdown.push({
        factor: 'Meta-Refresh Redirect to External Domain',
        value: '+15',
        severity: 'MEDIUM'
      });
    }

    if (contentSignals.hasPasswordForm && !isFinalTrusted) {
      score += 20;
      breakdown.push({
        factor: 'Credential-Harvesting Password Form on Untrusted Host',
        value: '+20',
        severity: 'HIGH'
      });

      if (contentSignals.externalFormAction) {
        score += 15;
        breakdown.push({
          factor: `External Password Form Target (${contentSignals.externalFormAction})`,
          value: '+15',
          severity: 'CRITICAL'
        });
      }
    }

    if (contentSignals.brandTitleMismatch) {
      const formattedBrand =
        contentSignals.brandTitleMismatch.charAt(0).toUpperCase() +
        contentSignals.brandTitleMismatch.slice(1);
      score += 20;
      breakdown.push({
        factor: `Brand-Title Mismatch (${formattedBrand})`,
        value: '+20',
        severity: 'HIGH'
      });
    }
  }

  if (httpData.online && !httpData.securityHeaders?.hsts && parsed.protocol === 'https:') {
    notes.push({ factor: 'HSTS Missing', detail: 'Strict-Transport-Security header is not enforced.' });
  }

  const finalScore = Math.min(Math.max(score, 0), 100);
  let riskLevel = 'CLEAN';
  if (finalScore >= 75) riskLevel = 'CRITICAL';
  else if (finalScore >= 50) riskLevel = 'HIGH';
  else if (finalScore >= 25) riskLevel = 'SUSPICIOUS';
  else if (finalScore > 0) riskLevel = 'LOW';

  return {
    url: parsed.href,
    hostname,
    score: finalScore,
    riskLevel,
    entropy: heuristics.entropy,
    isHomograph: heuristics.isHomograph,
    ip: resolvedIp,
    sslData,
    dnsData,
    headersData: httpData,
    rdapData,
    threatFeedsData,
    redirectChain,
    contentSignals,
    breakdown,
    notes
  };
}
