/**
 * LinkShield Canonical Heuristic & Entropy Engine
 * Shared single source of truth for both client UI and backend forensic server.
 */

export const RISKY_TLDS = [
  '.xyz', '.top', '.bit', '.cc', '.loan', '.tk', '.ml', '.ga', '.cf', '.gq',
  '.click', '.link', '.rest', '.buzz', '.work', '.tokyo', '.fit', '.surf',
  '.gdn', '.icu', '.sbs', '.cfd', '.quest', '.country', '.stream', '.men',
  '.party', '.racing', '.download'
];

export const BRAND_TARGETS = [
  'paypal', 'google', 'microsoft', 'apple', 'netflix',
  'amazon', 'facebook', 'instagram', 'whatsapp', 'binance',
  'coinbase', 'chase', 'wellsfargo', 'bankofamerica'
];

export const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'buff.ly', 'ow.ly',
  'cutt.ly', 'rb.gy', 'goo.gl', 'shorturl.at', 'bl.ink'
];

export const SENSITIVE_KEYWORDS = [
  'login', 'signin', 'verify', 'account', 'update',
  'secure', 'banking', 'password', 'credential', 'wallet'
];

const CORE_TRUSTED_DOMAINS = [
  'google.com',
  'github.com',
  'microsoft.com',
  'apple.com',
  'cloudflare.com',
  'amazon.com',
  'paypal.com',
  'facebook.com',
  'instagram.com',
  'whatsapp.com',
  'binance.com',
  'coinbase.com',
  'chase.com',
  'wellsfargo.com',
  'bankofamerica.com',
  'linkedin.com',
  'youtube.com',
  'wikipedia.org',
  'vercel.com',
  'netflix.com',
  'stripe.com'
];

const extraTrustedEnv =
  typeof process !== 'undefined' && process.env?.EXTRA_TRUSTED_DOMAINS
    ? process.env.EXTRA_TRUSTED_DOMAINS.split(',').map((d) => d.trim().toLowerCase()).filter(Boolean)
    : [];

export const TRUSTED_DOMAINS = Array.from(new Set([...CORE_TRUSTED_DOMAINS, ...extraTrustedEnv]));

const RISKY_TLD_SET = new Set(RISKY_TLDS);
const URL_SHORTENER_SET = new Set(URL_SHORTENERS);
const TRUSTED_DOMAIN_SET = new Set(TRUSTED_DOMAINS);
const OPEN_REDIRECT_PARAMS = new Set(['redirect', 'url', 'next', 'return', 'goto', 'dest']);

const SENSITIVE_KEYWORD_REGEX = new RegExp(`\\b(${SENSITIVE_KEYWORDS.join('|')})\\b`, 'gi');

const MULTIPART_PUBLIC_SUFFIXES = new Set([
  'ac.in', 'co.in', 'gov.in', 'net.in', 'org.in', 'edu.in', 'res.in',
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.nz', 'org.nz', 'net.nz', 'govt.nz',
  'com.sg', 'edu.sg', 'gov.sg', 'net.sg',
  'com.br', 'gov.br', 'org.br',
  'co.za', 'org.za', 'gov.za',
  'com.hk', 'edu.hk', 'gov.hk',
  'co.kr', 'ne.kr', 'or.kr',
  'com.mx', 'gob.mx', 'edu.mx'
]);

/**
 * Shannon Entropy Engine
 * Calculates the randomness of a string.
 * @param {string} str - Input string (e.g., URL or domain)
 * @returns {number} Entropy value
 */
export const calculateEntropy = (str) => {
  if (!str || str.length === 0) return 0;

  const charCount = {};
  for (let i = 0; i < str.length; i++) {
    const char = str[i];
    charCount[char] = (charCount[char] || 0) + 1;
  }

  let entropy = 0;
  for (const char in charCount) {
    const p = charCount[char] / str.length;
    entropy -= p * Math.log2(p);
  }

  return entropy;
};

export const extractHostname = (url) => {
  if (!url || typeof url !== 'string') return null;

  const trimmed = url.trim();
  if (!trimmed) return null;

  try {
    const parsedUrl = new URL(trimmed.includes('://') ? trimmed : `http://${trimmed}`);
    const host = parsedUrl.hostname.toLowerCase();
    return host || null;
  } catch {
    return null;
  }
};

export const getRootDomain = (hostname) => {
  if (!hostname) return '';

  const cleaned = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  // If hostname is an IP address, return raw IP
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(cleaned) || cleaned.includes(':')) {
    return cleaned;
  }

  const parts = cleaned.split('.');
  if (parts.length <= 2) return cleaned;

  const suffix2 = parts.slice(-2).join('.');
  if (MULTIPART_PUBLIC_SUFFIXES.has(suffix2) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }

  return parts.slice(-2).join('.');
};

/**
 * Homograph / Punycode / Mixed-Script Confusable Detector
 * Flags xn-- punycode labels, non-ASCII Unicode chars, and Cyrillic/Greek mixed with Latin.
 * @param {string} domain
 * @returns {boolean} True if suspicious
 */
export const detectHomograph = (domain) => {
  if (!domain || typeof domain !== 'string') return false;

  const lower = domain.toLowerCase();

  // Check for punycode prefix in any label
  if (lower.includes('xn--')) return true;

  // Check for raw Cyrillic or Greek scripts (including mixed-script with ASCII Latin)
  const hasCyrillic = /[\u0400-\u04FF]/.test(domain);
  const hasGreek = /[\u0370-\u03FF]/.test(domain);
  if (hasCyrillic || hasGreek) return true;

  // Flag any non-ASCII Unicode characters in domain names
  const hasNonAscii = [...domain].some((char) => char.charCodeAt(0) > 127);
  if (hasNonAscii) return true;

  return false;
};

function levenshteinDistance(a, b) {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }

  return dp[m][n];
}

function normalizeLeetVariants(label) {
  const base = label
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');

  if (!base.includes('1')) {
    return [base];
  }

  // Generate both 'l' and 'i' variants for '1' substitutions (e.g., paypa1 -> paypal, netfl1x -> netflix)
  return [
    base.replace(/1/g, 'l'),
    base.replace(/1/g, 'i')
  ];
}

/**
 * Typosquatting Detector
 * Checks main domain label and hyphenated label tokens against BRAND_TARGETS
 * using leetspeak/homoglyph normalization + Levenshtein edit distance.
 * @param {string} hostname
 * @returns {object|null} { detected: true, brand, label, distance } or null
 */
export const detectTyposquatting = (hostname) => {
  if (!hostname || typeof hostname !== 'string') return null;

  const bareHost = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(bareHost) || bareHost.includes(':')) {
    return null;
  }

  const rootDomain = getRootDomain(bareHost);
  if (TRUSTED_DOMAIN_SET.has(rootDomain)) {
    return null;
  }

  const mainLabel = rootDomain.split('.')[0] || '';
  if (!mainLabel || mainLabel.length < 4) {
    return null;
  }

  // Inspect main label plus any hyphenated tokens of length >= 4
  const candidateLabels = Array.from(
    new Set([
      mainLabel,
      ...mainLabel.split('-').filter((t) => t.length >= 4)
    ])
  );

  for (const label of candidateLabels) {
    const variants = normalizeLeetVariants(label);

    for (const brand of BRAND_TARGETS) {
      const maxDist = brand.length >= 7 ? 2 : (brand.length >= 4 ? 1 : 0);

      for (const variant of variants) {
        if (variant === brand) {
          return {
            detected: true,
            brand,
            label,
            distance: 0,
            exactBrandText: label.toLowerCase() === brand
          };
        }

        const dist = levenshteinDistance(variant, brand);
        if (dist <= maxDist) {
          return {
            detected: true,
            brand,
            label,
            distance: dist,
            exactBrandText: false
          };
        }
      }
    }
  }

  return null;
};

function detectOpenRedirects(parsedUrl, currentRootDomain) {
  const suspicious = [];

  for (const [key, value] of parsedUrl.searchParams.entries()) {
    if (!OPEN_REDIRECT_PARAMS.has(key.toLowerCase()) || !value) continue;

    const trimmedVal = value.trim();
    const looksLikeExternalUrl =
      /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmedVal) ||
      trimmedVal.startsWith('//') ||
      /^[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#]|$)/i.test(trimmedVal);

    if (!looksLikeExternalUrl) continue;

    try {
      const normalizedRedirect = trimmedVal.startsWith('//')
        ? `https:${trimmedVal}`
        : (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmedVal) ? trimmedVal : `https://${trimmedVal}`);
      const targetParsed = new URL(normalizedRedirect);
      const targetHost = targetParsed.hostname.toLowerCase();
      const targetRoot = getRootDomain(targetHost);

      if (targetHost && targetRoot !== currentRootDomain && !TRUSTED_DOMAIN_SET.has(targetRoot)) {
        suspicious.push({ param: key, targetHost });
      }
    } catch {
      // Ignore unparseable redirect parameter values
    }
  }

  return suspicious;
}

/**
 * Risk Scoring Algorithm
 * Deterministic heuristic engine shared across client and server.
 * @param {string} url
 * @returns {object}
 */
export const calculateRiskScore = (url) => {
  if (!url || typeof url !== 'string') {
    return {
      score: 0,
      riskLevel: 'CLEAN',
      entropy: 0,
      breakdown: [],
      notes: [],
      isHomograph: false,
      isTrustedBypass: false,
      hostname: null,
      rootDomain: '',
      isMalformed: false
    };
  }

  const trimmed = url.trim();
  if (!trimmed) {
    return {
      score: 0,
      riskLevel: 'CLEAN',
      entropy: 0,
      breakdown: [],
      notes: [],
      isHomograph: false,
      isTrustedBypass: false,
      hostname: null,
      rootDomain: '',
      isMalformed: false
    };
  }

  let score = 0;
  let overallEntropy = 0;
  const breakdown = [];
  const notes = [];
  let isHomograph = false;
  let hostname = null;
  let rootDomain = '';

  try {
    const rawParsedUrl = new URL(trimmed.includes('://') ? trimmed : `http://${trimmed}`);
    hostname = rawParsedUrl.hostname.toLowerCase();

    if (!hostname) {
      throw new Error('Invalid host');
    }

    rootDomain = getRootDomain(hostname);
    const bareHost = hostname.replace(/^\[|\]$/g, '');
    const parts = bareHost.split('.');
    let subdomain = '';

    if (parts.length > 2 && !bareHost.includes(':')) {
      const rootPartsLength = rootDomain.split('.').length;
      subdomain = parts.slice(0, parts.length - rootPartsLength).join('.');
    }

    // Check embedded authority (@ trick) & open redirects BEFORE allowing trusted domain bypass
    const hasEmbeddedAuthority = Boolean(rawParsedUrl.username || rawParsedUrl.password);
    const openRedirects = detectOpenRedirects(rawParsedUrl, rootDomain);

    if (hasEmbeddedAuthority) {
      score += 45;
      breakdown.push({
        factor: 'Embedded Credentials / Fake Authority (@)',
        value: '+45',
        severity: 'HIGH'
      });
    }

    if (openRedirects.length > 0) {
      score += 35;
      const first = openRedirects[0];
      breakdown.push({
        factor: `Suspicious Open Redirect (${first.param} -> ${first.targetHost})`,
        value: '+35',
        severity: 'HIGH'
      });
    }

    const bypassPrevented = hasEmbeddedAuthority || openRedirects.length > 0;

    // 1. Global Trust Allowlist (short-circuits ONLY when no authority spoofing or open redirect is present)
    overallEntropy = calculateEntropy(hostname);
    if (!bypassPrevented && TRUSTED_DOMAIN_SET.has(rootDomain)) {
      notes.push({
        factor: 'Trusted Domain',
        detail: `${rootDomain} is an established trusted authority.`
      });
      return {
        score: 0,
        riskLevel: 'CLEAN',
        entropy: overallEntropy,
        breakdown: [],
        notes,
        isHomograph: false,
        isTrustedBypass: true,
        hostname,
        rootDomain,
        isMalformed: false
      };
    }

    // 2. Raw IP Address Hostname Detection (IPv4 & IPv6)
    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(bareHost);
    const isIpv6 = hostname.startsWith('[') || (bareHost.includes(':') && /^[0-9a-f:.]+$/i.test(bareHost));
    if (isIpv4 || isIpv6) {
      score += 45;
      breakdown.push({ factor: 'Raw IP Address Hostname', value: '+45', severity: 'HIGH' });
    }

    // 3. URL Shortener Detection
    if (URL_SHORTENER_SET.has(bareHost) || URL_SHORTENER_SET.has(rootDomain)) {
      score += 20;
      breakdown.push({ factor: 'URL Shortener (Masked Destination)', value: '+20', severity: 'MEDIUM' });
    }

    // 4. Entropy Analysis
    if (subdomain) {
      const subEntropy = calculateEntropy(subdomain);
      if (subEntropy > 3.8) {
        score += 35;
        breakdown.push({ factor: 'Subdomain High Entropy', value: '+35', severity: 'MEDIUM' });
      }
    } else if (overallEntropy > 4.5) {
      score += 50;
      breakdown.push({ factor: 'Critical Entropy', value: '+50', severity: 'HIGH' });
    } else if (overallEntropy > 3.5) {
      score += 35;
      breakdown.push({ factor: 'High Entropy', value: '+35', severity: 'MEDIUM' });
    }

    // 5. Homograph / Punycode / Mixed-Script Unicode Detection
    isHomograph = detectHomograph(hostname);
    if (isHomograph) {
      score += 45;
      breakdown.push({ factor: 'Suspicious Characters (Punycode/Homograph)', value: '+45', severity: 'CRITICAL' });
    }

    // 6. Risky TLDs
    const tldMatch = bareHost.match(/\.[a-z0-9]+$/i);
    if (tldMatch && RISKY_TLD_SET.has(tldMatch[0].toLowerCase())) {
      score += 30;
      breakdown.push({ factor: `High-Risk TLD (${tldMatch[0]})`, value: '+30', severity: 'MEDIUM' });
    }

    // 7. Brand Spoofing & Typosquatting Impersonation in untrusted domains
    const brandMatch = BRAND_TARGETS.find((brand) => {
      const isTargetBrand = rootDomain.split('.')[0] === brand;
      if (isTargetBrand) return false;
      return bareHost.includes(brand);
    });
    if (brandMatch) {
      score += 40;
      breakdown.push({ factor: `Brand Spoofing Target (${brandMatch})`, value: '+40', severity: 'CRITICAL' });
    }

    const typoMatch = detectTyposquatting(hostname);
    if (typoMatch && (!brandMatch || !typoMatch.exactBrandText)) {
      const formattedBrand = typoMatch.brand.charAt(0).toUpperCase() + typoMatch.brand.slice(1);
      score += 35;
      breakdown.push({
        factor: `Typosquatting Impersonation: closely mimics ${formattedBrand}`,
        value: '+35',
        severity: 'CRITICAL'
      });
    }

    // 8. Excessive Subdomain Nesting (e.g. login.secure.verify.paypal.fake.com)
    if (subdomain && subdomain.split('.').length >= 3) {
      score += 25;
      breakdown.push({ factor: 'Excessive Subdomain Nesting', value: '+25', severity: 'MEDIUM' });
    }

    // 9. Excessive Hyphens (squatted or obfuscated keywords)
    const hyphenCount = (bareHost.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      score += 20;
      breakdown.push({ factor: 'Excessive Domain Hyphenation', value: '+20', severity: 'LOW' });
    }

    // 10. Non-Standard TCP Port Detection
    if (rawParsedUrl.port && !['80', '443', '3000', '5173', '8080'].includes(rawParsedUrl.port)) {
      score += 25;
      breakdown.push({ factor: `Non-Standard Port (${rawParsedUrl.port})`, value: '+25', severity: 'MEDIUM' });
    }

    // 11. Word-Boundary Sensitive Phishing Keywords (only when root domain is NOT trusted)
    if (!TRUSTED_DOMAIN_SET.has(rootDomain)) {
      const baseVector = `${rawParsedUrl.hostname}${rawParsedUrl.pathname}`;
      const matchedKeywords = new Set();
      let match;
      SENSITIVE_KEYWORD_REGEX.lastIndex = 0;
      while ((match = SENSITIVE_KEYWORD_REGEX.exec(baseVector)) !== null) {
        matchedKeywords.add(match[1].toLowerCase());
      }

      matchedKeywords.forEach((kw) => {
        score += 15;
        breakdown.push({ factor: `Phishing Keyword (${kw})`, value: '+15', severity: 'LOW' });
      });
    }
  } catch {
    notes.push({ factor: 'Malformed URL', detail: 'Input could not be parsed as a URL' });
    return {
      score: 0,
      riskLevel: 'CLEAN',
      entropy: 0,
      breakdown: [],
      notes,
      isHomograph: false,
      isTrustedBypass: false,
      hostname: null,
      rootDomain: '',
      isMalformed: true
    };
  }

  const finalScore = Math.min(Math.max(score, 0), 100);
  let riskLevel = 'CLEAN';
  if (finalScore >= 75) riskLevel = 'CRITICAL';
  else if (finalScore >= 50) riskLevel = 'HIGH';
  else if (finalScore >= 25) riskLevel = 'SUSPICIOUS';
  else if (finalScore > 0) riskLevel = 'LOW';

  return {
    score: finalScore,
    riskLevel,
    entropy: overallEntropy,
    breakdown,
    notes,
    isHomograph,
    isTrustedBypass: false,
    hostname,
    rootDomain,
    isMalformed: false
  };
};
