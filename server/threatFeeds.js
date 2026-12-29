const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const URLHAUS_API_URL = 'https://urlhaus-api.abuse.ch/v1/url/';
const GSB_API_URL = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
const VT_API_URL = 'https://www.virustotal.com/api/v3/urls';

const OPENPHISH_REFRESH_MS = 30 * 60 * 1000; // 30 minutes
const URL_CACHE_TTL_MS = 15 * 60 * 1000;     // 15 minutes
const URL_CACHE_MAX_ENTRIES = 1000;

const urlResultCache = new Map();

let openPhishState = {
  urls: new Set(),
  hosts: new Set(),
  lastFetchedAt: 0,
  available: false,
  inFlight: null
};

export function clearThreatFeedCaches() {
  urlResultCache.clear();
  openPhishState = {
    urls: new Set(),
    hosts: new Set(),
    lastFetchedAt: 0,
    available: false,
    inFlight: null
  };
}

function getCachedFeedResult(cacheKey) {
  const entry = urlResultCache.get(cacheKey);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    urlResultCache.delete(cacheKey);
    return null;
  }
  return entry.data;
}

function setCachedFeedResult(cacheKey, data) {
  if (urlResultCache.size >= URL_CACHE_MAX_ENTRIES) {
    const oldestKey = urlResultCache.keys().next().value;
    if (oldestKey !== undefined) {
      urlResultCache.delete(oldestKey);
    }
  }
  urlResultCache.set(cacheKey, {
    data,
    expiresAt: Date.now() + URL_CACHE_TTL_MS
  });
}

async function refreshOpenPhish(fetchFn = fetch) {
  const now = Date.now();
  if (openPhishState.available && now - openPhishState.lastFetchedAt < OPENPHISH_REFRESH_MS) {
    return openPhishState;
  }

  if (openPhishState.inFlight) {
    return openPhishState.inFlight;
  }

  openPhishState.inFlight = (async () => {
    try {
      const response = await fetchFn(OPENPHISH_FEED_URL, {
        method: 'GET',
        signal: AbortSignal.timeout(5000),
        headers: { 'User-Agent': 'LinkShield-ThreatIntel/3.0' }
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const text = await response.text();
      const urls = new Set();
      const hosts = new Set();

      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        const normalizedUrl = line.toLowerCase().replace(/\/+$/, '');
        urls.add(normalizedUrl);
        try {
          const parsed = new URL(line);
          if (parsed.hostname) {
            hosts.add(parsed.hostname.toLowerCase());
          }
        } catch {
          // Ignore malformed feed entry
        }
      }

      openPhishState.urls = urls;
      openPhishState.hosts = hosts;
      openPhishState.lastFetchedAt = Date.now();
      openPhishState.available = true;
    } catch {
      openPhishState.lastFetchedAt = Date.now();
      openPhishState.available = openPhishState.urls.size > 0;
    } finally {
      openPhishState.inFlight = null;
    }

    return openPhishState;
  })();

  return openPhishState.inFlight;
}

async function checkOpenPhish(targetUrl, hostname, fetchFn = fetch) {
  const state = await refreshOpenPhish(fetchFn);
  if (!state.available) {
    return { enabled: true, status: 'unavailable', details: 'Feed temporarily unreachable' };
  }

  const normalizedTarget = targetUrl.trim().toLowerCase().replace(/\/+$/, '');
  const normalizedHost = (hostname || '').toLowerCase();
  const matched = state.urls.has(normalizedTarget) || (normalizedHost && state.hosts.has(normalizedHost));

  if (matched) {
    return {
      enabled: true,
      status: 'matched',
      details: 'Active phishing URL/host listed in OpenPhish Community Feed'
    };
  }

  return { enabled: true, status: 'clean' };
}

async function checkUrlHaus(targetUrl, fetchFn = fetch) {
  try {
    const body = new URLSearchParams({ url: targetUrl }).toString();
    const response = await fetchFn(URLHAUS_API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'LinkShield-ThreatIntel/3.0'
      },
      body,
      signal: AbortSignal.timeout(4000)
    });

    if (!response.ok) {
      return { enabled: true, status: 'unavailable', details: `HTTP ${response.status}` };
    }

    const data = await response.json();
    if (data?.query_status === 'ok') {
      return {
        enabled: true,
        status: 'matched',
        details: `URLhaus threat: ${data.threat || 'malware_download'} (${data.url_status || 'listed'})`
      };
    }

    return { enabled: true, status: 'clean' };
  } catch {
    return { enabled: true, status: 'unavailable', details: 'Lookup timed out or unreachable' };
  }
}

async function checkGoogleSafeBrowsing(targetUrl, apiKey, fetchFn = fetch) {
  if (!apiKey) {
    return { enabled: false, status: 'disabled' };
  }

  try {
    const response = await fetchFn(`${GSB_API_URL}?key=${encodeURIComponent(apiKey)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'linkshield-soc', clientVersion: '3.0.0' },
        threatInfo: {
          threatTypes: [
            'MALWARE',
            'SOCIAL_ENGINEERING',
            'UNWANTED_SOFTWARE',
            'POTENTIALLY_HARMFUL_APPLICATION'
          ],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url: targetUrl }]
        }
      }),
      signal: AbortSignal.timeout(4000)
    });

    if (!response.ok) {
      return { enabled: true, status: 'unavailable', details: `HTTP ${response.status}` };
    }

    const data = await response.json();
    if (Array.isArray(data?.matches) && data.matches.length > 0) {
      const types = [...new Set(data.matches.map((m) => m.threatType).filter(Boolean))].join(', ');
      return {
        enabled: true,
        status: 'matched',
        details: `Google Safe Browsing flagged: ${types || 'MALICIOUS'}`
      };
    }

    return { enabled: true, status: 'clean' };
  } catch {
    return { enabled: true, status: 'unavailable', details: 'Lookup timed out or unreachable' };
  }
}

async function checkVirusTotal(targetUrl, apiKey, fetchFn = fetch) {
  if (!apiKey) {
    return { enabled: false, status: 'disabled' };
  }

  try {
    const urlId = Buffer.from(targetUrl).toString('base64url');
    const response = await fetchFn(`${VT_API_URL}/${urlId}`, {
      method: 'GET',
      headers: {
        'x-apikey': apiKey,
        'User-Agent': 'LinkShield-ThreatIntel/3.0'
      },
      signal: AbortSignal.timeout(4000)
    });

    if (response.status === 404) {
      return { enabled: true, status: 'clean', malicious: 0, suspicious: 0 };
    }
    if (!response.ok) {
      return { enabled: true, status: 'unavailable', details: `HTTP ${response.status}` };
    }

    const data = await response.json();
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);

    if (malicious >= 2) {
      return {
        enabled: true,
        status: 'matched',
        malicious,
        suspicious,
        details: `VirusTotal flagged by ${malicious} security vendors (${suspicious} suspicious)`
      };
    }

    return { enabled: true, status: 'clean', malicious, suspicious };
  } catch {
    return { enabled: true, status: 'unavailable', details: 'Lookup timed out or unreachable' };
  }
}

/**
 * Query zero-key and optional API-keyed threat intelligence feeds concurrently.
 */
export async function checkThreatFeeds(targetUrl, options = {}) {
  const {
    hostname = '',
    fetchFn = fetch,
    bypassCache = false,
    gsbApiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY,
    vtApiKey = process.env.VIRUSTOTAL_API_KEY
  } = options;

  const cacheKey = `${targetUrl}::${gsbApiKey ? 'gsb' : '0'}::${vtApiKey ? 'vt' : '0'}`;
  if (!bypassCache) {
    const cached = getCachedFeedResult(cacheKey);
    if (cached) return cached;
  }

  const [openphish, urlhaus, googleSafeBrowsing, virusTotal] = await Promise.all([
    checkOpenPhish(targetUrl, hostname, fetchFn),
    checkUrlHaus(targetUrl, fetchFn),
    checkGoogleSafeBrowsing(targetUrl, gsbApiKey, fetchFn),
    checkVirusTotal(targetUrl, vtApiKey, fetchFn)
  ]);

  const matches = [];
  if (openphish.status === 'matched') {
    matches.push({ source: 'OpenPhish', details: openphish.details, scorePenalty: 65 });
  }
  if (urlhaus.status === 'matched') {
    matches.push({ source: 'URLhaus', details: urlhaus.details, scorePenalty: 65 });
  }
  if (googleSafeBrowsing.status === 'matched') {
    matches.push({ source: 'Google Safe Browsing', details: googleSafeBrowsing.details, scorePenalty: 75 });
  }
  if (virusTotal.status === 'matched') {
    matches.push({ source: 'VirusTotal', details: virusTotal.details, scorePenalty: 70 });
  }

  const result = {
    matched: matches.length > 0,
    matches,
    feeds: {
      openphish,
      urlhaus,
      googleSafeBrowsing,
      virusTotal
    }
  };

  if (!bypassCache) {
    setCachedFeedResult(cacheKey, result);
  }

  return result;
}
