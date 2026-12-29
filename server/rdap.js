import net from 'node:net';
import { getRootDomain } from '../shared/heuristics.js';

const RDAP_TIMEOUT_MS = 4000;
const RDAP_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour
const RDAP_CACHE_MAX_ENTRIES = 1000;

const rdapCache = new Map();

export function clearRdapCache() {
  rdapCache.clear();
}

function getCachedRdap(rootDomain) {
  const entry = rdapCache.get(rootDomain);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    rdapCache.delete(rootDomain);
    return null;
  }
  return entry.data;
}

function setCachedRdap(rootDomain, data) {
  if (rdapCache.size >= RDAP_CACHE_MAX_ENTRIES) {
    const oldestKey = rdapCache.keys().next().value;
    if (oldestKey !== undefined) {
      rdapCache.delete(oldestKey);
    }
  }
  rdapCache.set(rootDomain, {
    data,
    expiresAt: Date.now() + RDAP_CACHE_TTL_MS
  });
}

function extractRegistrarName(entities) {
  if (!Array.isArray(entities)) return null;

  for (const entity of entities) {
    const roles = Array.isArray(entity?.roles) ? entity.roles : [];
    if (!roles.includes('registrar')) continue;

    const vcardItems = Array.isArray(entity?.vcardArray?.[1]) ? entity.vcardArray[1] : [];
    for (const item of vcardItems) {
      if (Array.isArray(item) && (item[0] === 'fn' || item[0] === 'org') && typeof item[3] === 'string' && item[3].trim()) {
        return item[3].trim();
      }
    }

    if (typeof entity.handle === 'string' && entity.handle.trim()) {
      return entity.handle.trim();
    }
  }

  return null;
}

export function parseRdapPayload(data, nowMs = Date.now()) {
  const events = Array.isArray(data?.events) ? data.events : [];
  const findEventDate = (action) => {
    const ev = events.find((e) => String(e?.eventAction || '').toLowerCase() === action);
    return ev?.eventDate || null;
  };

  const registrationDate = findEventDate('registration');
  const expirationDate = findEventDate('expiration');
  const lastChangedDate = findEventDate('last changed');

  let domainAgeDays = null;
  if (registrationDate) {
    const parsedMs = Date.parse(registrationDate);
    if (!Number.isNaN(parsedMs)) {
      domainAgeDays = Math.max(0, Math.floor((nowMs - parsedMs) / (1000 * 60 * 60 * 24)));
    }
  }

  return {
    available: true,
    registrationDate,
    expirationDate,
    lastChangedDate,
    domainAgeDays,
    registrar: extractRegistrarName(data?.entities),
    status: Array.isArray(data?.status) ? data.status.filter((s) => typeof s === 'string') : []
  };
}

/**
 * Pure helper evaluating RDAP domain age risk without overriding external threat flags.
 */
export function scoreRdapAge(rdapData) {
  const age = rdapData?.domainAgeDays;
  if (age === null || age === undefined || !Number.isFinite(age)) {
    return { penalty: 0, breakdownItem: null, note: null };
  }

  if (age < 14) {
    return {
      penalty: 25,
      breakdownItem: {
        factor: `Newly Registered Domain (< 14 days: ${age}d)`,
        value: '+25',
        severity: 'HIGH'
      },
      note: null
    };
  }

  if (age < 30) {
    return {
      penalty: 15,
      breakdownItem: {
        factor: `Recently Registered Domain (< 30 days: ${age}d)`,
        value: '+15',
        severity: 'MEDIUM'
      },
      note: null
    };
  }

  if (age >= 365) {
    return {
      penalty: 0,
      breakdownItem: null,
      note: {
        factor: 'Domain Maturity',
        detail: `Established Domain (${Math.floor(age / 365)}+ yrs)`
      }
    };
  }

  return { penalty: 0, breakdownItem: null, note: null };
}

/**
 * Fetch RDAP registration and registrar metadata for a domain name.
 */
export async function lookupRdap(hostname, options = {}) {
  const { fetchFn = fetch, bypassCache = false } = options;

  const cleanedHost = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!cleanedHost || net.isIP(cleanedHost) !== 0) {
    return {
      available: false,
      registrationDate: null,
      expirationDate: null,
      domainAgeDays: null,
      registrar: null,
      status: []
    };
  }

  const rootDomain = getRootDomain(cleanedHost);
  if (!bypassCache) {
    const cached = getCachedRdap(rootDomain);
    if (cached) return cached;
  }

  try {
    const response = await fetchFn(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`, {
      method: 'GET',
      headers: {
        Accept: 'application/rdap+json, application/json',
        'User-Agent': 'LinkShield-RDAP/3.0'
      },
      signal: AbortSignal.timeout(RDAP_TIMEOUT_MS)
    });

    if (!response.ok) {
      return {
        available: false,
        registrationDate: null,
        expirationDate: null,
        domainAgeDays: null,
        registrar: null,
        status: []
      };
    }

    const payload = await response.json();
    const parsed = parseRdapPayload(payload);

    if (!bypassCache) {
      setCachedRdap(rootDomain, parsed);
    }

    return parsed;
  } catch {
    return {
      available: false,
      registrationDate: null,
      expirationDate: null,
      domainAgeDays: null,
      registrar: null,
      status: []
    };
  }
}
