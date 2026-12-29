import dns from 'node:dns/promises';
import net from 'node:net';

export class SSRFError extends Error {
  constructor(message, code = 'SSRF_BLOCKED', statusCode = 400) {
    super(message);
    this.name = 'SSRFError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
]);

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
];

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

const BLOCKED_IPV4_CIDRS = [
  ['0.0.0.0', 8],       // "This" network
  ['10.0.0.0', 8],      // RFC 1918 private
  ['100.64.0.0', 10],   // CGNAT (RFC 6598)
  ['127.0.0.0', 8],     // Loopback
  ['169.254.0.0', 16],  // Link-local / Cloud metadata
  ['172.16.0.0', 12],   // RFC 1918 private
  ['192.0.0.0', 24],    // IETF protocol assignments
  ['192.168.0.0', 16],  // RFC 1918 private
  ['198.18.0.0', 15],   // Benchmarking
  ['224.0.0.0', 4],     // Multicast
  ['240.0.0.0', 4],     // Reserved / Broadcast
].map(([cidrIp, prefix]) => {
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const network = (ipv4ToInt(cidrIp) & mask) >>> 0;
  return { network, mask };
});

export function isBlockedIPv4(ip) {
  const ipInt = ipv4ToInt(ip);
  if (ipInt === null) return true;
  return BLOCKED_IPV4_CIDRS.some(({ network, mask }) => ((ipInt & mask) >>> 0) === network);
}

function parseIPv6ToBigInt(ip) {
  if (!ip || ip.includes('%')) return null;

  let normalized = ip.toLowerCase();
  // Convert trailing embedded IPv4 (e.g. ::ffff:127.0.0.1) into two hex hextets
  const lastColon = normalized.lastIndexOf(':');
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
    const ipv4Part = normalized.slice(lastColon + 1);
    const v4Int = ipv4ToInt(ipv4Part);
    if (v4Int === null) return null;
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = normalized.split('::');
  if (halves.length > 2) return null;

  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = normalized.split(':');
  }

  if (groups.length !== 8) return null;

  let result = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    result = (result << 16n) | BigInt(parseInt(g, 16));
  }
  return result;
}

export function isBlockedIPv6(ip) {
  // Reject any scoped/zone-id IPv6 addresses immediately
  if (ip.includes('%')) return true;

  const addr = parseIPv6ToBigInt(ip);
  if (addr === null) return true;

  // :: (unspecified) and ::1 (loopback)
  if (addr === 0n || addr === 1n) return true;

  // IPv4-mapped IPv6 (::ffff:0:0/96) and IPv4-compatible IPv6 (::/96)
  const top96 = addr >> 32n;
  if (top96 === 0xffffn || top96 === 0n) {
    const v4Int = Number(addr & 0xffffffffn);
    const v4 = `${(v4Int >>> 24) & 0xff}.${(v4Int >>> 16) & 0xff}.${(v4Int >>> 8) & 0xff}.${v4Int & 0xff}`;
    return isBlockedIPv4(v4);
  }

  // fc00::/7 (Unique Local Address: fc00:: - fdff::)
  if ((addr >> 121n) === (0xfc00n >> 9n)) return true;

  // fe80::/10 (Link-Local: fe80:: - febf::)
  if ((addr >> 118n) === (0xfe80n >> 6n)) return true;

  // ff00::/8 (Multicast)
  if ((addr >> 120n) === 0xffn) return true;

  return false;
}

export function isBlockedIP(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const cleaned = ip.startsWith('[') && ip.endsWith(']') ? ip.slice(1, -1) : ip;
  const version = net.isIP(cleaned);
  if (version === 4) return isBlockedIPv4(cleaned);
  if (version === 6) return isBlockedIPv6(cleaned);
  return true;
}

function hasControlOrWhitespace(str) {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || /\s/.test(str[i])) {
      return true;
    }
  }
  return false;
}

export function parseAndValidateUrlSyntax(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new SSRFError('A valid URL string is required.', 'INVALID_URL', 400);
  }

  const trimmed = rawUrl.trim();
  if (!trimmed || hasControlOrWhitespace(trimmed)) {
    throw new SSRFError('URL contains invalid or whitespace characters.', 'INVALID_URL', 400);
  }

  // Only prepend http:// if input has no explicit scheme (avoid hiding file:, ftp:, data:, javascript:, gopher:)
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:(?:\/\/|[^0-9])/.test(trimmed);
  let parsed;
  try {
    parsed = new URL(hasScheme ? trimmed : `http://${trimmed}`);
  } catch {
    throw new SSRFError('Malformed URL syntax.', 'INVALID_URL', 400);
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    throw new SSRFError(
      `Unsupported protocol "${parsed.protocol}". Only http: and https: are permitted.`,
      'SSRF_BLOCKED',
      400
    );
  }

  const rawHost = parsed.hostname.toLowerCase();
  const hostname = rawHost.startsWith('[') && rawHost.endsWith(']')
    ? rawHost.slice(1, -1)
    : rawHost;
  const cleanHost = hostname.replace(/\.+$/, '');

  if (!cleanHost) {
    throw new SSRFError('URL must include a valid hostname.', 'INVALID_URL', 400);
  }

  if (BLOCKED_HOSTNAMES.has(cleanHost) || BLOCKED_SUFFIXES.some((s) => cleanHost.endsWith(s))) {
    throw new SSRFError(`Access to restricted hostname "${cleanHost}" is blocked.`, 'SSRF_BLOCKED', 400);
  }

  const ipVersion = net.isIP(cleanHost);
  if (ipVersion === 0 && !/^[a-z0-9.-]+$/i.test(cleanHost)) {
    throw new SSRFError('Hostname contains invalid characters.', 'INVALID_URL', 400);
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new SSRFError('Invalid TCP port number.', 'INVALID_URL', 400);
    }
  }

  return { parsed, hostname: cleanHost, ipVersion };
}

/**
 * Validates URL protocol, hostname blocklist, IP ranges, and pre-resolves DNS
 * before any outbound TCP/TLS/HTTP connection is opened.
 */
export async function validateTargetForSSRF(rawUrl, lookupFn = dns.lookup) {
  const { parsed, hostname, ipVersion } = parseAndValidateUrlSyntax(rawUrl);
  const port = parsed.port
    ? Number(parsed.port)
    : (parsed.protocol === 'https:' ? 443 : 80);

  // If the hostname is already an IP literal, validate it directly
  if (ipVersion !== 0) {
    if (isBlockedIP(hostname)) {
      throw new SSRFError(
        `Access to non-public IP address "${hostname}" is blocked.`,
        'SSRF_BLOCKED',
        400
      );
    }
    return {
      parsed,
      hostname,
      port,
      ips: [hostname],
      resolved: true,
    };
  }

  // DNS pre-resolution: check all A/AAAA addresses before connecting
  try {
    const records = await lookupFn(hostname, { all: true, verbatim: true });
    const ips = records.map((r) => r.address);

    for (const ip of ips) {
      if (isBlockedIP(ip)) {
        throw new SSRFError(
          `Target "${hostname}" resolves to a blocked non-public IP (${ip}).`,
          'SSRF_BLOCKED',
          400
        );
      }
    }

    return {
      parsed,
      hostname,
      port,
      ips,
      resolved: ips.length > 0,
    };
  } catch (err) {
    if (err instanceof SSRFError) throw err;

    // Non-existent / NXDOMAIN domains still get heuristic analysis without opening sockets
    if (['ENOTFOUND', 'ENODATA', 'EAI_AGAIN', 'ESERVFAIL', 'EREFUSED'].includes(err.code)) {
      return {
        parsed,
        hostname,
        port,
        ips: [],
        resolved: false,
        dnsError: err.code,
      };
    }

    throw new SSRFError(`DNS validation failed: ${err.message}`, 'SSRF_BLOCKED', 400);
  }
}
