import 'dotenv/config';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db } from './db.js';
import { performDeepScan } from './inspector.js';
import { SSRFError } from './ssrfGuard.js';
import { AuthError, optionalAuth, requireAuth } from './auth.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '../dist');

const MAX_BODY_BYTES = 64 * 1024;
const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX_SCANS = 20;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

class HttpError extends Error {
  constructor(message, statusCode) {
    super(message);
    this.statusCode = statusCode;
  }
}

function getAllowedOrigins() {
  const raw = process.env.ALLOWED_ORIGINS || 'http://localhost:5173,http://localhost:4173';
  return new Set(
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
}

function isOriginAllowed(req, allowedOrigins) {
  const origin = req.headers.origin;
  if (!origin) return { allowed: false, origin: null };
  if (allowedOrigins.has(origin)) return { allowed: true, origin };

  // Also permit exact same-origin requests when deployed as a unified Node server
  try {
    const parsedOrigin = new URL(origin);
    if (req.headers.host && parsedOrigin.host === req.headers.host) {
      return { allowed: true, origin };
    }
  } catch {
    // Malformed origin header
  }

  return { allowed: false, origin };
}

function getSecurityAndCorsHeaders(req, allowedOrigins) {
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  };

  const { allowed, origin } = isOriginAllowed(req, allowedOrigins);
  if (allowed && origin) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Vary'] = 'Origin';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, DELETE, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
  }

  return headers;
}

function sendJson(req, res, statusCode, data, extraHeaders = {}, allowedOrigins = getAllowedOrigins()) {
  const baseHeaders = getSecurityAndCorsHeaders(req, allowedOrigins);
  res.writeHead(statusCode, {
    ...baseHeaders,
    ...extraHeaders,
    'Content-Type': 'application/json; charset=utf-8',
  });
  res.end(JSON.stringify(data));
}

function parseRequestBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      req.pause();
      reject(new HttpError('Payload Too Large (64 KB limit exceeded).', 413));
      return;
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        settled = true;
        req.pause();
        reject(new HttpError('Payload Too Large (64 KB limit exceeded).', 413));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(new HttpError('Request body must be a JSON object.', 400));
        }
        resolve(parsed);
      } catch {
        reject(new HttpError('Invalid JSON payload.', 400));
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(new HttpError(err.message || 'Failed to read request body.', 400));
    });
  });
}

function createRateLimiter(windowMs = RATE_LIMIT_WINDOW_MS, maxRequests = RATE_LIMIT_MAX_SCANS) {
  const hits = new Map();

  return function checkRateLimit(key) {
    const now = Date.now();
    const cutoff = now - windowMs;
    const recent = (hits.get(key) || []).filter((ts) => ts > cutoff);

    if (recent.length >= maxRequests) {
      hits.set(key, recent);
      const retryAfterSeconds = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      return { allowed: false, retryAfterSeconds };
    }

    recent.push(now);
    hits.set(key, recent);

    // Occasional cleanup to bound memory growth
    if (hits.size > 5000) {
      for (const [entryKey, timestamps] of hits.entries()) {
        if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= cutoff) {
          hits.delete(entryKey);
        }
      }
    }

    return { allowed: true, retryAfterSeconds: 0 };
  };
}

function serveStaticSpa(req, res, pathname, allowedOrigins) {
  const isProdMode = process.env.NODE_ENV === 'production' || fs.existsSync(distDir);
  if (!isProdMode || !fs.existsSync(distDir)) {
    return sendJson(req, res, 404, { error: 'Not found' }, {}, allowedOrigins);
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendJson(req, res, 405, { error: 'Method not allowed' }, {}, allowedOrigins);
  }

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    return sendJson(req, res, 400, { error: 'Invalid path' }, {}, allowedOrigins);
  }

  const relativePath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
  const resolvedPath = path.resolve(distDir, relativePath);

  // Prevent directory traversal outside dist/
  if (resolvedPath !== distDir && !resolvedPath.startsWith(distDir + path.sep)) {
    return sendJson(req, res, 403, { error: 'Forbidden' }, {}, allowedOrigins);
  }

  let targetFile = resolvedPath;
  if (!fs.existsSync(targetFile) || fs.statSync(targetFile).isDirectory()) {
    targetFile = path.join(distDir, 'index.html');
  }

  if (!fs.existsSync(targetFile)) {
    return sendJson(req, res, 404, { error: 'Static build index.html not found' }, {}, allowedOrigins);
  }

  const ext = path.extname(targetFile).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const securityHeaders = getSecurityAndCorsHeaders(req, allowedOrigins);

  res.writeHead(200, {
    ...securityHeaders,
    'Content-Type': contentType,
  });

  if (req.method === 'HEAD') {
    return res.end();
  }

  fs.createReadStream(targetFile).pipe(res);
}

export function createLinkShieldServer({ verifyTokenFn } = {}) {
  const checkScanRateLimit = createRateLimiter();

  return http.createServer(async (req, res) => {
    const allowedOrigins = getAllowedOrigins();
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    // Non-API routes -> serve production dist/ SPA or 404 JSON
    if (!pathname.startsWith('/api/') && pathname !== '/api') {
      return serveStaticSpa(req, res, pathname, allowedOrigins);
    }

    // Handle CORS preflight for /api/*
    if (req.method === 'OPTIONS') {
      const { allowed, origin } = isOriginAllowed(req, allowedOrigins);
      if (origin && !allowed) {
        return sendJson(req, res, 403, { error: 'CORS origin not allowed' }, {}, allowedOrigins);
      }
      const headers = getSecurityAndCorsHeaders(req, allowedOrigins);
      res.writeHead(204, headers);
      return res.end();
    }

    try {
      // --- SCAN: REAL-TIME DEEP URL INSPECTION (optionalAuth) ---
      if (pathname === '/api/scan' && req.method === 'POST') {
        const userId = await optionalAuth(req, verifyTokenFn);
        const clientIp = req.socket?.remoteAddress || 'unknown';
        const rateKey = userId ? `user:${userId}` : `ip:${clientIp}`;
        const limitCheck = checkScanRateLimit(rateKey);

        if (!limitCheck.allowed) {
          return sendJson(
            req,
            res,
            429,
            { error: 'Rate limit exceeded. Maximum 20 scans per minute.', retryAfter: limitCheck.retryAfterSeconds },
            { 'Retry-After': String(limitCheck.retryAfterSeconds) },
            allowedOrigins
          );
        }

        const body = await parseRequestBody(req);
        const targetUrl = body.url;

        if (!targetUrl || typeof targetUrl !== 'string') {
          return sendJson(req, res, 400, { error: 'Valid URL vector is required.' }, {}, allowedOrigins);
        }

        // Execute real-time SSRF-hardened network probes and heuristics
        const scanResult = await performDeepScan(targetUrl);
        const scanId = crypto.randomUUID();

        // Persist under verified req.userId (or NULL for anonymous aggregate stats only)
        db.prepare(`
          INSERT INTO scans (
            id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip,
            ssl_data, dns_data, headers_data, rdap_data, threat_feeds_data, redirect_chain, content_signals,
            breakdown, threat_notes
          )
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          scanId,
          userId || null,
          scanResult.url,
          scanResult.hostname,
          scanResult.score,
          scanResult.riskLevel,
          scanResult.entropy,
          scanResult.isHomograph ? 1 : 0,
          scanResult.ip,
          JSON.stringify(scanResult.sslData),
          JSON.stringify(scanResult.dnsData),
          JSON.stringify(scanResult.headersData),
          JSON.stringify(scanResult.rdapData || null),
          JSON.stringify(scanResult.threatFeedsData || null),
          JSON.stringify(scanResult.redirectChain || []),
          JSON.stringify(scanResult.contentSignals || null),
          JSON.stringify(scanResult.breakdown),
          JSON.stringify(scanResult.notes)
        );

        // Index critical detections into public threat intelligence catalog
        if (scanResult.score >= 75) {
          const exists = db.prepare('SELECT id FROM threat_intel WHERE domain = ?').get(scanResult.hostname);
          if (!exists) {
            db.prepare(`
              INSERT INTO threat_intel (id, domain, threat_type, risk_level, description)
              VALUES (?, ?, ?, ?, ?)
            `).run(
              crypto.randomUUID(),
              scanResult.hostname,
              scanResult.breakdown[0]?.factor || 'High-Risk Malicious Phishing Vector',
              scanResult.riskLevel,
              `Live detection: ${scanResult.breakdown.map((b) => b.factor).join(', ')}`
            );
          }
        }

        return sendJson(req, res, 200, {
          id: scanId,
          ...scanResult,
          timestamp: new Date().toISOString()
        }, {}, allowedOrigins);
      }

      // --- SCANS: GET AUTHENTICATED USER HISTORY (requireAuth) ---
      if (pathname === '/api/scans' && req.method === 'GET') {
        const userId = await requireAuth(req, verifyTokenFn);
        const search = url.searchParams.get('q') || '';
        const risk = url.searchParams.get('risk') || 'ALL';

        let query = 'SELECT * FROM scans WHERE user_id = ?';
        const params = [userId];

        if (risk && risk !== 'ALL') {
          query += ' AND risk_level = ?';
          params.push(risk);
        }

        if (search) {
          query += ' AND (url LIKE ? OR hostname LIKE ?)';
          params.push(`%${search}%`, `%${search}%`);
        }

        query += ' ORDER BY created_at DESC LIMIT 200';

        const rows = db.prepare(query).all(...params);
        const safeParse = (raw, fallback) => {
          if (!raw) return fallback;
          try {
            return JSON.parse(raw);
          } catch {
            return fallback;
          }
        };

        const scans = rows.map((r) => ({
          id: r.id,
          userId: r.user_id,
          url: r.url,
          hostname: r.hostname,
          score: r.score,
          riskLevel: r.risk_level,
          entropy: r.entropy,
          isHomograph: Boolean(r.is_homograph),
          ip: r.ip,
          sslData: safeParse(r.ssl_data, {}),
          dnsData: safeParse(r.dns_data, {}),
          headersData: safeParse(r.headers_data, {}),
          rdapData: safeParse(r.rdap_data, null),
          threatFeedsData: safeParse(r.threat_feeds_data, null),
          redirectChain: safeParse(r.redirect_chain, []),
          contentSignals: safeParse(r.content_signals, null),
          breakdown: safeParse(r.breakdown, []),
          notes: safeParse(r.threat_notes, []),
          timestamp: r.created_at
        }));

        return sendJson(req, res, 200, { scans }, {}, allowedOrigins);
      }

      // --- SCANS: PURGE AUTHENTICATED USER HISTORY (requireAuth) ---
      if (pathname === '/api/scans/clear' && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn);
        await parseRequestBody(req);
        db.prepare('DELETE FROM scans WHERE user_id = ?').run(userId);
        return sendJson(req, res, 200, { success: true }, {}, allowedOrigins);
      }

      // --- SCANS: DELETE INDIVIDUAL SCAN OWNED BY USER (requireAuth) ---
      if (pathname.startsWith('/api/scans/') && req.method === 'DELETE') {
        const userId = await requireAuth(req, verifyTokenFn);
        const scanId = decodeURIComponent(pathname.slice('/api/scans/'.length));

        if (!scanId || scanId.includes('/')) {
          return sendJson(req, res, 404, { error: 'API route not found' }, {}, allowedOrigins);
        }

        const result = db.prepare('DELETE FROM scans WHERE id = ? AND user_id = ?').run(scanId, userId);
        if (!result.changes) {
          return sendJson(req, res, 404, { error: 'Scan record not found or access denied.' }, {}, allowedOrigins);
        }

        return sendJson(req, res, 200, { success: true }, {}, allowedOrigins);
      }

      // --- THREAT INTEL: PUBLIC FEED ---
      if (pathname === '/api/threats' && req.method === 'GET') {
        const rows = db.prepare('SELECT * FROM threat_intel ORDER BY reported_at DESC LIMIT 50').all();
        return sendJson(req, res, 200, { threats: rows }, {}, allowedOrigins);
      }

      // --- STATS: EXECUTIVE DASHBOARD TELEMETRY (optionalAuth) ---
      if (pathname === '/api/stats' && req.method === 'GET') {
        const userId = await optionalAuth(req, verifyTokenFn);

        if (userId) {
          const totalRow = db.prepare('SELECT COUNT(*) as total FROM scans WHERE user_id = ?').get(userId);
          const criticalRow = db.prepare(
            "SELECT COUNT(*) as critical FROM scans WHERE user_id = ? AND risk_level IN ('CRITICAL', 'HIGH')"
          ).get(userId);
          const cleanRow = db.prepare(
            "SELECT COUNT(*) as clean FROM scans WHERE user_id = ? AND risk_level = 'CLEAN'"
          ).get(userId);
          const avgEntropyRow = db.prepare(
            'SELECT AVG(entropy) as avg_entropy FROM scans WHERE user_id = ?'
          ).get(userId);
          const distributionRows = db.prepare(
            'SELECT risk_level, COUNT(*) as count FROM scans WHERE user_id = ? GROUP BY risk_level'
          ).all(userId);
          const recentThreats = db.prepare(`
            SELECT id, url, hostname, score, risk_level, created_at
            FROM scans
            WHERE user_id = ? AND risk_level IN ('CRITICAL', 'HIGH')
            ORDER BY created_at DESC LIMIT 5
          `).all(userId);

          return sendJson(req, res, 200, {
            totalScans: totalRow?.total || 0,
            threatsBlocked: criticalRow?.critical || 0,
            cleanDomains: cleanRow?.clean || 0,
            avgEntropy: avgEntropyRow?.avg_entropy ? Number(avgEntropyRow.avg_entropy.toFixed(3)) : 2.85,
            distribution: distributionRows,
            recentThreats
          }, {}, allowedOrigins);
        }

        // Unauthenticated: safe aggregate statistics only (no private scan URLs)
        const totalRow = db.prepare('SELECT COUNT(*) as total FROM scans').get();
        const criticalRow = db.prepare(
          "SELECT COUNT(*) as critical FROM scans WHERE risk_level IN ('CRITICAL', 'HIGH')"
        ).get();
        const cleanRow = db.prepare(
          "SELECT COUNT(*) as clean FROM scans WHERE risk_level = 'CLEAN'"
        ).get();
        const avgEntropyRow = db.prepare('SELECT AVG(entropy) as avg_entropy FROM scans').get();
        const distributionRows = db.prepare(
          'SELECT risk_level, COUNT(*) as count FROM scans GROUP BY risk_level'
        ).all();

        return sendJson(req, res, 200, {
          totalScans: totalRow?.total || 0,
          threatsBlocked: criticalRow?.critical || 0,
          cleanDomains: cleanRow?.clean || 0,
          avgEntropy: avgEntropyRow?.avg_entropy ? Number(avgEntropyRow.avg_entropy.toFixed(3)) : 2.85,
          distribution: distributionRows,
          recentThreats: []
        }, {}, allowedOrigins);
      }

      // Unknown /api/* routes always return JSON 404 (never HTML)
      return sendJson(req, res, 404, { error: 'API route not found' }, {}, allowedOrigins);
    } catch (err) {
      if (err instanceof AuthError) {
        return sendJson(req, res, err.statusCode, { error: err.message }, {}, allowedOrigins);
      }
      if (err instanceof SSRFError) {
        return sendJson(req, res, err.statusCode, { error: err.message, code: err.code }, {}, allowedOrigins);
      }
      if (err instanceof HttpError) {
        if (err.statusCode === 413) {
          return sendJson(
            req,
            res,
            413,
            { error: err.message },
            { Connection: 'close' },
            allowedOrigins
          );
        }
        return sendJson(req, res, err.statusCode, { error: err.message }, {}, allowedOrigins);
      }
      console.error('API Error:', err);
      return sendJson(req, res, 500, { error: 'Internal Server Error' }, {}, allowedOrigins);
    }
  });
}

// Start standalone HTTP server when executed directly
const isDirectExecution = Boolean(
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() === fileURLToPath(import.meta.url).toLowerCase()
);

if (isDirectExecution) {
  const port = Number(process.env.PORT) || 3001;
  const server = createLinkShieldServer();
  server.listen(port, () => {
    console.log(`LinkShield API Server listening on http://localhost:${port}`);
  });
}
