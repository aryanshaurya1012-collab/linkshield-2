import 'dotenv/config';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db as defaultDb } from './db.js';
import { performDeepScan } from './inspector.js';
import { SSRFError } from './ssrfGuard.js';
import { AuthError, optionalAuth, requireAuth } from './auth.js';
import { formatScanRow, persistScanResult } from './scanRepo.js';
import { createApiKey, listApiKeys, revokeApiKey } from './apiKeys.js';
import {
  addWatchlistItem,
  formatAlertRow,
  formatWatchlistRow,
  runWatchlistCheck,
  startWatchlistScheduler
} from './watchlist.js';
import { getOpenApiSpec } from './openapi.js';

if (process.argv.includes('--prod')) {
  process.env.NODE_ENV = 'production';
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '../dist');

const MAX_BODY_BYTES = 64 * 1024;
const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX_SCANS = 20;
const RATE_LIMIT_API_KEY_MAX = 60;
const BULK_MAX_URLS = 50;
const BULK_CONCURRENCY = 4;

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
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-API-Key';
    headers['Access-Control-Expose-Headers'] = 'X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After';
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

function createRateLimiter(windowMs = RATE_LIMIT_WINDOW_MS) {
  const hits = new Map();

  return function checkRateLimit(key, maxRequests = RATE_LIMIT_MAX_SCANS) {
    const now = Date.now();
    const cutoff = now - windowMs;
    const recent = (hits.get(key) || []).filter((ts) => ts > cutoff);

    if (recent.length >= maxRequests) {
      hits.set(key, recent);
      const resetEpoch = Math.ceil((recent[0] + windowMs) / 1000);
      const retryAfterSeconds = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      return {
        allowed: false,
        retryAfterSeconds,
        headers: {
          'X-RateLimit-Limit': String(maxRequests),
          'X-RateLimit-Remaining': '0',
          'X-RateLimit-Reset': String(resetEpoch),
          'Retry-After': String(retryAfterSeconds),
        }
      };
    }

    recent.push(now);
    hits.set(key, recent);

    if (hits.size > 5000) {
      for (const [entryKey, timestamps] of hits.entries()) {
        if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= cutoff) {
          hits.delete(entryKey);
        }
      }
    }

    const resetEpoch = Math.ceil((recent[0] + windowMs) / 1000);
    return {
      allowed: true,
      retryAfterSeconds: 0,
      headers: {
        'X-RateLimit-Limit': String(maxRequests),
        'X-RateLimit-Remaining': String(Math.max(0, maxRequests - recent.length)),
        'X-RateLimit-Reset': String(resetEpoch),
      }
    };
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

export function createLinkShieldServer({
  verifyTokenFn,
  database = defaultDb,
  scanFn = performDeepScan,
  lookupFn,
  fetchFn = fetch
} = {}) {
  const checkRateLimit = createRateLimiter();

  const enforceApiKeyQuota = (req) => {
    if (req.authType !== 'api_key') return {};
    const check = checkRateLimit(`apikey:${req.apiKeyId}`, RATE_LIMIT_API_KEY_MAX);
    if (!check.allowed) {
      const err = new HttpError('API key rate limit exceeded (60 requests/minute).', 429);
      err.extraHeaders = check.headers;
      throw err;
    }
    return check.headers;
  };

  return http.createServer(async (req, res) => {
    const allowedOrigins = getAllowedOrigins();
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    if (!pathname.startsWith('/api/') && pathname !== '/api') {
      return serveStaticSpa(req, res, pathname, allowedOrigins);
    }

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
      // --- PUBLIC: OPENAPI 3.0.3 SPEC ---
      if (pathname === '/api/openapi.json' && req.method === 'GET') {
        const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim() || 'http';
        const origin = `${proto}://${req.headers.host || 'localhost:3001'}`;
        return sendJson(req, res, 200, getOpenApiSpec(origin), {}, allowedOrigins);
      }

      // --- PUBLIC: SHAREABLE REPORT BY TOKEN ---
      if (pathname.startsWith('/api/reports/') && req.method === 'GET') {
        const shareToken = decodeURIComponent(pathname.slice('/api/reports/'.length));
        if (!shareToken || shareToken.includes('/')) {
          return sendJson(req, res, 404, { error: 'Shared report not found' }, {}, allowedOrigins);
        }

        const row = database.prepare(
          'SELECT * FROM scans WHERE share_token = ? AND is_public = 1'
        ).get(shareToken);

        if (!row) {
          return sendJson(req, res, 404, { error: 'Shared report not found or has been made private.' }, {}, allowedOrigins);
        }

        return sendJson(req, res, 200, { report: formatScanRow(row, { includeUserId: false }) }, {}, allowedOrigins);
      }

      // --- BULK SCAN WITH CONCURRENCY POOL & SSE STREAMING (requireAuth) ---
      if (pathname === '/api/scan/bulk' && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);

        const body = await parseRequestBody(req);
        if (!Array.isArray(body.urls)) {
          return sendJson(req, res, 400, { error: 'Request body must include a "urls" array.' }, rateHeaders, allowedOrigins);
        }

        const dedupedUrls = Array.from(
          new Set(
            body.urls
              .filter((u) => typeof u === 'string')
              .map((u) => u.trim())
              .filter(Boolean)
          )
        );

        if (dedupedUrls.length === 0) {
          return sendJson(req, res, 400, { error: 'Provide at least one valid URL.' }, rateHeaders, allowedOrigins);
        }

        if (dedupedUrls.length > BULK_MAX_URLS) {
          return sendJson(
            req,
            res,
            400,
            { error: `Bulk scan limit exceeded. Maximum ${BULK_MAX_URLS} URLs per request.` },
            rateHeaders,
            allowedOrigins
          );
        }

        const wantsSse = (req.headers.accept || '').toLowerCase().includes('text/event-stream');
        let clientDisconnected = false;

        if (wantsSse) {
          res.on('close', () => {
            if (!res.writableEnded) {
              clientDisconnected = true;
            }
          });
          const baseHeaders = getSecurityAndCorsHeaders(req, allowedOrigins);
          res.writeHead(200, {
            ...baseHeaders,
            ...rateHeaders,
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache, no-transform',
            Connection: 'keep-alive',
          });
        }

        const writeSse = (event, payload) => {
          if (!wantsSse || clientDisconnected || res.writableEnded) return;
          res.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
        };

        const total = dedupedUrls.length;
        const results = new Array(total);
        let nextIndex = 0;
        let completed = 0;
        let succeeded = 0;
        let failed = 0;

        const worker = async () => {
          while (!clientDisconnected) {
            const idx = nextIndex++;
            if (idx >= total) break;

            const target = dedupedUrls[idx];
            writeSse('progress', { completed, total, currentUrl: target });

            let itemResult;
            try {
              const scanOutput = await scanFn(target);
              const savedScan = persistScanResult(database, scanOutput, userId);
              succeeded++;
              itemResult = { index: idx, url: target, scan: savedScan, error: null };
            } catch (err) {
              failed++;
              itemResult = { index: idx, url: target, scan: null, error: err.message || 'Scan failed' };
            }

            results[idx] = itemResult;
            completed++;
            writeSse('result', itemResult);
            writeSse('progress', { completed, total, currentUrl: target });
          }
        };

        const workerCount = Math.min(BULK_CONCURRENCY, total);
        await Promise.all(Array.from({ length: workerCount }, () => worker()));

        const summary = {
          clean: results.filter((r) => r?.scan?.riskLevel === 'CLEAN' || r?.scan?.riskLevel === 'LOW').length,
          suspicious: results.filter((r) => r?.scan?.riskLevel === 'SUSPICIOUS').length,
          highOrCritical: results.filter((r) => r?.scan?.riskLevel === 'HIGH' || r?.scan?.riskLevel === 'CRITICAL').length,
        };

        if (wantsSse) {
          writeSse('done', { total, succeeded, failed, summary });
          if (!res.writableEnded) res.end();
          return;
        }

        return sendJson(req, res, 200, { total, succeeded, failed, summary, results }, rateHeaders, allowedOrigins);
      }

      // --- SINGLE URL SCAN (optionalAuth) ---
      if (pathname === '/api/scan' && req.method === 'POST') {
        const userId = await optionalAuth(req, verifyTokenFn, database);
        const isApiKey = req.authType === 'api_key';
        const rateKey = isApiKey
          ? `apikey:${req.apiKeyId}`
          : (userId ? `user:${userId}` : `ip:${req.socket?.remoteAddress || 'unknown'}`);
        const maxReqs = isApiKey ? RATE_LIMIT_API_KEY_MAX : RATE_LIMIT_MAX_SCANS;
        const limitCheck = checkRateLimit(rateKey, maxReqs);

        if (!limitCheck.allowed) {
          return sendJson(
            req,
            res,
            429,
            { error: `Rate limit exceeded. Maximum ${maxReqs} scans per minute.`, retryAfter: limitCheck.retryAfterSeconds },
            limitCheck.headers,
            allowedOrigins
          );
        }

        const body = await parseRequestBody(req);
        const targetUrl = body.url;

        if (!targetUrl || typeof targetUrl !== 'string') {
          return sendJson(req, res, 400, { error: 'Valid URL vector is required.' }, limitCheck.headers, allowedOrigins);
        }

        const scanResult = await scanFn(targetUrl);
        const saved = persistScanResult(database, scanResult, userId || null);

        return sendJson(req, res, 200, saved, limitCheck.headers, allowedOrigins);
      }

      // --- SCANS: SHARE / UNSHARE PERMALINK (requireAuth, owner-only) ---
      if (pathname.startsWith('/api/scans/') && pathname.endsWith('/share') && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const scanId = decodeURIComponent(pathname.slice('/api/scans/'.length, -'/share'.length));

        if (!scanId || scanId.includes('/')) {
          return sendJson(req, res, 404, { error: 'Scan record not found.' }, rateHeaders, allowedOrigins);
        }

        const existing = database.prepare('SELECT id, share_token FROM scans WHERE id = ? AND user_id = ?').get(scanId, userId);
        if (!existing) {
          return sendJson(req, res, 404, { error: 'Scan record not found or access denied.' }, rateHeaders, allowedOrigins);
        }

        const body = await parseRequestBody(req);
        const makePublic = Boolean(body.isPublic);

        if (makePublic) {
          const shareToken = existing.share_token || crypto.randomBytes(16).toString('base64url');
          database.prepare('UPDATE scans SET is_public = 1, share_token = ? WHERE id = ? AND user_id = ?').run(shareToken, scanId, userId);
          return sendJson(
            req,
            res,
            200,
            { isPublic: true, shareToken, sharePath: `/report/${shareToken}` },
            rateHeaders,
            allowedOrigins
          );
        }

        database.prepare('UPDATE scans SET is_public = 0 WHERE id = ? AND user_id = ?').run(scanId, userId);
        return sendJson(
          req,
          res,
          200,
          { isPublic: false, shareToken: null, sharePath: null },
          rateHeaders,
          allowedOrigins
        );
      }

      // --- SCANS: GET AUTHENTICATED USER HISTORY (requireAuth) ---
      if (pathname === '/api/scans' && req.method === 'GET') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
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

        const rows = database.prepare(query).all(...params);
        const scans = rows.map((r) => formatScanRow(r, { includeUserId: true }));

        return sendJson(req, res, 200, { scans }, rateHeaders, allowedOrigins);
      }

      // --- SCANS: PURGE AUTHENTICATED USER HISTORY (requireAuth) ---
      if (pathname === '/api/scans/clear' && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        await parseRequestBody(req);
        database.prepare('DELETE FROM scans WHERE user_id = ?').run(userId);
        return sendJson(req, res, 200, { success: true }, rateHeaders, allowedOrigins);
      }

      // --- SCANS: DELETE INDIVIDUAL SCAN OWNED BY USER (requireAuth) ---
      if (pathname.startsWith('/api/scans/') && req.method === 'DELETE') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const scanId = decodeURIComponent(pathname.slice('/api/scans/'.length));

        if (!scanId || scanId.includes('/')) {
          return sendJson(req, res, 404, { error: 'API route not found' }, rateHeaders, allowedOrigins);
        }

        const result = database.prepare('DELETE FROM scans WHERE id = ? AND user_id = ?').run(scanId, userId);
        if (!result.changes) {
          return sendJson(req, res, 404, { error: 'Scan record not found or access denied.' }, rateHeaders, allowedOrigins);
        }

        return sendJson(req, res, 200, { success: true }, rateHeaders, allowedOrigins);
      }

      // --- DEVELOPER API KEYS (requireAuth) ---
      if (pathname === '/api/keys' && req.method === 'GET') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        return sendJson(req, res, 200, { keys: listApiKeys(database, userId) }, rateHeaders, allowedOrigins);
      }

      if (pathname === '/api/keys' && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const body = await parseRequestBody(req);
        const created = createApiKey(database, userId, body.name);
        return sendJson(req, res, 201, { apiKey: created }, rateHeaders, allowedOrigins);
      }

      if (pathname.startsWith('/api/keys/') && req.method === 'DELETE') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const keyId = decodeURIComponent(pathname.slice('/api/keys/'.length));
        if (!keyId || keyId.includes('/')) {
          return sendJson(req, res, 404, { error: 'API key not found.' }, rateHeaders, allowedOrigins);
        }

        const revoked = revokeApiKey(database, userId, keyId);
        if (!revoked) {
          return sendJson(req, res, 404, { error: 'Active API key not found or access denied.' }, rateHeaders, allowedOrigins);
        }
        return sendJson(req, res, 200, { success: true }, rateHeaders, allowedOrigins);
      }

      // --- WATCHLIST & SCHEDULED ALERTS (requireAuth) ---
      if (pathname === '/api/watchlist' && req.method === 'GET') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const rows = database.prepare('SELECT * FROM watchlist WHERE user_id = ? ORDER BY created_at DESC').all(userId);
        return sendJson(req, res, 200, { items: rows.map(formatWatchlistRow) }, rateHeaders, allowedOrigins);
      }

      if (pathname === '/api/watchlist' && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const body = await parseRequestBody(req);
        const item = await addWatchlistItem(
          database,
          userId,
          {
            url: body.url,
            label: body.label,
            intervalMinutes: body.intervalMinutes,
            webhookUrl: body.webhookUrl
          },
          lookupFn
        );
        return sendJson(req, res, 201, { item }, rateHeaders, allowedOrigins);
      }

      if (pathname.startsWith('/api/watchlist/') && pathname.endsWith('/check') && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const watchlistId = decodeURIComponent(pathname.slice('/api/watchlist/'.length, -'/check'.length));

        const item = database.prepare('SELECT * FROM watchlist WHERE id = ? AND user_id = ?').get(watchlistId, userId);
        if (!item) {
          return sendJson(req, res, 404, { error: 'Watchlist entry not found.' }, rateHeaders, allowedOrigins);
        }

        const checkOutcome = await runWatchlistCheck(database, item, { scanFn, fetchFn, lookupFn });
        return sendJson(req, res, 200, checkOutcome, rateHeaders, allowedOrigins);
      }

      if (pathname.startsWith('/api/watchlist/') && req.method === 'DELETE') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const watchlistId = decodeURIComponent(pathname.slice('/api/watchlist/'.length));

        if (!watchlistId || watchlistId.includes('/')) {
          return sendJson(req, res, 404, { error: 'Watchlist entry not found.' }, rateHeaders, allowedOrigins);
        }

        const result = database.prepare('DELETE FROM watchlist WHERE id = ? AND user_id = ?').run(watchlistId, userId);
        if (!result.changes) {
          return sendJson(req, res, 404, { error: 'Watchlist entry not found or access denied.' }, rateHeaders, allowedOrigins);
        }
        return sendJson(req, res, 200, { success: true }, rateHeaders, allowedOrigins);
      }

      // --- ALERTS FEED (requireAuth) ---
      if (pathname === '/api/alerts' && req.method === 'GET') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const rows = database.prepare(
          'SELECT * FROM alerts WHERE user_id = ? ORDER BY is_read ASC, created_at DESC LIMIT 100'
        ).all(userId);
        const unreadRow = database.prepare(
          'SELECT COUNT(*) as cnt FROM alerts WHERE user_id = ? AND is_read = 0'
        ).get(userId);

        return sendJson(
          req,
          res,
          200,
          { alerts: rows.map(formatAlertRow), unreadCount: unreadRow?.cnt || 0 },
          rateHeaders,
          allowedOrigins
        );
      }

      if (pathname === '/api/alerts/read-all' && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        await parseRequestBody(req);
        database.prepare('UPDATE alerts SET is_read = 1 WHERE user_id = ? AND is_read = 0').run(userId);
        return sendJson(req, res, 200, { success: true }, rateHeaders, allowedOrigins);
      }

      if (pathname.startsWith('/api/alerts/') && pathname.endsWith('/read') && req.method === 'POST') {
        const userId = await requireAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);
        const alertId = decodeURIComponent(pathname.slice('/api/alerts/'.length, -'/read'.length));
        await parseRequestBody(req);

        const result = database.prepare('UPDATE alerts SET is_read = 1 WHERE id = ? AND user_id = ?').run(alertId, userId);
        if (!result.changes) {
          return sendJson(req, res, 404, { error: 'Alert not found.' }, rateHeaders, allowedOrigins);
        }
        return sendJson(req, res, 200, { success: true }, rateHeaders, allowedOrigins);
      }

      // --- THREAT INTEL: PUBLIC FEED ---
      if (pathname === '/api/threats' && req.method === 'GET') {
        const rows = database.prepare('SELECT * FROM threat_intel ORDER BY reported_at DESC LIMIT 50').all();
        return sendJson(req, res, 200, { threats: rows }, {}, allowedOrigins);
      }

      // --- STATS: EXECUTIVE DASHBOARD TELEMETRY (optionalAuth) ---
      if (pathname === '/api/stats' && req.method === 'GET') {
        const userId = await optionalAuth(req, verifyTokenFn, database);
        const rateHeaders = enforceApiKeyQuota(req);

        if (userId) {
          const totalRow = database.prepare('SELECT COUNT(*) as total FROM scans WHERE user_id = ?').get(userId);
          const criticalRow = database.prepare(
            "SELECT COUNT(*) as critical FROM scans WHERE user_id = ? AND risk_level IN ('CRITICAL', 'HIGH')"
          ).get(userId);
          const cleanRow = database.prepare(
            "SELECT COUNT(*) as clean FROM scans WHERE user_id = ? AND risk_level IN ('CLEAN', 'LOW')"
          ).get(userId);
          const avgEntropyRow = database.prepare(
            'SELECT AVG(entropy) as avg_entropy FROM scans WHERE user_id = ?'
          ).get(userId);
          const distributionRows = database.prepare(
            'SELECT risk_level, COUNT(*) as count FROM scans WHERE user_id = ? GROUP BY risk_level'
          ).all(userId);
          const recentThreats = database.prepare(`
            SELECT id, url, hostname, score, risk_level, created_at
            FROM scans
            WHERE user_id = ? AND risk_level IN ('CRITICAL', 'HIGH')
            ORDER BY created_at DESC LIMIT 5
          `).all(userId);

          return sendJson(req, res, 200, {
            totalScans: totalRow?.total || 0,
            threatsBlocked: criticalRow?.critical || 0,
            cleanDomains: cleanRow?.clean || 0,
            avgEntropy: avgEntropyRow?.avg_entropy ? Number(avgEntropyRow.avg_entropy.toFixed(3)) : 0,
            distribution: distributionRows,
            recentThreats
          }, rateHeaders, allowedOrigins);
        }

        // Unauthenticated: safe aggregate statistics only (no private scan URLs)
        const totalRow = database.prepare('SELECT COUNT(*) as total FROM scans').get();
        const criticalRow = database.prepare(
          "SELECT COUNT(*) as critical FROM scans WHERE risk_level IN ('CRITICAL', 'HIGH')"
        ).get();
        const cleanRow = database.prepare(
          "SELECT COUNT(*) as clean FROM scans WHERE risk_level IN ('CLEAN', 'LOW')"
        ).get();
        const avgEntropyRow = database.prepare('SELECT AVG(entropy) as avg_entropy FROM scans').get();
        const distributionRows = database.prepare(
          'SELECT risk_level, COUNT(*) as count FROM scans GROUP BY risk_level'
        ).all();

        return sendJson(req, res, 200, {
          totalScans: totalRow?.total || 0,
          threatsBlocked: criticalRow?.critical || 0,
          cleanDomains: cleanRow?.clean || 0,
          avgEntropy: avgEntropyRow?.avg_entropy ? Number(avgEntropyRow.avg_entropy.toFixed(3)) : 0,
          distribution: distributionRows,
          recentThreats: []
        }, rateHeaders, allowedOrigins);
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
        return sendJson(req, res, err.statusCode, { error: err.message }, err.extraHeaders || {}, allowedOrigins);
      }
      if (err && typeof err.statusCode === 'number') {
        return sendJson(req, res, err.statusCode, { error: err.message }, {}, allowedOrigins);
      }
      console.error('API Error:', err);
      return sendJson(req, res, 500, { error: 'Internal Server Error' }, {}, allowedOrigins);
    }
  });
}

// Start standalone HTTP server & watchlist background scheduler when executed directly
const isDirectExecution = Boolean(
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() === fileURLToPath(import.meta.url).toLowerCase()
);

if (isDirectExecution) {
  const port = Number(process.env.PORT) || 3001;
  const server = createLinkShieldServer();
  startWatchlistScheduler(defaultDb);
  server.listen(port, () => {
    console.log(`LinkShield API Server listening on http://localhost:${port}`);
  });
}
