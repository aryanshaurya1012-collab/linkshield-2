import { verifyToken } from '@clerk/backend';
import { db as defaultDb } from './db.js';
import { verifyApiKey } from './apiKeys.js';

export class AuthError extends Error {
  constructor(message = 'Unauthorized', statusCode = 401) {
    super(message);
    this.name = 'AuthError';
    this.statusCode = statusCode;
  }
}

export function extractBearerToken(req) {
  const authHeader = req.headers?.authorization || req.headers?.Authorization;
  if (typeof authHeader !== 'string') return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

export function extractApiKey(req) {
  const headerVal = req.headers?.['x-api-key'] || req.headers?.['X-API-Key'];
  if (typeof headerVal !== 'string') return null;
  const trimmed = headerVal.trim();
  return trimmed || null;
}

async function verifyClerkToken(token, verifyFn = verifyToken) {
  const secretKey = process.env.CLERK_SECRET_KEY;
  if (!secretKey || !token) {
    return null;
  }
  const payload = await verifyFn(token, { secretKey });
  if (!payload || typeof payload.sub !== 'string' || !payload.sub) {
    return null;
  }
  return payload;
}

/**
 * Requires a valid Clerk JWT (Authorization: Bearer ...) OR an active LinkShield API Key (X-API-Key: ls_live_...).
 * Attaches req.userId and req.authType ('clerk' | 'api_key'); throws AuthError (401) otherwise.
 */
export async function requireAuth(req, verifyFn = verifyToken, database = defaultDb) {
  const rawApiKey = extractApiKey(req);
  if (rawApiKey) {
    const verified = verifyApiKey(database, rawApiKey);
    if (!verified) {
      throw new AuthError('Unauthorized: Invalid or revoked API key.', 401);
    }
    req.userId = verified.userId;
    req.authType = 'api_key';
    req.apiKeyId = verified.id;
    return req.userId;
  }

  const token = extractBearerToken(req);
  if (!token) {
    throw new AuthError('Unauthorized: Missing authentication token.', 401);
  }

  try {
    const payload = await verifyClerkToken(token, verifyFn);
    if (!payload) {
      throw new AuthError('Unauthorized: Invalid authentication token.', 401);
    }
    req.userId = payload.sub;
    req.authType = 'clerk';
    return req.userId;
  } catch (err) {
    if (err instanceof AuthError) throw err;
    throw new AuthError('Unauthorized: Token verification failed.', 401);
  }
}

/**
 * Verifies Clerk JWT or X-API-Key if present and attaches req.userId / req.authType.
 * Sets req.userId = null if missing or invalid (never falls back to client-supplied userId).
 */
export async function optionalAuth(req, verifyFn = verifyToken, database = defaultDb) {
  req.authType = null;
  req.apiKeyId = null;

  const rawApiKey = extractApiKey(req);
  if (rawApiKey) {
    const verified = verifyApiKey(database, rawApiKey);
    if (verified) {
      req.userId = verified.userId;
      req.authType = 'api_key';
      req.apiKeyId = verified.id;
      return req.userId;
    }
    req.userId = null;
    return null;
  }

  const token = extractBearerToken(req);
  if (!token) {
    req.userId = null;
    return null;
  }

  try {
    const payload = await verifyClerkToken(token, verifyFn);
    if (payload) {
      req.userId = payload.sub;
      req.authType = 'clerk';
      return req.userId;
    }
    req.userId = null;
    return null;
  } catch {
    req.userId = null;
    return null;
  }
}
