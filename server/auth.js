import { verifyToken } from '@clerk/backend';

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
 * Requires a valid Clerk JWT in Authorization: Bearer <token>.
 * Attaches req.userId = payload.sub; throws AuthError (401) otherwise.
 */
export async function requireAuth(req, verifyFn = verifyToken) {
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
    return req.userId;
  } catch (err) {
    if (err instanceof AuthError) throw err;
    throw new AuthError('Unauthorized: Token verification failed.', 401);
  }
}

/**
 * Verifies Clerk JWT if present and attaches req.userId = payload.sub.
 * Sets req.userId = null if missing or invalid (never falls back to client-supplied userId).
 */
export async function optionalAuth(req, verifyFn = verifyToken) {
  const token = extractBearerToken(req);
  if (!token) {
    req.userId = null;
    return null;
  }

  try {
    const payload = await verifyClerkToken(token, verifyFn);
    req.userId = payload ? payload.sub : null;
    return req.userId;
  } catch {
    req.userId = null;
    return null;
  }
}
