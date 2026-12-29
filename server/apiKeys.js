import crypto from 'node:crypto';

export const MAX_ACTIVE_API_KEYS = 5;

export function hashApiKey(rawKey) {
  return crypto.createHash('sha256').update(rawKey).digest('hex');
}

export function createApiKey(database, userId, name) {
  const trimmedName = typeof name === 'string' ? name.trim() : '';
  if (!trimmedName || trimmedName.length > 80) {
    const err = new Error('API key name must be between 1 and 80 characters.');
    err.statusCode = 400;
    throw err;
  }

  const activeRow = database.prepare(
    'SELECT COUNT(*) as cnt FROM api_keys WHERE user_id = ? AND revoked_at IS NULL'
  ).get(userId);

  if ((activeRow?.cnt || 0) >= MAX_ACTIVE_API_KEYS) {
    const err = new Error(`Maximum of ${MAX_ACTIVE_API_KEYS} active API keys reached. Revoke an unused key first.`);
    err.statusCode = 400;
    throw err;
  }

  const id = crypto.randomUUID();
  const plaintextKey = `ls_live_${crypto.randomBytes(24).toString('hex')}`;
  const keyPrefix = plaintextKey.slice(0, 14);
  const keyHash = hashApiKey(plaintextKey);

  database.prepare(`
    INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash)
    VALUES (?, ?, ?, ?, ?)
  `).run(id, userId, trimmedName, keyPrefix, keyHash);

  const created = database.prepare(
    'SELECT id, name, key_prefix, last_used_at, revoked_at, created_at FROM api_keys WHERE id = ?'
  ).get(id);

  return {
    id: created.id,
    name: created.name,
    keyPrefix: created.key_prefix,
    key: plaintextKey, // Returned once only
    lastUsedAt: created.last_used_at,
    revokedAt: created.revoked_at,
    createdAt: created.created_at
  };
}

export function listApiKeys(database, userId) {
  const rows = database.prepare(`
    SELECT id, name, key_prefix, last_used_at, revoked_at, created_at
    FROM api_keys
    WHERE user_id = ?
    ORDER BY created_at DESC
  `).all(userId);

  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    keyPrefix: r.key_prefix,
    lastUsedAt: r.last_used_at,
    revokedAt: r.revoked_at,
    createdAt: r.created_at
  }));
}

export function revokeApiKey(database, userId, keyId) {
  const result = database.prepare(`
    UPDATE api_keys
    SET revoked_at = CURRENT_TIMESTAMP
    WHERE id = ? AND user_id = ? AND revoked_at IS NULL
  `).run(keyId, userId);

  return result.changes > 0;
}

export function verifyApiKey(database, rawKey) {
  if (typeof rawKey !== 'string' || !rawKey.startsWith('ls_live_')) {
    return null;
  }

  const incomingHash = hashApiKey(rawKey.trim());
  const row = database.prepare(`
    SELECT id, user_id, key_hash
    FROM api_keys
    WHERE key_hash = ? AND revoked_at IS NULL
  `).get(incomingHash);

  if (!row || !row.key_hash) {
    return null;
  }

  const a = Buffer.from(incomingHash, 'hex');
  const b = Buffer.from(row.key_hash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  database.prepare(
    'UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?'
  ).run(row.id);

  return {
    id: row.id,
    userId: row.user_id
  };
}
