import test from 'node:test';
import assert from 'node:assert/strict';

process.env.DB_PATH = ':memory:';

const { createDatabase } = await import('../server/db.js');
const { createLinkShieldServer } = await import('../server/index.js');
const { evaluateWatchlistEscalation, runWatchlistCheck } = await import('../server/watchlist.js');
const { SSRFError } = await import('../server/ssrfGuard.js');

const mockVerifyToken = async (token) => {
  if (token === 'clerk_user_a') return { sub: 'user_p4_alpha' };
  if (token === 'clerk_user_b') return { sub: 'user_p4_beta' };
  throw new Error('Invalid JWT');
};

const fastStubScanFn = async (rawUrl) => {
  const normalized = rawUrl.includes('://') ? rawUrl : `http://${rawUrl}`;
  const parsed = new URL(normalized);
  const isRisky = parsed.hostname.endsWith('.xyz') || parsed.hostname.endsWith('.top');
  return {
    url: parsed.href,
    hostname: parsed.hostname.toLowerCase(),
    score: isRisky ? 80 : 0,
    riskLevel: isRisky ? 'CRITICAL' : 'CLEAN',
    entropy: 2.6,
    isHomograph: false,
    ip: '93.184.216.34',
    sslData: { hasSSL: true, valid: true, daysRemaining: 90, daysUntilExpiry: 90, issuer: 'DigiCert' },
    dnsData: { resolved: true, aRecords: ['93.184.216.34'], spf: { hasSpf: true }, dmarc: { hasDmarc: true }, caa: { hasCaa: false } },
    headersData: { online: true, statusCode: 200, securityHeaders: { hsts: true } },
    rdapData: { available: true, domainAgeDays: 1200, registrar: 'Registrar' },
    threatFeedsData: { matched: false, matches: [], feeds: {} },
    redirectChain: [{ step: 1, url: parsed.href, status: 200, hostname: parsed.hostname.toLowerCase() }],
    contentSignals: { title: 'Test Site', hasPasswordForm: false },
    breakdown: isRisky ? [{ factor: 'High-Risk TLD', value: '+80', severity: 'CRITICAL' }] : [],
    notes: []
  };
};

test('API keys: creates ls_live_ key, stores SHA-256 hash only, authenticates via X-API-Key, enforces limits & revocation', async () => {
  const memDb = createDatabase(':memory:');
  process.env.CLERK_SECRET_KEY = 'sk_test_p4';
  const server = createLinkShieldServer({
    verifyTokenFn: mockVerifyToken,
    database: memDb,
    scanFn: fastStubScanFn
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Create API key as user A
    const createRes = await fetch(`${baseUrl}/api/keys`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer clerk_user_a'
      },
      body: JSON.stringify({ name: 'CI Pipeline Key' })
    });
    assert.equal(createRes.status, 201);
    const { apiKey } = await createRes.json();
    assert.ok(apiKey.key.startsWith('ls_live_'));
    assert.equal(apiKey.keyPrefix, apiKey.key.slice(0, 14));

    // Verify DB does NOT store plaintext key and DOES store sha256 hash
    const dbRow = memDb.prepare('SELECT key_hash, key_prefix FROM api_keys WHERE id = ?').get(apiKey.id);
    assert.notEqual(dbRow.key_hash, apiKey.key);
    assert.equal(dbRow.key_hash.length, 64);

    // Listing keys must never return plaintext or key_hash
    const listRes = await fetch(`${baseUrl}/api/keys`, {
      headers: { Authorization: 'Bearer clerk_user_a' }
    });
    const listData = await listRes.json();
    assert.equal(listData.keys.length, 1);
    assert.equal(listData.keys[0].key, undefined);
    assert.equal(listData.keys[0].key_hash, undefined);

    // 2. Authenticate with X-API-Key & verify X-RateLimit-* headers
    const scansRes = await fetch(`${baseUrl}/api/scans`, {
      headers: { 'X-API-Key': apiKey.key }
    });
    assert.equal(scansRes.status, 200);
    assert.equal(scansRes.headers.get('x-ratelimit-limit'), '60');
    assert.ok(Number(scansRes.headers.get('x-ratelimit-remaining')) <= 59);

    // 3. Enforce max 5 active keys per user
    for (let i = 2; i <= 5; i++) {
      const r = await fetch(`${baseUrl}/api/keys`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
        body: JSON.stringify({ name: `Key ${i}` })
      });
      assert.equal(r.status, 201);
    }
    const sixthRes = await fetch(`${baseUrl}/api/keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({ name: 'Key 6 Should Fail' })
    });
    assert.equal(sixthRes.status, 400);

    // 4. Revoke key 1 -> subsequent X-API-Key returns 401
    const revokeRes = await fetch(`${baseUrl}/api/keys/${apiKey.id}`, {
      method: 'DELETE',
      headers: { Authorization: 'Bearer clerk_user_a' }
    });
    assert.equal(revokeRes.status, 200);

    const revokedUseRes = await fetch(`${baseUrl}/api/scans`, {
      headers: { 'X-API-Key': apiKey.key }
    });
    assert.equal(revokedUseRes.status, 401);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    memDb.close();
  }
});

test('Shareable permalinks: enforces owner access, strips userId publicly, and toggles visibility', async () => {
  const memDb = createDatabase(':memory:');
  process.env.CLERK_SECRET_KEY = 'sk_test_p4';
  const server = createLinkShieldServer({
    verifyTokenFn: mockVerifyToken,
    database: memDb,
    scanFn: fastStubScanFn
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // User A performs a scan
    const scanRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({ url: 'https://github.com' })
    });
    const scan = await scanRes.json();

    // Another user cannot share User A's scan
    const unauthorizedShare = await fetch(`${baseUrl}/api/scans/${scan.id}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_b' },
      body: JSON.stringify({ isPublic: true })
    });
    assert.equal(unauthorizedShare.status, 404);

    // Owner enables sharing
    const shareOn = await fetch(`${baseUrl}/api/scans/${scan.id}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({ isPublic: true })
    });
    assert.equal(shareOn.status, 200);
    const shareData = await shareOn.json();
    assert.equal(shareData.isPublic, true);
    assert.ok(shareData.shareToken);

    // Anonymous fetch on /api/reports/:shareToken returns 200 and omits userId
    const publicRes = await fetch(`${baseUrl}/api/reports/${shareData.shareToken}`);
    assert.equal(publicRes.status, 200);
    const { report } = await publicRes.json();
    assert.equal(report.url, scan.url);
    assert.equal(report.userId, undefined);
    assert.equal('userId' in report, false);

    // Owner disables sharing -> /api/reports/:shareToken returns 404
    const shareOff = await fetch(`${baseUrl}/api/scans/${scan.id}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({ isPublic: false })
    });
    assert.equal(shareOff.status, 200);
    assert.equal((await fetch(`${baseUrl}/api/reports/${shareData.shareToken}`)).status, 404);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    memDb.close();
  }
});

test('Watchlist: evaluateWatchlistEscalation logic & SSRF blocking on private webhook_url', async () => {
  // 1. Pure escalation checks
  assert.equal(
    evaluateWatchlistEscalation(
      { last_risk_level: 'CLEAN', last_score: 0 },
      { riskLevel: 'CLEAN', score: 5, sslData: { daysUntilExpiry: 90 } }
    ).escalated,
    false
  );

  // Risk escalation
  const esc = evaluateWatchlistEscalation(
    { last_risk_level: 'CLEAN', last_score: 0 },
    { riskLevel: 'HIGH', score: 55, sslData: { daysUntilExpiry: 90 } }
  );
  assert.equal(esc.escalated, true);
  assert.ok(esc.reason.includes('escalated from CLEAN to HIGH'));

  // Score jump >= 20 within same tier
  const jump = evaluateWatchlistEscalation(
    { last_risk_level: 'SUSPICIOUS', last_score: 25 },
    { riskLevel: 'SUSPICIOUS', score: 45, sslData: { daysUntilExpiry: 90 } }
  );
  assert.equal(jump.escalated, true);
  assert.ok(jump.reason.includes('+20'));

  // TLS expiry <= 14 days
  const tlsExp = evaluateWatchlistEscalation(
    { last_risk_level: 'CLEAN', last_score: 0 },
    { riskLevel: 'CLEAN', score: 0, sslData: { daysUntilExpiry: 10 } }
  );
  assert.equal(tlsExp.escalated, true);
  assert.ok(tlsExp.reason.includes('expiring in 10 day(s)'));

  // 2. HTTP route rejects localhost / private webhook_url with SSRF_BLOCKED
  const memDb = createDatabase(':memory:');
  process.env.CLERK_SECRET_KEY = 'sk_test_p4';
  const server = createLinkShieldServer({
    verifyTokenFn: mockVerifyToken,
    database: memDb,
    scanFn: fastStubScanFn,
    lookupFn: async (host) => {
      if (host === 'example.com') return [{ address: '93.184.216.34', family: 4 }];
      throw new SSRFError('blocked');
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const privateWebhookRes = await fetch(`${baseUrl}/api/watchlist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({
        url: 'https://example.com',
        intervalMinutes: 1440,
        webhookUrl: 'http://127.0.0.1:8080/hook'
      })
    });
    assert.equal(privateWebhookRes.status, 400);
    const errPayload = await privateWebhookRes.json();
    assert.equal(errPayload.code, 'SSRF_BLOCKED');

    // Valid target + manual escalation run creates alert
    const validRes = await fetch(`${baseUrl}/api/watchlist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({ url: 'https://example.com', label: 'Corp', intervalMinutes: 1440 })
    });
    assert.equal(validRes.status, 201);
    const { item } = await validRes.json();

    // Seed previous CLEAN state in DB then simulate escalated scan directly
    memDb.prepare("UPDATE watchlist SET last_score = 0, last_risk_level = 'CLEAN', last_checked_at = CURRENT_TIMESTAMP WHERE id = ?").run(item.id);
    const row = memDb.prepare('SELECT * FROM watchlist WHERE id = ?').get(item.id);
    const outcome = await runWatchlistCheck(memDb, row, {
      scanFn: async () => fastStubScanFn('https://example.xyz')
    });
    assert.ok(outcome.alert);
    assert.equal(outcome.alert.newRisk, 'CRITICAL');

    const alertsRes = await fetch(`${baseUrl}/api/alerts`, {
      headers: { Authorization: 'Bearer clerk_user_a' }
    });
    const alertsJson = await alertsRes.json();
    assert.equal(alertsJson.unreadCount, 1);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    memDb.close();
  }
});

test('Bulk scanner: rejects batches > 50 URLs, runs JSON batch, and streams SSE events', async () => {
  const memDb = createDatabase(':memory:');
  process.env.CLERK_SECRET_KEY = 'sk_test_p4';
  const server = createLinkShieldServer({
    verifyTokenFn: mockVerifyToken,
    database: memDb,
    scanFn: fastStubScanFn
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Over-limit batch > 50 rejected with 400
    const tooMany = Array.from({ length: 51 }, (_, i) => `https://site-${i}.example.com`);
    const overRes = await fetch(`${baseUrl}/api/scan/bulk`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({ urls: tooMany })
    });
    assert.equal(overRes.status, 400);

    // 2. Standard JSON batch mode (deduplicates & drops blanks)
    const jsonRes = await fetch(`${baseUrl}/api/scan/bulk`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer clerk_user_a' },
      body: JSON.stringify({
        urls: ['  https://github.com  ', '', 'https://github.com', 'https://evil-test.xyz']
      })
    });
    assert.equal(jsonRes.status, 200);
    const jsonData = await jsonRes.json();
    assert.equal(jsonData.total, 2);
    assert.equal(jsonData.succeeded, 2);
    assert.equal(jsonData.results.length, 2);

    // 3. SSE streaming mode emits progress, result, and done events
    const sseRes = await fetch(`${baseUrl}/api/scan/bulk`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
        Authorization: 'Bearer clerk_user_a'
      },
      body: JSON.stringify({ urls: ['https://github.com', 'https://cloudflare.com'] })
    });
    assert.equal(sseRes.status, 200);
    assert.ok(sseRes.headers.get('content-type').includes('text/event-stream'));
    const sseBody = await sseRes.text();
    assert.ok(sseBody.includes('event: progress'));
    assert.ok(sseBody.includes('event: result'));
    assert.ok(sseBody.includes('event: done'));

    // 4. Public OpenAPI 3.0.3 spec check
    const openApiRes = await fetch(`${baseUrl}/api/openapi.json`);
    assert.equal(openApiRes.status, 200);
    const spec = await openApiRes.json();
    assert.equal(spec.openapi, '3.0.3');
    assert.ok(spec.paths['/api/scan/bulk']);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    memDb.close();
  }
});
