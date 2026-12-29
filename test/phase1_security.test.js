import test from 'node:test';
import assert from 'node:assert/strict';
import { isBlockedIP, validateTargetForSSRF, SSRFError } from '../server/ssrfGuard.js';
import { inspectHTTP } from '../server/inspector.js';

// Force in-memory SQLite so running tests never creates or modifies linkshield.db
process.env.DB_PATH = ':memory:';
const { createLinkShieldServer } = await import('../server/index.js');
const { db } = await import('../server/db.js');

// Test Clerk token verifier stub mapping bearer tokens to verified Clerk subjects
const mockVerifyToken = async (token) => {
  if (token === 'valid_user_a_token') return { sub: 'user_phase1_test_a' };
  if (token === 'valid_user_b_token') return { sub: 'user_phase1_test_b' };
  throw new Error('Invalid JWT');
};

test('SSRF Guard blocks dangerous protocols, hostnames, and all non-public IPv4/IPv6 ranges', async () => {
  const blockedIps = [
    '0.0.0.1',
    '10.20.30.40',
    '100.64.0.5',
    '127.0.0.1',
    '127.0.1.1',
    '169.254.169.254',
    '172.16.0.1',
    '172.31.255.254',
    '192.0.0.5',
    '192.168.1.10',
    '198.18.0.1',
    '224.0.0.1',
    '240.0.0.1',
    '::1',
    '::',
    'fc00::1',
    'fd12:3456:789a::1',
    'fe80::1',
    'fe80::1%eth0',
    'ff02::1',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:169.254.169.254',
    '::ffff:10.0.0.1',
  ];

  for (const ip of blockedIps) {
    assert.equal(isBlockedIP(ip), true, `Expected IP ${ip} to be blocked`);
  }

  const publicIps = ['8.8.8.8', '1.1.1.1', '172.32.0.1', '192.169.0.1', '100.128.0.1', '2606:4700:4700::1111', '::ffff:8.8.8.8'];
  for (const ip of publicIps) {
    assert.equal(isBlockedIP(ip), false, `Expected public IP ${ip} to be allowed`);
  }

  const blockedUrls = [
    'file:///etc/passwd',
    'ftp://example.com/file',
    'data:text/html,<script>alert(1)</script>',
    'javascript:alert(1)',
    'gopher://127.0.0.1:6379/_INFO',
    'http://localhost:3001/api/stats',
    'http://sub.localhost/test',
    'http://printer.local',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:127.0.0.1]/',
  ];

  for (const badUrl of blockedUrls) {
    await assert.rejects(
      () => validateTargetForSSRF(badUrl),
      (err) => err instanceof SSRFError && err.statusCode === 400
    );
  }

  // DNS rebinding / private A-record pre-resolution test
  await assert.rejects(
    () => validateTargetForSSRF('https://rebind-test.example', async () => [{ address: '127.0.0.1', family: 4 }]),
    (err) => err instanceof SSRFError && err.code === 'SSRF_BLOCKED'
  );

  // Public DNS resolution succeeds
  const ok = await validateTargetForSSRF('https://public-test.example', async () => [{ address: '93.184.216.34', family: 4 }]);
  assert.equal(ok.resolved, true);
  assert.deepEqual(ok.ips, ['93.184.216.34']);

  // Non-existent domain returns resolved=false safely for heuristic-only scanning
  const nx = await validateTargetForSSRF('https://nonexistent.invalid-tld.xyz', async () => {
    const e = new Error('not found');
    e.code = 'ENOTFOUND';
    throw e;
  });
  assert.equal(nx.resolved, false);
  assert.deepEqual(nx.ips, []);
});

test('inspectHTTP validates redirect hops through SSRF guard before following', async () => {
  const fetchedUrls = [];
  const mockLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const mockFetch = async (url) => {
    fetchedUrls.push(url);
    return new Response(null, {
      status: 302,
      headers: { Location: 'http://169.254.169.254/latest/meta-data/' }
    });
  };

  await assert.rejects(
    () => inspectHTTP('https://redirector.example/start', { lookupFn: mockLookup, fetchFn: mockFetch }),
    (err) => err instanceof SSRFError && err.code === 'SSRF_BLOCKED'
  );
  assert.deepEqual(fetchedUrls, ['https://redirector.example/start']);
});

test('Standalone API server enforces Clerk JWT auth, ownership, SSRF, CORS, body limits, rate limiting, and security headers', async () => {
  process.env.CLERK_SECRET_KEY = 'sk_test_mock_key_for_unit_tests';
  process.env.ALLOWED_ORIGINS = 'http://localhost:5173,http://localhost:4173';

  const server = createLinkShieldServer({ verifyTokenFn: mockVerifyToken });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Unknown /api route returns JSON 404 + security headers (never HTML)
    const notFoundRes = await fetch(`${baseUrl}/api/nonexistent`, {
      headers: { Origin: 'http://localhost:5173' }
    });
    assert.equal(notFoundRes.status, 404);
    assert.equal(notFoundRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(notFoundRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(notFoundRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.equal(notFoundRes.headers.get('access-control-allow-origin'), 'http://localhost:5173');
    const notFoundBody = await notFoundRes.json();
    assert.equal(notFoundBody.error, 'API route not found');

    // 2. Disallowed CORS origin does not receive Access-Control-Allow-Origin
    const evilCorsRes = await fetch(`${baseUrl}/api/threats`, {
      headers: { Origin: 'https://evil-attacker.example' }
    });
    assert.equal(evilCorsRes.headers.get('access-control-allow-origin'), null);

    // 3. Legacy auth routes are completely removed (404)
    const legacyLogin = await fetch(`${baseUrl}/api/auth/login`, { method: 'POST' });
    assert.equal(legacyLogin.status, 404);

    // 4. Protected routes return 401 without valid Clerk JWT
    assert.equal((await fetch(`${baseUrl}/api/scans`)).status, 401);
    assert.equal((await fetch(`${baseUrl}/api/scans`, { headers: { Authorization: 'Bearer bad_token' } })).status, 401);
    assert.equal((await fetch(`${baseUrl}/api/scans/clear`, { method: 'POST', body: '{}' })).status, 401);
    assert.equal((await fetch(`${baseUrl}/api/scans/some-id`, { method: 'DELETE' })).status, 401);

    // 5. SSRF protection on POST /api/scan
    const ssrfRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' })
    });
    assert.equal(ssrfRes.status, 400);
    const ssrfData = await ssrfRes.json();
    assert.equal(ssrfData.code, 'SSRF_BLOCKED');

    // 6. Body size > 64KB returns 413 Payload Too Large
    const oversizedPayload = JSON.stringify({ url: 'https://example.com/' + 'a'.repeat(70 * 1024) });
    const tooLargeRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: oversizedPayload
    });
    assert.equal(tooLargeRes.status, 413);

    // 7. Authenticated isolation between user_A and user_B
    // Scan an instant-NXDOMAIN phishing vector for user A & user B so test doesn't wait on network
    const scanA = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer valid_user_a_token'
      },
      body: JSON.stringify({
        url: 'https://signin-auth-test-a.invalid-tld.xyz',
        userId: 'user_spoofed_target' // Must be ignored!
      })
    });
    assert.equal(scanA.status, 200);
    const scanAData = await scanA.json();

    const scanB = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer valid_user_b_token'
      },
      body: JSON.stringify({ url: 'https://signin-auth-test-b.invalid-tld.xyz' })
    });
    assert.equal(scanB.status, 200);
    const scanBData = await scanB.json();

    // User A fetches history (even with ?userId=user_phase1_test_b query param!) -> only sees User A's scan
    const histARes = await fetch(`${baseUrl}/api/scans?userId=user_phase1_test_b`, {
      headers: { Authorization: 'Bearer valid_user_a_token' }
    });
    assert.equal(histARes.status, 200);
    const histA = await histARes.json();
    assert.ok(histA.scans.some((s) => s.id === scanAData.id));
    assert.ok(!histA.scans.some((s) => s.id === scanBData.id));
    assert.ok(histA.scans.every((s) => s.userId === 'user_phase1_test_a'));

    // User A cannot delete User B's scan -> returns 404
    const delBAsA = await fetch(`${baseUrl}/api/scans/${scanBData.id}`, {
      method: 'DELETE',
      headers: { Authorization: 'Bearer valid_user_a_token' }
    });
    assert.equal(delBAsA.status, 404);

    // User A clearing history does NOT delete User B's scan
    const clearARes = await fetch(`${baseUrl}/api/scans/clear`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer valid_user_a_token'
      },
      body: JSON.stringify({})
    });
    assert.equal(clearARes.status, 200);

    const histBRes = await fetch(`${baseUrl}/api/scans`, {
      headers: { Authorization: 'Bearer valid_user_b_token' }
    });
    const histB = await histBRes.json();
    assert.ok(histB.scans.some((s) => s.id === scanBData.id));

    // Clean up User B's test scan & test users
    await fetch(`${baseUrl}/api/scans/${scanBData.id}`, {
      method: 'DELETE',
      headers: { Authorization: 'Bearer valid_user_b_token' }
    });

    // 8. Anonymous stats do not leak recentThreats
    const anonStats = await (await fetch(`${baseUrl}/api/stats`)).json();
    assert.deepEqual(anonStats.recentThreats, []);

    // 9. Rate limiter triggers 429 with Retry-After after 20 scans/minute for same user
    let got429 = false;
    for (let i = 0; i < 22; i++) {
      const r = await fetch(`${baseUrl}/api/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer valid_user_a_token'
        },
        body: JSON.stringify({ url: 'https://rate-limit-test.invalid-tld.xyz' })
      });
      if (r.status === 429) {
        got429 = true;
        assert.ok(Number(r.headers.get('retry-after')) >= 1);
        break;
      }
    }
    assert.equal(got429, true, 'Expected rate limiter to return HTTP 429 after exceeding 20 scans/min');
  } finally {
    // Clean up test rows inserted during run
    db.prepare('DELETE FROM scans WHERE user_id IN (?, ?)').run('user_phase1_test_a', 'user_phase1_test_b');
    db.prepare("DELETE FROM threat_intel WHERE domain LIKE '%.invalid-tld.xyz'").run();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
