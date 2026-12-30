import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateRiskScore,
  extractHostname,
  getRootDomain,
  detectHomograph,
  detectTyposquatting,
  calculateEntropy
} from './engine.js';
import { calculateRiskScore as sharedCalculateRiskScore } from '../../shared/heuristics.js';
import { performDeepScan } from '../../server/inspector.js';

test('extractHostname parses URLs with and without protocol', () => {
  assert.equal(extractHostname('https://example.com/path'), 'example.com');
  assert.equal(extractHostname('example.com/path'), 'example.com');
  assert.equal(extractHostname('   http://sub.domain.co.uk:8080   '), 'sub.domain.co.uk');
  assert.equal(extractHostname('not a url'), null);
});

test('getRootDomain supports multipart public suffixes and IPs', () => {
  assert.equal(getRootDomain('portal.service.gov.uk'), 'service.gov.uk');
  assert.equal(getRootDomain('secure.login.example.co.uk'), 'example.co.uk');
  assert.equal(getRootDomain('api.github.com'), 'github.com');
  assert.equal(getRootDomain('portal.service.gov.au'), 'service.gov.au');
  assert.equal(getRootDomain('192.168.1.1'), '192.168.1.1');
});

test('trusted domain is bypassed safely when clean', () => {
  const result = calculateRiskScore('https://api.github.com/login');
  assert.equal(result.score, 0);
  assert.equal(result.breakdown.length, 0);
  assert.equal(result.isMalformed, false);
  assert.equal(result.isTrustedBypass, true);
  assert.equal(result.notes[0]?.factor, 'Trusted Domain');
});

test('trusted domain with @ credential spoofing is NOT bypassed', () => {
  const spoofedTarget = calculateRiskScore('https://github.com@evil-site.xyz/login');
  assert.equal(spoofedTarget.isTrustedBypass, false);
  assert.ok(spoofedTarget.breakdown.some((b) => b.factor.includes('Embedded Credentials')));
  assert.ok(spoofedTarget.score >= 75);

  const spoofedHost = calculateRiskScore('https://attacker@github.com/login');
  assert.equal(spoofedHost.isTrustedBypass, false);
  assert.ok(spoofedHost.breakdown.some((b) => b.factor.includes('Embedded Credentials')));
  assert.ok(spoofedHost.score >= 45);
});

test('trusted domain with open redirect to untrusted domain is flagged', () => {
  const result = calculateRiskScore('https://google.com/url?redirect=https://evil-login.xyz');
  assert.equal(result.isTrustedBypass, false);
  assert.ok(result.breakdown.some((b) => b.factor.includes('Suspicious Open Redirect')));
  assert.ok(result.score >= 35);
});

test('benign words like author or riverbank do not trigger keyword false positives', () => {
  const result = calculateRiskScore('https://blog.org/author/riverbank');
  assert.equal(result.score, 0);
  assert.equal(result.breakdown.length, 0);
});

test('punycode domains and Cyrillic lookalike hostnames are flagged by homograph detector', () => {
  assert.equal(detectHomograph('xn--paypa1-l2c.com'), true);
  assert.equal(detectHomograph('p\u0430ypal.com'), true); // Cyrillic 'а' mixed with Latin
  assert.equal(detectHomograph('github.com'), false);

  const result = calculateRiskScore('https://xn--paypa1-l2c.com');
  assert.equal(result.isHomograph, true);
  assert.ok(result.score > 0);
});

test('detectTyposquatting catches lookalike brand domains and skips legitimate/unrelated domains', () => {
  assert.equal(detectTyposquatting('paypa1.com')?.brand, 'paypal');
  assert.equal(detectTyposquatting('micr0soft-verify.net')?.brand, 'microsoft');
  assert.equal(detectTyposquatting('g00gle.org')?.brand, 'google');
  assert.equal(detectTyposquatting('b1nance.com')?.brand, 'binance');

  assert.equal(detectTyposquatting('github.com'), null);
  assert.equal(detectTyposquatting('binance.com'), null);
  assert.equal(detectTyposquatting('chase.com'), null);
  assert.equal(detectTyposquatting('coinbase.com'), null);
  assert.equal(detectTyposquatting('pay.com'), null);
  assert.equal(detectTyposquatting('app.io'), null);
  assert.equal(detectTyposquatting('blog.org'), null);

  assert.equal(calculateRiskScore('https://binance.com').score, 0);
  assert.equal(calculateRiskScore('https://chase.com').score, 0);

  const typoScore = calculateRiskScore('https://paypa1.com');
  assert.ok(typoScore.breakdown.some((b) => b.factor.includes('Typosquatting Impersonation')));
  assert.ok(typoScore.score >= 35);
});

test('malformed URL returns malformed marker without threat breakdown', () => {
  const result = calculateRiskScore('http://');
  assert.equal(result.isMalformed, true);
  assert.equal(result.breakdown.length, 0);
  assert.equal(result.notes[0]?.factor, 'Malformed URL');
});

test('detects raw IP address hostname as a threat indicator', () => {
  const result = calculateRiskScore('http://192.168.1.1/admin/login');
  assert.ok(result.breakdown.some((b) => b.factor === 'Raw IP Address Hostname'));
  assert.ok(result.score >= 45);
});

test('detects brand impersonation in untrusted domain subdomain', () => {
  const result = calculateRiskScore('https://paypal.verification-portal.net');
  assert.ok(result.breakdown.some((b) => b.factor.includes('Brand Spoofing Target')));
});

test('detects URL shortener services', () => {
  const result = calculateRiskScore('https://bit.ly/3xY9kL');
  assert.ok(result.breakdown.some((b) => b.factor.includes('URL Shortener')));
});

test('detects excessive hyphenation in malicious domain', () => {
  const result = calculateRiskScore('http://verify-bank-account-security-alert.org');
  assert.ok(result.breakdown.some((b) => b.factor.includes('Excessive Domain Hyphenation')));
});

test('detects high entropy and non-standard ports', () => {
  const result = calculateRiskScore('http://suspicious-dga-domain-site.com:8444/login');
  assert.ok(result.breakdown.some((b) => b.factor.includes('Non-Standard Port')));
});

test('calculateEntropy correctly computes entropy values', () => {
  assert.equal(calculateEntropy(''), 0);
  assert.equal(calculateEntropy('aaaaaa'), 0);
  const lowEntropy = calculateEntropy('google.com');
  const highEntropy = calculateEntropy('z9r2k7m4v9p1q6w8');
  assert.ok(highEntropy > lowEntropy);
});

test('shared/heuristics.js and server/inspector.js share consistent baseline heuristics', async () => {
  const target = 'https://verify-paypal-account.invalid-tld.xyz';
  const shared = sharedCalculateRiskScore(target);
  const frontend = calculateRiskScore(target);
  assert.deepEqual(frontend, shared);

  const deep = await performDeepScan(target);
  // Every canonical heuristic factor from shared engine must appear in deep scan breakdown
  for (const item of shared.breakdown) {
    assert.ok(
      deep.breakdown.some((b) => b.factor === item.factor && b.value === item.value),
      `Missing canonical factor ${item.factor} in performDeepScan`
    );
  }
  assert.ok(deep.score >= shared.score);
  assert.ok(deep.score <= 100);
});
