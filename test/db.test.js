import test from 'node:test';
import assert from 'node:assert/strict';
import { sanitizeCsvCell } from '../src/utils/csv.js';

process.env.DB_PATH = ':memory:';
const { createDatabase } = await import('../server/db.js');

test('SQLite schema initializes cleanly in memory without foreign key constraints', () => {
  const memDb = createDatabase(':memory:');

  // 1. No rigid foreign keys on scans table
  const fkList = memDb.prepare('PRAGMA foreign_key_list(scans)').all();
  assert.deepEqual(fkList, []);

  // 2. Verify composite index idx_scans_user_created exists
  const indexes = memDb.prepare("PRAGMA index_list('scans')").all();
  assert.ok(indexes.some((idx) => idx.name === 'idx_scans_user_created'));

  // 3. Clerk user_... scan insert & anonymous NULL scan insert work cleanly
  memDb.prepare(`
    INSERT INTO scans (id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip, ssl_data, dns_data, headers_data, breakdown, threat_notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    'scan-clerk-1',
    'user_2clerk_xyz_123',
    'https://github.com/',
    'github.com',
    0,
    'CLEAN',
    2.5,
    0,
    '140.82.121.4',
    '{}',
    '{}',
    '{}',
    '[]',
    '[]'
  );

  memDb.prepare(`
    INSERT INTO scans (id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip, ssl_data, dns_data, headers_data, breakdown, threat_notes)
    VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    'scan-anon-1',
    'https://cloudflare.com/',
    'cloudflare.com',
    0,
    'CLEAN',
    2.7,
    0,
    '104.16.132.229',
    '{}',
    '{}',
    '{}',
    '[]',
    '[]'
  );

  const clerkScans = memDb.prepare('SELECT id, user_id, hostname FROM scans WHERE user_id = ?').all('user_2clerk_xyz_123');
  assert.equal(clerkScans.length, 1);
  assert.equal(clerkScans[0].hostname, 'github.com');

  // 4. Threat intel seed populated without duplicates
  const threatCount = memDb.prepare('SELECT COUNT(*) as cnt FROM threat_intel').get();
  assert.ok(threatCount.cnt >= 6);

  memDb.close();
});

test('sanitizeCsvCell neutralizes CSV formula injection payloads and escapes quotes', () => {
  assert.equal(sanitizeCsvCell('=cmd|"/C calc"!A0'), '"\'=cmd|""/C calc""!A0"');
  assert.equal(sanitizeCsvCell('+SUM(A1:A2)'), '"\'+SUM(A1:A2)"');
  assert.equal(sanitizeCsvCell('-1+1'), '"\'-1+1"');
  assert.equal(sanitizeCsvCell('@SUM(1+1)*cmd'), '"\'@SUM(1+1)*cmd"');
  assert.equal(sanitizeCsvCell('\t=1+1'), '"\'\t=1+1"');
  assert.equal(sanitizeCsvCell('\r=1+1'), '"\'\r=1+1"');
  assert.equal(sanitizeCsvCell('https://github.com/org/repo'), '"https://github.com/org/repo"');
});
