import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { sanitizeCsvCell } from '../src/utils/csv.js';

process.env.DB_PATH = ':memory:';
const { createDatabase } = await import('../server/db.js');

test('SQLite schema initializes cleanly in memory without foreign key constraints', () => {
  const memDb = createDatabase(':memory:');

  // 1. No rigid foreign keys on scans table
  const fkList = memDb.prepare('PRAGMA foreign_key_list(scans)').all();
  assert.deepEqual(fkList, []);

  // 2. Verify composite index idx_scans_user_created & Phase 3 columns exist
  const indexes = memDb.prepare("PRAGMA index_list('scans')").all();
  assert.ok(indexes.some((idx) => idx.name === 'idx_scans_user_created'));

  const cols = new Set(memDb.prepare('PRAGMA table_info(scans)').all().map((c) => c.name));
  for (const col of ['rdap_data', 'threat_feeds_data', 'redirect_chain', 'content_signals']) {
    assert.ok(cols.has(col), `Expected column ${col} to exist`);
  }

  // 3. Clerk user_... scan insert & anonymous NULL scan insert work cleanly
  memDb.prepare(`
    INSERT INTO scans (id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip, ssl_data, dns_data, headers_data, rdap_data, threat_feeds_data, redirect_chain, content_signals, breakdown, threat_notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
    '{"domainAgeDays":7000}',
    '{"matched":false}',
    '[]',
    '{"title":"GitHub"}',
    '[]',
    '[]'
  );

  const clerkScans = memDb.prepare('SELECT id, user_id, hostname, rdap_data FROM scans WHERE user_id = ?').all('user_2clerk_xyz_123');
  assert.equal(clerkScans.length, 1);
  assert.equal(clerkScans[0].hostname, 'github.com');
  assert.equal(JSON.parse(clerkScans[0].rdap_data).domainAgeDays, 7000);

  // 4. Threat intel seed populated without duplicates
  const threatCount = memDb.prepare('SELECT COUNT(*) as cnt FROM threat_intel').get();
  assert.ok(threatCount.cnt >= 6);

  memDb.close();
});

test('Idempotent DB migration adds Phase 3 columns to existing pre-Phase-3 schema without data loss', () => {
  // Replicate exact pre-Phase-3 legacy schema creation + existing row in memory, then run migration statements
  const legacyDb = new DatabaseSync(':memory:');
  legacyDb.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL);
    CREATE TABLE scans (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      url TEXT NOT NULL,
      hostname TEXT NOT NULL,
      score INTEGER NOT NULL,
      risk_level TEXT NOT NULL,
      entropy REAL NOT NULL,
      is_homograph INTEGER NOT NULL DEFAULT 0,
      ip TEXT,
      ssl_data TEXT,
      dns_data TEXT,
      headers_data TEXT,
      breakdown TEXT,
      threat_notes TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    INSERT INTO users (id, email, name) VALUES ('u1', 'a@b.com', 'User 1');
    INSERT INTO scans (id, user_id, url, hostname, score, risk_level, entropy) VALUES ('legacy-scan-1', 'u1', 'https://example.org', 'example.org', 10, 'LOW', 2.4);
  `);

  // Apply same migration logic used in server/db.js
  const fkList = legacyDb.prepare('PRAGMA foreign_key_list(scans)').all();
  assert.equal(fkList.length, 1);

  legacyDb.exec(`
    CREATE TABLE scans_migrated (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      url TEXT NOT NULL,
      hostname TEXT NOT NULL,
      score INTEGER NOT NULL,
      risk_level TEXT NOT NULL,
      entropy REAL NOT NULL,
      is_homograph INTEGER NOT NULL DEFAULT 0,
      ip TEXT,
      ssl_data TEXT,
      dns_data TEXT,
      headers_data TEXT,
      breakdown TEXT,
      threat_notes TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    INSERT INTO scans_migrated SELECT id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip, ssl_data, dns_data, headers_data, breakdown, threat_notes, created_at FROM scans;
    DROP TABLE scans;
    ALTER TABLE scans_migrated RENAME TO scans;
  `);

  const existingCols = new Set(legacyDb.prepare('PRAGMA table_info(scans)').all().map((c) => c.name));
  for (const col of ['rdap_data', 'threat_feeds_data', 'redirect_chain', 'content_signals']) {
    if (!existingCols.has(col)) {
      legacyDb.exec(`ALTER TABLE scans ADD COLUMN ${col} TEXT;`);
    }
  }

  const migratedCols = new Set(legacyDb.prepare('PRAGMA table_info(scans)').all().map((c) => c.name));
  assert.ok(migratedCols.has('rdap_data'));
  assert.ok(migratedCols.has('threat_feeds_data'));
  assert.ok(migratedCols.has('redirect_chain'));
  assert.ok(migratedCols.has('content_signals'));
  assert.deepEqual(legacyDb.prepare('PRAGMA foreign_key_list(scans)').all(), []);

  const preservedRow = legacyDb.prepare('SELECT id, user_id, hostname, score FROM scans WHERE id = ?').get('legacy-scan-1');
  assert.equal(preservedRow.hostname, 'example.org');
  assert.equal(preservedRow.score, 10);

  legacyDb.close();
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
