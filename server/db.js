import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';

export function createDatabase(customPath) {
  const dbPath = customPath || process.env.DB_PATH || path.resolve(process.cwd(), 'linkshield.db');
  const database = new DatabaseSync(dbPath);

  // Initialize idempotent schema without rigid local users foreign key constraints
  database.exec(`
    CREATE TABLE IF NOT EXISTS scans (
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
      rdap_data TEXT,
      threat_feeds_data TEXT,
      redirect_chain TEXT,
      content_signals TEXT,
      breakdown TEXT,
      threat_notes TEXT,
      is_public INTEGER DEFAULT 0,
      share_token TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS threat_intel (
      id TEXT PRIMARY KEY,
      domain TEXT UNIQUE NOT NULL,
      threat_type TEXT NOT NULL,
      risk_level TEXT NOT NULL,
      description TEXT NOT NULL,
      reported_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      name TEXT NOT NULL,
      key_prefix TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      last_used_at DATETIME,
      revoked_at DATETIME,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS watchlist (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      url TEXT NOT NULL,
      label TEXT,
      interval_minutes INTEGER DEFAULT 1440,
      webhook_url TEXT,
      last_score INTEGER,
      last_risk_level TEXT,
      last_checked_at DATETIME,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      watchlist_id TEXT NOT NULL,
      url TEXT NOT NULL,
      previous_risk TEXT,
      new_risk TEXT NOT NULL,
      previous_score INTEGER,
      new_score INTEGER NOT NULL,
      reason TEXT NOT NULL,
      is_read INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_threat_domain ON threat_intel(domain);
    CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
    CREATE INDEX IF NOT EXISTS idx_watchlist_user ON watchlist(user_id);
    CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts(user_id, is_read, created_at DESC);
  `);

  // Idempotent migration: strip legacy FOREIGN KEY from existing scans table if present
  const fkList = database.prepare('PRAGMA foreign_key_list(scans)').all();
  if (fkList.length > 0) {
    database.exec(`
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
      INSERT INTO scans_migrated (id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip, ssl_data, dns_data, headers_data, breakdown, threat_notes, created_at)
      SELECT id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip, ssl_data, dns_data, headers_data, breakdown, threat_notes, created_at FROM scans;
      DROP TABLE scans;
      ALTER TABLE scans_migrated RENAME TO scans;
      CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
    `);
  }

  // Idempotent column migration for Phase 3 & Phase 4 scan columns
  const existingCols = new Set(
    database.prepare('PRAGMA table_info(scans)').all().map((c) => c.name)
  );
  const additionalColumns = [
    ['rdap_data', 'TEXT'],
    ['threat_feeds_data', 'TEXT'],
    ['redirect_chain', 'TEXT'],
    ['content_signals', 'TEXT'],
    ['is_public', 'INTEGER DEFAULT 0'],
    ['share_token', 'TEXT']
  ];
  for (const [col, definition] of additionalColumns) {
    if (!existingCols.has(col)) {
      database.exec(`ALTER TABLE scans ADD COLUMN ${col} ${definition};`);
    }
  }

  database.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_scans_share_token ON scans(share_token);');

  // Seed default known IOCs (Indicators of Compromise) if empty
  const countRow = database.prepare('SELECT COUNT(*) as cnt FROM threat_intel').get();
  if (countRow && countRow.cnt === 0) {
    const insertThreat = database.prepare(`
      INSERT INTO threat_intel (id, domain, threat_type, risk_level, description)
      VALUES (?, ?, ?, ?, ?)
    `);

    const initialIOCs = [
      ['ioc-1', 'signin-auth-secure-paypal.xyz', 'Credential Harvester', 'CRITICAL', 'Spoofed PayPal login with high entropy path targeting banking tokens.'],
      ['ioc-2', 'crypto-wallet-auth.top', 'Drainer / Web3 Phish', 'HIGH', 'Wallet drainer script utilizing deceptive Web3 modal popups.'],
      ['ioc-3', 'z9r2k7m4v9p1q6w8.example-relay.net', 'DGA / C2 Infrastructure', 'HIGH', 'Algorithmically generated domain acting as remote control vector.'],
      ['ioc-4', 'apple-id-verify-icloud.cc', 'Apple ID Phishing', 'CRITICAL', 'Fake two-factor authentication landing page harvesting iCloud credentials.'],
      ['ioc-5', 'netflix-billing-update.top', 'Subscription Scam', 'MEDIUM', 'Deceptive billing renewal page capturing credit card numbers.'],
      ['ioc-6', 'secure-bank-login-verify.click', 'Banking Trojan Loader', 'CRITICAL', 'Malicious payload distributor masked as online banking alert.']
    ];

    for (const item of initialIOCs) {
      insertThreat.run(...item);
    }
  }

  return database;
}

export const db = createDatabase();
