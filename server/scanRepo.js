import crypto from 'node:crypto';

function safeJsonParse(raw, fallback) {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

export function formatScanRow(row, { includeUserId = true } = {}) {
  const formatted = {
    id: row.id,
    url: row.url,
    hostname: row.hostname,
    score: row.score,
    riskLevel: row.risk_level,
    entropy: row.entropy,
    isHomograph: Boolean(row.is_homograph),
    ip: row.ip,
    sslData: safeJsonParse(row.ssl_data, {}),
    dnsData: safeJsonParse(row.dns_data, {}),
    headersData: safeJsonParse(row.headers_data, {}),
    rdapData: safeJsonParse(row.rdap_data, null),
    threatFeedsData: safeJsonParse(row.threat_feeds_data, null),
    redirectChain: safeJsonParse(row.redirect_chain, []),
    contentSignals: safeJsonParse(row.content_signals, null),
    breakdown: safeJsonParse(row.breakdown, []),
    notes: safeJsonParse(row.threat_notes, []),
    isPublic: Boolean(row.is_public),
    shareToken: row.share_token || null,
    timestamp: row.created_at
  };

  if (includeUserId) {
    formatted.userId = row.user_id;
  }

  return formatted;
}

export function persistScanResult(database, scanResult, userId = null) {
  const scanId = crypto.randomUUID();

  database.prepare(`
    INSERT INTO scans (
      id, user_id, url, hostname, score, risk_level, entropy, is_homograph, ip,
      ssl_data, dns_data, headers_data, rdap_data, threat_feeds_data, redirect_chain, content_signals,
      breakdown, threat_notes
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    scanId,
    userId || null,
    scanResult.url,
    scanResult.hostname,
    scanResult.score,
    scanResult.riskLevel,
    scanResult.entropy,
    scanResult.isHomograph ? 1 : 0,
    scanResult.ip,
    JSON.stringify(scanResult.sslData),
    JSON.stringify(scanResult.dnsData),
    JSON.stringify(scanResult.headersData),
    JSON.stringify(scanResult.rdapData || null),
    JSON.stringify(scanResult.threatFeedsData || null),
    JSON.stringify(scanResult.redirectChain || []),
    JSON.stringify(scanResult.contentSignals || null),
    JSON.stringify(scanResult.breakdown),
    JSON.stringify(scanResult.notes)
  );

  // Index critical detections into public threat intelligence catalog
  if (scanResult.score >= 75) {
    const exists = database.prepare('SELECT id FROM threat_intel WHERE domain = ?').get(scanResult.hostname);
    if (!exists) {
      database.prepare(`
        INSERT INTO threat_intel (id, domain, threat_type, risk_level, description)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        crypto.randomUUID(),
        scanResult.hostname,
        scanResult.breakdown[0]?.factor || 'High-Risk Malicious Phishing Vector',
        scanResult.riskLevel,
        `Live detection: ${scanResult.breakdown.map((b) => b.factor).join(', ')}`
      );
    }
  }

  return {
    id: scanId,
    ...scanResult,
    isPublic: false,
    shareToken: null,
    timestamp: new Date().toISOString()
  };
}
