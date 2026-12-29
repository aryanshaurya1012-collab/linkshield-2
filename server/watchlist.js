import crypto from 'node:crypto';
import { validateTargetForSSRF, SSRFError } from './ssrfGuard.js';
import { performDeepScan } from './inspector.js';

export const ALLOWED_WATCHLIST_INTERVALS = new Set([60, 360, 1440]);
export const MAX_WATCHLIST_ITEMS_PER_USER = 25;

const RISK_RANK = {
  CLEAN: 0,
  LOW: 1,
  SUSPICIOUS: 2,
  HIGH: 3,
  CRITICAL: 4
};

/**
 * Pure escalation evaluator for unit testing & live scheduler alerts.
 * Triggers when risk level escalates, score jumps >= 20, or TLS cert expires in <= 14 days.
 */
export function evaluateWatchlistEscalation(prev, current) {
  const prevRisk = prev?.lastRiskLevel ?? prev?.last_risk_level ?? null;
  const currentRisk = current?.riskLevel || 'CLEAN';

  const rawPrevScore = prev?.lastScore ?? prev?.last_score;
  const hasPrevScore = rawPrevScore !== null && rawPrevScore !== undefined;
  const prevScore = hasPrevScore ? Number(rawPrevScore) : null;
  const currScore = Number(current?.score ?? 0);

  const reasons = [];

  if (prevRisk && (RISK_RANK[currentRisk] ?? 0) > (RISK_RANK[prevRisk] ?? 0)) {
    reasons.push(`Risk level escalated from ${prevRisk} to ${currentRisk}`);
  }

  if (prevScore !== null && currScore - prevScore >= 20) {
    reasons.push(`Threat score increased by +${currScore - prevScore} (${prevScore} -> ${currScore})`);
  }

  const daysUntilExpiry = current?.sslData?.daysUntilExpiry ?? current?.sslData?.daysRemaining;
  if (daysUntilExpiry !== null && daysUntilExpiry !== undefined && daysUntilExpiry <= 14) {
    reasons.push(
      daysUntilExpiry <= 0
        ? 'SSL/TLS certificate has expired'
        : `SSL/TLS certificate expiring in ${daysUntilExpiry} day(s)`
    );
  }

  return {
    escalated: reasons.length > 0,
    reason: reasons.length > 0 ? reasons.join('; ') : null,
    previousRisk: prevRisk,
    newRisk: currentRisk,
    previousScore: prevScore,
    newScore: currScore
  };
}

export function formatWatchlistRow(r) {
  return {
    id: r.id,
    url: r.url,
    label: r.label,
    intervalMinutes: r.interval_minutes,
    webhookUrl: r.webhook_url,
    lastScore: r.last_score,
    lastRiskLevel: r.last_risk_level,
    lastCheckedAt: r.last_checked_at,
    createdAt: r.created_at
  };
}

export function formatAlertRow(r) {
  return {
    id: r.id,
    watchlistId: r.watchlist_id,
    url: r.url,
    previousRisk: r.previous_risk,
    newRisk: r.new_risk,
    previousScore: r.previous_score,
    newScore: r.new_score,
    reason: r.reason,
    isRead: Boolean(r.is_read),
    createdAt: r.created_at
  };
}

export async function addWatchlistItem(database, userId, { url, label, intervalMinutes = 1440, webhookUrl }, lookupFn) {
  const countRow = database.prepare('SELECT COUNT(*) as cnt FROM watchlist WHERE user_id = ?').get(userId);
  if ((countRow?.cnt || 0) >= MAX_WATCHLIST_ITEMS_PER_USER) {
    const err = new Error(`Watchlist limit reached (${MAX_WATCHLIST_ITEMS_PER_USER} monitored URLs max).`);
    err.statusCode = 400;
    throw err;
  }

  const parsedInterval = Number(intervalMinutes) || 1440;
  if (!ALLOWED_WATCHLIST_INTERVALS.has(parsedInterval)) {
    const err = new Error('Interval must be 60 (hourly), 360 (6h), or 1440 (daily) minutes.');
    err.statusCode = 400;
    throw err;
  }

  const guard = await validateTargetForSSRF(url, lookupFn);

  let normalizedWebhook = null;
  if (typeof webhookUrl === 'string' && webhookUrl.trim()) {
    const webhookGuard = await validateTargetForSSRF(webhookUrl.trim(), lookupFn);
    normalizedWebhook = webhookGuard.parsed.href;
  }

  const id = crypto.randomUUID();
  const cleanLabel = typeof label === 'string' && label.trim() ? label.trim().slice(0, 80) : guard.hostname;

  database.prepare(`
    INSERT INTO watchlist (id, user_id, url, label, interval_minutes, webhook_url)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, userId, guard.parsed.href, cleanLabel, parsedInterval, normalizedWebhook);

  const inserted = database.prepare('SELECT * FROM watchlist WHERE id = ?').get(id);
  return formatWatchlistRow(inserted);
}

async function dispatchWebhookAlert(webhookUrl, alertPayload, { fetchFn = fetch, lookupFn } = {}) {
  try {
    const guard = await validateTargetForSSRF(webhookUrl, lookupFn);
    if (!guard.resolved) return false;

    const response = await fetchFn(guard.parsed.href, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'LinkShield-Watchlist-Webhook/4.0'
      },
      body: JSON.stringify(alertPayload),
      signal: AbortSignal.timeout(4000),
      redirect: 'manual'
    });
    await response.body?.cancel().catch(() => {});
    return response.ok;
  } catch (err) {
    if (err instanceof SSRFError) throw err;
    return false;
  }
}

export async function runWatchlistCheck(database, item, { scanFn = performDeepScan, fetchFn = fetch, lookupFn } = {}) {
  const scanResult = await scanFn(item.url);
  const evaluation = evaluateWatchlistEscalation(item, scanResult);

  database.prepare(`
    UPDATE watchlist
    SET last_score = ?, last_risk_level = ?, last_checked_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(scanResult.score, scanResult.riskLevel, item.id);

  let createdAlert = null;
  if (evaluation.escalated) {
    const alertId = crypto.randomUUID();
    database.prepare(`
      INSERT INTO alerts (id, user_id, watchlist_id, url, previous_risk, new_risk, previous_score, new_score, reason)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      alertId,
      item.user_id,
      item.id,
      item.url,
      evaluation.previousRisk,
      evaluation.newRisk,
      evaluation.previousScore,
      evaluation.newScore,
      evaluation.reason
    );

    createdAlert = formatAlertRow(database.prepare('SELECT * FROM alerts WHERE id = ?').get(alertId));

    if (item.webhook_url) {
      await dispatchWebhookAlert(
        item.webhook_url,
        {
          event: 'watchlist.escalation',
          alert: createdAlert,
          hostname: scanResult.hostname,
          timestamp: new Date().toISOString()
        },
        { fetchFn, lookupFn }
      ).catch(() => {});
    }
  }

  const updatedRow = database.prepare('SELECT * FROM watchlist WHERE id = ?').get(item.id);
  return {
    item: formatWatchlistRow(updatedRow),
    scan: scanResult,
    alert: createdAlert
  };
}

export async function processDueWatchlistItems(database, options = {}) {
  const dueRows = database.prepare(`
    SELECT * FROM watchlist
    WHERE last_checked_at IS NULL
       OR ((julianday('now') - julianday(last_checked_at)) * 1440.0) >= interval_minutes
    LIMIT 10
  `).all();

  for (const row of dueRows) {
    try {
      await runWatchlistCheck(database, row, options);
    } catch {
      // Update timestamp on failed probe so failing host does not spin every minute
      database.prepare('UPDATE watchlist SET last_checked_at = CURRENT_TIMESTAMP WHERE id = ?').run(row.id);
    }
  }
}

export function startWatchlistScheduler(database, options = {}) {
  if (process.env.NODE_ENV === 'test' || process.env.NODE_TEST_CONTEXT) {
    return null;
  }

  let running = false;
  const intervalId = setInterval(async () => {
    if (running) return;
    running = true;
    try {
      await processDueWatchlistItems(database, options);
    } finally {
      running = false;
    }
  }, 60 * 1000);

  if (typeof intervalId.unref === 'function') {
    intervalId.unref();
  }
  return intervalId;
}
