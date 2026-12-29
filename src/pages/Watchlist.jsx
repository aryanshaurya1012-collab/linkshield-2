import React, { useEffect, useState, useCallback } from 'react';
import {
  Bell, Plus, Trash2, RefreshCw, ShieldAlert, CheckCheck,
  CheckCircle2, Loader2, Globe, Webhook
} from 'lucide-react';
import { api } from '../utils/api';

const INTERVAL_OPTIONS = [
  { value: 60, label: 'Hourly (60m)' },
  { value: 360, label: 'Every 6 Hours (360m)' },
  { value: 1440, label: 'Daily (24h)' }
];

export default function Watchlist({ onUnreadChange }) {
  const [items, setItems] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [checkingId, setCheckingId] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  // Add target form
  const [url, setUrl] = useState('');
  const [label, setLabel] = useState('');
  const [intervalMinutes, setIntervalMinutes] = useState(1440);
  const [webhookUrl, setWebhookUrl] = useState('');

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [watchlistItems, alertsData] = await Promise.all([
        api.getWatchlist(),
        api.getAlerts()
      ]);
      setItems(watchlistItems);
      setAlerts(alertsData.alerts || []);
      onUnreadChange?.(alertsData.unreadCount || 0);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [onUnreadChange]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleAdd = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;
    setError(null);
    setSubmitting(true);

    try {
      await api.addWatchlistItem({
        url: url.trim(),
        label: label.trim() || undefined,
        intervalMinutes: Number(intervalMinutes),
        webhookUrl: webhookUrl.trim() || undefined
      });
      setUrl('');
      setLabel('');
      setWebhookUrl('');
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to add monitored URL.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCheckNow = async (id) => {
    setError(null);
    setCheckingId(id);
    try {
      await api.checkWatchlistItem(id);
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setCheckingId(null);
    }
  };

  const handleDelete = async (id) => {
    setError(null);
    try {
      await api.deleteWatchlistItem(id);
      setItems((prev) => prev.filter((item) => item.id !== id));
    } catch (err) {
      setError(err.message);
    }
  };

  const handleMarkRead = async (id) => {
    try {
      await api.markAlertRead(id);
      await loadData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleMarkAllRead = async () => {
    try {
      await api.markAllAlertsRead();
      await loadData();
    } catch (err) {
      setError(err.message);
    }
  };

  const getRiskPill = (level) => {
    if (!level) return 'badge-neutral';
    if (level === 'CRITICAL' || level === 'HIGH') return 'badge-critical';
    if (level === 'SUSPICIOUS') return 'badge-suspicious';
    return 'badge-clean';
  };

  const unreadCount = alerts.filter((a) => !a.isRead).length;

  return (
    <div className="space-y-6">
      {/* Add Target Panel */}
      <div className="panel p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              <Bell className="w-5 h-5 text-emerald-400" />
              Domain Watchlist &amp; Scheduled Re-Scan Alerts
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Continuously monitor up to 25 critical domains for risk escalation, score jumps (&ge; 20), or TLS expiration (&le; 14 days).
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400">{items.length} / 25 monitored</span>
        </div>

        <form onSubmit={handleAdd} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="relative">
            <Globe className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              required
              placeholder="Target URL (https://example.com)"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="w-full bg-slate-950/90 border border-slate-800 rounded-xl py-2.5 pl-9 pr-3 text-xs text-white placeholder:text-slate-500 font-mono focus:outline-none focus:border-emerald-500/60"
            />
          </div>

          <input
            type="text"
            placeholder="Label (optional)"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            className="w-full bg-slate-950/90 border border-slate-800 rounded-xl py-2.5 px-3 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-emerald-500/60"
          />

          <select
            value={intervalMinutes}
            onChange={(e) => setIntervalMinutes(Number(e.target.value))}
            className="w-full bg-slate-950/90 border border-slate-800 rounded-xl py-2.5 px-3 text-xs text-white font-mono focus:outline-none focus:border-emerald-500/60"
          >
            {INTERVAL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>

          <div className="flex gap-2">
            <div className="relative flex-1">
              <Webhook className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Webhook URL (optional)"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                className="w-full bg-slate-950/90 border border-slate-800 rounded-xl py-2.5 pl-9 pr-3 text-xs text-white placeholder:text-slate-500 font-mono focus:outline-none focus:border-emerald-500/60"
              />
            </div>

            <button
              type="submit"
              disabled={submitting || !url.trim() || items.length >= 25}
              className="px-4 py-2.5 bg-emerald-500 hover:bg-emerald-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 font-bold text-xs rounded-xl flex items-center gap-1.5 shrink-0"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
              Monitor
            </button>
          </div>
        </form>

        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono">
            {error}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Monitored Targets List */}
        <div className="lg:col-span-2 panel overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-bold text-white">Monitored Targets</h2>
            <button onClick={loadData} className="p-1.5 text-slate-400 hover:text-white rounded-lg bg-slate-800/80">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          {loading ? (
            <div className="py-14 flex justify-center">
              <Loader2 className="w-5 h-5 animate-spin text-emerald-400" />
            </div>
          ) : items.length === 0 ? (
            <div className="py-14 text-center text-xs text-slate-500 font-mono">
              No monitored domains yet. Add a URL above to begin scheduled scanning.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {items.map((item) => (
                <div key={item.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-bold text-white">{item.label || item.url}</span>
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded border font-bold ${getRiskPill(item.lastRiskLevel)}`}>
                        {item.lastRiskLevel ? `${item.lastRiskLevel} (${item.lastScore}/100)` : 'PENDING'}
                      </span>
                      <span className="text-[10px] font-mono text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                        Every {item.intervalMinutes}m
                      </span>
                    </div>
                    <div className="text-xs font-mono text-slate-400 truncate max-w-xl">{item.url}</div>
                    <div className="text-[11px] font-mono text-slate-500">
                      Last Checked: {item.lastCheckedAt ? new Date(item.lastCheckedAt).toLocaleString() : 'Never checked'}
                      {item.webhookUrl && ' • Webhook configured'}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => handleCheckNow(item.id)}
                      disabled={checkingId === item.id}
                      className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg border border-slate-700"
                    >
                      {checkingId === item.id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-400" />
                      ) : (
                        <RefreshCw className="w-3.5 h-3.5 text-emerald-400" />
                      )}
                      Check Now
                    </button>
                    <button
                      onClick={() => handleDelete(item.id)}
                      className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 rounded-lg"
                      title="Remove target"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Escalation Alerts Panel */}
        <div className="panel overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              Escalation Alerts ({unreadCount})
            </h2>
            {unreadCount > 0 && (
              <button
                onClick={handleMarkAllRead}
                className="text-[11px] font-mono text-emerald-400 hover:text-emerald-300 flex items-center gap-1"
              >
                <CheckCheck className="w-3.5 h-3.5" />
                Mark All Read
              </button>
            )}
          </div>

          <div className="divide-y divide-slate-800/80 max-h-[520px] overflow-y-auto">
            {alerts.length === 0 ? (
              <div className="py-12 px-4 text-center space-y-1.5">
                <CheckCircle2 className="w-6 h-6 text-emerald-400 mx-auto opacity-80" />
                <p className="text-xs text-slate-400 font-mono">All monitored domains stable</p>
              </div>
            ) : (
              alerts.map((alert) => (
                <div
                  key={alert.id}
                  className={`p-4 space-y-2 ${!alert.isRead ? 'bg-rose-500/5 border-l-2 border-l-rose-500' : 'opacity-70'}`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-xs font-mono font-bold text-white break-all">{alert.url}</span>
                    {!alert.isRead && (
                      <button
                        onClick={() => handleMarkRead(alert.id)}
                        className="text-[10px] font-mono text-emerald-400 hover:text-emerald-300 shrink-0"
                      >
                        Mark Read
                      </button>
                    )}
                  </div>
                  <p className="text-xs text-rose-300">{alert.reason}</p>
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
                    <span>
                      {alert.previousRisk || 'NONE'} ({alert.previousScore ?? '—'}) &rarr; {alert.newRisk} ({alert.newScore})
                    </span>
                    <span>{new Date(alert.createdAt).toLocaleString()}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
