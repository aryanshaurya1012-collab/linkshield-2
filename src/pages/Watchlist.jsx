import React, { useEffect, useState, useCallback } from 'react';
import {
  Plus, Trash2, RefreshCw, ShieldAlert, CheckCheck,
  CheckCircle2, Loader2, Globe, Webhook
} from 'lucide-react';
import { api } from '../utils/api';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

const INTERVAL_OPTIONS = [
  { value: 60, label: 'Hourly (60m)' },
  { value: 360, label: 'Every 6 Hours (360m)' },
  { value: 1440, label: 'Daily (24h)' },
];

export default function Watchlist({ onUnreadChange }) {
  const [items, setItems] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [checkingId, setCheckingId] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const [url, setUrl] = useState('');
  const [label, setLabel] = useState('');
  const [intervalMinutes, setIntervalMinutes] = useState(1440);
  const [webhookUrl, setWebhookUrl] = useState('');

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [watchlistItems, alertsData] = await Promise.all([
        api.getWatchlist(),
        api.getAlerts(),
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
        webhookUrl: webhookUrl.trim() || undefined,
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

  const unreadCount = alerts.filter((a) => !a.isRead).length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Domain Watchlist & Alerts"
        description="Continuously monitor up to 25 targets for severity escalation, score jumps (+20), or TLS expiration (<= 14 days)."
        actions={
          <span className="font-mono tabular-nums text-xs text-slate-400 bg-[#0D1117] border border-white/[0.08] px-3 py-1.5 rounded-md">
            {items.length} / 25 monitored
          </span>
        }
      />

      {/* Add Monitored Domain Form */}
      <div className="soc-panel p-5 space-y-4">
        <form onSubmit={handleAdd} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="relative">
            <Globe className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              required
              placeholder="Target URL (https://example.com)"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="soc-input w-full pl-9 pr-3 text-xs font-mono"
            />
          </div>

          <input
            type="text"
            placeholder="Label (optional)"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            className="soc-input w-full text-xs"
          />

          <select
            value={intervalMinutes}
            onChange={(e) => setIntervalMinutes(Number(e.target.value))}
            className="soc-input w-full text-xs font-mono"
          >
            {INTERVAL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <div className="flex gap-2">
            <div className="relative flex-1">
              <Webhook className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                placeholder="Webhook URL (optional)"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                className="soc-input w-full pl-9 pr-3 text-xs font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={submitting || !url.trim() || items.length >= 25}
              className="soc-btn-primary px-4 shrink-0 disabled:opacity-50"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
              <span>Monitor</span>
            </button>
          </div>
        </form>

        {error && (
          <div className="p-3 rounded-md bg-rose-500/10 border border-rose-500/25 text-rose-300 text-xs font-mono">
            {error}
          </div>
        )}
      </div>

      {/* Parallel 12-Col Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: Monitored Targets Table */}
        <div className="lg:col-span-8 soc-panel flex flex-col overflow-hidden">
          <div className="soc-panel-header min-h-[58px]">
            <h2 className="text-sm font-semibold text-white">Monitored Targets</h2>
            <button onClick={loadData} className="soc-btn-secondary h-8 px-2.5 text-xs">
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </button>
          </div>

          <div className="overflow-x-auto max-h-[520px] overflow-y-auto flex-1">
            {loading ? (
              <div className="py-16 flex justify-center">
                <Loader2 className="w-5 h-5 animate-spin text-emerald-400" />
              </div>
            ) : items.length === 0 ? (
              <div className="py-16 text-center text-xs text-slate-500">
                No monitored domains yet. Add a target URL above to begin scheduled scanning.
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 z-10 bg-[#131922] text-[11px] font-medium uppercase tracking-wider text-slate-400 border-b border-white/[0.07]">
                  <tr>
                    <th className="px-4 py-3">Target</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Cadence</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05] text-xs">
                  {items.map((item) => (
                    <tr key={item.id} className="hover:bg-white/[0.02] transition-colors">
                      <td className="px-4 py-3 max-w-[280px]">
                        <div className="font-medium text-white truncate">{item.label || item.url}</div>
                        <div className="font-mono text-[11px] text-slate-400 truncate mt-0.5">{item.url}</div>
                        <div className="font-mono tabular-nums text-[11px] text-slate-500 mt-0.5">
                          {item.lastCheckedAt
                            ? `Checked ${new Date(item.lastCheckedAt).toLocaleString()}`
                            : 'Never checked'}
                        </div>
                      </td>

                      <td className="px-4 py-3 whitespace-nowrap">
                        {item.lastRiskLevel ? (
                          <SeverityBadge
                            level={item.lastRiskLevel}
                            label={`${item.lastRiskLevel} (${item.lastScore})`}
                          />
                        ) : (
                          <SeverityBadge level="NEUTRAL" label="PENDING" />
                        )}
                      </td>

                      <td className="px-4 py-3 whitespace-nowrap font-mono tabular-nums text-slate-300">
                        {item.intervalMinutes}m
                      </td>

                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => handleCheckNow(item.id)}
                            disabled={checkingId === item.id}
                            className="inline-flex items-center gap-1.5 px-2.5 h-7 bg-[#131922] hover:bg-[#1A2230] text-slate-200 border border-white/[0.08] rounded text-xs font-medium transition-colors"
                          >
                            {checkingId === item.id ? (
                              <Loader2 className="w-3 h-3 animate-spin text-emerald-400" />
                            ) : (
                              <RefreshCw className="w-3 h-3 text-emerald-400" />
                            )}
                            <span>Check</span>
                          </button>
                          <button
                            onClick={() => handleDelete(item.id)}
                            className="p-1.5 text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 rounded transition-colors"
                            title="Remove target"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Right: Escalation Alerts Panel */}
        <div className="lg:col-span-4 soc-panel flex flex-col overflow-hidden">
          <div className="soc-panel-header min-h-[58px]">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <span>Escalation Alerts ({unreadCount})</span>
            </h2>
            {unreadCount > 0 && (
              <button
                onClick={handleMarkAllRead}
                className="text-xs font-medium text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1"
              >
                <CheckCheck className="w-3.5 h-3.5" />
                <span>Mark All Read</span>
              </button>
            )}
          </div>

          <div className="divide-y divide-white/[0.05] max-h-[520px] overflow-y-auto flex-1">
            {alerts.length === 0 ? (
              <div className="py-16 px-4 text-center space-y-2">
                <CheckCircle2 className="w-6 h-6 text-emerald-400 mx-auto opacity-80" />
                <p className="text-xs text-slate-400">All monitored domains stable</p>
              </div>
            ) : (
              alerts.map((alert) => (
                <div
                  key={alert.id}
                  className={`p-4 space-y-1.5 ${
                    !alert.isRead ? 'bg-rose-500/5 border-l-2 border-l-rose-500' : 'opacity-65'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-xs font-mono font-medium text-white break-all">{alert.url}</span>
                    {!alert.isRead && (
                      <button
                        onClick={() => handleMarkRead(alert.id)}
                        className="text-[11px] font-medium text-emerald-400 hover:text-emerald-300 shrink-0"
                      >
                        Mark Read
                      </button>
                    )}
                  </div>
                  <p className="text-xs text-rose-300">{alert.reason}</p>
                  <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-500">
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
