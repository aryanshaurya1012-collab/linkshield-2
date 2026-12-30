import React, { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldCheck, ShieldAlert, Activity, ArrowUpRight,
  Search, Server, Lock, ExternalLink, Loader2
} from 'lucide-react';
import { api } from '../utils/api';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [recentThreats, setRecentThreats] = useState([]);
  const [quickUrl, setQuickUrl] = useState('');
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  const loadDashboardData = useCallback(async () => {
    try {
      setLoading(true);
      const [statsData, threatsData] = await Promise.all([
        api.getStats(),
        api.getThreats(),
      ]);
      setStats(statsData);
      setRecentThreats(threatsData.slice(0, 5));
    } catch (err) {
      console.error('Failed to load dashboard telemetry:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboardData();
  }, [loadDashboardData]);

  const handleQuickScan = (e) => {
    e.preventDefault();
    if (!quickUrl.trim()) return;
    navigate(`/scanner?url=${encodeURIComponent(quickUrl.trim())}`);
  };

  const cleanRate = stats?.totalScans
    ? `${Math.round((stats.cleanDomains / stats.totalScans) * 100)}%`
    : '—';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Overview"
        description="Live threat posture, audited inspection metrics, and active phishing infrastructure telemetry."
        actions={
          <form onSubmit={handleQuickScan} className="flex items-center gap-2 w-full sm:w-auto sm:min-w-[340px]">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                placeholder="Quick inspect URL..."
                value={quickUrl}
                onChange={(e) => setQuickUrl(e.target.value)}
                className="soc-input h-10 w-full pl-9 pr-3 text-xs font-mono"
              />
            </div>
            <button type="submit" className="soc-btn-primary h-10 px-4 shrink-0">
              <span>Inspect</span>
              <ArrowUpRight className="w-4 h-4" />
            </button>
          </form>
        }
      />

      {/* Uniform 4-Card KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="soc-panel p-5 flex flex-col justify-between h-full">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Total Vectors Scanned</span>
            <Activity className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-3">
            <div className="text-3xl font-semibold font-mono tabular-nums text-white">
              {loading ? <Loader2 className="w-5 h-5 animate-spin text-slate-500" /> : stats?.totalScans || 0}
            </div>
            <p className="text-xs text-slate-400 mt-1">Inspections recorded in workspace</p>
          </div>
        </div>

        <div className="soc-panel p-5 flex flex-col justify-between h-full">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Threats Detected</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="mt-3">
            <div className="text-3xl font-semibold font-mono tabular-nums text-rose-400">
              {loading ? <Loader2 className="w-5 h-5 animate-spin text-slate-500" /> : stats?.threatsBlocked || 0}
            </div>
            <p className="text-xs text-slate-400 mt-1">High &amp; critical verdicts flagged</p>
          </div>
        </div>

        <div className="soc-panel p-5 flex flex-col justify-between h-full">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Clean Verdict Rate</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-3">
            <div className="text-3xl font-semibold font-mono tabular-nums text-emerald-400">
              {loading ? <Loader2 className="w-5 h-5 animate-spin text-slate-500" /> : cleanRate}
            </div>
            <p className="text-xs text-slate-400 mt-1">Verified benign targets</p>
          </div>
        </div>

        <div className="soc-panel p-5 flex flex-col justify-between h-full">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Mean Host Entropy</span>
            <Server className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-3">
            <div className="text-3xl font-semibold font-mono tabular-nums text-amber-300">
              {loading ? <Loader2 className="w-5 h-5 animate-spin text-slate-500" /> : (stats?.totalScans ? `${stats.avgEntropy} H(X)` : '—')}
            </div>
            <p className="text-xs text-slate-400 mt-1">DGA alert baseline: &gt; 3.80 H(X)</p>
          </div>
        </div>
      </div>

      {/* Parallel 12-Col Grid: Recent Threats & Engine Modules */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <div className="lg:col-span-8 soc-panel flex flex-col overflow-hidden">
          <div className="soc-panel-header min-h-[58px]">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <span>Emerging Threat Indicators</span>
            </h2>
            <button
              onClick={() => navigate('/intel')}
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1 transition-colors"
            >
              <span>View All IOCs</span>
              <ExternalLink className="w-3 h-3" />
            </button>
          </div>

          <div className="overflow-x-auto flex-1">
            {recentThreats.length === 0 ? (
              <p className="py-10 text-center text-xs text-slate-500">
                No threat signatures cataloged yet.
              </p>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead className="bg-[#131922] text-[11px] font-medium uppercase tracking-wider text-slate-400 border-b border-white/[0.07]">
                  <tr>
                    <th className="px-4 py-3">Domain</th>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05] text-xs">
                  {recentThreats.map((ioc) => (
                    <tr key={ioc.id} className="hover:bg-white/[0.02] transition-colors">
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-white">{ioc.domain}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{ioc.description}</div>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <SeverityBadge level={ioc.risk_level} />
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <button
                          onClick={() => navigate(`/scanner?url=${encodeURIComponent(`http://${ioc.domain}`)}`)}
                          className="inline-flex items-center gap-1.5 px-2.5 h-7 text-xs font-medium text-slate-300 hover:text-white bg-[#131922] hover:bg-[#1A2230] border border-white/[0.08] rounded transition-colors"
                        >
                          <span>Investigate</span>
                          <ExternalLink className="w-3 h-3" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        <div className="lg:col-span-4 soc-panel flex flex-col overflow-hidden">
          <div className="soc-panel-header min-h-[58px]">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Lock className="w-4 h-4 text-emerald-400" />
              <span>Active Inspection Modules</span>
            </h2>
          </div>

          <div className="p-5 space-y-4 flex-1">
            {[
              {
                title: 'Asynchronous DNS Telemetry',
                desc: 'Resolves A/AAAA, MX, NS, SPF, DMARC, and CAA records directly.',
              },
              {
                title: 'X.509 / TLS Chain Inspection',
                desc: 'Verifies CA trust, expiry window, SAN coverage, and cipher suites.',
              },
              {
                title: 'RDAP & Threat Intelligence Feeds',
                desc: 'Checks newly registered domain age alongside OpenPhish and URLhaus.',
              },
              {
                title: 'Persistent Audit Archive',
                desc: 'User-scoped forensic retention with shareable permalinks and CSV exports.',
              },
            ].map((mod) => (
              <div key={mod.title} className="flex items-start gap-3">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 mt-1.5 shrink-0" />
                <div>
                  <span className="text-xs font-semibold text-slate-200 block">{mod.title}</span>
                  <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">{mod.desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
