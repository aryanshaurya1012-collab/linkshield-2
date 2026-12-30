import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowRight, XCircle, Globe, Lock, Server,
  ShieldAlert, Loader2, Activity, Radar, ShieldCheck, Layers
} from 'lucide-react';
import { api } from '../utils/api';
import SeverityBadge from '../components/SeverityBadge';

const PRESETS = [
  { label: 'github.com', url: 'https://github.com' },
  { label: 'cloudflare.com', url: 'https://cloudflare.com' },
  { label: 'High-Entropy DGA', url: 'https://z9r2k7m4v9p1q6w8.example-relay.net' },
  { label: 'Risky .top Host', url: 'http://crypto-wallet-auth.top' },
  { label: 'PayPal Spoof Vector', url: 'https://signin-auth-secure-paypal.xyz' },
];

export default function Home({ user }) {
  const [url, setUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [stats, setStats] = useState(null);
  const [recentDetections, setRecentDetections] = useState([]);
  const navigate = useNavigate();

  const loadTelemetry = useCallback(async () => {
    try {
      const [statsData, threatsData] = await Promise.all([
        api.getStats(),
        api.getThreats(),
      ]);
      setStats(statsData);
      setRecentDetections(
        threatsData.slice(0, 4).map((t) => ({
          domain: t.domain,
          status: t.risk_level,
          tag: t.threat_type,
        }))
      );
    } catch {
      // Keep clean baseline if telemetry endpoint is temporarily unavailable
    }
  }, []);

  useEffect(() => {
    loadTelemetry();
  }, [loadTelemetry]);

  const handleScan = async (targetUrl) => {
    const trimmed = (targetUrl || url).trim();
    if (!trimmed) return;

    setError(null);
    setIsScanning(true);
    setResult(null);

    try {
      const data = await api.scanUrl(trimmed);
      setResult(data);
      loadTelemetry();
    } catch (err) {
      setError(err.message || 'Inspection failed. Target domain might be offline.');
    } finally {
      setIsScanning(false);
    }
  };

  const cleanRate = stats?.totalScans
    ? `${Math.round((stats.cleanDomains / stats.totalScans) * 100)}%`
    : '—';

  return (
    <div className="space-y-16 pb-20">
      {/* Hero Section with Architectural Dot Grid */}
      <section className="relative overflow-hidden border-b border-white/[0.06]">
        <div className="hero-dot-grid absolute inset-0 pointer-events-none" />
        <div className="relative max-w-[1200px] mx-auto px-4 sm:px-6 pt-12 pb-16 text-center space-y-7">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-md bg-[#0D1117] border border-white/[0.09] text-emerald-400 text-xs font-medium">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            <span>Real-Time DNS &middot; TLS Handshake &middot; Threat Intelligence</span>
          </div>

          <h1 className="text-4xl sm:text-5xl font-bold text-white tracking-tight leading-[1.12] max-w-3xl mx-auto">
            Precision Phishing Defense &amp;
            <span className="block text-emerald-400 mt-1">Forensic Link Intelligence</span>
          </h1>

          <p className="text-sm sm:text-base text-slate-400 max-w-2xl mx-auto leading-relaxed font-sans">
            Inspect suspicious URLs against live DNS records, TLS certificates, RDAP domain age, redirect chains, and external threat feeds in milliseconds.
          </p>

          {/* Unified Command Bar */}
          <div className="max-w-2xl mx-auto space-y-3 pt-1">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleScan();
              }}
              className="p-1.5 bg-[#0D1117] border border-white/[0.12] rounded-lg flex flex-col sm:flex-row gap-2 focus-within:border-emerald-500/60 transition-colors shadow-xl"
            >
              <div className="relative flex-1">
                <Globe className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  placeholder="Enter target URL (e.g. https://github.com)..."
                  value={url}
                  disabled={isScanning}
                  onChange={(e) => setUrl(e.target.value)}
                  className="w-full h-11 bg-[#07090D] border border-white/[0.06] rounded-md pl-10 pr-3.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none font-mono"
                />
              </div>

              <button
                type="submit"
                disabled={isScanning || !url.trim()}
                className="h-11 px-5 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-[#07090D] font-semibold text-sm rounded-md transition-colors flex items-center justify-center gap-2 shrink-0"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Scanning</span>
                  </>
                ) : (
                  <>
                    <span>Inspect Target</span>
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>

            {/* Centered Quick Test Vectors */}
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
              <span className="text-xs text-slate-500 font-medium mr-1">Quick Test Vectors:</span>
              {PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  disabled={isScanning}
                  onClick={() => {
                    setUrl(p.url);
                    handleScan(p.url);
                  }}
                  className="h-7 px-3 rounded-md bg-[#0D1117] hover:bg-[#131922] text-slate-300 hover:text-white border border-white/[0.08] text-xs font-mono transition-colors inline-flex items-center"
                >
                  {p.label}
                </button>
              ))}
            </div>

            {isScanning && (
              <div className="soc-panel px-4 py-2.5 flex items-center justify-center gap-2 text-xs text-emerald-400">
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Executing live DNS, TLS handshake &amp; external threat feed inspection...</span>
              </div>
            )}

            {error && (
              <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/25 text-rose-300 text-xs flex items-center justify-center gap-2">
                <XCircle className="w-4 h-4 shrink-0" />
                <span className="font-mono">{error}</span>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Live Scan Verdict Banner */}
      {result && (
        <section className="max-w-[1200px] mx-auto px-4 sm:px-6">
          <div className="soc-panel p-6 space-y-5">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-5 pb-5 border-b border-white/[0.07]">
              <div className="space-y-2 min-w-0">
                <div className="flex flex-wrap items-center gap-2.5">
                  <SeverityBadge level={result.riskLevel} />
                  <span className="text-xs text-slate-400">
                    IP: <strong className="font-mono text-slate-200 tabular-nums">{result.ip || 'Unresolved'}</strong>
                  </span>
                  <span className="text-xs text-slate-400">
                    Host: <strong className="font-mono text-slate-200">{result.hostname}</strong>
                  </span>
                </div>

                <h2 className="text-lg font-semibold text-white font-mono break-all">
                  {result.url}
                </h2>

                <p className="text-xs sm:text-sm text-slate-400 max-w-2xl">
                  {result.score >= 50
                    ? 'High-confidence threat indicators identified. Avoid credential submission or payload interaction.'
                    : result.score >= 25
                    ? 'Suspicious domain patterns or infrastructure anomalies detected. Review breakdown carefully.'
                    : 'Verified transport security, normal entropy, and clean threat feed checks.'}
                </p>
              </div>

              <div className="flex items-center gap-4 shrink-0">
                <div className="px-4 py-3 rounded-lg bg-[#07090D] border border-white/[0.08] text-center min-w-[112px]">
                  <span className="text-[11px] text-slate-500 uppercase tracking-wider font-medium block">
                    Risk Score
                  </span>
                  <span
                    className={`text-3xl font-bold font-mono tabular-nums ${
                      result.score >= 50
                        ? 'text-rose-400'
                        : result.score >= 25
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {result.score}
                    <span className="text-xs text-slate-500 font-normal">/100</span>
                  </span>
                </div>

                <button
                  onClick={() => navigate(`/scanner?url=${encodeURIComponent(result.url)}`)}
                  className="soc-btn-secondary h-11"
                >
                  <span>Full Forensics</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-3.5 rounded-md bg-[#07090D] border border-white/[0.06] flex items-center justify-between">
                <span className="text-xs text-slate-400">Shannon Entropy</span>
                <span className="text-sm font-mono tabular-nums font-semibold text-amber-400">
                  {result.entropy?.toFixed(3)} H(X)
                </span>
              </div>
              <div className="p-3.5 rounded-md bg-[#07090D] border border-white/[0.06] flex items-center justify-between gap-3">
                <span className="text-xs text-slate-400 shrink-0">TLS Authority</span>
                <span className="text-sm font-mono font-medium text-white truncate">
                  {result.sslData?.issuer || 'None'}
                </span>
              </div>
              <div className="p-3.5 rounded-md bg-[#07090D] border border-white/[0.06] flex items-center justify-between">
                <span className="text-xs text-slate-400">HSTS Header</span>
                <span className={`text-xs font-mono font-semibold ${result.headersData?.securityHeaders?.hsts ? 'text-emerald-400' : 'text-slate-500'}`}>
                  {result.headersData?.securityHeaders?.hsts ? 'ENFORCED' : 'ABSENT'}
                </span>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Container-Aligned Live Detection Strip (Zero Horizontal Scrollbar) */}
      <section className="max-w-[1200px] mx-auto px-4 sm:px-6 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
            <Radar className="w-4 h-4 text-emerald-400" />
            <span>Recent Threat Registry Activity</span>
          </div>
          <button
            onClick={() => navigate('/intel')}
            className="text-xs font-medium text-emerald-400 hover:text-emerald-300 transition-colors"
          >
            View Intelligence Feed &rarr;
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {recentDetections.length === 0 ? (
            <div className="sm:col-span-2 lg:col-span-4 soc-panel px-4 py-3 text-xs text-slate-500">
              Connecting to live threat intelligence feed...
            </div>
          ) : (
            recentDetections.map((item, idx) => (
              <button
                key={idx}
                type="button"
                onClick={() => navigate(`/scanner?url=${encodeURIComponent(`https://${item.domain}`)}`)}
                className="soc-panel-hover p-3.5 text-left flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="font-mono text-xs text-slate-200 truncate">{item.domain}</div>
                  <div className="text-[11px] text-slate-500 truncate mt-0.5">{item.tag}</div>
                </div>
                <SeverityBadge level={item.status} />
              </button>
            ))
          )}
        </div>
      </section>

      {/* Symmetrical Telemetry Row */}
      <section className="max-w-[1200px] mx-auto px-4 sm:px-6">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="soc-panel p-5 flex flex-col justify-between h-full">
            <span className="text-xs text-slate-400 font-medium">Total URLs Analyzed</span>
            <span className="text-3xl font-semibold font-mono tabular-nums text-white mt-2">
              {stats ? stats.totalScans : '0'}
            </span>
          </div>
          <div className="soc-panel p-5 flex flex-col justify-between h-full">
            <span className="text-xs text-slate-400 font-medium">High &amp; Critical Detections</span>
            <span className="text-3xl font-semibold font-mono tabular-nums text-rose-400 mt-2">
              {stats ? stats.threatsBlocked : '0'}
            </span>
          </div>
          <div className="soc-panel p-5 flex flex-col justify-between h-full">
            <span className="text-xs text-slate-400 font-medium">Clean Verdict Rate</span>
            <span className="text-3xl font-semibold font-mono tabular-nums text-emerald-400 mt-2">
              {cleanRate}
            </span>
          </div>
          <div className="soc-panel p-5 flex flex-col justify-between h-full">
            <span className="text-xs text-slate-400 font-medium">Mean Hostname Entropy</span>
            <span className="text-3xl font-semibold font-mono tabular-nums text-slate-200 mt-2">
              {stats?.totalScans ? stats.avgEntropy : '—'}
            </span>
          </div>
        </div>
      </section>

      {/* Symmetrical 3-Column Capabilities Grid */}
      <section className="max-w-[1200px] mx-auto px-4 sm:px-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
          <div>
            <span className="text-xs uppercase tracking-wider text-emerald-400 font-semibold">
              Multi-Stage Inspection
            </span>
            <h2 className="text-2xl font-semibold text-white tracking-tight mt-1">
              Built for Security Operations Teams
            </h2>
          </div>
          <p className="text-sm text-slate-400 max-w-md">
            Automated domain telemetry paired with real-time threat feeds and cryptographic validation.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
          <div className="soc-panel-hover p-6 h-full flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="p-2.5 w-fit rounded-md bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                <Server className="w-5 h-5" />
              </div>
              <h3 className="text-base font-semibold text-white">Live DNS &amp; RDAP Telemetry</h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                Resolves A/AAAA, MX, NS, SPF, DMARC, and CAA records alongside RDAP domain registration age and registrar ownership.
              </p>
            </div>
            <div className="pt-3 border-t border-white/[0.06] text-xs font-mono text-slate-500">
              DNS &middot; SPF &middot; DMARC &middot; RDAP Age
            </div>
          </div>

          <div className="soc-panel-hover p-6 h-full flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="p-2.5 w-fit rounded-md bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                <Lock className="w-5 h-5" />
              </div>
              <h3 className="text-base font-semibold text-white">TLS Audit &amp; Redirect Forensics</h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                Verifies certificate trust chains, SAN coverage, HTTP security headers, redirect hops, and credential-harvesting forms safely.
              </p>
            </div>
            <div className="pt-3 border-t border-white/[0.06] text-xs font-mono text-slate-500">
              X.509 &middot; SAN Match &middot; Redirect Trace
            </div>
          </div>

          <div className="soc-panel-hover p-6 h-full flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="p-2.5 w-fit rounded-md bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <h3 className="text-base font-semibold text-white">Typosquatting &amp; Threat Feeds</h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                Matches URLs against OpenPhish and URLhaus feeds while scoring Shannon entropy, punycode confusables, and brand similarity.
              </p>
            </div>
            <div className="pt-3 border-t border-white/[0.06] text-xs font-mono text-slate-500">
              OpenPhish &middot; URLhaus &middot; Levenshtein
            </div>
          </div>
        </div>
      </section>

      {/* Symmetrical 3-Column Platform Architecture */}
      <section className="max-w-[1200px] mx-auto px-4 sm:px-6">
        <div className="soc-panel p-6 sm:p-8 space-y-6">
          <div className="flex items-center justify-between border-b border-white/[0.07] pb-4">
            <div>
              <h2 className="text-lg font-semibold text-white">Continuous Operations Workflow</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Scale from single-link checks to monitored domain watchlists and automated pipelines.
              </p>
            </div>
            <Layers className="w-5 h-5 text-emerald-400 hidden sm:block" />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] h-full flex flex-col justify-between space-y-3">
              <div className="space-y-2">
                <span className="font-mono text-xs text-emerald-400 font-semibold">01 / BULK ANALYSIS</span>
                <h4 className="text-sm font-semibold text-white">Concurrent Stream Scanner</h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Upload CSV or text batches up to 50 URLs with live progress streaming and structured report exports.
                </p>
              </div>
              <button onClick={() => navigate('/bulk')} className="text-xs font-medium text-emerald-400 hover:text-emerald-300 text-left">
                Open Bulk Scanner &rarr;
              </button>
            </div>

            <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] h-full flex flex-col justify-between space-y-3">
              <div className="space-y-2">
                <span className="font-mono text-xs text-emerald-400 font-semibold">02 / MONITORING</span>
                <h4 className="text-sm font-semibold text-white">Scheduled Watchlists</h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Monitor critical infrastructure automatically for risk escalation, score spikes, or expiring TLS certificates.
                </p>
              </div>
              <button onClick={() => navigate('/watchlist')} className="text-xs font-medium text-emerald-400 hover:text-emerald-300 text-left">
                Open Watchlist &rarr;
              </button>
            </div>

            <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] h-full flex flex-col justify-between space-y-3">
              <div className="space-y-2">
                <span className="font-mono text-xs text-emerald-400 font-semibold">03 / AUTOMATION</span>
                <h4 className="text-sm font-semibold text-white">Developer REST API</h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Provision scoped API keys and integrate LinkShield link scoring directly into SOAR playbooks or CI hooks.
                </p>
              </div>
              <button onClick={() => navigate('/developer')} className="text-xs font-medium text-emerald-400 hover:text-emerald-300 text-left">
                Explore API Docs &rarr;
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Enterprise CTA */}
      <section className="max-w-[1200px] mx-auto px-4 sm:px-6">
        <div className="soc-panel p-6 sm:p-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-6">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
              <ShieldCheck className="w-4 h-4" />
              <span>SOC Workspace Ready</span>
            </div>
            <h3 className="text-xl font-semibold text-white">
              Maintain Private Audit Trails &amp; API Access
            </h3>
            <p className="text-sm text-slate-400 max-w-xl">
              Sign in with Google, Apple, or email to save forensic logs, configure domain watchlists, and share verified threat reports.
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button onClick={() => navigate('/intel')} className="soc-btn-secondary">
              <Activity className="w-4 h-4 text-emerald-400" />
              <span>Threat Feed</span>
            </button>
            <button
              onClick={() => navigate(user ? '/dashboard' : '/auth')}
              className="soc-btn-primary"
            >
              <span>{user ? 'Open Console' : 'Sign In'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
