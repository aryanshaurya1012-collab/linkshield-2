import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Globe, Lock, Server, FileText, CheckCircle2,
  XCircle, Copy, Check, RefreshCw, Loader2, ArrowRight,
  ShieldAlert, AlertTriangle, Calendar, Radar, GitFork, Share2, Link2
} from 'lucide-react';
import { api } from '../utils/api';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

const PRESETS = [
  { label: 'github.com', url: 'https://github.com' },
  { label: 'cloudflare.com', url: 'https://cloudflare.com' },
  { label: 'High-Entropy DGA', url: 'https://z9r2k7m4v9p1q6w8.example-relay.net' },
  { label: 'Risky .top Host', url: 'http://crypto-wallet-auth.top' },
  { label: 'PayPal Spoof Vector', url: 'https://signin-auth-secure-paypal.xyz' },
];

const FEED_LABELS = [
  { key: 'openphish', label: 'OpenPhish Community' },
  { key: 'urlhaus', label: 'URLhaus (abuse.ch)' },
  { key: 'googleSafeBrowsing', label: 'Google Safe Browsing' },
  { key: 'virusTotal', label: 'VirusTotal URL Intel' },
];

function getFeedStatusLevel(feed) {
  if (!feed || feed.status === 'disabled') return { level: 'NEUTRAL', text: 'KEY NOT SET' };
  if (feed.status === 'matched') return { level: 'CRITICAL', text: 'MATCHED' };
  if (feed.status === 'unavailable') return { level: 'SUSPICIOUS', text: 'UNAVAILABLE' };
  return { level: 'CLEAN', text: 'CLEAR' };
}

function formatIsoDate(dateStr) {
  if (!dateStr) return 'Unavailable';
  const parsed = new Date(dateStr);
  return Number.isNaN(parsed.getTime()) ? dateStr : parsed.toLocaleDateString();
}

export default function Scanner({ user }) {
  const [searchParams] = useSearchParams();
  const [url, setUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [activeTab, setActiveTab] = useState('threats');
  const [copied, setCopied] = useState(false);
  const [shareCopied, setShareCopied] = useState(false);
  const [sharing, setSharing] = useState(false);
  const [error, setError] = useState(null);
  const lastAutoScannedRef = useRef(null);

  const executeScan = useCallback(async (targetUrl) => {
    const trimmed = (targetUrl || '').trim();
    if (!trimmed) return;

    setError(null);
    setIsScanning(true);
    setResult(null);

    try {
      const data = await api.scanUrl(trimmed);
      setResult(data);
    } catch (err) {
      setError(err.message || 'Failed to complete URL forensic scan.');
    } finally {
      setIsScanning(false);
    }
  }, []);

  useEffect(() => {
    const queryUrl = searchParams.get('url');
    if (!queryUrl) {
      lastAutoScannedRef.current = null;
      return;
    }
    if (queryUrl !== lastAutoScannedRef.current) {
      lastAutoScannedRef.current = queryUrl;
      setUrl(queryUrl);
      executeScan(queryUrl);
    }
  }, [searchParams, executeScan]);

  const handleSubmit = (e) => {
    e.preventDefault();
    executeScan(url);
  };

  const handleCopyReport = () => {
    if (!result) return;
    navigator.clipboard?.writeText(JSON.stringify(result, null, 2)).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleCopyShareLink = () => {
    if (!result?.shareToken) return;
    const fullShareUrl = `${window.location.origin}/report/${result.shareToken}`;
    navigator.clipboard?.writeText(fullShareUrl).catch(() => {});
    setShareCopied(true);
    setTimeout(() => setShareCopied(false), 2500);
  };

  const handleToggleShare = async () => {
    if (!result?.id || !user || sharing) return;
    setSharing(true);
    try {
      const nextPublic = !result.isPublic;
      const res = await api.shareScan(result.id, nextPublic);
      setResult((prev) => ({ ...prev, isPublic: res.isPublic, shareToken: res.shareToken }));
      if (res.isPublic && res.sharePath) {
        const fullShareUrl = `${window.location.origin}${res.sharePath}`;
        navigator.clipboard?.writeText(fullShareUrl).catch(() => {});
        setShareCopied(true);
        setTimeout(() => setShareCopied(false), 2500);
      }
    } catch (err) {
      setError(err.message || 'Unable to update sharing preferences.');
    } finally {
      setSharing(false);
    }
  };

  const rdapData = result?.rdapData || null;
  const threatFeedsData = result?.threatFeedsData || null;
  const redirectChain = Array.isArray(result?.redirectChain)
    ? result.redirectChain
    : Array.isArray(result?.headersData?.redirectChain)
    ? result.headersData.redirectChain
    : [];
  const contentSignals = result?.contentSignals || result?.headersData?.contentSignals || null;

  const domainAgeDays = rdapData?.domainAgeDays;
  const ageHighlightClass =
    domainAgeDays === null || domainAgeDays === undefined
      ? 'text-slate-400'
      : domainAgeDays < 14
      ? 'text-rose-400'
      : domainAgeDays < 30
      ? 'text-amber-400'
      : 'text-emerald-400';

  return (
    <div className="space-y-6">
      <PageHeader
        title="URL Forensic Scanner"
        description="Execute SSRF-guarded inspections across DNS records, TLS certificates, RDAP domain age, redirect hops, and external threat feeds."
      />

      {/* Unified Target Input Panel */}
      <div className="soc-panel p-5 space-y-4">
        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Globe className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              placeholder="Enter domain or URL (e.g. https://github.com)..."
              value={url}
              disabled={isScanning}
              onChange={(e) => setUrl(e.target.value)}
              className="soc-input h-11 w-full pl-10 pr-10 font-mono disabled:opacity-60"
            />
            {result && !isScanning && (
              <div className="absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none">
                {result.score < 25 ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                )}
              </div>
            )}
          </div>

          <button
            type="submit"
            disabled={isScanning || !url.trim()}
            className="soc-btn-primary h-11 px-5 shrink-0 disabled:opacity-50"
          >
            {isScanning ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Scanning...</span>
              </>
            ) : (
              <>
                <span>Inspect Target</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </form>

        {/* Quick Test Vectors */}
        <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-white/[0.06]">
          <span className="text-xs text-slate-500 font-medium mr-1">Sample Vectors:</span>
          {PRESETS.map((p) => (
            <button
              key={p.label}
              type="button"
              disabled={isScanning}
              onClick={() => {
                lastAutoScannedRef.current = p.url;
                setUrl(p.url);
                executeScan(p.url);
              }}
              className="h-7 px-2.5 text-xs font-mono rounded bg-[#07090D] hover:bg-[#131922] border border-white/[0.08] text-slate-300 hover:text-white transition-colors"
            >
              {p.label}
            </button>
          ))}
        </div>

        {isScanning && (
          <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-md bg-[#07090D] border border-white/[0.07] text-xs text-emerald-400">
            <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
            <span>Running live DNS, TLS handshake, RDAP, threat feed &amp; content analysis...</span>
          </div>
        )}

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-md bg-rose-500/10 border border-rose-500/25 text-rose-300 text-xs">
            <XCircle className="w-4 h-4 shrink-0" />
            <span className="font-mono">{error}</span>
          </div>
        )}
      </div>

      {/* Forensic Report Output */}
      {result && (
        <div className="space-y-6">
          {/* Verdict Summary Banner (12-col aligned) */}
          <div className="soc-panel p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
            <div className="lg:col-span-8 space-y-2.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <SeverityBadge level={result.riskLevel} />
                <span className="text-xs text-slate-400">
                  IP: <strong className="font-mono tabular-nums text-slate-200">{result.ip || 'Unresolved'}</strong>
                </span>
                <span className="text-xs text-slate-400">
                  Host: <strong className="font-mono text-slate-200">{result.hostname}</strong>
                </span>
              </div>

              <h2 className="text-base sm:text-lg font-semibold text-white break-all font-mono">
                {result.url}
              </h2>

              <p className="text-xs sm:text-sm text-slate-400">
                {result.score >= 50
                  ? 'High-confidence threat indicators identified. Do not submit credentials or interact with payloads.'
                  : result.score >= 25
                  ? 'Moderate anomalies detected. Inspect domain age, TLS trust, and threat heuristics below.'
                  : 'Valid TLS chain, normal domain entropy, and clean threat feed results verified.'}
              </p>
            </div>

            <div className="lg:col-span-4 flex flex-wrap lg:justify-end items-center gap-3">
              <div className="px-4 py-3 rounded-lg bg-[#07090D] border border-white/[0.08] text-center min-w-[108px]">
                <span className="text-[11px] text-slate-500 uppercase tracking-wider font-medium block">
                  Risk Score
                </span>
                <span
                  className={`text-3xl font-bold font-mono tabular-nums block ${
                    result.score >= 50 ? 'text-rose-400' : result.score >= 25 ? 'text-amber-400' : 'text-emerald-400'
                  }`}
                >
                  {result.score}
                  <span className="text-xs text-slate-500 font-normal">/100</span>
                </span>
              </div>

              <div className="flex flex-col gap-2">
                <div className="flex items-center gap-2">
                  <button onClick={handleCopyReport} className="soc-btn-secondary h-8 px-3 text-xs">
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copied ? 'Copied' : 'JSON'}</span>
                  </button>
                  <button onClick={() => executeScan(result.url)} className="soc-btn-secondary h-8 px-3 text-xs">
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Re-Inspect</span>
                  </button>
                </div>

                {user && result.id && (
                  <div className="flex items-center gap-2">
                    {result.isPublic && result.shareToken && (
                      <button
                        onClick={handleCopyShareLink}
                        className="h-8 px-3 text-xs font-medium rounded-md inline-flex items-center gap-1.5 border bg-emerald-500/10 text-emerald-400 border-emerald-500/25 hover:bg-emerald-500/20 transition-colors"
                      >
                        <Link2 className="w-3.5 h-3.5" />
                        <span>{shareCopied ? 'Copied' : 'Copy Link'}</span>
                      </button>
                    )}
                    <button
                      onClick={handleToggleShare}
                      disabled={sharing}
                      className="soc-btn-secondary h-8 px-3 text-xs"
                    >
                      <Share2 className="w-3.5 h-3.5" />
                      <span>{result.isPublic ? 'Unshare' : 'Share Report'}</span>
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Symmetrical 2x2 Telemetry Cards Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {/* 1. External Threat Feeds */}
            <div className="soc-panel p-5 h-full flex flex-col justify-between space-y-3">
              <div className="flex items-center justify-between pb-3 border-b border-white/[0.07]">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Radar className="w-4 h-4 text-emerald-400" />
                  <span>External Threat Feeds</span>
                </h3>
                <SeverityBadge
                  level={threatFeedsData?.matched ? 'CRITICAL' : threatFeedsData ? 'CLEAN' : 'NEUTRAL'}
                  label={threatFeedsData ? (threatFeedsData.matched ? 'ALERT' : 'CLEAR') : 'LEGACY'}
                />
              </div>

              <div className="flex-1">
                {FEED_LABELS.map(({ key, label }) => {
                  const feed = threatFeedsData?.feeds?.[key];
                  const pill = getFeedStatusLevel(feed);
                  return (
                    <div
                      key={key}
                      className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] last:border-b-0 text-sm"
                    >
                      <span className="text-slate-400">{label}</span>
                      <SeverityBadge level={pill.level} label={pill.text} />
                    </div>
                  );
                })}
              </div>
            </div>

            {/* 2. Domain Age & RDAP */}
            <div className="soc-panel p-5 h-full flex flex-col justify-between space-y-3">
              <div className="flex items-center justify-between pb-3 border-b border-white/[0.07]">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Calendar className="w-4 h-4 text-emerald-400" />
                  <span>RDAP Registration &amp; Ownership</span>
                </h3>
                <span className={`text-xs font-mono tabular-nums font-semibold ${ageHighlightClass}`}>
                  {domainAgeDays !== null && domainAgeDays !== undefined
                    ? `${domainAgeDays} days old`
                    : 'Age N/A'}
                </span>
              </div>

              <div className="flex-1">
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400 shrink-0">Registrar</span>
                  <span className="font-mono text-xs text-slate-200 truncate max-w-[240px]" title={rdapData?.registrar || ''}>
                    {rdapData?.registrar || 'Unavailable'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400">Registration Date</span>
                  <span className="font-mono tabular-nums text-xs text-slate-200">
                    {formatIsoDate(rdapData?.registrationDate)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400">Expiration Date</span>
                  <span className="font-mono tabular-nums text-xs text-slate-200">
                    {formatIsoDate(rdapData?.expirationDate)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 text-sm">
                  <span className="text-slate-400">Shannon Entropy</span>
                  <span className="font-mono tabular-nums text-xs font-semibold text-amber-400">
                    {result.entropy?.toFixed(3)} H(X)
                  </span>
                </div>
              </div>
            </div>

            {/* 3. DNS Security & Page Content Signals */}
            <div className="soc-panel p-5 h-full flex flex-col justify-between space-y-3">
              <div className="flex items-center justify-between pb-3 border-b border-white/[0.07]">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-amber-400" />
                  <span>DNS Auth &amp; Page Signals</span>
                </h3>
                <SeverityBadge
                  level={contentSignals?.hasPasswordForm || contentSignals?.brandTitleMismatch ? 'CRITICAL' : 'CLEAN'}
                  label={contentSignals?.hasPasswordForm || contentSignals?.brandTitleMismatch ? 'FLAGGED' : 'NOMINAL'}
                />
              </div>

              <div className="flex-1">
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400">SPF / DMARC Policy</span>
                  <span className="font-mono text-xs text-slate-200">
                    {result.dnsData?.spf?.hasSpf ? 'SPF OK' : 'No SPF'} &middot;{' '}
                    {result.dnsData?.dmarc?.hasDmarc
                      ? result.dnsData.dmarc.policy?.toUpperCase() || 'DMARC OK'
                      : 'No DMARC'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400">CAA Enforcement</span>
                  <span className="font-mono text-xs text-slate-200">
                    {result.dnsData?.caa?.hasCaa ? 'ENFORCED' : 'ABSENT'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400 shrink-0">Detected Title</span>
                  <span className="font-mono text-xs text-slate-200 truncate max-w-[240px]">
                    {contentSignals?.title || 'None / Unavailable'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 text-sm">
                  <span className="text-slate-400">Credential Form</span>
                  <span className={`font-mono text-xs font-semibold ${contentSignals?.hasPasswordForm ? 'text-rose-400' : 'text-slate-300'}`}>
                    {contentSignals?.hasPasswordForm
                      ? contentSignals?.externalFormAction
                        ? `EXTERNAL (${contentSignals.externalFormAction})`
                        : 'PASSWORD INPUT'
                      : 'NONE DETECTED'}
                  </span>
                </div>
              </div>
            </div>

            {/* 4. TLS / X.509 Certificate Snapshot */}
            <div className="soc-panel p-5 h-full flex flex-col justify-between space-y-3">
              <div className="flex items-center justify-between pb-3 border-b border-white/[0.07]">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Lock className="w-4 h-4 text-emerald-400" />
                  <span>TLS / X.509 Certificate</span>
                </h3>
                <SeverityBadge
                  level={result.sslData?.hasSSL ? (result.sslData?.valid ? 'CLEAN' : 'HIGH') : 'CRITICAL'}
                  label={result.sslData?.hasSSL ? (result.sslData?.valid ? 'TRUSTED' : 'UNTRUSTED') : 'NO TLS'}
                />
              </div>

              <div className="flex-1">
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400 shrink-0">Certificate Issuer</span>
                  <span className="font-mono text-xs text-slate-200 truncate max-w-[240px]">
                    {result.sslData?.issuer || 'None'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400">Expiry Remaining</span>
                  <span
                    className={`font-mono tabular-nums text-xs font-semibold ${
                      result.sslData?.isExpired
                        ? 'text-rose-400'
                        : result.sslData?.daysRemaining !== null && result.sslData?.daysRemaining < 14
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {result.sslData?.daysRemaining !== null && result.sslData?.daysRemaining !== undefined
                      ? `${result.sslData.daysRemaining} days`
                      : 'Unavailable'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 border-b border-white/[0.05] text-sm">
                  <span className="text-slate-400">Protocol &amp; Cipher</span>
                  <span className="font-mono text-xs text-slate-200 truncate max-w-[240px]">
                    {result.sslData?.protocol ? `${result.sslData.protocol} · ${result.sslData.cipher}` : 'Unavailable'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4 py-2 text-sm">
                  <span className="text-slate-400">Hostname SAN Match</span>
                  <span className={`font-mono text-xs font-semibold ${
                    result.sslData?.sanMatch === false ? 'text-rose-400' : 'text-emerald-400'
                  }`}>
                    {result.sslData?.sanMatch === true
                      ? 'VERIFIED'
                      : result.sslData?.sanMatch === false
                      ? 'MISMATCH'
                      : 'N/A'}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Redirect Chain Panel */}
          {redirectChain.length > 1 && (
            <div className="soc-panel overflow-hidden">
              <div className="soc-panel-header">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <GitFork className="w-4 h-4 text-emerald-400" />
                  <span>HTTP Redirect Chain ({redirectChain.length - 1} hops)</span>
                </h3>
              </div>
              <div className="p-5 space-y-2">
                {redirectChain.map((hop, idx) => {
                  const hopUrl = typeof hop === 'string' ? hop : hop.url;
                  const hopStatus = typeof hop === 'object' && hop.status ? hop.status : 'HOP';
                  const stepNum = typeof hop === 'object' && hop.step ? hop.step : idx + 1;
                  return (
                    <div
                      key={idx}
                      className="flex items-center gap-3 p-2.5 rounded-md bg-[#07090D] border border-white/[0.06] text-xs font-mono"
                    >
                      <span className="px-2 py-0.5 rounded bg-[#131922] border border-white/[0.08] text-emerald-400 font-semibold shrink-0">
                        #{stepNum} &middot; {hopStatus}
                      </span>
                      <span className="text-slate-200 break-all">{hopUrl}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Tabbed Forensic Details */}
          <div className="soc-panel overflow-hidden">
            <div className="flex items-center gap-1 p-2 border-b border-white/[0.07] bg-[#131922] overflow-x-auto no-scrollbar">
              {[
                { id: 'threats', label: `Threat Heuristics (${result.breakdown?.length || 0})`, icon: ShieldAlert },
                { id: 'dns', label: 'DNS Records', icon: Server },
                { id: 'ssl', label: 'Certificate Details', icon: Lock },
                { id: 'headers', label: 'Security Headers', icon: FileText },
              ].map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`h-8 px-3 rounded-md text-xs font-medium inline-flex items-center gap-2 shrink-0 transition-colors ${
                      active
                        ? 'bg-[#07090D] text-white border border-white/[0.09]'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-white/[0.03]'
                    }`}
                  >
                    <Icon className={`w-3.5 h-3.5 ${active ? 'text-emerald-400' : 'text-slate-500'}`} />
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>

            <div className="p-6">
              {activeTab === 'threats' && (
                <div className="space-y-6">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-2.5">
                      <div className="flex justify-between items-center text-xs">
                        <span className="font-medium text-slate-300">Hostname Shannon Entropy H(X)</span>
                        <span className="font-mono tabular-nums font-semibold text-amber-400">
                          {result.entropy?.toFixed(3)}
                        </span>
                      </div>
                      <div className="w-full bg-[#131922] rounded-full h-1.5 overflow-hidden">
                        <div
                          className="bg-amber-400 h-full rounded-full transition-all"
                          style={{ width: `${Math.min((result.entropy / 5) * 100, 100)}%` }}
                        />
                      </div>
                      <p className="text-xs text-slate-500">Values above 3.8 indicate elevated lexical randomness (DGA).</p>
                    </div>

                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] flex items-center justify-between gap-4">
                      <div>
                        <span className="text-xs font-medium text-slate-300 block">Homograph / Unicode Check</span>
                        <p className="text-xs text-slate-500 mt-0.5">
                          Detects punycode labels and mixed-script Unicode confusables
                        </p>
                      </div>
                      <SeverityBadge
                        level={result.isHomograph ? 'CRITICAL' : 'CLEAN'}
                        label={result.isHomograph ? 'DETECTED' : 'CLEAR'}
                      />
                    </div>
                  </div>

                  <div>
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                      Identified Risk Factors
                    </h4>
                    {!result.breakdown?.length ? (
                      <div className="p-4 rounded-md bg-emerald-500/5 border border-emerald-500/20 text-xs text-emerald-400 flex items-center gap-2">
                        <CheckCircle2 className="w-4 h-4 shrink-0" />
                        <span>No malicious heuristics or threat indicators identified.</span>
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {result.breakdown.map((b, i) => (
                          <div
                            key={i}
                            className="flex items-center justify-between gap-4 p-3 rounded-md bg-[#07090D] border border-white/[0.06] text-xs"
                          >
                            <span className="text-slate-200">{b.factor}</span>
                            <span className="font-mono tabular-nums font-semibold text-rose-400 shrink-0">
                              {b.value}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {activeTab === 'dns' && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-1">
                      <span className="text-xs text-slate-400 block">SPF Policy</span>
                      <span className={`font-mono text-xs font-semibold ${result.dnsData?.spf?.hasSpf ? 'text-emerald-400' : 'text-slate-500'}`}>
                        {result.dnsData?.spf?.hasSpf ? 'Configured' : 'Not Found'}
                      </span>
                      {result.dnsData?.spf?.record && (
                        <p className="font-mono text-[11px] text-slate-400 break-all pt-1">{result.dnsData.spf.record}</p>
                      )}
                    </div>

                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-1">
                      <span className="text-xs text-slate-400 block">DMARC Policy</span>
                      <span className={`font-mono text-xs font-semibold ${result.dnsData?.dmarc?.hasDmarc ? 'text-emerald-400' : 'text-slate-500'}`}>
                        {result.dnsData?.dmarc?.hasDmarc
                          ? `Enforced (${result.dnsData.dmarc.policy || 'valid'})`
                          : 'Not Found'}
                      </span>
                      {result.dnsData?.dmarc?.record && (
                        <p className="font-mono text-[11px] text-slate-400 break-all pt-1">{result.dnsData.dmarc.record}</p>
                      )}
                    </div>

                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-1">
                      <span className="text-xs text-slate-400 block">CAA Records</span>
                      <span className={`font-mono text-xs font-semibold ${result.dnsData?.caa?.hasCaa ? 'text-emerald-400' : 'text-slate-500'}`}>
                        {result.dnsData?.caa?.hasCaa ? result.dnsData.caa.records.join(', ') : 'Not Restricted'}
                      </span>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07]">
                      <span className="text-xs text-slate-400 block mb-2">A Records (IPv4)</span>
                      {result.dnsData?.aRecords?.length > 0 ? (
                        <div className="space-y-1 font-mono text-xs text-slate-200 tabular-nums">
                          {result.dnsData.aRecords.map((ip, i) => (
                            <div key={i}>{ip}</div>
                          ))}
                        </div>
                      ) : (
                        <span className="font-mono text-xs text-slate-500">None resolved</span>
                      )}
                    </div>

                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07]">
                      <span className="text-xs text-slate-400 block mb-2">Mail Exchange (MX)</span>
                      {result.dnsData?.mxRecords?.length > 0 ? (
                        <div className="space-y-1 font-mono text-xs text-slate-200">
                          {result.dnsData.mxRecords.map((mx, i) => (
                            <div key={i} className="truncate">{mx}</div>
                          ))}
                        </div>
                      ) : (
                        <span className="font-mono text-xs text-slate-500">No MX records</span>
                      )}
                    </div>

                    <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07]">
                      <span className="text-xs text-slate-400 block mb-2">Authoritative NS</span>
                      {result.dnsData?.nsRecords?.length > 0 ? (
                        <div className="space-y-1 font-mono text-xs text-slate-200">
                          {result.dnsData.nsRecords.map((ns, i) => (
                            <div key={i} className="truncate">{ns}</div>
                          ))}
                        </div>
                      ) : (
                        <span className="font-mono text-xs text-slate-500">None detected</span>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {activeTab === 'ssl' && (
                <div>
                  {result.sslData?.hasSSL ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-1">
                        <span className="text-xs text-slate-400 block">Certificate Issuer (CA)</span>
                        <span className="font-mono text-sm font-semibold text-white">{result.sslData.issuer}</span>
                      </div>

                      <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-1">
                        <span className="text-xs text-slate-400 block">Subject &amp; Chain Trust</span>
                        <span className="font-mono text-sm font-semibold text-white block">{result.sslData.subject}</span>
                        <span className={`font-mono text-xs ${result.sslData.valid ? 'text-emerald-400' : 'text-rose-400'}`}>
                          {result.sslData.valid
                            ? 'Trusted CA Chain'
                            : result.sslData.selfSigned
                            ? 'Self-Signed / Untrusted Chain'
                            : result.sslData.authorizationError || 'Untrusted'}
                        </span>
                      </div>

                      <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-1">
                        <span className="text-xs text-slate-400 block">Valid Window</span>
                        <span className="font-mono tabular-nums text-xs text-slate-200">
                          {formatIsoDate(result.sslData.validFrom)} &rarr; {formatIsoDate(result.sslData.validTo)}
                        </span>
                      </div>

                      <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] space-y-1">
                        <span className="text-xs text-slate-400 block">Protocol &amp; SAN Coverage</span>
                        <span className="font-mono text-xs text-slate-200 block">
                          {result.sslData.protocol} ({result.sslData.cipher})
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div className="p-4 rounded-md bg-rose-500/10 border border-rose-500/25 text-rose-300 text-xs">
                      <p className="font-semibold">No Valid TLS/SSL Certificate Presented</p>
                      <p className="font-mono text-rose-300/80 mt-1">
                        {result.sslData?.error || 'Target does not support encrypted HTTPS connections.'}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'headers' && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] flex items-center justify-between">
                    <span className="text-xs text-slate-400">HTTP Response Code</span>
                    <span className="font-mono tabular-nums text-sm font-semibold text-white">
                      {result.headersData?.statusCode || 'Offline'}
                    </span>
                  </div>

                  <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] flex items-center justify-between">
                    <span className="text-xs text-slate-400">Server Banner</span>
                    <span className="font-mono text-xs font-semibold text-slate-200">
                      {result.headersData?.server || 'Hidden'}
                    </span>
                  </div>

                  <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] flex items-center justify-between">
                    <span className="text-xs text-slate-400">Strict-Transport-Security (HSTS)</span>
                    <span className={`font-mono text-xs font-semibold ${result.headersData?.securityHeaders?.hsts ? 'text-emerald-400' : 'text-slate-500'}`}>
                      {result.headersData?.securityHeaders?.hsts ? 'ENFORCED' : 'ABSENT'}
                    </span>
                  </div>

                  <div className="p-4 rounded-md bg-[#07090D] border border-white/[0.07] flex items-center justify-between">
                    <span className="text-xs text-slate-400">Content-Security-Policy (CSP)</span>
                    <span className={`font-mono text-xs font-semibold ${result.headersData?.securityHeaders?.csp ? 'text-emerald-400' : 'text-slate-500'}`}>
                      {result.headersData?.securityHeaders?.csp ? 'ENABLED' : 'ABSENT'}
                    </span>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
