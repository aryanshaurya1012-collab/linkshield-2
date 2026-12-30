import React, { useEffect, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  ShieldCheck, Printer, ArrowLeft, Loader2, XCircle,
  CheckCircle2, Radar, Calendar, ShieldAlert, GitFork
} from 'lucide-react';
import { api } from '../utils/api';
import SeverityBadge from '../components/SeverityBadge';

export default function SharedReport() {
  const { shareToken } = useParams();
  const [state, setState] = useState({ token: null, report: null, error: null });

  useEffect(() => {
    let active = true;
    api.getSharedReport(shareToken)
      .then((data) => {
        if (active) setState({ token: shareToken, report: data, error: null });
      })
      .catch((err) => {
        if (active) setState({ token: shareToken, report: null, error: err.message || 'Shared report not found.' });
      });
    return () => { active = false; };
  }, [shareToken]);

  const loading = state.token !== shareToken;
  const report = state.token === shareToken ? state.report : null;
  const error = state.token === shareToken ? state.error : null;

  if (loading) {
    return (
      <div className="min-h-[60vh] flex flex-col items-center justify-center gap-3 text-slate-400 text-xs">
        <Loader2 className="w-6 h-6 animate-spin text-emerald-400" />
        <span>Loading shared forensic threat report...</span>
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="max-w-lg mx-auto px-4 py-20 text-center space-y-4">
        <div className="inline-flex p-3 rounded-lg bg-rose-500/10 border border-rose-500/20 text-rose-400">
          <XCircle className="w-8 h-8" />
        </div>
        <h1 className="text-xl font-semibold text-white">Report Unavailable</h1>
        <p className="text-sm text-slate-400">
          {error || 'This share link is invalid or its owner disabled public access.'}
        </p>
        <Link to="/" className="soc-btn-primary inline-flex">
          <ArrowLeft className="w-4 h-4" />
          <span>Go to Live Scanner</span>
        </Link>
      </div>
    );
  }

  const redirectChain = Array.isArray(report.redirectChain) ? report.redirectChain : [];

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-8 space-y-6">
      {/* Header Bar */}
      <div className="flex items-center justify-between gap-4 print:hidden">
        <Link to="/" className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white transition-colors">
          <ArrowLeft className="w-4 h-4" />
          <span>Back to LinkShield</span>
        </Link>
        <button onClick={() => window.print()} className="soc-btn-primary">
          <Printer className="w-4 h-4" />
          <span>Print / Save PDF</span>
        </button>
      </div>

      {/* Verdict Banner */}
      <div className="soc-panel p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
                <ShieldCheck className="w-4 h-4" />
                <span>FORENSIC THREAT REPORT</span>
              </span>
              <SeverityBadge level={report.riskLevel} />
            </div>

            <h1 className="text-lg sm:text-xl font-semibold text-white font-mono break-all">
              {report.url}
            </h1>

            <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-400">
              <span>Host: <strong className="font-mono text-slate-200">{report.hostname}</strong></span>
              <span>IP: <strong className="font-mono tabular-nums text-slate-200">{report.ip || 'Unresolved'}</strong></span>
              <span>Entropy: <strong className="font-mono tabular-nums text-amber-400">{report.entropy?.toFixed(3)} H(X)</strong></span>
              <span>Scanned: <strong className="font-mono tabular-nums text-slate-200">{new Date(report.timestamp).toLocaleString()}</strong></span>
            </div>
          </div>

          <div className="px-5 py-3.5 rounded-lg bg-[#07090D] border border-white/[0.08] text-center min-w-[120px] shrink-0">
            <span className="text-[11px] text-slate-500 uppercase tracking-wider font-medium block">
              Threat Score
            </span>
            <span
              className={`text-3xl font-bold font-mono tabular-nums mt-0.5 block ${
                report.score >= 50 ? 'text-rose-400' : report.score >= 25 ? 'text-amber-400' : 'text-emerald-400'
              }`}
            >
              {report.score}
              <span className="text-xs text-slate-500 font-normal">/100</span>
            </span>
          </div>
        </div>
      </div>

      {/* Symmetrical Telemetry Summary Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="soc-panel p-5 h-full flex flex-col justify-between space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white pb-2.5 border-b border-white/[0.07]">
            <Radar className="w-4 h-4 text-emerald-400" />
            <span>External Threat Feeds</span>
          </div>
          <div className="space-y-1.5 text-xs flex-1">
            {report.threatFeedsData?.feeds ? (
              Object.entries(report.threatFeedsData.feeds).map(([k, v]) => (
                <div key={k} className="flex justify-between py-1 border-b border-white/[0.04] last:border-b-0">
                  <span className="text-slate-400">{k}</span>
                  <span className={`font-mono font-semibold ${v.status === 'matched' ? 'text-rose-400' : 'text-slate-200'}`}>
                    {String(v.status).toUpperCase()}
                  </span>
                </div>
              ))
            ) : (
              <span className="text-slate-500">Not recorded</span>
            )}
          </div>
        </div>

        <div className="soc-panel p-5 h-full flex flex-col justify-between space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white pb-2.5 border-b border-white/[0.07]">
            <Calendar className="w-4 h-4 text-emerald-400" />
            <span>RDAP &amp; TLS Authority</span>
          </div>
          <div className="space-y-1.5 text-xs flex-1">
            <div className="flex justify-between py-1 border-b border-white/[0.04]">
              <span className="text-slate-400">Domain Age</span>
              <span className="font-mono tabular-nums text-slate-200">{report.rdapData?.domainAgeDays ?? 'N/A'} days</span>
            </div>
            <div className="flex justify-between py-1 border-b border-white/[0.04] gap-3">
              <span className="text-slate-400 shrink-0">Registrar</span>
              <span className="font-mono text-slate-200 truncate">{report.rdapData?.registrar || 'N/A'}</span>
            </div>
            <div className="flex justify-between py-1 gap-3">
              <span className="text-slate-400 shrink-0">TLS Issuer</span>
              <span className="font-mono text-slate-200 truncate">{report.sslData?.issuer || 'None'}</span>
            </div>
          </div>
        </div>

        <div className="soc-panel p-5 h-full flex flex-col justify-between space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white pb-2.5 border-b border-white/[0.07]">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            <span>DNS &amp; Content Signals</span>
          </div>
          <div className="space-y-1.5 text-xs flex-1">
            <div className="flex justify-between py-1 border-b border-white/[0.04]">
              <span className="text-slate-400">SPF / DMARC</span>
              <span className="font-mono text-slate-200">
                {report.dnsData?.spf?.hasSpf ? 'SPF OK' : 'No SPF'} / {report.dnsData?.dmarc?.hasDmarc ? 'DMARC OK' : 'No DMARC'}
              </span>
            </div>
            <div className="flex justify-between py-1 border-b border-white/[0.04]">
              <span className="text-slate-400">Password Form</span>
              <span className={`font-mono font-semibold ${report.contentSignals?.hasPasswordForm ? 'text-rose-400' : 'text-slate-200'}`}>
                {report.contentSignals?.hasPasswordForm ? 'DETECTED' : 'NO'}
              </span>
            </div>
            <div className="flex justify-between py-1 gap-3">
              <span className="text-slate-400 shrink-0">Page Title</span>
              <span className="font-mono text-slate-200 truncate">{report.contentSignals?.title || 'N/A'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Redirect Chain */}
      {redirectChain.length > 1 && (
        <div className="soc-panel overflow-hidden">
          <div className="soc-panel-header">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <GitFork className="w-4 h-4 text-emerald-400" />
              <span>Redirect Chain ({redirectChain.length - 1} hops)</span>
            </h2>
          </div>
          <div className="p-5 space-y-2">
            {redirectChain.map((hop, idx) => (
              <div key={idx} className="text-xs font-mono text-slate-300 flex items-center gap-2.5">
                <span className="text-emerald-400 font-semibold shrink-0">
                  #{hop.step || idx + 1} [{hop.status || 'HOP'}]
                </span>
                <span className="break-all">{hop.url || hop}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Breakdown */}
      <div className="soc-panel overflow-hidden">
        <div className="soc-panel-header">
          <h2 className="text-sm font-semibold text-white">
            Forensic Risk Breakdown ({report.breakdown?.length || 0})
          </h2>
        </div>
        <div className="p-5">
          {!report.breakdown?.length ? (
            <div className="p-4 rounded-md bg-emerald-500/5 border border-emerald-500/20 text-xs text-emerald-400 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>No malicious heuristics or threat indicators identified.</span>
            </div>
          ) : (
            <div className="space-y-2">
              {report.breakdown.map((b, i) => (
                <div
                  key={i}
                  className="flex items-center justify-between gap-4 p-3 rounded-md bg-[#07090D] border border-white/[0.06] text-xs"
                >
                  <span className="text-slate-200">{b.factor}</span>
                  <span className="font-mono tabular-nums font-semibold text-rose-400 shrink-0">{b.value}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
