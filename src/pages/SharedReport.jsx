import React, { useEffect, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  Shield, Printer, ArrowLeft, Loader2, XCircle,
  CheckCircle2, Radar, Calendar, ShieldAlert, GitFork
} from 'lucide-react';
import { api } from '../utils/api';

function getScoreBadge(score) {
  if (score >= 75) return { color: 'text-rose-400 bg-rose-500/10 border-rose-500/30', label: 'CRITICAL THREAT' };
  if (score >= 50) return { color: 'text-rose-400 bg-rose-500/10 border-rose-500/30', label: 'HIGH RISK' };
  if (score >= 25) return { color: 'text-amber-400 bg-amber-500/10 border-amber-500/30', label: 'SUSPICIOUS' };
  return { color: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30', label: 'CLEAN & SAFE' };
}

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
      <div className="min-h-[60vh] flex flex-col items-center justify-center gap-3 text-slate-400 font-mono text-xs">
        <Loader2 className="w-6 h-6 animate-spin text-emerald-400" />
        <span>Loading Shared Forensic Threat Report...</span>
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="max-w-lg mx-auto py-16 text-center space-y-4">
        <div className="inline-flex p-3 rounded-2xl bg-rose-500/10 border border-rose-500/20 text-rose-400">
          <XCircle className="w-8 h-8" />
        </div>
        <h1 className="text-xl font-bold text-white">Report Unavailable</h1>
        <p className="text-xs text-slate-400">{error || 'This link may be invalid or its owner disabled public sharing.'}</p>
        <Link to="/" className="inline-flex items-center gap-2 px-4 py-2 bg-emerald-500 text-slate-950 font-bold text-xs rounded-xl">
          <ArrowLeft className="w-4 h-4" />
          Go to Live Scanner
        </Link>
      </div>
    );
  }

  const badge = getScoreBadge(report.score);
  const redirectChain = Array.isArray(report.redirectChain) ? report.redirectChain : [];

  return (
    <div className="max-w-5xl mx-auto space-y-6 pb-12">
      {/* Header Bar */}
      <div className="flex items-center justify-between gap-4 print:hidden">
        <Link to="/" className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-emerald-400">
          <ArrowLeft className="w-4 h-4" />
          Back to LinkShield
        </Link>
        <button
          onClick={() => window.print()}
          className="inline-flex items-center gap-1.5 px-4 py-2 bg-emerald-500 hover:bg-emerald-600 text-slate-950 text-xs font-bold rounded-xl shadow-sm"
        >
          <Printer className="w-4 h-4" />
          Print / Save PDF
        </button>
      </div>

      {/* Verdict Banner */}
      <div className="panel p-6 sm:p-8 border-slate-800 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5 text-xs font-mono">
              <span className="inline-flex items-center gap-1.5 text-emerald-400 font-bold">
                <Shield className="w-4 h-4" />
                LINKSHIELD FORENSIC REPORT
              </span>
              <span className={`px-3 py-0.5 rounded-full font-bold border ${badge.color}`}>
                {badge.label}
              </span>
            </div>

            <h1 className="text-lg sm:text-xl font-bold text-white font-mono break-all">
              {report.url}
            </h1>

            <div className="flex flex-wrap gap-4 text-xs font-mono text-slate-400">
              <span>Host: <strong className="text-slate-200">{report.hostname}</strong></span>
              <span>IP: <strong className="text-slate-200">{report.ip || 'Unresolved'}</strong></span>
              <span>Entropy: <strong className="text-amber-400">{report.entropy?.toFixed(3)} H(X)</strong></span>
              <span>Scanned: <strong className="text-slate-200">{new Date(report.timestamp).toLocaleString()}</strong></span>
            </div>
          </div>

          <div className="flex flex-col items-center justify-center p-4 rounded-xl bg-slate-950/80 border border-slate-800 min-w-[120px] shrink-0">
            <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider">Threat Score</span>
            <span className={`text-3xl font-black font-mono mt-0.5 ${
              report.score >= 50 ? 'text-rose-400' : report.score >= 25 ? 'text-amber-400' : 'text-emerald-400'
            }`}>
              {report.score}
              <span className="text-xs text-slate-500 font-normal">/100</span>
            </span>
          </div>
        </div>
      </div>

      {/* Telemetry Summary Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Threat Feeds */}
        <div className="panel p-5 space-y-2 border-slate-800 text-xs font-mono">
          <div className="flex items-center gap-2 font-sans font-bold text-white pb-2 border-b border-slate-800">
            <Radar className="w-4 h-4 text-emerald-400" />
            External Threat Feeds
          </div>
          {report.threatFeedsData?.feeds ? (
            Object.entries(report.threatFeedsData.feeds).map(([k, v]) => (
              <div key={k} className="flex justify-between py-0.5">
                <span className="text-slate-400">{k}</span>
                <span className={v.status === 'matched' ? 'text-rose-400 font-bold' : 'text-slate-200'}>
                  {String(v.status).toUpperCase()}
                </span>
              </div>
            ))
          ) : (
            <span className="text-slate-500">Not recorded</span>
          )}
        </div>

        {/* RDAP Domain Age */}
        <div className="panel p-5 space-y-2 border-slate-800 text-xs font-mono">
          <div className="flex items-center gap-2 font-sans font-bold text-white pb-2 border-b border-slate-800">
            <Calendar className="w-4 h-4 text-sky-400" />
            RDAP Domain Age
          </div>
          <div className="flex justify-between"><span className="text-slate-400">Age:</span><span className="text-slate-200">{report.rdapData?.domainAgeDays ?? 'N/A'} days</span></div>
          <div className="flex justify-between"><span className="text-slate-400">Registrar:</span><span className="text-slate-200 truncate max-w-[160px]">{report.rdapData?.registrar || 'N/A'}</span></div>
          <div className="flex justify-between"><span className="text-slate-400">SSL Issuer:</span><span className="text-slate-200 truncate max-w-[160px]">{report.sslData?.issuer || 'None'}</span></div>
        </div>

        {/* DNS & HTML Content Signals */}
        <div className="panel p-5 space-y-2 border-slate-800 text-xs font-mono">
          <div className="flex items-center gap-2 font-sans font-bold text-white pb-2 border-b border-slate-800">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            DNS &amp; Content Signals
          </div>
          <div className="flex justify-between"><span className="text-slate-400">SPF / DMARC:</span><span className="text-slate-200">{report.dnsData?.spf?.hasSpf ? 'SPF OK' : 'No SPF'} / {report.dnsData?.dmarc?.hasDmarc ? 'DMARC OK' : 'No DMARC'}</span></div>
          <div className="flex justify-between"><span className="text-slate-400">Password Form:</span><span className={report.contentSignals?.hasPasswordForm ? 'text-rose-400 font-bold' : 'text-slate-200'}>{report.contentSignals?.hasPasswordForm ? 'DETECTED' : 'NO'}</span></div>
          <div className="flex justify-between"><span className="text-slate-400">Title:</span><span className="text-slate-200 truncate max-w-[160px]">{report.contentSignals?.title || 'N/A'}</span></div>
        </div>
      </div>

      {/* Redirect Chain */}
      {redirectChain.length > 1 && (
        <div className="panel p-5 space-y-2 border-slate-800">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2 pb-2 border-b border-slate-800">
            <GitFork className="w-4 h-4 text-sky-400" />
            Redirect Chain ({redirectChain.length - 1} hops)
          </h2>
          {redirectChain.map((hop, idx) => (
            <div key={idx} className="text-xs font-mono text-slate-300 flex items-center gap-2">
              <span className="text-emerald-400 font-bold">#{hop.step || idx + 1} [{hop.status || 'HOP'}]</span>
              <span className="break-all">{hop.url || hop}</span>
            </div>
          ))}
        </div>
      )}

      {/* Breakdown */}
      <div className="panel p-6 space-y-3 border-slate-800">
        <h2 className="text-xs font-bold uppercase tracking-wider text-slate-400">
          Forensic Risk Breakdown ({report.breakdown?.length || 0})
        </h2>
        {!report.breakdown?.length ? (
          <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/20 text-xs text-emerald-400 font-mono flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4" />
            No malicious heuristics or threat indicators identified.
          </div>
        ) : (
          <div className="space-y-2">
            {report.breakdown.map((b, i) => (
              <div key={i} className="flex items-center justify-between p-3 rounded-lg bg-slate-950/70 border border-slate-800 text-xs">
                <span className="text-slate-200">{b.factor}</span>
                <span className="font-mono font-bold text-rose-400">{b.value}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
