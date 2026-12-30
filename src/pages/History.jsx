import React, { useEffect, useState, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Database, Search, Filter, Trash2, Download,
  ExternalLink, X, RefreshCw, Loader2, Share2, Link2, Check
} from 'lucide-react';
import { api } from '../utils/api';
import { sanitizeCsvCell } from '../utils/csv';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

export default function History() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [filterRisk, setFilterRisk] = useState('ALL');
  const [selectedScan, setSelectedScan] = useState(null);
  const [copiedShareId, setCopiedShareId] = useState(null);
  const requestIdRef = useRef(0);
  const navigate = useNavigate();

  // Debounce search query by 300ms before triggering API request
  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchQuery);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchQuery]);

  const loadScans = useCallback(async (queryText = debouncedSearch) => {
    const currentRequestId = ++requestIdRef.current;
    try {
      setLoading(true);
      const data = await api.getScans({
        q: queryText,
        risk: filterRisk,
      });
      if (currentRequestId === requestIdRef.current) {
        setScans(data);
      }
    } catch (err) {
      if (currentRequestId === requestIdRef.current) {
        console.error('Failed to load scan history:', err);
      }
    } finally {
      if (currentRequestId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [debouncedSearch, filterRisk]);

  useEffect(() => {
    loadScans(debouncedSearch);
  }, [loadScans, debouncedSearch]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setDebouncedSearch(searchQuery);
    loadScans(searchQuery);
  };

  const handleDeleteScan = async (id, e) => {
    e.stopPropagation();
    try {
      await api.deleteScan(id);
      setScans((prev) => prev.filter((s) => s.id !== id));
      if (selectedScan?.id === id) setSelectedScan(null);
    } catch (err) {
      alert(err.message);
    }
  };

  const handleToggleShare = async (scan, e) => {
    e?.stopPropagation();
    try {
      const nextPublic = !scan.isPublic;
      const res = await api.shareScan(scan.id, nextPublic);
      setScans((prev) =>
        prev.map((item) =>
          item.id === scan.id
            ? { ...item, isPublic: res.isPublic, shareToken: res.shareToken }
            : item
        )
      );
      if (selectedScan?.id === scan.id) {
        setSelectedScan((prev) => ({ ...prev, isPublic: res.isPublic, shareToken: res.shareToken }));
      }
      if (res.isPublic && res.sharePath) {
        navigator.clipboard?.writeText(`${window.location.origin}${res.sharePath}`).catch(() => {});
        setCopiedShareId(scan.id);
        setTimeout(() => setCopiedShareId(null), 2000);
      }
    } catch (err) {
      alert(err.message || 'Failed to update share settings');
    }
  };

  const handleCopyShareLink = (scan, e) => {
    e?.stopPropagation();
    if (!scan.shareToken) return;
    navigator.clipboard?.writeText(`${window.location.origin}/report/${scan.shareToken}`).catch(() => {});
    setCopiedShareId(scan.id);
    setTimeout(() => setCopiedShareId(null), 2000);
  };

  const handleClearAll = async () => {
    if (!window.confirm('Are you sure you want to permanently purge all saved scan records?')) return;
    try {
      await api.clearScans();
      setScans([]);
      setSelectedScan(null);
    } catch (err) {
      alert(err.message);
    }
  };

  const exportCSV = () => {
    if (scans.length === 0) return;
    const headers = ['Timestamp', 'URL', 'Hostname', 'Threat Score', 'Risk Level', 'IP Address', 'Entropy'];
    const rows = scans.map((s) => [
      sanitizeCsvCell(new Date(s.timestamp).toISOString()),
      sanitizeCsvCell(s.url),
      sanitizeCsvCell(s.hostname),
      sanitizeCsvCell(s.score),
      sanitizeCsvCell(s.riskLevel),
      sanitizeCsvCell(s.ip || 'Unresolved'),
      sanitizeCsvCell(s.entropy?.toFixed(3) || 'N/A'),
    ]);

    const csvContent = [headers.map(sanitizeCsvCell).join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `linkshield_audit_logs_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Forensic Audit Logs"
        description="User-isolated inspection history with risk breakdowns, CSV exports, and shareable report links."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {scans.length > 0 && (
              <>
                <button onClick={exportCSV} className="soc-btn-secondary h-9 px-3 text-xs">
                  <Download className="w-3.5 h-3.5" />
                  <span>Export CSV</span>
                </button>
                <button
                  onClick={handleClearAll}
                  className="h-9 px-3 bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 text-xs font-medium rounded-md inline-flex items-center gap-1.5 border border-rose-500/25 transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Purge All</span>
                </button>
              </>
            )}
            <button
              onClick={() => loadScans(debouncedSearch)}
              className="soc-btn-secondary h-9 px-3 text-xs"
              title="Refresh logs"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </button>
          </div>
        }
      />

      {/* Aligned Filter & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <form onSubmit={handleSearchSubmit} className="relative flex-1 min-w-[240px] max-w-md">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            placeholder="Search by URL, domain, or IP..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="soc-input h-10 w-full pl-9 pr-3 text-xs font-mono"
          />
        </form>

        <div className="h-10 flex items-center gap-1 bg-[#0D1117] px-1.5 rounded-md border border-white/[0.08] overflow-x-auto no-scrollbar">
          <Filter className="w-3.5 h-3.5 text-slate-500 mx-1.5 shrink-0 hidden sm:inline" />
          {['ALL', 'CRITICAL', 'HIGH', 'SUSPICIOUS', 'LOW', 'CLEAN'].map((risk) => (
            <button
              key={risk}
              onClick={() => setFilterRisk(risk)}
              className={`h-7 px-2.5 text-xs font-medium rounded transition-colors shrink-0 ${
                filterRisk === risk
                  ? 'bg-[#1A2230] text-white border border-white/[0.08]'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {risk}
            </button>
          ))}
        </div>
      </div>

      {/* Audit Logs Data Table */}
      <div className="soc-panel overflow-hidden">
        {loading ? (
          <div className="py-20 flex flex-col items-center justify-center text-slate-400 gap-2">
            <Loader2 className="w-6 h-6 animate-spin text-emerald-400" />
            <span className="text-xs">Loading audit logs...</span>
          </div>
        ) : scans.length === 0 ? (
          <div className="py-20 text-center space-y-2">
            <Database className="w-9 h-9 text-slate-600 mx-auto" />
            <p className="text-sm font-medium text-slate-300">No forensic records found</p>
            <p className="text-xs text-slate-500">Run a scan from the URL Scanner to create persistent audit entries.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#131922] text-[11px] font-medium uppercase tracking-wider text-slate-400 border-b border-white/[0.07]">
                <tr>
                  <th className="px-4 py-3">Target URL</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Scanned At</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05] text-xs">
                {scans.map((scan) => (
                  <tr
                    key={scan.id}
                    onClick={() => setSelectedScan(scan)}
                    className="hover:bg-white/[0.02] cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3 max-w-[380px]">
                      <div className="font-mono font-medium text-white truncate">{scan.url}</div>
                      {scan.breakdown?.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 mt-1">
                          {scan.breakdown.slice(0, 2).map((b, i) => (
                            <span
                              key={i}
                              className="text-[10px] font-mono bg-[#07090D] px-1.5 py-0.5 rounded border border-white/[0.06] text-slate-400"
                            >
                              {b.factor}
                            </span>
                          ))}
                          {scan.breakdown.length > 2 && (
                            <span className="text-[10px] text-slate-500 px-1 py-0.5">
                              +{scan.breakdown.length - 2} more
                            </span>
                          )}
                        </div>
                      )}
                    </td>

                    <td className="px-4 py-3 whitespace-nowrap">
                      <SeverityBadge level={scan.riskLevel} />
                    </td>

                    <td className="px-4 py-3 whitespace-nowrap font-mono tabular-nums font-semibold">
                      <span
                        className={
                          scan.score >= 50
                            ? 'text-rose-400'
                            : scan.score >= 25
                            ? 'text-amber-400'
                            : scan.score > 0
                            ? 'text-sky-400'
                            : 'text-emerald-400'
                        }
                      >
                        {scan.score}/100
                      </span>
                    </td>

                    <td className="px-4 py-3 whitespace-nowrap font-mono tabular-nums text-slate-400">
                      {new Date(scan.timestamp).toLocaleString()}
                    </td>

                    <td className="px-4 py-3 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-1.5">
                        {scan.isPublic && scan.shareToken ? (
                          <>
                            <button
                              onClick={(e) => handleCopyShareLink(scan, e)}
                              className="inline-flex items-center gap-1 px-2.5 h-7 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/25 rounded text-xs font-medium transition-colors"
                              title="Copy public permalink"
                            >
                              {copiedShareId === scan.id ? <Check className="w-3 h-3" /> : <Link2 className="w-3 h-3" />}
                              <span>{copiedShareId === scan.id ? 'Copied' : 'Link'}</span>
                            </button>
                            <button
                              onClick={(e) => handleToggleShare(scan, e)}
                              className="px-2.5 h-7 bg-[#131922] hover:bg-[#1A2230] text-slate-300 border border-white/[0.08] rounded text-xs transition-colors"
                              title="Disable public link"
                            >
                              Unshare
                            </button>
                          </>
                        ) : (
                          <button
                            onClick={(e) => handleToggleShare(scan, e)}
                            className="inline-flex items-center gap-1 px-2.5 h-7 bg-[#131922] hover:bg-[#1A2230] text-slate-300 hover:text-white border border-white/[0.08] rounded text-xs font-medium transition-colors"
                            title="Generate shareable permalink"
                          >
                            <Share2 className="w-3 h-3" />
                            <span>Share</span>
                          </button>
                        )}

                        <button
                          onClick={() => navigate(`/scanner?url=${encodeURIComponent(scan.url)}`)}
                          className="inline-flex items-center gap-1 px-2.5 h-7 bg-[#131922] hover:bg-[#1A2230] text-slate-300 hover:text-white border border-white/[0.08] rounded text-xs font-medium transition-colors"
                        >
                          <span>Inspect</span>
                          <ExternalLink className="w-3 h-3" />
                        </button>

                        <button
                          onClick={(e) => handleDeleteScan(scan.id, e)}
                          className="p-1.5 text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 rounded transition-colors"
                          title="Delete record"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Forensic Detail Modal */}
      {selectedScan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="soc-panel max-w-2xl w-full max-h-[85vh] overflow-y-auto p-6 space-y-5 shadow-2xl">
            <div className="flex items-start justify-between gap-4 pb-4 border-b border-white/[0.07]">
              <div className="min-w-0 space-y-2">
                <SeverityBadge level={selectedScan.riskLevel} />
                <h2 className="text-base font-semibold text-white font-mono break-all">
                  {selectedScan.url}
                </h2>
              </div>
              <button
                onClick={() => setSelectedScan(null)}
                className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-white/[0.05] shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-md bg-[#07090D] border border-white/[0.07]">
                <span className="text-slate-400 block">Threat Score</span>
                <span className="font-mono tabular-nums text-base font-semibold text-white mt-0.5 block">
                  {selectedScan.score} / 100
                </span>
              </div>
              <div className="p-3.5 rounded-md bg-[#07090D] border border-white/[0.07]">
                <span className="text-slate-400 block">Resolved IP</span>
                <span className="font-mono tabular-nums text-base font-semibold text-white mt-0.5 block">
                  {selectedScan.ip || 'Unresolved'}
                </span>
              </div>
              <div className="p-3.5 rounded-md bg-[#07090D] border border-white/[0.07]">
                <span className="text-slate-400 block">Shannon Entropy</span>
                <span className="font-mono tabular-nums text-white font-semibold mt-0.5 block">
                  {selectedScan.entropy?.toFixed(3)} H(X)
                </span>
              </div>
              <div className="p-3.5 rounded-md bg-[#07090D] border border-white/[0.07]">
                <span className="text-slate-400 block">TLS Authority</span>
                <span className="font-mono text-white font-semibold truncate block mt-0.5">
                  {selectedScan.sslData?.issuer || 'None'}
                </span>
              </div>
            </div>

            {selectedScan.breakdown?.length > 0 && (
              <div>
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 block mb-2.5">
                  Identified Indicators
                </span>
                <div className="space-y-1.5">
                  {selectedScan.breakdown.map((b, i) => (
                    <div
                      key={i}
                      className="flex justify-between gap-4 p-2.5 rounded-md bg-[#07090D] text-xs border border-white/[0.06]"
                    >
                      <span className="text-slate-300">{b.factor}</span>
                      <span className="font-mono tabular-nums text-rose-400 font-semibold shrink-0">{b.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="flex flex-wrap justify-end gap-2 pt-4 border-t border-white/[0.07]">
              <button
                onClick={(e) => handleToggleShare(selectedScan, e)}
                className="soc-btn-secondary h-9 text-xs"
              >
                {selectedScan.isPublic ? 'Make Private (Unshare)' : 'Share Public Permalink'}
              </button>
              <button
                onClick={() => {
                  navigate(`/scanner?url=${encodeURIComponent(selectedScan.url)}`);
                  setSelectedScan(null);
                }}
                className="soc-btn-primary h-9 text-xs"
              >
                Re-Inspect in Scanner
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
