import React, { useState, useMemo, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Layers, Upload, Play, Square, Download, Printer,
  FileJson, ExternalLink, Loader2, ArrowUpDown, XCircle, Filter
} from 'lucide-react';
import { api } from '../utils/api';
import { sanitizeCsvCell } from '../utils/csv';

const MAX_BATCH = 50;

function parseUrlsFromText(rawText) {
  return Array.from(
    new Set(
      rawText
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
    )
  );
}

function extractCsvColumnOne(content) {
  const urls = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw) continue;

    // Extract first CSV column safely (handles quoted first column)
    let firstCol = '';
    if (raw.startsWith('"')) {
      const endQuote = raw.indexOf('"', 1);
      firstCol = endQuote > 1 ? raw.slice(1, endQuote) : raw.slice(1);
    } else {
      firstCol = raw.split(',')[0];
    }

    const cleaned = firstCol.trim().replace(/^["']|["']$/g, '');
    if (!cleaned) continue;

    // Skip generic header row like "url" or "domain" on line 0
    if (i === 0 && !cleaned.includes('.') && /^(url|urls|link|links|domain|target)$/i.test(cleaned)) {
      continue;
    }

    urls.push(cleaned);
  }

  return Array.from(new Set(urls));
}

export default function BulkScanner() {
  const [rawInput, setRawInput] = useState(
    'https://github.com\nhttps://cloudflare.com\nhttps://signin-auth-secure-paypal.xyz\nhttp://crypto-wallet-auth.top'
  );
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0, currentUrl: '' });
  const [results, setResults] = useState([]);
  const [doneSummary, setDoneSummary] = useState(null);
  const [error, setError] = useState(null);
  const [filterMode, setFilterMode] = useState('ALL');
  const [sortBy, setSortBy] = useState('index'); // index | score_desc | score_asc
  const abortControllerRef = useRef(null);
  const navigate = useNavigate();

  const parsedUrls = useMemo(() => parseUrlsFromText(rawInput), [rawInput]);
  const exceedsLimit = parsedUrls.length > MAX_BATCH;

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);

    try {
      const text = await file.text();
      const extracted = file.name.toLowerCase().endsWith('.csv')
        ? extractCsvColumnOne(text)
        : parseUrlsFromText(text);
      setRawInput(extracted.join('\n'));
    } catch {
      setError('Could not read uploaded file.');
    } finally {
      e.target.value = '';
    }
  };

  const handleStartBatch = async () => {
    if (parsedUrls.length === 0 || exceedsLimit || running) return;

    setError(null);
    setResults([]);
    setDoneSummary(null);
    setProgress({ completed: 0, total: parsedUrls.length, currentUrl: '' });
    setRunning(true);

    const controller = new AbortController();
    abortControllerRef.current = controller;

    try {
      await api.bulkScanStream(parsedUrls, {
        signal: controller.signal,
        onProgress: (p) => setProgress(p),
        onResult: (item) => {
          setResults((prev) => [...prev, item]);
        },
        onDone: (summaryPayload) => {
          setDoneSummary(summaryPayload);
        }
      });
    } catch (err) {
      if (err.name !== 'AbortError') {
        setError(err.message || 'Bulk scan failed.');
      }
    } finally {
      setRunning(false);
      abortControllerRef.current = null;
    }
  };

  const handleCancelBatch = () => {
    abortControllerRef.current?.abort();
    setRunning(false);
  };

  const filteredAndSortedResults = useMemo(() => {
    const filtered = results.filter((r) => {
      if (filterMode === 'ALL') return true;
      if (filterMode === 'FAILED') return Boolean(r.error);
      if (!r.scan) return false;
      if (filterMode === 'CRITICAL_HIGH') return r.scan.riskLevel === 'CRITICAL' || r.scan.riskLevel === 'HIGH';
      if (filterMode === 'SUSPICIOUS') return r.scan.riskLevel === 'SUSPICIOUS';
      if (filterMode === 'CLEAN') return r.scan.riskLevel === 'CLEAN' || r.scan.riskLevel === 'LOW';
      return true;
    });

    const sorted = [...filtered];
    if (sortBy === 'score_desc') {
      sorted.sort((a, b) => (b.scan?.score ?? -1) - (a.scan?.score ?? -1));
    } else if (sortBy === 'score_asc') {
      sorted.sort((a, b) => (a.scan?.score ?? 999) - (b.scan?.score ?? 999));
    } else {
      sorted.sort((a, b) => a.index - b.index);
    }

    return sorted;
  }, [results, filterMode, sortBy]);

  const exportJson = () => {
    if (results.length === 0) return;
    const blob = new Blob([JSON.stringify(results, null, 2)], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `linkshield_bulk_report_${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  const exportCsv = () => {
    if (results.length === 0) return;
    const headers = ['URL', 'Hostname', 'Score', 'Risk Level', 'Resolved IP', 'Entropy', 'Domain Age (Days)', 'Error'];
    const rows = results.map((r) => [
      sanitizeCsvCell(r.url),
      sanitizeCsvCell(r.scan?.hostname || ''),
      sanitizeCsvCell(r.scan?.score ?? ''),
      sanitizeCsvCell(r.scan?.riskLevel || (r.error ? 'ERROR' : '')),
      sanitizeCsvCell(r.scan?.ip || ''),
      sanitizeCsvCell(r.scan?.entropy !== undefined ? r.scan.entropy.toFixed(3) : ''),
      sanitizeCsvCell(r.scan?.rdapData?.domainAgeDays ?? ''),
      sanitizeCsvCell(r.error || '')
    ]);

    const csvContent = [headers.map(sanitizeCsvCell).join(','), ...rows.map((row) => row.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `linkshield_bulk_report_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  const getRiskPill = (level) => {
    if (level === 'CRITICAL' || level === 'HIGH') return 'badge-critical';
    if (level === 'SUSPICIOUS') return 'badge-suspicious';
    return 'badge-clean';
  };

  const pct = progress.total > 0 ? Math.round((progress.completed / progress.total) * 100) : 0;

  return (
    <div className="space-y-6">
      {/* Input Card */}
      <div className="panel p-6 space-y-4 print:hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              <Layers className="w-5 h-5 text-emerald-400" />
              Bulk Forensic URL Scanner
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Scan up to 50 URLs concurrently with live Server-Sent Events (SSE) progress streaming and forensic exports.
            </p>
          </div>

          <label className="inline-flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold rounded-xl border border-slate-700 cursor-pointer transition-colors shrink-0">
            <Upload className="w-3.5 h-3.5 text-emerald-400" />
            <span>Import .txt / .csv</span>
            <input type="file" accept=".txt,.csv,text/plain,text/csv" onChange={handleFileUpload} className="hidden" />
          </label>
        </div>

        <textarea
          rows={6}
          disabled={running}
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          placeholder="Paste one URL per line (max 50 unique URLs)..."
          className="w-full bg-slate-950/90 border border-slate-800 rounded-xl p-4 text-xs text-slate-100 placeholder:text-slate-500 font-mono focus:outline-none focus:border-emerald-500/60 disabled:opacity-60"
        />

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs font-mono">
            <span className={exceedsLimit ? 'text-rose-400 font-bold' : 'text-slate-400'}>
              {parsedUrls.length} / {MAX_BATCH} unique URLs queued
            </span>
            {exceedsLimit && (
              <span className="text-rose-400 text-[11px]">Batch limit exceeded — trim to 50 or fewer URLs.</span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {running ? (
              <button
                type="button"
                onClick={handleCancelBatch}
                className="px-5 py-2.5 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 font-bold text-xs rounded-xl flex items-center gap-2"
              >
                <Square className="w-3.5 h-3.5" />
                Stop Stream
              </button>
            ) : (
              <button
                type="button"
                disabled={parsedUrls.length === 0 || exceedsLimit}
                onClick={handleStartBatch}
                className="px-5 py-2.5 bg-emerald-500 hover:bg-emerald-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 font-bold text-xs rounded-xl flex items-center gap-2 shadow-sm transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                Run Bulk Scan
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono">
            <XCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Live Progress Bar & Export Toolbar */}
      {(running || results.length > 0) && (
        <div className="panel p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs font-mono">
                {running && <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-400" />}
                <span className="font-bold text-white">
                  Scanned {progress.completed} / {progress.total || results.length} ({pct}%)
                </span>
                {running && progress.currentUrl && (
                  <span className="text-slate-400 truncate max-w-xs hidden sm:inline">
                    &bull; {progress.currentUrl}
                  </span>
                )}
              </div>
              {doneSummary && (
                <div className="flex flex-wrap gap-3 text-[11px] font-mono text-slate-400">
                  <span className="text-emerald-400">Clean: {doneSummary.summary?.clean ?? 0}</span>
                  <span className="text-amber-400">Suspicious: {doneSummary.summary?.suspicious ?? 0}</span>
                  <span className="text-rose-400">High/Critical: {doneSummary.summary?.highOrCritical ?? 0}</span>
                  <span>Failed: {doneSummary.failed ?? 0}</span>
                </div>
              )}
            </div>

            {results.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 print:hidden">
                <button
                  onClick={exportJson}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg border border-slate-700"
                >
                  <FileJson className="w-3.5 h-3.5" />
                  Export JSON
                </button>
                <button
                  onClick={exportCsv}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg border border-slate-700"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export CSV
                </button>
                <button
                  onClick={() => window.print()}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-400 text-xs font-medium rounded-lg border border-emerald-500/30"
                >
                  <Printer className="w-3.5 h-3.5" />
                  Print / Save PDF
                </button>
              </div>
            )}
          </div>

          <div className="w-full bg-slate-950 rounded-full h-2.5 overflow-hidden border border-slate-800">
            <div
              className="bg-emerald-500 h-full transition-all duration-300"
              style={{ width: `${pct}%` }}
            />
          </div>
        </div>
      )}

      {/* Results Table */}
      {results.length > 0 && (
        <div className="panel overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 print:hidden">
            <div className="flex items-center gap-1 bg-slate-950/80 p-1 rounded-lg border border-slate-800 overflow-x-auto">
              <Filter className="w-3.5 h-3.5 text-slate-400 ml-2 mr-1" />
              {[
                { key: 'ALL', label: 'All' },
                { key: 'CRITICAL_HIGH', label: 'High / Critical' },
                { key: 'SUSPICIOUS', label: 'Suspicious' },
                { key: 'CLEAN', label: 'Clean' },
                { key: 'FAILED', label: 'Blocked / Failed' }
              ].map((tab) => (
                <button
                  key={tab.key}
                  onClick={() => setFilterMode(tab.key)}
                  className={`px-2.5 py-1 text-xs font-mono rounded-md transition-colors ${
                    filterMode === tab.key ? 'bg-slate-800 text-white font-semibold' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <button
              onClick={() => setSortBy((s) => (s === 'score_desc' ? 'score_asc' : s === 'score_asc' ? 'index' : 'score_desc'))}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-300 text-xs font-mono rounded-lg border border-slate-800 self-start sm:self-auto"
            >
              <ArrowUpDown className="w-3.5 h-3.5 text-emerald-400" />
              Sort: {sortBy === 'score_desc' ? 'Highest Risk' : sortBy === 'score_asc' ? 'Lowest Risk' : 'Input Order'}
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/80 text-slate-400 font-mono uppercase text-[11px] border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4">Target URL</th>
                  <th className="py-3 px-4">Verdict</th>
                  <th className="py-3 px-4">Score</th>
                  <th className="py-3 px-4">IP / RDAP Age</th>
                  <th className="py-3 px-4 print:hidden text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filteredAndSortedResults.map((row) => (
                  <tr key={`${row.index}-${row.url}`} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono text-slate-200 max-w-xs truncate" title={row.url}>
                      {row.url}
                      {row.error && (
                        <span className="block text-[10px] text-rose-400 mt-0.5">{row.error}</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono">
                      {row.scan ? (
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${getRiskPill(row.scan.riskLevel)}`}>
                          {row.scan.riskLevel}
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold border badge-critical">ERROR</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono font-bold">
                      {row.scan ? (
                        <span className={row.scan.score >= 50 ? 'text-rose-400' : row.scan.score >= 25 ? 'text-amber-400' : 'text-emerald-400'}>
                          {row.scan.score}/100
                        </span>
                      ) : '—'}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400">
                      <div>{row.scan?.ip || '—'}</div>
                      {row.scan?.rdapData?.domainAgeDays !== null && row.scan?.rdapData?.domainAgeDays !== undefined && (
                        <span className="text-[10px] text-slate-500">{row.scan.rdapData.domainAgeDays}d old</span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right print:hidden">
                      <button
                        onClick={() => navigate(`/scanner?url=${encodeURIComponent(row.url)}`)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-xs"
                      >
                        Inspect
                        <ExternalLink className="w-3 h-3" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
