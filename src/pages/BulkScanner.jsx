import React, { useState, useMemo, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Upload, Play, Square, Download, Printer,
  FileJson, ExternalLink, Loader2, ArrowUpDown, XCircle, Filter
} from 'lucide-react';
import { api } from '../utils/api';
import { sanitizeCsvCell } from '../utils/csv';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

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

    let firstCol = '';
    if (raw.startsWith('"')) {
      const endQuote = raw.indexOf('"', 1);
      firstCol = endQuote > 1 ? raw.slice(1, endQuote) : raw.slice(1);
    } else {
      firstCol = raw.split(',')[0];
    }

    const cleaned = firstCol.trim().replace(/^["']|["']$/g, '');
    if (!cleaned) continue;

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
  const [sortBy, setSortBy] = useState('index');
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
        },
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
      sanitizeCsvCell(r.error || ''),
    ]);

    const csvContent = [headers.map(sanitizeCsvCell).join(','), ...rows.map((row) => row.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `linkshield_bulk_report_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };

  const pct = progress.total > 0 ? Math.round((progress.completed / progress.total) * 100) : 0;

  return (
    <div className="space-y-6">
      <div className="print:hidden">
        <PageHeader
          title="Bulk URL Scanner"
          description="Analyze up to 50 targets concurrently with live Server-Sent Events streaming and structured exports."
          actions={
            <label className="soc-btn-secondary h-10 cursor-pointer shrink-0">
              <Upload className="w-4 h-4 text-emerald-400" />
              <span>Import .txt / .csv</span>
              <input type="file" accept=".txt,.csv,text/plain,text/csv" onChange={handleFileUpload} className="hidden" />
            </label>
          }
        />
      </div>

      {/* Queue Panel */}
      <div className="soc-panel p-5 space-y-4 print:hidden">
        <textarea
          rows={6}
          disabled={running}
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          placeholder="Paste one URL per line (maximum 50 unique targets)..."
          className="w-full bg-[#07090D] border border-white/[0.1] rounded-md p-3.5 text-xs text-slate-100 placeholder:text-slate-500 font-mono focus:outline-none focus:border-emerald-500/70 focus:ring-1 focus:ring-emerald-500/40 disabled:opacity-60"
        />

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className={`font-mono tabular-nums ${exceedsLimit ? 'text-rose-400 font-semibold' : 'text-slate-400'}`}>
              {parsedUrls.length} / {MAX_BATCH} unique URLs queued
            </span>
            {exceedsLimit && (
              <span className="text-rose-400">Batch limit exceeded — reduce queue to 50 URLs or fewer.</span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {running ? (
              <button
                type="button"
                onClick={handleCancelBatch}
                className="h-10 px-4 bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 font-semibold text-sm rounded-md inline-flex items-center gap-2 transition-colors"
              >
                <Square className="w-4 h-4" />
                <span>Stop Stream</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={parsedUrls.length === 0 || exceedsLimit}
                onClick={handleStartBatch}
                className="soc-btn-primary disabled:opacity-50"
              >
                <Play className="w-4 h-4" />
                <span>Run Bulk Scan</span>
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-md bg-rose-500/10 border border-rose-500/25 text-rose-300 text-xs">
            <XCircle className="w-4 h-4 shrink-0" />
            <span className="font-mono">{error}</span>
          </div>
        )}
      </div>

      {/* Live Stream Progress & Export Toolbar */}
      {(running || results.length > 0) && (
        <div className="soc-panel p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs">
                {running && <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-400" />}
                <span className="font-mono tabular-nums font-semibold text-white">
                  Scanned {progress.completed} / {progress.total || results.length} ({pct}%)
                </span>
                {running && progress.currentUrl && (
                  <span className="font-mono text-slate-400 truncate max-w-xs hidden sm:inline">
                    &middot; {progress.currentUrl}
                  </span>
                )}
              </div>
              {doneSummary && (
                <div className="flex flex-wrap gap-4 text-xs font-mono tabular-nums text-slate-400">
                  <span className="text-emerald-400">Clean: {doneSummary.summary?.clean ?? 0}</span>
                  <span className="text-amber-400">Suspicious: {doneSummary.summary?.suspicious ?? 0}</span>
                  <span className="text-rose-400">High/Critical: {doneSummary.summary?.highOrCritical ?? 0}</span>
                  <span>Failed: {doneSummary.failed ?? 0}</span>
                </div>
              )}
            </div>

            {results.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 print:hidden">
                <button onClick={exportJson} className="soc-btn-secondary h-9 px-3 text-xs">
                  <FileJson className="w-3.5 h-3.5" />
                  <span>JSON</span>
                </button>
                <button onClick={exportCsv} className="soc-btn-secondary h-9 px-3 text-xs">
                  <Download className="w-3.5 h-3.5" />
                  <span>CSV</span>
                </button>
                <button onClick={() => window.print()} className="soc-btn-primary h-9 px-3 text-xs">
                  <Printer className="w-3.5 h-3.5" />
                  <span>Print PDF</span>
                </button>
              </div>
            )}
          </div>

          <div className="w-full bg-[#07090D] rounded-full h-2 overflow-hidden border border-white/[0.07]">
            <div
              className="bg-emerald-500 h-full transition-all duration-300"
              style={{ width: `${pct}%` }}
            />
          </div>
        </div>
      )}

      {/* Results Table */}
      {results.length > 0 && (
        <div className="soc-panel overflow-hidden">
          <div className="soc-panel-header flex-wrap print:hidden">
            <div className="flex items-center gap-1 bg-[#07090D] p-1 rounded-md border border-white/[0.08] overflow-x-auto no-scrollbar">
              <Filter className="w-3.5 h-3.5 text-slate-500 mx-1.5 shrink-0" />
              {[
                { key: 'ALL', label: 'All' },
                { key: 'CRITICAL_HIGH', label: 'High / Critical' },
                { key: 'SUSPICIOUS', label: 'Suspicious' },
                { key: 'CLEAN', label: 'Clean' },
                { key: 'FAILED', label: 'Failed' },
              ].map((tab) => (
                <button
                  key={tab.key}
                  onClick={() => setFilterMode(tab.key)}
                  className={`h-7 px-2.5 text-xs font-medium rounded transition-colors shrink-0 ${
                    filterMode === tab.key
                      ? 'bg-[#1A2230] text-white border border-white/[0.08]'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <button
              onClick={() =>
                setSortBy((s) =>
                  s === 'score_desc' ? 'score_asc' : s === 'score_asc' ? 'index' : 'score_desc'
                )
              }
              className="soc-btn-secondary h-9 px-3 text-xs shrink-0"
            >
              <ArrowUpDown className="w-3.5 h-3.5 text-emerald-400" />
              <span>
                Sort:{' '}
                {sortBy === 'score_desc'
                  ? 'Highest Risk'
                  : sortBy === 'score_asc'
                  ? 'Lowest Risk'
                  : 'Input Order'}
              </span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#131922] text-[11px] font-medium uppercase tracking-wider text-slate-400 border-b border-white/[0.07]">
                <tr>
                  <th className="px-4 py-3">Target URL</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">IP / RDAP Age</th>
                  <th className="px-4 py-3 text-right print:hidden">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05] text-xs">
                {filteredAndSortedResults.map((row) => (
                  <tr key={`${row.index}-${row.url}`} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-4 py-3 font-mono text-slate-200 max-w-xs truncate" title={row.url}>
                      {row.url}
                      {row.error && (
                        <span className="block text-[11px] text-rose-400 mt-0.5">{row.error}</span>
                      )}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      {row.scan ? (
                        <SeverityBadge level={row.scan.riskLevel} />
                      ) : (
                        <SeverityBadge level="CRITICAL" label="ERROR" />
                      )}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap font-mono tabular-nums font-semibold">
                      {row.scan ? (
                        <span className={row.scan.score >= 50 ? 'text-rose-400' : row.scan.score >= 25 ? 'text-amber-400' : 'text-emerald-400'}>
                          {row.scan.score}/100
                        </span>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap font-mono tabular-nums text-slate-400">
                      <div>{row.scan?.ip || '—'}</div>
                      {row.scan?.rdapData?.domainAgeDays !== null &&
                        row.scan?.rdapData?.domainAgeDays !== undefined && (
                          <span className="text-[11px] text-slate-500">
                            {row.scan.rdapData.domainAgeDays}d old
                          </span>
                        )}
                    </td>
                    <td className="px-4 py-3 text-right print:hidden whitespace-nowrap">
                      <button
                        onClick={() => navigate(`/scanner?url=${encodeURIComponent(row.url)}`)}
                        className="inline-flex items-center gap-1.5 px-2.5 h-7 bg-[#131922] hover:bg-[#1A2230] text-slate-200 border border-white/[0.08] rounded text-xs font-medium transition-colors"
                      >
                        <span>Inspect</span>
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
