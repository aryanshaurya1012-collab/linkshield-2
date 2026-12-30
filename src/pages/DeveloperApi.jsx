import React, { useEffect, useState, useCallback } from 'react';
import {
  Plus, Trash2, Copy, Check, Code2,
  ExternalLink, AlertTriangle, Loader2
} from 'lucide-react';
import { api } from '../utils/api';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

export default function DeveloperApi() {
  const [keys, setKeys] = useState([]);
  const [loading, setLoading] = useState(true);
  const [newKeyName, setNewKeyName] = useState('');
  const [creating, setCreating] = useState(false);
  const [revealedKey, setRevealedKey] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [error, setError] = useState(null);

  const loadKeys = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getApiKeys();
      setKeys(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadKeys();
  }, [loadKeys]);

  const handleCreateKey = async (e) => {
    e.preventDefault();
    const trimmed = newKeyName.trim();
    if (!trimmed) return;

    setError(null);
    setCreating(true);
    try {
      const created = await api.createApiKey(trimmed);
      setRevealedKey(created);
      setNewKeyName('');
      loadKeys();
    } catch (err) {
      setError(err.message || 'Failed to generate API key.');
    } finally {
      setCreating(false);
    }
  };

  const handleRevokeKey = async (id) => {
    if (!window.confirm('Revoke this API key immediately? Clients using it will receive HTTP 401.')) return;
    setError(null);
    try {
      await api.revokeApiKey(id);
      if (revealedKey?.id === id) setRevealedKey(null);
      loadKeys();
    } catch (err) {
      setError(err.message);
    }
  };

  const copyText = (text, id) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const baseOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5173';
  const curlSingle = `curl -X POST "${baseOrigin}/api/scan" \\\n  -H "Content-Type: application/json" \\\n  -H "X-API-Key: ls_live_YOUR_API_KEY" \\\n  -d '{"url": "https://signin-auth-secure-paypal.xyz"}'`;
  const curlBulk = `curl -X POST "${baseOrigin}/api/scan/bulk" \\\n  -H "Content-Type: application/json" \\\n  -H "X-API-Key: ls_live_YOUR_API_KEY" \\\n  -d '{"urls": ["https://github.com", "https://cloudflare.com"]}'`;
  const jsFetch = `const res = await fetch("${baseOrigin}/api/scan", {\n  method: "POST",\n  headers: {\n    "Content-Type": "application/json",\n    "X-API-Key": "ls_live_YOUR_API_KEY"\n  },\n  body: JSON.stringify({ url: "https://github.com" })\n});\nconst report = await res.json();`;

  const activeCount = keys.filter((k) => !k.revokedAt).length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Developer REST API"
        description="Provision SHA-256 hashed API keys (60 requests/min per key) for CI pipelines, SOAR automation, and programmatic scoring."
        actions={
          <a
            href="/api/openapi.json"
            target="_blank"
            rel="noreferrer"
            className="soc-btn-secondary h-10 shrink-0"
          >
            <span>OpenAPI 3.0.3 Spec</span>
            <ExternalLink className="w-3.5 h-3.5 text-emerald-400" />
          </a>
        }
      />

      {/* One-Time Key Reveal Card */}
      {revealedKey && (
        <div className="soc-panel p-5 border-amber-500/35 bg-amber-500/5 space-y-3">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1 flex-1 min-w-0">
              <h2 className="text-sm font-semibold text-white">
                Copy New API Key ({revealedKey.name})
              </h2>
              <p className="text-xs text-amber-200/90">
                Store this token now. Only its SHA-256 hash is retained and the secret key cannot be displayed again.
              </p>
              <div className="flex items-center gap-2 pt-2">
                <code className="flex-1 h-10 flex items-center px-3 rounded-md bg-[#07090D] border border-white/[0.1] text-emerald-400 font-mono text-xs overflow-x-auto select-all">
                  {revealedKey.key}
                </code>
                <button
                  onClick={() => copyText(revealedKey.key, 'revealed')}
                  className="soc-btn-primary h-10 px-4 shrink-0"
                >
                  {copiedId === 'revealed' ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                  <span>{copiedId === 'revealed' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Parallel 12-Col Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left: Key Creation + Keys Table */}
        <div className="lg:col-span-7 space-y-5">
          <div className="soc-panel p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Create API Key</h2>
              <span className="font-mono tabular-nums text-xs text-slate-400">{activeCount} / 5 active</span>
            </div>

            <form onSubmit={handleCreateKey} className="flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                required
                maxLength={80}
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
                placeholder="Key name (e.g. GitHub Actions Scanner)"
                className="soc-input flex-1 text-xs"
              />
              <button
                type="submit"
                disabled={creating || !newKeyName.trim() || activeCount >= 5}
                className="soc-btn-primary px-4 shrink-0 disabled:opacity-50"
              >
                {creating ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                <span>Generate Key</span>
              </button>
            </form>

            {error && (
              <div className="p-3 rounded-md bg-rose-500/10 border border-rose-500/25 text-rose-300 text-xs font-mono">
                {error}
              </div>
            )}
          </div>

          <div className="soc-panel overflow-hidden">
            <div className="soc-panel-header">
              <h2 className="text-sm font-semibold text-white">Issued API Keys</h2>
            </div>

            {loading ? (
              <div className="py-12 flex justify-center">
                <Loader2 className="w-5 h-5 animate-spin text-emerald-400" />
              </div>
            ) : keys.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500">
                No API keys issued yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead className="bg-[#131922] text-[11px] font-medium uppercase tracking-wider text-slate-400 border-b border-white/[0.07]">
                    <tr>
                      <th className="px-4 py-3">Key Name</th>
                      <th className="px-4 py-3">Prefix</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.05] text-xs">
                    {keys.map((k) => {
                      const isRevoked = Boolean(k.revokedAt);
                      return (
                        <tr key={k.id} className="hover:bg-white/[0.02] transition-colors">
                          <td className="px-4 py-3">
                            <div className="font-medium text-white">{k.name}</div>
                            <div className="font-mono tabular-nums text-[11px] text-slate-500 mt-0.5">
                              {k.lastUsedAt ? `Used ${new Date(k.lastUsedAt).toLocaleString()}` : `Created ${new Date(k.createdAt).toLocaleDateString()}`}
                            </div>
                          </td>
                          <td className="px-4 py-3 whitespace-nowrap font-mono text-slate-300">
                            {k.keyPrefix}...
                          </td>
                          <td className="px-4 py-3 whitespace-nowrap">
                            <SeverityBadge level={isRevoked ? 'CRITICAL' : 'CLEAN'} label={isRevoked ? 'REVOKED' : 'ACTIVE'} />
                          </td>
                          <td className="px-4 py-3 text-right whitespace-nowrap">
                            {!isRevoked && (
                              <button
                                onClick={() => handleRevokeKey(k.id)}
                                className="inline-flex items-center gap-1.5 px-2.5 h-7 text-xs text-rose-400 hover:bg-rose-500/10 rounded border border-rose-500/20 transition-colors"
                              >
                                <Trash2 className="w-3 h-3" />
                                <span>Revoke</span>
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Right: Quickstart Snippets */}
        <div className="lg:col-span-5 soc-panel overflow-hidden">
          <div className="soc-panel-header">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Code2 className="w-4 h-4 text-emerald-400" />
              <span>API Quickstart</span>
            </h2>
            <span className="font-mono text-[11px] text-slate-400">Header: X-API-Key</span>
          </div>

          <div className="p-5 space-y-5">
            {[
              { id: 'curl-single', title: 'Single URL Scan (cURL)', code: curlSingle },
              { id: 'curl-bulk', title: 'Bulk URL Scan (cURL)', code: curlBulk },
              { id: 'js-fetch', title: 'JavaScript fetch()', code: jsFetch },
            ].map((snip) => (
              <div key={snip.id} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-300">{snip.title}</span>
                  <button
                    onClick={() => copyText(snip.code, snip.id)}
                    className="text-xs font-medium text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1"
                  >
                    {copiedId === snip.id ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedId === snip.id ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <pre className="p-3 rounded-md bg-[#07090D] border border-white/[0.07] text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                  {snip.code}
                </pre>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
