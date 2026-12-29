import React, { useEffect, useState, useCallback } from 'react';
import {
  KeyRound, Plus, Trash2, Copy, Check, Code2,
  ExternalLink, AlertTriangle, Loader2
} from 'lucide-react';
import { api } from '../utils/api';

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
    if (!window.confirm('Revoke this API key immediately? Any clients using it will receive HTTP 401.')) return;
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
    navigator.clipboard.writeText(text);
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
      {/* Header Banner */}
      <div className="panel p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <KeyRound className="w-5 h-5 text-emerald-400" />
            Developer REST API &amp; Key Management
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Generate scoped SHA-256 hashed API keys (60 requests/min per key) for CI/CD, SIEM, and automated pipelines.
          </p>
        </div>

        <a
          href="/api/openapi.json"
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold rounded-xl border border-slate-700 shrink-0"
        >
          <span>Download OpenAPI 3.0.3 Spec</span>
          <ExternalLink className="w-3.5 h-3.5 text-emerald-400" />
        </a>
      </div>

      {/* One-Time Key Reveal Card */}
      {revealedKey && (
        <div className="panel p-6 border-amber-500/40 bg-amber-500/5 space-y-3">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1 flex-1 min-w-0">
              <h2 className="text-sm font-bold text-white">
                Copy Your New API Key ({revealedKey.name})
              </h2>
              <p className="text-xs text-amber-200/90">
                Store this secret safely now. LinkShield only stores its SHA-256 digest and cannot show the plaintext key again.
              </p>
              <div className="flex items-center gap-2 pt-2">
                <code className="flex-1 p-3 rounded-lg bg-slate-950 border border-slate-800 text-emerald-400 font-mono text-xs break-all select-all">
                  {revealedKey.key}
                </code>
                <button
                  onClick={() => copyText(revealedKey.key, 'revealed')}
                  className="px-4 py-3 bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold text-xs rounded-lg flex items-center gap-1.5 shrink-0"
                >
                  {copiedId === 'revealed' ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                  {copiedId === 'revealed' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left: Create & List API Keys */}
        <div className="lg:col-span-2 space-y-6">
          <div className="panel p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Create API Key</h2>
              <span className="text-xs font-mono text-slate-400">{activeCount} / 5 active</span>
            </div>

            <form onSubmit={handleCreateKey} className="flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                required
                maxLength={80}
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
                placeholder="Key name (e.g. GitHub Actions Scanner)"
                className="flex-1 bg-slate-950/90 border border-slate-800 rounded-xl py-2.5 px-3.5 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-emerald-500/60"
              />
              <button
                type="submit"
                disabled={creating || !newKeyName.trim() || activeCount >= 5}
                className="px-5 py-2.5 bg-emerald-500 hover:bg-emerald-600 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 font-bold text-xs rounded-xl flex items-center justify-center gap-1.5 shrink-0"
              >
                {creating ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                Generate Key
              </button>
            </form>

            {error && (
              <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono">
                {error}
              </div>
            )}
          </div>

          <div className="panel overflow-hidden">
            <div className="p-4 border-b border-slate-800">
              <h2 className="text-sm font-bold text-white">Issued API Keys</h2>
            </div>

            {loading ? (
              <div className="py-12 flex justify-center text-slate-400">
                <Loader2 className="w-5 h-5 animate-spin text-emerald-400" />
              </div>
            ) : keys.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500 font-mono">
                No API keys created yet.
              </div>
            ) : (
              <div className="divide-y divide-slate-800/80">
                {keys.map((k) => {
                  const isRevoked = Boolean(k.revokedAt);
                  return (
                    <div key={k.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-bold text-white">{k.name}</span>
                          <span className={`text-[10px] font-mono px-2 py-0.5 rounded border font-bold ${
                            isRevoked ? 'badge-critical' : 'badge-clean'
                          }`}>
                            {isRevoked ? 'REVOKED' : 'ACTIVE'}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 flex flex-wrap gap-3">
                          <span>Prefix: {k.keyPrefix}...</span>
                          <span>Created: {new Date(k.createdAt).toLocaleDateString()}</span>
                          <span>Last Used: {k.lastUsedAt ? new Date(k.lastUsedAt).toLocaleString() : 'Never'}</span>
                        </div>
                      </div>

                      {!isRevoked && (
                        <button
                          onClick={() => handleRevokeKey(k.id)}
                          className="self-start sm:self-center flex items-center gap-1.5 px-3 py-1.5 text-xs text-rose-400 hover:bg-rose-500/10 rounded-lg border border-rose-500/20"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          Revoke
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Right: Code Snippets */}
        <div className="panel p-6 space-y-5">
          <div className="pb-3 border-b border-slate-800">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Code2 className="w-4 h-4 text-emerald-400" />
              API Quickstart
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">Authenticate with the X-API-Key header</p>
          </div>

          {[
            { id: 'curl-single', title: 'Single URL Scan (cURL)', code: curlSingle },
            { id: 'curl-bulk', title: 'Bulk URL Scan (cURL)', code: curlBulk },
            { id: 'js-fetch', title: 'JavaScript fetch()', code: jsFetch }
          ].map((snip) => (
            <div key={snip.id} className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-300">{snip.title}</span>
                <button
                  onClick={() => copyText(snip.code, snip.id)}
                  className="text-[11px] font-mono text-emerald-400 hover:text-emerald-300 flex items-center gap-1"
                >
                  {copiedId === snip.id ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copiedId === snip.id ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                {snip.code}
              </pre>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
