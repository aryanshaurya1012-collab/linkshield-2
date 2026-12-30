import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Database, ShieldAlert, Search, ExternalLink, Globe, Loader2
} from 'lucide-react';
import { api } from '../utils/api';
import { RISKY_TLDS, BRAND_TARGETS } from '../utils/engine';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

const BRAND_METADATA = {
  paypal: { label: 'PayPal', category: 'Financial / Payments', risk: 'HIGH' },
  google: { label: 'Google Workspace', category: 'Enterprise SSO', risk: 'CRITICAL' },
  microsoft: { label: 'Microsoft 365', category: 'Enterprise Identity', risk: 'CRITICAL' },
  apple: { label: 'Apple / iCloud', category: 'Identity & Cloud', risk: 'HIGH' },
  netflix: { label: 'Netflix', category: 'Subscription / Billing', risk: 'SUSPICIOUS' },
  amazon: { label: 'Amazon / AWS', category: 'Retail & Cloud', risk: 'HIGH' },
  facebook: { label: 'Facebook / Meta', category: 'Social Engineering', risk: 'SUSPICIOUS' },
  instagram: { label: 'Instagram', category: 'Social Credential Phish', risk: 'SUSPICIOUS' },
  whatsapp: { label: 'WhatsApp', category: 'Messaging Hijack', risk: 'SUSPICIOUS' },
  binance: { label: 'Binance', category: 'Web3 Wallet Drain', risk: 'HIGH' },
  coinbase: { label: 'Coinbase', category: 'Crypto Exchange Auth', risk: 'HIGH' },
  chase: { label: 'Chase Bank', category: 'Financial / Banking', risk: 'CRITICAL' },
  wellsfargo: { label: 'Wells Fargo', category: 'Financial / Banking', risk: 'HIGH' },
  bankofamerica: { label: 'Bank of America', category: 'Financial / Banking', risk: 'CRITICAL' },
};

const TLD_METADATA = {
  '.top': { threat: 'Phishing kits & malware droppers', rating: 'CRITICAL' },
  '.xyz': { threat: 'Typosquatting & fake brand portals', rating: 'HIGH' },
  '.cc': { threat: 'Credential harvesting vectors', rating: 'HIGH' },
  '.click': { threat: 'Adware & malicious redirects', rating: 'SUSPICIOUS' },
  '.bit': { threat: 'Decentralized C2 infrastructure', rating: 'CRITICAL' },
  '.tk': { threat: 'Disposable phishing landing pages', rating: 'HIGH' },
  '.ml': { threat: 'Abused free registry subdomains', rating: 'HIGH' },
  '.ga': { threat: 'Spam & credential redirectors', rating: 'HIGH' },
  '.cf': { threat: 'Short-lived phishing payloads', rating: 'HIGH' },
  '.gq': { threat: 'Brand impersonation kits', rating: 'HIGH' },
};

export default function ThreatIntel() {
  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    loadThreats();
  }, []);

  const loadThreats = async () => {
    try {
      setLoading(true);
      const data = await api.getThreats();
      setThreats(data);
    } catch (err) {
      console.error('Failed to load threat intelligence:', err);
    } finally {
      setLoading(false);
    }
  };

  const watchlistBrands = BRAND_TARGETS.map((brand) => {
    const meta = BRAND_METADATA[brand] || {};
    return {
      id: brand,
      name: meta.label || `${brand.charAt(0).toUpperCase()}${brand.slice(1)}`,
      category: meta.category || 'Enterprise Brand',
      risk: meta.risk || 'HIGH',
    };
  });

  const riskyTldList = RISKY_TLDS.map((tld) => {
    const meta = TLD_METADATA[tld] || {};
    return {
      tld,
      primaryThreat: meta.threat || 'Elevated phishing & spam heuristics',
      rating: meta.rating || 'SUSPICIOUS',
    };
  });

  const filteredThreats = threats.filter((t) =>
    !search.trim() ||
    t.domain.toLowerCase().includes(search.toLowerCase()) ||
    t.threat_type.toLowerCase().includes(search.toLowerCase()) ||
    t.description.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence Registry"
        description="Known indicators of compromise, abused top-level domains, and enterprise brand impersonation signatures."
      />

      {/* Equal KPI Row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="soc-panel p-5 flex flex-col justify-between h-full">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Cataloged Threat IOCs</span>
            <Database className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-3">
            <div className="text-3xl font-semibold font-mono tabular-nums text-white">
              {threats.length}
            </div>
            <p className="text-xs text-slate-400 mt-1">Active domains tracked in registry</p>
          </div>
        </div>

        <div className="soc-panel p-5 flex flex-col justify-between h-full">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Monitored High-Risk TLDs</span>
            <Globe className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-3">
            <div className="text-3xl font-semibold font-mono tabular-nums text-amber-400">
              {RISKY_TLDS.length}
            </div>
            <p className="text-xs text-slate-400 mt-1">Suffixes scored by threat heuristics</p>
          </div>
        </div>

        <div className="soc-panel p-5 flex flex-col justify-between h-full">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Protected Brand Targets</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="mt-3">
            <div className="text-3xl font-semibold font-mono tabular-nums text-rose-400">
              {BRAND_TARGETS.length}
            </div>
            <p className="text-xs text-slate-400 mt-1">Enterprise brands protected from spoofing</p>
          </div>
        </div>
      </div>

      {/* Parallel 2-Column Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: Live Threat IOC Registry Table */}
        <div className="lg:col-span-8 soc-panel flex flex-col overflow-hidden">
          <div className="soc-panel-header min-h-[60px]">
            <div>
              <h2 className="text-sm font-semibold text-white flex items-center gap-2">
                <Database className="w-4 h-4 text-emerald-400" />
                <span>Live Threat IOC Registry</span>
              </h2>
            </div>

            <div className="relative w-full sm:w-56">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                placeholder="Filter IOCs..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="soc-input h-8 w-full pl-8 pr-3 text-xs font-mono"
              />
            </div>
          </div>

          <div className="overflow-x-auto max-h-[520px] overflow-y-auto flex-1">
            {loading ? (
              <div className="py-16 flex flex-col items-center justify-center text-slate-400 gap-2">
                <Loader2 className="w-5 h-5 animate-spin text-emerald-400" />
                <span className="text-xs">Loading threat intelligence feed...</span>
              </div>
            ) : filteredThreats.length === 0 ? (
              <p className="py-12 text-center text-xs text-slate-500">
                No matching threat indicators found.
              </p>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 z-10 bg-[#131922] text-[11px] font-medium uppercase tracking-wider text-slate-400 border-b border-white/[0.07]">
                  <tr>
                    <th className="px-4 py-3">Domain</th>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Category</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05] text-xs">
                  {filteredThreats.map((ioc) => (
                    <tr key={ioc.id} className="hover:bg-white/[0.02] transition-colors">
                      <td className="px-4 py-3 align-top">
                        <div className="font-mono font-medium text-white">{ioc.domain}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{ioc.description}</div>
                      </td>
                      <td className="px-4 py-3 align-top whitespace-nowrap">
                        <SeverityBadge level={ioc.risk_level} />
                      </td>
                      <td className="px-4 py-3 align-top whitespace-nowrap">
                        <span className="font-mono text-[11px] text-slate-300 bg-[#131922] border border-white/[0.07] px-2 py-0.5 rounded">
                          {ioc.threat_type}
                        </span>
                      </td>
                      <td className="px-4 py-3 align-top text-right whitespace-nowrap">
                        <button
                          onClick={() => navigate(`/scanner?url=${encodeURIComponent(`http://${ioc.domain}`)}`)}
                          className="inline-flex items-center gap-1.5 px-2.5 h-7 text-xs font-medium text-slate-300 hover:text-white bg-[#131922] hover:bg-[#1A2230] border border-white/[0.08] rounded transition-colors"
                        >
                          <span>Inspect</span>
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

        {/* Right: Targeted Brand Watchlist */}
        <div className="lg:col-span-4 soc-panel flex flex-col overflow-hidden">
          <div className="soc-panel-header min-h-[60px]">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <span>Targeted Brand Watchlist</span>
            </h2>
            <span className="font-mono tabular-nums text-xs text-slate-400">
              {watchlistBrands.length}
            </span>
          </div>

          <div className="max-h-[520px] overflow-y-auto divide-y divide-white/[0.05] flex-1">
            {watchlistBrands.map((b) => (
              <div
                key={b.id}
                className="px-4 py-3 flex items-center justify-between gap-3 hover:bg-white/[0.02] transition-colors"
              >
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-200 truncate">{b.name}</div>
                  <div className="text-[11px] text-slate-500 truncate">{b.category}</div>
                </div>
                <SeverityBadge level={b.risk} />
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* High-Risk TLD Registry */}
      <div className="soc-panel overflow-hidden">
        <div className="soc-panel-header">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Globe className="w-4 h-4 text-amber-400" />
            <span>Monitored High-Risk TLDs ({riskyTldList.length})</span>
          </h2>
          <span className="text-xs text-slate-400">Canonical heuristic engine suffixes</span>
        </div>

        <div className="p-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {riskyTldList.map((item) => (
            <div
              key={item.tld}
              className="p-3 rounded-md bg-[#07090D] border border-white/[0.07] flex items-center justify-between gap-3"
            >
              <div className="min-w-0">
                <div className="font-mono text-xs font-semibold text-white">{item.tld}</div>
                <div className="text-[11px] text-slate-400 truncate mt-0.5">{item.primaryThreat}</div>
              </div>
              <SeverityBadge level={item.rating} />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
