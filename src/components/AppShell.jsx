import React, { useState } from 'react';
import { NavLink, Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Shield, Search, Layers, Database, Bell,
  LayoutDashboard, History, Code2, Menu, X, ChevronRight
} from 'lucide-react';
import { Show, UserButton } from '@clerk/react';
import { dark } from '@clerk/themes';

const PAGE_TITLES = {
  '/scanner': 'URL Scanner',
  '/bulk': 'Bulk Scanner',
  '/intel': 'Threat Intel',
  '/watchlist': 'Watchlist',
  '/dashboard': 'Dashboard',
  '/history': 'Audit Logs',
  '/developer': 'Developer API',
};

export default function AppShell({ user, isClerkConfigured, unreadAlerts = 0, children }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [quickUrl, setQuickUrl] = useState('');
  const location = useLocation();
  const navigate = useNavigate();

  const navGroups = [
    {
      label: 'ANALYSIS',
      items: [
        { to: '/scanner', label: 'URL Scanner', icon: Search },
        { to: '/bulk', label: 'Bulk Scanner', icon: Layers },
      ],
    },
    {
      label: 'INTELLIGENCE',
      items: [
        { to: '/intel', label: 'Threat Intel', icon: Database },
        { to: '/watchlist', label: 'Watchlist', icon: Bell, badge: unreadAlerts },
      ],
    },
    {
      label: 'OPERATIONS',
      items: [
        { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
        { to: '/history', label: 'Audit Logs', icon: History },
        { to: '/developer', label: 'Developer API', icon: Code2 },
      ],
    },
  ];

  const currentPageTitle = PAGE_TITLES[location.pathname] || 'Security Console';

  const handleQuickScan = (e) => {
    e.preventDefault();
    const trimmed = quickUrl.trim();
    if (!trimmed) return;
    setQuickUrl('');
    navigate(`/scanner?url=${encodeURIComponent(trimmed)}`);
  };

  const renderSidebarContent = (onNavigate) => (
    <div className="flex flex-col h-full">
      {/* Brand Header */}
      <div className="h-14 px-4 flex items-center justify-between border-b border-white/[0.07] shrink-0">
        <Link to="/" onClick={onNavigate} className="flex items-center gap-2.5 group">
          <div className="w-7 h-7 rounded-md bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center">
            <Shield className="w-4 h-4 text-emerald-400" />
          </div>
          <span className="text-sm font-semibold tracking-tight text-white">
            LinkShield
          </span>
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 text-slate-400 hover:text-white rounded-md"
          aria-label="Close navigation menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Grouped Navigation */}
      <nav className="flex-1 px-2.5 py-4 space-y-5 overflow-y-auto">
        {navGroups.map((group) => (
          <div key={group.label}>
            <div className="px-3 mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              {group.label}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={onNavigate}
                    className={({ isActive }) =>
                      `h-9 px-3 flex items-center justify-between text-sm font-medium transition-colors ${
                        isActive
                          ? 'bg-emerald-500/10 text-emerald-400 border-l-2 border-emerald-400 rounded-r-md'
                          : 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.04] border-l-2 border-transparent rounded-md'
                      }`
                    }
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.badge > 0 && (
                      <span className="ml-2 px-1.5 h-4 inline-flex items-center justify-center rounded-full bg-rose-500/20 text-rose-400 border border-rose-500/30 font-mono text-[10px] font-semibold tabular-nums">
                        {item.badge > 99 ? '99+' : item.badge}
                      </span>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Bottom User Card */}
      <div className="p-3 border-t border-white/[0.07] shrink-0">
        {isClerkConfigured ? (
          <>
            <Show when="signed-in">
              <div className="flex items-center gap-2.5 p-2 rounded-md bg-[#0D1117] border border-white/[0.07]">
                <UserButton
                  appearance={{
                    baseTheme: dark,
                    elements: {
                      avatarBox: 'w-7 h-7 rounded-full border border-emerald-500/30',
                      userButtonPopoverCard: 'bg-[#0D1117] border border-white/[0.08] text-slate-100 shadow-xl',
                    },
                  }}
                />
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-slate-100 truncate">
                    {user?.name || 'Security Analyst'}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 truncate">
                    {user?.email || 'Authenticated'}
                  </div>
                </div>
              </div>
            </Show>
            <Show when="signed-out">
              <Link
                to="/auth"
                onClick={onNavigate}
                className="soc-btn-secondary w-full h-9 text-xs"
              >
                Sign In to Console
              </Link>
            </Show>
          </>
        ) : (
          <Link to="/auth" onClick={onNavigate} className="soc-btn-secondary w-full h-9 text-xs">
            Configure Sign In
          </Link>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#07090D] text-slate-100 antialiased">
      {/* Fixed Left Desktop Sidebar */}
      <aside className="w-60 shrink-0 hidden lg:flex flex-col bg-[#0B0E14] border-r border-white/[0.07] h-screen sticky top-0 print:hidden">
        {renderSidebarContent(undefined)}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex print:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-64 max-w-[80vw] h-full bg-[#0B0E14] border-r border-white/[0.08] flex flex-col">
            {renderSidebarContent(() => setMobileOpen(false))}
          </aside>
        </div>
      )}

      {/* Right Column: Command Bar + Main Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Sticky Top Command Bar */}
        <header className="h-14 sticky top-0 z-30 bg-[#07090D]/90 backdrop-blur-md border-b border-white/[0.07] px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 print:hidden">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-slate-400 hover:text-white rounded-md border border-white/[0.08] bg-[#0D1117]"
              aria-label="Open navigation menu"
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="flex items-center gap-1.5 text-sm min-w-0">
              <Link to="/" className="text-slate-500 hover:text-slate-300 hidden sm:inline font-medium">
                Console
              </Link>
              <ChevronRight className="w-3.5 h-3.5 text-slate-600 hidden sm:inline shrink-0" />
              <span className="font-medium text-slate-100 truncate">{currentPageTitle}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <form onSubmit={handleQuickScan} className="hidden sm:flex items-center relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 pointer-events-none" />
              <input
                type="text"
                value={quickUrl}
                onChange={(e) => setQuickUrl(e.target.value)}
                placeholder="Quick scan URL..."
                className="w-56 md:w-64 xl:w-80 h-8 bg-[#0D1117] border border-white/[0.1] rounded-md pl-8 pr-2.5 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500/70"
              />
            </form>

            {isClerkConfigured ? (
              <>
                <Show when="signed-in">
                  <UserButton
                    appearance={{
                      baseTheme: dark,
                      elements: {
                        avatarBox: 'w-8 h-8 rounded-full border border-white/[0.14]',
                        userButtonPopoverCard: 'bg-[#0D1117] border border-white/[0.08] text-slate-100 shadow-xl',
                      },
                    }}
                  />
                </Show>
                <Show when="signed-out">
                  <Link
                    to="/auth"
                    className="h-8 px-3 bg-emerald-500 hover:bg-emerald-400 text-[#07090D] font-semibold text-xs rounded-md inline-flex items-center justify-center transition-colors"
                  >
                    Sign In
                  </Link>
                </Show>
              </>
            ) : (
              <Link
                to="/auth"
                className="h-8 px-3 bg-[#131922] hover:bg-[#1A2230] text-slate-200 border border-white/[0.09] font-medium text-xs rounded-md inline-flex items-center justify-center transition-colors"
              >
                Sign In
              </Link>
            )}
          </div>
        </header>

        {/* Main Content Container */}
        <main className="max-w-[1360px] w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6 flex-1">
          {children}
        </main>
      </div>
    </div>
  );
}
