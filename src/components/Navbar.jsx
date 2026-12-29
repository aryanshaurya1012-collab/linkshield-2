import React from 'react';
import { NavLink, Link } from 'react-router-dom';
import {
  Shield, Home, Search, Layers, Bell, Code2,
  Database, LayoutDashboard, History, KeyRound
} from 'lucide-react';
import { Show, SignInButton, SignUpButton, UserButton } from '@clerk/react';
import { dark } from '@clerk/themes';

export default function Navbar({ isClerkConfigured, unreadAlerts = 0 }) {
  const navItems = [
    { to: '/', label: 'Home', icon: Home },
    { to: '/scanner', label: 'Scanner', icon: Search },
    { to: '/bulk', label: 'Bulk Scan', icon: Layers },
    { to: '/watchlist', label: 'Watchlist', icon: Bell, badge: unreadAlerts },
    { to: '/intel', label: 'Threat Intel', icon: Database },
    { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/history', label: 'Audit Logs', icon: History },
    { to: '/developer', label: 'API', icon: Code2 },
  ];

  return (
    <header className="sticky top-0 z-40 w-full bg-[#080c14]/95 border-b border-slate-800/80 backdrop-blur-xl print:hidden">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Logo & Platform Name */}
          <div className="flex items-center gap-3 shrink-0">
            <NavLink to="/" className="flex items-center gap-2.5 group">
              <div className="p-2 bg-emerald-500/10 border border-emerald-500/20 rounded-xl group-hover:border-emerald-500/40 transition-colors shadow-sm">
                <Shield className="w-5 h-5 text-emerald-400" />
              </div>
              <div>
                <span className="text-base font-bold tracking-tight text-white flex items-center gap-1.5">
                  LinkShield
                  <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-semibold">
                    SOC v4
                  </span>
                </span>
                <p className="text-[10px] text-slate-400 font-medium -mt-0.5 hidden sm:block">Threat Intel &amp; Phishing Defense</p>
              </div>
            </NavLink>
          </div>

          {/* Center Navigation Links */}
          <nav className="hidden lg:flex items-center gap-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) =>
                    `flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-semibold transition-all relative ${
                      isActive
                        ? 'bg-slate-800/90 text-white shadow-sm border border-slate-700/80'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                    }`
                  }
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{item.label}</span>
                  {item.badge > 0 && (
                    <span className="ml-0.5 px-1.5 py-0.2 text-[10px] font-mono font-bold rounded-full bg-rose-500 text-white leading-tight">
                      {item.badge > 99 ? '99+' : item.badge}
                    </span>
                  )}
                </NavLink>
              );
            })}
          </nav>

          {/* Right Actions / Clerk User Profile */}
          <div className="flex items-center gap-3 shrink-0">
            {isClerkConfigured ? (
              <>
                <Show when="signed-in">
                  <div className="flex items-center gap-3">
                    <UserButton
                      appearance={{
                        baseTheme: dark,
                        elements: {
                          avatarBox: 'w-8 h-8 rounded-full border border-emerald-500/30 shadow-md ring-2 ring-emerald-500/20',
                          userButtonPopoverCard: 'bg-slate-900 border border-slate-800 text-slate-100 shadow-2xl',
                        }
                      }}
                    />
                  </div>
                </Show>

                <Show when="signed-out">
                  <div className="flex items-center gap-2">
                    <SignInButton mode="modal">
                      <button className="px-3 py-1.5 text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800/60 rounded-lg transition-colors">
                        Sign In
                      </button>
                    </SignInButton>
                    <SignUpButton mode="modal">
                      <button className="px-3.5 py-1.5 bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold text-xs rounded-lg transition-all shadow-sm active:scale-95">
                        Get Started
                      </button>
                    </SignUpButton>
                  </div>
                </Show>
              </>
            ) : (
              <div className="flex items-center gap-2">
                <Link
                  to="/auth"
                  className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-amber-400 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 rounded-lg transition-colors"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  Connect Clerk Key
                </Link>
                <Link
                  to="/scanner"
                  className="px-3.5 py-1.5 bg-emerald-500 hover:bg-emerald-600 text-slate-950 font-bold text-xs rounded-lg transition-all shadow-sm active:scale-95"
                >
                  Start Scanning
                </Link>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Tablet / Mobile Sub Navigation Bar */}
      <div className="lg:hidden flex items-center justify-around gap-1 px-2 py-2 border-t border-slate-800 bg-[#080c14]/95 overflow-x-auto">
        {navItems.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              className={({ isActive }) =>
                `flex flex-col items-center gap-0.5 px-2 py-1 text-[10px] font-medium transition-colors shrink-0 relative ${
                  isActive ? 'text-emerald-400 font-bold' : 'text-slate-400 hover:text-slate-200'
                }`
              }
            >
              <div className="relative">
                <Icon className="w-4 h-4" />
                {item.badge > 0 && (
                  <span className="absolute -top-1 -right-2 px-1 text-[9px] font-mono font-bold rounded-full bg-rose-500 text-white">
                    {item.badge}
                  </span>
                )}
              </div>
              {item.label}
            </NavLink>
          );
        })}
      </div>
    </header>
  );
}
