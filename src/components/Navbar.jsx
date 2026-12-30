import React, { useState } from 'react';
import { NavLink, Link } from 'react-router-dom';
import { Shield, Menu, X } from 'lucide-react';
import { Show, UserButton } from '@clerk/react';
import { dark } from '@clerk/themes';

export default function Navbar({ isClerkConfigured }) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const navItems = [
    { to: '/scanner', label: 'Scanner' },
    { to: '/intel', label: 'Threat Intel' },
    { to: '/dashboard', label: 'Dashboard' },
    { to: '/developer', label: 'API' },
  ];

  return (
    <header className="sticky top-0 z-40 w-full bg-[#07090D]/90 border-b border-white/[0.07] backdrop-blur-md print:hidden">
      <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between gap-4">
        {/* Left: Brand Logo */}
        <Link to="/" className="flex items-center gap-2.5 shrink-0">
          <div className="w-8 h-8 rounded-md bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center">
            <Shield className="w-4 h-4 text-emerald-400" />
          </div>
          <span className="text-base font-semibold tracking-tight text-white">
            LinkShield
          </span>
        </Link>

        {/* Center: 4 Clean Navigation Links */}
        <nav className="hidden md:flex items-center gap-6">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                `text-sm font-medium transition-colors ${
                  isActive ? 'text-emerald-400' : 'text-slate-400 hover:text-white'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>

        {/* Right: Actions */}
        <div className="flex items-center gap-2.5 shrink-0">
          {isClerkConfigured ? (
            <>
              <Show when="signed-in">
                <div className="flex items-center gap-3">
                  <Link
                    to="/scanner"
                    className="soc-btn-secondary h-9 px-3.5 text-xs hidden sm:inline-flex"
                  >
                    Open Console
                  </Link>
                  <UserButton
                    appearance={{
                      baseTheme: dark,
                      elements: {
                        avatarBox: 'w-8 h-8 rounded-full border border-white/[0.15]',
                        userButtonPopoverCard: 'bg-[#0D1117] border border-white/[0.08] text-slate-100 shadow-xl',
                      },
                    }}
                  />
                </div>
              </Show>

              <Show when="signed-out">
                <div className="flex items-center gap-2">
                  <Link
                    to="/auth"
                    className="h-9 px-3 text-sm font-medium text-slate-300 hover:text-white inline-flex items-center transition-colors"
                  >
                    Sign In
                  </Link>
                  <Link
                    to="/sign-up"
                    className="soc-btn-primary h-9 px-3.5 text-xs sm:text-sm"
                  >
                    Get Started
                  </Link>
                </div>
              </Show>
            </>
          ) : (
            <div className="flex items-center gap-2">
              <Link
                to="/auth"
                className="h-9 px-3 text-sm font-medium text-slate-300 hover:text-white inline-flex items-center transition-colors"
              >
                Sign In
              </Link>
              <Link
                to="/scanner"
                className="soc-btn-primary h-9 px-3.5 text-xs sm:text-sm"
              >
                Open Console
              </Link>
            </div>
          )}

          <button
            type="button"
            onClick={() => setMobileMenuOpen((v) => !v)}
            className="md:hidden p-1.5 text-slate-400 hover:text-white rounded-md border border-white/[0.08] bg-[#0D1117]"
            aria-label="Toggle menu"
          >
            {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Clean Mobile Dropdown */}
      {mobileMenuOpen && (
        <div className="md:hidden border-t border-white/[0.07] bg-[#0B0E14] px-6 py-3 space-y-1">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              onClick={() => setMobileMenuOpen(false)}
              className={({ isActive }) =>
                `block py-2 text-sm font-medium transition-colors ${
                  isActive ? 'text-emerald-400' : 'text-slate-300 hover:text-white'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </div>
      )}
    </header>
  );
}
