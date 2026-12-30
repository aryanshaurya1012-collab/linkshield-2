import React from 'react';
import { Link, Navigate } from 'react-router-dom';
import { SignIn, SignUp, useAuth } from '@clerk/react';
import {
  ShieldCheck, ArrowLeft, Server, Radar, KeyRound, AlertTriangle
} from 'lucide-react';

function ClerkAuthPortal({ isSignUp }) {
  const { isLoaded, isSignedIn } = useAuth();

  if (isLoaded && isSignedIn) {
    return <Navigate to="/dashboard" replace />;
  }

  return (
    <div className="w-full flex justify-center">
      {isSignUp ? (
        <SignUp
          routing="hash"
          signInUrl="/sign-in"
          fallbackRedirectUrl="/dashboard"
        />
      ) : (
        <SignIn
          routing="hash"
          signUpUrl="/sign-up"
          fallbackRedirectUrl="/dashboard"
        />
      )}
    </div>
  );
}

export default function Auth({ isClerkConfigured, initialMode = 'sign-in' }) {
  const isSignUp = initialMode === 'sign-up';

  return (
    <div className="min-h-screen bg-[#07090D] text-slate-200 grid grid-cols-1 lg:grid-cols-2">
      {/* Left Enterprise Information Panel (Desktop) */}
      <div className="hidden lg:flex flex-col justify-between bg-[#0B0E14] border-r border-white/[0.07] p-10 xl:p-14 relative overflow-hidden">
        <div className="hero-dot-grid absolute inset-0 pointer-events-none opacity-80" />

        <div className="relative z-10 flex items-center justify-between">
          <Link
            to="/"
            className="inline-flex items-center gap-2 text-xs font-medium text-slate-400 hover:text-white transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to Home</span>
          </Link>
        </div>

        <div className="relative z-10 max-w-md space-y-8">
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-[#0D1117] border border-emerald-500/30 flex items-center justify-center">
                <ShieldCheck className="w-5 h-5 text-emerald-400" />
              </div>
              <span className="text-xl font-bold tracking-tight text-white">LinkShield</span>
            </div>

            <h1 className="text-3xl font-semibold tracking-tight text-white leading-snug">
              Enterprise Link Forensics &amp; Threat Intelligence
            </h1>

            <p className="text-sm text-slate-400 leading-relaxed">
              Access your security operations workspace to inspect suspicious domains, monitor automated watchlists, and export forensic audit reports.
            </p>
          </div>

          <div className="space-y-4 pt-4 border-t border-white/[0.07]">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-md bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 shrink-0 mt-0.5">
                <Server className="w-4 h-4" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">Live DNS &amp; TLS Forensics</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Asynchronous DNS resolution, X.509 certificate validation, and HTTP security header analysis.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3">
              <div className="p-2 rounded-md bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 shrink-0 mt-0.5">
                <Radar className="w-4 h-4" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">External Threat Feeds &amp; RDAP</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Real-time OpenPhish and URLhaus matching, domain age lookup, and multi-hop redirect tracing.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3">
              <div className="p-2 rounded-md bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 shrink-0 mt-0.5">
                <KeyRound className="w-4 h-4" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">Bulk Scanning &amp; API Access</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Concurrent batch URL inspections, domain watchlists, shareable reports, and scoped REST API keys.
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="relative z-10 flex items-center justify-between text-xs text-slate-500 border-t border-white/[0.06] pt-5">
          <span>Encrypted Transport &middot; Account-Isolated Logs</span>
          <span className="font-mono text-slate-500">SOC CONSOLE</span>
        </div>
      </div>

      {/* Right Centered Auth Panel */}
      <div className="flex flex-col items-center justify-center p-6 sm:p-12 min-h-screen">
        {/* Mobile Header Navigation */}
        <div className="lg:hidden w-full max-w-[400px] mb-6 flex items-center justify-between">
          <Link
            to="/"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Home</span>
          </Link>
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span className="text-sm font-bold text-white">LinkShield</span>
          </div>
        </div>

        {!isClerkConfigured ? (
          <div className="w-full max-w-md soc-panel p-6 space-y-4">
            <div className="flex items-center gap-2.5 text-amber-400">
              <AlertTriangle className="w-5 h-5 shrink-0" />
              <h2 className="text-base font-semibold text-white">Authentication Key Required</h2>
            </div>
            <p className="text-sm text-slate-400 leading-relaxed">
              Add your publishable authentication key to <code className="font-mono text-xs text-slate-200">.env</code> as{' '}
              <code className="font-mono text-xs text-emerald-400">VITE_CLERK_PUBLISHABLE_KEY</code> and restart the development server to enable user accounts.
            </p>
            <Link to="/scanner" className="soc-btn-secondary w-full">
              Continue to Anonymous Scanner
            </Link>
          </div>
        ) : (
          <ClerkAuthPortal isSignUp={isSignUp} />
        )}
      </div>
    </div>
  );
}
