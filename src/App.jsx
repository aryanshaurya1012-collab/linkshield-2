import React, { useEffect, useLayoutEffect, useState } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { useUser, useAuth } from '@clerk/react';
import Navbar from './components/Navbar';
import Home from './pages/Home';
import Dashboard from './pages/Dashboard';
import Scanner from './pages/Scanner';
import BulkScanner from './pages/BulkScanner';
import Watchlist from './pages/Watchlist';
import DeveloperApi from './pages/DeveloperApi';
import SharedReport from './pages/SharedReport';
import History from './pages/History';
import ThreatIntel from './pages/ThreatIntel';
import Auth from './pages/Auth';
import { api, setAuthTokenGetter } from './utils/api';

const ScrollToTopOnNavigate = () => {
  const { pathname } = useLocation();

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  return null;
};

// Protected Route utilizing Clerk authentication state
const ProtectedRoute = ({ isClerkConfigured, children }) => {
  if (!isClerkConfigured) {
    return <Navigate to="/auth" replace />;
  }
  return <ClerkAuthGate>{children}</ClerkAuthGate>;
};

const ClerkAuthGate = ({ children }) => {
  const { isLoaded, isSignedIn } = useAuth();

  if (!isLoaded) {
    return (
      <div className="min-h-[50vh] flex items-center justify-center text-slate-400 font-mono text-xs">
        <div className="flex items-center gap-2">
          <div className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-ping" />
          <span>Verifying Clerk session...</span>
        </div>
      </div>
    );
  }

  if (!isSignedIn) {
    return <Navigate to="/auth" replace />;
  }

  return children;
};

function AppShell({ user, isLoaded, isClerkConfigured, unreadAlerts, onUnreadChange }) {
  if (!isLoaded) {
    return (
      <div className="min-h-screen bg-[#080c14] flex items-center justify-center text-slate-400 font-mono text-xs">
        <div className="flex items-center gap-2">
          <div className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-ping" />
          <span>Initializing LinkShield with Clerk...</span>
        </div>
      </div>
    );
  }

  return (
    <BrowserRouter>
      <ScrollToTopOnNavigate />
      <div className="min-h-screen flex flex-col bg-[#080c14] text-slate-100 antialiased selection:bg-emerald-500/20 selection:text-emerald-300">
        <Navbar isClerkConfigured={isClerkConfigured} unreadAlerts={unreadAlerts} />

        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <Routes>
            {/* Public Home & Live Hero Scanner */}
            <Route path="/" element={<Home user={user} />} />

            {/* Deep Forensic URL Scanner Suite */}
            <Route path="/scanner" element={<Scanner user={user} />} />

            {/* Bulk SSE URL Scanner (Protected) */}
            <Route
              path="/bulk"
              element={
                <ProtectedRoute isClerkConfigured={isClerkConfigured}>
                  <BulkScanner />
                </ProtectedRoute>
              }
            />

            {/* Global Threat Intelligence & IOC Registry */}
            <Route path="/intel" element={<ThreatIntel />} />

            {/* SOC Operational Overview */}
            <Route path="/dashboard" element={<Dashboard key={user?.id || 'anon'} />} />

            {/* Scheduled Watchlist & Alerts (Protected) */}
            <Route
              path="/watchlist"
              element={
                <ProtectedRoute isClerkConfigured={isClerkConfigured}>
                  <Watchlist key={user?.id || 'anon'} onUnreadChange={onUnreadChange} />
                </ProtectedRoute>
              }
            />

            {/* Developer API Keys & Docs (Protected) */}
            <Route
              path="/developer"
              element={
                <ProtectedRoute isClerkConfigured={isClerkConfigured}>
                  <DeveloperApi key={user?.id || 'anon'} />
                </ProtectedRoute>
              }
            />

            {/* Persistent Historical Audits (Protected) */}
            <Route
              path="/history"
              element={
                <ProtectedRoute isClerkConfigured={isClerkConfigured}>
                  <History key={user?.id || 'anon'} />
                </ProtectedRoute>
              }
            />

            {/* Opt-In Public Shareable Scan Report */}
            <Route path="/report/:shareToken" element={<SharedReport />} />

            {/* Clerk Authentication (Sign In & Sign Up) */}
            <Route
              path="/auth"
              element={<Auth isClerkConfigured={isClerkConfigured} />}
            />
            <Route
              path="/sign-in"
              element={<Auth isClerkConfigured={isClerkConfigured} initialMode="sign-in" />}
            />
            <Route
              path="/sign-up"
              element={<Auth isClerkConfigured={isClerkConfigured} initialMode="sign-up" />}
            />

            {/* Catch-all redirect to Home */}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>

        <footer className="border-t border-slate-800/80 bg-[#080c14]/90 py-8 text-xs text-slate-400 print:hidden">
          <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <span className="font-bold text-slate-200">LinkShield Enterprise</span>
              <span className="text-slate-600">&bull;</span>
              <span className="text-slate-400">Clerk Managed Identity &bull; Disk SQLite Forensics</span>
            </div>
            <div className="text-slate-400 flex flex-wrap items-center justify-center gap-4 text-[11px]">
              <span>Real-Time DNS over TLS</span>
              <span>&bull;</span>
              <span>TLS Handshake Auditing</span>
              <span>&bull;</span>
              <span>Shannon Entropy Analysis</span>
              <span>&bull;</span>
              <span>Homograph Detection</span>
            </div>
          </div>
        </footer>
      </div>
    </BrowserRouter>
  );
}

function ClerkAppContent({ isClerkConfigured }) {
  const { user: clerkUser, isLoaded } = useUser();
  const { getToken, isSignedIn } = useAuth();
  const [unreadAlerts, setUnreadAlerts] = useState(0);

  useLayoutEffect(() => {
    setAuthTokenGetter(() => getToken());
    return () => setAuthTokenGetter(null);
  }, [getToken]);

  useEffect(() => {
    if (!isLoaded || !isSignedIn) {
      return undefined;
    }
    let active = true;
    api.getAlerts()
      .then((res) => {
        if (active) setUnreadAlerts(res.unreadCount || 0);
      })
      .catch(() => {});
    return () => { active = false; };
  }, [isLoaded, isSignedIn, clerkUser?.id]);

  const user = clerkUser ? {
    id: clerkUser.id,
    email: clerkUser.primaryEmailAddress?.emailAddress || clerkUser.emailAddresses?.[0]?.emailAddress || '',
    name: clerkUser.fullName || clerkUser.firstName || 'Security Analyst',
    avatar: clerkUser.imageUrl,
  } : null;

  return (
    <AppShell
      user={user}
      isLoaded={isLoaded}
      isClerkConfigured={isClerkConfigured}
      unreadAlerts={isSignedIn ? unreadAlerts : 0}
      onUnreadChange={setUnreadAlerts}
    />
  );
}

function StandbyAppContent({ isClerkConfigured }) {
  useLayoutEffect(() => {
    setAuthTokenGetter(null);
  }, []);

  return (
    <AppShell
      user={null}
      isLoaded={true}
      isClerkConfigured={isClerkConfigured}
      unreadAlerts={0}
      onUnreadChange={() => {}}
    />
  );
}

export default function App({ isClerkConfigured }) {
  if (isClerkConfigured) {
    return <ClerkAppContent isClerkConfigured={true} />;
  }
  return <StandbyAppContent isClerkConfigured={false} />;
}
