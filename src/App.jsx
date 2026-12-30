import React, { useEffect, useLayoutEffect, useState } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { useUser, useAuth } from '@clerk/react';
import Navbar from './components/Navbar';
import AppShell from './components/AppShell';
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
      <div className="min-h-[50vh] flex items-center justify-center text-slate-400 text-sm">
        <div className="flex items-center gap-2.5">
          <div className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
          <span>Verifying session...</span>
        </div>
      </div>
    );
  }

  if (!isSignedIn) {
    return <Navigate to="/auth" replace />;
  }

  return children;
};

function PublicLayout({ isClerkConfigured, children }) {
  return (
    <div className="min-h-screen flex flex-col bg-[#07090D] text-slate-100">
      <Navbar isClerkConfigured={isClerkConfigured} />
      <main className="flex-1 w-full">{children}</main>
      <footer className="border-t border-white/[0.07] bg-[#07090D] py-8 text-xs text-slate-500 print:hidden">
        <div className="max-w-[1200px] mx-auto px-6 flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-slate-200">LinkShield</span>
            <span className="text-slate-600">&bull;</span>
            <span>Real-Time Link Forensics &amp; Phishing Defense</span>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-4 text-slate-400">
            <span>DNS &amp; TLS Auditing</span>
            <span>&bull;</span>
            <span>RDAP Domain Age</span>
            <span>&bull;</span>
            <span>Threat Feed Intelligence</span>
          </div>
        </div>
      </footer>
    </div>
  );
}

function AppRoutes({ user, isLoaded, isClerkConfigured, unreadAlerts, onUnreadChange }) {
  if (!isLoaded) {
    return (
      <div className="min-h-screen bg-[#07090D] flex items-center justify-center text-slate-400 text-sm">
        <div className="flex items-center gap-2.5">
          <div className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
          <span>Initializing LinkShield...</span>
        </div>
      </div>
    );
  }

  const withShell = (node) => (
    <AppShell
      user={user}
      isClerkConfigured={isClerkConfigured}
      unreadAlerts={unreadAlerts}
    >
      {node}
    </AppShell>
  );

  return (
    <BrowserRouter>
      <ScrollToTopOnNavigate />
      <Routes>
        {/* Public Marketing & Hero Scanner */}
        <Route
          path="/"
          element={
            <PublicLayout isClerkConfigured={isClerkConfigured}>
              <Home user={user} />
            </PublicLayout>
          }
        />

        {/* Public Opt-In Shareable Report */}
        <Route
          path="/report/:shareToken"
          element={
            <PublicLayout isClerkConfigured={isClerkConfigured}>
              <div className="max-w-[1200px] mx-auto px-6 py-8">
                <SharedReport />
              </div>
            </PublicLayout>
          }
        />

        {/* Standalone 2-Column Enterprise Authentication (supports Clerk SSO/MFA callbacks) */}
        <Route
          path="/auth/*"
          element={<Auth isClerkConfigured={isClerkConfigured} />}
        />
        <Route
          path="/sign-in/*"
          element={<Auth isClerkConfigured={isClerkConfigured} initialMode="sign-in" />}
        />
        <Route
          path="/sign-up/*"
          element={<Auth isClerkConfigured={isClerkConfigured} initialMode="sign-up" />}
        />

        {/* SOC Console Routes inside Sidebar AppShell */}
        <Route
          path="/scanner"
          element={withShell(<Scanner user={user} />)}
        />
        <Route
          path="/intel"
          element={withShell(<ThreatIntel />)}
        />
        <Route
          path="/dashboard"
          element={withShell(<Dashboard key={user?.id || 'anon'} />)}
        />
        <Route
          path="/bulk"
          element={withShell(
            <ProtectedRoute isClerkConfigured={isClerkConfigured}>
              <BulkScanner />
            </ProtectedRoute>
          )}
        />
        <Route
          path="/watchlist"
          element={withShell(
            <ProtectedRoute isClerkConfigured={isClerkConfigured}>
              <Watchlist key={user?.id || 'anon'} onUnreadChange={onUnreadChange} />
            </ProtectedRoute>
          )}
        />
        <Route
          path="/history"
          element={withShell(
            <ProtectedRoute isClerkConfigured={isClerkConfigured}>
              <History key={user?.id || 'anon'} />
            </ProtectedRoute>
          )}
        />
        <Route
          path="/developer"
          element={withShell(
            <ProtectedRoute isClerkConfigured={isClerkConfigured}>
              <DeveloperApi key={user?.id || 'anon'} />
            </ProtectedRoute>
          )}
        />

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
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
    <AppRoutes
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
    <AppRoutes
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
