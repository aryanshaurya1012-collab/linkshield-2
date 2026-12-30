import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import App from './App.jsx';
import { ClerkProvider } from '@clerk/react';
import { dark } from '@clerk/themes';

const PUBLISHABLE_KEY = (import.meta.env.VITE_CLERK_PUBLISHABLE_KEY || '').trim();

const clerkAppearance = {
  baseTheme: dark,
  variables: {
    colorPrimary: '#10B981',
    colorBackground: '#0D1117',
    colorForeground: '#F1F5F9',
    colorNeutral: '#F1F5F9',
    colorInput: '#07090D',
    colorInputForeground: '#F1F5F9',
    colorText: '#F1F5F9',
    colorTextSecondary: '#94A3B8',
    colorTextOnPrimaryBackground: '#07090D',
    borderRadius: '0.375rem',
  },
  elements: {
    rootBox: 'w-full max-w-[400px]',
    cardBox: 'border border-white/[0.08] bg-[#0D1117] rounded-lg shadow-none',
    card: 'bg-[#0D1117] text-slate-100 border-0 shadow-none p-7',
    headerTitle: 'text-white font-semibold text-xl tracking-tight',
    headerSubtitle: 'text-slate-400 text-sm',
    socialButtonsBlockButton: 'bg-[#131922] border border-white/[0.09] hover:bg-[#1A2230] hover:border-white/[0.16] text-slate-100 rounded-md h-10',
    socialButtonsBlockButtonText: 'text-slate-100 font-medium text-sm',
    dividerLine: 'bg-white/[0.08]',
    dividerText: 'text-slate-500 text-xs font-medium',
    formFieldLabel: 'text-slate-300 text-xs font-medium',
    formFieldInput: 'bg-[#07090D] border border-white/[0.1] text-slate-100 placeholder:text-slate-500 text-sm rounded-md h-10 focus:border-emerald-500/70 focus:ring-1 focus:ring-emerald-500/40',
    formButtonPrimary: 'bg-emerald-500 hover:bg-emerald-400 text-[#07090D] font-semibold text-sm rounded-md h-10 transition-colors',
    footerActionText: 'text-slate-400 text-xs',
    footerActionLink: 'text-emerald-400 hover:text-emerald-300 font-semibold text-xs',
    identityPreviewText: 'text-slate-200 text-xs font-medium',
    identityPreviewEditButton: 'text-emerald-400 hover:text-emerald-300 text-xs',
    formResendCodeLink: 'text-emerald-400 hover:text-emerald-300 text-xs',
    otpCodeFieldInput: 'bg-[#07090D] border border-white/[0.12] text-slate-100 text-lg rounded-md',
    userButtonPopoverCard: 'bg-[#0D1117] border border-white/[0.08] text-slate-100 shadow-xl',
  }
};

createRoot(document.getElementById('root')).render(
  <StrictMode>
    {PUBLISHABLE_KEY ? (
      <ClerkProvider
        publishableKey={PUBLISHABLE_KEY}
        afterSignOutUrl="/"
        appearance={clerkAppearance}
      >
        <App isClerkConfigured={true} />
      </ClerkProvider>
    ) : (
      <App isClerkConfigured={false} />
    )}
  </StrictMode>,
);
