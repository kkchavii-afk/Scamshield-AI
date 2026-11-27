import { useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Crown,
  Lock,
  LogOut,
  Save,
  ShieldCheck,
  Sliders,
  UserCheck,
} from 'lucide-react';
import type { AppSecuritySettings, AuthSessionInfo, LanguageCode } from '../types/scam';
import { getUiCopy } from '../data/i18n';
import { OWNER_EMAIL } from '../lib/ownerAuth';

interface OwnerConsoleViewProps {
  language: LanguageCode;
  authSession: AuthSessionInfo;
  authLoading: boolean;
  authError: string | null;
  settings: AppSecuritySettings;
  onSignIn: () => Promise<void>;
  onSignOut: () => Promise<void>;
  onSaveSettings: (next: Partial<AppSecuritySettings>) => Promise<{ ok: boolean; error?: string }>;
  onOpenPaymentGuard: () => void;
  onOpenThreatMap: () => void;
}

export function OwnerConsoleView({
  language,
  authSession,
  authLoading,
  authError,
  settings,
  onSignIn,
  onSignOut,
  onSaveSettings,
  onOpenPaymentGuard,
  onOpenThreatMap,
}: OwnerConsoleViewProps) {
  const copy = getUiCopy(language);

  const [threshold, setThreshold] = useState(settings.highRiskAlertThreshold);
  const [strictUnknown, setStrictUnknown] = useState(settings.strictUnknownReceiverWarning);
  const [communityReports, setCommunityReports] = useState(settings.enableCommunityScamReports);
  const [advisoryBanner, setAdvisoryBanner] = useState(settings.advisoryBanner);
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  const handleSubmitSettings = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSaveMessage(null);
    setSaveError(null);
    const res = await onSaveSettings({
      highRiskAlertThreshold: threshold,
      strictUnknownReceiverWarning: strictUnknown,
      enableCommunityScamReports: communityReports,
      advisoryBanner,
    });
    setSaving(false);
    if (res.ok) {
      setSaveMessage('Owner settings saved and active across ScamShield AI.');
    } else {
      setSaveError(res.error || 'Could not update owner settings.');
    }
  };

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 sm:p-8 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <Crown className="w-4 h-4" aria-hidden="true" />
              <span>Owner-Only Modification Gate</span>
            </div>
            <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-50">
              {copy.ownerConsoleTitle}
            </h1>
            <p className="text-sm text-slate-300 max-w-2xl leading-relaxed">
              {copy.ownerConsoleSubtitle}
            </p>
          </div>
        </div>

        {/* Identity & Role Card */}
        <div
          className={`rounded-2xl border p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
            authSession.isOwner
              ? 'border-emerald-500/45 bg-emerald-950/35'
              : 'border-slate-700/80 bg-[#050A17]/80'
          }`}
        >
          <div className="space-y-1">
            {authSession.isOwner ? (
              <>
                <div className="inline-flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-emerald-300">
                  <UserCheck className="w-4 h-4" aria-hidden="true" />
                  <span>{copy.ownerBadgeLabel} Verified</span>
                </div>
                <p className="text-sm font-semibold text-slate-50 font-mono">
                  {authSession.email}
                </p>
                <p className="text-xs text-emerald-200">
                  Full administrative privileges unlocked: you can edit global app settings, Fraud/Secured payment accounts, and Global Threat Map hotspots.
                </p>
              </>
            ) : authSession.authenticated ? (
              <>
                <div className="inline-flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-amber-300">
                  <Lock className="w-4 h-4" aria-hidden="true" />
                  <span>{copy.standardUserBadgeLabel}</span>
                </div>
                <p className="text-sm font-semibold text-slate-100 font-mono">
                  Signed in as: {authSession.email}
                </p>
                <p className="text-xs text-slate-300">
                  Only <strong className="font-mono text-cyan-200">{OWNER_EMAIL}</strong> can change app settings or databases. You have full access to scan threats, verify payments, inspect the global map, and use the AI Assistant.
                </p>
              </>
            ) : (
              <>
                <div className="inline-flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-300">
                  <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                  <span>{copy.standardUserBadgeLabel}</span>
                </div>
                <p className="text-sm font-semibold text-slate-100">
                  Public Protection Access Active
                </p>
                <p className="text-xs text-slate-400">
                  Everyone can use all scanning, payment check, assistant, and threat map features without signing in. Sign in with <strong className="font-mono text-cyan-200">{OWNER_EMAIL}</strong> to unlock owner modification controls.
                </p>
              </>
            )}
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {authSession.authenticated ? (
              <button
                type="button"
                disabled={authLoading}
                onClick={() => void onSignOut()}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs sm:text-sm font-medium text-slate-100 cursor-pointer"
              >
                <LogOut className="w-4 h-4" aria-hidden="true" />
                <span>{copy.ownerSignOutBtn}</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={authLoading}
                onClick={() => void onSignIn()}
                className="gsi-material-button"
              >
                <span className="gsi-material-button-content-wrapper">
                  <svg className="gsi-material-button-icon" viewBox="0 0 48 48" aria-hidden="true">
                    <path
                      fill="#EA4335"
                      d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                    />
                    <path
                      fill="#4285F4"
                      d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                    />
                    <path
                      fill="#FBBC05"
                      d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                    />
                    <path
                      fill="#34A853"
                      d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                    />
                  </svg>
                  <span>{authLoading ? 'Signing in...' : copy.ownerSignInBtn}</span>
                </span>
              </button>
            )}
          </div>
        </div>

        {authError && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-950/60 px-4 py-2.5 text-xs text-rose-200">
            {authError}
          </div>
        )}
      </section>

      {/* Owner App Settings Form */}
      <section className="rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 space-y-5">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Sliders className="w-5 h-5 text-cyan-300" aria-hidden="true" />
            <h2 className="font-display text-lg font-bold text-slate-50">
              Global Security Rules & Advisory Settings
            </h2>
          </div>
          {!authSession.isOwner && (
            <span className="inline-flex items-center gap-1.5 text-xs text-amber-300">
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Read-Only (Owner Only)</span>
            </span>
          )}
        </div>

        <form onSubmit={handleSubmitSettings} className="space-y-5">
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs font-semibold text-slate-300">
              <label htmlFor="owner-threshold">High-Risk Payment Fraud Alert Threshold</label>
              <span className="font-mono text-cyan-300 tabular-nums">{threshold} / 100</span>
            </div>
            <input
              id="owner-threshold"
              type="range"
              min={30}
              max={90}
              step={5}
              disabled={!authSession.isOwner}
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
              className="w-full accent-cyan-400 disabled:opacity-50"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="flex items-start gap-3 rounded-xl border border-slate-800 bg-[#050A17]/75 p-4 cursor-pointer">
              <input
                type="checkbox"
                disabled={!authSession.isOwner}
                checked={strictUnknown}
                onChange={(e) => setStrictUnknown(e.target.checked)}
                className="mt-1 accent-cyan-400"
              />
              <div className="space-y-0.5">
                <p className="text-xs font-semibold text-slate-100">
                  Strict Unknown-Receiver Caution
                </p>
                <p className="text-xs text-slate-400">
                  Flag unverified receivers not in the owner directory with extra caution prompts.
                </p>
              </div>
            </label>

            <label className="flex items-start gap-3 rounded-xl border border-slate-800 bg-[#050A17]/75 p-4 cursor-pointer">
              <input
                type="checkbox"
                disabled={!authSession.isOwner}
                checked={communityReports}
                onChange={(e) => setCommunityReports(e.target.checked)}
                className="mt-1 accent-cyan-400"
              />
              <div className="space-y-0.5">
                <p className="text-xs font-semibold text-slate-100">
                  Enable Community Suspicious-Call Counters
                </p>
                <p className="text-xs text-slate-400">
                  Allow users to report suspicious phone numbers in the Threat Scanner.
                </p>
              </div>
            </label>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="owner-advisory" className="block text-xs font-semibold text-slate-300">
              Global Security Advisory Banner (Optional — displayed to all users)
            </label>
            <input
              id="owner-advisory"
              type="text"
              disabled={!authSession.isOwner}
              value={advisoryBanner}
              onChange={(e) => setAdvisoryBanner(e.target.value)}
              placeholder="e.g., Alert: Spike in fake parcel SMS links reported today—verify before paying!"
              className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 disabled:opacity-50 focus:outline-none focus:border-cyan-400"
            />
          </div>

          {saveMessage && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/50 px-4 py-2.5 text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{saveMessage}</span>
            </div>
          )}

          {saveError && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-950/50 px-4 py-2.5 text-xs text-rose-200">
              {saveError}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={!authSession.isOwner || saving}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 disabled:opacity-45 text-white text-xs sm:text-sm font-semibold cursor-pointer"
            >
              <Save className="w-4 h-4" aria-hidden="true" />
              <span>{saving ? 'Saving...' : 'Save Owner Settings'}</span>
            </button>

            <button
              type="button"
              onClick={onOpenPaymentGuard}
              className="px-4 py-2.5 rounded-xl border border-slate-700 bg-black/30 hover:bg-slate-800 text-xs font-medium text-slate-200 cursor-pointer"
            >
              Manage Fraud Payment Accounts →
            </button>

            <button
              type="button"
              onClick={onOpenThreatMap}
              className="px-4 py-2.5 rounded-xl border border-slate-700 bg-black/30 hover:bg-slate-800 text-xs font-medium text-slate-200 cursor-pointer"
            >
              Manage Global Risk Map Hotspots →
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
