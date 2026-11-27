import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ExternalLink,
  Inbox,
  Loader2,
  LogOut,
  Mail,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { getUiCopy } from '../data/i18n';
import {
  clearGmailAccessToken,
  getGmailAccessToken,
  initGmailAuth,
  signInWithGmail,
  signOutGmail,
} from '../lib/gmailAuth';
import type { GmailCheckResponse, LanguageCode } from '../types/scam';

interface GmailCheckViewProps {
  language: LanguageCode;
  onScanEmailText: (emailContent: string) => void;
}

export function GmailCheckView({ language, onScanEmailText }: GmailCheckViewProps) {
  const copy = getUiCopy(language);

  const [accessToken, setAccessToken] = useState<string | null>(() => getGmailAccessToken());
  const [userEmail, setUserEmail] = useState<string | null>(null);
  const [isConnecting, setIsConnecting] = useState(false);
  const [isChecking, setIsChecking] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [report, setReport] = useState<GmailCheckResponse | null>(null);

  const runSecurityCheck = async (token: string) => {
    setIsChecking(true);
    setErrorMessage(null);
    try {
      const response = await fetch('/api/gmail/security-check', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await response.json()) as GmailCheckResponse & { error?: string };
      if (!response.ok) {
        if (response.status === 401) {
          clearGmailAccessToken();
          setAccessToken(null);
        }
        setErrorMessage(data.error || 'Could not retrieve Gmail security alerts.');
        return;
      }
      setReport(data);
      if (data.emailAddress) {
        setUserEmail(data.emailAddress);
      }
    } catch {
      setErrorMessage('Network error while checking Gmail security alerts.');
    } finally {
      setIsChecking(false);
    }
  };

  useEffect(() => {
    const unsubscribe = initGmailAuth(
      (user, token) => {
        setAccessToken(token);
        setUserEmail(user.email);
      },
      () => {
        setAccessToken(null);
        setUserEmail(null);
      }
    );
    return () => unsubscribe();
  }, []);

  const handleGoogleSignIn = async () => {
    setIsConnecting(true);
    setErrorMessage(null);
    try {
      const { user, accessToken: freshToken } = await signInWithGmail();
      setAccessToken(freshToken);
      setUserEmail(user.email);
      await runSecurityCheck(freshToken);
    } catch (err) {
      const error = err as { message?: string };
      setErrorMessage(error.message || 'Google sign-in was cancelled or failed.');
    } finally {
      setIsConnecting(false);
    }
  };

  const handleSignOut = async () => {
    await signOutGmail();
    setAccessToken(null);
    setUserEmail(null);
    setReport(null);
    setErrorMessage(null);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">{copy.gmailTitle}</h1>
          <p className="text-sm text-slate-400 mt-1">{copy.gmailSubtitle}</p>
        </div>

        {accessToken && (
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => runSecurityCheck(accessToken)}
              disabled={isChecking}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-700 bg-slate-800/80 text-xs sm:text-sm font-medium text-slate-100 hover:bg-slate-800 cursor-pointer whitespace-nowrap shrink-0"
            >
              <RefreshCw
                className={`w-4 h-4 ${isChecking ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{copy.gmailRefresh}</span>
            </button>
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-800 bg-[#080E1A] text-xs sm:text-sm font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-200 cursor-pointer whitespace-nowrap shrink-0"
            >
              <LogOut className="w-4 h-4" aria-hidden="true" />
              <span>{copy.gmailDisconnect}</span>
            </button>
          </div>
        )}
      </div>

      {!accessToken ? (
        <section className="rounded-xl border border-slate-800 bg-[#0D1526] p-6 lg:p-8 space-y-6">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
            <div className="space-y-2 max-w-xl">
              <div className="flex items-center gap-2 text-xs font-semibold text-blue-300">
                <Mail className="w-4 h-4 text-blue-400" aria-hidden="true" />
                <span>{copy.gmailCardBadge}</span>
              </div>
              <h2 className="text-xl font-semibold text-slate-100">{copy.gmailCardTitle}</h2>
              <p className="text-sm text-slate-300 leading-relaxed">{copy.gmailCardDesc}</p>
            </div>

            <div className="shrink-0">
              <button
                type="button"
                onClick={handleGoogleSignIn}
                disabled={isConnecting}
                className="gsi-material-button"
              >
                <div className="gsi-material-button-content-wrapper">
                  <div className="gsi-material-button-icon">
                    <svg
                      version="1.1"
                      xmlns="http://www.w3.org/2000/svg"
                      viewBox="0 0 48 48"
                      style={{ display: 'block' }}
                    >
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
                      <path fill="none" d="M0 0h48v48H0z" />
                    </svg>
                  </div>
                  <span className="gsi-material-button-contents">
                    {isConnecting ? copy.gmailConnecting : copy.gmailSignInBtn}
                  </span>
                </div>
              </button>
            </div>
          </div>

          <div className="pt-5 border-t border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs text-slate-400">
            <p>{copy.gmailPrivacyNote}</p>
            <a
              href="https://myaccount.google.com/device-activity"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-blue-400 hover:text-blue-300 underline whitespace-nowrap shrink-0"
            >
              <span>{copy.gmailOpenDevicesLink}</span>
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </a>
          </div>
        </section>
      ) : null}

      {errorMessage && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 flex items-start gap-3 text-sm text-rose-200"
        >
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      )}

      {isChecking && !report && (
        <section className="rounded-xl border border-slate-800 bg-[#0D1526] p-8 flex items-center gap-3 text-sm text-slate-300">
          <Loader2 className="w-5 h-5 animate-spin text-blue-400" aria-hidden="true" />
          <span>{copy.analyzingBtn}</span>
        </section>
      )}

      {report && (
        <div className="space-y-6">
          <section className="rounded-xl border border-slate-800 bg-[#0D1526] p-6 space-y-5">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
                  <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{copy.gmailVerifiedBadge}</span>
                </div>
                <h2 className="text-xl font-semibold text-slate-100 font-mono">
                  {report.emailAddress || userEmail}
                </h2>
                <p className="text-xs text-slate-400 font-mono tabular-nums">
                  {new Date(report.checkedAt).toLocaleString()}
                </p>
              </div>

              <a
                href="https://myaccount.google.com/device-activity"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 text-xs sm:text-sm font-semibold text-white hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 self-start"
              >
                <span>{copy.gmailManageDevicesBtn}</span>
                <ExternalLink className="w-4 h-4" aria-hidden="true" />
              </a>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div className="p-4 rounded-lg border border-slate-800 bg-[#080E1A]">
                <p className="text-xs text-slate-400">{copy.gmailAlertsCountLabel}</p>
                <p className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                  {report.securityAlerts.length}
                </p>
              </div>
              <div className="p-4 rounded-lg border border-slate-800 bg-[#080E1A]">
                <p className="text-xs text-slate-400">{copy.gmailSpamCountLabel}</p>
                <p className="text-2xl font-bold font-mono tabular-nums text-amber-300 mt-1">
                  {report.spamCountEstimate.toLocaleString()}
                </p>
              </div>
              <div className="p-4 rounded-lg border border-slate-800 bg-[#080E1A]">
                <p className="text-xs text-slate-400">{copy.gmailTotalCountLabel}</p>
                <p className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                  {report.messagesTotal.toLocaleString()}
                </p>
              </div>
            </div>

            <p className="text-sm text-slate-300 leading-relaxed">{report.assuranceSummary}</p>
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <section className="lg:col-span-6 rounded-xl border border-slate-800 bg-[#0D1526] p-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-blue-400" aria-hidden="true" />
                  <span>{copy.gmailAlertsSectionTitle}</span>
                </h3>
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {report.securityAlerts.length}
                </span>
              </div>

              {report.securityAlerts.length === 0 ? (
                <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-4 text-sm text-slate-300">
                  {report.assuranceSummary}
                </div>
              ) : (
                <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-lg bg-[#080E1A]">
                  {report.securityAlerts.map((alert) => (
                    <div key={alert.id} className="p-4 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-blue-300">
                          {alert.alertType}
                        </span>
                        <span className="text-xs font-mono text-slate-500">{alert.date}</span>
                      </div>
                      <p className="text-sm font-semibold text-slate-100">{alert.subject}</p>
                      <p className="text-xs text-slate-400">{alert.from}</p>
                      {alert.snippet && (
                        <p className="text-xs text-slate-300 leading-relaxed pt-1">
                          {alert.snippet}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="lg:col-span-6 rounded-xl border border-slate-800 bg-[#0D1526] p-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                  <Inbox className="w-4 h-4 text-amber-400" aria-hidden="true" />
                  <span>{copy.gmailSweepSectionTitle}</span>
                </h3>
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {report.recentInboxAndSpam.length}
                </span>
              </div>

              {report.recentInboxAndSpam.length === 0 ? (
                <p className="text-sm text-slate-400">No messages found.</p>
              ) : (
                <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-lg bg-[#080E1A]">
                  {report.recentInboxAndSpam.map((msg) => (
                    <div key={msg.id} className="p-4 space-y-2">
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-semibold text-slate-100 truncate">
                            {msg.subject}
                          </p>
                          <p className="text-xs text-slate-400 truncate">{msg.from}</p>
                        </div>
                        <span
                          className={`text-[11px] font-medium px-2 py-0.5 rounded border whitespace-nowrap shrink-0 ${
                            msg.inSpamFolder
                              ? 'border-amber-500/35 bg-amber-500/10 text-amber-300'
                              : msg.suspiciousSignals.length > 0
                                ? 'border-rose-500/35 bg-rose-500/10 text-rose-300'
                                : 'border-slate-700 bg-slate-800/60 text-slate-300'
                          }`}
                        >
                          {msg.inSpamFolder
                            ? 'Spam'
                            : msg.suspiciousSignals.length > 0
                              ? 'Flagged'
                              : 'Inbox'}
                        </span>
                      </div>

                      {msg.snippet && (
                        <p className="text-xs text-slate-400 line-clamp-2">{msg.snippet}</p>
                      )}

                      {msg.suspiciousSignals.length > 0 && (
                        <p className="text-xs text-amber-300">
                          {msg.suspiciousSignals.join(' · ')}
                        </p>
                      )}

                      <button
                        type="button"
                        onClick={() =>
                          onScanEmailText(
                            `From: ${msg.from}\nSubject: ${msg.subject}\n\n${msg.snippet}`
                          )
                        }
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-400 hover:text-blue-300 cursor-pointer"
                      >
                        <ScanSearch className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{copy.gmailDeepScanBtn}</span>
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
