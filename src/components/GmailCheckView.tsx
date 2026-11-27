import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  AtSign,
  CheckCircle2,
  ExternalLink,
  FileUp,
  Inbox,
  Loader2,
  LogOut,
  Mail,
  RefreshCw,
  ScanSearch,
  Server,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { getUiCopy } from '../data/i18n';
import {
  clearGmailAccessToken,
  getGmailAccessToken,
  initGmailAuth,
  signInWithGmail,
  signOutGmail,
} from '../lib/gmailAuth';
import { ScamDnaFingerprintCard } from './ScamDnaFingerprintCard';
import type {
  EmailVerificationResult,
  GmailCheckResponse,
  LanguageCode,
} from '../types/scam';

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

  // Universal Email Address & Content Verifier (works for any user without requiring Google OAuth)
  const [verifyEmailInput, setVerifyEmailInput] = useState('');
  const [verifyContentInput, setVerifyContentInput] = useState('');
  const [isVerifyingEmail, setIsVerifyingEmail] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<EmailVerificationResult | null>(null);
  const emlFileRef = useRef<HTMLInputElement | null>(null);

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

  const handleGoogleSignIn = async (forceConsent = false, preferDirectOAuth = false) => {
    setIsConnecting(true);
    setErrorMessage(null);
    try {
      const { email, accessToken: freshToken } = await signInWithGmail(
        forceConsent,
        preferDirectOAuth
      );
      setAccessToken(freshToken);
      setUserEmail(email);
      await runSecurityCheck(freshToken);
    } catch (err) {
      const error = err as { message?: string };
      setErrorMessage(
        error.message ||
          'Could not complete Google sign-in. Please allow popups and try again, or verify your email directly below.'
      );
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

  const handleVerifyAnyEmail = async (e: FormEvent) => {
    e.preventDefault();
    if (!verifyEmailInput.trim() && !verifyContentInput.trim()) {
      setVerifyError('Please enter an email address or paste email text/headers to check.');
      return;
    }
    setIsVerifyingEmail(true);
    setVerifyError(null);
    try {
      const res = await fetch('/api/email/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          emailAddress: verifyEmailInput.trim(),
          emailContent: verifyContentInput.trim(),
          language,
        }),
      });
      const data = (await res.json()) as EmailVerificationResult & { error?: string };
      if (!res.ok) {
        setVerifyError(data.error || 'Unable to verify this email right now.');
        return;
      }
      setVerifyResult(data);
    } catch {
      setVerifyError('Network error while verifying email. Please try again.');
    } finally {
      setIsVerifyingEmail(false);
    }
  };

  const handleUploadEmlFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setVerifyContentInput(text.slice(0, 8000));
      if (!verifyEmailInput.trim()) {
        const fromMatch = text.match(/From:[^\n<]*<([^>\s]+@[^>\s]+)>/i) ||
          text.match(/From:\s*([^\s,\n]+@[^\s,\n]+)/i);
        if (fromMatch?.[1]) {
          setVerifyEmailInput(fromMatch[1].trim());
        }
      }
      setVerifyError(null);
    } catch {
      setVerifyError('Could not read the selected email file.');
    } finally {
      e.target.value = '';
    }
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

            <div className="shrink-0 flex flex-col items-start md:items-end gap-2">
              <button
                type="button"
                onClick={() => handleGoogleSignIn(false)}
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
              <button
                type="button"
                onClick={() => handleGoogleSignIn(true)}
                disabled={isConnecting}
                className="text-xs text-blue-300 hover:text-blue-200 underline cursor-pointer"
              >
                Re-grant Gmail read-only permission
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
          <div className="space-y-2">
            <p>{errorMessage}</p>
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => handleGoogleSignIn(true, true)}
                disabled={isConnecting}
                className="px-3 py-1.5 rounded-md border border-rose-400/40 bg-rose-500/20 text-xs font-semibold text-rose-100 hover:bg-rose-500/30 cursor-pointer"
              >
                Try Direct Google Sign-In
              </button>
              <span className="text-xs text-rose-200/80">
                Or verify any email address and scan emails right below without signing in.
              </span>
            </div>
          </div>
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

      {/* Universal Email Address & Content Verifier (Open to Everyone — No Google Login Required) */}
      <section className="rounded-xl border border-slate-800 bg-[#0D1526] p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
              <Server className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              <span>Universal Email &amp; Sender Verification · Open for All Users</span>
            </div>
            <h2 className="text-lg font-semibold text-slate-100">
              Verify Any Email Address or Check Email Content
            </h2>
            <p className="text-xs text-slate-400">
              Checks live DNS mail servers (MX), anti-spoofing records (SPF &amp; DMARC), disposable
              domains, and AI phishing signals — works for Gmail, Outlook, Yahoo, or any email without
              needing Google sign-in.
            </p>
          </div>

          <div className="shrink-0">
            <input
              ref={emlFileRef}
              type="file"
              accept=".eml,.txt,.msg"
              onChange={handleUploadEmlFile}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => emlFileRef.current?.click()}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-700 bg-slate-800/70 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer whitespace-nowrap"
            >
              <FileUp className="w-4 h-4 text-cyan-300" aria-hidden="true" />
              <span>Upload .eml / .txt Email</span>
            </button>
          </div>
        </div>

        <form onSubmit={handleVerifyAnyEmail} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <div className="md:col-span-5 space-y-1.5">
              <label htmlFor="verify-email-input" className="block text-xs font-medium text-slate-300">
                Email Address to Verify (Yours or Sender)
              </label>
              <div className="relative">
                <AtSign
                  className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
                  aria-hidden="true"
                />
                <input
                  id="verify-email-input"
                  type="text"
                  value={verifyEmailInput}
                  onChange={(e) => setVerifyEmailInput(e.target.value)}
                  placeholder="name@gmail.com or support@paypa1-check.com"
                  className="w-full rounded-lg border border-slate-700 bg-[#080E1A] pl-9 pr-3 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            <div className="md:col-span-7 space-y-1.5">
              <label htmlFor="verify-content-input" className="block text-xs font-medium text-slate-300">
                Optional: Paste Email Subject, Headers, or Message Body
              </label>
              <textarea
                id="verify-content-input"
                rows={3}
                value={verifyContentInput}
                onChange={(e) => setVerifyContentInput(e.target.value)}
                placeholder="Paste suspicious email text or raw headers here to detect phishing, impersonation, and Scam DNA..."
                className="w-full rounded-lg border border-slate-700 bg-[#080E1A] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={isVerifyingEmail}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-xs sm:text-sm font-semibold text-white cursor-pointer disabled:opacity-60"
            >
              {isVerifyingEmail ? (
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              ) : (
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              )}
              <span>{isVerifyingEmail ? 'Verifying Email & DNS...' : 'Verify Email & Scan Content'}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setVerifyEmailInput('security-alert@paypa1-account-verify.xyz');
                setVerifyContentInput(
                  'Subject: URGENT: Your account is suspended!\nClick http://paypa1-account-verify.xyz/otp and send your 6-digit verification code within 20 minutes to avoid permanent closure.'
                );
                setVerifyError(null);
              }}
              className="text-xs text-cyan-300 hover:text-cyan-200 underline cursor-pointer"
            >
              Load phishing email example
            </button>

            {verifyResult && (
              <button
                type="button"
                onClick={() => {
                  setVerifyEmailInput('');
                  setVerifyContentInput('');
                  setVerifyResult(null);
                  setVerifyError(null);
                }}
                className="text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                {copy.clearBtn}
              </button>
            )}
          </div>
        </form>

        {verifyError && (
          <div
            role="alert"
            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 flex items-center gap-2 text-xs sm:text-sm text-rose-200"
          >
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" aria-hidden="true" />
            <span>{verifyError}</span>
          </div>
        )}

        {verifyResult && (
          <div className="space-y-5 pt-2">
            <div
              className={`rounded-xl border p-5 space-y-4 ${
                verifyResult.verdict === 'Safe'
                  ? 'border-emerald-500/45 bg-emerald-950/30'
                  : verifyResult.verdict === 'Suspicious'
                    ? 'border-amber-500/45 bg-amber-950/30'
                    : 'border-rose-500/50 bg-rose-950/35'
              }`}
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    {verifyResult.verdict === 'Safe' ? (
                      <CheckCircle2 className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="w-5 h-5 text-rose-400" aria-hidden="true" />
                    )}
                    <span className="text-sm font-bold text-slate-100">
                      {copy.classificationLabels[verifyResult.verdict]} · {verifyResult.riskScore}/100 Risk
                    </span>
                  </div>
                  <h3 className="text-base font-semibold text-slate-100">{verifyResult.headline}</h3>
                  <p className="text-xs font-mono text-slate-300">{verifyResult.emailAddress}</p>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="rounded-lg border border-slate-800 bg-[#080E1A]/90 p-3 space-y-1">
                  <p className="text-slate-400">Syntax &amp; Domain</p>
                  <p className="font-semibold flex items-center gap-1.5 text-slate-100">
                    {verifyResult.syntaxValid && !verifyResult.isDisposableDomain ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-rose-400" />
                    )}
                    <span>
                      {verifyResult.isDisposableDomain
                        ? 'Disposable Domain'
                        : verifyResult.syntaxValid
                          ? 'Valid Format'
                          : 'Invalid / Unverified'}
                    </span>
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#080E1A]/90 p-3 space-y-1">
                  <p className="text-slate-400">Mail Servers (MX)</p>
                  <p className="font-semibold flex items-center gap-1.5 text-slate-100">
                    {verifyResult.hasMxRecords ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-rose-400" />
                    )}
                    <span>{verifyResult.hasMxRecords ? 'Active MX Found' : 'No MX Found'}</span>
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#080E1A]/90 p-3 space-y-1">
                  <p className="text-slate-400">SPF Anti-Spoof</p>
                  <p className="font-semibold flex items-center gap-1.5 text-slate-100">
                    {verifyResult.hasSpfRecord ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    )}
                    <span>{verifyResult.hasSpfRecord ? 'SPF Verified' : 'Missing SPF'}</span>
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#080E1A]/90 p-3 space-y-1">
                  <p className="text-slate-400">DMARC Policy</p>
                  <p className="font-semibold flex items-center gap-1.5 text-slate-100">
                    {verifyResult.hasDmarcRecord ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    )}
                    <span className="truncate">{verifyResult.dmarcPolicy}</span>
                  </p>
                </div>
              </div>

              <p className="text-sm text-slate-200 leading-relaxed">{verifyResult.explanation}</p>

              {verifyResult.warningSigns.length > 0 && (
                <div className="space-y-2">
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    {copy.warningSignsTitle}
                  </p>
                  <ul className="space-y-1.5 text-xs text-slate-200">
                    {verifyResult.warningSigns.map((w, idx) => (
                      <li
                        key={`${w.label}-${idx}`}
                        className="rounded-lg border border-slate-800 bg-[#080E1A]/80 px-3 py-2"
                      >
                        <strong className="text-rose-300">{w.label}:</strong> {w.explanation}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {verifyResult.recommendations.length > 0 && (
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    {copy.recommendationsTitle}
                  </p>
                  <ul className="list-disc pl-5 space-y-1 text-xs text-slate-300">
                    {verifyResult.recommendations.map((rec, i) => (
                      <li key={i}>{rec}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            <ScamDnaFingerprintCard
              dna={verifyResult.scamDna}
              riskScore={verifyResult.riskScore}
              warningSigns={verifyResult.warningSigns}
              language={language}
            />
          </div>
        )}
      </section>
    </div>
  );
}
