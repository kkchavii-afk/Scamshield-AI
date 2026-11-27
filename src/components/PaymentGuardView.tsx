import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  Ban,
  BellRing,
  CheckCircle2,
  CreditCard,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type {
  AppSecuritySettings,
  LanguageCode,
  PaymentCheckResult,
  PaymentMethod,
  PaymentRegistryRecord,
} from '../types/scam';
import { getUiCopy } from '../data/i18n';
import { PAYMENT_SAMPLE_SCENARIOS } from '../data/threatMapAndPayments';
import { ScamDnaFingerprintCard } from './ScamDnaFingerprintCard';

interface PaymentGuardViewProps {
  language: LanguageCode;
  isOwner: boolean;
  paymentRegistry: PaymentRegistryRecord[];
  settings: AppSecuritySettings;
  onPaymentResultAlert: (result: PaymentCheckResult) => void;
  onAddRegistryEntry: (entry: {
    identifier: string;
    displayName: string;
    method: PaymentMethod;
    status: 'Secured' | 'Fraud';
    reason: string;
  }) => Promise<{ ok: boolean; error?: string }>;
  onDeleteRegistryEntry: (id: string) => Promise<{ ok: boolean; error?: string }>;
  onOpenOwnerConsole: () => void;
}

const METHOD_LABELS: Record<PaymentMethod, string> = {
  bank_transfer: 'Bank Transfer / IBAN / Wire',
  upi: 'UPI / Instant ID',
  card_merchant: 'Card / Merchant Checkout',
  digital_wallet: 'Digital Wallet (PayPal / Zelle / Pix)',
  crypto: 'Crypto Wallet',
};

const CURRENCIES = ['USD', 'INR', 'EUR', 'GBP', 'AED', 'SGD', 'CAD', 'AUD', 'BRL', 'JPY'];

export function PaymentGuardView({
  language,
  isOwner,
  paymentRegistry,
  settings,
  onPaymentResultAlert,
  onAddRegistryEntry,
  onDeleteRegistryEntry,
  onOpenOwnerConsole,
}: PaymentGuardViewProps) {
  const copy = getUiCopy(language);

  const [method, setMethod] = useState<PaymentMethod>('bank_transfer');
  const [receiverName, setReceiverName] = useState('');
  const [receiverIdentifier, setReceiverIdentifier] = useState('');
  const [amount, setAmount] = useState('125.00');
  const [currency, setCurrency] = useState('USD');
  const [note, setNote] = useState('');

  const [isChecking, setIsChecking] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<PaymentCheckResult | null>(null);
  const [txDecision, setTxDecision] = useState<'none' | 'completed' | 'blocked'>('none');
  const [recentChecks, setRecentChecks] = useState<PaymentCheckResult[]>([]);

  // Owner quick-add registry state
  const [regStatus, setRegStatus] = useState<'Fraud' | 'Secured'>('Fraud');
  const [regReason, setRegReason] = useState('');
  const [regSaving, setRegSaving] = useState(false);
  const [regFeedback, setRegFeedback] = useState<string | null>(null);

  const handleLoadSample = (sampleId: string) => {
    const sample = PAYMENT_SAMPLE_SCENARIOS.find((s) => s.id === sampleId);
    if (!sample) return;
    setMethod(sample.method);
    setReceiverName(sample.receiverName);
    setReceiverIdentifier(sample.receiverIdentifier);
    setAmount(sample.amount);
    setCurrency(sample.currency);
    setNote(sample.note);
    setErrorMessage(null);
    setTxDecision('none');
  };

  const handleCheckTransaction = async (e: FormEvent) => {
    e.preventDefault();
    if (!receiverIdentifier.trim()) {
      setErrorMessage('Please enter the receiver account, UPI ID, IBAN, or wallet.');
      return;
    }

    const numericAmount = Number(amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      setErrorMessage('Please enter a valid transaction amount greater than 0.');
      return;
    }

    setIsChecking(true);
    setErrorMessage(null);
    setTxDecision('none');

    try {
      const response = await fetch('/api/payment/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          method,
          receiverName: receiverName.trim(),
          receiverIdentifier: receiverIdentifier.trim(),
          amount: numericAmount,
          currency,
          note: note.trim(),
          language,
        }),
      });

      const payload = (await response.json()) as PaymentCheckResult & { error?: string };
      if (!response.ok) {
        setErrorMessage(payload.error || 'Could not verify receiver account right now.');
        return;
      }

      setResult(payload);
      setRecentChecks((prev) => [payload, ...prev].slice(0, 8));
      onPaymentResultAlert(payload);
    } catch {
      setErrorMessage('Network error while checking receiver security. Please try again.');
    } finally {
      setIsChecking(false);
    }
  };

  const handleOwnerFlagCurrent = async (targetStatus: 'Fraud' | 'Secured') => {
    if (!isOwner || !result) return;
    setRegSaving(true);
    setRegFeedback(null);
    const res = await onAddRegistryEntry({
      identifier: result.receiverIdentifier,
      displayName: result.receiverName || result.receiverIdentifier,
      method: result.method,
      status: targetStatus,
      reason:
        regReason.trim() ||
        (targetStatus === 'Fraud'
          ? `Owner marked receiver as Fraud during payment review (${result.headline}).`
          : `Owner verified receiver as Secured during payment review.`),
    });
    setRegSaving(false);
    if (res.ok) {
      setRegFeedback(`Saved "${result.receiverIdentifier}" as ${targetStatus} in owner registry.`);
      setRegReason('');
    } else {
      setRegFeedback(res.error || 'Failed to update registry.');
    }
  };

  const handleOwnerAddCustom = async (e: FormEvent) => {
    e.preventDefault();
    if (!isOwner || !receiverIdentifier.trim()) return;
    setRegSaving(true);
    setRegFeedback(null);
    const res = await onAddRegistryEntry({
      identifier: receiverIdentifier.trim(),
      displayName: receiverName.trim() || receiverIdentifier.trim(),
      method,
      status: regStatus,
      reason: regReason.trim(),
    });
    setRegSaving(false);
    if (res.ok) {
      setRegFeedback(`Saved "${receiverIdentifier.trim()}" as ${regStatus}.`);
      setRegReason('');
    } else {
      setRegFeedback(res.error || 'Failed to add registry item.');
    }
  };

  const isFraud = result?.receiverStatus === 'Fraud';
  const isSuspicious = result?.receiverStatus === 'Suspicious';
  const isSecured = result?.receiverStatus === 'Secured';

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 sm:p-8 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <CreditCard className="w-4 h-4" aria-hidden="true" />
              <span>Pre-Payment Receiver Shield</span>
            </div>
            <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-50">
              {copy.paymentTitle}
            </h1>
            <p className="text-sm text-slate-300 max-w-2xl leading-relaxed">
              {copy.paymentSubtitle}
            </p>
          </div>
          <div className="rounded-xl border border-slate-700/70 bg-[#050A17]/80 px-4 py-3 text-xs space-y-1 shrink-0">
            <p className="text-slate-400">Owner Alert Threshold</p>
            <p className="font-mono text-sm font-semibold text-cyan-300 tabular-nums">
              {settings.highRiskAlertThreshold} / 100 Risk
            </p>
          </div>
        </div>
      </section>

      {/* Instant Transaction Security Notification Banner */}
      {result && (
        <section
          role="alert"
          className={`rounded-2xl border px-5 py-4 cyber-glass-panel transition-all duration-300 ${
            isSecured
              ? 'border-emerald-500/45 bg-gradient-to-r from-emerald-950/75 via-emerald-900/25 to-[#061A12]/85'
              : isFraud
                ? 'border-rose-500/55 bg-gradient-to-r from-rose-950/85 via-rose-900/35 to-[#1F060D]/90'
                : 'border-amber-500/50 bg-gradient-to-r from-amber-950/75 via-amber-900/25 to-[#1E1405]/85'
          }`}
        >
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              {isSecured ? (
                <ShieldCheck className="w-6 h-6 text-emerald-300 shrink-0 mt-0.5" aria-hidden="true" />
              ) : isFraud ? (
                <ShieldAlert className="w-6 h-6 text-rose-300 shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <AlertTriangle className="w-6 h-6 text-amber-300 shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-xs font-bold uppercase tracking-wide ${
                      isSecured
                        ? 'bg-emerald-500/25 text-emerald-200 border border-emerald-400/40'
                        : isFraud
                          ? 'bg-rose-500/30 text-rose-100 border border-rose-400/50'
                          : 'bg-amber-500/25 text-amber-100 border border-amber-400/45'
                    }`}
                  >
                    {isSecured
                      ? copy.paymentSecuredBadge
                      : isFraud
                        ? copy.paymentFraudBadge
                        : copy.paymentSuspiciousBadge}
                  </span>
                  <span className="font-mono text-xs text-slate-300 tabular-nums">
                    {result.riskScore} / 100 Risk
                  </span>
                </div>
                <p className="text-sm sm:text-base font-semibold text-slate-50">
                  <BellRing className="w-3.5 h-3.5 inline mr-1.5 opacity-80" aria-hidden="true" />
                  {result.transactionNotificationTitle}
                </p>
                <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                  {result.transactionNotificationBody}
                </p>
              </div>
            </div>

            {/* Simulated Pay vs Block Controls */}
            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              {isFraud ? (
                <button
                  type="button"
                  onClick={() => setTxDecision('blocked')}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs sm:text-sm font-semibold cursor-pointer"
                >
                  <Ban className="w-4 h-4" aria-hidden="true" />
                  <span>{copy.paymentBlockedBtn}</span>
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={() => setTxDecision('completed')}
                    className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-white text-xs sm:text-sm font-semibold cursor-pointer ${
                      isSecured
                        ? 'bg-emerald-600 hover:bg-emerald-500'
                        : 'bg-amber-600 hover:bg-amber-500'
                    }`}
                  >
                    <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                    <span>{copy.paymentProceedBtn}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setTxDecision('blocked')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-slate-700 bg-black/30 hover:bg-slate-800 text-slate-200 text-xs font-medium cursor-pointer"
                  >
                    <span>Cancel Transfer</span>
                  </button>
                </>
              )}
            </div>
          </div>

          {txDecision !== 'none' && (
            <div
              className={`mt-4 rounded-xl border px-4 py-3 text-xs sm:text-sm ${
                txDecision === 'completed'
                  ? 'border-emerald-400/40 bg-emerald-950/60 text-emerald-100'
                  : 'border-rose-400/40 bg-rose-950/60 text-rose-100'
              }`}
            >
              {txDecision === 'completed' ? (
                <span>
                  Simulated transaction authorized for{' '}
                  <strong className="font-mono">
                    {result.amount} {result.currency}
                  </strong>{' '}
                  to <strong className="font-mono">{result.receiverIdentifier}</strong> ({result.receiverStatus}).
                  No real bank funds were moved in this interactive prototype.
                </span>
              ) : (
                <span>
                  Transaction safely cancelled and blocked before funds left your account. Report the receiver if they pressured you for urgent payment.
                </span>
              )}
            </div>
          )}
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Payment Verification Form */}
        <section className="lg:col-span-6 rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 space-y-5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-slate-400 mr-1">Test scenarios:</span>
            {PAYMENT_SAMPLE_SCENARIOS.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => handleLoadSample(s.id)}
                className={`px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                  s.badge === 'Secured'
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20'
                    : s.badge === 'Fraud'
                      ? 'border-rose-500/35 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20'
                      : 'border-amber-500/35 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20'
                }`}
              >
                {s.label}
              </button>
            ))}
          </div>

          <form onSubmit={handleCheckTransaction} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="pay-method" className="block text-xs font-semibold text-slate-300">
                {copy.paymentMethodLabel}
              </label>
              <select
                id="pay-method"
                value={method}
                onChange={(e) => setMethod(e.target.value as PaymentMethod)}
                className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
              >
                {Object.entries(METHOD_LABELS).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div className="space-y-1.5">
                <label htmlFor="pay-receiver-name" className="block text-xs font-semibold text-slate-300">
                  {copy.paymentReceiverNameLabel}
                </label>
                <input
                  id="pay-receiver-name"
                  type="text"
                  value={receiverName}
                  onChange={(e) => setReceiverName(e.target.value)}
                  placeholder="e.g. Acme Utility or Support Desk"
                  className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="pay-receiver-id" className="block text-xs font-semibold text-slate-300">
                  {copy.paymentReceiverIdLabel}
                </label>
                <input
                  id="pay-receiver-id"
                  type="text"
                  value={receiverIdentifier}
                  onChange={(e) => setReceiverIdentifier(e.target.value)}
                  placeholder="Account / UPI ID / IBAN / 0x..."
                  className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3.5">
              <div className="col-span-2 space-y-1.5">
                <label htmlFor="pay-amount" className="block text-xs font-semibold text-slate-300">
                  {copy.paymentAmountLabel}
                </label>
                <input
                  id="pay-amount"
                  type="number"
                  step="0.01"
                  min="0.01"
                  value={amount}
                  onChange={(e) => setAmount(e.target.value)}
                  className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="pay-currency" className="block text-xs font-semibold text-slate-300">
                  {copy.paymentCurrencyLabel}
                </label>
                <select
                  id="pay-currency"
                  value={currency}
                  onChange={(e) => setCurrency(e.target.value)}
                  className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
                >
                  {CURRENCIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="pay-note" className="block text-xs font-semibold text-slate-300">
                {copy.paymentNoteLabel}
              </label>
              <textarea
                id="pay-note"
                rows={2}
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Optional: Invoice number, refund request, delivery fee, etc."
                className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>

            <p className="text-xs text-slate-400">{copy.paymentPrivacyTip}</p>

            {errorMessage && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-950/60 px-4 py-2.5 text-xs text-rose-200">
                {errorMessage}
              </div>
            )}

            <button
              type="submit"
              disabled={isChecking}
              className="w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 disabled:opacity-60 text-white text-sm font-semibold transition-all cursor-pointer"
            >
              <ArrowRightLeft className="w-4 h-4" aria-hidden="true" />
              <span>{isChecking ? copy.paymentVerifyingBtn : copy.paymentVerifyBtn}</span>
            </button>
          </form>
        </section>

        {/* Right: Detailed Verification Analysis */}
        <section className="lg:col-span-6 rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 space-y-5">
          {!result ? (
            <div className="h-full min-h-[300px] flex flex-col items-center justify-center text-center space-y-3 px-4">
              <div className="w-12 h-12 rounded-2xl border border-cyan-400/35 bg-cyan-500/10 flex items-center justify-center">
                <Sparkles className="w-6 h-6 text-cyan-300" aria-hidden="true" />
              </div>
              <h2 className="font-display text-lg font-semibold text-slate-100">
                Ready to Verify Receiver Account
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 max-w-md leading-relaxed">
                Enter the receiver&apos;s UPI ID, bank account, IBAN, or wallet on the left—or click a sample scenario—to receive an instant <strong className="text-emerald-300">Secured</strong> or <strong className="text-rose-300">Fraud</strong> notification before sending money.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex items-start justify-between gap-4 border-b border-slate-800/80 pb-4">
                <div className="space-y-1">
                  <p className="text-xs text-slate-400 font-mono">
                    {result.receiverName} · {result.receiverIdentifier}
                  </p>
                  <h2 className="font-display text-lg font-bold text-slate-50">{result.headline}</h2>
                </div>
                <div
                  className={`px-3 py-1.5 rounded-xl border text-right shrink-0 ${
                    isSecured
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                      : isFraud
                        ? 'border-rose-500/45 bg-rose-500/20 text-rose-200'
                        : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                  }`}
                >
                  <p className="text-xs font-bold">{result.receiverStatus}</p>
                  <p className="font-mono text-xs tabular-nums">{result.riskScore}/100</p>
                </div>
              </div>

              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Security Assessment
                </h3>
                <p className="text-sm text-slate-200 leading-relaxed">{result.explanation}</p>
                <p className="text-xs text-slate-400 leading-relaxed">{result.uncertaintyNote}</p>
              </div>

              <div className="pt-2 border-t border-slate-800/80">
                <ScamDnaFingerprintCard
                  dna={result.scamDna}
                  riskScore={result.riskScore}
                  warningSigns={result.warningSigns}
                  language={language}
                  surfaceClassName="border-slate-800 bg-[#050A17]/80"
                />
              </div>

              {result.warningSigns.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Detected Signals
                  </h3>
                  <div className="space-y-2">
                    {result.warningSigns.map((sign, idx) => (
                      <div
                        key={`${sign.label}-${idx}`}
                        className="rounded-xl border border-slate-800 bg-[#050A17]/75 p-3 space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-100">{sign.label}</span>
                          <span
                            className={`text-[11px] font-mono uppercase ${
                              sign.severity === 'high'
                                ? 'text-rose-300'
                                : sign.severity === 'medium'
                                  ? 'text-amber-300'
                                  : 'text-emerald-300'
                            }`}
                          >
                            {sign.severity}
                          </span>
                        </div>
                        <p className="text-xs text-slate-300">{sign.explanation}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Recommended Actions
                </h3>
                <ul className="space-y-1.5 text-xs sm:text-sm text-slate-200">
                  {result.recommendations.map((rec, i) => (
                    <li key={i} className="flex items-start gap-2">
                      <CheckCircle2 className="w-4 h-4 text-cyan-300 shrink-0 mt-0.5" aria-hidden="true" />
                      <span>{rec}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* Owner Quick Registry Action */}
              {isOwner ? (
                <div className="rounded-xl border border-cyan-500/35 bg-cyan-950/30 p-3.5 space-y-2">
                  <p className="text-xs font-semibold text-cyan-200">
                    Owner Registry Quick Action (kkchavii@gmail.com)
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={regSaving}
                      onClick={() => void handleOwnerFlagCurrent('Fraud')}
                      className="px-3 py-1.5 rounded-lg bg-rose-600/85 hover:bg-rose-500 text-xs font-semibold text-white cursor-pointer"
                    >
                      Save as Fraud Account
                    </button>
                    <button
                      type="button"
                      disabled={regSaving}
                      onClick={() => void handleOwnerFlagCurrent('Secured')}
                      className="px-3 py-1.5 rounded-lg bg-emerald-600/85 hover:bg-emerald-500 text-xs font-semibold text-white cursor-pointer"
                    >
                      Save as Secured Account
                    </button>
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-slate-800 bg-black/25 px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs text-slate-400">
                  <span className="flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                    <span>Only owner (kkchavii@gmail.com) can modify the Fraud/Secured registry.</span>
                  </span>
                  <button
                    type="button"
                    onClick={onOpenOwnerConsole}
                    className="text-cyan-300 hover:text-cyan-200 font-medium whitespace-nowrap cursor-pointer"
                  >
                    Owner Sign-In
                  </button>
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Fraud & Secured Receiver Registry */}
      <section className="rounded-2xl border border-slate-800/80 bg-[#0A1124]/75 cyber-glass-panel p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-lg font-bold text-slate-50">
              {copy.paymentRegistryTitle}
            </h2>
            <p className="text-xs text-slate-400">
              Known Secured merchants and flagged Fraud receiver handles checked automatically on every transaction.
            </p>
          </div>
          {!isOwner && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg border border-slate-700 bg-black/30 text-xs text-slate-300">
              <Lock className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
              <span>Owner-Editable Only</span>
            </span>
          )}
        </div>

        {isOwner && (
          <form
            onSubmit={handleOwnerAddCustom}
            className="rounded-xl border border-cyan-500/30 bg-[#050A17]/80 p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
          >
            <div className="md:col-span-3 space-y-1">
              <label className="block text-[11px] font-semibold text-slate-300">
                Receiver ID (Uses Form Field Above)
              </label>
              <input
                type="text"
                value={receiverIdentifier}
                onChange={(e) => setReceiverIdentifier(e.target.value)}
                placeholder="Account / UPI / Wallet"
                className="w-full rounded-lg border border-slate-700 bg-[#0A1124] px-3 py-2 text-xs font-mono text-slate-100"
              />
            </div>
            <div className="md:col-span-2 space-y-1">
              <label className="block text-[11px] font-semibold text-slate-300">Status</label>
              <select
                value={regStatus}
                onChange={(e) => setRegStatus(e.target.value as 'Fraud' | 'Secured')}
                className="w-full rounded-lg border border-slate-700 bg-[#0A1124] px-3 py-2 text-xs text-slate-100"
              >
                <option value="Fraud">Fraud</option>
                <option value="Secured">Secured</option>
              </select>
            </div>
            <div className="md:col-span-5 space-y-1">
              <label className="block text-[11px] font-semibold text-slate-300">
                Owner Verification Note
              </label>
              <input
                type="text"
                value={regReason}
                onChange={(e) => setRegReason(e.target.value)}
                placeholder="Reason for marking Fraud or Secured..."
                className="w-full rounded-lg border border-slate-700 bg-[#0A1124] px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div className="md:col-span-2">
              <button
                type="submit"
                disabled={regSaving || !receiverIdentifier.trim()}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Add Entry</span>
              </button>
            </div>
          </form>
        )}

        {regFeedback && (
          <p className="text-xs text-cyan-300">{regFeedback}</p>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {paymentRegistry.map((item) => (
            <div
              key={item.id}
              className={`rounded-xl border p-3.5 flex items-start justify-between gap-3 ${
                item.status === 'Fraud'
                  ? 'border-rose-500/35 bg-rose-950/20'
                  : 'border-emerald-500/35 bg-emerald-950/20'
              }`}
            >
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] font-bold uppercase ${
                      item.status === 'Fraud'
                        ? 'bg-rose-500/25 text-rose-200'
                        : 'bg-emerald-500/25 text-emerald-200'
                    }`}
                  >
                    {item.status}
                  </span>
                  <span className="text-xs font-semibold text-slate-100 truncate">
                    {item.displayName}
                  </span>
                </div>
                <p className="text-xs font-mono text-cyan-200 break-all">{item.identifier}</p>
                <p className="text-xs text-slate-300">{item.reason}</p>
              </div>
              {isOwner && (
                <button
                  type="button"
                  onClick={() => void onDeleteRegistryEntry(item.id)}
                  aria-label={`Remove ${item.identifier}`}
                  className="p-1.5 rounded-lg border border-slate-700/80 text-slate-400 hover:text-rose-300 hover:border-rose-500/40 shrink-0 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ))}
        </div>

        {recentChecks.length > 0 && (
          <div className="pt-2 border-t border-slate-800/80 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Recent Transaction Checks (This Session)
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {recentChecks.map((check) => (
                <button
                  key={check.id}
                  type="button"
                  onClick={() => {
                    setResult(check);
                    setTxDecision('none');
                  }}
                  className="text-left rounded-xl border border-slate-800 bg-[#050A17]/75 hover:border-slate-600 p-3 space-y-1 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`text-xs font-bold ${
                        check.receiverStatus === 'Secured'
                          ? 'text-emerald-300'
                          : check.receiverStatus === 'Fraud'
                            ? 'text-rose-300'
                            : 'text-amber-300'
                      }`}
                    >
                      {check.receiverStatus}
                    </span>
                    <span className="font-mono text-xs text-slate-400">
                      {check.amount} {check.currency}
                    </span>
                  </div>
                  <p className="text-xs font-mono text-slate-200 truncate">
                    {check.receiverIdentifier}
                  </p>
                </button>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
