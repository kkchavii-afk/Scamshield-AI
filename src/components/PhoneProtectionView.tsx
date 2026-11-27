import { useState } from 'react';
import {
  Bell,
  BellRing,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Globe,
  Loader2,
  MessageSquareWarning,
  Phone,
  PhoneCall,
  ShieldCheck,
  Trash2,
  Unlink,
} from 'lucide-react';
import { COUNTRY_DIAL_OPTIONS } from '../data/countries';
import { getUiCopy } from '../data/i18n';
import type {
  LanguageCode,
  LinkedPhoneProfile,
  PhoneAlertItem,
  ScanAnalysisResult,
  ScanMode,
} from '../types/scam';
import { getThreatMeta } from './RiskGauge';

interface PhoneProtectionViewProps {
  language: LanguageCode;
  profile: LinkedPhoneProfile | null;
  alerts: PhoneAlertItem[];
  latestBannerAlert: PhoneAlertItem | null;
  onSaveProfile: (profile: LinkedPhoneProfile | null) => void;
  onAddAlert: (alert: PhoneAlertItem, showBanner?: boolean) => void;
  onClearAlerts: () => void;
  onDismissBannerAlert: () => void;
  onQuickCheck: (
    mode: ScanMode,
    content: string,
    phoneOpts?: { countryDialCode?: string; countryName?: string }
  ) => void;
}

export function buildAlertSmsLink(phoneNumber: string, alert: PhoneAlertItem): string {
  const cleanTarget = phoneNumber.replace(/[^\d+]/g, '');
  const body = `ScamShield AI Alert (${alert.classification} · ${alert.riskScore}/100)\nFrom: ${alert.senderOrSource}\nFinding: ${alert.reason}\nPreview: ${alert.preview}`;
  return `sms:${cleanTarget}?body=${encodeURIComponent(body)}`;
}

export function PhoneProtectionView({
  language,
  profile,
  alerts,
  latestBannerAlert,
  onSaveProfile,
  onAddAlert,
  onClearAlerts,
  onDismissBannerAlert,
  onQuickCheck,
}: PhoneProtectionViewProps) {
  const copy = getUiCopy(language);

  const [linkCountryIso, setLinkCountryIso] = useState<string>('IN');
  const [phoneInput, setPhoneInput] = useState('');
  const [notifyHighRisk, setNotifyHighRisk] = useState(true);
  const [notifySpam, setNotifySpam] = useState(true);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [copiedAlertId, setCopiedAlertId] = useState<string | null>(null);

  const [incomingSender, setIncomingSender] = useState('');
  const [incomingBody, setIncomingBody] = useState('');
  const [isScreening, setIsScreening] = useState(false);
  const [screenError, setScreenError] = useState<string | null>(null);

  const [anonMode, setAnonMode] = useState<ScanMode>('phone');
  const [anonCountryIso, setAnonCountryIso] = useState<string>('IN');
  const [anonInput, setAnonInput] = useState('');

  const selectedLinkCountry =
    COUNTRY_DIAL_OPTIONS.find((c) => c.iso === linkCountryIso) ?? COUNTRY_DIAL_OPTIONS[0];
  const selectedAnonCountry =
    COUNTRY_DIAL_OPTIONS.find((c) => c.iso === anonCountryIso) ?? COUNTRY_DIAL_OPTIONS[0];

  const handleLinkNumber = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = phoneInput.trim();
    const hasExplicitPlus = /^\s*(\+|00)/.test(cleaned);
    const fullDisplay =
      !hasExplicitPlus && selectedLinkCountry.dialCode
        ? `${selectedLinkCountry.dialCode} ${cleaned}`.trim()
        : cleaned;

    const totalDigits = fullDisplay.replace(/\D/g, '');
    if (totalDigits.length < 7 || totalDigits.length > 15) {
      setLinkError('Please enter a valid mobile number (7 to 15 digits including country code).');
      return;
    }

    let browserAlertsEnabled = false;
    if (typeof Notification !== 'undefined' && Notification.permission === 'default') {
      try {
        const perm = await Notification.requestPermission();
        browserAlertsEnabled = perm === 'granted';
      } catch {
        browserAlertsEnabled = false;
      }
    } else if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
      browserAlertsEnabled = true;
    }

    const nextProfile: LinkedPhoneProfile = {
      countryIso: selectedLinkCountry.iso,
      dialCode: selectedLinkCountry.dialCode,
      countryName: selectedLinkCountry.name,
      phoneNumber: fullDisplay,
      verified: true,
      linkedAt: new Date().toISOString(),
      notifyOnHighRisk: notifyHighRisk,
      notifyOnSpam: notifySpam,
      browserAlertsEnabled,
    };

    setLinkError(null);
    onSaveProfile(nextProfile);
    setPhoneInput('');

    if (browserAlertsEnabled && typeof Notification !== 'undefined') {
      new Notification(`ScamShield Alerts Active for ${fullDisplay}`, {
        body: `Scam and spam detections will trigger alerts for ${fullDisplay}.`,
      });
    }
  };

  const handleUnlink = () => {
    onSaveProfile(null);
    onDismissBannerAlert();
  };

  const handleScreenIncomingMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!incomingBody.trim()) {
      setScreenError('Paste an incoming SMS or WhatsApp message to screen.');
      return;
    }

    setIsScreening(true);
    setScreenError(null);

    try {
      const payloadText = incomingSender.trim()
        ? `Sender: ${incomingSender.trim()}\nMessage: ${incomingBody.trim()}`
        : incomingBody.trim();

      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: 'message',
          content: payloadText,
          language,
        }),
      });

      const data = (await response.json()) as ScanAnalysisResult & { error?: string };
      if (!response.ok) {
        setScreenError(data.error || 'Unable to screen this incoming message.');
        return;
      }

      const isWorry =
        data.classification === 'High Risk' ||
        data.classification === 'Suspicious' ||
        (profile?.notifyOnSpam && data.spamAssessment?.isSpam);

      const newAlert: PhoneAlertItem = {
        id: data.id,
        targetLinkedNumber: profile?.phoneNumber,
        senderOrSource: incomingSender.trim() || 'Forwarded Message',
        preview: incomingBody.trim().slice(0, 140),
        classification: data.classification,
        riskScore: data.riskScore,
        isSpam: Boolean(data.spamAssessment?.isSpam),
        reason: data.headline,
        deliveryChannel: profile?.browserAlertsEnabled
          ? 'In-App & Browser Notification'
          : 'In-App Alert',
        receivedAt: new Date().toISOString(),
      };

      onAddAlert(newAlert, Boolean(isWorry));

      if (
        isWorry &&
        profile?.browserAlertsEnabled &&
        typeof Notification !== 'undefined' &&
        Notification.permission === 'granted'
      ) {
        new Notification(`ScamShield Alert for ${profile.phoneNumber}`, {
          body: `${data.classification} (${data.riskScore}/100) from ${newAlert.senderOrSource}: ${data.headline}`,
        });
      }

      setIncomingSender('');
      setIncomingBody('');
    } catch {
      setScreenError('Network error while screening incoming message.');
    } finally {
      setIsScreening(false);
    }
  };

  const handleTestScamAlert = () => {
    setIncomingSender('+1 (800) 555-0199');
    setIncomingBody(
      'FINAL NOTICE: Your bank card is suspended. Reply with your 6-digit OTP or tap http://secure-bank-verify-login.com now.'
    );
  };

  const handleCopyAlert = async (alert: PhoneAlertItem) => {
    try {
      const target = alert.targetLinkedNumber || profile?.phoneNumber || '';
      const text = `ScamShield AI Alert${target ? ` for ${target}` : ''}\nClassification: ${alert.classification} (${alert.riskScore}/100)\nSource: ${alert.senderOrSource}\nSummary: ${alert.reason}\nPreview: ${alert.preview}`;
      await navigator.clipboard.writeText(text);
      setCopiedAlertId(alert.id);
      window.setTimeout(() => setCopiedAlertId(null), 2000);
    } catch {
      setCopiedAlertId(null);
    }
  };

  const handleAnonSubmit = () => {
    const trimmed = anonInput.trim();
    if (!trimmed) return;
    if (anonMode === 'phone') {
      const hasExplicitPlus = /^\s*(\+|00)/.test(trimmed);
      const fullNum =
        !hasExplicitPlus && selectedAnonCountry.dialCode
          ? `${selectedAnonCountry.dialCode} ${trimmed}`.trim()
          : trimmed;
      onQuickCheck('phone', fullNum, {
        countryDialCode: hasExplicitPlus ? undefined : selectedAnonCountry.dialCode || undefined,
        countryName: hasExplicitPlus ? undefined : selectedAnonCountry.name,
      });
      return;
    }
    onQuickCheck(anonMode, trimmed);
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{copy.phoneTitle}</h1>
        <p className="text-sm text-slate-400 mt-1">{copy.phoneSubtitle}</p>
      </div>

      {latestBannerAlert && (
        <div
          role="alert"
          className="rounded-2xl border border-rose-500/45 bg-gradient-to-r from-rose-950/75 via-rose-900/35 to-[#1F080E]/85 cyber-glass-panel p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
        >
          <div className="flex items-start gap-3">
            <BellRing className="w-5 h-5 text-rose-300 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-1">
              <p className="text-xs font-semibold text-rose-300">
                {copy.phoneNotifyBannerTitle}:{' '}
                <span className="font-mono text-rose-100">
                  {latestBannerAlert.targetLinkedNumber || profile?.phoneNumber}
                </span>
              </p>
              <p className="text-sm text-slate-100">
                <span className="font-mono">{latestBannerAlert.senderOrSource}</span> —{' '}
                {latestBannerAlert.reason} ({latestBannerAlert.riskScore}/100)
              </p>
              <p className="text-xs text-slate-300">{latestBannerAlert.deliveryChannel}</p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {(latestBannerAlert.targetLinkedNumber || profile?.phoneNumber) && (
              <a
                href={buildAlertSmsLink(
                  latestBannerAlert.targetLinkedNumber || profile?.phoneNumber || '',
                  latestBannerAlert
                )}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-rose-400/45 bg-rose-500/20 text-xs font-medium text-rose-100 hover:bg-rose-500/30 whitespace-nowrap"
              >
                <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{copy.forwardViaSmsBtn}</span>
              </a>
            )}
            <button
              type="button"
              onClick={() => void handleCopyAlert(latestBannerAlert)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-600/80 bg-slate-900/60 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer whitespace-nowrap"
            >
              {copiedAlertId === latestBannerAlert.id ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              ) : (
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>
                {copiedAlertId === latestBannerAlert.id ? copy.historyCopiedBtn : copy.historyCopyBtn}
              </span>
            </button>
            <button
              type="button"
              onClick={onDismissBannerAlert}
              className="px-3 py-1.5 rounded-lg border border-rose-500/40 text-xs font-medium text-rose-200 hover:bg-rose-500/20 cursor-pointer whitespace-nowrap"
            >
              {copy.clearBtn}
            </button>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 rounded-2xl border border-slate-700/70 bg-[#0A1224]/85 cyber-glass-panel p-6 space-y-5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Bell className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">{copy.phoneOpt1Title}</h2>
            </div>
            {profile && (
              <button
                type="button"
                onClick={handleUnlink}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-200 cursor-pointer whitespace-nowrap shrink-0"
              >
                <Unlink className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{copy.phoneUnlinkBtn}</span>
              </button>
            )}
          </div>

          {!profile ? (
            <form onSubmit={handleLinkNumber} className="space-y-4">
              <p className="text-sm text-slate-300 leading-relaxed">{copy.phoneOpt1Desc}</p>

              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                <div className="sm:col-span-5">
                  <label
                    htmlFor="link-country-select"
                    className="block text-xs font-medium text-slate-300 mb-1.5"
                  >
                    {copy.selectCountryLabel}
                  </label>
                  <select
                    id="link-country-select"
                    value={linkCountryIso}
                    onChange={(e) => setLinkCountryIso(e.target.value)}
                    className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/95 px-3 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400 cursor-pointer"
                  >
                    {COUNTRY_DIAL_OPTIONS.map((c) => (
                      <option key={c.iso} value={c.iso} className="bg-[#091020] text-slate-100">
                        {c.dialCode ? `${c.name} (${c.dialCode})` : c.name}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="sm:col-span-7">
                  <label
                    htmlFor="link-phone-input"
                    className="block text-xs font-medium text-slate-300 mb-1.5"
                  >
                    {copy.phoneOpt1InputLabel}
                  </label>
                  <div className="flex items-center rounded-xl border border-slate-700/80 bg-[#050A17]/90 focus-within:border-cyan-400 overflow-hidden">
                    {selectedLinkCountry.dialCode && (
                      <span className="px-3 py-2.5 bg-slate-800/60 border-r border-slate-700/70 font-mono text-sm text-cyan-300 shrink-0">
                        {selectedLinkCountry.dialCode}
                      </span>
                    )}
                    <input
                      id="link-phone-input"
                      type="tel"
                      value={phoneInput}
                      onChange={(e) => setPhoneInput(e.target.value)}
                      placeholder={copy.phoneDigitsPlaceholder}
                      className="w-full bg-transparent px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
                    />
                  </div>
                </div>
              </div>

              <div className="space-y-2 text-xs text-slate-300">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={notifyHighRisk}
                    onChange={(e) => setNotifyHighRisk(e.target.checked)}
                    className="rounded border-slate-600 bg-[#050A17]"
                  />
                  <span>
                    {copy.classificationLabels['High Risk']} / {copy.classificationLabels.Suspicious}
                  </span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={notifySpam}
                    onChange={(e) => setNotifySpam(e.target.checked)}
                    className="rounded border-slate-600 bg-[#050A17]"
                  />
                  <span>{copy.spamSectionTitle}</span>
                </label>
              </div>

              {linkError && <p className="text-xs text-rose-300">{linkError}</p>}

              <button
                type="submit"
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-600 text-sm font-semibold text-white hover:from-blue-500 hover:to-cyan-500 transition-all cursor-pointer"
              >
                <Phone className="w-4 h-4" aria-hidden="true" />
                <span>{copy.phoneOpt1Btn}</span>
              </button>
            </form>
          ) : (
            <div className="space-y-5">
              <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" aria-hidden="true" />
                  <div>
                    <p className="text-sm font-semibold text-slate-100 font-mono">
                      {profile.phoneNumber}
                    </p>
                    <p className="text-xs text-slate-300">
                      {profile.countryName ? `${profile.countryName} · ` : ''}
                      {copy.phoneProtectedLabel}
                    </p>
                  </div>
                </div>
                <span className="text-xs font-medium text-emerald-300">
                  {copy.phoneProtectedLabel}
                </span>
              </div>

              <form onSubmit={handleScreenIncomingMessage} className="space-y-3 pt-2 border-t border-slate-800/80">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-sm font-semibold text-slate-100">{copy.phoneScreenTitle}</p>
                  <button
                    type="button"
                    onClick={handleTestScamAlert}
                    className="text-xs text-cyan-300 hover:text-cyan-200 underline cursor-pointer"
                  >
                    {copy.phoneLoadTestAlert}
                  </button>
                </div>

                <input
                  type="text"
                  value={incomingSender}
                  onChange={(e) => setIncomingSender(e.target.value)}
                  placeholder="+1 800 555 0199"
                  className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
                />

                <textarea
                  rows={3}
                  value={incomingBody}
                  onChange={(e) => setIncomingBody(e.target.value)}
                  placeholder={copy.messageInputPlaceholder}
                  className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 resize-y"
                />

                {screenError && <p className="text-xs text-rose-300">{screenError}</p>}

                <button
                  type="submit"
                  disabled={isScreening}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-600 text-sm font-semibold text-white hover:from-blue-500 hover:to-cyan-500 disabled:opacity-50 cursor-pointer"
                >
                  {isScreening ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                      <span>{copy.analyzingBtn}</span>
                    </>
                  ) : (
                    <>
                      <BellRing className="w-4 h-4" aria-hidden="true" />
                      <span>{copy.phoneScreenBtn}</span>
                    </>
                  )}
                </button>
              </form>
            </div>
          )}
        </section>

        <section className="lg:col-span-5 rounded-2xl border border-slate-700/70 bg-[#0A1224]/85 cyber-glass-panel p-6 space-y-4 self-start">
          <div className="flex items-center gap-2.5">
            <PhoneCall className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">{copy.phoneOpt2Title}</h2>
          </div>

          <p className="text-sm text-slate-300 leading-relaxed">{copy.phoneOpt2Desc}</p>

          <div className="flex items-center gap-1 p-1 rounded-xl bg-[#040812]/90 border border-slate-700/70">
            <button
              type="button"
              onClick={() => setAnonMode('phone')}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium cursor-pointer ${
                anonMode === 'phone'
                  ? 'bg-gradient-to-r from-blue-600 to-cyan-600 text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Phone className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{copy.tabPhone}</span>
            </button>
            <button
              type="button"
              onClick={() => setAnonMode('url')}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium cursor-pointer ${
                anonMode === 'url'
                  ? 'bg-gradient-to-r from-blue-600 to-cyan-600 text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Globe className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{copy.tabUrl}</span>
            </button>
            <button
              type="button"
              onClick={() => setAnonMode('message')}
              className={`flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium cursor-pointer ${
                anonMode === 'message'
                  ? 'bg-gradient-to-r from-blue-600 to-cyan-600 text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <MessageSquareWarning className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{copy.tabMessage}</span>
            </button>
          </div>

          {anonMode === 'phone' && (
            <div>
              <label
                htmlFor="anon-country-select"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                {copy.selectCountryLabel}
              </label>
              <select
                id="anon-country-select"
                value={anonCountryIso}
                onChange={(e) => setAnonCountryIso(e.target.value)}
                className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/95 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-400 cursor-pointer"
              >
                {COUNTRY_DIAL_OPTIONS.map((c) => (
                  <option key={c.iso} value={c.iso} className="bg-[#091020] text-slate-100">
                    {c.dialCode ? `${c.name} (${c.dialCode})` : c.name}
                  </option>
                ))}
              </select>
            </div>
          )}

          <textarea
            rows={4}
            value={anonInput}
            onChange={(e) => setAnonInput(e.target.value)}
            placeholder={
              anonMode === 'phone'
                ? copy.phoneDigitsPlaceholder
                : anonMode === 'url'
                  ? copy.urlInputPlaceholder
                  : copy.messageInputPlaceholder
            }
            className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 resize-y"
          />

          <button
            type="button"
            disabled={!anonInput.trim()}
            onClick={handleAnonSubmit}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-emerald-600 to-teal-600 text-sm font-semibold text-white hover:from-emerald-500 hover:to-teal-500 disabled:opacity-45 disabled:pointer-events-none transition-all cursor-pointer"
          >
            <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
            <span>{copy.phoneOpt2Btn}</span>
          </button>
        </section>
      </div>

      {alerts.length > 0 && (
        <section className="rounded-2xl border border-slate-700/70 bg-[#0A1224]/85 cyber-glass-panel p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <h2 className="text-base font-semibold text-slate-100">
              {copy.phoneAlertLogTitle} ({alerts.length})
            </h2>
            <button
              type="button"
              onClick={onClearAlerts}
              className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-rose-300 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{copy.clearBtn}</span>
            </button>
          </div>

          <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-xl bg-[#050A17]/90">
            {alerts.map((alert) => {
              const meta = getThreatMeta(alert.classification, language);
              const { Icon } = meta;
              const linkedTarget = alert.targetLinkedNumber || profile?.phoneNumber;
              return (
                <div
                  key={alert.id}
                  className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className={`inline-flex items-center gap-1 font-semibold ${meta.textClass}`}>
                        <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{meta.label}</span>
                      </span>
                      <span className="text-slate-500">·</span>
                      <span className="font-mono tabular-nums text-slate-300">
                        {alert.riskScore}/100
                      </span>
                      <span className="text-slate-500">·</span>
                      <span className="font-mono text-slate-400">{alert.senderOrSource}</span>
                      {linkedTarget && (
                        <>
                          <span className="text-slate-500">·</span>
                          <span className="font-mono text-cyan-300">→ {linkedTarget}</span>
                        </>
                      )}
                    </div>
                    <p className="text-sm font-medium text-slate-100">{alert.reason}</p>
                    <p className="text-xs text-slate-400 truncate">{alert.preview}</p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {linkedTarget && (
                      <a
                        href={buildAlertSmsLink(linkedTarget, alert)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-700 text-xs text-slate-200 hover:border-cyan-400/50 hover:text-cyan-200 whitespace-nowrap"
                      >
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                        <span>SMS</span>
                      </a>
                    )}
                    <span className="text-xs font-mono tabular-nums text-slate-500">
                      {new Date(alert.receivedAt).toLocaleTimeString()}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
