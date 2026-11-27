import { useCallback, useEffect, useState } from 'react';
import {
  BellRing,
  BookOpen,
  Bot,
  CreditCard,
  Crown,
  ExternalLink,
  Globe,
  Globe2,
  History,
  Lock,
  Mail,
  Menu,
  Phone,
  Plus,
  ScanSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  AppSecuritySettings,
  AuthSessionInfo,
  CybercrimeHotspot,
  CybercrimeRiskLevel,
  LanguageCode,
  LinkedPhoneProfile,
  PaymentCheckResult,
  PaymentMethod,
  PaymentRegistryRecord,
  PhoneAlertItem,
  ScanAnalysisResult,
  ScanMode,
} from './types/scam';
import { ScannerWorkspace, type PhoneScanOptions } from './components/ScannerWorkspace';
import { ScanHistoryView } from './components/ScanHistoryView';
import { SafetyHubView } from './components/SafetyHubView';
import { AssistantView } from './components/AssistantView';
import { GmailCheckView } from './components/GmailCheckView';
import { buildAlertSmsLink, PhoneProtectionView } from './components/PhoneProtectionView';
import { PaymentGuardView } from './components/PaymentGuardView';
import { ThreatMapView } from './components/ThreatMapView';
import { OwnerConsoleView } from './components/OwnerConsoleView';
import type { ThreatTheme } from './components/AnalysisDashboard';
import { DAILY_SAFETY_TIPS } from './data/samplesAndTips';
import { getLocalizedSidebarTip } from './data/localizedContent';
import { getLanguageMeta, getUiCopy, SUPPORTED_LANGUAGES } from './data/i18n';
import {
  DEFAULT_APP_SETTINGS,
  SEED_CYBERCRIME_HOTSPOTS,
  SEED_PAYMENT_REGISTRY,
} from './data/threatMapAndPayments';
import {
  getFreshFirebaseIdToken,
  isOwnerEmail,
  OWNER_EMAIL,
  signInWithGoogleIdentity,
  signOutGoogleIdentity,
  subscribeOwnerAuth,
} from './lib/ownerAuth';

type NavView =
  | 'scanner'
  | 'payment'
  | 'map'
  | 'assistant'
  | 'gmail'
  | 'phone'
  | 'history'
  | 'safety'
  | 'owner';

const STORAGE_KEY = 'scamshield_scan_history_v1';
const LANG_STORAGE_KEY = 'scamshield_language_v1';
const PHONE_PROFILE_KEY = 'scamshield_linked_phone_v1';
const PHONE_ALERTS_KEY = 'scamshield_phone_alerts_v1';

function loadSavedHistory(): ScanAnalysisResult[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function loadSavedLanguage(): LanguageCode {
  try {
    const raw = window.localStorage.getItem(LANG_STORAGE_KEY);
    if (raw && SUPPORTED_LANGUAGES.some((l) => l.code === raw)) {
      return raw as LanguageCode;
    }
  } catch {
    // ignore
  }
  return 'en';
}

function loadPhoneProfile(): LinkedPhoneProfile | null {
  try {
    const raw = window.localStorage.getItem(PHONE_PROFILE_KEY);
    return raw ? (JSON.parse(raw) as LinkedPhoneProfile) : null;
  } catch {
    return null;
  }
}

function loadPhoneAlerts(): PhoneAlertItem[] {
  try {
    const raw = window.localStorage.getItem(PHONE_ALERTS_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [activeView, setActiveView] = useState<NavView>('scanner');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [language, setLanguage] = useState<LanguageCode>(() => loadSavedLanguage());

  const [scanMode, setScanMode] = useState<ScanMode>('message');
  const [inputValue, setInputValue] = useState('');
  const [currentResult, setCurrentResult] = useState<ScanAnalysisResult | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [assistantScanContext, setAssistantScanContext] = useState<ScanAnalysisResult | null>(null);
  const [history, setHistory] = useState<ScanAnalysisResult[]>(() => loadSavedHistory());

  const [linkedPhoneProfile, setLinkedPhoneProfile] = useState<LinkedPhoneProfile | null>(() =>
    loadPhoneProfile()
  );
  const [phoneAlerts, setPhoneAlerts] = useState<PhoneAlertItem[]>(() => loadPhoneAlerts());
  const [latestBannerAlert, setLatestBannerAlert] = useState<PhoneAlertItem | null>(null);

  // Payment notification toast (Secured vs Fraud)
  const [paymentToast, setPaymentToast] = useState<PaymentCheckResult | null>(null);

  // Google Maps demo key quota banner state
  const [mapsQuotaExceeded, setMapsQuotaExceeded] = useState(false);

  // App state & Owner authentication (kkchavii@gmail.com)
  const [settings, setSettings] = useState<AppSecuritySettings>(DEFAULT_APP_SETTINGS);
  const [paymentRegistry, setPaymentRegistry] = useState<PaymentRegistryRecord[]>(SEED_PAYMENT_REGISTRY);
  const [hotspots, setHotspots] = useState<CybercrimeHotspot[]>(SEED_CYBERCRIME_HOTSPOTS);

  const [authSession, setAuthSession] = useState<AuthSessionInfo>({
    authenticated: false,
    email: null,
    isOwner: false,
    ownerEmail: OWNER_EMAIL,
  });
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  useEffect(() => {
    const onQuotaExceeded = () => setMapsQuotaExceeded(true);
    window.addEventListener('gmp-quota-exceeded', onQuotaExceeded);
    return () => window.removeEventListener('gmp-quota-exceeded', onQuotaExceeded);
  }, []);

  useEffect(() => {
    let active = true;
    fetch('/api/app/public-state')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: {
        settings?: AppSecuritySettings;
        paymentRegistry?: PaymentRegistryRecord[];
        hotspots?: CybercrimeHotspot[];
      } | null) => {
        if (!active || !data) return;
        if (data.settings) setSettings(data.settings);
        if (Array.isArray(data.paymentRegistry)) setPaymentRegistry(data.paymentRegistry);
        if (Array.isArray(data.hotspots)) setHotspots(data.hotspots);
      })
      .catch(() => {
        // Fallback to defaults
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const unsub = subscribeOwnerAuth(async (user) => {
      if (!user) {
        setAuthSession({
          authenticated: false,
          email: null,
          isOwner: false,
          ownerEmail: OWNER_EMAIL,
        });
        return;
      }

      try {
        const token = await user.getIdToken();
        const res = await fetch('/api/auth/me', {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.ok) {
          const verified = (await res.json()) as AuthSessionInfo;
          setAuthSession(verified);
          return;
        }
      } catch {
        // Fallback below
      }

      setAuthSession({
        authenticated: true,
        email: user.email,
        isOwner: Boolean(user.emailVerified && isOwnerEmail(user.email)),
        ownerEmail: OWNER_EMAIL,
      });
    });
    return () => unsub();
  }, []);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(history.slice(0, 50)));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  useEffect(() => {
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, language);
    } catch {
      // Ignore
    }
    const meta = getLanguageMeta(language);
    document.documentElement.dir = meta.dir === 'rtl' ? 'rtl' : 'ltr';
  }, [language]);

  useEffect(() => {
    try {
      if (linkedPhoneProfile) {
        window.localStorage.setItem(PHONE_PROFILE_KEY, JSON.stringify(linkedPhoneProfile));
      } else {
        window.localStorage.removeItem(PHONE_PROFILE_KEY);
      }
    } catch {
      // Ignore
    }
  }, [linkedPhoneProfile]);

  useEffect(() => {
    try {
      window.localStorage.setItem(PHONE_ALERTS_KEY, JSON.stringify(phoneAlerts.slice(0, 30)));
    } catch {
      // Ignore
    }
  }, [phoneAlerts]);

  const copy = getUiCopy(language);

  const threatTheme: ThreatTheme =
    activeView === 'scanner' && currentResult && !isLoading
      ? currentResult.classification === 'Safe'
        ? 'safe'
        : 'scam'
      : activeView === 'payment' && paymentToast
        ? paymentToast.receiverStatus === 'Secured'
          ? 'safe'
          : 'scam'
        : 'neutral';

  const rootBgClasses =
    threatTheme === 'safe'
      ? 'bg-safe-aurora'
      : threatTheme === 'scam'
        ? 'bg-scam-aurora'
        : 'bg-cyber-aurora';

  const chromeBgClasses =
    threatTheme === 'safe'
      ? 'bg-[#04140D]/85 border-emerald-500/30'
      : threatTheme === 'scam'
        ? 'bg-[#16050A]/85 border-rose-500/35'
        : 'bg-[#070D1C]/80 border-slate-800/80';

  const dailyTipIndex =
    Math.floor(
      (Date.now() - new Date(new Date().getFullYear(), 0, 0).getTime()) / 86400000
    ) % DAILY_SAFETY_TIPS.length;
  const sidebarTip = getLocalizedSidebarTip(DAILY_SAFETY_TIPS[dailyTipIndex], language);

  const handleAddPhoneAlert = (alert: PhoneAlertItem, showBanner = true) => {
    setPhoneAlerts((prev) => [alert, ...prev]);
    if (showBanner) {
      setLatestBannerAlert(alert);
    }
  };

  const notifyLinkedNumberOnThreat = (result: ScanAnalysisResult) => {
    if (!linkedPhoneProfile) return;

    const isThreat =
      result.classification === 'High Risk' || result.classification === 'Suspicious';
    const isSpamHit = Boolean(linkedPhoneProfile.notifyOnSpam && result.spamAssessment?.isSpam);

    if (!(isThreat && linkedPhoneProfile.notifyOnHighRisk) && !isSpamHit) {
      return;
    }

    const sourceLabel =
      result.mode === 'phone'
        ? result.phoneAnatomy?.formattedE164 || result.input.slice(0, 40)
        : result.mode === 'url'
          ? result.urlAnatomy?.hostname || result.input.slice(0, 50)
          : 'Scanned Message';

    const newAlert: PhoneAlertItem = {
      id: `${result.id}-alert`,
      targetLinkedNumber: linkedPhoneProfile.phoneNumber,
      senderOrSource: sourceLabel,
      preview: result.input.slice(0, 140),
      classification: result.classification,
      riskScore: result.riskScore,
      isSpam: Boolean(result.spamAssessment?.isSpam),
      reason: result.headline,
      deliveryChannel: linkedPhoneProfile.browserAlertsEnabled
        ? 'In-App & Browser Notification'
        : 'In-App Alert',
      receivedAt: new Date().toISOString(),
    };

    handleAddPhoneAlert(newAlert, true);

    if (
      linkedPhoneProfile.browserAlertsEnabled &&
      typeof Notification !== 'undefined' &&
      Notification.permission === 'granted'
    ) {
      new Notification(`ScamShield Alert for ${linkedPhoneProfile.phoneNumber}`, {
        body: `${result.classification} (${result.riskScore}/100) · ${sourceLabel}: ${result.headline}`,
      });
    }
  };

  const handlePaymentResultAlert = (payResult: PaymentCheckResult) => {
    setPaymentToast(payResult);

    if (
      linkedPhoneProfile &&
      (payResult.receiverStatus === 'Fraud' || payResult.receiverStatus === 'Suspicious')
    ) {
      const alertItem: PhoneAlertItem = {
        id: `${payResult.id}-alert`,
        targetLinkedNumber: linkedPhoneProfile.phoneNumber,
        senderOrSource: `Payment -> ${payResult.receiverIdentifier}`,
        preview: `${payResult.amount} ${payResult.currency} (${payResult.receiverName})`,
        classification: payResult.receiverStatus === 'Fraud' ? 'High Risk' : 'Suspicious',
        riskScore: payResult.riskScore,
        isSpam: false,
        reason: payResult.transactionNotificationTitle,
        deliveryChannel: linkedPhoneProfile.browserAlertsEnabled
          ? 'Payment Guard & Browser Notification'
          : 'Payment Guard Alert',
        receivedAt: new Date().toISOString(),
      };
      handleAddPhoneAlert(alertItem, true);

      if (
        linkedPhoneProfile.browserAlertsEnabled &&
        typeof Notification !== 'undefined' &&
        Notification.permission === 'granted'
      ) {
        new Notification(payResult.transactionNotificationTitle, {
          body: payResult.transactionNotificationBody,
        });
      }
    } else if (
      typeof Notification !== 'undefined' &&
      Notification.permission === 'granted'
    ) {
      new Notification(payResult.transactionNotificationTitle, {
        body: payResult.transactionNotificationBody,
      });
    }
  };

  const handleOwnerSignIn = async () => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const user = await signInWithGoogleIdentity();
      const token = await user.getIdToken();
      const res = await fetch('/api/auth/me', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        const verified = (await res.json()) as AuthSessionInfo;
        setAuthSession(verified);
      }
    } catch (err) {
      const e = err as { message?: string };
      setAuthError(e.message || 'Sign-in was cancelled or failed.');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleOwnerSignOut = async () => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      await signOutGoogleIdentity();
      setAuthSession({
        authenticated: false,
        email: null,
        isOwner: false,
        ownerEmail: OWNER_EMAIL,
      });
    } finally {
      setAuthLoading(false);
    }
  };

  const callOwnerApi = useCallback(
    async (url: string, method: 'POST' | 'PATCH' | 'DELETE', payload?: unknown) => {
      const token = await getFreshFirebaseIdToken();
      if (!token) {
        return { ok: false, error: `Please sign in as ${OWNER_EMAIL} first.` };
      }

      try {
        const res = await fetch(url, {
          method,
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          ...(payload !== undefined ? { body: JSON.stringify(payload) } : {}),
        });
        const data = (await res.json()) as {
          error?: string;
          settings?: AppSecuritySettings;
          paymentRegistry?: PaymentRegistryRecord[];
          hotspots?: CybercrimeHotspot[];
        };
        if (!res.ok) {
          return { ok: false, error: data.error || 'Owner action failed.' };
        }
        if (data.settings) setSettings(data.settings);
        if (Array.isArray(data.paymentRegistry)) setPaymentRegistry(data.paymentRegistry);
        if (Array.isArray(data.hotspots)) setHotspots(data.hotspots);
        return { ok: true };
      } catch {
        return { ok: false, error: 'Network error while updating owner data.' };
      }
    },
    []
  );

  const handleSaveSettings = (next: Partial<AppSecuritySettings>) =>
    callOwnerApi('/api/owner/settings', 'PATCH', next);

  const handleAddRegistryEntry = (entry: {
    identifier: string;
    displayName: string;
    method: PaymentMethod;
    status: 'Secured' | 'Fraud';
    reason: string;
  }) => callOwnerApi('/api/owner/payment-registry', 'POST', entry);

  const handleDeleteRegistryEntry = (id: string) =>
    callOwnerApi(`/api/owner/payment-registry/${encodeURIComponent(id)}`, 'DELETE');

  const handleSaveHotspot = (hotspot: {
    id?: string;
    city: string;
    country: string;
    region: string;
    lat?: number;
    lng?: number;
    riskLevel: CybercrimeRiskLevel;
    riskScore: number;
    primaryScamTypes: string[];
    reportedIncidents: number;
    summary: string;
    safetyAdvice: string;
  }) => callOwnerApi('/api/owner/map/hotspots', 'POST', hotspot);

  const handleDeleteHotspot = (id: string) =>
    callOwnerApi(`/api/owner/map/hotspots/${encodeURIComponent(id)}`, 'DELETE');

  const runScan = async (
    modeOverride?: ScanMode,
    contentOverride?: string,
    languageOverride?: LanguageCode,
    phoneOpts?: PhoneScanOptions
  ) => {
    const targetMode = modeOverride ?? scanMode;
    const trimmed = (phoneOpts?.combinedContent ?? contentOverride ?? inputValue).trim();
    const targetLang = languageOverride ?? language;

    if (!trimmed) {
      setErrorMessage('Please enter a message, URL, or phone number to inspect.');
      return;
    }

    setIsLoading(true);
    setErrorMessage(null);

    try {
      const requestBody = JSON.stringify({
        mode: targetMode,
        content: trimmed,
        language: targetLang,
        ...(targetMode === 'phone' && phoneOpts?.countryDialCode
          ? { countryDialCode: phoneOpts.countryDialCode }
          : {}),
        ...(targetMode === 'phone' && phoneOpts?.countryName
          ? { countryName: phoneOpts.countryName }
          : {}),
      });

      const doFetch = () =>
        fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: requestBody,
        });

      let response: Response;
      try {
        response = await doFetch();
        if (response.status >= 502) {
          await new Promise((r) => setTimeout(r, 600));
          response = await doFetch();
        }
      } catch {
        await new Promise((r) => setTimeout(r, 600));
        response = await doFetch();
      }

      const rawText = await response.text();
      let payload: (ScanAnalysisResult & { error?: string }) | null = null;
      try {
        payload = rawText ? (JSON.parse(rawText) as ScanAnalysisResult & { error?: string }) : null;
      } catch {
        payload = null;
      }

      if (!response.ok || !payload) {
        setErrorMessage(
          payload?.error || 'Analysis failed. Please verify your input and try again.'
        );
        return;
      }

      setCurrentResult(payload);
      setHistory((prev) => [payload, ...prev].slice(0, 50));
      notifyLinkedNumberOnThreat(payload);
    } catch {
      setErrorMessage(
        'Could not reach the ScamShield AI analyzer right now. Please check your connection and try again.'
      );
    } finally {
      setIsLoading(false);
    }
  };

  const handlePhoneStatsUpdated = (
    digitsOnly: string,
    suspiciousCallReportsCount: number,
    totalScansCount: number,
    lastFlaggedAt?: string
  ) => {
    const patchAnatomy = (item: ScanAnalysisResult): ScanAnalysisResult => {
      if (item.mode !== 'phone' || !item.phoneAnatomy || item.phoneAnatomy.digitsOnly !== digitsOnly) {
        return item;
      }
      return {
        ...item,
        phoneAnatomy: {
          ...item.phoneAnatomy,
          suspiciousCallReportsCount,
          totalScansCount,
          ...(lastFlaggedAt ? { lastFlaggedAt } : {}),
        },
      };
    };

    setCurrentResult((prev) => (prev ? patchAnatomy(prev) : prev));
    setHistory((prev) => prev.map(patchAnatomy));
  };

  const handleLanguageChange = (nextLang: LanguageCode) => {
    setLanguage(nextLang);
    if (activeView === 'scanner' && currentResult && inputValue.trim() && !isLoading) {
      void runScan(currentResult.mode, currentResult.input, nextLang);
    }
  };

  const handleResetScanner = () => {
    setInputValue('');
    setCurrentResult(null);
    setErrorMessage(null);
  };

  const handleNewScan = () => {
    handleResetScanner();
    setActiveView('scanner');
    setMobileNavOpen(false);
  };

  const handleOpenHistoryReport = (item: ScanAnalysisResult) => {
    setScanMode(item.mode);
    setInputValue(item.input);
    setCurrentResult(item);
    setErrorMessage(null);
    setActiveView('scanner');
  };

  const handleDeleteHistoryItem = (id: string) => {
    setHistory((prev) => prev.filter((item) => item.id !== id));
    if (currentResult?.id === id) {
      setCurrentResult(null);
    }
  };

  const handleClearHistory = () => {
    setHistory([]);
  };

  const handleAskAssistantFromScan = (result: ScanAnalysisResult) => {
    setAssistantScanContext(result);
    setActiveView('assistant');
  };

  const handleQuickCheckFromOtherView = (
    mode: ScanMode,
    content: string,
    phoneOpts?: { countryDialCode?: string; countryName?: string }
  ) => {
    setScanMode(mode);
    setInputValue(content);
    setCurrentResult(null);
    setErrorMessage(null);
    setActiveView('scanner');
    void runScan(mode, content, language, phoneOpts);
  };

  const navItems: Array<{ id: NavView; label: string; icon: typeof ScanSearch; count?: number }> = [
    { id: 'scanner', label: copy.navScanner, icon: ScanSearch },
    { id: 'payment', label: copy.navPayment, icon: CreditCard },
    { id: 'map', label: copy.navMap, icon: Globe2, count: hotspots.length },
    { id: 'assistant', label: copy.navAssistant, icon: Bot },
    { id: 'gmail', label: copy.navGmail, icon: Mail },
    {
      id: 'phone',
      label: copy.navPhone,
      icon: Phone,
      count: phoneAlerts.length > 0 ? phoneAlerts.length : undefined,
    },
    { id: 'history', label: copy.navHistory, icon: History, count: history.length },
    { id: 'safety', label: copy.navSafety, icon: BookOpen },
    { id: 'owner', label: copy.navOwner, icon: Crown },
  ];

  const activeNav = navItems.find((n) => n.id === activeView);

  return (
    <div
      className={`min-h-screen text-slate-100 flex flex-col lg:flex-row transition-all duration-300 ${rootBgClasses}`}
    >
      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:flex lg:w-64 lg:shrink-0 lg:flex-col border-r backdrop-blur-xl transition-colors duration-300 ${chromeBgClasses}`}
      >
        <div className="h-16 px-6 flex items-center gap-2.5 border-b border-slate-800/70">
          <div
            className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${
              threatTheme === 'safe'
                ? 'bg-emerald-600/20 border-emerald-400/45'
                : threatTheme === 'scam'
                  ? 'bg-rose-600/20 border-rose-400/45'
                  : 'bg-cyan-500/15 border-cyan-400/40'
            }`}
          >
            <Shield
              className={`w-4 h-4 ${
                threatTheme === 'safe'
                  ? 'text-emerald-300'
                  : threatTheme === 'scam'
                    ? 'text-rose-300'
                    : 'text-cyan-300'
              }`}
              aria-hidden="true"
            />
          </div>
          <span className="font-display text-base font-bold tracking-tight text-slate-50 whitespace-nowrap">
            ScamShield AI
          </span>
        </div>

        <nav aria-label="Primary navigation" className="p-4 space-y-1 flex-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveView(item.id)}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all whitespace-nowrap cursor-pointer ${
                  active
                    ? threatTheme === 'safe'
                      ? 'bg-emerald-500/15 text-emerald-200 border border-emerald-400/35'
                      : threatTheme === 'scam'
                        ? 'bg-rose-500/20 text-rose-200 border border-rose-400/40'
                        : 'bg-cyan-500/15 text-cyan-200 border border-cyan-400/30'
                    : 'text-slate-300 hover:text-slate-100 hover:bg-slate-800/45 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                {typeof item.count === 'number' && item.count > 0 && (
                  <span className="font-mono text-xs tabular-nums text-slate-400">
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Daily Tip Mini Summary */}
        <div className="p-4 m-4 rounded-xl border border-slate-800/90 bg-black/25 space-y-2">
          <p className="text-xs font-semibold text-emerald-400">{copy.dailyReminderTitle}</p>
          <p className="text-xs font-medium text-slate-200 leading-snug">{sidebarTip.title}</p>
          <p className="text-xs text-slate-400 leading-relaxed line-clamp-3">
            {sidebarTip.actionableRule}
          </p>
          <button
            type="button"
            onClick={() => setActiveView('safety')}
            className="text-xs font-medium text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer"
          >
            {copy.readAllTips} →
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Google Maps Demo Quota Notice (Case A) */}
        {mapsQuotaExceeded && (
          <div className="bg-amber-50 border-b border-amber-200 text-amber-900 px-4 py-2.5 text-xs md:text-sm text-center sticky top-0 z-50 shadow-sm">
            <span>
              Google Maps Platform quota reached. If you are the app owner, visit{' '}
              <a
                href="https://developers.google.com/maps/ai/ai-studio?utm_campaign=gmp_mcp_codeassist_v1_aistudio#quota_exceeded_errors"
                target="_blank"
                rel="noopener noreferrer"
                className="underline font-semibold text-amber-950 hover:text-amber-800"
              >
                maps developer site
              </a>{' '}
              for instructions to update your account.
            </span>
          </div>
        )}

        {/* Top Bar */}
        <header
          className={`h-16 px-4 sm:px-6 lg:px-8 border-b backdrop-blur-xl flex items-center justify-between gap-3 sticky top-0 z-20 transition-colors duration-300 ${chromeBgClasses}`}
        >
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen((o) => !o)}
              aria-label={mobileNavOpen ? 'Close navigation menu' : 'Open navigation menu'}
              className="lg:hidden p-2 rounded-lg border border-slate-800 text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              {mobileNavOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="lg:hidden font-display font-bold text-slate-50 whitespace-nowrap">
                ScamShield AI
              </span>
              <span className="hidden lg:inline text-slate-400 whitespace-nowrap">
                ScamShield AI
              </span>
              <span className="text-slate-600" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-slate-100 truncate">
                {activeNav?.label ?? copy.navScanner}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
            {/* Owner / Standard Access Pill Button */}
            <button
              type="button"
              onClick={() => setActiveView('owner')}
              className={`hidden sm:inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
                authSession.isOwner
                  ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                  : 'border-slate-700/80 bg-[#050A17]/85 text-slate-300 hover:text-slate-100'
              }`}
              title={
                authSession.isOwner
                  ? `Signed in as owner (${authSession.email})`
                  : copy.ownerLockedHint
              }
            >
              {authSession.isOwner ? (
                <Crown className="w-3.5 h-3.5 text-emerald-300" aria-hidden="true" />
              ) : (
                <Lock className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
              )}
              <span>
                {authSession.isOwner ? copy.ownerBadgeLabel : copy.standardUserBadgeLabel}
              </span>
            </button>

            <div className="flex items-center gap-1.5 rounded-xl border border-slate-700/80 bg-[#050A17]/85 px-2.5 py-1.5">
              <Globe className="w-3.5 h-3.5 text-cyan-300 shrink-0" aria-hidden="true" />
              <label htmlFor="language-select" className="sr-only">
                {copy.languageLabel}
              </label>
              <select
                id="language-select"
                value={language}
                onChange={(e) => handleLanguageChange(e.target.value as LanguageCode)}
                className="bg-transparent text-xs sm:text-sm font-medium text-slate-200 focus:outline-none cursor-pointer"
              >
                {SUPPORTED_LANGUAGES.map((lang) => (
                  <option key={lang.code} value={lang.code} className="bg-[#091020] text-slate-100">
                    {lang.nativeName}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={handleNewScan}
              className={`inline-flex items-center gap-1.5 px-3.5 sm:px-4 py-2 rounded-xl text-xs sm:text-sm font-semibold text-white transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                threatTheme === 'safe'
                  ? 'bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500'
                  : threatTheme === 'scam'
                    ? 'bg-gradient-to-r from-rose-600 to-red-600 hover:from-rose-500 hover:to-red-500'
                    : 'bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500'
              }`}
            >
              <Plus className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span className="hidden sm:inline">{copy.newScan}</span>
            </button>
          </div>
        </header>

        {/* Mobile Navigation Drawer */}
        {mobileNavOpen && (
          <nav
            aria-label="Mobile navigation"
            className="lg:hidden border-b border-slate-800 bg-[#070D1C] px-4 py-3 space-y-1"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveView(item.id);
                    setMobileNavOpen(false);
                  }}
                  className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-sm font-medium transition-colors cursor-pointer ${
                    active
                      ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-400/30'
                      : 'text-slate-300 hover:bg-slate-800/60'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="w-4 h-4" aria-hidden="true" />
                    <span>{item.label}</span>
                  </span>
                  {typeof item.count === 'number' && item.count > 0 && (
                    <span className="font-mono text-xs tabular-nums text-slate-400">
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        )}

        {/* Viewport Container */}
        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 lg:py-8 max-w-6xl w-full mx-auto space-y-6">
          {/* Owner-Published Global Security Advisory Banner */}
          {settings.advisoryBanner && (
            <div className="rounded-xl border border-amber-500/40 bg-amber-950/45 px-4 py-3 flex items-center gap-3 text-xs sm:text-sm text-amber-100">
              <BellRing className="w-4 h-4 text-amber-300 shrink-0" aria-hidden="true" />
              <span>
                <strong className="font-semibold">Owner Security Advisory:</strong>{' '}
                {settings.advisoryBanner}
              </span>
            </div>
          )}

          {/* Global Payment Receiver Fraud/Secured Instant Notification Toast */}
          {paymentToast && activeView !== 'payment' && (
            <div
              role="alert"
              className={`rounded-2xl border px-5 py-3.5 cyber-glass-panel flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                paymentToast.receiverStatus === 'Secured'
                  ? 'border-emerald-500/45 bg-emerald-950/60 text-emerald-100'
                  : 'border-rose-500/50 bg-rose-950/70 text-rose-100'
              }`}
            >
              <div className="flex items-center gap-3">
                {paymentToast.receiverStatus === 'Secured' ? (
                  <ShieldCheck className="w-5 h-5 text-emerald-300 shrink-0" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="w-5 h-5 text-rose-300 shrink-0" aria-hidden="true" />
                )}
                <div className="text-xs">
                  <p className="font-semibold">{paymentToast.transactionNotificationTitle}</p>
                  <p className="opacity-90">{paymentToast.transactionNotificationBody}</p>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setActiveView('payment')}
                  className="px-3 py-1.5 rounded-lg border border-white/20 bg-black/25 text-xs font-medium hover:bg-black/40 cursor-pointer"
                >
                  View Payment Check
                </button>
                <button
                  type="button"
                  onClick={() => setPaymentToast(null)}
                  aria-label="Dismiss payment notification"
                  className="p-1.5 rounded-lg border border-white/20 hover:bg-black/30 cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* Global Targeted Linked-Number Alert Toast when Scanner detects threat */}
          {activeView === 'scanner' && latestBannerAlert && linkedPhoneProfile && (
            <div
              role="alert"
              className="rounded-2xl border border-rose-500/45 bg-gradient-to-r from-rose-950/75 via-rose-900/30 to-[#1F080E]/85 cyber-glass-panel px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
            >
              <div className="flex items-start gap-3">
                <BellRing className="w-5 h-5 text-rose-300 shrink-0 mt-0.5" aria-hidden="true" />
                <div className="space-y-0.5">
                  <p className="text-xs font-semibold text-rose-200">
                    {copy.phoneNotifyBannerTitle}:{' '}
                    <span className="font-mono text-rose-100">
                      {linkedPhoneProfile.phoneNumber}
                    </span>
                  </p>
                  <p className="text-xs text-slate-200">
                    {latestBannerAlert.senderOrSource} — {latestBannerAlert.reason} (
                    {latestBannerAlert.riskScore}/100)
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <a
                  href={buildAlertSmsLink(linkedPhoneProfile.phoneNumber, latestBannerAlert)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-rose-400/45 bg-rose-500/20 text-xs font-medium text-rose-100 hover:bg-rose-500/30 whitespace-nowrap"
                >
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{copy.forwardViaSmsBtn}</span>
                </a>
                <button
                  type="button"
                  onClick={() => setLatestBannerAlert(null)}
                  aria-label={copy.clearBtn}
                  className="p-1.5 rounded-lg border border-rose-500/35 text-rose-200 hover:bg-rose-500/20 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}

          {activeView === 'scanner' && (
            <ScannerWorkspace
              mode={scanMode}
              language={language}
              threatTheme={threatTheme}
              onModeChange={(nextMode) => {
                setScanMode(nextMode);
                setErrorMessage(null);
                setCurrentResult(null);
                setInputValue('');
              }}
              inputValue={inputValue}
              onInputChange={setInputValue}
              currentResult={currentResult}
              isLoading={isLoading}
              errorMessage={errorMessage}
              onAnalyze={(phoneOpts, contentOverride) =>
                void runScan(undefined, contentOverride, undefined, phoneOpts)
              }
              onReset={handleResetScanner}
              onAskAssistant={handleAskAssistantFromScan}
              onOpenPhoneProtection={() => setActiveView('phone')}
              onPhoneStatsUpdated={handlePhoneStatsUpdated}
            />
          )}

          {activeView === 'payment' && (
            <PaymentGuardView
              language={language}
              isOwner={authSession.isOwner}
              paymentRegistry={paymentRegistry}
              settings={settings}
              onPaymentResultAlert={handlePaymentResultAlert}
              onAddRegistryEntry={handleAddRegistryEntry}
              onDeleteRegistryEntry={handleDeleteRegistryEntry}
              onOpenOwnerConsole={() => setActiveView('owner')}
            />
          )}

          {activeView === 'map' && (
            <ThreatMapView
              language={language}
              isOwner={authSession.isOwner}
              hotspots={hotspots}
              onSaveHotspot={handleSaveHotspot}
              onDeleteHotspot={handleDeleteHotspot}
              onOpenOwnerConsole={() => setActiveView('owner')}
            />
          )}

          {activeView === 'assistant' && (
            <AssistantView
              language={language}
              attachedScan={assistantScanContext}
              onClearAttachedScan={() => setAssistantScanContext(null)}
            />
          )}

          {activeView === 'gmail' && (
            <GmailCheckView
              language={language}
              onScanEmailText={(emailContent) =>
                handleQuickCheckFromOtherView('message', emailContent)
              }
            />
          )}

          {activeView === 'phone' && (
            <PhoneProtectionView
              language={language}
              profile={linkedPhoneProfile}
              alerts={phoneAlerts}
              latestBannerAlert={latestBannerAlert}
              onSaveProfile={setLinkedPhoneProfile}
              onAddAlert={handleAddPhoneAlert}
              onClearAlerts={() => {
                setPhoneAlerts([]);
                setLatestBannerAlert(null);
              }}
              onDismissBannerAlert={() => setLatestBannerAlert(null)}
              onQuickCheck={handleQuickCheckFromOtherView}
            />
          )}

          {activeView === 'history' && (
            <ScanHistoryView
              language={language}
              history={history}
              onOpenReport={handleOpenHistoryReport}
              onDeleteItem={handleDeleteHistoryItem}
              onClearAll={handleClearHistory}
              onStartNewScan={handleNewScan}
            />
          )}

          {activeView === 'safety' && <SafetyHubView language={language} />}

          {activeView === 'owner' && (
            <OwnerConsoleView
              language={language}
              authSession={authSession}
              authLoading={authLoading}
              authError={authError}
              settings={settings}
              onSignIn={handleOwnerSignIn}
              onSignOut={handleOwnerSignOut}
              onSaveSettings={handleSaveSettings}
              onOpenPaymentGuard={() => setActiveView('payment')}
              onOpenThreatMap={() => setActiveView('map')}
            />
          )}
        </main>

        <footer className="px-4 sm:px-6 lg:px-8 py-4 border-t border-slate-800/80 text-xs text-slate-400 flex flex-col sm:flex-row sm:items-center justify-between gap-2 max-w-6xl w-full mx-auto">
          <span>{copy.brandSubtitle}</span>
          <span>{copy.footerDisclaimer}</span>
        </footer>
      </div>
    </div>
  );
}
