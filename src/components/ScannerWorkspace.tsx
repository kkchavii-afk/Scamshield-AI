import { useState } from 'react';
import {
  AlertTriangle,
  Globe,
  Link2Off,
  Loader2,
  MessageSquareWarning,
  Phone,
  RotateCcw,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';
import { COUNTRY_DIAL_OPTIONS } from '../data/countries';
import { SAMPLE_SCENARIOS } from '../data/samplesAndTips';
import { getLocalizedSampleTitle } from '../data/localizedContent';
import { getUiCopy } from '../data/i18n';
import type { LanguageCode, ScanAnalysisResult, ScanMode } from '../types/scam';
import { AnalysisDashboard, type ThreatTheme } from './AnalysisDashboard';

export interface PhoneScanOptions {
  countryDialCode?: string;
  countryName?: string;
  combinedContent?: string;
}

interface ScannerWorkspaceProps {
  mode: ScanMode;
  language: LanguageCode;
  threatTheme: ThreatTheme;
  onModeChange: (mode: ScanMode) => void;
  inputValue: string;
  onInputChange: (val: string) => void;
  currentResult: ScanAnalysisResult | null;
  isLoading: boolean;
  errorMessage: string | null;
  onAnalyze: (phoneOpts?: PhoneScanOptions, contentOverride?: string) => void;
  onReset: () => void;
  onAskAssistant: (result: ScanAnalysisResult) => void;
  onOpenPhoneProtection: () => void;
  onPhoneStatsUpdated?: (digitsOnly: string, suspiciousCallReportsCount: number, totalScansCount: number, lastFlaggedAt?: string) => void;
}

export function ScannerWorkspace({
  mode,
  language,
  threatTheme,
  onModeChange,
  inputValue,
  onInputChange,
  currentResult,
  isLoading,
  errorMessage,
  onAnalyze,
  onReset,
  onAskAssistant,
  onOpenPhoneProtection,
  onPhoneStatsUpdated,
}: ScannerWorkspaceProps) {
  const [selectedSampleId, setSelectedSampleId] = useState<string | null>(null);
  const [phoneCountryIso, setPhoneCountryIso] = useState<string>('IN');
  const [phoneContext, setPhoneContext] = useState<string>('');

  const copy = getUiCopy(language);
  const modeSamples = SAMPLE_SCENARIOS.filter((s) => s.mode === mode);
  const maxChars = mode === 'url' ? 2048 : 10000;

  const selectedCountry =
    COUNTRY_DIAL_OPTIONS.find((c) => c.iso === phoneCountryIso) ?? COUNTRY_DIAL_OPTIONS[0];

  const handleLoadSample = (sampleId: string, content: string) => {
    setSelectedSampleId(sampleId);
    if (mode === 'phone') {
      const parts = content.split(/\s+—\s+/);
      const rawPhone = (parts[0] || content).trim();
      const rawCtx = parts.slice(1).join(' — ').trim();

      const matchedCountry = COUNTRY_DIAL_OPTIONS.find(
        (c) => c.dialCode && rawPhone.startsWith(c.dialCode)
      );
      if (matchedCountry) {
        setPhoneCountryIso(matchedCountry.iso);
        onInputChange(rawPhone.slice(matchedCountry.dialCode.length).trim());
      } else {
        setPhoneCountryIso('CUSTOM');
        onInputChange(rawPhone);
      }
      setPhoneContext(rawCtx);
      return;
    }

    onInputChange(content);
  };

  const handleLoadFirstSample = () => {
    const first = modeSamples[0];
    if (!first) return;
    handleLoadSample(first.id, first.content);
    if (mode === 'phone') {
      const parts = first.content.split(/\s+—\s+/);
      const rawPhone = (parts[0] || first.content).trim();
      const matchedCountry = COUNTRY_DIAL_OPTIONS.find(
        (c) => c.dialCode && rawPhone.startsWith(c.dialCode)
      );
      onAnalyze(
        {
          countryDialCode: matchedCountry?.dialCode || undefined,
          countryName: matchedCountry?.name || undefined,
          combinedContent: first.content,
        },
        first.content
      );
      return;
    }
    onAnalyze(undefined, first.content);
  };

  const handleClear = () => {
    setSelectedSampleId(null);
    setPhoneContext('');
    onReset();
  };

  const triggerAnalyze = () => {
    if (mode === 'phone') {
      const trimmedNum = inputValue.trim();
      const trimmedCtx = phoneContext.trim();
      const hasExplicitPlus = /^\s*(\+|00)/.test(trimmedNum);
      const fullNum =
        !hasExplicitPlus && selectedCountry.dialCode
          ? `${selectedCountry.dialCode} ${trimmedNum}`.trim()
          : trimmedNum;
      const combinedContent = trimmedCtx ? `${fullNum} — ${trimmedCtx}` : fullNum;
      onAnalyze({
        countryDialCode: hasExplicitPlus ? undefined : selectedCountry.dialCode || undefined,
        countryName: hasExplicitPlus ? undefined : selectedCountry.name,
        combinedContent,
      });
      return;
    }
    onAnalyze();
  };

  const heroSurfaceClasses =
    threatTheme === 'safe'
      ? 'border-emerald-400/35 bg-gradient-to-br from-emerald-950/75 via-[#072117]/90 to-[#04140E]/95'
      : threatTheme === 'scam'
        ? 'border-rose-400/40 bg-gradient-to-br from-rose-950/75 via-[#250910]/90 to-[#140509]/95'
        : 'border-blue-400/20 bg-gradient-to-br from-[#0F1B35]/90 via-[#0A1328]/90 to-[#070E1D]/95';

  const cardSurfaceClasses =
    threatTheme === 'safe'
      ? 'border-emerald-500/35 bg-[#061D15]/85'
      : threatTheme === 'scam'
        ? 'border-rose-500/40 bg-[#1F080E]/85'
        : 'border-slate-700/70 bg-[#0A1224]/85';

  const primaryCtaClasses =
    threatTheme === 'safe'
      ? 'bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 shadow-lg shadow-emerald-950/50'
      : threatTheme === 'scam'
        ? 'bg-gradient-to-r from-rose-600 to-red-600 hover:from-rose-500 hover:to-red-500 shadow-lg shadow-rose-950/50'
        : 'bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 shadow-lg shadow-blue-950/50';

  return (
    <div className="space-y-8">
      {/* Welcoming Hero Section */}
      <section
        className={`rounded-2xl border p-6 lg:p-8 cyber-glass-panel transition-all duration-300 ${heroSurfaceClasses}`}
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-3 max-w-2xl">
            <p
              className={`text-xs font-semibold tracking-wide ${
                threatTheme === 'scam'
                  ? 'text-rose-300'
                  : threatTheme === 'safe'
                    ? 'text-emerald-300'
                    : 'text-cyan-300'
              }`}
            >
              {copy.brandSubtitle}
            </p>
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-50 text-balance">
              {copy.heroTagline}
            </h1>
            <p className="text-sm sm:text-base text-slate-200 leading-relaxed">
              {copy.heroSubtitle}
            </p>
          </div>

          <div className="grid grid-cols-2 gap-4 shrink-0 border-t lg:border-t-0 lg:border-l border-slate-700/60 pt-4 lg:pt-0 lg:pl-8">
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-medium text-cyan-200">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                <span>{copy.zeroAutoOpenTitle}</span>
              </div>
              <p className="text-xs text-slate-300 max-w-[165px]">{copy.zeroAutoOpenDesc}</p>
            </div>
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-medium text-cyan-200">
                <MessageSquareWarning className="w-4 h-4 text-blue-400 shrink-0" aria-hidden="true" />
                <span>{copy.spamFraudTitle}</span>
              </div>
              <p className="text-xs text-slate-300 max-w-[165px]">{copy.spamFraudDesc}</p>
            </div>
          </div>
        </div>
      </section>

      {/* Scanner Input Card */}
      <section
        aria-label="Threat Scanner Input"
        className={`rounded-2xl border p-6 space-y-5 cyber-glass-panel transition-all duration-300 ${cardSurfaceClasses}`}
      >
        {/* Mode Tabs & Char Count */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div
            role="tablist"
            aria-label="Scanner mode"
            className="inline-flex flex-wrap items-center gap-1 p-1 rounded-xl bg-[#040812]/90 border border-slate-700/70 self-start"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'message'}
              onClick={() => {
                setSelectedSampleId(null);
                setPhoneContext('');
                onModeChange('message');
              }}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'message'
                  ? 'bg-gradient-to-r from-blue-600 to-cyan-600 text-white shadow-sm'
                  : 'text-slate-300 hover:text-slate-100'
              }`}
            >
              <MessageSquareWarning className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{copy.tabMessage}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'url'}
              onClick={() => {
                setSelectedSampleId(null);
                setPhoneContext('');
                onModeChange('url');
              }}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'url'
                  ? 'bg-gradient-to-r from-blue-600 to-cyan-600 text-white shadow-sm'
                  : 'text-slate-300 hover:text-slate-100'
              }`}
            >
              <Globe className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{copy.tabUrl}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'phone'}
              onClick={() => {
                setSelectedSampleId(null);
                setPhoneContext('');
                onModeChange('phone');
              }}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs sm:text-sm font-medium transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'phone'
                  ? 'bg-gradient-to-r from-blue-600 to-cyan-600 text-white shadow-sm'
                  : 'text-slate-300 hover:text-slate-100'
              }`}
            >
              <Phone className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{copy.tabPhone}</span>
            </button>
          </div>

          <span className="text-xs font-mono tabular-nums text-slate-300">
            {inputValue.length.toLocaleString()} / {maxChars.toLocaleString()} {copy.charactersLabel}
          </span>
        </div>

        {/* Input Control */}
        {mode === 'message' && (
          <div className="space-y-2">
            <label htmlFor="message-scanner-input" className="block text-sm font-medium text-slate-100">
              {copy.messageInputLabel}
            </label>
            <textarea
              id="message-scanner-input"
              rows={5}
              maxLength={maxChars}
              value={inputValue}
              onChange={(e) => {
                setSelectedSampleId(null);
                onInputChange(e.target.value);
              }}
              placeholder={copy.messageInputPlaceholder}
              className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 transition-colors resize-y"
            />
            <p className="text-xs text-slate-300">{copy.messagePrivacyTip}</p>
          </div>
        )}

        {mode === 'url' && (
          <div className="space-y-2.5">
            <label htmlFor="url-scanner-input" className="block text-sm font-medium text-slate-100">
              {copy.urlInputLabel}
            </label>
            <input
              id="url-scanner-input"
              type="text"
              maxLength={maxChars}
              value={inputValue}
              onChange={(e) => {
                setSelectedSampleId(null);
                onInputChange(e.target.value);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && inputValue.trim() && !isLoading) {
                  triggerAnalyze();
                }
              }}
              placeholder={copy.urlInputPlaceholder}
              className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-4 py-3 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 transition-colors"
            />
            <div className="flex items-center gap-2 text-xs text-emerald-400">
              <Link2Off className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{copy.urlSafeTip}</span>
            </div>
          </div>
        )}

        {mode === 'phone' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="phone-scanner-input" className="block text-sm font-medium text-slate-100">
                {copy.phoneInputLabel}
              </label>
              <button
                type="button"
                onClick={onOpenPhoneProtection}
                className="text-xs text-cyan-300 hover:text-cyan-200 underline cursor-pointer"
              >
                {copy.linkOwnNumberPrompt}
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
              <div className="sm:col-span-5">
                <label
                  htmlFor="scanner-country-select"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  {copy.selectCountryLabel}
                </label>
                <select
                  id="scanner-country-select"
                  value={phoneCountryIso}
                  onChange={(e) => setPhoneCountryIso(e.target.value)}
                  className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/95 px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 transition-colors cursor-pointer"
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
                  htmlFor="phone-scanner-input"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  {copy.tabPhone}
                </label>
                <div className="flex items-center rounded-xl border border-slate-700/80 bg-[#050A17]/90 focus-within:border-cyan-400 focus-within:ring-1 focus-within:ring-cyan-400 transition-colors overflow-hidden">
                  {selectedCountry.dialCode && (
                    <span className="px-3 py-2.5 bg-slate-800/60 border-r border-slate-700/70 font-mono text-sm text-cyan-300 shrink-0">
                      {selectedCountry.dialCode}
                    </span>
                  )}
                  <input
                    id="phone-scanner-input"
                    type="text"
                    maxLength={120}
                    value={inputValue}
                    onChange={(e) => {
                      setSelectedSampleId(null);
                      onInputChange(e.target.value);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && inputValue.trim() && !isLoading) {
                        triggerAnalyze();
                      }
                    }}
                    placeholder={copy.phoneDigitsPlaceholder}
                    className="w-full bg-transparent px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
                  />
                </div>
              </div>
            </div>

            <textarea
              rows={2}
              maxLength={maxChars}
              value={phoneContext}
              onChange={(e) => {
                setSelectedSampleId(null);
                setPhoneContext(e.target.value);
              }}
              placeholder={copy.phoneCallContextPlaceholder}
              aria-label={copy.phoneCallContextPlaceholder}
              className="w-full rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-4 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 transition-colors resize-y"
            />
            <p className="text-xs text-slate-300">{copy.phonePrivacyTip}</p>
          </div>
        )}

        {/* Sample Scenarios Strip */}
        <div className="space-y-2 pt-1">
          <p className="text-xs font-medium text-slate-300">{copy.sampleLabel}</p>
          <div className="flex flex-wrap items-center gap-2">
            {modeSamples.map((sample) => {
              const active = selectedSampleId === sample.id;
              return (
                <button
                  key={sample.id}
                  type="button"
                  onClick={() => handleLoadSample(sample.id, sample.content)}
                  className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'border-cyan-400/70 bg-cyan-500/15 text-cyan-100'
                      : 'border-slate-700/80 bg-[#060C1A]/90 text-slate-200 hover:border-slate-500 hover:text-white'
                  }`}
                >
                  {getLocalizedSampleTitle(sample.id, sample.title, language)}
                </button>
              );
            })}
          </div>
        </div>

        {/* Error Display */}
        {errorMessage && (
          <div
            role="alert"
            className="rounded-xl border border-rose-500/40 bg-rose-500/15 px-4 py-3 flex items-start gap-3 text-sm text-rose-100"
          >
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* Action Row */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-700/60">
          <button
            type="button"
            onClick={handleClear}
            disabled={isLoading || (!inputValue && !phoneContext && !currentResult && !errorMessage)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl border border-slate-700 bg-transparent text-sm font-medium text-slate-200 hover:bg-slate-800/70 disabled:opacity-40 disabled:pointer-events-none transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-4 h-4" aria-hidden="true" />
            <span>{copy.clearBtn}</span>
          </button>

          <button
            type="button"
            onClick={triggerAnalyze}
            disabled={isLoading || !inputValue.trim()}
            className={`inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white disabled:opacity-50 disabled:pointer-events-none transition-all whitespace-nowrap shrink-0 cursor-pointer ${primaryCtaClasses}`}
          >
            {isLoading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                <span>{copy.analyzingBtn}</span>
              </>
            ) : (
              <>
                <ScanSearch className="w-4 h-4" aria-hidden="true" />
                <span>{copy.analyzeBtn}</span>
              </>
            )}
          </button>
        </div>
      </section>

      {/* Results Dashboard */}
      <AnalysisDashboard
        result={currentResult}
        isLoading={isLoading}
        language={language}
        threatTheme={threatTheme}
        onLoadSample={handleLoadFirstSample}
        onAskAssistant={onAskAssistant}
        onPhoneStatsUpdated={onPhoneStatsUpdated}
      />
    </div>
  );
}
