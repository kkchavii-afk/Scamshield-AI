import { useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Flag,
  Globe,
  Info,
  Loader2,
  Lock,
  MessageSquareText,
  Phone,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Unlock,
} from 'lucide-react';
import type { LanguageCode, ScanAnalysisResult, WarningSeverity } from '../types/scam';
import { getUiCopy } from '../data/i18n';
import { RiskGauge } from './RiskGauge';
import { ScamDnaFingerprintCard } from './ScamDnaFingerprintCard';

export type ThreatTheme = 'neutral' | 'safe' | 'scam';

interface AnalysisDashboardProps {
  result: ScanAnalysisResult | null;
  isLoading: boolean;
  language: LanguageCode;
  threatTheme?: ThreatTheme;
  onLoadSample?: () => void;
  onAskAssistant?: (result: ScanAnalysisResult) => void;
  onPhoneStatsUpdated?: (
    digitsOnly: string,
    suspiciousCallReportsCount: number,
    totalScansCount: number,
    lastFlaggedAt?: string
  ) => void;
}

function getSeverityLabel(severity: WarningSeverity) {
  switch (severity) {
    case 'high':
      return {
        text: 'High Severity',
        classes: 'text-rose-200 bg-rose-500/15 border-rose-500/40',
      };
    case 'medium':
      return {
        text: 'Medium Severity',
        classes: 'text-amber-200 bg-amber-500/15 border-amber-500/40',
      };
    case 'low':
      return {
        text: 'Low Severity',
        classes: 'text-sky-200 bg-sky-500/15 border-sky-500/40',
      };
  }
}

export function formatReportForClipboard(result: ScanAnalysisResult): string {
  const modeLabel =
    result.mode === 'url'
      ? 'URL & Website Inspection'
      : result.mode === 'phone'
        ? 'Phone Number & Call Inspection'
        : 'SMS / Email / Message Inspection';

  const lines = [
    'ScamShield AI – Security Analysis Report',
    `Scan Type: ${modeLabel}`,
    `Classification: ${result.classification}`,
    `Risk Score: ${result.riskScore}/100`,
    `Spam Detection: ${result.spamAssessment?.spamCategory ?? 'Not Spam'} (${result.spamAssessment?.spamScore ?? 0}/100)`,
    `Summary: ${result.headline}`,
    `Analyzed At: ${new Date(result.analyzedAt).toLocaleString()}`,
    '',
  ];

  if (result.mode === 'phone' && result.phoneAnatomy) {
    lines.push(
      `Country / Region: ${result.phoneAnatomy.countryName}`,
      `Formatted Number: ${result.phoneAnatomy.formattedE164 || result.phoneAnatomy.digitsOnly}`,
      `Suspicious Calls Logged Till Date: ${result.phoneAnatomy.suspiciousCallReportsCount} (across ${result.phoneAnatomy.totalScansCount} ScamShield checks)`,
      `Registered Owner: ${result.phoneAnatomy.registeredOwnerStatus}`,
      ...(result.claimedCallerIdentity ? [`Claimed Identity: ${result.claimedCallerIdentity}`] : []),
      ''
    );
  }

  lines.push('Why This Rating Was Assigned:', result.explanation, '');

  if (result.spamAssessment?.summary) {
    lines.push('Spam Analysis:', result.spamAssessment.summary, '');
  }

  if (result.warningSigns.length > 0) {
    lines.push('Detected Warning Signs:');
    result.warningSigns.forEach((sign, i) => {
      lines.push(`${i + 1}. [${sign.severity.toUpperCase()}] ${sign.label} (${sign.category})`);
      if (sign.evidence) lines.push(`   Evidence: "${sign.evidence}"`);
      if (sign.explanation) lines.push(`   Details: ${sign.explanation}`);
    });
    lines.push('');
  }

  if (result.socialEngineeringTactics.length > 0) {
    lines.push('Social Engineering Techniques:');
    result.socialEngineeringTactics.forEach((tactic, i) => {
      lines.push(`${i + 1}. ${tactic.technique}: ${tactic.description}`);
    });
    lines.push('');
  }

  lines.push('Recommended Safety Actions:');
  result.recommendations.forEach((rec, i) => {
    lines.push(`${i + 1}. ${rec}`);
  });

  lines.push('', `Important Note: ${result.uncertaintyNote}`);
  return lines.join('\n');
}

export function AnalysisDashboard({
  result,
  isLoading,
  language,
  threatTheme = 'neutral',
  onLoadSample,
  onAskAssistant,
  onPhoneStatsUpdated,
}: AnalysisDashboardProps) {
  const [copied, setCopied] = useState(false);
  const [reportingCall, setReportingCall] = useState(false);
  const [reportedResultId, setReportedResultId] = useState<string | null>(null);
  const copy = getUiCopy(language);

  const handleCopy = async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(formatReportForClipboard(result));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  const handleReportSuspiciousCall = async () => {
    if (!result?.phoneAnatomy || reportingCall) return;
    setReportingCall(true);
    try {
      const response = await fetch('/api/phone/report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ digitsOnly: result.phoneAnatomy.digitsOnly }),
      });
      if (!response.ok) return;
      const updated = (await response.json()) as {
        suspiciousCallReportsCount: number;
        totalScansCount: number;
        lastFlaggedAt?: string;
      };
      setReportedResultId(result.id);
      onPhoneStatsUpdated?.(
        result.phoneAnatomy.digitsOnly,
        updated.suspiciousCallReportsCount,
        updated.totalScansCount,
        updated.lastFlaggedAt
      );
    } catch {
      // Ignore network errors
    } finally {
      setReportingCall(false);
    }
  };

  if (isLoading) {
    return (
      <section
        aria-label="Analyzing content"
        className="rounded-2xl border border-slate-700/70 bg-[#0A1224]/85 cyber-glass-panel p-6 space-y-6"
      >
        <div className="flex items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
          <div className="space-y-2">
            <div className="h-5 w-48 rounded bg-slate-800 animate-pulse" />
            <div className="h-4 w-72 rounded bg-slate-800/70 animate-pulse" />
          </div>
          <div className="h-9 w-28 rounded-lg bg-slate-800 animate-pulse" />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="h-28 rounded-lg bg-slate-800/60 animate-pulse" />
          <div className="h-28 rounded-lg bg-slate-800/60 animate-pulse" />
        </div>
        <div className="space-y-3">
          <div className="h-4 w-40 rounded bg-slate-800 animate-pulse" />
          <div className="h-20 rounded-lg bg-slate-800/60 animate-pulse" />
          <div className="h-20 rounded-lg bg-slate-800/60 animate-pulse" />
        </div>
      </section>
    );
  }

  if (!result) {
    return (
      <section
        aria-label="Analysis ready state"
        className="rounded-2xl border border-slate-700/70 bg-[#0A1224]/85 cyber-glass-panel p-6 lg:p-8"
      >
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 pb-6 border-b border-slate-800/80">
          <div className="flex items-start gap-4">
            <div className="w-11 h-11 rounded-xl bg-cyan-500/10 border border-cyan-400/25 flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5 text-cyan-300" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                {copy.dashboardReadyTitle}
              </h2>
              <p className="text-sm text-slate-400 mt-1 max-w-xl leading-relaxed">
                {copy.dashboardReadyDesc}
              </p>
            </div>
          </div>
          {onLoadSample && (
            <button
              type="button"
              onClick={onLoadSample}
              className="px-4 py-2 text-sm font-medium rounded-lg border border-slate-700 bg-slate-800/70 text-slate-200 hover:bg-slate-800 hover:border-slate-600 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copy.trySampleBtn}
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 pt-6">
          <div>
            <p className="text-sm font-semibold text-slate-200">01. {copy.spamFraudTitle}</p>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              {copy.spamFraudDesc}
            </p>
          </div>
          <div>
            <p className="text-sm font-semibold text-slate-200">02. {copy.zeroAutoOpenTitle}</p>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              {copy.zeroAutoOpenDesc}
            </p>
          </div>
          <div>
            <p className="text-sm font-semibold text-slate-200">03. {copy.askAiAboutScan}</p>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              {copy.assistantSubtitle}
            </p>
          </div>
        </div>
      </section>
    );
  }

  const scanTypeLabel =
    result.mode === 'url'
      ? copy.tabUrl
      : result.mode === 'phone'
        ? copy.tabPhone
        : copy.tabMessage;

  const spam = result.spamAssessment || {
    isSpam: false,
    spamScore: 0,
    spamCategory: 'Not Spam' as const,
    spamIndicators: [],
    summary: '',
  };

  const containerThemeClasses =
    threatTheme === 'safe'
      ? 'border-emerald-500/45 bg-[#061D15]/90 divide-emerald-500/20'
      : threatTheme === 'scam'
        ? 'border-rose-500/50 bg-[#1F080E]/90 divide-rose-500/25'
        : 'border-slate-700/70 bg-[#0A1224]/90 divide-slate-800/80';

  const innerSurfaceClasses =
    threatTheme === 'safe'
      ? 'border-emerald-500/25 bg-[#04120C]/90'
      : threatTheme === 'scam'
        ? 'border-rose-500/30 bg-[#130509]/90'
        : 'border-slate-800/90 bg-[#060C1A]/90';

  return (
    <section
      aria-label="Scan Analysis Results"
      className={`rounded-2xl border divide-y cyber-glass-panel transition-all duration-300 ${containerThemeClasses}`}
    >
      {/* Prominent Green / Red Threat Status Banner */}
      {threatTheme !== 'neutral' && (
        <div
          className={`px-6 py-3.5 flex items-center gap-2.5 text-xs sm:text-sm font-semibold rounded-t-2xl ${
            threatTheme === 'safe'
              ? 'bg-emerald-500/15 text-emerald-200'
              : 'bg-rose-500/20 text-rose-200'
          }`}
        >
          {threatTheme === 'safe' ? (
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" aria-hidden="true" />
          )}
          <span>
            {threatTheme === 'safe' ? copy.threatThemeSafeBanner : copy.threatThemeScamBanner}
          </span>
        </div>
      )}

      {/* Top Bar & Actions */}
      <div className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300">
            <span>{scanTypeLabel}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {new Date(result.analyzedAt).toLocaleString()}
            </span>
          </div>
          <h2 className="text-xl font-semibold text-slate-50 mt-1.5">
            {result.headline}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {onAskAssistant && (
            <button
              type="button"
              onClick={() => onAskAssistant(result)}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-blue-500/40 bg-blue-600/20 text-sm font-medium text-blue-200 hover:bg-blue-600/30 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <MessageSquareText className="w-4 h-4 text-blue-300" aria-hidden="true" />
              <span>{copy.askAiAboutScan}</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-700 bg-slate-900/70 text-sm font-medium text-slate-100 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? (
              <>
                <Check className="w-4 h-4 text-emerald-400" aria-hidden="true" />
                <span className="text-emerald-300">{copy.copiedResults}</span>
              </>
            ) : (
              <>
                <Copy className="w-4 h-4 text-slate-300" aria-hidden="true" />
                <span>{copy.copyResults}</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Risk Score & Classification */}
      <div className="p-6">
        <RiskGauge
          score={result.riskScore}
          classification={result.classification}
          language={language}
        />
      </div>

      {/* Scam DNA Fingerprint */}
      <div className="p-6">
        <ScamDnaFingerprintCard
          dna={result.scamDna}
          riskScore={result.riskScore}
          warningSigns={result.warningSigns}
          socialEngineeringTactics={result.socialEngineeringTactics}
          language={language}
          surfaceClassName={innerSurfaceClasses}
        />
      </div>

      {/* Phone Number Country, Registration & Suspicious Call Reports */}
      {result.mode === 'phone' && result.phoneAnatomy && (
        <div className="p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Phone className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <span>{copy.phoneSectionTitle}</span>
            </h3>
            <span className="text-xs text-slate-300">{copy.phonePrivateNote}</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            <div className={`p-3.5 rounded-xl border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">{copy.phoneCountryLabel}</p>
              <p className="mt-1 text-sm font-semibold text-slate-100">
                {result.phoneAnatomy.countryName}
              </p>
            </div>

            <div className={`p-3.5 rounded-xl border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">{copy.phoneFormattedLabel}</p>
              <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-cyan-200">
                {result.phoneAnatomy.formattedE164 || result.phoneAnatomy.digitsOnly}
              </p>
            </div>

            <div className={`p-3.5 rounded-xl border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">{copy.phoneTypeLabel}</p>
              <p className="mt-1 text-sm font-medium text-slate-200">
                {result.phoneAnatomy.numberType}
              </p>
            </div>

            <div className={`p-3.5 rounded-xl border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">{copy.phoneClaimedLabel}</p>
              <p className="mt-1 text-sm font-medium text-slate-200">
                {result.claimedCallerIdentity || 'Not specified'}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className={`lg:col-span-6 p-4 rounded-xl border ${innerSurfaceClasses} space-y-1.5`}>
              <p className="text-xs font-semibold text-slate-200">{copy.phoneOwnerLabel}</p>
              <p className="text-xs text-slate-300 leading-relaxed">
                {result.phoneAnatomy.registeredOwnerStatus}
              </p>
            </div>

            <div className={`lg:col-span-6 p-4 rounded-xl border ${innerSurfaceClasses} flex flex-col justify-between gap-3`}>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="text-xs font-semibold text-slate-200">{copy.phoneReportsLabel}</p>
                  <div className="mt-1 flex items-baseline gap-2.5">
                    <span
                      className={`font-mono text-2xl font-bold tabular-nums ${
                        result.phoneAnatomy.suspiciousCallReportsCount > 0
                          ? 'text-rose-300'
                          : 'text-emerald-300'
                      }`}
                    >
                      {result.phoneAnatomy.suspiciousCallReportsCount}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-slate-400">
                      / {result.phoneAnatomy.totalScansCount} checks
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleReportSuspiciousCall}
                  disabled={reportingCall || reportedResultId === result.id}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 text-xs font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
                >
                  {reportingCall ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Flag className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>
                    {reportedResultId === result.id
                      ? copy.reportedCallBtn
                      : copy.reportSuspiciousCallBtn}
                  </span>
                </button>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                {result.phoneAnatomy.reportsNote}
              </p>
            </div>
          </div>

          {result.phoneAnatomy.structuralFlags.length > 0 && (
            <ul className="space-y-1.5">
              {result.phoneAnatomy.structuralFlags.map((flag, idx) => (
                <li key={idx} className="text-xs text-slate-200 flex items-start gap-2">
                  <AlertCircle className="w-3.5 h-3.5 text-amber-400 mt-0.5 shrink-0" aria-hidden="true" />
                  <span>{flag}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Spam Detection Assessment */}
      <div className="p-6 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldOff
              className={`w-4 h-4 shrink-0 ${spam.isSpam ? 'text-rose-400' : 'text-emerald-400'}`}
              aria-hidden="true"
            />
            <h3 className="text-sm font-semibold text-slate-100">{copy.spamSectionTitle}</h3>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <span
              className={`font-semibold px-2.5 py-0.5 rounded border whitespace-nowrap ${
                spam.isSpam
                  ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
                  : 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
              }`}
            >
              {spam.spamCategory}
            </span>
            <span className="font-mono tabular-nums text-slate-200">
              {copy.spamLikelihoodLabel}: {spam.spamScore}/100
            </span>
          </div>
        </div>

        <p className="text-sm text-slate-200 leading-relaxed">{spam.summary}</p>

        {spam.spamIndicators.length > 0 && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-300 pt-1">
            <span className="text-slate-200 font-medium">{copy.spamSignalsLabel}</span>
            {spam.spamIndicators.map((ind, i) => (
              <span key={i} className="inline-flex items-center gap-1.5">
                {i > 0 && <span aria-hidden="true">·</span>}
                <span>{ind}</span>
              </span>
            ))}
          </div>
        )}
      </div>

      {/* URL Structure Inspection (Inert / Non-Clickable) */}
      {result.mode === 'url' && result.urlAnatomy && (
        <div className="p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Globe className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <span>{copy.urlSectionTitle}</span>
            </h3>
            <span className="text-xs text-slate-300">{copy.urlStaticNote}</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            <div className={`p-3.5 rounded-lg border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">Protocol</p>
              <p className="mt-1 font-mono text-sm font-medium flex items-center gap-1.5 text-slate-100">
                {result.urlAnatomy.usesHttp ? (
                  <Unlock className="w-3.5 h-3.5 text-amber-400 shrink-0" aria-hidden="true" />
                ) : (
                  <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                )}
                <span>{result.urlAnatomy.protocol.toUpperCase()}</span>
              </p>
            </div>

            <div className={`p-3.5 rounded-lg border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">Host Domain</p>
              <p className="mt-1 font-mono text-sm font-medium text-slate-100 break-all">
                {result.urlAnatomy.hostname}
              </p>
            </div>

            <div className={`p-3.5 rounded-lg border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">Subdomain</p>
              <p className="mt-1 font-mono text-sm font-medium text-slate-200 break-all">
                {result.urlAnatomy.subdomain || 'None'}
              </p>
            </div>

            <div className={`p-3.5 rounded-lg border ${innerSurfaceClasses}`}>
              <p className="text-xs text-slate-400">Length</p>
              <p className="mt-1 font-mono text-sm font-medium tabular-nums text-slate-200">
                {result.urlAnatomy.urlLength} {copy.charactersLabel}
              </p>
            </div>
          </div>

          {result.urlAnatomy.lexicalFlags.length > 0 && (
            <ul className="space-y-1.5 pt-1">
              {result.urlAnatomy.lexicalFlags.map((flag, idx) => (
                <li key={idx} className="text-xs text-slate-200 flex items-start gap-2">
                  <AlertCircle className="w-3.5 h-3.5 text-amber-400 mt-0.5 shrink-0" aria-hidden="true" />
                  <span>{flag}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Explanation & Uncertainty */}
      <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">{copy.explanationTitle}</h3>
          <p className="text-sm text-slate-200 leading-relaxed">{result.explanation}</p>
        </div>

        <div className={`lg:col-span-5 rounded-lg border p-4 space-y-2 ${innerSurfaceClasses}`}>
          <div className="flex items-center gap-2 text-xs font-semibold text-blue-300">
            <Info className="w-4 h-4 text-blue-400 shrink-0" aria-hidden="true" />
            <span>{copy.uncertaintyTitle}</span>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">{result.uncertaintyNote}</p>
        </div>
      </div>

      {/* Detected Warning Signs & Social Engineering */}
      <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-8">
        <div className="lg:col-span-7 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">{copy.warningSignsTitle}</h3>
            <span className="text-xs font-mono tabular-nums text-slate-300">
              {result.warningSigns.length}
            </span>
          </div>

          {result.warningSigns.length === 0 ? (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 flex items-start gap-3">
              <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <p className="text-sm font-medium text-emerald-300">{copy.noIndicatorsTitle}</p>
                <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                  {copy.noIndicatorsDesc}
                </p>
              </div>
            </div>
          ) : (
            <div className={`divide-y divide-slate-800/80 border rounded-lg ${innerSurfaceClasses}`}>
              {result.warningSigns.map((sign, index) => {
                const sev = getSeverityLabel(sign.severity);
                return (
                  <div key={index} className="p-4 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" aria-hidden="true" />
                        <span className="text-sm font-semibold text-slate-100">
                          {sign.label}
                        </span>
                      </div>
                      <span
                        className={`text-xs font-medium px-2 py-0.5 rounded border whitespace-nowrap ${sev.classes}`}
                      >
                        {sev.text}
                      </span>
                    </div>

                    <p className="text-xs text-slate-400">{sign.category}</p>

                    {sign.evidence && (
                      <p className="text-xs font-mono text-slate-200 bg-black/30 border border-slate-800 rounded px-2.5 py-1.5 break-words">
                        &ldquo;{sign.evidence}&rdquo;
                      </p>
                    )}

                    <p className="text-sm text-slate-200 leading-relaxed">{sign.explanation}</p>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Social Engineering + Recommended Actions */}
        <div className="lg:col-span-5 space-y-6">
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-100">{copy.socialEngineeringTitle}</h3>
            {result.socialEngineeringTactics.length === 0 ? (
              <p className="text-sm text-slate-300">{copy.noSocialEngineering}</p>
            ) : (
              <div className="space-y-3">
                {result.socialEngineeringTactics.map((tactic, idx) => (
                  <div key={idx} className={`p-3.5 rounded-lg border space-y-1 ${innerSurfaceClasses}`}>
                    <p className="text-sm font-semibold text-blue-300">{tactic.technique}</p>
                    <p className="text-xs text-slate-200 leading-relaxed">{tactic.description}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="space-y-3 pt-4 border-t border-slate-800/80">
            <h3 className="text-sm font-semibold text-slate-100">{copy.recommendationsTitle}</h3>
            <ul className="space-y-2.5">
              {result.recommendations.map((rec, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 text-sm text-slate-100 leading-relaxed"
                >
                  <CheckCircle2
                    className={`w-4 h-4 shrink-0 mt-1 ${
                      threatTheme === 'scam' ? 'text-rose-400' : 'text-emerald-400'
                    }`}
                    aria-hidden="true"
                  />
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
