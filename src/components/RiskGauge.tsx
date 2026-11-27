import { AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react';
import { getUiCopy } from '../data/i18n';
import type { LanguageCode, ThreatClassification } from '../types/scam';

interface RiskGaugeProps {
  score: number;
  classification: ThreatClassification;
  language?: LanguageCode;
}

export function getThreatMeta(classification: ThreatClassification, language: LanguageCode = 'en') {
  const copy = getUiCopy(language);
  switch (classification) {
    case 'Safe':
      return {
        label: copy.classificationLabels.Safe,
        sublabel: copy.classificationSublabels.Safe,
        accentHex: '#22C55E',
        textClass: 'text-emerald-400',
        surfaceClass: 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300',
        barClass: 'bg-emerald-500',
        Icon: ShieldCheck,
      };
    case 'Suspicious':
      return {
        label: copy.classificationLabels.Suspicious,
        sublabel: copy.classificationSublabels.Suspicious,
        accentHex: '#EF4444',
        textClass: 'text-rose-400',
        surfaceClass: 'bg-rose-500/15 border-rose-500/40 text-rose-300',
        barClass: 'bg-rose-500',
        Icon: AlertTriangle,
      };
    case 'High Risk':
      return {
        label: copy.classificationLabels['High Risk'],
        sublabel: copy.classificationSublabels['High Risk'],
        accentHex: '#EF4444',
        textClass: 'text-rose-400',
        surfaceClass: 'bg-rose-500/20 border-rose-500/50 text-rose-200',
        barClass: 'bg-rose-500',
        Icon: ShieldAlert,
      };
  }
}

export function RiskGauge({ score, classification, language = 'en' }: RiskGaugeProps) {
  const copy = getUiCopy(language);
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const meta = getThreatMeta(classification, language);
  const { Icon } = meta;

  const radius = 44;
  const circumference = Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-6">
      <div className="flex items-center gap-5">
        <div className="relative w-32 h-20 shrink-0 flex items-end justify-center">
          <svg
            viewBox="0 0 110 64"
            className="w-full h-full overflow-visible"
            role="img"
            aria-label={`Risk score ${clamped} out of 100`}
          >
            <path
              d="M 11 55 A 44 44 0 0 1 99 55"
              fill="none"
              stroke="rgba(148, 163, 184, 0.18)"
              strokeWidth="8"
              strokeLinecap="round"
            />
            <path
              d="M 11 55 A 44 44 0 0 1 99 55"
              fill="none"
              stroke={meta.accentHex}
              strokeWidth="8"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              className="transition-all duration-500 ease-out"
            />
          </svg>
          <div className="absolute bottom-0 inset-x-0 flex flex-col items-center leading-none">
            <span className={`font-mono text-2xl font-bold tabular-nums ${meta.textClass}`}>
              {clamped}
            </span>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums mt-0.5">
              {copy.riskSuffix}
            </span>
          </div>
        </div>

        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-2 px-2.5 py-1 rounded-md border text-sm font-semibold whitespace-nowrap ${meta.surfaceClass}`}
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{meta.label}</span>
            </span>
          </div>
          <p className="text-sm text-slate-200 mt-2">{meta.sublabel}</p>
        </div>
      </div>

      <div className="w-full sm:w-52 shrink-0">
        <div className="flex items-center justify-between text-xs text-slate-300 mb-1.5">
          <span>{copy.threatMeterLabel}</span>
          <span className="font-mono tabular-nums text-slate-100">{clamped}%</span>
        </div>
        <div className="h-2 w-full rounded-sm bg-slate-800/90 overflow-hidden">
          <div
            className={`h-full rounded-sm transition-all duration-500 ease-out ${meta.barClass}`}
            style={{ width: `${clamped}%` }}
          />
        </div>
        <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-400 mt-1">
          <span>0 {copy.classificationLabels.Safe}</span>
          <span>50</span>
          <span>100</span>
        </div>
      </div>
    </div>
  );
}
