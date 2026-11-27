import { motion } from 'motion/react';
import { Dna } from 'lucide-react';
import type { LanguageCode, ScamDnaFingerprint, WarningSign, SocialEngineeringTactic } from '../types/scam';
import { getUiCopy } from '../data/i18n';

interface ScamDnaFingerprintCardProps {
  dna?: ScamDnaFingerprint;
  riskScore: number;
  warningSigns?: WarningSign[];
  socialEngineeringTactics?: SocialEngineeringTactic[];
  language: LanguageCode;
  surfaceClassName?: string;
}

type DnaKey = keyof ScamDnaFingerprint;

export function resolveScamDna(
  dna: ScamDnaFingerprint | undefined,
  riskScore: number,
  warningSigns: WarningSign[] = [],
  tactics: SocialEngineeringTactic[] = []
): ScamDnaFingerprint {
  if (dna) {
    return dna;
  }

  // Fallback synthesis for legacy saved scans without stored scamDna
  const corpus = [
    ...warningSigns.map((w) => `${w.category} ${w.label} ${w.explanation}`),
    ...tactics.map((t) => `${t.technique} ${t.description}`),
  ]
    .join(' ')
    .toLowerCase();

  const scoreFor = (pattern: RegExp, base: number) =>
    pattern.test(corpus) ? Math.min(96, Math.max(base, riskScore)) : Math.round(riskScore * 0.25);

  return {
    urgencyAndFear: scoreFor(/urgen|panic|suspend|arrest|expire|immediately|threat|fear/, 70),
    impersonation: scoreFor(/impersonat|spoof|bank|government|tax|police|brand|support|lookalike/, 72),
    financialPressure: scoreFor(/pay|wire|upi|transfer|fee|crypto|gift card|invoice|bail/, 68),
    credentialTheft: scoreFor(/otp|password|pin|login|credential|verify|kyc|account/, 75),
    rewardBait: scoreFor(/prize|lottery|winner|cashback|reward|bonus|inheritance|free/, 74),
    manipulation: scoreFor(/social|manipulat|trust|coerce|scarcity|authority|persuasion/, 64),
  };
}

export function ScamDnaFingerprintCard({
  dna,
  riskScore,
  warningSigns,
  socialEngineeringTactics,
  language,
  surfaceClassName = 'border-slate-800/90 bg-[#060C1A]/90',
}: ScamDnaFingerprintCardProps) {
  const copy = getUiCopy(language);
  const resolved = resolveScamDna(dna, riskScore, warningSigns, socialEngineeringTactics);

  const axes: Array<{ key: DnaKey; label: string; shortLabel: string; value: number }> = [
    {
      key: 'urgencyAndFear',
      label: copy.dnaUrgencyLabel,
      shortLabel: copy.dnaUrgencyLabel,
      value: resolved.urgencyAndFear,
    },
    {
      key: 'impersonation',
      label: copy.dnaImpersonationLabel,
      shortLabel: copy.dnaImpersonationLabel,
      value: resolved.impersonation,
    },
    {
      key: 'financialPressure',
      label: copy.dnaFinancialLabel,
      shortLabel: copy.dnaFinancialLabel,
      value: resolved.financialPressure,
    },
    {
      key: 'credentialTheft',
      label: copy.dnaCredentialLabel,
      shortLabel: copy.dnaCredentialLabel,
      value: resolved.credentialTheft,
    },
    {
      key: 'rewardBait',
      label: copy.dnaRewardLabel,
      shortLabel: copy.dnaRewardLabel,
      value: resolved.rewardBait,
    },
    {
      key: 'manipulation',
      label: copy.dnaManipulationLabel,
      shortLabel: copy.dnaManipulationLabel,
      value: resolved.manipulation,
    },
  ];

  const maxScore = Math.max(...axes.map((a) => a.value), 0);
  const dominantTrait = axes.reduce((best, cur) => (cur.value > best.value ? cur : best), axes[0]);

  const strokeColor =
    maxScore >= 65 ? '#fb7185' : maxScore >= 30 ? '#fbbf24' : '#34d399';
  const fillColor =
    maxScore >= 65
      ? 'rgba(244, 63, 94, 0.24)'
      : maxScore >= 30
        ? 'rgba(245, 158, 11, 0.22)'
        : 'rgba(16, 185, 129, 0.22)';

  // SVG Radar Geometry (300 x 260 viewBox, center 150, 130, max radius 82)
  const cx = 150;
  const cy = 130;
  const maxR = 82;
  const ringLevels = [0.25, 0.5, 0.75, 1];

  const getPoint = (idx: number, ratio: number) => {
    const angle = (-Math.PI / 2) + (idx * 2 * Math.PI) / 6;
    return {
      x: cx + Math.cos(angle) * maxR * ratio,
      y: cy + Math.sin(angle) * maxR * ratio,
      angle,
    };
  };

  const dataPolygonPoints = axes
    .map((axis, idx) => {
      const pt = getPoint(idx, Math.max(0.06, axis.value / 100));
      return `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
    })
    .join(' ');

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Dna className="w-4 h-4 text-cyan-300 shrink-0" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-slate-100">{copy.scamDnaTitle}</h3>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="text-slate-400">{copy.scamDnaDominantLabel}:</span>
          <span
            className={`font-semibold px-2.5 py-0.5 rounded border ${
              dominantTrait.value >= 65
                ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
                : dominantTrait.value >= 30
                  ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                  : 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
            }`}
          >
            {dominantTrait.label} ({dominantTrait.value}/100)
          </span>
        </div>
      </div>

      <p className="text-xs text-slate-400">{copy.scamDnaSubtitle}</p>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
        {/* Radar Chart */}
        <div className={`lg:col-span-5 rounded-xl border p-3 flex items-center justify-center ${surfaceClassName}`}>
          <svg
            viewBox="0 0 300 260"
            role="img"
            aria-label="Scam DNA Fingerprint 6-axis radar chart"
            className="w-full max-w-[300px] h-auto"
          >
            {/* Concentric hexagon grid */}
            {ringLevels.map((level) => {
              const ringPts = axes
                .map((_, idx) => {
                  const pt = getPoint(idx, level);
                  return `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
                })
                .join(' ');
              return (
                <polygon
                  key={level}
                  points={ringPts}
                  fill="none"
                  stroke="rgba(148, 163, 184, 0.22)"
                  strokeWidth="1"
                />
              );
            })}

            {/* Axis spokes + outer labels */}
            {axes.map((axis, idx) => {
              const outer = getPoint(idx, 1);
              const labelPos = getPoint(idx, 1.24);
              const anchor =
                Math.abs(Math.cos(outer.angle)) < 0.2
                  ? 'middle'
                  : Math.cos(outer.angle) > 0
                    ? 'start'
                    : 'end';
              return (
                <g key={axis.key}>
                  <line
                    x1={cx}
                    y1={cy}
                    x2={outer.x}
                    y2={outer.y}
                    stroke="rgba(148, 163, 184, 0.22)"
                    strokeWidth="1"
                  />
                  <text
                    x={labelPos.x}
                    y={labelPos.y + 3}
                    textAnchor={anchor}
                    fill="#cbd5e1"
                    fontSize="9.5"
                    fontWeight="600"
                  >
                    {axis.shortLabel}
                  </text>
                </g>
              );
            })}

            {/* Animated DNA Polygon */}
            <motion.polygon
              initial={{ opacity: 0, scale: 0.5 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.45, ease: 'easeOut' }}
              style={{ transformOrigin: `${cx}px ${cy}px` }}
              points={dataPolygonPoints}
              fill={fillColor}
              stroke={strokeColor}
              strokeWidth="2.2"
              strokeLinejoin="round"
            />

            {/* Vertex nodes */}
            {axes.map((axis, idx) => {
              const pt = getPoint(idx, Math.max(0.06, axis.value / 100));
              return (
                <circle
                  key={`${axis.key}-dot`}
                  cx={pt.x}
                  cy={pt.y}
                  r="3.5"
                  fill={strokeColor}
                  stroke="#040812"
                  strokeWidth="1.5"
                />
              );
            })}
          </svg>
        </div>

        {/* Animated Horizontal Meters */}
        <div className={`lg:col-span-7 rounded-xl border p-4 space-y-3.5 ${surfaceClassName}`}>
          {axes.map((axis, idx) => {
            const barClass =
              axis.value >= 65
                ? 'from-rose-500 to-red-400'
                : axis.value >= 30
                  ? 'from-amber-500 to-orange-400'
                  : 'from-emerald-500 to-teal-400';
            const valueTextClass =
              axis.value >= 65
                ? 'text-rose-300'
                : axis.value >= 30
                  ? 'text-amber-300'
                  : 'text-emerald-300';

            return (
              <div key={axis.key} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-200">{axis.label}</span>
                  <span className={`font-mono font-semibold tabular-nums ${valueTextClass}`}>
                    {axis.value} / 100
                  </span>
                </div>
                <div className="h-2.5 w-full rounded-full bg-slate-900/90 border border-slate-800/80 overflow-hidden">
                  <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${Math.max(4, axis.value)}%` }}
                    transition={{ duration: 0.55, delay: idx * 0.05, ease: 'easeOut' }}
                    className={`h-full rounded-full bg-gradient-to-r ${barClass}`}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
