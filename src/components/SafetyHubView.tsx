import { useState } from 'react';
import {
  BookOpen,
  CheckSquare,
  ChevronRight,
  Lightbulb,
  ShieldCheck,
  Square,
} from 'lucide-react';
import { getUiCopy } from '../data/i18n';
import { DAILY_SAFETY_TIPS, PATTERN_PLAYBOOK } from '../data/samplesAndTips';
import type { LanguageCode } from '../types/scam';

interface SafetyHubViewProps {
  language: LanguageCode;
}

const INTERACTIVE_CHECKLIST = [
  'Did the sender demand immediate action within minutes or threaten account closure?',
  'Is the message asking for an OTP, password, PIN, or credit card verification?',
  'Does the domain name immediately before "/" match the official organization website?',
  'Are they asking for payment via gift cards, cryptocurrency, or an unfamiliar transfer?',
  'Have you verified the notice through an official app or phone number you looked up yourself?',
];

export function SafetyHubView({ language }: SafetyHubViewProps) {
  const copy = getUiCopy(language);
  const dayOfYear = Math.floor(
    (Date.now() - new Date(new Date().getFullYear(), 0, 0).getTime()) / 86400000
  );
  const [tipIndex, setTipIndex] = useState(dayOfYear % DAILY_SAFETY_TIPS.length);
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({});

  const activeTip = DAILY_SAFETY_TIPS[tipIndex];

  const toggleStep = (idx: number) => {
    setCheckedSteps((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const completedCount = Object.values(checkedSteps).filter(Boolean).length;

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">{copy.safetyTitle}</h1>
        <p className="text-sm text-slate-400 mt-1">{copy.safetySubtitle}</p>
      </div>

      {/* Daily Safety Tip Spotlight */}
      <section
        aria-label={copy.safetyDailyTipBadge}
        className="rounded-xl border border-slate-800 bg-gradient-to-br from-[#0D1629] to-[#0A1120] p-6 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-xs font-semibold text-emerald-400">
            <Lightbulb className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{copy.safetyDailyTipBadge}</span>
            <span aria-hidden="true">·</span>
            <span className="text-slate-400 font-normal">{activeTip.category}</span>
          </div>

          <div className="flex items-center gap-3">
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {tipIndex + 1} / {DAILY_SAFETY_TIPS.length}
            </span>
            <button
              type="button"
              onClick={() => setTipIndex((i) => (i + 1) % DAILY_SAFETY_TIPS.length)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/70 text-xs font-medium text-slate-200 hover:bg-slate-800 hover:border-blue-500/40 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>{copy.safetyNextTipBtn}</span>
              <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        <h2 className="text-xl font-semibold text-slate-100">{activeTip.title}</h2>
        <p className="text-sm text-slate-300 leading-relaxed max-w-3xl">{activeTip.summary}</p>

        <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-4 flex items-start gap-3">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
          <p className="text-sm text-emerald-100/90 leading-relaxed">
            <span className="font-semibold text-emerald-300">{copy.safetyGoldenRuleLabel} </span>
            {activeTip.actionableRule}
          </p>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0D1526] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-blue-400 shrink-0" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">{copy.safetyPlaybookTitle}</h2>
          </div>

          <div className="divide-y divide-slate-800/80">
            {PATTERN_PLAYBOOK.map((item, idx) => (
              <div key={idx} className="py-4 first:pt-1 last:pb-1 space-y-1">
                <h3 className="text-sm font-semibold text-slate-100">
                  0{idx + 1}. {item.title}
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">{item.description}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0D1526] p-6 space-y-4 self-start">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-100">{copy.safetyChecklistTitle}</h2>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {completedCount}/{INTERACTIVE_CHECKLIST.length}
            </span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">{copy.safetyChecklistDesc}</p>

          <div className="space-y-2.5">
            {INTERACTIVE_CHECKLIST.map((question, idx) => {
              const checked = Boolean(checkedSteps[idx]);
              return (
                <button
                  key={idx}
                  type="button"
                  onClick={() => toggleStep(idx)}
                  className={`w-full text-left p-3.5 rounded-lg border flex items-start gap-3 transition-colors cursor-pointer ${
                    checked
                      ? 'border-emerald-500/35 bg-emerald-500/5 text-slate-100'
                      : 'border-slate-800 bg-[#080E1A] text-slate-300 hover:border-slate-700'
                  }`}
                >
                  {checked ? (
                    <CheckSquare
                      className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                  ) : (
                    <Square
                      className="w-4 h-4 text-slate-500 shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                  )}
                  <span className="text-xs sm:text-sm leading-relaxed">{question}</span>
                </button>
              );
            })}
          </div>

          {completedCount > 0 && (
            <button
              type="button"
              onClick={() => setCheckedSteps({})}
              className="text-xs text-slate-400 hover:text-slate-200 underline cursor-pointer"
            >
              {copy.safetyChecklistReset}
            </button>
          )}
        </section>
      </div>
    </div>
  );
}
