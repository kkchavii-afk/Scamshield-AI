import { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Eye,
  Globe,
  History,
  MessageSquareWarning,
  Phone,
  Search,
  Trash2,
} from 'lucide-react';
import { getUiCopy } from '../data/i18n';
import type { LanguageCode, ScanAnalysisResult, ThreatClassification } from '../types/scam';
import { formatReportForClipboard } from './AnalysisDashboard';
import { getThreatMeta } from './RiskGauge';

interface ScanHistoryViewProps {
  language: LanguageCode;
  history: ScanAnalysisResult[];
  onOpenReport: (item: ScanAnalysisResult) => void;
  onDeleteItem: (id: string) => void;
  onClearAll: () => void;
  onStartNewScan: () => void;
}

type FilterOption = 'All' | ThreatClassification;

export function ScanHistoryView({
  language,
  history,
  onOpenReport,
  onDeleteItem,
  onClearAll,
  onStartNewScan,
}: ScanHistoryViewProps) {
  const copy = getUiCopy(language);
  const [searchQuery, setSearchQuery] = useState('');
  const [filter, setFilter] = useState<FilterOption>('All');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((item) => {
      if (filter !== 'All' && item.classification !== filter) {
        return false;
      }
      if (!q) return true;
      return (
        item.input.toLowerCase().includes(q) ||
        item.headline.toLowerCase().includes(q) ||
        item.classification.toLowerCase().includes(q)
      );
    });
  }, [history, filter, searchQuery]);

  const counts = useMemo(() => {
    return {
      All: history.length,
      Safe: history.filter((h) => h.classification === 'Safe').length,
      Suspicious: history.filter((h) => h.classification === 'Suspicious').length,
      'High Risk': history.filter((h) => h.classification === 'High Risk').length,
    };
  }, [history]);

  const handleCopyItem = async (item: ScanAnalysisResult) => {
    try {
      await navigator.clipboard.writeText(formatReportForClipboard(item));
      setCopiedId(item.id);
      window.setTimeout(() => setCopiedId(null), 1800);
    } catch {
      setCopiedId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">{copy.historyTitle}</h1>
          <p className="text-sm text-slate-400 mt-1">{copy.historySubtitle}</p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            onClick={onClearAll}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-700 text-sm font-medium text-slate-300 hover:bg-rose-500/10 hover:border-rose-500/40 hover:text-rose-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer self-start"
          >
            <Trash2 className="w-4 h-4" aria-hidden="true" />
            <span>{copy.historyClearBtn}</span>
          </button>
        )}
      </div>

      {history.length > 0 && (
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 rounded-xl border border-slate-800 bg-[#0D1526] p-4">
          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#070D19] border border-slate-800">
            {(['All', 'High Risk', 'Suspicious', 'Safe'] as FilterOption[]).map((option) => {
              const label =
                option === 'All'
                  ? copy.historyAllFilter
                  : copy.classificationLabels[option];
              return (
                <button
                  key={option}
                  type="button"
                  onClick={() => setFilter(option)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    filter === option
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {label} ({counts[option]})
                </button>
              );
            })}
          </div>

          <div className="relative w-full lg:w-72">
            <Search
              className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={copy.historySearchPlaceholder}
              aria-label={copy.historySearchPlaceholder}
              className="w-full rounded-lg border border-slate-700/80 bg-[#070D19] pl-9 pr-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>
        </div>
      )}

      {history.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0D1526] p-10 text-center space-y-4">
          <div className="w-12 h-12 rounded-lg bg-slate-800/80 border border-slate-700 mx-auto flex items-center justify-center">
            <History className="w-6 h-6 text-slate-400" aria-hidden="true" />
          </div>
          <div className="space-y-1 max-w-md mx-auto">
            <h2 className="text-lg font-semibold text-slate-100">{copy.historyEmptyTitle}</h2>
            <p className="text-sm text-slate-400">{copy.historyEmptyDesc}</p>
          </div>
          <button
            type="button"
            onClick={onStartNewScan}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-600 text-sm font-semibold text-white hover:bg-blue-500 transition-colors cursor-pointer"
          >
            {copy.historyEmptyBtn}
          </button>
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0D1526] p-8 text-center space-y-2">
          <p className="text-sm font-medium text-slate-200">{copy.historyEmptyTitle}</p>
          <button
            type="button"
            onClick={() => {
              setFilter('All');
              setSearchQuery('');
            }}
            className="text-xs text-blue-400 hover:underline cursor-pointer"
          >
            {copy.clearBtn}
          </button>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 bg-[#0D1526] divide-y divide-slate-800/80 overflow-hidden">
          {filtered.map((item) => {
            const meta = getThreatMeta(item.classification, language);
            const { Icon } = meta;
            return (
              <div
                key={item.id}
                className="p-4 sm:p-5 flex flex-col md:flex-row md:items-center justify-between gap-4 hover:bg-slate-800/25 transition-colors"
              >
                <div className="min-w-0 space-y-1.5 flex-1">
                  <div className="flex flex-wrap items-center gap-2.5 text-xs text-slate-400">
                    <span className={`inline-flex items-center gap-1.5 font-semibold ${meta.textClass}`}>
                      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>{meta.label}</span>
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums text-slate-200">
                      {item.riskScore}/100
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="inline-flex items-center gap-1">
                      {item.mode === 'url' ? (
                        <Globe className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                      ) : item.mode === 'phone' ? (
                        <Phone className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                      ) : (
                        <MessageSquareWarning className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                      )}
                      <span>
                        {item.mode === 'url'
                          ? copy.tabUrl
                          : item.mode === 'phone'
                            ? copy.tabPhone
                            : copy.tabMessage}
                      </span>
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      {new Date(item.analyzedAt).toLocaleString()}
                    </span>
                  </div>

                  <p className="text-sm font-semibold text-slate-100 truncate">{item.headline}</p>
                  <p className="text-xs font-mono text-slate-400 truncate">{item.input}</p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onOpenReport(item)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/80 text-xs font-medium text-slate-100 hover:border-blue-500/50 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{copy.historyOpenReport}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleCopyItem(item)}
                    aria-label={copy.historyCopyBtn}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-[#080E1A] text-xs font-medium text-slate-300 hover:border-slate-700 hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {copiedId === item.id ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                        <span className="text-emerald-300">{copy.historyCopiedBtn}</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{copy.historyCopyBtn}</span>
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    onClick={() => onDeleteItem(item.id)}
                    aria-label="Delete"
                    className="p-2 rounded-lg border border-slate-800 bg-[#080E1A] text-slate-400 hover:border-rose-500/40 hover:text-rose-300 transition-colors cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
