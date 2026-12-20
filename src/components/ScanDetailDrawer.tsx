import { BookOpen, Shield, Trash2, X } from 'lucide-react';
import { STRIDE_DEFINITIONS } from '../data/securityData';
import type { ScanRecord } from '../types/cybershield';
import { formatFullDate } from '../utils/sanitization';
import { OutcomeLabel, RiskLevelLabel } from './SeverityText';

interface ScanDetailDrawerProps {
  scan: ScanRecord | null;
  onClose: () => void;
  onAssessThreat: (scan: ScanRecord) => void;
  onViewRecommendations: (scan: ScanRecord) => void;
  onDelete: (id: string) => void;
}

export function ScanDetailDrawer({
  scan,
  onClose,
  onAssessThreat,
  onViewRecommendations,
  onDelete,
}: ScanDetailDrawerProps) {
  if (!scan) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/65"
      role="dialog"
      aria-modal="true"
      aria-labelledby="drawer-scan-title"
    >
      <div className="fixed inset-0" onClick={onClose} />
      <div className="relative z-10 flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-[#0F172A]">
        <div className="flex items-start justify-between border-b border-slate-800 px-6 py-5">
          <div className="min-w-0">
            <h2 id="drawer-scan-title" className="font-display text-lg font-semibold text-white">
              Scan Record <span className="font-mono text-cyan-400">{scan.referenceCode}</span>
            </h2>
            <p className="mt-1 text-xs text-slate-400 flex flex-wrap items-center gap-2">
              <span>{scan.category}</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">{formatFullDate(scan.createdAt)}</span>
              <span aria-hidden="true">·</span>
              <span>
                {scan.source === 'flask_service' || scan.source === 'flask_api'
                  ? scan.modelName
                    ? `Flask (${scan.modelName})`
                    : 'Python Flask service'
                  : 'Preliminary rule check'}
              </span>
              {scan.isExample && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Example input</span>
                </>
              )}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white shrink-0"
            aria-label="Close scan details"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-6 space-y-6">
          {/* Separated outcome vs confidence vs DREAD risk */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 border-b border-slate-800 pb-6">
            <div>
              <p className="text-xs text-slate-400 mb-1">Detection Outcome</p>
              <OutcomeLabel outcome={scan.outcome} />
            </div>
            <div>
              <p className="text-xs text-slate-400 mb-1">ML Confidence</p>
              {scan.mlConfidence !== null ? (
                <p className="font-mono text-sm font-semibold text-white tabular-nums">
                  {scan.mlConfidence.toFixed(1)}%
                </p>
              ) : (
                <p className="text-xs text-slate-400">
                  Unavailable <span className="font-mono text-slate-500">(rules: {scan.heuristicScore}/100)</span>
                </p>
              )}
            </div>
            <div>
              <p className="text-xs text-slate-400 mb-1">DREAD Risk Severity</p>
              <RiskLevelLabel riskLevel={scan.latestRiskLevel} score={scan.latestDreadScore} />
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold text-slate-300 mb-2">
              Defanged &amp; Redacted Content
            </h3>
            <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-4 font-mono text-xs leading-relaxed text-slate-200 whitespace-pre-wrap break-words select-text">
              {scan.defangedPreview}
            </div>
            {scan.redactedFieldsCount > 0 && (
              <p className="mt-2 text-xs text-amber-300">
                {scan.redactedFieldsCount} sensitive field{scan.redactedFieldsCount === 1 ? '' : 's'} automatically redacted before storage.
              </p>
            )}
          </div>

          {scan.extractedUrlsDefanged.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold text-slate-300 mb-2">
                Extracted URLs (Defanged — Never Opened)
              </h3>
              <ul className="space-y-1.5">
                {scan.extractedUrlsDefanged.map((u) => (
                  <li
                    key={u}
                    className="rounded-md bg-[#0B1220] px-3 py-2 font-mono text-xs text-cyan-300 break-all"
                  >
                    {u}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div>
            <h3 className="text-xs font-semibold text-slate-300 mb-2">Preliminary Summary</h3>
            <p className="text-sm leading-relaxed text-slate-300">{scan.summaryExplanation}</p>
          </div>

          <div>
            <h3 className="text-xs font-semibold text-slate-300 mb-3">
              Matched Indicators ({scan.indicators.length})
            </h3>
            {scan.indicators.length === 0 ? (
              <p className="text-sm text-slate-400">
                No heuristic risk rules were triggered by this input.
              </p>
            ) : (
              <div className="divide-y divide-slate-800 border-t border-b border-slate-800">
                {scan.indicators.map((ind) => (
                  <div key={ind.id} className="py-3.5 space-y-1">
                    <div className="flex items-center justify-between gap-3">
                      <p className="text-sm font-medium text-white">{ind.ruleName}</p>
                      <span
                        className={`text-xs font-medium capitalize shrink-0 ${
                          ind.severity === 'high'
                            ? 'text-rose-400'
                            : ind.severity === 'medium'
                            ? 'text-amber-400'
                            : 'text-slate-400'
                        }`}
                      >
                        {ind.severity} · +{ind.weight}
                      </span>
                    </div>
                    {ind.matchedText && (
                      <p className="font-mono text-xs text-cyan-300/90 break-all">
                        Matched: “{ind.matchedText}”
                      </p>
                    )}
                    <p className="text-xs leading-relaxed text-slate-400">{ind.explanation}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {scan.suggestedStride.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold text-slate-300 mb-2">
                Suggested STRIDE Categories
              </h3>
              <p className="text-sm text-slate-300">
                {scan.suggestedStride
                  .map((id) => STRIDE_DEFINITIONS.find((s) => s.id === id)?.name)
                  .filter(Boolean)
                  .join(' · ')}
              </p>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 px-6 py-4 bg-[#0B1220]">
          <button
            type="button"
            onClick={() => {
              onDelete(scan.id);
              onClose();
            }}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium text-rose-400 hover:bg-rose-500/10"
          >
            <Trash2 className="h-4 w-4" aria-hidden="true" />
            Delete
          </button>
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => {
                onViewRecommendations(scan);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              <BookOpen className="h-4 w-4" aria-hidden="true" />
              Precautions
            </button>
            <button
              type="button"
              onClick={() => {
                onAssessThreat(scan);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 whitespace-nowrap"
            >
              <Shield className="h-4 w-4" aria-hidden="true" />
              Assess Threat
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
