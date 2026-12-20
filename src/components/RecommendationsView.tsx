import { Check, CheckSquare, RotateCcw, Square } from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  SECURITY_RECOMMENDATIONS,
  THREAT_TAG_LABELS,
} from '../data/securityData';
import type { ScanRecord, ThreatTag } from '../types/cybershield';

interface RecommendationsViewProps {
  scans: ScanRecord[];
  activeScan: ScanRecord | null;
  checkedIds: string[];
  onToggleChecked: (id: string) => void;
  onResetChecklist: () => void;
  onClearActiveScan: () => void;
}

const ALL_TAGS: Array<'All' | ThreatTag> = [
  'All',
  'phishing',
  'malicious_url',
  'credential_theft',
  'smishing',
  'whatsapp_impersonation',
  'financial_fraud',
  'general_hygiene',
];

export function RecommendationsView({
  scans,
  activeScan,
  checkedIds,
  onToggleChecked,
  onResetChecklist,
  onClearActiveScan,
}: RecommendationsViewProps) {
  const [selectedTag, setSelectedTag] = useState<'All' | ThreatTag>('All');

  // Determine detected threat tags either from the focused scan or across flagged history
  const detectedTagCounts = useMemo(() => {
    const counts = new Map<ThreatTag, number>();
    const sourceScans = activeScan
      ? [activeScan]
      : scans.filter((s) => s.outcome !== 'Likely Legitimate');

    for (const scan of sourceScans) {
      for (const tag of scan.threatTags) {
        counts.set(tag, (counts.get(tag) ?? 0) + 1);
      }
    }
    return counts;
  }, [scans, activeScan]);

  const prioritizedRecommendations = useMemo(() => {
    const list = SECURITY_RECOMMENDATIONS.filter(
      (rec) => selectedTag === 'All' || rec.category === selectedTag
    );

    const priorityRank = { Essential: 0, Recommended: 1, Preventive: 2 };

    return [...list].sort((a, b) => {
      const aHit = detectedTagCounts.get(a.category) ?? 0;
      const bHit = detectedTagCounts.get(b.category) ?? 0;
      if (bHit !== aHit) return bHit - aHit;
      return priorityRank[a.priority] - priorityRank[b.priority];
    });
  }, [selectedTag, detectedTagCounts]);

  const completedInView = prioritizedRecommendations.filter((r) =>
    checkedIds.includes(r.id)
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="font-display text-lg font-semibold text-white">
            Actionable Security Precautions
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Recommendations are ordered by threat indicators detected in your {activeScan ? `selected scan (${activeScan.referenceCode})` : 'flagged scan history'}.
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs shrink-0">
          {activeScan && (
            <button
              type="button"
              onClick={onClearActiveScan}
              className="text-cyan-400 hover:text-cyan-300 underline underline-offset-4 whitespace-nowrap"
            >
              Show all history threats
            </button>
          )}
          <span className="font-mono text-slate-300 tabular-nums whitespace-nowrap">
            {completedInView} / {prioritizedRecommendations.length} reviewed
          </span>
          {checkedIds.length > 0 && (
            <button
              type="button"
              onClick={onResetChecklist}
              className="inline-flex items-center gap-1 text-slate-400 hover:text-white whitespace-nowrap"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Active Threat Summary */}
      {detectedTagCounts.size > 0 && (
        <section className="rounded-xl border border-slate-800 bg-[#0F172A] px-5 py-4">
          <p className="text-xs font-medium text-slate-400 mb-2">
            {activeScan
              ? `Threat domains flagged in ${activeScan.referenceCode} (${activeScan.category}):`
              : 'Most frequently detected threat categories across flagged scans:'}
          </p>
          <p className="text-sm text-slate-200 leading-relaxed">
            {Array.from(detectedTagCounts.entries())
              .sort((a, b) => b[1] - a[1])
              .map(([tag, count]) =>
                activeScan
                  ? THREAT_TAG_LABELS[tag]
                  : `${THREAT_TAG_LABELS[tag]} (${count})`
              )
              .join(' · ')}
          </p>
        </section>
      )}

      {/* Filter bar */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-lg bg-[#0F172A] p-1.5 border border-slate-800">
        {ALL_TAGS.map((tag) => {
          const active = selectedTag === tag;
          return (
            <button
              key={tag}
              type="button"
              onClick={() => setSelectedTag(tag)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              {tag === 'All' ? 'All Categories' : THREAT_TAG_LABELS[tag]}
            </button>
          );
        })}
      </div>

      {/* Recommendation cards list */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {prioritizedRecommendations.map((rec) => {
          const isChecked = checkedIds.includes(rec.id);
          const relevanceHits = detectedTagCounts.get(rec.category) ?? 0;

          return (
            <article
              key={rec.id}
              className={`rounded-xl border p-5 transition-colors ${
                isChecked
                  ? 'border-emerald-500/30 bg-[#0F172A]/70'
                  : 'border-slate-800 bg-[#0F172A]'
              }`}
            >
              <div className="flex items-start justify-between gap-4">
                <div className="space-y-1 min-w-0">
                  <p className="text-xs text-slate-400 flex flex-wrap items-center gap-2">
                    <span
                      className={
                        rec.priority === 'Essential'
                          ? 'text-cyan-400 font-medium'
                          : rec.priority === 'Recommended'
                          ? 'text-amber-400 font-medium'
                          : 'text-slate-400'
                      }
                    >
                      {rec.priority}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{THREAT_TAG_LABELS[rec.category]}</span>
                    {relevanceHits > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-rose-400">Matched detected threat</span>
                      </>
                    )}
                  </p>
                  <h3
                    className={`font-display text-base font-semibold ${
                      isChecked ? 'text-slate-300 line-through decoration-slate-500' : 'text-white'
                    }`}
                  >
                    {rec.title}
                  </h3>
                </div>

                <button
                  type="button"
                  onClick={() => onToggleChecked(rec.id)}
                  aria-pressed={isChecked}
                  aria-label={`Mark "${rec.title}" as reviewed`}
                  className={`rounded-md p-1.5 shrink-0 transition-colors ${
                    isChecked
                      ? 'text-emerald-400 hover:bg-emerald-500/10'
                      : 'text-slate-500 hover:bg-slate-800 hover:text-slate-200'
                  }`}
                >
                  {isChecked ? (
                    <CheckSquare className="h-5 w-5" aria-hidden="true" />
                  ) : (
                    <Square className="h-5 w-5" aria-hidden="true" />
                  )}
                </button>
              </div>

              <p className="mt-3 text-sm leading-relaxed text-slate-300">{rec.action}</p>
              <p className="mt-2.5 text-xs leading-relaxed text-slate-500">
                Why it matters: {rec.rationale}
              </p>

              {isChecked && (
                <p className="mt-3 inline-flex items-center gap-1.5 text-xs text-emerald-400">
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  Marked reviewed
                </p>
              )}
            </article>
          );
        })}
      </section>

      {/* Methodology note suitable for university presentation */}
      <section className="rounded-xl border border-slate-800 bg-[#0F172A] p-6">
        <h3 className="font-display text-base font-semibold text-white">
          Methodology Reference: Separating Detection from Risk Assessment
        </h3>
        <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-6 text-xs leading-relaxed">
          <div className="space-y-1.5">
            <p className="font-semibold text-cyan-300">1. Preliminary Heuristic Rules</p>
            <p className="text-slate-400">
              Deterministic client-side checks highlight visible phishing patterns (urgency cues, lookalike subdomains, abused TLDs, OTP prompts). These produce an explainable rule weight, not an ML probability.
            </p>
          </div>
          <div className="space-y-1.5">
            <p className="font-semibold text-white">2. Flask ML Classification Confidence</p>
            <p className="text-slate-400">
              Once a trained Python Flask model (for example, scikit-learn TF-IDF + Logistic Regression or Random Forest) is connected via REST API, calibrated classification confidence displays separately alongside heuristic indicators.
            </p>
          </div>
          <div className="space-y-1.5">
            <p className="font-semibold text-amber-300">3. STRIDE &amp; DREAD Risk Severity</p>
            <p className="text-slate-400">
              STRIDE classifies the type of security threat while DREAD scores five 1–5 impact factors to compute Low, Medium, High, or Critical risk severity independently of classifier confidence.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
