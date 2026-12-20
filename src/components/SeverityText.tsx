import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { DetectionOutcome, RiskLevel } from '../types/cybershield';

export function OutcomeLabel({ outcome }: { outcome: DetectionOutcome }) {
  if (outcome === 'Potential Scam') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-medium text-rose-400 whitespace-nowrap">
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        Potential Scam
      </span>
    );
  }
  if (outcome === 'Suspicious') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-medium text-amber-400 whitespace-nowrap">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        Suspicious
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-sm font-medium text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      Likely Legitimate
    </span>
  );
}

export function RiskLevelLabel({
  riskLevel,
  score,
}: {
  riskLevel?: RiskLevel;
  score?: number;
}) {
  if (!riskLevel) {
    return <span className="text-sm text-slate-500 whitespace-nowrap">Unassessed</span>;
  }

  const colorMap: Record<RiskLevel, string> = {
    Low: 'text-emerald-400',
    Medium: 'text-amber-400',
    High: 'text-orange-400',
    Critical: 'text-rose-400',
  };

  return (
    <span className={`inline-flex items-center gap-1.5 text-sm font-medium whitespace-nowrap ${colorMap[riskLevel]}`}>
      <span>{riskLevel}</span>
      {typeof score === 'number' && (
        <span className="font-mono text-xs text-slate-400 tabular-nums">
          ({score.toFixed(1)}/5)
        </span>
      )}
    </span>
  );
}
