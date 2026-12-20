import { Download, Eye, Search, Shield, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import type {
  AppRoute,
  DetectionOutcome,
  InputCategory,
  RiskLevel,
  ScanRecord,
} from '../types/cybershield';
import { escapeCsvCell, formatShortDate } from '../utils/sanitization';
import { OutcomeLabel, RiskLevelLabel } from './SeverityText';

interface HistoryViewProps {
  scans: ScanRecord[];
  onInspectScan: (scan: ScanRecord) => void;
  onAssessThreat: (scan: ScanRecord) => void;
  onDeleteScan: (id: string) => void;
  onClearAll: () => void;
  onNavigate: (route: AppRoute) => void;
}

const CATEGORY_FILTERS: Array<'All' | InputCategory> = ['All', 'SMS', 'WhatsApp', 'Email', 'URL'];
const OUTCOME_FILTERS: Array<'All' | DetectionOutcome> = [
  'All',
  'Potential Scam',
  'Suspicious',
  'Likely Legitimate',
];
const RISK_FILTERS: Array<'All' | 'Unassessed' | RiskLevel> = [
  'All',
  'Unassessed',
  'Low',
  'Medium',
  'High',
  'Critical',
];

export function HistoryView({
  scans,
  onInspectScan,
  onAssessThreat,
  onDeleteScan,
  onClearAll,
  onNavigate,
}: HistoryViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'All' | InputCategory>('All');
  const [outcomeFilter, setOutcomeFilter] = useState<'All' | DetectionOutcome>('All');
  const [riskFilter, setRiskFilter] = useState<'All' | 'Unassessed' | RiskLevel>('All');
  const [confirmClear, setConfirmClear] = useState(false);

  const filteredScans = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scans.filter((scan) => {
      if (categoryFilter !== 'All' && scan.category !== categoryFilter) return false;
      if (outcomeFilter !== 'All' && scan.outcome !== outcomeFilter) return false;
      if (riskFilter === 'Unassessed' && scan.latestRiskLevel) return false;
      if (riskFilter !== 'All' && riskFilter !== 'Unassessed' && scan.latestRiskLevel !== riskFilter) {
        return false;
      }
      if (!q) return true;
      return (
        scan.referenceCode.toLowerCase().includes(q) ||
        scan.defangedPreview.toLowerCase().includes(q) ||
        scan.category.toLowerCase().includes(q) ||
        scan.outcome.toLowerCase().includes(q)
      );
    });
  }, [scans, searchQuery, categoryFilter, outcomeFilter, riskFilter]);

  const handleExportCsv = () => {
    const headers = [
      'Reference',
      'Date',
      'Category',
      'Detection Outcome',
      'Preliminary Rule Score',
      'ML Confidence',
      'DREAD Risk Level',
      'DREAD Average',
      'Source',
      'Defanged Content',
    ];

    const rows = filteredScans.map((s) =>
      [
        escapeCsvCell(s.referenceCode),
        escapeCsvCell(s.createdAt),
        escapeCsvCell(s.category),
        escapeCsvCell(s.outcome),
        escapeCsvCell(s.heuristicScore),
        escapeCsvCell(s.mlConfidence ?? 'Unavailable'),
        escapeCsvCell(s.latestRiskLevel ?? 'Unassessed'),
        escapeCsvCell(s.latestDreadScore?.toFixed(2) ?? ''),
        escapeCsvCell(s.source),
        escapeCsvCell(s.defangedPreview),
      ].join(',')
    );

    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cybershield-scan-history-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="font-display text-lg font-semibold text-white">Scan Records</h2>
          <p className="mt-1 text-sm text-slate-400">
            Stored persistently in SQLite with redacted sensitive fields and defanged URLs. Detection outcome and DREAD risk severity are tracked in separate columns.
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={handleExportCsv}
            disabled={filteredScans.length === 0}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#0F172A] px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40 whitespace-nowrap"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Export CSV
          </button>
          {scans.length > 0 && !confirmClear && (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium text-rose-400 hover:bg-rose-500/10 whitespace-nowrap"
            >
              Clear All
            </button>
          )}
          {confirmClear && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs">
              <span className="text-rose-200">Delete all records?</span>
              <button
                type="button"
                onClick={() => {
                  onClearAll();
                  setConfirmClear(false);
                }}
                className="font-semibold text-rose-300 hover:text-white"
              >
                Confirm
              </button>
              <button
                type="button"
                onClick={() => setConfirmClear(false)}
                className="text-slate-300 hover:text-white"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Filters toolbar */}
      <section className="rounded-xl border border-slate-800 bg-[#0F172A] p-4 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="relative md:col-span-5">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search reference, defanged excerpt, or outcome..."
              aria-label="Search scan history"
              className="w-full rounded-lg border border-slate-700 bg-[#0B1220] pl-10 pr-4 py-2 text-sm text-white placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="md:col-span-4">
            <select
              aria-label="Filter by detection outcome"
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value as 'All' | DetectionOutcome)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B1220] px-3.5 py-2 text-sm text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              {OUTCOME_FILTERS.map((opt) => (
                <option key={opt} value={opt}>
                  Outcome: {opt}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-3">
            <select
              aria-label="Filter by DREAD risk level"
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value as 'All' | 'Unassessed' | RiskLevel)}
              className="w-full rounded-lg border border-slate-700 bg-[#0B1220] px-3.5 py-2 text-sm text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              {RISK_FILTERS.map((opt) => (
                <option key={opt} value={opt}>
                  DREAD Risk: {opt}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex flex-wrap items-center gap-1 rounded-lg bg-[#0B1220] p-1 border border-slate-800">
            {CATEGORY_FILTERS.map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  categoryFilter === cat
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
          <p className="text-xs text-slate-400 tabular-nums">
            Showing {filteredScans.length} of {scans.length} records
          </p>
        </div>
      </section>

      {/* Data table */}
      <section className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
        {filteredScans.length === 0 ? (
          <div className="px-6 py-14 text-center space-y-3">
            <p className="text-sm font-medium text-slate-200">
              {scans.length === 0 ? 'No scan history yet' : 'No matching scan records'}
            </p>
            <p className="text-xs text-slate-400">
              {scans.length === 0
                ? 'Run a scan in the Scam Scanner to store redacted results here.'
                : 'Try adjusting your search query or filter selections.'}
            </p>
            {scans.length === 0 && (
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="mt-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
              >
                Run First Scan
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs text-slate-400 bg-[#0B1220]/50">
                  <th className="px-6 py-3 font-medium">Reference</th>
                  <th className="px-4 py-3 font-medium">Input Category</th>
                  <th className="px-4 py-3 font-medium">Redacted Preview</th>
                  <th className="px-4 py-3 font-medium">Detection Outcome</th>
                  <th className="px-4 py-3 font-medium">DREAD Risk</th>
                  <th className="px-4 py-3 font-medium">Date</th>
                  <th className="px-6 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-sm">
                {filteredScans.map((scan) => (
                  <tr key={scan.id} className="transition-colors hover:bg-slate-800/35">
                    <td className="px-6 py-3 whitespace-nowrap">
                      <span className="font-mono text-xs text-cyan-300">{scan.referenceCode}</span>
                      {scan.isExample && (
                        <span className="ml-2 text-[11px] text-slate-500">Example</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-300 whitespace-nowrap">
                      {scan.category}
                    </td>
                    <td className="px-4 py-3 text-slate-300 max-w-sm truncate font-mono text-xs">
                      {scan.defangedPreview}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <OutcomeLabel outcome={scan.outcome} />
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <RiskLevelLabel riskLevel={scan.latestRiskLevel} score={scan.latestDreadScore} />
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {formatShortDate(scan.createdAt)}
                    </td>
                    <td className="px-6 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => onInspectScan(scan)}
                          className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                          title="Inspect details"
                          aria-label={`Inspect ${scan.referenceCode}`}
                        >
                          <Eye className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onAssessThreat(scan)}
                          className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                          title="Assess threat with STRIDE and DREAD"
                          aria-label={`Assess threat for ${scan.referenceCode}`}
                        >
                          <Shield className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteScan(scan.id)}
                          className="rounded-md p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-400"
                          title="Delete record"
                          aria-label={`Delete ${scan.referenceCode}`}
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
