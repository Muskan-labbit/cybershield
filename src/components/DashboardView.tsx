import {
  ArrowRight,
  CheckCircle2,
  Info,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  AppRoute,
  InputCategory,
  NodeHealthResponse,
  ScanRecord,
  ThreatAssessmentRecord,
} from '../types/cybershield';
import { formatShortDate } from '../utils/sanitization';
import { OutcomeLabel, RiskLevelLabel } from './SeverityText';

interface DashboardViewProps {
  scans: ScanRecord[];
  assessments: ThreatAssessmentRecord[];
  health: NodeHealthResponse | null;
  onNavigate: (route: AppRoute) => void;
  onInspectScan: (scan: ScanRecord) => void;
  onOpenBackendConfig: () => void;
}

const CATEGORIES: InputCategory[] = ['SMS', 'WhatsApp', 'Email', 'URL'];

const OUTCOME_COLORS: Record<string, string> = {
  'Potential Scam': '#F43F5E',
  Suspicious: '#F59E0B',
  'Likely Legitimate': '#10B981',
};

const RISK_COLORS: Record<string, string> = {
  Critical: '#F43F5E',
  High: '#F97316',
  Medium: '#F59E0B',
  Low: '#10B981',
};

export function DashboardView({
  scans,
  assessments,
  health,
  onNavigate,
  onInspectScan,
  onOpenBackendConfig,
}: DashboardViewProps) {
  const totalScans = scans.length;
  const potentialScams = scans.filter((s) => s.outcome === 'Potential Scam').length;
  const suspiciousCount = scans.filter((s) => s.outcome === 'Suspicious').length;
  const legitimateCount = scans.filter((s) => s.outcome === 'Likely Legitimate').length;

  const isFlaskConnected = health?.detectionService.status === 'connected';
  const isModelTrained = isFlaskConnected && Boolean(health?.detectionService.modelTrained);
  const dbConnected = health?.database.status === 'connected';

  // Risk distribution: uses DREAD assessments when logged, otherwise transparently charts stored scan outcomes
  const hasDreadData = assessments.length > 0;
  const riskChartData = hasDreadData
    ? [
        { name: 'Low', value: assessments.filter((a) => a.riskLevel === 'Low').length, color: RISK_COLORS.Low },
        { name: 'Medium', value: assessments.filter((a) => a.riskLevel === 'Medium').length, color: RISK_COLORS.Medium },
        { name: 'High', value: assessments.filter((a) => a.riskLevel === 'High').length, color: RISK_COLORS.High },
        { name: 'Critical', value: assessments.filter((a) => a.riskLevel === 'Critical').length, color: RISK_COLORS.Critical },
      ].filter((d) => d.value > 0)
    : [
        { name: 'Potential Scam', value: potentialScams, color: OUTCOME_COLORS['Potential Scam'] },
        { name: 'Suspicious', value: suspiciousCount, color: OUTCOME_COLORS.Suspicious },
        { name: 'Likely Legitimate', value: legitimateCount, color: OUTCOME_COLORS['Likely Legitimate'] },
      ].filter((d) => d.value > 0);

  const categoryBreakdownData = CATEGORIES.map((cat) => {
    const bucket = scans.filter((s) => s.category === cat);
    return {
      category: cat,
      'Potential Scam': bucket.filter((s) => s.outcome === 'Potential Scam').length,
      Suspicious: bucket.filter((s) => s.outcome === 'Suspicious').length,
      'Likely Legitimate': bucket.filter((s) => s.outcome === 'Likely Legitimate').length,
    };
  });

  const recentScans = scans.slice(0, 6);

  return (
    <div className="space-y-6">
      {/* Live backend status notice */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-xl border border-slate-800 bg-[#0F172A] px-5 py-4">
        <div className="flex items-start gap-3">
          <Info className="h-4 w-4 mt-0.5 shrink-0 text-cyan-400" aria-hidden="true" />
          <div className="space-y-0.5">
            <p className="text-sm font-medium text-white">
              {isModelTrained
                ? 'Python Flask detection service online'
                : isFlaskConnected
                ? 'Python Flask detection service connected (preliminary rule engine active)'
                : 'Detection backend is not connected yet'}
            </p>
            <p className="text-xs leading-relaxed text-slate-400">
              {isModelTrained
                ? 'Scans are processed via Node.js (/api/analyze), classified by the trained Flask ML model, and persisted in SQLite.'
                : isFlaskConnected
                ? 'Flask is live and analyzing messages, emails, and URLs with rule_engine.py and url_analyzer.py, saving records to SQLite. ML confidence remains unavailable until train.py is run on a real dataset.'
                : `${
                    dbConnected ? 'The app, SQLite database, and threat assessment tools are ready to use. ' : ''
                  }${
                    health?.detectionService.message ??
                    'Connect the Python Flask detection service (optional FLASK_API_URL) when you are ready to run live scam classifications. No fake results are generated.'
                  }`}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onOpenBackendConfig}
          className="text-xs font-medium text-cyan-400 hover:text-cyan-300 whitespace-nowrap shrink-0 self-start sm:self-center"
        >
          View API Status
        </button>
      </div>

      {/* KPI summary row */}
      <section aria-label="Scan summary metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Total Scans</span>
            <ScanSearch className="h-4 w-4 text-slate-500" aria-hidden="true" />
          </div>
          <p className="mt-3 font-display text-3xl font-bold text-white tabular-nums">
            {totalScans}
          </p>
          <p className="mt-1.5 text-xs text-slate-400">
            {suspiciousCount > 0 ? `${suspiciousCount} flagged suspicious for review` : 'Across SMS, WhatsApp, Email & URL'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Potential Scams Detected</span>
            <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
          </div>
          <p className="mt-3 font-display text-3xl font-bold text-white tabular-nums">
            {potentialScams}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            {totalScans > 0 ? `${Math.round((potentialScams / totalScans) * 100)}% of scanned items` : 'No scans logged yet'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">Likely Legitimate</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <p className="mt-3 font-display text-3xl font-bold text-white tabular-nums">
            {legitimateCount}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            {totalScans > 0 ? `${Math.round((legitimateCount / totalScans) * 100)}% passed rule checks` : 'No scans logged yet'}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium">DREAD Assessments</span>
            <ShieldCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          </div>
          <p className="mt-3 font-display text-3xl font-bold text-white tabular-nums">
            {assessments.length}
          </p>
          <p className="mt-1.5 text-xs text-slate-400">
            {assessments.length > 0
              ? `Latest: ${assessments[0].riskLevel} (${assessments[0].averageScore.toFixed(1)}/5)`
              : 'Separate from scam classification'}
          </p>
        </div>
      </section>

      {/* Charts row */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0F172A] p-6 flex flex-col">
          <div className="flex items-start justify-between gap-2 mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                {hasDreadData ? 'DREAD Risk Distribution' : 'Outcome Distribution'}
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {hasDreadData
                  ? 'Analyst-scored DREAD severity across saved threat assessments.'
                  : 'Preliminary rule outcomes. Save a DREAD assessment to chart risk severity.'}
              </p>
            </div>
          </div>

          {riskChartData.length === 0 ? (
            <div className="flex-1 min-h-[240px] flex flex-col items-center justify-center text-center">
              <p className="text-sm text-slate-400">No scan data available yet.</p>
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="mt-3 text-xs font-medium text-cyan-400 hover:text-cyan-300"
              >
                Run your first scan
              </button>
            </div>
          ) : (
            <div className="flex-1 flex flex-col justify-between">
              <div className="h-[220px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={riskChartData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={58}
                      outerRadius={86}
                      paddingAngle={3}
                      stroke="none"
                    >
                      {riskChartData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B1220',
                        borderColor: '#334155',
                        borderRadius: '8px',
                        fontSize: '12px',
                        color: '#F1F5F9',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-2 border-t border-slate-800 pt-4">
                {riskChartData.map((item) => (
                  <div key={item.name} className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-slate-300">
                      <span
                        className="h-2.5 w-2.5 rounded-sm shrink-0"
                        style={{ backgroundColor: item.color }}
                        aria-hidden="true"
                      />
                      {item.name}
                    </span>
                    <span className="font-mono text-slate-200 tabular-nums">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0F172A] p-6 flex flex-col">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-white">
              Detections by Input Channel
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Volume of stored detection outcomes across SMS, WhatsApp, Email, and URLs.
            </p>
          </div>
          <div className="h-[270px] w-full flex-1">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryBreakdownData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="category"
                  tick={{ fill: '#94A3B8', fontSize: 12 }}
                  axisLine={{ stroke: '#334155' }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#94A3B8', fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                  contentStyle={{
                    backgroundColor: '#0B1220',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Bar dataKey="Potential Scam" stackId="a" fill="#F43F5E" radius={[0, 0, 0, 0]} maxBarSize={44} />
                <Bar dataKey="Suspicious" stackId="a" fill="#F59E0B" maxBarSize={44} />
                <Bar dataKey="Likely Legitimate" stackId="a" fill="#10B981" radius={[4, 4, 0, 0]} maxBarSize={44} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </section>

      {/* Recent Scan History */}
      <section className="rounded-xl border border-slate-800 bg-[#0F172A]">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
          <div>
            <h2 className="font-display text-base font-semibold text-white">Recent Scan History</h2>
            <p className="text-xs text-slate-400">
              Select any record to inspect matched indicators and defanged links.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-400 hover:text-cyan-300 whitespace-nowrap shrink-0"
          >
            View all
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        {recentScans.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm text-slate-300">No scans recorded yet.</p>
            <p className="mt-1 text-xs text-slate-400">
              Submit an SMS, WhatsApp message, email, or URL in the Scam Scanner to generate records.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="mt-4 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Open Scam Scanner
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs text-slate-400">
                  <th className="px-6 py-3 font-medium">Reference</th>
                  <th className="px-4 py-3 font-medium">Channel</th>
                  <th className="px-4 py-3 font-medium">Excerpt (Defanged)</th>
                  <th className="px-4 py-3 font-medium">Detection Outcome</th>
                  <th className="px-4 py-3 font-medium">DREAD Risk</th>
                  <th className="px-6 py-3 font-medium text-right">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-sm">
                {recentScans.map((scan) => (
                  <tr
                    key={scan.id}
                    onClick={() => onInspectScan(scan)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/40"
                  >
                    <td className="px-6 py-3 font-mono text-xs text-cyan-300 whitespace-nowrap">
                      {scan.referenceCode}
                    </td>
                    <td className="px-4 py-3 text-slate-300 whitespace-nowrap">
                      {scan.category}
                    </td>
                    <td className="px-4 py-3 text-slate-300 max-w-xs truncate">
                      {scan.defangedPreview}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <OutcomeLabel outcome={scan.outcome} />
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <RiskLevelLabel riskLevel={scan.latestRiskLevel} score={scan.latestDreadScore} />
                    </td>
                    <td className="px-6 py-3 text-right font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {formatShortDate(scan.createdAt)}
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
