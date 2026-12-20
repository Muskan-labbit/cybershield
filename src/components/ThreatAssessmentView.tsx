import { CheckCircle2, Info, RotateCcw, Save, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import {
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts';
import {
  classifyDreadRisk,
  DREAD_FACTORS,
  STRIDE_DEFINITIONS,
} from '../data/securityData';
import type {
  DreadScores,
  InputCategory,
  RiskLevel,
  ScanRecord,
  StrideCategoryId,
  ThreatAssessmentRecord,
} from '../types/cybershield';
import { formatShortDate } from '../utils/sanitization';
import { OutcomeLabel, RiskLevelLabel } from './SeverityText';

interface ThreatAssessmentViewProps {
  scans: ScanRecord[];
  assessments: ThreatAssessmentRecord[];
  preselectedScan: ScanRecord | null;
  onSaveAssessment: (record: ThreatAssessmentRecord) => Promise<{ ok: boolean; error?: string }>;
  onDeleteAssessment: (id: string) => void;
}

const DEFAULT_DREAD: DreadScores = {
  damage: 3,
  reproducibility: 3,
  exploitability: 3,
  affectedUsers: 3,
  discoverability: 3,
};

const RISK_SCALE_GUIDE: Array<{
  level: RiskLevel;
  range: string;
  color: string;
  meaning: string;
}> = [
  { level: 'Low', range: '1.0 – 1.9', color: 'text-emerald-400', meaning: 'Minimal expected impact; routine monitoring.' },
  { level: 'Medium', range: '2.0 – 2.9', color: 'text-amber-400', meaning: 'Moderate impact; apply targeted user safeguards.' },
  { level: 'High', range: '3.0 – 3.9', color: 'text-orange-400', meaning: 'Serious potential loss; prioritize verification & containment.' },
  { level: 'Critical', range: '4.0 – 5.0', color: 'text-rose-400', meaning: 'Severe wide-scale impact; immediate mitigation advised.' },
];

export function ThreatAssessmentView({
  scans,
  assessments,
  preselectedScan,
  onSaveAssessment,
  onDeleteAssessment,
}: ThreatAssessmentViewProps) {
  const [selectedScanId, setSelectedScanId] = useState<string>(preselectedScan?.id ?? '');
  const [subjectTitle, setSubjectTitle] = useState<string>(
    preselectedScan
      ? `${preselectedScan.category} Threat (${preselectedScan.referenceCode})`
      : ''
  );
  const [selectedStride, setSelectedStride] = useState<StrideCategoryId[]>(
    preselectedScan?.suggestedStride.length
      ? preselectedScan.suggestedStride
      : ['spoofing', 'information_disclosure']
  );
  const [dread, setDread] = useState<DreadScores>(DEFAULT_DREAD);
  const [analystNotes, setAnalystNotes] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  useEffect(() => {
    if (preselectedScan) {
      setSelectedScanId(preselectedScan.id);
      setSubjectTitle(`${preselectedScan.category} Threat (${preselectedScan.referenceCode})`);
      setSelectedStride(
        preselectedScan.suggestedStride.length > 0
          ? preselectedScan.suggestedStride
          : ['spoofing']
      );
      setSavedBanner(null);
      setErrorMessage(null);
    }
  }, [preselectedScan]);

  const linkedScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) ?? null,
    [scans, selectedScanId]
  );

  const totalScore =
    dread.damage +
    dread.reproducibility +
    dread.exploitability +
    dread.affectedUsers +
    dread.discoverability;
  const averageScore = totalScore / 5;
  const riskLevel = classifyDreadRisk(averageScore);

  const radarData = useMemo(
    () =>
      DREAD_FACTORS.map((f) => ({
        factor: f.label.split(' ')[0],
        fullLabel: f.label,
        score: dread[f.key],
        max: 5,
      })),
    [dread]
  );

  const handleSelectScan = (id: string) => {
    setSelectedScanId(id);
    setSavedBanner(null);
    const match = scans.find((s) => s.id === id);
    if (match) {
      setSubjectTitle(`${match.category} Threat (${match.referenceCode})`);
      if (match.suggestedStride.length > 0) {
        setSelectedStride(match.suggestedStride);
      }
    }
  };

  const toggleStride = (id: StrideCategoryId) => {
    setSelectedStride((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
    setErrorMessage(null);
  };

  const updateFactor = (key: keyof DreadScores, value: number) => {
    const clamped = Math.min(5, Math.max(1, Math.round(value)));
    setDread((prev) => ({ ...prev, [key]: clamped }));
  };

  const handleReset = () => {
    setDread(DEFAULT_DREAD);
    setSelectedStride([]);
    setAnalystNotes('');
    setErrorMessage(null);
    setSavedBanner(null);
  };

  const handleSave = async () => {
    setSavedBanner(null);
    if (selectedStride.length === 0) {
      setErrorMessage('Select at least one STRIDE threat category before saving this assessment.');
      return;
    }
    const cleanTitle = subjectTitle.trim() || (linkedScan ? `${linkedScan.category} Assessment (${linkedScan.referenceCode})` : 'Custom Threat Assessment');

    const record: ThreatAssessmentRecord = {
      id: `asmt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      scanId: linkedScan?.id ?? null,
      subjectTitle: cleanTitle,
      inputCategory: (linkedScan?.category ?? 'General') as InputCategory | 'General',
      strideCategories: selectedStride,
      dread: { ...dread },
      averageScore: Number(averageScore.toFixed(2)),
      totalScore,
      riskLevel,
      analystNotes: analystNotes.trim(),
      createdAt: new Date().toISOString(),
    };

    setIsSaving(true);
    setErrorMessage(null);
    try {
      const result = await onSaveAssessment(record);
      if (result.ok) {
        setSavedBanner(`Saved "${cleanTitle}" as ${riskLevel} risk (${averageScore.toFixed(2)}/5).`);
      } else {
        setErrorMessage(result.error ?? 'Could not save threat assessment to the database.');
      }
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Distinction banner */}
      <div className="flex items-start gap-3 rounded-xl border border-slate-800 bg-[#0F172A] px-5 py-4">
        <Info className="h-4 w-4 mt-0.5 shrink-0 text-cyan-400" aria-hidden="true" />
        <p className="text-xs leading-relaxed text-slate-300">
          <span className="font-semibold text-white">Scam Classification Confidence vs. DREAD Risk Severity: </span>
          Classification confidence estimates <em>whether</em> a message or URL is fraudulent (unavailable until a trained Flask ML model is connected). DREAD risk severity is an analyst-assigned 1–5 rating measuring <em>how severe the impact would be</em> if the threat succeeds. A low-confidence suspicion can still carry Critical DREAD impact.
        </p>
      </div>

      {/* Assessment context selector */}
      <section className="rounded-xl border border-slate-800 bg-[#0F172A] p-6 grid grid-cols-1 md:grid-cols-2 gap-4">
        <div>
          <label htmlFor="linked-scan-select" className="block text-xs font-medium text-slate-300 mb-2">
            Link to Scanned Record (Optional)
          </label>
          <select
            id="linked-scan-select"
            value={selectedScanId}
            onChange={(e) => handleSelectScan(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-[#0B1220] px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">Standalone threat scenario (unlinked)</option>
            {scans.map((scan) => (
              <option key={scan.id} value={scan.id}>
                {scan.referenceCode} · {scan.category} · {scan.outcome}
              </option>
            ))}
          </select>
          {linkedScan && (
            <div className="mt-2.5 flex flex-wrap items-center gap-3 text-xs text-slate-400">
              <span>Linked outcome:</span>
              <OutcomeLabel outcome={linkedScan.outcome} />
              <span aria-hidden="true">·</span>
              <span>
                ML confidence:{' '}
                {linkedScan.mlConfidence !== null
                  ? `${linkedScan.mlConfidence.toFixed(1)}%`
                  : 'Unavailable (preliminary)'}
              </span>
            </div>
          )}
        </div>

        <div>
          <label htmlFor="assessment-title" className="block text-xs font-medium text-slate-300 mb-2">
            Assessment Title
          </label>
          <input
            id="assessment-title"
            type="text"
            value={subjectTitle}
            onChange={(e) => setSubjectTitle(e.target.value)}
            placeholder="e.g., Bank Impersonation SMS Campaign"
            className="w-full rounded-lg border border-slate-700 bg-[#0B1220] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </section>

      {/* STRIDE Threat Categories */}
      <section className="rounded-xl border border-slate-800 bg-[#0F172A] p-6 space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-white">
              STRIDE Threat Categories
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Select all threat classes that apply to this message, email, or URL scenario.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400 tabular-nums">
            {selectedStride.length} / 6 selected
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {STRIDE_DEFINITIONS.map((item) => {
            const active = selectedStride.includes(item.id);
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => toggleStride(item.id)}
                aria-pressed={active}
                className={`rounded-lg border p-4 text-left transition-colors ${
                  active
                    ? 'border-cyan-500/60 bg-cyan-500/10'
                    : 'border-slate-800 bg-[#0B1220] hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-display text-sm font-semibold text-white">
                    <span className={active ? 'text-cyan-400' : 'text-slate-400'}>
                      {item.letter}
                    </span>{' '}
                    — {item.name}
                  </span>
                  <span
                    className={`h-4 w-4 rounded border flex items-center justify-center text-[10px] shrink-0 ${
                      active
                        ? 'border-cyan-400 bg-cyan-500 text-slate-950 font-bold'
                        : 'border-slate-600'
                    }`}
                    aria-hidden="true"
                  >
                    {active ? '✓' : ''}
                  </span>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-300">
                  {item.shortDesc}
                </p>
                <p className="mt-1.5 text-[11px] leading-relaxed text-slate-500">
                  Example: {item.scamExample}
                </p>
              </button>
            );
          })}
        </div>
      </section>

      {/* DREAD Scoring Interface + Live Summary */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 rounded-xl border border-slate-800 bg-[#0F172A] p-6 space-y-6">
          <div className="flex items-baseline justify-between gap-2">
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                DREAD Risk Scoring (1–5 Scale)
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Rate each factor from 1 (lowest risk) to 5 (highest risk).
              </p>
            </div>
            <button
              type="button"
              onClick={handleReset}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Reset scores
            </button>
          </div>

          <div className="divide-y divide-slate-800">
            {DREAD_FACTORS.map((factor) => {
              const value = dread[factor.key];
              return (
                <div key={factor.key} className="py-5 first:pt-1 last:pb-1 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h3 className="text-sm font-semibold text-white">
                        {factor.letter} — {factor.label}
                      </h3>
                      <p className="mt-0.5 text-xs text-slate-400">{factor.description}</p>
                    </div>
                    <div className="flex items-center gap-1" role="group" aria-label={`${factor.label} rating`}>
                      {[1, 2, 3, 4, 5].map((num) => (
                        <button
                          key={num}
                          type="button"
                          onClick={() => updateFactor(factor.key, num)}
                          className={`h-8 w-8 rounded-md font-mono text-xs font-semibold transition-colors tabular-nums ${
                            value === num
                              ? 'bg-cyan-500 text-slate-950'
                              : 'bg-[#0B1220] text-slate-300 border border-slate-800 hover:border-slate-600'
                          }`}
                          aria-pressed={value === num}
                        >
                          {num}
                        </button>
                      ))}
                    </div>
                  </div>

                  <input
                    type="range"
                    min={1}
                    max={5}
                    step={1}
                    value={value}
                    aria-label={`${factor.label} slider`}
                    onChange={(e) => updateFactor(factor.key, Number(e.target.value))}
                    className="dread-slider w-full"
                  />

                  <div className="grid grid-cols-3 gap-2 text-[11px] text-slate-500">
                    <span>1: {factor.anchors[1]}</span>
                    <span className="text-center">3: {factor.anchors[3]}</span>
                    <span className="text-right">5: {factor.anchors[5]}</span>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="pt-2">
            <label htmlFor="analyst-notes" className="block text-xs font-medium text-slate-300 mb-2">
              Analyst Rationale &amp; Notes (Avoid Storing Sensitive Personal Data)
            </label>
            <textarea
              id="analyst-notes"
              rows={3}
              value={analystNotes}
              onChange={(e) => setAnalystNotes(e.target.value)}
              placeholder="Document assumptions behind your STRIDE selections and DREAD ratings..."
              className="w-full rounded-lg border border-slate-700 bg-[#0B1220] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          {errorMessage && (
            <p className="text-xs text-rose-400" role="alert">
              {errorMessage}
            </p>
          )}
          {savedBanner && (
            <div className="flex items-center gap-2 text-xs text-emerald-300" role="status">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{savedBanner}</span>
            </div>
          )}

          <div className="flex justify-end pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => void handleSave()}
              disabled={isSaving}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60 whitespace-nowrap"
            >
              <Save className="h-4 w-4" aria-hidden="true" />
              {isSaving ? 'Saving...' : 'Save Threat Assessment'}
            </button>
          </div>
        </section>

        {/* Live Calculation & Radar Profile */}
        <aside className="xl:col-span-5 rounded-xl border border-slate-800 bg-[#0F172A] p-6 space-y-6">
          <div className="border-b border-slate-800 pb-5">
            <p className="text-xs font-medium text-slate-400">Calculated DREAD Average Risk</p>
            <div className="mt-2 flex items-baseline justify-between gap-4">
              <p className="font-display text-4xl font-bold text-white tabular-nums">
                {averageScore.toFixed(2)}
                <span className="text-lg font-normal text-slate-500"> / 5.00</span>
              </p>
              <RiskLevelLabel riskLevel={riskLevel} />
            </div>
            <p className="mt-2 font-mono text-xs text-slate-400 tabular-nums">
              Formula: ({dread.damage} + {dread.reproducibility} + {dread.exploitability} +{' '}
              {dread.affectedUsers} + {dread.discoverability}) / 5 = {totalScore} / 25
            </p>
          </div>

          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={radarData} outerRadius="72%">
                <PolarGrid stroke="#334155" />
                <PolarAngleAxis dataKey="factor" tick={{ fill: '#CBD5E1', fontSize: 12 }} />
                <PolarRadiusAxis
                  domain={[0, 5]}
                  tickCount={6}
                  tick={{ fill: '#64748B', fontSize: 10 }}
                  axisLine={false}
                />
                <Radar
                  name="DREAD Score"
                  dataKey="score"
                  stroke="#22D3EE"
                  fill="#22D3EE"
                  fillOpacity={0.22}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1220',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
              </RadarChart>
            </ResponsiveContainer>
          </div>

          <div className="space-y-2.5 border-t border-slate-800 pt-4">
            <h3 className="text-xs font-semibold text-slate-300">Risk Classification Thresholds</h3>
            <div className="space-y-2">
              {RISK_SCALE_GUIDE.map((tier) => {
                const isCurrent = tier.level === riskLevel;
                return (
                  <div
                    key={tier.level}
                    className={`flex items-start justify-between gap-3 text-xs rounded-md px-2.5 py-1.5 ${
                      isCurrent ? 'bg-slate-800/70' : ''
                    }`}
                  >
                    <div className="shrink-0 w-28">
                      <span className={`font-semibold ${tier.color}`}>{tier.level}</span>{' '}
                      <span className="font-mono text-slate-500 tabular-nums">{tier.range}</span>
                    </div>
                    <span className="text-slate-400 text-right">{tier.meaning}</span>
                  </div>
                );
              })}
            </div>
          </div>
        </aside>
      </div>

      {/* Saved Threat Assessments Table */}
      <section className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800">
          <h2 className="font-display text-base font-semibold text-white">
            Saved Threat Assessments ({assessments.length})
          </h2>
          <p className="text-xs text-slate-400">
            Persisted in the server SQLite database via <span className="font-mono">/api/assessments</span>.
          </p>
        </div>

        {assessments.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-400">
            No threat assessments saved yet. Score the five DREAD factors above and click Save Threat Assessment.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs text-slate-400 bg-[#0B1220]/50">
                  <th className="px-6 py-3 font-medium">Assessment</th>
                  <th className="px-4 py-3 font-medium">Category</th>
                  <th className="px-4 py-3 font-medium">STRIDE</th>
                  <th className="px-4 py-3 font-medium">DREAD Average</th>
                  <th className="px-4 py-3 font-medium">Risk Level</th>
                  <th className="px-4 py-3 font-medium">Saved</th>
                  <th className="px-6 py-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-sm">
                {assessments.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/35">
                    <td className="px-6 py-3 font-medium text-white">
                      {item.subjectTitle}
                    </td>
                    <td className="px-4 py-3 text-slate-300 whitespace-nowrap">
                      {item.inputCategory}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300 whitespace-nowrap">
                      {item.strideCategories
                        .map((id) => STRIDE_DEFINITIONS.find((s) => s.id === id)?.letter)
                        .filter(Boolean)
                        .join(' · ')}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-200 tabular-nums whitespace-nowrap">
                      {item.averageScore.toFixed(2)} / 5 ({item.totalScore}/25)
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <RiskLevelLabel riskLevel={item.riskLevel} />
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {formatShortDate(item.createdAt)}
                    </td>
                    <td className="px-6 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onDeleteAssessment(item.id)}
                        className="rounded-md p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-400"
                        aria-label={`Delete assessment ${item.subjectTitle}`}
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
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
