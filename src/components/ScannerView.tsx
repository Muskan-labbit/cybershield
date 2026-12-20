import {
  AlertTriangle,
  BookOpen,
  Globe,
  Loader2,
  Mail,
  MessageCircle,
  MessageSquare,
  RotateCcw,
  ServerCrash,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { SAMPLE_INPUTS, STRIDE_DEFINITIONS } from '../data/securityData';
import { analyzeViaNodeApi } from '../services/nodeApi';
import type {
  InputCategory,
  NodeHealthResponse,
  ScanRecord,
  ServiceUnavailableReport,
} from '../types/cybershield';
import { detectAndRedactSensitiveData, parseUrlSafely } from '../utils/sanitization';
import { OutcomeLabel } from './SeverityText';

interface ScannerViewProps {
  health: NodeHealthResponse | null;
  onScanComplete: (record: ScanRecord) => void;
  onAssessThreat: (record: ScanRecord) => void;
  onViewRecommendations: (record: ScanRecord) => void;
  onOpenBackendConfig: () => void;
}

const INPUT_TYPES: Array<{
  type: InputCategory;
  label: string;
  icon: typeof MessageSquare;
  placeholder: string;
}> = [
  {
    type: 'SMS',
    label: 'SMS',
    icon: MessageSquare,
    placeholder: 'Paste the suspicious SMS message here (avoid pasting real OTPs or passwords)...',
  },
  {
    type: 'WhatsApp',
    label: 'WhatsApp',
    icon: MessageCircle,
    placeholder: 'Paste the WhatsApp message text here (remove personal phone numbers if private)...',
  },
  {
    type: 'Email',
    label: 'Email',
    icon: Mail,
    placeholder: 'Paste the email subject and body text here for phishing indicator checks...',
  },
  {
    type: 'URL',
    label: 'URL',
    icon: Globe,
    placeholder: 'Paste a website URL to inspect structurally (e.g., http://example-login.xyz/verify). It will never be opened.',
  },
];

const MAX_MESSAGE_LENGTH = 4000;
const MAX_URL_LENGTH = 2048;

export function ScannerView({
  health,
  onScanComplete,
  onAssessThreat,
  onViewRecommendations,
  onOpenBackendConfig,
}: ScannerViewProps) {
  const [category, setCategory] = useState<InputCategory>('SMS');
  const [rawInput, setRawInput] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [latestResult, setLatestResult] = useState<ScanRecord | null>(null);
  const [unavailableReport, setUnavailableReport] = useState<ServiceUnavailableReport | null>(null);

  const maxLength = category === 'URL' ? MAX_URL_LENGTH : MAX_MESSAGE_LENGTH;

  const redactionPreview = useMemo(
    () => detectAndRedactSensitiveData(rawInput),
    [rawInput]
  );

  const activeSamples = useMemo(
    () => SAMPLE_INPUTS.filter((s) => s.category === category),
    [category]
  );

  const activeTypeMeta = INPUT_TYPES.find((t) => t.type === category) ?? INPUT_TYPES[0];

  const handleCategoryChange = (next: InputCategory) => {
    setCategory(next);
    setValidationError(null);
    setApiError(null);
  };

  const handleClear = () => {
    setRawInput('');
    setValidationError(null);
    setApiError(null);
    setLatestResult(null);
    setUnavailableReport(null);
  };

  const handleAnalyze = async () => {
    setValidationError(null);
    setApiError(null);
    setUnavailableReport(null);

    const trimmed = rawInput.trim();
    if (!trimmed) {
      setValidationError(`Please enter ${category === 'URL' ? 'a URL' : 'message text'} before analyzing.`);
      return;
    }

    if (trimmed.length > maxLength) {
      setValidationError(`Input exceeds the ${maxLength.toLocaleString()} character limit.`);
      return;
    }

    if (category === 'URL') {
      const urlCheck = parseUrlSafely(trimmed);
      if (!urlCheck.valid) {
        setValidationError(urlCheck.error ?? 'Invalid URL format.');
        return;
      }
    } else if (trimmed.length < 10) {
      setValidationError('Please enter at least 10 characters so the backend can validate and analyze the content.');
      return;
    }

    setIsAnalyzing(true);

    try {
      const sanitizedText = redactionPreview.redactedText.trim();
      const result = await analyzeViaNodeApi(category, sanitizedText);

      if (result.kind === 'success') {
        setLatestResult(result.record);
        setUnavailableReport(null);
        onScanComplete(result.record);
        return;
      }

      if (result.kind === 'service_unavailable') {
        setLatestResult(null);
        setUnavailableReport(result.report);
        return;
      }

      setLatestResult(null);
      setApiError(result.message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const flaskOnline = health?.detectionService.status === 'connected';

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Input Form Column */}
        <section className="xl:col-span-6 rounded-xl border border-slate-800 bg-[#0F172A] p-6 space-y-5">
          <div>
            <h2 className="font-display text-lg font-semibold text-white">
              Submit Content to Detection API
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Requests are validated and redacted by the Node.js API (<span className="font-mono text-slate-300">POST /api/analyze</span>) before forwarding to the Python Flask detection service. URLs are never opened or executed.
            </p>
          </div>

          {/* Input type segmented control */}
          <div>
            <span className="block text-xs font-medium text-slate-300 mb-2">Input Type</span>
            <div
              className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 rounded-lg bg-[#0B1220] p-1.5 border border-slate-800"
              role="tablist"
              aria-label="Input type"
            >
              {INPUT_TYPES.map((item) => {
                const Icon = item.icon;
                const active = category === item.type;
                return (
                  <button
                    key={item.type}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => handleCategoryChange(item.type)}
                    className={`flex items-center justify-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? 'bg-slate-800 text-cyan-300'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Textarea */}
          <div>
            <div className="flex items-center justify-between mb-2">
              <label htmlFor="scanner-input" className="text-xs font-medium text-slate-300">
                {category === 'URL' ? 'Suspicious URL String' : `${category} Message Content`}
              </label>
              <span className="font-mono text-xs text-slate-500 tabular-nums">
                {rawInput.length} / {maxLength}
              </span>
            </div>
            <textarea
              id="scanner-input"
              rows={category === 'URL' ? 4 : 8}
              value={rawInput}
              onChange={(e) => {
                setRawInput(e.target.value);
                if (validationError) setValidationError(null);
              }}
              placeholder={activeTypeMeta.placeholder}
              spellCheck={category !== 'URL'}
              autoComplete="off"
              className={`w-full rounded-lg border bg-[#0B1220] px-4 py-3 text-sm leading-relaxed text-white placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none ${
                category === 'URL' ? 'font-mono break-all' : ''
              } ${validationError ? 'border-rose-500/70' : 'border-slate-700'}`}
            />
            {validationError && (
              <p className="mt-2 text-xs text-rose-400" role="alert">
                {validationError}
              </p>
            )}
          </div>

          {/* Live Sensitive Data Redaction Notice */}
          {redactionPreview.hasSensitiveData && (
            <div
              className="flex items-start gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200"
              role="status"
            >
              <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-amber-400" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-semibold text-amber-100">
                  Sensitive data detected — automatic redaction enabled
                </p>
                <p className="leading-relaxed">
                  Detected{' '}
                  {redactionPreview.findings
                    .map((f) => `${f.count} ${f.type}${f.count > 1 ? 's' : ''}`)
                    .join(', ')}
                  . These fields will be redacted before leaving the browser and verified again on the server.
                </p>
              </div>
            </div>
          )}

          {/* Quick sample loaders */}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
            <span className="text-slate-500">Load sample:</span>
            {activeSamples.map((sample) => (
              <button
                key={sample.label}
                type="button"
                onClick={() => {
                  setRawInput(sample.content);
                  setValidationError(null);
                  setApiError(null);
                }}
                className="text-cyan-400 hover:text-cyan-300 underline decoration-cyan-500/30 underline-offset-4 whitespace-nowrap"
              >
                {sample.label}
              </button>
            ))}
          </div>

          {/* Actions */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={handleClear}
              disabled={!rawInput && !latestResult && !unavailableReport}
              className="inline-flex items-center gap-2 rounded-lg px-3.5 py-2.5 text-sm font-medium text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-40"
            >
              <RotateCcw className="h-4 w-4" aria-hidden="true" />
              Clear
            </button>
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={isAnalyzing}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-500 px-6 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-cyan-400 disabled:opacity-60 whitespace-nowrap"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  Sending to API...
                </>
              ) : (
                'Analyze'
              )}
            </button>
          </div>

          <p className="text-xs text-slate-500 leading-relaxed">
            Detection service:{' '}
            {flaskOnline ? 'Python Flask connected' : 'Detection backend is not connected yet'}.{' '}
            <button
              type="button"
              onClick={onOpenBackendConfig}
              className="text-slate-400 hover:text-cyan-400 underline underline-offset-2"
            >
              Inspect API &amp; database status
            </button>
          </p>
        </section>

        {/* Results Column */}
        <section className="xl:col-span-6 rounded-xl border border-slate-800 bg-[#0F172A] p-6">
          <h2 className="font-display text-lg font-semibold text-white">Analysis Results</h2>

          {apiError && (
            <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-200" role="alert">
              {apiError}
            </div>
          )}

          {/* Service Unavailable State — NO fake predictions invented */}
          {unavailableReport && (
            <div className="mt-5 space-y-5">
              <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-5 space-y-2.5" role="alert">
                <div className="flex items-start gap-3">
                  <ServerCrash className="h-5 w-5 mt-0.5 shrink-0 text-amber-400" aria-hidden="true" />
                  <div className="space-y-1">
                    <h3 className="font-display text-sm font-semibold text-amber-100">
                      {unavailableReport.service_status === 'unconfigured'
                        ? 'Detection backend is not connected yet'
                        : 'Detection backend is currently unavailable'}
                    </h3>
                    <p className="text-xs leading-relaxed text-amber-200/90">
                      {unavailableReport.message}
                    </p>
                    <p className="text-xs text-amber-200/75">
                      {unavailableReport.note}
                    </p>
                  </div>
                </div>
                <div className="pt-1 flex justify-end">
                  <button
                    type="button"
                    onClick={onOpenBackendConfig}
                    className="text-xs font-medium text-amber-200 hover:text-white underline underline-offset-4"
                  >
                    Check Flask integration status
                  </button>
                </div>
              </div>

              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 border-b border-slate-800 pb-3">
                  <span>
                    Channel preprocessor:{' '}
                    <span className="font-mono text-slate-200">
                      {unavailableReport.analyzer_module}
                    </span>
                  </span>
                  <span className="tabular-nums">
                    Redacted secrets: {unavailableReport.redacted_fields_count}
                  </span>
                </div>

                <div>
                  <h3 className="text-xs font-semibold text-slate-300 mb-2">
                    Defanged Input Preview (Static — Never Opened)
                  </h3>
                  <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-3.5 font-mono text-xs text-slate-200 break-words whitespace-pre-wrap">
                    {unavailableReport.defanged_preview}
                  </div>
                </div>

                {unavailableReport.extracted_urls_defanged.length > 0 && (
                  <div>
                    <h3 className="text-xs font-semibold text-slate-300 mb-2">
                      Extracted Defanged URLs ({unavailableReport.extracted_urls_defanged.length})
                    </h3>
                    <ul className="space-y-1.5">
                      {unavailableReport.extracted_urls_defanged.map((u) => (
                        <li
                          key={u}
                          className="rounded-md border border-slate-800 bg-[#0B1220] px-3 py-2 font-mono text-xs text-cyan-300 break-all"
                        >
                          {u}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <div>
                  <h3 className="text-xs font-semibold text-slate-300 mb-2">
                    Structural Preprocessing Observations ({unavailableReport.structural_features.indicators.length})
                  </h3>
                  <p className="text-[11px] text-slate-500 mb-2">
                    Factual pattern features extracted before calling Flask. These are NOT a scam classification verdict.
                  </p>
                  {unavailableReport.structural_features.indicators.length === 0 ? (
                    <p className="rounded-lg bg-[#0B1220] p-3.5 text-xs text-slate-400">
                      No static pattern features were flagged during preprocessing.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-800 border-t border-b border-slate-800">
                      {unavailableReport.structural_features.indicators.map((ind) => (
                        <div key={ind.id} className="py-3 space-y-1">
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-sm font-medium text-white">{ind.ruleName}</span>
                            <span className="text-xs text-slate-400 capitalize shrink-0">
                              {ind.severity} cue
                            </span>
                          </div>
                          {ind.matchedText && (
                            <p className="font-mono text-xs text-cyan-300/90 break-all">
                              Matched: “{ind.matchedText}”
                            </p>
                          )}
                          <p className="text-xs text-slate-400">{ind.explanation}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {!latestResult && !unavailableReport && (
            <div className="py-16 text-center space-y-3">
              <ShieldCheck className="mx-auto h-10 w-10 text-slate-700" aria-hidden="true" />
              <p className="text-sm font-medium text-slate-300">Ready to send to backend API</p>
              <p className="mx-auto max-w-sm text-xs leading-relaxed text-slate-400">
                Submit an SMS, WhatsApp message, email, or URL to validate it on the Node.js server, extract channel features, and request a classification from the Python Flask detection service.
              </p>
            </div>
          )}

          {latestResult && (
            <div className="mt-5 space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 border-b border-slate-800 pb-5">
                <div>
                  <p className="text-xs text-slate-400 mb-1">
                    {latestResult.isPreliminary ? 'Preliminary Classification' : 'Detection Outcome'}
                  </p>
                  <div className="text-base">
                    <OutcomeLabel outcome={latestResult.outcome} />
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    Reference <span className="font-mono text-slate-300">{latestResult.referenceCode}</span> · {latestResult.category} · Saved to SQLite
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-400 mb-1">ML Model Confidence</p>
                  {latestResult.mlConfidence !== null ? (
                    <p className="font-mono text-xl font-semibold text-white tabular-nums">
                      {latestResult.mlConfidence.toFixed(1)}%
                    </p>
                  ) : (
                    <>
                      <p className="text-sm font-medium text-slate-200">
                        Not available (model untrained)
                      </p>
                      <p className="mt-0.5 text-xs text-slate-400">
                        Flask rule score:{' '}
                        <span className="font-mono text-cyan-300 tabular-nums">
                          {latestResult.heuristicScore}/100
                        </span>
                      </p>
                    </>
                  )}
                  {latestResult.modelName && (
                    <p className="mt-0.5 text-xs text-slate-500">
                      Model: {latestResult.modelName}
                    </p>
                  )}
                </div>
              </div>

              {latestResult.isPreliminary && (
                <div className="rounded-lg border border-slate-800 bg-[#0B1220] px-4 py-3 text-xs leading-relaxed text-slate-300">
                  <span className="font-semibold text-cyan-300">Preliminary Flask analysis: </span>
                  Returned by the live Python Flask microservice using explainable rules and static URL inspection. Run <span className="font-mono text-slate-200">train.py</span> with a real labeled CSV dataset to enable calibrated ML confidence.
                </div>
              )}

              <div>
                <h3 className="text-xs font-semibold text-slate-300 mb-1.5">Assessment Summary</h3>
                <p className="text-sm leading-relaxed text-slate-300">
                  {latestResult.summaryExplanation}
                </p>
              </div>

              {latestResult.extractedUrlsDefanged.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-slate-300 mb-2">
                    Defanged URLs (Safe Static Display)
                  </h3>
                  <ul className="space-y-1.5">
                    {latestResult.extractedUrlsDefanged.map((u) => (
                      <li
                        key={u}
                        className="rounded-md border border-slate-800 bg-[#0B1220] px-3 py-2 font-mono text-xs text-cyan-300 break-all"
                      >
                        {u}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div>
                <h3 className="text-xs font-semibold text-slate-300 mb-2.5">
                  Indicators &amp; Explanations ({latestResult.indicators.length})
                </h3>
                {latestResult.indicators.length === 0 ? (
                  <p className="rounded-lg bg-[#0B1220] p-4 text-xs leading-relaxed text-slate-400">
                    No suspicious indicators were reported for this record.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-800 border-t border-b border-slate-800">
                    {latestResult.indicators.map((indicator) => (
                      <div key={indicator.id} className="py-3.5 space-y-1">
                        <div className="flex items-center justify-between gap-3">
                          <span className="text-sm font-medium text-white">
                            {indicator.ruleName}
                          </span>
                          <span
                            className={`text-xs font-medium capitalize shrink-0 ${
                              indicator.severity === 'high'
                                ? 'text-rose-400'
                                : indicator.severity === 'medium'
                                ? 'text-amber-400'
                                : 'text-slate-400'
                            }`}
                          >
                            {indicator.severity}
                          </span>
                        </div>
                        {indicator.matchedText && (
                          <p className="font-mono text-xs text-cyan-300/90 break-all">
                            Excerpt: “{indicator.matchedText}”
                          </p>
                        )}
                        <p className="text-xs leading-relaxed text-slate-400">
                          {indicator.explanation}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {latestResult.suggestedStride.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-slate-300 mb-1">
                    Relevant STRIDE Categories
                  </h3>
                  <p className="text-xs text-slate-300">
                    {latestResult.suggestedStride
                      .map((id) => STRIDE_DEFINITIONS.find((d) => d.id === id)?.name)
                      .filter(Boolean)
                      .join(' · ')}
                  </p>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => onAssessThreat(latestResult)}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 whitespace-nowrap"
                >
                  <Shield className="h-4 w-4" aria-hidden="true" />
                  Rate DREAD Risk Severity
                </button>
                <button
                  type="button"
                  onClick={() => onViewRecommendations(latestResult)}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
                >
                  <BookOpen className="h-4 w-4" aria-hidden="true" />
                  View Precautions
                </button>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
