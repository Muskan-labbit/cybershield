import type {
  DreadScores,
  IndicatorSeverity,
  InputCategory,
  NodeHealthResponse,
  ScanRecord,
  ServiceUnavailableReport,
  StrideCategoryId,
  SuspiciousIndicator,
  ThreatAssessmentRecord,
} from '../types/cybershield';

export type AnalyzeApiResult =
  | {
      kind: 'success';
      record: ScanRecord;
      analyzerModule: string;
    }
  | {
      kind: 'service_unavailable';
      report: ServiceUnavailableReport;
    }
  | {
      kind: 'error';
      status: number;
      message: string;
    };

async function parseJsonSafely<T>(res: Response): Promise<T | null> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

function normalizeServerScan(raw: Record<string, unknown>): ScanRecord {
  const indicators: SuspiciousIndicator[] = Array.isArray(raw.indicators)
    ? raw.indicators.map((ind, idx) => {
        const obj = (ind ?? {}) as Record<string, unknown>;
        const severity: IndicatorSeverity =
          obj.severity === 'high' || obj.severity === 'medium' || obj.severity === 'low'
            ? obj.severity
            : 'medium';
        return {
          id: typeof obj.id === 'string' ? obj.id : `ind-${idx}`,
          ruleName: typeof obj.ruleName === 'string' ? obj.ruleName : 'Indicator',
          category:
            typeof obj.category === 'string'
              ? (obj.category as ScanRecord['threatTags'][number])
              : 'general_hygiene',
          severity,
          weight: typeof obj.weight === 'number' ? obj.weight : 0,
          matchedText: typeof obj.matchedText === 'string' ? obj.matchedText : undefined,
          explanation: typeof obj.explanation === 'string' ? obj.explanation : '',
        };
      })
    : [];

  return {
    id: String(raw.id ?? ''),
    referenceCode: String(raw.referenceCode ?? 'CS-0000'),
    category: (raw.category as InputCategory) ?? 'SMS',
    content: String(raw.content ?? ''),
    defangedPreview: String(raw.defangedPreview ?? ''),
    extractedUrlsDefanged: Array.isArray(raw.extractedUrlsDefanged)
      ? raw.extractedUrlsDefanged.map(String)
      : [],
    outcome: (raw.outcome as ScanRecord['outcome']) ?? 'Suspicious',
    heuristicScore: typeof raw.heuristicScore === 'number' ? raw.heuristicScore : 0,
    mlConfidence: typeof raw.mlConfidence === 'number' ? raw.mlConfidence : null,
    modelName: typeof raw.modelName === 'string' ? raw.modelName : null,
    indicators,
    summaryExplanation: String(raw.summaryExplanation ?? ''),
    suggestedStride: Array.isArray(raw.suggestedStride)
      ? (raw.suggestedStride as StrideCategoryId[])
      : [],
    threatTags: Array.isArray(raw.threatTags)
      ? (raw.threatTags as ScanRecord['threatTags'])
      : ['general_hygiene'],
    source: 'flask_service',
    isPreliminary: Boolean(raw.isPreliminary),
    redactedFieldsCount:
      typeof raw.redactedFieldsCount === 'number' ? raw.redactedFieldsCount : 0,
    latestRiskLevel: raw.latestRiskLevel as ScanRecord['latestRiskLevel'] | undefined,
    latestDreadScore:
      typeof raw.latestDreadScore === 'number' ? raw.latestDreadScore : undefined,
    createdAt: String(raw.createdAt ?? new Date().toISOString()),
  };
}

export async function fetchApiHealth(): Promise<{
  ok: boolean;
  data?: NodeHealthResponse;
  error?: string;
}> {
  try {
    const res = await fetch('/api/health', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    const body = await parseJsonSafely<NodeHealthResponse & { message?: string }>(res);
    if (!body) {
      return {
        ok: false,
        error: `Health check returned HTTP ${res.status} with an empty or non-JSON response.`,
      };
    }
    if (!res.ok && res.status !== 503) {
      return {
        ok: false,
        error: body.message ?? `Health check returned HTTP ${res.status}.`,
      };
    }
    return { ok: true, data: body };
  } catch {
    return { ok: false, error: 'Unable to reach the Node.js API server.' };
  }
}

export async function analyzeViaNodeApi(
  inputType: InputCategory,
  inputText: string
): Promise<AnalyzeApiResult> {
  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        input_type: inputType,
        input_text: inputText,
      }),
    });

    const data = await parseJsonSafely<Record<string, unknown>>(res);
    if (!data) {
      return {
        kind: 'error',
        status: res.status,
        message: `Server returned HTTP ${res.status} without a valid JSON response.`,
      };
    }

    if (res.status === 503 && data.error === 'detection_service_unavailable') {
      return {
        kind: 'service_unavailable',
        report: data as unknown as ServiceUnavailableReport,
      };
    }

    if (!res.ok) {
      return {
        kind: 'error',
        status: res.status,
        message:
          typeof data.message === 'string'
            ? data.message
            : `Request failed with HTTP ${res.status}.`,
      };
    }

    if (!data.record || typeof data.record !== 'object') {
      return {
        kind: 'error',
        status: 502,
        message: 'Backend returned an invalid analysis record.',
      };
    }

    return {
      kind: 'success',
      record: normalizeServerScan(data.record as Record<string, unknown>),
      analyzerModule:
        typeof data.analyzer_module === 'string' ? data.analyzer_module : 'unknown',
    };
  } catch {
    return {
      kind: 'error',
      status: 0,
      message: 'Unable to reach the CyberShield Node.js API server.',
    };
  }
}

export async function fetchHistoryFromApi(options?: {
  limit?: number;
  category?: InputCategory;
}): Promise<{ ok: boolean; items: ScanRecord[]; total: number; error?: string }> {
  try {
    const params = new URLSearchParams();
    if (options?.limit) params.set('limit', String(options.limit));
    if (options?.category) params.set('input_type', options.category);

    const qs = params.toString();
    const res = await fetch(`/api/history${qs ? `?${qs}` : ''}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });

    const data = await parseJsonSafely<{
      items?: Record<string, unknown>[];
      total?: number;
      message?: string;
    }>(res);

    if (!res.ok || !data) {
      return {
        ok: false,
        items: [],
        total: 0,
        error: data?.message ?? `HTTP ${res.status}`,
      };
    }

    const items = Array.isArray(data.items) ? data.items.map(normalizeServerScan) : [];
    return {
      ok: true,
      items,
      total: typeof data.total === 'number' ? data.total : items.length,
    };
  } catch {
    return { ok: false, items: [], total: 0, error: 'Server unreachable' };
  }
}

export async function deleteHistoryRecordFromApi(id: string): Promise<boolean> {
  try {
    const res = await fetch(`/api/history/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function fetchAssessmentsFromApi(): Promise<{
  ok: boolean;
  items: ThreatAssessmentRecord[];
  error?: string;
}> {
  try {
    const res = await fetch('/api/assessments', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    const data = await parseJsonSafely<{
      items?: ThreatAssessmentRecord[];
      message?: string;
    }>(res);

    if (!res.ok || !data) {
      return { ok: false, items: [], error: data?.message ?? `HTTP ${res.status}` };
    }
    return { ok: true, items: Array.isArray(data.items) ? data.items : [] };
  } catch {
    return { ok: false, items: [], error: 'Server unreachable' };
  }
}

export async function createAssessmentInApi(payload: {
  scanId: string | null;
  subjectTitle: string;
  inputCategory: InputCategory | 'General';
  strideCategories: StrideCategoryId[];
  dread: DreadScores;
  analystNotes: string;
}): Promise<{ ok: boolean; record?: ThreatAssessmentRecord; error?: string }> {
  try {
    const res = await fetch('/api/assessments', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await parseJsonSafely<{
      record?: ThreatAssessmentRecord;
      message?: string;
    }>(res);

    if (!res.ok || !data?.record) {
      return { ok: false, error: data?.message ?? `HTTP ${res.status}` };
    }
    return { ok: true, record: data.record };
  } catch {
    return { ok: false, error: 'Unable to save assessment to the server database.' };
  }
}

export async function deleteAssessmentFromApi(id: string): Promise<boolean> {
  try {
    const res = await fetch(`/api/assessments/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    return res.ok;
  } catch {
    return false;
  }
}
