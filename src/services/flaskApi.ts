import { SAMPLE_INPUTS } from '../data/securityData';
import type {
  ApiConfig,
  FlaskHealthResponse,
  InputCategory,
  ScanRecord,
  ThreatAssessmentRecord,
} from '../types/cybershield';
import { runPreliminaryHeuristicScan } from './heuristicAnalyzer';

const STORAGE_KEYS = {
  scans: 'cybershield_scans_v1',
  assessments: 'cybershield_assessments_v1',
  apiConfig: 'cybershield_api_config_v1',
  checkedRecs: 'cybershield_checked_recs_v1',
};

const DEFAULT_API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || 'http://localhost:5000/api';

export function getDefaultApiConfig(): ApiConfig {
  return {
    mode: 'local',
    baseUrl: DEFAULT_API_BASE,
    lastCheckedAt: null,
    status: 'unconfigured',
    modelTrained: false,
    backendMessage: 'Preliminary client-side rule mode active. Connect a Python Flask REST API to enable backend ML analysis.',
  };
}

export function loadApiConfig(): ApiConfig {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.apiConfig);
    if (!raw) return getDefaultApiConfig();
    const parsed = JSON.parse(raw) as Partial<ApiConfig>;
    return { ...getDefaultApiConfig(), ...parsed };
  } catch {
    return getDefaultApiConfig();
  }
}

export function saveApiConfig(config: ApiConfig): void {
  localStorage.setItem(STORAGE_KEYS.apiConfig, JSON.stringify(config));
}

/**
 * Generates initial example records using the ACTUAL client-side heuristic analyzer
 * (no fabricated ML outputs), clearly labeled as examples for university review.
 */
function buildInitialExampleScans(): ScanRecord[] {
  const now = Date.now();
  const offsetsMinutes = [42, 130, 310, 890, 1620, 2940];
  const sampleSelection = [
    SAMPLE_INPUTS[0], // Fake Bank SMS
    SAMPLE_INPUTS[6], // Lookalike Login URL
    SAMPLE_INPUTS[2], // WhatsApp Impersonation
    SAMPLE_INPUTS[4], // Phishing Email
    SAMPLE_INPUTS[1], // Appointment Reminder SMS (Legitimate)
    SAMPLE_INPUTS[5], // University Notice Email (Legitimate)
  ];

  return sampleSelection.map((sample, idx) =>
    runPreliminaryHeuristicScan(sample.content, sample.category, {
      isExample: true,
      referenceCode: `EX-${1041 + idx}`,
      createdAt: new Date(now - offsetsMinutes[idx] * 60 * 1000).toISOString(),
    })
  );
}

export function loadScans(): ScanRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.scans);
    if (!raw) {
      const seeded = buildInitialExampleScans();
      localStorage.setItem(STORAGE_KEYS.scans, JSON.stringify(seeded));
      return seeded;
    }
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ScanRecord[]) : [];
  } catch {
    return [];
  }
}

export function saveScans(scans: ScanRecord[]): void {
  localStorage.setItem(STORAGE_KEYS.scans, JSON.stringify(scans));
}

export function loadAssessments(): ThreatAssessmentRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.assessments);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ThreatAssessmentRecord[]) : [];
  } catch {
    return [];
  }
}

export function saveAssessments(items: ThreatAssessmentRecord[]): void {
  localStorage.setItem(STORAGE_KEYS.assessments, JSON.stringify(items));
}

export function loadCheckedRecommendations(): string[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.checkedRecs);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as string[]) : [];
  } catch {
    return [];
  }
}

export function saveCheckedRecommendations(ids: string[]): void {
  localStorage.setItem(STORAGE_KEYS.checkedRecs, JSON.stringify(ids));
}

function normalizeBaseUrl(baseUrl: string): string {
  return baseUrl.trim().replace(/\/+$/, '');
}

/**
 * Checks connectivity to the separately deployed Python Flask REST API.
 * Expected endpoint: GET {baseUrl}/health
 */
export async function checkFlaskHealth(baseUrl: string): Promise<{
  ok: boolean;
  data?: FlaskHealthResponse;
  error?: string;
}> {
  const clean = normalizeBaseUrl(baseUrl);
  if (!/^https?:\/\//i.test(clean)) {
    return { ok: false, error: 'Base URL must start with http:// or https://' };
  }

  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 4500);

  try {
    const response = await fetch(`${clean}/health`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    window.clearTimeout(timeout);

    if (!response.ok) {
      return { ok: false, error: `Backend returned HTTP ${response.status}.` };
    }
    const data = (await response.json()) as FlaskHealthResponse;
    return { ok: true, data };
  } catch (err) {
    window.clearTimeout(timeout);
    const message =
      err instanceof Error && err.name === 'AbortError'
        ? 'Connection timed out. Ensure the Flask server is running and CORS is enabled.'
        : 'Unable to reach Flask API endpoint. Verify the URL, server status, and CORS headers.';
    return { ok: false, error: message };
  }
}

/**
 * Sends a redacted message or URL to POST {baseUrl}/scan when Flask mode is enabled.
 * Falls back cleanly with an error so the UI never fakes backend responses.
 */
export async function submitScanToFlask(
  baseUrl: string,
  payload: { category: InputCategory; content: string }
): Promise<{ ok: boolean; record?: ScanRecord; error?: string }> {
  const clean = normalizeBaseUrl(baseUrl);
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 8000);

  try {
    const response = await fetch(`${clean}/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    window.clearTimeout(timeout);

    if (!response.ok) {
      return { ok: false, error: `Flask API /scan responded with HTTP ${response.status}.` };
    }

    const data = (await response.json()) as Partial<ScanRecord>;
    if (!data.outcome || !data.category) {
      return { ok: false, error: 'Flask API response did not match the expected ScanRecord schema.' };
    }

    const record: ScanRecord = {
      id: data.id ?? `flask-${Date.now()}`,
      referenceCode: data.referenceCode ?? `FL-${Math.floor(1000 + Math.random() * 9000)}`,
      category: data.category,
      content: data.content ?? payload.content,
      defangedPreview: data.defangedPreview ?? payload.content,
      extractedUrlsDefanged: data.extractedUrlsDefanged ?? [],
      outcome: data.outcome,
      heuristicScore: typeof data.heuristicScore === 'number' ? data.heuristicScore : 0,
      mlConfidence: typeof data.mlConfidence === 'number' ? data.mlConfidence : null,
      indicators: Array.isArray(data.indicators) ? data.indicators : [],
      summaryExplanation: data.summaryExplanation ?? 'Analyzed by connected Python Flask backend.',
      suggestedStride: Array.isArray(data.suggestedStride) ? data.suggestedStride : [],
      threatTags: Array.isArray(data.threatTags) ? data.threatTags : ['general_hygiene'],
      source: 'flask_api',
      isPreliminary: Boolean(data.isPreliminary ?? data.mlConfidence == null),
      redactedFieldsCount: data.redactedFieldsCount ?? 0,
      createdAt: data.createdAt ?? new Date().toISOString(),
    };

    return { ok: true, record };
  } catch (err) {
    window.clearTimeout(timeout);
    return {
      ok: false,
      error:
        err instanceof Error && err.name === 'AbortError'
          ? 'Flask /scan request timed out.'
          : 'Could not reach Flask /scan endpoint. Switch to Preliminary Heuristic mode or start your Flask backend.',
    };
  }
}

export async function syncAssessmentToFlask(
  baseUrl: string,
  assessment: ThreatAssessmentRecord
): Promise<{ ok: boolean; error?: string }> {
  const clean = normalizeBaseUrl(baseUrl);
  try {
    const response = await fetch(`${clean}/assessments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(assessment),
    });
    if (!response.ok) {
      return { ok: false, error: `HTTP ${response.status}` };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'Backend unreachable' };
  }
}

export const FLASK_API_CONTRACT = [
  {
    method: 'GET',
    path: '/api/health',
    purpose: 'Returns server status, model_trained flag, and API version.',
  },
  {
    method: 'POST',
    path: '/api/scan',
    purpose: 'Accepts { category, content } (pre-redacted) and returns ScanRecord with mlConfidence when trained.',
  },
  {
    method: 'GET',
    path: '/api/scans',
    purpose: 'Lists stored scan history records sorted newest-first.',
  },
  {
    method: 'DELETE',
    path: '/api/scans/:id',
    purpose: 'Deletes a specific scan record from the backend database.',
  },
  {
    method: 'POST',
    path: '/api/assessments',
    purpose: 'Saves STRIDE categories, DREAD 1–5 factor scores, and calculated risk level.',
  },
  {
    method: 'GET',
    path: '/api/assessments',
    purpose: 'Retrieves saved threat assessments linked to scan IDs.',
  },
];
