import { SERVER_CONFIG } from '../config.ts';
import type {
  ChannelAnalysisFeatures,
  DetectionOutcome,
  FlaskDetectionError,
  FlaskDetectionResult,
  FlaskServiceHealth,
  InputCategory,
  StaticIndicator,
  StrideCategoryId,
  ThreatTag,
} from '../types.ts';
import {
  ensureLocalFlaskService,
  getActiveFlaskUrl,
  getFlaskRunnerDiagnostic,
  shouldManageLocalFlask,
} from './flaskRunner.ts';

function buildHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (SERVER_CONFIG.flaskApiKey) {
    headers['X-API-Key'] = SERVER_CONFIG.flaskApiKey;
  }
  return headers;
}

function normalizeOutcome(raw: unknown): DetectionOutcome | null {
  if (typeof raw !== 'string') return null;
  const lower = raw.trim().toLowerCase();
  if (lower === 'potential scam' || lower === 'scam' || lower === 'phishing' || lower === 'malicious') {
    return 'Potential Scam';
  }
  if (lower === 'suspicious' || lower === 'review') {
    return 'Suspicious';
  }
  if (lower === 'likely legitimate' || lower === 'legitimate' || lower === 'benign' || lower === 'safe') {
    return 'Likely Legitimate';
  }
  return null;
}

function parseIndicators(raw: unknown): StaticIndicator[] | null {
  if (!Array.isArray(raw)) return null;
  const result: StaticIndicator[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    if (typeof obj.ruleName !== 'string' && typeof obj.label !== 'string') continue;
    const sev = obj.severity === 'high' || obj.severity === 'medium' || obj.severity === 'low'
      ? obj.severity
      : 'medium';
    result.push({
      id: typeof obj.id === 'string' ? obj.id : `flask-ind-${i}`,
      ruleName: String(obj.ruleName ?? obj.label),
      category: typeof obj.category === 'string' ? (obj.category as ThreatTag) : 'phishing',
      severity: sev,
      matchedText: typeof obj.matchedText === 'string' ? obj.matchedText : undefined,
      explanation: typeof obj.explanation === 'string' ? obj.explanation : 'Flagged by Python Flask detection service.',
    });
  }
  return result;
}

/**
 * Queries GET {FLASK_API_URL}/health strictly from the Node.js backend.
 * Never exposes FLASK_API_URL or FLASK_API_KEY to client code.
 */
export async function checkFlaskServiceHealth(): Promise<FlaskServiceHealth> {
  if (shouldManageLocalFlask()) {
    await ensureLocalFlaskService({ allowRetry: true });
  }
  const targetUrl = getActiveFlaskUrl();
  if (!targetUrl) {
    const diagnostic = getFlaskRunnerDiagnostic();
    return {
      status: 'unconfigured',
      modelTrained: false,
      modelName: null,
      version: null,
      message:
        diagnostic ??
        SERVER_CONFIG.flaskConfigWarning ??
        'Detection backend is not connected yet. Set optional FLASK_API_URL on the server when your Python Flask service is ready.',
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), SERVER_CONFIG.flaskTimeoutMs);

  try {
    const response = await fetch(`${targetUrl}/health`, {
      method: 'GET',
      headers: buildHeaders(),
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (!response.ok) {
      return {
        status: 'unreachable',
        modelTrained: false,
        modelName: null,
        version: null,
        message: `Flask detection service responded with HTTP ${response.status}.`,
      };
    }

    const data = (await response.json()) as Record<string, unknown>;
    return {
      status: 'connected',
      modelTrained: Boolean(data.model_trained),
      modelName: typeof data.model_name === 'string' ? data.model_name : null,
      version: typeof data.version === 'string' ? data.version : null,
      message: Boolean(data.model_trained)
        ? 'Python Flask detection service is online with a trained model.'
        : 'Python Flask detection service is online, but reports model_trained = false.',
    };
  } catch (err) {
    clearTimeout(timeout);
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    const diagnostic = getFlaskRunnerDiagnostic();
    return {
      status: 'unreachable',
      modelTrained: false,
      modelName: null,
      version: null,
      message: isTimeout
        ? 'Timed out while contacting the Python Flask detection service.'
        : diagnostic
        ? `Unable to reach the Python Flask detection service (${diagnostic}).`
        : 'Unable to reach the Python Flask detection service.',
    };
  }
}

/**
 * Forwards pre-redacted input and static structural features to the separate Python Flask
 * detection service (POST {FLASK_API_URL}/detect).
 * Never fabricates or fakes scam predictions when the service is unconfigured or unavailable.
 */
export async function requestFlaskDetection(payload: {
  inputType: InputCategory;
  inputText: string;
  features: ChannelAnalysisFeatures;
}): Promise<FlaskDetectionResult | FlaskDetectionError> {
  if (shouldManageLocalFlask()) {
    await ensureLocalFlaskService({ allowRetry: true });
  }
  const targetUrl = getActiveFlaskUrl();
  if (!targetUrl) {
    const diagnostic = getFlaskRunnerDiagnostic();
    return {
      ok: false,
      reason: 'unconfigured',
      message:
        diagnostic
          ? `Detection backend is not connected yet. ${diagnostic}`
          : SERVER_CONFIG.flaskConfigWarning
          ? `Detection backend is not connected yet. ${SERVER_CONFIG.flaskConfigWarning}`
          : 'Detection backend is not connected yet. No scam classification, confidence score, or detection result was generated.',
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), SERVER_CONFIG.flaskTimeoutMs);

  let endpointPath = '/analyze/message';
  let requestBody: Record<string, unknown> = {
    channel: payload.inputType,
    text: payload.inputText,
  };

  if (payload.inputType === 'Email') {
    endpointPath = '/analyze/email';
    requestBody = { body: payload.inputText };
  } else if (payload.inputType === 'URL') {
    endpointPath = '/analyze/url';
    requestBody = { url: payload.inputText };
  }

  try {
    const response = await fetch(`${targetUrl}${endpointPath}`, {
      method: 'POST',
      headers: buildHeaders(),
      body: JSON.stringify(requestBody),
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (!response.ok) {
      return {
        ok: false,
        reason: 'http_error',
        statusCode: response.status,
        message: `Python Flask detection service returned HTTP ${response.status}. No scam prediction was generated.`,
      };
    }

    const data = (await response.json()) as Record<string, unknown>;
    const outcome = normalizeOutcome(data.outcome ?? data.classification ?? data.label);
    if (!outcome) {
      return {
        ok: false,
        reason: 'invalid_response',
        message:
          'Python Flask detection service returned an unrecognized classification format. Expected outcome/classification.',
      };
    }

    const rawConfidence = data.mlConfidence ?? data.confidence;
    const mlConfidence =
      typeof rawConfidence === 'number' && Number.isFinite(rawConfidence)
        ? Math.min(100, Math.max(0, rawConfidence <= 1 ? rawConfidence * 100 : rawConfidence))
        : null;

    const modelTrained = Boolean(data.model_trained ?? mlConfidence !== null);
    const indicators = parseIndicators(data.indicators) ?? payload.features.indicators;

    const suggestedStride = Array.isArray(data.suggestedStride)
      ? (data.suggestedStride as StrideCategoryId[])
      : payload.features.suggestedStride;

    const threatTags = Array.isArray(data.threatTags)
      ? (data.threatTags as ThreatTag[])
      : payload.features.threatTags;

    const ruleEngineObj = (data.rule_engine ?? {}) as Record<string, unknown>;
    const ruleScore =
      typeof ruleEngineObj.rule_score === 'number' && Number.isFinite(ruleEngineObj.rule_score)
        ? Math.round(ruleEngineObj.rule_score)
        : 0;

    return {
      ok: true,
      outcome,
      mlConfidence,
      ruleScore,
      modelName: typeof data.model_name === 'string' ? data.model_name : null,
      modelTrained,
      summaryExplanation:
        typeof data.summaryExplanation === 'string'
          ? data.summaryExplanation
          : typeof data.explanation === 'string'
          ? data.explanation
          : `Classified as "${outcome}" by the connected Python Flask detection service.`,
      indicators,
      suggestedStride,
      threatTags,
    };
  } catch (err) {
    clearTimeout(timeout);
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    return {
      ok: false,
      reason: 'unreachable',
      message: isTimeout
        ? 'The Python Flask detection service timed out. No scam prediction was generated.'
        : 'The Python Flask detection service is currently unavailable. No scam prediction was generated.',
    };
  }
}
