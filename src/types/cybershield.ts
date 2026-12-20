export type InputCategory = 'SMS' | 'WhatsApp' | 'Email' | 'URL';

export type DetectionOutcome =
  | 'Potential Scam'
  | 'Suspicious'
  | 'Likely Legitimate';

export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type StrideCategoryId =
  | 'spoofing'
  | 'tampering'
  | 'repudiation'
  | 'information_disclosure'
  | 'denial_of_service'
  | 'elevation_of_privilege';

export type ThreatTag =
  | 'phishing'
  | 'malicious_url'
  | 'smishing'
  | 'whatsapp_impersonation'
  | 'financial_fraud'
  | 'credential_theft'
  | 'general_hygiene';

export type IndicatorSeverity = 'low' | 'medium' | 'high';

export interface SuspiciousIndicator {
  id: string;
  ruleName: string;
  category: ThreatTag;
  severity: IndicatorSeverity;
  weight: number;
  matchedText?: string;
  explanation: string;
}

export interface RedactionReport {
  hasSensitiveData: boolean;
  findings: Array<{
    type: 'OTP / Verification Code' | 'Password Pattern' | 'Card-like Number' | 'ID / SSN Pattern';
    count: number;
  }>;
  redactedText: string;
}

export interface DreadScores {
  damage: number;
  reproducibility: number;
  exploitability: number;
  affectedUsers: number;
  discoverability: number;
}

export interface ThreatAssessmentRecord {
  id: string;
  scanId: string | null;
  subjectTitle: string;
  inputCategory: InputCategory | 'General';
  strideCategories: StrideCategoryId[];
  dread: DreadScores;
  averageScore: number;
  totalScore: number;
  riskLevel: RiskLevel;
  analystNotes: string;
  createdAt: string;
}

export interface ScanRecord {
  id: string;
  referenceCode: string;
  category: InputCategory;
  /** Stored only after redacting passwords, OTPs, and sensitive numeric identifiers */
  content: string;
  defangedPreview: string;
  extractedUrlsDefanged: string[];
  outcome: DetectionOutcome;
  /**
   * Transparent preliminary heuristic score (0–100) representing rule-trigger weight.
   * Explicitly distinct from ML classification probability and DREAD risk severity.
   */
  heuristicScore: number;
  /**
   * ML model classification confidence (0–100). Remains null until a trained
   * Python Flask backend model returns a calibrated probability.
   */
  mlConfidence: number | null;
  indicators: SuspiciousIndicator[];
  summaryExplanation: string;
  suggestedStride: StrideCategoryId[];
  threatTags: ThreatTag[];
  /** Indicates whether result came from preliminary local rules or Flask backend */
  source: 'local_heuristic' | 'flask_api' | 'flask_service';
  modelName?: string | null;
  isPreliminary: boolean;
  isExample?: boolean;
  redactedFieldsCount: number;
  createdAt: string;
  /** Linked DREAD risk severity (kept strictly separate from detection outcome) */
  latestRiskLevel?: RiskLevel;
  latestDreadScore?: number;
}

export interface NodeHealthResponse {
  status: 'ok' | 'degraded' | 'error';
  service: string;
  timestamp: string;
  database: {
    engine: string;
    status: 'connected' | 'error';
    scanCount: number;
    assessmentCount: number;
  };
  detectionService: {
    engine: string;
    configured: boolean;
    status: 'unconfigured' | 'connected' | 'unreachable';
    modelTrained: boolean;
    modelName: string | null;
    version: string | null;
    message: string;
  };
}

export interface ServiceUnavailableReport {
  error: 'detection_service_unavailable';
  service_status: 'unconfigured' | 'unreachable' | 'invalid_response' | 'http_error';
  message: string;
  input_type: InputCategory;
  analyzer_module: 'messageAnalysis' | 'emailAnalysis' | 'urlAnalysis';
  defanged_preview: string;
  extracted_urls_defanged: string[];
  redacted_fields_count: number;
  structural_features: {
    indicators: SuspiciousIndicator[];
    suggested_stride: StrideCategoryId[];
    threat_tags: ThreatTag[];
    metadata: Record<string, string | number | boolean>;
  };
  note: string;
}

export interface ApiConfig {
  mode: 'local' | 'flask';
  baseUrl: string;
  lastCheckedAt: string | null;
  status: 'unconfigured' | 'connected' | 'unreachable';
  modelTrained?: boolean;
  backendMessage?: string;
}

export interface FlaskHealthResponse {
  status: string;
  model_trained?: boolean;
  model_name?: string;
  version?: string;
  message?: string;
}

export type AppRoute =
  | 'dashboard'
  | 'scanner'
  | 'assessment'
  | 'history'
  | 'recommendations';
