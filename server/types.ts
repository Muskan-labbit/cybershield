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

export interface StaticIndicator {
  id: string;
  ruleName: string;
  category: ThreatTag;
  severity: IndicatorSeverity;
  matchedText?: string;
  explanation: string;
}

export interface RedactionFinding {
  type:
    | 'OTP / Verification Code'
    | 'Password Pattern'
    | 'Card-like Number'
    | 'ID / SSN Pattern';
  count: number;
}

export interface RedactionResult {
  hasSensitiveData: boolean;
  findings: RedactionFinding[];
  redactedText: string;
  totalRedactedCount: number;
}

export interface ChannelAnalysisFeatures {
  inputType: InputCategory;
  analyzerModule: 'messageAnalysis' | 'emailAnalysis' | 'urlAnalysis';
  sanitizedText: string;
  defangedPreview: string;
  extractedUrlsDefanged: string[];
  redactedFieldsCount: number;
  redactionFindings: RedactionFinding[];
  indicators: StaticIndicator[];
  suggestedStride: StrideCategoryId[];
  threatTags: ThreatTag[];
  metadata: Record<string, string | number | boolean>;
}

export interface StoredScanRecord {
  id: string;
  referenceCode: string;
  category: InputCategory;
  content: string;
  defangedPreview: string;
  extractedUrlsDefanged: string[];
  outcome: DetectionOutcome;
  /** Calibrated ML confidence (0–100) returned by Python Flask model, or null if not provided */
  mlConfidence: number | null;
  heuristicScore?: number;
  modelName: string | null;
  indicators: StaticIndicator[];
  summaryExplanation: string;
  suggestedStride: StrideCategoryId[];
  threatTags: ThreatTag[];
  source: 'flask_service';
  isPreliminary: boolean;
  redactedFieldsCount: number;
  latestRiskLevel?: RiskLevel;
  latestDreadScore?: number;
  createdAt: string;
}

export interface DreadScores {
  damage: number;
  reproducibility: number;
  exploitability: number;
  affectedUsers: number;
  discoverability: number;
}

export interface StoredAssessmentRecord {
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

export interface FlaskServiceHealth {
  status: 'unconfigured' | 'connected' | 'unreachable';
  modelTrained: boolean;
  modelName: string | null;
  version: string | null;
  message: string;
}

export interface FlaskDetectionResult {
  ok: true;
  outcome: DetectionOutcome;
  mlConfidence: number | null;
  ruleScore: number;
  modelName: string | null;
  modelTrained: boolean;
  summaryExplanation: string;
  indicators: StaticIndicator[];
  suggestedStride: StrideCategoryId[];
  threatTags: ThreatTag[];
}

export interface FlaskDetectionError {
  ok: false;
  reason: 'unconfigured' | 'unreachable' | 'invalid_response' | 'http_error';
  message: string;
  statusCode?: number;
}
