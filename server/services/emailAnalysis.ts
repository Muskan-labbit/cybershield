import type {
  ChannelAnalysisFeatures,
  StaticIndicator,
  StrideCategoryId,
  ThreatTag,
} from '../types.ts';
import {
  defangText,
  defangUrl,
  extractUrlsFromText,
  redactSensitiveData,
} from '../utils/sanitization.ts';
import { extractUrlIndicators } from './urlAnalysis.ts';

interface EmailRule {
  id: string;
  ruleName: string;
  pattern: RegExp;
  category: ThreatTag;
  severity: 'low' | 'medium' | 'high';
  stride: StrideCategoryId[];
  explanation: string;
}

const EMAIL_RULES: EmailRule[] = [
  {
    id: 'email-generic-greeting',
    ruleName: 'Generic impersonal greeting',
    pattern: /\b(dear\s+(?:user|customer|valued\s+member|account\s+holder|client)|hello\s+user)\b/i,
    category: 'phishing',
    severity: 'low',
    stride: ['spoofing'],
    explanation: 'Bulk phishing templates typically lack the recipient’s real name.',
  },
  {
    id: 'email-subject-urgency',
    ruleName: 'Urgent subject or deadline warning',
    pattern:
      /\b(final\s+notice|action\s+required|urgent|password\s+expir(?:es?|ation)|immediately|within\s+\d+\s*(?:hours?|hrs?))\b/i,
    category: 'phishing',
    severity: 'medium',
    stride: ['spoofing'],
    explanation: 'Creates fear of lockout or missed compliance to bypass careful inspection.',
  },
  {
    id: 'email-credential-harvest',
    ruleName: 'Password or login confirmation prompt',
    pattern:
      /\b(confirm\s+your\s+password|sign\s+in\s+immediately|verify\s+your\s+(?:account|mailbox|credentials)|reset\s+your\s+password\s+now|avoid\s+(?:immediate\s+)?account\s+lockout)\b/i,
    category: 'credential_theft',
    severity: 'high',
    stride: ['information_disclosure', 'elevation_of_privilege'],
    explanation: 'Direct prompts to re-enter account passwords often point to spoofed login portals.',
  },
  {
    id: 'email-attachment-risk',
    ruleName: 'Suspicious attachment or macro instruction',
    pattern:
      /\b(download\s+the\s+attached|open\s+the\s+attached\s+(?:form|invoice|pdf|file|html)|enable\s+macros?|view\s+encrypted\s+document)\b/i,
    category: 'phishing',
    severity: 'medium',
    stride: ['tampering', 'elevation_of_privilege'],
    explanation: 'Unexpected attachments and macro prompts are common malware delivery vectors.',
  },
  {
    id: 'email-bec-payment',
    ruleName: 'Invoice or bank-detail change request',
    pattern:
      /\b(updated\s+bank\s+details|wire\s+transfer|overdue\s+invoice|remittance\s+advice|gift\s*cards?|confidential\s+request)\b/i,
    category: 'financial_fraud',
    severity: 'high',
    stride: ['tampering', 'spoofing'],
    explanation: 'Business email compromise scams attempt to redirect invoice payments.',
  },
];

/**
 * Dedicated Email preprocessing and static feature extraction service.
 * Inspects subject line cues, body phishing indicators, and embedded URLs without opening links.
 */
export function analyzeEmailInput(rawInput: string): ChannelAnalysisFeatures {
  const redaction = redactSensitiveData(rawInput.trim());
  const safeText = redaction.redactedText;

  const subjectMatch = safeText.match(/^subject\s*:\s*(.+)$/im);
  const hasSubjectLine = Boolean(subjectMatch);
  const replyToMatch = safeText.match(/^reply-to\s*:\s*(.+)$/im);

  const extractedUrls = extractUrlsFromText(safeText);
  const extractedUrlsDefanged = extractedUrls.map(defangUrl);

  const indicators: StaticIndicator[] = [];
  const stride: StrideCategoryId[] = [];
  const tags: ThreatTag[] = [];

  for (const rule of EMAIL_RULES) {
    const match = safeText.match(rule.pattern);
    if (match) {
      indicators.push({
        id: rule.id,
        ruleName: rule.ruleName,
        category: rule.category,
        severity: rule.severity,
        matchedText: match[0],
        explanation: rule.explanation,
      });
      stride.push(...rule.stride);
      tags.push(rule.category);
    }
  }

  extractedUrls.slice(0, 5).forEach((urlToken, idx) => {
    const urlRes = extractUrlIndicators(urlToken, `email-url-${idx}`);
    indicators.push(...urlRes.indicators);
    stride.push(...urlRes.stride);
    tags.push(...urlRes.tags);
  });

  return {
    inputType: 'Email',
    analyzerModule: 'emailAnalysis',
    sanitizedText: safeText,
    defangedPreview: defangText(safeText),
    extractedUrlsDefanged,
    redactedFieldsCount: redaction.totalRedactedCount,
    redactionFindings: redaction.findings,
    indicators,
    suggestedStride: Array.from(new Set(stride)),
    threatTags: Array.from(
      new Set<ThreatTag>(tags.length > 0 ? tags : ['general_hygiene'])
    ),
    metadata: {
      characterCount: safeText.length,
      hasSubjectLine,
      hasReplyToHeader: Boolean(replyToMatch),
      embeddedUrlCount: extractedUrls.length,
      staticFeatureCount: indicators.length,
    },
  };
}
