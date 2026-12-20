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

interface MessageRule {
  id: string;
  ruleName: string;
  pattern: RegExp;
  category: ThreatTag;
  severity: 'low' | 'medium' | 'high';
  stride: StrideCategoryId[];
  explanation: string;
}

const MESSAGE_RULES: MessageRule[] = [
  {
    id: 'msg-urgency',
    ruleName: 'Urgency & countdown language',
    pattern:
      /\b(urgent|immediately|right now|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|final\s+notice|expires?\s+today|act\s+now|last\s+chance|before\s+they\s+close)\b/i,
    category: 'phishing',
    severity: 'medium',
    stride: ['spoofing'],
    explanation: 'Time pressure encourages impulsive action before verifying the sender.',
  },
  {
    id: 'msg-account-threat',
    ruleName: 'Account suspension or card block cue',
    pattern:
      /\b(account\s+(?:has\s+been\s+)?(?:suspended|locked|disabled|blocked|restricted|closed)|unusual\s+activity|unauthorized\s+(?:access|login|transaction)|permanent(?:ly)?\s+blocked|card\s+will\s+be\s+blocked)\b/i,
    category: 'phishing',
    severity: 'high',
    stride: ['spoofing', 'denial_of_service'],
    explanation: 'Threats of locked accounts or fraud alerts are frequent social engineering hooks.',
  },
  {
    id: 'msg-credential-request',
    ruleName: 'OTP, PIN, or credential request',
    pattern:
      /\b(reply\s+with\s+(?:your\s+)?(?:otp|code|pin|password)|share\s+(?:your\s+)?(?:otp|verification\s+code|pin|password)|confirm\s+your\s+password|enter\s+your\s+(?:card|cvv|pin|password)|verify\s+your\s+identity)\b/i,
    category: 'credential_theft',
    severity: 'high',
    stride: ['information_disclosure', 'elevation_of_privilege'],
    explanation: 'Asking recipients to send verification codes or passwords signals credential harvesting.',
  },
  {
    id: 'msg-payment-lure',
    ruleName: 'High-risk payment method or fee request',
    pattern:
      /\b(gift\s*cards?|crypto(?:currency)?\s*(?:wallet|transfer)?|bitcoin|usdt|wire\s+transfer|transfer(?:red)?\s+\$?\d+|release\s+fee|customs\s+fee|processing\s+fee|urgent(?:ly)?\s+need\s+\$?\d+)\b/i,
    category: 'financial_fraud',
    severity: 'high',
    stride: ['tampering', 'information_disclosure'],
    explanation: 'Irreversible payment rails like gift cards or crypto are common fraud demands.',
  },
  {
    id: 'msg-impersonation',
    ruleName: 'New-number impersonation cue',
    pattern:
      /\b(new\s+number|dropped\s+my\s+phone|lost\s+my\s+phone|friend'?s\s+(?:new\s+)?number|do\s+not\s+call\s+this\s+number|can'?t\s+talk\s+right\s+now|hi\s+mom|hi\s+dad)\b/i,
    category: 'whatsapp_impersonation',
    severity: 'high',
    stride: ['spoofing', 'repudiation'],
    explanation: 'Impersonation scams claim a lost phone and discourage live voice verification.',
  },
  {
    id: 'msg-delivery-lure',
    ruleName: 'Courier delivery problem cue',
    pattern:
      /\b(parcel|package|delivery)\s+(?:could\s+not\s+be\s+delivered|held|pending|failed|incomplete\s+address|reschedule\s+delivery)\b/i,
    category: 'smishing',
    severity: 'medium',
    stride: ['spoofing'],
    explanation: 'Fake parcel notices routinely direct users to fee-harvesting phishing pages.',
  },
  {
    id: 'msg-prize-hook',
    ruleName: 'Unsolicited prize or refund lure',
    pattern:
      /\b(congratulations|you\s+(?:have\s+)?won|claim\s+your\s+(?:prize|reward|bonus|refund)|selected\s+winner|tax\s+refund\s+pending|guaranteed\s+returns?)\b/i,
    category: 'financial_fraud',
    severity: 'medium',
    stride: ['spoofing'],
    explanation: 'Unexpected rewards or guaranteed returns are typical bait phrases.',
  },
];

/**
 * Dedicated SMS & WhatsApp preprocessing and static feature extraction service.
 * Does NOT generate a scam prediction; prepares clean features for the Python Flask service.
 */
export function analyzeMessageInput(
  rawInput: string,
  channel: 'SMS' | 'WhatsApp'
): ChannelAnalysisFeatures {
  const redaction = redactSensitiveData(rawInput.trim());
  const safeText = redaction.redactedText;
  const extractedUrls = extractUrlsFromText(safeText);
  const extractedUrlsDefanged = extractedUrls.map(defangUrl);

  const indicators: StaticIndicator[] = [];
  const stride: StrideCategoryId[] = [];
  const tags: ThreatTag[] = [];

  for (const rule of MESSAGE_RULES) {
    const match = safeText.match(rule.pattern);
    if (match) {
      const normalizedCategory: ThreatTag =
        channel === 'SMS' && rule.category === 'phishing' ? 'smishing' : rule.category;
      indicators.push({
        id: rule.id,
        ruleName: rule.ruleName,
        category: normalizedCategory,
        severity: rule.severity,
        matchedText: match[0],
        explanation: rule.explanation,
      });
      stride.push(...rule.stride);
      tags.push(normalizedCategory);
      if (channel === 'WhatsApp' && rule.id === 'msg-impersonation') {
        tags.push('whatsapp_impersonation');
      }
    }
  }

  extractedUrls.slice(0, 5).forEach((urlToken, idx) => {
    const urlRes = extractUrlIndicators(urlToken, `msg-url-${idx}`);
    indicators.push(...urlRes.indicators);
    stride.push(...urlRes.stride);
    tags.push(...urlRes.tags);
  });

  return {
    inputType: channel,
    analyzerModule: 'messageAnalysis',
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
      channel,
      characterCount: safeText.length,
      embeddedUrlCount: extractedUrls.length,
      staticFeatureCount: indicators.length,
    },
  };
}
