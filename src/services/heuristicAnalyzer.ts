import type {
  DetectionOutcome,
  InputCategory,
  ScanRecord,
  StrideCategoryId,
  SuspiciousIndicator,
  ThreatTag,
} from '../types/cybershield';
import {
  defangText,
  defangUrl,
  detectAndRedactSensitiveData,
  extractUrlsFromText,
  parseUrlSafely,
} from '../utils/sanitization';

const SUSPICIOUS_TLDS = [
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'zip', 'mov', 'shop', 'online', 'site', 'link', 'info', 'biz', 'cc', 'ru', 'cn',
];

const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'goo.gl', 'shorturl.at', 'ow.ly', 'tiny.cc',
];

const BRAND_KEYWORDS = [
  'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix', 'dhl', 'fedex', 'ups', 'usps', 'chase', 'hsbc', 'barclays', 'binance', 'coinbase', 'whatsapp', 'instagram', 'facebook', 'bank',
];

function createReferenceCode(): string {
  const num = Math.floor(1000 + Math.random() * 9000);
  return `CS-${num}`;
}

function unique<T>(items: T[]): T[] {
  return Array.from(new Set(items));
}

function analyzeSingleUrl(rawUrl: string, idPrefix: string): {
  indicators: SuspiciousIndicator[];
  stride: StrideCategoryId[];
  tags: ThreatTag[];
} {
  const indicators: SuspiciousIndicator[] = [];
  const stride: StrideCategoryId[] = [];
  const tags: ThreatTag[] = [];

  const parsedResult = parseUrlSafely(rawUrl);
  if (!parsedResult.valid || !parsedResult.url) {
    return { indicators, stride, tags };
  }

  const u = parsedResult.url;
  const host = u.hostname.toLowerCase();
  const fullPath = `${u.pathname}${u.search}`.toLowerCase();
  const hostParts = host.split('.').filter(Boolean);
  const tld = hostParts[hostParts.length - 1] ?? '';
  const defanged = defangUrl(rawUrl);

  // Rule 1: Unencrypted HTTP protocol
  if (u.protocol === 'http:') {
    indicators.push({
      id: `${idPrefix}-http`,
      ruleName: 'Unencrypted HTTP scheme',
      category: 'malicious_url',
      severity: 'low',
      weight: 10,
      matchedText: defanged,
      explanation: 'The URL uses plain HTTP instead of HTTPS. Legitimate login, banking, and account portals enforce TLS encryption.',
    });
    stride.push('information_disclosure', 'tampering');
    tags.push('malicious_url');
  }

  // Rule 2: Raw IP address host
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    indicators.push({
      id: `${idPrefix}-ip-host`,
      ruleName: 'IPv4 address used as hostname',
      category: 'malicious_url',
      severity: 'high',
      weight: 30,
      matchedText: defangUrl(host),
      explanation: 'Legitimate public services almost never ask users to open links hosted directly on a raw numeric IP address.',
    });
    stride.push('spoofing');
    tags.push('malicious_url', 'phishing');
  }

  // Rule 3: '@' symbol in URL authority (browser ignores prefix before @)
  if (rawUrl.includes('@')) {
    indicators.push({
      id: `${idPrefix}-at-symbol`,
      ruleName: 'Embedded "@" authority trick',
      category: 'malicious_url',
      severity: 'high',
      weight: 32,
      matchedText: defanged,
      explanation: 'An "@" character in a URL can disguise the true destination domain by placing misleading text before the real host.',
    });
    stride.push('spoofing', 'tampering');
    tags.push('malicious_url', 'phishing');
  }

  // Rule 4: Suspicious / abused top-level domain
  if (SUSPICIOUS_TLDS.includes(tld)) {
    indicators.push({
      id: `${idPrefix}-tld`,
      ruleName: `High-abuse top-level domain (.${tld})`,
      category: 'malicious_url',
      severity: 'medium',
      weight: 18,
      matchedText: `[.]${tld}`,
      explanation: `Low-cost or frequently abused TLDs such as .${tld} are disproportionately used for short-lived phishing sites.`,
    });
    stride.push('spoofing');
    tags.push('malicious_url');
  }

  // Rule 5: URL shortener hiding final destination
  if (URL_SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
    indicators.push({
      id: `${idPrefix}-shortener`,
      ruleName: 'Link shortener obscures destination',
      category: 'malicious_url',
      severity: 'medium',
      weight: 18,
      matchedText: defangUrl(host),
      explanation: 'Shortened links mask the real landing domain until opened, making phishing redirects harder to inspect visually.',
    });
    stride.push('repudiation');
    tags.push('malicious_url');
  }

  // Rule 6: Excessive subdomains
  if (hostParts.length >= 4 && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    indicators.push({
      id: `${idPrefix}-subdomains`,
      ruleName: 'Deeply nested subdomains',
      category: 'malicious_url',
      severity: 'medium',
      weight: 18,
      matchedText: defangUrl(host),
      explanation: 'Attackers insert trusted brand names into left-hand subdomains to distract from the actual registered root domain on the right.',
    });
    stride.push('spoofing');
    tags.push('phishing', 'malicious_url');
  }

  // Rule 7: Brand keyword inside a non-official host or lookalike pattern
  const rootDomain = hostParts.slice(-2).join('.');
  const matchedBrand = BRAND_KEYWORDS.find((brand) => {
    if (!host.includes(brand)) return false;
    // Basic legitimate check: e.g., paypal.com or www.paypal.com
    const isExactRoot =
      rootDomain === `${brand}.com` ||
      rootDomain === `${brand}.org` ||
      rootDomain === `${brand}.net` ||
      rootDomain === `${brand}.co.uk`;
    return !isExactRoot;
  });

  if (matchedBrand) {
    indicators.push({
      id: `${idPrefix}-brand-lookalike`,
      ruleName: `Potential brand lookalike (${matchedBrand})`,
      category: 'phishing',
      severity: 'high',
      weight: 28,
      matchedText: defangUrl(host),
      explanation: `The hostname references "${matchedBrand}" outside its standard primary domain pattern, a strong spoofing heuristic.`,
    });
    stride.push('spoofing');
    tags.push('phishing', 'malicious_url');
  }

  // Rule 8: Punycode / IDN homograph prefix
  if (host.includes('xn--')) {
    indicators.push({
      id: `${idPrefix}-punycode`,
      ruleName: 'Punycode (IDN) hostname detected',
      category: 'phishing',
      severity: 'high',
      weight: 30,
      matchedText: defangUrl(host),
      explanation: 'Internationalized punycode domains (xn--) can render visually identical characters from other alphabets to imitate real brands.',
    });
    stride.push('spoofing');
    tags.push('phishing', 'malicious_url');
  }

  // Rule 9: Sensitive action keywords in path/query
  if (/(login|signin|verify|account|update[-_]?billing|reset[-_]?pass|wallet|secure|confirm)/.test(fullPath)) {
    indicators.push({
      id: `${idPrefix}-path-lure`,
      ruleName: 'Credential or verification path keywords',
      category: 'credential_theft',
      severity: 'medium',
      weight: 14,
      matchedText: defangUrl(u.pathname + (u.search ? '?...' : '')),
      explanation: 'The URL path advertises login, billing, or verification actions frequently seen in credential-harvesting pages.',
    });
    stride.push('information_disclosure');
    tags.push('credential_theft', 'malicious_url');
  }

  // Rule 10: Unusually long URL or hyphen abuse
  const hyphenCount = (host.match(/-/g) ?? []).length;
  if (hyphenCount >= 2 || rawUrl.length > 95) {
    indicators.push({
      id: `${idPrefix}-complexity`,
      ruleName: hyphenCount >= 2 ? 'Multiple hyphens in hostname' : 'Unusually long URL string',
      category: 'malicious_url',
      severity: 'low',
      weight: 10,
      matchedText: defanged.slice(0, 60) + (defanged.length > 60 ? '…' : ''),
      explanation: 'Excessive hyphens or long query strings are commonly used to evade casual inspection and simple blocklists.',
    });
    stride.push('tampering');
    tags.push('malicious_url');
  }

  return { indicators, stride, tags };
}

interface TextRule {
  id: string;
  ruleName: string;
  pattern: RegExp;
  category: ThreatTag;
  severity: 'low' | 'medium' | 'high';
  weight: number;
  stride: StrideCategoryId[];
  explanation: string;
}

const TEXT_RULES: TextRule[] = [
  {
    id: 'urgency-deadline',
    ruleName: 'Urgency & countdown pressure',
    pattern: /\b(urgent|immediately|right now|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|final\s+notice|expires?\s+today|act\s+now|last\s+chance|before\s+they\s+close)\b/i,
    category: 'phishing',
    severity: 'medium',
    weight: 18,
    stride: ['spoofing'],
    explanation: 'Manufactured time pressure discourages careful verification before clicking a link or sending money.',
  },
  {
    id: 'account-threat',
    ruleName: 'Account suspension or lockout threat',
    pattern: /\b(account\s+(?:has\s+been\s+)?(?:suspended|locked|disabled|blocked|restricted|closed)|unusual\s+activity|unauthorized\s+(?:access|login|transaction)|permanent(?:ly)?\s+blocked|card\s+will\s+be\s+blocked)\b/i,
    category: 'phishing',
    severity: 'high',
    weight: 22,
    stride: ['spoofing', 'denial_of_service'],
    explanation: 'Fear-based warnings about frozen accounts or fraud alerts are among the most common social engineering hooks.',
  },
  {
    id: 'credential-otp-request',
    ruleName: 'Credential, PIN, or OTP solicitation',
    pattern: /\b(reply\s+with\s+(?:your\s+)?(?:otp|code|pin|password)|share\s+(?:your\s+)?(?:otp|verification\s+code|pin|password)|confirm\s+your\s+password|enter\s+your\s+(?:card|cvv|pin|password)|verify\s+your\s+identity)\b/i,
    category: 'credential_theft',
    severity: 'high',
    weight: 28,
    stride: ['information_disclosure', 'elevation_of_privilege'],
    explanation: 'Requests asking you to send or re-enter passwords, PINs, or one-time codes indicate direct credential harvesting.',
  },
  {
    id: 'financial-payment-lure',
    ruleName: 'High-risk payment method or fee request',
    pattern: /\b(gift\s*cards?|crypto(?:currency)?\s*(?:wallet|transfer)?|bitcoin|usdt|wire\s+transfer|transfer(?:red)?\s+\$?\d+|release\s+fee|customs\s+fee|processing\s+fee|urgent(?:ly)?\s+need\s+\$?\d+|bank\s+details\s+changed)\b/i,
    category: 'financial_fraud',
    severity: 'high',
    weight: 26,
    stride: ['tampering', 'information_disclosure'],
    explanation: 'Irreversible payment methods such as gift cards, wire transfers, or cryptocurrency are hallmark indicators of fraud.',
  },
  {
    id: 'impersonation-emergency',
    ruleName: 'New-number impersonation cue',
    pattern: /\b(new\s+number|dropped\s+my\s+phone|lost\s+my\s+phone|friend'?s\s+(?:new\s+)?number|do\s+not\s+call\s+this\s+number|can'?t\s+talk\s+right\s+now|hi\s+mom|hi\s+dad)\b/i,
    category: 'whatsapp_impersonation',
    severity: 'high',
    weight: 28,
    stride: ['spoofing', 'repudiation'],
    explanation: 'Scammers frequently impersonate relatives or colleagues using an unrecognized number and discourage voice calls.',
  },
  {
    id: 'prize-reward-hook',
    ruleName: 'Unsolicited prize, lottery, or refund lure',
    pattern: /\b(congratulations|you\s+(?:have\s+)?won|claim\s+your\s+(?:prize|reward|bonus|refund)|selected\s+winner|tax\s+refund\s+pending|guaranteed\s+returns?|free\s+(?:gift|iphone|voucher))\b/i,
    category: 'financial_fraud',
    severity: 'medium',
    weight: 20,
    stride: ['spoofing'],
    explanation: 'Unexpected rewards, refunds, or guaranteed investment returns entice targets to share personal or payment data.',
  },
  {
    id: 'generic-greeting',
    ruleName: 'Generic impersonal greeting',
    pattern: /\b(dear\s+(?:user|customer|valued\s+member|account\s+holder|client)|hello\s+user)\b/i,
    category: 'phishing',
    severity: 'low',
    weight: 10,
    stride: ['spoofing'],
    explanation: 'Bulk phishing templates typically address recipients generically rather than by verified account name.',
  },
  {
    id: 'malicious-attachment-cue',
    ruleName: 'Urgent attachment or app installation prompt',
    pattern: /\b(download\s+the\s+attached|open\s+the\s+attached\s+(?:form|invoice|pdf|file)|enable\s+macros?|install\s+this\s+apk|update\s+app\s+via\s+link)\b/i,
    category: 'phishing',
    severity: 'medium',
    weight: 18,
    stride: ['tampering', 'elevation_of_privilege'],
    explanation: 'Unsolicited attachments, macro documents, or sideloaded APK prompts are frequent malware delivery mechanisms.',
  },
  {
    id: 'delivery-scam-cue',
    ruleName: 'Courier delivery problem lure',
    pattern: /\b(parcel|package|delivery)\s+(?:could\s+not\s+be\s+delivered|held|pending|failed|incomplete\s+address|reschedule\s+delivery)\b/i,
    category: 'smishing',
    severity: 'medium',
    weight: 16,
    stride: ['spoofing'],
    explanation: 'Fake parcel-redelivery messages exploit frequent online shopping to steal card numbers via tiny "fee" forms.',
  },
];

function computeOutcome(score: number): DetectionOutcome {
  if (score >= 45) return 'Potential Scam';
  if (score >= 20) return 'Suspicious';
  return 'Likely Legitimate';
}

function buildSummary(
  outcome: DetectionOutcome,
  indicators: SuspiciousIndicator[],
  category: InputCategory
): string {
  if (indicators.length === 0) {
    return `No common rule-based scam indicators were matched in this ${category} input. Stay cautious and verify unexpected senders independently, as preliminary heuristics cannot guarantee safety or replace a trained ML model.`;
  }
  const highCount = indicators.filter((i) => i.severity === 'high').length;
  if (outcome === 'Potential Scam') {
    return `Preliminary rule-based inspection flagged ${indicators.length} indicator${indicators.length === 1 ? '' : 's'} (${highCount} high-severity) commonly observed in fraudulent ${category} content. Do not interact with links or share sensitive information until verified independently.`;
  }
  if (outcome === 'Suspicious') {
    return `Preliminary rule-based inspection detected ${indicators.length} caution indicator${indicators.length === 1 ? '' : 's'} worth manual review. Confirm the sender and destination domain through an official channel before acting.`;
  }
  return `Only low-weight indicator${indicators.length === 1 ? '' : 's'} appeared (${indicators.length} matched). Treat this result as preliminary until the Python Flask ML backend is connected.`;
}

/**
 * Runs transparent, deterministic client-side rule checks on SMS, WhatsApp, Email, or URL input.
 * Always marks results as preliminary with mlConfidence: null so no fake ML probabilities are shown.
 */
export function runPreliminaryHeuristicScan(
  rawInput: string,
  category: InputCategory,
  options?: { isExample?: boolean; createdAt?: string; referenceCode?: string }
): ScanRecord {
  const redaction = detectAndRedactSensitiveData(rawInput.trim());
  const safeText = redaction.redactedText;

  const allIndicators: SuspiciousIndicator[] = [];
  const allStride: StrideCategoryId[] = [];
  const allTags: ThreatTag[] = [];
  const extractedRawUrls = category === 'URL' ? [rawInput.trim()] : extractUrlsFromText(safeText);
  const extractedUrlsDefanged = extractedRawUrls.map(defangUrl);

  // Category-specific text rules
  if (category !== 'URL') {
    for (const rule of TEXT_RULES) {
      const match = safeText.match(rule.pattern);
      if (match) {
        allIndicators.push({
          id: rule.id,
          ruleName: rule.ruleName,
          category:
            category === 'SMS' && rule.category === 'phishing'
              ? 'smishing'
              : rule.category,
          severity: rule.severity,
          weight: rule.weight,
          matchedText: match[0],
          explanation: rule.explanation,
        });
        allStride.push(...rule.stride);
        allTags.push(rule.category);
        if (category === 'SMS') allTags.push('smishing');
        if (category === 'WhatsApp' && rule.id === 'impersonation-emergency') {
          allTags.push('whatsapp_impersonation');
        }
      }
    }
  }

  // URL structural inspection (without ever opening or fetching URLs)
  extractedRawUrls.slice(0, 5).forEach((urlToken, idx) => {
    const urlResult = analyzeSingleUrl(urlToken, `url-${idx}`);
    allIndicators.push(...urlResult.indicators);
    allStride.push(...urlResult.stride);
    allTags.push(...urlResult.tags);
  });

  // Ensure sensible tag coverage
  const fallbackTags: ThreatTag[] = ['general_hygiene'];
  const finalTags = unique<ThreatTag>(allTags.length > 0 ? allTags : fallbackTags);
  const finalStride = unique(allStride);

  const rawWeightSum = allIndicators.reduce((acc, item) => acc + item.weight, 0);
  const heuristicScore = Math.min(100, rawWeightSum);
  const outcome = computeOutcome(heuristicScore);

  const redactedFieldsCount = redaction.findings.reduce((sum, f) => sum + f.count, 0);
  const defangedPreview =
    category === 'URL' ? defangUrl(safeText) : defangText(safeText);

  return {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    referenceCode: options?.referenceCode ?? createReferenceCode(),
    category,
    content: safeText,
    defangedPreview,
    extractedUrlsDefanged,
    outcome,
    heuristicScore,
    mlConfidence: null, // Explicitly unavailable until Flask ML backend is connected
    indicators: allIndicators.sort((a, b) => b.weight - a.weight),
    summaryExplanation: buildSummary(outcome, allIndicators, category),
    suggestedStride: finalStride,
    threatTags: finalTags,
    source: 'local_heuristic',
    isPreliminary: true,
    isExample: options?.isExample ?? false,
    redactedFieldsCount,
    createdAt: options?.createdAt ?? new Date().toISOString(),
  };
}
