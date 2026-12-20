import type {
  ChannelAnalysisFeatures,
  StaticIndicator,
  StrideCategoryId,
  ThreatTag,
} from '../types.ts';
import { defangUrl, parseUrlSyntax, redactSensitiveData } from '../utils/sanitization.ts';

const SUSPICIOUS_TLDS = [
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'zip', 'mov',
  'shop', 'online', 'site', 'link', 'info', 'biz', 'cc', 'ru', 'cn',
];

const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly',
  'goo.gl', 'shorturl.at', 'ow.ly', 'tiny.cc',
];

const BRAND_KEYWORDS = [
  'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix', 'dhl',
  'fedex', 'ups', 'usps', 'chase', 'hsbc', 'barclays', 'binance',
  'coinbase', 'whatsapp', 'instagram', 'facebook', 'bank',
];

/**
 * Inspects a single URL strictly in-memory for structural phishing signals.
 * Does NOT open, resolve, or perform any network requests against the URL.
 */
export function extractUrlIndicators(
  rawUrl: string,
  idPrefix = 'url-0'
): {
  valid: boolean;
  indicators: StaticIndicator[];
  stride: StrideCategoryId[];
  tags: ThreatTag[];
  host?: string;
  protocol?: string;
  subdomainCount?: number;
} {
  const parsedResult = parseUrlSyntax(rawUrl);
  if (!parsedResult.valid || !parsedResult.url) {
    return { valid: false, indicators: [], stride: [], tags: [] };
  }

  const u = parsedResult.url;
  const host = u.hostname.toLowerCase();
  const fullPath = `${u.pathname}${u.search}`.toLowerCase();
  const hostParts = host.split('.').filter(Boolean);
  const tld = hostParts[hostParts.length - 1] ?? '';
  const defanged = defangUrl(rawUrl);
  const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);

  const indicators: StaticIndicator[] = [];
  const stride: StrideCategoryId[] = [];
  const tags: ThreatTag[] = [];

  if (u.protocol === 'http:') {
    indicators.push({
      id: `${idPrefix}-http`,
      ruleName: 'Unencrypted HTTP scheme',
      category: 'malicious_url',
      severity: 'low',
      matchedText: defanged,
      explanation: 'Uses plain HTTP rather than TLS-encrypted HTTPS.',
    });
    stride.push('information_disclosure', 'tampering');
    tags.push('malicious_url');
  }

  if (isIpv4) {
    indicators.push({
      id: `${idPrefix}-ip-host`,
      ruleName: 'IPv4 address used as hostname',
      category: 'malicious_url',
      severity: 'high',
      matchedText: defangUrl(host),
      explanation: 'Raw IPv4 hostnames bypass normal domain identity signals.',
    });
    stride.push('spoofing');
    tags.push('malicious_url', 'phishing');
  }

  if (rawUrl.includes('@')) {
    indicators.push({
      id: `${idPrefix}-at-symbol`,
      ruleName: 'Embedded "@" authority character',
      category: 'malicious_url',
      severity: 'high',
      matchedText: defanged,
      explanation: 'Text before "@" can obscure the true destination host.',
    });
    stride.push('spoofing', 'tampering');
    tags.push('malicious_url', 'phishing');
  }

  if (SUSPICIOUS_TLDS.includes(tld)) {
    indicators.push({
      id: `${idPrefix}-tld`,
      ruleName: `High-abuse top-level domain (.${tld})`,
      category: 'malicious_url',
      severity: 'medium',
      matchedText: `[.]${tld}`,
      explanation: `Domain ends in .${tld}, a TLD frequently abused in short-lived phishing campaigns.`,
    });
    stride.push('spoofing');
    tags.push('malicious_url');
  }

  if (URL_SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
    indicators.push({
      id: `${idPrefix}-shortener`,
      ruleName: 'URL shortener hides final destination',
      category: 'malicious_url',
      severity: 'medium',
      matchedText: defangUrl(host),
      explanation: 'Shortened links mask the destination domain until followed.',
    });
    stride.push('repudiation');
    tags.push('malicious_url');
  }

  if (hostParts.length >= 4 && !isIpv4) {
    indicators.push({
      id: `${idPrefix}-subdomains`,
      ruleName: 'Deeply nested subdomains',
      category: 'malicious_url',
      severity: 'medium',
      matchedText: defangUrl(host),
      explanation: 'Multiple subdomains can hide the registered root domain on the right.',
    });
    stride.push('spoofing');
    tags.push('phishing', 'malicious_url');
  }

  const rootDomain = hostParts.slice(-2).join('.');
  const matchedBrand = BRAND_KEYWORDS.find((brand) => {
    if (!host.includes(brand)) return false;
    return !(
      rootDomain === `${brand}.com` ||
      rootDomain === `${brand}.org` ||
      rootDomain === `${brand}.net` ||
      rootDomain === `${brand}.co.uk`
    );
  });

  if (matchedBrand) {
    indicators.push({
      id: `${idPrefix}-brand-lookalike`,
      ruleName: `Potential brand lookalike (${matchedBrand})`,
      category: 'phishing',
      severity: 'high',
      matchedText: defangUrl(host),
      explanation: `Hostname includes "${matchedBrand}" outside its expected primary domain.`,
    });
    stride.push('spoofing');
    tags.push('phishing', 'malicious_url');
  }

  if (host.includes('xn--')) {
    indicators.push({
      id: `${idPrefix}-punycode`,
      ruleName: 'Punycode (IDN) hostname detected',
      category: 'phishing',
      severity: 'high',
      matchedText: defangUrl(host),
      explanation: 'Punycode hostnames can disguise homograph characters as trusted brands.',
    });
    stride.push('spoofing');
    tags.push('phishing', 'malicious_url');
  }

  if (/(login|signin|verify|account|update[-_]?billing|reset[-_]?pass|wallet|secure|confirm)/.test(fullPath)) {
    indicators.push({
      id: `${idPrefix}-path-lure`,
      ruleName: 'Account or credential path keywords',
      category: 'credential_theft',
      severity: 'medium',
      matchedText: defangUrl(u.pathname + (u.search ? '?...' : '')),
      explanation: 'Path references login, billing, or verification workflows.',
    });
    stride.push('information_disclosure');
    tags.push('credential_theft', 'malicious_url');
  }

  const hyphenCount = (host.match(/-/g) ?? []).length;
  if (hyphenCount >= 2 || rawUrl.length > 95) {
    indicators.push({
      id: `${idPrefix}-complexity`,
      ruleName: hyphenCount >= 2 ? 'Multiple hyphens in hostname' : 'Unusually long URL string',
      category: 'malicious_url',
      severity: 'low',
      matchedText: defanged.slice(0, 60) + (defanged.length > 60 ? '…' : ''),
      explanation: 'Complex hostnames or long query strings often obscure malicious targets.',
    });
    stride.push('tampering');
    tags.push('malicious_url');
  }

  return {
    valid: true,
    indicators,
    stride,
    tags,
    host,
    protocol: u.protocol,
    subdomainCount: Math.max(0, hostParts.length - 2),
  };
}

/**
 * Dedicated URL preprocessing & static analysis service.
 * Returns factual structural features ready to send to the Python Flask detection service.
 */
export function analyzeUrlInput(rawInput: string): ChannelAnalysisFeatures {
  const redaction = redactSensitiveData(rawInput.trim());
  const defanged = defangUrl(redaction.redactedText);
  const extracted = extractUrlIndicators(redaction.redactedText, 'url-0');

  return {
    inputType: 'URL',
    analyzerModule: 'urlAnalysis',
    sanitizedText: redaction.redactedText,
    defangedPreview: defanged,
    extractedUrlsDefanged: [defanged],
    redactedFieldsCount: redaction.totalRedactedCount,
    redactionFindings: redaction.findings,
    indicators: extracted.indicators,
    suggestedStride: Array.from(new Set(extracted.stride)),
    threatTags: Array.from(
      new Set<ThreatTag>(extracted.tags.length > 0 ? extracted.tags : ['general_hygiene'])
    ),
    metadata: {
      urlLength: rawInput.trim().length,
      protocol: extracted.protocol ?? 'unknown',
      subdomainCount: extracted.subdomainCount ?? 0,
      staticFeatureCount: extracted.indicators.length,
    },
  };
}
