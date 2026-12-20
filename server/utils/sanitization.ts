import type { RedactionFinding, RedactionResult } from '../types.ts';

const URL_EXTRACT_REGEX =
  /\b(?:https?:\/\/|www\.)[^\s<>"')\]}]+|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:com|net|org|edu|gov|io|co|uk|de|xyz|top|tk|ml|ga|cf|gq|click|info|biz|zip|mov|shop|online|site|link|support|secure|verify|live|cc|ru|cn)(?:\/[^\s<>"')\]}]*)?/gi;

export function defangUrl(raw: string): string {
  return raw
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^ftp:\/\//i, 'fxp://')
    .replace(/\./g, '[.]');
}

export function defangText(text: string): string {
  return text.replace(URL_EXTRACT_REGEX, (match) => defangUrl(match));
}

export function extractUrlsFromText(text: string): string[] {
  const matches = text.match(URL_EXTRACT_REGEX) ?? [];
  const unique = new Set<string>();
  for (const rawMatch of matches) {
    const cleaned = rawMatch.replace(/[.,;:!?)]+$/, '');
    if (cleaned.length >= 4 && !/@/.test(cleaned.split('/')[0])) {
      unique.add(cleaned);
    }
  }
  return Array.from(unique);
}

/**
 * Validates URL syntax purely in-memory. Never executes or fetches the URL.
 */
export function parseUrlSyntax(raw: string): {
  valid: boolean;
  url?: URL;
  normalized: string;
  error?: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, normalized: '', error: 'URL input cannot be empty.' };
  }
  if (/\s/.test(trimmed)) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'URLs cannot contain whitespace. Use SMS, WhatsApp, or Email for message text.',
    };
  }
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const candidate = hasScheme ? trimmed : `http://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    if (!['http:', 'https:', 'ftp:'].includes(parsed.protocol)) {
      return {
        valid: false,
        normalized: trimmed,
        error: `Unsupported URL scheme "${parsed.protocol}". Only http, https, and ftp are accepted.`,
      };
    }
    const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname);
    if (!parsed.hostname || (!parsed.hostname.includes('.') && !isIpv4)) {
      return {
        valid: false,
        normalized: trimmed,
        error: 'Enter a complete domain or IPv4 address.',
      };
    }
    return { valid: true, url: parsed, normalized: candidate };
  } catch {
    return {
      valid: false,
      normalized: trimmed,
      error: 'Malformed URL syntax.',
    };
  }
}

/**
 * Redacts potential passwords, OTPs, payment cards, and SSN-like IDs before persistence
 * or transmission to the Python Flask detection service.
 */
export function redactSensitiveData(input: string): RedactionResult {
  let redacted = input;
  const findings: RedactionFinding[] = [];

  const passwordRegex =
    /\b(password|passwd|passcode|pwd|pin(?:\s+code)?)\s*[:=]\s*["']?([^\s"',;]{3,})["']?/gi;
  let pwdCount = 0;
  redacted = redacted.replace(passwordRegex, (_, label: string) => {
    pwdCount += 1;
    return `${label}: [REDACTED_SECRET]`;
  });
  if (pwdCount > 0) {
    findings.push({ type: 'Password Pattern', count: pwdCount });
  }

  const otpRegex =
    /\b((?:otp|one[- ]time(?:\s+pass(?:code|word))?|verification\s+code|security\s+code|auth(?:entication)?\s+code|2fa\s+code)[^\d\n]{0,28})(\d{4,8})\b/gi;
  let otpCount = 0;
  redacted = redacted.replace(otpRegex, (_, prefix: string) => {
    otpCount += 1;
    return `${prefix}[REDACTED_OTP]`;
  });
  if (otpCount > 0) {
    findings.push({ type: 'OTP / Verification Code', count: otpCount });
  }

  const cardRegex = /\b(?:\d[ -]*?){13,19}\b/g;
  let cardCount = 0;
  redacted = redacted.replace(cardRegex, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19) {
      cardCount += 1;
      return '[REDACTED_CARD_NUMBER]';
    }
    return match;
  });
  if (cardCount > 0) {
    findings.push({ type: 'Card-like Number', count: cardCount });
  }

  const ssnRegex = /\b\d{3}-\d{2}-\d{4}\b/g;
  let ssnCount = 0;
  redacted = redacted.replace(ssnRegex, () => {
    ssnCount += 1;
    return '[REDACTED_ID]';
  });
  if (ssnCount > 0) {
    findings.push({ type: 'ID / SSN Pattern', count: ssnCount });
  }

  const totalRedactedCount = findings.reduce((sum, f) => sum + f.count, 0);

  return {
    hasSensitiveData: findings.length > 0,
    findings,
    redactedText: redacted,
    totalRedactedCount,
  };
}
