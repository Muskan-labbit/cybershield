import type { RedactionReport } from '../types/cybershield';

const URL_EXTRACT_REGEX =
  /\b(?:https?:\/\/|www\.)[^\s<>"')\]}]+|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:com|net|org|edu|gov|io|co|uk|de|xyz|top|tk|ml|ga|cf|gq|click|info|biz|zip|mov|shop|online|site|link|support|secure|verify|live|cc|ru|cn|info)(?:\/[^\s<>"')\]}]*)?/gi;

/**
 * Defang a URL or domain so it cannot be accidentally clicked or executed.
 * Example: https://paypal-secure.xyz/login -> hxxps://paypal-secure[.]xyz/login
 */
export function defangUrl(raw: string): string {
  return raw
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^ftp:\/\//i, 'fxp://')
    .replace(/\./g, '[.]');
}

/**
 * Defang any URLs embedded inside a message string while preserving readability.
 */
export function defangText(text: string): string {
  return text.replace(URL_EXTRACT_REGEX, (match) => defangUrl(match));
}

/**
 * Extract unique URLs or domain-like tokens from text without opening them.
 */
export function extractUrlsFromText(text: string): string[] {
  const matches = text.match(URL_EXTRACT_REGEX) ?? [];
  const unique = new Set<string>();
  for (const m of matches) {
    const cleaned = m.replace(/[.,;:!?)]+$/, '');
    if (cleaned.length >= 4 && !/@/.test(cleaned.split('/')[0])) {
      unique.add(cleaned);
    }
  }
  return Array.from(unique);
}

/**
 * Basic syntax check for URL input mode. Never performs network requests or navigation.
 */
export function parseUrlSafely(raw: string): { valid: boolean; url?: URL; normalized: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, normalized: '', error: 'Please enter a URL to inspect.' };
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, normalized: trimmed, error: 'URLs cannot contain spaces. Switch input type to SMS, WhatsApp, or Email for full messages.' };
  }
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const candidate = hasScheme ? trimmed : `http://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    if (!['http:', 'https:', 'ftp:'].includes(parsed.protocol)) {
      return {
        valid: false,
        normalized: trimmed,
        error: `Unsupported URL scheme "${parsed.protocol}". Only http, https, and ftp syntax are analyzed.`,
      };
    }
    if (!parsed.hostname || (!parsed.hostname.includes('.') && !/^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname))) {
      return {
        valid: false,
        normalized: trimmed,
        error: 'Enter a complete domain or IPv4 address (for example, example-domain.com/login).',
      };
    }
    return { valid: true, url: parsed, normalized: candidate };
  } catch {
    return {
      valid: false,
      normalized: trimmed,
      error: 'Invalid URL format. Check for typos or remove surrounding text.',
    };
  }
}

/**
 * Detects potential OTPs, passwords, payment card sequences, or SSN-like strings
 * and redacts them before anything is persisted locally or sent to a backend.
 */
export function detectAndRedactSensitiveData(input: string): RedactionReport {
  let redacted = input;
  const findings: RedactionReport['findings'] = [];

  // 1. Password key-value disclosures (e.g., "password: secret123", "passcode=1234")
  const passwordRegex = /\b(password|passwd|passcode|pwd|pin(?:\s+code)?)\s*[:=]\s*["']?([^\s"',;]{3,})["']?/gi;
  let pwdCount = 0;
  redacted = redacted.replace(passwordRegex, (_, label: string) => {
    pwdCount += 1;
    return `${label}: [REDACTED_SECRET]`;
  });
  if (pwdCount > 0) {
    findings.push({ type: 'Password Pattern', count: pwdCount });
  }

  // 2. OTP / verification code mentions paired with 4–8 digit codes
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

  // 3. Payment card-like 13–19 digit sequences (spaced or hyphenated)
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

  // 4. US SSN-like patterns
  const ssnRegex = /\b\d{3}-\d{2}-\d{4}\b/g;
  let ssnCount = 0;
  redacted = redacted.replace(ssnRegex, () => {
    ssnCount += 1;
    return '[REDACTED_ID]';
  });
  if (ssnCount > 0) {
    findings.push({ type: 'ID / SSN Pattern', count: ssnCount });
  }

  return {
    hasSensitiveData: findings.length > 0,
    findings,
    redactedText: redacted,
  };
}

/**
 * Neutralize spreadsheet formula injection when exporting CSV files.
 */
export function escapeCsvCell(value: string | number | null | undefined): string {
  const str = value == null ? '' : String(value);
  const formulaSafe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${formulaSafe.replace(/"/g, '""')}"`;
}

export function formatShortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatFullDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}
