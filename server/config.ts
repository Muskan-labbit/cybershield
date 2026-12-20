import 'dotenv/config';
import path from 'node:path';

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  const num = Number.parseInt(raw ?? '', 10);
  return Number.isFinite(num) && num > 0 ? num : fallback;
}

function parseOptionalFlaskUrl(raw: string | undefined): {
  url: string | null;
  warning: string | null;
} {
  const trimmed = (raw ?? '').trim().replace(/\/+$/, '');
  if (!trimmed) {
    return { url: null, warning: null };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        url: null,
        warning:
          'FLASK_API_URL must start with http:// or https://. Running without the Flask detection backend.',
      };
    }
    return { url: trimmed, warning: null };
  } catch {
    return {
      url: null,
      warning:
        'FLASK_API_URL is not a valid URL. Running without the Flask detection backend.',
    };
  }
}

const projectRoot = process.cwd();
const configuredDbPath = (process.env.DATABASE_PATH ?? '').trim();
const resolvedDbPath = configuredDbPath
  ? path.resolve(projectRoot, configuredDbPath)
  : path.resolve(projectRoot, 'data', 'cybershield.db');

// Confine database file inside project workspace
const safeDbPath = resolvedDbPath.startsWith(projectRoot + path.sep)
  ? resolvedDbPath
  : path.resolve(projectRoot, 'data', 'cybershield.db');

const flaskUrlConfig = parseOptionalFlaskUrl(process.env.FLASK_API_URL);

export const SERVER_CONFIG = {
  port: parsePositiveInt(process.env.PORT, 3000),
  nodeEnv: process.env.NODE_ENV ?? 'development',
  dbPath: safeDbPath,
  /** Optional server-only Python Flask detection service base URL (never exposed to browser) */
  flaskApiUrl: flaskUrlConfig.url,
  flaskConfigWarning: flaskUrlConfig.warning,
  /** Optional server-only shared API key sent to Flask via X-API-Key header */
  flaskApiKey: (process.env.FLASK_API_KEY ?? '').trim() || null,
  flaskTimeoutMs: parsePositiveInt(process.env.FLASK_TIMEOUT_MS, 5000),
  maxMessageLength: 4000,
  maxUrlLength: 2048,
  minMessageLength: 10,
} as const;
