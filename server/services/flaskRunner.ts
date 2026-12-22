import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { SERVER_CONFIG } from '../config.ts';

const DEFAULT_FLASK_PORT = Number.parseInt(process.env.FLASK_PORT ?? '5000', 10) || 5000;
const START_COOLDOWN_MS = 4000;

let flaskProcess: ChildProcess | null = null;
let managedFlaskUrl: string | null = null;
let shutdownHookRegistered = false;
let inFlightStart: Promise<FlaskStartResult> | null = null;
let lastStartAttemptAt = 0;
let lastDiagnosticMessage: string | null = null;

export interface FlaskStartResult {
  started: boolean;
  url: string | null;
  message: string;
}

/**
 * Checks whether a URL targets local loopback so we can auto-start the bundled
 * Python Flask microservice even when FLASK_API_URL is explicitly set to
 * http://127.0.0.1:5000 or http://localhost:5000.
 */
export function isLocalLoopbackUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  } catch {
    return false;
  }
}

export function shouldManageLocalFlask(): boolean {
  if (!SERVER_CONFIG.flaskApiUrl) {
    return !SERVER_CONFIG.flaskConfigWarning;
  }
  return isLocalLoopbackUrl(SERVER_CONFIG.flaskApiUrl);
}

function getLocalTarget(): { url: string; port: number } {
  if (SERVER_CONFIG.flaskApiUrl && isLocalLoopbackUrl(SERVER_CONFIG.flaskApiUrl)) {
    const parsed = new URL(SERVER_CONFIG.flaskApiUrl);
    const port = Number.parseInt(parsed.port || '5000', 10) || 5000;
    return { url: SERVER_CONFIG.flaskApiUrl, port };
  }
  return {
    url: `http://127.0.0.1:${DEFAULT_FLASK_PORT}`,
    port: DEFAULT_FLASK_PORT,
  };
}

export function getActiveFlaskUrl(): string | null {
  return SERVER_CONFIG.flaskApiUrl ?? managedFlaskUrl;
}

export function getFlaskRunnerDiagnostic(): string | null {
  return lastDiagnosticMessage;
}

function recordDiagnostic(msg: string): void {
  lastDiagnosticMessage = msg.slice(0, 300);
}

async function isFlaskHealthy(url: string): Promise<boolean> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 1200);
  try {
    const res = await fetch(`${url}/health`, {
      method: 'GET',
      signal: controller.signal,
    });
    clearTimeout(timeout);
    if (!res.ok) return false;
    const data = (await res.json()) as { service?: string };
    return data.service === 'cybershield-flask-service';
  } catch {
    clearTimeout(timeout);
    return false;
  }
}

export function stopManagedFlaskService(): void {
  if (!flaskProcess) return;
  const proc = flaskProcess;
  flaskProcess = null;
  try {
    proc.kill('SIGTERM');
  } catch {
    // Ignore already exited processes
  }
}

function registerShutdownHooks(): void {
  if (shutdownHookRegistered) return;
  shutdownHookRegistered = true;

  const cleanup = () => stopManagedFlaskService();
  process.once('SIGINT', () => {
    cleanup();
    process.exit(0);
  });
  process.once('SIGTERM', () => {
    cleanup();
    process.exit(0);
  });
  process.once('exit', cleanup);
}

async function startLocalFlaskInternal(): Promise<FlaskStartResult> {
  if (SERVER_CONFIG.flaskApiUrl && !isLocalLoopbackUrl(SERVER_CONFIG.flaskApiUrl)) {
    return {
      started: false,
      url: SERVER_CONFIG.flaskApiUrl,
      message: 'Using configured external FLASK_API_URL.',
    };
  }

  if (SERVER_CONFIG.flaskConfigWarning) {
    recordDiagnostic(SERVER_CONFIG.flaskConfigWarning);
    return {
      started: false,
      url: null,
      message: SERVER_CONFIG.flaskConfigWarning,
    };
  }

  if ((process.env.AUTO_START_FLASK ?? 'true').toLowerCase() === 'false') {
    const msg = 'AUTO_START_FLASK is disabled.';
    recordDiagnostic(msg);
    return {
      started: false,
      url: SERVER_CONFIG.flaskApiUrl ?? null,
      message: msg,
    };
  }

  const target = getLocalTarget();

  // Reuse if a local CyberShield Flask instance is already listening on the target loopback port
  if (await isFlaskHealthy(target.url)) {
    managedFlaskUrl = target.url;
    lastDiagnosticMessage = null;
    return {
      started: false,
      url: target.url,
      message: `Connected to running local Flask service at ${target.url}.`,
    };
  }

  const projectRoot = process.cwd();
  const appScript = path.resolve(projectRoot, 'flask_service', 'app.py');
  
const venvPython = path.resolve(
  projectRoot,
  'flask_service',
  '.venv',
  process.platform === 'win32'
    ? 'Scripts'
    : 'bin',
  process.platform === 'win32'
    ? 'python.exe'
    : 'python'
);


  if (!fs.existsSync(appScript) || !fs.existsSync(venvPython)) {
    const msg =
      'Local Flask virtual environment not found (flask_service/.venv). Start Flask manually or set FLASK_API_URL.';
    recordDiagnostic(msg);
    return { started: false, url: null, message: msg };
  }

  if (flaskProcess && flaskProcess.exitCode === null) {
    stopManagedFlaskService();
  }

  registerShutdownHooks();
  lastStartAttemptAt = Date.now();
  lastDiagnosticMessage = null;

  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    PORT: String(target.port),
    FLASK_DEBUG: 'false',
    PYTHONUNBUFFERED: '1',
    // Forward optional server-side API key so X-API-Key matches (never exposed to browser)
    ...(SERVER_CONFIG.flaskApiKey ? { FLASK_API_KEY: SERVER_CONFIG.flaskApiKey } : {}),
  };
  delete childEnv.WERKZEUG_RUN_MAIN;

  const stderrLines: string[] = [];
  let spawnError: string | null = null;

  let child: ChildProcess;
  try {
    child = spawn(venvPython, [appScript], {
      cwd: path.resolve(projectRoot, 'flask_service'),
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: false,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to spawn Python Flask process.';
    recordDiagnostic(`Spawn error: ${msg}`);
    return { started: false, url: null, message: `Unable to start Flask service: ${msg}` };
  }

  flaskProcess = child;
  managedFlaskUrl = target.url;

  child.on('error', (err) => {
    spawnError = err.message;
    recordDiagnostic(`Flask process error: ${err.message}`);
    if (flaskProcess === child) {
      flaskProcess = null;
      managedFlaskUrl = null;
    }
  });

  child.stdout?.on('data', (chunk: Buffer) => {
    const line = chunk.toString().trim();
    if (line) console.log(`[flask] ${line}`);
  });

  child.stderr?.on('data', (chunk: Buffer) => {
    const text = chunk.toString().trim();
    if (!text) return;
    for (const line of text.split(/\r?\n/)) {
      const clean = line.trim();
      if (!clean || clean.includes('GET /health')) continue;
      stderrLines.push(clean);
      if (stderrLines.length > 6) stderrLines.shift();
      console.warn(`[flask] ${clean}`);
    }
  });

  child.once('exit', (code, signal) => {
    if (flaskProcess === child) {
      flaskProcess = null;
    }
    if (code !== 0 && code !== null) {
      const tail = stderrLines.length > 0 ? ` (${stderrLines[stderrLines.length - 1]})` : '';
      const msg = `Flask exited with code ${code}${tail}`;
      recordDiagnostic(msg);
      console.warn(`[flask] ${msg}`);
    } else if (signal) {
      recordDiagnostic(`Flask terminated by signal ${signal}`);
    }
  });

  // Poll up to 8 seconds for /health readiness
  for (let attempt = 0; attempt < 40; attempt += 1) {
    if (!flaskProcess || spawnError) {
      managedFlaskUrl = null;
      const tail = stderrLines.length > 0 ? ` Details: ${stderrLines[stderrLines.length - 1]}` : '';
      const msg = spawnError
        ? `Local Python Flask microservice failed to spawn: ${spawnError}`
        : `Local Python Flask microservice exited before becoming healthy.${tail}`;
      recordDiagnostic(msg);
      return { started: false, url: null, message: msg };
    }
    if (await isFlaskHealthy(target.url)) {
      lastDiagnosticMessage = null;
      return {
        started: true,
        url: target.url,
        message: `Local Python Flask microservice running at ${target.url}.`,
      };
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }

  const msg = `Local Python Flask microservice did not respond on ${target.url} within 8 seconds.`;
  recordDiagnostic(msg);
  return {
    started: false,
    url: target.url,
    message: msg,
  };
}

/**
 * Starts the local Python Flask microservice automatically when FLASK_API_URL is unset
 * or points to a local loopback URL (127.0.0.1 / localhost) and flask_service/.venv exists.
 * Single-flight with cooldown so health/analyze requests can safely ensure it is running.
 * Never throws or crashes Node.js if Python or Flask is unavailable.
 */
export async function ensureLocalFlaskService(options?: {
  allowRetry?: boolean;
}): Promise<FlaskStartResult> {
  if (!shouldManageLocalFlask()) {
    return {
      started: false,
      url: SERVER_CONFIG.flaskApiUrl,
      message: SERVER_CONFIG.flaskConfigWarning ?? 'Using configured external FLASK_API_URL.',
    };
  }

  if (inFlightStart) {
    return inFlightStart;
  }

  const allowRetry = options?.allowRetry ?? false;
  if (allowRetry && lastStartAttemptAt > 0 && Date.now() - lastStartAttemptAt < START_COOLDOWN_MS) {
    return {
      started: false,
      url: getActiveFlaskUrl(),
      message: lastDiagnosticMessage ?? 'Flask service startup is in cooldown.',
    };
  }

  inFlightStart = startLocalFlaskInternal().finally(() => {
    inFlightStart = null;
  });
  return inFlightStart;
}
