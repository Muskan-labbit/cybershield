import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';
import { SERVER_CONFIG } from '../config.ts';
import type {
  InputCategory,
  RiskLevel,
  StaticIndicator,
  StoredAssessmentRecord,
  StoredScanRecord,
  StrideCategoryId,
  ThreatTag,
} from '../types.ts';

let dbInstance: Database.Database | null = null;

interface ScanRow {
  id: string;
  reference_code: string;
  category: InputCategory;
  content: string;
  defanged_preview: string;
  extracted_urls_json: string;
  outcome: StoredScanRecord['outcome'];
  ml_confidence: number | null;
  heuristic_score: number;
  model_name: string | null;
  indicators_json: string;
  summary_explanation: string;
  suggested_stride_json: string;
  threat_tags_json: string;
  source: 'flask_service';
  is_preliminary: number;
  redacted_fields_count: number;
  created_at: string;
  latest_risk_level: RiskLevel | null;
  latest_dread_score: number | null;
}

interface AssessmentRow {
  id: string;
  scan_id: string | null;
  subject_title: string;
  input_category: InputCategory | 'General';
  stride_json: string;
  dread_damage: number;
  dread_reproducibility: number;
  dread_exploitability: number;
  dread_affected_users: number;
  dread_discoverability: number;
  average_score: number;
  total_score: number;
  risk_level: RiskLevel;
  analyst_notes: string;
  created_at: string;
}

function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function getDatabase(): Database.Database {
  if (dbInstance) return dbInstance;

  const dbDir = path.dirname(SERVER_CONFIG.dbPath);
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }

  const db = new Database(SERVER_CONFIG.dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS scan_records (
      id TEXT PRIMARY KEY,
      reference_code TEXT NOT NULL,
      category TEXT NOT NULL CHECK(category IN ('SMS', 'WhatsApp', 'Email', 'URL')),
      content TEXT NOT NULL,
      defanged_preview TEXT NOT NULL,
      extracted_urls_json TEXT NOT NULL DEFAULT '[]',
      outcome TEXT NOT NULL CHECK(outcome IN ('Potential Scam', 'Suspicious', 'Likely Legitimate')),
      ml_confidence REAL,
      heuristic_score INTEGER NOT NULL DEFAULT 0,
      model_name TEXT,
      indicators_json TEXT NOT NULL DEFAULT '[]',
      summary_explanation TEXT NOT NULL,
      suggested_stride_json TEXT NOT NULL DEFAULT '[]',
      threat_tags_json TEXT NOT NULL DEFAULT '[]',
      source TEXT NOT NULL DEFAULT 'flask_service',
      is_preliminary INTEGER NOT NULL DEFAULT 0,
      redacted_fields_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_scan_records_created_at
      ON scan_records(created_at DESC);

    CREATE INDEX IF NOT EXISTS idx_scan_records_category
      ON scan_records(category);

    CREATE TABLE IF NOT EXISTS threat_assessments (
      id TEXT PRIMARY KEY,
      scan_id TEXT,
      subject_title TEXT NOT NULL,
      input_category TEXT NOT NULL,
      stride_json TEXT NOT NULL DEFAULT '[]',
      dread_damage INTEGER NOT NULL CHECK(dread_damage BETWEEN 1 AND 5),
      dread_reproducibility INTEGER NOT NULL CHECK(dread_reproducibility BETWEEN 1 AND 5),
      dread_exploitability INTEGER NOT NULL CHECK(dread_exploitability BETWEEN 1 AND 5),
      dread_affected_users INTEGER NOT NULL CHECK(dread_affected_users BETWEEN 1 AND 5),
      dread_discoverability INTEGER NOT NULL CHECK(dread_discoverability BETWEEN 1 AND 5),
      average_score REAL NOT NULL,
      total_score INTEGER NOT NULL,
      risk_level TEXT NOT NULL CHECK(risk_level IN ('Low', 'Medium', 'High', 'Critical')),
      analyst_notes TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scan_records(id) ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_threat_assessments_created_at
      ON threat_assessments(created_at DESC);
  `);

  const scanCols = db.prepare(`PRAGMA table_info(scan_records)`).all() as Array<{ name: string }>;
  if (!scanCols.some((c) => c.name === 'heuristic_score')) {
    db.exec(`ALTER TABLE scan_records ADD COLUMN heuristic_score INTEGER NOT NULL DEFAULT 0`);
  }

  dbInstance = db;
  return db;
}

let dbInitError: string | null = null;

export function initializeDatabase(): { ok: boolean; error?: string } {
  try {
    getDatabase();
    dbInitError = null;
    return { ok: true };
  } catch (err) {
    dbInitError =
      err instanceof Error ? err.message : 'Unable to initialize SQLite database.';
    return { ok: false, error: dbInitError };
  }
}

export function getDatabaseInitError(): string | null {
  return dbInitError;
}

export function checkDatabaseHealth(): {
  ok: boolean;
  scanCount: number;
  assessmentCount: number;
  error?: string;
} {
  try {
    const db = getDatabase();
    db.prepare('SELECT 1').get();
    const scanRow = db.prepare('SELECT COUNT(*) as count FROM scan_records').get() as { count: number };
    const assessmentRow = db.prepare('SELECT COUNT(*) as count FROM threat_assessments').get() as { count: number };
    dbInitError = null;
    return {
      ok: true,
      scanCount: scanRow.count,
      assessmentCount: assessmentRow.count,
    };
  } catch (err) {
    const message =
      err instanceof Error ? err.message : 'SQLite database is unavailable.';
    dbInitError = message;
    return { ok: false, scanCount: 0, assessmentCount: 0, error: message };
  }
}

function mapScanRow(row: ScanRow): StoredScanRecord {
  return {
    id: row.id,
    referenceCode: row.reference_code,
    category: row.category,
    content: row.content,
    defangedPreview: row.defanged_preview,
    extractedUrlsDefanged: safeJsonParse<string[]>(row.extracted_urls_json, []),
    outcome: row.outcome,
    mlConfidence: row.ml_confidence,
    heuristicScore: row.heuristic_score ?? 0,
    modelName: row.model_name,
    indicators: safeJsonParse<StaticIndicator[]>(row.indicators_json, []),
    summaryExplanation: row.summary_explanation,
    suggestedStride: safeJsonParse<StrideCategoryId[]>(row.suggested_stride_json, []),
    threatTags: safeJsonParse<ThreatTag[]>(row.threat_tags_json, []),
    source: row.source,
    isPreliminary: row.is_preliminary === 1,
    redactedFieldsCount: row.redacted_fields_count,
    latestRiskLevel: row.latest_risk_level ?? undefined,
    latestDreadScore: row.latest_dread_score ?? undefined,
    createdAt: row.created_at,
  };
}

function mapAssessmentRow(row: AssessmentRow): StoredAssessmentRecord {
  return {
    id: row.id,
    scanId: row.scan_id,
    subjectTitle: row.subject_title,
    inputCategory: row.input_category,
    strideCategories: safeJsonParse<StrideCategoryId[]>(row.stride_json, []),
    dread: {
      damage: row.dread_damage,
      reproducibility: row.dread_reproducibility,
      exploitability: row.dread_exploitability,
      affectedUsers: row.dread_affected_users,
      discoverability: row.dread_discoverability,
    },
    averageScore: row.average_score,
    totalScore: row.total_score,
    riskLevel: row.risk_level,
    analystNotes: row.analyst_notes,
    createdAt: row.created_at,
  };
}

export function insertScanRecord(record: StoredScanRecord): void {
  const db = getDatabase();
  const stmt = db.prepare(`
    INSERT INTO scan_records (
      id,
      reference_code,
      category,
      content,
      defanged_preview,
      extracted_urls_json,
      outcome,
      ml_confidence,
      heuristic_score,
      model_name,
      indicators_json,
      summary_explanation,
      suggested_stride_json,
      threat_tags_json,
      source,
      is_preliminary,
      redacted_fields_count,
      created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  stmt.run(
    record.id,
    record.referenceCode,
    record.category,
    record.content,
    record.defangedPreview,
    JSON.stringify(record.extractedUrlsDefanged),
    record.outcome,
    record.mlConfidence,
    Math.round(record.heuristicScore ?? 0),
    record.modelName,
    JSON.stringify(record.indicators),
    record.summaryExplanation,
    JSON.stringify(record.suggestedStride),
    JSON.stringify(record.threatTags),
    record.source,
    record.isPreliminary ? 1 : 0,
    record.redactedFieldsCount,
    record.createdAt
  );
}

export function listScanRecords(options: {
  limit: number;
  offset: number;
  category?: InputCategory;
}): { items: StoredScanRecord[]; total: number } {
  const db = getDatabase();

  const whereClause = options.category ? 'WHERE s.category = ?' : '';
  const countParams = options.category ? [options.category] : [];
  const totalRow = db
    .prepare(`SELECT COUNT(*) as count FROM scan_records s ${whereClause}`)
    .get(...countParams) as { count: number };

  const query = `
    SELECT
      s.*,
      (
        SELECT a.risk_level FROM threat_assessments a
        WHERE a.scan_id = s.id
        ORDER BY a.created_at DESC
        LIMIT 1
      ) AS latest_risk_level,
      (
        SELECT a.average_score FROM threat_assessments a
        WHERE a.scan_id = s.id
        ORDER BY a.created_at DESC
        LIMIT 1
      ) AS latest_dread_score
    FROM scan_records s
    ${whereClause}
    ORDER BY s.created_at DESC
    LIMIT ? OFFSET ?
  `;

  const queryParams = options.category
    ? [options.category, options.limit, options.offset]
    : [options.limit, options.offset];

  const rows = db.prepare(query).all(...queryParams) as ScanRow[];
  return {
    items: rows.map(mapScanRow),
    total: totalRow.count,
  };
}

export function deleteScanRecordById(id: string): boolean {
  const db = getDatabase();
  const result = db.prepare('DELETE FROM scan_records WHERE id = ?').run(id);
  return result.changes > 0;
}

export function insertAssessmentRecord(record: StoredAssessmentRecord): void {
  const db = getDatabase();
  // Verify referenced scan_id exists in SQLite; store null if referencing a client-only example
  let validScanId: string | null = null;
  if (record.scanId) {
    const exists = db
      .prepare('SELECT id FROM scan_records WHERE id = ?')
      .get(record.scanId) as { id: string } | undefined;
    validScanId = exists ? exists.id : null;
  }

  db.prepare(`
    INSERT INTO threat_assessments (
      id,
      scan_id,
      subject_title,
      input_category,
      stride_json,
      dread_damage,
      dread_reproducibility,
      dread_exploitability,
      dread_affected_users,
      dread_discoverability,
      average_score,
      total_score,
      risk_level,
      analyst_notes,
      created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    record.id,
    validScanId,
    record.subjectTitle,
    record.inputCategory,
    JSON.stringify(record.strideCategories),
    record.dread.damage,
    record.dread.reproducibility,
    record.dread.exploitability,
    record.dread.affectedUsers,
    record.dread.discoverability,
    record.averageScore,
    record.totalScore,
    record.riskLevel,
    record.analystNotes,
    record.createdAt
  );
}

export function listAssessmentRecords(limit = 100): StoredAssessmentRecord[] {
  const db = getDatabase();
  const rows = db
    .prepare('SELECT * FROM threat_assessments ORDER BY created_at DESC LIMIT ?')
    .all(limit) as AssessmentRow[];
  return rows.map(mapAssessmentRow);
}

export function deleteAssessmentRecordById(id: string): boolean {
  const db = getDatabase();
  const result = db.prepare('DELETE FROM threat_assessments WHERE id = ?').run(id);
  return result.changes > 0;
}
