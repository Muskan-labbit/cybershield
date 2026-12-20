import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { SERVER_CONFIG } from '../config.ts';
import {
  checkDatabaseHealth,
  deleteAssessmentRecordById,
  deleteScanRecordById,
  insertAssessmentRecord,
  insertScanRecord,
  listAssessmentRecords,
  listScanRecords,
} from '../db/database.ts';
import { analyzeEmailInput } from '../services/emailAnalysis.ts';
import {
  checkFlaskServiceHealth,
  requestFlaskDetection,
} from '../services/flaskClient.ts';
import { getActiveFlaskUrl } from '../services/flaskRunner.ts';
import { analyzeMessageInput } from '../services/messageAnalysis.ts';
import { analyzeUrlInput } from '../services/urlAnalysis.ts';
import type {
  ChannelAnalysisFeatures,
  InputCategory,
  RiskLevel,
  StoredAssessmentRecord,
  StoredScanRecord,
} from '../types.ts';
import { parseUrlSyntax } from '../utils/sanitization.ts';

export const apiRouter = Router();

const INPUT_TYPE_MAP: Record<string, InputCategory> = {
  sms: 'SMS',
  whatsapp: 'WhatsApp',
  email: 'Email',
  url: 'URL',
};

const analyzeRequestSchema = z.object({
  input_type: z
    .string()
    .trim()
    .min(1, 'input_type is required.')
    .refine((val) => Object.prototype.hasOwnProperty.call(INPUT_TYPE_MAP, val.toLowerCase()), {
      message: 'input_type must be one of: SMS, WhatsApp, Email, URL.',
    })
    .transform((val) => INPUT_TYPE_MAP[val.toLowerCase()]),
  input_text: z
    .string({ message: 'input_text must be a string.' })
    .transform((val) => val.trim())
    .refine((val) => val.length > 0, {
      message: 'input_text cannot be empty.',
    }),
});

const historyQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).max(10000).default(0),
  input_type: z
    .string()
    .optional()
    .transform((val) => {
      if (!val || val.toLowerCase() === 'all') return undefined;
      return INPUT_TYPE_MAP[val.toLowerCase()];
    }),
});

const strideIdSchema = z.enum([
  'spoofing',
  'tampering',
  'repudiation',
  'information_disclosure',
  'denial_of_service',
  'elevation_of_privilege',
]);

const createAssessmentSchema = z.object({
  scanId: z.string().max(120).nullable().optional(),
  subjectTitle: z.string().trim().min(1).max(160),
  inputCategory: z.enum(['SMS', 'WhatsApp', 'Email', 'URL', 'General']),
  strideCategories: z.array(strideIdSchema).min(1).max(6),
  dread: z.object({
    damage: z.number().int().min(1).max(5),
    reproducibility: z.number().int().min(1).max(5),
    exploitability: z.number().int().min(1).max(5),
    affectedUsers: z.number().int().min(1).max(5),
    discoverability: z.number().int().min(1).max(5),
  }),
  analystNotes: z.string().max(2000).optional().default(''),
});

function classifyDreadRisk(average: number): RiskLevel {
  if (average >= 4.0) return 'Critical';
  if (average >= 3.0) return 'High';
  if (average >= 2.0) return 'Medium';
  return 'Low';
}

function createReferenceCode(): string {
  const num = crypto.randomInt(1000, 9999);
  return `CS-${num}`;
}

function runChannelAnalysis(
  inputType: InputCategory,
  inputText: string
): ChannelAnalysisFeatures {
  if (inputType === 'URL') {
    return analyzeUrlInput(inputText);
  }
  if (inputType === 'Email') {
    return analyzeEmailInput(inputText);
  }
  return analyzeMessageInput(inputText, inputType);
}

/**
 * GET /api/health
 * Reports Node.js API health, SQLite database status, and Python Flask detection service status.
 */
apiRouter.get('/health', async (_req: Request, res: Response) => {
  try {
    const dbHealth = checkDatabaseHealth();
    const flaskHealth = await checkFlaskServiceHealth();

    res.status(dbHealth.ok ? 200 : 503).json({
      status: dbHealth.ok ? 'ok' : 'degraded',
      service: 'cybershield-node-api',
      timestamp: new Date().toISOString(),
      database: {
        engine: 'sqlite',
        status: dbHealth.ok ? 'connected' : 'error',
        scanCount: dbHealth.scanCount,
        assessmentCount: dbHealth.assessmentCount,
      },
      detectionService: {
        engine: 'python-flask',
        configured: Boolean(getActiveFlaskUrl()),
        status: flaskHealth.status,
        modelTrained: flaskHealth.modelTrained,
        modelName: flaskHealth.modelName,
        version: flaskHealth.version,
        message: flaskHealth.message,
      },
    });
  } catch (err) {
    console.error('[GET /api/health] Unexpected error:', err);
    res.status(500).json({
      status: 'error',
      message: 'Unable to complete health check.',
    });
  }
});

/**
 * POST /api/analyze
 * Accepts { input_type, input_text }, validates and redacts sensitive fields, runs the
 * appropriate static preprocessing service (message/email/URL), and forwards to the
 * Python Flask detection service. Returns HTTP 503 if Flask is unavailable instead of
 * inventing fake scam predictions.
 */
apiRouter.post('/analyze', async (req: Request, res: Response) => {
  const parsed = analyzeRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    res.status(400).json({
      error: 'validation_error',
      message: firstIssue?.message ?? 'Invalid request payload.',
      details: parsed.error.issues.map((i) => ({
        field: i.path.join('.'),
        message: i.message,
      })),
    });
    return;
  }

  const { input_type: inputType, input_text: inputText } = parsed.data;

  // Enforce type-specific length and syntax bounds
  if (inputType === 'URL') {
    if (inputText.length > SERVER_CONFIG.maxUrlLength) {
      res.status(413).json({
        error: 'payload_too_large',
        message: `URL exceeds the maximum allowed length of ${SERVER_CONFIG.maxUrlLength} characters.`,
      });
      return;
    }
    const syntax = parseUrlSyntax(inputText);
    if (!syntax.valid) {
      res.status(400).json({
        error: 'invalid_url',
        message: syntax.error ?? 'Invalid URL syntax.',
      });
      return;
    }
  } else {
    if (inputText.length < SERVER_CONFIG.minMessageLength) {
      res.status(400).json({
        error: 'validation_error',
        message: `${inputType} content must be at least ${SERVER_CONFIG.minMessageLength} characters long.`,
      });
      return;
    }
    if (inputText.length > SERVER_CONFIG.maxMessageLength) {
      res.status(413).json({
        error: 'payload_too_large',
        message: `${inputType} content exceeds the maximum allowed length of ${SERVER_CONFIG.maxMessageLength} characters.`,
      });
      return;
    }
  }

  try {
    // 1. Run channel-specific preprocessing & static feature extraction (never opens URLs)
    const features = runChannelAnalysis(inputType, inputText);

    // 2. Query the separate Python Flask detection service (NO fake predictions)
    const flaskResult = await requestFlaskDetection({
      inputType,
      inputText: features.sanitizedText,
      features,
    });

    if (!flaskResult.ok) {
      res.status(503).json({
        error: 'detection_service_unavailable',
        service_status: flaskResult.reason,
        message: flaskResult.message,
        input_type: inputType,
        analyzer_module: features.analyzerModule,
        defanged_preview: features.defangedPreview,
        extracted_urls_defanged: features.extractedUrlsDefanged,
        redacted_fields_count: features.redactedFieldsCount,
        structural_features: {
          indicators: features.indicators,
          suggested_stride: features.suggestedStride,
          threat_tags: features.threatTags,
          metadata: features.metadata,
        },
        note: 'No scam prediction was generated or saved because the Python Flask detection service is unavailable. Structural features above are factual preprocessing observations only.',
      });
      return;
    }

    // 3. Persist real Flask detection result in SQLite
    const record: StoredScanRecord = {
      id: `scan-${crypto.randomUUID()}`,
      referenceCode: createReferenceCode(),
      category: inputType,
      content: features.sanitizedText,
      defangedPreview: features.defangedPreview,
      extractedUrlsDefanged: features.extractedUrlsDefanged,
      outcome: flaskResult.outcome,
      mlConfidence: flaskResult.mlConfidence,
      heuristicScore: flaskResult.ruleScore,
      modelName: flaskResult.modelName,
      indicators: flaskResult.indicators,
      summaryExplanation: flaskResult.summaryExplanation,
      suggestedStride: flaskResult.suggestedStride,
      threatTags: flaskResult.threatTags,
      source: 'flask_service',
      isPreliminary: !flaskResult.modelTrained,
      redactedFieldsCount: features.redactedFieldsCount,
      createdAt: new Date().toISOString(),
    };

    let persisted = true;
    let persistenceWarning: string | undefined;
    try {
      insertScanRecord(record);
    } catch (dbErr) {
      persisted = false;
      persistenceWarning = 'Scan succeeded, but the SQLite database could not save this record.';
      console.error('[POST /api/analyze] Database insert error:', dbErr);
    }

    res.status(200).json({
      record,
      persisted,
      persistenceWarning,
      analyzer_module: features.analyzerModule,
      metadata: features.metadata,
    });
  } catch (err) {
    console.error('[POST /api/analyze] Unexpected error:', err);
    res.status(500).json({
      error: 'internal_error',
      message: 'An unexpected error occurred while processing the analysis request.',
    });
  }
});

/**
 * GET /api/history
 * Lists persisted scan records from SQLite (newest first).
 */
apiRouter.get('/history', (req: Request, res: Response) => {
  const parsed = historyQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    res.status(400).json({
      error: 'validation_error',
      message: 'Invalid query parameters for history.',
    });
    return;
  }

  try {
    const dbHealth = checkDatabaseHealth();
    if (!dbHealth.ok) {
      res.status(503).json({
        error: 'database_unavailable',
        message: 'Database is currently unavailable. Please check server write permissions and DATABASE_PATH.',
      });
      return;
    }
    const result = listScanRecords({
      limit: parsed.data.limit,
      offset: parsed.data.offset,
      category: parsed.data.input_type,
    });
    res.status(200).json({
      items: result.items,
      total: result.total,
      limit: parsed.data.limit,
      offset: parsed.data.offset,
    });
  } catch (err) {
    console.error('[GET /api/history] Database error:', err);
    res.status(503).json({
      error: 'database_unavailable',
      message: 'Failed to retrieve scan history from the database.',
    });
  }
});

/**
 * DELETE /api/history/:id
 * Deletes a single persisted scan record from SQLite.
 */
apiRouter.delete('/history/:id', (req: Request, res: Response) => {
  const id = String(req.params.id ?? '').trim();
  if (!id || id.length > 120) {
    res.status(400).json({ error: 'validation_error', message: 'Invalid scan record ID.' });
    return;
  }

  try {
    const deleted = deleteScanRecordById(id);
    if (!deleted) {
      res.status(404).json({ error: 'not_found', message: 'Scan record not found.' });
      return;
    }
    res.status(200).json({ deleted: true, id });
  } catch (err) {
    console.error('[DELETE /api/history/:id] Database error:', err);
    res.status(503).json({
      error: 'database_unavailable',
      message: 'Failed to delete scan record.',
    });
  }
});

/**
 * GET /api/assessments
 * Lists persisted STRIDE/DREAD threat assessments from SQLite.
 */
apiRouter.get('/assessments', (_req: Request, res: Response) => {
  try {
    const dbHealth = checkDatabaseHealth();
    if (!dbHealth.ok) {
      res.status(503).json({
        error: 'database_unavailable',
        message: 'Database is currently unavailable.',
      });
      return;
    }
    const items = listAssessmentRecords(100);
    res.status(200).json({ items, total: items.length });
  } catch (err) {
    console.error('[GET /api/assessments] Database error:', err);
    res.status(503).json({
      error: 'database_unavailable',
      message: 'Failed to retrieve threat assessments.',
    });
  }
});

/**
 * POST /api/assessments
 * Validates and persists a STRIDE/DREAD threat assessment in SQLite.
 */
apiRouter.post('/assessments', (req: Request, res: Response) => {
  const parsed = createAssessmentSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: 'validation_error',
      message: parsed.error.issues[0]?.message ?? 'Invalid threat assessment payload.',
    });
    return;
  }

  try {
    const { dread } = parsed.data;
    const totalScore =
      dread.damage +
      dread.reproducibility +
      dread.exploitability +
      dread.affectedUsers +
      dread.discoverability;
    const averageScore = Number((totalScore / 5).toFixed(2));
    const riskLevel = classifyDreadRisk(averageScore);

    const record: StoredAssessmentRecord = {
      id: `asmt-${crypto.randomUUID()}`,
      scanId: parsed.data.scanId ?? null,
      subjectTitle: parsed.data.subjectTitle,
      inputCategory: parsed.data.inputCategory,
      strideCategories: parsed.data.strideCategories,
      dread,
      averageScore,
      totalScore,
      riskLevel,
      analystNotes: parsed.data.analystNotes,
      createdAt: new Date().toISOString(),
    };

    const dbHealth = checkDatabaseHealth();
    if (!dbHealth.ok) {
      res.status(503).json({
        error: 'database_unavailable',
        message: 'Database is currently unavailable. Could not save threat assessment.',
      });
      return;
    }

    insertAssessmentRecord(record);
    res.status(201).json({ record });
  } catch (err) {
    console.error('[POST /api/assessments] Database error:', err);
    res.status(503).json({
      error: 'database_unavailable',
      message: 'Failed to save threat assessment.',
    });
  }
});

/**
 * DELETE /api/assessments/:id
 * Deletes a persisted threat assessment from SQLite.
 */
apiRouter.delete('/assessments/:id', (req: Request, res: Response) => {
  const id = String(req.params.id ?? '').trim();
  if (!id || id.length > 120) {
    res.status(400).json({ error: 'validation_error', message: 'Invalid assessment ID.' });
    return;
  }

  try {
    const deleted = deleteAssessmentRecordById(id);
    if (!deleted) {
      res.status(404).json({ error: 'not_found', message: 'Threat assessment not found.' });
      return;
    }
    res.status(200).json({ deleted: true, id });
  } catch (err) {
    console.error('[DELETE /api/assessments/:id] Database error:', err);
    res.status(503).json({
      error: 'database_unavailable',
      message: 'Failed to delete threat assessment.',
    });
  }
});
