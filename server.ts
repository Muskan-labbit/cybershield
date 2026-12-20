import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { SERVER_CONFIG } from './server/config.ts';
import { initializeDatabase } from './server/db/database.ts';
import { apiRouter } from './server/routes/api.ts';
import { ensureLocalFlaskService } from './server/services/flaskRunner.ts';

async function startServer(): Promise<void> {
  // Initialize SQLite database safely on startup without crashing if unavailable
  const dbInit = initializeDatabase();
  if (!dbInit.ok) {
    console.warn(
      `Warning: SQLite database failed to initialize (${dbInit.error ?? 'unknown error'}). API routes will report database_unavailable until resolved.`
    );
  }

  // Start the local Python Flask microservice automatically if no external FLASK_API_URL is set
  const flaskStart = await ensureLocalFlaskService();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Strict JSON body limit to reject oversized payloads early
  app.use(express.json({ limit: '32kb' }));

  // Handle malformed JSON gracefully
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (err && typeof err === 'object' && 'type' in err) {
      const expressErr = err as { type?: string };
      if (expressErr.type === 'entity.too.large') {
        res.status(413).json({
          error: 'payload_too_large',
          message: 'Request payload exceeds the 32KB server limit.',
        });
        return;
      }
      if (expressErr.type === 'entity.parse.failed') {
        res.status(400).json({
          error: 'invalid_json',
          message: 'Request body must be valid JSON.',
        });
        return;
      }
    }
    next(err);
  });

  // Mount CyberShield backend REST API routes
  app.use('/api', apiRouter);

  // Unknown API routes return clean JSON 404
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({
      error: 'not_found',
      message: 'API endpoint not found.',
    });
  });

  // Global error handler for API errors (never exposes stack traces)
  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (req.path.startsWith('/api')) {
      console.error('[Server Error]', err);
      res.status(500).json({
        error: 'internal_error',
        message: 'An unexpected server error occurred.',
      });
      return;
    }
    next(err);
  });

  if (SERVER_CONFIG.nodeEnv !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const indexHtml = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Production build not found. Run npm run build first.');
      }
    });
  }

  app.listen(SERVER_CONFIG.port, '0.0.0.0', () => {
    console.log(
      `CyberShield server running on http://0.0.0.0:${SERVER_CONFIG.port} (${SERVER_CONFIG.nodeEnv})`
    );
    console.log(`Flask detection service: ${flaskStart.message}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start CyberShield server:', err);
  process.exit(1);
});
