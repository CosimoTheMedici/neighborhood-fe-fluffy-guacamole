import express from 'express';
import helmet from 'helmet';
import compression from 'compression';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';
import { migrate } from './db.js';
import { auth } from './auth.js';
import { api, blobRoute } from './routes.js';

export function buildApp() {
  const app = express();
  // Only trust X-Forwarded-For when running behind your own reverse proxy (set TRUST_PROXY=1), otherwise
  // clients could fake their address and slip past the rate limits.
  app.set('trust proxy', process.env.TRUST_PROXY ? Number(process.env.TRUST_PROXY) || process.env.TRUST_PROXY : false);
  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'self'"],
        'script-src': ["'self'", "'unsafe-inline'", 'https://cdn.jsdelivr.net', 'https://cdnjs.cloudflare.com'],
        'style-src': ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        'font-src': ["'self'", 'https://fonts.gstatic.com', 'data:'],
        'img-src': ["'self'", 'data:', 'blob:'],
        'connect-src': ["'self'", 'https://cdn.jsdelivr.net', 'https://cdnjs.cloudflare.com'],
        'frame-src': ["'self'", 'blob:'],
        'object-src': ["'none'"],
        'base-uri': ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  }));
  app.use(compression());
  if (config.corsOrigin) app.use(cors({ origin: config.corsOrigin.split(','), credentials: true }));
  app.disable('x-powered-by');
    app.get('api/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  });
});
  app.use((_req, res, next) => { res.set('Permissions-Policy', 'geolocation=(), camera=(), microphone=(), payment=()'); res.set('Referrer-Policy', 'no-referrer'); next(); });
  app.use('/api', (_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  app.use(cookieParser());
  // CSRF defence: browsers always send Origin on cross-site writes; refuse any that is not this site or an allowed origin.
  const allowed = (config.corsOrigin || '').split(',').map((x) => x.trim()).filter(Boolean);
  app.use((req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const o = req.headers.origin;
    if (!o) return next();
    let host = '';
    try { host = new URL(o).host; } catch { return res.status(403).json({ error: 'bad_origin' }); }
    if (host === req.headers.host || allowed.includes(o)) return next();
    return res.status(403).json({ error: 'bad_origin' });
  });
  app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: Number(process.env.API_RATE_LIMIT || 1500), standardHeaders: true, legacyHeaders: false, message: { error: 'too_many_requests' } }));
  // Large bodies only on the ledger save route; everything else (including sign-in) is capped small.
  app.put('/api/apps/:app/doc', express.json({ limit: '25mb' }));
  app.use(express.json({ limit: '100kb' }));
  app.use(auth);
  app.get('/_blob/:id', blobRoute);
  app.use('/api', api);
  app.use('/api', (_req, res) => res.status(404).json({ error: 'not_found' }));

  if (config.webDir && fs.existsSync(config.webDir)) {
    app.use(express.static(config.webDir, { index: false, maxAge: '1h' }));
    app.get('*', (_req, res) => res.sendFile(path.join(path.resolve(config.webDir), 'index.html')));
  }
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    console.error('[error]', err && err.stack ? err.stack : err);
    res.status(err.status || 500).json({ error: 'server_error' });
  });
  return app;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await migrate();
  buildApp().listen(config.port, () => console.log(`Ledger API listening on :${config.port}`));
}
