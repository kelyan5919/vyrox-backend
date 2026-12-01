import { pcProfileRoutes } from './routes/pc-profile.js';
import { vyroxReviewsRoutes } from './vyrox-reviews.js';
import { vyroxReleasesRoutes } from './routes/vyrox_releases.js';
import { accountSubscriptionRoutes } from './routes/account_subscription.js';

import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { ZodError } from 'zod';

import { config } from './config.js';
import { pool } from './db.js';
import { ApiError } from './errors.js';
import { authenticate, COOKIE } from './auth.js';
import { UploadTickets } from './vyrox-upload-tickets.js';

import { authRoutes } from './routes/auth.js';
import { licenseRoutes } from './routes/license.js';
import { adminRoutes } from './routes/admin.js';

import { promoRoutes } from './routes/promo.js';
import { billingAdminRoutes } from './routes/billing_admin.js';

const app = Fastify({
  logger: true,
  disableRequestLogging: true,
  // Refuser les en-têtes X-Forwarded-* tant qu'aucun proxy fiable n'est identifié.
  // Fastify récent n'accepte plus un nombre de sauts comme valeur de trustProxy.
  trustProxy: false,
  bodyLimit: 64 * 1024
});

// SÃ©curitÃ©
await app.register(helmet, {
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: [
        "'self'",
        'data:',
        'https://cdn.discordapp.com'
      ],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
});

// CORS
await app.register(cors, {
  origin: [
    config.webOrigin,
    ...(process.env.NODE_ENV === 'production' ? [] : [
      'http://localhost:1420',
      'http://127.0.0.1:1420'
    ]),
    'tauri://localhost',
    'http://tauri.localhost',
    'https://tauri.localhost'
  ],
  credentials: true
});

// Cookies Discord
await app.register(cookie);
// VYROX WEB OWNER GUARD v1
const webOwnerId = process.env.VYROX_OWNER_DISCORD_ID || '';
// VYROX WEB DIRECT UPLOAD v2
const uploadTickets = new UploadTickets();
const webUploadOrigin = config.webOrigin;

if (process.env.NODE_ENV === 'production' && !/^\d{16,22}$/.test(webOwnerId)) {
  throw new Error('VYROX_OWNER_DISCORD_ID manquant ou invalide.');
}
app.addHook('onRequest', async (req) => {
  const route = req.routeOptions.url || '';
  if (!/^\/v1\/admin(?:\/|$)/.test(route) && !/^\/admin(?:\/|$)/.test(route)) return;
  // A direct upload ticket can authorize exactly one ZIP request for its draft.
  if (route === '/v1/admin/releases/drafts/:id/zip' && req.method === 'POST' && req.headers.authorization?.startsWith('Upload ')) {
    if (req.headers.origin !== webUploadOrigin || req.cookies?.[COOKIE]) throw new ApiError(403, 'bad_origin');
    const id = (req.params as {id:string}).id;
    const grant = uploadTickets.consume(req.headers.authorization.slice(7), id, webUploadOrigin);
    if (!grant) throw new ApiError(401, 'upload_ticket_invalid', 'Ticket invalide ou expiré.');
    // Revalidate the underlying web session and owner via the normal guard and release route.
    req.cookies[COOKIE] = grant.session;
    delete req.headers.authorization;
  }
  if (!req.cookies?.[COOKIE] || req.headers.authorization) throw new ApiError(401, 'web_session_required');
  const a = await authenticate(req);
  if (!webOwnerId || a.discordId !== webOwnerId || a.role !== 'owner' || a.sessionKind !== 'web') throw new ApiError(403, 'owner_only');
});
app.get('/v1/web/session', async (req) => {
  if (!req.cookies?.[COOKIE] || req.headers.authorization) throw new ApiError(401, 'web_session_required');
  const a = await authenticate(req);
  if (a.sessionKind !== 'web') throw new ApiError(403, 'web_session_required');
  return { id: a.id, discordId: a.discordId, username: a.username, role: a.role };
});

// Protection anti-spam
await app.register(rateLimit, {
  global: true,
  max: 120,
  timeWindow: '1 minute'
});

// Gestion des erreurs
app.setErrorHandler((err, _req, reply) => {
  if (err instanceof ApiError) {
    return reply.code(err.status).send({
      error: err.code,
      message: err.message,
      ...err.extra
    });
  }

  if (err instanceof ZodError) {
    return reply.code(400).send({
      error: 'validation',
      message: err.issues.map(i => i.message).join(' ; ')
    });
  }

  if ((err as { statusCode?: number }).statusCode === 429) {
    return reply.code(429).send({
      error: 'rate_limited',
      message: 'Trop de requÃªtes. RÃ©essayez dans un instant.'
    });
  }

  app.log.error(err);

  return reply.code(500).send({
    error: 'internal',
    message: 'Erreur interne.'
  });
});

// VÃ©rification du serveur
app.get('/health', async () => {
  await pool.query('SELECT 1');
  return { ok: true };
});

// Routes VYROX
await app.register(authRoutes);
await app.register(pcProfileRoutes);
await app.register(licenseRoutes);
app.post('/v1/admin/releases/drafts/:id/upload-ticket', async (req, reply) => {
  if (process.env.NODE_ENV === 'production' && !process.env.VYROX_RELEASES_DIR) throw new ApiError(503, 'storage_required', 'Stockage persistant requis.');
  if (req.headers.origin !== webUploadOrigin) throw new ApiError(403, 'bad_origin');
  const a = await authenticate(req);
  if (a.role !== 'owner' || a.discordId !== webOwnerId || a.sessionKind !== 'web' || !req.cookies[COOKIE]) throw new ApiError(403, 'owner_only');
  const id = (req.params as {id:string}).id;
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw new ApiError(400, 'invalid_id');
  try { return reply.header('Cache-Control','no-store').send(uploadTickets.issue(id, req.cookies[COOKIE]!, webUploadOrigin)); }
  catch { throw new ApiError(429, 'upload_tickets_full', 'Trop de tickets actifs. Réessaie dans deux minutes.'); }
});
// VYROX WEB REVIEWS v2.2
await app.register(vyroxReviewsRoutes);
await app.register(adminRoutes);
await app.register(promoRoutes);

// Facturation et paiements
await app.register(billingAdminRoutes);

// Panel administrateur
await app.register(accountSubscriptionRoutes);
app.get('/admin', async (_req, reply) => reply.redirect(`${config.webOrigin}/admin`));
app.get('/', async () => ({service:'VYROX',ok:true}));

// DÃ©marrage
await app.register(vyroxReleasesRoutes);
await app.listen({
  port: config.port,
  host: '0.0.0.0'
});

