import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { pool } from '../db.js';
import { config } from '../config.js';
import { ApiError } from '../errors.js';
import { requireAuth } from '../auth.js';
import { sha256Hex, signToken } from '../crypto.js';
import { brandFor } from '../promo.js';
import { acknowledgeNotice, activateKey, licenseState, registerDevice, type LicenseState, type Notice } from '../license.js';

export async function licenseRoutes(app: FastifyInstance): Promise<void> {
  app.get('/v1/me', { preHandler: requireAuth }, async (req) => {
    const a = req.auth!;
    return {
      id: a.id, discordId: a.discordId, username: a.username, avatarUrl: a.avatarUrl, role: a.role,
      license: await licenseState(a.id),
      brand: await brandFor(a.id),
    };
  });

  // Activation d'une clé (site ou application). Limitée pour empêcher toute tentative de force brute.
  app.post('/v1/license/activate',
    { preHandler: requireAuth, config: { rateLimit: { max: 8, timeWindow: '1 minute' } } },
    async (req) => {
      const body = z.object({ key: z.string().min(8).max(64) }).parse(req.body);
      const state = await activateKey(req.auth!.id, body.key);
      return { license: state };
    });

  // Synchronisation de l'application : appelée à chaque démarrage / reconnexion.
  app.post('/v1/license/sync', { preHandler: requireAuth }, async (req) => {
    const body = z.object({
      machineId: z.string().regex(/^[a-f0-9]{64}$/),
      deviceLabel: z.string().max(64).optional(),
    }).parse(req.body);
    const a = req.auth!;
    const mid = sha256Hex(body.machineId);

    let state: LicenseState = await licenseState(a.id);
    let notice: Notice | null = state.notice;

    const dev = await registerDevice(a.id, mid, body.deviceLabel ?? 'PC', state.plan);
    if (!dev.ok) {
      // Trop d'appareils pour cette formule : cet appareil reste en FREE.
      state = { plan: 'free', lifetime: false, expiresAt: null, notice: null };
      notice = { type: 'device_limit', max: dev.max, devices: dev.devices };
    }

    const now = Math.floor(Date.now() / 1000);
    const token = signToken({
      v: 1, sub: a.id, plan: state.plan,
      lic_exp: state.expiresAt ? Math.floor(new Date(state.expiresAt).getTime() / 1000) : null,
      mid, iat: now, exp: now + config.tokenTtlHours * 3600,
    }, config.signingPrivateKey);

    return {
      plan: state.plan, lifetime: state.lifetime, expiresAt: state.expiresAt,
      notice, token, serverTime: new Date().toISOString(),
      brand: await brandFor(a.id),
      user: { id: a.id, discordId: a.discordId, username: a.username, avatarUrl: a.avatarUrl },
    };
  });

  // L'application confirme que le message "LICENCE BANNIE" a été affiché.
  app.post('/v1/license/ack-notice', { preHandler: requireAuth }, async (req) => {
    const body = z.object({ licenseId: z.string().uuid() }).parse(req.body);
    await acknowledgeNotice(req.auth!.id, body.licenseId);
    return { ok: true };
  });

  app.get('/v1/devices', { preHandler: requireAuth }, async (req) => {
    const { rows } = await pool.query(
      'SELECT id, label, first_seen_at, last_seen_at FROM devices WHERE user_id = $1 ORDER BY first_seen_at', [req.auth!.id]);
    return { devices: rows };
  });

  app.delete('/v1/devices/:id', { preHandler: requireAuth }, async (req) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const r = await pool.query('DELETE FROM devices WHERE id = $1 AND user_id = $2', [id, req.auth!.id]);
    if (!r.rowCount) throw new ApiError(404, 'not_found');
    return { ok: true };
  });
}
