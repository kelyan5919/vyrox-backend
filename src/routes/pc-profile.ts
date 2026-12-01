import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { authenticate } from '../auth.js';
import { pool } from '../db.js';
import { ApiError } from '../errors.js';

const component = z.string().trim().min(1).max(200).refine(s => !/[\x00-\x1f\x7f]/.test(s));
const hardware = z.object({ cpu: component.optional(), gpu: component.optional(), ram: component.optional(), motherboard: component.optional(), bios: component.optional(), os: component.optional(), storage: component.optional(), display: component.optional() }).strict().refine(x => Object.keys(x).length > 0);
const idQuery = z.object({ discord_id: z.string().regex(/^\d{16,22}$/) }).strict();
const hash = (s: string) => createHash('sha256').update(s).digest();
async function appUser(req: FastifyRequest) {
  if (!req.headers.authorization?.startsWith('Bearer ')) throw new ApiError(401, 'app_session_required');
  const user = await authenticate(req);
  if (user.sessionKind !== 'app') throw new ApiError(403, 'app_session_required');
  return user;
}
function botAuth(req: FastifyRequest) {
  const secret = (process.env.VYROX_BOT_API_TOKEN || '').trim();
  if (!/^[a-f0-9]{64}$/i.test(secret)) throw new ApiError(503, 'bot_not_configured');
  const token = req.headers.authorization || '';
  if (!timingSafeEqual(hash(token), hash('Bearer ' + secret))) throw new ApiError(401, 'invalid_bot_token');
}
export async function pcProfileRoutes(app: FastifyInstance) {
  // Additive migration. Never replace or reset the existing database.
  await pool.query(`CREATE TABLE IF NOT EXISTS vyrox_pc_profiles (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    hardware jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
  )`);
  app.addHook('onRequest', async (_req, reply) => { reply.header('Cache-Control', 'no-store'); });
  app.get('/v1/me/pc-profile', async req => {
    const user = await appUser(req);
    const { rows } = await pool.query('SELECT hardware, updated_at FROM vyrox_pc_profiles WHERE user_id=$1', [user.id]);
    return { shared: Boolean(rows[0]), hardware: rows[0]?.hardware ?? null, updated_at: rows[0]?.updated_at ?? null };
  });
  // Called only by an explicit user action in the application, never by startup.
  app.post('/v1/me/pc-profile/consent', async req => {
    const user = await appUser(req);
    z.object({ shared: z.literal(true) }).strict().parse(req.body);
    await pool.query('INSERT INTO vyrox_pc_profiles(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING', [user.id]);
    return { shared: true };
  });
  app.put('/v1/me/pc-profile', async req => {
    const user = await appUser(req);
    const data = hardware.parse(req.body);
    const r = await pool.query('UPDATE vyrox_pc_profiles SET hardware=$2::jsonb, updated_at=now() WHERE user_id=$1 RETURNING updated_at', [user.id, JSON.stringify(data)]);
    if (!r.rowCount) throw new ApiError(403, 'profile_consent_required');
    return { shared: true, updated_at: r.rows[0].updated_at };
  });
  app.delete('/v1/me/pc-profile', async req => {
    const user = await appUser(req);
    await pool.query('DELETE FROM vyrox_pc_profiles WHERE user_id=$1', [user.id]);
    return { shared: false };
  });
  app.get('/v1/bot/pc-profile', async req => {
    botAuth(req);
    const { discord_id } = idQuery.parse(req.query);
    const { rows } = await pool.query(`SELECT p.hardware, p.updated_at FROM vyrox_pc_profiles p JOIN users u ON u.id=p.user_id WHERE u.discord_id=$1 AND NOT u.suspended AND p.hardware IS NOT NULL`, [discord_id]);
    if (!rows[0]) return { discord_id, shared: false };
    return { discord_id, shared: true, hardware: hardware.parse(rows[0].hardware), updated_at: rows[0].updated_at };
  });
}
