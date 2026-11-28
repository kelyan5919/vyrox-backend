import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { pool } from '../db.js';
import { ApiError } from '../errors.js';
import { requireAuth, requirePerm } from '../auth.js';
import { audit } from './admin.js';
import { brandFor, redeemPromo } from '../promo.js';

const uuid = z.string().uuid();
const PLANS = ['premium_monthly', 'premium_lifetime', 'ultra_monthly', 'ultra_lifetime'] as const;

const promoBody = z.object({
  code: z.string().regex(/^[A-Za-z0-9_-]{3,40}$/, 'Code : 3 à 40 caractères (lettres, chiffres, - et _)'),
  name: z.string().min(1).max(100),
  brandId: z.string().max(40).nullable().optional(),
  discountPercent: z.number().int().min(0).max(100).default(0),
  eligiblePlans: z.array(z.enum(PLANS)).default([]),
  grantTier: z.enum(['premium', 'ultra']).nullable().optional(),
  grantDays: z.number().int().min(1).max(3650).nullable().optional(),
  expiresAt: z.string().datetime().nullable().optional(),
  maxUses: z.number().int().min(1).nullable().optional(),
  reservedTeam: z.string().max(40).nullable().optional(),
  note: z.string().max(300).nullable().optional(),
});

const COLS: Record<string, string> = {
  name: 'name', brandId: 'brand_id', discountPercent: 'discount_percent', eligiblePlans: 'eligible_plans',
  grantTier: 'grant_tier', grantDays: 'grant_days', expiresAt: 'expires_at', maxUses: 'max_uses',
  reservedTeam: 'reserved_team', note: 'note',
};
const norm = (b: Record<string, unknown>) => ({
  ...b, reservedTeam: typeof b.reservedTeam === 'string' && b.reservedTeam.trim() ? b.reservedTeam.trim().toUpperCase() : (b.reservedTeam === undefined ? undefined : null),
});

function mapPgError(e: unknown): never {
  const code = (e as { code?: string }).code;
  if (code === '23505') throw new ApiError(409, 'duplicate', 'Ce code existe déjà.');
  if (code === '23503') throw new ApiError(400, 'unknown_brand', 'Identité de marque inconnue.');
  throw e;
}

export async function promoRoutes(app: FastifyInstance): Promise<void> {
  // ---------- Utilisateur / application ----------
  app.post('/v1/promo/redeem',
    { preHandler: requireAuth, config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req) => {
      const { code } = z.object({ code: z.string().min(1).max(60) }).parse(req.body);
      return redeemPromo(req.auth!.id, code);
    });

  app.get('/v1/brand', { preHandler: requireAuth }, async (req) => ({ brand: await brandFor(req.auth!.id) }));

  // ---------- Admin : codes ----------
  app.get('/v1/admin/brands', { preHandler: requirePerm('promos.manage') }, async () => {
    const { rows } = await pool.query('SELECT id, display_name, badge, theme FROM brands ORDER BY id');
    return { brands: rows };
  });

  app.get('/v1/admin/promos', { preHandler: requirePerm('promos.manage') }, async () => {
    const { rows } = await pool.query(
      `SELECT p.id, p.code_display, p.name, p.brand_id, p.discount_percent, p.eligible_plans, p.grant_tier, p.grant_days,
              p.expires_at, p.max_uses, p.uses, p.reserved_team, p.status, p.status_reason, p.note, p.created_at
         FROM promo_codes p ORDER BY p.created_at DESC`);
    return { promos: rows };
  });

  app.post('/v1/admin/promos', { preHandler: requirePerm('promos.manage') }, async (req) => {
    const b = norm(promoBody.parse(req.body)) as z.infer<typeof promoBody>;
    if (b.grantDays && !b.grantTier) throw new ApiError(400, 'validation', 'Une durée d’avantage nécessite un niveau (Premium/Ultra).');
    try {
      const r = await pool.query(
        `INSERT INTO promo_codes(code, code_display, name, brand_id, discount_percent, eligible_plans, grant_tier, grant_days,
                                 expires_at, max_uses, reserved_team, note, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
        [b.code.toUpperCase(), b.code, b.name, b.brandId ?? null, b.discountPercent, b.eligiblePlans, b.grantTier ?? null,
         b.grantDays ?? null, b.expiresAt ?? null, b.maxUses ?? null, b.reservedTeam ?? null, b.note ?? null, req.auth!.id]);
      await audit(req, 'promos.create', 'promo', r.rows[0].id, { code: b.code });
      return { id: r.rows[0].id };
    } catch (e) { return mapPgError(e); }
  });

  app.patch('/v1/admin/promos/:id', { preHandler: requirePerm('promos.manage') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = norm(promoBody.omit({ code: true }).partial().parse(req.body)) as Record<string, unknown>;
    const sets: string[] = []; const args: unknown[] = [id];
    for (const [k, col] of Object.entries(COLS)) {
      if (body[k] !== undefined) { args.push(body[k]); sets.push(`${col} = $${args.length}`); }
    }
    if (!sets.length) throw new ApiError(400, 'validation', 'Rien à modifier.');
    try {
      const r = await pool.query(`UPDATE promo_codes SET ${sets.join(', ')} WHERE id = $1 AND status IN ('active','disabled')`, args);
      if (!r.rowCount) throw new ApiError(409, 'invalid_state', 'Code introuvable, révoqué ou banni : modification impossible.');
    } catch (e) { if (e instanceof ApiError) throw e; return mapPgError(e); }
    await audit(req, 'promos.update', 'promo', id, body);
    return { ok: true };
  });

  // Activer / désactiver / révoquer / bannir (motif obligatoire pour révoquer et bannir ; ces deux états sont définitifs)
  app.post('/v1/admin/promos/:id/status', { preHandler: requirePerm('promos.manage') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const b = z.object({ status: z.enum(['active', 'disabled', 'revoked', 'banned']), reason: z.string().max(300).optional() }).parse(req.body);
    const reason = b.reason?.trim() ?? '';
    if ((b.status === 'revoked' || b.status === 'banned') && reason.length < 3)
      throw new ApiError(400, 'reason_required', 'Un motif est obligatoire.');
    const r = await pool.query(
      `UPDATE promo_codes SET status = $2, status_reason = $3 WHERE id = $1 AND status IN ('active','disabled')`,
      [id, b.status, reason || null]);
    if (!r.rowCount) throw new ApiError(409, 'invalid_state', 'Code introuvable, révoqué ou banni : changement impossible.');
    await audit(req, 'promos.status', 'promo', id, { status: b.status, reason });
    return { ok: true };
  });

  app.get('/v1/admin/promos/:id/redemptions', { preHandler: requirePerm('promos.manage') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { rows } = await pool.query(
      `SELECT r.id, r.redeemed_at, r.details, u.username, u.discord_id
         FROM promo_redemptions r JOIN users u ON u.id = r.user_id
        WHERE r.code_id = $1 ORDER BY r.redeemed_at DESC LIMIT 200`, [id]);
    return { redemptions: rows };
  });

  // ---------- Admin : équipes (codes réservés) ----------
  app.get('/v1/admin/teams/:team/members', { preHandler: requirePerm('promos.manage') }, async (req) => {
    const { team } = z.object({ team: z.string().min(1).max(40) }).parse(req.params);
    const { rows } = await pool.query(
      `SELECT u.id, u.username, u.discord_id, m.created_at FROM team_members m JOIN users u ON u.id = m.user_id
        WHERE m.team = $1 ORDER BY m.created_at DESC`, [team.toUpperCase()]);
    return { members: rows };
  });

  app.post('/v1/admin/teams/:team/members', { preHandler: requirePerm('promos.manage') }, async (req) => {
    const { team } = z.object({ team: z.string().min(1).max(40) }).parse(req.params);
    const { discordId } = z.object({ discordId: z.string().regex(/^\d{5,25}$/, 'ID Discord invalide') }).parse(req.body);
    const u = await pool.query('SELECT id FROM users WHERE discord_id = $1', [discordId]);
    if (!u.rowCount) throw new ApiError(404, 'user_not_found', 'Cet utilisateur ne s’est jamais connecté à PC Optimizer.');
    await pool.query('INSERT INTO team_members(team, user_id, added_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
      [team.toUpperCase(), u.rows[0].id, req.auth!.id]);
    await audit(req, 'teams.add-member', 'team', team.toUpperCase(), { discordId });
    return { ok: true };
  });

  app.delete('/v1/admin/teams/:team/members/:userId', { preHandler: requirePerm('promos.manage') }, async (req) => {
    const p = z.object({ team: z.string().min(1).max(40), userId: uuid }).parse(req.params);
    await pool.query('DELETE FROM team_members WHERE team = $1 AND user_id = $2', [p.team.toUpperCase(), p.userId]);
    await audit(req, 'teams.remove-member', 'team', p.team.toUpperCase(), { userId: p.userId });
    return { ok: true };
  });

  // Réinitialiser / forcer l'identité d'un compte
  app.post('/v1/admin/users/:id/brand', { preHandler: requirePerm('users.grant') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { brandId } = z.object({ brandId: z.string().max(40).nullable() }).parse(req.body);
    try { await pool.query('UPDATE users SET brand_id = $2 WHERE id = $1', [id, brandId]); } catch (e) { return mapPgError(e); }
    await audit(req, 'users.brand', 'user', id, { brandId });
    return { ok: true };
  });
}
