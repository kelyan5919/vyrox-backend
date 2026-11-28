import { pool, tx, type Db } from './db.js';
import { ApiError } from './errors.js';
import { normalizePromoCode } from './crypto.js';

export interface Brand {
  id: string;
  displayName: string;
  badge: string | null;
  theme: string;
  config: Record<string, unknown>;
}

const DEFAULT_BRAND: Brand = {
  id: 'vyrox', displayName: 'VYROX OPTIMIZER', badge: null, theme: 'black-red-neon',
  config: { shortName: 'VYROX', welcomeTitle: 'WELCOME TO VYROX', tagline: 'Your performance starts here.' },
};

/** Identité de l'application pour un compte (VYROX par défaut). Pilotée par le serveur, synchronisée à chaque connexion. */
export async function brandFor(userId: string, c: Db = pool): Promise<Brand> {
  const { rows } = await c.query(
    `SELECT b.id, b.display_name, b.badge, b.theme, b.config FROM brands b
      WHERE b.id = COALESCE((SELECT brand_id FROM users WHERE id = $1), 'vyrox')`, [userId]);
  const r = rows[0];
  return r ? { id: r.id, displayName: r.display_name, badge: r.badge, theme: r.theme, config: r.config } : DEFAULT_BRAND;
}

export interface Redeemed {
  id: string; name: string; brandId: string | null; discountPercent: number; eligiblePlans: string[];
  grantTier: string | null; grantDays: number | null; alreadyRedeemed: boolean; brand: Brand;
}

/**
 * Activation d'un code promo (distinct d'une clé de licence).
 * - vérifié côté serveur, lié au compte, une seule utilisation par compte (ré-activation idempotente) ;
 * - ne donne JAMAIS Premium/Ultra sauf si l'administrateur a configuré un avantage sur ce code ;
 * - limité contre les essais répétés (8 échecs / 15 min / compte).
 */
export async function redeemPromo(userId: string, raw: string): Promise<Redeemed> {
  const recent = await pool.query(
    `SELECT count(*)::int AS n FROM promo_attempts WHERE user_id = $1 AND NOT ok AND created_at > now() - interval '15 minutes'`, [userId]);
  if (recent.rows[0].n >= 8) throw new ApiError(429, 'too_many_attempts', 'Trop de tentatives. Réessayez dans quelques minutes.');

  const fail = async (): Promise<never> => {
    await pool.query('INSERT INTO promo_attempts(user_id, ok) VALUES ($1, false)', [userId]);
    throw new ApiError(400, 'invalid_code', 'Code invalide ou expiré.');
  };

  const code = normalizePromoCode(raw);
  if (!code) return fail();

  const result = await tx(async (c) => {
    const { rows } = await c.query('SELECT * FROM promo_codes WHERE code = $1 FOR UPDATE', [code]);
    const p = rows[0];
    if (!p || p.status !== 'active' || (p.expires_at && new Date(p.expires_at) <= new Date())) return null;

    const already = await c.query('SELECT 1 FROM promo_redemptions WHERE code_id = $1 AND user_id = $2', [p.id, userId]);
    if (!already.rowCount) {
      if (p.max_uses !== null && p.uses >= p.max_uses) return null;
      if (p.reserved_team) {
        const m = await c.query('SELECT 1 FROM team_members WHERE team = $1 AND user_id = $2', [p.reserved_team, userId]);
        if (!m.rowCount) return 'not_member' as const;
      }
      await c.query('INSERT INTO promo_redemptions(code_id, user_id, details) VALUES ($1,$2,$3)',
        [p.id, userId, JSON.stringify({ brand: p.brand_id, grantTier: p.grant_tier, grantDays: p.grant_days })]);
      await c.query('UPDATE promo_codes SET uses = uses + 1 WHERE id = $1', [p.id]);
      if (p.grant_tier) {
        await c.query(
          `INSERT INTO licenses(tier, duration_days, status, source, user_id, activated_at, expires_at, note)
           VALUES ($1, $2::int, 'active', 'admin', $3, now(),
                   CASE WHEN $2::int IS NULL THEN NULL ELSE now() + make_interval(days => $2::int) END, $4)`,
          [p.grant_tier, p.grant_days, userId, 'promo:' + p.code]);
      }
    }
    if (p.brand_id) await c.query('UPDATE users SET brand_id = $2 WHERE id = $1', [userId, p.brand_id]);
    return {
      id: p.id as string, name: p.name as string, brandId: p.brand_id as string | null,
      discountPercent: p.discount_percent as number, eligiblePlans: p.eligible_plans as string[],
      grantTier: p.grant_tier as string | null, grantDays: p.grant_days as number | null,
      alreadyRedeemed: already.rowCount! > 0,
    };
  });

  if (result === null) return fail();
  if (result === 'not_member') throw new ApiError(403, 'not_eligible', 'Ce code est réservé aux membres vérifiés de l’équipe.');
  await pool.query('INSERT INTO promo_attempts(user_id, ok) VALUES ($1, true)', [userId]);
  return { ...result, brand: await brandFor(userId) };
}
