import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { pool, tx } from '../db.js';
import { ApiError } from '../errors.js';
import { requirePerm } from '../auth.js';
import { can, type Role } from '../permissions.js';
import { banLicense, deleteUnusedKey, generateKeys, grantAccess, removeAccess, revealKeys, revokeLicense } from '../license.js';

const uuid = z.string().uuid();
const page = z.object({ limit: z.coerce.number().int().min(1).max(200).default(50), offset: z.coerce.number().int().min(0).default(0) });
const like = (s: string) => s.replace(/[%_\\]/g, '\\$&');

export async function audit(req: FastifyRequest, action: string, targetType: string, targetId: string | null, details: Record<string, unknown> = {}) {
  await pool.query(
    'INSERT INTO admin_audit(actor_id, action, target_type, target_id, details, ip) VALUES ($1,$2,$3,$4,$5,$6)',
    [req.auth!.id, action, targetType, targetId, JSON.stringify(details), req.ip],
  );
}

/** Un admin ne peut pas agir sur un Owner ; personne ne peut se cibler soi-même pour les actions sensibles. */
async function targetUser(req: FastifyRequest, id: string, allowSelf = false) {
  const { rows } = await pool.query('SELECT id, username, role, suspended FROM users WHERE id = $1', [id]);
  const t = rows[0];
  if (!t) throw new ApiError(404, 'not_found');
  if (t.role === 'owner' && req.auth!.role !== 'owner') throw new ApiError(403, 'forbidden', 'Seul un Owner peut agir sur un Owner.');
  if (!allowSelf && t.id === req.auth!.id) throw new ApiError(400, 'self_action', 'Action impossible sur votre propre compte.');
  return t as { id: string; username: string; role: Role; suspended: boolean };
}

const EFFECTIVE_STATUS = `CASE WHEN l.status = 'active' AND l.expires_at IS NOT NULL AND l.expires_at <= now() THEN 'expired' ELSE l.status::text END`;

export async function adminRoutes(app: FastifyInstance): Promise<void> {
  // ---------- Statistiques ----------
  app.get('/v1/admin/stats', { preHandler: requirePerm('stats.read') }, async () => {
    const { rows } = await pool.query(`SELECT
      (SELECT count(*) FROM users)::int AS users_total,
      (SELECT count(*) FROM users WHERE last_seen_at > now() - interval '30 days')::int AS users_active_30d,
      (SELECT count(DISTINCT user_id) FROM licenses WHERE status='active' AND tier='premium' AND (expires_at IS NULL OR expires_at > now()))::int AS premium_users,
      (SELECT count(DISTINCT user_id) FROM licenses WHERE status='active' AND tier='ultra' AND (expires_at IS NULL OR expires_at > now()))::int AS ultra_users,
      (SELECT count(*) FROM licenses)::int AS licenses_total,
      (SELECT count(*) FROM licenses WHERE status='unused')::int AS keys_unused,
      (SELECT count(*) FROM licenses WHERE activated_at IS NOT NULL)::int AS keys_used,
      (SELECT count(*) FROM licenses WHERE status='active' AND (expires_at IS NULL OR expires_at > now()))::int AS licenses_active,
      (SELECT count(*) FROM licenses WHERE status='active' AND expires_at <= now())::int AS licenses_expired,
      (SELECT count(*) FROM licenses WHERE status='active' AND expires_at > now() AND expires_at <= now() + interval '7 days')::int AS licenses_expiring_soon,
      (SELECT count(*) FROM licenses WHERE status='banned')::int AS licenses_banned,
      (SELECT count(*) FROM licenses WHERE status='revoked')::int AS licenses_revoked`);
    // Revenus et téléchargements : nécessitent le paiement (Stripe) et le suivi de téléchargements, pas encore branchés.
    return { ...rows[0], revenue: null, downloads: null };
  });

  // ---------- Licences ----------
  app.get('/v1/admin/licenses', { preHandler: requirePerm('licenses.read') }, async (req) => {
    const q = page.extend({
      filter: z.enum(['all', 'active', 'expired', 'expiring', 'unused', 'banned', 'revoked']).default('all'),
      tier: z.enum(['premium', 'ultra']).optional(),
      q: z.string().max(64).optional(),
    }).parse(req.query);

    const where: string[] = [];
    const args: unknown[] = [];
    const add = (v: unknown) => { args.push(v); return `$${args.length}`; };

    if (q.filter === 'active') where.push(`l.status='active' AND (l.expires_at IS NULL OR l.expires_at > now())`);
    if (q.filter === 'expired') where.push(`l.status='active' AND l.expires_at <= now()`);
    if (q.filter === 'expiring') where.push(`l.status='active' AND l.expires_at > now() AND l.expires_at <= now() + interval '7 days'`);
    if (['unused', 'banned', 'revoked'].includes(q.filter)) where.push(`l.status = ${add(q.filter)}::license_status`);
    if (q.tier) where.push(`l.tier = ${add(q.tier)}::license_tier`);
    if (q.q) {
      const p = add(`%${like(q.q)}%`);
      where.push(`(l.key_hint ILIKE ${p} OR u.username ILIKE ${p} OR u.discord_id = ${add(q.q)} OR l.note ILIKE ${p})`);
    }
    const lim = add(q.limit), off = add(q.offset);
    const { rows } = await pool.query(
      `SELECT l.id, l.key_hint, l.tier, l.duration_days, l.source, l.note, l.created_at, l.activated_at, l.expires_at,
              l.ban_reason, l.banned_at, l.revoke_reason, l.batch_id, (l.key_enc IS NOT NULL) AS can_reveal,
              ${EFFECTIVE_STATUS} AS status, u.id AS user_id, u.username, u.discord_id
         FROM licenses l LEFT JOIN users u ON u.id = l.user_id
        ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
        ORDER BY l.created_at DESC LIMIT ${lim} OFFSET ${off}`, args);
    return { licenses: rows };
  });

  app.post('/v1/admin/licenses/generate', { preHandler: requirePerm('licenses.create') }, async (req) => {
    const b = z.object({
      tier: z.enum(['premium', 'ultra']),
      durationDays: z.number().int().min(1).max(3650).nullable(),   // null = lifetime
      count: z.number().int().min(1).max(500),
      note: z.string().max(200).optional(),
    }).parse(req.body);
    const out = await generateKeys(req.auth!.id, b);
    await audit(req, 'licenses.generate', 'batch', out.batchId, { tier: b.tier, durationDays: b.durationDays, count: b.count });
    return out; // clés en clair : visibles uniquement dans cette réponse
  });

  // Copie / export des clés encore disponibles (déchiffrées à la demande, action auditée)
  app.post('/v1/admin/licenses/reveal', { preHandler: requirePerm('licenses.create') }, async (req) => {
    const { ids } = z.object({ ids: z.array(uuid).min(1).max(500) }).parse(req.body);
    const keys = await revealKeys(ids);
    await audit(req, 'licenses.reveal', 'license', null, { requested: ids.length, revealed: Object.keys(keys).length });
    return { keys };
  });

  app.post('/v1/admin/licenses/:id/ban', { preHandler: requirePerm('licenses.ban') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { reason } = z.object({ reason: z.string().min(3, 'Un motif est obligatoire').max(300) }).parse(req.body);
    await banLicense(req.auth!.id, id, reason);
    await audit(req, 'licenses.ban', 'license', id, { reason });
    return { ok: true };
  });

  app.post('/v1/admin/licenses/:id/revoke', { preHandler: requirePerm('licenses.revoke') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { reason } = z.object({ reason: z.string().max(300).optional() }).parse(req.body ?? {});
    await revokeLicense(req.auth!.id, id, reason);
    await audit(req, 'licenses.revoke', 'license', id, { reason });
    return { ok: true };
  });

  app.delete('/v1/admin/licenses/:id', { preHandler: requirePerm('licenses.delete') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    await deleteUnusedKey(req.auth!.id, id);
    await audit(req, 'licenses.delete', 'license', id);
    return { ok: true };
  });

  // Historique (bannissements, activations, révocations…)
  app.get('/v1/admin/licenses-events', { preHandler: requirePerm('licenses.read') }, async (req) => {
    const q = page.extend({
      type: z.enum(['generated', 'activated', 'granted', 'banned', 'revoked', 'deleted']).optional(),
    }).parse(req.query);
    const { rows } = await pool.query(
      `SELECT e.id, e.type, e.key_hint, e.license_id, e.details, e.created_at,
              a.username AS actor, u.username AS user_name, u.discord_id
         FROM license_events e
         LEFT JOIN users a ON a.id = e.actor_id
         LEFT JOIN users u ON u.id = e.user_id
        WHERE ($1::text IS NULL OR e.type = $1)
        ORDER BY e.created_at DESC LIMIT $2 OFFSET $3`, [q.type ?? null, q.limit, q.offset]);
    return { events: rows };
  });

  // ---------- Utilisateurs ----------
  app.get('/v1/admin/users', { preHandler: requirePerm('users.read') }, async (req) => {
    const q = page.extend({ q: z.string().max(64).optional() }).parse(req.query);
    const { rows } = await pool.query(
      `SELECT u.id, u.discord_id, u.username, u.avatar_url, u.role, u.suspended, u.suspended_reason, u.created_at, u.last_seen_at,
              COALESCE((SELECT l.tier::text FROM licenses l
                         WHERE l.user_id = u.id AND l.status = 'active' AND (l.expires_at IS NULL OR l.expires_at > now())
                         ORDER BY (CASE l.tier WHEN 'ultra' THEN 2 ELSE 1 END) DESC LIMIT 1), 'free') AS plan
         FROM users u
        WHERE ($1::text IS NULL OR u.username ILIKE '%' || $1 || '%' OR u.discord_id = $2)
        ORDER BY u.created_at DESC LIMIT $3 OFFSET $4`,
      [q.q ? like(q.q) : null, q.q ?? null, q.limit, q.offset]);
    return { users: rows };
  });

  app.post('/v1/admin/users/:id/grant', { preHandler: requirePerm('users.grant') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const b = z.object({ tier: z.enum(['premium', 'ultra']), durationDays: z.number().int().min(1).max(3650).nullable() }).parse(req.body);
    await targetUser(req, id, true);
    await grantAccess(req.auth!.id, id, b.tier, b.durationDays);
    await audit(req, 'users.grant', 'user', id, b);
    return { ok: true };
  });

  app.post('/v1/admin/users/:id/remove-access', { preHandler: requirePerm('users.grant') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    await targetUser(req, id, true);
    const n = await removeAccess(req.auth!.id, id);
    await audit(req, 'users.remove-access', 'user', id, { revoked: n });
    return { ok: true, revoked: n };
  });

  app.post('/v1/admin/users/:id/suspend', { preHandler: requirePerm('users.suspend') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { reason } = z.object({ reason: z.string().min(3).max(300) }).parse(req.body);
    await targetUser(req, id);
    await tx(async (c) => {
      await c.query('UPDATE users SET suspended = true, suspended_reason = $2 WHERE id = $1', [id, reason]);
      await c.query('UPDATE sessions SET revoked = true WHERE user_id = $1', [id]);
    });
    await audit(req, 'users.suspend', 'user', id, { reason });
    return { ok: true };
  });

  app.post('/v1/admin/users/:id/unsuspend', { preHandler: requirePerm('users.suspend') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    await targetUser(req, id, true);
    await pool.query('UPDATE users SET suspended = false, suspended_reason = NULL WHERE id = $1', [id]);
    await audit(req, 'users.unsuspend', 'user', id);
    return { ok: true };
  });

  app.post('/v1/admin/users/:id/role', { preHandler: requirePerm('roles.manage') }, async (req) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { role } = z.object({ role: z.enum(['user', 'support', 'license_manager', 'admin', 'owner']) }).parse(req.body);
    const t = await targetUser(req, id);
    if (t.role === 'owner' && role !== 'owner') {
      const owners = await pool.query(`SELECT count(*)::int AS n FROM users WHERE role = 'owner'`);
      if (owners.rows[0].n <= 1) throw new ApiError(409, 'last_owner', 'Impossible de retirer le dernier Owner.');
    }
    await pool.query('UPDATE users SET role = $2 WHERE id = $1', [id, role]);
    await audit(req, 'users.role', 'user', id, { from: t.role, to: role });
    return { ok: true };
  });

  // ---------- Journal d'administration ----------
  app.get('/v1/admin/audit', { preHandler: requirePerm('audit.read') }, async (req) => {
    const q = page.parse(req.query);
    const { rows } = await pool.query(
      `SELECT a.id, a.action, a.target_type, a.target_id, a.details, a.ip, a.created_at, u.username AS actor
         FROM admin_audit a LEFT JOIN users u ON u.id = a.actor_id
        ORDER BY a.created_at DESC LIMIT $1 OFFSET $2`, [q.limit, q.offset]);
    return { audit: rows };
  });

  // Permet au panel de savoir quoi afficher
  app.get('/v1/admin/permissions', { preHandler: requirePerm('stats.read') }, async (req) => {
    const role = req.auth!.role;
    const all = ['stats.read', 'users.read', 'users.grant', 'users.suspend', 'licenses.read', 'licenses.create',
      'licenses.ban', 'licenses.revoke', 'licenses.delete', 'audit.read', 'promos.manage', 'roles.manage'] as const;
    return { role, permissions: all.filter((p) => can(role, p)) };
  });
}
