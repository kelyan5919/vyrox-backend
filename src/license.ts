import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { pool, tx, type Db } from './db.js';
import { ApiError } from './errors.js';
import { config } from './config.js';
import { decryptKey, encryptKey, generateKey, hashKey, keyHint, normalizeKey } from './crypto.js';

export type Plan = 'free' | 'premium' | 'ultra';
export type Tier = 'premium' | 'ultra';

export type Notice =
  | { type: 'banned' | 'revoked'; reason: string | null; licenseId: string }
  | { type: 'device_limit'; max: number; devices: { id: string; label: string; lastSeenAt: string }[] };

export interface LicenseState {
  plan: Plan;
  lifetime: boolean;
  expiresAt: string | null;
  notice: Notice | null;
}

interface EventInput {
  licenseId: string | null;
  keyHint: string | null;
  type: 'generated' | 'activated' | 'granted' | 'banned' | 'revoked' | 'deleted';
  actorId: string | null;
  userId?: string | null;
  details?: Record<string, unknown>;
}

async function logEvent(c: Db, e: EventInput): Promise<void> {
  await c.query(
    `INSERT INTO license_events(license_id, key_hint, type, actor_id, user_id, details) VALUES ($1,$2,$3,$4,$5,$6)`,
    [e.licenseId, e.keyHint, e.type, e.actorId, e.userId ?? null, JSON.stringify(e.details ?? {})],
  );
}

const TIER_RANK = `(CASE tier WHEN 'ultra' THEN 2 ELSE 1 END)`;

/** Statut réel d'un compte : calculé côté serveur à chaque appel (jamais fait confiance au client). */
export async function licenseState(userId: string, c: Db = pool): Promise<LicenseState> {
  const { rows } = await c.query(
    `SELECT tier, expires_at FROM licenses
      WHERE user_id = $1 AND status = 'active' AND (expires_at IS NULL OR expires_at > now())
      ORDER BY ${TIER_RANK} DESC, expires_at DESC NULLS FIRST LIMIT 1`,
    [userId],
  );
  if (rows[0]) {
    return {
      plan: rows[0].tier as Tier,
      lifetime: rows[0].expires_at === null,
      expiresAt: rows[0].expires_at ? new Date(rows[0].expires_at).toISOString() : null,
      notice: null,
    };
  }
  const n = await c.query(
    `SELECT id, status, ban_reason, revoke_reason FROM licenses
      WHERE user_id = $1 AND status IN ('banned','revoked') AND NOT notice_acknowledged
      ORDER BY COALESCE(banned_at, revoked_at) DESC LIMIT 1`,
    [userId],
  );
  const r = n.rows[0];
  return {
    plan: 'free', lifetime: false, expiresAt: null,
    notice: r ? { type: r.status, reason: r.status === 'banned' ? r.ban_reason : r.revoke_reason, licenseId: r.id } : null,
  };
}

export async function acknowledgeNotice(userId: string, licenseId: string): Promise<void> {
  await pool.query(
    `UPDATE licenses SET notice_acknowledged = true WHERE id = $1 AND user_id = $2 AND status IN ('banned','revoked')`,
    [licenseId, userId],
  );
}

/** Activation d'une clé : usage unique, liée définitivement au compte, tout dans une transaction verrouillée. */
export async function activateKey(userId: string, rawKey: string): Promise<LicenseState> {
  const key = normalizeKey(rawKey);
  // Même message pour "format invalide", "inconnue", "bannie", "révoquée" : aucune fuite d'information.
  const invalid = new ApiError(400, 'invalid_key', 'Clé invalide.');
  if (!key) throw invalid;

  return tx(async (c: PoolClient) => {
    const { rows } = await c.query(
      `SELECT id, status, tier, duration_days, user_id, key_hint FROM licenses WHERE key_hash = $1 FOR UPDATE`,
      [hashKey(key, config.keyPepper)],
    );
    const l = rows[0];
    if (!l || l.status === 'banned' || l.status === 'revoked') throw invalid;
    if (l.status === 'active') {
      throw l.user_id === userId
        ? new ApiError(409, 'already_active', 'Cette clé est déjà activée sur votre compte.')
        : new ApiError(409, 'key_already_used', 'Cette clé a déjà été utilisée.');
    }

    // Cumul : si le compte a déjà une licence limitée du même niveau, la nouvelle durée s'ajoute à la suite.
    let expires: Date | null = null;
    if (l.duration_days !== null) {
      const cur = await c.query(
        `SELECT max(expires_at) AS m FROM licenses
          WHERE user_id = $1 AND status = 'active' AND tier = $2 AND expires_at > now()`,
        [userId, l.tier],
      );
      const base = cur.rows[0].m ? new Date(cur.rows[0].m) : new Date();
      expires = new Date(base.getTime() + l.duration_days * 86_400_000);
    }

    await c.query(
      `UPDATE licenses SET status = 'active', user_id = $2, activated_at = now(), expires_at = $3, key_enc = NULL WHERE id = $1`,
      [l.id, userId, expires],
    );
    await logEvent(c, { licenseId: l.id, keyHint: l.key_hint, type: 'activated', actorId: userId, userId, details: { tier: l.tier } });
    return licenseState(userId, c);
  });
}

export async function generateKeys(
  actorId: string,
  opts: { tier: Tier; durationDays: number | null; count: number; note?: string },
): Promise<{ batchId: string; keys: string[] }> {
  const batchId = randomUUID();
  const keys: string[] = [];
  await tx(async (c) => {
    for (let i = 0; i < opts.count; i++) {
      const key = generateKey();
      const r = await c.query(
        `INSERT INTO licenses(key_hash, key_enc, key_hint, tier, duration_days, created_by, batch_id, note)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
        [hashKey(key, config.keyPepper), encryptKey(key, config.keyPepper), keyHint(key), opts.tier, opts.durationDays, actorId, batchId, opts.note ?? null],
      );
      await logEvent(c, {
        licenseId: r.rows[0].id, keyHint: keyHint(key), type: 'generated', actorId,
        details: { tier: opts.tier, durationDays: opts.durationDays, batchId },
      });
      keys.push(key);
    }
  });
  return { batchId, keys }; // les clés en clair ne sont renvoyées QU'ICI, puis jamais plus
}

export async function banLicense(actorId: string, licenseId: string, reason: string): Promise<void> {
  const r = reason.trim();
  if (r.length < 3) throw new ApiError(400, 'reason_required', 'Un motif est obligatoire pour bannir une licence.');
  await tx(async (c) => {
    const { rows } = await c.query('SELECT id, status, key_hint, user_id FROM licenses WHERE id = $1 FOR UPDATE', [licenseId]);
    const l = rows[0];
    if (!l) throw new ApiError(404, 'not_found');
    if (l.status === 'banned' || l.status === 'revoked') throw new ApiError(409, 'invalid_state', 'Cette licence est déjà bannie ou révoquée.');
    await c.query(
      `UPDATE licenses SET status = 'banned', ban_reason = $2, banned_at = now(), banned_by = $3, notice_acknowledged = false, key_enc = NULL WHERE id = $1`,
      [licenseId, r, actorId],
    );
    await logEvent(c, { licenseId, keyHint: l.key_hint, type: 'banned', actorId, userId: l.user_id, details: { reason: r } });
  });
}

export async function revokeLicense(actorId: string, licenseId: string, reason?: string): Promise<void> {
  await tx(async (c) => {
    const { rows } = await c.query('SELECT id, status, key_hint, user_id FROM licenses WHERE id = $1 FOR UPDATE', [licenseId]);
    const l = rows[0];
    if (!l) throw new ApiError(404, 'not_found');
    if (l.status !== 'unused' && l.status !== 'active') throw new ApiError(409, 'invalid_state', 'Cette licence est déjà bannie ou révoquée.');
    await c.query(
      `UPDATE licenses SET status = 'revoked', revoke_reason = $2, revoked_at = now(), revoked_by = $3, notice_acknowledged = false, key_enc = NULL WHERE id = $1`,
      [licenseId, reason?.trim() || null, actorId],
    );
    await logEvent(c, { licenseId, keyHint: l.key_hint, type: 'revoked', actorId, userId: l.user_id, details: { reason: reason ?? null } });
  });
}

export async function deleteUnusedKey(actorId: string, licenseId: string): Promise<void> {
  await tx(async (c) => {
    const { rows } = await c.query('SELECT id, status, key_hint FROM licenses WHERE id = $1 FOR UPDATE', [licenseId]);
    const l = rows[0];
    if (!l) throw new ApiError(404, 'not_found');
    if (l.status !== 'unused') throw new ApiError(409, 'invalid_state', 'Seules les clés non utilisées peuvent être supprimées.');
    await c.query('DELETE FROM licenses WHERE id = $1', [licenseId]);
    await logEvent(c, { licenseId, keyHint: l.key_hint, type: 'deleted', actorId });
  });
}

/** Accès donné manuellement par un admin (sans clé). */
export async function grantAccess(actorId: string, userId: string, tier: Tier, durationDays: number | null): Promise<void> {
  await tx(async (c) => {
    const expires = durationDays === null ? null : new Date(Date.now() + durationDays * 86_400_000);
    const r = await c.query(
      `INSERT INTO licenses(tier, duration_days, status, source, user_id, activated_at, expires_at, created_by)
       VALUES ($1,$2,'active','admin',$3,now(),$4,$5) RETURNING id`,
      [tier, durationDays, userId, expires, actorId],
    );
    await logEvent(c, { licenseId: r.rows[0].id, keyHint: null, type: 'granted', actorId, userId, details: { tier, durationDays } });
  });
}

/** Retire tout accès payant actif d'un compte (révocation silencieuse : pas de message plein écran). */
export async function removeAccess(actorId: string, userId: string): Promise<number> {
  return tx(async (c) => {
    const { rows } = await c.query(
      `UPDATE licenses SET status = 'revoked', revoke_reason = 'Accès retiré par un administrateur',
              revoked_at = now(), revoked_by = $2, notice_acknowledged = true
        WHERE user_id = $1 AND status = 'active' RETURNING id, key_hint`,
      [userId, actorId],
    );
    for (const l of rows) await logEvent(c, { licenseId: l.id, keyHint: l.key_hint, type: 'revoked', actorId, userId, details: { reason: 'remove-access' } });
    return rows.length;
  });
}

/** Anti-partage : nombre de PC limité par formule. */
export async function registerDevice(
  userId: string, machineHash: string, label: string, plan: Plan,
): Promise<{ ok: true } | { ok: false; max: number; devices: { id: string; label: string; lastSeenAt: string }[] }> {
  const max = config.maxDevices[plan];
  const { rows } = await pool.query(
    'SELECT id, label, machine_hash, last_seen_at FROM devices WHERE user_id = $1 ORDER BY first_seen_at', [userId],
  );
  const known = rows.find((d) => d.machine_hash === machineHash);
  if (known) {
    await pool.query('UPDATE devices SET last_seen_at = now(), label = $2 WHERE id = $1', [known.id, label]);
    return { ok: true };
  }
  if (rows.length >= max) {
    return { ok: false, max, devices: rows.map((d) => ({ id: d.id, label: d.label, lastSeenAt: new Date(d.last_seen_at).toISOString() })) };
  }
  await pool.query(
    `INSERT INTO devices(user_id, machine_hash, label) VALUES ($1,$2,$3) ON CONFLICT (user_id, machine_hash) DO NOTHING`,
    [userId, machineHash, label],
  );
  return { ok: true };
}

/** Révèle les clés encore "Available" (copie / export depuis le panel). Chaque appel est audité côté route. */
export async function revealKeys(ids: string[]): Promise<Record<string, string>> {
  const { rows } = await pool.query(
    `SELECT id, key_enc FROM licenses WHERE id = ANY($1::uuid[]) AND status = 'unused' AND key_enc IS NOT NULL`, [ids]);
  const out: Record<string, string> = {};
  for (const r of rows) {
    const k = decryptKey(r.key_enc, config.keyPepper);
    if (k) out[r.id] = k;
  }
  return out;
}
