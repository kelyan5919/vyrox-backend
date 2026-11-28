import type { FastifyRequest } from 'fastify';
import { pool } from './db.js';
import { ApiError } from './errors.js';
import { sha256Hex, randomToken } from './crypto.js';
import { config } from './config.js';
import { can, type Perm, type Role } from './permissions.js';

export interface AuthUser {
  id: string;
  discordId: string;
  username: string;
  avatarUrl: string | null;
  role: Role;
  sessionId: string;
  sessionKind: 'web' | 'app';
}

declare module 'fastify' {
  interface FastifyRequest {
    auth?: AuthUser;
  }
}

export const COOKIE = 'opt_session';

export async function createSession(userId: string, kind: 'web' | 'app', machineHash: string | null, days: number): Promise<string> {
  const token = randomToken(32);
  await pool.query(
    `INSERT INTO sessions(user_id, token_hash, kind, machine_hash, expires_at)
     VALUES ($1, $2, $3, $4, now() + make_interval(days => $5::int))`,
    [userId, sha256Hex(token), kind, machineHash, days],
  );
  return token;
}

export async function authenticate(req: FastifyRequest): Promise<AuthUser> {
  const header = req.headers.authorization;
  let token: string | undefined;
  let viaCookie = false;
  if (header?.startsWith('Bearer ')) token = header.slice(7).trim();
  else if (req.cookies?.[COOKIE]) { token = req.cookies[COOKIE]; viaCookie = true; }
  if (!token) throw new ApiError(401, 'unauthenticated', 'Connexion requise.');

  // Protection CSRF pour les sessions par cookie : l'Origin doit être notre site.
  if (viaCookie && !['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    if (req.headers.origin !== config.webOrigin && req.headers.origin !== config.publicApiUrl) throw new ApiError(403, 'bad_origin');
  }

  const { rows } = await pool.query(
    `SELECT s.id AS sid, s.kind, s.last_seen_at,
            u.id, u.discord_id, u.username, u.avatar_url, u.role, u.suspended
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1 AND NOT s.revoked AND s.expires_at > now()`,
    [sha256Hex(token)],
  );
  const r = rows[0];
  if (!r) throw new ApiError(401, 'invalid_session', 'Session invalide ou expirée.');
  if (r.suspended) throw new ApiError(403, 'account_suspended', 'Ce compte est suspendu.');

  if (Date.now() - new Date(r.last_seen_at).getTime() > 5 * 60_000) {
    void pool.query('UPDATE sessions SET last_seen_at = now() WHERE id = $1', [r.sid]);
    void pool.query('UPDATE users SET last_seen_at = now() WHERE id = $1', [r.id]);
  }
  return {
    id: r.id, discordId: r.discord_id, username: r.username, avatarUrl: r.avatar_url,
    role: r.role as Role, sessionId: r.sid, sessionKind: r.kind,
  };
}

export async function requireAuth(req: FastifyRequest): Promise<void> {
  req.auth = await authenticate(req);
}

/** Routes admin : session WEB uniquement (jamais un jeton d'application) + permission vérifiée côté serveur. */
export function requirePerm(perm: Perm) {
  return async (req: FastifyRequest): Promise<void> => {
    const a = await authenticate(req);
    if (a.sessionKind !== 'web' || !can(a.role, perm)) throw new ApiError(403, 'forbidden', 'Accès refusé.');
    req.auth = a;
  };
}
