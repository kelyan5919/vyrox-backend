import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { pool } from '../db.js';
import { config } from '../config.js';
import { ApiError } from '../errors.js';
import { randomToken, sha256Hex } from '../crypto.js';
import { COOKIE, createSession, requireAuth } from '../auth.js';

const DISCORD_AUTH = 'https://discord.com/oauth2/authorize';
const DISCORD_TOKEN = 'https://discord.com/api/oauth2/token';
const DISCORD_ME = 'https://discord.com/api/users/@me';

function page(title: string, msg: string): string {
  return `<!doctype html><html><meta charset="utf-8"><title>OptiPC</title>
<body style="font-family:Segoe UI,sans-serif;background:#0E1118;color:#E8EAF0;text-align:center;padding-top:90px">
<h2>${title}</h2><p style="color:#8A91A3">${msg}</p></body></html>`;
}

export async function authRoutes(app: FastifyInstance): Promise<void> {
  // 1) Démarre la connexion Discord (depuis le site, ou depuis l'application via app_code)
  app.get('/v1/auth/discord/start', async (req, reply) => {
    const q = z.object({ app_code: z.string().max(100).optional(), next: z.enum(['account', 'admin']).optional() }).parse(req.query);

    if (q.app_code) {
      const ok = await pool.query(
        'SELECT 1 FROM app_logins WHERE code = $1 AND NOT consumed AND user_id IS NULL AND expires_at > now()', [q.app_code]);
      if (!ok.rowCount) throw new ApiError(400, 'invalid_app_code', 'Demande de connexion expirée. Relancez-la depuis OptiPC.');
    }
    const state = randomToken(24);
    await pool.query(`INSERT INTO oauth_states(state, app_code, next_path, expires_at) VALUES ($1,$2,$3, now() + interval '10 minutes')`,
      [state, q.app_code ?? null, q.next ?? null]);

    const url = new URL(DISCORD_AUTH);
    url.searchParams.set('client_id', config.discord.clientId);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'identify');
    url.searchParams.set('redirect_uri', `${config.publicApiUrl}/v1/auth/discord/callback`);
    url.searchParams.set('state', state);
    return reply.redirect(url.toString());
  });

  // 2) Retour de Discord : le client_secret reste sur le serveur
  app.get('/v1/auth/discord/callback', async (req, reply) => {
    const q = z.object({ code: z.string().optional(), state: z.string(), error: z.string().optional() }).parse(req.query);
    const st = await pool.query(
      'DELETE FROM oauth_states WHERE state = $1 AND expires_at > now() RETURNING app_code, next_path', [q.state]);
    if (!st.rowCount) return reply.code(400).type('text/html').send(page('Lien expiré', 'Relancez la connexion.'));
    if (q.error || !q.code) return reply.code(400).type('text/html').send(page('Connexion annulée', 'Vous pouvez fermer cet onglet.'));
    const appCode: string | null = st.rows[0].app_code;

    const tokRes = await fetch(DISCORD_TOKEN, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: config.discord.clientId,
        client_secret: config.discord.clientSecret,
        grant_type: 'authorization_code',
        code: q.code,
        redirect_uri: `${config.publicApiUrl}/v1/auth/discord/callback`,
      }),
    });
    if (!tokRes.ok) return reply.code(502).type('text/html').send(page('Erreur Discord', 'Impossible de valider la connexion.'));
    const { access_token } = (await tokRes.json()) as { access_token: string };

    const meRes = await fetch(DISCORD_ME, { headers: { Authorization: `Bearer ${access_token}` } });
    if (!meRes.ok) return reply.code(502).type('text/html').send(page('Erreur Discord', 'Profil introuvable.'));
    const me = (await meRes.json()) as { id: string; username: string; global_name?: string | null; avatar?: string | null };

    const avatar = me.avatar ? `https://cdn.discordapp.com/avatars/${me.id}/${me.avatar}.png?size=128` : null;
    const u = await pool.query(
      `INSERT INTO users(discord_id, username, avatar_url, last_seen_at, role) VALUES ($1,$2,$3, now(), $4)
       ON CONFLICT (discord_id) DO UPDATE SET username = EXCLUDED.username, avatar_url = EXCLUDED.avatar_url, last_seen_at = now(), role = CASE WHEN EXCLUDED.role = 'owner' THEN 'owner' ELSE users.role END
       RETURNING id, suspended`,
      [me.id, me.global_name || me.username, avatar, me.id === process.env.VYROX_OWNER_DISCORD_ID ? 'owner' : 'user'],
    );
    if (u.rows[0].suspended) return reply.code(403).type('text/html').send(page('Compte suspendu', 'Contactez le support.'));
    const userId: string = u.rows[0].id;

    if (appCode) {
      await pool.query('UPDATE app_logins SET user_id = $2 WHERE code = $1 AND user_id IS NULL', [appCode, userId]);
      return reply.type('text/html').send(page('Connecté', 'Retournez dans l’application OptiPC, vous pouvez fermer cet onglet.'));
    }

    const token = await createSession(userId, 'web', null, 30);
    reply.setCookie(COOKIE, token, {
      httpOnly: true, secure: config.cookieSecure, sameSite: 'lax', path: '/', maxAge: 30 * 86_400,
    });
    return reply.redirect(st.rows[0].next_path === 'admin' ? `${config.publicApiUrl}/admin` : `${config.webOrigin}/account`);
  });

  // 3) Application : demande de connexion (flux "navigateur + attente")
  app.post('/v1/auth/app/start', { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } }, async (req) => {
    const body = z.object({ machineId: z.string().regex(/^[a-f0-9]{64}$/) }).parse(req.body);
    const code = randomToken(24);
    await pool.query(
      `INSERT INTO app_logins(code, machine_hash, expires_at) VALUES ($1,$2, now() + interval '5 minutes')`,
      [code, sha256Hex(body.machineId)]);
    return { code, url: `${config.publicApiUrl}/v1/auth/discord/start?app_code=${encodeURIComponent(code)}`, expiresInSeconds: 300 };
  });

  app.post('/v1/auth/app/poll', { config: { rateLimit: { max: 60, timeWindow: '1 minute' } } }, async (req, reply) => {
    const body = z.object({ code: z.string().max(100) }).parse(req.body);
    const r = await pool.query(
      `UPDATE app_logins SET consumed = true
        WHERE code = $1 AND user_id IS NOT NULL AND NOT consumed AND expires_at > now()
        RETURNING user_id, machine_hash`, [body.code]);
    if (!r.rowCount) {
      const pending = await pool.query(
        'SELECT 1 FROM app_logins WHERE code = $1 AND NOT consumed AND expires_at > now()', [body.code]);
      if (pending.rowCount) return reply.code(202).send({ pending: true });
      throw new ApiError(410, 'expired', 'Demande de connexion expirée.');
    }
    const token = await createSession(r.rows[0].user_id, 'app', r.rows[0].machine_hash, 30);
    const u = await pool.query('SELECT id, discord_id, username, avatar_url FROM users WHERE id = $1', [r.rows[0].user_id]);
    return { token, user: { id: u.rows[0].id, discordId: u.rows[0].discord_id, username: u.rows[0].username, avatarUrl: u.rows[0].avatar_url } };
  });

  app.post('/v1/auth/logout', { preHandler: requireAuth }, async (req, reply) => {
    await pool.query('UPDATE sessions SET revoked = true WHERE id = $1', [req.auth!.sessionId]);
    reply.clearCookie(COOKIE, { path: '/' });
    return { ok: true };
  });
}
