import type { FastifyInstance, FastifyRequest } from 'fastify';
import { randomUUID } from 'node:crypto';
import { pool } from './db.js';
import { authenticate, COOKIE } from './auth.js';
import { ApiError } from './errors.js';
import { config } from './config.js';

async function webUser(req: FastifyRequest, owner=false) {
  if (!req.cookies?.[COOKIE] || req.headers.authorization) throw new ApiError(401,'web_session_required','Connexion requise.');
  if(req.method!=='GET' && req.headers.origin!==config.webOrigin) throw new ApiError(403,'bad_origin');
  const a=await authenticate(req);
  if(a.sessionKind!=='web') throw new ApiError(403,'web_session_required');
  if(owner && (a.role!=='owner'||!process.env.VYROX_OWNER_DISCORD_ID||a.discordId!==process.env.VYROX_OWNER_DISCORD_ID)) throw new ApiError(403,'owner_only');
  return a;
}
const invalid=()=>new ApiError(400,'invalid_review','Note de 1 à 5 et commentaire de 10 à 1000 caractères requis.');
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export async function vyroxReviewsRoutes(app: FastifyInstance){
  // Additive schema; existing tables and licences are never altered.
  await pool.query(`CREATE TABLE IF NOT EXISTS vyrox_web_reviews (
    id uuid PRIMARY KEY, user_id uuid UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name text NOT NULL, rating smallint NOT NULL CHECK(rating BETWEEN 1 AND 5),
    body text NOT NULL CHECK(char_length(body) BETWEEN 10 AND 1000),
    state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','published','rejected')),
    submitted_at timestamptz NOT NULL DEFAULT now(), moderated_at timestamptz,
    moderator_id uuid REFERENCES users(id) ON DELETE SET NULL, moderation_reason text
  )`);
  await pool.query('CREATE INDEX IF NOT EXISTS vyrox_web_reviews_state_date ON vyrox_web_reviews(state,submitted_at DESC)');
  app.get('/v1/public/reviews',async(_req,reply)=>{
    const {rows}=await pool.query(`SELECT display_name AS "displayName",rating,body,submitted_at AS "submittedAt" FROM vyrox_web_reviews WHERE state='published' ORDER BY moderated_at DESC,id LIMIT 100`);
    const stats=await pool.query(`SELECT count(*)::int AS count, avg(rating)::float AS average FROM vyrox_web_reviews WHERE state='published'`);
    return reply.header('Cache-Control','no-store').send({reviews:rows,count:stats.rows[0].count,average:stats.rows[0].average});
  });
  app.get('/v1/reviews/me',async(req)=>{
    const a=await webUser(req);const {rows}=await pool.query('SELECT rating,body,state,submitted_at AS "submittedAt",moderation_reason AS reason FROM vyrox_web_reviews WHERE user_id=$1',[a.id]);return {review:rows[0]||null};
  });
  app.post('/v1/reviews/me',async(req)=>{
    const a=await webUser(req);const b=req.body as {rating?:unknown;body?:unknown;consent?:unknown}|null;
    if(!b||typeof b.rating!=='number'||!Number.isInteger(b.rating)||b.rating<1||b.rating>5||typeof b.body!=='string'||b.body.trim().length<10||b.body.trim().length>1000||b.consent!==true)throw invalid();
    await pool.query(`INSERT INTO vyrox_web_reviews(id,user_id,display_name,rating,body) VALUES($1,$2,$3,$4,$5)
      ON CONFLICT(user_id) DO UPDATE SET id=EXCLUDED.id,display_name=EXCLUDED.display_name,rating=EXCLUDED.rating,body=EXCLUDED.body,state='pending',submitted_at=now(),moderated_at=NULL,moderator_id=NULL,moderation_reason=NULL`,[randomUUID(),a.id,a.username.slice(0,100),b.rating,b.body.trim()]);return {ok:true,state:'pending'};
  });
  app.delete('/v1/reviews/me',async(req)=>{const a=await webUser(req);await pool.query('DELETE FROM vyrox_web_reviews WHERE user_id=$1',[a.id]);return {ok:true};});
  app.get('/v1/admin/reviews',async(req)=>{
    await webUser(req,true);const q=req.query as {state?:string;offset?:string};const state=q.state||'pending';if(!['pending','published','rejected'].includes(state))throw new ApiError(400,'invalid_state');const offset=Number(q.offset||0);if(!Number.isSafeInteger(offset)||offset<0||offset>1000000)throw new ApiError(400,'invalid_offset');
    const {rows}=await pool.query(`SELECT id,display_name AS "displayName",rating,body,state,submitted_at AS "submittedAt",moderation_reason AS reason FROM vyrox_web_reviews WHERE state=$1 ORDER BY submitted_at DESC,id LIMIT 50 OFFSET $2`,[state,offset]);return {reviews:rows};
  });
  app.post('/v1/admin/reviews/:id/moderate',async(req)=>{
    const a=await webUser(req,true);const {id}=req.params as {id:string};const b=req.body as {action?:unknown;reason?:unknown}|null;
    if(!uuid.test(id)||!b||!['approve','reject','unpublish'].includes(String(b.action)))throw new ApiError(400,'invalid_action');
    const action=String(b.action);const reason=typeof b.reason==='string'?b.reason.trim():'';
    if(action!=='approve'&&(reason.length<3||reason.length>300))throw new ApiError(400,'reason_required','Indique un motif de modération (3 à 300 caractères).');
    const from=action==='unpublish'?'published':'pending';const to=action==='approve'?'published':'rejected';
    const r=await pool.query('UPDATE vyrox_web_reviews SET state=$1,moderated_at=now(),moderator_id=$2,moderation_reason=$3 WHERE id=$4 AND state=$5',[to,a.id,action==='approve'?null:reason,id,from]);
    if(!r.rowCount)throw new ApiError(409,'review_changed','Avis modifié ou déjà traité. Actualise la liste.');return {ok:true,state:to};
  });
}
