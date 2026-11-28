import pg from 'pg';
import {readFile} from 'node:fs/promises';
if (!process.env.DATABASE_URL) throw Error('DATABASE_URL manquante');
const db=new pg.Client({connectionString:process.env.DATABASE_URL});
await db.connect();
try {
 await db.query('BEGIN');
 await db.query('SELECT pg_advisory_xact_lock(74310925)');
 const r=await db.query("SELECT to_regclass('public.vyrox_render_schema') AS marker");
 if(r.rows[0].marker){const v=await db.query('SELECT version FROM vyrox_render_schema');if(v.rows.length!==1||v.rows[0].version!==1)throw Error('Schema incompatible');}
 else { const t=await db.query("SELECT tablename FROM pg_tables WHERE schemaname='public'");if(t.rowCount)throw Error('Base non vide : migration manuelle requise. Aucune modification.'); await db.query(await readFile(new URL('../schema.sql',import.meta.url),'utf8')); }
 await db.query('COMMIT');console.log('Schema VYROX initialise.');
} catch(e){await db.query('ROLLBACK');throw e;} finally {await db.end();}
