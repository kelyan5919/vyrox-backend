/**
 * VYROX: releases signées. Extension additive au backend Fastify existant.
 * Authentification admin: identité de session web vérifiée par requireAuth.
 * Attention: la signature Tauri est vérifiée à l'installation dans le client,
 * jamais calculée à partir du nom du MSI ni remplacée par son empreinte SHA256.
 */
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { createReadStream } from 'node:fs';
import { mkdir, readFile, writeFile, rename, stat, rm } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { z } from 'zod';
import { requireAuth } from '../auth.js';
import { ApiError } from '../errors.js';

const root = process.env.VYROX_RELEASES_DIR || fileURLToPath(new URL('../../data/vyrox_releases/', import.meta.url));
const indexFile = path.join(root, 'index.json');
const artifactsDir = path.join(root, 'artifacts');
const MAX_BYTES = 200 * 1024 * 1024; // limite explicite pour protéger la RAM serveur
const versionSchema = /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.-]{1,60})?$/;
const draftInput = z.object({
  version: z.string().trim().regex(versionSchema),
  channel: z.enum(['stable', 'beta']),
  notes: z.string().trim().min(3).max(8000),
});
type Channel = 'stable' | 'beta';
type Release = {
  id: string; version: string; channel: Channel; notes: string;
  signature: string; filename: string | null; size: number | null;
  sha256: string | null; publishedAt: string | null;
  createdAt: string; createdBy: string;
};
type Store = { releases: Release[] };
const bare: Store = { releases: [] };
let queue: Promise<unknown> = Promise.resolve();

async function ensureStore(): Promise<void> {
  await mkdir(artifactsDir, { recursive: true, mode: 0o700 });
}
async function load(): Promise<Store> {
  await ensureStore();
  try {
    const parsed = JSON.parse(await readFile(indexFile, 'utf8')) as Store;
    return { releases: Array.isArray(parsed.releases) ? parsed.releases : [] };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { ...bare, releases: [] };
    throw error; // Ne jamais écraser silencieusement un index corrompu.
  }
}
async function save(store: Store): Promise<void> {
  const temporary = `${indexFile}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
    await rename(temporary, indexFile);
  } catch (e) { await rm(temporary, { force: true }).catch(() => {}); throw e; }
}
function transaction<T>(action: (store: Store) => Promise<T> | T): Promise<T> {
  const task = queue.then(async () => {
    const store = await load();
    const output = await action(store);
    await save(store);
    return output;
  });
  queue = task.catch(() => {});
  return task;
}
async function owner(req: FastifyRequest): Promise<void> {
  await requireAuth(req);
  if (req.auth?.sessionKind !== 'web' || req.auth.role !== 'owner') {
    throw new ApiError(403, 'forbidden', 'Réservé au compte propriétaire connecté sur le panel.');
  }
}
function checkOrigin(req: FastifyRequest): void {
  // Une origine explicite est exigée pour les actions effectuées par le panel.
  const origin = req.headers.origin;
  if (typeof origin !== 'string')
    throw new ApiError(403, 'origin_required', 'Origine de la requête manquante.');
  try {
    const parsed = new URL(origin);
    const configured = new URL(process.env.PUBLIC_API_URL || 'http://localhost:8080');
    // Comparaison d'origine complète (schéma, hôte, port) : pas de downgrade HTTPS.
    // Le Host HTTP peut être réécrit par le reverse proxy : on compare à l'URL publique.
    if (parsed.origin !== configured.origin || parsed.username || parsed.password ||
        (configured.protocol === 'https:' && parsed.protocol !== 'https:'))
      throw new Error('origin');
  } catch {
    throw new ApiError(403, 'origin_invalid', 'Requête intersite refusée.');
  }
}
async function ownerMutation(req: FastifyRequest): Promise<void> {
  await owner(req); checkOrigin(req);
  if (process.env.NODE_ENV === 'production' && !process.env.VYROX_RELEASES_DIR) throw new ApiError(503, 'storage_required', 'Configure un stockage persistant avant de publier des versions.');
}
function find(store: Store, id: string): Release {
  const item = store.releases.find(r => r.id === id);
  if (!item) throw new ApiError(404, 'not_found', 'Version introuvable.');
  return item;
}
function isUpdaterZip(name: string | null): boolean {
  return !!name && /\.(?:msi|nsis)\.zip$/i.test(name);
}
function view(item: Release) {
  const { signature: _privateSig, ...rest } = item;
  return { ...rest, hasSignature: !!item.signature, hasZip: !!item.sha256 && !!item.filename?.toLowerCase().endsWith('.zip'),
    hasArtifact: !!item.sha256, installableZip: isUpdaterZip(item.filename) };
}
function semverParts(v: string): number[] {
  return v.split('-')[0].split('.').map(Number);
}
function isNewer(a: string, b: string): boolean {
  if (!versionSchema.test(b)) return true;
  const x = semverParts(a), y = semverParts(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return a !== b && !a.includes('-') && b.includes('-');
}
function latest(store: Store, channel: Channel, updaterOnly = false): Release | null {
  const list = store.releases.filter(x => x.channel === channel && x.publishedAt && x.sha256 &&
    (!updaterOnly || (x.signature && isUpdaterZip(x.filename))));
  list.sort((a, b) => isNewer(a.version, b.version) ? -1 : isNewer(b.version, a.version) ? 1 : (b.publishedAt || '').localeCompare(a.publishedAt || ''));
  return list[0] ?? null;
}
const publicBase = (): string | null => {
  const value = (process.env.VYROX_PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  try { return new URL(value).protocol === 'https:' ? value : null; } catch { return null; }
};
function validId(req: FastifyRequest): string {
  const id = (req.params as { id?: string }).id ?? '';
  if (!/^[0-9a-f-]{36}$/.test(id)) throw new ApiError(400, 'invalid_id', 'Identifiant invalide.');
  return id;
}
async function sendArtifact(item: Release, reply: FastifyReply) {
  // Compatibilité avec les versions MSI publiées avant le passage au ZIP.
  const ext = item.filename?.toLowerCase().endsWith('.zip') ? '.zip' : '.msi';
  const file = path.join(artifactsDir, `${item.id}${ext}`);
  const st = await stat(file).catch(() => null);
  if (!st || !item.sha256 || st.size !== item.size)
    throw new ApiError(503, 'artifact_unavailable', 'Fichier de version indisponible.');
  reply.header('Content-Type', 'application/octet-stream');
  reply.header('X-Content-Type-Options', 'nosniff');
  reply.header('Content-Disposition', `attachment; filename="${item.filename || `vyrox-${item.version}.msi`}"`);
  return reply.send(createReadStream(file));
}
export async function vyroxReleasesRoutes(app: FastifyInstance): Promise<void> {
  if (!app.hasContentTypeParser('application/octet-stream')) {
    app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: MAX_BYTES }, (_req, body, done) => done(null, body));
  }

  // Compatible avec l'écran Mises à jour de VYROX 0.3.4.
  app.get('/v1/public/updates', async () => {
    const rel = latest(await load(), 'stable');
    if (!rel) return { version: null, notes: '', channel: 'stable' };
    const downloadPath = `/v1/releases/${rel.id}/download`;
    const base = publicBase(); // URL HTTPS configurée pour les distributions publiques
    return { version: rel.version, notes: rel.notes, publishedAt: rel.publishedAt,
      channel: 'stable', format: rel.filename?.toLowerCase().endsWith('.zip') ? 'zip' : 'msi',
      installable: Boolean(rel.signature && isUpdaterZip(rel.filename)), downloadPath,
      downloadUrl: base ? `${base}${downloadPath}` : null };
  });
  // Manifeste dynamique signé pour Tauri. Fonctionne uniquement en HTTPS public.
  app.get('/v1/updates/tauri/:target/:arch/:current', async (req, reply) => {
    const p = req.params as {target: string; arch: string; current: string};
    if (p.target !== 'windows' || p.arch !== 'x86_64') return reply.code(204).send();
    const rel = latest(await load(), 'stable', true);
    if (!rel || !isNewer(rel.version, p.current)) return reply.code(204).send();
    const base = publicBase();
    if (!base) return reply.code(503).send({error:'https_not_configured',message:'Hébergement HTTPS non configuré.'});
    return { version:rel.version, notes:rel.notes, pub_date:rel.publishedAt,
      url:`${base}/v1/releases/${rel.id}/download`, signature:rel.signature };
  });
  app.get('/v1/releases/:id/download', async (req, reply) => {
    const rel = find(await load(), validId(req));
    if (rel.channel !== 'stable' || !rel.publishedAt)
      throw new ApiError(404, 'not_found', 'Version non publique.');
    return sendArtifact(rel, reply);
  });
  app.get('/v1/admin/releases', { onRequest: owner }, async () => {
    const store = await load();
    return { releases: store.releases.sort((a,b)=>b.createdAt.localeCompare(a.createdAt)).map(view) };
  });
  app.get('/v1/admin/releases/beta/latest', { onRequest: owner }, async () => {
    const rel = latest(await load(), 'beta');
    return { release: rel ? view(rel) : null };
  });
  app.get('/v1/admin/releases/:id/download', { onRequest: owner }, async (req, reply) => {
    const item = find(await load(), validId(req));
    if (!item.publishedAt) throw new ApiError(409, 'draft', 'Brouillon non publié.');
    return sendArtifact(item, reply); // bêta: strictement propriétaire
  });
  app.post('/v1/admin/releases/drafts', { onRequest: ownerMutation }, async (req, reply) => {
    const input = draftInput.parse(req.body);
    const created = await transaction(store => {
      if (store.releases.some(r => r.version === input.version && r.channel === input.channel))
        throw new ApiError(409, 'duplicate_version', 'Version déjà créée pour ce canal.');
      const item: Release = { id: randomUUID(), version:input.version, channel:input.channel, notes:input.notes,
        signature:'', filename:null, size:null, sha256:null, publishedAt:null,
        createdAt:new Date().toISOString(), createdBy:req.auth!.id };
      store.releases.push(item); return view(item);
    });
    return reply.code(201).send({release:created});
  });
  app.post('/v1/admin/releases/drafts/:id/signature', { onRequest: ownerMutation }, async (req) => {
    const sig = z.object({signature:z.string().trim().min(80).max(12000)}).parse(req.body).signature;
    // Tauri produit un contenu .sig, pas un chemin vers un fichier.
    if (!/^[A-Za-z0-9+/=\r\n]+$/.test(sig))
      throw new ApiError(400, 'bad_signature', 'Contenu de signature Tauri invalide.');
    return transaction(store => { const r = find(store, validId(req));
      if (r.publishedAt) throw new ApiError(409, 'already_published','Version déjà publiée.');
      r.signature = sig; return {release:view(r)};
    });
  });
  // Le panel accepte les ZIP. Seuls les bundles Tauri .msi.zip/.nsis.zip avec
  // leur signature .sig pourront etre publies comme mises a jour installables.
  app.post('/v1/admin/releases/drafts/:id/zip', {
    onRequest: ownerMutation, bodyLimit: MAX_BYTES,
  }, async (req, reply) => {
    const data = req.body;
    if (!Buffer.isBuffer(data) || data.length < 1024 || data.length > MAX_BYTES)
      throw new ApiError(400, 'invalid_zip', 'Choisis une archive ZIP valide (200 Mo maximum).');
    const rawName = req.headers['x-vyrox-artifact-name'];
    if (typeof rawName !== 'string' || rawName.length > 300)
      throw new ApiError(400, 'missing_filename', 'Nom du fichier ZIP obligatoire.');
    let name = '';
    try { name = decodeURIComponent(rawName); } catch {
      throw new ApiError(400, 'invalid_filename', 'Nom du fichier ZIP invalide.');
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,180}\.zip$/i.test(name))
      throw new ApiError(400, 'invalid_filename', 'Nom ZIP invalide : chiffres, lettres, tirets et points uniquement.');
    // Signature locale ZIP + enregistrement End Of Central Directory.
    // Le serveur ne decomprime ni n'execute le contenu.
    if (data.readUInt32LE(0) !== 0x04034b50 ||
      data.subarray(Math.max(0, data.length - 65557)).lastIndexOf(Buffer.from([0x50,0x4b,0x05,0x06])) < 0)
      throw new ApiError(400, 'invalid_zip', 'Ce fichier ne semble pas etre une archive ZIP.');
    const id = validId(req);
    const checksum = createHash('sha256').update(data).digest('hex');
    const temporary = path.join(artifactsDir, `${id}.${randomUUID()}.tmp`);
    await ensureStore();
    await writeFile(temporary, data, {mode:0o600});
    try {
      const item = await transaction(async store => {
        const r = find(store, id);
        if (r.publishedAt) throw new ApiError(409,'already_published','Version deja publiee.');
        await rename(temporary, path.join(artifactsDir, `${id}.zip`));
        r.filename = name; r.size=data.length; r.sha256=checksum;
        r.signature = ''; // La signature precedente ne s'applique plus apres un nouvel upload.
        return view(r);
      });
      return reply.code(201).send({release:item});
    } finally { await rm(temporary, {force:true}).catch(()=>{}); }
  });
  app.post('/v1/admin/releases/:id/publish', { onRequest: ownerMutation }, async (req) => {
    return transaction(async store => {
      const r = find(store, validId(req));
      if (r.publishedAt) throw new ApiError(409,'already_published','Version déjà publiée.');
      if (!r.sha256 || !r.size || !r.filename?.toLowerCase().endsWith('.zip'))
        throw new ApiError(400,'incomplete_release','Un ZIP valide est necessaire avant publication.');
      if (isUpdaterZip(r.filename) && !r.signature)
        throw new ApiError(400,'missing_signature','Ce ZIP Tauri requiert sa signature .zip.sig.');
      // ZIP ordinaire : publication en telechargement manuel uniquement.
      // Le manifeste Tauri n'expose QUE les ZIP signés de format Tauri.
      const file = path.join(artifactsDir, `${r.id}.zip`);
      const bytes = await readFile(file);
      if (createHash('sha256').update(bytes).digest('hex') !== r.sha256)
        throw new ApiError(409,'file_modified','Le ZIP a ete modifie depuis son depot.');
      const current = latest(store,r.channel);
      if (current && !isNewer(r.version,current.version))
        throw new ApiError(409,'old_version','La version publiée doit être plus récente que la version actuelle du canal.');
      r.publishedAt = new Date().toISOString();
      return {release:view(r)};
    });
  });
}
