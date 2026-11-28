import {
  createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, sign, verify,
} from 'node:crypto';

// 31 caractères sans I, L, O, 0, 1 (lisibles). 248 = 31 * 8 -> tirage sans biais.
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

export function generateKey(): string {
  const chars: string[] = [];
  while (chars.length < 16) {
    for (const b of randomBytes(32)) {
      if (b < 248 && chars.length < 16) chars.push(ALPHABET[b % 31]);
    }
  }
  const s = chars.join('');
  return `OPT-${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}`;
}

/** Accepte minuscules, espaces, tirets manquants. Renvoie null si le format est invalide. */
export function normalizeKey(input: string): string | null {
  const s = input.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!s.startsWith('OPT')) return null;
  const body = s.slice(3);
  if (body.length !== 16) return null;
  for (const c of body) if (!ALPHABET.includes(c)) return null;
  return `OPT-${body.slice(0, 4)}-${body.slice(4, 8)}-${body.slice(8, 12)}-${body.slice(12, 16)}`;
}

export function hashKey(key: string, pepper: Buffer): string {
  return createHmac('sha256', pepper).update(key).digest('hex');
}

function encKey(pepper: Buffer): Buffer {
  return createHmac('sha256', pepper).update('optipc-key-enc-v1').digest();
}

/** Chiffre une clé "Available" (AES-256-GCM). Effacée de la base dès qu'elle n'est plus disponible. */
export function encryptKey(key: string, pepper: Buffer): string {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', encKey(pepper), iv);
  const ct = Buffer.concat([c.update(key, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}

export function decryptKey(blob: string, pepper: Buffer): string | null {
  try {
    const b = Buffer.from(blob, 'base64');
    const d = createDecipheriv('aes-256-gcm', encKey(pepper), b.subarray(0, 12));
    d.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
  } catch {
    return null;
  }
}

export function keyHint(key: string): string {
  return key.slice(-4);
}

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

// ---- Jeton de licence signé (JWT ES256 : ECDSA P-256 + SHA-256, signature IEEE P1363) ----
// L'application vérifie la signature avec la clé publique intégrée (ECDsa.VerifyData en .NET).

const b64u = (b: Buffer | string) => Buffer.from(b).toString('base64url');

export interface LicenseTokenPayload {
  v: 1;
  sub: string;                 // id utilisateur
  plan: 'free' | 'premium' | 'ultra';
  lic_exp: number | null;      // expiration de la licence (epoch s), null = lifetime ou free
  mid: string;                 // empreinte de la machine
  iat: number;
  exp: number;                 // validité du jeton : au-delà, l'app doit se resynchroniser
}

export function signToken(payload: LicenseTokenPayload, privateKeyPem: string): string {
  const header = b64u(JSON.stringify({ alg: 'ES256', typ: 'OPTL' }));
  const body = b64u(JSON.stringify(payload));
  const sig = sign('sha256', Buffer.from(`${header}.${body}`), { key: privateKeyPem, dsaEncoding: 'ieee-p1363' });
  return `${header}.${body}.${b64u(sig)}`;
}

export function verifyToken(token: string, publicKeyPem: string, nowSec = Math.floor(Date.now() / 1000)): LicenseTokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [h, b, s] = parts;
  try {
    const ok = verify('sha256', Buffer.from(`${h}.${b}`), { key: publicKeyPem, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'));
    if (!ok) return null;
    const payload = JSON.parse(Buffer.from(b, 'base64url').toString('utf8')) as LicenseTokenPayload;
    if (payload.exp <= nowSec) return null;
    return payload;
  } catch {
    return null;
  }
}

/** Code promo : insensible à la casse, 3 à 40 caractères [A-Z0-9_-]. Renvoie null si invalide. */
export function normalizePromoCode(input: string): string | null {
  const s = input.trim().toUpperCase();
  return /^[A-Z0-9_-]{3,40}$/.test(s) ? s : null;
}
