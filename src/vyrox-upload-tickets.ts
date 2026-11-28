import { createHash, randomBytes } from 'node:crypto';
type Grant = { releaseId: string; session: string; origin: string; expires: number };
const digest = (token: string) => createHash('sha256').update(token).digest('hex');
export class UploadTickets {
  private entries = new Map<string, Grant>();
  constructor(private readonly ttl = 120000, private readonly max = 20) {}
  issue(releaseId: string, session: string, origin: string, now = Date.now()) {
    for (const [key, grant] of this.entries) if (grant.expires <= now) this.entries.delete(key);
    if (this.entries.size >= this.max) throw new Error('Trop de tickets actifs');
    const token = randomBytes(32).toString('base64url');
    this.entries.set(digest(token), { releaseId, session, origin, expires: now + this.ttl });
    return { token, expiresIn: Math.floor(this.ttl / 1000) };
  }
  consume(token: string, releaseId: string, origin: string, now = Date.now()): Grant | null {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    const key = digest(token), grant = this.entries.get(key);
    if (!grant) return null;
    if (grant.expires <= now) { this.entries.delete(key); return null; }
    if (grant.releaseId !== releaseId || grant.origin !== origin) return null;
    this.entries.delete(key);
    return grant;
  }
}
