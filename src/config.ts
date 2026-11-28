function req(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Variable d'environnement manquante : ${name} (voir .env.example)`);
  return v;
}

export const config = {
  port: Number(process.env.PORT ?? 8080),
  publicApiUrl: req('PUBLIC_API_URL').replace(/\/$/, ''),
  webOrigin: req('WEB_ORIGIN').replace(/\/$/, ''),
  discord: {
    clientId: req('DISCORD_CLIENT_ID'),
    clientSecret: req('DISCORD_CLIENT_SECRET'),
  },
  keyPepper: Buffer.from(req('KEY_PEPPER'), 'hex'),
  signingPrivateKey: Buffer.from(req('SIGNING_PRIVATE_KEY_B64'), 'base64').toString('utf8'),
  signingPublicKey: Buffer.from(req('SIGNING_PUBLIC_KEY_B64'), 'base64').toString('utf8'),
  tokenTtlHours: Number(process.env.TOKEN_TTL_HOURS ?? 72),
  // Anti-partage : nombre maximal de PC par compte selon la formule
  maxDevices: { free: 5, premium: 2, ultra: 3 } as Record<'free' | 'premium' | 'ultra', number>,
  cookieSecure: process.env.NODE_ENV === 'production',
};

if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) throw new Error('PORT invalide.');
if (!Number.isFinite(config.tokenTtlHours) || config.tokenTtlHours <= 0 || config.tokenTtlHours > 720) throw new Error('TOKEN_TTL_HOURS invalide.');
if (!/^[a-fA-F0-9]{64,}$/.test(req('KEY_PEPPER')) || req('KEY_PEPPER').length % 2 !== 0) throw new Error('KEY_PEPPER doit être une chaîne hexadécimale valide.');
if (config.keyPepper.length < 32) throw new Error('KEY_PEPPER doit faire au moins 32 octets (64 caractères hex).');

// En production, les redirections OAuth et les cookies doivent utiliser HTTPS.
if (process.env.NODE_ENV === 'production') {
  for (const [name, value] of [['PUBLIC_API_URL', config.publicApiUrl], ['WEB_ORIGIN', config.webOrigin]] as const) {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.origin !== value) {
      throw new Error(`${name} doit être une origine HTTPS sans identifiants en production.`);
    }
  }
}
