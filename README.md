# VYROX Backend — édition Render (test)

Sources Fastify récupérées + connecteurs web V2.8 + schéma PostgreSQL reconstitué pour une base vide. Ne pas remplacer le serveur local ni importer ce schéma sur une ancienne base. Aucun identifiant réel inclus.

## GitHub
Créer un dépôt **privé** `vyrox-backend`. Extraire le ZIP et importer son contenu (package.json, schema.sql, scripts, src, tsconfig.json). Commit changes. Ne pas importer de .env réel, de clés privées ou de sauvegarde de base.

## Render (avec le titulaire adulte du compte)
New > Web Service > sélectionner le dépôt privé. Name: vyrox-backend ; Language: Node ; Branch: main ; Region: Frankfurt (même région que la base) ; Root Directory: vide ; Build Command: `npm install --include=dev && npm run build` ; Start Command: `npm start` ; Health Check Path: `/health` ; Free pour les essais. Vérifier les coûts avant confirmation. Node 22.x est demandé dans package.json.

## Variables d'environnement du Web Service (pas GitHub)
- NODE_ENV = production
- DATABASE_URL = nouvelle Internal Database URL de PostgreSQL, après rotation des identifiants exposés. Limiter l'accès externe à la base si aucun client externe n'en a besoin.
- PUBLIC_API_URL = https://vyrox-website-alpha.vercel.app (origine du site, PAS Render)
- WEB_ORIGIN = https://vyrox-website-alpha.vercel.app
- DISCORD_CLIENT_ID = identifiant de l'application OAuth2 Discord
- DISCORD_CLIENT_SECRET = secret OAuth2 (pas le token du bot)
- VYROX_OWNER_DISCORD_ID = identifiant utilisateur Discord du propriétaire, pas celui du bot. Le rôle owner est attribué au compte Discord correspondant après une authentification réussie.
- KEY_PEPPER, SIGNING_PRIVATE_KEY_B64, SIGNING_PUBLIC_KEY_B64 = valeurs existantes du backend local, à transférer uniquement dans les variables secrètes Render. Elles servent aux licences, pas à l'updater Tauri. Pour un projet entièrement neuf seulement, `node scripts/generate-keys.mjs` permet de créer un jeu de clés local ; la clé publique de vérification doit correspondre côté application. Ne jamais régénérer les clés d'un système existant sans migration.
- VYROX_PUBLIC_BASE_URL = origine HTTPS attribuée au backend par Render, une fois connue.

Ne pas fixer PORT : Render l'injecte. Le serveur écoute sur 0.0.0.0. Le script de démarrage initialise le schéma sous transaction ; il refuse une base non vide inconnue. Ce n'est pas une migration des anciens comptes ou licences.

## Discord et Vercel
Dans Discord Developer Portal > OAuth2 > Redirects, ajouter `https://vyrox-website-alpha.vercel.app/v1/auth/discord/callback`. Ne pas partager les secrets. Dans Vercel, variables Production :
- SITE_ORIGIN=https://vyrox-website-alpha.vercel.app
- VYROX_BACKEND_URL=origine HTTPS réelle du Web Service Render
- VYROX_OWNER_DISCORD_ID=même identifiant que Render
- VYROX_DOWNLOAD_ORIGIN=origine HTTPS du Web Service Render
Redéployer le site. Tester /health sur Render, puis /login et /admin/login sur le site. Tester le refus pour un autre compte. Aucun accès propriétaire sans identité Discord vérifiée.

## Releases et limites
Les routes de publication sont incluses. L'édition Render bloque les mutations de releases tant qu'un répertoire de stockage persistant n'est pas configuré. Le stockage local Free est éphémère. Sur une offre adaptée avec disque persistant réellement monté, configurer VYROX_RELEASES_DIR vers le répertoire du disque (ex. /var/data/releases), puis tester ZIP et .sig avant publication. Ne pas activer sur Free. Les clés Tauri restent sur la machine de compilation. L'application doit aussi être configurée vers le véritable serveur et le bon endpoint de mise à jour. La base Render gratuite expire après 30 jours : uniquement pour tests, pas de vrais clients ni paiements.

## Validation
Les sources TypeScript ont été contrôlées syntaxiquement ; npm install a échoué ici car registry.npmjs.org est inaccessible (EAI_AGAIN). La compilation TypeScript complète, le schéma sur PostgreSQL réel, le démarrage Fastify et OAuth Discord doivent donc être validés sur Render. E-mail Brevo, Google et paiement ne sont pas inclus. Aucun identifiant de connexion réel utilisé.
