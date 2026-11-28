import { readFile } from 'node:fs/promises';
import type { FastifyInstance } from 'fastify';

// Le panel est une simple page statique (aucun secret). Toute action passe par l'API,
// qui vérifie la session ET la permission côté serveur.
const root = new URL('../../admin-ui/', import.meta.url);
const files: Record<string, [string, string]> = {
  '/admin': ['index.html', 'text/html; charset=utf-8'],
  '/admin/app.js': ['app.js', 'application/javascript; charset=utf-8'],
  '/admin/app.css': ['app.css', 'text/css; charset=utf-8'],
};

export async function panelRoutes(app: FastifyInstance): Promise<void> {
  for (const [route, [file, type]] of Object.entries(files)) {
    app.get(route, async (_req, reply) => {
      const body = await readFile(new URL(file, root));
      return reply.header('Cache-Control', 'no-store').header('X-Robots-Tag', 'noindex').type(type).send(body);
    });
  }
}
