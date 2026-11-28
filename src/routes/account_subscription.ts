import type { FastifyInstance } from 'fastify';
import { requireAuth } from '../auth.js';
import { licenseState } from '../license.js';

export async function accountSubscriptionRoutes(app: FastifyInstance) {
  app.get('/v1/account/subscription', {
    preHandler: requireAuth
  }, async (req) => {
    const license = await licenseState(req.auth!.id);

    return {
      plan: license.plan,
      lifetime: license.lifetime,
      expiresAt: license.expiresAt
    };
  });
}
