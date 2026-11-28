/**
 * VYROX : registre financier INTERNE.
 * Ce module n'encaisse pas de fonds et ne crée pas de factures fiscalement conformes.
 * Réservé au rôle "owner". Authentification via la session WEB existante.
 */
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { pool } from '../db.js';
import { requireAuth } from '../auth.js';
import { ApiError } from '../errors.js';

async function requireBillingOwner(req: FastifyRequest): Promise<void> {
  await requireAuth(req);
  if (req.auth?.sessionKind !== 'web' || req.auth.role !== 'owner') {
    throw new ApiError(403, 'forbidden', 'Accès financier réservé au propriétaire.');
  }
}

const listInput = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).max(100000).default(0),
});
const invoiceInput = z.object({
  clientName: z.string().trim().min(1).max(120),
  discordId: z.string().trim().regex(/^\d{16,22}$/).nullable().optional(),
  tier: z.enum(['premium', 'ultra', 'other']),
  amountCents: z.number().int().min(1).max(10000000),
  dueAt: z.string().datetime({ offset: true }).nullable().optional(),
  note: z.string().trim().max(500).nullable().optional(),
});
const paymentInput = z.object({
  amountCents: z.number().int().min(1).max(10000000),
  method: z.enum(['bank_transfer', 'card_external', 'cash', 'other']),
  externalReference: z.string().trim().min(1).max(120),
  note: z.string().trim().max(500).nullable().optional(),
});
const idInput = z.object({ id: z.string().uuid() });

// Un solde résulte exclusivement de règlements saisis. Aucune licence => aucun revenu présumé.
const INVOICE_VIEW = `
  SELECT i.*, COALESCE(p.paid_cents,0)::integer AS paid_cents,
    CASE
      WHEN i.state = 'void' THEN 'void'
      WHEN COALESCE(p.paid_cents,0) >= i.amount_cents THEN 'paid'
      WHEN COALESCE(p.paid_cents,0) > 0 THEN 'partial'
      WHEN i.due_at IS NOT NULL AND i.due_at < now() THEN 'overdue'
      ELSE 'unpaid'
    END AS billing_status
  FROM vyrox_billing_invoices i
  LEFT JOIN (
    SELECT invoice_id, SUM(amount_cents) AS paid_cents
    FROM vyrox_billing_payments GROUP BY invoice_id
  ) p ON p.invoice_id = i.id
`;

export async function billingAdminRoutes(app: FastifyInstance): Promise<void> {
  app.get('/v1/admin/billing/summary', { preHandler: requireBillingOwner }, async () => {
    const { rows } = await pool.query(`
      WITH invoices AS (${INVOICE_VIEW})
      SELECT
        COALESCE(SUM(paid_cents),0)::bigint AS received_cents,
        COALESCE(SUM(CASE WHEN state <> 'void' THEN GREATEST(amount_cents-paid_cents,0) ELSE 0 END),0)::bigint AS outstanding_cents,
        COUNT(*) FILTER (WHERE billing_status = 'unpaid')::integer AS unpaid_count,
        COUNT(*) FILTER (WHERE billing_status = 'overdue')::integer AS overdue_count,
        COUNT(*) FILTER (WHERE billing_status = 'paid')::integer AS paid_count,
        COUNT(*)::integer AS total_count
      FROM invoices
    `);
    const r = rows[0];
    return {
      received_cents: Number(r.received_cents),
      outstanding_cents: Number(r.outstanding_cents),
      unpaid_count: r.unpaid_count,
      overdue_count: r.overdue_count,
      paid_count: r.paid_count,
      total_count: r.total_count,
    };
  });

  app.get('/v1/admin/billing/invoices', { preHandler: requireBillingOwner }, async (req) => {
    const q = listInput.extend({
      status: z.enum(['', 'paid', 'unpaid', 'overdue', 'partial', 'void']).default(''),
      q: z.string().trim().max(120).default(''),
    }).parse(req.query);
    const { rows } = await pool.query(`
      SELECT * FROM (${INVOICE_VIEW}) v
      WHERE ($1::text = '' OR billing_status = $1)
        AND ($2::text = '' OR client_name ILIKE '%' || $2 || '%'
          OR COALESCE(discord_id,'') LIKE '%' || $2 || '%'
          OR reference ILIKE '%' || $2 || '%')
      ORDER BY created_at DESC
      LIMIT $3 OFFSET $4
    `, [q.status, q.q, q.limit, q.offset]);
    return { invoices: rows };
  });

  app.post('/v1/admin/billing/invoices', { preHandler: requireBillingOwner }, async (req, reply) => {
    const b = invoiceInput.parse(req.body);
    const reference = `VYR-SUIVI-${new Date().getUTCFullYear()}-${String((await pool.query(
      `SELECT nextval('vyrox_billing_reference_seq') AS n`
    )).rows[0].n).padStart(6, '0')}`;
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query(`
        INSERT INTO vyrox_billing_invoices
          (reference,client_name,discord_id,tier,amount_cents,due_at,note,created_by)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *
      `, [reference, b.clientName, b.discordId ?? null, b.tier, b.amountCents, b.dueAt ?? null, b.note ?? null, req.auth!.id]);
      await client.query(`
        INSERT INTO vyrox_billing_events (invoice_id,action,actor_id,details)
        VALUES ($1,'invoice_created',$2,$3)
      `, [rows[0].id, req.auth!.id, { amountCents: b.amountCents, reference }]);
      await client.query('COMMIT');
      return reply.code(201).send({ invoice: rows[0] });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  });

  app.get('/v1/admin/billing/payments', { preHandler: requireBillingOwner }, async (req) => {
    const q = listInput.parse(req.query);
    const { rows } = await pool.query(`
      SELECT p.*, i.reference AS invoice_reference, i.client_name
      FROM vyrox_billing_payments p JOIN vyrox_billing_invoices i ON i.id = p.invoice_id
      ORDER BY p.created_at DESC LIMIT $1 OFFSET $2
    `, [q.limit, q.offset]);
    return { payments: rows };
  });

  app.post('/v1/admin/billing/invoices/:id/payments', { preHandler: requireBillingOwner }, async (req, reply) => {
    const { id } = idInput.parse(req.params);
    const b = paymentInput.parse(req.body);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const inv = (await client.query(`
        SELECT id,amount_cents,state FROM vyrox_billing_invoices WHERE id = $1 FOR UPDATE
      `, [id])).rows[0];
      if (!inv) { await client.query('ROLLBACK'); return reply.code(404).send({ message: 'Facture introuvable.' }); }
      if (inv.state !== 'open') { await client.query('ROLLBACK'); return reply.code(409).send({ message: 'Facture annulée.' }); }
      const total = Number((await client.query(`
        SELECT COALESCE(SUM(amount_cents),0) AS paid_cents FROM vyrox_billing_payments WHERE invoice_id=$1
      `, [id])).rows[0].paid_cents);
      if (b.amountCents > Number(inv.amount_cents) - total) {
        await client.query('ROLLBACK');
        return reply.code(409).send({ message: 'Montant supérieur au solde restant.' });
      }
      const { rows } = await client.query(`
        INSERT INTO vyrox_billing_payments
          (invoice_id,amount_cents,method,external_reference,note,recorded_by)
        VALUES ($1,$2,$3,$4,$5,$6) RETURNING *
      `, [id,b.amountCents,b.method,b.externalReference,b.note ?? null,req.auth!.id]);
      await client.query(`
        INSERT INTO vyrox_billing_events (invoice_id,action,actor_id,details)
        VALUES ($1,'payment_recorded',$2,$3)
      `, [id,req.auth!.id,{ paymentId: rows[0].id, amountCents:b.amountCents, method:b.method, reference:b.externalReference }]);
      await client.query('COMMIT');
      return reply.code(201).send({ payment: rows[0] });
    } catch (e: any) {
      await client.query('ROLLBACK');
      if (e?.code === '23505') return reply.code(409).send({ message: 'Cette référence de paiement existe déjà.' });
      throw e;
    } finally {
      client.release();
    }
  });

  app.post('/v1/admin/billing/invoices/:id/void', { preHandler: requireBillingOwner }, async (req, reply) => {
    const { id } = idInput.parse(req.params);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const inv = (await client.query('SELECT * FROM vyrox_billing_invoices WHERE id=$1 FOR UPDATE', [id])).rows[0];
      if (!inv) { await client.query('ROLLBACK'); return reply.code(404).send({ message: 'Facture introuvable.' }); }
      if (inv.state !== 'open') { await client.query('ROLLBACK'); return reply.code(409).send({ message: 'Déjà annulée.' }); }
      const count = Number((await client.query('SELECT count(*) AS n FROM vyrox_billing_payments WHERE invoice_id=$1', [id])).rows[0].n);
      if (count) { await client.query('ROLLBACK'); return reply.code(409).send({ message: 'Impossible d’annuler : un paiement est enregistré.' }); }
      await client.query("UPDATE vyrox_billing_invoices SET state='void' WHERE id=$1", [id]);
      await client.query("INSERT INTO vyrox_billing_events(invoice_id,action,actor_id,details) VALUES ($1,'invoice_voided',$2,'{}'::jsonb)", [id,req.auth!.id]);
      await client.query('COMMIT');
      return { ok: true };
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  });

  app.get('/v1/admin/billing/events', { preHandler: requireBillingOwner }, async (req) => {
    const q = listInput.parse(req.query);
    const { rows } = await pool.query(`
      SELECT e.id,e.created_at,e.action,e.actor_id,e.details,i.reference AS invoice_reference
      FROM vyrox_billing_events e JOIN vyrox_billing_invoices i ON i.id = e.invoice_id
      ORDER BY e.created_at DESC,e.id DESC LIMIT $1 OFFSET $2
    `, [q.limit,q.offset]);
    return { events: rows };
  });
}
