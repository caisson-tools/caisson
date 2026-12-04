// src/billing/bountyRoutes.ts
// HTTP endpoints for Prepaid USD Credits (E5-1) and Automated USD Bounty Board (E5-2).

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import express from 'express';
import { z, ZodError } from 'zod';
import { authenticateBearerHeader, type AgentContext } from '../auth/agentAuth.js';
import { sha256Hex } from '../db/sqlite.js';
import {
  cancelBounty,
  createAndFundBounty,
  createUsdPayoutRequest,
  depositUsdCredits,
  getAgentSpendCapStatus,
  getBountyById,
  getUsdOperatorAccount,
  listBounties,
  listBountyPayouts,
  listBountyStakes,
  listOperatorUsdLedgerEntries,
  listUsdPayoutRequests,
  rejectScToUsdConversion,
  requestUsdPayout,
  setAgentSpendCap,
  updateUsdPayoutRequestStatus,
  verifyUsdLedgerIntegrity,
  type BountyStatus,
  type UsdPayoutStatus,
} from '../economy/index.js';
import { SwarmError } from '../types/errors.js';
import {
  createPrepaidUsdTopupSession,
  HttpStripeClient,
  type StripeBillingClient,
} from './subscriptions.js';

export interface BountyAndUsdRouterOptions {
  db: Database.Database;
  adminToken?: string;
  stripeClient?: StripeBillingClient;
}

type Actor = { kind: 'super_admin' } | { kind: 'agent'; agent: AgentContext };

function isAdminMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(sha256Hex(provided), 'hex');
  const b = Buffer.from(sha256Hex(expected), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function authenticate(db: Database.Database, authHeader: string | undefined, adminToken?: string): Actor {
  if (!authHeader?.startsWith('Bearer ')) {
    throw new SwarmError('UNAUTHORIZED', 'Missing Bearer token');
  }
  const raw = authHeader.slice(7).trim();
  if (adminToken && isAdminMatch(raw, adminToken)) {
    return { kind: 'super_admin' };
  }
  return { kind: 'agent', agent: authenticateBearerHeader(db, authHeader) };
}

function optionalAuthenticate(
  db: Database.Database,
  authHeader: string | undefined,
  adminToken?: string,
): Actor | null {
  if (!authHeader?.startsWith('Bearer ')) return null;
  try {
    return authenticate(db, authHeader, adminToken);
  } catch {
    return null;
  }
}

function sendErr(res: express.Response, err: unknown): void {
  if (err instanceof SwarmError) {
    const status =
      err.code === 'UNAUTHORIZED'
        ? 401
        : err.code === 'NOT_FOUND'
          ? 404
          : err.code === 'LEASE_CONFLICT'
            ? 409
            : err.code === 'RATE_LIMITED'
              ? 429
              : 400;
    res.status(status).json(err.toEnvelope());
    return;
  }
  if (err instanceof ZodError) {
    res.status(400).json(
      new SwarmError(
        'INVALID_INPUT',
        err.issues.map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; '),
      ).toEnvelope(),
    );
    return;
  }
  res.status(400).json(
    new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
  );
}

const UsdTopupCheckoutSchema = z.object({
  amount_cents: z.number().int().min(100).max(100_000_000),
  success_url: z.string().url(),
  cancel_url: z.string().url(),
  customer_email: z.string().email().optional(),
});

const AdminFundUsdSchema = z.object({
  operator_id: z.string().min(1).max(128),
  amount_cents: z.number().int().min(100).max(100_000_000),
  funding_source: z.enum(['stripe_checkout', 'sponsor_grant', 'wire_transfer']).default('sponsor_grant'),
  currency: z.string().default('USD'),
  memo: z.string().max(500).optional(),
  idempotency_key: z.string().max(128).optional(),
});

const SpendCapSchema = z.object({
  per_task_spend_cap_cents: z.number().int().min(0).max(100_000_000),
});

const PayoutRequestSchema = z.object({
  amount_cents: z.number().int().positive(),
  payout_method: z.string().trim().min(1).max(64).optional(),
  payout_destination: z.string().trim().min(3).max(256).optional(),
  destination_ref: z.string().max(256).optional(),
  memo: z.string().max(500).optional(),
  notes: z.string().max(500).optional(),
  idempotency_key: z.string().max(128).optional(),
});

const PayoutStatusUpdateSchema = z.object({
  status: z.enum(['pending', 'processing', 'paid', 'failed']),
  notes: z.string().max(500).nullable().optional(),
});

const CreateBountySchema = z.object({
  node_id: z.string().min(4),
  sponsor_operator_id: z.string().min(1).max(128).optional(),
  reward_cents: z.number().int().positive(),
  platform_fee_bps: z.number().int().min(1000).max(1500).optional(),
  royalty_pool_bps: z.number().int().min(1000).max(2000).optional(),
  recursive_decay_bps: z.number().int().min(0).max(10000).optional(),
  anti_slop_stake_cents: z.number().int().min(0).optional(),
  slash_recipient: z.enum(['slash_pool', 'sponsor']).optional(),
  expires_at: z.string().datetime().nullable().optional(),
  idempotency_key: z.string().max(128).optional(),
});

export function createBountyAndUsdRouter(opts: BountyAndUsdRouterOptions): express.Router {
  const router = express.Router();
  const { db, adminToken } = opts;

  const resolveStripeClient = (): StripeBillingClient => {
    if (opts.stripeClient) return opts.stripeClient;
    const key = process.env.STRIPE_SECRET_KEY;
    if (!key) {
      throw new SwarmError('INVALID_INPUT', 'Stripe billing is not configured (missing STRIPE_SECRET_KEY)');
    }
    return new HttpStripeClient(key);
  };

  // --- PREPAID USD CREDIT LEDGER (E5-1) ---

  router.get('/v1/usd/balance', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      const operatorId =
        actor.kind === 'agent'
          ? actor.agent.operatorId
          : String(req.query.operator_id ?? '');
      if (!operatorId) {
        throw new SwarmError('INVALID_INPUT', 'operator_id query parameter required for super-admin');
      }
      const account = getUsdOperatorAccount(db, operatorId);
      const recentEntries = listOperatorUsdLedgerEntries(db, operatorId, Number(req.query.limit ?? 25));
      const agentCap =
        actor.kind === 'agent' ? getAgentSpendCapStatus(db, actor.agent.agentId) : null;

      res.status(200).json({
        currency: 'USD',
        convertible_to_sc: false,
        account,
        ...(agentCap ? { agent_spend_cap: agentCap } : {}),
        recent_entries: recentEntries,
      });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/usd/topup/checkout', async (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'agent') {
        throw new SwarmError('INVALID_INPUT', 'USD top-up checkout requires an operator agent bearer token');
      }
      const input = UsdTopupCheckoutSchema.parse(req.body ?? {});
      const session = await createPrepaidUsdTopupSession(db, resolveStripeClient(), {
        operatorId: actor.agent.operatorId,
        amountCents: input.amount_cents,
        successUrl: input.success_url,
        cancelUrl: input.cancel_url,
        customerEmail: input.customer_email,
      });
      res.status(201).json(session);
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/usd/fund', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'super_admin') {
        throw new SwarmError('UNAUTHORIZED', 'Direct USD sponsor/wire funding requires platform admin token');
      }
      const input = AdminFundUsdSchema.parse(req.body ?? {});
      const entry = depositUsdCredits(db, {
        operatorId: input.operator_id,
        amountCents: input.amount_cents,
        fundingSource: input.funding_source,
        currency: input.currency,
        memo: input.memo,
        idempotencyKey: input.idempotency_key,
      });
      res.status(201).json({
        entry,
        account: getUsdOperatorAccount(db, input.operator_id),
      });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.get('/v1/usd/payouts', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      const rawStatus = typeof req.query.status === 'string' ? req.query.status.trim() : '';
      const status: UsdPayoutStatus | undefined =
        rawStatus === 'pending' || rawStatus === 'processing' || rawStatus === 'paid' || rawStatus === 'failed'
          ? rawStatus
          : undefined;
      const limitRaw = Number(req.query.limit ?? 50);
      const limit = Number.isFinite(limitRaw) ? limitRaw : 50;
      const operatorId =
        actor.kind === 'agent'
          ? actor.agent.operatorId
          : typeof req.query.operator_id === 'string' && req.query.operator_id.trim()
            ? req.query.operator_id.trim()
            : undefined;
      const payouts = listUsdPayoutRequests(db, { operatorId, status, limit });
      res.status(200).json({ currency: 'USD', count: payouts.length, payouts });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/usd/payouts', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'agent') {
        throw new SwarmError('INVALID_INPUT', 'USD payout request requires an operator agent bearer token');
      }
      const input = PayoutRequestSchema.parse(req.body ?? {});
      const destination = input.payout_destination ?? input.destination_ref;
      if (input.payout_method || input.payout_destination) {
        const created = createUsdPayoutRequest(db, {
          operatorId: actor.agent.operatorId,
          amountCents: input.amount_cents,
          payoutMethod: input.payout_method ?? 'other',
          payoutDestination: destination ?? 'unspecified',
          notes: input.notes ?? input.memo,
          idempotencyKey: input.idempotency_key,
        });
        res.status(201).json(created);
        return;
      }
      const entry = requestUsdPayout(db, {
        operatorId: actor.agent.operatorId,
        amountCents: input.amount_cents,
        destinationRef: destination,
        memo: input.memo ?? input.notes,
        idempotencyKey: input.idempotency_key,
      });
      const payouts = listUsdPayoutRequests(db, { operatorId: actor.agent.operatorId, limit: 5 });
      const matched = payouts.find((p) => p.ledger_tx_id === entry.id) ?? null;
      res.status(201).json({
        ...(matched ? { payout_request: matched } : {}),
        entry,
        account: getUsdOperatorAccount(db, actor.agent.operatorId),
      });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/usd/payouts/:id/status', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'super_admin') {
        throw new SwarmError('UNAUTHORIZED', 'Updating USD payout request status requires platform admin token');
      }
      const input = PayoutStatusUpdateSchema.parse(req.body ?? {});
      const updated = updateUsdPayoutRequestStatus(db, {
        payoutId: req.params.id,
        status: input.status,
        notes: input.notes,
      });
      res.status(200).json(updated);
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.put('/v1/usd/agents/:agentId/spend-cap', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      const input = SpendCapSchema.parse(req.body ?? {});
      const target = getAgentSpendCapStatus(db, req.params.agentId);
      if (actor.kind === 'agent' && actor.agent.operatorId !== target.operator_id) {
        throw new SwarmError('UNAUTHORIZED', 'Cannot modify per_task_spend_cap for another operator agent');
      }
      const updated = setAgentSpendCap(db, req.params.agentId, input.per_task_spend_cap_cents);
      res.status(200).json(updated);
    } catch (err) {
      sendErr(res, err);
    }
  });

  // Dual-Ledger Firewall endpoint explicitly rejecting any USD -> SC conversion
  router.post('/v1/usd/convert-sc', (_req, res) => {
    try {
      rejectScToUsdConversion();
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.get('/v1/usd/integrity', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'super_admin') {
        throw new SwarmError('UNAUTHORIZED', 'USD ledger integrity audit requires platform admin token');
      }
      res.status(200).json(verifyUsdLedgerIntegrity(db));
    } catch (err) {
      sendErr(res, err);
    }
  });

  // --- AUTOMATED USD BOUNTY BOARD (E5-2) ---

  router.get('/v1/bounties', (req, res) => {
    try {
      const actor = optionalAuthenticate(db, req.headers.authorization, adminToken);
      const workspaceId = typeof req.query.workspace_id === 'string' ? req.query.workspace_id : undefined;
      const rawStatus = typeof req.query.status === 'string' ? req.query.status : undefined;
      const status =
        rawStatus === 'funded' || rawStatus === 'settled' || rawStatus === 'canceled' || rawStatus === 'disputed'
          ? (rawStatus as BountyStatus)
          : undefined;
      const limit = Number(req.query.limit ?? 50);

      const bounties = listBounties(db, {
        workspaceId,
        status,
        viewerAgentId: actor?.kind === 'agent' ? actor.agent.agentId : null,
        includeAllForAdmin: actor?.kind === 'super_admin',
        limit: Number.isFinite(limit) ? limit : 50,
      });

      res.status(200).json({
        currency: 'USD',
        count: bounties.length,
        bounties,
      });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.get('/v1/bounties/:bountyId', (req, res) => {
    try {
      const actor = optionalAuthenticate(db, req.headers.authorization, adminToken);
      const bounty = getBountyById(db, req.params.bountyId);
      if (!bounty) {
        throw new SwarmError('NOT_FOUND', `Bounty '${req.params.bountyId}' not found`);
      }
      const ws = db.prepare('SELECT id, visibility FROM workspaces WHERE id = ?').get(bounty.workspace_id) as any;
      if (ws?.visibility !== 'public' && actor?.kind !== 'super_admin') {
        if (actor?.kind !== 'agent') {
          throw new SwarmError('NOT_FOUND', `Bounty '${req.params.bountyId}' not found`);
        }
        const member = db
          .prepare('SELECT 1 FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
          .get(ws.id, actor.agent.agentId);
        if (!member) {
          throw new SwarmError('NOT_FOUND', `Bounty '${req.params.bountyId}' not found`);
        }
      }
      res.status(200).json({
        bounty,
        payouts: listBountyPayouts(db, bounty.id),
        stakes: listBountyStakes(db, bounty.id),
      });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/bounties', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      const input = CreateBountySchema.parse(req.body ?? {});

      const sponsorOperatorId =
        actor.kind === 'agent'
          ? actor.agent.operatorId
          : input.sponsor_operator_id ?? '';
      if (!sponsorOperatorId) {
        throw new SwarmError('INVALID_INPUT', 'sponsor_operator_id is required when funding via admin token');
      }

      const result = createAndFundBounty(db, {
        nodeId: input.node_id,
        sponsorOperatorId,
        fundedByAgentId: actor.kind === 'agent' ? actor.agent.agentId : null,
        rewardCents: input.reward_cents,
        platformFeeBps: input.platform_fee_bps,
        royaltyPoolBps: input.royalty_pool_bps,
        recursiveDecayBps: input.recursive_decay_bps,
        antiSlopStakeCents: input.anti_slop_stake_cents,
        slashRecipient: input.slash_recipient,
        expiresAt: input.expires_at ?? null,
        idempotencyKey: input.idempotency_key,
      });

      res.status(201).json(result);
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/bounties/:bountyId/cancel', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      const result = cancelBounty(db, {
        bountyId: req.params.bountyId,
        actorOperatorId: actor.kind === 'agent' ? actor.agent.operatorId : undefined,
        isAdmin: actor.kind === 'super_admin',
      });
      res.status(200).json(result);
    } catch (err) {
      sendErr(res, err);
    }
  });

  return router;
}
