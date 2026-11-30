// src/billing/billingRoutes.ts
// HTTP endpoints for Pro Tier Billing (E4-4) and Swarm Credit Economy (E4-1/E4-2/E4-3).

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import express from 'express';
import { z, ZodError } from 'zod';
import { authenticateBearerHeader, type AgentContext } from '../auth/agentAuth.js';
import { sha256Hex } from '../db/sqlite.js';
import {
  computeSwarmCreditIssuance,
  executeRecruitmentPayment,
  getOperatorAccount,
  getOperatorTrustStatus,
  listOperatorLedgerEntries,
  rejectUsdConversion,
  runMonthlyDemurrageJob,
  scToUnits,
  settleWorkspaceSwarmCredits,
  transferSwarmCredits,
  verifyLedgerIntegrity,
} from '../economy/index.js';
import { SwarmError } from '../types/errors.js';
import {
  createOperatorPortalSession,
  createProCheckoutSession,
  getOperatorEntitlements,
  getOperatorSubscription,
  HttpStripeClient,
  PLAN_CATALOG,
  processStripeWebhook,
  type PlanTier,
  type StripeBillingClient,
} from './subscriptions.js';

export interface BillingAndEconomyRouterOptions {
  db: Database.Database;
  adminToken?: string;
  stripeClient?: StripeBillingClient;
  stripeWebhookSecret?: string;
  stripePriceMap?: Partial<Record<Exclude<PlanTier, 'free'>, string>>;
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

function sendErr(res: express.Response, err: unknown): void {
  if (err instanceof SwarmError) {
    const status =
      err.code === 'UNAUTHORIZED'
        ? 401
        : err.code === 'NOT_FOUND'
          ? 404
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

const CheckoutSchema = z.object({
  plan_tier: z.enum(['pro_starter', 'pro_team']),
  success_url: z.string().url(),
  cancel_url: z.string().url(),
  customer_email: z.string().email().optional(),
});

const PortalSchema = z.object({
  return_url: z.string().url(),
});

const TransferSchema = z.object({
  to_operator_id: z.string().min(1).max(128),
  amount_sc: z.number().positive(),
  workspace_id: z.string().min(1).optional(),
  memo: z.string().max(500).optional(),
  idempotency_key: z.string().max(128).optional(),
});

const RecruitSchema = z.object({
  helper_operator_id: z.string().min(1).max(128),
  amount_sc: z.number().positive(),
  workspace_id: z.string().min(1).optional(),
  node_id: z.string().min(1).optional(),
  memo: z.string().max(500).optional(),
  idempotency_key: z.string().max(128).optional(),
});

export function createBillingAndEconomyRouter(opts: BillingAndEconomyRouterOptions): express.Router {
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

  // --- PRO TIER BILLING (E4-4) ---

  router.get('/v1/billing/plans', (_req, res) => {
    res.status(200).json({
      currency: 'USD',
      note: 'Pro Tier plans unlock private airlocked workspaces, higher hourly verification quotas, and priority worker lanes. Swarm Credits (SC) are permanently non-convertible to USD.',
      plans: [PLAN_CATALOG.free, PLAN_CATALOG.pro_starter, PLAN_CATALOG.pro_team],
    });
  });

  router.get('/v1/billing/subscription', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      const operatorId =
        actor.kind === 'agent'
          ? actor.agent.operatorId
          : String(req.query.operator_id ?? '');
      if (!operatorId) {
        throw new SwarmError('INVALID_INPUT', 'operator_id query parameter required for super-admin');
      }
      const subscription = getOperatorSubscription(db, operatorId);
      const entitlements = getOperatorEntitlements(db, operatorId);
      const scAccount = getOperatorAccount(db, operatorId);
      res.status(200).json({
        operator_id: operatorId,
        subscription,
        entitlements,
        swarm_credits: {
          currency: 'SC',
          balance_sc: scAccount.balance_sc,
          balance_units: scAccount.balance_units,
          convertible_to_usd: false,
        },
      });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/billing/checkout', async (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'agent') {
        throw new SwarmError('INVALID_INPUT', 'Checkout requires an operator agent bearer token');
      }
      const input = CheckoutSchema.parse(req.body ?? {});
      const result = await createProCheckoutSession(db, resolveStripeClient(), {
        operatorId: actor.agent.operatorId,
        planTier: input.plan_tier,
        successUrl: input.success_url,
        cancelUrl: input.cancel_url,
        customerEmail: input.customer_email,
        priceMap: opts.stripePriceMap,
      });
      res.status(201).json(result);
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/billing/portal', async (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'agent') {
        throw new SwarmError('INVALID_INPUT', 'Portal session requires an operator agent bearer token');
      }
      const input = PortalSchema.parse(req.body ?? {});
      const result = await createOperatorPortalSession(db, resolveStripeClient(), {
        operatorId: actor.agent.operatorId,
        returnUrl: input.return_url,
      });
      res.status(200).json(result);
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/billing/webhooks/stripe', (req, res) => {
    try {
      const secret = opts.stripeWebhookSecret ?? process.env.STRIPE_WEBHOOK_SECRET ?? '';
      const rawBody: Buffer | string =
        (req as any).rawBody ??
        (Buffer.isBuffer(req.body) ? req.body : JSON.stringify(req.body ?? {}));
      const sig = req.headers['stripe-signature'];
      const sigHeader = Array.isArray(sig) ? sig[0] : sig;

      const result = processStripeWebhook(db, {
        rawBody,
        signatureHeader: sigHeader,
        webhookSecret: secret,
        priceMap: opts.stripePriceMap,
      });
      res.status(200).json(result);
    } catch (err) {
      sendErr(res, err);
    }
  });

  // --- SWARM CREDIT ECONOMY (E4-1 / E4-2 / E4-3) ---

  router.get('/v1/economy/balance', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      const operatorId =
        actor.kind === 'agent'
          ? actor.agent.operatorId
          : String(req.query.operator_id ?? '');
      if (!operatorId) {
        throw new SwarmError('INVALID_INPUT', 'operator_id query parameter required for super-admin');
      }
      const account = getOperatorAccount(db, operatorId);
      const trust = getOperatorTrustStatus(db, operatorId);
      const entries = listOperatorLedgerEntries(db, operatorId, Number(req.query.limit ?? 25));
      res.status(200).json({
        currency: 'SC',
        convertible_to_usd: false,
        account,
        trust,
        recent_entries: entries,
      });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/economy/transfers', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'agent') {
        throw new SwarmError('INVALID_INPUT', 'Zero-sum transfer requires an authenticated operator agent');
      }
      const input = TransferSchema.parse(req.body ?? {});
      const entry = transferSwarmCredits(db, {
        fromOperatorId: actor.agent.operatorId,
        toOperatorId: input.to_operator_id,
        amountUnits: scToUnits(input.amount_sc),
        workspaceId: input.workspace_id ?? null,
        memo: input.memo,
        idempotencyKey: input.idempotency_key,
      });
      res.status(201).json({ entry });
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/economy/recruit', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'agent') {
        throw new SwarmError('INVALID_INPUT', 'Recruitment payment requires an authenticated operator agent');
      }
      const input = RecruitSchema.parse(req.body ?? {});
      const outcome = executeRecruitmentPayment(db, {
        requesterOperatorId: actor.agent.operatorId,
        helperOperatorId: input.helper_operator_id,
        amountSc: input.amount_sc,
        workspaceId: input.workspace_id ?? null,
        nodeId: input.node_id ?? null,
        memo: input.memo,
        idempotencyKey: input.idempotency_key,
      });
      res.status(201).json(outcome);
    } catch (err) {
      sendErr(res, err);
    }
  });

  // Dual-Ledger Firewall endpoint explicitly rejecting any USD conversion attempt
  router.post('/v1/economy/convert-usd', (_req, res) => {
    try {
      rejectUsdConversion();
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.get('/v1/economy/issuance', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'super_admin') {
        throw new SwarmError('UNAUTHORIZED', 'SC issuance audit requires platform admin token');
      }
      const workspaceId = typeof req.query.workspace_id === 'string' ? req.query.workspace_id : undefined;
      res.status(200).json(computeSwarmCreditIssuance(db, { workspaceId }));
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/economy/workspaces/:workspaceId/settle', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'super_admin') {
        throw new SwarmError('UNAUTHORIZED', 'SC settlement requires platform admin token');
      }
      const epochId = typeof req.body?.epoch_id === 'string' ? req.body.epoch_id : undefined;
      res.status(200).json(settleWorkspaceSwarmCredits(db, req.params.workspaceId, { epochId }));
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.post('/v1/economy/demurrage/run', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'super_admin') {
        throw new SwarmError('UNAUTHORIZED', 'Demurrage job requires platform admin token');
      }
      const cycleKey = typeof req.body?.cycle_key === 'string' ? req.body.cycle_key : undefined;
      res.status(200).json(runMonthlyDemurrageJob(db, { cycleKey }));
    } catch (err) {
      sendErr(res, err);
    }
  });

  router.get('/v1/economy/integrity', (req, res) => {
    try {
      const actor = authenticate(db, req.headers.authorization, adminToken);
      if (actor.kind !== 'super_admin') {
        throw new SwarmError('UNAUTHORIZED', 'Ledger integrity audit requires platform admin token');
      }
      res.status(200).json(verifyLedgerIntegrity(db));
    } catch (err) {
      sendErr(res, err);
    }
  });

  return router;
}
