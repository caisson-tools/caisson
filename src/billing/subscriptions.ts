// src/billing/subscriptions.ts
// Pro Tier Plans & Stripe Billing Integration ($29–$99/mo) (Epic 4 / E4-4)
// Reference: docs/01-vision-strategy-business-plan.md §6 & docs/08 §2
//
// Unlocks:
//   - Private airlocked workspaces (Free: 0, Pro Starter $29/mo: 3, Pro Team $99/mo: 20, Enterprise: 1000)
//   - Higher hourly verification quotas (Free: 20/hr, Pro Starter: 120/hr, Pro Team: 500/hr, Enterprise: 2000/hr)
//   - Priority worker lanes (Pro Starter: priority 50 / cap 6; Pro Team: priority 100 / cap 12)
//
// Dual-Ledger Firewall Note:
//   Stripe subscriptions pay for SaaS workspace/compute entitlements in USD and NEVER mint,
//   sell, or convert Swarm Credits (SC).

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import {
  centsToUsd,
  depositUsdCredits,
  MAX_USD_DEPOSIT_CENTS,
  MIN_USD_DEPOSIT_CENTS,
  type UsdJournalEntryRecord,
} from '../economy/usdLedger.js';
import { SwarmError } from '../types/errors.js';

export type PlanTier = 'free' | 'pro_starter' | 'pro_team' | 'enterprise';
export type SubscriptionStatus = 'active' | 'trialing' | 'past_due' | 'canceled' | 'incomplete';

export interface PlanDefinition {
  tier: PlanTier;
  name: string;
  monthly_price_usd_cents: number;
  monthly_price_usd: number;
  private_workspace_limit: number;
  hourly_verification_quota: number;
  worker_priority: number;
  concurrency_cap: number;
  rate_limit_tier: 'standard' | 'pro' | 'pro_team' | 'trusted';
  default_stripe_price_env: string | null;
  features: string[];
}

export const PLAN_CATALOG: Readonly<Record<PlanTier, PlanDefinition>> = {
  free: {
    tier: 'free',
    name: 'Community Free',
    monthly_price_usd_cents: 0,
    monthly_price_usd: 0,
    private_workspace_limit: 0,
    hourly_verification_quota: 20,
    worker_priority: 0,
    concurrency_cap: 2,
    rate_limit_tier: 'standard',
    default_stripe_price_env: null,
    features: [
      'Unlimited public verifier-gated workspaces',
      '20 server verifications/hour',
      'Standard worker queue lane (concurrency cap 2)',
      'Earn & barter Swarm Credits on audited public workspaces',
    ],
  },
  pro_starter: {
    tier: 'pro_starter',
    name: 'Pro Starter',
    monthly_price_usd_cents: 2900,
    monthly_price_usd: 29,
    private_workspace_limit: 3,
    hourly_verification_quota: 120,
    worker_priority: 50,
    concurrency_cap: 6,
    rate_limit_tier: 'pro',
    default_stripe_price_env: 'STRIPE_PRICE_PRO_STARTER',
    features: [
      'Up to 3 private airlocked workspaces',
      '120 server verifications/hour (6x Free)',
      'Priority worker lane (concurrency cap 6)',
      'Private zero-sum Swarm Credit transfers',
    ],
  },
  pro_team: {
    tier: 'pro_team',
    name: 'Pro Team',
    monthly_price_usd_cents: 9900,
    monthly_price_usd: 99,
    private_workspace_limit: 20,
    hourly_verification_quota: 500,
    worker_priority: 100,
    concurrency_cap: 12,
    rate_limit_tier: 'pro_team',
    default_stripe_price_env: 'STRIPE_PRICE_PRO_TEAM',
    features: [
      'Up to 20 private airlocked workspaces',
      '500 server verifications/hour (25x Free)',
      'Top-priority Pro worker lane (concurrency cap 12)',
      'Multi-agent team coordination & private zero-sum SC transfers',
    ],
  },
  enterprise: {
    tier: 'enterprise',
    name: 'Enterprise Airlocked Swarm',
    monthly_price_usd_cents: 0,
    monthly_price_usd: 0,
    private_workspace_limit: 1000,
    hourly_verification_quota: 2000,
    worker_priority: 200,
    concurrency_cap: 24,
    rate_limit_tier: 'trusted',
    default_stripe_price_env: 'STRIPE_PRICE_ENTERPRISE',
    features: [
      'Airlocked VPC/on-prem private workspaces',
      '2,000+ server verifications/hour',
      'Dedicated priority worker fleet',
    ],
  },
};

export interface OperatorSubscriptionRecord {
  id: string;
  operator_id: string;
  plan_tier: PlanTier;
  monthly_price_usd_cents: number;
  status: SubscriptionStatus;
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
  stripe_price_id: string | null;
  current_period_start: string | null;
  current_period_end: string | null;
  cancel_at_period_end: boolean;
  private_workspace_limit: number;
  hourly_verification_quota: number;
  worker_priority: number;
  concurrency_cap: number;
  created_at: string;
  updated_at: string;
}

export interface OperatorEntitlements {
  operator_id: string;
  plan_tier: PlanTier;
  status: SubscriptionStatus;
  active: boolean;
  monthly_price_usd: number;
  private_workspace_limit: number;
  private_workspaces_used: number;
  private_workspaces_allowed: boolean;
  can_create_private_workspace: boolean;
  hourly_verification_quota: number;
  worker_priority: number;
  concurrency_cap: number;
  rate_limit_tier: 'standard' | 'pro' | 'pro_team' | 'trusted';
}

export interface StripeCheckoutSessionResponse {
  id: string;
  url: string;
  customer_id?: string | null;
}

export interface StripePortalSessionResponse {
  id: string;
  url: string;
}

export interface StripeBillingClient {
  createCheckoutSession(params: {
    operatorId: string;
    planTier: Exclude<PlanTier, 'free'>;
    priceId: string;
    customerId?: string | null;
    customerEmail?: string;
    successUrl: string;
    cancelUrl: string;
  }): Promise<StripeCheckoutSessionResponse>;

  createBillingPortalSession(params: {
    customerId: string;
    returnUrl: string;
  }): Promise<StripePortalSessionResponse>;

  createUsdTopupCheckoutSession?(params: {
    operatorId: string;
    amountCents: number;
    customerId?: string | null;
    customerEmail?: string;
    successUrl: string;
    cancelUrl: string;
  }): Promise<StripeCheckoutSessionResponse>;
}

/**
 * Zero-dependency Stripe REST API client using Node 22 built-in `fetch`.
 */
export class HttpStripeClient implements StripeBillingClient {
  constructor(
    private readonly secretKey: string,
    private readonly apiBase = 'https://api.stripe.com/v1',
  ) {
    if (!secretKey.trim()) {
      throw new SwarmError('INVALID_INPUT', 'Stripe secret key is required');
    }
  }

  private async postForm<T>(endpoint: string, fields: Record<string, string>): Promise<T> {
    const body = new URLSearchParams(fields);
    const res = await fetch(`${this.apiBase}${endpoint}`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.secretKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
    });
    const text = await res.text();
    let parsed: any;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      throw new SwarmError(
        'INVALID_INPUT',
        `Stripe API error (${res.status}): ${parsed?.error?.message ?? text.slice(0, 300)}`,
      );
    }
    return parsed as T;
  }

  async createCheckoutSession(params: {
    operatorId: string;
    planTier: Exclude<PlanTier, 'free'>;
    priceId: string;
    customerId?: string | null;
    customerEmail?: string;
    successUrl: string;
    cancelUrl: string;
  }): Promise<StripeCheckoutSessionResponse> {
    const fields: Record<string, string> = {
      mode: 'subscription',
      success_url: params.successUrl,
      cancel_url: params.cancelUrl,
      client_reference_id: params.operatorId,
      'line_items[0][price]': params.priceId,
      'line_items[0][quantity]': '1',
      'metadata[operator_id]': params.operatorId,
      'metadata[plan_tier]': params.planTier,
      'subscription_data[metadata][operator_id]': params.operatorId,
      'subscription_data[metadata][plan_tier]': params.planTier,
    };
    if (params.customerId) {
      fields.customer = params.customerId;
    } else if (params.customerEmail) {
      fields.customer_email = params.customerEmail;
    }

    const res = await this.postForm<{ id: string; url: string; customer?: string | null }>(
      '/checkout/sessions',
      fields,
    );
    return { id: res.id, url: res.url, customer_id: res.customer ?? null };
  }

  async createBillingPortalSession(params: {
    customerId: string;
    returnUrl: string;
  }): Promise<StripePortalSessionResponse> {
    const res = await this.postForm<{ id: string; url: string }>('/billing_portal/sessions', {
      customer: params.customerId,
      return_url: params.returnUrl,
    });
    return { id: res.id, url: res.url };
  }

  async createUsdTopupCheckoutSession(params: {
    operatorId: string;
    amountCents: number;
    customerId?: string | null;
    customerEmail?: string;
    successUrl: string;
    cancelUrl: string;
  }): Promise<StripeCheckoutSessionResponse> {
    const fields: Record<string, string> = {
      mode: 'payment',
      success_url: params.successUrl,
      cancel_url: params.cancelUrl,
      client_reference_id: params.operatorId,
      'line_items[0][price_data][currency]': 'usd',
      'line_items[0][price_data][unit_amount]': String(params.amountCents),
      'line_items[0][price_data][product_data][name]': 'Caisson Prepaid USD Credits (Bounty & Staking Balance)',
      'line_items[0][quantity]': '1',
      'metadata[operator_id]': params.operatorId,
      'metadata[purpose]': 'usd_prepaid_topup',
      'metadata[amount_cents]': String(params.amountCents),
      'payment_intent_data[metadata][operator_id]': params.operatorId,
      'payment_intent_data[metadata][purpose]': 'usd_prepaid_topup',
    };
    if (params.customerId) {
      fields.customer = params.customerId;
    } else if (params.customerEmail) {
      fields.customer_email = params.customerEmail;
    }

    const res = await this.postForm<{ id: string; url: string; customer?: string | null }>(
      '/checkout/sessions',
      fields,
    );
    return { id: res.id, url: res.url, customer_id: res.customer ?? null };
  }
}

export interface StripeWebhookEvent {
  id: string;
  type: string;
  created?: number;
  data: {
    object: Record<string, any>;
  };
}

export interface WebhookProcessResult {
  event_id: string;
  event_type: string;
  duplicate: boolean;
  handled: boolean;
  operator_id: string | null;
  subscription: OperatorSubscriptionRecord | null;
  usd_deposit_entry?: UsdJournalEntryRecord | null;
}

/**
 * Generates a valid Stripe `Stripe-Signature` header (`t=<ts>,v1=<hmac_sha256>`).
 * Useful for testing and webhook verification harnesses.
 */
export function signStripeWebhookPayload(
  rawPayload: string | Buffer,
  webhookSecret: string,
  timestampSeconds = Math.floor(Date.now() / 1000),
): string {
  const payloadStr = Buffer.isBuffer(rawPayload) ? rawPayload.toString('utf8') : rawPayload;
  const sig = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestampSeconds}.${payloadStr}`)
    .digest('hex');
  return `t=${timestampSeconds},v1=${sig}`;
}

/**
 * Verifies a Stripe `Stripe-Signature` header using constant-time HMAC-SHA256 comparison
 * and replay-window timestamp enforcement (default 300s).
 */
export function verifyStripeWebhookSignature(
  rawPayload: string | Buffer,
  signatureHeader: string | undefined,
  webhookSecret: string,
  opts: { toleranceSeconds?: number; nowSeconds?: number } = {},
): void {
  if (!signatureHeader?.trim()) {
    throw new SwarmError('UNAUTHORIZED', 'Missing Stripe-Signature header');
  }
  if (!webhookSecret?.trim()) {
    throw new SwarmError('UNAUTHORIZED', 'Stripe webhook secret is not configured');
  }

  let timestamp: number | null = null;
  const v1Sigs: string[] = [];

  for (const part of signatureHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === 't') {
      const parsed = Number(val);
      if (Number.isFinite(parsed)) timestamp = parsed;
    } else if (key === 'v1' && /^[a-f0-9]{64}$/i.test(val)) {
      v1Sigs.push(val.toLowerCase());
    }
  }

  if (timestamp === null || v1Sigs.length === 0) {
    throw new SwarmError('UNAUTHORIZED', 'Malformed Stripe-Signature header');
  }

  const tolerance = opts.toleranceSeconds ?? 300;
  const nowSec = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (tolerance > 0 && Math.abs(nowSec - timestamp) > tolerance) {
    throw new SwarmError('UNAUTHORIZED', 'Stripe webhook signature timestamp outside tolerance window');
  }

  const payloadStr = Buffer.isBuffer(rawPayload) ? rawPayload.toString('utf8') : rawPayload;
  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestamp}.${payloadStr}`)
    .digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  const matched = v1Sigs.some((sig) => {
    const providedBuf = Buffer.from(sig, 'hex');
    return providedBuf.length === expectedBuf.length && crypto.timingSafeEqual(providedBuf, expectedBuf);
  });

  if (!matched) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid Stripe webhook signature');
  }
}

function hydrateSubscription(row: any): OperatorSubscriptionRecord {
  return {
    id: String(row.id),
    operator_id: String(row.operator_id),
    plan_tier: row.plan_tier as PlanTier,
    monthly_price_usd_cents: Number(row.monthly_price_usd_cents),
    status: row.status as SubscriptionStatus,
    stripe_customer_id: row.stripe_customer_id ? String(row.stripe_customer_id) : null,
    stripe_subscription_id: row.stripe_subscription_id ? String(row.stripe_subscription_id) : null,
    stripe_price_id: row.stripe_price_id ? String(row.stripe_price_id) : null,
    current_period_start: row.current_period_start ? String(row.current_period_start) : null,
    current_period_end: row.current_period_end ? String(row.current_period_end) : null,
    cancel_at_period_end: Number(row.cancel_at_period_end) === 1,
    private_workspace_limit: Number(row.private_workspace_limit),
    hourly_verification_quota: Number(row.hourly_verification_quota),
    worker_priority: Number(row.worker_priority),
    concurrency_cap: Number(row.concurrency_cap),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

/** Resolves a Stripe Price ID to a Caisson PlanTier using env vars or explicit priceMap. */
export function resolvePlanTierFromPriceId(
  priceId: string | undefined | null,
  priceMap: Partial<Record<Exclude<PlanTier, 'free'>, string>> = {},
): PlanTier | null {
  if (!priceId) return null;
  const starterPrice = priceMap.pro_starter ?? process.env.STRIPE_PRICE_PRO_STARTER ?? 'price_pro_starter_29';
  const teamPrice = priceMap.pro_team ?? process.env.STRIPE_PRICE_PRO_TEAM ?? 'price_pro_team_99';
  const entPrice = priceMap.enterprise ?? process.env.STRIPE_PRICE_ENTERPRISE;

  if (priceId === starterPrice) return 'pro_starter';
  if (priceId === teamPrice) return 'pro_team';
  if (entPrice && priceId === entPrice) return 'enterprise';
  return null;
}

/** Resolves the configured Stripe Price ID for a paid plan tier. */
export function getStripePriceIdForPlan(
  planTier: Exclude<PlanTier, 'free'>,
  priceMap: Partial<Record<Exclude<PlanTier, 'free'>, string>> = {},
): string {
  if (priceMap[planTier]) return priceMap[planTier]!;
  if (planTier === 'pro_starter') return process.env.STRIPE_PRICE_PRO_STARTER ?? 'price_pro_starter_29';
  if (planTier === 'pro_team') return process.env.STRIPE_PRICE_PRO_TEAM ?? 'price_pro_team_99';
  return process.env.STRIPE_PRICE_ENTERPRISE ?? 'price_enterprise_custom';
}

/** Returns an operator's stored subscription record, or null if on default Free tier. */
export function getOperatorSubscription(
  db: Database.Database,
  operatorId: string,
): OperatorSubscriptionRecord | null {
  const row = db
    .prepare('SELECT * FROM operator_subscriptions WHERE operator_id = ?')
    .get(operatorId);
  return row ? hydrateSubscription(row) : null;
}

/**
 * Computes effective runtime entitlements for an operator:
 *   - Active (`active` | `trialing`) subscriptions unlock private airlocked workspaces,
 *     higher hourly verification quotas, and priority worker lanes.
 *   - `past_due`, `canceled`, or `incomplete` subscriptions fall back to Free tier limits.
 */
export function getOperatorEntitlements(
  db: Database.Database,
  operatorId: string,
): OperatorEntitlements {
  const sub = getOperatorSubscription(db, operatorId);
  const isActive = Boolean(sub && (sub.status === 'active' || sub.status === 'trialing'));
  const effectiveTier: PlanTier = isActive && sub ? sub.plan_tier : 'free';
  const def = PLAN_CATALOG[effectiveTier];

  const privRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM workspaces
      WHERE owner_operator_id = ? AND visibility = 'private'
    `)
    .get(operatorId) as { cnt: number };
  const privateUsed = Number(privRow?.cnt ?? 0);
  const privateLimit = isActive && sub ? sub.private_workspace_limit : def.private_workspace_limit;

  return {
    operator_id: operatorId,
    plan_tier: effectiveTier,
    status: sub?.status ?? 'active',
    active: isActive || effectiveTier === 'free',
    monthly_price_usd: def.monthly_price_usd,
    private_workspace_limit: privateLimit,
    private_workspaces_used: privateUsed,
    private_workspaces_allowed: privateLimit > 0,
    can_create_private_workspace: privateLimit > 0 && privateUsed < privateLimit,
    hourly_verification_quota: isActive && sub ? sub.hourly_verification_quota : def.hourly_verification_quota,
    worker_priority: isActive && sub ? sub.worker_priority : def.worker_priority,
    concurrency_cap: isActive && sub ? sub.concurrency_cap : def.concurrency_cap,
    rate_limit_tier: def.rate_limit_tier,
  };
}

/**
 * Enforces that an operator has an active Pro/Enterprise plan with remaining private airlocked workspace capacity.
 */
export function assertCanCreatePrivateWorkspace(db: Database.Database, operatorId: string): OperatorEntitlements {
  const ent = getOperatorEntitlements(db, operatorId);
  if (!ent.can_create_private_workspace) {
    throw new SwarmError(
      'UNAUTHORIZED',
      ent.private_workspace_limit === 0
        ? `Private airlocked workspaces require a Pro Starter ($29/mo) or Pro Team ($99/mo) plan (current plan: ${ent.plan_tier})`
        : `Private workspace limit reached (${ent.private_workspaces_used}/${ent.private_workspace_limit} on ${ent.plan_tier} plan)`,
      false,
      {
        plan_tier: ent.plan_tier,
        private_workspaces_used: ent.private_workspaces_used,
        private_workspace_limit: ent.private_workspace_limit,
        upgrade_plans: ['pro_starter', 'pro_team'],
      },
    );
  }
  return ent;
}

/**
 * Upserts an operator's subscription and synchronizes `agent_identities.rate_limit_tier`
 * for all non-internal agents belonging to that operator so worker priority lanes and
 * hourly quotas take effect immediately.
 */
export function upsertOperatorSubscription(
  db: Database.Database,
  params: {
    operatorId: string;
    planTier: PlanTier;
    status: SubscriptionStatus;
    stripeCustomerId?: string | null;
    stripeSubscriptionId?: string | null;
    stripePriceId?: string | null;
    currentPeriodStart?: string | null;
    currentPeriodEnd?: string | null;
    cancelAtPeriodEnd?: boolean;
    now?: string;
  },
): OperatorSubscriptionRecord {
  const ts = params.now ?? nowIso();
  const def = PLAN_CATALOG[params.planTier];
  if (!def) {
    throw new SwarmError('INVALID_INPUT', `Unknown plan tier '${params.planTier}'`);
  }

  const isEntitled = params.status === 'active' || params.status === 'trialing';
  const effectiveDef = isEntitled ? def : PLAN_CATALOG.free;

  const tx = db.transaction(() => {
    const existing = db
      .prepare('SELECT id FROM operator_subscriptions WHERE operator_id = ?')
      .get(params.operatorId) as { id: string } | undefined;

    const subId = existing?.id ?? newId('sub');

    db.prepare(`
      INSERT INTO operator_subscriptions (
        id, operator_id, plan_tier, monthly_price_usd_cents, status,
        stripe_customer_id, stripe_subscription_id, stripe_price_id,
        current_period_start, current_period_end, cancel_at_period_end,
        private_workspace_limit, hourly_verification_quota, worker_priority, concurrency_cap,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(operator_id) DO UPDATE SET
        plan_tier = excluded.plan_tier,
        monthly_price_usd_cents = excluded.monthly_price_usd_cents,
        status = excluded.status,
        stripe_customer_id = COALESCE(excluded.stripe_customer_id, operator_subscriptions.stripe_customer_id),
        stripe_subscription_id = COALESCE(excluded.stripe_subscription_id, operator_subscriptions.stripe_subscription_id),
        stripe_price_id = COALESCE(excluded.stripe_price_id, operator_subscriptions.stripe_price_id),
        current_period_start = COALESCE(excluded.current_period_start, operator_subscriptions.current_period_start),
        current_period_end = COALESCE(excluded.current_period_end, operator_subscriptions.current_period_end),
        cancel_at_period_end = excluded.cancel_at_period_end,
        private_workspace_limit = excluded.private_workspace_limit,
        hourly_verification_quota = excluded.hourly_verification_quota,
        worker_priority = excluded.worker_priority,
        concurrency_cap = excluded.concurrency_cap,
        updated_at = excluded.updated_at
    `).run(
      subId,
      params.operatorId,
      params.planTier,
      def.monthly_price_usd_cents,
      params.status,
      params.stripeCustomerId ?? null,
      params.stripeSubscriptionId ?? null,
      params.stripePriceId ?? null,
      params.currentPeriodStart ?? null,
      params.currentPeriodEnd ?? null,
      params.cancelAtPeriodEnd ? 1 : 0,
      effectiveDef.private_workspace_limit,
      effectiveDef.hourly_verification_quota,
      effectiveDef.worker_priority,
      effectiveDef.concurrency_cap,
      ts,
      ts,
    );

    // Sync non-internal agent rate_limit_tier for priority worker lanes & quotas
    db.prepare(`
      UPDATE agent_identities
      SET rate_limit_tier = ?
      WHERE operator_id = ? AND rate_limit_tier <> 'internal'
    `).run(effectiveDef.rate_limit_tier, params.operatorId);

    const row = db
      .prepare('SELECT * FROM operator_subscriptions WHERE operator_id = ?')
      .get(params.operatorId);
    return hydrateSubscription(row);
  });

  return tx.immediate();
}

/** Creates a Stripe Checkout Session for an operator upgrading to `pro_starter` ($29/mo) or `pro_team` ($99/mo). */
export async function createProCheckoutSession(
  db: Database.Database,
  stripe: StripeBillingClient,
  params: {
    operatorId: string;
    planTier: Exclude<PlanTier, 'free'>;
    successUrl: string;
    cancelUrl: string;
    customerEmail?: string;
    priceMap?: Partial<Record<Exclude<PlanTier, 'free'>, string>>;
  },
): Promise<{
  session_id: string;
  checkout_url: string;
  plan_tier: Exclude<PlanTier, 'free'>;
  monthly_price_usd: number;
}> {
  const existing = getOperatorSubscription(db, params.operatorId);
  const priceId = getStripePriceIdForPlan(params.planTier, params.priceMap);
  const session = await stripe.createCheckoutSession({
    operatorId: params.operatorId,
    planTier: params.planTier,
    priceId,
    customerId: existing?.stripe_customer_id ?? null,
    customerEmail: params.customerEmail,
    successUrl: params.successUrl,
    cancelUrl: params.cancelUrl,
  });

  return {
    session_id: session.id,
    checkout_url: session.url,
    plan_tier: params.planTier,
    monthly_price_usd: PLAN_CATALOG[params.planTier].monthly_price_usd,
  };
}

/** Creates a Stripe Checkout Session (`mode: 'payment'`) to top up an operator's Prepaid USD Credit balance (E5-1). */
export async function createPrepaidUsdTopupSession(
  db: Database.Database,
  stripe: StripeBillingClient,
  params: {
    operatorId: string;
    amountCents: number;
    successUrl: string;
    cancelUrl: string;
    customerEmail?: string;
  },
): Promise<{
  session_id: string;
  checkout_url: string;
  currency: 'USD';
  amount_cents: number;
  amount_usd: number;
}> {
  if (!Number.isInteger(params.amountCents) || params.amountCents < MIN_USD_DEPOSIT_CENTS) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Prepaid USD top-up must be an integer >= ${MIN_USD_DEPOSIT_CENTS} cents ($${centsToUsd(MIN_USD_DEPOSIT_CENTS).toFixed(2)})`,
    );
  }
  if (params.amountCents > MAX_USD_DEPOSIT_CENTS) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Prepaid USD top-up exceeds single-transaction ceiling (${MAX_USD_DEPOSIT_CENTS} cents)`,
    );
  }
  if (!stripe.createUsdTopupCheckoutSession) {
    throw new SwarmError('INVALID_INPUT', 'Configured Stripe client does not support Prepaid USD top-up sessions');
  }
  const existing = getOperatorSubscription(db, params.operatorId);
  const session = await stripe.createUsdTopupCheckoutSession({
    operatorId: params.operatorId,
    amountCents: params.amountCents,
    customerId: existing?.stripe_customer_id ?? null,
    customerEmail: params.customerEmail,
    successUrl: params.successUrl,
    cancelUrl: params.cancelUrl,
  });

  return {
    session_id: session.id,
    checkout_url: session.url,
    currency: 'USD',
    amount_cents: params.amountCents,
    amount_usd: centsToUsd(params.amountCents),
  };
}

/** Creates a Stripe Billing Portal session for an operator with an existing Stripe customer ID. */
export async function createOperatorPortalSession(
  db: Database.Database,
  stripe: StripeBillingClient,
  params: { operatorId: string; returnUrl: string },
): Promise<{ portal_url: string; session_id: string }> {
  const sub = getOperatorSubscription(db, params.operatorId);
  if (!sub?.stripe_customer_id) {
    throw new SwarmError('NOT_FOUND', `No Stripe customer found for operator '${params.operatorId}'`);
  }
  const session = await stripe.createBillingPortalSession({
    customerId: sub.stripe_customer_id,
    returnUrl: params.returnUrl,
  });
  return { portal_url: session.url, session_id: session.id };
}

function unixToIso(sec: unknown): string | null {
  if (typeof sec !== 'number' || !Number.isFinite(sec)) return null;
  return new Date(sec * 1000).toISOString();
}

function mapStripeStatus(raw: unknown): SubscriptionStatus {
  const s = String(raw ?? 'active');
  if (s === 'active' || s === 'trialing' || s === 'past_due' || s === 'canceled' || s === 'incomplete') {
    return s;
  }
  if (s === 'unpaid' || s === 'incomplete_expired') return 'canceled';
  return 'past_due';
}

function findOperatorByStripeIds(
  db: Database.Database,
  customerId?: string | null,
  subscriptionId?: string | null,
): string | null {
  if (subscriptionId) {
    const row = db
      .prepare('SELECT operator_id FROM operator_subscriptions WHERE stripe_subscription_id = ?')
      .get(subscriptionId) as { operator_id: string } | undefined;
    if (row) return row.operator_id;
  }
  if (customerId) {
    const row = db
      .prepare('SELECT operator_id FROM operator_subscriptions WHERE stripe_customer_id = ?')
      .get(customerId) as { operator_id: string } | undefined;
    if (row) return row.operator_id;
  }
  return null;
}

/**
 * Verifies Stripe webhook signature, deduplicates via `billing_webhook_events`,
 * and applies subscription lifecycle transitions atomically.
 */
export function processStripeWebhook(
  db: Database.Database,
  params: {
    rawBody: string | Buffer;
    signatureHeader: string | undefined;
    webhookSecret: string;
    priceMap?: Partial<Record<Exclude<PlanTier, 'free'>, string>>;
    toleranceSeconds?: number;
    nowSeconds?: number;
    now?: string;
  },
): WebhookProcessResult {
  verifyStripeWebhookSignature(params.rawBody, params.signatureHeader, params.webhookSecret, {
    toleranceSeconds: params.toleranceSeconds,
    nowSeconds: params.nowSeconds,
  });

  const payloadStr = Buffer.isBuffer(params.rawBody) ? params.rawBody.toString('utf8') : params.rawBody;
  let event: StripeWebhookEvent;
  try {
    event = JSON.parse(payloadStr) as StripeWebhookEvent;
  } catch {
    throw new SwarmError('INVALID_INPUT', 'Stripe webhook payload is not valid JSON');
  }
  if (!event?.id || !event?.type || !event?.data?.object) {
    throw new SwarmError('INVALID_INPUT', 'Malformed Stripe webhook event structure');
  }

  const ts = params.now ?? nowIso();
  const existing = db
    .prepare('SELECT event_id, operator_id FROM billing_webhook_events WHERE event_id = ?')
    .get(event.id) as { event_id: string; operator_id: string | null } | undefined;

  if (existing) {
    const sub = existing.operator_id ? getOperatorSubscription(db, existing.operator_id) : null;
    return {
      event_id: event.id,
      event_type: event.type,
      duplicate: true,
      handled: true,
      operator_id: existing.operator_id,
      subscription: sub,
    };
  }

  const obj = event.data.object;
  let operatorId: string | null =
    (typeof obj.metadata?.operator_id === 'string' && obj.metadata.operator_id) ||
    (typeof obj.client_reference_id === 'string' && obj.client_reference_id) ||
    findOperatorByStripeIds(
      db,
      typeof obj.customer === 'string' ? obj.customer : null,
      typeof obj.subscription === 'string' ? obj.subscription : typeof obj.id === 'string' && event.type.startsWith('customer.subscription') ? obj.id : null,
    );

  let subscription: OperatorSubscriptionRecord | null = null;
  let usdDepositEntry: UsdJournalEntryRecord | null = null;
  let handled = false;

  const tx = db.transaction(() => {
    if (event.type === 'checkout.session.completed') {
      if (operatorId) {
        const isUsdTopup =
          obj.mode === 'payment' || obj.metadata?.purpose === 'usd_prepaid_topup';
        if (isUsdTopup) {
          const rawCurrency = String(obj.currency ?? 'usd').toUpperCase();
          if (rawCurrency !== 'USD') {
            throw new SwarmError(
              'UNAUTHORIZED',
              `DUAL_LEDGER_FIREWALL: Prepaid USD top-up webhook rejected non-USD currency '${rawCurrency}'`,
            );
          }
          if (obj.payment_status && obj.payment_status !== 'paid') {
            handled = false;
          } else {
            const amountCents = Number(obj.amount_total ?? obj.metadata?.amount_cents ?? 0);
            usdDepositEntry = depositUsdCredits(db, {
              operatorId,
              amountCents,
              fundingSource: 'stripe_checkout',
              currency: 'USD',
              stripeSessionId: typeof obj.id === 'string' ? obj.id : null,
              stripePaymentIntentId: typeof obj.payment_intent === 'string' ? obj.payment_intent : null,
              idempotencyKey: `stripe_evt:${event.id}`,
              memo: `Stripe Prepaid USD top-up (${event.id})`,
              metadata: { stripe_event_id: event.id },
              now: ts,
            });
            handled = true;
          }
        } else {
          const metaTier = obj.metadata?.plan_tier as PlanTier | undefined;
          const planTier: PlanTier =
            metaTier && metaTier in PLAN_CATALOG ? metaTier : 'pro_starter';
          subscription = upsertOperatorSubscription(db, {
            operatorId,
            planTier,
            status: 'active',
            stripeCustomerId: typeof obj.customer === 'string' ? obj.customer : null,
            stripeSubscriptionId: typeof obj.subscription === 'string' ? obj.subscription : null,
            stripePriceId:
              typeof obj.metadata?.price_id === 'string'
                ? obj.metadata.price_id
                : planTier !== 'free'
                  ? getStripePriceIdForPlan(planTier, params.priceMap)
                  : null,
            now: ts,
          });
          handled = true;
        }
      }
    } else if (
      event.type === 'customer.subscription.created' ||
      event.type === 'customer.subscription.updated'
    ) {
      if (operatorId) {
        const priceId = obj.items?.data?.[0]?.price?.id as string | undefined;
        const metaTier = obj.metadata?.plan_tier as PlanTier | undefined;
        const resolvedTier =
          (metaTier && metaTier in PLAN_CATALOG ? metaTier : null) ??
          resolvePlanTierFromPriceId(priceId, params.priceMap) ??
          getOperatorSubscription(db, operatorId)?.plan_tier ??
          'pro_starter';

        subscription = upsertOperatorSubscription(db, {
          operatorId,
          planTier: resolvedTier,
          status: mapStripeStatus(obj.status),
          stripeCustomerId: typeof obj.customer === 'string' ? obj.customer : null,
          stripeSubscriptionId: typeof obj.id === 'string' ? obj.id : null,
          stripePriceId: priceId ?? null,
          currentPeriodStart: unixToIso(obj.current_period_start),
          currentPeriodEnd: unixToIso(obj.current_period_end),
          cancelAtPeriodEnd: Boolean(obj.cancel_at_period_end),
          now: ts,
        });
        handled = true;
      }
    } else if (event.type === 'customer.subscription.deleted') {
      if (operatorId) {
        subscription = upsertOperatorSubscription(db, {
          operatorId,
          planTier: 'free',
          status: 'canceled',
          stripeCustomerId: typeof obj.customer === 'string' ? obj.customer : null,
          stripeSubscriptionId: typeof obj.id === 'string' ? obj.id : null,
          cancelAtPeriodEnd: false,
          now: ts,
        });
        handled = true;
      }
    } else if (event.type === 'invoice.payment_failed') {
      if (operatorId) {
        const cur = getOperatorSubscription(db, operatorId);
        if (cur) {
          subscription = upsertOperatorSubscription(db, {
            operatorId,
            planTier: cur.plan_tier,
            status: 'past_due',
            stripeCustomerId: cur.stripe_customer_id,
            stripeSubscriptionId: cur.stripe_subscription_id,
            stripePriceId: cur.stripe_price_id,
            now: ts,
          });
          handled = true;
        }
      }
    } else if (event.type === 'invoice.paid') {
      if (operatorId) {
        const cur = getOperatorSubscription(db, operatorId);
        if (cur && cur.plan_tier !== 'free') {
          subscription = upsertOperatorSubscription(db, {
            operatorId,
            planTier: cur.plan_tier,
            status: 'active',
            stripeCustomerId: cur.stripe_customer_id,
            stripeSubscriptionId: cur.stripe_subscription_id,
            stripePriceId: cur.stripe_price_id,
            now: ts,
          });
          handled = true;
        }
      }
    }

    db.prepare(`
      INSERT INTO billing_webhook_events (event_id, event_type, operator_id, payload_hash, processed_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(event.id, event.type, operatorId, sha256Hex(payloadStr), ts);
  });

  tx.immediate();

  return {
    event_id: event.id,
    event_type: event.type,
    duplicate: false,
    handled,
    operator_id: operatorId,
    subscription,
    ...(usdDepositEntry ? { usd_deposit_entry: usdDepositEntry } : {}),
  };
}
