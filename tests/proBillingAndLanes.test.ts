// tests/proBillingAndLanes.test.ts
// Epic 4 (E4-4): Pro Tier Plans ($29-$99/mo), Stripe Checkout & Webhook Integration,
// Private Airlocked Workspace Unlock, Higher Hourly Verification Quotas,
// Priority Worker Lanes, and Economy/Billing HTTP APIs.

import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import {
  getOperatorEntitlements,
  PLAN_CATALOG,
  signStripeWebhookPayload,
  upsertOperatorSubscription,
  verifyStripeWebhookSignature,
  type StripeBillingClient,
} from '../src/billing/index.js';
import { openDatabase } from '../src/db/sqlite.js';
import { mintSwarmCredits, scToUnits } from '../src/economy/index.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { ResilientWorkerQueue } from '../src/worker/queue.js';

describe('E4-4: Pro Tier Plans ($29-$99/mo), Stripe Billing, Quotas & Priority Worker Lanes', () => {
  let tmp: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  const adminToken = 'csn_admin_billing_test_secret_999';
  const webhookSecret = 'whsec_test_caisson_pro_tier_secret';

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-pro-billing-'));
    db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmp, 'repos'));
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('verifies Stripe webhook signatures strictly and rejects tampered or expired payloads', () => {
    const payload = JSON.stringify({ id: 'evt_sig_1', type: 'ping', data: { object: {} } });
    const nowSec = 1_760_000_000;
    const validHeader = signStripeWebhookPayload(payload, webhookSecret, nowSec);

    expect(() =>
      verifyStripeWebhookSignature(payload, validHeader, webhookSecret, { nowSeconds: nowSec + 10 }),
    ).not.toThrow();

    // Tampered payload rejected
    expect(() =>
      verifyStripeWebhookSignature(payload + ' ', validHeader, webhookSecret, { nowSeconds: nowSec + 10 }),
    ).toThrow(/Invalid Stripe webhook signature/);

    // Wrong secret rejected
    expect(() =>
      verifyStripeWebhookSignature(payload, validHeader, 'whsec_wrong', { nowSeconds: nowSec + 10 }),
    ).toThrow(/Invalid Stripe webhook signature/);

    // Stale timestamp outside 300s replay window rejected
    expect(() =>
      verifyStripeWebhookSignature(payload, validHeader, webhookSecret, { nowSeconds: nowSec + 600 }),
    ).toThrow(/outside tolerance window/);
  });

  it('unlocks private airlocked workspaces, Pro checkout/webhooks, upgrades/cancellations, and enforces SC/USD firewall over HTTP', async () => {
    const checkoutCalls: any[] = [];
    const portalCalls: any[] = [];
    const mockStripe: StripeBillingClient = {
      async createCheckoutSession(params) {
        checkoutCalls.push(params);
        return {
          id: 'cs_test_pro_123',
          url: `https://checkout.stripe.com/c/pay/cs_test_pro_123?tier=${params.planTier}`,
          customer_id: 'cus_test_alice',
        };
      },
      async createBillingPortalSession(params) {
        portalCalls.push(params);
        return {
          id: 'bps_test_123',
          url: `https://billing.stripe.com/p/session/bps_test_123?cus=${params.customerId}`,
        };
      },
    };

    const app = createHttpApp({
      db,
      git,
      adminToken,
      stripeClient: mockStripe,
      stripeWebhookSecret: webhookSecret,
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      // 1. Public plan catalog exposes Free ($0), Pro Starter ($29), Pro Team ($99)
      const plansRes = await fetch(`${base}/v1/billing/plans`);
      expect(plansRes.status).toBe(200);
      const plansBody = (await plansRes.json()) as any;
      expect(plansBody.plans.map((p: any) => [p.tier, p.monthly_price_usd])).toEqual([
        ['free', 0],
        ['pro_starter', 29],
        ['pro_team', 99],
      ]);

      // Provision a Free-tier operator agent
      const alice = createAgentIdentity(db, {
        operatorId: 'op_alice_pro',
        displayName: 'Alice Agent',
        rateLimitTier: 'standard',
      });
      createAgentIdentity(db, {
        operatorId: 'op_bob_helper',
        displayName: 'Bob Helper',
        rateLimitTier: 'standard',
      });

      // 2. Free operator CANNOT create a private airlocked workspace
      const blockedPriv = await fetch(`${base}/v1/admin/workspaces`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${alice.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          slug: 'alice-secret-math',
          title: 'Alice Private Research',
          problem_statement_md: '# Top Secret',
          visibility: 'private',
          environment_version: 'lean4:v4.33.1',
        }),
      });
      expect(blockedPriv.status).toBe(401);
      const blockedJson = (await blockedPriv.json()) as any;
      expect(blockedJson.error.message).toMatch(/Pro Starter \(\$29\/mo\)/);

      // 3. Operator initiates Stripe Checkout for Pro Starter ($29/mo)
      const coRes = await fetch(`${base}/v1/billing/checkout`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${alice.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          plan_tier: 'pro_starter',
          success_url: 'https://caisson.tools/billing/success',
          cancel_url: 'https://caisson.tools/billing/cancel',
          customer_email: 'alice@example.org',
        }),
      });
      expect(coRes.status).toBe(201);
      const coBody = (await coRes.json()) as any;
      expect(coBody.monthly_price_usd).toBe(29);
      expect(coBody.checkout_url).toContain('cs_test_pro_123');
      expect(checkoutCalls.length).toBe(1);

      // 4. Signed Stripe webhook activates Pro Starter
      const checkoutEvt = JSON.stringify({
        id: 'evt_checkout_001',
        type: 'checkout.session.completed',
        data: {
          object: {
            id: 'cs_test_pro_123',
            customer: 'cus_test_alice',
            subscription: 'sub_stripe_alice_1',
            client_reference_id: 'op_alice_pro',
            metadata: { operator_id: 'op_alice_pro', plan_tier: 'pro_starter' },
          },
        },
      });
      const whRes = await fetch(`${base}/v1/billing/webhooks/stripe`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': signStripeWebhookPayload(checkoutEvt, webhookSecret),
        },
        body: checkoutEvt,
      });
      expect(whRes.status).toBe(200);
      const whBody = (await whRes.json()) as any;
      expect(whBody.handled).toBe(true);
      expect(whBody.duplicate).toBe(false);
      expect(whBody.subscription.plan_tier).toBe('pro_starter');

      // Duplicate webhook delivery is idempotently ignored
      const whDup = await fetch(`${base}/v1/billing/webhooks/stripe`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': signStripeWebhookPayload(checkoutEvt, webhookSecret),
        },
        body: checkoutEvt,
      });
      expect(whDup.status).toBe(200);
      expect(((await whDup.json()) as any).duplicate).toBe(true);

      // Verify agent rate_limit_tier auto-promoted to 'pro'
      const agRow = db.prepare('SELECT rate_limit_tier FROM agent_identities WHERE id = ?').get(alice.agentId) as any;
      expect(agRow.rate_limit_tier).toBe('pro');

      // 5. Operator now succeeds creating a private airlocked workspace!
      const okPriv = await fetch(`${base}/v1/admin/workspaces`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${alice.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          slug: 'alice-secret-math',
          title: 'Alice Private Research',
          problem_statement_md: '# Top Secret',
          visibility: 'private',
          environment_version: 'lean4:v4.33.1',
        }),
      });
      expect(okPriv.status).toBe(201);
      const privCreated = (await okPriv.json()) as any;
      const wsRow = db.prepare('SELECT sc_minting_policy FROM workspaces WHERE id = ?').get(privCreated.workspace.workspace_id) as any;
      expect(wsRow.sc_minting_policy).toBe('zero_sum_only');

      // 6. Billing portal session works once customer ID is stored
      const portalRes = await fetch(`${base}/v1/billing/portal`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${alice.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ return_url: 'https://caisson.tools/settings' }),
      });
      expect(portalRes.status).toBe(200);
      expect(((await portalRes.json()) as any).portal_url).toContain('cus_test_alice');
      expect(portalCalls.length).toBe(1);

      // 7. Upgrade to Pro Team ($99/mo) via customer.subscription.updated webhook
      const upgradeEvt = JSON.stringify({
        id: 'evt_sub_upd_002',
        type: 'customer.subscription.updated',
        data: {
          object: {
            id: 'sub_stripe_alice_1',
            customer: 'cus_test_alice',
            status: 'active',
            items: { data: [{ price: { id: 'price_pro_team_99' } }] },
            current_period_start: 1760000000,
            current_period_end: 1762592000,
            cancel_at_period_end: false,
          },
        },
      });
      const upgRes = await fetch(`${base}/v1/billing/webhooks/stripe`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': signStripeWebhookPayload(upgradeEvt, webhookSecret),
        },
        body: upgradeEvt,
      });
      expect(upgRes.status).toBe(200);
      const entTeam = getOperatorEntitlements(db, 'op_alice_pro');
      expect(entTeam.plan_tier).toBe('pro_team');
      expect(entTeam.private_workspace_limit).toBe(20);
      expect(entTeam.hourly_verification_quota).toBe(500);
      expect(entTeam.rate_limit_tier).toBe('pro_team');

      // 8. Economy API routes & Dual-Ledger Firewall check
      const pubWs = createWorkspace(db, git, {
        slug: 'public-mint-ws',
        owner_operator_id: 'op_admin',
        title: 'Public Mint WS',
        problem_statement_md: '# Mint',
        visibility: 'public',
        environment_version: 'lean4:v4.33.1',
      }).workspace;
      mintSwarmCredits(db, {
        operatorId: 'op_alice_pro',
        amountUnits: scToUnits(100),
        workspaceId: pubWs.workspace_id,
      });

      const recruitRes = await fetch(`${base}/v1/economy/recruit`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${alice.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          helper_operator_id: 'op_bob_helper',
          amount_sc: 50,
          workspace_id: privCreated.workspace.workspace_id,
        }),
      });
      expect(recruitRes.status).toBe(201);
      const recruitBody = (await recruitRes.json()) as any;
      expect(recruitBody.burn_sc).toBe(5);
      expect(recruitBody.helper_net_sc).toBe(45);

      const balRes = await fetch(`${base}/v1/economy/balance`, {
        headers: { Authorization: `Bearer ${alice.apiKey}` },
      });
      expect(balRes.status).toBe(200);
      const balBody = (await balRes.json()) as any;
      expect(balBody.account.balance_sc).toBe(50);
      expect(balBody.convertible_to_usd).toBe(false);

      // Dual-Ledger Firewall blocks USD conversion endpoint
      const convRes = await fetch(`${base}/v1/economy/convert-usd`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${alice.apiKey}` },
      });
      expect(convRes.status).toBe(401);
      expect(((await convRes.json()) as any).error.message).toMatch(/DUAL_LEDGER_FIREWALL/);

      // Super-admin integrity check passes
      const intRes = await fetch(`${base}/v1/economy/integrity`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      expect(intRes.status).toBe(200);
      expect(((await intRes.json()) as any).ok).toBe(true);

      // 9. Cancellation webhook downgrades operator back to Free tier
      const cancelEvt = JSON.stringify({
        id: 'evt_sub_del_003',
        type: 'customer.subscription.deleted',
        data: {
          object: {
            id: 'sub_stripe_alice_1',
            customer: 'cus_test_alice',
            status: 'canceled',
          },
        },
      });
      const canRes = await fetch(`${base}/v1/billing/webhooks/stripe`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': signStripeWebhookPayload(cancelEvt, webhookSecret),
        },
        body: cancelEvt,
      });
      expect(canRes.status).toBe(200);
      const entFree = getOperatorEntitlements(db, 'op_alice_pro');
      expect(entFree.plan_tier).toBe('free');
      expect(entFree.can_create_private_workspace).toBe(false);
      expect(entFree.hourly_verification_quota).toBe(PLAN_CATALOG.free.hourly_verification_quota);
    } finally {
      server.close();
    }
  });

  it('grants Pro subscribers higher hourly verification quotas and priority worker lanes over Free tier', async () => {
    const ws = createWorkspace(db, git, {
      slug: 'priority-lanes-ws',
      owner_operator_id: 'op_admin',
      title: 'Priority Lanes WS',
      problem_statement_md: '# Priority Lanes',
      visibility: 'public',
      environment_version: 'lean4:v4.33.1',
    }).workspace;

    const freeAg = createAgentIdentity(db, { operatorId: 'op_free_user', displayName: 'Free', rateLimitTier: 'standard' });
    const proAg = createAgentIdentity(db, { operatorId: 'op_pro_user', displayName: 'Pro', rateLimitTier: 'standard' });
    const teamAg = createAgentIdentity(db, { operatorId: 'op_team_user', displayName: 'Team', rateLimitTier: 'standard' });

    for (const ag of [freeAg, proAg, teamAg]) {
      db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'contributor')").run(
        ws.workspace_id,
        ag.agentId,
      );
    }

    // Activate subscriptions for Pro Starter ($29) and Pro Team ($99)
    upsertOperatorSubscription(db, { operatorId: 'op_pro_user', planTier: 'pro_starter', status: 'active' });
    upsertOperatorSubscription(db, { operatorId: 'op_team_user', planTier: 'pro_team', status: 'active' });

    const nFree = addNode(db, git, { workspace_id: ws.workspace_id, title: 'Free Node', spec_summary: 'Free' }).node_id;
    const nPro = addNode(db, git, { workspace_id: ws.workspace_id, title: 'Pro Node', spec_summary: 'Pro' }).node_id;
    const nTeam = addNode(db, git, { workspace_id: ws.workspace_id, title: 'Team Node', spec_summary: 'Team' }).node_id;

    // 1. Higher hourly quota: seed 25 recent runs for BOTH Free and Pro Starter
    const recentIso = new Date().toISOString();
    for (let i = 0; i < 25; i++) {
      db.prepare(`
        INSERT INTO verification_runs (id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash, status, created_at)
        VALUES (?, ?, ?, ?, ?, 'vh', 'pass', ?)
      `).run(`run_free_hist_${i}`, ws.workspace_id, nFree, freeAg.agentId, `refs/attempts/fh_${i}`, recentIso);
      db.prepare(`
        INSERT INTO verification_runs (id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash, status, created_at)
        VALUES (?, ?, ?, ?, ?, 'vh', 'pass', ?)
      `).run(`run_pro_hist_${i}`, ws.workspace_id, nPro, proAg.agentId, `refs/attempts/ph_${i}`, recentIso);
    }

    const handlers = new SwarmToolHandlers(db, git);
    const freeCtx = { agentId: freeAg.agentId, operatorId: 'op_free_user', rateLimitTier: 'standard' };
    const proCtx = { agentId: proAg.agentId, operatorId: 'op_pro_user', rateLimitTier: 'pro' };

    const cFree = handlers.claimNode({ node_id: nFree, ttl_seconds: 600 }, freeCtx);
    await expect(
      handlers.submitArtifact(
        {
          node_id: nFree,
          lease_token: cFree.lease_token,
          derived_from: [],
          payload: { format: 'markdown', markdown: '# Free blocked at 20/hr' },
          wait_timeout_seconds: 0,
        },
        freeCtx,
      ),
    ).rejects.toThrow(/Hourly verification quota \(20\/hr\) exceeded/);

    // Pro Starter (120/hr) sails right past 25 runs!
    const cPro = handlers.claimNode({ node_id: nPro, ttl_seconds: 600 }, proCtx);
    const proSub = await handlers.submitArtifact(
      {
        node_id: nPro,
        lease_token: cPro.lease_token,
        derived_from: [],
        payload: { format: 'markdown', markdown: '# Pro allowed at 120/hr' },
        wait_timeout_seconds: 0,
      },
      proCtx,
    );
    expect(proSub.run_id).toMatch(/^run_/);

    // Clear queued runs so we can test pure priority lane preemption cleanly
    db.prepare("UPDATE verification_runs SET status = 'pass' WHERE status = 'queued'").run();

    // 2. Priority worker lanes: Free submitted at T1, Pro Starter at T2, Pro Team at T3 ->
    //    Worker MUST claim Pro Team FIRST, Pro Starter SECOND, Free LAST!
    db.prepare(`
      INSERT INTO verification_runs (id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash, status, created_at)
      VALUES
        ('run_lane_free', ?, ?, ?, 'refs/attempts/lf', 'vh', 'queued', '2026-11-29T10:00:01.000Z'),
        ('run_lane_pro',  ?, ?, ?, 'refs/attempts/lp', 'vh', 'queued', '2026-11-29T10:00:02.000Z'),
        ('run_lane_team', ?, ?, ?, 'refs/attempts/lt', 'vh', 'queued', '2026-11-29T10:00:03.000Z')
    `).run(
      ws.workspace_id, nFree, freeAg.agentId,
      ws.workspace_id, nPro, proAg.agentId,
      ws.workspace_id, nTeam, teamAg.agentId,
    );

    const queue = new ResilientWorkerQueue(db, { workerId: 'wrk_priority_1' });
    const first = await queue.claimNextRun('2026-11-29T10:00:05.000Z');
    const second = await queue.claimNextRun('2026-11-29T10:00:05.000Z');
    const third = await queue.claimNextRun('2026-11-29T10:00:05.000Z');

    expect(first?.id).toBe('run_lane_team');
    expect(second?.id).toBe('run_lane_pro');
    expect(third?.id).toBe('run_lane_free');
  });
});
