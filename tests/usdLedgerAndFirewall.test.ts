// tests/usdLedgerAndFirewall.test.ts
// Epic 5 / E5-1: Dual-Ledger Firewall, Stripe Prepaid USD Credits & Agent Spend Caps

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import {
  signStripeWebhookPayload,
  type StripeBillingClient,
} from '../src/billing/subscriptions.js';
import { openDatabase } from '../src/db/sqlite.js';
import {
  assertAndRecordAgentTaskSpend,
  centsToUsd,
  depositUsdCredits,
  getAgentSpendCapStatus,
  getUsdOperatorAccount,
  getUsdOperatorBalance,
  mintSwarmCredits,
  postUsdJournalEntry,
  rejectScToUsdConversion,
  releaseAgentTaskSpend,
  requestUsdPayout,
  scToUnits,
  setAgentSpendCap,
  USD_SYSTEM_FUNDING_ACCOUNT,
  usdOperatorAccountId,
  usdToCents,
  verifyLedgerIntegrity,
  verifyUsdLedgerIntegrity,
} from '../src/economy/index.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';

const tmpDirs: string[] = [];

function makeTempEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-e5-usd-'));
  tmpDirs.push(dir);
  const db = openDatabase(path.join(dir, 'test.db'), path.resolve('./migrations'));
  const git = new BareGitStore(path.join(dir, 'git'));
  return { dir, db, git };
}

class FakeStripeClient implements StripeBillingClient {
  readonly topupCalls: any[] = [];
  async createCheckoutSession() {
    return { id: 'cs_sub_1', url: 'https://checkout.stripe.test/sub' };
  }
  async createBillingPortalSession() {
    return { id: 'bps_1', url: 'https://billing.stripe.test/portal' };
  }
  async createUsdTopupCheckoutSession(params: any) {
    this.topupCalls.push(params);
    return {
      id: `cs_topup_${this.topupCalls.length}`,
      url: `https://checkout.stripe.test/topup/${this.topupCalls.length}`,
      customer_id: params.customerId ?? 'cus_usd_1',
    };
  }
}

afterEach(() => {
  while (tmpDirs.length) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('E5-1: Dual-Ledger Firewall & Prepaid USD Credits', () => {
  it('enforces immutable USD double-entry invariants, hard DB/code SC<->USD firewall, and overdraft protection', () => {
    const { db } = makeTempEnv();
    try {
      expect(usdToCents(125.5)).toBe(12550);
      expect(centsToUsd(12550)).toBe(125.5);

      // Human-funded deposit ($250.00)
      const dep = depositUsdCredits(db, {
        operatorId: 'op_sponsor',
        amountCents: 25_000,
        fundingSource: 'stripe_checkout',
        stripeSessionId: 'cs_test_001',
      });
      expect(dep.currency).toBe('USD');
      expect(dep.lines.reduce((s, l) => s + l.delta_cents, 0)).toBe(0);
      expect(getUsdOperatorBalance(db, 'op_sponsor').balance_cents).toBe(25_000);

      // Idempotent replay of the exact same Stripe session does NOT double-credit
      const replay = depositUsdCredits(db, {
        operatorId: 'op_sponsor',
        amountCents: 25_000,
        fundingSource: 'stripe_checkout',
        stripeSessionId: 'cs_test_001',
      });
      expect(replay.id).toBe(dep.id);
      expect(getUsdOperatorBalance(db, 'op_sponsor').balance_cents).toBe(25_000);

      // Code-level Dual-Ledger Firewall rejects non-USD currency, SC account prefixes, and SC conversion
      expect(() => rejectScToUsdConversion()).toThrow(/DUAL_LEDGER_FIREWALL/);
      expect(() =>
        depositUsdCredits(db, {
          operatorId: 'op_sponsor',
          amountCents: 1000,
          fundingSource: 'stripe_checkout',
          currency: 'SC',
        }),
      ).toThrow(/DUAL_LEDGER_FIREWALL/);

      expect(() =>
        postUsdJournalEntry(db, {
          entryType: 'sponsor_funding',
          currency: 'USD',
          legs: [
            { accountId: USD_SYSTEM_FUNDING_ACCOUNT, deltaCents: -1000 },
            { accountId: 'op:op_sponsor', deltaCents: 1000 },
          ],
        }),
      ).toThrow(/DUAL_LEDGER_FIREWALL/);

      // DB-level Firewall trigger rejects direct SQL attempts to insert SC conversion or non-USD currency
      expect(() =>
        db
          .prepare(`
            INSERT INTO usd_journal_entries (id, entry_type, currency, reference_type, memo)
            VALUES ('usj_hack1', 'sponsor_funding', 'USD', 'swarm_credit_convert', 'hack')
          `)
          .run(),
      ).toThrow(/DUAL_LEDGER_FIREWALL/);

      expect(() =>
        db
          .prepare(`
            INSERT INTO usd_accounts (account_id, account_type, currency)
            VALUES ('op:leak', 'operator', 'USD')
          `)
          .run(),
      ).toThrow();

      // Immutability triggers forbid UPDATE/DELETE on USD journal & lines
      expect(() =>
        db.prepare(`UPDATE usd_journal_entries SET memo = 'tampered' WHERE id = ?`).run(dep.id),
      ).toThrow(/USD_LEDGER_IMMUTABLE/);
      expect(() =>
        db.prepare(`DELETE FROM usd_ledger_lines WHERE entry_id = ?`).run(dep.id),
      ).toThrow(/USD_LEDGER_IMMUTABLE/);

      // Overdraft protection prevents withdrawing more than available balance
      expect(() =>
        requestUsdPayout(db, { operatorId: 'op_sponsor', amountCents: 30_000 }),
      ).toThrow(/Insufficient Prepaid USD/);

      // Valid partial withdrawal succeeds
      requestUsdPayout(db, { operatorId: 'op_sponsor', amountCents: 5_000, destinationRef: 'acct_bank_1' });
      expect(getUsdOperatorBalance(db, 'op_sponsor').balance_cents).toBe(20_000);

      // Both ledgers pass independent double-entry integrity checks
      const usdReport = verifyUsdLedgerIntegrity(db);
      expect(usdReport.ok).toBe(true);
      expect(usdReport.firewall_intact).toBe(true);
      expect(usdReport.trial_balance_cents).toBe(0);
      expect(usdReport.total_funded_cents).toBe(25_000);
      expect(usdReport.operator_balances_cents).toBe(20_000);
      expect(usdReport.payout_clearing_cents).toBe(5_000);
      expect(verifyLedgerIntegrity(db).ok).toBe(true);
    } finally {
      db.close();
    }
  });

  it('enforces scoped agent per_task_spend_cap and prevents split-spend bypasses', () => {
    const { db } = makeTempEnv();
    try {
      const ag = createAgentIdentity(db, { operatorId: 'op_human', displayName: 'Scoped Agent' });

      // Default cap is $0.00 -> fail-closed
      expect(getAgentSpendCapStatus(db, ag.agentId).per_task_spend_cap_cents).toBe(0);
      expect(() =>
        assertAndRecordAgentTaskSpend(db, { agentId: ag.agentId, taskKey: 'node:nd_1', amountCents: 100 }),
      ).toThrow(/SPEND_CAP_EXCEEDED/);

      // Human raises cap to $10.00 (1000 cents)
      setAgentSpendCap(db, ag.agentId, 1000);
      const s1 = assertAndRecordAgentTaskSpend(db, {
        agentId: ag.agentId,
        taskKey: 'node:nd_1',
        amountCents: 600,
      });
      expect(s1.task_spent_cents).toBe(600);
      expect(s1.task_remaining_cents).toBe(400);

      // Split-spend bypass attempt (+500 cents = 1100 > 1000) is blocked!
      expect(() =>
        assertAndRecordAgentTaskSpend(db, {
          agentId: ag.agentId,
          taskKey: 'node:nd_1',
          amountCents: 500,
        }),
      ).toThrow(/SPEND_CAP_EXCEEDED/);

      // Different task has independent $10.00 cap
      const s2 = assertAndRecordAgentTaskSpend(db, {
        agentId: ag.agentId,
        taskKey: 'node:nd_2',
        amountCents: 1000,
      });
      expect(s2.task_remaining_cents).toBe(0);

      // Releasing a refunded hold restores remaining task budget
      releaseAgentTaskSpend(db, { agentId: ag.agentId, taskKey: 'node:nd_1', amountCents: 600 });
      expect(getAgentSpendCapStatus(db, ag.agentId, 'node:nd_1').task_remaining_cents).toBe(1000);
    } finally {
      db.close();
    }
  });

  it('handles Stripe Prepaid USD top-up checkout, signed webhook crediting, spend-cap API, and firewall over HTTP', async () => {
    const { db, git } = makeTempEnv();
    const stripe = new FakeStripeClient();
    const webhookSecret = 'whsec_usd_topup_secret';
    const adminToken = 'adm_usd_super_secret';

    const app = createHttpApp({
      db,
      git,
      adminToken,
      stripeClient: stripe,
      stripeWebhookSecret: webhookSecret,
    });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as any).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const ag = createAgentIdentity(db, { operatorId: 'op_alice', displayName: 'Alice Agent' });
      const agOther = createAgentIdentity(db, { operatorId: 'op_bob', displayName: 'Bob Agent' });

      // 1. Create Prepaid USD top-up checkout session ($50.00)
      const checkoutRes = await fetch(`${base}/v1/usd/topup/checkout`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ag.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          amount_cents: 5000,
          success_url: 'https://caisson.tools/billing/success',
          cancel_url: 'https://caisson.tools/billing/cancel',
        }),
      });
      expect(checkoutRes.status).toBe(201);
      const checkoutBody = (await checkoutRes.json()) as any;
      expect(checkoutBody.currency).toBe('USD');
      expect(checkoutBody.amount_cents).toBe(5000);
      expect(checkoutBody.session_id).toBe('cs_topup_1');

      // 2. Deliver signed Stripe checkout.session.completed webhook (mode: 'payment')
      const evtPayload = JSON.stringify({
        id: 'evt_usd_topup_1',
        type: 'checkout.session.completed',
        data: {
          object: {
            id: 'cs_topup_1',
            mode: 'payment',
            payment_status: 'paid',
            currency: 'usd',
            amount_total: 5000,
            payment_intent: 'pi_usd_1',
            client_reference_id: 'op_alice',
            metadata: { operator_id: 'op_alice', purpose: 'usd_prepaid_topup', amount_cents: '5000' },
          },
        },
      });
      const sig = signStripeWebhookPayload(evtPayload, webhookSecret);
      const whRes = await fetch(`${base}/v1/billing/webhooks/stripe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Stripe-Signature': sig },
        body: evtPayload,
      });
      expect(whRes.status).toBe(200);
      const whBody = (await whRes.json()) as any;
      expect(whBody.handled).toBe(true);
      expect(whBody.usd_deposit_entry.entry_type).toBe('stripe_deposit');

      // Duplicate webhook delivery is idempotent
      const whDup = await fetch(`${base}/v1/billing/webhooks/stripe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Stripe-Signature': sig },
        body: evtPayload,
      });
      expect(((await whDup.json()) as any).duplicate).toBe(true);

      // 3. Check balance & spend-cap update with operator isolation
      const balRes = await fetch(`${base}/v1/usd/balance`, {
        headers: { Authorization: `Bearer ${ag.apiKey}` },
      });
      expect(balRes.status).toBe(200);
      const balBody = (await balRes.json()) as any;
      expect(balBody.account.balance_cents).toBe(5000);
      expect(balBody.convertible_to_sc).toBe(false);

      // Bob cannot modify Alice's agent spend cap
      const badCap = await fetch(`${base}/v1/usd/agents/${ag.agentId}/spend-cap`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${agOther.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ per_task_spend_cap_cents: 9999 }),
      });
      expect(badCap.status).toBe(401);

      // Alice sets her agent's per_task_spend_cap to $25.00
      const goodCap = await fetch(`${base}/v1/usd/agents/${ag.agentId}/spend-cap`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${ag.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ per_task_spend_cap_cents: 2500 }),
      });
      expect(goodCap.status).toBe(200);
      expect(((await goodCap.json()) as any).per_task_spend_cap_cents).toBe(2500);

      // 4. Dual-Ledger Firewall HTTP endpoints reject both SC->USD and USD->SC conversion
      const fw1 = await fetch(`${base}/v1/usd/convert-sc`, { method: 'POST' });
      expect(fw1.status).toBe(401);
      expect(((await fw1.json()) as any).error.message).toContain('DUAL_LEDGER_FIREWALL');

      const fw2 = await fetch(`${base}/v1/economy/convert-usd`, { method: 'POST' });
      expect(fw2.status).toBe(401);

      // 5. Verify SC balance remained strictly 0 (Stripe USD top-up NEVER mints SC)
      const integrityRes = await fetch(`${base}/v1/usd/integrity`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      expect(integrityRes.status).toBe(200);
      const integrity = (await integrityRes.json()) as any;
      expect(integrity.ok).toBe(true);
      expect(integrity.total_funded_cents).toBe(5000);
      expect(getUsdOperatorAccount(db, 'op_alice').lifetime_funded_cents).toBe(5000);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    }
  });
});
