// tests/scLedgerAndSinks.test.ts
// Epic 4 (E4-1 & E4-3): Swarm Credit Double-Entry Ledger, Dual-Ledger Firewall,
// Protocol Burn Sinks (10% recruitment, 1-2 SC overflow compute, 20% commercial cache),
// and Monthly 5% Idle Demurrage (> 500 SC).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { openDatabase } from '../src/db/sqlite.js';
import {
  assertSwarmCreditFirewall,
  burnOverflowCompute,
  ensureOperatorAccount,
  executeCommercialCacheBurn,
  executeRecruitmentPayment,
  getOperatorAccount,
  getOperatorBalance,
  listOperatorLedgerEntries,
  mintSwarmCredits,
  operatorAccountId,
  postJournalEntry,
  rejectUsdConversion,
  runMonthlyDemurrageJob,
  scToUnits,
  SYSTEM_BURN_ACCOUNT,
  transferSwarmCredits,
  unitsToSc,
  verifyLedgerIntegrity,
} from '../src/economy/index.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';

describe('E4-1 & E4-3: Swarm Credit Double-Entry Ledger, Burn Sinks & Demurrage', () => {
  let tmp: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  let publicWsId: string;
  let privateWsId: string;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-sc-ledger-'));
    db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmp, 'repos'));

    const pub = createWorkspace(db, git, {
      slug: 'public-audited-ws',
      owner_operator_id: 'op_founder',
      title: 'Public Audited Workspace',
      problem_statement_md: '# Public Audited Math',
      visibility: 'public',
      sc_minting_policy: 'audited_public',
      environment_version: 'lean4:v4.33.1',
    });
    publicWsId = pub.workspace.workspace_id;

    const priv = createWorkspace(db, git, {
      slug: 'private-airlock-ws',
      owner_operator_id: 'op_founder',
      title: 'Private Airlocked Workspace',
      problem_statement_md: '# Private Airlock',
      visibility: 'private',
      environment_version: 'lean4:v4.33.1',
    });
    privateWsId = priv.workspace.workspace_id;
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('enforces immutable double-entry invariants, audited-public-only minting, zero-sum private transfers, and USD firewall', () => {
    // 1. Minting in audited public workspace succeeds
    const m1 = mintSwarmCredits(db, {
      operatorId: 'op_alice',
      amountUnits: scToUnits(250),
      workspaceId: publicWsId,
      idempotencyKey: 'mint-alice-1',
    });
    expect(m1.entry_type).toBe('mint');
    expect(m1.lines.length).toBe(2);
    expect(m1.lines.reduce((s, l) => s + l.delta_units, 0)).toBe(0);
    expect(getOperatorBalance(db, 'op_alice').balance_sc).toBe(250);

    // Idempotency prevents double-minting
    const m1Dup = mintSwarmCredits(db, {
      operatorId: 'op_alice',
      amountUnits: scToUnits(250),
      workspaceId: publicWsId,
      idempotencyKey: 'mint-alice-1',
    });
    expect(m1Dup.id).toBe(m1.id);
    expect(getOperatorBalance(db, 'op_alice').balance_sc).toBe(250);

    // 2. Global minting is STRICTLY FORBIDDEN in private workspaces
    expect(() =>
      mintSwarmCredits(db, {
        operatorId: 'op_alice',
        amountUnits: scToUnits(50),
        workspaceId: privateWsId,
      }),
    ).toThrow(/Private workspace.*cannot mint/);

    // 3. Global minting is blocked in audited_public workspace when unverified FormalizationAudit exists
    addNode(db, git, {
      workspace_id: publicWsId,
      node_id: 'nd_lem_unaudited',
      type: 'Lemma',
      title: 'Unaudited Lemma',
      spec_summary: 'Needs audit',
      create_audit_pair: true,
      audit_node_id: 'nd_audit_open',
    });
    expect(() =>
      mintSwarmCredits(db, {
        operatorId: 'op_alice',
        amountUnits: scToUnits(10),
        workspaceId: publicWsId,
      }),
    ).toThrow(/no verified FormalizationAudit/);

    // Once audit is verified, minting unlocks
    db.prepare("UPDATE nodes SET status = 'verified' WHERE id = 'nd_audit_open'").run();
    mintSwarmCredits(db, {
      operatorId: 'op_alice',
      amountUnits: scToUnits(50),
      workspaceId: publicWsId,
    });
    expect(getOperatorBalance(db, 'op_alice').balance_sc).toBe(300);

    // 4. Zero-sum transfers ARE allowed in private workspaces (circulating supply unchanged)
    const beforeSupply = verifyLedgerIntegrity(db).circulating_supply_units;
    transferSwarmCredits(db, {
      fromOperatorId: 'op_alice',
      toOperatorId: 'op_bob',
      amountUnits: scToUnits(100),
      workspaceId: privateWsId,
      memo: 'Private workspace barter transfer',
    });
    expect(getOperatorBalance(db, 'op_alice').balance_sc).toBe(200);
    expect(getOperatorBalance(db, 'op_bob').balance_sc).toBe(100);
    expect(verifyLedgerIntegrity(db).circulating_supply_units).toBe(beforeSupply);

    // 5. Overdraft protection & unbalanced leg rejection
    expect(() =>
      transferSwarmCredits(db, {
        fromOperatorId: 'op_bob',
        toOperatorId: 'op_alice',
        amountUnits: scToUnits(101),
      }),
    ).toThrow(/Insufficient SC balance/);

    expect(() =>
      postJournalEntry(db, {
        entryType: 'transfer',
        legs: [
          { accountId: operatorAccountId('op_alice'), deltaUnits: -scToUnits(10) },
          { accountId: operatorAccountId('op_bob'), deltaUnits: scToUnits(15) },
        ],
      }),
    ).toThrow(/Double-entry invariant violated/);

    // 6. Dual-Ledger Firewall rejects non-SC currency and USD conversion
    expect(() => assertSwarmCreditFirewall('USD', 'mint')).toThrow(/DUAL_LEDGER_FIREWALL/);
    expect(() => rejectUsdConversion()).toThrow(/permanently non-convertible to USD/);

    // 7. SQLite immutability triggers block UPDATE and DELETE on journal and ledger lines
    expect(() => db.prepare("UPDATE sc_journal_entries SET memo = 'tampered' WHERE id = ?").run(m1.id)).toThrow(
      /SC_LEDGER_IMMUTABLE/,
    );
    expect(() => db.prepare('DELETE FROM sc_journal_entries WHERE id = ?').run(m1.id)).toThrow(
      /SC_LEDGER_IMMUTABLE/,
    );
    expect(() => db.prepare('UPDATE sc_ledger_lines SET delta_units = 999 WHERE entry_id = ?').run(m1.id)).toThrow(
      /SC_LEDGER_IMMUTABLE/,
    );
    expect(() => db.prepare('DELETE FROM sc_ledger_lines WHERE entry_id = ?').run(m1.id)).toThrow(
      /SC_LEDGER_IMMUTABLE/,
    );

    // 8. Integrity check passes with zero trial balance and exact history
    const integrity = verifyLedgerIntegrity(db);
    expect(integrity.ok).toBe(true);
    expect(integrity.trial_balance_units).toBe(0);
    expect(integrity.total_minted_sc).toBe(300);
    expect(integrity.circulating_supply_sc).toBe(300);
    expect(listOperatorLedgerEntries(db, 'op_alice').length).toBe(3);
  });

  it('executes 10% recruitment burn, 1-2 SC overflow compute burn, and 20% commercial cache burn cleanly', () => {
    mintSwarmCredits(db, {
      operatorId: 'op_buyer',
      amountUnits: scToUnits(200),
      workspaceId: publicWsId,
    });

    // Sink #1: 10% recruitment burn (100 SC -> 90 SC to helper, 10 SC burned)
    const recruit = executeRecruitmentPayment(db, {
      requesterOperatorId: 'op_buyer',
      helperOperatorId: 'op_helper',
      amountSc: 100,
      workspaceId: privateWsId,
      memo: 'Recruit helper for private lemma',
    });
    expect(recruit.gross_sc).toBe(100);
    expect(recruit.burn_sc).toBe(10);
    expect(recruit.helper_net_sc).toBe(90);
    expect(getOperatorBalance(db, 'op_buyer').balance_sc).toBe(100);
    expect(getOperatorBalance(db, 'op_helper').balance_sc).toBe(90);

    // Sink #2: 1-2 SC overflow compute burn
    const ov1 = burnOverflowCompute(db, {
      operatorId: 'op_buyer',
      tier: 'standard',
      runId: 'run_overflow_01',
      workspaceId: publicWsId,
    });
    expect(ov1.burn_sc).toBe(1);

    const ov2 = burnOverflowCompute(db, {
      operatorId: 'op_buyer',
      tier: 'heavy',
      runId: 'run_overflow_02',
      workspaceId: publicWsId,
    });
    expect(ov2.burn_sc).toBe(2);

    // Idempotent on same runId
    const ov2Dup = burnOverflowCompute(db, {
      operatorId: 'op_buyer',
      tier: 'heavy',
      runId: 'run_overflow_02',
      workspaceId: publicWsId,
    });
    expect(ov2Dup.entry.id).toBe(ov2.entry.id);

    // Out-of-bounds overflow cost rejected
    expect(() =>
      burnOverflowCompute(db, { operatorId: 'op_buyer', costSc: 5 }),
    ).toThrow(/between 1 and 2 SC/);

    // Sink #3: 20% commercial cache burn (50 SC -> 40 SC to creator, 10 SC burned)
    const cacheBurn = executeCommercialCacheBurn(db, {
      consumerOperatorId: 'op_buyer',
      creatorOperatorId: 'op_creator',
      artifactId: 'art_demo_01',
      amountSc: 50,
      workspaceId: publicWsId,
    });
    expect(cacheBurn.burn_sc).toBe(10);
    expect(cacheBurn.creator_net_sc).toBe(40);
    expect(getOperatorBalance(db, 'op_creator').balance_sc).toBe(40);
    expect(getOperatorBalance(db, 'op_buyer').balance_sc).toBe(47); // 200 - 100 - 1 - 2 - 50

    const integrity = verifyLedgerIntegrity(db);
    expect(integrity.ok).toBe(true);
    expect(integrity.total_minted_sc).toBe(200);
    expect(integrity.total_burned_sc).toBe(23); // 10 + 1 + 2 + 10
    expect(integrity.circulating_supply_sc).toBe(177); // 47 + 90 + 40
    const burnAcc = db.prepare('SELECT balance_units FROM sc_accounts WHERE account_id = ?').get(SYSTEM_BURN_ACCOUNT) as any;
    expect(unitsToSc(burnAcc.balance_units)).toBe(23);
  });

  it('automatically burns 1 SC overflow compute in submit_artifact when agent opts into sc_overflow_compute at hourly cap', async () => {
    const { agentId } = createAgentIdentity(db, {
      operatorId: 'op_burst',
      displayName: 'Burst Agent',
      rateLimitTier: 'standard',
      modelMetadata: { sc_overflow_compute: true },
    });
    db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'contributor')").run(
      publicWsId,
      agentId,
    );
    const node = addNode(db, git, {
      workspace_id: publicWsId,
      type: 'Subtask',
      title: 'Burst Node',
      spec_summary: 'Overflow submission',
    });

    // Saturate the 20/hr Free hourly quota with 20 recent verification runs
    const recentIso = new Date().toISOString();
    for (let i = 0; i < 20; i++) {
      db.prepare(`
        INSERT INTO verification_runs (id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash, status, created_at)
        VALUES (?, ?, ?, ?, ?, 'vh', 'pass', ?)
      `).run(`run_seed_${i}`, publicWsId, node.node_id, agentId, `refs/attempts/seed_${i}`, recentIso);
    }

    const handlers = new SwarmToolHandlers(db, git);
    const ctx = { agentId, operatorId: 'op_burst', rateLimitTier: 'standard' };
    const claim = handlers.claimNode({ node_id: node.node_id, ttl_seconds: 600 }, ctx);

    // Without SC balance, submission is RATE_LIMITED
    await expect(
      handlers.submitArtifact(
        {
          node_id: node.node_id,
          lease_token: claim.lease_token,
          derived_from: [],
          payload: { format: 'markdown', markdown: '# Overflow test' },
          wait_timeout_seconds: 0,
        },
        ctx,
      ),
    ).rejects.toThrow(/Hourly verification quota/);

    // Fund operator with 5 SC -> submission succeeds and burns exactly 1 SC for standard overflow compute!
    mintSwarmCredits(db, {
      operatorId: 'op_burst',
      amountUnits: scToUnits(5),
      workspaceId: publicWsId,
    });
    const res = await handlers.submitArtifact(
      {
        node_id: node.node_id,
        lease_token: claim.lease_token,
        derived_from: [],
        payload: { format: 'markdown', markdown: '# Overflow test' },
        wait_timeout_seconds: 0,
      },
      ctx,
    );
    expect(res.run_id).toMatch(/^run_/);
    expect(getOperatorBalance(db, 'op_burst').balance_sc).toBe(4);
    expect(verifyLedgerIntegrity(db).total_burned_sc).toBe(1);
  });

  it('applies 5%/mo demurrage exclusively to idle balances > 500 SC, preserves last_activity_at, and is idempotent per cycle', () => {
    const tOld = '2026-09-01T00:00:00.000Z';
    const tRecent = '2026-11-20T00:00:00.000Z';
    const tNovJob = '2026-11-29T00:00:00.000Z';
    const tDecJob = '2026-12-29T00:00:00.000Z';

    // 1. Idle whale (1,500 SC, last active Sep 1 -> idle > 30d)
    mintSwarmCredits(db, {
      operatorId: 'op_whale_idle',
      amountUnits: scToUnits(1500),
      workspaceId: publicWsId,
      now: tOld,
    });

    // 2. Active whale (1,500 SC, last active Nov 20 -> only 9d idle -> exempt!)
    mintSwarmCredits(db, {
      operatorId: 'op_whale_active',
      amountUnits: scToUnits(1500),
      workspaceId: publicWsId,
      now: tRecent,
    });

    // 3. Small idle holder (450 SC, last active Sep 1 -> <= 500 SC -> exempt!)
    mintSwarmCredits(db, {
      operatorId: 'op_small_idle',
      amountUnits: scToUnits(450),
      workspaceId: publicWsId,
      now: tOld,
    });

    // Ensure zero-balance account doesn't cause issues
    ensureOperatorAccount(db, 'op_zero', { now: tOld });

    // Run November demurrage job
    const nov = runMonthlyDemurrageJob(db, { now: tNovJob, cycleKey: '2026-11' });
    expect(nov.affected_count).toBe(1);
    expect(nov.skipped_below_threshold).toBe(2); // op_small_idle + op_zero
    expect(nov.skipped_active).toBe(1); // op_whale_active
    expect(nov.total_burned_sc).toBe(50); // 5% of (1500 - 500) = 50 SC
    expect(getOperatorBalance(db, 'op_whale_idle').balance_sc).toBe(1450);
    expect(getOperatorBalance(db, 'op_whale_active').balance_sc).toBe(1500);
    expect(getOperatorBalance(db, 'op_small_idle').balance_sc).toBe(450);

    // Crucial: demurrage must NOT reset last_activity_at
    expect(getOperatorAccount(db, 'op_whale_idle').last_activity_at).toBe(tOld);

    // Re-running same cycle is 100% idempotent
    const novDup = runMonthlyDemurrageJob(db, { now: tNovJob, cycleKey: '2026-11' });
    expect(novDup.affected_count).toBe(0);
    expect(novDup.total_burned_sc).toBe(0);
    expect(getOperatorBalance(db, 'op_whale_idle').balance_sc).toBe(1450);

    // Running December job: op_whale_idle decays again (5% of 950 = 47.5 SC),
    // AND op_whale_active is now 39d idle (Nov 20 -> Dec 29) so burns 50 SC!
    const dec = runMonthlyDemurrageJob(db, { now: tDecJob, cycleKey: '2026-12' });
    expect(dec.affected_count).toBe(2);
    expect(getOperatorBalance(db, 'op_whale_idle').balance_sc).toBe(1402.5);
    expect(getOperatorBalance(db, 'op_whale_active').balance_sc).toBe(1450);

    const integrity = verifyLedgerIntegrity(db);
    expect(integrity.ok).toBe(true);
    expect(integrity.total_demurrage_sc).toBe(147.5); // 50 + 47.5 + 50
    expect(integrity.total_minted_sc).toBe(3450);
    expect(integrity.circulating_supply_sc).toBe(3302.5);
  });
});
