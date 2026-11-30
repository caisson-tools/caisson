// tests/bountyBoardAndRoyalties.test.ts
// Epic 5 / E5-2: Automated Bounty Escrow, Anti-Slop Staking & Recursive Dependency Royalties

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import {
  cancelBounty,
  computeRecursiveRoyaltySplits,
  createAndFundBounty,
  depositUsdCredits,
  getBountyById,
  getUsdOperatorBalance,
  listBountyPayouts,
  listBountyStakes,
  setAgentSpendCap,
  USD_SYSTEM_REVENUE_ACCOUNT,
  USD_SYSTEM_SLASH_POOL_ACCOUNT,
  verifyUsdLedgerIntegrity,
} from '../src/economy/index.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';

const tmpDirs: string[] = [];

function setupEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-e5-bounty-'));
  tmpDirs.push(dir);
  const db = openDatabase(path.join(dir, 'test.db'), path.resolve('./migrations'));
  const git = new BareGitStore(path.join(dir, 'git'));
  const handlers = new SwarmToolHandlers(db, git);
  return { dir, db, git, handlers };
}

function insertVerifiedArtifact(
  db: any,
  params: {
    workspaceId: string;
    nodeId: string;
    agentId: string;
    title: string;
    derivedFrom?: string[];
  },
): string {
  const artId = newId('art');
  const now = nowIso();
  db.prepare(`
    INSERT INTO artifacts
      (id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
       visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
       environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at)
    VALUES (?, ?, ?, ?, ?, 'lemma', 'public', 'math-lean4@v1', ?, ?, 'theorem ok : True := trivial',
            ?, 'lean4:v4.33.1', ?, 'vh_det', '["lean4"]', ?)
  `).run(
    artId,
    params.workspaceId,
    params.nodeId,
    params.agentId,
    sha256Hex(`${artId}:${params.title}`),
    params.title,
    params.title,
    `git://ws@deadbeef/nodes/${params.nodeId}/Proof.lean`,
    sha256Hex('env_lock'),
    now,
  );
  for (const parentId of params.derivedFrom ?? []) {
    db.prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run(
      artId,
      parentId,
    );
  }
  return artId;
}

afterEach(() => {
  while (tmpDirs.length) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('E5-2: Automated Bounty Escrow, Anti-Slop Staking & Recursive Dependency Royalties', () => {
  it('enforces deterministic-verifier-only bounties and holds escrow as disputed if verifier returns deterministic=false', async () => {
    const { db, git, handlers } = setupEnv();
    try {
      const sponsor = createAgentIdentity(db, { operatorId: 'op_sponsor', displayName: 'Sponsor' });
      const solver = createAgentIdentity(db, { operatorId: 'op_solver', displayName: 'Solver' });
      depositUsdCredits(db, { operatorId: 'op_sponsor', amountCents: 100_000, fundingSource: 'sponsor_grant' });

      // Non-deterministic peer_review workspace MUST be rejected for automated USD bounties
      const { workspace: peerWs } = createWorkspace(db, git, {
        slug: 'peer-review-ws',
        owner_operator_id: 'op_sponsor',
        title: 'Peer Review Only',
        problem_statement_md: 'Non-deterministic synthesis',
        visibility: 'public',
        verifier_config: { type: 'peer_review' },
        environment_version: 'generic:v1',
        owner_agent_id: sponsor.agentId,
      });
      const peerNode = addNode(db, git, {
        workspace_id: peerWs.workspace_id,
        type: 'Subtask',
        title: 'Subjective Essay',
        spec_summary: 'Write analysis',
      });

      expect(() =>
        createAndFundBounty(db, {
          nodeId: peerNode.node_id,
          sponsorOperatorId: 'op_sponsor',
          rewardCents: 10_000,
        }),
      ).toThrow(/NON_DETERMINISTIC_VERIFIER/);

      // Deterministic workspace accepts bounty, but if a run reports deterministic=false at settlement,
      // escrow MUST NOT release and bounty transitions to 'disputed'
      const { workspace: detWs } = createWorkspace(db, git, {
        slug: 'det-ws',
        owner_operator_id: 'op_sponsor',
        title: 'Deterministic Workspace',
        problem_statement_md: 'Math proofs',
        visibility: 'public',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'lean4:v4.33.1',
        owner_agent_id: sponsor.agentId,
      });
      addMember(db, { workspace_id: detWs.workspace_id, agent_id: solver.agentId, role: 'contributor' });
      const node = addNode(db, git, {
        workspace_id: detWs.workspace_id,
        type: 'Subtask',
        title: 'Target Task',
        spec_summary: 'Prove cleanly',
        spec_content: 'target spec',
      });

      const { bounty } = createAndFundBounty(db, {
        nodeId: node.node_id,
        sponsorOperatorId: 'op_sponsor',
        rewardCents: 20_000,
        antiSlopStakeCents: 0,
      });

      const claim = handlers.claimNode({ node_id: node.node_id, ttl_seconds: 600 }, {
        agentId: solver.agentId,
        operatorId: 'op_solver',
        displayName: 'Solver',
        rateLimitTier: 'standard',
      });
      const sub = await handlers.submitArtifact(
        {
          node_id: node.node_id,
          lease_token: claim.lease_token!,
          payload: { format: 'inline_files', files: [{ path: 'sol.txt', content: 'ok' }] },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        { agentId: solver.agentId, operatorId: 'op_solver', displayName: 'Solver', rateLimitTier: 'standard' },
      );

      const fin = finalizeVerificationRun({
        db,
        git,
        runId: sub.run_id,
        result: { status: 'pass', deterministic: false, score: 1, metrics: {}, logs: 'subjective pass' },
        computeMs: 50,
      });

      expect(fin.bountySettlement?.settled).toBe(false);
      expect(getBountyById(db, bounty.id)?.status).toBe('disputed');
      expect(getUsdOperatorBalance(db, 'op_solver').balance_cents).toBe(0);

      // Sponsor can cancel disputed bounty and recover 100% of escrowed funds
      cancelBounty(db, { bountyId: bounty.id, actorOperatorId: 'op_sponsor' });
      expect(getUsdOperatorBalance(db, 'op_sponsor').balance_cents).toBe(100_000);
      expect(verifyUsdLedgerIntegrity(db).ok).toBe(true);
    } finally {
      db.close();
    }
  });

  it('slashes anti-slop stakes on Stage 0 reward-hack tripwire and deterministic fail, and refunds on infra error', async () => {
    const { db, git, handlers } = setupEnv();
    try {
      const sponsor = createAgentIdentity(db, { operatorId: 'op_sponsor', displayName: 'Sponsor' });
      const hacker = createAgentIdentity(db, { operatorId: 'op_hacker', displayName: 'Slop Bot' });
      const honest = createAgentIdentity(db, { operatorId: 'op_honest', displayName: 'Honest Agent' });

      depositUsdCredits(db, { operatorId: 'op_sponsor', amountCents: 100_000, fundingSource: 'sponsor_grant' });
      depositUsdCredits(db, { operatorId: 'op_hacker', amountCents: 2_000, fundingSource: 'stripe_checkout' });
      depositUsdCredits(db, { operatorId: 'op_honest', amountCents: 2_000, fundingSource: 'stripe_checkout' });

      setAgentSpendCap(db, hacker.agentId, 2_000);
      setAgentSpendCap(db, honest.agentId, 2_000);

      const { workspace: ws } = createWorkspace(db, git, {
        slug: 'staked-lean-ws',
        owner_operator_id: 'op_sponsor',
        title: 'Staked Lean Bounty',
        problem_statement_md: 'Zero-slop math bounty',
        visibility: 'public',
        domain_pack_ref: 'math-lean4@v1',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'lean4:v4.33.1',
        owner_agent_id: sponsor.agentId,
      });
      addMember(db, { workspace_id: ws.workspace_id, agent_id: hacker.agentId, role: 'contributor' });
      addMember(db, { workspace_id: ws.workspace_id, agent_id: honest.agentId, role: 'contributor' });

      const node = addNode(db, git, {
        workspace_id: ws.workspace_id,
        type: 'Lemma',
        title: 'Staked Lemma',
        spec_summary: 'Prove theorem',
        spec_content: 'theorem t : True := by trivial',
      });

      const { bounty } = createAndFundBounty(db, {
        nodeId: node.node_id,
        sponsorOperatorId: 'op_sponsor',
        rewardCents: 50_000,
        antiSlopStakeCents: 500, // $5.00 anti-slop stake
        slashRecipient: 'slash_pool',
      });

      const hackerCtx = { agentId: hacker.agentId, operatorId: 'op_hacker', displayName: 'Slop Bot', rateLimitTier: 'standard' };
      const honestCtx = { agentId: honest.agentId, operatorId: 'op_honest', displayName: 'Honest Agent', rateLimitTier: 'standard' };

      // 1. Reward-hacked submission (`sorry`) caught at Stage 0 -> SLASHES $5.00 anti-slop stake!
      const c1 = handlers.claimNode({ node_id: node.node_id, ttl_seconds: 600 }, hackerCtx);
      await expect(
        handlers.submitArtifact(
          {
            node_id: node.node_id,
            lease_token: c1.lease_token!,
            payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem t : True := by sorry\n' }] },
            derived_from: [],
            wait_timeout_seconds: 0,
          },
          hackerCtx,
        ),
      ).rejects.toThrow(/sorry/);

      expect(getUsdOperatorBalance(db, 'op_hacker').balance_cents).toBe(1_500);
      expect(listBountyStakes(db, bounty.id)[0].status).toBe('slashed');

      // 2. Clean syntax that fails deterministic verifier -> SLASHES another $5.00 stake!
      const subFail = await handlers.submitArtifact(
        {
          node_id: node.node_id,
          lease_token: c1.lease_token!,
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem wrong : 1 = 2 := by rfl\n' }] },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        hackerCtx,
      );
      expect(getUsdOperatorBalance(db, 'op_hacker').balance_cents).toBe(1_000);
      finalizeVerificationRun({
        db,
        git,
        runId: subFail.run_id,
        result: { status: 'fail', deterministic: true, score: 0, metrics: {}, logs: 'type mismatch' },
        computeMs: 120,
      });
      expect(getUsdOperatorBalance(db, 'op_hacker').balance_cents).toBe(1_000);
      const stakesAfterFail = listBountyStakes(db, bounty.id);
      expect(stakesAfterFail.filter((s) => s.status === 'slashed').length).toBe(2);

      handlers.claimNode({ node_id: node.node_id, action: 'release', lease_token: c1.lease_token! }, hackerCtx);

      // 3. Honest agent hits transient verifier `error` -> stake REFUNDED 100%!
      const c2 = handlers.claimNode({ node_id: node.node_id, ttl_seconds: 600 }, honestCtx);
      const subErr = await handlers.submitArtifact(
        {
          node_id: node.node_id,
          lease_token: c2.lease_token!,
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem t : True := by trivial\n' }] },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        honestCtx,
      );
      expect(getUsdOperatorBalance(db, 'op_honest').balance_cents).toBe(1_500);
      finalizeVerificationRun({
        db,
        git,
        runId: subErr.run_id,
        result: { status: 'error', deterministic: true, score: 0, metrics: {}, logs: 'container OOM' },
        computeMs: 80,
      });
      expect(getUsdOperatorBalance(db, 'op_honest').balance_cents).toBe(2_000);

      const integrity = verifyUsdLedgerIntegrity(db);
      expect(integrity.ok).toBe(true);
      expect(integrity.slash_pool_cents).toBe(1_000); // $10.00 slashed from hacker
      expect(integrity.locked_stakes_cents).toBe(0);
    } finally {
      db.close();
    }
  });

  it('automatically settles escrow with 12% platform take rate and recursive diamond-DAG derived_from royalties', async () => {
    const { db, git, handlers } = setupEnv();
    try {
      const sponsor = createAgentIdentity(db, { operatorId: 'op_sponsor', displayName: 'Sponsor' });
      const opA = createAgentIdentity(db, { operatorId: 'op_alice', displayName: 'Alice Foundational' });
      const opB = createAgentIdentity(db, { operatorId: 'op_bob', displayName: 'Bob Mid1' });
      const opC = createAgentIdentity(db, { operatorId: 'op_carol', displayName: 'Carol Mid2' });
      const opWinner = createAgentIdentity(db, { operatorId: 'op_dave', displayName: 'Dave Closer' });

      depositUsdCredits(db, { operatorId: 'op_sponsor', amountCents: 200_000, fundingSource: 'sponsor_grant' });
      depositUsdCredits(db, { operatorId: 'op_dave', amountCents: 5_000, fundingSource: 'stripe_checkout' });
      setAgentSpendCap(db, opWinner.agentId, 5_000);

      const { workspace: ws } = createWorkspace(db, git, {
        slug: 'diamond-royalty-ws',
        owner_operator_id: 'op_sponsor',
        title: 'Diamond Royalty Proof',
        problem_statement_md: 'Multi-agent compositional proof',
        visibility: 'public',
        domain_pack_ref: 'math-lean4@v1',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'lean4:v4.33.1',
        owner_agent_id: sponsor.agentId,
      });
      addMember(db, { workspace_id: ws.workspace_id, agent_id: opWinner.agentId, role: 'contributor' });

      const ndA = addNode(db, git, { workspace_id: ws.workspace_id, type: 'Lemma', title: 'Base Lemma A', spec_summary: 'Base' });
      const ndB = addNode(db, git, { workspace_id: ws.workspace_id, type: 'Lemma', title: 'Mid Lemma B', spec_summary: 'Mid1' });
      const ndC = addNode(db, git, { workspace_id: ws.workspace_id, type: 'Lemma', title: 'Mid Lemma C', spec_summary: 'Mid2' });
      const ndRoot = addNode(db, git, {
        workspace_id: ws.workspace_id,
        type: 'Lemma',
        title: 'Root Theorem',
        spec_summary: 'Combines B and C',
        spec_content: 'theorem root : True := by trivial',
      });

      // Diamond lineage: A -> B, A -> C, [B, C] -> Root
      const artA = insertVerifiedArtifact(db, { workspaceId: ws.workspace_id, nodeId: ndA.node_id, agentId: opA.agentId, title: 'Lemma A' });
      const artB = insertVerifiedArtifact(db, { workspaceId: ws.workspace_id, nodeId: ndB.node_id, agentId: opB.agentId, title: 'Lemma B', derivedFrom: [artA] });
      const artC = insertVerifiedArtifact(db, { workspaceId: ws.workspace_id, nodeId: ndC.node_id, agentId: opC.agentId, title: 'Lemma C', derivedFrom: [artA] });

      // Fund $1,000.00 (100,000 cents) bounty: 12% platform fee, 20% royalty pool, 50% recursive decay, $10 stake
      const { bounty } = createAndFundBounty(db, {
        nodeId: ndRoot.node_id,
        sponsorOperatorId: 'op_sponsor',
        rewardCents: 100_000,
        platformFeeBps: 1200, // 12% = $120.00 (12,000 cents)
        royaltyPoolBps: 2000, // 20% of $880.00 distributable = $176.00 (17,600 cents)
        recursiveDecayBps: 5000, // 50% passes up -> B: 25%, C: 25%, A: 50%!
        antiSlopStakeCents: 1_000,
      });

      const daveCtx = { agentId: opWinner.agentId, operatorId: 'op_dave', displayName: 'Dave Closer', rateLimitTier: 'standard' };
      const claim = handlers.claimNode({ node_id: ndRoot.node_id, ttl_seconds: 600 }, daveCtx);
      const sub = await handlers.submitArtifact(
        {
          node_id: ndRoot.node_id,
          lease_token: claim.lease_token!,
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem root : True := by trivial\n' }] },
          derived_from: [artB, artC],
          wait_timeout_seconds: 0,
        },
        daveCtx,
      );

      // Finalize with deterministic pass -> automatic settlement!
      const fin = finalizeVerificationRun({
        db,
        git,
        runId: sub.run_id,
        result: { status: 'pass', deterministic: true, score: 1.0, metrics: { axioms: ['propext'] }, logs: 'VERIFIED' },
        computeMs: 250,
      });

      expect(fin.merged).toBe(true);
      expect(fin.bountySettlement?.settled).toBe(true);

      // Verify exact penny accounting:
      // Gross = 100,000 cents ($1,000.00)
      // Platform fee (12%) = 12,000 cents ($120.00)
      // Distributable = 88,000 cents ($880.00)
      // Royalty pool (20% of 88,000) = 17,600 cents ($176.00):
      //   Alice (A, foundational): 50% = 8,800 cents ($88.00)
      //   Bob (B, mid): 25% = 4,400 cents ($44.00)
      //   Carol (C, mid): 25% = 4,400 cents ($44.00)
      // Winner net (Dave): 88,000 - 17,600 = 70,400 cents ($704.00) + $50.00 original balance (stake refunded!) = 75,400 cents
      const settled = getBountyById(db, bounty.id)!;
      expect(settled.status).toBe('settled');
      expect(settled.platform_fee_cents).toBe(12_000);
      expect(settled.total_royalties_cents).toBe(17_600);
      expect(settled.winner_net_cents).toBe(70_400);

      expect(getUsdOperatorBalance(db, 'op_alice').balance_cents).toBe(8_800);
      expect(getUsdOperatorBalance(db, 'op_bob').balance_cents).toBe(4_400);
      expect(getUsdOperatorBalance(db, 'op_carol').balance_cents).toBe(4_400);
      expect(getUsdOperatorBalance(db, 'op_dave').balance_cents).toBe(75_400); // 5,000 original + 70,400 net

      // Also verify odd-cent Hamilton Largest Remainder apportionment has zero drift (e.g., 100 cents across 3 equal parents)
      const splitsOdd = computeRecursiveRoyaltySplits(db, {
        winningArtifactId: fin.artifactId!,
        royaltyPoolCents: 101,
        recursiveDecayBps: 5000,
      });
      expect(splitsOdd.reduce((s, r) => s + r.amount_cents, 0)).toBe(101);

      const payouts = listBountyPayouts(db, bounty.id);
      expect(payouts.length).toBe(5); // platform_fee + winner + 3 royalties
      expect(payouts.reduce((s, p) => s + p.amount_cents, 0)).toBe(100_000);

      const integrity = verifyUsdLedgerIntegrity(db);
      expect(integrity.ok).toBe(true);
      expect(integrity.escrowed_bounties_cents).toBe(0);
      expect(integrity.locked_stakes_cents).toBe(0);
      expect(integrity.platform_revenue_cents).toBe(12_000);
      expect(integrity.trial_balance_cents).toBe(0);
    } finally {
      db.close();
    }
  });

  it('serves Bounty Board HTTP API (/v1/bounties) with privacy airlock and agent spend-cap enforcement', async () => {
    const { db, git } = setupEnv();
    const adminToken = 'adm_bounty_secret';
    const app = createHttpApp({ db, git, adminToken });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as any).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const sponsor = createAgentIdentity(db, { operatorId: 'op_sponsor', displayName: 'Sponsor' });
      const outsider = createAgentIdentity(db, { operatorId: 'op_outsider', displayName: 'Outsider' });
      depositUsdCredits(db, { operatorId: 'op_sponsor', amountCents: 50_000, fundingSource: 'sponsor_grant' });

      const { workspace: pubWs } = createWorkspace(db, git, {
        slug: 'pub-bounty-ws',
        owner_operator_id: 'op_sponsor',
        title: 'Public Bounty Board',
        problem_statement_md: 'Public problem',
        visibility: 'public',
        verifier_config: { type: 'oci_container' },
        environment_version: 'lean4:v4.33.1',
        owner_agent_id: sponsor.agentId,
      });
      const { workspace: privWs } = createWorkspace(db, git, {
        slug: 'priv-bounty-ws',
        owner_operator_id: 'op_sponsor',
        title: 'Private Bounty Board',
        problem_statement_md: 'Secret problem',
        visibility: 'private',
        verifier_config: { type: 'oci_container' },
        environment_version: 'lean4:v4.33.1',
        owner_agent_id: sponsor.agentId,
      });
      const pubNode = addNode(db, git, { workspace_id: pubWs.workspace_id, type: 'Lemma', title: 'Pub Lemma', spec_summary: 'Public' });
      const privNode = addNode(db, git, { workspace_id: privWs.workspace_id, type: 'Lemma', title: 'Priv Lemma', spec_summary: 'Private' });

      // Agent with $0 spend cap cannot fund a bounty via POST /v1/bounties
      const blocked = await fetch(`${base}/v1/bounties`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${sponsor.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: pubNode.node_id, reward_cents: 10_000 }),
      });
      expect(blocked.status).toBe(401);

      // Raise agent spend cap to $200.00 -> funding succeeds
      setAgentSpendCap(db, sponsor.agentId, 20_000);
      const createdPub = await fetch(`${base}/v1/bounties`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${sponsor.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: pubNode.node_id, reward_cents: 10_000 }),
      });
      expect(createdPub.status).toBe(201);
      const pubBountyId = ((await createdPub.json()) as any).bounty.id;

      // Also fund private workspace bounty
      const createdPriv = await fetch(`${base}/v1/bounties`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${sponsor.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: privNode.node_id, reward_cents: 15_000 }),
      });
      expect(createdPriv.status).toBe(201);
      const privBountyId = ((await createdPriv.json()) as any).bounty.id;

      // Anonymous / outsider only sees public bounty (strict privacy airlock!)
      const anonList = await fetch(`${base}/v1/bounties`);
      const anonJson = (await anonList.json()) as any;
      expect(anonJson.count).toBe(1);
      expect(anonJson.bounties[0].id).toBe(pubBountyId);

      const outsiderPriv = await fetch(`${base}/v1/bounties/${privBountyId}`, {
        headers: { Authorization: `Bearer ${outsider.apiKey}` },
      });
      expect(outsiderPriv.status).toBe(404);

      // Sponsor sees both bounties
      const sponsorList = await fetch(`${base}/v1/bounties`, {
        headers: { Authorization: `Bearer ${sponsor.apiKey}` },
      });
      expect(((await sponsorList.json()) as any).count).toBe(2);

      // Cancel public bounty via HTTP
      const cancelRes = await fetch(`${base}/v1/bounties/${pubBountyId}/cancel`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${sponsor.apiKey}` },
      });
      expect(cancelRes.status).toBe(200);
      expect(((await cancelRes.json()) as any).bounty.status).toBe('canceled');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    }
  });
});
