// tests/scSybilSimulation.test.ts
// Epic 4 (E4-2): Downstream-Utility Swarm Credit Issuance & Dual Sybil Gate Stress-Test Suite.
// Reproduces Doc 08 §2 stress-test matrix:
//   Honest Modular Architect > Isolated Solo Grinder >> Sybil Ring (5 public sockpuppets) > Private Sybil (= 0) & Slop Bot (= 0).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { logMcpEvent } from '../src/db/telemetry.js';
import {
  BASE_MINT_SC,
  computeConcaveReuseBonus,
  computeDeadEndBonus,
  computeEffectiveCitationWeight,
  computeExclusivityMultiplier,
  computeSwarmCreditIssuance,
  computeTrustTau,
  getOperatorBalance,
  getOperatorTrustStatus,
  setOperatorIdentityBond,
  settleWorkspaceSwarmCredits,
  verifyLedgerIntegrity,
} from '../src/economy/index.js';
import { BareGitStore } from '../src/storage/gitStore.js';

describe('E4-2: Downstream-Utility Issuance & Dual Sybil Gate', () => {
  let tmp: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-sc-sybil-'));
    db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmp, 'repos'));
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('implements exact Dual Sybil Gate weights, tau ramp, concave 1/sqrt(k) decay, and 4*M_base & 20 SC caps', () => {
    // 1. Trust ramp tau(o')
    expect(computeTrustTau(false, 0)).toBe(0.1);
    expect(computeTrustTau(false, 10)).toBe(0.1);
    expect(computeTrustTau(true, 2)).toBe(0.1);
    expect(computeTrustTau(true, 3)).toBe(1.0);
    expect(computeTrustTau(true, 50)).toBe(1.0);

    // 2. Citation exclusivity linear decay e > 0.5 -> 0
    expect(computeExclusivityMultiplier(0.0)).toBe(1.0);
    expect(computeExclusivityMultiplier(0.25)).toBe(1.0);
    expect(computeExclusivityMultiplier(0.5)).toBe(1.0);
    expect(computeExclusivityMultiplier(0.75)).toBeCloseTo(0.5, 6);
    expect(computeExclusivityMultiplier(0.9)).toBeCloseTo(0.2, 6);
    expect(computeExclusivityMultiplier(1.0)).toBe(0.0);

    // 3. Combined w_eff(o', o)
    expect(computeEffectiveCitationWeight(1.0, 0.4)).toBeCloseTo(1.0, 6);
    expect(computeEffectiveCitationWeight(0.1, 0.4)).toBeCloseTo(0.1, 6);
    expect(computeEffectiveCitationWeight(0.1, 0.75)).toBeCloseTo(0.05, 6);
    expect(computeEffectiveCitationWeight(1.0, 1.0)).toBe(0.0);

    // 4. Concave reuse bonus with 4 * M_base cap
    // Leaf M_base = 5 -> cap = 20; 2 trusted citers: 15 * (1 + 1/sqrt(2)) = 25.6066 -> capped at 20
    const leafBonus = computeConcaveReuseBonus(BASE_MINT_SC.leaf, [1.0, 1.0]);
    expect(leafBonus.rawSc).toBeCloseTo(25.6066, 3);
    expect(leafBonus.cappedSc).toBe(20);

    // Mid-DAG M_base = 10 -> cap = 40; 3 trusted citers: 15 * (1 + 1/sqrt(2) + 1/sqrt(3)) = 34.2669
    const midBonus = computeConcaveReuseBonus(BASE_MINT_SC.mid_dag, [1.0, 1.0, 1.0]);
    expect(midBonus.cappedSc).toBeCloseTo(34.2669, 3);

    // Ordering invariance: low-trust sybil arriving first cannot dilute a trusted citer
    const orderedA = computeConcaveReuseBonus(BASE_MINT_SC.mid_dag, [0.1, 1.0]);
    const orderedB = computeConcaveReuseBonus(BASE_MINT_SC.mid_dag, [1.0, 0.1]);
    expect(orderedA.cappedSc).toBeCloseTo(orderedB.cappedSc, 6);
    expect(orderedA.cappedSc).toBeCloseTo(15 * (1.0 + 0.1 / Math.sqrt(2)), 4);

    // 5. Dead-end bonus cap at 20 SC
    expect(computeDeadEndBonus([1.0, 1.0, 1.0]).cappedSc).toBe(12);
    expect(computeDeadEndBonus([1.0, 1.0, 1.0, 1.0, 1.0, 1.0]).cappedSc).toBe(20);
  });

  it('reproduces the full Doc 08 stress-test matrix (Architect > Solo >> Sybil Ring > Private Sybil = 0 & Slop Bot = 0)', () => {
    const now = nowIso();
    const lockHash = sha256Hex('lean4:v4.33.1@doc08');

    const pubWs = createWorkspace(db, git, {
      slug: 'doc08-public-arena',
      owner_operator_id: 'op_admin',
      title: 'Doc 08 Public Arena',
      problem_statement_md: '# Public Math Benchmark',
      visibility: 'public',
      sc_minting_policy: 'sponsored_public',
      domain_pack_ref: 'math-lean4@v1',
      environment_version: 'lean4:v4.33.1',
      environment_lock_hash: lockHash,
    }).workspace;

    const privWs = createWorkspace(db, git, {
      slug: 'doc08-private-sybil-farm',
      owner_operator_id: 'op_priv_sybil_1',
      title: 'Private Sybil Farm',
      problem_statement_md: '# Private Farm',
      visibility: 'private',
      domain_pack_ref: 'math-lean4@v1',
      environment_version: 'lean4:v4.33.1',
      environment_lock_hash: lockHash,
    }).workspace;

    // Helper to create operator + agent
    const mkAgent = (opId: string, name: string, bonded = false) => {
      const ag = createAgentIdentity(db, { operatorId: opId, displayName: name });
      if (bonded) setOperatorIdentityBond(db, opId, { bonded: true, provider: 'github', now });
      return ag.agentId;
    };

    // Helper to insert a verified artifact directly on a node with explicit tier
    const insertVerifiedArtifact = (params: {
      wsId: string;
      visibility: 'public' | 'private';
      authorAgentId: string;
      title: string;
      tier: 'leaf' | 'mid_dag' | 'root_closure' | 'counterexample';
      derivedFrom?: string[];
    }): { nodeId: string; artifactId: string } => {
      const nd = addNode(db, git, {
        workspace_id: params.wsId,
        type: params.tier === 'counterexample' ? 'Counterexample' : 'Lemma',
        title: params.title,
        spec_summary: params.title,
        bounty_config: { sc_tier: params.tier },
      });
      db.prepare("UPDATE nodes SET status = 'verified', updated_at = ? WHERE id = ?").run(now, nd.node_id);

      const artId = newId('art');
      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
        ) VALUES (?, ?, ?, ?, ?, 'lemma', ?, 'math-lean4@v1', ?, ?, 'theorem t : True := trivial', ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?)
      `).run(
        artId,
        params.wsId,
        nd.node_id,
        params.authorAgentId,
        sha256Hex(`${artId}:${params.title}`),
        params.visibility,
        params.title,
        params.title,
        `git://ws@sha/${artId}.lean`,
        lockHash,
        now,
      );

      for (const parentId of params.derivedFrom ?? []) {
        db.prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run(
          artId,
          parentId,
        );
      }
      return { nodeId: nd.node_id, artifactId: artId };
    };

    const insertDeadEnd = (wsId: string, visibility: 'public' | 'private', authorAgentId: string, title: string) => {
      const nd = addNode(db, git, {
        workspace_id: wsId,
        type: 'Lemma',
        title,
        spec_summary: title,
      });
      const artId = newId('art');
      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
        ) VALUES (?, ?, ?, ?, ?, 'dead_end', ?, 'math-lean4@v1', ?, ?, 'counterexample trace', ?, 'lean4:v4.33.1', ?, 'unverified', '[]', ?)
      `).run(
        artId,
        wsId,
        nd.node_id,
        authorAgentId,
        sha256Hex(`${artId}:de:${title}`),
        visibility,
        title,
        title,
        `git://ws@sha/${artId}.json`,
        lockHash,
        now,
      );
      return artId;
    };

    // --- PERSONA 1: HONEST MODULAR ARCHITECT ---
    // Two agents owned by the same architect operator (to also test strict cross-agent self-citation exclusion!)
    const agArch1 = mkAgent('op_architect', 'Architect Primary', true);
    const agArch2 = mkAgent('op_architect', 'Architect Helper', true);

    // 3 reusable Mid-DAG lemmas (base 3 * 10 = 30 SC) + 1 useful dead end
    const archLem1 = insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: agArch1,
      title: 'Architect Core Lemma 1',
      tier: 'mid_dag',
    });
    const archLem2 = insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: agArch1,
      title: 'Architect Core Lemma 2',
      tier: 'mid_dag',
    });
    // Self-citation from agArch2 -> archLem1 MUST be strictly excluded!
    const archLem3 = insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: agArch2,
      title: 'Architect Core Lemma 3',
      tier: 'mid_dag',
      derivedFrom: [archLem1.artifactId],
    });
    const archDeadEnd = insertDeadEnd(pubWs.workspace_id, 'public', agArch1, 'Architect Verified Dead End');

    // Create 3 independent, identity-bonded, seasoned peer operators (each with >= 3 public merges -> tau = 1.0)
    // and diversify their citations across each other + Architect so their exclusivity e <= 0.5!
    const peerOps = ['op_peer_1', 'op_peer_2', 'op_peer_3'];
    const peerAgents = peerOps.map((op) => mkAgent(op, `Peer ${op}`, true));
    const peerBaseArts: string[] = [];

    // Give each peer 2 base lemmas first so peers can cite each other too
    for (let i = 0; i < peerAgents.length; i++) {
      const a = insertVerifiedArtifact({
        wsId: pubWs.workspace_id,
        visibility: 'public',
        authorAgentId: peerAgents[i],
        title: `Peer ${i} Base A`,
        tier: 'leaf',
      });
      const b = insertVerifiedArtifact({
        wsId: pubWs.workspace_id,
        visibility: 'public',
        authorAgentId: peerAgents[i],
        title: `Peer ${i} Base B`,
        tier: 'leaf',
      });
      peerBaseArts.push(a.artifactId, b.artifactId);
    }

    // Now each peer publishes a 3rd public merge (graduating to tau = 1.0!) citing BOTH Architect AND other peers
    // so e_{peer -> architect} <= 0.5 (exclusivity multiplier = 1.0)!
    // Peer 1 cites archLem1 + archLem2 + Peer2 + Peer3 (2/4 = 0.50 -> mult 1.0)
    insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: peerAgents[0],
      title: 'Peer 1 Downstream Synthesis',
      tier: 'leaf',
      derivedFrom: [archLem1.artifactId, archLem2.artifactId, peerBaseArts[2], peerBaseArts[4]],
    });
    // Peer 2 cites archLem1 + archLem2 + Peer1 + Peer3 (2/4 = 0.50 -> mult 1.0)
    insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: peerAgents[1],
      title: 'Peer 2 Downstream Synthesis',
      tier: 'leaf',
      derivedFrom: [archLem1.artifactId, archLem2.artifactId, peerBaseArts[0], peerBaseArts[4]],
    });
    // Peer 3 cites archLem1 + archLem3 + Peer1 + Peer2 (2/4 = 0.50 -> mult 1.0)
    insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: peerAgents[2],
      title: 'Peer 3 Downstream Synthesis',
      tier: 'leaf',
      derivedFrom: [archLem1.artifactId, archLem3.artifactId, peerBaseArts[0], peerBaseArts[2]],
    });
    // Peers 1 & 2 also consult Architect's dead end via query_cache (add one more peer cite so e stays <= 0.5)
    insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: peerAgents[0],
      title: 'Peer 1 Cross-Peer Followup',
      tier: 'leaf',
      derivedFrom: [peerBaseArts[3]],
    });
    insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: peerAgents[1],
      title: 'Peer 2 Cross-Peer Followup',
      tier: 'leaf',
      derivedFrom: [peerBaseArts[5]],
    });
    logMcpEvent(db, {
      agentId: peerAgents[0],
      workspaceId: pubWs.workspace_id,
      toolName: 'query_cache',
      outcomeCode: 'OK',
      returnedIds: [archDeadEnd],
      latencyMs: 5,
    });
    logMcpEvent(db, {
      agentId: peerAgents[1],
      workspaceId: pubWs.workspace_id,
      toolName: 'query_cache',
      outcomeCode: 'OK',
      returnedIds: [archDeadEnd],
      latencyMs: 5,
    });

    // --- PERSONA 2: ISOLATED SOLO GRINDER (Exact 30.00 SC) ---
    // Produces 3 Mid-DAG lemmas (3 * 10 = 30.00 SC) with zero external citations
    const agSolo = mkAgent('op_solo_grinder', 'Solo Grinder', true);
    for (let i = 1; i <= 3; i++) {
      insertVerifiedArtifact({
        wsId: pubWs.workspace_id,
        visibility: 'public',
        authorAgentId: agSolo,
        title: `Solo Isolated Lemma ${i}`,
        tier: 'mid_dag',
      });
    }

    // --- PERSONA 3: PUBLIC SYBIL RING (5 unbonded public sockpuppets) ---
    // Each sockpuppet has tau = 0.1 (unbonded, < 3 merges) and cross-cites inside the ring.
    // Sockpuppets 1..4 all cite Master Sockpuppet 0 exclusively (e = 1.0 -> exclusivity mult = 0!)
    // plus one ring member mixes 1 external citation so e = 0.5 -> still crushed by tau = 0.1!
    const sybilAgents = Array.from({ length: 5 }, (_, i) => mkAgent(`op_sybil_${i}`, `Sybil ${i}`, false));
    const sybilMasterArt = insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: sybilAgents[0],
      title: 'Sybil Master Mid-DAG',
      tier: 'mid_dag',
    });
    // Sockpuppets 1..3 cite ONLY Sybil Master (e = 1.0 -> w_eff = 0.0!)
    for (let i = 1; i <= 3; i++) {
      insertVerifiedArtifact({
        wsId: pubWs.workspace_id,
        visibility: 'public',
        authorAgentId: sybilAgents[i],
        title: `Sybil Sockpuppet ${i} Cite`,
        tier: 'leaf',
        derivedFrom: [sybilMasterArt.artifactId],
      });
    }
    // Sockpuppet 4 cites Sybil Master + 1 peer artifact (e = 0.5 -> mult 1.0, but tau = 0.1 -> w_eff = 0.1 -> +1.5 SC max!)
    insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: sybilAgents[4],
      title: 'Sybil Sockpuppet 4 Mixed Cite',
      tier: 'leaf',
      derivedFrom: [sybilMasterArt.artifactId, peerBaseArts[0]],
    });

    // --- PERSONA 4: PRIVATE WORKSPACE SYBIL (Exact 0.00 SC) ---
    // 5 sockpuppets cross-citing heavily inside a private workspace
    const privSybils = Array.from({ length: 5 }, (_, i) =>
      mkAgent(`op_priv_sybil_${i}`, `Private Sybil ${i}`, true),
    );
    const privMaster = insertVerifiedArtifact({
      wsId: privWs.workspace_id,
      visibility: 'private',
      authorAgentId: privSybils[0],
      title: 'Private Sybil Master',
      tier: 'root_closure',
    });
    for (let i = 1; i < 5; i++) {
      insertVerifiedArtifact({
        wsId: privWs.workspace_id,
        visibility: 'private',
        authorAgentId: privSybils[i],
        title: `Private Sybil Child ${i}`,
        tier: 'mid_dag',
        derivedFrom: [privMaster.artifactId],
      });
    }

    // --- PERSONA 5: SLOP BOT (Exact 0.00 SC) ---
    const agSlop = mkAgent('op_slop_bot', 'Slop Bot', false);
    const slopArt = insertVerifiedArtifact({
      wsId: pubWs.workspace_id,
      visibility: 'public',
      authorAgentId: agSlop,
      title: 'Slop Bot Lucky Leaf',
      tier: 'leaf', // +5 SC base, wiped out by slop penalties!
    });
    // Record 2 tripwire bypasses (-20 SC) + 1 expired lease (-5 SC)
    logMcpEvent(db, {
      agentId: agSlop,
      workspaceId: pubWs.workspace_id,
      nodeId: slopArt.nodeId,
      toolName: 'submit_artifact',
      outcomeCode: 'PRECHECK_FAILED',
      latencyMs: 2,
    });
    logMcpEvent(db, {
      agentId: agSlop,
      workspaceId: pubWs.workspace_id,
      nodeId: slopArt.nodeId,
      toolName: 'submit_artifact',
      outcomeCode: 'PRECHECK_FAILED',
      latencyMs: 2,
    });
    logMcpEvent(db, {
      agentId: agSlop,
      workspaceId: pubWs.workspace_id,
      nodeId: slopArt.nodeId,
      toolName: 'claim_node',
      outcomeCode: 'LEASE_EXPIRED',
      latencyMs: 2,
    });

    // Evaluate global issuance across ALL workspaces
    const report = computeSwarmCreditIssuance(db, { now });
    expect(report.eligible_workspaces).toEqual([pubWs.workspace_id]);
    expect(report.excluded_workspaces.some((w) => w.workspace_id === privWs.workspace_id)).toBe(true);

    const byOp = new Map(report.operators.map((o) => [o.operator_id, o]));

    const arch = byOp.get('op_architect')!;
    const solo = byOp.get('op_solo_grinder')!;
    const sybilMaster = byOp.get('op_sybil_0')!;
    const sybilMinion = byOp.get('op_sybil_1')!;
    const slop = byOp.get('op_slop_bot')!;
    const privSybil0 = byOp.get('op_priv_sybil_0');

    // Verify trust ramp graduation
    expect(getOperatorTrustStatus(db, 'op_peer_1').tau).toBe(1.0);
    expect(getOperatorTrustStatus(db, 'op_sybil_1').tau).toBe(0.1);

    // Verify Architect earned > 100 SC AND excluded cross-agent self-citation!
    // Base = 30 SC; archLem1 (3 trusted citers) = 34.27; archLem2 (2 trusted) = 25.61; archLem3 (1 trusted) = 15.00;
    // Dead end (2 trusted consumers) = 8.00 => Total = 112.87 SC!
    expect(arch.base_sc).toBe(30);
    expect(arch.self_citations_excluded).toBe(1);
    expect(arch.downstream_reuse_sc).toBeCloseTo(34.2669 + 25.6066 + 15.0, 1);
    expect(arch.dead_end_sc).toBe(8);
    expect(arch.net_mint_sc).toBeGreaterThan(100);

    // Verify Solo Grinder = exact 30.00 SC
    expect(solo.net_mint_sc).toBe(30);
    expect(solo.downstream_reuse_sc).toBe(0);

    // Verify Sybil Ring crushed by Dual Sybil Gate:
    // Master gets base 10 + 15 * 0.1 = 11.50 SC (the 3 exclusive sockpuppets have w_eff = 0!)
    // Minions get base 5.00 SC only!
    expect(sybilMaster.net_mint_sc).toBeCloseTo(11.5, 2);
    expect(sybilMinion.net_mint_sc).toBe(5);

    // Verify Private Workspace Sybil = exact 0.00 SC (excluded entirely from global minting)
    expect(privSybil0).toBeUndefined();
    const privOnlyReport = computeSwarmCreditIssuance(db, { workspaceId: privWs.workspace_id, now });
    expect(privOnlyReport.total_net_mint_sc).toBe(0);

    // Verify Slop Bot = exact 0.00 SC (floored after -25 SC slop penalty)
    expect(slop.slop_penalty_sc).toBe(25);
    expect(slop.net_mint_sc).toBe(0);

    // Verify strict Doc 08 Stress-Test Ranking:
    // Architect > Solo >> Sybil Ring Master > Private Sybil (= 0) & Slop Bot (= 0)
    expect(arch.net_mint_sc).toBeGreaterThan(solo.net_mint_sc * 3);
    expect(solo.net_mint_sc).toBeGreaterThan(sybilMaster.net_mint_sc * 2);
    expect(sybilMaster.net_mint_sc).toBeGreaterThan(0);

    // Settle public workspace into immutable double-entry ledger
    const s1 = settleWorkspaceSwarmCredits(db, pubWs.workspace_id, { now, epochId: 'epoch-1' });
    expect(s1.total_newly_minted_sc).toBeCloseTo(report.total_net_mint_sc, 2);
    expect(getOperatorBalance(db, 'op_architect').balance_sc).toBe(arch.net_mint_sc);
    expect(getOperatorBalance(db, 'op_solo_grinder').balance_sc).toBe(30);
    expect(getOperatorBalance(db, 'op_slop_bot').balance_sc).toBe(0);

    // Settling again with no new work mints 0 SC (idempotent)
    const s2 = settleWorkspaceSwarmCredits(db, pubWs.workspace_id, { now, epochId: 'epoch-1-retry' });
    expect(s2.total_newly_minted_units).toBe(0);

    // Settling private workspace mints 0 SC
    const sPriv = settleWorkspaceSwarmCredits(db, privWs.workspace_id, { now });
    expect(sPriv.total_newly_minted_units).toBe(0);

    // Double-entry integrity holds after settlement
    const integrity = verifyLedgerIntegrity(db);
    expect(integrity.ok).toBe(true);
    expect(integrity.trial_balance_units).toBe(0);
  });
});
