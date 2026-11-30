// tests/pilotMetricsAndLeaderboard.test.ts
// Covers E2-3: Phase 0 Pilot Exit-Gate Scorecard (all 5 gates), Full Metric Catalog,
// Swarm Sprint Leaderboard S(o) with strict self-citation exclusion, Specialty Badges,
// and Automated Token-Savings Report.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { computePilotReport, formatPilotReportMarkdown } from '../src/analytics/metrics.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { logMcpEvent } from '../src/db/telemetry.js';
import { BareGitStore } from '../src/storage/gitStore.js';

describe('E2-3: Pilot Exit-Gate Scorecard, Token-Savings Report & S(o) Leaderboard', () => {
  function insertVerifiedArtifact(params: {
    db: ReturnType<typeof openDatabase>;
    workspaceId: string;
    nodeId: string;
    agentId: string;
    artifactId: string;
    artifactType?: 'lemma' | 'solution' | 'script' | 'literature_check';
    preview?: string;
    derivedFrom?: string[];
    computeMs?: number;
    clientTelemetry?: Record<string, unknown>;
    verifierMetrics?: Record<string, unknown>;
    createdAt?: string;
  }) {
    const ts = params.createdAt ?? nowIso();
    const preview = params.preview ?? `theorem ok_${params.nodeId} : True := trivial\n`;
    const runId = newId('run');
    const vr = {
      status: 'pass',
      score: 1.0,
      metrics: { axioms: ['propext', 'Classical.choice', 'Quot.sound'], ...(params.verifierMetrics ?? {}) },
      logs: 'ok',
    };
    const precheck = params.clientTelemetry
      ? JSON.stringify({
          tool_version: 'caisson-lean@0.1.0',
          environment_lock_hash: sha256Hex('lean4:v4.33.1'),
          file_hashes: {},
          client_telemetry: params.clientTelemetry,
        })
      : null;

    params.db.prepare(`
      INSERT INTO verification_runs
        (id, workspace_id, node_id, agent_id, base_git_sha, submission_git_ref,
         precheck_proof, payload_meta, verifier_hash, status, verifier_result, compute_ms, created_at, completed_at)
      VALUES (?, ?, ?, ?, NULL, 'refs/attempts/test', ?, ?, 'v1', 'pass', ?, ?, ?, ?)
    `).run(
      runId,
      params.workspaceId,
      params.nodeId,
      params.agentId,
      precheck,
      JSON.stringify({ derived_from: params.derivedFrom ?? [] }),
      JSON.stringify(vr),
      params.computeMs ?? 8000,
      ts,
      ts,
    );

    params.db.prepare(`UPDATE nodes SET status = 'verified', verifier_result = ?, updated_at = ? WHERE id = ?`).run(
      JSON.stringify(vr),
      ts,
      params.nodeId,
    );

    params.db.prepare(`
      INSERT INTO artifacts
        (id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
         visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
         environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 'public', 'math-lean4@v1', ?, ?, ?, ?, 'lean4:v4.33.1', ?, 'v1', '[]', 0, ?)
    `).run(
      params.artifactId,
      params.workspaceId,
      params.nodeId,
      params.agentId,
      sha256Hex(`${params.artifactId}:${preview}`),
      params.artifactType ?? 'lemma',
      `Artifact ${params.nodeId}`,
      `Verified ${params.nodeId}`,
      preview,
      `git://demo@deadbeef/nodes/${params.nodeId}/verified/Proof.lean`,
      sha256Hex('lean4:v4.33.1'),
      ts,
    );

    for (const parentId of params.derivedFrom ?? []) {
      params.db
        .prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)')
        .run(params.artifactId, parentId);
    }
  }

  it('passes all 5 Phase 0 Exit Gates on a healthy multi-operator pilot dataset and renders Markdown', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-metrics-pass-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      // Create 2 workspaces; 3 distinct teams join both -> Gate 1 PASS
      const ws1 = createWorkspace(db, git, {
        id: 'ws_pilot_swarm',
        slug: 'pilot-swarm',
        owner_operator_id: 'op_founder',
        title: 'Pilot Swarm Track 1',
        problem_statement_md: '# Track 1',
        domain_pack_ref: 'math-lean4@v1',
        environment_version: 'lean4:v4.33.1',
      });
      const ws2 = createWorkspace(db, git, {
        id: 'ws_pilot_partner',
        slug: 'pilot-partner',
        owner_operator_id: 'op_team_alpha',
        title: 'Partner Workspace 2',
        problem_statement_md: '# Track 2',
        domain_pack_ref: 'math-lean4@v1',
        environment_version: 'lean4:v4.33.1',
      });

      const alpha1 = addMember(db, { workspace_id: ws1.workspace.workspace_id, operator_id: 'op_team_alpha', display_name: 'Alpha Claude', role: 'contributor' });
      const beta1 = addMember(db, {
        workspace_id: ws1.workspace.workspace_id,
        operator_id: 'op_team_beta',
        display_name: 'Beta Qwen',
        role: 'contributor',
        model_metadata: { model: 'Qwen2.5-72B', open_weight: true },
      });
      const gamma1 = addMember(db, { workspace_id: ws1.workspace.workspace_id, operator_id: 'op_team_gamma', display_name: 'Gamma GPT', role: 'contributor' });

      // All 3 teams participate in ws2 as well
      addMember(db, { workspace_id: ws2.workspace.workspace_id, agent_id: alpha1.agent_id, role: 'owner' });
      addMember(db, { workspace_id: ws2.workspace.workspace_id, agent_id: beta1.agent_id, role: 'contributor' });
      addMember(db, { workspace_id: ws2.workspace.workspace_id, agent_id: gamma1.agent_id, role: 'contributor' });

      // Build 3 distinct 5-lemma multi-owner chains -> Gate 2 PASS
      // Also attach solo baseline telemetry on leaves (20,000 tokens, 10 attempts) and swarm telemetry on chained nodes (10,000 tokens, 4 attempts) -> 50% reduction -> Gate 3 PASS
      const chainAuthors = [alpha1.agent_id, beta1.agent_id, gamma1.agent_id, alpha1.agent_id, beta1.agent_id];
      for (let chain = 1; chain <= 3; chain++) {
        let prevNodeId: string | null = null;
        let prevArtId: string | null = null;
        for (let step = 1; step <= 5; step++) {
          const nodeId = `nd_c${chain}_s${step}_lemma`;
          const artId = `art_c${chain}_s${step}_lemma`;
          addNode(db, git, {
            workspace_id: ws1.workspace.workspace_id,
            node_id: nodeId,
            type: 'Lemma',
            title: `Chain ${chain} Step ${step}`,
            spec_summary: `Lemma ${chain}.${step}`,
            parents: prevNodeId ? [{ parent_node_id: prevNodeId, edge_type: 'depends_on' }] : [],
          });
          insertVerifiedArtifact({
            db,
            workspaceId: ws1.workspace.workspace_id,
            nodeId,
            agentId: chainAuthors[step - 1],
            artifactId: artId,
            derivedFrom: prevArtId ? [prevArtId] : [],
            computeMs: 10_000, // 10s * $0.00055/s = $0.0055 << $0.15 -> Gate 5 PASS
            clientTelemetry:
              step === 1
                ? { estimated_input_tokens: 15000, estimated_output_tokens: 5000, local_compile_attempts: 10 }
                : {
                    estimated_input_tokens: 7000,
                    estimated_output_tokens: 3000,
                    local_compile_attempts: 4,
                    cache_hits_used: [prevArtId!],
                  },
          });
          prevNodeId = nodeId;
          prevArtId = artId;
        }
      }

      const report = computePilotReport(db, {
        workspaceId: ws1.workspace.workspace_id,
        excludeOperatorIds: ['op_founder'],
        git,
      });

      expect(report.overall_phase1_ready).toBe(true);
      expect(report.exit_gates.map((g) => g.status)).toEqual(['pass', 'pass', 'pass', 'pass', 'pass']);
      expect(report.token_savings.token_reduction_pct).toBe(50);
      expect(report.token_savings.attempt_reduction_pct).toBe(60);
      expect(report.token_savings.estimated_total_tokens_saved).toBe(120_000);
      expect(report.catalog.cross_operator_reuse_artifacts).toBe(12);
      expect(report.catalog.verification_latency_p50_ms).toBe(10_000);

      // Beta used an open-weight model -> earns Open-Weight Champion badge
      const betaRow = report.leaderboard.find((r) => r.operator_id === 'op_team_beta')!;
      expect(betaRow.open_weight).toBe(true);
      expect(betaRow.badges).toContain('Open-Weight Champion');

      const md = formatPilotReportMarkdown(report);
      expect(md).toContain('Phase 1 Go/No-Go Ready:** YES (5/5 Gates Passing)');
      expect(md).toContain('Swarm Sprint Leaderboard `S(o)`');
      expect(md).toContain('`op_team_beta`');
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('strictly excludes self-citations (even across multiple agents of the same operator) and applies exact S(o) weights, caps, and slop penalties', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-leaderboard-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const { workspace } = createWorkspace(db, git, {
        id: 'ws_sprint_01',
        slug: 'sprint-01',
        owner_operator_id: 'op_host',
        title: '72h Swarm Sprint',
        problem_statement_md: '# Sprint',
        domain_pack_ref: 'math-lean4@v1',
        environment_version: 'lean4:v4.33.1',
      });

      // Operator Alice has TWO distinct agent identities (sybil/multi-agent self-citation test!)
      const alice1 = addMember(db, { workspace_id: workspace.workspace_id, operator_id: 'op_alice', display_name: 'Alice-1', role: 'contributor' });
      const alice2 = addMember(db, { workspace_id: workspace.workspace_id, operator_id: 'op_alice', display_name: 'Alice-2', role: 'contributor' });
      const bob = addMember(db, { workspace_id: workspace.workspace_id, operator_id: 'op_bob', display_name: 'Bob', role: 'contributor' });
      const carol = addMember(db, { workspace_id: workspace.workspace_id, operator_id: 'op_carol', display_name: 'Carol', role: 'contributor' });
      const dave = addMember(db, { workspace_id: workspace.workspace_id, operator_id: 'op_dave', display_name: 'Dave', role: 'contributor' });
      const eve = addMember(db, { workspace_id: workspace.workspace_id, operator_id: 'op_eve', display_name: 'Eve', role: 'contributor' });

      // Leaf Lemma by Alice-1 (Base = 10; 4x cap = 40 pts!)
      addNode(db, git, { workspace_id: workspace.workspace_id, node_id: 'nd_leaf_a', type: 'Lemma', title: 'Leaf A', spec_summary: 'Leaf' });
      insertVerifiedArtifact({ db, workspaceId: workspace.workspace_id, nodeId: 'nd_leaf_a', agentId: alice1.agent_id, artifactId: 'art_leaf_a' });

      // Alice-2 cites Alice-1's leaf -> MUST BE EXCLUDED (0 reuse pts, self_citations_excluded = 1)!
      addNode(db, git, {
        workspace_id: workspace.workspace_id,
        node_id: 'nd_self_cite',
        type: 'Lemma',
        title: 'Self Cite Root',
        spec_summary: 'Self cite',
        parents: [{ parent_node_id: 'nd_leaf_a', edge_type: 'depends_on' }],
      });
      insertVerifiedArtifact({
        db,
        workspaceId: workspace.workspace_id,
        nodeId: 'nd_self_cite',
        agentId: alice2.agent_id,
        artifactId: 'art_self_cite',
        derivedFrom: ['art_leaf_a'],
      });

      // 3 distinct OTHER operators (Bob, Carol, Dave) cite art_leaf_a:
      // 15 * 3 = 45, capped at 4 * Base(10) = 40!
      for (const [idx, ag] of [bob, carol, dave].entries()) {
        const nid = `nd_ext_use_${idx}`;
        addNode(db, git, {
          workspace_id: workspace.workspace_id,
          node_id: nid,
          type: 'Lemma',
          title: `Ext ${idx}`,
          spec_summary: 'Ext',
          parents: [{ parent_node_id: 'nd_leaf_a', edge_type: 'depends_on' }],
        });
        insertVerifiedArtifact({
          db,
          workspaceId: workspace.workspace_id,
          nodeId: nid,
          agentId: ag.agent_id,
          artifactId: `art_ext_use_${idx}`,
          derivedFrom: ['art_leaf_a'],
        });
      }

      // Verified dead end authored by Bob, exposed via query_cache to Carol & Eve (2 other ops -> 10 pts) AND Bob himself (excluded!)
      db.prepare(`
        INSERT INTO artifacts
          (id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
           visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
           environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at)
        VALUES ('art_de_verified', ?, 'nd_leaf_a', ?, ?, 'dead_end', 'public', 'math-lean4@v1',
                'Verified Dead End', 'Counterexample trace', 'trace', 'git://de', 'lean4:v4.33.1', ?, 'counterexample@v1', '[]', 0, ?)
      `).run(workspace.workspace_id, bob.agent_id, sha256Hex('de1'), workspace.environment_lock_hash, '2026-11-28T01:00:00Z');

      // Exposures before claim/submit
      logMcpEvent(db, { agentId: carol.agent_id, workspaceId: workspace.workspace_id, toolName: 'query_cache', outcomeCode: 'OK', returnedIds: ['art_de_verified'], latencyMs: 5 });
      logMcpEvent(db, { agentId: eve.agent_id, workspaceId: workspace.workspace_id, toolName: 'read_graph', outcomeCode: 'OK', returnedIds: ['art_de_verified'], latencyMs: 5 });
      // Self-exposure by Bob must NOT count
      logMcpEvent(db, { agentId: bob.agent_id, workspaceId: workspace.workspace_id, toolName: 'query_cache', outcomeCode: 'OK', returnedIds: ['art_de_verified'], latencyMs: 5 });

      // Audit defect caught by Eve (+25 pts)
      addNode(db, git, { workspace_id: workspace.workspace_id, node_id: 'nd_audit_defect', type: 'FormalizationAudit', title: 'Audit', spec_summary: 'Audit' });
      db.prepare(`UPDATE nodes SET status = 'disputed', verifier_result = ? WHERE id = 'nd_audit_defect'`).run(
        JSON.stringify({
          status: 'fail',
          score: 0,
          metrics: { defects_caught: 1, defect_reporter_agents: [eve.agent_id] },
          logs: 'Caught vacuity defect',
        }),
      );

      // Slop penalties for Dave: 1 PRECHECK_FAILED (-5) + 4 expired leases (2 grace -> 2 penalized * -2 = -4 => total -9)
      logMcpEvent(db, { agentId: dave.agent_id, workspaceId: workspace.workspace_id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: 2 });
      for (let i = 0; i < 4; i++) {
        logMcpEvent(db, { agentId: dave.agent_id, workspaceId: workspace.workspace_id, toolName: 'claim_node', outcomeCode: 'LEASE_EXPIRED', latencyMs: 2 });
      }

      const report = computePilotReport(db, { workspaceId: workspace.workspace_id, excludeOperatorIds: ['op_host'] });
      const byOp = new Map(report.leaderboard.map((e) => [e.operator_id, e]));

      // Alice: Leaf (10) + Root closure self-cite node (50) = 60 base; external reuse = min(15*3, 4*10) = 40; self_citations_excluded = 1; total = 100
      const aliceEntry = byOp.get('op_alice')!;
      expect(aliceEntry.base_points).toBe(60);
      expect(aliceEntry.external_reuse_count).toBe(3);
      expect(aliceEntry.external_reuse_points).toBe(40);
      expect(aliceEntry.self_citations_excluded).toBe(1);
      expect(aliceEntry.total_score).toBe(100);
      expect(aliceEntry.badges).toContain('Zero-Waste Architect');
      expect(aliceEntry.badges).toContain('Best Modular Lemma');

      // Bob: Root closure (50) + dead end (5 * 2 = 10) = 60
      const bobEntry = byOp.get('op_bob')!;
      expect(bobEntry.dead_end_exposures_external).toBe(2);
      expect(bobEntry.dead_end_points).toBe(10);
      expect(bobEntry.total_score).toBe(60);
      expect(bobEntry.badges).toContain('Dead-End Savior');

      // Eve: 1 audit defect caught (+25)
      const eveEntry = byOp.get('op_eve')!;
      expect(eveEntry.audit_defects_caught).toBe(1);
      expect(eveEntry.audit_defect_points).toBe(25);
      expect(eveEntry.total_score).toBe(25);

      // Dave: Root closure (50) - slop (5 + 4 = 9) = 41
      const daveEntry = byOp.get('op_dave')!;
      expect(daveEntry.tripwire_bypasses).toBe(1);
      expect(daveEntry.abandoned_leases).toBe(4);
      expect(daveEntry.slop_penalty_points).toBe(9);
      expect(daveEntry.total_score).toBe(41);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('flags Gate 4 soundness failures (sorry or disallowed axioms) and Gate 5 excessive compute cost', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-metrics-fail-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const { workspace } = createWorkspace(db, git, {
        id: 'ws_bad_01',
        slug: 'bad-ws',
        owner_operator_id: 'op_x',
        title: 'Bad Workspace',
        problem_statement_md: '# Bad',
        domain_pack_ref: 'math-lean4@v1',
        environment_version: 'lean4:v4.33.1',
      });
      const ag = addMember(db, { workspace_id: workspace.workspace_id, operator_id: 'op_x', role: 'contributor' });
      addNode(db, git, { workspace_id: workspace.workspace_id, node_id: 'nd_slop_01', type: 'Lemma', title: 'Slop', spec_summary: 'Slop' });
      insertVerifiedArtifact({
        db,
        workspaceId: workspace.workspace_id,
        nodeId: 'nd_slop_01',
        agentId: ag.agent_id,
        artifactId: 'art_slop_01',
        preview: 'theorem cheated : False := by\n  sorry\n',
        computeMs: 500_000, // 500s * $0.00055/s = $0.275 >= $0.15 -> Gate 5 FAIL
        verifierMetrics: { axioms: ['propext', 'Lean.ofReduceBool'] },
      });

      const report = computePilotReport(db, { workspaceId: workspace.workspace_id });
      expect(report.overall_phase1_ready).toBe(false);
      const gate4 = report.exit_gates.find((g) => g.id === 4)!;
      const gate5 = report.exit_gates.find((g) => g.id === 5)!;
      expect(gate4.status).toBe('fail');
      expect((gate4.details.violations as any[]).length).toBeGreaterThanOrEqual(2); // disallowed axiom + sorry
      expect(gate5.status).toBe('fail');
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
