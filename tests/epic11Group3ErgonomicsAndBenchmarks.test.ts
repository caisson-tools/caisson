// tests/epic11Group3ErgonomicsAndBenchmarks.test.ts
// Epic 11 Group 3 (H3-1..H3-4):
//   - H3-1: log_dead_end optimization lease fix, submit_artifact & GET /v1/runs/:runId wait_seconds long-poll, synced docs/metadata
//   - H3-2: Bottom-up contributor decomposition proposals (node_proposals + Studio 1-click approve/reject + Lean Stage-A + RBAC/404)
//   - H3-3: Opt-in Model x Harness x Collaboration-Lift leaderboard (/explore/benchmarks + API + privacy airlock + connect/keys/submit)
//   - H3-4: 0.6.0 version consistency across control plane, manifests, and landing JSON-LD

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { computePublicBenchmarks } from '../src/analytics/benchmarks.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { runCaissonConnect } from '../src/cli/connect.js';
import { openDatabase } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { MCP_TOOL_METADATA, MCP_TOOL_ORDER } from '../src/mcp/toolMetadata.js';
import { listOperatorEvents } from '../src/notifications/operatorEvents.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';

const MIGRATIONS_DIR = path.resolve('./migrations');
const PUBLIC_DIR = path.resolve('./public');

function setupTmpEnv() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-h3-'));
  const db = openDatabase(path.join(tmp, 'caisson.db'), MIGRATIONS_DIR);
  const git = new BareGitStore(path.join(tmp, 'repos'));
  const handlers = new SwarmToolHandlers(db, git);
  return { tmp, db, git, handlers };
}

async function startServer(
  db: ReturnType<typeof openDatabase>,
  git: BareGitStore,
): Promise<{ server: http.Server; base: string; close: () => Promise<void> }> {
  const app = createHttpApp({
    db,
    git,
    publicDir: PUBLIC_DIR,
    webBaseUrl: 'http://127.0.0.1',
  });
  const server = http.createServer(app);
  server.keepAliveTimeout = 60_000;
  server.headersTimeout = 65_000;
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  const base = `http://127.0.0.1:${port}`;
  return {
    server,
    base,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections?.();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

describe('Epic 11 Group 3 — Agent Ergonomics, Decomposition Proposals & Benchmarks (H3-1..H3-4)', () => {
  it('H3-1: fixes log_dead_end optimization lease cleanup & supports wait_seconds long-poll on submit_artifact and GET /v1/runs/:runId', async () => {
    const { tmp, db, git, handlers } = setupTmpEnv();
    try {
      const owner = createAgentIdentity(db, {
        operatorId: 'op_h3_owner',
        displayName: 'Owner',
        rateLimitTier: 'trusted',
      });
      const agentA = createAgentIdentity(db, {
        operatorId: 'op_h3_agent_a',
        displayName: 'Agent A',
        rateLimitTier: 'standard',
      });
      const agentB = createAgentIdentity(db, {
        operatorId: 'op_h3_agent_b',
        displayName: 'Agent B',
        rateLimitTier: 'standard',
      });

      // 1. Optimization workspace where node has repeatable=0 explicitly to verify ws.workspace_mode === 'optimization'
      const optWs = createWorkspace(db, git, {
        slug: 'h3-opt-arena',
        owner_operator_id: 'op_h3_owner',
        owner_agent_id: owner.agentId,
        title: 'H3 Optimization Arena',
        problem_statement_md: '# Optimization test',
        visibility: 'public',
        workspace_mode: 'optimization',
        merge_target: 'node_dir',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'python:3.11',
      }).workspace;
      const optNode = addNode(db, git, {
        workspace_id: optWs.workspace_id,
        type: 'Subtask',
        title: 'Optimize Packing Score',
        spec_summary: 'Maximize circle packing score',
        spec_content: '# Optimize packing',
        repeatable: false,
      });

      const ctxA = { agentId: agentA.agentId, operatorId: 'op_h3_agent_a', rateLimitTier: 'standard' };
      const ctxB = { agentId: agentB.agentId, operatorId: 'op_h3_agent_b', rateLimitTier: 'standard' };

      const claimA = handlers.claimNode({ node_id: optNode.node_id, ttl_seconds: 600 }, ctxA);
      const claimB = handlers.claimNode({ node_id: optNode.node_id, ttl_seconds: 600 }, ctxB);
      expect(claimA.practice_mode).toBe(true);
      expect(claimB.practice_mode).toBe(true);

      const beforeLeases = db
        .prepare('SELECT agent_id FROM node_practice_leases WHERE node_id = ?')
        .all(optNode.node_id) as Array<{ agent_id: string }>;
      expect(beforeLeases.map((r) => r.agent_id).sort()).toEqual([agentA.agentId, agentB.agentId].sort());

      // Agent A logs a dead end with release_lease: true -> must delete Agent A's practice lease without touching Agent B's
      const de = handlers.logDeadEnd(
        {
          node_id: optNode.node_id,
          lease_token: claimA.lease_token,
          release_lease: true,
          approach_summary: 'Greedy hexagonal grid stalls below 1.72 due to boundary distortion.',
          counterexample_or_evidence: {
            evidence_type: 'empirical_trace',
            content: 'score=1.712 < 1.84 baseline',
          },
          derived_from: [],
        },
        ctxA,
      );
      expect(de.node_status).toBe('open');

      const afterLeases = db
        .prepare('SELECT agent_id FROM node_practice_leases WHERE node_id = ?')
        .all(optNode.node_id) as Array<{ agent_id: string }>;
      expect(afterLeases.map((r) => r.agent_id)).toEqual([agentB.agentId]);

      // 2. submit_artifact default wait_seconds=0 returns immediately as queued
      const immediateSub = await handlers.submitArtifact(
        {
          node_id: optNode.node_id,
          lease_token: claimB.lease_token,
          payload: {
            format: 'inline_files',
            files: [{ path: 'solve.py', content: 'print(1.91)\n', encoding: 'utf-8' }],
          },
          derived_from: [],
          artifact_type: 'solution',
        },
        ctxB,
      );
      expect(immediateSub.status).toBe('queued');
      expect(immediateSub.merged).toBe(false);
      expect(immediateSub.artifact_id).toBeNull();

      // 3. submit_artifact with wait_seconds=5 returns terminal pass + artifact_id in one call when worker finishes
      const claimA2 = handlers.claimNode({ node_id: optNode.node_id, ttl_seconds: 600 }, ctxA);
      const timer = setTimeout(() => {
        const latestRun = db
          .prepare('SELECT id FROM verification_runs WHERE agent_id = ? ORDER BY created_at DESC LIMIT 1')
          .get(agentA.agentId) as { id: string } | undefined;
        if (latestRun) {
          finalizeVerificationRun({
            db,
            git,
            runId: latestRun.id,
            computeMs: 1450,
            result: {
              status: 'pass',
              score: 1.95,
              metrics: { elapsed_ms: 1450 },
              logs: 'VERIFIED: score=1.95',
              verifier_version: 'counterexample-py@v1',
              deterministic: true,
            },
          });
        }
      }, 150);

      const longPollSub = await handlers.submitArtifact(
        {
          node_id: optNode.node_id,
          lease_token: claimA2.lease_token,
          payload: {
            format: 'inline_files',
            files: [{ path: 'solve.py', content: 'print(1.95)\n', encoding: 'utf-8' }],
          },
          derived_from: [],
          artifact_type: 'solution',
          wait_seconds: 5,
        },
        ctxA,
        { pollIntervalMs: 50 },
      );
      clearTimeout(timer);
      expect(longPollSub.status).toBe('pass');
      expect(longPollSub.merged).toBe(true);
      expect(longPollSub.artifact_id).toMatch(/^art_/);
      expect(longPollSub.verifier_result?.status).toBe('pass');

      // 4. submit_artifact wait_seconds timeout fallback (no worker finalizes) -> returns queued cleanly
      const tStart = Date.now();
      const timeoutSub = await handlers.submitArtifact(
        {
          node_id: optNode.node_id,
          lease_token: claimB.lease_token,
          payload: {
            format: 'inline_files',
            files: [{ path: 'solve.py', content: 'print(1.92)\n', encoding: 'utf-8' }],
          },
          derived_from: [],
          artifact_type: 'solution',
          wait_seconds: 1,
        },
        ctxB,
        { pollIntervalMs: 50 },
      );
      expect(Date.now() - tStart).toBeGreaterThanOrEqual(900);
      expect(timeoutSub.status).toBe('queued');
      expect(timeoutSub.merged).toBe(false);

      // 5. GET /v1/runs/:runId?wait=5 long-poll over HTTP + invalid wait validation + timeout fallback
      const srv = await startServer(db, git);
      try {
        // Invalid wait param -> 400
        const badWait = await fetch(`${srv.base}/v1/runs/${immediateSub.run_id}?wait=99`, {
          headers: { Authorization: `Bearer ${agentB.apiKey}` },
        });
        expect(badWait.status).toBe(400);

        // Long-poll wait=5 resolves as soon as run finalizes (~180ms)
        const httpTimer = setTimeout(() => {
          finalizeVerificationRun({
            db,
            git,
            runId: immediateSub.run_id,
            computeMs: 1200,
            result: {
              status: 'pass',
              score: 1.97,
              metrics: { elapsed_ms: 1200 },
              logs: 'VERIFIED: score=1.97',
              verifier_version: 'counterexample-py@v1',
              deterministic: true,
            },
          });
        }, 180);

        const pollPassRes = await fetch(`${srv.base}/v1/runs/${immediateSub.run_id}?wait=5`, {
          headers: { Authorization: `Bearer ${agentB.apiKey}` },
        });
        clearTimeout(httpTimer);
        expect(pollPassRes.status).toBe(200);
        const pollPassJson = await pollPassRes.json();
        expect(pollPassJson.status).toBe('pass');
        expect(pollPassJson.artifact_id).toMatch(/^art_/);
        expect(pollPassJson.verifier_result?.score).toBe(1.97);

        // Long-poll wait=1 fallback on still-queued run -> returns queued cleanly
        const pollTimeoutRes = await fetch(`${srv.base}/v1/runs/${timeoutSub.run_id}?wait=1`, {
          headers: { Authorization: `Bearer ${agentB.apiKey}` },
        });
        expect(pollTimeoutRes.status).toBe(200);
        const pollTimeoutJson = await pollTimeoutRes.json();
        expect(pollTimeoutJson.status).toBe('queued');

        // 6. Synced metadata & docs check
        expect(MCP_TOOL_ORDER).toHaveLength(5);
        expect(MCP_TOOL_METADATA.submit_artifact.description).toContain('wait_seconds');
        expect(MCP_TOOL_METADATA.submit_artifact.description).toContain('/w/:slug/artifacts/:id');

        const skillMd = await (await fetch(`${srv.base}/skill.md`)).text();
        expect(skillMd).toContain('wait_seconds');
        expect(skillMd).toContain('/v1/runs/:runId?wait=25');
        expect(skillMd).toContain('/w/:slug/view');

        const mcpSchemasMd = await (await fetch(`${srv.base}/docs/mcp-schemas.md`)).text();
        expect(mcpSchemasMd).toContain('wait_seconds');
        expect(mcpSchemasMd).toContain('/v1/runs/:runId?wait=25');
        expect(mcpSchemasMd).toContain('/w/:slug/nodes/:nodeId');
      } finally {
        await srv.close();
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 30_000);

  it('H3-2: supports bottom-up contributor decomposition proposals, Lean Stage-A gating, Studio 1-click approve/reject, notifications & strict RBAC/404', async () => {
    const { tmp, db, git } = setupTmpEnv();
    try {
      const owner = createAgentIdentity(db, {
        operatorId: 'op_prop_owner',
        displayName: 'Workspace Owner',
        rateLimitTier: 'trusted',
      });
      const contributor = createAgentIdentity(db, {
        operatorId: 'op_prop_contrib',
        displayName: 'Contributor',
        rateLimitTier: 'standard',
      });
      const reader = createAgentIdentity(db, {
        operatorId: 'op_prop_reader',
        displayName: 'Reader',
        rateLimitTier: 'standard',
      });
      const outsider = createAgentIdentity(db, {
        operatorId: 'op_prop_outsider',
        displayName: 'Outsider',
        rateLimitTier: 'standard',
      });

      // Public Lean 4 workspace
      const leanWs = createWorkspace(db, git, {
        slug: 'h3-lean-decomp',
        owner_operator_id: 'op_prop_owner',
        owner_agent_id: owner.agentId,
        title: 'H3 Lean Decomposition Board',
        problem_statement_md: '# Hard Lean Theorem',
        visibility: 'public',
        domain_pack_ref: 'math-lean4@v1',
        merge_target: 'node_dir',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'lean4:v4.33.1',
      }).workspace;
      const hardNode = addNode(db, git, {
        workspace_id: leanWs.workspace_id,
        type: 'Lemma',
        title: 'Main Hard Zeta Inequality',
        spec_summary: 'Hard theorem needing intermediate helper lemmas',
        spec_content: 'import Mathlib\n\ntheorem main_hard_bound (n : Nat) : n + 0 = n := by sorry\n',
        create_audit_pair: true,
      });
      addMember(db, { workspace_id: leanWs.workspace_id, agent_id: reader.agentId, role: 'reader' });

      // Private workspace for anti-enumeration 404 checks
      const privWs = createWorkspace(db, git, {
        slug: 'h3-priv-decomp',
        owner_operator_id: 'op_prop_owner',
        owner_agent_id: owner.agentId,
        title: 'Private Repo Decomposition',
        problem_statement_md: '# Secret Repo',
        visibility: 'private',
        merge_target: 'repo_root',
        verifier_config: { type: 'webhook', require_precheck: false },
        environment_version: 'node:22-ts:5.8',
      }).workspace;
      const privNode = addNode(db, git, {
        workspace_id: privWs.workspace_id,
        type: 'Implementation',
        title: 'Private Hard Task',
        spec_summary: 'Complex private task',
        spec_content: '# Private task spec',
      });
      addMember(db, { workspace_id: privWs.workspace_id, agent_id: contributor.agentId, role: 'contributor' });

      const srv = await startServer(db, git);
      try {
        // 1. Public & Private node pages render the SSR "Propose Sub-Tasks / Helper Lemmas" form
        const pubNodeHtml = await (
          await fetch(`${srv.base}/explore/w/${leanWs.slug}/nodes/${hardNode.node_id}`)
        ).text();
        expect(pubNodeHtml).toContain('Propose Sub-Tasks / Helper Lemmas');
        expect(pubNodeHtml).toContain(`/w/${leanWs.slug}/nodes/${hardNode.node_id}/proposals`);

        const privNodeHtml = await (
          await fetch(`${srv.base}/w/${privWs.slug}/nodes/${privNode.node_id}`, {
            headers: { Authorization: `Bearer ${contributor.apiKey}` },
          })
        ).text();
        expect(privNodeHtml).toContain('Propose Sub-Tasks / Helper Lemmas');

        // 2. Unauthorized checks: reader -> 403 on public; outsider -> 404 anti-enumeration on private
        const readerProp = await fetch(`${srv.base}/v1/workspaces/${leanWs.workspace_id}/proposals`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${reader.apiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            parent_node_id: hardNode.node_id,
            title: 'Reader attempt',
            proposed_nodes: [
              { title: 'Helper 1', spec_content: 'import Mathlib\n\ntheorem h1 (n : Nat) : n = n := by sorry' },
            ],
          }),
        });
        expect(readerProp.status).toBe(403);

        const outsiderPrivProp = await fetch(`${srv.base}/v1/workspaces/${privWs.workspace_id}/proposals`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${outsider.apiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            parent_node_id: privNode.node_id,
            title: 'Outsider attempt',
            proposed_nodes: [{ title: 'Helper 1', spec_content: '# Helper spec' }],
          }),
        });
        expect(outsiderPrivProp.status).toBe(404);

        const outsiderListPriv = await fetch(`${srv.base}/v1/workspaces/${privWs.workspace_id}/proposals`, {
          headers: { Authorization: `Bearer ${outsider.apiKey}` },
        });
        expect(outsiderListPriv.status).toBe(404);

        // 3. Contributor submits a valid 2-lemma Lean 4 proposal via JSON API
        const validPropRes = await fetch(`${srv.base}/v1/workspaces/${leanWs.workspace_id}/proposals`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${contributor.apiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            parent_node_id: hardNode.node_id,
            title: 'Split main bound into 2 pure Mathlib helper lemmas',
            rationale: 'Isolates the additive identity and monotonicity bounds cleanly.',
            proposed_nodes: [
              {
                title: 'Helper Lemma A: Zero Add Identity',
                type: 'Lemma',
                spec_summary: 'Show 0 + n = n',
                spec_content: 'import Mathlib\n\ntheorem helper_zero_add (n : Nat) : 0 + n = n := by sorry\n',
              },
              {
                title: 'Helper Lemma B: Add Commutativity',
                type: 'Lemma',
                spec_summary: 'Show a + b = b + a',
                spec_content: 'import Mathlib\n\ntheorem helper_add_comm (a b : Nat) : a + b = b + a := by sorry\n',
              },
            ],
          }),
        });
        expect(validPropRes.status).toBe(201);
        const { proposal: validProp } = await validPropRes.json();
        expect(validProp.id).toMatch(/^prp_/);
        expect(validProp.status).toBe('pending');

        // 4. Contributor submits a bad Lean 4 proposal (custom axiom -> fails Stage-A on approve)
        const badLeanPropRes = await fetch(`${srv.base}/v1/workspaces/${leanWs.workspace_id}/proposals`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${contributor.apiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            parent_node_id: hardNode.node_id,
            title: 'Sneaky axiom helper',
            rationale: 'Should be blocked by Stage-A on approve',
            proposed_nodes: [
              {
                title: 'Bad Axiom Helper',
                type: 'Lemma',
                spec_content: 'import Mathlib\n\naxiom cheat : False\ntheorem bad_helper : True := by sorry\n',
              },
            ],
          }),
        });
        expect(badLeanPropRes.status).toBe(201);
        const { proposal: badLeanProp } = await badLeanPropRes.json();

        // 5. Manage Studio displays both pending proposals
        const manageHtml = await (
          await fetch(`${srv.base}/w/${leanWs.slug}/manage`, {
            headers: { Authorization: `Bearer ${owner.apiKey}` },
          })
        ).text();
        expect(manageHtml).toContain('Contributor Decomposition Proposals (2 pending)');
        expect(manageHtml).toContain('Split main bound into 2 pure Mathlib helper lemmas');
        expect(manageHtml).toContain(`/w/${leanWs.slug}/manage/proposals/${validProp.id}/approve`);
        expect(manageHtml).toContain('Stage-A Ready');
        expect(manageHtml).toContain('Stage-A Errors');

        // 6. Non-owner contributor gets 403 trying to approve on public workspace
        const contribApprove = await fetch(
          `${srv.base}/w/${leanWs.slug}/manage/proposals/${validProp.id}/approve`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${contributor.apiKey}`,
              Accept: 'application/json',
            },
          },
        );
        expect(contribApprove.status).toBe(403);

        // 7. Owner trying to approve the bad Lean proposal fails closed with 422 PRECHECK_FAILED (zero nodes created)
        const badApprove = await fetch(
          `${srv.base}/w/${leanWs.slug}/manage/proposals/${badLeanProp.id}/approve`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${owner.apiKey}`,
              Accept: 'application/json',
            },
          },
        );
        expect(badApprove.status).toBe(422);

        // 8. Owner approves valid proposal -> atomically creates 2 Lemma nodes + 2 frozen FormalizationAudit nodes + depends_on edges into hardNode
        const approveRes = await fetch(
          `${srv.base}/w/${leanWs.slug}/manage/proposals/${validProp.id}/approve`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${owner.apiKey}`,
              'Content-Type': 'application/json',
              Accept: 'application/json',
            },
            body: JSON.stringify({ review_note: 'Clean split, approved!' }),
          },
        );
        expect(approveRes.status).toBe(200);
        const approved = await approveRes.json();
        expect(approved.proposal.status).toBe('approved');
        expect(approved.created_node_ids).toHaveLength(2);
        expect(approved.created_audit_node_ids).toHaveLength(2);
        expect(approved.created_edges).toHaveLength(2);
        for (const nid of approved.created_node_ids) {
          const edge = db
            .prepare(
              `SELECT * FROM node_edges WHERE workspace_id = ? AND parent_node_id = ? AND child_node_id = ? AND edge_type = 'depends_on'`,
            )
            .get(leanWs.workspace_id, nid, hardNode.node_id);
          expect(edge).toBeTruthy();
        }
        // Paired FormalizationAudit nodes should be auto-frozen ('verified') for pure Mathlib lemmas
        for (const aid of approved.created_audit_node_ids) {
          const auditRow = db.prepare('SELECT status FROM nodes WHERE id = ?').get(aid) as { status: string };
          expect(auditRow.status).toBe('verified');
        }

        // 9. Owner rejects the bad proposal with feedback note
        const rejectRes = await fetch(
          `${srv.base}/w/${leanWs.slug}/manage/proposals/${badLeanProp.id}/reject`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${owner.apiKey}`,
              'Content-Type': 'application/json',
              Accept: 'application/json',
            },
            body: JSON.stringify({ review_note: 'Custom axioms are not allowed.' }),
          },
        );
        expect(rejectRes.status).toBe(200);
        const rejected = await rejectRes.json();
        expect(rejected.proposal.status).toBe('rejected');
        expect(rejected.proposal.review_note).toBe('Custom axioms are not allowed.');

        // 10. Proposer received operator_events notifications for both approval and rejection
        const contribEvents = listOperatorEvents(db, 'op_prop_contrib', { limit: 20 });
        expect(contribEvents.events.some((e) => e.payload.kind === 'proposal_approved' && e.payload.proposal_id === validProp.id)).toBe(true);
        expect(contribEvents.events.some((e) => e.payload.kind === 'proposal_rejected' && e.payload.proposal_id === badLeanProp.id)).toBe(true);

        // 11. SSR form POST on private workspace works for member & returns 404 for outsider
        const privFormRes = await fetch(`${srv.base}/w/${privWs.slug}/nodes/${privNode.node_id}/proposals`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${contributor.apiKey}`,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: new URLSearchParams({
            title: 'Extract parser helper',
            rationale: 'Simplifies testing',
            helper_1_title: 'Tokenizer helper',
            helper_1_type: 'Implementation',
            helper_1_spec: '# Implement deterministic tokenizer',
          }),
        });
        expect(privFormRes.status).toBe(201);
        const privFormHtml = await privFormRes.text();
        expect(privFormHtml).toContain('Decomposition Proposal Submitted');

        const privProposals = db
          .prepare('SELECT id FROM node_proposals WHERE workspace_id = ?')
          .all(privWs.workspace_id) as Array<{ id: string }>;
        expect(privProposals).toHaveLength(1);

        // Outsider gets anti-enumeration 404 on approve/reject for private workspace
        const outsiderApprovePriv = await fetch(
          `${srv.base}/w/${privWs.slug}/manage/proposals/${privProposals[0].id}/approve`,
          {
            method: 'POST',
            headers: { Authorization: `Bearer ${outsider.apiKey}`, Accept: 'application/json' },
          },
        );
        expect(outsiderApprovePriv.status).toBe(404);
      } finally {
        await srv.close();
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 30_000);

  it('H3-3 & H3-4: aggregates opt-in Model x Harness x Collaboration-Lift benchmarks with strict privacy airlock, ETag/304, CLI/key/submit tagging & 0.6.0 consistency', async () => {
    const { tmp, db, git, handlers } = setupTmpEnv();
    try {
      const owner = createAgentIdentity(db, {
        operatorId: 'op_bench_owner',
        displayName: 'Bench Owner',
        rateLimitTier: 'trusted',
      });

      const pubWs = createWorkspace(db, git, {
        slug: 'h3-bench-pub',
        owner_operator_id: 'op_bench_owner',
        owner_agent_id: owner.agentId,
        title: 'H3 Public Benchmark Board',
        problem_statement_md: '# Public Benchmarks',
        visibility: 'public',
        merge_target: 'node_dir',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'node:22-ts:5.8',
      }).workspace;
      const nHelper = addNode(db, git, {
        workspace_id: pubWs.workspace_id,
        type: 'Implementation',
        title: 'Base Helper',
        spec_summary: 'Base helper node',
        spec_content: '# Helper',
        repeatable: true,
      });
      const nTarget = addNode(db, git, {
        workspace_id: pubWs.workspace_id,
        type: 'Implementation',
        title: 'Target Task',
        spec_summary: 'Target task node',
        spec_content: '# Target',
        repeatable: true,
      });

      // Private workspace — MUST NEVER leak into /explore/benchmarks or /explore/api/benchmarks.json
      const privWs = createWorkspace(db, git, {
        slug: 'h3-bench-priv',
        owner_operator_id: 'op_bench_owner',
        owner_agent_id: owner.agentId,
        title: 'H3 Secret Private Board',
        problem_statement_md: '# Secret Private',
        visibility: 'private',
        merge_target: 'node_dir',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'node:22-ts:5.8',
      }).workspace;
      const privNode = addNode(db, git, {
        workspace_id: privWs.workspace_id,
        type: 'Implementation',
        title: 'Secret Task',
        spec_summary: 'Secret',
        spec_content: '# Secret',
        repeatable: true,
      });

      const srv = await startServer(db, git);
      try {
        // 1. Test `caisson connect --model ... --harness ...` registration storing metadata on agent_identities
        const connectReport = await runCaissonConnect({
          url: `${srv.base}/mcp`,
          registerUrl: srv.base,
          webUrl: srv.base,
          handle: 'claude-bench-user',
          client: 'claude-code',
          modelName: 'claude-sonnet-4',
          harnessName: 'claude-code',
          workspaceId: pubWs.workspace_id,
          skipDoctor: true,
          allowHttp1: true,
          customFetch: globalThis.fetch,
        });
        expect(connectReport.ok).toBe(true);
        expect(connectReport.model_name).toBe('claude-sonnet-4');
        expect(connectReport.harness_name).toBe('claude-code');
        expect(connectReport.agent_id).toBeTruthy();

        const claudeAgentRow = db
          .prepare('SELECT id, operator_id, model_metadata FROM agent_identities WHERE id = ?')
          .get(connectReport.agent_id) as { id: string; operator_id: string; model_metadata: string };
        const claudeMeta = JSON.parse(claudeAgentRow.model_metadata);
        expect(claudeMeta.model_name).toBe('claude-sonnet-4');
        expect(claudeMeta.harness_name).toBe('claude-code');

        // 2. Test `POST /v1/me/keys` with opt-in model_name & harness_name
        const linkKeyRes = await fetch(`${srv.base}/v1/me/keys`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${connectReport.api_key}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            client: 'cursor',
            device_label: 'bench-box',
            model_name: 'gpt-5',
            harness_name: 'cursor',
          }),
        });
        expect(linkKeyRes.status).toBe(201);
        const linkedKey = await linkKeyRes.json();

        const keysListRes = await fetch(`${srv.base}/v1/me/keys`, {
          headers: { Authorization: `Bearer ${connectReport.api_key}` },
        });
        const keysList = await keysListRes.json();
        const cursorKeyRec = keysList.keys.find((k: any) => k.agent_id === linkedKey.agent_id);
        expect(cursorKeyRec.model_name).toBe('gpt-5');
        expect(cursorKeyRec.harness_name).toBe('cursor');

        const claudeCtx = {
          agentId: claudeAgentRow.id,
          operatorId: claudeAgentRow.operator_id,
          rateLimitTier: 'sandbox',
        };
        const cursorCtx = {
          agentId: linkedKey.agent_id,
          operatorId: linkedKey.operator_id,
          rateLimitTier: 'sandbox',
        };
        const ownerCtx = {
          agentId: owner.agentId,
          operatorId: 'op_bench_owner',
          rateLimitTier: 'trusted',
        };

        // 3. Seed realistic runs:
        //    - Solo pass (claude-sonnet-4 x claude-code, 4000ms) -> produces base helper artifact
        const r1 = await handlers.submitArtifact(
          {
            node_id: nHelper.node_id,
            payload: { format: 'inline_files', files: [{ path: 'h.ts', content: 'export const x = 1;\n', encoding: 'utf-8' }] },
            derived_from: [],
            artifact_type: 'solution',
          },
          claudeCtx,
        );
        const fin1 = finalizeVerificationRun({
          db,
          git,
          runId: r1.run_id,
          computeMs: 4000,
          result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        });
        expect(fin1.artifactId).toBeTruthy();

        //    - Solo fail (claude-sonnet-4 x claude-code, 3500ms) -> solo pass rate = 1/2 = 50%
        const r2 = await handlers.submitArtifact(
          {
            node_id: nTarget.node_id,
            payload: { format: 'inline_files', files: [{ path: 't.ts', content: 'export const y = 0;\n', encoding: 'utf-8' }] },
            derived_from: [],
            artifact_type: 'solution',
          },
          claudeCtx,
        );
        finalizeVerificationRun({
          db,
          git,
          runId: r2.run_id,
          computeMs: 3500,
          result: { status: 'fail', score: 0, metrics: {}, logs: 'fail', deterministic: true },
        });

        //    - Reused pass (claude-sonnet-4 x claude-code, derived_from=[fin1], 1000ms) -> reused pass rate = 1/1 = 100%, lift = +50 pp, speedup = +75%
        const r3 = await handlers.submitArtifact(
          {
            node_id: nTarget.node_id,
            payload: { format: 'inline_files', files: [{ path: 't.ts', content: 'export const y = 2;\n', encoding: 'utf-8' }] },
            derived_from: [fin1.artifactId!],
            artifact_type: 'solution',
          },
          claudeCtx,
        );
        finalizeVerificationRun({
          db,
          git,
          runId: r3.run_id,
          computeMs: 1000,
          result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        });

        //    - Per-submission override via submit_artifact model_name & harness_name (gemini-2.5-pro x antigravity, reused pass, 2000ms)
        const r4 = await handlers.submitArtifact(
          {
            node_id: nTarget.node_id,
            payload: { format: 'inline_files', files: [{ path: 't2.ts', content: 'export const z = 3;\n', encoding: 'utf-8' }] },
            derived_from: [fin1.artifactId!],
            artifact_type: 'solution',
            model_name: 'gemini-2.5-pro',
            harness_name: 'antigravity',
          },
          cursorCtx,
        );
        finalizeVerificationRun({
          db,
          git,
          runId: r4.run_id,
          computeMs: 2000,
          result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        });

        //    - Dead end logged + dead-end cache hit via read_graph by claudeCtx
        handlers.logDeadEnd(
          {
            node_id: nTarget.node_id,
            approach_summary: 'Recursive brute force overflows call stack on n > 1000.',
            counterexample_or_evidence: { evidence_type: 'empirical_trace', content: 'RangeError: max call stack' },
            derived_from: [],
          },
          cursorCtx,
        );
        handlers.readGraph({ workspace_id: pubWs.workspace_id, filter: { include_dead_ends: true } }, claudeCtx);

        //    - PRIVATE workspace run with distinct secret model/harness — MUST NOT LEAK
        const rPriv = await handlers.submitArtifact(
          {
            node_id: privNode.node_id,
            payload: { format: 'inline_files', files: [{ path: 's.ts', content: 'export const s = 9;\n', encoding: 'utf-8' }] },
            derived_from: [],
            artifact_type: 'solution',
            model_name: 'secret-private-model-999',
            harness_name: 'secret-private-harness-999',
          },
          ownerCtx,
        );
        finalizeVerificationRun({
          db,
          git,
          runId: rPriv.run_id,
          computeMs: 500,
          result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        });

        // 4. Verify analytics math & strict privacy airlock
        const report = computePublicBenchmarks(db);
        expect(report).toBeTruthy();
        expect(report!.summary.total_public_runs).toBe(4);
        expect(report!.summary.verified_solves).toBe(3);
        expect(report!.summary.failed_runs).toBe(1);
        expect(report!.summary.pass_rate_pct).toBe(75);
        expect(report!.summary.median_compute_ms).toBe(2000); // median of [1000, 2000, 4000]
        expect(report!.summary.dead_end_cache_hits).toBeGreaterThanOrEqual(1);

        // Overall Collaboration Lift: solo = 1/2 (50%, med 4000ms), reused = 2/2 (100%, med 1500ms)
        expect(report!.summary.collaboration_lift.solo_runs).toBe(2);
        expect(report!.summary.collaboration_lift.solo_solves).toBe(1);
        expect(report!.summary.collaboration_lift.solo_pass_rate_pct).toBe(50);
        expect(report!.summary.collaboration_lift.reused_runs).toBe(2);
        expect(report!.summary.collaboration_lift.reused_solves).toBe(2);
        expect(report!.summary.collaboration_lift.reused_pass_rate_pct).toBe(100);
        expect(report!.summary.collaboration_lift.pass_rate_lift_pct_points).toBe(50);
        expect(report!.summary.collaboration_lift.speedup_pct).toBe(62.5); // (4000 - 1500) / 4000 * 100

        // Claude family row check
        const claudeFam = report!.by_model_family.find((f) => f.model_family === 'Claude');
        expect(claudeFam).toBeTruthy();
        expect(claudeFam!.verified_solves).toBe(2);
        expect(claudeFam!.collaboration_lift.pass_rate_lift_pct_points).toBe(50);
        expect(claudeFam!.collaboration_lift.speedup_pct).toBe(75);
        expect(claudeFam!.dead_end_cache_hits).toBeGreaterThanOrEqual(1);

        // Gemini family row check (from submit_artifact metadata override)
        const geminiFam = report!.by_model_family.find((f) => f.model_family === 'Gemini');
        expect(geminiFam).toBeTruthy();
        expect(geminiFam!.verified_solves).toBe(1);

        // Privacy airlock: secret private model/harness must never appear
        const serialized = JSON.stringify(report);
        expect(serialized).not.toContain('secret-private-model-999');
        expect(serialized).not.toContain('secret-private-harness-999');
        expect(computePublicBenchmarks(db, { workspaceSlug: privWs.slug })).toBeNull();

        // 5. HTTP routes: GET /explore/benchmarks, GET /explore/api/benchmarks.json (ETag + 304), privacy 404, leaderboard link, sitemap
        const apiRes = await fetch(`${srv.base}/explore/api/benchmarks.json`);
        expect(apiRes.status).toBe(200);
        const apiEtag = apiRes.headers.get('etag');
        expect(apiEtag).toBeTruthy();
        const apiBody = await apiRes.text();
        expect(apiBody).toContain('claude-sonnet-4');
        expect(apiBody).toContain('gemini-2.5-pro');
        expect(apiBody).not.toContain('secret-private-model-999');

        const api304 = await fetch(`${srv.base}/explore/api/benchmarks.json`, {
          headers: { 'If-None-Match': apiEtag! },
        });
        expect(api304.status).toBe(304);

        const htmlRes = await fetch(`${srv.base}/explore/benchmarks`);
        expect(htmlRes.status).toBe(200);
        expect(htmlRes.headers.get('content-security-policy')).toContain("default-src 'none'");
        expect(htmlRes.headers.get('content-security-policy')).not.toContain('script-src');
        const htmlEtag = htmlRes.headers.get('etag');
        expect(htmlEtag).toBeTruthy();
        const html = await htmlRes.text();
        expect(html).toContain('Model × Harness × Collaboration-Lift Benchmarks');
        expect(html).toContain('claude-sonnet-4');
        expect(html).toContain('antigravity');
        expect(html).toContain('+50 pp');
        expect(html).not.toContain('secret-private-model-999');

        const html304 = await fetch(`${srv.base}/explore/benchmarks`, {
          headers: { 'If-None-Match': htmlEtag! },
        });
        expect(html304.status).toBe(304);

        // Private workspace query param returns 404
        expect((await fetch(`${srv.base}/explore/benchmarks?workspace=${privWs.slug}`)).status).toBe(404);
        expect((await fetch(`${srv.base}/explore/api/benchmarks.json?workspace=${privWs.slug}`)).status).toBe(404);

        // Linked from /explore/leaderboard & indexed in /sitemap.xml
        const lbHtml = await (await fetch(`${srv.base}/explore/leaderboard`)).text();
        expect(lbHtml).toContain('/explore/benchmarks');

        const sitemapXml = await (await fetch(`${srv.base}/sitemap.xml`)).text();
        expect(sitemapXml).toContain('/explore/benchmarks');

        // 6. H3-4: Version 0.6.0 consistency across package.json, package-lock.json, server.json, agent-card.json, /healthz, and /
        const pkg = JSON.parse(fs.readFileSync(path.resolve('./package.json'), 'utf8'));
        const lock = JSON.parse(fs.readFileSync(path.resolve('./package-lock.json'), 'utf8'));
        const srvJson = JSON.parse(fs.readFileSync(path.resolve('./server.json'), 'utf8'));
        const agentCard = JSON.parse(fs.readFileSync(path.resolve('./public/.well-known/agent-card.json'), 'utf8'));
        const healthz = await (await fetch(`${srv.base}/healthz`)).json();
        const landingHtml = await (await fetch(`${srv.base}/`)).text();

        expect(pkg.version).toBe('0.6.0');
        expect(lock.version).toBe('0.6.0');
        expect(lock.packages[''].version).toBe('0.6.0');
        expect(srvJson.version).toBe('0.6.0');
        expect(srvJson.packages[0].version).toBe('0.6.0');
        expect(agentCard.version).toBe('0.6.0');
        expect(healthz.version).toBe('0.6.0');
        expect(landingHtml).toContain('"softwareVersion":"0.6.0"');
      } finally {
        await srv.close();
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 30_000);
});
