// tests/launchReadinessGroup1.test.ts
// Epic 8 Group 1 (L1-1 through L1-4) end-to-end launch-readiness verification:
//   - L1-1: Repeatable Quickstart Practice Mode (ws_quickstart + ws_quickstart_lean, 005 SQLite & PG parity)
//   - L1-2: Public Workspace Auto-Enroll (including workspaces created after signup) & Accurate MCP Tool Metadata
//   - L1-3: Honest Active Pack Labeling (Live Cloud vs Self-Hosted Docker/BYOV) & Safe Modal Dispatch Guard
//   - L1-4: Persistent SQLite Onboarding Rate Limits (surviving restart) & Global Cloud Compute Circuit Breaker

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createWorkspace, addNode } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity, PUBLIC_DEMO_AGENT, type AgentContext } from '../src/auth/agentAuth.js';
import { loadGlobalComputeLimits } from '../src/config.js';
import { openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { MCP_TOOL_METADATA } from '../src/mcp/toolMetadata.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { SwarmError } from '../src/types/errors.js';
import { QueryCacheInput, SubmitArtifactInput } from '../src/types/schemas.js';
import { OnboardingRateLimiter, registerSandboxAgent } from '../src/web/onboardingRoutes.js';
import { executeVerifierContainer, resolveModalVerifierKind } from '../src/worker/executionAdapter.js';
import { processNextRun } from '../src/worker/loop.js';
import { seedQuickstartWorkspaces } from '../scripts/seed-quickstart.js';

function createLocalNodeVerifierRunner(repoRoot: string) {
  const verifierScript = path.join(repoRoot, 'verifiers/node-ts-repo/verify.mjs');
  return (params: { inputDir: string; outputDir: string; timeoutSec: number }) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l1-node-'));
    try {
      const proc = spawnSync(process.execPath, [verifierScript], {
        env: {
          ...process.env,
          CAISSON_WORK_INPUT: params.inputDir,
          CAISSON_WORK_TMP: tmpDir,
          CAISSON_WORK_OUTPUT: path.join(params.outputDir, 'result.json'),
          CAISSON_ENV_CACHE: repoRoot,
        },
        encoding: 'utf8',
        timeout: params.timeoutSec * 1000,
        maxBuffer: 8 * 1024 * 1024,
      });
      const outPath = path.join(params.outputDir, 'result.json');
      const raw = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf8') : proc.stdout.trim();
      return JSON.parse(raw);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

describe('Epic 8 Group 1 — Launch Blockers & Cost Safety (L1-1 through L1-4)', () => {
  it(
    'L1-1: supports unlimited concurrent & sequential newcomers on ws_quickstart and ws_quickstart_lean with real verification, personal receipts & attribution links',
    async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l1-1-'));
    const dbPath = path.join(tmp, 'test.db');
    const db = openDatabase(dbPath, path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      // Migration 005 parity check (SQLite & Postgres files exist and define matching tables/columns)
      const sqlLite005 = fs.readFileSync(path.resolve('./migrations/005_launch_readiness.sql'), 'utf8');
      const sqlPg005 = fs.readFileSync(path.resolve('./migrations_pg/005_launch_readiness.sql'), 'utf8');
      for (const token of ['repeatable', 'artifact_id', 'node_practice_leases', 'onboarding_rate_limit_events']) {
        expect(sqlLite005).toContain(token);
        expect(sqlPg005).toContain(token);
      }

      const seeded = seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
      const initialHeadSha = seeded.quickstart.headSha;
      const handlers = new SwarmToolHandlers(db, git);

      // Mint 4 independent newcomer sandbox agents
      const users = ['alice', 'bob', 'carol', 'dave'].map((handle) => {
        const reg = registerSandboxAgent(db, { handle, client: 'claude-code', workspace_id: 'ws_quickstart' });
        return {
          handle,
          reg,
          ctx: { agentId: reg.agent_id, operatorId: reg.operator_id, rateLimitTier: reg.rate_limit_tier } as AgentContext,
        };
      });

      // 1. User #1 (alice) claims nd_qs_slug_deduper and ABANDONS the 30-min lease (never submits/releases)
      const aliceClaim = handlers.claimNode({ node_id: 'nd_qs_slug_deduper', ttl_seconds: 1800 }, users[0].ctx);
      expect(aliceClaim.lease_active).toBe(true);
      expect(aliceClaim.practice_mode).toBe(true);

      // 2. Users #2 (bob) and #3 (carol) both see nd_qs_slug_deduper as OPEN (no 30-min lockout!)
      const bobGraph = handlers.readGraph(
        { workspace_id: 'ws_quickstart', filter: { statuses: ['open'] } },
        users[1].ctx,
      );
      const slugNodeForBob = bobGraph.nodes.find((n: any) => n.node_id === 'nd_qs_slug_deduper');
      expect(slugNodeForBob?.status).toBe('open');
      expect(slugNodeForBob?.repeatable).toBe(true);
      expect(slugNodeForBob?.claim_lease).toBeNull();

      // Both bob and carol acquire independent leases concurrently without LEASE_CONFLICT
      const bobClaim = handlers.claimNode({ node_id: 'nd_qs_slug_deduper', ttl_seconds: 600 }, users[1].ctx);
      const carolClaim = handlers.claimNode({ node_id: 'nd_qs_slug_deduper', ttl_seconds: 600 }, users[2].ctx);
      expect(bobClaim.lease_token).toMatch(/^lse_/);
      expect(carolClaim.lease_token).toMatch(/^lse_/);
      expect(bobClaim.lease_token).not.toBe(carolClaim.lease_token);

      // Renew & wrong-token guard still enforced per-agent
      const bobRenewed = handlers.claimNode(
        { node_id: 'nd_qs_slug_deduper', action: 'renew', lease_token: bobClaim.lease_token!, ttl_seconds: 900 },
        users[1].ctx,
      );
      expect(bobRenewed.lease_active).toBe(true);

      // 3. Both bob and carol submit IDENTICAL solutions concurrently against the same initialHeadSha
      const solutionCode = [
        "import { normalizeKey } from './helpers/normalizeKey.js';",
        '',
        'export function dedupeSlugs(titles: string[]): string[] {',
        '  const seen = new Set<string>();',
        '  const out: string[] = [];',
        '  for (const title of titles) {',
        '    const slug = normalizeKey(title);',
        '    if (!slug || seen.has(slug)) continue;',
        '    seen.add(slug);',
        '    out.push(slug);',
        '  }',
        '  return out;',
        '}',
        '',
      ].join('\n');

      // Wrong lease_token rejected for bob while his own practice lease is active
      await expect(
        handlers.submitArtifact(
          {
            node_id: 'nd_qs_slug_deduper',
            lease_token: carolClaim.lease_token!, // carol's token, not bob's!
            base_git_sha: initialHeadSha,
            derived_from: ['art_qs_helper_normalize'],
            payload: { format: 'inline_files', files: [{ path: 'src/slugDeduper.ts', content: solutionCode }] },
            wait_timeout_seconds: 0,
          },
          users[1].ctx,
        ),
      ).rejects.toThrow(/lease_token/i);

      const bobSub = await handlers.submitArtifact(
        {
          node_id: 'nd_qs_slug_deduper',
          lease_token: bobClaim.lease_token!,
          base_git_sha: initialHeadSha,
          summary: 'Bob verified dedupeSlugs',
          derived_from: ['art_qs_helper_normalize'],
          artifact_type: 'solution',
          payload: { format: 'inline_files', files: [{ path: 'src/slugDeduper.ts', content: solutionCode }] },
          wait_timeout_seconds: 0,
        },
        users[1].ctx,
      );
      const carolSub = await handlers.submitArtifact(
        {
          node_id: 'nd_qs_slug_deduper',
          lease_token: carolClaim.lease_token!,
          base_git_sha: initialHeadSha,
          summary: 'Carol verified dedupeSlugs',
          derived_from: ['art_qs_helper_normalize'],
          artifact_type: 'solution',
          payload: { format: 'inline_files', files: [{ path: 'src/slugDeduper.ts', content: solutionCode }] },
          wait_timeout_seconds: 0,
        },
        users[2].ctx,
      );

      expect(bobSub.practice_mode).toBe(true);
      expect(carolSub.practice_mode).toBe(true);
      expect(bobSub.node_status).toBe('open');
      expect(carolSub.node_status).toBe('open');

      // 4. Execute BOTH runs through the real verifiers/node-ts-repo/verify.mjs sandbox!
      const workerCfg = {
        port: 0,
        dbDriver: 'sqlite' as const,
        dbPath,
        gitRoot: path.join(tmp, 'repos'),
        blobRoot: path.join(tmp, 'blobs'),
        envCacheRoot: path.join(tmp, 'env_cache'),
        migrationsDir: path.resolve('./migrations'),
        pgMigrationsDir: path.resolve('./migrations_pg'),
        publicBaseUrl: 'http://127.0.0.1:8787',
        sandboxBackend: 'docker' as const,
        workerConcurrency: 1,
        allowInsecureWebhooks: false,
      };
      const nodeRunner = createLocalNodeVerifierRunner(path.resolve('.'));
      expect(await processNextRun({ db, git, cfg: workerCfg, disableRetry: true, runVerifier: nodeRunner })).toBe(true);
      expect(await processNextRun({ db, git, cfg: workerCfg, disableRetry: true, runVerifier: nodeRunner })).toBe(true);

      const bobRun = db.prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?').get(bobSub.run_id) as any;
      const carolRun = db.prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?').get(carolSub.run_id) as any;
      expect(bobRun.status).toBe('pass');
      expect(carolRun.status).toBe('pass');
      expect(bobRun.artifact_id).toMatch(/^art_/);
      expect(carolRun.artifact_id).toMatch(/^art_/);
      // Even with identical payloads, each newcomer receives their own distinct personal receipt artifact!
      expect(bobRun.artifact_id).not.toBe(carolRun.artifact_id);

      // refs/heads/main stays clean (never polluted with src/slugDeduper.ts so Users #3..#1,000 never hit STALE_BASE)
      expect(git.getHeadSha(git.repoPath('quickstart'))).toBe(initialHeadSha);
      expect(git.readFileAtCommit(git.repoPath('quickstart'), initialHeadSha, 'src/slugDeduper.ts')).toBeNull();

      // Helper reuse_count incremented for BOTH verified newcomers (1 seeded + 2 real = 3)
      const helperRow = db.prepare('SELECT reuse_count FROM artifacts WHERE id = ?').get('art_qs_helper_normalize') as any;
      expect(helperRow.reuse_count).toBe(3);

      // 5. User #4 (dave) arrives AFTER Bob & Carol verified, still claims & submits cleanly!
      const daveClaim = handlers.claimNode({ node_id: 'nd_qs_slug_deduper', ttl_seconds: 600 }, users[3].ctx);
      expect(daveClaim.lease_active).toBe(true);

      // Verify Explorer renders personal SVG attribution trees for both Bob and Carol
      const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
      const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });
      try {
        const { port } = server.address() as AddressInfo;
        const bobAttr = await fetch(`http://127.0.0.1:${port}/explore/artifacts/${bobRun.artifact_id}`);
        expect(bobAttr.status).toBe(200);
        const bobHtml = await bobAttr.text();
        expect(bobHtml).toContain(bobRun.artifact_id);
        expect(bobHtml).toContain('art_qs_helper_normalize');
        expect(bobHtml).toContain(users[1].ctx.agentId);

        const carolAttr = await fetch(`http://127.0.0.1:${port}/explore/artifacts/${carolRun.artifact_id}`);
        expect(carolAttr.status).toBe(200);
        const carolHtml = await carolAttr.text();
        expect(carolHtml).toContain(carolRun.artifact_id);
        expect(carolHtml).toContain('art_qs_helper_normalize');
        expect(carolHtml).toContain(users[2].ctx.agentId);
      } finally {
        await new Promise<void>((res) => server.close(() => res()));
      }

      // 6. Repeatable Lean warm-up (`ws_quickstart_lean` / `nd_qsl_nat_sum_bound`) across 2 newcomers
      const leanProof = [
        'namespace CaissonQuickstart',
        'theorem nat_add_self_le (a b : Nat) (h : a ≤ b) : a + a ≤ b + b :=',
        '  Nat.add_le_add h h',
        'end CaissonQuickstart',
        '',
      ].join('\n');

      // Stage 0 tripwire STILL rejects sorry even on repeatable practice nodes!
      await expect(
        handlers.submitArtifact(
          {
            node_id: 'nd_qsl_nat_sum_bound',
            derived_from: ['art_qsl_helper_add_le'],
            artifact_type: 'lemma',
            payload: {
              format: 'inline_files',
              files: [{ path: 'Proof.lean', content: 'theorem nat_add_self_le : True := by sorry' }],
            },
            wait_timeout_seconds: 0,
          },
          users[1].ctx,
        ),
      ).rejects.toThrow(/sorry/i);

      const mockLeanPass = () => ({
        status: 'pass' as const,
        score: 1,
        deterministic: true,
        metrics: { kernel_time_ms: 420, axioms: [] },
        logs: 'VERIFIED: nat_add_self_le kernel replay passed',
      });

      const leanClaim1 = handlers.claimNode({ node_id: 'nd_qsl_nat_sum_bound', ttl_seconds: 600 }, users[1].ctx);
      const leanSub1 = await handlers.submitArtifact(
        {
          node_id: 'nd_qsl_nat_sum_bound',
          lease_token: leanClaim1.lease_token!,
          derived_from: ['art_qsl_helper_add_le'],
          artifact_type: 'lemma',
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: leanProof }] },
          wait_timeout_seconds: 0,
        },
        users[1].ctx,
      );
      expect(await processNextRun({ db, git, cfg: workerCfg, disableRetry: true, runVerifier: mockLeanPass })).toBe(true);

      // Second user submits identical Lean proof AFTER first user passed — zero "Node is already verified"!
      const leanClaim2 = handlers.claimNode({ node_id: 'nd_qsl_nat_sum_bound', ttl_seconds: 600 }, users[2].ctx);
      const leanSub2 = await handlers.submitArtifact(
        {
          node_id: 'nd_qsl_nat_sum_bound',
          lease_token: leanClaim2.lease_token!,
          derived_from: ['art_qsl_helper_add_le'],
          artifact_type: 'lemma',
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: leanProof }] },
          wait_timeout_seconds: 0,
        },
        users[2].ctx,
      );
      expect(await processNextRun({ db, git, cfg: workerCfg, disableRetry: true, runVerifier: mockLeanPass })).toBe(true);

      const leanRun1 = db.prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?').get(leanSub1.run_id) as any;
      const leanRun2 = db.prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?').get(leanSub2.run_id) as any;
      expect(leanRun1.status).toBe('pass');
      expect(leanRun2.status).toBe('pass');
      expect(leanRun1.artifact_id).not.toBe(leanRun2.artifact_id);
      const leanNode = db.prepare('SELECT status FROM nodes WHERE id = ?').get('nd_qsl_nat_sum_bound') as any;
      expect(leanNode.status).toBe('open');
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 90_000);

  it('L1-2: auto-enrolls authenticated agents on public workspaces created before or after signup while preserving airlocks & accurate MCP tool metadata', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l1-2-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const handlers = new SwarmToolHandlers(db, git);

      // 1. Mint an agent BEFORE any new public workspace exists
      const earlyReg = registerSandboxAgent(db, { handle: 'early-bird', client: 'claude-code' });
      const earlyAgent: AgentContext = {
        agentId: earlyReg.agent_id,
        operatorId: earlyReg.operator_id,
        rateLimitTier: earlyReg.rate_limit_tier,
      };

      // 2. Create a brand-new public workspace AFTER signup AND a private workspace
      const futurePub = createWorkspace(db, git, {
        workspace_id: 'ws_future_pub',
        slug: 'future-pub',
        owner_operator_id: 'op_admin',
        title: 'Tomorrow Public Problem',
        problem_statement_md: '# Tomorrow Public Problem',
        visibility: 'public',
        environment_version: 'node:22-ts:5.8',
      }).workspace;
      const futureNode = addNode(db, git, {
        workspace_id: futurePub.workspace_id,
        node_id: 'nd_future_task',
        type: 'Subtask',
        title: 'Future Task',
        spec_summary: 'Solve tomorrow task',
        spec_content: '# Spec',
      });

      const privWs = createWorkspace(db, git, {
        workspace_id: 'ws_secret_priv',
        slug: 'secret-priv',
        owner_operator_id: 'op_admin',
        title: 'Private Workspace',
        problem_statement_md: '# Secret',
        visibility: 'private',
        environment_version: 'node:22-ts:5.8',
      }).workspace;
      const privNode = addNode(db, git, {
        workspace_id: privWs.workspace_id,
        node_id: 'nd_secret_task',
        type: 'Subtask',
        title: 'Secret Task',
        spec_summary: 'Top secret',
        spec_content: '# Secret',
      });

      // Confirm earlyAgent had NO pre-existing membership in ws_future_pub
      const beforeRow = db
        .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
        .get(futurePub.workspace_id, earlyAgent.agentId);
      expect(beforeRow).toBeUndefined();

      // Calling claim_node auto-enrolls earlyAgent as 'contributor' on ws_future_pub
      const claim = handlers.claimNode({ node_id: futureNode.node_id, ttl_seconds: 600 }, earlyAgent);
      expect(claim.lease_active).toBe(true);
      const afterRow = db
        .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
        .get(futurePub.workspace_id, earlyAgent.agentId) as { role: string };
      expect(afterRow.role).toBe('contributor');

      // Calling log_dead_end also succeeds seamlessly and releases the lease
      const deadEnd = handlers.logDeadEnd(
        {
          node_id: futureNode.node_id,
          lease_token: claim.lease_token!,
          release_lease: true,
          approach_summary: 'Explored naive brute-force approach which times out on large inputs.',
          counterexample_or_evidence: { evidence_type: 'empirical_trace', content: 'Timeout at n=10^6' },
          derived_from: [],
        },
        earlyAgent,
      );
      expect(deadEnd.artifact_id).toMatch(/^art_/);

      // Private workspace still strictly blocks non-members
      expect(() => handlers.claimNode({ node_id: privNode.node_id }, earlyAgent)).toThrow(
        /Access denied to private workspace/,
      );

      // Read-only demo agent is NOT auto-enrolled
      expect(() => handlers.claimNode({ node_id: futureNode.node_id }, { ...PUBLIC_DEMO_AGENT })).toThrow(
        /Read-only demo mode/,
      );

      // Explicit reader membership on public workspace is NOT upgraded to contributor
      const readerId = createAgentIdentity(db, { operatorId: 'op_rdr', displayName: 'Explicit Reader' });
      db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'reader')`).run(
        futurePub.workspace_id,
        readerId.agentId,
      );
      expect(() =>
        handlers.claimNode(
          { node_id: futureNode.node_id },
          { agentId: readerId.agentId, operatorId: 'op_rdr', rateLimitTier: 'standard' },
        ),
      ).toThrow(/Workspace writes require/);

      // Revoked agent is NOT auto-enrolled
      const revokedId = createAgentIdentity(db, { operatorId: 'op_rev', displayName: 'Revoked' });
      db.prepare(`UPDATE agent_identities SET revoked_at = '2026-01-01T00:00:00.000Z' WHERE id = ?`).run(
        revokedId.agentId,
      );
      expect(() =>
        handlers.claimNode(
          { node_id: futureNode.node_id },
          { agentId: revokedId.agentId, operatorId: 'op_rev', rateLimitTier: 'standard' },
        ),
      ).toThrow(/Workspace writes require/);

      // MCP Tool Metadata checks (L1-2)
      expect(MCP_TOOL_METADATA.submit_artifact.description).toContain('ONLY when workspace.require_precheck=true');
      expect(MCP_TOOL_METADATA.submit_artifact.description).toContain('require_precheck=false');
      expect(MCP_TOOL_METADATA.query_cache.description).toContain('lean4:v4.33.1');
      expect(MCP_TOOL_METADATA.query_cache.description).not.toContain('lean4:v4.29.0');
      expect(QueryCacheInput.shape.environment_version.description).toContain('lean4:v4.33.1');
      expect(SubmitArtifactInput.shape.precheck_proof.description).toContain('require_precheck is true');
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('L1-3: clearly labels Live Cloud vs Self-Hosted Docker/BYOV packs on / & /docs/byov-contract.md and guards Modal dispatch against silent misrouting', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l1-3-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    // 1. Safe Modal Dispatch Guard unit & adapter tests (updated for G2-1 counterexample-py)
    expect(resolveModalVerifierKind('modal:math-lean4/v1')).toEqual({ ok: true, kind: 'math-lean4' });
    expect(resolveModalVerifierKind('caisson/math-lean4:v1')).toEqual({ ok: true, kind: 'math-lean4' });
    expect(resolveModalVerifierKind('modal:node-ts-repo/v1')).toEqual({ ok: true, kind: 'node-ts-repo' });
    expect(resolveModalVerifierKind('modal:counterexample-py/v1')).toEqual({ ok: true, kind: 'counterexample-py' });
    expect(resolveModalVerifierKind('caisson/math-counterexample:v1')).toEqual({ ok: true, kind: 'counterexample-py' });
    expect(resolveModalVerifierKind('custom/any', 'node-ts-repo')).toEqual({ ok: true, kind: 'node-ts-repo' });
    expect(resolveModalVerifierKind('custom/any', 'counterexample-py')).toEqual({ ok: true, kind: 'counterexample-py' });

    for (const unsupportedImg of [
      'caisson/foundry-evm:v1',
      'caisson/rust-kani:v1',
      'ghcr.io/custom/python-verifier:latest',
      '',
    ]) {
      const resolved = resolveModalVerifierKind(unsupportedImg);
      expect(resolved.ok, `Expected Modal guard to reject '${unsupportedImg}'`).toBe(false);
    }

    expect(resolveModalVerifierKind('modal:math-lean4/v1', 'foundry-evm').ok).toBe(false);

    // Execute through executeVerifierContainer with CAISSON_SANDBOX_BACKEND=modal
    const prevBackend = process.env.CAISSON_SANDBOX_BACKEND;
    process.env.CAISSON_SANDBOX_BACKEND = 'modal';
    try {
      const guardRes = executeVerifierContainer({
        imageRef: 'caisson/foundry-evm:v1',
        inputDir: tmp,
        outputDir: tmp,
        timeoutSec: 30,
      });
      expect(guardRes.status).toBe('error');
      expect(guardRes.deterministic).toBe(true);
      expect(guardRes.metrics.error_code).toBe('UNSUPPORTED_MODAL_VERIFIER');
      expect(guardRes.metrics.requested_verifier).toBe('caisson/foundry-evm:v1');
      expect(guardRes.metrics.supported_modal_verifiers).toEqual(['math-lean4', 'node-ts-repo', 'counterexample-py']);
      expect(guardRes.logs).toContain('UNSUPPORTED_MODAL_VERIFIER');
      expect(guardRes.logs).toContain('CAISSON_SANDBOX_BACKEND=docker');
    } finally {
      if (prevBackend === undefined) delete process.env.CAISSON_SANDBOX_BACKEND;
      else process.env.CAISSON_SANDBOX_BACKEND = prevBackend;
    }

    // 2. Verify deploy/modal_worker.py also refuses unknown kinds without defaulting to math-lean4
    const modalPy = fs.readFileSync(path.resolve('./deploy/modal_worker.py'), 'utf8');
    expect(modalPy).toContain('UNSUPPORTED_MODAL_VERIFIER');
    expect(modalPy).not.toContain('payload.get("verifier_kind", "math-lean4")');

    // 3. Honest Pack Labeling on GET / and GET /docs/byov-contract.md
    const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const { port } = server.address() as AddressInfo;
      const landingHtml = await (await fetch(`http://127.0.0.1:${port}/`)).text();
      expect(landingHtml).toContain('Live Cloud Packs');
      expect(landingHtml).toContain('Self-Hosted Docker / BYOV SDK Packs');
      expect(landingHtml).toContain('math-lean4@v1');
      expect(landingHtml).toContain('node-ts-repo@v1');
      expect(landingHtml).toContain('foundry-evm@v1');
      expect(landingHtml).toContain('rust-kani@v1');
      expect(landingHtml).toContain('math-counterexample@v1');

      const docsMd = await (await fetch(`http://127.0.0.1:${port}/docs/byov-contract.md`)).text();
      expect(docsMd).toContain('Live Cloud Packs');
      expect(docsMd).toContain('Self-Hosted Docker / BYOV SDK Packs');
      expect(docsMd).toContain('math-counterexample@v1');
      expect(docsMd).toContain('UNSUPPORTED_MODAL_VERIFIER');
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('L1-4: persists onboarding IP & global rate limits across restarts in SQLite and enforces hourly & daily global cloud compute circuit breaker', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l1-4-'));
    const dbPath = path.join(tmp, 'persist.db');
    const git = new BareGitStore(path.join(tmp, 'repos'));

    // --- Part A: Persistent SQLite Onboarding Rate Limits surviving full DB reopen / process restart ---
    const t0 = 1_750_000_000_000;
    {
      const db1 = openDatabase(dbPath, path.resolve('./migrations'));
      const limiter1 = new OnboardingRateLimiter({
        db: db1,
        maxPerIpPerHour: 2,
        maxGlobalPerHour: 3,
        windowMs: 3600_000,
      });
      expect(limiter1.checkAndConsume('203.0.113.10', t0).allowed).toBe(true);
      expect(limiter1.checkAndConsume('203.0.113.10', t0 + 1000).allowed).toBe(true);
      // 3rd hit from same IP blocked
      const blockedIp = limiter1.checkAndConsume('203.0.113.10', t0 + 2000);
      expect(blockedIp.allowed).toBe(false);
      expect(blockedIp.reason).toBe('ip_limit');
      expect(blockedIp.retryAfterSeconds).toBeGreaterThanOrEqual(1);
      // Raw IP is hashed, never stored plaintext
      const rawRows = db1.prepare('SELECT ip_hash FROM onboarding_rate_limit_events').all() as Array<{ ip_hash: string }>;
      expect(rawRows).toHaveLength(2);
      expect(rawRows[0].ip_hash).toBe(sha256Hex('203.0.113.10'));
      db1.close();
    }

    // Reopen DB from disk (simulates container/server restart!) with a brand-new OnboardingRateLimiter instance
    const db = openDatabase(dbPath, path.resolve('./migrations'));
    try {
      const limiterAfterRestart = new OnboardingRateLimiter({
        db,
        maxPerIpPerHour: 2,
        maxGlobalPerHour: 3,
        windowMs: 3600_000,
      });
      // Still blocked for IP 203.0.113.10 after restart!
      const stillBlocked = limiterAfterRestart.checkAndConsume('203.0.113.10', t0 + 5000);
      expect(stillBlocked.allowed).toBe(false);
      expect(stillBlocked.reason).toBe('ip_limit');

      // Different IP consumes the 3rd global slot
      expect(limiterAfterRestart.checkAndConsume('203.0.113.11', t0 + 6000).allowed).toBe(true);

      // 4th global hit (from yet another IP) trips global_limit across restart!
      const blockedGlobal = limiterAfterRestart.checkAndConsume('203.0.113.12', t0 + 7000);
      expect(blockedGlobal.allowed).toBe(false);
      expect(blockedGlobal.reason).toBe('global_limit');

      // Once window elapses (> 1 hour later), hits expire and requests are allowed again
      const afterWindow = limiterAfterRestart.checkAndConsume('203.0.113.10', t0 + 3600_001);
      expect(afterWindow.allowed).toBe(true);

      // --- Part B: Global Cloud Compute Circuit Breaker (CAISSON_GLOBAL_MAX_RUNS_PER_HOUR & PER_DAY) ---
      const prevHour = process.env.CAISSON_GLOBAL_MAX_RUNS_PER_HOUR;
      const prevDay = process.env.CAISSON_GLOBAL_MAX_RUNS_PER_DAY;
      try {
        process.env.CAISSON_GLOBAL_MAX_RUNS_PER_HOUR = '2';
        process.env.CAISSON_GLOBAL_MAX_RUNS_PER_DAY = '3';
        expect(loadGlobalComputeLimits()).toEqual({ maxRunsPerHour: 2, maxRunsPerDay: 3 });

        const cloudWs = createWorkspace(db, git, {
          workspace_id: 'ws_cloud_cb',
          slug: 'cloud-cb',
          owner_operator_id: 'op_admin',
          title: 'Cloud CB Test',
          problem_statement_md: '# Cloud',
          visibility: 'public',
          environment_version: 'node:22-ts:5.8',
          verifier_config: { type: 'oci_container', image: 'modal:node-ts-repo/v1', require_precheck: false },
        }).workspace;
        const cloudNode = addNode(db, git, {
          workspace_id: cloudWs.workspace_id,
          node_id: 'nd_cb_cloud',
          type: 'Subtask',
          title: 'Cloud Task',
          spec_summary: 'Spec',
          spec_content: '# Spec',
        });
        db.prepare('UPDATE nodes SET repeatable = 1 WHERE id = ?').run(cloudNode.node_id);

        const webhookWs = createWorkspace(db, git, {
          workspace_id: 'ws_webhook_cb',
          slug: 'webhook-cb',
          owner_operator_id: 'op_admin',
          title: 'Webhook BYOV Test',
          problem_statement_md: '# Webhook',
          visibility: 'public',
          environment_version: 'node:22-ts:5.8',
          verifier_config: { type: 'webhook', webhook_url: 'https://example.invalid/hook', require_precheck: false },
        }).workspace;
        const webhookNode = addNode(db, git, {
          workspace_id: webhookWs.workspace_id,
          node_id: 'nd_cb_webhook',
          type: 'Subtask',
          title: 'Webhook Task',
          spec_summary: 'Spec',
          spec_content: '# Spec',
        });
        db.prepare('UPDATE nodes SET repeatable = 1 WHERE id = ?').run(webhookNode.node_id);

        const agt = createAgentIdentity(db, { operatorId: 'op_cb', displayName: 'CB Tester', rateLimitTier: 'trusted' });
        const agentCtx: AgentContext = { agentId: agt.agentId, operatorId: 'op_cb', rateLimitTier: 'trusted' };
        const handlers = new SwarmToolHandlers(db, git);

        const submitCloud = () =>
          handlers.submitArtifact(
            {
              node_id: cloudNode.node_id,
              derived_from: [],
              payload: { format: 'inline_files', files: [{ path: 'sol.ts', content: 'export const x = 1;\n' }] },
              wait_timeout_seconds: 0,
            },
            agentCtx,
          );

        // First 2 paid cloud runs succeed
        await submitCloud();
        await submitCloud();

        // 3rd paid cloud run within the hour trips CAISSON_GLOBAL_MAX_RUNS_PER_HOUR with retryable RATE_LIMITED!
        let hourErr: SwarmError | null = null;
        try {
          await submitCloud();
        } catch (e) {
          hourErr = e as SwarmError;
        }
        expect(hourErr).toBeInstanceOf(SwarmError);
        expect(hourErr!.code).toBe('RATE_LIMITED');
        expect(hourErr!.retryable).toBe(true);
        expect(hourErr!.details.scope).toBe('global_compute_circuit_breaker');
        expect(hourErr!.details.window).toBe('hour');
        expect(hourErr!.details.limit).toBe(2);
        expect(Number(hourErr!.details.retry_after_seconds)).toBeGreaterThanOrEqual(1);

        // Self-hosted BYOV webhook run STILL succeeds even when paid cloud circuit breaker is tripped!
        const webhookSub = await handlers.submitArtifact(
          {
            node_id: webhookNode.node_id,
            derived_from: [],
            payload: { format: 'inline_files', files: [{ path: 'sol.ts', content: 'export const y = 2;\n' }] },
            wait_timeout_seconds: 0,
          },
          agentCtx,
        );
        expect(webhookSub.run_id).toMatch(/^run_/);

        // Backdate those 2 cloud runs by 2 hours (still within 24h day window), raise hourly cap, and test daily cap!
        const twoHoursAgo = new Date(Date.now() - 2 * 3600_000).toISOString();
        db.prepare('UPDATE verification_runs SET created_at = ? WHERE workspace_id = ?').run(
          twoHoursAgo,
          cloudWs.workspace_id,
        );
        process.env.CAISSON_GLOBAL_MAX_RUNS_PER_HOUR = '10';
        process.env.CAISSON_GLOBAL_MAX_RUNS_PER_DAY = '3';

        // 3rd cloud run of the day succeeds (2 from 2h ago + 1 now = 3)
        await submitCloud();

        // 4th cloud run of the day trips CAISSON_GLOBAL_MAX_RUNS_PER_DAY!
        let dayErr: SwarmError | null = null;
        try {
          await submitCloud();
        } catch (e) {
          dayErr = e as SwarmError;
        }
        expect(dayErr).toBeInstanceOf(SwarmError);
        expect(dayErr!.code).toBe('RATE_LIMITED');
        expect(dayErr!.retryable).toBe(true);
        expect(dayErr!.details.scope).toBe('global_compute_circuit_breaker');
        expect(dayErr!.details.window).toBe('day');
        expect(dayErr!.details.limit).toBe(3);

        // Verify no orphan 4th cloud run was inserted into verification_runs
        const cloudRunCount = (
          db.prepare('SELECT COUNT(*) AS cnt FROM verification_runs WHERE workspace_id = ?').get(cloudWs.workspace_id) as any
        ).cnt;
        expect(cloudRunCount).toBe(3);
      } finally {
        if (prevHour === undefined) delete process.env.CAISSON_GLOBAL_MAX_RUNS_PER_HOUR;
        else process.env.CAISSON_GLOBAL_MAX_RUNS_PER_HOUR = prevHour;
        if (prevDay === undefined) delete process.env.CAISSON_GLOBAL_MAX_RUNS_PER_DAY;
        else process.env.CAISSON_GLOBAL_MAX_RUNS_PER_DAY = prevDay;
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
