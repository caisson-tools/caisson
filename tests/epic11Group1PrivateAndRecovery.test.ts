// tests/epic11Group1PrivateAndRecovery.test.ts
// Epic 11 / Group 1 (H1-1 through H1-4):
//   - H1-1: Authenticated Member-Only Private Workspace Viewer (`/w/:slug/view`, `/nodes`, `/artifacts`, `/runs`) + private link routing
//   - H1-2: Migration 010, Cohort Homework Isolation (`independent` vs. `collaborative`) & Submission Deadlines (`DEADLINE_PASSED`)
//   - H1-3: Zero-Lockout Account Recovery (`POST /v1/me/web-login-token`, `GET /auth/token-login`, `caisson login` / `web`, Recovery Codes)
//   - H1-4: Caddyfile routing verification

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { createCanonicalOperator } from '../src/auth/operatorIdentity.js';
import { mintWebLoginToken, SESSION_COOKIE_NAME } from '../src/auth/webSession.js';
import { upsertOperatorSubscription } from '../src/billing/subscriptions.js';
import { runCliAsync } from '../src/cli/caissonCli.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { SwarmError } from '../src/types/errors.js';
import { createCohortWorkspace } from '../src/web/cohortRoutes.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';

interface TestHarness {
  tmpDir: string;
  db: ReturnType<typeof openDatabase>;
  git: BareGitStore;
  handlers: SwarmToolHandlers;
  server: http.Server;
  baseUrl: string;
  close: () => Promise<void>;
}

const harnesses: TestHarness[] = [];

async function createTestHarness(): Promise<TestHarness> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-e11g1-'));
  const db = openDatabase(path.join(tmpDir, 'caisson.db'), path.resolve('./migrations'));
  const git = new BareGitStore(path.join(tmpDir, 'repos'));
  const handlers = new SwarmToolHandlers(db, git);

  const server = http.createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const app = createHttpApp({
    db,
    git,
    webBaseUrl: baseUrl,
    apiUrl: `${baseUrl}/mcp`,
  });
  server.on('request', app);

  const h: TestHarness = {
    tmpDir,
    db,
    git,
    handlers,
    server,
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (db.open) db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
  harnesses.push(h);
  return h;
}

afterEach(async () => {
  while (harnesses.length > 0) {
    const h = harnesses.pop()!;
    await h.close();
  }
});

function extractSessionCookie(res: Response): string {
  const setCookies =
    typeof (res.headers as any).getSetCookie === 'function'
      ? ((res.headers as any).getSetCookie() as string[])
      : [res.headers.get('set-cookie') ?? ''].filter(Boolean);
  const found = setCookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
  expect(found).toBeTruthy();
  return found!.split(';')[0]!;
}

describe('Epic 11 Group 1 (H1-1..H1-4): Private Viewer, Cohort Isolation & Account Recovery', () => {
  it('H1-1: serves authenticated member-only private workspace views (/view, /nodes, /artifacts, /runs) with strict 404 airlock and fixes private links', async () => {
    const h = await createTestHarness();

    const ownerProfile = createCanonicalOperator(h.db, { handle: 'pro-owner', displayName: 'Pro Owner' });
    const owner = createAgentIdentity(h.db, {
      operatorId: ownerProfile.operator_id,
      displayName: 'Owner Key',
      rateLimitTier: 'pro',
      keyPrefix: 'csn_live_',
    });
    upsertOperatorSubscription(h.db, {
      operatorId: ownerProfile.operator_id,
      planTier: 'pro_starter',
      status: 'active',
    });

    const teammateProfile = createCanonicalOperator(h.db, { handle: 'pro-teammate', displayName: 'Teammate' });
    const teammate = createAgentIdentity(h.db, {
      operatorId: teammateProfile.operator_id,
      displayName: 'Teammate Key',
      rateLimitTier: 'standard',
      keyPrefix: 'csn_live_',
    });

    const outsiderProfile = createCanonicalOperator(h.db, { handle: 'outsider', displayName: 'Outsider' });
    const outsider = createAgentIdentity(h.db, {
      operatorId: outsiderProfile.operator_id,
      displayName: 'Outsider Key',
      rateLimitTier: 'standard',
      keyPrefix: 'csn_live_',
    });

    // Create private workspace with Lean target + verified artifact + dead end + running & failed runs
    const { workspace: ws } = createWorkspace(h.db, h.git, {
      slug: 'acme-secret-proofs',
      owner_operator_id: ownerProfile.operator_id,
      owner_agent_id: owner.agentId,
      title: 'Acme Secret Proofs',
      problem_statement_md: '# Acme Secret Proofs\n\nConfidential Lean theorems.',
      visibility: 'private',
      domain_pack_ref: 'math-lean4@v1',
      merge_target: 'node_dir',
      verifier_config: { type: 'oci_container', image: 'modal:math-lean4/v1', require_precheck: false },
      environment_version: 'lean4:v4.33.1',
    });

    addMember(h.db, { workspace_id: ws.workspace_id, agent_id: teammate.agentId, role: 'reader' });

    const node1 = addNode(h.db, h.git, {
      workspace_id: ws.workspace_id,
      type: 'Lemma',
      title: 'Secret Nat Symmetry',
      spec_summary: 'Prove $a + b = b + a$ for secret internal model.',
      spec_git_path: 'spec/target_statements/secret_sym.lean',
      spec_content: 'import Mathlib.Data.Nat.Basic\n\ntheorem secret_sym (a b : ℕ) : a + b = b + a := by\n  sorry\n',
      create_audit_pair: true,
    });
    h.db
      .prepare(`UPDATE nodes SET status = 'verified', updated_at = ? WHERE id = ?`)
      .run(nowIso(), node1.audit_node_id);

    const node2 = addNode(h.db, h.git, {
      workspace_id: ws.workspace_id,
      type: 'Lemma',
      title: 'Secret Corollary',
      spec_summary: 'Depends on Secret Nat Symmetry.',
      spec_git_path: 'spec/target_statements/secret_cor.lean',
      spec_content: 'import Mathlib.Data.Nat.Basic\n\ntheorem secret_cor (a b : ℕ) : a + b + 0 = b + a := by\n  sorry\n',
      parents: [{ parent_node_id: node1.node_id, edge_type: 'depends_on' }],
      create_audit_pair: true,
    });
    h.db
      .prepare(`UPDATE nodes SET status = 'verified', updated_at = ? WHERE id = ?`)
      .run(nowIso(), node2.audit_node_id);

    // Submit & finalize a passing run on node1 so we have a real Git commit + artifact + attribution_url
    const ownerCtx = { agentId: owner.agentId, operatorId: ownerProfile.operator_id, rateLimitTier: 'pro' };
    const claim = h.handlers.claimNode(
      { node_id: node1.node_id, action: 'acquire', ttl_seconds: 600 },
      ownerCtx,
    );
    const submitRes = await h.handlers.submitArtifact(
      {
        node_id: node1.node_id,
        lease_token: claim.lease_token,
        artifact_type: 'lemma',
        summary: 'Proves secret_sym cleanly via Nat.add_comm',
        derived_from: [],
        payload: {
          format: 'inline_files',
          files: [
            {
              path: 'Proofs/SecretSym.lean',
              content: 'import Mathlib.Data.Nat.Basic\n\ntheorem secret_sym (a b : ℕ) : a + b = b + a := Nat.add_comm a b\n',
            },
          ],
        },
        wait_timeout_seconds: 0,
      },
      ownerCtx,
    );

    const fin = finalizeVerificationRun({
      db: h.db,
      git: h.git,
      runId: submitRes.run_id,
      result: {
        status: 'pass',
        score: 1,
        verifier_version: 'math-lean4@v1',
        deterministic: true,
        metrics: { kernel_time_ms: 420, permitted_axioms: ['propext', 'Classical.choice', 'Quot.sound'], api_key: 'SHOULD_BE_STRIPPED' },
        logs: 'Lean replay passed. Debug leak Authorization: Bearer csn_live_supersecret1234567890',
      },
      computeMs: 520,
      webBaseUrl: h.baseUrl,
    });
    expect(fin.merged).toBe(true);
    const artId = fin.artifactId!;

    // Also test submitArtifact attribution_url when run finishes synchronously via already-finalized or fresh run
    // Let's create a dead end + an in-flight queued run on node2
    const deRes = h.handlers.logDeadEnd(
      {
        node_id: node2.node_id,
        approach_summary: 'Avoid simp loop on secret_cor',
        counterexample_or_evidence: { evidence_type: 'empirical_trace', content: 'simp max recursion depth' },
        derived_from: [],
        release_lease: false,
      },
      ownerCtx,
    );

    // Verify submit_artifact returns private attribution_url (/w/:slug/artifacts/:id) when run passes within wait_timeout_seconds
    const claim2 = h.handlers.claimNode(
      { node_id: node2.node_id, action: 'acquire', ttl_seconds: 600 },
      ownerCtx,
    );
    const submit2Promise = h.handlers.submitArtifact(
      {
        node_id: node2.node_id,
        lease_token: claim2.lease_token,
        artifact_type: 'lemma',
        summary: 'Proves secret_cor cleanly',
        derived_from: [artId],
        payload: {
          format: 'inline_files',
          files: [
            {
              path: 'Proofs/SecretCor.lean',
              content: 'import Mathlib.Data.Nat.Basic\n\ntheorem secret_cor (a b : ℕ) : a + b + 0 = b + a := Nat.add_comm a b\n',
            },
          ],
        },
        wait_timeout_seconds: 3,
      },
      ownerCtx,
    );
    await new Promise((r) => setTimeout(r, 80));
    const pendingRun = h.db
      .prepare(`SELECT id FROM verification_runs WHERE node_id = ? AND status = 'queued' ORDER BY created_at DESC LIMIT 1`)
      .get(node2.node_id) as { id: string };
    finalizeVerificationRun({
      db: h.db,
      git: h.git,
      runId: pendingRun.id,
      result: { status: 'pass', score: 1, verifier_version: 'math-lean4@v1', deterministic: true, metrics: {}, logs: 'pass' },
      computeMs: 50,
      webBaseUrl: h.baseUrl,
    });
    const submit2Res = await submit2Promise;
    expect(submit2Res.merged).toBe(true);
    expect(submit2Res.attribution_url).toBe(`/w/${ws.slug}/artifacts/${submit2Res.artifact_id}`);

    const runningRunId = newId('run');
    h.db
      .prepare(`
        INSERT INTO verification_runs (id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash, status, created_at)
        VALUES (?, ?, ?, ?, 'refs/attempts/in-flight', 'vh', 'running', ?)
      `)
      .run(runningRunId, ws.workspace_id, node2.node_id, owner.agentId, nowIso());

    // 1. Public /explore/* MUST remain strictly 404 (privacy airlock untouched)
    for (const pubPath of [
      `/explore/w/${ws.slug}`,
      `/explore/w/${ws.slug}/nodes/${node1.node_id}`,
      `/explore/artifacts/${artId}`,
      `/explore/artifacts/${artId}.patch`,
      `/explore/runs/${submitRes.run_id}`,
    ]) {
      const res = await fetch(`${h.baseUrl}${pubPath}`);
      expect(res.status, `public path ${pubPath} must stay 404`).toBe(404);
    }

    // 2. Private viewer routes MUST return strict anti-enumeration 404 with `private, no-store` for unauth, demo, and non-member
    const privatePaths = [
      `/w/${ws.slug}/view`,
      `/w/${ws.slug}/nodes/${node1.node_id}`,
      `/w/${ws.slug}/artifacts/${artId}`,
      `/w/${ws.slug}/runs/${submitRes.run_id}`,
    ];
    for (const p of privatePaths) {
      const unauth = await fetch(`${h.baseUrl}${p}`);
      expect(unauth.status, `unauth ${p}`).toBe(404);
      expect(unauth.headers.get('cache-control')).toContain('private');
      expect(unauth.headers.get('cache-control')).toContain('no-store');

      const demo = await fetch(`${h.baseUrl}${p}`, { headers: { Authorization: 'Bearer demo' } });
      expect(demo.status, `demo ${p}`).toBe(404);

      const nonMem = await fetch(`${h.baseUrl}${p}`, {
        headers: { Authorization: `Bearer ${outsider.apiKey}` },
      });
      expect(nonMem.status, `outsider ${p}`).toBe(404);
    }

    // 3. Sign in teammate via POST /me to obtain `caisson_session` cookie and verify ALL 4 private viewer routes
    const loginRes = await fetch(`${h.baseUrl}/me`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: teammate.apiKey }),
    });
    expect(loginRes.status).toBe(200);
    const teammateCookie = extractSessionCookie(loginRes);
    const meHtml = await loginRes.text();
    // Private workspace link in /me MUST point to /w/:slug/view (not /explore/w/:slug)
    expect(meHtml).toContain(`/w/${ws.slug}/view`);
    expect(meHtml).not.toContain(`/explore/w/${ws.slug}`);

    // /w/:slug/view via cookie
    const viewRes = await fetch(`${h.baseUrl}/w/${ws.slug}/view`, { headers: { Cookie: teammateCookie } });
    expect(viewRes.status).toBe(200);
    expect(viewRes.headers.get('cache-control')).toBe('private, no-store');
    const viewHtml = await viewRes.text();
    expect(viewHtml).toContain('<meta name="robots" content="noindex, nofollow">');
    expect(viewHtml).toContain('<svg ');
    expect(viewHtml).toContain(`/w/${ws.slug}/nodes/${node1.node_id}`);
    expect(viewHtml).toContain(`/w/${ws.slug}/runs/${submitRes.run_id}`);
    expect(viewHtml).toContain(`/w/${ws.slug}/artifacts/${deRes.artifact_id}`);

    // /w/:slug/nodes/:nodeId via cookie
    const nodeRes = await fetch(`${h.baseUrl}/w/${ws.slug}/nodes/${node1.node_id}`, {
      headers: { Cookie: teammateCookie },
    });
    expect(nodeRes.status).toBe(200);
    expect(nodeRes.headers.get('cache-control')).toBe('private, no-store');
    const nodeHtml = await nodeRes.text();
    expect(nodeHtml).toContain('Secret Nat Symmetry');
    expect(nodeHtml).toContain('hl-kw'); // Lean 4 syntax highlighter reused
    expect(nodeHtml).toContain('Kernel-Verified Proof Receipt');
    expect(nodeHtml).toContain(`/v1/artifacts/${artId}.patch`);
    expect(nodeHtml).toContain(`/w/${ws.slug}/artifacts/${artId}`);
    expect(nodeHtml).toContain(`/w/${ws.slug}/runs/${submitRes.run_id}`);

    // /w/:slug/artifacts/:artifactId via Bearer auth
    const artRes = await fetch(`${h.baseUrl}/w/${ws.slug}/artifacts/${artId}`, {
      headers: { Authorization: `Bearer ${teammate.apiKey}` },
    });
    expect(artRes.status).toBe(200);
    expect(artRes.headers.get('cache-control')).toBe('private, no-store');
    const artHtml = await artRes.text();
    expect(artHtml).toContain('Attribution &amp; Provenance Tree');
    expect(artHtml).toContain(`/v1/artifacts/${artId}.patch`);
    expect(artHtml).toContain('Nat.add_comm');

    // Verify authenticated .patch download works with the teammate's cookie
    const patchRes = await fetch(`${h.baseUrl}/v1/artifacts/${artId}.patch`, {
      headers: { Cookie: teammateCookie },
    });
    expect(patchRes.status).toBe(200);
    expect(await patchRes.text()).toContain('Nat.add_comm');

    // /w/:slug/runs/:runId (completed run -> sanitized logs & metrics, no refresh meta)
    const runRes = await fetch(`${h.baseUrl}/w/${ws.slug}/runs/${submitRes.run_id}`, {
      headers: { Cookie: teammateCookie },
    });
    expect(runRes.status).toBe(200);
    const runHtml = await runRes.text();
    expect(runHtml).toContain('Sanitized Verifier Logs');
    expect(runHtml).toContain('[REDACTED]');
    expect(runHtml).not.toContain('csn_live_supersecret1234567890');
    expect(runHtml).not.toContain('SHOULD_BE_STRIPPED');
    expect(runHtml).toContain(`/w/${ws.slug}/artifacts/${artId}`);
    expect(runHtml).not.toContain('http-equiv="refresh"');

    // /w/:slug/runs/:runningRunId (in-flight -> auto-refreshing every 5s)
    const liveRunRes = await fetch(`${h.baseUrl}/w/${ws.slug}/runs/${runningRunId}`, {
      headers: { Cookie: teammateCookie },
    });
    expect(liveRunRes.status).toBe(200);
    const liveRunHtml = await liveRunRes.text();
    expect(liveRunHtml).toContain('<meta http-equiv="refresh" content="5">');

    // Verify /me for owner routes private artifact links to /w/:slug/artifacts/:id and /w/:slug/manage links to /w/:slug/view
    const ownerMeRes = await fetch(`${h.baseUrl}/me`, {
      headers: { Authorization: `Bearer ${owner.apiKey}` },
    });
    const ownerMeHtml = await ownerMeRes.text();
    expect(ownerMeHtml).toContain(`/w/${ws.slug}/artifacts/${artId}`);
    expect(ownerMeHtml).not.toContain(`/explore/artifacts/${artId}`);

    const manageRes = await fetch(`${h.baseUrl}/w/${ws.slug}/manage`, {
      headers: { Authorization: `Bearer ${owner.apiKey}` },
    });
    expect(manageRes.status).toBe(200);
    const manageHtml = await manageRes.text();
    expect(manageHtml).toContain(`/w/${ws.slug}/view`);
    expect(manageHtml).toContain(`/w/${ws.slug}/nodes/${node1.node_id}`);
  });

  it('H1-2: enforces independent cohort homework isolation across query_cache, read_graph, Explorer & private views, plus submission_deadline_at cutoff', async () => {
    const h = await createTestHarness();

    const instructorProfile = createCanonicalOperator(h.db, { handle: 'prof-euler', displayName: 'Prof Euler' });
    const instructor = createAgentIdentity(h.db, {
      operatorId: instructorProfile.operator_id,
      displayName: 'Instructor Key',
      rateLimitTier: 'trusted',
      keyPrefix: 'csn_live_',
    });
    const studentAProfile = createCanonicalOperator(h.db, { handle: 'student-alice', displayName: 'Alice' });
    const studentA = createAgentIdentity(h.db, {
      operatorId: studentAProfile.operator_id,
      displayName: 'Alice Key',
      rateLimitTier: 'standard',
      keyPrefix: 'csn_live_',
    });
    const studentBProfile = createCanonicalOperator(h.db, { handle: 'student-bob', displayName: 'Bob' });
    const studentB = createAgentIdentity(h.db, {
      operatorId: studentBProfile.operator_id,
      displayName: 'Bob Key',
      rateLimitTier: 'standard',
      keyPrefix: 'csn_live_',
    });

    // Create public independent cohort via /new?mode=cohort with future submission deadline
    const futureDeadline = new Date(Date.now() + 3600_000).toISOString();
    const instCtx = { agentId: instructor.agentId, operatorId: instructorProfile.operator_id, rateLimitTier: 'trusted' };
    const aliceCtx = { agentId: studentA.agentId, operatorId: studentAProfile.operator_id, rateLimitTier: 'standard' };
    const bobCtx = { agentId: studentB.agentId, operatorId: studentBProfile.operator_id, rateLimitTier: 'standard' };
    const cohort = createCohortWorkspace(
      h.db,
      h.git,
      instCtx,
      {
        title: 'CS 410 Homework 1 (Graded)',
        slug: 'cs410-hw1-isolated',
        stack: 'node-ts',
        visibility: 'public',
        cohort_isolation: 'independent',
        submission_deadline_at: futureDeadline,
      },
      { baseUrl: h.baseUrl },
    );
    expect(cohort.cohort_isolation).toBe('independent');
    expect(cohort.submission_deadline_at).toBe(futureDeadline);

    // Check /new?mode=cohort renders both isolation selector and deadline input
    const wizardRes = await fetch(`${h.baseUrl}/new?mode=cohort`);
    expect(wizardRes.status).toBe(200);
    const wizardHtml = await wizardRes.text();
    expect(wizardHtml).toContain('name="cohort_isolation"');
    expect(wizardHtml).toContain('name="submission_deadline_at"');

    const probNodeId = cohort.problem_nodes[0]!.node_id;
    const baseSha = h.git.getHeadSha(
      (h.db.prepare('SELECT git_repo_uri FROM workspaces WHERE id = ?').get(cohort.workspace_id) as any).git_repo_uri,
    );

    // 1. Seed an instructor helper artifact + instructor hint dead end
    const instHelperId = newId('art');
    const now = nowIso();
    h.db
      .prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
        ) VALUES (?, ?, ?, ?, ?, 'lemma', 'public', NULL, 'Instructor Slug Helper Hint', 'Official instructor unicode normalization hint for Homework 1', 'export const HINT = true;', ?, ?, ?, 'vh', '["hint","homework"]', ?)
      `)
      .run(
        instHelperId,
        cohort.workspace_id,
        probNodeId,
        instructor.agentId,
        sha256Hex('inst-helper'),
        `git://${cohort.slug}@${baseSha}/spec/hint.ts`,
        cohort.environment_version,
        cohort.environment_lock_hash,
        now,
      );

    const instDeadEnd = h.handlers.logDeadEnd(
      {
        node_id: probNodeId,
        approach_summary: 'Instructor warning: regex split misses non-ASCII accents',
        counterexample_or_evidence: { evidence_type: 'empirical_trace', content: 'accent test failed' },
        derived_from: [],
        release_lease: false,
      },
      instCtx,
    );

    // 2. Student A submits and passes + logs a personal dead end
    const claimA = h.handlers.claimNode(
      { node_id: probNodeId, action: 'acquire', ttl_seconds: 600 },
      aliceCtx,
    );
    const subA = await h.handlers.submitArtifact(
      {
        node_id: probNodeId,
        lease_token: claimA.lease_token,
        base_git_sha: baseSha,
        artifact_type: 'solution',
        summary: 'Alice secret homework solution normalizeSlug ALPHA_SECRET',
        derived_from: [],
        payload: {
          format: 'inline_files',
          files: [{ path: 'src/problem1.ts', content: 'export const normalizeSlug = (s: string) => s.trim().toLowerCase();\n' }],
        },
        wait_timeout_seconds: 0,
      },
      aliceCtx,
    );
    const finA = finalizeVerificationRun({
      db: h.db,
      git: h.git,
      runId: subA.run_id,
      result: { status: 'pass', score: 1, verifier_version: 'node-ts@v1', deterministic: true, metrics: { tests_passed: 2 }, logs: 'ok' },
      computeMs: 120,
      webBaseUrl: h.baseUrl,
    });
    const artAId = finA.artifactId!;

    const deadEndA = h.handlers.logDeadEnd(
      {
        node_id: probNodeId,
        approach_summary: 'Alice personal dead end ALPHA_DEADEND',
        counterexample_or_evidence: { evidence_type: 'empirical_trace', content: 'failed trim' },
        derived_from: [],
        release_lease: false,
      },
      aliceCtx,
    );

    // 3. Student B submits and passes + logs a personal dead end
    const claimB = h.handlers.claimNode(
      { node_id: probNodeId, action: 'acquire', ttl_seconds: 600 },
      bobCtx,
    );
    const subB = await h.handlers.submitArtifact(
      {
        node_id: probNodeId,
        lease_token: claimB.lease_token,
        base_git_sha: baseSha,
        artifact_type: 'solution',
        summary: 'Bob secret homework solution normalizeSlug BETA_SECRET',
        derived_from: [],
        payload: {
          format: 'inline_files',
          files: [{ path: 'src/problem1.ts', content: 'export const normalizeSlug = (s: string) => s.toLowerCase();\n' }],
        },
        wait_timeout_seconds: 0,
      },
      bobCtx,
    );
    const finB = finalizeVerificationRun({
      db: h.db,
      git: h.git,
      runId: subB.run_id,
      result: { status: 'pass', score: 1, verifier_version: 'node-ts@v1', deterministic: true, metrics: { tests_passed: 2 }, logs: 'ok' },
      computeMs: 140,
      webBaseUrl: h.baseUrl,
    });
    const artBId = finB.artifactId!;

    const deadEndB = h.handlers.logDeadEnd(
      {
        node_id: probNodeId,
        approach_summary: 'Bob personal dead end BETA_DEADEND',
        counterexample_or_evidence: { evidence_type: 'empirical_trace', content: 'failed regex' },
        derived_from: [],
        release_lease: false,
      },
      bobCtx,
    );

    // 4. Verify Student B CANNOT see Student A's solution or dead end in query_cache (workspace OR global!) or read_graph
    const bobCacheWs = h.handlers.queryCache(
      { scope: 'workspace', workspace_id: cohort.workspace_id, query: 'normalizeSlug homework hint', include_dead_ends: true },
      bobCtx,
    );
    const bobIdsWs = bobCacheWs.results.map((r) => r.artifact_id);
    expect(bobIdsWs).toContain(instHelperId);
    expect(bobIdsWs).toContain(artBId);
    expect(bobIdsWs).not.toContain(artAId);
    expect(bobIdsWs).not.toContain(deadEndA.artifact_id);

    const bobCacheGlobal = h.handlers.queryCache(
      { scope: 'global', query: 'ALPHA_SECRET', include_dead_ends: true },
      bobCtx,
    );
    expect(bobCacheGlobal.results.map((r) => r.artifact_id)).not.toContain(artAId);

    const bobGraph = h.handlers.readGraph(
      { workspace_id: cohort.workspace_id, filter: { include_dead_ends: true, run_id: subA.run_id } },
      bobCtx,
    );
    const bobDeadEndIds = bobGraph.dead_end_summaries.map((d) => d.artifact_id);
    expect(bobDeadEndIds).toContain(instDeadEnd.artifact_id);
    expect(bobDeadEndIds).toContain(deadEndB.artifact_id);
    expect(bobDeadEndIds).not.toContain(deadEndA.artifact_id);
    expect(bobGraph.run).toBeNull(); // Bob cannot poll Alice's run!

    // Bob cannot inspect Alice's artifact/run via /w/:slug/artifacts, /w/:slug/runs, or public /explore/*
    expect(
      (await fetch(`${h.baseUrl}/w/${cohort.slug}/artifacts/${artAId}`, { headers: { Authorization: `Bearer ${studentB.apiKey}` } })).status,
    ).toBe(404);
    expect(
      (await fetch(`${h.baseUrl}/w/${cohort.slug}/runs/${subA.run_id}`, { headers: { Authorization: `Bearer ${studentB.apiKey}` } })).status,
    ).toBe(404);
    expect((await fetch(`${h.baseUrl}/explore/artifacts/${artAId}`)).status).toBe(404);
    expect((await fetch(`${h.baseUrl}/explore/runs/${subA.run_id}`)).status).toBe(404);
    expect((await fetch(`${h.baseUrl}/artifacts/${artAId}.md`)).status).toBe(404);

    // Bob CAN view his own artifact via /w/:slug/artifacts/:artBId
    expect(
      (await fetch(`${h.baseUrl}/w/${cohort.slug}/artifacts/${artBId}`, { headers: { Authorization: `Bearer ${studentB.apiKey}` } })).status,
    ).toBe(200);

    // 5. Instructor (owner) sees EVERYTHING in query_cache, read_graph, /w/:slug/cohort, and /w/:slug/view
    const instCache = h.handlers.queryCache(
      { scope: 'workspace', workspace_id: cohort.workspace_id, query: 'normalizeSlug homework', include_dead_ends: true },
      instCtx,
    );
    const instArtIds = instCache.results.map((r) => r.artifact_id);
    expect(instArtIds).toContain(artAId);
    expect(instArtIds).toContain(artBId);

    const matrixRes = await fetch(`${h.baseUrl}/w/${cohort.slug}/cohort`, {
      headers: { Authorization: `Bearer ${instructor.apiKey}` },
    });
    expect(matrixRes.status).toBe(200);
    const matrixHtml = await matrixRes.text();
    // Independent cohort links route to /w/:slug/artifacts/:id (never /explore/artifacts/:id)
    expect(matrixHtml).toContain(`/w/${cohort.slug}/artifacts/${artAId}`);
    expect(matrixHtml).toContain(`/w/${cohort.slug}/artifacts/${artBId}`);
    expect(matrixHtml).not.toContain(`/explore/artifacts/${artAId}`);

    expect(
      (await fetch(`${h.baseUrl}/w/${cohort.slug}/artifacts/${artAId}`, { headers: { Authorization: `Bearer ${instructor.apiKey}` } })).status,
    ).toBe(200);

    // 6. Enforce submission_deadline_at cutoff in submit_artifact (retryable=false DEADLINE_PASSED)
    const pastDeadline = new Date(Date.now() - 60_000).toISOString();
    h.db.prepare('UPDATE workspaces SET submission_deadline_at = ? WHERE id = ?').run(pastDeadline, cohort.workspace_id);

    let caughtErr: unknown;
    try {
      await h.handlers.submitArtifact(
        {
          node_id: probNodeId,
          lease_token: claimB.lease_token,
          base_git_sha: baseSha,
          artifact_type: 'solution',
          summary: 'Late submission after cutoff',
          derived_from: [],
          payload: { format: 'inline_files', files: [{ path: 'src/problem1.ts', content: 'export const x = 1;\n' }] },
          wait_timeout_seconds: 0,
        },
        bobCtx,
      );
    } catch (err) {
      caughtErr = err;
    }
    expect(caughtErr).toBeInstanceOf(SwarmError);
    expect((caughtErr as SwarmError).code).toBe('DEADLINE_PASSED');
    expect((caughtErr as SwarmError).retryable).toBe(false);
  });

  it('H1-3 & H1-4: supports 1-click web-login-token, caisson login/web CLI auto-discovery, single-use recovery codes, and Caddyfile routing', async () => {
    const h = await createTestHarness();

    const opProfile = createCanonicalOperator(h.db, { handle: 'recover-me', displayName: 'Recover User' });
    const origKey = createAgentIdentity(h.db, {
      operatorId: opProfile.operator_id,
      displayName: 'Laptop Key',
      rateLimitTier: 'pro',
      keyPrefix: 'csn_live_',
    });
    upsertOperatorSubscription(h.db, {
      operatorId: opProfile.operator_id,
      planTier: 'pro_starter',
      status: 'active',
    });
    const { workspace: privWs } = createWorkspace(h.db, h.git, {
      slug: 'recover-priv-ws',
      owner_operator_id: opProfile.operator_id,
      owner_agent_id: origKey.agentId,
      title: 'Private Recovery Workspace',
      problem_statement_md: '# Private Recovery Workspace',
      visibility: 'private',
      environment_version: 'node:22-ts:5.8',
    });

    // 1. POST /v1/me/web-login-token (Bearer) mints a 60s single-use login_url with NO raw API key
    const mintRes = await fetch(`${h.baseUrl}/v1/me/web-login-token`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${origKey.apiKey}` },
    });
    expect(mintRes.status).toBe(201);
    const mintJson = (await mintRes.json()) as any;
    expect(mintJson.login_url).toContain(`${h.baseUrl}/auth/token-login?t=wlt_`);
    expect(mintJson.login_url).not.toContain(origKey.apiKey);
    expect(mintJson.ttl_seconds).toBe(60);
    expect(mintJson.handle).toBe('recover-me');

    // 2. GET /auth/token-login?t=... atomically consumes token, sets caisson_session, and redirects 303 -> /me
    const consumeRes = await fetch(mintJson.login_url, { redirect: 'manual' });
    expect(consumeRes.status).toBe(303);
    expect(consumeRes.headers.get('location')).toBe('/me');
    expect(consumeRes.headers.get('referrer-policy')).toBe('no-referrer');
    const sessionCookie = extractSessionCookie(consumeRes);

    // Replay of exact same single-use token MUST fail with 401
    const replayRes = await fetch(mintJson.login_url, { redirect: 'manual' });
    expect(replayRes.status).toBe(401);

    // Expired token MUST fail with 401
    const expiredMinted = mintWebLoginToken(h.db, {
      operatorId: opProfile.operator_id,
      agentId: origKey.agentId,
      baseUrl: h.baseUrl,
      ttlSeconds: 60,
      nowMs: Date.now() - 120_000,
    });
    const expRes = await fetch(expiredMinted.login_url, { redirect: 'manual' });
    expect(expRes.status).toBe(401);

    // 3. CLI `caisson login` & alias `caisson web` discover token from local .mcp.json and print login_url
    const cliCwd = path.join(h.tmpDir, 'cli-project');
    fs.mkdirSync(cliCwd, { recursive: true });
    fs.writeFileSync(
      path.join(cliCwd, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          caisson: {
            type: 'streamable-http',
            url: `${h.baseUrl}/mcp`,
            headers: { Authorization: `Bearer ${origKey.apiKey}` },
          },
        },
      }),
      'utf8',
    );
    const outLines: string[] = [];
    const errLines: string[] = [];
    const loginCode = await runCliAsync(
      ['login', '--url', h.baseUrl, '--allow-http1', '--json'],
      { stdout: (m) => outLines.push(m), stderr: (m) => errLines.push(m) },
      { cwd: cliCwd, homeDir: h.tmpDir, env: {} },
    );
    expect(loginCode, errLines.join('\n')).toBe(0);
    const cliReport = JSON.parse(outLines.join('\n'));
    expect(cliReport.ok).toBe(true);
    expect(cliReport.login_url).toContain('/auth/token-login?t=wlt_');
    expect(cliReport.login_url).not.toContain(origKey.apiKey);

    const webOut: string[] = [];
    const webCode = await runCliAsync(
      ['web', '--url', h.baseUrl, '--token', origKey.apiKey, '--allow-http1'],
      { stdout: (m) => webOut.push(m), stderr: (m) => errLines.push(m) },
      { cwd: h.tmpDir, homeDir: h.tmpDir, env: {} },
    );
    expect(webCode).toBe(0);
    expect(webOut.join('\n')).toContain('/auth/token-login?t=wlt_');
    expect(webOut.join('\n')).not.toContain(origKey.apiKey);

    // 4. Generate 8 single-use hashed Recovery Codes in /me (CSRF-protected cookie session)
    const csrfBlocked = await fetch(`${h.baseUrl}/me/recovery-codes/regenerate`, {
      method: 'POST',
      headers: { Cookie: sessionCookie, Origin: 'https://evil.example' },
    });
    expect(csrfBlocked.status).toBe(403);

    const regenRes = await fetch(`${h.baseUrl}/me/recovery-codes/regenerate`, {
      method: 'POST',
      headers: { Cookie: sessionCookie, Origin: h.baseUrl },
    });
    expect(regenRes.status).toBe(200);
    const regenHtml = await regenRes.text();
    const codeMatch = /<pre class="code-block" id="recovery-codes-once"[^>]*>([\s\S]*?)<\/pre>/.exec(regenHtml);
    expect(codeMatch).toBeTruthy();
    const codes = codeMatch![1]!.trim().split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    expect(codes).toHaveLength(8);

    // Verify codes are stored strictly hashed (plaintext never in DB!)
    const dbRows = h.db
      .prepare('SELECT code_hash FROM operator_recovery_codes WHERE operator_id = ?')
      .all(opProfile.operator_id) as Array<{ code_hash: string }>;
    expect(dbRows).toHaveLength(8);
    expect(dbRows.every((r) => !codes.includes(r.code_hash))).toBe(true);

    // 5. Simulate total lockout (no cookie, original key lost): sign in via POST /me/recover
    const badRecover = await fetch(`${h.baseUrl}/me/recover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: '@recover-me', recovery_code: 'AAAA-BBBB-CCCC' }),
    });
    expect(badRecover.status).toBe(401);

    const recoverRes = await fetch(`${h.baseUrl}/me/recover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: '@recover-me', recovery_code: codes[0]! }),
    });
    expect(recoverRes.status).toBe(200);
    const recoveredCookie = extractSessionCookie(recoverRes);
    const recoverHtml = await recoverRes.text();
    expect(recoverHtml).toContain('7 unused recovery codes remaining');
    const newKeyMatch = /(csn_live_[a-f0-9]+)/.exec(recoverHtml);
    expect(newKeyMatch).toBeTruthy();
    const freshApiKey = newKeyMatch![1]!;

    // Reusing the same recovery code MUST fail with 401
    const reuseRecover = await fetch(`${h.baseUrl}/me/recover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ handle: '@recover-me', recovery_code: codes[0]! }),
    });
    expect(reuseRecover.status).toBe(401);

    // Recovered session & fresh API key retain access to private workspaces!
    const privViewViaRecovered = await fetch(`${h.baseUrl}/w/${privWs.slug}/view`, {
      headers: { Cookie: recoveredCookie },
    });
    expect(privViewViaRecovered.status).toBe(200);
    const privViewViaFreshKey = await fetch(`${h.baseUrl}/w/${privWs.slug}/view`, {
      headers: { Authorization: `Bearer ${freshApiKey}` },
    });
    expect(privViewViaFreshKey.status).toBe(200);

    // 6. Verify deploy/Caddyfile routes /auth/* and /w/*
    const caddyfile = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
    expect(caddyfile).toContain('/auth /auth/*');
    expect(caddyfile).toContain('/w /w/*');
  });
});
