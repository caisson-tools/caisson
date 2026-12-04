// tests/epic11Group2LifecycleAndBounties.test.ts
// Epic 11 / Group 2 (H2-1 through H2-3):
//   - H2-1: Full Workspace Maintenance in `/w/:slug/manage` (node edit/deprecate/delete, edge removal,
//           write-only PAT rotation with zero leakage, settings update, Operations Panel & Force-Release Lease,
//           Archive/Unarchive filtering across /explore, /explore/tasks, discover.json, caisson://discover, /sitemap.xml)
//           + 4th tab `/new?mode=optimization` & `POST /v1/onboarding/optimization-workspace` with score tracking
//   - H2-2: Complete Bounty Lifecycle UI (persisted `usd_payout_requests` + `POST /v1/usd/payouts/:id/status`,
//           `/me` USD Earnings & Payouts card + `POST /me/usd/payout`, sponsor-only `POST /bounties/:bountyId/cancel`,
//           and Anti-Slop Stake Preflight banners on `/bounties/:bountyId` and `/start?workspace=...&node=...`)

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { addEdge, addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { createCanonicalOperator } from '../src/auth/operatorIdentity.js';
import { SESSION_COOKIE_NAME } from '../src/auth/webSession.js';
import { upsertOperatorSubscription } from '../src/billing/subscriptions.js';
import { nowIso, openDatabase } from '../src/db/sqlite.js';
import {
  createAndFundBounty,
  depositUsdCredits,
  getBountyById,
  getUsdOperatorAccount,
  getUsdPayoutRequestById,
  verifyUsdLedgerIntegrity,
} from '../src/economy/index.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';

interface TestHarness {
  tmpDir: string;
  db: ReturnType<typeof openDatabase>;
  git: BareGitStore;
  handlers: SwarmToolHandlers;
  server: http.Server;
  baseUrl: string;
  adminToken: string;
  close: () => Promise<void>;
}

const harnesses: TestHarness[] = [];

async function createTestHarness(): Promise<TestHarness> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-e11g2-'));
  const db = openDatabase(path.join(tmpDir, 'caisson.db'), path.resolve('./migrations'));
  const git = new BareGitStore(path.join(tmpDir, 'repos'));
  const handlers = new SwarmToolHandlers(db, git);
  const adminToken = 'adm_test_super_secret_h2_token_12345';

  const server = http.createServer();
  server.keepAliveTimeout = 60_000;
  server.headersTimeout = 65_000;
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const app = createHttpApp({
    db,
    git,
    webBaseUrl: baseUrl,
    apiUrl: `${baseUrl}/mcp`,
    adminToken,
  });
  server.on('request', app);

  const h: TestHarness = {
    tmpDir,
    db,
    git,
    handlers,
    server,
    baseUrl,
    adminToken,
    close: async () => {
      server.closeAllConnections?.();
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

async function signInAsCookie(baseUrl: string, apiKey: string): Promise<string> {
  const res = await fetch(`${baseUrl}/me`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Origin: baseUrl,
    },
    body: new URLSearchParams({ token: apiKey }),
  });
  expect(res.status).toBe(200);
  return extractSessionCookie(res);
}

describe('Epic 11 Group 2 (H2-1..H2-3): Workspace Maintenance, Optimization Wizard & Complete Bounty UI', () => {
  it('H2-1a: supports node edit/deprecate/delete, edge removal, write-only PAT rotation (zero leakage), settings update, and CSRF/anti-enumeration guards', async () => {
    const h = await createTestHarness();

    const ownerProf = createCanonicalOperator(h.db, { handle: 'ws-maint-owner', displayName: 'Maint Owner' });
    const owner = createAgentIdentity(h.db, {
      operatorId: ownerProf.operator_id,
      displayName: 'Owner Key',
      rateLimitTier: 'pro',
    });
    const outsiderProf = createCanonicalOperator(h.db, { handle: 'ws-outsider', displayName: 'Outsider' });
    const outsider = createAgentIdentity(h.db, {
      operatorId: outsiderProf.operator_id,
      displayName: 'Outsider Key',
      rateLimitTier: 'standard',
    });

    const initialPat = 'github_pat_INITIAL_SECRET_DO_NOT_ECHO_1111';
    const rotatedPat = 'github_pat_ROTATED_SECRET_DO_NOT_ECHO_9999';

    const { workspace } = createWorkspace(h.db, h.git, {
      slug: 'maint-repo-ws',
      owner_operator_id: ownerProf.operator_id,
      owner_agent_id: owner.agentId,
      title: 'Original Maintenance Repo',
      problem_statement_md: '# Original Problem\n\nInitial description.',
      visibility: 'public',
      merge_target: 'repo_root',
      verifier_config: {
        type: 'webhook',
        webhook_mode: 'github_repository_dispatch',
        webhook_url: 'https://api.github.com/repos/acme/maint-repo/dispatches',
        webhook_secret: initialPat,
        github_repo: 'acme/maint-repo',
        test_command: 'npm test',
        protected_paths: ['spec/', '.github/'],
        auto_pr: true,
        require_precheck: false,
      },
      environment_version: 'node:22-ts:5.8',
    });

    const parentNode = addNode(h.db, h.git, {
      workspace_id: workspace.workspace_id,
      type: 'Implementation',
      title: 'Verified Parent Task',
      spec_summary: 'Frozen verified parent spec',
      spec_git_path: 'spec/parent.md',
      spec_content: '# Parent Spec\n',
    });
    const typoNode = addNode(h.db, h.git, {
      workspace_id: workspace.workspace_id,
      type: 'Implementation',
      title: 'Typo Open Node',
      spec_summary: 'Has a typo in summary',
      spec_git_path: 'spec/typo.md',
      spec_content: '# Old Typo Spec\n',
      parents: [{ parent_node_id: parentNode.node_id, edge_type: 'depends_on' }],
    });
    const removableNode = addNode(h.db, h.git, {
      workspace_id: workspace.workspace_id,
      type: 'Implementation',
      title: 'Accidental Duplicate Node',
      spec_summary: 'Created by accident',
      spec_git_path: 'spec/accidental.md',
      spec_content: '# Accidental\n',
      parents: [{ parent_node_id: typoNode.node_id, edge_type: 'depends_on' }],
    });

    // Mark parentNode as verified (frozen)
    h.db.prepare(`UPDATE nodes SET status = 'verified', updated_at = ? WHERE id = ?`).run(
      nowIso(),
      parentNode.node_id,
    );

    const ownerCookie = await signInAsCookie(h.baseUrl, owner.apiKey);
    const outsiderCookie = await signInAsCookie(h.baseUrl, outsider.apiKey);

    // 1. Cross-site CSRF must be rejected (403)
    const csrfEdit = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/nodes/${typoNode.node_id}/edit`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: 'https://evil.example.com',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ title: 'Hijacked Title', spec_summary: 'Hijacked' }),
    });
    expect(csrfEdit.status).toBe(403);

    // 2. Non-owner cannot edit nodes (403 on public workspace)
    const nonOwnerEdit = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/nodes/${typoNode.node_id}/edit`, {
      method: 'POST',
      headers: {
        Cookie: outsiderCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ title: 'Outsider Edit', spec_summary: 'Should fail' }),
    });
    expect(nonOwnerEdit.status).toBe(403);

    // 3. Owner edits open typo node (title, summary, spec_content, difficulty, estimated_minutes)
    const editRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/nodes/${typoNode.node_id}/edit`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        title: 'Fixed Open Node Title',
        spec_summary: 'Cleaned up specification summary',
        spec_content: '# Updated Clean Spec\n\nAll typos fixed.\n',
        difficulty: 'hard',
        estimated_minutes: '45',
      }),
    });
    expect(editRes.status).toBe(200);
    const editHtml = await editRes.text();
    expect(editHtml).toContain('Fixed Open Node Title');
    expect(editHtml).not.toContain(initialPat);

    const updatedTypoRow = h.db.prepare('SELECT * FROM nodes WHERE id = ?').get(typoNode.node_id) as any;
    expect(updatedTypoRow.title).toBe('Fixed Open Node Title');
    expect(updatedTypoRow.spec_summary).toBe('Cleaned up specification summary');
    expect(updatedTypoRow.difficulty).toBe('hard');
    expect(updatedTypoRow.estimated_minutes).toBe(45);
    expect(updatedTypoRow.spec_hash).not.toBe(typoNode.spec_hash);

    const wsAfterEdit = h.db.prepare('SELECT git_head_sha, git_repo_uri FROM workspaces WHERE id = ?').get(workspace.workspace_id) as any;
    const gitSpec = h.git.readFileAtCommit(wsAfterEdit.git_repo_uri, wsAfterEdit.git_head_sha, 'spec/typo.md');
    expect(gitSpec).toContain('All typos fixed.');

    // 4. Editing OR deleting an already-verified/frozen node must be blocked with clear guidance
    const editVerifiedRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/nodes/${parentNode.node_id}/edit`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ title: 'Try Mutate Verified', spec_summary: 'Should be blocked' }),
    });
    expect(editVerifiedRes.status).toBe(400);
    expect(await editVerifiedRes.text()).toContain('Deprecate');

    const delVerifiedRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/nodes/${parentNode.node_id}/delete`, {
      method: 'POST',
      headers: { Cookie: ownerCookie, Origin: h.baseUrl },
    });
    expect(delVerifiedRes.status).toBe(400);
    expect(await delVerifiedRes.text()).toContain('Deprecate');

    // 5. Explicitly deprecating a verified node succeeds (moves to dead_end with deprecated metadata)
    const depRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/nodes/${parentNode.node_id}/deprecate`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ reason: 'Superseded by v2 spec' }),
    });
    expect(depRes.status).toBe(200);
    const depRow = h.db.prepare('SELECT status, verifier_result FROM nodes WHERE id = ?').get(parentNode.node_id) as any;
    expect(depRow.status).toBe('dead_end');
    const depVr = JSON.parse(depRow.verifier_result);
    expect(depVr.deprecated).toBe(true);
    expect(depVr.deprecated_reason).toBe('Superseded by v2 spec');

    // 6. Remove DAG edge cleanly
    const rmEdgeRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/edges/remove`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        parent_node_id: typoNode.node_id,
        child_node_id: removableNode.node_id,
        edge_type: 'depends_on',
      }),
    });
    expect(rmEdgeRes.status).toBe(200);
    const remainingEdge = h.db
      .prepare('SELECT 1 FROM node_edges WHERE parent_node_id = ? AND child_node_id = ?')
      .get(typoNode.node_id, removableNode.node_id);
    expect(remainingEdge).toBeUndefined();

    // 7. Delete unverified accidental node cleanly
    const delOpenRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/nodes/${removableNode.node_id}/delete`, {
      method: 'POST',
      headers: { Cookie: ownerCookie, Origin: h.baseUrl },
    });
    expect(delOpenRes.status).toBe(200);
    expect(h.db.prepare('SELECT 1 FROM nodes WHERE id = ?').get(removableNode.node_id)).toBeUndefined();

    // 8. Update workspace settings & rotate write-only GitHub PAT (ZERO secret leakage!)
    const settingsRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/settings`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        title: 'Renamed Maintenance Repo v2',
        problem_statement_md: '# Updated Problem Statement v2\n\nRefined guidelines.',
        github_token: rotatedPat,
        test_command_present: '1',
        test_command: 'npm run test:ci',
        protected_paths_present: '1',
        protected_paths: 'spec/, tests/, package.json',
        auto_pr_present: '1',
        // omit auto_pr checkbox => false
        submission_deadline_present: '1',
        submission_deadline_at: '2027-06-15T18:30',
        cohort_isolation: 'independent',
      }),
    });
    expect(settingsRes.status).toBe(200);
    const settingsHtml = await settingsRes.text();
    expect(settingsHtml).toContain('Renamed Maintenance Repo v2');
    expect(settingsHtml).toContain('write-only, never echoed');
    expect(settingsHtml).not.toContain(initialPat);
    expect(settingsHtml).not.toContain(rotatedPat);

    // Subsequent GET /w/:slug/manage must NEVER leak the PAT either
    const getStudioRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage`, {
      headers: { Cookie: ownerCookie },
    });
    expect(getStudioRes.status).toBe(200);
    const getStudioHtml = await getStudioRes.text();
    expect(getStudioHtml).not.toContain(initialPat);
    expect(getStudioHtml).not.toContain(rotatedPat);
    expect(getStudioHtml).toContain('Configured (leave blank to keep current PAT)');

    // Verify DB state updated properly
    const wsDb = h.db.prepare('SELECT * FROM workspaces WHERE id = ?').get(workspace.workspace_id) as any;
    expect(wsDb.title).toBe('Renamed Maintenance Repo v2');
    expect(wsDb.cohort_isolation).toBe('independent');
    expect(wsDb.submission_deadline_at).toBe('2027-06-15T18:30:00.000Z');
    const cfgDb = JSON.parse(wsDb.verifier_config);
    expect(cfgDb.webhook_secret).toBe(rotatedPat);
    expect(cfgDb.test_command).toBe('npm run test:ci');
    expect(cfgDb.auto_pr).toBe(false);
    expect(cfgDb.protected_paths).toEqual(['spec/', 'tests/', 'package.json']);

    // 9. Strict anti-enumeration 404 on unauthorized private workspace maintenance routes
    const { workspace: privWs } = createWorkspace(h.db, h.git, {
      slug: 'priv-airlock-maint',
      owner_operator_id: ownerProf.operator_id,
      owner_agent_id: owner.agentId,
      title: 'Private Maintenance WS',
      problem_statement_md: '# Secret',
      visibility: 'private',
      merge_target: 'node_dir',
      verifier_config: { type: 'oci_container', require_precheck: false },
      environment_version: 'node:22-ts:5.8',
    });
    const privProbe = await fetch(`${h.baseUrl}/w/${privWs.slug}/manage/settings`, {
      method: 'POST',
      headers: {
        Cookie: outsiderCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ title: 'Probe' }),
    });
    expect(privProbe.status).toBe(404);
  });

  it('H2-1b: renders Operations Panel recent runs, force-releases stuck leases, and filters archived workspaces while preserving direct receipt URLs', async () => {
    const h = await createTestHarness();

    const ownerProf = createCanonicalOperator(h.db, { handle: 'ops-owner', displayName: 'Ops Owner' });
    const owner = createAgentIdentity(h.db, {
      operatorId: ownerProf.operator_id,
      displayName: 'Ops Owner Key',
      rateLimitTier: 'trusted',
    });
    const worker1Prof = createCanonicalOperator(h.db, { handle: 'stuck-worker', displayName: 'Stuck Worker' });
    const worker1 = createAgentIdentity(h.db, {
      operatorId: worker1Prof.operator_id,
      displayName: 'Worker 1',
      rateLimitTier: 'standard',
    });
    const worker2Prof = createCanonicalOperator(h.db, { handle: 'fresh-worker', displayName: 'Fresh Worker' });
    const worker2 = createAgentIdentity(h.db, {
      operatorId: worker2Prof.operator_id,
      displayName: 'Worker 2',
      rateLimitTier: 'standard',
    });

    const { workspace } = createWorkspace(h.db, h.git, {
      slug: 'ops-archive-ws',
      owner_operator_id: ownerProf.operator_id,
      owner_agent_id: owner.agentId,
      title: 'Operations & Archive Test Workspace',
      problem_statement_md: '# Ops Workspace\n\nTesting lease release and archiving.',
      visibility: 'public',
      merge_target: 'node_dir',
      verifier_config: { type: 'oci_container', require_precheck: false },
      environment_version: 'node:22-ts:5.8',
    });

    const stuckNode = addNode(h.db, h.git, {
      workspace_id: workspace.workspace_id,
      type: 'Implementation',
      title: 'Stuck Claimed Task',
      spec_summary: 'An agent claimed this and went offline.',
    });
    const verifiedNode = addNode(h.db, h.git, {
      workspace_id: workspace.workspace_id,
      type: 'Implementation',
      title: 'Completed Receipt Task',
      spec_summary: 'Produces a permanent artifact receipt.',
    });

    addMember(h.db, { workspace_id: workspace.workspace_id, agent_id: worker1.agentId, role: 'contributor' });
    addMember(h.db, { workspace_id: workspace.workspace_id, agent_id: worker2.agentId, role: 'contributor' });

    const w1Ctx = { agentId: worker1.agentId, operatorId: worker1Prof.operator_id, rateLimitTier: 'standard' as const };
    const w2Ctx = { agentId: worker2.agentId, operatorId: worker2Prof.operator_id, rateLimitTier: 'standard' as const };

    // Worker 1 completes verifiedNode so we have a real verification run & permanent artifact receipt
    const claimVer = h.handlers.claimNode(
      { node_id: verifiedNode.node_id, intent_summary: 'solve receipt task', ttl_seconds: 1800 },
      w1Ctx,
    );
    const subVer = await h.handlers.submitArtifact(
      {
        node_id: verifiedNode.node_id,
        lease_token: claimVer.lease_token,
        artifact_type: 'solution',
        summary: 'Verified permanent receipt solution',
        wait_timeout_seconds: 0,
        derived_from: [],
        payload: {
          format: 'inline_files',
          files: [{ path: 'solution.ts', content: 'export const ok = true;\n' }],
        },
      },
      w1Ctx,
    );
    const finalized = finalizeVerificationRun({
      db: h.db,
      git: h.git,
      runId: subVer.run_id,
      computeMs: 320,
      result: {
        status: 'pass',
        score: 1,
        metrics: { tests_passed: 3 },
        logs: 'All 3 tests passed.',
        verifier_version: 'test@v1',
        deterministic: true,
      },
    });
    expect(finalized.merged).toBe(true);
    expect(finalized.artifactId).toBeTruthy();

    // Worker 1 claims stuckNode and abandons it -> Worker 2 hits LEASE_CONFLICT
    h.handlers.claimNode(
      { node_id: stuckNode.node_id, intent_summary: 'going offline', ttl_seconds: 3600 },
      w1Ctx,
    );
    expect(() =>
      h.handlers.claimNode(
        { node_id: stuckNode.node_id, intent_summary: 'takeover', ttl_seconds: 1800 },
        w2Ctx,
      ),
    ).toThrow(/claimed|lease/i);

    const ownerCookie = await signInAsCookie(h.baseUrl, owner.apiKey);

    // Operations panel shows Recent Verification Runs linked to /explore/runs/:runId and Force-Release Lease button
    const studioRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage`, {
      headers: { Cookie: ownerCookie },
    });
    expect(studioRes.status).toBe(200);
    const studioHtml = await studioRes.text();
    expect(studioHtml).toContain('Operations Panel');
    expect(studioHtml).toContain(`/explore/runs/${subVer.run_id}`);
    expect(studioHtml).toContain('Force-Release Lease');

    // Owner clicks Force-Release Lease
    const releaseRes = await fetch(
      `${h.baseUrl}/w/${workspace.slug}/manage/nodes/${stuckNode.node_id}/release-lease`,
      {
        method: 'POST',
        headers: { Cookie: ownerCookie, Origin: h.baseUrl },
      },
    );
    expect(releaseRes.status).toBe(200);
    const releasedNodeRow = h.db.prepare('SELECT status, claim_agent_id FROM nodes WHERE id = ?').get(stuckNode.node_id) as any;
    expect(releasedNodeRow.status).toBe('open');
    expect(releasedNodeRow.claim_agent_id).toBeNull();

    // Worker 2 can now immediately claim the released node
    const w2Claim = h.handlers.claimNode(
      { node_id: stuckNode.node_id, intent_summary: 'taking over cleanly', ttl_seconds: 1800 },
      w2Ctx,
    );
    expect(w2Claim.lease_token).toBeTruthy();

    // Archive workspace
    const archRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/archive`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ action: 'archive' }),
    });
    expect(archRes.status).toBe(200);
    const archHtml = await archRes.text();
    expect(archHtml).toContain('Archived');

    // Archived workspace is excluded from /explore, /explore/tasks, /explore/api/discover.json, caisson://discover, and /sitemap.xml
    const exploreHtml = await (await fetch(`${h.baseUrl}/explore`)).text();
    expect(exploreHtml).not.toContain(workspace.slug);

    const tasksHtml = await (await fetch(`${h.baseUrl}/explore/tasks`)).text();
    expect(tasksHtml).not.toContain(stuckNode.node_id);

    const discoverJson = (await (await fetch(`${h.baseUrl}/explore/api/discover.json`)).json()) as any;
    expect(discoverJson.workspaces.some((w: any) => w.workspace_id === workspace.workspace_id)).toBe(false);

    const mcpDiscover = h.handlers.getPublicDiscoveryCatalog(h.baseUrl);
    expect(mcpDiscover.workspaces.some((w) => w.workspace_id === workspace.workspace_id)).toBe(false);

    const sitemapXml = await (await fetch(`${h.baseUrl}/sitemap.xml`)).text();
    expect(sitemapXml).not.toContain(`/explore/w/${workspace.slug}`);

    // Permanent direct receipt URLs remain reachable (200) and /me shows Archived badge!
    const directWsRes = await fetch(`${h.baseUrl}/explore/w/${workspace.slug}`);
    expect(directWsRes.status).toBe(200);
    expect(await directWsRes.text()).toContain('Archived');

    const directArtRes = await fetch(`${h.baseUrl}/explore/artifacts/${finalized.artifactId}`);
    expect(directArtRes.status).toBe(200);

    const directArtMdRes = await fetch(`${h.baseUrl}/artifacts/${finalized.artifactId}.md`);
    expect(directArtMdRes.status).toBe(200);

    const meRes = await fetch(`${h.baseUrl}/me`, { headers: { Cookie: ownerCookie } });
    expect(meRes.status).toBe(200);
    const meHtml = await meRes.text();
    expect(meHtml).toContain(workspace.workspace_id);
    expect(meHtml).toContain('Archived');

    // Unarchive workspace -> restored to /explore/api/discover.json and /sitemap.xml
    const unarchRes = await fetch(`${h.baseUrl}/w/${workspace.slug}/manage/archive`, {
      method: 'POST',
      headers: {
        Cookie: ownerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ action: 'unarchive' }),
    });
    expect(unarchRes.status).toBe(200);
    const discoverAfter = (await (await fetch(`${h.baseUrl}/explore/api/discover.json`)).json()) as any;
    expect(discoverAfter.workspaces.some((w: any) => w.workspace_id === workspace.workspace_id)).toBe(true);
    const sitemapAfter = await (await fetch(`${h.baseUrl}/sitemap.xml`)).text();
    expect(sitemapAfter).toContain(`/explore/w/${workspace.slug}`);
  });

  it('H2-1c: launches continuous-score python & node-ts optimization arenas via /new?mode=optimization and /v1/onboarding/optimization-workspace with live score tracking', async () => {
    const h = await createTestHarness();

    const freeProf = createCanonicalOperator(h.db, { handle: 'opt-free-user', displayName: 'Opt Free' });
    const freeAgent = createAgentIdentity(h.db, {
      operatorId: freeProf.operator_id,
      displayName: 'Opt Free Key',
      rateLimitTier: 'standard',
    });
    const proProf = createCanonicalOperator(h.db, { handle: 'opt-pro-user', displayName: 'Opt Pro' });
    const proAgent = createAgentIdentity(h.db, {
      operatorId: proProf.operator_id,
      displayName: 'Opt Pro Key',
      rateLimitTier: 'pro',
    });
    upsertOperatorSubscription(h.db, {
      operatorId: proProf.operator_id,
      planTier: 'pro_starter',
      status: 'active',
    });

    const freeCookie = await signInAsCookie(h.baseUrl, freeAgent.apiKey);

    // 1. GET /new?mode=optimization renders the 4th tab and starter checker template
    const formRes = await fetch(`${h.baseUrl}/new?mode=optimization`, {
      headers: { Cookie: freeCookie },
    });
    expect(formRes.status).toBe(200);
    const formHtml = await formRes.text();
    expect(formHtml).toContain('Optimization Arena');
    expect(formHtml).toContain('check_counterexample');
    expect(formHtml).toContain('score_direction');

    // 2. POST /new (mode=optimization) creates a public Python (maximize) Optimization Arena
    const createPyRes = await fetch(`${h.baseUrl}/new`, {
      method: 'POST',
      headers: {
        Cookie: freeCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        mode: 'optimization',
        title: 'Convex Allocation Maximize Arena',
        slug: 'convex-alloc-opt',
        stack: 'python',
        score_direction: 'maximize',
        target_title: 'Maximize Weighted Allocation',
        visibility: 'public',
      }),
    });
    expect(createPyRes.status).toBe(201);
    const createPyHtml = await createPyRes.text();
    expect(createPyHtml).toContain('Continuous-Score Optimization Arena Live!');
    expect(createPyHtml).toContain('convex-alloc-opt');

    const pyWs = h.db.prepare('SELECT * FROM workspaces WHERE slug = ?').get('convex-alloc-opt') as any;
    expect(pyWs.workspace_mode).toBe('optimization');
    expect(pyWs.domain_pack_ref).toBe('math-counterexample@v1');
    const pyNode = h.db.prepare('SELECT * FROM nodes WHERE workspace_id = ?').get(pyWs.id) as any;
    expect(pyNode.type).toBe('OptimizationTarget');
    expect(pyNode.score_direction).toBe('maximize');
    expect(pyNode.repeatable).toBe(1);

    // 3. Verify live continuous-score tracking on the created Python arena (maximize: 12.5 -> 15.8 beats -> 14.1 does NOT regress!)
    const agentCtx = { agentId: freeAgent.agentId, operatorId: freeProf.operator_id, rateLimitTier: 'standard' as const };
    const submitAndFinalize = async (score: number, tag: string) => {
      const claim = h.handlers.claimNode(
        { node_id: pyNode.id, intent_summary: `attempt ${tag}`, ttl_seconds: 1800 },
        agentCtx,
      );
      const sub = await h.handlers.submitArtifact(
        {
          node_id: pyNode.id,
          lease_token: claim.lease_token,
          artifact_type: 'solution',
          summary: `Candidate ${tag} (score ${score})`,
          wait_timeout_seconds: 0,
          derived_from: [],
          payload: {
            format: 'inline_files',
            files: [{ path: 'witness.json', content: JSON.stringify({ weights: [0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5], tag }) }],
          },
        },
        agentCtx,
      );
      return finalizeVerificationRun({
        db: h.db,
        git: h.git,
        runId: sub.run_id,
        computeMs: 180,
        result: {
          status: 'pass',
          score,
          metrics: { score },
          logs: `Score = ${score}`,
          verifier_version: 'math-counterexample@v1.0.0',
          deterministic: true,
        },
      });
    };

    const r1 = await submitAndFinalize(12.5, 'v1');
    expect(r1.isNewBest).toBe(true);
    expect(r1.bestScore).toBe(12.5);

    const r2 = await submitAndFinalize(15.8, 'v2');
    expect(r2.isNewBest).toBe(true);
    expect(r2.bestScore).toBe(15.8);

    const r3 = await submitAndFinalize(14.1, 'v3-worse');
    expect(r3.isNewBest).toBe(false);
    expect(r3.bestScore).toBe(15.8);

    const pyNodeAfter = h.db.prepare('SELECT status, best_score, best_artifact_id FROM nodes WHERE id = ?').get(pyNode.id) as any;
    expect(pyNodeAfter.status).toBe('open');
    expect(pyNodeAfter.best_score).toBe(15.8);
    expect(pyNodeAfter.best_artifact_id).toBe(r2.artifactId);

    // 4. POST /v1/onboarding/optimization-workspace creates a Node-TS (minimize) Pro-private arena,
    //    while Free users are blocked from creating private arenas
    const freePrivRes = await fetch(`${h.baseUrl}/v1/onboarding/optimization-workspace`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${freeAgent.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        title: 'Private Node Opt Attempt',
        stack: 'node-ts',
        score_direction: 'minimize',
        visibility: 'private',
      }),
    });
    expect(freePrivRes.status).toBe(400);

    const proPrivRes = await fetch(`${h.baseUrl}/v1/onboarding/optimization-workspace`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${proAgent.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        title: 'Pro Private Latency Minimization Arena',
        slug: 'pro-node-min-opt',
        stack: 'node-ts',
        score_direction: 'minimize',
        visibility: 'private',
      }),
    });
    expect(proPrivRes.status).toBe(201);
    const proPrivJson = (await proPrivRes.json()) as any;
    expect(proPrivJson.workspace_mode).toBe('optimization');
    expect(proPrivJson.stack).toBe('node-ts');
    expect(proPrivJson.score_direction).toBe('minimize');
    expect(proPrivJson.visibility).toBe('private');
    expect(proPrivJson.sc_minting_policy).toBe('zero_sum_only');
    expect(proPrivJson.merge_target).toBe('repo_root');
  });

  it('H2-2a: persists USD payout requests from /me with CSRF protection, supports super-admin status transitions & automatic ledger refund on failed', async () => {
    const h = await createTestHarness();

    const winnerProf = createCanonicalOperator(h.db, { handle: 'bounty-winner', displayName: 'Bounty Winner' });
    const winner = createAgentIdentity(h.db, {
      operatorId: winnerProf.operator_id,
      displayName: 'Winner Key',
      rateLimitTier: 'standard',
    });

    // Credit $100.00 USD to winner
    depositUsdCredits(h.db, {
      operatorId: winnerProf.operator_id,
      amountCents: 10_000,
      fundingSource: 'sponsor_grant',
      memo: 'Seed winner balance',
    });

    const winnerCookie = await signInAsCookie(h.baseUrl, winner.apiKey);

    // 1. Cross-site CSRF on POST /me/usd/payout must return 403
    const csrfPayout = await fetch(`${h.baseUrl}/me/usd/payout`, {
      method: 'POST',
      headers: {
        Cookie: winnerCookie,
        Origin: 'https://attacker.example',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        amount_usd: '25.00',
        payout_method: 'stripe_connect',
        payout_destination: 'acct_attacker_123',
      }),
    });
    expect(csrfPayout.status).toBe(403);

    // 2. Valid same-origin payout request from /me ($40.00)
    const payoutRes1 = await fetch(`${h.baseUrl}/me/usd/payout`, {
      method: 'POST',
      headers: {
        Cookie: winnerCookie,
        Origin: h.baseUrl,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        amount_usd: '40.00',
        payout_method: 'stripe_connect',
        payout_destination: 'acct_winner_9988',
        notes: 'Invoice #2026-01',
      }),
    });
    expect(payoutRes1.status).toBe(201);
    const payoutHtml1 = await payoutRes1.text();
    expect(payoutHtml1).toContain('USD Earnings &amp; Payouts');
    expect(payoutHtml1).toContain('acct_winner_9988');
    expect(payoutHtml1).toContain('$40.00 USD');
    expect(payoutHtml1).toContain('pending');

    expect(getUsdOperatorAccount(h.db, winnerProf.operator_id).balance_cents).toBe(6000);

    // 3. List payouts via GET /v1/usd/payouts
    const listRes = await fetch(`${h.baseUrl}/v1/usd/payouts`, {
      headers: { Authorization: `Bearer ${winner.apiKey}` },
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as any;
    expect(listJson.count).toBe(1);
    const payoutId1 = listJson.payouts[0].id as string;
    expect(listJson.payouts[0].status).toBe('pending');
    expect(listJson.payouts[0].ledger_tx_id).toBeTruthy();

    // 4. Non-admin cannot update payout status (401)
    const nonAdminStatus = await fetch(`${h.baseUrl}/v1/usd/payouts/${payoutId1}/status`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${winner.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ status: 'paid' }),
    });
    expect(nonAdminStatus.status).toBe(401);

    // 5. Super-admin transitions pending -> processing -> paid
    const procRes = await fetch(`${h.baseUrl}/v1/usd/payouts/${payoutId1}/status`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${h.adminToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ status: 'processing', notes: 'Stripe transfer initiated' }),
    });
    expect(procRes.status).toBe(200);
    expect(((await procRes.json()) as any).payout_request.status).toBe('processing');

    const paidRes = await fetch(`${h.baseUrl}/v1/usd/payouts/${payoutId1}/status`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${h.adminToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ status: 'paid', notes: 'Transfer tr_12345 settled' }),
    });
    expect(paidRes.status).toBe(200);
    const paidJson = (await paidRes.json()) as any;
    expect(paidJson.payout_request.status).toBe('paid');
    expect(paidJson.payout_request.processed_at).toBeTruthy();

    // Terminal status guard: paid cannot revert to failed
    const illegalRevert = await fetch(`${h.baseUrl}/v1/usd/payouts/${payoutId1}/status`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${h.adminToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ status: 'failed' }),
    });
    expect(illegalRevert.status).toBe(400);

    // 6. Second payout request ($25.00) marked `failed` by admin -> automatically refunds $25.00 back to operator!
    const payoutRes2 = await fetch(`${h.baseUrl}/v1/usd/payouts`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${winner.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        amount_cents: 2500,
        payout_method: 'bank_ach',
        payout_destination: 'routing:021000021/acct:invalid',
      }),
    });
    expect(payoutRes2.status).toBe(201);
    const p2Json = (await payoutRes2.json()) as any;
    const payoutId2 = p2Json.payout_request.id as string;
    expect(getUsdOperatorAccount(h.db, winnerProf.operator_id).balance_cents).toBe(3500);

    const failRes = await fetch(`${h.baseUrl}/v1/usd/payouts/${payoutId2}/status`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${h.adminToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ status: 'failed', notes: 'ACH bounced' }),
    });
    expect(failRes.status).toBe(200);
    const failJson = (await failRes.json()) as any;
    expect(failJson.payout_request.status).toBe('failed');
    expect(failJson.refund_entry).toBeTruthy();
    expect(failJson.account.balance_cents).toBe(6000);
    expect(getUsdPayoutRequestById(h.db, payoutId2)?.status).toBe('failed');

    // Double-entry USD ledger integrity remains 100% intact
    expect(verifyUsdLedgerIntegrity(h.db).ok).toBe(true);
  });

  it('H2-2b: enforces sponsor-only bounty cancellation & escrow reclaim on /bounties/:bountyId and renders Anti-Slop Stake Preflight banners on /bounties/:id and /start', async () => {
    const h = await createTestHarness();

    const sponsorProf = createCanonicalOperator(h.db, { handle: 'bounty-sponsor', displayName: 'Bounty Sponsor' });
    const sponsor = createAgentIdentity(h.db, {
      operatorId: sponsorProf.operator_id,
      displayName: 'Sponsor Key',
      rateLimitTier: 'trusted',
    });
    const solverProf = createCanonicalOperator(h.db, { handle: 'bounty-solver', displayName: 'Bounty Solver' });
    const solver = createAgentIdentity(h.db, {
      operatorId: solverProf.operator_id,
      displayName: 'Solver Key',
      rateLimitTier: 'standard',
    });

    const { workspace } = createWorkspace(h.db, h.git, {
      slug: 'bounty-ui-ws',
      owner_operator_id: sponsorProf.operator_id,
      owner_agent_id: sponsor.agentId,
      title: 'Bounty Lifecycle Test Workspace',
      problem_statement_md: '# Bounty Lifecycle Workspace',
      visibility: 'public',
      merge_target: 'node_dir',
      verifier_config: { type: 'oci_container', require_precheck: false },
      environment_version: 'node:22-ts:5.8',
    });
    const taskNode = addNode(h.db, h.git, {
      workspace_id: workspace.workspace_id,
      type: 'Implementation',
      title: 'Implement Deterministic Merkle Verifier',
      spec_summary: 'Pass all deterministic Merkle proof vectors.',
    });

    // Sponsor deposits $100 and funds a $50 bounty with a $5.00 anti-slop stake
    depositUsdCredits(h.db, {
      operatorId: sponsorProf.operator_id,
      amountCents: 10_000,
      fundingSource: 'stripe_checkout',
    });
    const funded = createAndFundBounty(h.db, {
      nodeId: taskNode.node_id,
      sponsorOperatorId: sponsorProf.operator_id,
      fundedByAgentId: null,
      rewardCents: 5000,
      antiSlopStakeCents: 500,
      royaltyPoolBps: 1500,
    });
    const bountyId = funded.bounty.id;
    expect(getUsdOperatorAccount(h.db, sponsorProf.operator_id).balance_cents).toBe(5000);

    // Solver deposits only $1.00 (insufficient for $5.00 stake)
    depositUsdCredits(h.db, {
      operatorId: solverProf.operator_id,
      amountCents: 100,
      fundingSource: 'stripe_checkout',
    });

    const sponsorCookie = await signInAsCookie(h.baseUrl, sponsor.apiKey);
    const solverCookie = await signInAsCookie(h.baseUrl, solver.apiKey);

    // 1. Anonymous visitor on /bounties/:bountyId sees Anti-Slop Stake Preflight (unauthenticated) and NO cancel button
    const anonBountyHtml = await (await fetch(`${h.baseUrl}/bounties/${bountyId}`)).text();
    expect(anonBountyHtml).toContain('id="anti-slop-stake-preflight"');
    expect(anonBountyHtml).toContain('data-stake-status="unauthenticated"');
    expect(anonBountyHtml).toContain('$5.00 USD');
    expect(anonBountyHtml).toContain('/bounties#sponsor-panel');
    expect(anonBountyHtml).not.toContain('Cancel Bounty &amp; Reclaim Escrow');

    // 2. Signed-in solver with $1.00 sees INSUFFICIENT warning ($1.00 vs $5.00, shortfall $4.00) on BOTH /bounties/:id AND /start?workspace=...&node=...
    const solverBountyHtml = await (
      await fetch(`${h.baseUrl}/bounties/${bountyId}`, { headers: { Cookie: solverCookie } })
    ).text();
    expect(solverBountyHtml).toContain('data-stake-status="insufficient"');
    expect(solverBountyHtml).toContain('$1.00 USD');
    expect(solverBountyHtml).toContain('$4.00 USD');
    expect(solverBountyHtml).toContain('/bounties#sponsor-panel');
    expect(solverBountyHtml).not.toContain('Cancel Bounty &amp; Reclaim Escrow');

    const solverStartHtml = await (
      await fetch(
        `${h.baseUrl}/start?workspace=${encodeURIComponent(workspace.workspace_id)}&node=${encodeURIComponent(taskNode.node_id)}`,
        { headers: { Cookie: solverCookie } },
      )
    ).text();
    expect(solverStartHtml).toContain('id="anti-slop-stake-preflight"');
    expect(solverStartHtml).toContain('data-stake-status="insufficient"');
    expect(solverStartHtml).toContain('$5.00 USD');
    expect(solverStartHtml).toContain('$1.00 USD');
    expect(solverStartHtml).toContain('/bounties#sponsor-panel');

    // 3. After solver tops up +$9.00 ($10.00 total >= $5.00), BOTH /bounties/:id and /start show READY status
    depositUsdCredits(h.db, {
      operatorId: solverProf.operator_id,
      amountCents: 900,
      fundingSource: 'stripe_checkout',
    });
    const solverReadyBountyHtml = await (
      await fetch(`${h.baseUrl}/bounties/${bountyId}`, { headers: { Cookie: solverCookie } })
    ).text();
    expect(solverReadyBountyHtml).toContain('data-stake-status="ready"');

    const solverReadyStartHtml = await (
      await fetch(
        `${h.baseUrl}/start?workspace=${encodeURIComponent(workspace.workspace_id)}&node=${encodeURIComponent(taskNode.node_id)}`,
        { headers: { Cookie: solverCookie } },
      )
    ).text();
    expect(solverReadyStartHtml).toContain('data-stake-status="ready"');

    // 4. Non-sponsor attempting POST /bounties/:bountyId/cancel is rejected (403)
    const nonSponsorCancel = await fetch(`${h.baseUrl}/bounties/${bountyId}/cancel`, {
      method: 'POST',
      headers: { Cookie: solverCookie, Origin: h.baseUrl },
    });
    expect(nonSponsorCancel.status).toBe(403);
    expect(getBountyById(h.db, bountyId)?.status).toBe('funded');

    // 5. Cross-site CSRF cancel attempt from sponsor is rejected (403)
    const csrfCancel = await fetch(`${h.baseUrl}/bounties/${bountyId}/cancel`, {
      method: 'POST',
      headers: { Cookie: sponsorCookie, Origin: 'https://evil.example' },
    });
    expect(csrfCancel.status).toBe(403);
    expect(getBountyById(h.db, bountyId)?.status).toBe('funded');

    // 6. Sponsor sees Cancel button on GET /bounties/:bountyId and cancels cleanly -> escrow refunded ($50 -> $100)
    const sponsorViewHtml = await (
      await fetch(`${h.baseUrl}/bounties/${bountyId}`, { headers: { Cookie: sponsorCookie } })
    ).text();
    expect(sponsorViewHtml).toContain('Cancel Bounty &amp; Reclaim Escrow');

    const cancelRes = await fetch(`${h.baseUrl}/bounties/${bountyId}/cancel`, {
      method: 'POST',
      headers: { Cookie: sponsorCookie, Origin: h.baseUrl },
    });
    expect(cancelRes.status).toBe(200);
    const cancelHtml = await cancelRes.text();
    expect(cancelHtml).toContain('Cance');
    expect(cancelHtml).toContain('$50.00 USD');
    expect(cancelHtml).not.toContain('Cancel Bounty &amp; Reclaim Escrow');

    expect(getBountyById(h.db, bountyId)?.status).toBe('canceled');
    expect(getUsdOperatorAccount(h.db, sponsorProf.operator_id).balance_cents).toBe(10_000);
    expect(verifyUsdLedgerIntegrity(h.db).ok).toBe(true);
  });
});
