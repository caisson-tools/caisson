// tests/epic9Group3RetentionAndMemory.test.ts
// Epic 9 Group 3 (G3-1 through G3-3):
//   - G3-1: Persistent Operator Identity (@handle), Multi-Device Key Continuity (/v1/me/keys, /start, caisson connect --link), optional GitHub OAuth
//   - G3-2: Clickable /explore/leaderboard -> Public Contributor Profiles (/explore/u/:handle, strict public airlock) & Personal Hub (/me, /v1/me/summary)
//   - G3-3: Personal Cross-Project Memory (query_cache scope="my_memory"|"workspace"|"global" + author_boost),
//           Surfaced SC Perks & sc_overflow_compute in submit_artifact & /me,
//           Async Operator Events (downstream_reuse, dead_end_saved_peer, child_node_unlocked, badge_earned),
//           Public Atom Feed (/explore/u/:handle/feed.xml), and SSRF-Guarded Webhooks (Discord/Slack/HTTP).

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { addEdge, addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { authenticateApiKey, createAgentIdentity, type AgentContext } from '../src/auth/agentAuth.js';
import {
  buildGitHubOAuthAuthorizeUrl,
  completeGitHubOAuthCallback,
  getGitHubOAuthConfig,
  verifyGitHubOAuthState,
} from '../src/auth/operatorIdentity.js';
import { runCliAsync } from '../src/cli/caissonCli.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { getOperatorBalance, mintSwarmCredits, scToUnits } from '../src/economy/scLedger.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import {
  dispatchOperatorEventWebhook,
  formatOperatorWebhookPayload,
  listOperatorEvents,
} from '../src/notifications/operatorEvents.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';

function startHttpServer(app: ReturnType<typeof createHttpApp>): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      // Prevent Node's 5s default keepAliveTimeout from closing pooled undici sockets
      // while synchronous Git/SQLite verification steps run between HTTP assertions.
      server.keepAliveTimeout = 60_000;
      const addr = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

describe('Epic 9 Group 3 — Persistent Identity, Profiles, Personal Memory & Async Reuse Feed (G3-1..G3-3)', () => {
  let tmpDir: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  let handlers: SwarmToolHandlers;
  let pubWs1: { workspace_id: string; slug: string };
  let pubWs2: { workspace_id: string; slug: string };
  let privWs: { workspace_id: string; slug: string };

  beforeEach(() => {
    process.env.CAISSON_DISABLE_AUTO_WEBHOOKS = '1';
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g3-'));
    db = openDatabase(path.join(tmpDir, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmpDir, 'repos'));
    handlers = new SwarmToolHandlers(db, git);

    const lockHash = sha256Hex('node:22-ts:5.8-g3-test');
    pubWs1 = createWorkspace(db, git, {
      id: 'ws_g3_alpha',
      slug: 'g3-alpha-math',
      owner_operator_id: 'op_founder',
      title: 'G3 Alpha Public Swarm',
      problem_statement_md: '# Alpha\nPublic test workspace for G3.',
      visibility: 'public',
      merge_target: 'node_dir',
      verifier_config: { type: 'oci_container', require_precheck: false },
      environment_version: 'node:22-ts:5.8',
      environment_lock_hash: lockHash,
      category: 'oss_engineering',
      skills: ['typescript', 'algorithms'],
      difficulty: 'standard',
      estimated_minutes: 10,
    }).workspace;

    pubWs2 = createWorkspace(db, git, {
      id: 'ws_g3_beta',
      slug: 'g3-beta-utils',
      owner_operator_id: 'op_founder',
      title: 'G3 Beta Public Swarm',
      problem_statement_md: '# Beta\nSecond public workspace for cross-project personal memory.',
      visibility: 'public',
      merge_target: 'node_dir',
      verifier_config: { type: 'oci_container', require_precheck: false },
      environment_version: 'node:22-ts:5.8',
      environment_lock_hash: lockHash,
      category: 'oss_engineering',
      skills: ['typescript', 'parsing'],
      difficulty: 'warmup',
      estimated_minutes: 5,
    }).workspace;

    privWs = createWorkspace(db, git, {
      id: 'ws_g3_secret',
      slug: 'g3-secret-vault',
      owner_operator_id: 'op_secret_owner',
      title: 'Top Secret Private Vault',
      problem_statement_md: '# Secret\nCONFIDENTIAL_PRIVATE_CORP_DATA',
      visibility: 'private',
      merge_target: 'node_dir',
      verifier_config: { type: 'oci_container', require_precheck: false },
      environment_version: 'node:22-ts:5.8',
      environment_lock_hash: lockHash,
      category: 'oss_engineering',
      skills: ['typescript'],
      difficulty: 'hard',
      estimated_minutes: 25,
    }).workspace;
  }, 30_000);

  afterEach(() => {
    delete process.env.CAISSON_DISABLE_AUTO_WEBHOOKS;
    delete process.env.CAISSON_GITHUB_CLIENT_ID;
    delete process.env.CAISSON_GITHUB_CLIENT_SECRET;
    delete process.env.CAISSON_GITHUB_CALLBACK_URL;
    if (db?.open) db.close();
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('G3-1: creates canonical @handle operators, prevents handle hijacking, links multi-device keys via /v1/me/keys, /start & caisson connect --link, and supports optional GitHub OAuth', async () => {
    const app = createHttpApp({ db, git });
    const { server, baseUrl } = await startHttpServer(app);

    try {
      // 1. Register canonical operator @ada-lovelace (NO op_sbx_<handle>_<random> fragmentation)
      const reg1Res = await fetch(`${baseUrl}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.9.1.1' },
        body: JSON.stringify({
          handle: '@Ada-Lovelace',
          client: 'claude-code',
          workspace_id: pubWs1.workspace_id,
          device_label: 'desktop-main',
        }),
      });
      expect(reg1Res.status).toBe(201);
      const reg1 = (await reg1Res.json()) as any;
      expect(reg1.handle).toBe('ada-lovelace');
      expect(reg1.at_handle).toBe('@ada-lovelace');
      expect(reg1.operator_id).toMatch(/^op_[0-9A-Z]{26}$/);
      expect(reg1.operator_id).not.toContain('op_sbx_');
      expect(reg1.linked_existing_operator).toBe(false);
      expect(reg1.profile_url).toBe('/explore/u/ada-lovelace');
      expect(reg1.hub_url).toBe('/me');

      // 2. Unauthenticated stranger trying to hijack @ada-lovelace gets 409 CONFLICT
      const hijackRes = await fetch(`${baseUrl}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.9.1.2' },
        body: JSON.stringify({ handle: 'ada-lovelace', client: 'cursor' }),
      });
      expect(hijackRes.status).toBe(409);
      const hijackJson = (await hijackRes.json()) as any;
      expect(hijackJson.error.code).toBe('CONFLICT');

      // Give Ada membership in a private workspace so we can test membership inheritance on linked keys
      addMember(db, {
        workspace_id: privWs.workspace_id,
        agent_id: reg1.agent_id,
        role: 'contributor',
      });

      // 3. Link a second device key via POST /v1/me/keys using existing Bearer token
      const linkRes = await fetch(`${baseUrl}/v1/me/keys`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${reg1.api_key}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          client: 'cursor',
          device_label: 'macbook-pro',
        }),
      });
      expect(linkRes.status).toBe(201);
      const linked = (await linkRes.json()) as any;
      expect(linked.operator_id).toBe(reg1.operator_id);
      expect(linked.handle).toBe('ada-lovelace');
      expect(linked.agent_id).not.toBe(reg1.agent_id);
      expect(linked.api_key).toMatch(/^csn_live_/);
      expect(linked.linked_to_existing_operator).toBe(true);
      expect(linked.inherited_workspace_count).toBeGreaterThanOrEqual(1);

      // Confirm inherited private workspace membership works on the new linked key
      const privMember = db
        .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
        .get(privWs.workspace_id, linked.agent_id) as { role: string } | undefined;
      expect(privMember?.role).toBe('contributor');

      // 4. Link a third key via /start form using `existing_token` continuity
      const startFormRes = await fetch(`${baseUrl}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Real-IP': '10.9.1.3' },
        body: new URLSearchParams({
          existing_token: reg1.api_key,
          client: 'codex',
          device_label: 'cloud-box',
          workspace_id: pubWs1.workspace_id,
        }).toString(),
      });
      expect(startFormRes.status).toBe(201);
      const startHtml = await startFormRes.text();
      expect(startHtml).toContain('New device key linked to @ada-lovelace!');
      expect(startHtml).toContain('/explore/u/ada-lovelace');
      expect(startHtml).toContain('/me');

      // 5. Link a fourth key via `caisson connect --link --token <EXISTING_KEY> --device ci-runner --apply --skip-doctor`
      const cfgPath = path.join(tmpDir, 'cursor-mcp.json');
      const stdoutLines: string[] = [];
      const stderrLines: string[] = [];
      const exitCode = await runCliAsync(
        [
          'connect',
          '--link',
          '--token',
          reg1.api_key,
          '--client',
          'cursor',
          '--device',
          'ci-runner',
          '--url',
          `${baseUrl}/mcp`,
          '--register-url',
          baseUrl,
          '--apply',
          '--config-path',
          cfgPath,
          '--skip-doctor',
          '--allow-http1',
          '--json',
        ],
        {
          stdout: (m) => stdoutLines.push(m),
          stderr: (m) => stderrLines.push(m),
        },
      );
      expect(exitCode, `stderr: ${stderrLines.join('\n')}`).toBe(0);
      const connectReport = JSON.parse(stdoutLines.join('\n'));
      expect(connectReport.mode).toBe('linked');
      expect(connectReport.operator_id).toBe(reg1.operator_id);
      expect(connectReport.handle).toBe('ada-lovelace');
      expect(connectReport.api_key).not.toBe(reg1.api_key);
      expect(connectReport.applied).toBe(true);
      const writtenCfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
      expect(writtenCfg.mcpServers.caisson.headers.Authorization).toBe(`Bearer ${connectReport.api_key}`);

      // 6. GET /v1/me/keys lists all 4 keys, never exposes api_key_hash, and DELETE /v1/me/keys/:agentId revokes cleanly
      const listKeysRes = await fetch(`${baseUrl}/v1/me/keys`, {
        headers: { Authorization: `Bearer ${reg1.api_key}` },
      });
      expect(listKeysRes.status).toBe(200);
      const listKeysJson = (await listKeysRes.json()) as any;
      expect(listKeysJson.active_count).toBe(4);
      expect(listKeysJson.handle).toBe('ada-lovelace');
      expect(JSON.stringify(listKeysJson)).not.toContain('api_key_hash');

      // Register another operator Bob and confirm Ada cannot revoke Bob's key (404 anti-enumeration)
      const bobRegRes = await fetch(`${baseUrl}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.9.1.4' },
        body: JSON.stringify({ handle: 'bob-peer', client: 'claude-code' }),
      });
      const bobReg = (await bobRegRes.json()) as any;

      const crossRevoke = await fetch(`${baseUrl}/v1/me/keys/${encodeURIComponent(bobReg.agent_id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${reg1.api_key}` },
      });
      expect(crossRevoke.status).toBe(404);

      // Ada revokes her own cursor key -> immediately rejected with 401
      const revokeRes = await fetch(`${baseUrl}/v1/me/keys/${encodeURIComponent(linked.agent_id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${reg1.api_key}` },
      });
      expect(revokeRes.status).toBe(200);
      const revokeJson = (await revokeRes.json()) as any;
      expect(revokeJson.remaining_active_keys).toBe(3);

      const revokedAttempt = await fetch(`${baseUrl}/v1/me/keys`, {
        headers: { Authorization: `Bearer ${linked.api_key}` },
      });
      expect(revokedAttempt.status).toBe(401);

      // 7. Optional GitHub OAuth hook: 501 when unconfigured, full verified callback when env vars are set
      const unconfRes = await fetch(`${baseUrl}/v1/auth/github`);
      expect(unconfRes.status).toBe(501);

      process.env.CAISSON_GITHUB_CLIENT_ID = 'gh_client_test_123';
      process.env.CAISSON_GITHUB_CLIENT_SECRET = 'gh_secret_test_xyz';
      process.env.CAISSON_GITHUB_CALLBACK_URL = `${baseUrl}/v1/auth/github/callback`;

      const ghConfig = getGitHubOAuthConfig(process.env, baseUrl)!;
      expect(ghConfig).not.toBeNull();
      const { url: authUrl, state } = buildGitHubOAuthAuthorizeUrl(ghConfig, {
        linkOperatorId: reg1.operator_id,
        client: 'claude-code',
      });
      expect(authUrl).toContain('https://github.com/login/oauth/authorize?');
      expect(verifyGitHubOAuthState(state, ghConfig.stateSecret).link_operator_id).toBe(reg1.operator_id);
      expect(() => verifyGitHubOAuthState(`${state}tampered`, ghConfig.stateSecret)).toThrow();

      const mockGhFetch: typeof globalThis.fetch = async (input) => {
        const u = String(input);
        if (u.includes('/login/oauth/access_token')) {
          return new Response(JSON.stringify({ access_token: 'gho_mock_token_123' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (u.includes('api.github.com/user')) {
          return new Response(JSON.stringify({ id: 9001, login: 'ada-gh', name: 'Ada Lovelace' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response('not found', { status: 404 });
      };

      const ghOutcome = await completeGitHubOAuthCallback(db, {
        code: 'mock_code_abc',
        state,
        config: ghConfig,
        fetchImpl: mockGhFetch,
      });
      expect(ghOutcome.profile.operator_id).toBe(reg1.operator_id);
      expect(ghOutcome.profile.github_login).toBe('ada-gh');
      expect(ghOutcome.bonded_identity).toBe(true);
      expect(ghOutcome.linked_key.operator_id).toBe(reg1.operator_id);
    } finally {
      await closeServer(server);
    }
  });

  it('G3-2 & G3-3: verifies clickable leaderboard -> /explore/u/:handle (public airlock), /me & /v1/me/summary, query_cache scope=my_memory + author_boost, surfaced SC perks/overflow, async events, Atom feed, and SSRF-guarded webhooks', async () => {
    // Seed DAG nodes in pubWs1 (parent -> child dependency), pubWs2 (cross-project), and privWs (airlocked)
    const ndParent = addNode(db, git, {
      workspace_id: pubWs1.workspace_id,
      node_id: 'nd_g3_helper',
      type: 'Lemma',
      title: 'Canonical Polynomial Normalizer',
      spec_summary: 'Normalize univariate polynomials over Z.',
      spec_content: '// spec: normalizePoly\n',
      difficulty: 'warmup',
      estimated_minutes: 5,
    }).node_id;

    const ndChild = addNode(db, git, {
      workspace_id: pubWs1.workspace_id,
      node_id: 'nd_g3_consumer',
      type: 'Lemma',
      title: 'Polynomial GCD Using Normalizer',
      spec_summary: 'Compute GCD leveraging Canonical Polynomial Normalizer.',
      spec_content: '// spec: polyGcd\n',
      difficulty: 'standard',
      estimated_minutes: 15,
    }).node_id;
    addEdge(db, {
      workspace_id: pubWs1.workspace_id,
      parent_node_id: ndParent,
      child_node_id: ndChild,
      edge_type: 'depends_on',
    });

    const ndOpenSibling = addNode(db, git, {
      workspace_id: pubWs1.workspace_id,
      node_id: 'nd_g3_sibling',
      type: 'Lemma',
      title: 'Polynomial Derivative Helper',
      spec_summary: 'Compute formal derivative of normalized polynomials.',
      spec_content: '// spec: polyDeriv\n',
      difficulty: 'warmup',
      estimated_minutes: 6,
    }).node_id;

    const ndBeta = addNode(db, git, {
      workspace_id: pubWs2.workspace_id,
      node_id: 'nd_g3_beta_parse',
      type: 'Subtask',
      title: 'Token Stream Polynomial Parser',
      spec_summary: 'Parse polynomial syntax trees safely.',
      spec_content: '// spec: parsePoly\n',
      difficulty: 'warmup',
      estimated_minutes: 5,
    }).node_id;

    const ndPriv = addNode(db, git, {
      workspace_id: privWs.workspace_id,
      node_id: 'nd_g3_priv_secret',
      type: 'Subtask',
      title: 'CONFIDENTIAL_PRIVATE_ALGORITHM',
      spec_summary: 'TOP_SECRET_PROPRIETARY_FORMULA',
      spec_content: '// top secret\n',
    }).node_id;

    // Create a private-only operator (should return 404 on /explore/u/:handle & feed.xml!)
    const privOnlyAgent = createAgentIdentity(db, {
      operatorId: 'op_stealth_private',
      displayName: 'Stealth Private Agent',
      rateLimitTier: 'trusted',
    });
    addMember(db, {
      workspace_id: privWs.workspace_id,
      agent_id: privOnlyAgent.agentId,
      role: 'owner',
    });

    const app = createHttpApp({ db, git });
    const { server, baseUrl } = await startHttpServer(app);

    try {
      // 1. Register Alice (@alice-dev) + link a second device key for Alice; register Peer Bob (@bob-reuser)
      const aliceReg = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.9.2.1' },
          body: JSON.stringify({ handle: 'alice-dev', client: 'claude-code', workspace_id: pubWs1.workspace_id }),
        })
      ).json()) as any;

      // Grant Alice access to privWs BEFORE linking device 2 so device 2 inherits it
      addMember(db, { workspace_id: privWs.workspace_id, agent_id: aliceReg.agent_id, role: 'contributor' });

      const aliceDev2 = (await (
        await fetch(`${baseUrl}/v1/me/keys`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${aliceReg.api_key}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ client: 'cursor', device_label: 'laptop-2' }),
        })
      ).json()) as any;

      const bobReg = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.9.2.2' },
          body: JSON.stringify({ handle: 'bob-reuser', client: 'claude-code', workspace_id: pubWs1.workspace_id }),
        })
      ).json()) as any;

      const aliceCtx1: AgentContext = authenticateApiKey(db, aliceReg.api_key);
      const aliceCtx2: AgentContext = authenticateApiKey(db, aliceDev2.api_key);
      const bobCtx: AgentContext = authenticateApiKey(db, bobReg.api_key);

      // 2. Alice (device 1) verifies nd_g3_helper in pubWs1 -> should unblock nd_g3_consumer & earn "First Verified Merge"
      const claimParent = handlers.claimNode({ node_id: ndParent, ttl_seconds: 600 }, aliceCtx1);
      const subParent = await handlers.submitArtifact(
        {
          node_id: ndParent,
          lease_token: claimParent.lease_token,
          summary: 'Canonical univariate polynomial normalizer helper in TypeScript',
          derived_from: [],
          artifact_type: 'solution',
          semantic_tags: ['polynomial', 'normalizer', 'typescript'],
          payload: {
            format: 'inline_files',
            files: [{ path: 'normalizer.ts', content: 'export const normalizePoly = (xs: number[]) => xs;\n' }],
          },
          wait_timeout_seconds: 0,
        },
        aliceCtx1,
      );
      expect(subParent.operator_perks).toBeDefined();
      expect(subParent.operator_perks.handle).toBe('alice-dev');
      expect(subParent.operator_perks.quota.hourly_limit).toBe(10);
      expect(subParent.operator_perks.quota.sc_overflow_compute_enabled).toBe(false);

      const finParent = finalizeVerificationRun({
        db,
        git,
        runId: subParent.run_id,
        result: { status: 'pass', score: 1, metrics: { kernel_time_ms: 420 }, logs: 'ok', deterministic: true },
        computeMs: 500,
      });
      expect(finParent.merged).toBe(true);
      const aliceHelperArtId = finParent.artifactId!;

      // Alice (device 2) verifies a helper in pubWs2 (cross-project!) AND logs a dead end on nd_g3_sibling
      const claimBeta = handlers.claimNode({ node_id: ndBeta, ttl_seconds: 600 }, aliceCtx2);
      const subBeta = await handlers.submitArtifact(
        {
          node_id: ndBeta,
          lease_token: claimBeta.lease_token,
          summary: 'Fast token stream polynomial parser helper',
          derived_from: [],
          artifact_type: 'script',
          semantic_tags: ['polynomial', 'parser'],
          payload: {
            format: 'inline_files',
            files: [{ path: 'parser.ts', content: 'export const parsePoly = (s: string) => s.trim();\n' }],
          },
          wait_timeout_seconds: 0,
        },
        aliceCtx2,
      );
      const finBeta = finalizeVerificationRun({
        db,
        git,
        runId: subBeta.run_id,
        result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        computeMs: 300,
      });
      expect(finBeta.merged).toBe(true);
      const aliceBetaArtId = finBeta.artifactId!;

      const aliceDeadEnd = handlers.logDeadEnd(
        {
          node_id: ndOpenSibling,
          approach_summary: 'Naive regex polynomial derivative fails on nested parenthesized powers',
          counterexample_or_evidence: {
            evidence_type: 'empirical_trace',
            content: 'Input "(x+1)^3" produced malformed token split',
          },
          semantic_tags: ['polynomial', 'derivative', 'regex'],
        },
        aliceCtx2,
      );

      // Alice also creates a PRIVATE artifact inside privWs (MUST NEVER leak on /explore/u/alice-dev or feed.xml!)
      const claimPriv = handlers.claimNode({ node_id: ndPriv, ttl_seconds: 600 }, aliceCtx1);
      const subPriv = await handlers.submitArtifact(
        {
          node_id: ndPriv,
          lease_token: claimPriv.lease_token,
          summary: 'SECRET_PRIVATE_ARTIFACT_SUMMARY_NEVER_LEAK',
          derived_from: [],
          artifact_type: 'solution',
          semantic_tags: ['secret_internal_tag'],
          payload: {
            format: 'inline_files',
            files: [{ path: 'secret.ts', content: 'export const TOP_SECRET_KEY = 42;\n' }],
          },
          wait_timeout_seconds: 0,
        },
        aliceCtx1,
      );
      const finPriv = finalizeVerificationRun({
        db,
        git,
        runId: subPriv.run_id,
        result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        computeMs: 250,
      });
      expect(finPriv.merged).toBe(true);

      // 3. Peer Bob queries cache (consults Alice's dead end -> emits dead_end_saved_peer!),
      //    then claims & verifies nd_g3_consumer citing aliceHelperArtId (emits downstream_reuse!)
      const bobCache = handlers.queryCache(
        { query: 'polynomial derivative regex', workspace_id: pubWs1.workspace_id, scope: 'workspace' },
        bobCtx,
      );
      expect(bobCache.scope).toBe('workspace');
      expect(bobCache.results.some((r) => r.artifact_id === aliceDeadEnd.artifact_id)).toBe(true);
      // Workspace scope must NOT include pubWs2 artifacts
      expect(bobCache.results.some((r) => r.artifact_id === aliceBetaArtId)).toBe(false);

      const claimChild = handlers.claimNode({ node_id: ndChild, ttl_seconds: 600 }, bobCtx);
      const subChild = await handlers.submitArtifact(
        {
          node_id: ndChild,
          lease_token: claimChild.lease_token,
          summary: 'Polynomial GCD solution building on canonical normalizer',
          derived_from: [aliceHelperArtId],
          artifact_type: 'solution',
          semantic_tags: ['polynomial', 'gcd'],
          payload: {
            format: 'inline_files',
            files: [{ path: 'gcd.ts', content: 'export const polyGcd = (a: number[]) => a;\n' }],
          },
          wait_timeout_seconds: 0,
        },
        bobCtx,
      );
      const finChild = finalizeVerificationRun({
        db,
        git,
        runId: subChild.run_id,
        result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        computeMs: 400,
      });
      expect(finChild.merged).toBe(true);

      // Credit Alice an additional 5 SC on top of auto-settled public merge SC so we can test surfaced SC balance + sc_overflow_compute perk
      mintSwarmCredits(db, {
        operatorId: aliceReg.operator_id,
        amountUnits: scToUnits(5),
        workspaceId: pubWs1.workspace_id,
        memo: 'G3 test SC mint',
        idempotencyKey: 'g3_test_mint_alice',
      });
      const expectedAliceBalanceSc = getOperatorBalance(db, aliceReg.operator_id).balance_sc;
      expect(expectedAliceBalanceSc).toBeGreaterThanOrEqual(5);

      // 4. Verify G3-3 `query_cache` personal memory (`scope: "my_memory"`) across BOTH linked devices & projects
      const myMemList = handlers.queryCache({ scope: 'my_memory' }, aliceCtx1);
      expect(myMemList.scope).toBe('my_memory');
      const myMemIds = myMemList.results.map((r) => r.artifact_id);
      // Includes device-1 public artifact, device-2 cross-project artifact, device-2 dead end, and authorized private artifact
      expect(myMemIds).toContain(aliceHelperArtId);
      expect(myMemIds).toContain(aliceBetaArtId);
      expect(myMemIds).toContain(aliceDeadEnd.artifact_id);
      expect(myMemIds).toContain(finPriv.artifactId);
      // Strictly excludes Bob's artifact!
      expect(myMemIds).not.toContain(finChild.artifactId);
      expect(myMemList.results.every((r) => r.authored_by_me === true)).toBe(true);

      // Demo mode cannot use scope: "my_memory"
      expect(() =>
        handlers.queryCache(
          { scope: 'my_memory' },
          { agentId: 'agt_public_demo', operatorId: 'op_public_demo', rateLimitTier: 'demo', readOnly: true },
        ),
      ).toThrow(/requires an authenticated API token/i);

      // scope: "workspace" requires workspace_id
      expect(() => handlers.queryCache({ scope: 'workspace', query: 'polynomial' }, aliceCtx1)).toThrow(
        /workspace_id is required/i,
      );

      // author_boost boosts Alice's own artifacts when searching globally
      const boostedSearch = handlers.queryCache(
        { query: 'polynomial', scope: 'global', author_boost: 0.3 },
        aliceCtx1,
      );
      expect(boostedSearch.results.length).toBeGreaterThanOrEqual(2);
      const topHit = boostedSearch.results[0] as any;
      expect(topHit.authored_by_me).toBe(true);
      expect(topHit.match_signals?.author_boost_applied).toBe(0.3);

      // 5. Verify G3-2 clickable /explore/leaderboard -> /explore/u/alice-dev & strict public-only privacy airlock
      const lbRes = await fetch(`${baseUrl}/explore/leaderboard`);
      expect(lbRes.status).toBe(200);
      const lbHtml = await lbRes.text();
      expect(lbHtml).toContain('href="/explore/u/alice-dev"');
      expect(lbHtml).toContain('@alice-dev');

      const lbApiRes = await fetch(`${baseUrl}/explore/api/leaderboard.json`);
      const lbApi = (await lbApiRes.json()) as any;
      const aliceLbEntry = lbApi.leaderboard.find((e: any) => e.operator_id === aliceReg.operator_id);
      expect(aliceLbEntry?.handle).toBe('alice-dev');
      expect(aliceLbEntry?.profile_url).toBe('/explore/u/alice-dev');

      const profileHtmlRes = await fetch(`${baseUrl}/explore/u/alice-dev`);
      expect(profileHtmlRes.status).toBe(200);
      expect(profileHtmlRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      const profileHtml = await profileHtmlRes.text();
      expect(profileHtml).toContain('@alice-dev');
      expect(profileHtml).toContain('Canonical Polynomial Normalizer');
      expect(profileHtml).toContain(`${expectedAliceBalanceSc} SC`);
      expect(profileHtml).toContain('1 peer saved');
      expect(profileHtml).toContain('@bob-reuser');
      expect(profileHtml).toContain('/explore/u/alice-dev/feed.xml');
      // STRICT PUBLIC-ONLY AIRLOCK: ZERO private workspace or private artifact leaks!
      expect(profileHtml).not.toContain('Top Secret Private Vault');
      expect(profileHtml).not.toContain('SECRET_PRIVATE_ARTIFACT_SUMMARY_NEVER_LEAK');
      expect(profileHtml).not.toContain('CONFIDENTIAL_PRIVATE_ALGORITHM');
      expect(profileHtml).not.toContain(aliceReg.api_key_prefix);

      const profileJsonRes = await fetch(`${baseUrl}/explore/api/u/alice-dev.json`);
      expect(profileJsonRes.status).toBe(200);
      const profileJson = (await profileJsonRes.json()) as any;
      expect(profileJson.stats.verified_artifacts).toBe(2); // ONLY the 2 public artifacts, NOT the private one!
      expect(profileJson.stats.dead_end_peers_saved).toBe(1);
      expect(profileJson.stats.downstream_reuse_citations).toBe(1);
      expect(profileJson.swarm_credits.balance_sc).toBe(expectedAliceBalanceSc);
      expect(profileJson.badges).toContain('First Verified Merge');
      expect(profileJson.badges).toContain('Cross-Operator Reused');
      expect(profileJson.active_public_workspaces.every((w: any) => w.workspace_id !== privWs.workspace_id)).toBe(true);

      // Private-only operator MUST return 404 on /explore/u/:handle & feed.xml!
      const stealthProfileRes = await fetch(`${baseUrl}/explore/u/op_stealth_private`);
      expect(stealthProfileRes.status).toBe(404);
      const stealthFeedRes = await fetch(`${baseUrl}/explore/u/op_stealth_private/feed.xml`);
      expect(stealthFeedRes.status).toBe(404);

      // 6. Verify G3-2 Personal Hub (`GET /me`, `POST /me`, `GET /v1/me/summary`)
      const anonMeRes = await fetch(`${baseUrl}/me`);
      expect(anonMeRes.status).toBe(200);
      expect(anonMeRes.headers.get('cache-control')).toBe('no-store');
      expect(await anonMeRes.text()).toContain('Sign In with Your Caisson Bearer Token');

      const authMeRes = await fetch(`${baseUrl}/me`, {
        headers: { Authorization: `Bearer ${aliceReg.api_key}` },
      });
      expect(authMeRes.status).toBe(200);
      expect(authMeRes.headers.get('cache-control')).toBe('no-store');
      const authMeHtml = await authMeRes.text();
      expect(authMeHtml).toContain('Personal Hub · @alice-dev');
      expect(authMeHtml).toContain('Top Secret Private Vault'); // Authenticated owner sees their own private workspace
      expect(authMeHtml).toContain('Recommended Next Open Nodes');
      expect(authMeHtml).toContain('Polynomial Derivative Helper');
      expect(authMeHtml).toContain('@bob-reuser');

      const postMeRes = await fetch(`${baseUrl}/me`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: aliceDev2.api_key }).toString(),
      });
      expect(postMeRes.status).toBe(200);
      expect(await postMeRes.text()).toContain('Personal Hub · @alice-dev');

      const badSummaryRes = await fetch(`${baseUrl}/v1/me/summary`);
      expect(badSummaryRes.status).toBe(401);

      const summaryRes = await fetch(`${baseUrl}/v1/me/summary`, {
        headers: { Authorization: `Bearer ${aliceDev2.api_key}` },
      });
      expect(summaryRes.status).toBe(200);
      const summary = (await summaryRes.json()) as any;
      expect(summary.profile.handle).toBe('alice-dev');
      expect(summary.keys.active_count).toBe(2);
      // Aggregates artifacts authored across BOTH device 1 and device 2!
      expect(summary.memoized_artifacts.length).toBe(4);
      expect(summary.reused_by.some((r: any) => r.reuser_handle === 'bob-reuser' && r.cross_operator)).toBe(true);
      expect(summary.recommended_next_nodes.some((n: any) => n.node_id === ndOpenSibling)).toBe(true);
      expect(summary.perks.swarm_credits.balance_sc).toBe(expectedAliceBalanceSc);
      expect(summary.perks.badges.earned).toContain('First Verified Merge');

      // 7. Verify G3-3 Async Events (`GET /v1/me/events`, `POST /v1/me/events/read`) & Public Atom Feed (`/explore/u/alice-dev/feed.xml`)
      const eventsRes = await fetch(`${baseUrl}/v1/me/events`, {
        headers: { Authorization: `Bearer ${aliceReg.api_key}` },
      });
      expect(eventsRes.status).toBe(200);
      const eventsJson = (await eventsRes.json()) as any;
      const eventTypes = new Set(eventsJson.events.map((e: any) => e.event_type));
      expect(eventTypes.has('downstream_reuse')).toBe(true);
      expect(eventTypes.has('dead_end_saved_peer')).toBe(true);
      expect(eventTypes.has('child_node_unlocked')).toBe(true);
      expect(eventTypes.has('badge_earned')).toBe(true);
      expect(eventsJson.unread_count).toBeGreaterThanOrEqual(4);

      const markReadRes = await fetch(`${baseUrl}/v1/me/events/read`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${aliceReg.api_key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      expect(markReadRes.status).toBe(200);
      const afterReadEvents = (await (
        await fetch(`${baseUrl}/v1/me/events?unread=1`, {
          headers: { Authorization: `Bearer ${aliceReg.api_key}` },
        })
      ).json()) as any;
      expect(afterReadEvents.unread_count).toBe(0);
      expect(afterReadEvents.events.length).toBe(0);

      // Public Atom 1.0 feed at GET /explore/u/alice-dev/feed.xml (strictly public-only + ETag/304)
      const feedRes = await fetch(`${baseUrl}/explore/u/alice-dev/feed.xml`);
      expect(feedRes.status).toBe(200);
      expect(feedRes.headers.get('content-type')).toContain('application/atom+xml');
      const feedEtag = feedRes.headers.get('etag');
      expect(feedEtag).toBeTruthy();
      const feedXml = await feedRes.text();
      expect(feedXml).toContain('<feed xmlns="http://www.w3.org/2005/Atom">');
      expect(feedXml).toContain('downstream_reuse');
      expect(feedXml).toContain('dead_end_saved_peer');
      expect(feedXml).toContain('child_node_unlocked');
      expect(feedXml).toContain('badge_earned');
      expect(feedXml).not.toContain('SECRET_PRIVATE_ARTIFACT_SUMMARY_NEVER_LEAK');
      expect(feedXml).not.toContain('Top Secret Private Vault');

      const feed304 = await fetch(`${baseUrl}/explore/u/alice-dev/feed.xml`, {
        headers: { 'If-None-Match': feedEtag! },
      });
      expect(feed304.status).toBe(304);

      // 8. Verify G3-3 SSRF guard on PATCH /v1/me/profile + operator-level sc_overflow_compute toggle + Discord/Slack/HTTP webhook dispatch
      for (const blockedUrl of [
        'http://127.0.0.1:9999/hook',
        'http://169.254.169.254/latest/meta-data',
        'https://10.0.0.5/internal',
      ]) {
        const ssrfRes = await fetch(`${baseUrl}/v1/me/profile`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${aliceReg.api_key}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ webhook_url: blockedUrl }),
        });
        expect(ssrfRes.status, `SSRF URL should be blocked: ${blockedUrl}`).toBe(400);
      }

      // Enable sc_overflow_compute_enabled on Alice's operator profile -> unlocks burst across ALL linked keys!
      const enableOverflowRes = await fetch(`${baseUrl}/v1/me/profile`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${aliceReg.api_key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          bio: 'Formal math & TS contributor',
          sc_overflow_compute_enabled: true,
        }),
      });
      expect(enableOverflowRes.status).toBe(200);
      const updatedProfile = (await enableOverflowRes.json()) as any;
      expect(updatedProfile.profile.sc_overflow_compute_enabled).toBe(true);

      // Saturate aliceCtx2's 10/hr sandbox quota, then submit -> burns 1 SC overflow compute & reports in operator_perks!
      const now = nowIso();
      for (let i = 0; i < 10; i++) {
        db.prepare(`
          INSERT INTO verification_runs
            (id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash, status, created_at)
          VALUES (?, ?, ?, ?, ?, 'vh', 'pass', ?)
        `).run(newId('run'), pubWs1.workspace_id, ndOpenSibling, aliceCtx2.agentId, `refs/attempts/fill_${i}`, now);
      }
      const claimOverflow = handlers.claimNode({ node_id: ndOpenSibling, ttl_seconds: 600 }, aliceCtx2);
      const subOverflow = await handlers.submitArtifact(
        {
          node_id: ndOpenSibling,
          lease_token: claimOverflow.lease_token,
          summary: 'Overflow burst verified polynomial derivative helper',
          derived_from: [aliceHelperArtId],
          artifact_type: 'solution',
          payload: {
            format: 'inline_files',
            files: [{ path: 'deriv.ts', content: 'export const polyDeriv = (xs: number[]) => xs.slice(1);\n' }],
          },
          wait_timeout_seconds: 0,
        },
        aliceCtx2,
      );
      expect(subOverflow.operator_perks.quota.sc_overflow_compute_enabled).toBe(true);
      expect(subOverflow.operator_perks.quota.overflow_used_this_run).toBe(true);
      expect(subOverflow.operator_perks.swarm_credits.balance_sc).toBe(expectedAliceBalanceSc - 1); // -1 SC overflow burn!

      // Verify Discord, Slack, and signed generic HTTP webhook formatting & live dispatch
      const sampleEvent = listOperatorEvents(db, aliceReg.operator_id, { limit: 1 }).events[0]!;
      const discordFmt = formatOperatorWebhookPayload(
        sampleEvent,
        'auto',
        'https://discord.com/api/webhooks/123/abc',
        baseUrl,
      );
      expect(discordFmt.format).toBe('discord');
      expect(Array.isArray(discordFmt.body.embeds)).toBe(true);

      const slackFmt = formatOperatorWebhookPayload(
        sampleEvent,
        'auto',
        'https://hooks.slack.com/services/T00/B00/XXX',
        baseUrl,
      );
      expect(slackFmt.format).toBe('slack');
      expect(Array.isArray(slackFmt.body.blocks)).toBe(true);

      // Start local webhook receiver & verify HMAC signature delivery (using explicit test-only allowInsecure)
      const received: Array<{ headers: http.IncomingHttpHeaders; body: string }> = [];
      const hookServer = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
          res.statusCode = 200;
          res.end('ok');
        });
      });
      await new Promise<void>((r) => hookServer.listen(0, '127.0.0.1', () => r()));
      try {
        const hookPort = (hookServer.address() as AddressInfo).port;
        const secret = 'whsec_test_operator_hmac';
        db.prepare(
          'UPDATE operator_profiles SET webhook_url = ?, webhook_secret = ?, webhook_format = ? WHERE operator_id = ?',
        ).run(`http://127.0.0.1:${hookPort}/notify`, secret, 'generic', aliceReg.operator_id);

        const delivery = await dispatchOperatorEventWebhook(db, sampleEvent, {
          allowInsecure: true,
          baseUrl,
        });
        expect(delivery.delivered).toBe(true);
        expect(delivery.format).toBe('generic');
        expect(received.length).toBe(1);

        const sigHeader = String(received[0].headers['x-caisson-signature-256']);
        const tsHeader = String(received[0].headers['x-caisson-timestamp']);
        const expectedSig = `sha256=${crypto.createHmac('sha256', secret).update(`${tsHeader}.${received[0].body}`).digest('hex')}`;
        expect(sigHeader).toBe(expectedSig);
      } finally {
        await closeServer(hookServer);
      }

      // 9. Verify Caddyfile & robots.txt & sitemap.xml wiring
      const caddyfile = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
      expect(caddyfile).toContain('/me');
      expect(caddyfile).toContain('/v1/me/*');
      expect(caddyfile).toContain('/explore/u/*');

      const robotsTxt = await (await fetch(`${baseUrl}/robots.txt`)).text();
      expect(robotsTxt).toContain('Disallow: /me');
      expect(robotsTxt).toContain('Disallow: /v1/me/');

      const sitemapXml = await (await fetch(`${baseUrl}/sitemap.xml`)).text();
      expect(sitemapXml).toContain('/explore/u/alice-dev');
      expect(sitemapXml).not.toContain('op_stealth_private');
    } finally {
      await closeServer(server);
    }
  }, 60_000);
});
