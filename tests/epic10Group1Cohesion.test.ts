// tests/epic10Group1Cohesion.test.ts
// Automated test suite for Epic 10, Group 1 (U1-1 through U1-4):
//   - U1-1: Signed HttpOnly `caisson_session` cookie (HMAC-SHA256, SameSite=Lax, Secure on HTTPS),
//           Origin/Referer CSRF verification on cookie-authenticated HTML POSTs, automatic cookie
//           issuance on /start, POST /me, and GitHub OAuth callback, POST /logout clearing cookie,
//           and seamless browser auth across /me, /new, /new/lean, /new/invite, /join/relay/new.
//   - U1-2: Interactive SSR forms on /me (profile/handle/bio, webhooks + test ping, sc_overflow_compute
//           toggle, link/revoke device keys, mark events read), automatic idempotent SC settlement
//           on verified pass in finalize.ts + WorkerPool periodic sweep (with private 0-SC firewall),
//           and SKILL.md / /docs/mcp-schemas.md / public/llms.txt sync for scope & author_boost.
//   - U1-3: Unified 8-item nav across / and Explorer, TypeScript/Codebase Proof-of-Magic card on /
//           under strict CSP, plain-English jargon translations on /, /start, and /me, and authentic
//           Track 3 Calibration/Warm-Up labels + genuinely open Ramsey R(5,5)>43 & Schur S(6)>=537
//           combinatorial search targets verified through real verifiers/counterexample-py/run.py.
//   - U1-4: Prod deploy config checks (docker-compose.prod.yml env forwarding & Caddyfile /logout).

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  seedTrack3Workspace,
  TRACK3_RAMSEY_R55_CHECKER,
  TRACK3_SCHUR_S6_CHECKER,
  TRACK3_WORKSPACE_ID,
} from '../scripts/seed-track3.js';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { authenticateApiKey, createAgentIdentity } from '../src/auth/agentAuth.js';
import {
  SESSION_COOKIE_NAME,
  signWebSession,
  verifyWebSession,
} from '../src/auth/webSession.js';
import { openDatabase } from '../src/db/sqlite.js';
import { getOperatorBalance, verifyLedgerIntegrity } from '../src/economy/scLedger.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { recordOperatorEvent } from '../src/notifications/operatorEvents.js';
import { OnboardingRateLimiter } from '../src/web/onboardingRoutes.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';
import { settleEligiblePublicWorkspaces, WorkerPool } from '../src/worker/loop.js';

const PYTHON_BIN = process.env.CAISSON_TEST_PYTHON ?? 'python';
const VERIFIER_SCRIPT = path.resolve('./verifiers/counterexample-py/run.py');

function startServer(app: ReturnType<typeof createHttpApp>): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function extractSetCookies(res: Response): string[] {
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === 'function') {
    return getSetCookie.call(res.headers);
  }
  const single = res.headers.get('set-cookie');
  return single ? [single] : [];
}

function extractSessionCookiePair(res: Response): { header: string; pair: string } | null {
  const cookies = extractSetCookies(res);
  const matched = cookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
  if (!matched) return null;
  const pair = matched.split(';')[0] ?? '';
  return { header: matched, pair };
}

function runCounterexampleVerifier(params: {
  targetFiles: Record<string, string>;
  submissionFiles: Record<string, string>;
}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u1-cex-'));
  const inputDir = path.join(tmp, 'input');
  const targetDir = path.join(inputDir, 'target');
  const subDir = path.join(inputDir, 'submission');
  const workTmp = path.join(tmp, 'tmp');
  const outputFile = path.join(tmp, 'output', 'result.json');
  fs.mkdirSync(targetDir, { recursive: true });
  fs.mkdirSync(subDir, { recursive: true });
  fs.mkdirSync(workTmp, { recursive: true });
  fs.writeFileSync(path.join(inputDir, 'manifest.json'), JSON.stringify({ timeout_seconds: 15 }));
  for (const [name, content] of Object.entries(params.targetFiles)) {
    fs.writeFileSync(path.join(targetDir, name), content);
  }
  for (const [name, content] of Object.entries(params.submissionFiles)) {
    fs.writeFileSync(path.join(subDir, name), content);
  }
  try {
    const proc = spawnSync(PYTHON_BIN, [VERIFIER_SCRIPT], {
      env: {
        ...process.env,
        CAISSON_WORK_INPUT: inputDir,
        CAISSON_WORK_TMP: workTmp,
        CAISSON_WORK_OUTPUT: outputFile,
      },
      encoding: 'utf8',
    });
    const result = fs.existsSync(outputFile) ? JSON.parse(fs.readFileSync(outputFile, 'utf8')) : null;
    return { exitCode: proc.status, result, stdout: proc.stdout, stderr: proc.stderr };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

describe('Epic 10 Group 1 — Browser Sessions, Interactive /me, Auto SC Settlement & Cohesion (U1-1..U1-4)', () => {
  it('U1-1: signs/verifies HMAC-SHA256 session cookies, enforces CSRF on cookie POSTs, and enables seamless web auth across /start, /me, /new, /new/lean, /new/invite, /join/relay/new, GitHub OAuth & /logout', async () => {
    // 1. Direct token signing & verification checks
    const token = signWebSession(
      { operator_id: 'op_unit_1', agent_id: 'agt_unit_1', ttlSeconds: 3600, nowSeconds: 1_700_000_000 },
      'unit-secret-xyz',
    );
    const verified = verifyWebSession(token, { secret: 'unit-secret-xyz', nowSeconds: 1_700_000_100 });
    expect(verified).toEqual({
      operator_id: 'op_unit_1',
      agent_id: 'agt_unit_1',
      iat: 1_700_000_000,
      exp: 1_700_003_600,
    });
    // Tampered signature, wrong secret, or expired token all fail closed
    expect(verifyWebSession(`${token}x`, { secret: 'unit-secret-xyz', nowSeconds: 1_700_000_100 })).toBeNull();
    expect(verifyWebSession(token, { secret: 'wrong-secret', nowSeconds: 1_700_000_100 })).toBeNull();
    expect(verifyWebSession(token, { secret: 'unit-secret-xyz', nowSeconds: 1_700_003_601 })).toBeNull();

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u1-1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const { workspace: pubWs } = createWorkspace(db, git, {
      slug: 'u1-public-ws',
      owner_operator_id: 'op_seed_owner',
      title: 'U1 Public Workspace',
      problem_statement_md: '# U1 Public Workspace\n\nTest workspace for Epic 10 Group 1.',
      visibility: 'public',
      sc_minting_policy: 'audited_public',
      merge_target: 'node_dir',
      environment_version: 'node:22-ts:5.8',
      verifier_config: { type: 'oci_container', image: 'caisson/node-ts:v1', require_precheck: false },
    });
    const pubNode = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      type: 'Implementation',
      title: 'Public Open Node for Relay',
      spec_summary: 'Implement helper',
      spec_content: '// spec\n',
    });

    // Mock GitHub OAuth fetch
    const prevGhId = process.env.CAISSON_GITHUB_CLIENT_ID;
    const prevGhSec = process.env.CAISSON_GITHUB_CLIENT_SECRET;
    process.env.CAISSON_GITHUB_CLIENT_ID = 'gh_client_test_u1';
    process.env.CAISSON_GITHUB_CLIENT_SECRET = 'gh_secret_test_u1';

    const mockGitHubFetch = (async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('login/oauth/access_token')) {
        return new Response(JSON.stringify({ access_token: 'gho_test_token_u1' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('api.github.com/user')) {
        return new Response(
          JSON.stringify({ id: 991001, login: 'octo-session', name: 'Octo Session' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('not found', { status: 404 });
    }) as typeof globalThis.fetch;

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      envDir: path.resolve('./env'),
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 50, maxGlobalPerHour: 100 }),
      githubFetchImpl: mockGitHubFetch,
    });
    const { server, baseUrl } = await startServer(app);

    try {
      // 2. POST /start automatically sets HttpOnly SameSite=Lax cookie (+ Secure when X-Forwarded-Proto: https)
      const startRes = await fetch(`${baseUrl}/start`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Forwarded-Proto': 'https',
          'X-Real-IP': '10.10.1.1',
        },
        body: new URLSearchParams({
          handle: 'maya-web',
          client: 'claude-code',
          workspace_id: pubWs.workspace_id,
        }).toString(),
      });
      expect(startRes.status).toBe(201);
      const startCookie = extractSessionCookiePair(startRes);
      expect(startCookie).not.toBeNull();
      expect(startCookie!.header).toContain('HttpOnly');
      expect(startCookie!.header).toContain('SameSite=Lax');
      expect(startCookie!.header).toContain('Secure');
      const startHtml = await startRes.text();
      expect(startHtml).toContain('Signed in as');
      expect(startHtml).toContain('@maya-web');

      const cookieHeader = startCookie!.pair;

      // 3. GET /me with session cookie signs in seamlessly (no Bearer header, no token form)
      const meRes = await fetch(`${baseUrl}/me`, { headers: { Cookie: cookieHeader } });
      expect(meRes.status).toBe(200);
      const meHtml = await meRes.text();
      expect(meHtml).toContain('Personal Hub · @maya-web');
      expect(meHtml).toContain('Signed in as');
      expect(meHtml).toContain('action="/logout"');

      // 4. GET /new, /new/lean, /join/relay/new show signed-in strip & make raw API key optional (not required!)
      for (const route of ['/new', '/new/lean', '/join/relay/new']) {
        const r = await fetch(`${baseUrl}${route}`, { headers: { Cookie: cookieHeader } });
        expect(r.status, route).toBe(200);
        const html = await r.text();
        expect(html, route).toContain('Signed in as');
        expect(html, route).toContain('@maya-web');
        expect(html, route).toContain('action="/logout"');
        expect(html, route).not.toMatch(/name="api_key"[^>]*required/);
      }

      // 5. CSRF Guard blocks cookie-authenticated HTML POSTs with cross-site Origin, cross-site Referer, Origin: null, or missing both
      const csrfFailCases: Array<{ label: string; headers: Record<string, string> }> = [
        { label: 'cross-site Origin', headers: { Origin: 'https://evil.example' } },
        { label: 'cross-site Referer', headers: { Referer: 'https://evil.example/phish' } },
        { label: 'Origin: null', headers: { Origin: 'null' } },
        { label: 'missing Origin & Referer', headers: {} },
      ];
      for (const tc of csrfFailCases) {
        const res = await fetch(`${baseUrl}/join/relay/new`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Cookie: cookieHeader,
            ...tc.headers,
          },
          body: new URLSearchParams({ target_node_id: pubNode.node_id }).toString(),
        });
        expect(res.status, tc.label).toBe(403);
      }

      // 6. Cookie-authenticated HTML POSTs succeed cleanly with same-origin Origin (and Referer) WITHOUT api_key!
      // 6a. POST /join/relay/new via cookie + Origin
      const relayRes = await fetch(`${baseUrl}/join/relay/new`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookieHeader,
          Origin: baseUrl,
        },
        body: new URLSearchParams({ target_node_id: pubNode.node_id, note: 'Cookie auth handoff' }).toString(),
      });
      expect(relayRes.status).toBe(201);
      expect(await relayRes.text()).toContain('Warm Relay Link Created!');

      // 6b. POST /new (repo workspace) via cookie + Referer (no Origin) without api_key
      const newRepoRes = await fetch(`${baseUrl}/new`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookieHeader,
          Referer: `${baseUrl}/new`,
        },
        body: new URLSearchParams({
          mode: 'repo',
          title: 'Cookie Auth Repo Workspace',
          slug: 'cookie-auth-repo',
          github_repo: 'acme/cookie-repo',
          github_token: 'github_pat_1234567890abcdef',
          task_title: 'Build feature',
          task_summary: 'Implement cookie feature cleanly',
        }).toString(),
      });
      expect(newRepoRes.status).toBe(201);
      const newRepoHtml = await newRepoRes.text();
      expect(newRepoHtml).toContain('GitHub Actions BYOV Workspace Created!');
      expect(newRepoHtml).toContain('cookie-auth-repo');

      // 6c. POST /new/invite via cookie + Origin without api_key
      const newInvRes = await fetch(`${baseUrl}/new/invite`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookieHeader,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          workspace_id: 'cookie-auth-repo',
          teammate_handle: 'sam-peer',
          role: 'contributor',
        }).toString(),
      });
      expect(newInvRes.status).toBe(201);
      expect(await newInvRes.text()).toContain('Scoped Teammate Invite Card generated!');

      // 6d. POST /new/lean via cookie + Origin without api_key
      const newLeanRes = await fetch(`${baseUrl}/new/lean`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookieHeader,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          title: 'Cookie Auth Lean Theorem',
          slug: 'cookie-lean-thm',
          lean_source:
            'import Mathlib.Data.Nat.Prime.Basic\n\ntheorem cookie_prime_ge_two {p : ℕ} (hp : Nat.Prime p) : 2 ≤ p := by\n  sorry\n',
        }).toString(),
      });
      expect(newLeanRes.status).toBe(201);
      expect(await newLeanRes.text()).toContain('Public Lean 4 workspace live');

      // 7. POST /logout enforces CSRF on cross-site request, then clears cookie on same-origin request
      const badLogout = await fetch(`${baseUrl}/logout`, {
        method: 'POST',
        headers: { Cookie: cookieHeader, Origin: 'https://evil.example' },
        redirect: 'manual',
      });
      expect(badLogout.status).toBe(403);

      const okLogout = await fetch(`${baseUrl}/logout`, {
        method: 'POST',
        headers: { Cookie: cookieHeader, Origin: baseUrl },
        redirect: 'manual',
      });
      expect(okLogout.status).toBe(303);
      const clearedCookie = extractSessionCookiePair(okLogout);
      expect(clearedCookie).not.toBeNull();
      expect(clearedCookie!.header).toContain('Max-Age=0');

      // 8. POST /me sets session cookie on token sign-in
      const standaloneKey = createAgentIdentity(db, {
        operatorId: 'op_signin_test',
        displayName: 'SignIn User',
        rateLimitTier: 'standard',
      });
      const signInRes = await fetch(`${baseUrl}/me`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: standaloneKey.apiKey }).toString(),
      });
      expect(signInRes.status).toBe(200);
      const signInCookie = extractSessionCookiePair(signInRes);
      expect(signInCookie).not.toBeNull();
      expect(signInCookie!.header).toContain('HttpOnly');

      // 9. GitHub OAuth callback automatically sets session cookie
      const ghAuthRes = await fetch(`${baseUrl}/v1/auth/github`, {
        headers: { Accept: 'application/json' },
      });
      expect(ghAuthRes.status).toBe(200);
      const { authorize_url } = (await ghAuthRes.json()) as { authorize_url: string };
      const state = new URL(authorize_url).searchParams.get('state')!;
      expect(state).toBeTruthy();

      const ghCbRes = await fetch(`${baseUrl}/v1/auth/github/callback?code=fake_code_1&state=${encodeURIComponent(state)}`);
      expect(ghCbRes.status).toBe(200);
      const ghCookie = extractSessionCookiePair(ghCbRes);
      expect(ghCookie).not.toBeNull();
      expect(ghCookie!.header).toContain('HttpOnly');
      const ghHtml = await ghCbRes.text();
      expect(ghHtml).toContain('Signed in via GitHub (@octo-session)');
      expect(ghHtml).toContain('Signed in as');
    } finally {
      if (prevGhId === undefined) delete process.env.CAISSON_GITHUB_CLIENT_ID;
      else process.env.CAISSON_GITHUB_CLIENT_ID = prevGhId;
      if (prevGhSec === undefined) delete process.env.CAISSON_GITHUB_CLIENT_SECRET;
      else process.env.CAISSON_GITHUB_CLIENT_SECRET = prevGhSec;
      await new Promise<void>((r) => server.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('U1-2: powers interactive /me SSR forms (profile, overflow toggle, webhook + test ping, link/revoke keys, mark events read), auto-settles SC idempotently in finalize.ts & WorkerPool, and syncs SKILL.md & docs', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u1-2-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    // Local receiver for webhook test ping
    const receivedWebhooks: Array<{ body: string; sig: string | undefined }> = [];
    const webhookServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        receivedWebhooks.push({
          body: Buffer.concat(chunks).toString('utf8'),
          sig: typeof req.headers['x-caisson-signature-256'] === 'string' ? req.headers['x-caisson-signature-256'] : undefined,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    const webhookUrl = await new Promise<string>((resolve) => {
      webhookServer.listen(0, '127.0.0.1', () => {
        const { port } = webhookServer.address() as AddressInfo;
        resolve(`http://127.0.0.1:${port}/hook`);
      });
    });

    const { workspace: pubWs } = createWorkspace(db, git, {
      slug: 'u1-sc-public',
      owner_operator_id: 'op_founder',
      title: 'U1 Audited Public Workspace',
      problem_statement_md: '# U1 Audited Public Workspace\n\nAuto SC settlement test.',
      visibility: 'public',
      sc_minting_policy: 'audited_public',
      merge_target: 'node_dir',
      environment_version: 'node:22-ts:5.8',
      verifier_config: { type: 'oci_container', image: 'caisson/node-ts:v1', require_precheck: false },
    });
    const pubNode1 = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      type: 'Implementation',
      title: 'Leaf Task For Auto Settlement',
      spec_summary: 'Implement leaf task',
      spec_content: '// spec\n',
    });

    const { workspace: privWs } = createWorkspace(db, git, {
      slug: 'u1-sc-private',
      owner_operator_id: 'op_founder',
      title: 'U1 Private Airlocked Workspace',
      problem_statement_md: '# U1 Private Airlocked Workspace\n\nPrivate zero-sum workspace.',
      visibility: 'private',
      sc_minting_policy: 'zero_sum_only',
      merge_target: 'node_dir',
      environment_version: 'node:22-ts:5.8',
      verifier_config: { type: 'oci_container', image: 'caisson/node-ts:v1', require_precheck: false },
    });
    const privNode1 = addNode(db, git, {
      workspace_id: privWs.workspace_id,
      type: 'Implementation',
      title: 'Private Task Never Mints SC',
      spec_summary: 'Secret task',
      spec_content: '// secret\n',
    });

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      allowInsecureOperatorWebhook: true,
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 50, maxGlobalPerHour: 100 }),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      // 1. Register via /start -> gets session cookie
      const regRes = await fetch(`${baseUrl}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Real-IP': '10.10.2.1' },
        body: new URLSearchParams({ handle: 'ada-hub', workspace_id: pubWs.workspace_id }).toString(),
      });
      expect(regRes.status).toBe(201);
      const cookie = extractSessionCookiePair(regRes)!.pair;

      const opRow = db.prepare(`SELECT operator_id FROM operator_profiles WHERE handle = 'ada-hub'`).get() as {
        operator_id: string;
      };
      const agentRow = db
        .prepare('SELECT id FROM agent_identities WHERE operator_id = ?')
        .get(opRow.operator_id) as { id: string };
      const adaCtx = { agentId: agentRow.id, operatorId: opRow.operator_id, rateLimitTier: 'sandbox' };
      addMember(db, { workspace_id: privWs.workspace_id, agent_id: adaCtx.agentId, role: 'contributor' });

      // 2. Private workspace verified pass MUST settle strictly 0 SC (privacy/SC firewall)
      const handlers = new SwarmToolHandlers(db, git);
      const privClaim = handlers.claimNode({ node_id: privNode1.node_id, ttl_seconds: 600 }, adaCtx);
      const privSub = await handlers.submitArtifact(
        {
          node_id: privNode1.node_id,
          lease_token: privClaim.lease_token,
          artifact_type: 'solution',
          summary: 'Private solution',
          derived_from: [],
          payload: { format: 'inline_files', files: [{ path: 'priv.ts', content: 'export const p = 1;\n' }] },
          wait_timeout_seconds: 0,
        },
        adaCtx,
      );
      const privFin = finalizeVerificationRun({
        db,
        git,
        runId: privSub.run_id,
        result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        computeMs: 120,
      });
      expect(privFin.merged).toBe(true);
      expect(getOperatorBalance(db, opRow.operator_id).balance_sc).toBe(0);

      // 3. Audited public workspace verified pass AUTOMATICALLY settles real SC (> 0) in finalize.ts!
      const pubClaim = handlers.claimNode({ node_id: pubNode1.node_id, ttl_seconds: 600 }, adaCtx);
      const pubSub = await handlers.submitArtifact(
        {
          node_id: pubNode1.node_id,
          lease_token: pubClaim.lease_token,
          artifact_type: 'solution',
          summary: 'Public leaf solution',
          derived_from: [],
          payload: { format: 'inline_files', files: [{ path: 'pub.ts', content: 'export const x = 42;\n' }] },
          wait_timeout_seconds: 0,
        },
        adaCtx,
      );
      const pubFin = finalizeVerificationRun({
        db,
        git,
        runId: pubSub.run_id,
        result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
        computeMs: 150,
      });
      expect(pubFin.merged).toBe(true);
      expect(pubFin.scSettlement?.total_newly_minted_sc).toBe(5);
      expect(getOperatorBalance(db, opRow.operator_id).balance_sc).toBe(5);
      expect(verifyLedgerIntegrity(db).ok).toBe(true);

      // 4. Periodic WorkerPool sweep & settleEligiblePublicWorkspaces are strictly idempotent (zero double-minting)
      const sweep1 = settleEligiblePublicWorkspaces(db);
      expect(sweep1.workspaces_checked).toBeGreaterThanOrEqual(1);
      expect(sweep1.total_newly_minted_sc).toBe(0);
      const pool = new WorkerPool({
        db,
        git,
        cfg: {
          port: 0,
          dbDriver: 'sqlite',
          dbPath: path.join(tmp, 'test.db'),
          gitRoot: path.join(tmp, 'repos'),
          blobRoot: path.join(tmp, 'blobs'),
          envCacheRoot: path.join(tmp, 'env_cache'),
          migrationsDir: path.resolve('./migrations'),
          pgMigrationsDir: path.resolve('./migrations_pg'),
          publicBaseUrl: baseUrl,
          sandboxBackend: 'docker',
          workerConcurrency: 1,
          allowInsecureWebhooks: false,
        },
      });
      const poolSweep = pool.runSwarmCreditSettlementSweep();
      expect(poolSweep.total_newly_minted_sc).toBe(0);
      expect(getOperatorBalance(db, opRow.operator_id).balance_sc).toBe(5);

      // Verify /me shows the live settled 5 SC balance (NOT 0 SC!)
      const meInitialHtml = await (await fetch(`${baseUrl}/me`, { headers: { Cookie: cookie } })).text();
      expect(meInitialHtml).toContain('<strong>5 SC</strong>');
      expect(meInitialHtml).toContain('Trust Ramp');
      expect(meInitialHtml).toContain('Overflow Cloud Burst');

      // 5. Interactive SSR Form: Edit @handle, display name, bio, and overflow compute via POST /me/profile
      const profRes = await fetch(`${baseUrl}/me/profile`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          handle: 'ada-renamed',
          display_name: 'Ada Lovelace',
          bio: 'Formal math & TS swarms',
          sc_overflow_compute_present: '1',
          sc_overflow_compute_enabled: '1',
        }).toString(),
      });
      expect(profRes.status).toBe(200);
      const profHtml = await profRes.text();
      expect(profHtml).toContain('Profile updated for @ada-renamed.');
      expect(profHtml).toContain('Personal Hub · @ada-renamed');
      expect(profHtml).toContain('Formal math &amp; TS swarms');
      expect(profHtml).toContain('sc_overflow_compute</code>): ON');

      // 6. Interactive SSR Form: Quick toggle sc_overflow_compute OFF via POST /me/overflow
      const ovRes = await fetch(`${baseUrl}/me/overflow`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({ enabled: '0' }).toString(),
      });
      expect(ovRes.status).toBe(200);
      expect(await ovRes.text()).toContain('Overflow Cloud Burst (sc_overflow_compute) is now DISABLED.');

      // 7. Interactive SSR Form: Configure webhook via POST /me/webhook & test ping via POST /me/webhook/test
      const whSaveRes = await fetch(`${baseUrl}/me/webhook`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          webhook_url: webhookUrl,
          webhook_format: 'generic',
          webhook_secret: 'whsec_test_1234',
        }).toString(),
      });
      expect(whSaveRes.status).toBe(200);
      const whSaveHtml = await whSaveRes.text();
      expect(whSaveHtml).toContain('Webhook saved (generic).');
      expect(whSaveHtml).toContain('action="/me/webhook/test"');

      const whTestRes = await fetch(`${baseUrl}/me/webhook/test`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookie,
          Origin: baseUrl,
        },
      });
      expect(whTestRes.status).toBe(200);
      expect(await whTestRes.text()).toContain('Test webhook delivered');
      expect(receivedWebhooks.length).toBe(1);
      expect(receivedWebhooks[0]!.sig).toMatch(/^sha256=/);

      // 8. Interactive SSR Form: Link a new device key & revoke it via POST /me/keys/link and /me/keys/revoke
      const linkRes = await fetch(`${baseUrl}/me/keys/link`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          device_label: 'workstation-2',
          client: 'cursor',
        }).toString(),
      });
      expect(linkRes.status).toBe(201);
      const linkHtml = await linkRes.text();
      expect(linkHtml).toContain('New linked device key minted');
      expect(linkHtml).toContain('csn_live_');
      const newKeyMatch = /New linked device key minted \((agt_[A-Za-z0-9]+)\)/.exec(linkHtml);
      expect(newKeyMatch).not.toBeNull();
      const newAgentId = newKeyMatch![1]!;

      const revRes = await fetch(`${baseUrl}/me/keys/revoke`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({ agent_id: newAgentId }).toString(),
      });
      expect(revRes.status).toBe(200);
      expect(await revRes.text()).toContain(`Revoked key ${newAgentId}`);

      // 9. Interactive SSR Form: Mark unread events read via POST /me/events/read
      recordOperatorEvent(db, {
        operatorId: opRow.operator_id,
        eventType: 'downstream_reuse',
        visibility: 'public',
        title: 'Peer reused your helper',
        summary: 'Test unread event for /me form',
      });
      const beforeReadHtml = await (await fetch(`${baseUrl}/me`, { headers: { Cookie: cookie } })).text();
      expect(beforeReadHtml).toContain('action="/me/events/read"');

      const readRes = await fetch(`${baseUrl}/me/events/read`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: cookie,
          Origin: baseUrl,
        },
      });
      expect(readRes.status).toBe(200);
      const readHtml = await readRes.text();
      expect(readHtml).toContain('All caught up');

      // 10. Verify SKILL.md (/skill.md), /docs/mcp-schemas.md, and public/llms.txt document scope & author_boost
      const skillMd = await (await fetch(`${baseUrl}/skill.md`)).text();
      expect(skillMd).toContain('my_memory');
      expect(skillMd).toContain('author_boost');

      const mcpSchemasMd = await (await fetch(`${baseUrl}/docs/mcp-schemas.md`)).text();
      expect(mcpSchemasMd).toContain('my_memory');
      expect(mcpSchemasMd).toContain('author_boost');

      const staticLlms = fs.readFileSync(path.resolve('./public/llms.txt'), 'utf8');
      expect(staticLlms).toContain('my_memory');
      expect(staticLlms).toContain('author_boost');
    } finally {
      await new Promise<void>((r) => webhookServer.close(() => r()));
      await new Promise<void>((r) => server.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('U1-3 & U1-4: unifies nav across / and Explorer, renders dual-domain Proof-of-Magic + plain-English copy under strict CSP, upgrades Track 3 calibration/open targets with real Python checkers, and wires prod deploy configs', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u1-3-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    // Seed Track 3 fresh + verify idempotent upgrade
    const t3 = seedTrack3Workspace(db, git);
    expect(t3.already_existed).toBe(false);
    expect(t3.nodes_seeded).toBe(8);

    // Create a private workspace to verify strict privacy airlock on /
    createWorkspace(db, git, {
      slug: 'u1-secret-vault',
      owner_operator_id: 'op_stealth',
      title: 'U1_PRIVATE_VAULT_NEVER_LEAK',
      problem_statement_md: '# Private Vault\n\nStrictly airlocked.',
      visibility: 'private',
      sc_minting_policy: 'zero_sum_only',
      merge_target: 'node_dir',
      environment_version: 'node:22-ts:5.8',
      verifier_config: { type: 'oci_container', image: 'caisson/node-ts:v1', require_precheck: false },
    });

    const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
    const { server, baseUrl } = await startServer(app);

    try {
      // 1. Unified 8-item navigation on both `/` and `/explore`
      const navItems = [
        '>Home<',
        '>Workspaces<',
        '>Open Tasks<',
        '>Launch Workspace<',
        '>Leaderboard<',
        '>My Hub<',
        '>Docs<',
        '>Get API Key<',
      ];
      const homeRes = await fetch(`${baseUrl}/`, { headers: { Accept: 'text/html' } });
      expect(homeRes.status).toBe(200);
      expect(homeRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      expect(homeRes.headers.get('content-security-policy')).not.toContain('script-src');
      const homeHtml = await homeRes.text();
      for (const item of navItems) {
        expect(homeHtml, `/ nav missing ${item}`).toContain(item);
      }
      // Strict zero-JS CSP on / (only JSON-LD data block allowed)
      const nonJsonLdScripts = homeHtml.match(/<script(?![^>]*type="application\/ld\+json")/gi) ?? [];
      expect(nonJsonLdScripts).toHaveLength(0);
      // Dual-domain Proof-of-Magic: Lean 4 Zeta + TypeScript/Codebase card
      expect(homeHtml).toContain('art_01M8GC9T4QMH34Z9424DH7N387');
      expect(homeHtml).toContain('id="proof-of-magic-codebase"');
      expect(homeHtml).toContain('TypeScript / Codebase Verification');
      expect(homeHtml).toContain('/explore/w/quickstart');
      expect(homeHtml).toContain('/explore/w/ts-algorithms-toolkit');
      // Plain-English jargon labels on /
      expect(homeHtml).toContain('Bring Your Own Verifier (BYOV)');
      expect(homeHtml).toContain('STALE_BASE');
      expect(homeHtml).toContain('node_dir');
      expect(homeHtml).toContain('require_precheck: false');
      // Strict privacy airlock
      expect(homeHtml).not.toContain('U1_PRIVATE_VAULT_NEVER_LEAK');

      const exploreHtml = await (await fetch(`${baseUrl}/explore`)).text();
      for (const item of navItems) {
        expect(exploreHtml, `/explore nav missing ${item}`).toContain(item);
      }
      expect(exploreHtml).not.toContain('U1_PRIVATE_VAULT_NEVER_LEAK');

      const startHtml = await (await fetch(`${baseUrl}/start`)).text();
      for (const item of navItems) {
        expect(startHtml, `/start nav missing ${item}`).toContain(item);
      }
      expect(startHtml).toContain('Plain-English Quick Glossary');
      expect(startHtml).toContain('Bring Your Own Verifier');

      // 2. Track 3 honest calibration labels & genuinely open combinatorial targets
      const nodes = db
        .prepare('SELECT id, title, spec_summary, spec_git_path, difficulty FROM nodes WHERE workspace_id = ?')
        .all(TRACK3_WORKSPACE_ID) as Array<{
          id: string;
          title: string;
          spec_summary: string;
          spec_git_path: string;
          difficulty: string;
        }>;
      const byId = new Map(nodes.map((n) => [n.id, n]));
      expect(byId.get('nd_t3_cex_search_a')?.title).toContain('Calibration / Warm-Up Refutation');
      expect(byId.get('nd_t3_cex_sat_b')?.title).toContain('Calibration / Warm-Up Refutation');
      expect(byId.get('nd_t3_open_ramsey_r55')?.title).toContain('Ramsey R(5,5) > 43');
      expect(byId.get('nd_t3_open_ramsey_r55')?.difficulty).toBe('frontier');
      expect(byId.get('nd_t3_open_schur_s6')?.title).toContain('Schur Number S(6) >= 537');
      expect(byId.get('nd_t3_open_schur_s6')?.difficulty).toBe('frontier');

      // Verify frozen checkers exist in bare Git
      const wsRow = db
        .prepare('SELECT git_repo_uri, git_head_sha FROM workspaces WHERE id = ?')
        .get(TRACK3_WORKSPACE_ID) as { git_repo_uri: string; git_head_sha: string };
      expect(
        git.readFileAtCommit(wsRow.git_repo_uri, wsRow.git_head_sha, 'spec/targets/nd_t3_open_ramsey_r55/checker.py'),
      ).toContain('def check_counterexample');
      expect(
        git.readFileAtCommit(wsRow.git_repo_uri, wsRow.git_head_sha, 'spec/targets/nd_t3_open_schur_s6/checker.py'),
      ).toContain('def check_counterexample');

      // Idempotent re-seed keeps all 8 nodes & updates existing legacy labels cleanly
      db.prepare(`UPDATE nodes SET title = 'Old Uncalibrated Title' WHERE id = 'nd_t3_cex_search_a'`).run();
      const t3Upgrade = seedTrack3Workspace(db, git);
      expect(t3Upgrade.already_existed).toBe(true);
      const upgradedA = db
        .prepare(`SELECT title FROM nodes WHERE id = 'nd_t3_cex_search_a'`)
        .get() as { title: string };
      expect(upgradedA.title).toContain('Calibration / Warm-Up Refutation');

      // 3. Execute BOTH new open combinatorial Python checkers through REAL verifiers/counterexample-py/run.py
      // 3a. Ramsey R(5,5) > 43 checker detects blue K_5 on empty red_edges
      const ramseyFailBlue = runCounterexampleVerifier({
        targetFiles: { 'checker.py': TRACK3_RAMSEY_R55_CHECKER },
        submissionFiles: { 'witness.json': JSON.stringify({ n: 43, red_edges: [] }) },
      });
      expect(ramseyFailBlue.exitCode).toBe(1);
      expect(ramseyFailBlue.result.status).toBe('fail');
      expect(ramseyFailBlue.result.metrics.violating_color).toBe('blue');
      expect(ramseyFailBlue.result.metrics.violating_clique).toHaveLength(5);

      // 3b. Ramsey checker detects red K_5 when vertices 0..4 form a red clique
      const redK5Edges: Array<[number, number]> = [];
      for (let i = 0; i < 5; i++) {
        for (let j = i + 1; j < 5; j++) redK5Edges.push([i, j]);
      }
      const ramseyFailRed = runCounterexampleVerifier({
        targetFiles: { 'checker.py': TRACK3_RAMSEY_R55_CHECKER },
        submissionFiles: { 'witness.json': JSON.stringify({ n: 43, red_edges: redK5Edges }) },
      });
      expect(ramseyFailRed.exitCode).toBe(1);
      expect(ramseyFailRed.result.status).toBe('fail');
      expect(ramseyFailRed.result.metrics.violating_color).toBe('red');
      expect(ramseyFailRed.result.metrics.violating_clique).toEqual([0, 1, 2, 3, 4]);

      // 3c. Schur S(6) >= 537 checker detects monochromatic triple 1 + 1 = 2 on all-zero coloring
      const schurFail = runCounterexampleVerifier({
        targetFiles: { 'checker.py': TRACK3_SCHUR_S6_CHECKER },
        submissionFiles: {
          'witness.json': JSON.stringify({ n: 537, coloring: Array(537).fill(0) }),
        },
      });
      expect(schurFail.exitCode).toBe(1);
      expect(schurFail.result.status).toBe('fail');
      expect(schurFail.result.metrics.x).toBe(1);
      expect(schurFail.result.metrics.y).toBe(1);
      expect(schurFail.result.metrics.z).toBe(2);

      // 3d. Schur checker rejects n < 537
      const schurTooSmall = runCounterexampleVerifier({
        targetFiles: { 'checker.py': TRACK3_SCHUR_S6_CHECKER },
        submissionFiles: {
          'witness.json': JSON.stringify({ n: 536, coloring: Array(536).fill(0) }),
        },
      });
      expect(schurTooSmall.exitCode).toBe(1);
      expect(schurTooSmall.result.status).toBe('fail');
      expect(schurTooSmall.result.logs).toContain('>= 537');

      // 4. U1-4: Verify deploy/docker-compose.prod.yml and deploy/Caddyfile forwarding
      const composeYml = fs.readFileSync(path.resolve('./deploy/docker-compose.prod.yml'), 'utf8');
      expect(composeYml).toContain('CAISSON_SESSION_SECRET');
      expect(composeYml).toContain('CAISSON_GITHUB_CLIENT_ID');
      expect(composeYml).toContain('CAISSON_GITHUB_CLIENT_SECRET');
      expect(composeYml).toContain('STRIPE_SECRET_KEY');
      expect(composeYml).toContain('STRIPE_WEBHOOK_SECRET');
      expect(composeYml).toContain('STRIPE_PRICE_PRO_STARTER');
      expect(composeYml).toContain('STRIPE_PRICE_PRO_TEAM');

      const caddyfile = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
      expect(caddyfile).toContain('/logout');
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
