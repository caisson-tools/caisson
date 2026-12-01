// tests/quickstartOnboarding.test.ts
// Epic 7 (OB-1, OB-2, OB-3, OB-4) end-to-end verification:
//   - OB-1: Human + Agent Landing Page (`GET /`), live metrics, privacy airlock, content negotiation & Caddyfile
//   - OB-2: Self-Serve `/start` + `POST /v1/onboarding/register` (rate limits, sandbox quota, client configs) & Read-Only Demo MCP
//   - OB-3: `ws_quickstart` + `ws_quickstart_lean` 90-Second Sandbox full loop (Read DAG -> Hit Dead End -> Reuse Helper -> Claim -> Real Node/TS Verify -> Attribution Tree)
//   - OB-4: Live `/docs/*.md` (zero 404s from `/llms.txt`), `caisson doctor` CLI, upgraded invite cards & refreshed static discovery files

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http2 from 'node:http2';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { describe, expect, it } from 'vitest';
import { createWorkspace } from '../src/admin/workspaceAdmin.js';
import { runStageAFileCheck } from '../src/audit/stageA.js';
import { runCliAsync } from '../src/cli/caissonCli.js';
import { runCaissonDoctor } from '../src/cli/doctor.js';
import { formatWorkspaceInviteCard } from '../src/cli/inviteCard.js';
import { openDatabase } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp, handleMcpWebRequest } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { renderRootLlmsTxt } from '../src/web/discoveryRoutes.js';
import { listDocSlugs } from '../src/web/docsRoutes.js';
import { OnboardingRateLimiter } from '../src/web/onboardingRoutes.js';
import { processNextRun } from '../src/worker/loop.js';
import { seedQuickstartWorkspaces } from '../scripts/seed-quickstart.js';

function tryGenerateSelfSignedCert(dir: string): { key: Buffer; cert: Buffer } | null {
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  try {
    execFileSync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath, '-out', certPath,
        '-days', '1', '-subj', '/CN=127.0.0.1',
      ],
      { stdio: 'pipe' },
    );
    return { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) };
  } catch {
    return null;
  }
}

function createLocalNodeVerifierRunner(repoRoot: string) {
  const verifierScript = path.join(repoRoot, 'verifiers/node-ts-repo/verify.mjs');
  return (params: { inputDir: string; outputDir: string; timeoutSec: number }) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-qs-verify-'));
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

async function callMcpTool(
  mcpUrl: string,
  authHeader: string | undefined,
  toolName: string,
  args: Record<string, unknown>,
  customFetch?: typeof globalThis.fetch,
) {
  const client = new Client({ name: 'epic7-test-client', version: '0.2.0' });
  const headers: Record<string, string> = {};
  if (authHeader !== undefined) headers.Authorization = authHeader;
  const transport = new StreamableHTTPClientTransport(new URL(mcpUrl), {
    requestInit: { headers },
    ...(customFetch ? { fetch: customFetch } : {}),
  });
  await client.connect(transport);
  try {
    const res = await client.callTool({ name: toolName, arguments: args });
    const textItem = Array.isArray(res.content)
      ? res.content.find((c: any) => c?.type === 'text')
      : null;
    const data = textItem && 'text' in textItem ? JSON.parse(String(textItem.text)) : null;
    return { isError: Boolean(res.isError), data };
  } finally {
    await Promise.allSettled([client.close(), transport.close()]);
  }
}

describe('Epic 7 — Frictionless Onboarding & Front Door (OB-1 through OB-4)', () => {
  it('OB-1 & OB-4: serves Landing Page (/), enforces privacy airlock & content negotiation, serves all /docs/*.md with zero 404s, and validates Caddyfile & static discovery files', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-epic7-frontdoor-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
    createWorkspace(db, git, {
      id: 'ws_epic7_secret',
      slug: 'epic7-secret-vault',
      owner_operator_id: 'op_owner',
      title: 'Top Secret Private Vault',
      problem_statement_md: '# Classified',
      visibility: 'private',
      environment_version: 'node:22-ts:5.8',
    });

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      // 1. OB-1 Landing Page HTML
      const homeRes = await fetch(`${base}/`, { headers: { Accept: 'text/html,application/xhtml+xml' } });
      expect(homeRes.status).toBe(200);
      expect(homeRes.headers.get('content-type')).toContain('text/html');
      expect(homeRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      expect(homeRes.headers.get('vary')).toContain('Accept');
      const homeEtag = homeRes.headers.get('etag');
      expect(homeEtag).toBeTruthy();

      const homeHtml = await homeRes.text();
      // Story B + Story C hero framing + Story A supporting
      expect(homeHtml).toContain('Airlocked Multiplayer Agents');
      expect(homeHtml).toContain('Compound Shared Memory');
      expect(homeHtml).toContain('Zero-Install Cloud Verification Oracles');
      expect(homeHtml).toContain('Human: Connect in 60s');
      expect(homeHtml).toContain('Agent: /llms.txt');
      expect(homeHtml).toContain('ws_quickstart');
      expect(homeHtml).not.toContain('Top Secret Private Vault');
      expect(homeHtml).not.toContain('epic7-secret-vault');

      // 304 conditional cache hit
      const home304 = await fetch(`${base}/`, {
        headers: { Accept: 'text/html', 'If-None-Match': homeEtag! },
      });
      expect(home304.status).toBe(304);

      // Accept: text/markdown on / serves dynamic /llms.txt
      const homeMdRes = await fetch(`${base}/`, { headers: { Accept: 'text/markdown' } });
      expect(homeMdRes.status).toBe(200);
      expect(homeMdRes.headers.get('content-type')).toContain('text/markdown');
      const homeMd = await homeMdRes.text();
      expect(homeMd).toContain('# Caisson');
      expect(homeMd).toContain('ws_quickstart');
      expect(homeMd).not.toContain('epic7-secret-vault');

      // 2. OB-4 Live /docs/*.md pages & zero broken links from dynamic /llms.txt
      const llmsRes = await fetch(`${base}/llms.txt`);
      expect(llmsRes.status).toBe(200);
      const llmsBody = await llmsRes.text();

      const docSlugs = listDocSlugs();
      expect(docSlugs).toEqual(
        expect.arrayContaining([
          'quickstart',
          'mcp-schemas',
          'cli',
          'byov-contract',
          'formalization-audit',
          'security',
        ]),
      );

      // Every https://caisson.tools/... path referenced in dynamic /llms.txt must return HTTP 200!
      const matches = Array.from(llmsBody.matchAll(/https:\/\/caisson\.tools(\/[a-zA-Z0-9._/-]*)/g));
      expect(matches.length).toBeGreaterThanOrEqual(10);
      const uniquePaths = Array.from(new Set(matches.map((m) => m[1] || '/')));
      for (const p of uniquePaths) {
        const r = await fetch(`${base}${p}`);
        expect(r.status, `Broken link in /llms.txt: ${p}`).toBe(200);
      }

      // Legacy alias /docs/caisson.md and /docs/custom-workspace.md also resolve cleanly
      expect((await fetch(`${base}/docs/caisson.md`)).status).toBe(200);
      expect((await fetch(`${base}/docs/custom-workspace.md`)).status).toBe(200);
      expect((await fetch(`${base}/docs/nonexistent.md`)).status).toBe(404);

      // Content negotiation on /docs/quickstart
      const docHtml = await fetch(`${base}/docs/quickstart`, { headers: { Accept: 'text/html' } });
      expect(docHtml.status).toBe(200);
      expect(docHtml.headers.get('content-type')).toContain('text/html');
      expect(await docHtml.text()).toContain('<link rel="alternate" type="text/markdown" href="/docs/quickstart.md">');

      // /artifacts/index.md and /artifacts/dead-ends.md enforce privacy airlock
      const artIdx = await (await fetch(`${base}/artifacts/index.md`)).text();
      expect(artIdx).toContain('art_qs_helper_normalize');
      expect(artIdx).not.toContain('art_qs_deadend_regex');

      const deadIdx = await (await fetch(`${base}/artifacts/dead-ends.md`)).text();
      expect(deadIdx).toContain('art_qs_deadend_regex');
      expect(deadIdx).toContain('[Superseded / Infra Resolved]');

      // 3. Caddyfile unification & static public/ files check
      const caddy = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
      expect(caddy).toContain('@landing path /');
      expect(caddy).toContain('/start');
      expect(caddy).toContain('/docs/*');
      expect(caddy).toContain('/v1/onboarding/*');

      const staticLlms = fs.readFileSync(path.resolve('./public/llms.txt'), 'utf8');
      expect(staticLlms).toContain('caisson-cli proxy');
      expect(staticLlms).toContain('lean4:v4.33.1');
      expect(staticLlms).not.toContain('lean4:v4.29.0');
      expect(staticLlms).not.toContain('@caisson/cli');

      const pkgJson = JSON.parse(fs.readFileSync(path.resolve('./package.json'), 'utf8'));
      const staticCard = JSON.parse(fs.readFileSync(path.resolve('./public/.well-known/agent-card.json'), 'utf8'));
      expect(staticCard.version).toBe(pkgJson.version);
      expect(staticCard.capabilities.extensions[0].params.stdioCommand).toContain('caisson-cli proxy');
      expect(staticCard.capabilities.extensions[0].params.egressAllowlistHosts).toContain('api.caisson.tools');
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('OB-2, OB-3 & OB-4: runs full 90-second self-serve onboarding loop -> Read-Only Demo Mode -> /start registration -> real Node/TS verification -> Attribution Tree -> caisson doctor', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-epic7-e2e-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    // 1. Seed ws_quickstart + ws_quickstart_lean (idempotent) + a private workspace
    const seeded1 = seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
    const seeded2 = seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
    expect(seeded2.quickstart.workspaceId).toBe('ws_quickstart');
    expect(seeded2.quickstartLean.workspaceId).toBe('ws_quickstart_lean');
    expect(seeded1.quickstart.headSha).toBe(seeded2.quickstart.headSha);

    // Confirm Lean warm-up target passes Stage A static purity audit
    const leanTargetTmp = path.join(tmp, 'nd_qsl_nat_sum_bound.lean');
    const leanTargetSrc = git.readFileAtCommit(
      git.repoPath('quickstart-lean'),
      seeded1.quickstartLean.headSha,
      'spec/target_statements/nd_qsl_nat_sum_bound.lean',
    );
    expect(leanTargetSrc).toBeTruthy();
    fs.writeFileSync(leanTargetTmp, leanTargetSrc!, 'utf8');
    expect(runStageAFileCheck(leanTargetTmp).ok).toBe(true);

    createWorkspace(db, git, {
      id: 'ws_private_airlock',
      slug: 'private-airlock',
      owner_operator_id: 'op_owner',
      title: 'Private Airlock Workspace',
      problem_statement_md: '# Private',
      visibility: 'private',
      environment_version: 'node:22-ts:5.8',
    });

    const rateLimiter = new OnboardingRateLimiter({ maxPerIpPerHour: 3, maxGlobalPerHour: 10 });
    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
      onboardingRateLimiter: rateLimiter,
      onboardingInviteCodes: ['PILOT-VIP-2026'],
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;
      const mcpUrl = `${base}/mcp`;
      const handlers = new SwarmToolHandlers(db, git);

      // Route /mcp through handleMcpWebRequest directly (bypasses Windows local HTTP/1.1
      // text/event-stream chunk-header rewriting while exercising full MCP SDK transport + auth),
      // and delegate all other paths (/healthz, /llms.txt, etc.) to real HTTP fetch.
      const mcpBridgeFetch: typeof globalThis.fetch = async (input, init) => {
        const reqUrl =
          typeof input === 'string'
            ? new URL(input)
            : input instanceof URL
              ? input
              : new URL(input.url);
        if (reqUrl.pathname === '/mcp' && (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase() === 'POST') {
          const reqObj = input instanceof Request ? input : new Request(reqUrl, init);
          const rawText = await reqObj.clone().text();
          const parsedBody = rawText ? JSON.parse(rawText) : undefined;
          return handleMcpWebRequest(db, handlers, reqObj, parsedBody);
        }
        return globalThis.fetch(input, init);
      };

      // 2. OB-2 Read-Only Demo Mode over live /mcp (no auth header AND Bearer demo)
      const demoGraph = await callMcpTool(
        mcpUrl,
        undefined,
        'read_graph',
        { workspace_id: 'ws_quickstart' },
        mcpBridgeFetch,
      );
      expect(demoGraph.isError).toBe(false);
      expect(demoGraph.data.workspace.workspace_id).toBe('ws_quickstart');
      expect(demoGraph.data.dead_end_summaries.some((d: any) => d.artifact_id === 'art_qs_deadend_regex')).toBe(true);

      // Superseded infra dead end is clearly flagged on ws_quickstart_lean (Field Insight #4)
      const demoLeanGraph = await callMcpTool(
        mcpUrl,
        'Bearer demo',
        'read_graph',
        { workspace_id: 'ws_quickstart_lean' },
        mcpBridgeFetch,
      );
      expect(demoLeanGraph.isError).toBe(false);
      const supersededItem = demoLeanGraph.data.dead_end_summaries.find(
        (d: any) => d.artifact_id === 'art_qsl_deadend_old_128mb',
      );
      expect(supersededItem?.superseded).toBe(true);

      // Demo mode can query public cache, cannot read private workspaces, and cannot write
      const demoCache = await callMcpTool(
        mcpUrl,
        'Bearer demo',
        'query_cache',
        { query: 'normalizeKey slug deduper', workspace_id: 'ws_quickstart' },
        mcpBridgeFetch,
      );
      expect(demoCache.isError).toBe(false);
      expect(demoCache.data.results.some((r: any) => r.artifact_id === 'art_qs_helper_normalize')).toBe(true);
      expect(demoCache.data.results.some((r: any) => r.artifact_id === 'art_qs_deadend_regex')).toBe(true);

      const demoPriv = await callMcpTool(
        mcpUrl,
        'Bearer demo',
        'read_graph',
        { workspace_id: 'ws_private_airlock' },
        mcpBridgeFetch,
      );
      expect(demoPriv.isError).toBe(true);
      expect(demoPriv.data.error.code).toBe('UNAUTHORIZED');

      const demoWrite = await callMcpTool(
        mcpUrl,
        'Bearer demo',
        'claim_node',
        { node_id: 'nd_qs_slug_deduper' },
        mcpBridgeFetch,
      );
      expect(demoWrite.isError).toBe(true);
      expect(demoWrite.data.error.code).toBe('UNAUTHORIZED');
      expect(demoWrite.data.error.message).toContain('/start');

      // Invalid Bearer token still fails loudly with HTTP 401
      const badAuthRes = await mcpBridgeFetch(mcpUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: 'Bearer csn_live_invalid_token_0000000000000000',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      expect(badAuthRes.status).toBe(401);

      // 3. OB-2 Self-Serve Registration via POST /v1/onboarding/register & GET/POST /start
      const startPage = await fetch(`${base}/start`);
      expect(startPage.status).toBe(200);
      expect(await startPage.text()).toContain('Mint Instant Sandbox Token');

      // Attempting to register against a private workspace returns 404 (never joins private workspace)
      const privReg = await fetch(`${base}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.0.0.1' },
        body: JSON.stringify({ handle: 'sneaky', workspace_id: 'ws_private_airlock' }),
      });
      expect(privReg.status).toBe(404);

      // Register sandbox agent for ws_quickstart
      const regRes = await fetch(`${base}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.0.0.2' },
        body: JSON.stringify({
          handle: 'alice-ext',
          client: 'cloud-sandbox',
          workspace_id: 'ws_quickstart',
        }),
      });
      expect(regRes.status).toBe(201);
      expect(regRes.headers.get('cache-control')).toBe('no-store');
      const reg = (await regRes.json()) as any;
      expect(reg.api_key).toMatch(/^csn_live_[a-f0-9]{48}$/);
      expect(reg.rate_limit_tier).toBe('sandbox');
      expect(reg.hourly_verification_quota).toBe(10);
      expect(reg.workspaces.some((w: any) => w.workspace_id === 'ws_quickstart')).toBe(true);
      expect(reg.workspaces.some((w: any) => w.workspace_id === 'ws_private_airlock')).toBe(false);
      expect(reg.configs.cloud_sandbox_egress_hosts).toContain('api.caisson.tools');
      expect(reg.configs.human_go_ahead_prompt).toContain('ws_quickstart');
      expect(reg.configs.windows_proxy_json).toContain('caisson-cli');
      expect(reg.configs.doctor_cmd).toContain('caisson-cli doctor');

      // Invite code unlocks standard tier (20/hr) via HTML form POST /start
      const formRes = await fetch(`${base}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Real-IP': '10.0.0.2' },
        body: new URLSearchParams({
          handle: 'bob-vip',
          client: 'windows-proxy',
          workspace_id: 'ws_quickstart',
          invite_code: 'PILOT-VIP-2026',
        }),
      });
      expect(formRes.status).toBe(201);
      const formHtml = await formRes.text();
      expect(formHtml).toContain('Sandbox API key minted');
      expect(formHtml).toContain('csn_live_');
      expect(formHtml).toContain('api.caisson.tools');
      expect(formHtml).toContain('1-Line Human Go-Ahead Prompt');

      // 3rd call succeeds, 4th call from same IP hits 429 Too Many Requests
      const thirdRes = await fetch(`${base}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.0.0.2' },
        body: JSON.stringify({ handle: 'carol-3' }),
      });
      expect(thirdRes.status).toBe(201);

      const fourthRes = await fetch(`${base}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.0.0.2' },
        body: JSON.stringify({ handle: 'dave-4' }),
      });
      expect(fourthRes.status).toBe(429);
      expect(Number(fourthRes.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);

      // 4. OB-3 Complete the 90-second loop with the self-served sandbox token!
      const auth = `Bearer ${reg.api_key}`;
      const g = await callMcpTool(
        mcpUrl,
        auth,
        'read_graph',
        {
          workspace_id: 'ws_quickstart',
          filter: { statuses: ['open'], include_payloads: true },
        },
        mcpBridgeFetch,
      );
      expect(g.isError).toBe(false);
      const baseGitSha = g.data.workspace.git_head_sha;

      const claim = await callMcpTool(
        mcpUrl,
        auth,
        'claim_node',
        {
          node_id: 'nd_qs_slug_deduper',
          ttl_seconds: 600,
          intent_summary: 'Reuse normalizeKey (art_qs_helper_normalize) to implement Unicode-safe dedupeSlugs',
        },
        mcpBridgeFetch,
      );
      expect(claim.isError).toBe(false);
      expect(claim.data.lease_token).toMatch(/^lse_/);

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

      const queued = await callMcpTool(
        mcpUrl,
        auth,
        'submit_artifact',
        {
          node_id: 'nd_qs_slug_deduper',
          lease_token: claim.data.lease_token,
          base_git_sha: baseGitSha,
          summary: 'Implemented dedupeSlugs reusing art_qs_helper_normalize',
          derived_from: ['art_qs_helper_normalize'],
          artifact_type: 'solution',
          semantic_tags: ['quickstart', 'slug', 'unicode'],
          payload: {
            format: 'inline_files',
            files: [{ path: 'src/slugDeduper.ts', content: solutionCode }],
          },
          wait_timeout_seconds: 0,
        },
        mcpBridgeFetch,
      );
      expect(queued.isError).toBe(false);
      // L1-1 repeatable quickstart node stays 'open' for concurrent newcomers while this run queues
      expect(queued.data.node_status).toBe('open');
      expect(queued.data.practice_mode).toBe(true);
      expect(queued.data.run_id).toMatch(/^run_/);

      // Execute the real verifiers/node-ts-repo/verify.mjs BYOV verifier via worker loop
      const processed = await processNextRun({
        db,
        git,
        cfg: {
          port: 0,
          dbPath: path.join(tmp, 'test.db'),
          gitRoot: path.join(tmp, 'repos'),
          blobRoot: path.join(tmp, 'blobs'),
          envCacheRoot: path.join(tmp, 'env_cache'),
          migrationsDir: path.resolve('./migrations'),
          publicBaseUrl: base,
          ociRuntime: '',
          allowInsecureWebhooks: false,
          workerConcurrency: 1,
          workerMaxAttempts: 1,
          workerStalledMs: 60_000,
          workerHeartbeatMs: 5_000,
        },
        disableRetry: true,
        runVerifier: createLocalNodeVerifierRunner(path.resolve('.')),
      });
      expect(processed).toBe(true);

      // Verify practice receipt promotion, reuse_count increment on helper, and live SVG Attribution Tree!
      const practiceNode = db
        .prepare('SELECT status, repeatable, verifier_result FROM nodes WHERE id = ?')
        .get('nd_qs_slug_deduper') as { status: string; repeatable: number; verifier_result: string };
      expect(practiceNode.repeatable).toBe(1);
      expect(practiceNode.status).toBe('open'); // remains open for Users #2..#1,000!
      expect(JSON.parse(practiceNode.verifier_result).status).toBe('pass');

      const completedRun = db
        .prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?')
        .get(queued.data.run_id) as { status: string; artifact_id: string | null };
      expect(completedRun.status).toBe('pass');
      expect(completedRun.artifact_id).toMatch(/^art_/);

      const newArtifact = db
        .prepare("SELECT id FROM artifacts WHERE id = ? AND source_node_id = 'nd_qs_slug_deduper' AND artifact_type = 'solution'")
        .get(completedRun.artifact_id) as { id: string } | undefined;
      expect(newArtifact?.id).toBeTruthy();

      const helperRow = db
        .prepare('SELECT reuse_count FROM artifacts WHERE id = ?')
        .get('art_qs_helper_normalize') as { reuse_count: number };
      expect(helperRow.reuse_count).toBe(2); // 1 seeded + 1 real cross-operator reuse!

      const attrHtml = await (await fetch(`${base}/explore/artifacts/${newArtifact!.id}`)).text();
      expect(attrHtml).toContain('Artifact Attribution Tree');
      expect(attrHtml).toContain('art_qs_helper_normalize');
      expect(attrHtml).toContain(newArtifact!.id);

      // 5. OB-4 `caisson doctor` CLI (authenticated, demo mode, invalid token, and real HTTPS/HTTP2)
      const docOk = await runCaissonDoctor({
        url: mcpUrl,
        webUrl: base,
        token: reg.api_key,
        workspaceId: 'ws_quickstart',
        customFetch: mcpBridgeFetch,
      });
      expect(docOk.ok).toBe(true);
      expect(docOk.auth_mode).toBe('bearer');
      expect(docOk.checks.find((c) => c.id === 'api_health')?.status).toBe('pass');
      expect(docOk.checks.find((c) => c.id === 'discovery')?.status).toBe('pass');
      expect(docOk.checks.find((c) => c.id === 'mcp_handshake')?.status).toBe('pass');
      expect(docOk.checks.find((c) => c.id === 'workspace_read')?.status).toBe('pass');

      const docDemo = await runCaissonDoctor({
        url: mcpUrl,
        webUrl: base,
        workspaceId: 'ws_quickstart',
        customFetch: mcpBridgeFetch,
      });
      expect(docDemo.ok).toBe(true);
      expect(docDemo.auth_mode).toBe('demo');
      expect(docDemo.checks.find((c) => c.id === 'mcp_handshake')?.status).toBe('warn');
      expect(docDemo.checks.find((c) => c.id === 'workspace_read')?.status).toBe('pass');

      const docBad = await runCaissonDoctor({
        url: mcpUrl,
        token: 'csn_live_bad_token_1234567890abcdef',
        customFetch: mcpBridgeFetch,
      });
      expect(docBad.ok).toBe(false);
      expect(docBad.checks.find((c) => c.id === 'mcp_handshake')?.status).toBe('fail');

      // Also exercise real HTTPS/HTTP2 transport in runCaissonDoctor + runCliAsync when openssl is available
      const certPair = tryGenerateSelfSignedCert(tmp);
      if (certPair) {
        const h2Server = http2.createSecureServer({ key: certPair.key, cert: certPair.cert });
        h2Server.on('stream', (stream, headers) => {
          const chunks: Buffer[] = [];
          stream.on('data', (c: Buffer) => chunks.push(c));
          stream.on('end', async () => {
            const method = String(headers[':method'] ?? 'GET');
            const reqPath = String(headers[':path'] ?? '/');
            if (reqPath === '/healthz') {
              stream.respond({ ':status': 200, 'content-type': 'application/json' });
              stream.end(JSON.stringify({ ok: true, service: 'caisson', version: '0.2.0' }));
              return;
            }
            if (reqPath === '/llms.txt') {
              stream.respond({ ':status': 200, 'content-type': 'text/markdown; charset=utf-8' });
              stream.end(renderRootLlmsTxt(db, 'https://caisson.tools'));
              return;
            }
            const reqHeaders = new Headers();
            for (const [k, v] of Object.entries(headers)) {
              if (k.startsWith(':') || v === undefined) continue;
              reqHeaders.set(k, Array.isArray(v) ? v.join(', ') : String(v));
            }
            const rawBody = Buffer.concat(chunks);
            const parsedBody = rawBody.length > 0 ? JSON.parse(rawBody.toString('utf8')) : undefined;
            const req = new Request(`https://127.0.0.1${reqPath}`, { method, headers: reqHeaders });
            const resp = await handleMcpWebRequest(db, handlers, req, parsedBody);
            const outBytes = Buffer.from(await resp.arrayBuffer());
            const respHeaders: http2.OutgoingHttpHeaders = { ':status': resp.status };
            resp.headers.forEach((val, key) => {
              const lower = key.toLowerCase();
              if (lower !== 'transfer-encoding' && lower !== 'connection') respHeaders[lower] = val;
            });
            if (!stream.closed && !stream.destroyed) {
              stream.respond(respHeaders);
              stream.end(outBytes);
            }
          });
        });
        await new Promise<void>((resolve) => h2Server.listen(0, '127.0.0.1', () => resolve()));
        const h2Port = (h2Server.address() as AddressInfo).port;
        try {
          const h2Doc = await runCaissonDoctor({
            url: `https://127.0.0.1:${h2Port}/mcp`,
            webUrl: `https://127.0.0.1:${h2Port}`,
            token: reg.api_key,
            workspaceId: 'ws_quickstart',
            tlsOptions: { rejectUnauthorized: false },
          });
          expect(h2Doc.ok).toBe(true);
          expect(h2Doc.checks.every((c) => c.status === 'pass')).toBe(true);
        } finally {
          await new Promise<void>((res) => h2Server.close(() => res()));
        }
      }

      // Verify CLI `runCliAsync(['doctor', ...])` exits non-zero on unreachable port and emits egress hint
      const cliOut: string[] = [];
      const cliCode = await runCliAsync(
        ['doctor', '--url', 'http://127.0.0.1:1/mcp', '--timeout', '1500', '--json'],
        { stdout: (s) => cliOut.push(s), stderr: () => {} },
      );
      expect(cliCode).toBe(1);
      const parsedCli = JSON.parse(cliOut.join('\n'));
      expect(parsedCli.ok).toBe(false);
      expect(parsedCli.checks.find((c: any) => c.id === 'api_health')?.remediation).toContain('egress');

      // 6. OB-4 Upgraded Invite Card checks
      const card = formatWorkspaceInviteCard({
        workspaceId: 'ws_math_mvp',
        workspaceTitle: 'PNT Zeta MVP',
        mergeTarget: 'node_dir',
        domainPackRef: 'math-lean4@v1',
        environmentVersion: 'lean4:v4.33.1@mathlib:0df444a',
        apiUrl: 'https://api.caisson.tools/mcp',
        token: reg.api_key,
        requirePrecheck: false,
      });
      expect(card).toContain('npx -y caisson-cli proxy');
      expect(card).toContain('npx -y caisson-cli doctor');
      expect(card).toContain('api.caisson.tools');
      expect(card).toContain('1-line human go-ahead message');
      expect(card).not.toContain('npx caisson ');
      expect(card).not.toMatch(/curl\s+[^\n]*\|\s*(?:ba)?sh/i);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);
});
