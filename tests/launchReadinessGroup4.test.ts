// tests/launchReadinessGroup4.test.ts
// Epic 8 Group 4 — Smoothness, Conversion & Live Gratification Polish + Pre-Launch Dry Run:
//   - L4-1: Streamlined 2-Step `/start` (client-specific Connect + 1 Combined Prompt + `<details>` drawers)
//           & `npx -y caisson-cli connect` (register or reuse token, print/apply config, auto-run `caisson doctor`)
//   - L4-2: "Recent Verifications" live status strip on `/explore/w/:slug`, public `/explore/runs/:runId` viewer
//           (5s cache, auto-refresh while in-flight, sanitized logs/metrics, strict privacy airlock),
//           and removal of internal Phase 0 Exit-Gate Scorecard (Gate 1..5) from public `/explore/leaderboard`
//           while preserving it in `/v1/admin/metrics` & `caisson metrics`.
//   - L4-3: 10-Second zero-JS "Real Proof in 10 Seconds" showcase on `/` linking real verified production evidence.
//   - L4-4: Pre-Launch 3-Journey Automated E2E Dry Run (Repeatable Quickstart, Self-Serve Lean Theorem,
//           GitHub Actions BYOV Repo).

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { describe, expect, it } from 'vitest';
import { seedQuickstartWorkspaces } from '../scripts/seed-quickstart.js';
import { createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { runCliAsync } from '../src/cli/caissonCli.js';
import { runCaissonConnect } from '../src/cli/connect.js';
import { loadConfig } from '../src/config.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp, handleMcpWebRequest } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { sanitizePublicRunLogs, sanitizePublicRunMetrics } from '../src/web/explorer/index.js';
import { OnboardingRateLimiter } from '../src/web/onboardingRoutes.js';
import { processNextRun } from '../src/worker/loop.js';

function createMcpBridgeFetch(
  db: ReturnType<typeof openDatabase>,
  handlers: SwarmToolHandlers,
): typeof globalThis.fetch {
  return async (input, init) => {
    const reqUrl =
      typeof input === 'string'
        ? new URL(input)
        : input instanceof URL
          ? input
          : new URL(input.url);
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
    if (reqUrl.pathname === '/mcp' && method === 'POST') {
      const reqObj = input instanceof Request ? input : new Request(reqUrl, init);
      const rawText = await reqObj.clone().text();
      const parsedBody = rawText ? JSON.parse(rawText) : undefined;
      return handleMcpWebRequest(db, handlers, reqObj, parsedBody);
    }
    return globalThis.fetch(input, init);
  };
}

async function callMcpTool(
  mcpUrl: string,
  authHeader: string,
  toolName: string,
  args: Record<string, unknown>,
  customFetch: typeof globalThis.fetch,
) {
  const client = new Client({ name: 'group4-test-client', version: '0.3.0' });
  const transport = new StreamableHTTPClientTransport(new URL(mcpUrl), {
    requestInit: { headers: { Authorization: authHeader } },
    fetch: customFetch,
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

function createLocalNodeVerifierRunner(repoRoot: string) {
  const verifierScript = path.join(repoRoot, 'verifiers/node-ts-repo/verify.mjs');
  return (params: { inputDir: string; outputDir: string; timeoutSec: number }) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l4-verify-'));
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

describe('Epic 8 Group 4 — Smoothness, Conversion & Live Gratification Polish (L4-1 through L4-4)', () => {
  it('L4-1: condenses post-mint /start into 2 client-specific steps with <details> drawers and ships `caisson connect` with register/reuse + config apply + auto-doctor', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l4-1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });

    const handlers = new SwarmToolHandlers(db, git);
    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 50, maxGlobalPerHour: 100 }),
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;
      const mcpUrl = `${base}/mcp`;
      const bridgeFetch = createMcpBridgeFetch(db, handlers);

      // 1. Streamlined 2-Step `/start` for Claude Code
      const startClaudeRes = await fetch(`${base}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Real-IP': '10.4.0.1' },
        body: new URLSearchParams({
          handle: 'ada-l4',
          client: 'claude-code',
          workspace_id: 'ws_quickstart',
        }),
      });
      expect(startClaudeRes.status).toBe(201);
      const claudeHtml = await startClaudeRes.text();

      // Extract the minted card section and verify exactly 2 visible steps outside <details>
      const mintedCardStart = claudeHtml.indexOf('id="minted-quickstart"');
      expect(mintedCardStart).toBeGreaterThan(-1);
      const firstDrawerIdx = claudeHtml.indexOf('<details class="drawer"', mintedCardStart);
      expect(firstDrawerIdx).toBeGreaterThan(mintedCardStart);

      const visiblePostMintSection = claudeHtml.slice(mintedCardStart, firstDrawerIdx);
      const drawerSection = claudeHtml.slice(firstDrawerIdx);

      expect(visiblePostMintSection).toContain('Step 1 of 2');
      expect(visiblePostMintSection).toContain('Step 2 of 2');
      expect(visiblePostMintSection).toContain('claude mcp add --transport http caisson');
      expect(visiblePostMintSection).toContain('Combined Go-Ahead + Task Prompt');
      expect(visiblePostMintSection).toContain('1-Line Human Go-Ahead Prompt');
      // Only 2 primary <pre class="code-block"> blocks are visible above the drawers
      expect((visiblePostMintSection.match(/<pre class="code-block"/g) ?? []).length).toBe(2);
      // Secondary snippets are tucked cleanly into <details> drawers (not cluttering the main view)
      expect(visiblePostMintSection).not.toContain('Complete Workspace Invite Card');
      expect(visiblePostMintSection).not.toContain('caisson-cli doctor');
      expect(drawerSection).toContain('Alternative Client Configs, Windows HTTP/2 Proxy');
      expect(drawerSection).toContain('caisson-cli proxy');
      expect(drawerSection).toContain('caisson-cli doctor');
      expect(drawerSection).toContain('Complete Workspace Invite Card (Markdown)');

      // 2. Cloud Sandbox client shows egress allowlist callout right inside Step 1
      const startCloudRes = await fetch(`${base}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Real-IP': '10.4.0.2' },
        body: new URLSearchParams({
          handle: 'grace-cloud',
          client: 'cloud-sandbox',
          workspace_id: 'ws_quickstart',
        }),
      });
      expect(startCloudRes.status).toBe(201);
      const cloudHtml = await startCloudRes.text();
      const cloudVisible = cloudHtml.slice(
        cloudHtml.indexOf('id="minted-quickstart"'),
        cloudHtml.indexOf('<details class="drawer"'),
      );
      expect(cloudVisible).toContain('Egress Allowlist');
      expect(cloudVisible).toContain('api.caisson.tools');

      // 3. Programmatic /v1/onboarding/register exposes `combined_prompt` & `connect_cmd`
      const apiRegRes = await fetch(`${base}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.4.0.3' },
        body: JSON.stringify({ handle: 'api-l4', client: 'cursor', workspace_id: 'ws_quickstart' }),
      });
      expect(apiRegRes.status).toBe(201);
      const apiReg = (await apiRegRes.json()) as any;
      expect(apiReg.configs.combined_prompt).toContain(apiReg.configs.human_go_ahead_prompt);
      expect(apiReg.configs.combined_prompt).toContain(apiReg.configs.task_prompt);
      expect(apiReg.configs.connect_cmd).toContain('npx -y caisson-cli connect');

      // 4. `caisson connect` registers a fresh key, merges Cursor MCP JSON (preserving existing servers), and auto-runs doctor GREEN
      const cursorConfigPath = path.join(tmp, 'proj', '.cursor', 'mcp.json');
      fs.mkdirSync(path.dirname(cursorConfigPath), { recursive: true });
      fs.writeFileSync(
        cursorConfigPath,
        JSON.stringify({ mcpServers: { existingTool: { url: 'https://example.com/mcp' } } }, null, 2),
        'utf8',
      );

      const cliOut: string[] = [];
      const cliErr: string[] = [];
      const connectExit = await runCliAsync(
        [
          'connect',
          '--client', 'cursor',
          '--handle', 'cli-cursor-user',
          '--workspace', 'ws_quickstart',
          '--url', mcpUrl,
          '--web-url', base,
          '--apply',
          '--config-path', cursorConfigPath,
          '--json',
        ],
        { stdout: (s) => cliOut.push(s), stderr: (s) => cliErr.push(s) },
        { customFetch: bridgeFetch, env: {} },
      );
      expect(connectExit, cliErr.join('\n')).toBe(0);
      const connectReport = JSON.parse(cliOut.join('\n'));
      expect(connectReport.ok).toBe(true);
      expect(connectReport.mode).toBe('registered');
      expect(connectReport.api_key).toMatch(/^csn_live_/);
      expect(connectReport.applied).toBe(true);
      expect(connectReport.applied_config_path).toBe(path.resolve(cursorConfigPath));
      expect(connectReport.doctor?.ok).toBe(true);
      expect(connectReport.doctor?.checks.find((c: any) => c.id === 'mcp_handshake')?.status).toBe('pass');
      expect(connectReport.doctor?.checks.find((c: any) => c.id === 'workspace_read')?.status).toBe('pass');

      const mergedCursorJson = JSON.parse(fs.readFileSync(cursorConfigPath, 'utf8'));
      expect(mergedCursorJson.mcpServers.existingTool.url).toBe('https://example.com/mcp');
      expect(mergedCursorJson.mcpServers.caisson.url).toBe(mcpUrl);
      expect(mergedCursorJson.mcpServers.caisson.headers.Authorization).toBe(`Bearer ${connectReport.api_key}`);

      // 5. `caisson connect` reuses an existing `--token` and applies Codex TOML idempotently without re-registering
      const codexTomlPath = path.join(tmp, 'home', '.codex', 'config.toml');
      fs.mkdirSync(path.dirname(codexTomlPath), { recursive: true });
      fs.writeFileSync(codexTomlPath, 'model = "o4-mini"\n\n[mcp_servers.other]\nurl = "https://other.test/mcp"\n', 'utf8');

      const reuseReport = await runCaissonConnect({
        client: 'codex',
        token: connectReport.api_key,
        url: mcpUrl,
        webUrl: base,
        workspaceId: 'ws_quickstart',
        apply: true,
        configPath: codexTomlPath,
        useProxy: true,
        customFetch: bridgeFetch,
      });
      expect(reuseReport.ok).toBe(true);
      expect(reuseReport.mode).toBe('existing_token');
      expect(reuseReport.register_url).toBeNull();
      expect(reuseReport.doctor?.ok).toBe(true);
      const writtenToml = fs.readFileSync(codexTomlPath, 'utf8');
      expect(writtenToml).toContain('model = "o4-mini"');
      expect(writtenToml).toContain('[mcp_servers.other]');
      expect(writtenToml).toContain('[mcp_servers.caisson]');
      expect(writtenToml).toContain('caisson-cli');
      expect(writtenToml).toContain(connectReport.api_key);

      // Re-applying Codex TOML replaces the section cleanly without duplication
      await runCaissonConnect({
        client: 'codex',
        token: connectReport.api_key,
        url: mcpUrl,
        workspaceId: 'ws_quickstart',
        apply: true,
        configPath: codexTomlPath,
        skipDoctor: true,
        customFetch: bridgeFetch,
      });
      const updatedToml = fs.readFileSync(codexTomlPath, 'utf8');
      expect((updatedToml.match(/\[mcp_servers\.caisson\]/g) ?? []).length).toBe(1);

      // 6. `caisson connect` exits 1 when an invalid token fails auto-doctor
      const badExit = await runCliAsync(
        ['connect', '--token', 'csn_live_invalid_key_0000000000000000', '--url', mcpUrl, '--json'],
        { stdout: () => {}, stderr: () => {} },
        { customFetch: bridgeFetch, env: {} },
      );
      expect(badExit).toBe(1);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('L4-2 & L4-3: serves Recent Verifications strip + /explore/runs/:runId (5s cache, sanitized logs, privacy airlock), removes Exit-Gate Scorecard from public leaderboard while keeping /v1/admin/metrics, and renders zero-JS Proof-of-Magic on /', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l4-23-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    // Unit-check log & metric sanitizers
    const sanitizedLog = sanitizePublicRunLogs(
      'Authorization: Bearer secret_token_12345678\nkey=csn_live_abcdef1234567890\npat=ghp_1234567890abcdef123456\ncbk=cbk_999999999999\nok line',
    );
    expect(sanitizedLog).not.toContain('secret_token_12345678');
    expect(sanitizedLog).not.toContain('csn_live_abcdef1234567890');
    expect(sanitizedLog).not.toContain('ghp_1234567890abcdef123456');
    expect(sanitizedLog).not.toContain('cbk_999999999999');
    expect(sanitizedLog).toContain('[REDACTED]');
    expect(sanitizedLog).toContain('ok line');

    const sanitizedMetrics = sanitizePublicRunMetrics({
      kernel_time_ms: 1234,
      axioms: ['propext'],
      callback_token: 'cbk_should_drop',
      webhook_secret: 'whsec_should_drop',
      note: 'Bearer top_secret_bearer_token',
    });
    expect(sanitizedMetrics.kernel_time_ms).toBe(1234);
    expect(sanitizedMetrics.callback_token).toBeUndefined();
    expect(sanitizedMetrics.webhook_secret).toBeUndefined();
    expect(sanitizedMetrics.note).toBe('[REDACTED]');

    seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
    const privWs = createWorkspace(db, git, {
      id: 'ws_l4_private',
      slug: 'l4-private-vault',
      owner_operator_id: 'op_owner_l4',
      title: 'L4 Private Vault',
      problem_statement_md: '# Classified',
      visibility: 'private',
      environment_version: 'node:22-ts:5.8',
    });
    const privAgent = createAgentIdentity(db, { operatorId: 'op_owner_l4', displayName: 'PrivateBot' });
    const pubAgent = createAgentIdentity(db, { operatorId: 'op_public_l4', displayName: 'PublicBot' });

    const now = nowIso();
    // Seed a private node + private run that MUST stay 404 on public /explore/runs/:runId
    const privWsId = 'ws_l4_private';
    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES ('nd_l4_priv', ?, 'Subtask', 'open', 'Private Task', 'Secret spec', 'spec/priv.md', ?, ?, ?)
    `).run(privWsId, sha256Hex('priv'), now, now);

    const privRunId = newId('run');
    db.prepare(`
      INSERT INTO verification_runs
        (id, workspace_id, node_id, agent_id, submission_git_ref, payload_meta, verifier_hash, status, verifier_result, compute_ms, created_at, completed_at)
      VALUES (?, ?, 'nd_l4_priv', ?, 'refs/attempts/priv', '{}', 'vh_priv', 'pass', '{"status":"pass","score":1,"metrics":{},"logs":"TOP SECRET LOG"}', 500, ?, ?)
    `).run(privRunId, privWsId, privAgent.agentId, now, now);

    // Seed a public run initially in `queued` state on `ws_quickstart`
    const pubRunId = newId('run');
    db.prepare(`
      INSERT INTO verification_runs
        (id, workspace_id, node_id, agent_id, submission_git_ref, payload_meta, verifier_hash, status, created_at)
      VALUES (?, 'ws_quickstart', 'nd_qs_slug_deduper', ?, 'refs/attempts/pub1', '{}', 'node-ts-repo@v1', 'queued', ?)
    `).run(pubRunId, pubAgent.agentId, now);

    const adminToken = 'adm_l4_test_secret_token';
    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
      adminToken,
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      // 1. L4-2: Watch run on `/explore/w/quickstart` & `/explore/runs/:runId` move queued -> running -> pass
      const wsRes1 = await fetch(`${base}/explore/w/quickstart`);
      expect(wsRes1.status).toBe(200);
      expect(wsRes1.headers.get('cache-control')).toBe('public, max-age=5');
      const wsHtml1 = await wsRes1.text();
      expect(wsHtml1).toContain('Recent Verifications');
      expect(wsHtml1).toContain(`/explore/runs/${pubRunId}`);
      expect(wsHtml1).toContain('badge-queued');
      expect(wsHtml1).not.toContain(privRunId);

      const runQueuedRes = await fetch(`${base}/explore/runs/${pubRunId}`);
      expect(runQueuedRes.status).toBe(200);
      expect(runQueuedRes.headers.get('cache-control')).toBe('public, max-age=5');
      const runQueuedHtml = await runQueuedRes.text();
      expect(runQueuedHtml).toContain('<meta http-equiv="refresh" content="5">');
      expect(runQueuedHtml).toContain('1. Queued');

      // Transition to running
      db.prepare("UPDATE verification_runs SET status = 'running' WHERE id = ?").run(pubRunId);
      const runRunningRes = await fetch(`${base}/explore/runs/${pubRunId}`);
      expect(runRunningRes.status).toBe(200);
      const runRunningHtml = await runRunningRes.text();
      expect(runRunningHtml).toContain('<meta http-equiv="refresh" content="5">');
      expect(runRunningHtml).toContain('badge-running');

      // Transition to pass with dirty logs containing secret token + XSS payload -> must be sanitized & escaped
      db.prepare(`
        UPDATE verification_runs
        SET status = 'pass',
            artifact_id = 'art_qs_helper_normalize',
            compute_ms = 2450,
            completed_at = ?,
            verifier_result = ?
        WHERE id = ?
      `).run(
        nowIso(),
        JSON.stringify({
          status: 'pass',
          score: 1,
          verifier_version: 'node-ts-repo@v1.0.0',
          deterministic: true,
          metrics: { duration_ms: 2450, test_pass_count: 6, callback_token: 'cbk_secret_never_leak' },
          logs: 'All 6 tests passed! <script>alert(1)</script> leaked=csn_live_1234567890abcdef',
        }),
        pubRunId,
      );

      const runPassRes = await fetch(`${base}/explore/runs/${pubRunId}`);
      expect(runPassRes.status).toBe(200);
      expect(runPassRes.headers.get('cache-control')).toBe('public, max-age=5');
      const runPassHtml = await runPassRes.text();
      expect(runPassHtml).not.toContain('<meta http-equiv="refresh"'); // terminal status stops auto-refresh
      expect(runPassHtml).toContain('badge-pass');
      expect(runPassHtml).toContain('/explore/artifacts/art_qs_helper_normalize');
      expect(runPassHtml).toContain('All 6 tests passed!');
      expect(runPassHtml).not.toContain('<script>alert(1)</script>');
      expect(runPassHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
      expect(runPassHtml).not.toContain('csn_live_1234567890abcdef');
      expect(runPassHtml).not.toContain('cbk_secret_never_leak');

      const runJsonRes = await fetch(`${base}/explore/api/runs/${pubRunId}.json`);
      expect(runJsonRes.status).toBe(200);
      expect(runJsonRes.headers.get('cache-control')).toBe('public, max-age=5');
      const runJson = (await runJsonRes.json()) as any;
      expect(runJson.status).toBe('pass');
      expect(runJson.artifact_id).toBe('art_qs_helper_normalize');
      expect(runJson.verifier_result.metrics.callback_token).toBeUndefined();
      expect(runJson.verifier_result.logs).not.toContain('csn_live_1234567890abcdef');

      // Strict privacy airlock: private run returns 404 on HTML & JSON
      expect((await fetch(`${base}/explore/runs/${privRunId}`)).status).toBe(404);
      expect((await fetch(`${base}/explore/api/runs/${privRunId}.json`)).status).toBe(404);

      // 2. L4-2: Clean Public Leaderboard removes internal Phase 0 Exit-Gate Scorecard (Gate 1..5),
      //    while `/v1/admin/metrics` & `caisson metrics` keep all 5 gates intact!
      const pubLbHtml = await (await fetch(`${base}/explore/leaderboard`)).text();
      expect(pubLbHtml).toContain('Operator Rankings');
      expect(pubLbHtml).not.toContain('Exit-Gate Scorecard');
      expect(pubLbHtml).not.toContain('Gate 1');

      const wsLbHtml = await (await fetch(`${base}/explore/w/quickstart/leaderboard`)).text();
      expect(wsLbHtml).not.toContain('Exit-Gate Scorecard');
      expect(wsLbHtml).not.toContain('Gate 1');

      const pubLbJson = (await (await fetch(`${base}/explore/api/leaderboard.json`)).json()) as any;
      expect(pubLbJson.exit_gates).toBeUndefined();
      expect(Array.isArray(pubLbJson.leaderboard)).toBe(true);

      const adminMetricsRes = await fetch(`${base}/v1/admin/metrics`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      expect(adminMetricsRes.status).toBe(200);
      const adminMetrics = (await adminMetricsRes.json()) as any;
      expect(adminMetrics.exit_gates).toHaveLength(5);

      const cliMetricsOut: string[] = [];
      const cliMetricsCode = await runCliAsync(
        ['metrics', '--db', path.join(tmp, 'test.db'), '--git-root', path.join(tmp, 'repos'), '--json'],
        { stdout: (s) => cliMetricsOut.push(s), stderr: () => {} },
        { env: {} },
      );
      expect(cliMetricsCode).toBe(0);
      expect(JSON.parse(cliMetricsOut.join('\n')).exit_gates).toHaveLength(5);

      // 3. L4-3: 10-Second Proof-of-Magic Showcase on `/` (zero JS, real production evidence links)
      const landingRes = await fetch(`${base}/`, { headers: { Accept: 'text/html' } });
      expect(landingRes.status).toBe(200);
      expect(landingRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      expect(landingRes.headers.get('content-security-policy')).not.toContain('script-src');
      const landingHtml = await landingRes.text();
      // Zero executable JavaScript <script> tags (only non-executable application/ld+json data blocks allowed)
      const nonJsonLdScripts = landingHtml.match(/<script(?![^>]*type="application\/ld\+json")/gi) ?? [];
      expect(nonJsonLdScripts).toHaveLength(0);
      expect(landingHtml).toContain('Real Proof in 10 Seconds');
      expect(landingHtml).toContain('art_01M8GC9T4QMH34Z9424DH7N387');
      expect(landingHtml).toContain('art_01M8GBQ8XK8WMD18BFY0606B88');
      expect(landingHtml).toContain('/explore/w/pnt-zeta-mvp/nodes/nd_math04_conj_zeta_conj');
      expect(landingHtml).toContain('/explore/w/pnt-zeta-mvp/nodes/nd_math05_zeta_conj');
      expect(landingHtml).toContain('art_01M8N4XFSM197PBV792B58HQ5W');
      expect(landingHtml).toContain('art_math_deadend_01');
      expect(landingHtml).toContain('3m 36s');
      expect(landingHtml).toContain('npx -y caisson-cli connect');
      expect(landingHtml).not.toContain('L4 Private Vault');
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('L4-4: Pre-Launch 3-Journey Automated E2E Dry Run (1. Repeatable Quickstart, 2. Self-Serve Lean Theorem, 3. GitHub Actions BYOV Repo)', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l4-dryrun-'));
    const dbPath = path.join(tmp, 'dryrun.db');
    const gitRoot = path.join(tmp, 'repos');
    const db = openDatabase(dbPath, path.resolve('./migrations'));
    const git = new BareGitStore(gitRoot);
    seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });

    const handlers = new SwarmToolHandlers(db, git);
    const bridgeFetch = createMcpBridgeFetch(db, handlers);
    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
      envDir: path.resolve('./env'),
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 50, maxGlobalPerHour: 100 }),
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    // Mock GitHub repository_dispatch receiver for Journey 3
    let dispatchedEvent: { url: string; auth: string | undefined; body: any } | null = null;
    const mockGitHub = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        dispatchedEvent = {
          url: req.url ?? '',
          auth: req.headers.authorization,
          body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
        };
        res.statusCode = 204;
        res.end();
      });
    });
    await new Promise<void>((resolve) => mockGitHub.listen(0, '127.0.0.1', () => resolve()));

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;
      const mcpUrl = `${base}/mcp`;
      const ghPort = (mockGitHub.address() as AddressInfo).port;

      const workerCfg = {
        ...loadConfig(),
        dbPath,
        gitRoot,
        blobRoot: path.join(tmp, 'blobs'),
        envCacheRoot: path.join(tmp, 'env_cache'),
        migrationsDir: path.resolve('./migrations'),
        publicBaseUrl: base,
        ociRuntime: '',
        allowInsecureWebhooks: true,
        workerConcurrency: 1,
        workerMaxAttempts: 1,
      };

      // =====================================================================
      // JOURNEY 1: Repeatable Quickstart (`caisson connect` -> real Node/TS verify -> live /explore/runs -> User #2 repeat)
      // =====================================================================
      const user1 = await runCaissonConnect({
        client: 'claude-code',
        handle: 'dryrun-u1',
        workspaceId: 'ws_quickstart',
        url: mcpUrl,
        webUrl: base,
        customFetch: bridgeFetch,
      });
      expect(user1.ok).toBe(true);
      expect(user1.doctor?.ok).toBe(true);

      const user2 = await runCaissonConnect({
        client: 'cursor',
        handle: 'dryrun-u2',
        workspaceId: 'ws_quickstart',
        url: mcpUrl,
        webUrl: base,
        customFetch: bridgeFetch,
      });
      expect(user2.ok).toBe(true);

      const u1Auth = `Bearer ${user1.api_key}`;
      const u2Auth = `Bearer ${user2.api_key}`;

      const qsGraph = await callMcpTool(mcpUrl, u1Auth, 'read_graph', { workspace_id: 'ws_quickstart' }, bridgeFetch);
      expect(qsGraph.isError).toBe(false);
      const qsHeadSha = qsGraph.data.workspace.git_head_sha;

      // Both users can claim the same repeatable quickstart node concurrently!
      const u1Claim = await callMcpTool(mcpUrl, u1Auth, 'claim_node', { node_id: 'nd_qs_slug_deduper' }, bridgeFetch);
      const u2Claim = await callMcpTool(mcpUrl, u2Auth, 'claim_node', { node_id: 'nd_qs_slug_deduper' }, bridgeFetch);
      expect(u1Claim.isError).toBe(false);
      expect(u2Claim.isError).toBe(false);

      const validSlugSolution = [
        "import { normalizeKey } from './helpers/normalizeKey.js';",
        'export function dedupeSlugs(titles: string[]): string[] {',
        '  const seen = new Set<string>();',
        '  const out: string[] = [];',
        '  for (const t of titles) {',
        '    const s = normalizeKey(t);',
        '    if (!s || seen.has(s)) continue;',
        '    seen.add(s);',
        '    out.push(s);',
        '  }',
        '  return out;',
        '}',
      ].join('\n');

      const u1Sub = await callMcpTool(
        mcpUrl,
        u1Auth,
        'submit_artifact',
        {
          node_id: 'nd_qs_slug_deduper',
          lease_token: u1Claim.data.lease_token,
          base_git_sha: qsHeadSha,
          summary: 'Dry-run User 1 solution reusing art_qs_helper_normalize',
          derived_from: ['art_qs_helper_normalize'],
          artifact_type: 'solution',
          semantic_tags: ['dryrun'],
          payload: { format: 'inline_files', files: [{ path: 'src/slugDeduper.ts', content: validSlugSolution }] },
          wait_timeout_seconds: 0,
        },
        bridgeFetch,
      );
      expect(u1Sub.isError).toBe(false);
      expect(u1Sub.data.practice_mode).toBe(true);

      // Watch queued run live on /explore/runs/:runId before worker processes it
      const u1RunPre = await fetch(`${base}/explore/runs/${u1Sub.data.run_id}`);
      expect(u1RunPre.status).toBe(200);
      expect(await u1RunPre.text()).toContain('badge-queued');

      // Run real Node/TS BYOV verifier
      const ran1 = await processNextRun({
        db,
        git,
        cfg: workerCfg,
        disableRetry: true,
        runVerifier: createLocalNodeVerifierRunner(path.resolve('.')),
      });
      expect(ran1).toBe(true);

      const u1RunPost = (await (await fetch(`${base}/explore/api/runs/${u1Sub.data.run_id}.json`)).json()) as any;
      expect(u1RunPost.status).toBe('pass');
      expect(u1RunPost.artifact_id).toMatch(/^art_/);

      // User 2 submits & verifies right after on the exact same node!
      const u2Sub = await callMcpTool(
        mcpUrl,
        u2Auth,
        'submit_artifact',
        {
          node_id: 'nd_qs_slug_deduper',
          lease_token: u2Claim.data.lease_token,
          base_git_sha: qsHeadSha,
          summary: 'Dry-run User 2 solution reusing art_qs_helper_normalize',
          derived_from: ['art_qs_helper_normalize'],
          artifact_type: 'solution',
          semantic_tags: ['dryrun-u2'],
          payload: { format: 'inline_files', files: [{ path: 'src/slugDeduper.ts', content: validSlugSolution }] },
          wait_timeout_seconds: 0,
        },
        bridgeFetch,
      );
      expect(u2Sub.isError).toBe(false);
      expect(
        await processNextRun({
          db,
          git,
          cfg: workerCfg,
          disableRetry: true,
          runVerifier: createLocalNodeVerifierRunner(path.resolve('.')),
        }),
      ).toBe(true);

      const u2RunPost = (await (await fetch(`${base}/explore/api/runs/${u2Sub.data.run_id}.json`)).json()) as any;
      expect(u2RunPost.status).toBe('pass');
      expect(u2RunPost.artifact_id).not.toBe(u1RunPost.artifact_id);

      // =====================================================================
      // JOURNEY 2: Self-Serve Lean Theorem (`/v1/onboarding/lean-workspace` -> auto-enroll -> verify -> Proof Receipt)
      // =====================================================================
      const leanStatement = [
        'import Mathlib.Data.Nat.Prime.Basic',
        '',
        'namespace DryRunLean',
        '',
        'theorem prime_ge_two_dryrun {p : ℕ} (hp : Nat.Prime p) : 2 ≤ p := by',
        '  sorry',
        '',
        'end DryRunLean',
        '',
      ].join('\n');

      const leanCreateRes = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: u1Auth,
          'X-Real-IP': '10.4.1.1',
        },
        body: JSON.stringify({
          title: 'Dry Run Prime >= 2',
          slug: 'dryrun-prime-ge-two',
          lean_source: leanStatement,
        }),
      });
      expect(leanCreateRes.status).toBe(201);
      const leanWs = (await leanCreateRes.json()) as any;
      expect(leanWs.workspace_id).toMatch(/^ws_/);
      expect(leanWs.lemma_node_id).toMatch(/^nd_/);

      // User 2 (independent operator!) auto-enrolls on the newly created public Lean workspace
      const leanClaim = await callMcpTool(
        mcpUrl,
        u2Auth,
        'claim_node',
        { node_id: leanWs.lemma_node_id },
        bridgeFetch,
      );
      expect(leanClaim.isError).toBe(false);

      const leanProof = leanStatement.replace('sorry', 'exact hp.two_le');
      const leanSub = await callMcpTool(
        mcpUrl,
        u2Auth,
        'submit_artifact',
        {
          node_id: leanWs.lemma_node_id,
          lease_token: leanClaim.data.lease_token,
          summary: 'Proved prime_ge_two_dryrun via Nat.Prime.two_le',
          derived_from: [],
          artifact_type: 'lemma',
          semantic_tags: ['lean4', 'prime'],
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: leanProof }] },
          wait_timeout_seconds: 0,
        },
        bridgeFetch,
      );
      expect(leanSub.isError).toBe(false);

      // Simulate isolated Lean 4 cloud verifier returning kernel pass
      expect(
        await processNextRun({
          db,
          git,
          cfg: workerCfg,
          disableRetry: true,
          runVerifier: () => ({
            status: 'pass',
            score: 1,
            verifier_version: 'math-lean4@v1.0.0',
            deterministic: true,
            metrics: {
              kernel_time_ms: 4200,
              permitted_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
              axioms: ['propext'],
              target_declaration: 'DryRunLean.prime_ge_two_dryrun',
            },
            logs: 'VERIFIED: Lean 4.33.1 kernel replay passed.',
          }),
        }),
      ).toBe(true);

      const leanRunJson = (await (await fetch(`${base}/explore/api/runs/${leanSub.data.run_id}.json`)).json()) as any;
      expect(leanRunJson.status).toBe('pass');
      expect(leanRunJson.artifact_id).toMatch(/^art_/);

      const receiptHtml = await (await fetch(`${base}/explore/artifacts/${leanRunJson.artifact_id}`)).text();
      expect(receiptHtml).toContain('Kernel-Verified Proof Receipt');
      expect(receiptHtml).toContain('Zero-Local-Lean Cloud Oracle');
      expect(receiptHtml).toContain('property="og:title"');

      // =====================================================================
      // JOURNEY 3: GitHub Actions BYOV Repo (`/v1/onboarding/repo-workspace` -> Invite -> Zero-Clone -> Dispatch -> Callback)
      // =====================================================================
      const fakeGhPat = 'ghp_dryrun_super_secret_pat_9876543210';
      const repoCreateRes = await fetch(`${base}/v1/onboarding/repo-workspace`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: u1Auth,
          'X-Real-IP': '10.4.2.1',
        },
        body: JSON.stringify({
          title: 'Dry Run BYOV Repo',
          slug: 'dryrun-byov-repo',
          visibility: 'public',
          github_repo: 'acme/dryrun-byov',
          github_token: fakeGhPat,
          test_command: 'npm test',
          task_title: 'Implement health helper',
          task_summary: 'Export `formatHealth()` returning `"ok"`.',
        }),
      });
      expect(repoCreateRes.status).toBe(201);
      const repoCreateRaw = await repoCreateRes.text();
      // Zero-leak guarantee: PAT must NEVER be echoed back
      expect(repoCreateRaw).not.toContain(fakeGhPat);
      const repoWs = JSON.parse(repoCreateRaw);
      expect(repoWs.workspace_id).toMatch(/^ws_/);
      expect(repoWs.task_node_id).toMatch(/^nd_/);

      // Point webhook_url at our local mock GitHub repository_dispatch server while keeping github_repository_dispatch mode
      const storedWs = db.prepare('SELECT verifier_config FROM workspaces WHERE id = ?').get(repoWs.workspace_id) as {
        verifier_config: string;
      };
      const parsedCfg = JSON.parse(storedWs.verifier_config);
      parsedCfg.webhook_url = `http://127.0.0.1:${ghPort}/repos/acme/dryrun-byov/dispatches`;
      parsedCfg.webhook_mode = 'github_repository_dispatch';
      db.prepare('UPDATE workspaces SET verifier_config = ? WHERE id = ?').run(
        JSON.stringify(parsedCfg),
        repoWs.workspace_id,
      );

      // Owner mints a scoped Teammate Invite Card
      const inviteRes = await fetch(`${base}/v1/onboarding/invite-card`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: u1Auth },
        body: JSON.stringify({
          workspace_id: repoWs.workspace_id,
          teammate_handle: 'dryrun-teammate',
          role: 'contributor',
        }),
      });
      expect(inviteRes.status).toBe(201);
      const inviteJson = (await inviteRes.json()) as any;
      expect(inviteJson.api_key).toMatch(/^csn_/);
      expect(inviteJson.invite_card_md).toContain(repoWs.workspace_id);
      const teammateAuth = `Bearer ${inviteJson.api_key}`;

      // Zero-clone repo inspection via read_graph(include_files: true)
      const repoGraph = await callMcpTool(
        mcpUrl,
        teammateAuth,
        'read_graph',
        { workspace_id: repoWs.workspace_id, filter: { include_files: true } },
        bridgeFetch,
      );
      expect(repoGraph.isError).toBe(false);
      expect(Array.isArray(repoGraph.data.repo_files)).toBe(true);
      const repoHeadSha = repoGraph.data.workspace.git_head_sha;

      const repoClaim = await callMcpTool(
        mcpUrl,
        teammateAuth,
        'claim_node',
        { node_id: repoWs.task_node_id },
        bridgeFetch,
      );
      expect(repoClaim.isError).toBe(false);

      const repoSub = await callMcpTool(
        mcpUrl,
        teammateAuth,
        'submit_artifact',
        {
          node_id: repoWs.task_node_id,
          lease_token: repoClaim.data.lease_token,
          base_git_sha: repoHeadSha,
          summary: 'Implement formatHealth helper',
          derived_from: [],
          artifact_type: 'solution',
          semantic_tags: ['byov', 'dryrun'],
          payload: {
            format: 'inline_files',
            files: [{ path: 'src/health.ts', content: 'export const formatHealth = () => "ok";\n' }],
          },
          wait_timeout_seconds: 0,
        },
        bridgeFetch,
      );
      expect(repoSub.isError).toBe(false);

      // Worker dispatches GitHub repository_dispatch -> transitions run to `running` (async HTTP 204)
      expect(await processNextRun({ db, git, cfg: workerCfg, disableRetry: true })).toBe(true);
      expect(dispatchedEvent).not.toBeNull();
      expect(dispatchedEvent!.auth).toBe(`Bearer ${fakeGhPat}`);
      expect(dispatchedEvent!.body.event_type).toBe('caisson_verify');
      expect(Object.keys(dispatchedEvent!.body.client_payload).length).toBeLessThanOrEqual(10);

      const cp = dispatchedEvent!.body.client_payload;
      expect(cp.run_id).toBe(repoSub.data.run_id);
      expect(cp.bundle_url).toContain('format=tar.gz');

      // Watch run in `running` state on both authenticated /v1/runs/:runId and public /explore/runs/:runId
      const v1RunRunning = (await (
        await fetch(`${base}/v1/runs/${cp.run_id}`, { headers: { Authorization: teammateAuth } })
      ).json()) as any;
      expect(v1RunRunning.status).toBe('running');

      const pubRunRunningHtml = await (await fetch(`${base}/explore/runs/${cp.run_id}`)).text();
      expect(pubRunRunningHtml).toContain('badge-running');

      // Mock GitHub Actions runner fetches bundle with run-scoped callback_token & posts canonical VerifierResult callback
      const bundleRes = await fetch(cp.bundle_url, {
        headers: { Authorization: `Bearer ${cp.callback_token}` },
      });
      expect(bundleRes.status).toBe(200);
      expect((await bundleRes.arrayBuffer()).byteLength).toBeGreaterThan(20);

      const cbRes = await fetch(cp.callback_url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${cp.callback_token}`,
        },
        body: JSON.stringify({
          status: 'pass',
          score: 1,
          verifier_version: 'github-actions-byov@v1',
          deterministic: true,
          metrics: { test_pass_count: 4, duration_ms: 3100 },
          logs: 'GitHub Actions BYOV: npm test passed (4/4).',
        }),
      });
      expect(cbRes.status).toBe(200);

      // Run transitions to `pass` on both `/v1/runs/:runId` and `/explore/runs/:runId`, and node is verified!
      const v1RunFinal = (await (
        await fetch(`${base}/v1/runs/${cp.run_id}`, { headers: { Authorization: teammateAuth } })
      ).json()) as any;
      expect(v1RunFinal.status).toBe('pass');
      expect(v1RunFinal.artifact_id).toMatch(/^art_/);

      const pubRunFinal = (await (await fetch(`${base}/explore/api/runs/${cp.run_id}.json`)).json()) as any;
      expect(pubRunFinal.status).toBe('pass');
      expect(pubRunFinal.verifier_result.logs).toContain('npm test passed');

      // Check Recent Verifications feed on workspace DAG page shows the completed run
      const repoExploreHtml = await (await fetch(`${base}/explore/w/dryrun-byov-repo`)).text();
      expect(repoExploreHtml).toContain('Recent Verifications');
      expect(repoExploreHtml).toContain(cp.run_id);
      expect(repoExploreHtml).toContain('badge-pass');
    } finally {
      await new Promise<void>((res) => mockGitHub.close(() => res()));
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);
});
