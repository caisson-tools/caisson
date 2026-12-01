// tests/launchReadinessGroup3.test.ts
// Epic 8 Group 3 — Launch Bait #2: Self-Serve Multiplayer Codebases (Bring Your Own Repo)
//   - L3-1: 1-File GitHub Actions BYOV Webhook Verifier (repository_dispatch + caisson-verify.yml + docs)
//   - L3-2: Remote CLI (--url / CAISSON_API_URL over HTTP/2) & Unified /new Web Wizard + 1-Click Invite Cards
//   - L3-3: Zero-Clone MCP Resources (caisson://workspaces, caisson://w/{slug}/files/{+path}, caisson://runs/{runId}),
//           targeted read_graph (run_id / include_files / file_paths), and authenticated GET /v1/runs/:runId

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { resolveRemoteAdminUrl, runCliAsync } from '../src/cli/caissonCli.js';
import { normalizeApiBaseUrl } from '../src/cli/remoteClient.js';
import { loadConfig } from '../src/config.js';
import { openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp, handleMcpWebRequest } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { processNextRun } from '../src/worker/loop.js';
import {
  buildGitHubDispatchUrl,
  dispatchByovWebhook,
  formatGitHubDispatchBody,
  isGitHubDispatchUrl,
} from '../src/worker/webhook.js';

const SAMPLE_TARGET_LEAN = `import Mathlib.Data.Nat.Prime.Basic

namespace Group3Test

theorem prime_ge_two_demo {p : ℕ} (hp : Nat.Prime p) : 2 ≤ p := by
  sorry

end Group3Test
`;

function makeValidReceipt(
  nodeId: string,
  auditNodeId: string,
  targetFile: string,
  targetSrc: string,
  lockHash: string,
) {
  return {
    audit_version: 'formalization-audit@v1' as const,
    status: 'pending_human_stage_c' as const,
    node_id: nodeId,
    audit_node_id: auditNodeId,
    target_declaration: 'Group3Test.prime_ge_two_demo',
    target_file: targetFile,
    target_sha256: sha256Hex(targetSrc),
    target_olean_sha256: sha256Hex('fake-olean-g3'),
    source_reference: 'Group 3 Remote Audit Test',
    environment_lock_hash: lockHash,
    checklist_results: {
      A_mechanical_integrity: 'pass',
      B_junk_values_and_domains: 'pass',
      C_hypotheses_and_non_vacuity: 'pass',
      D_definitions_and_sanity_examples: 'pass_pure_mathlib',
      E_blind_back_translation: 'pass',
    },
    non_vacuity_witness_decl: 'Group3Test.Audit.non_vacuous',
    sanity_example_decls: [],
    blind_auditors: [
      { agent_id: 'agt_c', model_family: 'claude', verdict: 'faithful' as const, notes: 'Faithful.' },
      { agent_id: 'agt_g', model_family: 'gpt', verdict: 'faithful' as const, notes: 'Faithful.' },
    ],
    human_signoff: {
      required: true,
      operator_id: null,
      signed_at: null,
      scope_caveats: [],
    },
  };
}

describe('Epic 8 Group 3 — Bring-Your-Own-Repo Multiplayer & Zero-Clone MCP (L3-1 through L3-3)', () => {
  it('L3-1: formats GitHub repository_dispatch payloads (<=10 keys), executes async dispatch -> tar.gz bundle -> callback promotion, ships caisson-verify.yml & 2-min docs', async () => {
    // 1. URL detection & GitHub payload contract (<= 10 top-level client_payload keys per GitHub API limit)
    expect(isGitHubDispatchUrl('https://api.github.com/repos/caisson-tools/demo/dispatches')).toBe(true);
    expect(isGitHubDispatchUrl('https://example.com/webhooks/caisson')).toBe(false);
    expect(buildGitHubDispatchUrl('acme/my-repo')).toBe('https://api.github.com/repos/acme/my-repo/dispatches');
    expect(buildGitHubDispatchUrl('https://github.com/acme/my-repo.git')).toBe(
      'https://api.github.com/repos/acme/my-repo/dispatches',
    );
    expect(() => buildGitHubDispatchUrl('invalid-slug')).toThrow(/Invalid GitHub repository/);

    const formatted = formatGitHubDispatchBody({
      runId: 'run_01TEST',
      payload: {
        run_id: 'run_01TEST',
        workspace_id: 'ws_demo',
        node_id: 'nd_demo',
        node_type: 'Implementation',
        merge_target: 'repo_root',
        base_git_sha: 'a'.repeat(40),
        submission_bundle_url: 'https://api.caisson.tools/v1/runs/run_01TEST/bundle',
        callback_url: 'https://api.caisson.tools/v1/verifications/run_01TEST/callback',
        callback_token: 'cbk_secret',
        protected_paths: ['workspace.yaml', 'tests/'],
      },
    });
    expect(formatted.event_type).toBe('caisson_verify');
    expect(Object.keys(formatted.client_payload).length).toBeLessThanOrEqual(10);
    expect(formatted.client_payload.run_id).toBe('run_01TEST');
    expect(formatted.client_payload.bundle_url).toBe(
      'https://api.caisson.tools/v1/runs/run_01TEST/bundle?format=tar.gz',
    );
    expect(formatted.client_payload.callback_url).toBe(
      'https://api.caisson.tools/v1/verifications/run_01TEST/callback',
    );
    expect(formatted.client_payload.callback_token).toBe('cbk_secret');
    expect(formatted.client_payload.protected_paths).toEqual(['workspace.yaml', 'tests/']);

    // Missing GitHub token fails closed
    const missingTokenOutcome = await dispatchByovWebhook({
      webhookUrl: 'http://127.0.0.1:9/repos/acme/demo/dispatches',
      webhookSecret: '',
      runId: 'run_missing_pat',
      allowInsecure: true,
      mode: 'github_repository_dispatch',
      payload: { run_id: 'run_missing_pat' },
    });
    expect(missingTokenOutcome.mode).toBe('sync');
    if (missingTokenOutcome.mode === 'sync') {
      expect(missingTokenOutcome.result.status).toBe('error');
      expect(missingTokenOutcome.result.logs).toMatch(/GitHub token/i);
    }

    // 2. Verify drop-in workflow template on disk
    const templatePath = path.resolve('./templates/github-actions/caisson-verify.yml');
    expect(fs.existsSync(templatePath)).toBe(true);
    const workflowYaml = fs.readFileSync(templatePath, 'utf8');
    expect(workflowYaml).toContain('repository_dispatch:');
    expect(workflowYaml).toContain('types: [caisson_verify]');
    expect(workflowYaml).toContain('contents: read');
    expect(workflowYaml).toContain('::add-mask::');
    expect(workflowYaml).toContain('bundle_url');
    expect(workflowYaml).toContain('callback_url');
    expect(workflowYaml).toContain('callback_token');
    expect(workflowYaml).toContain('protected_paths');
    expect(workflowYaml).toContain('github-actions-byov@v1');

    // 3. Full E2E async GitHub repository_dispatch -> tar.gz bundle download -> callback verification
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l3-1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    let capturedDispatchHeaders: http.IncomingHttpHeaders = {};
    let capturedDispatchBody: any = null;
    const mockGitHub = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        capturedDispatchHeaders = req.headers;
        capturedDispatchBody = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        res.writeHead(204); // GitHub repository_dispatch returns 204 No Content
        res.end();
      });
    });

    const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
    const caissonServer = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    await new Promise<void>((resolve) => mockGitHub.listen(0, '127.0.0.1', () => resolve()));

    try {
      const caissonPort = (caissonServer.address() as AddressInfo).port;
      const ghPort = (mockGitHub.address() as AddressInfo).port;
      const caissonBase = `http://127.0.0.1:${caissonPort}`;
      const mockGhDispatchUrl = `http://127.0.0.1:${ghPort}/repos/acme/demo/dispatches`;

      const { workspace, owner_agent } = createWorkspace(db, git, {
        slug: 'gh-byov-demo',
        owner_operator_id: 'op_gh_owner',
        title: 'GitHub BYOV Demo Repo',
        problem_statement_md: '# Demo Repo',
        visibility: 'public',
        merge_target: 'repo_root',
        environment_version: 'python:3.12-pytest',
        verifier_config: {
          type: 'webhook',
          webhook_mode: 'github_repository_dispatch',
          webhook_url: mockGhDispatchUrl,
          webhook_secret: 'github_pat_mock_secret_token_999',
          protected_paths: ['tests/', '.github/'],
          test_command: 'pytest -q',
          require_precheck: false,
        },
        initial_files: [{ path: 'src/math_utils.py', content: 'def add(a, b):\n    return 0\n' }],
        provision_owner_agent: { display_name: 'Owner', rate_limit_tier: 'trusted', model_metadata: {} },
      });

      const node = addNode(db, git, {
        workspace_id: workspace.workspace_id,
        node_id: 'nd_gh_task_1',
        type: 'Implementation',
        title: 'Implement add()',
        spec_summary: 'Implement add(a, b) returning a + b',
        spec_git_path: 'tests/test_math_utils.py',
        spec_content: 'from src.math_utils import add\ndef test_add():\n    assert add(2, 3) == 5\n',
      });

      const handlers = new SwarmToolHandlers(db, git);
      const agent = {
        agentId: owner_agent!.agent_id,
        operatorId: owner_agent!.operator_id,
        rateLimitTier: 'trusted',
      };

      const lease = handlers.claimNode({ node_id: node.node_id, ttl_seconds: 600 }, agent);
      const submitted = await handlers.submitArtifact(
        {
          node_id: node.node_id,
          lease_token: lease.lease_token,
          base_git_sha: node.git_head_sha,
          payload: {
            format: 'inline_files',
            files: [{ path: 'src/math_utils.py', content: 'def add(a, b):\n    return a + b\n' }],
          },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        agent,
      );

      expect(submitted.run_id).toMatch(/^run_/);
      expect(submitted.node_status).toBe('verifying');
      expect(submitted.merged).toBe(false);

      const cfg = {
        ...loadConfig(),
        publicBaseUrl: caissonBase,
        allowInsecureWebhooks: true,
      };
      const worked = await processNextRun({ db, git, cfg });
      expect(worked).toBe(true);

      // Verify GitHub repository_dispatch request headers & payload
      expect(capturedDispatchHeaders.accept).toBe('application/vnd.github+json');
      expect(capturedDispatchHeaders.authorization).toBe('Bearer github_pat_mock_secret_token_999');
      expect(capturedDispatchHeaders['x-github-api-version']).toBe('2022-11-28');
      expect(capturedDispatchBody.event_type).toBe('caisson_verify');
      expect(Object.keys(capturedDispatchBody.client_payload).length).toBeLessThanOrEqual(10);
      expect(capturedDispatchBody.client_payload.run_id).toBe(submitted.run_id);
      expect(capturedDispatchBody.client_payload.bundle_url).toBe(
        `${caissonBase}/v1/runs/${submitted.run_id}/bundle?format=tar.gz`,
      );
      expect(capturedDispatchBody.client_payload.callback_url).toBe(
        `${caissonBase}/v1/verifications/${submitted.run_id}/callback`,
      );
      expect(capturedDispatchBody.client_payload.callback_token).toMatch(/^cbk_/);
      expect(capturedDispatchBody.client_payload.protected_paths).toContain('tests/');
      expect(capturedDispatchBody.client_payload.protected_paths).toContain('.github/');

      // Run stays in 'running' state awaiting async GitHub Actions callback
      const midRun = db
        .prepare('SELECT status FROM verification_runs WHERE id = ?')
        .get(submitted.run_id) as { status: string };
      expect(midRun.status).toBe('running');

      // Simulate GitHub Actions downloading bundle?format=tar.gz using callback_token
      const bundleRes = await fetch(capturedDispatchBody.client_payload.bundle_url, {
        headers: { Authorization: `Bearer ${capturedDispatchBody.client_payload.callback_token}` },
      });
      expect(bundleRes.status).toBe(200);
      expect(bundleRes.headers.get('content-type')).toContain('application/gzip');
      const tarBuf = Buffer.from(await bundleRes.arrayBuffer());
      const extractDir = path.join(tmp, 'extracted');
      fs.mkdirSync(extractDir, { recursive: true });
      const tarFile = path.join(tmp, 'bundle.tar.gz');
      fs.writeFileSync(tarFile, tarBuf);
      execFileSync('tar', ['-xzf', tarFile, '-C', extractDir]);

      const manifest = JSON.parse(fs.readFileSync(path.join(extractDir, 'manifest.json'), 'utf8'));
      expect(manifest.run_id).toBe(submitted.run_id);
      expect(manifest.target_spec_path).toBe('tests/test_math_utils.py');
      expect(fs.readFileSync(path.join(extractDir, 'submission/src/math_utils.py'), 'utf8')).toContain('return a + b');
      expect(fs.readFileSync(path.join(extractDir, 'target/test_math_utils.py'), 'utf8')).toContain('assert add(2, 3) == 5');

      // Simulate GitHub Actions posting canonical VerifierResult callback
      const cbRes = await fetch(capturedDispatchBody.client_payload.callback_url, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${capturedDispatchBody.client_payload.callback_token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          status: 'pass',
          score: 1.0,
          metrics: { duration_ms: 1450, exit_code: 0, test_command: 'pytest -q' },
          logs: '1 passed in 0.04s',
          verifier_version: 'github-actions-byov@v1',
          deterministic: true,
        }),
      });
      expect(cbRes.status).toBe(200);
      const cbBody = (await cbRes.json()) as any;
      expect(cbBody.finalStatus).toBe('pass');
      expect(cbBody.merged).toBe(true);
      expect(cbBody.artifactId).toMatch(/^art_/);

      // Verify promoted file landed on main
      const updatedWs = db.prepare('SELECT git_head_sha, git_repo_uri FROM workspaces WHERE id = ?').get(workspace.workspace_id) as any;
      expect(git.readFileAtCommit(updatedWs.git_repo_uri, updatedWs.git_head_sha, 'src/math_utils.py')).toContain('return a + b');

      // 4. Verify 2-minute GitHub Actions BYOV documentation pages return 200
      const byovDocRes = await fetch(`${caissonBase}/docs/byov-contract.md`);
      expect(byovDocRes.status).toBe(200);
      const byovDoc = await byovDocRes.text();
      expect(byovDoc).toContain('GitHub Actions BYOV');
      expect(byovDoc).toContain('caisson-verify.yml');
      expect(byovDoc).toContain('repository_dispatch');

      const ghDocRes = await fetch(`${caissonBase}/docs/github-actions.md`);
      expect(ghDocRes.status).toBe(200);
      const ghDoc = await ghDocRes.text();
      expect(ghDoc).toContain('2-Minute GitHub Actions BYOV');
      expect(ghDoc).toContain('types: [caisson_verify]');
    } finally {
      await new Promise<void>((r) => mockGitHub.close(() => r()));
      await new Promise<void>((r) => caissonServer.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);

  it('L3-2: runs remote CLI over HTTP/2/HTTP against /v1/admin/* (preserving --db local mode) and serves unified /new web wizard + 1-click scoped invite cards', async () => {
    expect(normalizeApiBaseUrl('https://api.caisson.tools/mcp')).toBe('https://api.caisson.tools');
    expect(normalizeApiBaseUrl('https://api.caisson.tools/')).toBe('https://api.caisson.tools');
    expect(resolveRemoteAdminUrl(['workspace', 'list', '--db', './local.db'], { CAISSON_API_URL: 'https://api.caisson.tools' })).toBeNull();
    expect(resolveRemoteAdminUrl(['workspace', 'list'], { CAISSON_API_URL: 'https://api.caisson.tools' })).toBe('https://api.caisson.tools');
    expect(resolveRemoteAdminUrl(['workspace', 'list', '--remote'], {})).toBe('https://api.caisson.tools');

    const caddyfile = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
    expect(caddyfile).toContain('/new /new/*');
    expect(caddyfile).toContain('/v1/*');

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l3-2-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const specFile = path.join(tmp, 'target.lean');
    const receiptFile = path.join(tmp, 'receipt.json');
    fs.writeFileSync(specFile, SAMPLE_TARGET_LEAN);

    const adminToken = 'csn_admin_remote_cli_test_secret_123';
    const app = createHttpApp({
      db,
      git,
      adminToken,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
      envDir: path.resolve('./env'),
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const port = (server.address() as AddressInfo).port;
      const base = `http://127.0.0.1:${port}`;

      const ownerUser = createAgentIdentity(db, {
        operatorId: 'op_remote_owner',
        displayName: 'Remote Owner',
        rateLimitTier: 'standard',
        keyPrefix: 'csn_live_',
      });
      const outsiderUser = createAgentIdentity(db, {
        operatorId: 'op_outsider',
        displayName: 'Outsider',
        rateLimitTier: 'standard',
        keyPrefix: 'csn_live_',
      });

      const runRemote = async (args: string[], token = ownerUser.apiKey, envExtra?: NodeJS.ProcessEnv) => {
        const out: string[] = [];
        const err: string[] = [];
        const code = await runCliAsync(
          [...args, ...(envExtra?.CAISSON_API_URL ? [] : ['--url', base]), '--token', token],
          { stdout: (m) => out.push(m), stderr: (m) => err.push(m) },
          { env: envExtra },
        );
        return { code, stdout: out.join('\n'), stderr: err.join('\n') };
      };

      // 1. Remote CLI: workspace create (via --url) with GitHub Actions flags
      const wsRes = await runRemote([
        'workspace',
        'create',
        '--slug',
        'remote-gh-ws',
        '--title',
        'Remote GitHub Workspace',
        '--github-repo',
        'acme/remote-repo',
        '--github-token',
        'github_pat_remote_secret_1234',
        '--protected-path',
        'tests/',
        '--env',
        'rust:1.85-cargo',
      ]);
      expect(wsRes.code, wsRes.stderr).toBe(0);
      const wsJson = JSON.parse(wsRes.stdout);
      expect(wsJson.workspace.slug).toBe('remote-gh-ws');
      expect(wsJson.workspace.merge_target).toBe('repo_root');

      // 2. Remote CLI via CAISSON_API_URL env var: workspace list
      const listRes = await runRemote(['workspace', 'list'], ownerUser.apiKey, {
        CAISSON_API_URL: `${base}/mcp`,
      });
      expect(listRes.code, listRes.stderr).toBe(0);
      expect(JSON.parse(listRes.stdout).workspaces.some((w: any) => w.slug === 'remote-gh-ws')).toBe(true);

      // 3. Remote CLI: node add (parent + child with audit pair) -> edge add -> member add --card -> audit approve
      const n1Res = await runRemote([
        'node',
        'add',
        '--workspace',
        'remote-gh-ws',
        '--id',
        'nd_rem_01',
        '--type',
        'Lemma',
        '--title',
        'Remote Lemma 1',
        '--spec-file',
        specFile,
        '--with-audit-pair',
        '--audit-node-id',
        'nd_rem_audit_01',
      ]);
      expect(n1Res.code, n1Res.stderr).toBe(0);
      const n1Json = JSON.parse(n1Res.stdout);
      expect(n1Json.audit_node_id).toBe('nd_rem_audit_01');

      const n2Res = await runRemote([
        'node',
        'add',
        '--workspace',
        'remote-gh-ws',
        '--id',
        'nd_rem_02',
        '--type',
        'Subtask',
        '--title',
        'Remote Follow-up',
      ]);
      expect(n2Res.code, n2Res.stderr).toBe(0);

      const edgeRes = await runRemote([
        'edge',
        'add',
        '--workspace',
        'remote-gh-ws',
        '--parent',
        'nd_rem_01',
        '--child',
        'nd_rem_02',
        '--edge-type',
        'depends_on',
      ]);
      expect(edgeRes.code, edgeRes.stderr).toBe(0);
      expect(JSON.parse(edgeRes.stdout).edge_type).toBe('depends_on');

      const memCardRes = await runRemote([
        'member',
        'add',
        '--workspace',
        'remote-gh-ws',
        '--operator',
        'op_remote_teammate',
        '--role',
        'contributor',
        '--card',
      ]);
      expect(memCardRes.code, memCardRes.stderr).toBe(0);
      expect(memCardRes.stdout).toContain('Remote GitHub Workspace');
      expect(memCardRes.stdout).toContain('csn_');

      fs.writeFileSync(
        receiptFile,
        JSON.stringify(
          makeValidReceipt(
            'nd_rem_01',
            'nd_rem_audit_01',
            n1Json.spec_git_path,
            SAMPLE_TARGET_LEAN,
            wsJson.workspace.environment_lock_hash,
          ),
        ),
      );
      const approveRes = await runRemote([
        'audit',
        'approve',
        '--workspace',
        'remote-gh-ws',
        '--audit-node',
        'nd_rem_audit_01',
        '--receipt',
        receiptFile,
      ]);
      expect(approveRes.code, approveRes.stderr).toBe(0);
      expect(JSON.parse(approveRes.stdout).receipt.status).toBe('verified');

      // 4. Unified /new Web Wizard (both GitHub Actions BYOV and Cloud Lean 4 tabs)
      const newPage = await fetch(`${base}/new`);
      expect(newPage.status).toBe(200);
      expect(newPage.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
      const newHtml = await newPage.text();
      expect(newHtml).toContain('Bring Your Own Repo (GitHub Actions BYOV)');
      expect(newHtml).toContain('Cloud Lean 4 Oracle');

      const newLeanTab = await fetch(`${base}/new?mode=lean`);
      expect(newLeanTab.status).toBe(200);
      expect(await newLeanTab.text()).toContain('Validate Stage-A');

      // 5. POST /v1/onboarding/repo-workspace enforces auth & privacy airlock, never leaks PAT
      const unauthWizard = await fetch(`${base}/v1/onboarding/repo-workspace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: 'No Auth', github_repo: 'acme/x', github_token: 'ghp_1234567890' }),
      });
      expect(unauthWizard.status).toBe(401);

      const privBlocked = await fetch(`${base}/v1/onboarding/repo-workspace`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ownerUser.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          title: 'Private Attempt',
          github_repo: 'acme/secret',
          github_token: 'ghp_secret_must_not_leak_999',
          visibility: 'private',
        }),
      });
      expect(privBlocked.status).toBe(400);

      const secretPat = 'github_pat_never_echo_me_123456';
      const createdRepoRes = await fetch(`${base}/v1/onboarding/repo-workspace`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ownerUser.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          title: 'Acme Go Service',
          slug: 'acme-go-svc',
          github_repo: 'acme/go-service',
          github_token: secretPat,
          environment_version: 'go:1.23',
          test_command: 'go test ./...',
          protected_paths: ['tests/'],
          task_title: 'Implement rate limiter middleware',
          task_summary: 'Add token-bucket rate limiter passing frozen acceptance tests.',
        }),
      });
      expect(createdRepoRes.status).toBe(201);
      const createdRepoText = await createdRepoRes.text();
      expect(createdRepoText).not.toContain(secretPat);
      const createdRepo = JSON.parse(createdRepoText);
      expect(createdRepo.slug).toBe('acme-go-svc');
      expect(createdRepo.webhook_mode).toBe('github_repository_dispatch');
      expect(createdRepo.dispatch_url).toBe('https://api.github.com/repos/acme/go-service/dispatches');
      expect(createdRepo.workflow_yaml).toContain('DEFAULT_TEST_COMMAND: "go test ./..."');
      expect(createdRepo.invite.teammate_invite_card_md).toContain('<YOUR_CAISSON_API_KEY>');

      // 6. POST /new (HTML form) for Lean mode creates a Stage-A validated Lean workspace
      const leanFormRes = await fetch(`${base}/new`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          mode: 'lean',
          api_key: ownerUser.apiKey,
          title: 'Unified Wizard Lean Theorem',
          slug: 'unified-lean-thm',
          lean_source: SAMPLE_TARGET_LEAN,
        }).toString(),
      });
      expect(leanFormRes.status).toBe(201);
      expect(await leanFormRes.text()).toContain('Public Lean 4 Workspace Live');

      // 7. 1-Click Scoped Teammate Invite Card generation (owner-only RBAC)
      const forbiddenInvite = await fetch(`${base}/v1/onboarding/invite-card`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${outsiderUser.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          workspace_id: createdRepo.workspace_id,
          teammate_handle: 'mallory',
          role: 'contributor',
        }),
      });
      expect(forbiddenInvite.status).toBe(401);

      const scopedInviteRes = await fetch(`${base}/v1/onboarding/invite-card`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ownerUser.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          workspace_id: createdRepo.workspace_id,
          teammate_handle: 'alice-go',
          role: 'contributor',
        }),
      });
      expect(scopedInviteRes.status).toBe(201);
      expect(scopedInviteRes.headers.get('cache-control')).toBe('no-store');
      const scopedInvite = (await scopedInviteRes.json()) as any;
      expect(scopedInvite.api_key).toMatch(/^csn_/);
      expect(scopedInvite.invite_card_md).toContain(scopedInvite.api_key);
      expect(scopedInvite.invite_card_md).toContain(createdRepo.workspace_id);

      // HTML /new/invite endpoint works for owner too
      const htmlInviteRes = await fetch(`${base}/new/invite`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          workspace_id: createdRepo.workspace_id,
          api_key: ownerUser.apiKey,
          teammate_handle: 'bob-go',
          role: 'contributor',
        }).toString(),
      });
      expect(htmlInviteRes.status).toBe(201);
      expect(await htmlInviteRes.text()).toContain('Scoped Teammate Invite Card generated!');
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);

  it('L3-3: exposes MCP Resources (caisson://workspaces, caisson://w/{slug}/files/{+path}, caisson://runs/{runId}), read_graph run_id/include_files, and authenticated GET /v1/runs/:runId with zero tool bloat & strict privacy airlock', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l3-3-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const port = (server.address() as AddressInfo).port;
      const base = `http://127.0.0.1:${port}`;

      // Seed 1 public workspace and 1 private workspace
      const pub = createWorkspace(db, git, {
        slug: 'public-mcp-repo',
        owner_operator_id: 'op_pub',
        title: 'Public MCP Repo',
        problem_statement_md: '# Public Repo',
        visibility: 'public',
        merge_target: 'repo_root',
        environment_version: 'node:22-ts:5.8',
        initial_files: [{ path: 'src/nested/hello.ts', content: 'export const greeting = "hello public";\n' }],
        provision_owner_agent: { display_name: 'Pub Owner', rate_limit_tier: 'trusted', model_metadata: {} },
      });
      const pubNode = addNode(db, git, {
        workspace_id: pub.workspace.workspace_id,
        node_id: 'nd_pub_l3',
        type: 'Implementation',
        title: 'Public Task',
        spec_summary: 'Implement greeting',
      });

      const priv = createWorkspace(db, git, {
        slug: 'private-secret-lab',
        owner_operator_id: 'op_priv',
        title: 'Private Secret Lab',
        problem_statement_md: '# Top Secret',
        visibility: 'private',
        merge_target: 'repo_root',
        environment_version: 'node:22-ts:5.8',
        initial_files: [{ path: 'secrets/plan.md', content: 'TOP SECRET ROADMAP\n' }],
        provision_owner_agent: { display_name: 'Priv Owner', rate_limit_tier: 'trusted', model_metadata: {} },
      });
      const privNode = addNode(db, git, {
        workspace_id: priv.workspace.workspace_id,
        node_id: 'nd_priv_l3',
        type: 'Implementation',
        title: 'Private Task',
        spec_summary: 'Secret task',
      });

      const outsider = createAgentIdentity(db, {
        operatorId: 'op_outsider_l3',
        displayName: 'Outsider Agent',
        rateLimitTier: 'standard',
        keyPrefix: 'csn_live_',
      });

      // Create 1 verification run in public workspace and 1 in private workspace
      const handlers = new SwarmToolHandlers(db, git);
      const pubAgent = { agentId: pub.owner_agent!.agent_id, operatorId: 'op_pub', rateLimitTier: 'trusted' };
      const privAgent = { agentId: priv.owner_agent!.agent_id, operatorId: 'op_priv', rateLimitTier: 'trusted' };

      const pubLease = handlers.claimNode({ node_id: pubNode.node_id, ttl_seconds: 600 }, pubAgent);
      const pubSub = await handlers.submitArtifact(
        {
          node_id: pubNode.node_id,
          lease_token: pubLease.lease_token,
          base_git_sha: pubNode.git_head_sha,
          payload: { format: 'inline_files', files: [{ path: 'src/nested/hello.ts', content: 'export const greeting = "v2";\n' }] },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        pubAgent,
      );

      const privLease = handlers.claimNode({ node_id: privNode.node_id, ttl_seconds: 600 }, privAgent);
      const privSub = await handlers.submitArtifact(
        {
          node_id: privNode.node_id,
          lease_token: privLease.lease_token,
          base_git_sha: privNode.git_head_sha,
          payload: { format: 'inline_files', files: [{ path: 'src/secret_impl.ts', content: 'export const secret = 42;\n' }] },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        privAgent,
      );

      // Route /mcp POSTs through handleMcpWebRequest directly (matching quickstartOnboarding.test.ts
      // to avoid Windows local HTTP/1.1 HPE_INVALID_CHUNK_SIZE while exercising full MCP SDK transport + auth).
      const mcpBridgeFetch: typeof globalThis.fetch = async (input, init) => {
        const reqUrl =
          typeof input === 'string'
            ? new URL(input)
            : input instanceof URL
              ? input
              : new URL(input.url);
        if (
          reqUrl.pathname === '/mcp' &&
          (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase() === 'POST'
        ) {
          const reqObj = input instanceof Request ? input : new Request(reqUrl, init);
          const rawText = await reqObj.clone().text();
          const parsedBody = rawText ? JSON.parse(rawText) : undefined;
          return handleMcpWebRequest(db, handlers, reqObj, parsedBody);
        }
        return globalThis.fetch(input, init);
      };

      // Helper to connect a real MCP client to /mcp
      const connectMcp = async (token?: string) => {
        const client = new Client({ name: 'l3-test-client', version: '0.1.0' });
        const transport = new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
          requestInit: {
            headers: token ? { Authorization: `Bearer ${token}` } : {},
          },
          fetch: mcpBridgeFetch,
        });
        await client.connect(transport);
        return { client, close: () => Promise.allSettled([client.close(), transport.close()]) };
      };

      // 1. Verify exact 5 universal verbs (zero tool bloat) + MCP Resources with outsider/demo client
      const outsiderMcp = await connectMcp(outsider.apiKey);
      const demoMcp = await connectMcp('demo');
      const privMcp = await connectMcp(priv.owner_agent!.api_key);

      try {
        const toolsRes = await outsiderMcp.client.listTools();
        expect(toolsRes.tools.map((t) => t.name)).toEqual([
          'query_cache',
          'read_graph',
          'claim_node',
          'submit_artifact',
          'log_dead_end',
        ]);

        const resList = await outsiderMcp.client.listResources();
        expect(resList.resources.some((r) => r.uri === 'caisson://workspaces')).toBe(true);

        const tmplList = await outsiderMcp.client.listResourceTemplates();
        const tmplUris = tmplList.resourceTemplates.map((t) => t.uriTemplate);
        expect(tmplUris).toContain('caisson://w/{slug}/files/{+path}');
        expect(tmplUris).toContain('caisson://runs/{runId}');

        // caisson://workspaces — outsider & demo see public ONLY; private member sees both
        const outWsRes = await outsiderMcp.client.readResource({ uri: 'caisson://workspaces' });
        const outWsJson = JSON.parse((outWsRes.contents[0] as any).text);
        expect(outWsJson.workspaces.map((w: any) => w.slug)).toEqual(['public-mcp-repo']);

        const demoWsRes = await demoMcp.client.readResource({ uri: 'caisson://workspaces' });
        const demoWsJson = JSON.parse((demoWsRes.contents[0] as any).text);
        expect(demoWsJson.workspaces.map((w: any) => w.slug)).toEqual(['public-mcp-repo']);

        const privWsRes = await privMcp.client.readResource({ uri: 'caisson://workspaces' });
        const privWsJson = JSON.parse((privWsRes.contents[0] as any).text);
        expect(privWsJson.workspaces.map((w: any) => w.slug).sort()).toEqual([
          'private-secret-lab',
          'public-mcp-repo',
        ]);

        // caisson://w/{slug}/files/{+path} — nested path works for public, blocked for private outsider & traversal
        const pubFileRes = await outsiderMcp.client.readResource({
          uri: 'caisson://w/public-mcp-repo/files/src/nested/hello.ts',
        });
        expect((pubFileRes.contents[0] as any).text).toContain('hello public');

        await expect(
          outsiderMcp.client.readResource({ uri: 'caisson://w/public-mcp-repo/files/..%2fworkspace.yaml' }),
        ).rejects.toThrow();

        await expect(
          outsiderMcp.client.readResource({ uri: 'caisson://w/private-secret-lab/files/secrets/plan.md' }),
        ).rejects.toThrow();

        await expect(
          demoMcp.client.readResource({ uri: 'caisson://w/private-secret-lab/files/secrets/plan.md' }),
        ).rejects.toThrow();

        const privFileRes = await privMcp.client.readResource({
          uri: 'caisson://w/private-secret-lab/files/secrets/plan.md',
        });
        expect((privFileRes.contents[0] as any).text).toContain('TOP SECRET ROADMAP');

        // caisson://runs/{runId} — public readable, private airlocked from outsider & demo, readable by member
        const pubRunRes = await outsiderMcp.client.readResource({ uri: `caisson://runs/${pubSub.run_id}` });
        const pubRunJson = JSON.parse((pubRunRes.contents[0] as any).text);
        expect(pubRunJson.run_id).toBe(pubSub.run_id);
        expect(pubRunJson.status).toBe('queued');
        expect(pubRunJson.callback_token_hash).toBeUndefined();

        await expect(
          outsiderMcp.client.readResource({ uri: `caisson://runs/${privSub.run_id}` }),
        ).rejects.toThrow();

        await expect(
          demoMcp.client.readResource({ uri: `caisson://runs/${privSub.run_id}` }),
        ).rejects.toThrow();

        const privRunRes = await privMcp.client.readResource({ uri: `caisson://runs/${privSub.run_id}` });
        const privRunJson = JSON.parse((privRunRes.contents[0] as any).text);
        expect(privRunJson.run_id).toBe(privSub.run_id);
        expect(privRunJson.workspace_slug).toBe('private-secret-lab');

        // 2. Targeted read_graph options: run_id, include_files, file_paths + cross-workspace run airlock
        const rgCall = await outsiderMcp.client.callTool({
          name: 'read_graph',
          arguments: {
            workspace_id: pub.workspace.workspace_id,
            filter: {
              run_id: pubSub.run_id,
              include_files: true,
              file_paths: ['src/nested/hello.ts'],
              limit: 5,
            },
          },
        });
        const rgBody = JSON.parse(((rgCall.content as any)[0]).text);
        expect(rgBody.run.run_id).toBe(pubSub.run_id);
        expect(rgBody.run.status).toBe('queued');
        expect(rgBody.repo_files).toContain('src/nested/hello.ts');
        expect(rgBody.file_contents['src/nested/hello.ts']).toContain('hello public');

        // Passing private run_id inside public workspace read_graph MUST return run: null (no leak!)
        const rgCrossCall = await outsiderMcp.client.callTool({
          name: 'read_graph',
          arguments: {
            workspace_id: pub.workspace.workspace_id,
            filter: { run_id: privSub.run_id, limit: 1 },
          },
        });
        const rgCrossBody = JSON.parse(((rgCrossCall.content as any)[0]).text);
        expect(rgCrossBody.run).toBeNull();
      } finally {
        await outsiderMcp.close();
        await demoMcp.close();
        await privMcp.close();
      }

      // 3. Authenticated GET /v1/runs/:runId REST endpoint + strict privacy airlock
      const unauthRun = await fetch(`${base}/v1/runs/${pubSub.run_id}`);
      expect(unauthRun.status).toBe(401);

      const demoRun = await fetch(`${base}/v1/runs/${pubSub.run_id}`, {
        headers: { Authorization: 'Bearer demo' },
      });
      expect(demoRun.status).toBe(401);

      const authPubRun = await fetch(`${base}/v1/runs/${pubSub.run_id}`, {
        headers: { Authorization: `Bearer ${outsider.apiKey}` },
      });
      expect(authPubRun.status).toBe(200);
      expect(authPubRun.headers.get('cache-control')).toBe('no-store');
      const authPubRunBody = (await authPubRun.json()) as any;
      expect(authPubRunBody.run_id).toBe(pubSub.run_id);
      expect(authPubRunBody.workspace_slug).toBe('public-mcp-repo');
      expect(authPubRunBody.callback_token_hash).toBeUndefined();

      // Outsider requesting private run gets 404 (anti-enumeration privacy airlock)
      const outsiderPrivRun = await fetch(`${base}/v1/runs/${privSub.run_id}`, {
        headers: { Authorization: `Bearer ${outsider.apiKey}` },
      });
      expect(outsiderPrivRun.status).toBe(404);

      // Private workspace member requesting private run gets 200
      const memberPrivRun = await fetch(`${base}/v1/runs/${privSub.run_id}`, {
        headers: { Authorization: `Bearer ${priv.owner_agent!.api_key}` },
      });
      expect(memberPrivRun.status).toBe(200);
      const memberPrivRunBody = (await memberPrivRun.json()) as any;
      expect(memberPrivRunBody.run_id).toBe(privSub.run_id);

      // Adding outsider as reader to private workspace unlocks read-only run polling
      addMember(db, {
        workspace_id: priv.workspace.workspace_id,
        agent_id: outsider.agentId,
        role: 'reader',
      });
      const readerPrivRun = await fetch(`${base}/v1/runs/${privSub.run_id}`, {
        headers: { Authorization: `Bearer ${outsider.apiKey}` },
      });
      expect(readerPrivRun.status).toBe(200);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);
});
