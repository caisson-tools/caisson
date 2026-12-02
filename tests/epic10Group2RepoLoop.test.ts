// tests/epic10Group2RepoLoop.test.ts
// Epic 10 / Group 2 (`U2-1` through `U2-3`):
//   - U2-1: GitHub repo snapshot import (tarball + safe exclusions + zero-clone MCP reads + on-demand resync),
//           auto Draft PR via GitHub Git Data API on verified pass (strictly fail-soft & zero-PAT-leak),
//           and privacy-airlocked 1-click `.patch` export (`/explore/artifacts/:id.patch` & `/v1/artifacts/:id.patch`)
//           + Explorer Download `.patch` & Draft PR badges.
//   - U2-2: Web Multi-Node DAG & Workspace Management Studio (`/w/:slug/manage`) with cookie/Bearer auth,
//           CSRF guard, strict owner/auditor RBAC & private 404 anti-enumeration, multi-node/edge authoring,
//           multi-lemma Lean 4 Stage-A + custom-def audit drafts, GitHub sync, member roles & cookie invite minting,
//           plus links from `/new`, `/me`, and `/explore/w/:slug`.
//   - U2-3: Staging-PR metadata on `ws_caisson_oss_backlog` and `deploy/Caddyfile` routing verification.

import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { addMember, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp, handleMcpWebRequest } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { buildTarGzBuffer } from '../src/worker/githubSync.js';
import { seedOssSwarms, OSS_BACKLOG_WS_ID } from '../scripts/seed-oss-swarms.js';

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function startServer(app: ReturnType<typeof createHttpApp>): Promise<{
  server: http.Server;
  baseUrl: string;
}> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get('set-cookie') ?? '';
  const m = setCookie.match(/caisson_session=[^;]+/);
  return m ? m[0] : '';
}

async function callMcpJsonRpc(
  db: ReturnType<typeof openDatabase>,
  git: BareGitStore,
  authHeader: string,
  method: string,
  params: Record<string, unknown>,
  id = 1,
): Promise<any> {
  const handlers = new SwarmToolHandlers(db, git);
  const body = { jsonrpc: '2.0', id, method, params };
  const req = new Request('http://127.0.0.1/mcp', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: authHeader,
    },
    body: JSON.stringify(body),
  });
  const res = await handleMcpWebRequest(db, handlers, req, body);
  return JSON.parse(await res.text());
}

interface MockGitHubState {
  tarFiles: Array<{ path: string; content: Buffer | string }>;
  tarRoot: string;
  defaultBranch: string;
  baseCommitSha: string;
  baseTreeSha: string;
  failTarballWithStatus?: number;
  failPullsWithStatus?: number;
  echoSecretInError?: string;
  createdBlobs: Array<{ content: string; encoding: string }>;
  createdTrees: Array<any>;
  createdCommits: Array<any>;
  createdRefs: Array<{ ref: string; sha: string }>;
  createdPulls: Array<{ title: string; head: string; base: string; draft: boolean; body: string }>;
  requests: Array<{ method: string; url: string }>;
}

function createMockGitHubFetch(state: MockGitHubState): typeof globalThis.fetch {
  let blobSeq = 0;
  return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? 'GET').toUpperCase();
    state.requests.push({ method, url });

    const u = new URL(url);
    const p = u.pathname;

    // 1. GET /repos/:owner/:repo
    if (method === 'GET' && /^\/repos\/[^/]+\/[^/]+$/.test(p)) {
      return new Response(
        JSON.stringify({ default_branch: state.defaultBranch, full_name: p.replace('/repos/', '') }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }

    // 2. GET /repos/:owner/:repo/tarball/:branch
    if (method === 'GET' && /^\/repos\/[^/]+\/[^/]+\/tarball\/.+$/.test(p)) {
      if (state.failTarballWithStatus) {
        return new Response(
          `Upstream error for token ${state.echoSecretInError ?? ''}`,
          { status: state.failTarballWithStatus },
        );
      }
      const tarGz = buildTarGzBuffer(state.tarFiles, state.tarRoot);
      return new Response(new Uint8Array(tarGz), {
        status: 200,
        headers: { 'content-type': 'application/gzip' },
      });
    }

    // 3. GET /repos/:owner/:repo/git/ref/heads/:branch
    if (method === 'GET' && /^\/repos\/[^/]+\/[^/]+\/git\/ref\/heads\/.+$/.test(p)) {
      return new Response(
        JSON.stringify({ ref: `refs/heads/${state.defaultBranch}`, object: { sha: state.baseCommitSha, type: 'commit' } }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }

    // 4. GET /repos/:owner/:repo/git/commits/:sha
    if (method === 'GET' && /^\/repos\/[^/]+\/[^/]+\/git\/commits\/.+$/.test(p)) {
      return new Response(
        JSON.stringify({ sha: state.baseCommitSha, tree: { sha: state.baseTreeSha } }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }

    // 5. POST /repos/:owner/:repo/git/blobs
    if (method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/git\/blobs$/.test(p)) {
      const body = JSON.parse(String(init?.body ?? '{}'));
      state.createdBlobs.push(body);
      blobSeq += 1;
      const sha = sha256Hex(`blob-${blobSeq}`).slice(0, 40);
      return new Response(JSON.stringify({ sha }), {
        status: 201,
        headers: { 'content-type': 'application/json' },
      });
    }

    // 6. POST /repos/:owner/:repo/git/trees
    if (method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/git\/trees$/.test(p)) {
      const body = JSON.parse(String(init?.body ?? '{}'));
      state.createdTrees.push(body);
      const sha = sha256Hex(`tree-${state.createdTrees.length}`).slice(0, 40);
      return new Response(JSON.stringify({ sha }), {
        status: 201,
        headers: { 'content-type': 'application/json' },
      });
    }

    // 7. POST /repos/:owner/:repo/git/commits
    if (method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/git\/commits$/.test(p)) {
      const body = JSON.parse(String(init?.body ?? '{}'));
      state.createdCommits.push(body);
      const sha = sha256Hex(`commit-${state.createdCommits.length}`).slice(0, 40);
      return new Response(JSON.stringify({ sha }), {
        status: 201,
        headers: { 'content-type': 'application/json' },
      });
    }

    // 8. POST /repos/:owner/:repo/git/refs
    if (method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/git\/refs$/.test(p)) {
      const body = JSON.parse(String(init?.body ?? '{}'));
      state.createdRefs.push(body);
      return new Response(JSON.stringify({ ref: body.ref, object: { sha: body.sha } }), {
        status: 201,
        headers: { 'content-type': 'application/json' },
      });
    }

    // 9. POST /repos/:owner/:repo/pulls
    if (method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/pulls$/.test(p)) {
      if (state.failPullsWithStatus) {
        return new Response(
          JSON.stringify({
            message: `Resource not accessible by personal access token ${state.echoSecretInError ?? ''}`,
          }),
          { status: state.failPullsWithStatus, headers: { 'content-type': 'application/json' } },
        );
      }
      const body = JSON.parse(String(init?.body ?? '{}'));
      state.createdPulls.push(body);
      const prNum = 41 + state.createdPulls.length;
      const repoSlug = p.replace(/^\/repos\//, '').replace(/\/pulls$/, '');
      return new Response(
        JSON.stringify({
          number: prNum,
          html_url: `https://github.com/${repoSlug}/pull/${prNum}`,
          draft: Boolean(body.draft),
        }),
        { status: 201, headers: { 'content-type': 'application/json' } },
      );
    }

    return new Response(`Unhandled mock GitHub route: ${method} ${url}`, { status: 404 });
  }) as typeof globalThis.fetch;
}

describe('Epic 10 Group 2 — Bring-Your-Own-Repo Loop & Web Multi-Node DAG Studio', () => {
  it('U2-1: imports GitHub repo snapshot safely -> zero-clone MCP read -> GitHub callback pass -> auto Draft PR & pr_url -> .patch download with private 404 airlock', async () => {
    const tmp = makeTmpDir('caisson-u2-1-');
    const db = openDatabase(path.join(tmp, 'caisson.db'), path.resolve('migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const ghPat = 'github_pat_u2_super_secret_token_99887766';
    const mockState: MockGitHubState = {
      defaultBranch: 'main',
      tarRoot: 'acme-org-demo-service-abcdef123456/',
      baseCommitSha: 'abcdef1234567890abcdef1234567890abcdef12',
      baseTreeSha: '1111111111111111111111111111111111111111',
      tarFiles: [
        { path: 'README.md', content: '# Demo Service\nImported from GitHub!\n' },
        { path: 'package.json', content: '{"name":"demo-service","version":"1.0.0"}\n' },
        { path: 'src/math.ts', content: 'export function add(a: number, b: number) { return a + b; }\n' },
        // Excluded files that must NEVER enter Caisson's bare Git store:
        { path: '.git/config', content: '[core]\n  bare = false\n' },
        { path: '.env', content: 'DATABASE_URL=postgres://secret:pass@db/prod\n' },
        { path: 'keys/prod.pem', content: '-----BEGIN PRIVATE KEY-----\nSECRET\n' },
        { path: 'node_modules/left-pad/index.js', content: 'module.exports = () => {};\n' },
        { path: 'assets/logo.png', content: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]) },
        { path: 'data/binary.txt', content: Buffer.from([0x41, 0x42, 0x00, 0x43, 0x44]) },
      ],
      createdBlobs: [],
      createdTrees: [],
      createdCommits: [],
      createdRefs: [],
      createdPulls: [],
      requests: [],
    };

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'http://127.0.0.1',
      githubFetchImpl: createMockGitHubFetch(mockState),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      const owner = createAgentIdentity(db, {
        operatorId: 'op_u2_owner',
        displayName: 'Owner Dev',
        keyPrefix: 'csn_live_',
      });
      const contributor = createAgentIdentity(db, {
        operatorId: 'op_u2_contrib',
        displayName: 'Contributor Bot',
        keyPrefix: 'csn_live_',
      });
      const outsider = createAgentIdentity(db, {
        operatorId: 'op_u2_outsider',
        displayName: 'Outsider',
        keyPrefix: 'csn_live_',
      });

      // Sign owner in via /me to get HttpOnly session cookie
      const loginRes = await fetch(`${baseUrl}/me`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: owner.apiKey }),
      });
      expect(loginRes.status).toBe(200);
      const ownerCookie = extractSessionCookie(loginRes);
      expect(ownerCookie).toContain('caisson_session=');

      // 1. Create GitHub Actions BYOV repo workspace via POST /new (cookie auth + Origin)
      const createRes = await fetch(`${baseUrl}/new`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          mode: 'repo',
          title: 'Demo Service Swarm',
          slug: 'demo-service-u2',
          github_repo: 'acme-org/demo-service',
          github_token: ghPat,
          environment_version: 'node:22-ts:5.8',
          test_command: 'npm test',
          task_title: 'Add multiply helper',
          task_summary: 'Implement multiply(a, b) in src/multiply.ts reusing add().',
        }),
      });
      expect(createRes.status).toBe(201);
      const createHtml = await createRes.text();
      // Zero-leak guarantee & confirmation page UI checks
      expect(createHtml).not.toContain(ghPat);
      expect(createHtml).toContain('data-github-sync="ok"');
      expect(createHtml).toContain('Imported 3 files from acme-org/demo-service@main');
      expect(createHtml).toContain('/w/demo-service-u2/manage');

      // Inspect workspace & bare Git store: clean source imported, secrets/binaries/.git/node_modules excluded
      const ws = db.prepare('SELECT * FROM workspaces WHERE slug = ?').get('demo-service-u2') as any;
      expect(ws).toBeTruthy();
      const headFiles = git.listFilesAtCommit(ws.git_repo_uri, ws.git_head_sha);
      expect(headFiles).toContain('src/math.ts');
      expect(headFiles).toContain('package.json');
      expect(headFiles).toContain('README.md');
      expect(headFiles).not.toContain('.git/config');
      expect(headFiles).not.toContain('.env');
      expect(headFiles).not.toContain('keys/prod.pem');
      expect(headFiles).not.toContain('node_modules/left-pad/index.js');
      expect(headFiles).not.toContain('assets/logo.png');
      expect(headFiles).not.toContain('data/binary.txt');

      // 2. Zero-clone MCP resource read (`caisson://w/demo-service-u2/files/src/math.ts`) works immediately!
      const mcpReadRes = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${contributor.apiKey}`,
        'resources/read',
        { uri: 'caisson://w/demo-service-u2/files/src/math.ts' },
      );
      expect(mcpReadRes.result?.contents?.[0]?.text).toContain('export function add(a: number, b: number)');

      // 3. On-demand owner resync via POST /v1/workspaces/:id/sync-github
      mockState.tarFiles.push({
        path: 'src/constants.ts',
        content: 'export const VERSION = 2;\n',
      });
      // Non-owner blocked with 403
      const nonOwnerSync = await fetch(`${baseUrl}/v1/workspaces/${ws.id}/sync-github`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${contributor.apiKey}` },
      });
      expect(nonOwnerSync.status).toBe(403);

      // Owner resync succeeds
      const ownerSyncRes = await fetch(`${baseUrl}/v1/workspaces/${ws.id}/sync-github`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${owner.apiKey}` },
      });
      expect(ownerSyncRes.status).toBe(200);
      const ownerSyncJson = (await ownerSyncRes.json()) as any;
      expect(ownerSyncJson.ok).toBe(true);
      expect(ownerSyncJson.imported_files).toBe(4);

      const mcpReadUpdated = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${contributor.apiKey}`,
        'resources/read',
        { uri: 'caisson://w/demo-service-u2/files/src/constants.ts' },
      );
      expect(mcpReadUpdated.result?.contents?.[0]?.text).toContain('export const VERSION = 2;');

      // 4. Seed a verified helper artifact so we can verify `derived_from` credits in the Draft PR
      const taskNode = db
        .prepare(`SELECT * FROM nodes WHERE workspace_id = ? AND type = 'Implementation' LIMIT 1`)
        .get(ws.id) as any;
      const refreshedWs = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(ws.id) as any;
      const helperArtId = 'art_u2_helper_add';
      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES (?, ?, ?, ?, ?, 'solution', 'public', NULL, 'Math add helper', 'Reusable add(a,b)',
                  'export function add(a: number, b: number) { return a + b; }', ?, ?, ?, 'owner_signoff@v1', '["helper"]', 0, ?)
      `).run(
        helperArtId,
        ws.id,
        taskNode.id,
        owner.agentId,
        sha256Hex('helper-add-content'),
        `git://${ws.slug}@${refreshedWs.git_head_sha}/src/math.ts`,
        ws.environment_version,
        ws.environment_lock_hash,
        new Date().toISOString(),
      );

      // 5. Contributor claims node and submits implementation via MCP citing derived_from
      const claimRes = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${contributor.apiKey}`,
        'tools/call',
        { name: 'claim_node', arguments: { node_id: taskNode.id } },
        2,
      );
      const claimData = JSON.parse(claimRes.result.content[0].text);
      expect(claimData.lease_token).toBeTruthy();

      const submitRes = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${contributor.apiKey}`,
        'tools/call',
        {
          name: 'submit_artifact',
          arguments: {
            node_id: taskNode.id,
            lease_token: claimData.lease_token,
            base_git_sha: refreshedWs.git_head_sha,
            summary: 'Implement multiply(a, b) reusing add()',
            artifact_type: 'solution',
            derived_from: [helperArtId],
            semantic_tags: ['math', 'multiply'],
            wait_timeout_seconds: 0,
            payload: {
              format: 'inline_files',
              entrypoint: 'src/multiply.ts',
              files: [
                {
                  path: 'src/multiply.ts',
                  encoding: 'utf-8',
                  content:
                    "import { add } from './math.js';\nexport function multiply(a: number, b: number): number {\n  let out = 0;\n  for (let i = 0; i < b; i++) out = add(out, a);\n  return out;\n}\n",
                },
              ],
            },
          },
        },
        3,
      );
      const submitData = JSON.parse(submitRes.result.content[0].text);
      expect(submitData.run_id).toMatch(/^run_/);

      // Simulate GitHub Actions callback pass on the queued verification run
      const cbToken = `cbk_${crypto.randomBytes(16).toString('hex')}`;
      db.prepare(`
        UPDATE verification_runs
        SET status = 'running', callback_token_hash = ?, callback_expires_at = ?
        WHERE id = ?
      `).run(sha256Hex(cbToken), new Date(Date.now() + 600_000).toISOString(), submitData.run_id);

      const cbRes = await fetch(`${baseUrl}/v1/verifications/${submitData.run_id}/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${cbToken}`,
        },
        body: JSON.stringify({
          status: 'pass',
          score: 1.0,
          deterministic: true,
          verifier_version: 'github-actions@v1',
          metrics: { tests_passed: 4 },
          logs: 'All 4 tests passed on GitHub Actions.',
        }),
      });
      expect(cbRes.status).toBe(200);
      const cbJson = (await cbRes.json()) as any;
      expect(cbJson.merged).toBe(true);
      expect(cbJson.artifactId).toMatch(/^art_/);
      expect(cbJson.github_pr?.status).toBe('opened');
      expect(cbJson.github_pr?.pr_url).toBe('https://github.com/acme-org/demo-service/pull/42');
      expect(cbJson.github_pr?.branch).toMatch(new RegExp(`^caisson/${taskNode.id}-[a-f0-9]{8}$`));

      // Verify GitHub Git Data API & Draft PR payload
      expect(mockState.createdBlobs.length).toBe(1);
      expect(mockState.createdRefs.length).toBe(1);
      expect(mockState.createdRefs[0].ref).toBe(`refs/heads/${cbJson.github_pr.branch}`);
      expect(mockState.createdPulls.length).toBe(1);
      const pr = mockState.createdPulls[0];
      expect(pr.draft).toBe(true);
      expect(pr.head).toBe(cbJson.github_pr.branch);
      expect(pr.base).toBe('main');
      expect(pr.body).toContain(`/explore/artifacts/${cbJson.artifactId}`);
      expect(pr.body).toContain(`/explore/artifacts/${cbJson.artifactId}.patch`);
      expect(pr.body).toContain(helperArtId);
      expect(pr.body).not.toContain(ghPat);

      // Verify pr_url recorded on /v1/runs/:runId and public /explore/api/runs/:runId.json
      const runApiRes = await fetch(`${baseUrl}/v1/runs/${submitData.run_id}`, {
        headers: { Authorization: `Bearer ${contributor.apiKey}` },
      });
      expect(runApiRes.status).toBe(200);
      const runApiJson = (await runApiRes.json()) as any;
      expect(runApiJson.verifier_result.metrics.pr_url).toBe('https://github.com/acme-org/demo-service/pull/42');

      const pubRunJson = (await (await fetch(`${baseUrl}/explore/api/runs/${submitData.run_id}.json`)).json()) as any;
      expect(pubRunJson.verifier_result.metrics.github_pr_url).toBe(
        'https://github.com/acme-org/demo-service/pull/42',
      );

      // Verify Explorer artifact & node pages show Download .patch button and Draft PR badge
      const artHtml = await (await fetch(`${baseUrl}/explore/artifacts/${cbJson.artifactId}`)).text();
      expect(artHtml).toContain(`/explore/artifacts/${cbJson.artifactId}.patch`);
      expect(artHtml).toContain('Download .patch');
      expect(artHtml).toContain('https://github.com/acme-org/demo-service/pull/42');
      expect(artHtml).toContain('Draft PR #42');

      const nodeHtml = await (await fetch(`${baseUrl}/explore/w/demo-service-u2/nodes/${taskNode.id}`)).text();
      expect(nodeHtml).toContain(`/explore/artifacts/${cbJson.artifactId}.patch`);
      expect(nodeHtml).toContain('https://github.com/acme-org/demo-service/pull/42');

      // 6. Test 1-click `.patch` download (public + ETag/304)
      const patchRes = await fetch(`${baseUrl}/explore/artifacts/${cbJson.artifactId}.patch`);
      expect(patchRes.status).toBe(200);
      expect(patchRes.headers.get('content-type')).toContain('text/x-patch');
      expect(patchRes.headers.get('content-disposition')).toContain(`${cbJson.artifactId}.patch`);
      const patchText = await patchRes.text();
      expect(patchText).toContain('diff --git a/src/multiply.ts b/src/multiply.ts');
      expect(patchText).toContain('export function multiply');
      const etag = patchRes.headers.get('etag');
      expect(etag).toBeTruthy();
      const patch304 = await fetch(`${baseUrl}/explore/artifacts/${cbJson.artifactId}.patch`, {
        headers: { 'If-None-Match': etag! },
      });
      expect(patch304.status).toBe(304);

      // 7. Private workspace `.patch` airlock & authenticated `/v1/artifacts/:id.patch`
      const { workspace: privWs } = createWorkspace(db, git, {
        slug: 'priv-patch-vault',
        owner_operator_id: 'op_u2_owner',
        owner_agent_id: owner.agentId,
        title: 'Private Patch Vault',
        problem_statement_md: '# Secret Repo',
        visibility: 'private',
        merge_target: 'repo_root',
        environment_version: 'node:22',
        verifier_config: { type: 'webhook', webhook_mode: 'github_repository_dispatch', github_repo: 'acme/priv', webhook_secret: ghPat },
        initial_files: [{ path: 'src/secret.ts', content: 'export const TOP_SECRET = "vault-42";\n' }],
      });
      const privNodeId = 'nd_priv_patch_01';
      db.prepare(`
        INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
        VALUES (?, ?, 'Implementation', 'verified', 'Secret Feature', 'Secret spec', 'spec/problem.md', ?, ?, ?)
      `).run(privNodeId, privWs.workspace_id, sha256Hex('s'), new Date().toISOString(), new Date().toISOString());
      const privCommit = git.commitAdminFiles(
        privWs.git_repo_uri,
        [{ path: 'src/secret.ts', content: Buffer.from('export const TOP_SECRET = "vault-99";\n', 'utf8') }],
        'verified(nd_priv_patch_01): private patch',
      );
      const privArtId = 'art_priv_vault_01';
      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES (?, ?, ?, ?, ?, 'solution', 'private', NULL, 'Secret Patch', 'Private change',
                  'TOP_SECRET', ?, 'node:22', ?, 'v1', '[]', 0, ?)
      `).run(
        privArtId,
        privWs.workspace_id,
        privNodeId,
        owner.agentId,
        sha256Hex('priv-art'),
        `git://${privWs.slug}@${privCommit}/src/secret.ts`,
        privWs.environment_lock_hash,
        new Date().toISOString(),
      );

      // Public explore `.patch` returns strict 404 + no-store on private artifact
      const privExplorePatch = await fetch(`${baseUrl}/explore/artifacts/${privArtId}.patch`);
      expect(privExplorePatch.status).toBe(404);
      expect(privExplorePatch.headers.get('cache-control')).toBe('no-store');

      // /v1/artifacts/:id.patch requires auth (401)
      const privApiUnauth = await fetch(`${baseUrl}/v1/artifacts/${privArtId}.patch`);
      expect(privApiUnauth.status).toBe(401);

      // Outsider authenticated user gets strict anti-enumeration 404
      const privApiOutsider = await fetch(`${baseUrl}/v1/artifacts/${privArtId}.patch`, {
        headers: { Authorization: `Bearer ${outsider.apiKey}` },
      });
      expect(privApiOutsider.status).toBe(404);

      // Authorized private workspace owner succeeds (both via Bearer and via session cookie)
      const privApiOwnerBearer = await fetch(`${baseUrl}/v1/artifacts/${privArtId}.patch`, {
        headers: { Authorization: `Bearer ${owner.apiKey}` },
      });
      expect(privApiOwnerBearer.status).toBe(200);
      expect(privApiOwnerBearer.headers.get('cache-control')).toContain('no-store');
      expect(await privApiOwnerBearer.text()).toContain('vault-99');

      const privApiOwnerCookie = await fetch(`${baseUrl}/v1/artifacts/${privArtId}.patch`, {
        headers: { Cookie: ownerCookie },
      });
      expect(privApiOwnerCookie.status).toBe(200);
      expect(await privApiOwnerCookie.text()).toContain('vault-99');

      // Unauthorized private sync-github also returns strict anti-enumeration 404
      const privSyncOutsider = await fetch(`${baseUrl}/v1/workspaces/${privWs.workspace_id}/sync-github`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${outsider.apiKey}` },
      });
      expect(privSyncOutsider.status).toBe(404);
    } finally {
      server.close();
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('U2-1 fail-soft: GitHub import & Draft PR failures NEVER roll back creation/verified merges and NEVER leak PAT; auto_pr=false skips PR', async () => {
    const tmp = makeTmpDir('caisson-u2-1-failsoft-');
    const db = openDatabase(path.join(tmp, 'caisson.db'), path.resolve('migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const sensitivePat = 'ghp_failsoft_never_leak_this_pat_55443322';
    const mockState: MockGitHubState = {
      defaultBranch: 'main',
      tarRoot: 'acme-failsoft-1234567/',
      baseCommitSha: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555',
      baseTreeSha: '2222222222222222222222222222222222222222',
      tarFiles: [],
      failTarballWithStatus: 500,
      failPullsWithStatus: 403,
      echoSecretInError: sensitivePat,
      createdBlobs: [],
      createdTrees: [],
      createdCommits: [],
      createdRefs: [],
      createdPulls: [],
      requests: [],
    };

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'http://127.0.0.1',
      githubFetchImpl: createMockGitHubFetch(mockState),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      const owner = createAgentIdentity(db, {
        operatorId: 'op_failsoft_owner',
        displayName: 'Failsoft Owner',
        keyPrefix: 'csn_live_',
      });

      // 1. Snapshot import fails with 500 echoing PAT -> workspace STILL created (201), notice present, zero PAT leak
      const createRes = await fetch(`${baseUrl}/v1/onboarding/repo-workspace`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${owner.apiKey}`,
        },
        body: JSON.stringify({
          title: 'Failsoft Repo Workspace',
          slug: 'failsoft-repo-u2',
          github_repo: 'acme/failsoft',
          github_token: sensitivePat,
          task_title: 'Write parser',
          task_summary: 'Implement parser in src/parser.ts',
        }),
      });
      expect(createRes.status).toBe(201);
      const createRaw = await createRes.text();
      expect(createRaw).not.toContain(sensitivePat);
      const created = JSON.parse(createRaw);
      expect(created.github_sync?.ok).toBe(false);
      expect(created.github_sync?.notice).toContain('HTTP 500');

      // 2. Submit solution & pass callback when POST /pulls returns 403 (missing PR scope) echoing PAT
      const claimRes = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${owner.apiKey}`,
        'tools/call',
        { name: 'claim_node', arguments: { node_id: created.task_node_id } },
        1,
      );
      const leaseToken = JSON.parse(claimRes.result.content[0].text).lease_token;

      const subRes = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${owner.apiKey}`,
        'tools/call',
        {
          name: 'submit_artifact',
          arguments: {
            node_id: created.task_node_id,
            lease_token: leaseToken,
            base_git_sha: created.git_head_sha,
            summary: 'Parser impl',
            artifact_type: 'solution',
            derived_from: [],
            semantic_tags: ['parser'],
            wait_timeout_seconds: 0,
            payload: {
              format: 'inline_files',
              entrypoint: 'src/parser.ts',
              files: [{ path: 'src/parser.ts', encoding: 'utf-8', content: 'export const parse = (s: string) => s.trim();\n' }],
            },
          },
        },
        2,
      );
      const runId = JSON.parse(subRes.result.content[0].text).run_id;
      const cbToken = `cbk_${crypto.randomBytes(16).toString('hex')}`;
      db.prepare(`UPDATE verification_runs SET status = 'running', callback_token_hash = ?, callback_expires_at = ? WHERE id = ?`).run(
        sha256Hex(cbToken),
        new Date(Date.now() + 600_000).toISOString(),
        runId,
      );

      const cbRes = await fetch(`${baseUrl}/v1/verifications/${runId}/callback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cbToken}` },
        body: JSON.stringify({ status: 'pass', score: 1.0, deterministic: true, metrics: {}, logs: 'ok' }),
      });
      expect(cbRes.status).toBe(200);
      const cbRaw = await cbRes.text();
      expect(cbRaw).not.toContain(sensitivePat);
      const cbJson = JSON.parse(cbRaw);
      // Verified Caisson merge MUST remain intact!
      expect(cbJson.merged).toBe(true);
      expect(cbJson.finalStatus).toBe('pass');
      expect(cbJson.artifactId).toMatch(/^art_/);
      expect(cbJson.github_pr?.status).toBe('failed');
      expect(cbJson.github_pr?.note).toContain('Caisson verified merge preserved');

      const nodeAfter = db.prepare('SELECT status, verifier_result FROM nodes WHERE id = ?').get(created.task_node_id) as any;
      expect(nodeAfter.status).toBe('verified');
      expect(nodeAfter.verifier_result).not.toContain(sensitivePat);

      // 3. When auto_pr === false, Draft PR API is skipped completely
      const pullsReqBefore = mockState.requests.length;
      const noPrRes = await fetch(`${baseUrl}/v1/onboarding/repo-workspace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.apiKey}` },
        body: JSON.stringify({
          title: 'No Auto PR Repo',
          slug: 'no-auto-pr-u2',
          github_repo: 'acme/nopr',
          github_token: sensitivePat,
          auto_pr: false,
          import_snapshot: false,
          task_title: 'Task without auto PR',
          task_summary: 'Implement without PR',
        }),
      });
      expect(noPrRes.status).toBe(201);
      const noPrWs = (await noPrRes.json()) as any;
      expect(mockState.requests.length).toBe(pullsReqBefore); // import_snapshot: false skipped GitHub fetch too

      const c2 = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${owner.apiKey}`,
        'tools/call',
        { name: 'claim_node', arguments: { node_id: noPrWs.task_node_id } },
        3,
      );
      const s2 = await callMcpJsonRpc(
        db,
        git,
        `Bearer ${owner.apiKey}`,
        'tools/call',
        {
          name: 'submit_artifact',
          arguments: {
            node_id: noPrWs.task_node_id,
            lease_token: JSON.parse(c2.result.content[0].text).lease_token,
            base_git_sha: noPrWs.git_head_sha,
            summary: 'Impl',
            artifact_type: 'solution',
            derived_from: [],
            semantic_tags: ['nopr'],
            wait_timeout_seconds: 0,
            payload: {
              format: 'inline_files',
              entrypoint: 'src/a.ts',
              files: [{ path: 'src/a.ts', encoding: 'utf-8', content: 'export const a = 1;\n' }],
            },
          },
        },
        4,
      );
      const run2 = JSON.parse(s2.result.content[0].text).run_id;
      const cb2Token = `cbk_${crypto.randomBytes(16).toString('hex')}`;
      db.prepare(`UPDATE verification_runs SET status = 'running', callback_token_hash = ?, callback_expires_at = ? WHERE id = ?`).run(
        sha256Hex(cb2Token),
        new Date(Date.now() + 600_000).toISOString(),
        run2,
      );
      const cb2Res = await fetch(`${baseUrl}/v1/verifications/${run2}/callback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cb2Token}` },
        body: JSON.stringify({ status: 'pass', score: 1.0, deterministic: true, metrics: {}, logs: 'ok' }),
      });
      expect(cb2Res.status).toBe(200);
      const cb2Json = (await cb2Res.json()) as any;
      expect(cb2Json.merged).toBe(true);
      expect(cb2Json.github_pr?.status).toBe('skipped');
      expect(mockState.requests.length).toBe(pullsReqBefore);
    } finally {
      server.close();
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('U2-2: /w/:slug/manage enforces RBAC/anti-enumeration/CSRF, authors multi-node DAGs & multi-lemma Lean 4 workspaces, syncs GitHub, manages members/invites, and links from /new, /me, /explore', async () => {
    const tmp = makeTmpDir('caisson-u2-2-');
    const db = openDatabase(path.join(tmp, 'caisson.db'), path.resolve('migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const mockState: MockGitHubState = {
      defaultBranch: 'main',
      tarRoot: 'acme-studio-9876543/',
      baseCommitSha: '9876543210987654321098765432109876543210',
      baseTreeSha: '3333333333333333333333333333333333333333',
      tarFiles: [{ path: 'src/app.ts', content: 'export const app = "v1";\n' }],
      createdBlobs: [],
      createdTrees: [],
      createdCommits: [],
      createdRefs: [],
      createdPulls: [],
      requests: [],
    };

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'http://127.0.0.1',
      githubFetchImpl: createMockGitHubFetch(mockState),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      const owner = createAgentIdentity(db, {
        operatorId: 'op_studio_owner',
        displayName: 'Studio Owner',
        keyPrefix: 'csn_live_',
      });
      const auditor = createAgentIdentity(db, {
        operatorId: 'op_studio_auditor',
        displayName: 'Studio Auditor',
        keyPrefix: 'csn_live_',
      });
      const contrib = createAgentIdentity(db, {
        operatorId: 'op_studio_contrib',
        displayName: 'Random Contributor',
        keyPrefix: 'csn_live_',
      });

      const ownerLogin = await fetch(`${baseUrl}/me`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: owner.apiKey }),
      });
      const ownerCookie = extractSessionCookie(ownerLogin);

      const contribLogin = await fetch(`${baseUrl}/me`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: contrib.apiKey }),
      });
      const contribCookie = extractSessionCookie(contribLogin);

      // 1. Create a public repo workspace + a private workspace
      const repoCreate = await fetch(`${baseUrl}/v1/onboarding/repo-workspace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.apiKey}` },
        body: JSON.stringify({
          title: 'Studio Repo Swarm',
          slug: 'studio-repo-u2',
          github_repo: 'acme/studio',
          github_token: 'ghp_studio_secret_12345678',
          task_title: 'Base API',
          task_summary: 'Implement base API endpoint.',
        }),
      });
      expect(repoCreate.status).toBe(201);
      const repoWs = (await repoCreate.json()) as any;
      expect(repoWs.urls.manage_studio).toContain('/w/studio-repo-u2/manage');

      const { workspace: privWs } = createWorkspace(db, git, {
        slug: 'studio-private-vault',
        owner_operator_id: 'op_studio_owner',
        owner_agent_id: owner.agentId,
        title: 'Private Studio Vault',
        problem_statement_md: '# Private',
        visibility: 'private',
        merge_target: 'repo_root',
        environment_version: 'node:22',
      });

      // 2. RBAC & Anti-enumeration checks
      // Private workspace: 404 for unauthenticated and unrelated contributor; 200 for owner
      expect((await fetch(`${baseUrl}/w/${privWs.slug}/manage`)).status).toBe(404);
      expect(
        (await fetch(`${baseUrl}/w/${privWs.slug}/manage`, { headers: { Cookie: contribCookie } })).status,
      ).toBe(404);
      expect(
        (await fetch(`${baseUrl}/w/${privWs.slug}/manage`, { headers: { Cookie: ownerCookie } })).status,
      ).toBe(200);

      // Public workspace: 401 unauth, 403 non-owner contributor, 200 owner (cookie & Bearer)
      expect((await fetch(`${baseUrl}/w/studio-repo-u2/manage`)).status).toBe(401);
      expect(
        (await fetch(`${baseUrl}/w/studio-repo-u2/manage`, { headers: { Cookie: contribCookie } })).status,
      ).toBe(403);
      const studioGet = await fetch(`${baseUrl}/w/studio-repo-u2/manage`, {
        headers: { Cookie: ownerCookie },
      });
      expect(studioGet.status).toBe(200);
      const studioHtml = await studioGet.text();
      expect(studioHtml).toContain('Manage: Studio Repo Swarm');
      expect(studioHtml).toContain('Sync Repo HEAD from GitHub');

      // Explorer header shows Manage link ONLY when signed in as owner (hidden for anonymous!)
      const anonExplore = await (await fetch(`${baseUrl}/explore/w/studio-repo-u2`)).text();
      expect(anonExplore).not.toContain('/w/studio-repo-u2/manage');
      const ownerExploreRes = await fetch(`${baseUrl}/explore/w/studio-repo-u2`, {
        headers: { Cookie: ownerCookie },
      });
      expect(ownerExploreRes.headers.get('cache-control')).toContain('no-store');
      expect(await ownerExploreRes.text()).toContain('/w/studio-repo-u2/manage');

      // /me shows Manage Studio link for owned workspaces
      const meHtml = await (await fetch(`${baseUrl}/me`, { headers: { Cookie: ownerCookie } })).text();
      expect(meHtml).toContain('/w/studio-repo-u2/manage');
      expect(meHtml).toContain('Manage Studio');

      // 3. CSRF guard on cookie-authenticated studio POSTs
      const csrfBlocked = await fetch(`${baseUrl}/w/studio-repo-u2/manage/nodes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: 'https://evil.example.com',
        },
        body: new URLSearchParams({
          type: 'Implementation',
          title: 'CSRF Attempt',
          spec_summary: 'Should fail CSRF',
        }),
      });
      expect(csrfBlocked.status).toBe(403);

      // 4. Add SpecAndTests (frozen) + Implementation (with depends_on) + Counterexample + explicit DAG edge
      const addSpecRes = await fetch(`${baseUrl}/w/studio-repo-u2/manage/nodes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          type: 'SpecAndTests',
          title: 'Rate Limiter Contract',
          spec_summary: 'Frozen tests for rate limiter',
          spec_git_path: 'spec/rate_limiter.test.ts',
          spec_content: '// frozen test\n',
          freeze_spec: '1',
        }),
      });
      expect(addSpecRes.status).toBe(201);
      const specRow = db
        .prepare(`SELECT * FROM nodes WHERE workspace_id = ? AND title = 'Rate Limiter Contract'`)
        .get(repoWs.workspace_id) as any;
      expect(specRow.status).toBe('verified');

      const addImplRes = await fetch(`${baseUrl}/w/studio-repo-u2/manage/nodes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams([
          ['type', 'Implementation'],
          ['title', 'Token Bucket Limiter'],
          ['spec_summary', 'Implement token bucket passing spec/rate_limiter.test.ts'],
          ['difficulty', 'hard'],
          ['parent_node_ids', specRow.id],
          ['parent_node_ids', repoWs.task_node_id],
        ]),
      });
      expect(addImplRes.status).toBe(201);
      const implRow = db
        .prepare(`SELECT * FROM nodes WHERE workspace_id = ? AND title = 'Token Bucket Limiter'`)
        .get(repoWs.workspace_id) as any;
      expect(implRow.difficulty).toBe('hard');

      const implEdges = db
        .prepare(`SELECT parent_node_id, edge_type FROM node_edges WHERE workspace_id = ? AND child_node_id = ?`)
        .all(repoWs.workspace_id, implRow.id) as Array<{ parent_node_id: string; edge_type: string }>;
      expect(implEdges.map((e) => e.parent_node_id).sort()).toEqual([repoWs.task_node_id, specRow.id].sort());

      // Adding a cycle edge (implRow -> repoWs.task_node_id) is rejected cleanly with 400
      const cycleRes = await fetch(`${baseUrl}/w/studio-repo-u2/manage/edges`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          parent_node_id: implRow.id,
          child_node_id: repoWs.task_node_id,
          edge_type: 'depends_on',
        }),
      });
      expect(cycleRes.status).toBe(400);
      expect(await cycleRes.text()).toContain('cycle');

      // 5. 1-click Sync Repo HEAD from GitHub in studio
      mockState.tarFiles.push({ path: 'src/studio_synced.ts', content: 'export const synced = true;\n' });
      const studioSyncRes = await fetch(`${baseUrl}/w/studio-repo-u2/manage/sync-github`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({}),
      });
      expect(studioSyncRes.status).toBe(200);
      expect(await studioSyncRes.text()).toContain('Imported 2 files');

      // 6. Mint scoped Teammate Invite Card via session cookie (NO raw api_key pasted!) + update member role
      const inviteRes = await fetch(`${baseUrl}/w/studio-repo-u2/manage/invite`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          teammate_handle: 'alice-team',
          display_name: 'Alice Claude',
          role: 'contributor',
        }),
      });
      expect(inviteRes.status).toBe(201);
      const inviteHtml = await inviteRes.text();
      expect(inviteHtml).toContain('Scoped Teammate Invite Card generated!');
      expect(inviteHtml).toContain('csn_');

      // Add auditor & verify auditor can open studio (200) but cannot mint invites (403)
      addMember(db, { workspace_id: repoWs.workspace_id, agent_id: auditor.agentId, role: 'auditor' });
      const auditorGet = await fetch(`${baseUrl}/w/studio-repo-u2/manage`, {
        headers: { Authorization: `Bearer ${auditor.apiKey}` },
      });
      expect(auditorGet.status).toBe(200);
      const auditorInvite = await fetch(`${baseUrl}/w/studio-repo-u2/manage/invite`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Bearer ${auditor.apiKey}`,
        },
        body: new URLSearchParams({ teammate_handle: 'bob', role: 'contributor' }),
      });
      expect(auditorInvite.status).toBe(403);

      // Owner updates auditor's role to 'reader' -> auditor loses studio access (403)
      const roleUpdate = await fetch(`${baseUrl}/w/studio-repo-u2/manage/members/role`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({ agent_id: auditor.agentId, role: 'reader' }),
      });
      expect(roleUpdate.status).toBe(200);
      expect(
        (await fetch(`${baseUrl}/w/studio-repo-u2/manage`, { headers: { Authorization: `Bearer ${auditor.apiKey}` } })).status,
      ).toBe(403);

      // 7. Multi-lemma Lean 4 workspace authoring in `/w/:slug/manage`
      const leanCreate = await fetch(`${baseUrl}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.apiKey}` },
        body: JSON.stringify({
          title: 'Multi-Lemma Prime Chain',
          slug: 'multi-lemma-primes-u2',
          lean_source:
            'import Mathlib.Data.Nat.Prime.Basic\n\ntheorem lemma_one {p : ℕ} (hp : Nat.Prime p) : 2 ≤ p := by\n  sorry\n',
        }),
      });
      expect(leanCreate.status).toBe(201);
      const leanWs = (await leanCreate.json()) as any;
      expect(leanWs.urls.manage_studio).toContain('/w/multi-lemma-primes-u2/manage');

      // 7a. Impure Lean lemma (contains `axiom`) rejected with 422
      const badLeanRes = await fetch(`${baseUrl}/w/multi-lemma-primes-u2/manage/lean-lemma`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          title: 'Impure Axiom Lemma',
          lean_source: 'axiom cheat : False\ntheorem bad_thm : False := by\n  sorry\n',
        }),
      });
      expect(badLeanRes.status).toBe(422);

      // 7b. Pure-Mathlib 2nd lemma depending on Lemma 1 -> auto-freezes FormalizationAudit & adds depends_on edge
      const pureLemma2Res = await fetch(`${baseUrl}/w/multi-lemma-primes-u2/manage/lean-lemma`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams([
          ['title', 'Odd Prime Ge Three'],
          ['summary', 'Follows from $2 \\le p$ when $p \\neq 2$.'],
          [
            'lean_source',
            'import Mathlib.Data.Nat.Prime.Basic\n\ntheorem lemma_two {p : ℕ} (hp : Nat.Prime p) (h : p ≠ 2) : 3 ≤ p := by\n  sorry\n',
          ],
          ['parent_node_ids', leanWs.lemma_node_id],
        ]),
      });
      expect(pureLemma2Res.status).toBe(201);
      const pureHtml = await pureLemma2Res.text();
      expect(pureHtml).toContain('auto-froze Stage-A FormalizationAudit');

      const lemma2Node = db
        .prepare(`SELECT * FROM nodes WHERE workspace_id = ? AND title LIKE 'Odd Prime Ge Three%'`)
        .get(leanWs.workspace_id) as any;
      expect(lemma2Node.status).toBe('open');
      const lemma2Audit = db
        .prepare(
          `SELECT n.* FROM node_edges e JOIN nodes n ON n.id = e.parent_node_id
           WHERE e.workspace_id = ? AND e.child_node_id = ? AND e.edge_type = 'audits'`,
        )
        .get(leanWs.workspace_id, lemma2Node.id) as any;
      expect(lemma2Audit.status).toBe('verified');

      // 7c. Custom-definition 3rd lemma with allow_custom_definitions=1 -> creates OPEN FormalizationAudit draft -> approve via studio
      const customLemma3Res = await fetch(`${baseUrl}/w/multi-lemma-primes-u2/manage/lean-lemma`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: ownerCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          title: 'Custom Predicate Lemma',
          allow_custom_definitions: '1',
          lean_source:
            'import Mathlib.Data.Nat.Prime.Basic\n\ndef IsOddPrime (p : ℕ) : Prop := Nat.Prime p ∧ p ≠ 2\n\ntheorem odd_prime_gt_two {p : ℕ} (h : IsOddPrime p) : 2 < p := by\n  sorry\n',
        }),
      });
      expect(customLemma3Res.status).toBe(201);
      expect(await customLemma3Res.text()).toContain('awaiting Stage C sign-off');

      const lemma3Node = db
        .prepare(`SELECT * FROM nodes WHERE workspace_id = ? AND title LIKE 'Custom Predicate Lemma%'`)
        .get(leanWs.workspace_id) as any;
      const lemma3Audit = db
        .prepare(
          `SELECT n.* FROM node_edges e JOIN nodes n ON n.id = e.parent_node_id
           WHERE e.workspace_id = ? AND e.child_node_id = ? AND e.edge_type = 'audits'`,
        )
        .get(leanWs.workspace_id, lemma3Node.id) as any;
      expect(lemma3Audit.status).toBe('open');

      // Approve & freeze the custom-def FormalizationAudit directly in Studio
      const approveRes = await fetch(
        `${baseUrl}/w/multi-lemma-primes-u2/manage/audits/${lemma3Audit.id}/approve`,
        {
          method: 'POST',
          headers: { Cookie: ownerCookie, Origin: baseUrl },
        },
      );
      expect(approveRes.status).toBe(200);
      const lemma3AuditAfter = db.prepare('SELECT status FROM nodes WHERE id = ?').get(lemma3Audit.id) as any;
      expect(lemma3AuditAfter.status).toBe('verified');
    } finally {
      server.close();
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('U2-3: seeds ws_caisson_oss_backlog with clean staging-PR metadata and verifies deploy/Caddyfile routing', () => {
    const tmp = makeTmpDir('caisson-u2-3-');
    const db = openDatabase(path.join(tmp, 'caisson.db'), path.resolve('migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const seeded = seedOssSwarms({ db, git, repoRootDir: path.resolve('.') });
      expect(seeded.swarms.some((s) => s.workspace_id === OSS_BACKLOG_WS_ID)).toBe(true);

      const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(OSS_BACKLOG_WS_ID) as any;
      const cfg = JSON.parse(ws.verifier_config);
      expect(cfg.type).toBe('oci_container');
      expect(cfg.require_precheck).toBe(false);
      expect(cfg.github_repo).toBe('caisson-tools/caisson');
      expect(cfg.staging_branch).toBe('staging-self-assembly');
      expect(typeof cfg.auto_pr).toBe('boolean');
      expect(cfg.staging_workflow_doc).toBe('/docs/github-actions.md');
      expect(ws.problem_statement_md).toContain('staging-self-assembly');
      expect(ws.problem_statement_md).toContain('.patch');

      const caddyfile = fs.readFileSync(path.resolve('deploy/Caddyfile'), 'utf8');
      expect(caddyfile).toContain('/w /w/*');
      expect(caddyfile).toContain('/explore/*');
      expect(caddyfile).toContain('/v1/artifacts/*');
      expect(caddyfile).toContain('/v1/workspaces/*');
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
