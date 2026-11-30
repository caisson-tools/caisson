// tests/repoBrowserAndBundle.test.ts
// Covers Epic 1:
//   - E1-4: Read-Only Public Repo Tree & File Browser (exact frozen acceptance spec + live HTTP router)
//   - E1-5: GET /v1/runs/:runId/bundle (token-scoped JSON + tar.gz) and MCP read_graph/query_cache
//           enhancements (content_hash lookup, lineage_of lookup, next_cursor pagination)

import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import {
  renderRepoFileContent,
  renderRepoTreeMarkdown,
} from '../src/web/repoBrowser.js';

describe('E1-4: Read-Only Public Repo Tree & File Browser', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-repo-browser-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const now = nowIso();

    const { repoDir, commitSha } = git.initWorkspaceRepo('demo-code', [
      { path: 'README.md', content: Buffer.from('# Demo Code\n') },
      { path: 'src/hello.ts', content: Buffer.from('export const greet = () => "hello";\n') },
    ]);

    const lock = sha256Hex('node:22');
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES
        ('ws_code_pub', 'demo-code', 'op_owner', 'Demo Code', 'Body', 'public', NULL, 'repo_root', '{}', 'node:22-ts:5.8', ?, ?, ?, ?, ?),
        ('ws_code_priv', 'secret-code', 'op_owner', 'Secret Code', 'Body', 'private', NULL, 'repo_root', '{}', 'node:22-ts:5.8', ?, ?, ?, ?, ?)
    `).run(lock, repoDir, commitSha, now, now, lock, repoDir, commitSha, now, now);

    return { db, git, cleanup: () => { db.close(); fs.rmSync(tmp, { recursive: true, force: true }); } };
  }

  it('lists tracked files at HEAD for public workspaces and hides private workspaces', () => {
    const { db, git, cleanup } = createFixture();
    try {
      const md = renderRepoTreeMarkdown(db, git, 'demo-code', 'https://caisson.tools');
      expect(md).not.toBeNull();
      expect(md!).toContain('src/hello.ts');
      expect(md!).toContain('https://caisson.tools/w/demo-code/files/src/hello.ts');
      expect(renderRepoTreeMarkdown(db, git, 'secret-code', 'https://caisson.tools')).toBeNull();
    } finally {
      cleanup();
    }
  });

  it('returns file contents safely and blocks path traversal or private workspace access', () => {
    const { db, git, cleanup } = createFixture();
    try {
      expect(renderRepoFileContent(db, git, 'demo-code', 'src/hello.ts')).toContain('export const greet');
      expect(renderRepoFileContent(db, git, 'demo-code', '../etc/passwd')).toBeNull();
      expect(renderRepoFileContent(db, git, 'demo-code', 'does/not/exist.ts')).toBeNull();
      expect(renderRepoFileContent(db, git, 'secret-code', 'src/hello.ts')).toBeNull();
    } finally {
      cleanup();
    }
  });

  it('serves /w/:slug/tree.md and /w/:slug/files/* over HTTP while blocking traversal & private repos', async () => {
    const { db, git, cleanup } = createFixture();
    const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      const treeRes = await fetch(`${base}/w/demo-code/tree.md`);
      expect(treeRes.status).toBe(200);
      expect(treeRes.headers.get('content-type')).toContain('text/markdown');
      expect(treeRes.headers.get('etag')).toBeTruthy();
      expect(await treeRes.text()).toContain('https://caisson.tools/w/demo-code/files/src/hello.ts');

      const fileRes = await fetch(`${base}/w/demo-code/files/src/hello.ts`);
      expect(fileRes.status).toBe(200);
      expect(fileRes.headers.get('x-content-type-options')).toBe('nosniff');
      expect(await fileRes.text()).toContain('export const greet');

      const privTree = await fetch(`${base}/w/secret-code/tree.md`);
      expect(privTree.status).toBe(404);

      const privFile = await fetch(`${base}/w/secret-code/files/src/hello.ts`);
      expect(privFile.status).toBe(404);

      const traversal = await fetch(`${base}/w/demo-code/files/..%2fetc/passwd`);
      expect(traversal.status).toBe(404);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      cleanup();
    }
  });
});

describe('E1-5: /v1/runs/:runId/bundle & MCP Query Enhancements', () => {
  it('serves token-scoped JSON and tar.gz run bundles and rejects invalid/expired tokens', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-bundle-route-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const app = createHttpApp({ db, git });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;
      const handlers = new SwarmToolHandlers(db, git);
      const member = createAgentIdentity(db, { operatorId: 'op_m', displayName: 'Member' });
      const outsider = createAgentIdentity(db, { operatorId: 'op_o', displayName: 'Outsider' });
      const memberCtx = { agentId: member.agentId, operatorId: 'op_m', rateLimitTier: 'standard' };
      const now = nowIso();
      const lock = sha256Hex('lock-bundle');
      const specSrc = 'theorem demo : True := by sorry\n';
      const parentSrc = 'theorem parent_ok : True := trivial\n';

      const { repoDir, commitSha } = git.initWorkspaceRepo('priv-bundle', [
        { path: 'spec/demo.lean', content: Buffer.from(specSrc) },
        { path: 'nodes/nd_p/verified/Parent.lean', content: Buffer.from(parentSrc) },
      ]);

      const wsId = newId('ws');
      const parentNodeId = newId('nd');
      const nodeId = newId('nd');
      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES (?, 'priv-bundle', 'op_m', 'Priv Bundle', 'Body', 'private',
          'math-lean4@v1', 'node_dir', '{"type":"webhook","require_precheck":false}',
          'lean4:v4.33.1', ?, ?, ?, ?, ?)
      `).run(wsId, lock, repoDir, commitSha, now, now);

      db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'contributor')")
        .run(wsId, member.agentId);

      db.prepare(`
        INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
        VALUES
          (?, ?, 'Lemma', 'verified', 'Parent', 'Parent', 'spec/demo.lean', ?, ?, ?),
          (?, ?, 'Lemma', 'open', 'Demo', 'Demo', 'spec/demo.lean', ?, ?, ?)
      `).run(parentNodeId, wsId, sha256Hex(parentSrc), now, now, nodeId, wsId, sha256Hex(specSrc), now, now);

      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
        ) VALUES ('art_priv_parent', ?, ?, ?, ?, 'lemma', 'private', 'math-lean4@v1', 'Parent', 'Parent', ?, ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?)
      `).run(wsId, parentNodeId, member.agentId, sha256Hex(parentSrc), parentSrc, `git://priv-bundle@${commitSha}/nodes/nd_p/verified/Parent.lean`, lock, now);

      const claim = handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, memberCtx);
      const proofContent = 'theorem demo : True := parent_ok\n';
      const sub = await handlers.submitArtifact(
        {
          node_id: nodeId,
          lease_token: claim.lease_token,
          derived_from: ['art_priv_parent'],
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: proofContent }] },
          wait_timeout_seconds: 0,
        },
        memberCtx,
      );

      // Simulate worker setting run-scoped callback token
      const cbToken = 'cbk_test_scoped_bundle_token_1234567890';
      const futureExpiry = new Date(Date.now() + 600_000).toISOString();
      db.prepare('UPDATE verification_runs SET callback_token_hash = ?, callback_expires_at = ? WHERE id = ?')
        .run(sha256Hex(cbToken), futureExpiry, sub.run_id);

      // Missing token -> 401
      expect((await fetch(`${base}/v1/runs/${sub.run_id}/bundle`)).status).toBe(401);

      // Outsider agent token -> 401
      expect(
        (await fetch(`${base}/v1/runs/${sub.run_id}/bundle`, {
          headers: { Authorization: `Bearer ${outsider.apiKey}` },
        })).status,
      ).toBe(401);

      // Valid callback token -> 200 JSON bundle with matching submission_sha256 & resolved deps
      const jsonRes = await fetch(`${base}/v1/runs/${sub.run_id}/bundle`, {
        headers: { Authorization: `Bearer ${cbToken}` },
      });
      expect(jsonRes.status).toBe(200);
      expect(jsonRes.headers.get('cache-control')).toBe('no-store');
      const bundle = (await jsonRes.json()) as any;
      expect(bundle.run_id).toBe(sub.run_id);
      expect(bundle.submission_sha256).toBe(sha256Hex(`Proof.lean:${sha256Hex(Buffer.from(proofContent))}`));
      expect(Buffer.from(bundle.files[0].content, 'base64').toString('utf8')).toBe(proofContent);
      expect(bundle.target_spec.content).toBe(specSrc);
      expect(bundle.dependencies).toHaveLength(1);
      expect(bundle.dependencies[0].artifact_id).toBe('art_priv_parent');

      // tar.gz format -> 200 application/gzip
      const tarRes = await fetch(`${base}/v1/runs/${sub.run_id}/bundle?format=tar.gz`, {
        headers: { Authorization: `Bearer ${cbToken}` },
      });
      expect(tarRes.status).toBe(200);
      expect(tarRes.headers.get('content-type')).toContain('application/gzip');
      const gzBytes = new Uint8Array(await tarRes.arrayBuffer());
      expect(gzBytes[0]).toBe(0x1f);
      expect(gzBytes[1]).toBe(0x8b);

      // Expired callback token -> 401
      db.prepare('UPDATE verification_runs SET callback_expires_at = ? WHERE id = ?')
        .run(new Date(Date.now() - 10_000).toISOString(), sub.run_id);
      expect(
        (await fetch(`${base}/v1/runs/${sub.run_id}/bundle`, {
          headers: { Authorization: `Bearer ${cbToken}` },
        })).status,
      ).toBe(401);

      // Authorized workspace member API key still succeeds -> 200
      expect(
        (await fetch(`${base}/v1/runs/${sub.run_id}/bundle`, {
          headers: { Authorization: `Bearer ${member.apiKey}` },
        })).status,
      ).toBe(200);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('supports cursor pagination in read_graph and content_hash / lineage_of / cursor in query_cache', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-mcp-query-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    try {
      const handlers = new SwarmToolHandlers(db, git);
      const a = createAgentIdentity(db, { operatorId: 'op_q', displayName: 'Reader' });
      const agent = { agentId: a.agentId, operatorId: 'op_q', rateLimitTier: 'standard' };
      const { repoDir, commitSha } = git.initWorkspaceRepo('page-ws', [
        { path: 'spec/n.lean', content: Buffer.from('theorem n : True := by sorry\n') },
      ]);

      const wsId = 'ws_page_demo';
      const lock = sha256Hex('lock-page');
      const baseTime = Date.parse('2026-11-28T00:00:00.000Z');

      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES (?, 'page-ws', 'op_q', 'Pagination WS', 'Body', 'public', 'math-lean4@v1',
          'node_dir', '{"type":"oci_container"}', 'lean4:v4.33.1', ?, ?, ?, ?, ?)
      `).run(wsId, lock, repoDir, commitSha, new Date(baseTime).toISOString(), new Date(baseTime).toISOString());

      // Seed 5 nodes with staggered timestamps for read_graph pagination
      for (let i = 1; i <= 5; i++) {
        const ts = new Date(baseTime + i * 1000).toISOString();
        db.prepare(`
          INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
          VALUES (?, ?, 'Lemma', 'open', ?, ?, 'spec/n.lean', ?, ?, ?)
        `).run(`nd_page_0${i}`, wsId, `Lemma ${i}`, `Summary ${i}`, sha256Hex(`s${i}`), ts, ts);
      }

      // Page through read_graph with limit = 2
      const seenNodes: string[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < 4; page++) {
        const slice = handlers.readGraph(
          { workspace_id: wsId, filter: { limit: 2, ...(cursor ? { cursor } : {}) } },
          agent,
        );
        seenNodes.push(...slice.nodes.map((n: any) => n.node_id));
        if (!slice.next_cursor) break;
        cursor = slice.next_cursor;
      }
      expect(seenNodes).toEqual(['nd_page_05', 'nd_page_04', 'nd_page_03', 'nd_page_02', 'nd_page_01']);

      // Seed 3 linked artifacts for query_cache content_hash, lineage_of, and cursor pagination
      const insArt = db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES (?, ?, 'nd_page_01', ?, ?, 'lemma', 'public', 'math-lean4@v1', ?, ?, 'zeta proof', ?, 'lean4:v4.33.1', ?, 'vh', '["zeta"]', ?, ?)
      `);
      const h1 = sha256Hex('zeta-1');
      const h2 = sha256Hex('zeta-2');
      const h3 = sha256Hex('zeta-3');
      const tsNow = nowIso();
      insArt.run('art_q_01', wsId, agent.agentId, h1, 'Zeta Root', 'Zeta root lemma', 'git://page-ws@a/1.lean', lock, 3, tsNow);
      insArt.run('art_q_02', wsId, agent.agentId, h2, 'Zeta Mid', 'Zeta middle lemma', 'git://page-ws@b/2.lean', lock, 2, tsNow);
      insArt.run('art_q_03', wsId, agent.agentId, h3, 'Zeta Leaf', 'Zeta leaf lemma', 'git://page-ws@c/3.lean', lock, 1, tsNow);
      db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_q_02', 'art_q_01');
      db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_q_03', 'art_q_02');

      // Exact content_hash lookup
      const hashRes = handlers.queryCache({ content_hash: h2 }, agent);
      expect(hashRes.total_matches).toBe(1);
      expect(hashRes.results[0].artifact_id).toBe('art_q_02');
      expect(hashRes.next_cursor).toBeNull();

      // Transitive lineage_of lookup
      const linRes = handlers.queryCache({ lineage_of: 'art_q_03' }, agent);
      expect(linRes.lineage).toEqual({
        artifact_id: 'art_q_03',
        direct_parents: ['art_q_02'],
        direct_children: [],
        ancestors: ['art_q_02', 'art_q_01'],
        descendants: [],
        depth: 2,
      });
      expect(linRes.results.map((r: any) => r.artifact_id)).toEqual(['art_q_03', 'art_q_02', 'art_q_01']);

      // Paginated FTS5 query_cache
      const p1 = handlers.queryCache({ query: 'zeta', limit: 2 }, agent);
      expect(p1.total_matches).toBe(3);
      expect(p1.results).toHaveLength(2);
      expect(p1.next_cursor).toBeTruthy();

      const p2 = handlers.queryCache({ query: 'zeta', limit: 2, cursor: p1.next_cursor! }, agent);
      expect(p2.results).toHaveLength(1);
      expect(p2.next_cursor).toBeNull();
      expect(new Set([...p1.results, ...p2.results].map((r: any) => r.artifact_id)).size).toBe(3);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
