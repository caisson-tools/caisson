// tests/hybridSemanticSearch.test.ts
// Epic 3 / E3-2: Hybrid Semantic Memoization Search (query_cache v2)

import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import {
  cosineSimilarity,
  HttpEmbeddingProvider,
  LocalSemanticEmbeddingProvider,
} from '../src/memo/embeddings.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';

describe('E3-2: Hybrid Semantic Memoization Search (query_cache v2)', () => {
  let tmpDir: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  let handlers: SwarmToolHandlers;
  let pubWsId: string;
  let privWsId: string;
  let pubNode1: string;
  let pubNode2: string;
  let privNode: string;
  let lockV1: string;
  let lockV2: string;
  let memberAgent: { agentId: string; operatorId: string; rateLimitTier: string };
  let outsiderAgent: { agentId: string; operatorId: string; rateLimitTier: string };

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-hybrid-search-'));
    db = openDatabase(path.join(tmpDir, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmpDir, 'repos'));
    handlers = new SwarmToolHandlers(db, git);

    const a = createAgentIdentity(db, { operatorId: 'op_m', displayName: 'Member' });
    const b = createAgentIdentity(db, { operatorId: 'op_o', displayName: 'Outsider' });
    memberAgent = { agentId: a.agentId, operatorId: 'op_m', rateLimitTier: 'trusted' };
    outsiderAgent = { agentId: b.agentId, operatorId: 'op_o', rateLimitTier: 'standard' };

    lockV1 = sha256Hex('lean4:4.33.1@mathlib:aaa');
    lockV2 = sha256Hex('lean4:4.34.0@mathlib:bbb');
    const now = nowIso();

    const pubRepo = git.initWorkspaceRepo('pub-math', [
      { path: 'spec/zeta.lean', content: Buffer.from('theorem zeta_ext : True := by sorry\n') },
      { path: 'spec/prime.lean', content: Buffer.from('theorem chebyshev_est : True := by sorry\n') },
    ]);
    const privRepo = git.initWorkspaceRepo('priv-math', [
      { path: 'spec/secret.lean', content: Buffer.from('theorem secret_zeta : True := by sorry\n') },
    ]);

    pubWsId = newId('ws');
    privWsId = newId('ws');
    pubNode1 = newId('nd');
    pubNode2 = newId('nd');
    privNode = newId('nd');

    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility, domain_pack_ref,
        merge_target, verifier_config, environment_version, environment_lock_hash,
        git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES
        (?, 'pub-math', 'op_m', 'Public Math', 'Body', 'public', 'math-lean4@v1', 'node_dir',
         '{"type":"oci_container","require_precheck":false}', 'lean4:v4.33.1', ?, ?, ?, ?, ?),
        (?, 'priv-math', 'op_m', 'Private Math', 'Secret', 'private', 'math-lean4@v1', 'node_dir',
         '{"type":"oci_container","require_precheck":false}', 'lean4:v4.34.0', ?, ?, ?, ?, ?)
    `).run(
      pubWsId, lockV1, pubRepo.repoDir, pubRepo.commitSha, now, now,
      privWsId, lockV2, privRepo.repoDir, privRepo.commitSha, now, now,
    );

    db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'owner')")
      .run(pubWsId, memberAgent.agentId);
    db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'owner')")
      .run(privWsId, memberAgent.agentId);

    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES
        (?, ?, 'Lemma', 'open', 'Analytic Extension of Riemann Zeta', 'Analytic extension of zeta', 'spec/zeta.lean', ?, ?, ?),
        (?, ?, 'Lemma', 'open', 'Chebyshev Upper Bound for Primes', 'Chebyshev prime bound', 'spec/prime.lean', ?, ?, ?),
        (?, ?, 'Lemma', 'open', 'Private Meromorphic Continuation', 'Private meromorphic zeta', 'spec/secret.lean', ?, ?, ?)
    `).run(
      pubNode1, pubWsId, sha256Hex('n1'), now, now,
      pubNode2, pubWsId, sha256Hex('n2'), now, now,
      privNode, privWsId, sha256Hex('n3'), now, now,
    );
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('produces L2-normalized semantic vectors where math synonyms score higher than unrelated text', () => {
    const provider = new LocalSemanticEmbeddingProvider();
    const v1 = provider.embedSync('Analytic extension of Riemann zeta function in critical strip');
    const v2 = provider.embedSync('Meromorphic continuation for riemannZeta Dirichlet series');
    const v3 = provider.embedSync('Docker container cgroup memory allocation error log');

    expect(v1.length).toBe(384);
    expect(cosineSimilarity(v1, v1)).toBeCloseTo(1.0, 5);
    const simRelated = cosineSimilarity(v1, v2);
    const simUnrelated = cosineSimilarity(v1, v3);
    expect(simRelated).toBeGreaterThan(0.35);
    expect(simRelated).toBeGreaterThan(simUnrelated + 0.25);
  });

  it('automatically embeds promoted verified artifacts and dead ends, retrieves semantic matches without lexical overlap, and enforces lock-hash & airlock', async () => {
    // 1. Promote verified artifact on pubNode1 via submit + finalizeVerificationRun
    const claim1 = handlers.claimNode({ node_id: pubNode1, ttl_seconds: 600 }, memberAgent);
    const sub1 = await handlers.submitArtifact(
      {
        node_id: pubNode1,
        lease_token: claim1.lease_token,
        summary: 'Proves analytic extension of Riemann zeta via Mellin contour transform',
        derived_from: [],
        artifact_type: 'lemma',
        semantic_tags: ['zeta', 'analytic'],
        payload: {
          format: 'inline_files',
          files: [{ path: 'ZetaExt.lean', content: 'theorem zeta_ext : True := trivial\n' }],
        },
        wait_timeout_seconds: 0,
      },
      memberAgent,
    );
    const fin1 = finalizeVerificationRun({
      db,
      git,
      runId: sub1.run_id,
      result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
      computeMs: 1200,
    });
    expect(fin1.merged).toBe(true);
    expect(fin1.artifactId).toBeTruthy();

    // Confirm embedding was automatically persisted in artifact_embeddings
    const embRow1 = db
      .prepare('SELECT artifact_id, dimensions FROM artifact_embeddings WHERE artifact_id = ?')
      .get(fin1.artifactId) as any;
    expect(embRow1).toMatchObject({ artifact_id: fin1.artifactId, dimensions: 384 });

    // 2. Log a dead end on pubNode2 and verify it is automatically embedded too
    const deadEnd = handlers.logDeadEnd(
      {
        node_id: pubNode2,
        approach_summary: 'Elementary prime sieve inequality fails due to majorant divergence',
        counterexample_or_evidence: {
          evidence_type: 'empirical_trace',
          content: 'Chebyshev prime counting estimate diverges at k=42',
        },
        derived_from: [],
        semantic_tags: ['chebyshev', 'sieve'],
      },
      memberAgent,
    );
    const embDead = db
      .prepare('SELECT artifact_id FROM artifact_embeddings WHERE artifact_id = ?')
      .get(deadEnd.artifact_id) as any;
    expect(embDead?.artifact_id).toBe(deadEnd.artifact_id);

    // 3. Seed a private workspace artifact with exact keywords matching the semantic query
    const claimPriv = handlers.claimNode({ node_id: privNode, ttl_seconds: 600 }, memberAgent);
    const subPriv = await handlers.submitArtifact(
      {
        node_id: privNode,
        lease_token: claimPriv.lease_token,
        summary: 'Meromorphic continuation and holomorphic residue for Dirichlet L-function',
        derived_from: [],
        artifact_type: 'lemma',
        semantic_tags: ['meromorphic', 'dirichlet'],
        payload: {
          format: 'inline_files',
          files: [{ path: 'Secret.lean', content: 'theorem secret_zeta : True := trivial\n' }],
        },
        wait_timeout_seconds: 0,
      },
      memberAgent,
    );
    const finPriv = finalizeVerificationRun({
      db,
      git,
      runId: subPriv.run_id,
      result: { status: 'pass', score: 1, metrics: {}, logs: 'ok', deterministic: true },
      computeMs: 900,
    });
    expect(finPriv.merged).toBe(true);

    // 4. Semantic recall without exact keyword overlap:
    // Query uses "meromorphic continuation dirichlet" — zero exact FTS overlap with pubNode1's
    // "analytic extension riemann zeta mellin contour", yet semantic channel finds pubNode1 for outsider!
    const lexicalOnlyOut = handlers.queryCache(
      {
        query: 'meromorphic continuation dirichlet',
        search_mode: 'lexical',
        domain: 'math-lean4',
      },
      outsiderAgent,
    );
    expect(lexicalOnlyOut.total_matches).toBe(0); // Private artifact is airlocked; pub artifact has no lexical overlap

    const hybridOut = handlers.queryCache(
      {
        query: 'meromorphic continuation dirichlet',
        search_mode: 'hybrid',
        domain: 'math-lean4',
      },
      outsiderAgent,
    );
    expect(hybridOut.total_matches).toBeGreaterThanOrEqual(1);
    expect(hybridOut.results[0].artifact_id).toBe(fin1.artifactId);
    expect(hybridOut.results[0].match_signals?.match_source).toBe('semantic');
    expect(hybridOut.results[0].match_signals?.semantic_score).toBeGreaterThan(0.22);
    // Strict airlock: outsider MUST NEVER see finPriv.artifactId
    expect(hybridOut.results.map((r: any) => r.artifact_id)).not.toContain(finPriv.artifactId);

    // 5. Authorized member sees BOTH private (hybrid lexical+semantic) and public, and can filter by environment_lock_hash
    const memberAll = handlers.queryCache(
      { query: 'meromorphic continuation dirichlet', search_mode: 'hybrid' },
      memberAgent,
    );
    expect(memberAll.results[0].artifact_id).toBe(finPriv.artifactId);
    expect(memberAll.results[0].match_signals?.match_source).toBe('hybrid');

    const memberLockV1Only = handlers.queryCache(
      {
        query: 'meromorphic continuation dirichlet',
        environment_lock_hash: lockV1,
      },
      memberAgent,
    );
    expect(memberLockV1Only.results.map((r: any) => r.artifact_id)).toEqual([fin1.artifactId]);

    // 6. Dead-end toggle: excluding dead ends hides the logged dead end even on semantic search
    const withDeadEnds = handlers.queryCache(
      { query: 'obstruction bound prime counting', include_dead_ends: true },
      outsiderAgent,
    );
    expect(withDeadEnds.results.map((r: any) => r.artifact_id)).toContain(deadEnd.artifact_id);

    const withoutDeadEnds = handlers.queryCache(
      { query: 'obstruction bound prime counting', include_dead_ends: false },
      outsiderAgent,
    );
    expect(withoutDeadEnds.results.map((r: any) => r.artifact_id)).not.toContain(deadEnd.artifact_id);
  });

  it('supports OpenAI-compatible HttpEmbeddingProvider over HTTP', async () => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        const parsed = JSON.parse(body);
        expect(req.headers.authorization).toBe('Bearer test-emb-key');
        const data = (parsed.input as string[]).map((_text: string, idx: number) => ({
          index: idx,
          embedding: [3, 4, 0, 0],
        }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    try {
      const { port } = server.address() as AddressInfo;
      const provider = new HttpEmbeddingProvider({
        apiUrl: `http://127.0.0.1:${port}/v1/embeddings`,
        apiKey: 'test-emb-key',
        modelId: 'text-embedding-3-small',
        dimensions: 4,
      });
      const vec = await provider.embed('chebyshev upper bound');
      expect(vec.length).toBe(4);
      // L2 normalized [3, 4, 0, 0] -> [0.6, 0.8, 0, 0]
      expect(vec[0]).toBeCloseTo(0.6, 5);
      expect(vec[1]).toBeCloseTo(0.8, 5);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
