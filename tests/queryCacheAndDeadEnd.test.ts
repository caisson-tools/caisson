import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';

describe('query_cache FTS5 BM25, privacy airlock, and log_dead_end', () => {
  let tmpDir: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  let handlers: SwarmToolHandlers;
  let privWsId: string;
  let privNodeId: string;
  let memberAgent: { agentId: string; operatorId: string; rateLimitTier: string };
  let outsiderAgent: { agentId: string; operatorId: string; rateLimitTier: string };

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarm-cache-test-'));
    db = openDatabase(path.join(tmpDir, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmpDir, 'repos'));
    handlers = new SwarmToolHandlers(db, git);

    const a = createAgentIdentity(db, { operatorId: 'op_priv', displayName: 'Member' });
    const b = createAgentIdentity(db, { operatorId: 'op_out', displayName: 'Outsider' });
    memberAgent = { agentId: a.agentId, operatorId: 'op_priv', rateLimitTier: 'standard' };
    outsiderAgent = { agentId: b.agentId, operatorId: 'op_out', rateLimitTier: 'standard' };

    const { repoDir, commitSha } = git.initWorkspaceRepo('priv-ws', [
      { path: 'spec/conj.md', content: Buffer.from('# Conjecture') },
    ]);
    privWsId = newId('ws');
    privNodeId = newId('nd');
    const now = nowIso();
    db.prepare(`
      INSERT INTO workspaces (id, slug, owner_operator_id, title, problem_statement_md, visibility, domain_pack_ref, merge_target, verifier_config, environment_version, environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at)
      VALUES (?, 'priv-ws', 'op_priv', 'Private WS', 'Secret', 'private', 'math-lean4@v1', 'node_dir', '{"type":"oci_container"}', 'lean4:v4.29.0', ?, ?, ?, ?, ?)
    `).run(privWsId, sha256Hex('lock'), repoDir, commitSha, now, now);
    db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES (?, ?, 'owner', ?)`).run(privWsId, memberAgent.agentId, now);
    db.prepare(`INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at) VALUES (?, ?, 'Conjecture', 'open', 'Lacunary bound', 'Check lacunary bound', 'spec/conj.md', ?, ?, ?)`).run(privNodeId, privWsId, sha256Hex('c'), now, now);
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('indexes logged dead ends into FTS5 and enforces private workspace airlock', () => {
    const res = handlers.logDeadEnd(
      {
        node_id: privNodeId,
        approach_summary: 'Fourier inversion fails for lacunary sequence at n=14 due to resonance',
        counterexample_or_evidence: {
          evidence_type: 'empirical_trace',
          content: 'counterexample witness n=14 ratio=1.02',
        },
        derived_from: [],
        semantic_tags: ['lacunary', 'fourier'],
      },
      memberAgent,
    );
    expect(res.artifact_id).toMatch(/^art_/);

    // Authorized member finds it via FTS5 query_cache
    const memberHits = handlers.queryCache({ query: 'lacunary resonance', include_dead_ends: true }, memberAgent);
    expect(memberHits.total_matches).toBe(1);
    expect(memberHits.results[0].artifact_id).toBe(res.artifact_id);

    // Outsider cannot see private workspace artifacts
    const outsiderHits = handlers.queryCache({ query: 'lacunary resonance', include_dead_ends: true }, outsiderAgent);
    expect(outsiderHits.total_matches).toBe(0);
  });
});
