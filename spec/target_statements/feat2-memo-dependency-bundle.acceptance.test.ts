// spec/target_statements/feat2-memo-dependency-bundle.acceptance.test.ts
// Frozen Acceptance Spec (Memoization Auto-Mount Dependency Resolver):
// Implement src/memo/dependencyBundle.ts exporting:
//   - resolveDependencyBundle(db, git, opts: { artifactIds: string[]; environmentLockHash: string; agentId?: string })
// Returns:
//   { ok: true; artifacts: Array<{ artifact_id: string; content_hash: string; payload_path: string; content: string; environment_lock_hash: string }> }
//   | { ok: false; reason: 'NOT_FOUND' | 'UNAUTHORIZED' | 'LOCK_MISMATCH' | 'DEAD_END_NOT_MOUNTABLE'; artifactId: string }

import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDatabase, nowIso, sha256Hex } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { resolveDependencyBundle } from '../src/memo/dependencyBundle.js';

describe('Self-Assembly Feature 2: Verified Dependency Bundle Resolver', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-memo-bundle-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const now = nowIso();

    db.prepare(`
      INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, created_at)
      VALUES ('agt_a', 'op_a', 'A', 'ka', ?, ?), ('agt_b', 'op_b', 'B', 'kb', ?, ?)
    `).run(sha256Hex('ka'), now, sha256Hex('kb'), now);

    const proofA = 'theorem helper_a : True := trivial\n';
    const { repoDir: pubRepo, commitSha: pubSha } = git.initWorkspaceRepo('pub-math', [
      { path: 'nodes/nd_a/verified/Proof.lean', content: Buffer.from(proofA) },
    ]);
    const { repoDir: privRepo, commitSha: privSha } = git.initWorkspaceRepo('priv-math', [
      { path: 'nodes/nd_p/verified/Proof.lean', content: Buffer.from('theorem secret : True := trivial\n') },
    ]);

    const lock1 = sha256Hex('lock1');
    const lock2 = sha256Hex('lock2');

    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES
        ('ws_pub', 'pub-math', 'op_a', 'Pub', 'Body', 'public', 'math-lean4@v1', 'node_dir', '{}', 'lean4:v4.33.1', ?, ?, ?, ?, ?),
        ('ws_priv', 'priv-math', 'op_a', 'Priv', 'Body', 'private', 'math-lean4@v1', 'node_dir', '{}', 'lean4:v4.33.1', ?, ?, ?, ?, ?)
    `).run(lock1, pubRepo, pubSha, now, now, lock1, privRepo, privSha, now, now);

    db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES ('ws_priv', 'agt_a', 'owner', ?)`).run(now);

    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES
        ('nd_a', 'ws_pub', 'Lemma', 'verified', 'Node A', 'Summary', 'spec/a.lean', ?, ?, ?),
        ('nd_p', 'ws_priv', 'Lemma', 'verified', 'Node P', 'Summary', 'spec/p.lean', ?, ?, ?)
    `).run(sha256Hex('a'), now, now, sha256Hex('p'), now, now);

    const ins = db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
      ) VALUES (?, ?, ?, 'agt_a', ?, ?, ?, 'math-lean4@v1', 'T', 'S', ?, ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?)
    `);

    ins.run('art_ok', 'ws_pub', 'nd_a', sha256Hex(proofA), 'lemma', 'public', proofA, `git://pub-math@${pubSha}/nodes/nd_a/verified/Proof.lean`, lock1, now);
    ins.run('art_wrong_lock', 'ws_pub', 'nd_a', sha256Hex('x'), 'lemma', 'public', proofA, `git://pub-math@${pubSha}/nodes/nd_a/verified/Proof.lean`, lock2, now);
    ins.run('art_dead', 'ws_pub', 'nd_a', sha256Hex('d'), 'dead_end', 'public', 'dead', `git://pub-math@${pubSha}/nodes/nd_a/verified/Proof.lean`, lock1, now);
    ins.run('art_secret', 'ws_priv', 'nd_p', sha256Hex('s'), 'lemma', 'private', 'secret', `git://priv-math@${privSha}/nodes/nd_p/verified/Proof.lean`, lock1, now);

    return { db, git, lock1, proofA, cleanup: () => { db.close(); fs.rmSync(tmp, { recursive: true, force: true }); } };
  }

  it('resolves verified public payloads from BareGitStore and deduplicates artifactIds', () => {
    const { db, git, lock1, proofA, cleanup } = createFixture();
    try {
      const res = resolveDependencyBundle(db, git, {
        artifactIds: ['art_ok', 'art_ok'],
        environmentLockHash: lock1,
        agentId: 'agt_b',
      });
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.artifacts.length).toBe(1);
        expect(res.artifacts[0].artifact_id).toBe('art_ok');
        expect(res.artifacts[0].payload_path).toBe('nodes/nd_a/verified/Proof.lean');
        expect(res.artifacts[0].content).toBe(proofA);
      }
    } finally {
      cleanup();
    }
  });

  it('rejects missing, unauthorized private, dead_end, and lock-mismatched artifacts cleanly', () => {
    const { db, git, lock1, cleanup } = createFixture();
    try {
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_missing'], environmentLockHash: lock1 })).toEqual({
        ok: false, reason: 'NOT_FOUND', artifactId: 'art_missing',
      });
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_secret'], environmentLockHash: lock1, agentId: 'agt_b' })).toEqual({
        ok: false, reason: 'UNAUTHORIZED', artifactId: 'art_secret',
      });
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_dead'], environmentLockHash: lock1, agentId: 'agt_b' })).toEqual({
        ok: false, reason: 'DEAD_END_NOT_MOUNTABLE', artifactId: 'art_dead',
      });
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_wrong_lock'], environmentLockHash: lock1, agentId: 'agt_b' })).toEqual({
        ok: false, reason: 'LOCK_MISMATCH', artifactId: 'art_wrong_lock',
      });
    } finally {
      cleanup();
    }
  });
});
