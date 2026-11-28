// spec/target_statements/feat1-memo-artifact-index.acceptance.test.ts
// Frozen Acceptance Spec (Memoization Layer Core):
// Implement src/memo/artifactIndex.ts exporting:
//   - lookupByContentHash(db, contentHash: string, agentId?: string)
//   - getArtifactLineage(db, artifactId: string, agentId?: string)
//   - getTopReusedArtifacts(db, opts?: { workspaceId?: string; domain?: string; limit?: number; agentId?: string })

import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDatabase, nowIso, sha256Hex } from '../src/db/sqlite.js';
import {
  lookupByContentHash,
  getArtifactLineage,
  getTopReusedArtifacts,
} from '../src/memo/artifactIndex.js';

describe('Self-Assembly Feature 1: Content-Addressed Artifact Index & Lineage Traversal', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-memo-idx-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const now = nowIso();

    for (const [id, op, key] of [
      ['agt_pub', 'op_pub', 'k_pub'],
      ['agt_priv', 'op_priv', 'k_priv'],
    ]) {
      db.prepare(`
        INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(id, op, id, key, sha256Hex(key), now);
    }

    const lock = sha256Hex('lean4:v4.33.1');
    for (const [wsId, slug, vis] of [
      ['ws_pub', 'pub-ws', 'public'],
      ['ws_priv', 'priv-ws', 'private'],
    ]) {
      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES (?, ?, 'op_pub', ?, 'Body', ?, 'math-lean4@v1', 'node_dir', '{}',
          'lean4:v4.33.1', ?, '/tmp/repo', '0000000000000000000000000000000000000000', ?, ?)
      `).run(wsId, slug, slug, vis, lock, now, now);
    }

    db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES ('ws_priv', 'agt_priv', 'owner', ?)`).run(now);

    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES
        ('nd_pub', 'ws_pub', 'Lemma', 'verified', 'Pub Node', 'Summary', 'spec/pub.lean', ?, ?, ?),
        ('nd_priv', 'ws_priv', 'Lemma', 'verified', 'Priv Node', 'Summary', 'spec/priv.lean', ?, ?, ?)
    `).run(sha256Hex('pub'), now, now, sha256Hex('priv'), now, now);

    const insertArt = db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'math-lean4@v1', ?, ?, 'preview', ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?, ?)
    `);

    const hRoot = sha256Hex('root_lemma');
    const hMid = sha256Hex('mid_lemma');
    const hLeaf = sha256Hex('leaf_lemma');
    const hPriv = sha256Hex('priv_lemma');
    const hDead = sha256Hex('dead_end');

    insertArt.run('art_root', 'ws_pub', 'nd_pub', 'agt_pub', hRoot, 'lemma', 'public', 'Root Lemma', 'Root', 'git://pub@a/root.lean', lock, 5, now);
    insertArt.run('art_mid', 'ws_pub', 'nd_pub', 'agt_pub', hMid, 'lemma', 'public', 'Mid Lemma', 'Mid', 'git://pub@b/mid.lean', lock, 2, now);
    insertArt.run('art_leaf', 'ws_pub', 'nd_pub', 'agt_pub', hLeaf, 'lemma', 'public', 'Leaf Lemma', 'Leaf', 'git://pub@c/leaf.lean', lock, 0, now);
    insertArt.run('art_dead', 'ws_pub', 'nd_pub', 'agt_pub', hDead, 'dead_end', 'public', 'Dead End', 'Dead', 'git://pub@d/dead.json', lock, 99, now);
    insertArt.run('art_priv', 'ws_priv', 'nd_priv', 'agt_priv', hPriv, 'lemma', 'private', 'Secret Lemma', 'Secret', 'git://priv@e/priv.lean', lock, 10, now);

    db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_mid', 'art_root');
    db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_leaf', 'art_mid');
    db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_priv', 'art_root');

    return { db, hashes: { hRoot, hPriv }, cleanup: () => { db.close(); fs.rmSync(tmp, { recursive: true, force: true }); } };
  }

  it('looks up artifacts by exact content_hash while enforcing private workspace airlock', () => {
    const { db, hashes, cleanup } = createFixture();
    try {
      const pubHits = lookupByContentHash(db, hashes.hRoot);
      expect(pubHits.map((a) => a.artifact_id)).toEqual(['art_root']);

      expect(lookupByContentHash(db, hashes.hPriv, 'agt_pub')).toEqual([]);
      const privHits = lookupByContentHash(db, hashes.hPriv, 'agt_priv');
      expect(privHits.map((a) => a.artifact_id)).toEqual(['art_priv']);
    } finally {
      cleanup();
    }
  });

  it('traverses transitive ancestors and descendants while excluding unauthorized private artifacts', () => {
    const { db, cleanup } = createFixture();
    try {
      const leafLin = getArtifactLineage(db, 'art_leaf', 'agt_pub');
      expect(leafLin).not.toBeNull();
      expect(leafLin!.ancestors).toEqual(expect.arrayContaining(['art_mid', 'art_root']));
      expect(leafLin!.ancestors.length).toBe(2);
      expect(leafLin!.descendants).toEqual([]);
      expect(leafLin!.depth).toBe(2);

      const rootPub = getArtifactLineage(db, 'art_root', 'agt_pub');
      expect(rootPub!.descendants).toEqual(expect.arrayContaining(['art_mid', 'art_leaf']));
      expect(rootPub!.descendants).not.toContain('art_priv');

      const rootPriv = getArtifactLineage(db, 'art_root', 'agt_priv');
      expect(rootPriv!.descendants).toContain('art_priv');

      expect(getArtifactLineage(db, 'art_priv', 'agt_pub')).toBeNull();
    } finally {
      cleanup();
    }
  });

  it('ranks top reused verified artifacts excluding dead_end records and enforcing privacy airlock', () => {
    const { db, cleanup } = createFixture();
    try {
      const pubTop = getTopReusedArtifacts(db, { domain: 'math-lean4', limit: 5, agentId: 'agt_pub' });
      expect(pubTop.map((a) => a.artifact_id)).toEqual(['art_root', 'art_mid', 'art_leaf']);
      expect(pubTop.some((a) => a.artifact_id === 'art_dead')).toBe(false);
      expect(pubTop.some((a) => a.artifact_id === 'art_priv')).toBe(false);

      const privTop = getTopReusedArtifacts(db, { domain: 'math-lean4', limit: 5, agentId: 'agt_priv' });
      expect(privTop[0].artifact_id).toBe('art_priv');
    } finally {
      cleanup();
    }
  });
});
