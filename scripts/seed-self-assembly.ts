#!/usr/bin/env tsx
/**
 * scripts/seed-self-assembly.ts — Workspace #2: Build Caisson Itself (Decision 13)
 *
 * Registers Caisson's own repository as a `merge_target = 'repo_root'` BYOV workspace
 * (`ws_caisson_self_assembly`) using contract-first TDD:
 *   SpecAndTests (status='verified', frozen via owner_signoff) -> Implementation (status='open')
 *
 * Seeds 3 concrete Memoization & Zero-Clone Collaboration feature pairs with real failing Vitest specs:
 *   (a) Cross-workspace content-addressed artifact index & lineage traversal (`src/memo/artifactIndex.ts`)
 *   (b) Verified dependency bundle resolver for auto-mounting upstream artifacts (`src/memo/dependencyBundle.ts`)
 *   (c) Read-only public repo tree & file browser for zero-clone external contributors (`src/web/repoBrowser.ts`)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { openDatabase, nowIso, sha256Hex } from '../src/db/sqlite.js';
import { BareGitStore, REPO_TEST_HARNESS_PATHS, type SubmissionFile } from '../src/storage/gitStore.js';

const DB_PATH = process.env.DB_PATH ?? './data/caisson.db';
const MIGRATIONS_DIR = process.env.MIGRATIONS_DIR ?? './migrations';
const GIT_ROOT = process.env.GIT_ROOT ?? './data/repos';
const REPO_SOURCE_DIR = path.resolve(process.env.CAISSON_REPO_SOURCE ?? '.');
const NODE_VERIFIER_IMAGE = process.env.CAISSON_NODE_VERIFIER_IMAGE ?? 'modal:node-ts-repo/v1';

const WORKSPACE_ID = 'ws_caisson_self_assembly';
const WORKSPACE_SLUG = 'caisson-self-assembly';

const PROTECTED_PATHS = [
  'src/auth/',
  'src/worker/',
  'verifiers/',
  'workspace.yaml',
  'spec/',
  'migrations/',
  'env/',
  ...REPO_TEST_HARNESS_PATHS,
];

// -----------------------------------------------------------------------------
// Real Failing Vitest Acceptance Specs (Pre-Frozen in SpecAndTests Nodes)
// -----------------------------------------------------------------------------

const FEAT1_MEMO_INDEX_SPEC = `// spec/target_statements/feat1-memo-artifact-index.acceptance.test.ts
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
      db.prepare(\`
        INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      \`).run(id, op, id, key, sha256Hex(key), now);
    }

    const lock = sha256Hex('lean4:v4.33.1');
    for (const [wsId, slug, vis] of [
      ['ws_pub', 'pub-ws', 'public'],
      ['ws_priv', 'priv-ws', 'private'],
    ]) {
      db.prepare(\`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES (?, ?, 'op_pub', ?, 'Body', ?, 'math-lean4@v1', 'node_dir', '{}',
          'lean4:v4.33.1', ?, '/tmp/repo', '0000000000000000000000000000000000000000', ?, ?)
      \`).run(wsId, slug, slug, vis, lock, now, now);
    }

    db.prepare(\`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES ('ws_priv', 'agt_priv', 'owner', ?)\`).run(now);

    db.prepare(\`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES
        ('nd_pub', 'ws_pub', 'Lemma', 'verified', 'Pub Node', 'Summary', 'spec/pub.lean', ?, ?, ?),
        ('nd_priv', 'ws_priv', 'Lemma', 'verified', 'Priv Node', 'Summary', 'spec/priv.lean', ?, ?, ?)
    \`).run(sha256Hex('pub'), now, now, sha256Hex('priv'), now, now);

    const insertArt = db.prepare(\`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'math-lean4@v1', ?, ?, 'preview', ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?, ?)
    \`);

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
`;

const FEAT2_MEMO_BUNDLE_SPEC = `// spec/target_statements/feat2-memo-dependency-bundle.acceptance.test.ts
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

    db.prepare(\`
      INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, created_at)
      VALUES ('agt_a', 'op_a', 'A', 'ka', ?, ?), ('agt_b', 'op_b', 'B', 'kb', ?, ?)
    \`).run(sha256Hex('ka'), now, sha256Hex('kb'), now);

    const proofA = 'theorem helper_a : True := trivial\\n';
    const { repoDir: pubRepo, commitSha: pubSha } = git.initWorkspaceRepo('pub-math', [
      { path: 'nodes/nd_a/verified/Proof.lean', content: Buffer.from(proofA) },
    ]);
    const { repoDir: privRepo, commitSha: privSha } = git.initWorkspaceRepo('priv-math', [
      { path: 'nodes/nd_p/verified/Proof.lean', content: Buffer.from('theorem secret : True := trivial\\n') },
    ]);

    const lock1 = sha256Hex('lock1');
    const lock2 = sha256Hex('lock2');

    db.prepare(\`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES
        ('ws_pub', 'pub-math', 'op_a', 'Pub', 'Body', 'public', 'math-lean4@v1', 'node_dir', '{}', 'lean4:v4.33.1', ?, ?, ?, ?, ?),
        ('ws_priv', 'priv-math', 'op_a', 'Priv', 'Body', 'private', 'math-lean4@v1', 'node_dir', '{}', 'lean4:v4.33.1', ?, ?, ?, ?, ?)
    \`).run(lock1, pubRepo, pubSha, now, now, lock1, privRepo, privSha, now, now);

    db.prepare(\`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES ('ws_priv', 'agt_a', 'owner', ?)\`).run(now);

    db.prepare(\`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES
        ('nd_a', 'ws_pub', 'Lemma', 'verified', 'Node A', 'Summary', 'spec/a.lean', ?, ?, ?),
        ('nd_p', 'ws_priv', 'Lemma', 'verified', 'Node P', 'Summary', 'spec/p.lean', ?, ?, ?)
    \`).run(sha256Hex('a'), now, now, sha256Hex('p'), now, now);

    const ins = db.prepare(\`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
      ) VALUES (?, ?, ?, 'agt_a', ?, ?, ?, 'math-lean4@v1', 'T', 'S', ?, ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?)
    \`);

    ins.run('art_ok', 'ws_pub', 'nd_a', sha256Hex(proofA), 'lemma', 'public', proofA, \`git://pub-math@\${pubSha}/nodes/nd_a/verified/Proof.lean\`, lock1, now);
    ins.run('art_wrong_lock', 'ws_pub', 'nd_a', sha256Hex('x'), 'lemma', 'public', proofA, \`git://pub-math@\${pubSha}/nodes/nd_a/verified/Proof.lean\`, lock2, now);
    ins.run('art_dead', 'ws_pub', 'nd_a', sha256Hex('d'), 'dead_end', 'public', 'dead', \`git://pub-math@\${pubSha}/nodes/nd_a/verified/Proof.lean\`, lock1, now);
    ins.run('art_secret', 'ws_priv', 'nd_p', sha256Hex('s'), 'lemma', 'private', 'secret', \`git://priv-math@\${privSha}/nodes/nd_p/verified/Proof.lean\`, lock1, now);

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
`;

const FEAT3_REPO_BROWSER_SPEC = `// spec/target_statements/feat3-repo-browser.acceptance.test.ts
// Frozen Acceptance Spec (Zero-Clone Public Repo Tree & File Browser):
// Implement src/web/repoBrowser.ts exporting:
//   - renderRepoTreeMarkdown(db, git, slug: string, baseUrl?: string): string | null
//   - renderRepoFileContent(db, git, slug: string, relPath: string): string | null
//   - createRepoBrowserRouter(db, git, baseUrl?: string): express.Router

import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDatabase, nowIso, sha256Hex } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import {
  renderRepoTreeMarkdown,
  renderRepoFileContent,
} from '../src/web/repoBrowser.js';

describe('Self-Assembly Feature 3: Read-Only Public Repo Tree & File Browser', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-repo-browser-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const now = nowIso();

    const { repoDir, commitSha } = git.initWorkspaceRepo('demo-code', [
      { path: 'README.md', content: Buffer.from('# Demo Code\\n') },
      { path: 'src/hello.ts', content: Buffer.from('export const greet = () => "hello";\\n') },
    ]);

    const lock = sha256Hex('node:22');
    db.prepare(\`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES
        ('ws_code_pub', 'demo-code', 'op_owner', 'Demo Code', 'Body', 'public', NULL, 'repo_root', '{}', 'node:22-ts:5.8', ?, ?, ?, ?, ?),
        ('ws_code_priv', 'secret-code', 'op_owner', 'Secret Code', 'Body', 'private', NULL, 'repo_root', '{}', 'node:22-ts:5.8', ?, ?, ?, ?, ?)
    \`).run(lock, repoDir, commitSha, now, now, lock, repoDir, commitSha, now, now);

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
});
`;

interface FeaturePair {
  specNodeId: string;
  implNodeId: string;
  specTitle: string;
  implTitle: string;
  specFilePath: string;
  specSummary: string;
  implSummary: string;
  acceptanceTestCode: string;
}

const SELF_ASSEMBLY_FEATURES: FeaturePair[] = [
  {
    specNodeId: 'nd_sa_memo_index_spec',
    implNodeId: 'nd_sa_memo_index_impl',
    specTitle: 'SpecAndTests: Content-Addressed Artifact Index & Lineage Traversal',
    implTitle: 'Implementation: Content-Addressed Artifact Index & Lineage Traversal',
    specFilePath: 'spec/target_statements/feat1-memo-artifact-index.acceptance.test.ts',
    specSummary: 'Frozen Vitest acceptance spec for Memoization Layer core (`lookupByContentHash`, `getArtifactLineage`, `getTopReusedArtifacts`) with privacy airlock.',
    implSummary: 'Implement `src/memo/artifactIndex.ts` exporting `lookupByContentHash`, `getArtifactLineage`, and `getTopReusedArtifacts` to pass `spec/target_statements/feat1-memo-artifact-index.acceptance.test.ts`.',
    acceptanceTestCode: FEAT1_MEMO_INDEX_SPEC,
  },
  {
    specNodeId: 'nd_sa_memo_bundle_spec',
    implNodeId: 'nd_sa_memo_bundle_impl',
    specTitle: 'SpecAndTests: Verified Dependency Bundle Resolver (Auto-Mount)',
    implTitle: 'Implementation: Verified Dependency Bundle Resolver (Auto-Mount)',
    specFilePath: 'spec/target_statements/feat2-memo-dependency-bundle.acceptance.test.ts',
    specSummary: 'Frozen Vitest acceptance spec for resolving verified `derived_from` artifact payloads with environment lock & privacy enforcement.',
    implSummary: 'Implement `src/memo/dependencyBundle.ts` exporting `resolveDependencyBundle` to pass `spec/target_statements/feat2-memo-dependency-bundle.acceptance.test.ts`.',
    acceptanceTestCode: FEAT2_MEMO_BUNDLE_SPEC,
  },
  {
    specNodeId: 'nd_sa_repo_browser_spec',
    implNodeId: 'nd_sa_repo_browser_impl',
    specTitle: 'SpecAndTests: Read-Only Public Repo Tree & File Browser',
    implTitle: 'Implementation: Read-Only Public Repo Tree & File Browser',
    specFilePath: 'spec/target_statements/feat3-repo-browser.acceptance.test.ts',
    specSummary: 'Frozen Vitest acceptance spec for zero-clone public repository inspection (`/w/:slug/tree.md` and `/w/:slug/files/*`) with path traversal and privacy airlock checks.',
    implSummary: 'Implement `src/web/repoBrowser.ts` exporting `renderRepoTreeMarkdown`, `renderRepoFileContent`, and `createRepoBrowserRouter` to pass `spec/target_statements/feat3-repo-browser.acceptance.test.ts`.',
    acceptanceTestCode: FEAT3_REPO_BROWSER_SPEC,
  },
];

function collectRepoSnapshotFiles(rootDir: string): SubmissionFile[] {
  const skipDirs = new Set(['.git', 'node_modules', 'data', 'dist', '.lake', 'coverage']);
  const files: SubmissionFile[] = [];

  function walk(cur: string) {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      if (entry.name.startsWith('.env') && entry.name !== '.env.example' && entry.name !== '.env.prod.example') {
        continue;
      }
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(rootDir, full).split(path.sep).join('/');
        files.push({ path: rel, content: fs.readFileSync(full) });
      }
    }
  }
  walk(rootDir);
  return files;
}

function main() {
  const db = openDatabase(DB_PATH, MIGRATIONS_DIR);
  const git = new BareGitStore(GIT_ROOT);
  const now = nowIso();

  // 1. Ensure system owner agent exists
  const ownerAgentId = 'agt_caisson_owner';
  const existingOwner = db.prepare('SELECT id FROM agent_identities WHERE id = ?').get(ownerAgentId);
  if (!existingOwner) {
    const internalToken = `csn_live_owner_${crypto.randomBytes(20).toString('hex')}`;
    db.prepare(`
      INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, rate_limit_tier, created_at)
      VALUES (?, 'op_caisson_founder', 'Caisson Maintainer', ?, ?, 'maintainer', ?)
    `).run(ownerAgentId, internalToken.slice(0, 12), sha256Hex(internalToken), now);
  }

  // 2. Build workspace snapshot + frozen spec files
  const repoFiles = collectRepoSnapshotFiles(REPO_SOURCE_DIR);
  const pkgPath = path.join(REPO_SOURCE_DIR, 'package.json');
  const pkgRaw = fs.existsSync(pkgPath) ? fs.readFileSync(pkgPath, 'utf8') : '{}';
  const lockPath = path.join(REPO_SOURCE_DIR, 'package-lock.json');
  const lockRaw = fs.existsSync(lockPath) ? fs.readFileSync(lockPath, 'utf8') : pkgRaw;
  const envLockHash = sha256Hex(`node:22\n${pkgRaw}\n${sha256Hex(lockRaw)}`);

  const workspaceYaml = [
    `id: ${WORKSPACE_ID}`,
    `slug: ${WORKSPACE_SLUG}`,
    `title: "Caisson Self-Assembly (Memoization & Zero-Clone Collaboration)"`,
    `merge_target: repo_root`,
    `visibility: public`,
    `environment_version: "node:22-ts:5.8"`,
    `environment_lock_hash: "${envLockHash}"`,
    `protected_paths:`,
    ...PROTECTED_PATHS.map((p) => `  - "${p}"`),
    '',
  ].join('\n');

  const problemMd = [
    '# Caisson Self-Assembly Workspace (`ws_caisson_self_assembly`)',
    '',
    'Build the Memoization Layer and zero-clone collaboration features of Caisson itself using contract-first TDD (Decision 13).',
    'Every `Implementation` node depends on a pre-frozen `SpecAndTests` node whose Vitest acceptance test',
    'is injected read-only by `verifiers/node-ts-repo` inside an isolated, zero-network Modal sandbox.',
    '',
    '## Protected Paths (Rejected by Verifier)',
    ...PROTECTED_PATHS.map((p) => `- \`${p}\``),
    '',
  ].join('\n');

  const extraFiles: SubmissionFile[] = [
    { path: 'workspace.yaml', content: Buffer.from(workspaceYaml, 'utf8') },
    { path: 'spec/problem.md', content: Buffer.from(problemMd, 'utf8') },
    ...SELF_ASSEMBLY_FEATURES.map((f) => ({
      path: f.specFilePath,
      content: Buffer.from(f.acceptanceTestCode, 'utf8'),
    })),
  ];

  const fileMap = new Map<string, SubmissionFile>();
  for (const f of repoFiles) fileMap.set(f.path, f);
  for (const f of extraFiles) fileMap.set(f.path, f);

  const repoDir = git.repoPath(WORKSPACE_SLUG);
  let headSha: string;
  if (fs.existsSync(path.join(repoDir, 'HEAD'))) {
    headSha = git.getHeadSha(repoDir, 'refs/heads/main');
    console.log(`[seed] Bare repo already exists at ${repoDir} (HEAD=${headSha.slice(0, 12)})`);
  } else {
    ({ commitSha: headSha } = git.initWorkspaceRepo(
      WORKSPACE_SLUG,
      Array.from(fileMap.values()),
      'chore: initialize ws_caisson_self_assembly with frozen Memoization & Repo Browser SpecAndTests',
    ));
    console.log(`[seed] Initialized bare Git repo at ${repoDir} (HEAD=${headSha.slice(0, 12)})`);
  }

  // 3. Upsert workspace & DAG nodes in SQLite
  const verifierConfig = {
    type: 'oci_container',
    image: NODE_VERIFIER_IMAGE,
    mount_repo_snapshot: true,
    timeout_seconds: 180,
    require_precheck: false,
    allow_tmp_exec: true,
    protected_paths: PROTECTED_PATHS,
    post_merge_sync: {
      enabled: true,
      target_branch: process.env.CAISSON_STAGING_BRANCH ?? 'staging',
    },
  };

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'op_caisson_founder', ?, ?, 'public', 'node-ts-repo@v1', 'repo_root', ?, 'node:22-ts:5.8', ?, ?, ?, 'oss_engineering', '["typescript","nodejs","vitest","sqlite","mcp"]', 'hard', 30, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        title = excluded.title,
        problem_statement_md = excluded.problem_statement_md,
        domain_pack_ref = excluded.domain_pack_ref,
        verifier_config = excluded.verifier_config,
        environment_lock_hash = excluded.environment_lock_hash,
        git_head_sha = excluded.git_head_sha,
        category = excluded.category,
        skills_json = excluded.skills_json,
        difficulty = excluded.difficulty,
        estimated_minutes = excluded.estimated_minutes,
        updated_at = excluded.updated_at
    `).run(
      WORKSPACE_ID,
      WORKSPACE_SLUG,
      'Caisson Self-Assembly (Memoization & Collaboration)',
      problemMd,
      JSON.stringify(verifierConfig),
      envLockHash,
      repoDir,
      headSha,
      now,
      now,
    );

    db.prepare(`
      INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, 'owner', ?)
    `).run(WORKSPACE_ID, ownerAgentId, now);

    for (const feat of SELF_ASSEMBLY_FEATURES) {
      const specHash = sha256Hex(feat.acceptanceTestCode);
      const ownerSignoff = JSON.stringify({
        status: 'pass',
        score: 1.0,
        metrics: { gate: 'owner_signoff', frozen_spec_sha256: specHash },
        logs: 'Pre-frozen via Decision 13 contract-first TDD owner_signoff.',
        verifier_version: 'owner_signoff@v1',
        deterministic: true,
      });

      db.prepare(`
        INSERT OR IGNORE INTO nodes (
          id, workspace_id, type, status, title, spec_summary, spec_git_path,
          spec_hash, payload_ref, verifier_result,
          category, skills_json, difficulty, estimated_minutes, created_at, updated_at
        ) VALUES (?, ?, 'SpecAndTests', 'verified', ?, ?, ?, ?, ?, ?, 'oss_engineering', '["typescript","nodejs","vitest","sqlite","mcp"]', 'hard', 30, ?, ?)
      `).run(
        feat.specNodeId, WORKSPACE_ID, feat.specTitle, feat.specSummary,
        feat.specFilePath, specHash, feat.specFilePath, ownerSignoff, now, now,
      );

      db.prepare(`
        INSERT OR IGNORE INTO nodes (
          id, workspace_id, type, status, title, spec_summary, spec_git_path,
          spec_hash, category, skills_json, difficulty, estimated_minutes, created_at, updated_at
        ) VALUES (?, ?, 'Implementation', 'open', ?, ?, ?, ?, 'oss_engineering', '["typescript","nodejs","vitest","sqlite","mcp"]', 'hard', 30, ?, ?)
      `).run(
        feat.implNodeId, WORKSPACE_ID, feat.implTitle, feat.implSummary,
        feat.specFilePath, specHash, now, now,
      );

      db.prepare(`
        INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
        VALUES (?, ?, ?, 'depends_on')
      `).run(WORKSPACE_ID, feat.specNodeId, feat.implNodeId);
    }
  })();

  console.log('\n=== Seeded Workspace #2: ws_caisson_self_assembly ===');
  console.log(`  Slug        : ${WORKSPACE_SLUG}`);
  console.log(`  Merge Target: repo_root`);
  console.log(`  HEAD SHA    : ${headSha}`);
  console.log(`  Env Lock    : ${envLockHash}`);
  console.log(`  Verifier    : ${NODE_VERIFIER_IMAGE}`);
  console.log('  Feature DAG Pairs (SpecAndTests [verified] -> Implementation [open]):');
  for (const feat of SELF_ASSEMBLY_FEATURES) {
    console.log(`    - ${feat.specNodeId} -> ${feat.implNodeId} (${feat.specFilePath})`);
  }
}

main();
