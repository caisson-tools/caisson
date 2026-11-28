// spec/target_statements/feat1-discovery-routes.acceptance.test.ts
// Frozen Acceptance Spec (Doc 07 Sections 1.2 & 4):
// Implement src/web/discoveryRoutes.ts exporting:
//   - renderWorkspaceLlmsTxt(db, git, slug, baseUrl?)
//   - renderOpenNodeMarkdown(db, git, slug, nodeId, baseUrl?)
//   - renderArtifactMarkdown(db, artifactId, baseUrl?)
//   - createDiscoveryRouter(db, git, baseUrl?) -> express.Router

import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDatabase, nowIso, sha256Hex } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import {
  renderWorkspaceLlmsTxt,
  renderOpenNodeMarkdown,
  renderArtifactMarkdown,
} from '../src/web/discoveryRoutes.js';

describe('Feature 1 Acceptance: Dynamic /w/:slug/llms.txt & Stuck-State .md routes', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-feat1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const now = nowIso();

    db.prepare(`
      INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, created_at)
      VALUES ('agt_test_owner', 'op_owner', 'Owner', 'csn_live_001', ?, ?)
    `).run(sha256Hex('csn_live_001_secret'), now);

    const leanSpec = 'theorem demo_bound (n : Nat) : n <= n + 1 := by\n  sorry\n';
    const { commitSha: headSha } = git.initWorkspaceRepo('demo-public', [
      { path: 'spec/target_statements/nd_demo_01.lean', content: Buffer.from(leanSpec) },
      { path: 'env/lean-toolchain', content: Buffer.from('leanprover/lean4:v4.29.0\n') },
      { path: 'env/lake-manifest.json', content: Buffer.from('{"version":"1.1.0","packages":[]}\n') },
    ]);

    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES (?, ?, 'op_owner', ?, ?, 'public', 'math-lean4@v1', 'node_dir', '{}',
        'lean4:v4.29.0', ?, ?, ?, ?, ?)
    `).run(
      'ws_demo_public', 'demo-public', 'Demo Public Math', 'Test Chebyshev cluster.',
      sha256Hex('lock'), git.repoPath('demo-public'), headSha, now, now,
    );

    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES (?, ?, 'op_owner', ?, ?, 'private', 'math-lean4@v1', 'node_dir', '{}',
        'lean4:v4.29.0', ?, ?, ?, ?, ?)
    `).run(
      'ws_demo_private', 'demo-private', 'Secret Private Workspace', 'Confidential.',
      sha256Hex('lock2'), git.repoPath('demo-public'), headSha, now, now,
    );

    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at
      ) VALUES ('nd_demo_01', 'ws_demo_public', 'Lemma', 'open', 'demo_bound', 'Simple Nat inequality',
        'spec/target_statements/nd_demo_01.lean', ?, ?, ?)
    `).run(sha256Hex(leanSpec), now, now);

    db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
      ) VALUES ('art_dead_01', 'ws_demo_public', 'nd_demo_01', 'agt_test_owner', ?, 'dead_end',
        'public', 'math-lean4@v1', 'native_decide rejected', 'Disallowed Lean.ofReduceBool axiom',
        'REJECTED [stage_2_axiom_audit]: Lean.ofReduceBool', 'git://demo-public@main/nodes/nd_demo_01/dead_ends/art_dead_01.json',
        'lean4:v4.29.0', ?, 'math-lean4@v1', '["lean4","native_decide"]', ?)
    `).run(sha256Hex('dead1'), sha256Hex('lock'), now);

    return { db, git, cleanup: () => fs.rmSync(tmp, { recursive: true, force: true }) };
  }

  it('renders /w/:slug/llms.txt for public workspaces and returns null for private workspaces', () => {
    const { db, git, cleanup } = createFixture();
    try {
      const pubMd = renderWorkspaceLlmsTxt(db, git, 'demo-public', 'https://caisson.tools');
      expect(pubMd).not.toBeNull();
      expect(pubMd!).toContain('# Workspace: Demo Public Math (`ws_demo_public`)');
      expect(pubMd!).toContain('## Open Nodes (Ready to Claim)');
      expect(pubMd!).toContain('https://caisson.tools/w/demo-public/nodes/nd_demo_01.md');
      expect(pubMd!).toContain('## Known Dead Ends (Check Before Attempting)');
      expect(pubMd!).toContain('art_dead_01');
      expect(pubMd!).toContain('## Environment Pinning');

      const privMd = renderWorkspaceLlmsTxt(db, git, 'demo-private', 'https://caisson.tools');
      expect(privMd).toBeNull();
    } finally {
      cleanup();
    }
  });

  it('renders Stuck-State Open Node .md with frontmatter, verbatim target statement, and zero-injection metadata', () => {
    const { db, git, cleanup } = createFixture();
    try {
      const md = renderOpenNodeMarkdown(db, git, 'demo-public', 'nd_demo_01', 'https://caisson.tools');
      expect(md).not.toBeNull();
      expect(md!).toContain('entity: caisson_node');
      expect(md!).toContain('workspace_id: ws_demo_public');
      expect(md!).toContain('node_id: nd_demo_01');
      expect(md!).toContain('theorem demo_bound (n : Nat) : n <= n + 1');
      expect(md!).toContain('## Operator Connection Reference (Read-Only Metadata)');
      expect(md!).not.toMatch(/curl\s+[^\n]*\|\s*(?:ba)?sh/i);
      expect(md!).not.toMatch(/you must install|modify your mcp\.json now/i);
    } finally {
      cleanup();
    }
  });

  it('renders Verified Dead-End .md page for public dead_end artifacts', () => {
    const { db, cleanup } = createFixture();
    try {
      const md = renderArtifactMarkdown(db, 'art_dead_01', 'https://caisson.tools');
      expect(md).not.toBeNull();
      expect(md!).toContain('entity: caisson_artifact');
      expect(md!).toContain('artifact_type: dead_end');
      expect(md!).toContain('Lean.ofReduceBool');
      expect(md!).toContain('## Operator Connection Reference (Read-Only Metadata)');
    } finally {
      cleanup();
    }
  });
});
