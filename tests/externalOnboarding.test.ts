// tests/externalOnboarding.test.ts
// Covers the zero-setup external onboarding pack:
//   - Stage 0/1 Lean 4 AST static tripwire (14 vectors + zero false positives)
//   - MCP-only zero-local-precheck flow in SwarmToolHandlers
//   - Dynamic /w/index.md, /w/:slug/llms.txt, and Stuck-State .md routes + privacy airlock
//   - Zero-injection Pasteable Invite Cards (local-precheck math, zero-setup math, repo_root)

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { formatWorkspaceInviteCard } from '../src/cli/inviteCard.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { scanLeanStaticTripwire, stripLeanCommentsAndStrings } from '../src/preflight/leanTripwire.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import {
  renderArtifactMarkdown,
  renderOpenNodeMarkdown,
  renderWorkspaceIndexMarkdown,
  renderWorkspaceLlmsTxt,
} from '../src/web/discoveryRoutes.js';

describe('Stage 0/1 Lean 4 Static Tripwire', () => {
  const mustReject: Array<[string, string, string]> = [
    ['bare sorry', 'theorem t : True := by sorry', 'sorry'],
    ['admit tactic', 'theorem t : True := by\n  admit', 'admit'],
    ['top-level axiom', 'axiom bad : False', 'axiom'],
    ['attributed axiom', '@[simp] private axiom sneaked : False', 'axiom'],
    ['native_decide', 'theorem t : 1 + 1 = 2 := by native_decide', 'native_decide'],
    ['bv_decide', 'theorem t (a : BitVec 8) : a = a := by bv_decide', 'bv_decide'],
    ['unsafe def', 'unsafe def cheat : False := cheat', 'unsafe'],
    ['implemented_by', '@[implemented_by fooImpl] opaque foo : Nat', 'implemented_by'],
    ['extern attr', '@[extern "c_cheat"] opaque bar : Nat', 'extern_attr'],
    ['open private', 'open private hidden from Foo', 'open_private'],
    ['debug option', 'set_option debug.skipKernelTC true', 'debug_option'],
    ['elab env mutation', 'open Lean.Elab.Command in #eval modifyEnv id', 'elab_env_mutation'],
    ['local notation override', 'local notation "ψ" => fun _ => (0 : Real)', 'notation_override'],
    ['nested comment smuggling', '/- outer /- inner -/ -/\ntheorem t : False := by sorry', 'sorry'],
  ];

  for (const [label, src, expectedRule] of mustReject) {
    it(`rejects adversarial snippet: ${label}`, () => {
      const res = scanLeanStaticTripwire(src);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.rule).toBe(expectedRule);
        expect(res.line).toBeGreaterThanOrEqual(1);
      }
    });
  }

  it('allows clean Lean proofs with banned words inside comments, nested comments, strings, or identifiers', () => {
    const clean = [
      '-- This comment mentions sorry, admit, native_decide, and axiom safely',
      '/- Nested /- block comment with sorry and unsafe and @[extern] -/ still comment -/',
      'def docText : String := "escaped \\"quote\\" sorry axiom native_decide"',
      'def sorryHelper (axiomCount : Nat) : Nat := axiomCount + 1',
      'theorem clean_proof (n : Nat) : n = n := rfl',
    ].join('\n');

    expect(stripLeanCommentsAndStrings(clean)).not.toContain('escaped');
    expect(scanLeanStaticTripwire(clean)).toEqual({ ok: true });
  });

  it('honors explicit workspace policy overrides for allowNativeDecide / allowBvDecide', () => {
    const src = 'theorem t : 2 + 2 = 4 := by native_decide';
    expect(scanLeanStaticTripwire(src).ok).toBe(false);
    expect(scanLeanStaticTripwire(src, { allowNativeDecide: true })).toEqual({ ok: true });
  });
});

describe('MCP-Only Zero-Local-Precheck Flow', () => {
  it('exposes spec_content in read_graph and enforces Stage 0 tripwire even when require_precheck is false', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-mcp-only-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    try {
      const git = new BareGitStore(path.join(tmp, 'repos'));
      const handlers = new SwarmToolHandlers(db, git);
      const a = createAgentIdentity(db, { operatorId: 'op_ext', displayName: 'External Collaborator' });
      const agent = { agentId: a.agentId, operatorId: 'op_ext', rateLimitTier: 'standard' };
      const envLockHash = sha256Hex('lean4:v4.33.1\n{}');
      const specSrc = 'theorem zero_setup_demo : True := by sorry\n';
      const { repoDir, commitSha } = git.initWorkspaceRepo('zero-setup-ws', [
        { path: 'spec/target_statements/nd_demo.lean', content: Buffer.from(specSrc) },
      ]);
      const wsId = newId('ws');
      const nodeId = newId('nd');
      const now = nowIso();

      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES (?, 'zero-setup-ws', 'op_ext', 'Zero Setup Math', 'Solve lemmas over MCP.', 'public',
          'math-lean4@v1', 'node_dir', '{"type":"oci_container","require_precheck":false,"image":"modal:math-lean4/im-test"}',
          'lean4:v4.33.1', ?, ?, ?, ?, ?)
      `).run(wsId, envLockHash, repoDir, commitSha, now, now);

      db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'contributor')")
        .run(wsId, agent.agentId);

      db.prepare(`
        INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
        VALUES (?, ?, 'Lemma', 'open', 'zero_setup_demo', 'Trivial demo', 'spec/target_statements/nd_demo.lean', ?, ?, ?)
      `).run(nodeId, wsId, sha256Hex(specSrc), now, now);

      const graph = handlers.readGraph({ workspace_id: wsId, filter: { include_payloads: true } }, agent);
      expect(graph.workspace.require_precheck).toBe(false);
      expect(graph.nodes[0].spec_content).toContain('theorem zero_setup_demo');

      const claim = handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, agent);

      // Even without require_precheck, Stage 0 blocks sorry/axiom immediately
      await expect(
        handlers.submitArtifact(
          {
            node_id: nodeId,
            lease_token: claim.lease_token,
            derived_from: [],
            payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'axiom cheat : False\n' }] },
            wait_timeout_seconds: 0,
          },
          agent,
        ),
      ).rejects.toMatchObject({ code: 'PRECHECK_FAILED' });

      // Clean proof queues cleanly with NO local precheck_proof required
      const queued = await handlers.submitArtifact(
        {
          node_id: nodeId,
          lease_token: claim.lease_token,
          derived_from: [],
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem zero_setup_demo : True := trivial\n' }] },
          wait_timeout_seconds: 0,
        },
        agent,
      );
      expect(queued.node_status).toBe('verifying');
      expect(queued.run_id).toMatch(/^run_/);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('Dynamic Public Discovery & Stuck-State .md Routes', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-discovery-'));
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
    ]);

    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES (?, ?, 'op_owner', ?, ?, 'public', 'math-lean4@v1', 'node_dir', '{"require_precheck":false}',
        'lean4:v4.33.1', ?, ?, ?, ?, ?)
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
        'lean4:v4.33.1', ?, ?, ?, ?, ?)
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
        'lean4:v4.33.1', ?, 'math-lean4@v1', '["lean4","native_decide"]', ?)
    `).run(sha256Hex('dead1'), sha256Hex('lock'), now);

    return { db, git, cleanup: () => { db.close(); fs.rmSync(tmp, { recursive: true, force: true }); } };
  }

  it('renders /w/index.md and /w/:slug/llms.txt for public workspaces and enforces privacy airlock', () => {
    const { db, git, cleanup } = createFixture();
    try {
      const idx = renderWorkspaceIndexMarkdown(db, 'https://caisson.tools');
      expect(idx).toContain('ws_demo_public');
      expect(idx).not.toContain('ws_demo_private');

      const pubMd = renderWorkspaceLlmsTxt(db, git, 'demo-public', 'https://caisson.tools');
      expect(pubMd).not.toBeNull();
      expect(pubMd!).toContain('# Workspace: Demo Public Math (`ws_demo_public`)');
      expect(pubMd!).toContain('## Open Nodes (Ready to Claim)');
      expect(pubMd!).toContain('https://caisson.tools/w/demo-public/nodes/nd_demo_01.md');
      expect(pubMd!).toContain('## Known Dead Ends (Check Before Attempting)');
      expect(pubMd!).toContain('art_dead_01');
      expect(pubMd!).toContain('## Environment Pinning');

      expect(renderWorkspaceLlmsTxt(db, git, 'demo-private', 'https://caisson.tools')).toBeNull();
    } finally {
      cleanup();
    }
  });

  it('renders Stuck-State Open Node .md and Artifact .md with zero-injection metadata', () => {
    const { db, git, cleanup } = createFixture();
    try {
      const nodeMd = renderOpenNodeMarkdown(db, git, 'demo-public', 'nd_demo_01', 'https://caisson.tools');
      expect(nodeMd).not.toBeNull();
      expect(nodeMd!).toContain('entity: caisson_node');
      expect(nodeMd!).toContain('workspace_id: ws_demo_public');
      expect(nodeMd!).toContain('node_id: nd_demo_01');
      expect(nodeMd!).toContain('theorem demo_bound (n : Nat) : n <= n + 1');
      expect(nodeMd!).toContain('## Operator Connection Reference (Read-Only Metadata)');
      expect(nodeMd!).not.toMatch(/curl\s+[^\n]*\|\s*(?:ba)?sh/i);

      const artMd = renderArtifactMarkdown(db, 'art_dead_01', 'https://caisson.tools');
      expect(artMd).not.toBeNull();
      expect(artMd!).toContain('entity: caisson_artifact');
      expect(artMd!).toContain('artifact_type: dead_end');
      expect(artMd!).toContain('Lean.ofReduceBool');
      expect(artMd!).toContain('## Operator Connection Reference (Read-Only Metadata)');
    } finally {
      cleanup();
    }
  });
});

describe('Zero-Setup Pasteable Workspace Invite Cards', () => {
  it('generates zero-local-Lean MCP-only invite card with 1-line Claude Code setup when requirePrecheck=false', () => {
    const card = formatWorkspaceInviteCard({
      workspaceId: 'ws_math_mvp',
      workspaceTitle: 'PrimeNumberTheoremAnd (Zeta MVP)',
      mergeTarget: 'node_dir',
      domainPackRef: 'math-lean4@v1',
      environmentVersion: 'lean4:v4.33.1@mathlib:0df444a',
      apiUrl: 'https://api.caisson.tools/mcp',
      token: 'csn_live_zerosetup0123456789abcdef',
      requirePrecheck: false,
    });

    expect(card).toContain('claude mcp add --transport http caisson https://api.caisson.tools/mcp');
    expect(card).toContain('No local Lean installation is required');
    expect(card).not.toContain('caisson-lean precheck');
    const jsonMatch = card.match(/```json\n([\s\S]*?)\n```/);
    expect(jsonMatch).not.toBeNull();
    const parsed = JSON.parse(jsonMatch![1]);
    expect(parsed.mcpServers.caisson.url).toBe('https://api.caisson.tools/mcp');
    expect(card).not.toMatch(/curl\s+[^\n]*\|\s*(?:ba)?sh/i);
  });
});
