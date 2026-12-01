#!/usr/bin/env tsx
/**
 * scripts/seed-track2.ts — Track 2 Fixture Seeder: AI Proof-Slop Audit & Modular Refactor (Doc 05 §1.1, E2-4, L2-2).
 *
 * Seeds `ws_track2_slop_audit` (`slug: erdos-audit-refactor`) aligned to the live pre-warmed
 * Lean 4.33.1 / Mathlib `0df444a` environment lock hash with `require_precheck: false`:
 *   - LiteratureCheck
 *   - FormalizationAudit (Stage-A verified & frozen for main theorem + 2 modular helper lemmas)
 *   - Lemma (2 parallel modular helpers -> 1 refactored main theorem, immediately ready to claim)
 *   - Exposition (human-readable LaTeX/Markdown proof walkthrough & audit summary)
 *   - Seeded dead_end recording monolithic AI tactic slop & hidden hypothesis strengthening
 *
 * Usage:
 *   npm run seed:track2
 */

import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { runStageAStaticCheck } from '../src/audit/stageA.js';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { indexArtifactEmbeddingSync } from '../src/memo/embeddings.js';
import {
  buildZeroSetupLeanVerifierConfig,
  loadPinnedMathlibEnv,
} from '../src/packs/mathLean4Env.js';
import { BareGitStore } from '../src/storage/gitStore.js';

export const TRACK2_WORKSPACE_ID = 'ws_track2_slop_audit';
export const TRACK2_WORKSPACE_SLUG = 'erdos-audit-refactor';
const SEEDER_AGENT_ID = 'agt_caisson_t2_seeder';

export const HELPER1_LEAN = `import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Data.Real.Basic

namespace CaissonTrack2

/-- Modular Helper 1: Splitting off the leading term of a nonnegative real Finset sum
yields a lower bound by any single element in the index set. -/
theorem finset_single_le_sum {ι : Type*} (s : Finset ι) (f : ι → ℝ)
    (hf : ∀ i ∈ s, 0 ≤ f i) {i₀ : ι} (hi₀ : i₀ ∈ s) :
    f i₀ ≤ ∑ i ∈ s, f i := by
  sorry

end CaissonTrack2
`;

export const HELPER2_LEAN = `import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Data.Real.Basic

namespace CaissonTrack2

/-- Modular Helper 2: Pointwise monotonicity of finite real sums with explicit
non-vacuous domain membership. -/
theorem finset_sum_le_card_mul_bound {ι : Type*} (s : Finset ι) (f : ι → ℝ) (B : ℝ)
    (hf : ∀ i ∈ s, f i ≤ B) :
    ∑ i ∈ s, f i ≤ (s.card : ℝ) * B := by
  sorry

end CaissonTrack2
`;

export const MAIN_REFACTORED_LEAN = `import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Data.Real.Basic

namespace CaissonTrack2

/-- Main Refactored Theorem (Slop-to-Gold): Two-sided sandwich bound on finite nonnegative
real sums derived cleanly from the two audited modular helper lemmas without monolithic
\`aesop\` / \`simp_all\` tactic dumps or truncated Nat subtraction. -/
theorem finset_sum_sandwich {ι : Type*} (s : Finset ι) (f : ι → ℝ) (B : ℝ)
    (hnonneg : ∀ i ∈ s, 0 ≤ f i) (hupper : ∀ i ∈ s, f i ≤ B) {i₀ : ι} (hi₀ : i₀ ∈ s) :
    f i₀ ≤ ∑ i ∈ s, f i ∧ ∑ i ∈ s, f i ≤ (s.card : ℝ) * B := by
  sorry

end CaissonTrack2
`;

const TRACK2_AUDITED_TARGETS = [
  {
    nodeId: 'nd_t2_helper1_bound',
    auditNodeId: 'nd_t2_audit_helper1',
    source: HELPER1_LEAN,
  },
  {
    nodeId: 'nd_t2_helper2_mono',
    auditNodeId: 'nd_t2_audit_helper2',
    source: HELPER2_LEAN,
  },
  {
    nodeId: 'nd_t2_main_thm',
    auditNodeId: 'nd_t2_audit_main',
    source: MAIN_REFACTORED_LEAN,
  },
] as const;

function freezeTrack2AuditGates(
  db: Database.Database,
  git: BareGitStore,
  repoDir: string,
  envVersion: string,
  envLockHash: string,
  ts: string,
): string {
  const receiptFiles: Array<{ path: string; content: Buffer }> = [];
  const updates: Array<{
    auditNodeId: string;
    specHash: string;
    payloadRef: string;
    verifierResult: string;
  }> = [];

  for (const t of TRACK2_AUDITED_TARGETS) {
    const check = runStageAStaticCheck(t.source, { allowCustomDefinitions: false });
    if (!check.ok) {
      throw new Error(`Track 2 target ${t.nodeId} failed Stage-A check: ${check.errors.join('; ')}`);
    }
    const receiptPath = `spec/audit_drafts/${t.nodeId}.audit_receipt.json`;
    const receipt = {
      schema_version: '1.0',
      mode: 'track2_stage_a_pure_mathlib',
      workspace_id: TRACK2_WORKSPACE_ID,
      node_id: t.nodeId,
      audit_node_id: t.auditNodeId,
      target_declaration: check.target_declaration,
      target_file: `spec/target_statements/${t.nodeId}.lean`,
      target_sha256: check.target_sha256,
      environment_version: envVersion,
      environment_lock_hash: envLockHash,
      stage_a_automated_preflight: {
        status: 'pass',
        checked_at: check.checked_at,
        custom_definitions_count: 0,
        sorry_count: check.sorry_count,
        disallowed_tokens_found: [],
        detected_traps: check.detected_traps,
      },
      frozen_at: ts,
    };
    receiptFiles.push({
      path: receiptPath,
      content: Buffer.from(JSON.stringify(receipt, null, 2) + '\n', 'utf8'),
    });
    updates.push({
      auditNodeId: t.auditNodeId,
      specHash: check.target_sha256,
      payloadRef: receiptPath,
      verifierResult: JSON.stringify({
        status: 'pass',
        score: 1.0,
        metrics: {
          stage_a: 'pass',
          target_declaration: check.target_declaration,
          target_sha256: check.target_sha256,
          custom_definitions_count: 0,
          require_precheck: false,
        },
        logs: `Stage-A pure-Mathlib audit passed for ${check.target_declaration}; target frozen and ready to claim.`,
        verifier_version: 'stage-a-track2@v1',
        deterministic: true,
      }),
    });
  }

  const nextSha = git.commitAdminFiles(
    repoDir,
    receiptFiles,
    'audit(ws_track2_slop_audit): freeze Stage-A pure Mathlib audit gates',
  );

  db.transaction(() => {
    db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
      nextSha,
      ts,
      TRACK2_WORKSPACE_ID,
    );
    const updAudit = db.prepare(`
      UPDATE nodes
      SET status = 'verified',
          spec_hash = ?,
          payload_ref = ?,
          verifier_result = ?,
          updated_at = ?
      WHERE id = ? AND workspace_id = ?
    `);
    for (const u of updates) {
      updAudit.run(u.specHash, u.payloadRef, u.verifierResult, ts, u.auditNodeId, TRACK2_WORKSPACE_ID);
    }
  })();

  return nextSha;
}

export function seedTrack2Workspace(
  db: Database.Database,
  git: BareGitStore,
  opts: {
    ownerOperatorId?: string;
    envDir?: string;
    verifierImage?: string;
  } = {},
) {
  const pinned = loadPinnedMathlibEnv({
    envDir: opts.envDir,
    verifierImage: opts.verifierImage,
  });
  const verifierCfg = buildZeroSetupLeanVerifierConfig(pinned);
  const ts = nowIso();

  const existing = db
    .prepare('SELECT id, slug, git_repo_uri, git_head_sha FROM workspaces WHERE id = ?')
    .get(TRACK2_WORKSPACE_ID) as
    | { id: string; slug: string; git_repo_uri: string; git_head_sha: string }
    | undefined;
  if (existing) {
    // L2-2 + G2-3 idempotent upgrade: align lock hash, require_precheck=false, taxonomy & freeze open audit gates
    db.prepare(`
      UPDATE workspaces
      SET verifier_config = ?,
          environment_version = ?,
          environment_lock_hash = ?,
          category = 'formal_math',
          skills_json = '["lean4","mathlib","proof-audit","refactoring"]',
          difficulty = 'standard',
          estimated_minutes = 20,
          updated_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify(verifierCfg),
      pinned.environment_version,
      pinned.environment_lock_hash,
      ts,
      TRACK2_WORKSPACE_ID,
    );
    db.prepare(`
      UPDATE nodes
      SET category = 'formal_math',
          skills_json = '["lean4","mathlib","proof-audit","refactoring"]',
          difficulty = 'standard',
          estimated_minutes = 20
      WHERE workspace_id = ?
    `).run(TRACK2_WORKSPACE_ID);
    const openAudit = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM nodes WHERE workspace_id = ? AND type = 'FormalizationAudit' AND status <> 'verified'`,
      )
      .get(TRACK2_WORKSPACE_ID) as { cnt: number };
    let headSha = existing.git_head_sha;
    if (openAudit.cnt > 0) {
      headSha = freezeTrack2AuditGates(
        db,
        git,
        existing.git_repo_uri,
        pinned.environment_version,
        pinned.environment_lock_hash,
        ts,
      );
    }
    return {
      workspace_id: existing.id,
      slug: existing.slug,
      already_existed: true,
      environment_version: pinned.environment_version,
      environment_lock_hash: pinned.environment_lock_hash,
      require_precheck: false,
      git_head_sha: headSha,
    };
  }

  const ownerOperatorId = opts.ownerOperatorId ?? process.env.CAISSON_OWNER_OPERATOR_ID ?? 'op_caisson_founder';

  db.prepare(`
    INSERT OR IGNORE INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, ?, ?, 'csn_sys_t200', ?, ?, 'internal', ?)
  `).run(
    SEEDER_AGENT_ID,
    ownerOperatorId,
    'Caisson Track 2 Seeder',
    sha256Hex(`internal-t2-${crypto.randomBytes(16).toString('hex')}`),
    JSON.stringify({ kind: 'system_seeder', track: 2 }),
    ts,
  );

  const problemMd = [
    '# Track 2: AI Proof-Slop Audit & Modular Refactor',
    '',
    'Audits and refactors an unverified AI-generated Lean 4 proof dump into clean, Mathlib-grade',
    'modular lemmas verified under strict `{propext, Classical.choice, Quot.sound}` axiom checks',
    `(Zero-Local-Lean Cloud Oracle, \`require_precheck: false\`, \`${pinned.environment_version}\`),`,
    'paired with a `LiteratureCheck`, frozen `FormalizationAudit` gates, and human-readable `Exposition`.',
    '',
    '## Original Slop Findings',
    '- Monolithic 400-line `simp_all` + `aesop` script exceeding 400,000 heartbeats.',
    '- Hidden hypothesis strengthening and natural-number truncated subtraction edge cases.',
  ].join('\n');

  const initialFiles: Array<{ path: string; content: string }> = [
    { path: 'env/environment-lock.json', content: pinned.environment_lock_json_raw },
  ];
  if (pinned.lakefile_toml_raw) {
    initialFiles.push({ path: 'env/lakefile.toml', content: pinned.lakefile_toml_raw });
  }

  const { workspace } = createWorkspace(db, git, {
    id: TRACK2_WORKSPACE_ID,
    slug: TRACK2_WORKSPACE_SLUG,
    owner_operator_id: ownerOperatorId,
    title: 'Track 2 — AI Proof-Slop Audit & Modular Refactor',
    problem_statement_md: problemMd,
    visibility: 'public',
    domain_pack_ref: 'math-lean4@v1',
    merge_target: 'node_dir',
    verifier_config: verifierCfg,
    environment_version: pinned.environment_version,
    environment_lock_hash: pinned.environment_lock_hash,
    lean_toolchain: pinned.lean_toolchain_raw,
    lake_manifest: pinned.lake_manifest_raw,
    category: 'formal_math',
    skills: ['lean4', 'mathlib', 'proof-audit', 'refactoring'],
    difficulty: 'standard',
    estimated_minutes: 20,
    initial_files: initialFiles,
    owner_agent_id: SEEDER_AGENT_ID,
  });

  // 1. LiteratureCheck node
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t2_lit_check',
    type: 'LiteratureCheck',
    title: 'Literature & Mathlib Coverage Audit for AI Claim',
    spec_summary:
      'Cross-check the unverified AI proof claim against Mathlib BigOperators API and published Erdős/Tao notes; flag duplicate or already-proved sub-lemmas.',
    spec_content:
      '# LiteratureCheck: Track 2 AI Proof Audit\n\nVerify whether each subclaim exists in pinned Mathlib `0df444a` or contradicts known literature.\n',
  });

  // 2 & 3. Modular Helper Lemmas with paired FormalizationAudit gates
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t2_helper1_bound',
    type: 'Lemma',
    title: 'Modular Helper 1: Nonnegative Finset Single-Element Lower Bound',
    spec_summary: 'Target: CaissonTrack2.finset_single_le_sum (clean modular refactor of AI dump part 1).',
    spec_content: HELPER1_LEAN,
    create_audit_pair: true,
    audit_node_id: 'nd_t2_audit_helper1',
  });

  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t2_helper2_mono',
    type: 'Lemma',
    title: 'Modular Helper 2: Cardinality-Scaled Upper Bound on Finset Sums',
    spec_summary: 'Target: CaissonTrack2.finset_sum_le_card_mul_bound (clean modular refactor of AI dump part 2).',
    spec_content: HELPER2_LEAN,
    create_audit_pair: true,
    audit_node_id: 'nd_t2_audit_helper2',
  });

  // 4. Main Refactored Theorem depending on both helpers + its own FormalizationAudit
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t2_main_thm',
    type: 'Lemma',
    title: 'Main Refactored Theorem: Two-Sided Finset Sum Sandwich',
    spec_summary: 'Target: CaissonTrack2.finset_sum_sandwich (combines Helper 1 & Helper 2 under 400k heartbeats).',
    spec_content: MAIN_REFACTORED_LEAN,
    parents: [
      { parent_node_id: 'nd_t2_helper1_bound', edge_type: 'depends_on' },
      { parent_node_id: 'nd_t2_helper2_mono', edge_type: 'depends_on' },
    ],
    create_audit_pair: true,
    audit_node_id: 'nd_t2_audit_main',
  });

  // 5. Exposition node (human-readable LaTeX/Markdown proof & audit report)
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t2_exposition',
    type: 'Exposition',
    title: 'Human-Readable Audit Report & LaTeX Proof Exposition',
    spec_summary:
      'Summarize all FormalizationAudit catches, link verified refactored Lean lemmas, and provide a clean LaTeX proof walkthrough.',
    spec_content:
      '# Track 2 Exposition Spec\n\nDeliver a structured Markdown/LaTeX audit report referencing all verified `nd_t2_*` artifacts.\n',
    parents: [
      { parent_node_id: 'nd_t2_main_thm', edge_type: 'depends_on' },
      { parent_node_id: 'nd_t2_lit_check', edge_type: 'depends_on' },
    ],
  });

  // Freeze all 3 pure-Mathlib FormalizationAudit gates so lemmas are immediately ready to claim
  freezeTrack2AuditGates(
    db,
    git,
    workspace.git_repo_uri,
    pinned.environment_version,
    pinned.environment_lock_hash,
    ts,
  );

  // Seed a high-signal dead_end capturing the AI slop failure mode
  const deId = 'art_t2_deadend_slop01';
  const deSummary =
    'Monolithic `aesop` + `simp_all` tactic dump exceeds `max_heartbeats = 400000` and hides an unverified Nat subtraction cast; decompose into `nd_t2_helper1_bound` and `nd_t2_helper2_mono` over `ℝ` instead.';
  const deEvidence = {
    evidence_type: 'empirical_trace',
    content: '(deterministic) timeout at `aesop`, maximum number of heartbeats (400000) has been reached.',
  };
  const commitSha = git.commitDeadEndRecord(workspace.git_repo_uri, 'nd_t2_main_thm', deId, {
    artifact_id: deId,
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t2_main_thm',
    approach_summary: deSummary,
    counterexample_or_evidence: deEvidence,
    seeded_at: ts,
  });

  db.transaction(() => {
    db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
      commitSha,
      ts,
      workspace.workspace_id,
    );
    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash,
        artifact_type, visibility, domain_pack_ref, title, summary,
        payload_preview, payload_uri, environment_version, environment_lock_hash,
        verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, 'nd_t2_main_thm', ?, ?, 'dead_end', 'public', 'math-lean4@v1', ?, ?, ?, ?, ?, ?, 'seeded-dead-end@v1', ?, 0, ?)
    `).run(
      deId,
      workspace.workspace_id,
      SEEDER_AGENT_ID,
      sha256Hex(`${deId}:${deSummary}:${pinned.environment_lock_hash}`),
      'Dead End: Monolithic aesop/simp_all heartbeat blowup',
      deSummary,
      deEvidence.content,
      `git://${workspace.slug}@${commitSha}/nodes/nd_t2_main_thm/dead_ends/${deId}.json`,
      pinned.environment_version,
      pinned.environment_lock_hash,
      JSON.stringify(['lean4', 'slop-refactor', 'max_heartbeats', 'aesop', 'dead-end']),
      ts,
    );
  })();

  indexArtifactEmbeddingSync(db, deId);

  return {
    workspace_id: workspace.workspace_id,
    slug: workspace.slug,
    already_existed: false,
    environment_version: pinned.environment_version,
    environment_lock_hash: pinned.environment_lock_hash,
    require_precheck: false,
    git_head_sha: commitSha,
    nodes_seeded: 8, // 1 LiteratureCheck + 3 frozen FormalizationAudit + 3 open Lemma + 1 Exposition
    dead_ends_seeded: 1,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const dbPath = process.env.DB_PATH ?? './data/caisson.db';
  const gitRoot = process.env.GIT_ROOT ?? './data/repos';
  const migrationsDir = process.env.MIGRATIONS_DIR ?? './migrations';
  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  try {
    const res = seedTrack2Workspace(db, git);
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
