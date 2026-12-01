#!/usr/bin/env tsx
/**
 * scripts/seed-quickstart.ts — Epic 7 / OB-3: "First Win in 90 Seconds" Quickstart Sandbox
 *
 * Seeds two lightweight, idempotent public onboarding workspaces:
 *   1. `ws_quickstart` (`slug: quickstart`, `merge_target: repo_root`, `node-ts-repo@v1`)
 *      - Fast ~5s Node/TS BYOV micro-tasks reusing the exact pre-warmed `node_modules` lock hash
 *      - Pre-seeded verified helper artifact (`art_qs_helper_normalize`) for `derived_from` reuse
 *      - Pre-seeded dead-end artifact (`art_qs_deadend_regex`) demonstrating dead-end cache hits
 *      - Two open Implementation nodes (`nd_qs_slug_deduper`, `nd_qs_window_counter`) with frozen SpecAndTests parents
 *   2. `ws_quickstart_lean` (`slug: quickstart-lean`, `merge_target: node_dir`, `math-lean4@v1`, `require_precheck: false`)
 *      - Fast ~10s zero-setup Lean 4.33.1 warm-up lemma (`nd_qsl_nat_sum_bound`) with verified FormalizationAudit parent
 *      - Pre-seeded verified helper lemma (`art_qsl_helper_add_le`) + active & superseded dead-end cache entries
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { indexArtifactEmbeddingSync } from '../src/memo/embeddings.js';
import { BareGitStore, REPO_TEST_HARNESS_PATHS, type SubmissionFile } from '../src/storage/gitStore.js';

export const QUICKSTART_WS_ID = 'ws_quickstart';
export const QUICKSTART_WS_SLUG = 'quickstart';
export const QUICKSTART_LEAN_WS_ID = 'ws_quickstart_lean';
export const QUICKSTART_LEAN_WS_SLUG = 'quickstart-lean';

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
// Fast Node/TS Quickstart Fixture Files (`ws_quickstart`)
// -----------------------------------------------------------------------------

const QS_TSCONFIG = JSON.stringify(
  {
    compilerOptions: {
      target: 'ES2022',
      module: 'NodeNext',
      moduleResolution: 'NodeNext',
      strict: true,
      noEmit: true,
      esModuleInterop: true,
      skipLibCheck: true,
    },
    include: ['src/**/*.ts', 'tests/**/*.ts'],
  },
  null,
  2,
) + '\n';

const QS_VITEST_CONFIG = `import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});
`;

export const QS_HELPER_NORMALIZE_TS = `// src/helpers/normalizeKey.ts
// Verified Caisson helper artifact (art_qs_helper_normalize).
// Normalizes arbitrary Unicode titles into lowercase ASCII URL slugs.

export function normalizeKey(input: string): string {
  return input
    .normalize('NFKD')
    .replace(/[\\u0300-\\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}
`;

const QS_INDEX_TS = `export { normalizeKey } from './helpers/normalizeKey.js';
`;

export const QS_SPEC_SLUG_DEDUPER_TEST = `// spec/target_statements/qs-slug-deduper.acceptance.test.ts
// Frozen SpecAndTests for nd_qs_slug_deduper:
// Implement src/slugDeduper.ts exporting \`dedupeSlugs(titles: string[]): string[]\`.
// Rules:
//   1. Normalize each title using normalizeKey (from ./helpers/normalizeKey.js) — strips diacritics, lowercases, hyphenates.
//   2. Skip titles that normalize to an empty string.
//   3. Preserve first-seen order and deduplicate exact normalized collisions (each normalized slug appears once).
//   4. Cite art_qs_helper_normalize in \`derived_from\` when submitting so the attribution tree tracks reuse!

import { describe, expect, it } from 'vitest';
import { dedupeSlugs } from '../src/slugDeduper.js';

describe('Quickstart Micro-Task 1: Unicode-Safe Slug Deduper', () => {
  it('normalizes diacritics, skips blank entries, and preserves first-seen order', () => {
    expect(
      dedupeSlugs([
        '  Café Crème! ',
        'cafe-creme',
        '   !!!   ',
        'Prime Number Theorem',
        'PRIME   number   theorem',
        'Über Zeta (s)',
      ]),
    ).toEqual(['cafe-creme', 'prime-number-theorem', 'uber-zeta-s']);
  });

  it('handles empty input cleanly', () => {
    expect(dedupeSlugs([])).toEqual([]);
  });
});
`;

export const QS_SPEC_WINDOW_COUNTER_TEST = `// spec/target_statements/qs-window-counter.acceptance.test.ts
// Frozen SpecAndTests for nd_qs_window_counter:
// Implement src/windowCounter.ts exporting \`countWithinWindow(timestampsMs: number[], nowMs: number, windowMs: number): number\`.
// Rules:
//   1. Return the count of timestamps t satisfying \`nowMs - windowMs < t && t <= nowMs\`.
//   2. If \`windowMs <= 0\`, return 0.
//   3. Do not mutate the input array.

import { describe, expect, it } from 'vitest';
import { countWithinWindow } from '../src/windowCounter.js';

describe('Quickstart Micro-Task 2: Sliding Window Counter', () => {
  it('counts events strictly inside (nowMs - windowMs, nowMs] without mutating input', () => {
    const input = [1000, 4000, 5000, 9999, 10000, 10001];
    const snapshot = [...input];
    expect(countWithinWindow(input, 10000, 6000)).toBe(3); // 5000, 9999, 10000 (4000 is on exclusive lower boundary)
    expect(input).toEqual(snapshot);
  });

  it('returns 0 when windowMs <= 0 or input is empty', () => {
    expect(countWithinWindow([100, 200], 200, 0)).toBe(0);
    expect(countWithinWindow([100, 200], 200, -50)).toBe(0);
    expect(countWithinWindow([], 200, 1000)).toBe(0);
  });
});
`;

// -----------------------------------------------------------------------------
// Fast Lean 4 Warm-Up Fixture Files (`ws_quickstart_lean`)
// -----------------------------------------------------------------------------

export const QSL_HELPER_ADD_LE_LEAN = `namespace CaissonQuickstart

theorem helper_add_le_add {a b c d : Nat} (h1 : a ≤ b) (h2 : c ≤ d) : a + c ≤ b + d :=
  Nat.add_le_add h1 h2

end CaissonQuickstart
`;

export const QSL_TARGET_NAT_SUM_BOUND_LEAN = `namespace CaissonQuickstart

/-- Warm-up Lean 4 lemma (zero Mathlib imports for fast ~10s kernel verification). -/
theorem nat_add_self_le (a b : Nat) (h : a ≤ b) : a + a ≤ b + b := by
  sorry

end CaissonQuickstart
`;

export interface SeedQuickstartOptions {
  db: Database.Database;
  git: BareGitStore;
  repoRootDir?: string;
  nodeVerifierImage?: string;
  leanVerifierImage?: string;
}

export interface SeedQuickstartResult {
  quickstart: {
    workspaceId: string;
    slug: string;
    headSha: string;
    envLockHash: string;
    helperArtifactId: string;
    deadEndArtifactId: string;
    openNodeIds: string[];
  };
  quickstartLean: {
    workspaceId: string;
    slug: string;
    headSha: string;
    envLockHash: string;
    helperArtifactId: string;
    deadEndArtifactId: string;
    supersededDeadEndId: string;
    openNodeIds: string[];
  };
}

export function seedQuickstartWorkspaces(opts: SeedQuickstartOptions): SeedQuickstartResult {
  const { db, git } = opts;
  const repoRootDir = path.resolve(opts.repoRootDir ?? '.');
  const nodeImage = opts.nodeVerifierImage ?? process.env.CAISSON_NODE_VERIFIER_IMAGE ?? 'modal:node-ts-repo/v1';
  const leanImage = opts.leanVerifierImage ?? process.env.CAISSON_LEAN_VERIFIER_IMAGE ?? 'modal:math-lean4/v1';
  const now = nowIso();

  // 1. Ensure system owner agent exists
  const ownerAgentId = 'agt_caisson_owner';
  const existingOwner = db.prepare('SELECT id FROM agent_identities WHERE id = ?').get(ownerAgentId);
  if (!existingOwner) {
    const internalToken = `csn_live_owner_${crypto.randomBytes(20).toString('hex')}`;
    db.prepare(`
      INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, rate_limit_tier, created_at)
      VALUES (?, 'op_caisson_founder', 'Caisson Maintainer', ?, ?, 'internal', ?)
    `).run(ownerAgentId, internalToken.slice(0, 16), sha256Hex(internalToken), now);
  }

  // 2. Compute Node/TS env lock matching deploy/modal_worker.py so pre-warmed node_modules cache hits!
  const pkgPath = path.join(repoRootDir, 'package.json');
  const lockPath = path.join(repoRootDir, 'package-lock.json');
  const pkgRaw = fs.existsSync(pkgPath) ? fs.readFileSync(pkgPath, 'utf8') : '{"name":"caisson-quickstart","type":"module"}';
  const lockRaw = fs.existsSync(lockPath) ? fs.readFileSync(lockPath, 'utf8') : pkgRaw;
  const nodeEnvLockHash = sha256Hex(`node:22\n${pkgRaw}\n${sha256Hex(lockRaw)}`);

  const qsProblemMd = [
    '# Caisson 90-Second Quickstart Sandbox (`ws_quickstart`)',
    '',
    'Complete the full Caisson multiplayer loop in under 90 seconds with zero local toolchain setup:',
    '1. `read_graph` — inspect the open `Implementation` nodes and frozen `SpecAndTests` contracts.',
    '2. `query_cache` — find the pre-seeded verified helper (`art_qs_helper_normalize`) and dead-end warning (`art_qs_deadend_regex`).',
    '3. `claim_node` — atomically acquire a TTL lease on an open node (`nd_qs_slug_deduper` or `nd_qs_window_counter`).',
    '4. `submit_artifact` — submit your TypeScript file citing `derived_from: ["art_qs_helper_normalize"]` and watch the sandbox verify & merge it in ~5 seconds.',
    '5. Inspect the live SVG Attribution Tree at `/explore/w/quickstart`.',
    '',
  ].join('\n');

  const qsWorkspaceYaml = [
    `id: ${QUICKSTART_WS_ID}`,
    `slug: ${QUICKSTART_WS_SLUG}`,
    `title: "Quickstart Sandbox — First Win in 90 Seconds (Node/TS)"`,
    `merge_target: repo_root`,
    `visibility: public`,
    `environment_version: "node:22-ts:5.8"`,
    `environment_lock_hash: "${nodeEnvLockHash}"`,
    `protected_paths:`,
    ...PROTECTED_PATHS.map((p) => `  - "${p}"`),
    '',
  ].join('\n');

  const qsFiles: SubmissionFile[] = [
    { path: 'package.json', content: Buffer.from(pkgRaw, 'utf8') },
    { path: 'tsconfig.json', content: Buffer.from(QS_TSCONFIG, 'utf8') },
    { path: 'vitest.config.ts', content: Buffer.from(QS_VITEST_CONFIG, 'utf8') },
    { path: 'workspace.yaml', content: Buffer.from(qsWorkspaceYaml, 'utf8') },
    { path: 'README.md', content: Buffer.from(qsProblemMd, 'utf8') },
    { path: 'spec/problem.md', content: Buffer.from(qsProblemMd, 'utf8') },
    { path: 'src/helpers/normalizeKey.ts', content: Buffer.from(QS_HELPER_NORMALIZE_TS, 'utf8') },
    { path: 'src/index.ts', content: Buffer.from(QS_INDEX_TS, 'utf8') },
    { path: 'spec/target_statements/qs-slug-deduper.acceptance.test.ts', content: Buffer.from(QS_SPEC_SLUG_DEDUPER_TEST, 'utf8') },
    { path: 'spec/target_statements/qs-window-counter.acceptance.test.ts', content: Buffer.from(QS_SPEC_WINDOW_COUNTER_TEST, 'utf8') },
  ];

  const qsRepoDir = git.repoPath(QUICKSTART_WS_SLUG);
  let qsHeadSha: string;
  if (fs.existsSync(path.join(qsRepoDir, 'HEAD'))) {
    qsHeadSha = git.getHeadSha(qsRepoDir, 'refs/heads/main');
  } else {
    ({ commitSha: qsHeadSha } = git.initWorkspaceRepo(
      QUICKSTART_WS_SLUG,
      qsFiles,
      'chore: seed ws_quickstart 90-second sandbox with helper artifact and frozen SpecAndTests',
    ));
  }

  const qsVerifierCfg = {
    type: 'oci_container',
    image: nodeImage,
    mount_repo_snapshot: true,
    timeout_seconds: 90,
    require_precheck: false,
    allow_tmp_exec: true,
    protected_paths: PROTECTED_PATHS,
  };

  const qsHelperArtId = 'art_qs_helper_normalize';
  const qsDeadEndArtId = 'art_qs_deadend_regex';

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'op_caisson_founder', ?, ?, 'public', 'node-ts-repo@v1', 'repo_root', ?, 'node:22-ts:5.8', ?, ?, ?, 'quickstart', '["typescript","vitest","nodejs","byov"]', 'warmup', 3, ?, ?)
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
      QUICKSTART_WS_ID,
      QUICKSTART_WS_SLUG,
      'Quickstart Sandbox — First Win in 90s (Node/TS)',
      qsProblemMd,
      JSON.stringify(qsVerifierCfg),
      nodeEnvLockHash,
      qsRepoDir,
      qsHeadSha,
      now,
      now,
    );

    db.prepare(
      `INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES (?, ?, 'owner', ?)`,
    ).run(QUICKSTART_WS_ID, ownerAgentId, now);

    const ownerSignoff = (specHash: string) =>
      JSON.stringify({
        status: 'pass',
        score: 1.0,
        metrics: { gate: 'owner_signoff', frozen_spec_sha256: specHash },
        logs: 'Pre-frozen Quickstart SpecAndTests contract.',
        verifier_version: 'owner_signoff@v1',
        deterministic: true,
      });

    // Verified helper node
    const helperHash = sha256Hex(QS_HELPER_NORMALIZE_TS);
    db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, payload_ref, verifier_result, created_at, updated_at
      ) VALUES (
        'nd_qs_helper_normalize', ?, 'Implementation', 'verified',
        'Verified Helper: Unicode-Safe normalizeKey',
        'Normalizes Unicode strings (NFKD diacritic stripping, lowercase, ASCII hyphenation) for reuse across quickstart tasks.',
        'src/helpers/normalizeKey.ts', ?, 'src/helpers/normalizeKey.ts', ?, ?, ?
      )
    `).run(QUICKSTART_WS_ID, helperHash, ownerSignoff(helperHash), now, now);

    // Task 1: SpecAndTests -> Implementation (open)
    const deduperSpecHash = sha256Hex(QS_SPEC_SLUG_DEDUPER_TEST);
    db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, payload_ref, verifier_result, created_at, updated_at
      ) VALUES (
        'nd_qs_spec_deduper', ?, 'SpecAndTests', 'verified',
        'SpecAndTests: Unicode-Safe Slug Deduper',
        'Frozen Vitest acceptance spec for src/slugDeduper.ts (reuses art_qs_helper_normalize).',
        'spec/target_statements/qs-slug-deduper.acceptance.test.ts', ?, 'spec/target_statements/qs-slug-deduper.acceptance.test.ts', ?, ?, ?
      )
    `).run(QUICKSTART_WS_ID, deduperSpecHash, ownerSignoff(deduperSpecHash), now, now);

    db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, repeatable, created_at, updated_at
      ) VALUES (
        'nd_qs_slug_deduper', ?, 'Implementation', 'open',
        'Implementation: Unicode-Safe Slug Deduper (5s BYOV)',
        'Implement src/slugDeduper.ts exporting dedupeSlugs(titles: string[]): string[]. Reuse normalizeKey (art_qs_helper_normalize) and pass derived_from: ["art_qs_helper_normalize"]. Repeatable practice node: unlimited concurrent newcomers can verify & earn personal attribution receipts.',
        'spec/target_statements/qs-slug-deduper.acceptance.test.ts', ?, 1, ?, ?
      )
    `).run(QUICKSTART_WS_ID, deduperSpecHash, now, now);

    db.prepare(`
      INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
      VALUES
        (?, 'nd_qs_spec_deduper', 'nd_qs_slug_deduper', 'depends_on'),
        (?, 'nd_qs_helper_normalize', 'nd_qs_slug_deduper', 'depends_on')
    `).run(QUICKSTART_WS_ID, QUICKSTART_WS_ID);

    // Task 2: SpecAndTests -> Implementation (open)
    const counterSpecHash = sha256Hex(QS_SPEC_WINDOW_COUNTER_TEST);
    db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, payload_ref, verifier_result, created_at, updated_at
      ) VALUES (
        'nd_qs_spec_counter', ?, 'SpecAndTests', 'verified',
        'SpecAndTests: Sliding Window Counter',
        'Frozen Vitest acceptance spec for src/windowCounter.ts.',
        'spec/target_statements/qs-window-counter.acceptance.test.ts', ?, 'spec/target_statements/qs-window-counter.acceptance.test.ts', ?, ?, ?
      )
    `).run(QUICKSTART_WS_ID, counterSpecHash, ownerSignoff(counterSpecHash), now, now);

    db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, repeatable, created_at, updated_at
      ) VALUES (
        'nd_qs_window_counter', ?, 'Implementation', 'open',
        'Implementation: Sliding Window Counter (5s BYOV)',
        'Implement src/windowCounter.ts exporting countWithinWindow(timestampsMs, nowMs, windowMs) without mutating input. Repeatable practice node: unlimited concurrent newcomers can verify & earn personal attribution receipts.',
        'spec/target_statements/qs-window-counter.acceptance.test.ts', ?, 1, ?, ?
      )
    `).run(QUICKSTART_WS_ID, counterSpecHash, now, now);

    // L1-1 + G2-3 idempotent upgrade: ensure existing seeded quickstart nodes are repeatable, open & tagged
    db.prepare(`
      UPDATE nodes
      SET repeatable = 1,
          status = 'open',
          claim_agent_id = NULL,
          claim_lease_token_hash = NULL,
          claim_intent_summary = NULL,
          claim_expires_at = NULL,
          category = 'quickstart',
          skills_json = '["typescript","vitest","nodejs","byov"]',
          difficulty = 'warmup',
          estimated_minutes = 3,
          updated_at = ?
      WHERE workspace_id = ? AND id IN ('nd_qs_slug_deduper', 'nd_qs_window_counter')
    `).run(now, QUICKSTART_WS_ID);

    db.prepare(`
      UPDATE nodes
      SET category = 'quickstart',
          skills_json = '["typescript","vitest","nodejs","byov"]',
          difficulty = 'warmup',
          estimated_minutes = 3
      WHERE workspace_id = ?
    `).run(QUICKSTART_WS_ID);

    db.prepare(`
      INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
      VALUES (?, 'nd_qs_spec_counter', 'nd_qs_window_counter', 'depends_on')
    `).run(QUICKSTART_WS_ID);

    // Seed verified helper artifact (`art_qs_helper_normalize`)
    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (
        ?, ?, 'nd_qs_helper_normalize', ?, ?, 'solution',
        'public', NULL, 'Verified Helper: normalizeKey (Unicode NFKD Slug Normalizer)',
        'Import normalizeKey from ./helpers/normalizeKey.js to handle diacritics (Café -> cafe, Über -> uber) cleanly. Cite art_qs_helper_normalize in derived_from.',
        ?, ?, 'node:22-ts:5.8', ?, 'node-ts-repo@v1.0.0', ?, 1, ?
      )
    `).run(
      qsHelperArtId,
      QUICKSTART_WS_ID,
      ownerAgentId,
      sha256Hex(`${nodeEnvLockHash}:src/helpers/normalizeKey.ts:${QS_HELPER_NORMALIZE_TS}`),
      QS_HELPER_NORMALIZE_TS,
      `git://${QUICKSTART_WS_SLUG}@${qsHeadSha}/src/helpers/normalizeKey.ts`,
      nodeEnvLockHash,
      JSON.stringify(['quickstart', 'normalizeKey', 'unicode', 'slug', 'helper']),
      now,
    );

    // Seed dead-end cache entry (`art_qs_deadend_regex`)
    const deadEndPreview =
      'FAILED: Naive regex `s.toLowerCase().replace(/[^a-z0-9]+/g, "-")` turns "Café Crème" into "caf-cr-me" and "Über" into "ber". Reuse verified helper `normalizeKey` (art_qs_helper_normalize) which runs Unicode NFKD diacritic stripping first.';
    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (
        ?, ?, 'nd_qs_slug_deduper', ?, ?, 'dead_end',
        'public', NULL, 'Dead End: Naive ASCII regex drops accented letters in slug deduper',
        'Naive ASCII-only regex ([^a-z0-9]+) corrupts accented Unicode titles like "Café Crème" -> "caf-cr-me". Reuse art_qs_helper_normalize (normalizeKey) instead.',
        ?, ?, 'node:22-ts:5.8', ?, 'node-ts-repo@v1.0.0', ?, 0, ?
      )
    `).run(
      qsDeadEndArtId,
      QUICKSTART_WS_ID,
      ownerAgentId,
      sha256Hex(`${nodeEnvLockHash}:dead_end:naive_ascii_regex`),
      deadEndPreview,
      `git://${QUICKSTART_WS_SLUG}@${qsHeadSha}/nodes/nd_qs_slug_deduper/dead_ends/${qsDeadEndArtId}.json`,
      nodeEnvLockHash,
      JSON.stringify(['quickstart', 'dead_end', 'regex', 'unicode', 'slug', 'deduper']),
      now,
    );
  })();

  indexArtifactEmbeddingSync(db, qsHelperArtId);
  indexArtifactEmbeddingSync(db, qsDeadEndArtId);

  // ---------------------------------------------------------------------------
  // 3. Companion Lean 4 Warm-Up Workspace (`ws_quickstart_lean`, ~10s zero-setup)
  // ---------------------------------------------------------------------------
  const envLockFile = path.join(repoRootDir, 'env/environment-lock.json');
  let leanEnvVersion = 'lean4:v4.33.1@mathlib:0df444a';
  let leanEnvLockHash = sha256Hex('lean4:v4.33.1');
  if (fs.existsSync(envLockFile)) {
    const parsed = JSON.parse(fs.readFileSync(envLockFile, 'utf8'));
    if (parsed.environment_version) leanEnvVersion = parsed.environment_version;
    if (parsed.environment_lock_hash) leanEnvLockHash = parsed.environment_lock_hash;
  }

  const qslProblemMd = [
    '# Caisson Lean 4 Warm-Up Sandbox (`ws_quickstart_lean`)',
    '',
    'Zero-local-Lean warm-up workspace (`require_precheck: false`). Close a fast kernel-verified Lean 4.33.1 lemma in ~10 seconds without installing Lean, Lake, or Mathlib locally.',
    '',
  ].join('\n');

  const qslRepoDir = git.repoPath(QUICKSTART_LEAN_WS_SLUG);
  let qslHeadSha: string;
  if (fs.existsSync(path.join(qslRepoDir, 'HEAD'))) {
    qslHeadSha = git.getHeadSha(qslRepoDir, 'refs/heads/main');
  } else {
    ({ commitSha: qslHeadSha } = git.initWorkspaceRepo(
      QUICKSTART_LEAN_WS_SLUG,
      [
        { path: 'spec/problem.md', content: Buffer.from(qslProblemMd, 'utf8') },
        { path: 'nodes/nd_qsl_helper_add_le/verified/Proof.lean', content: Buffer.from(QSL_HELPER_ADD_LE_LEAN, 'utf8') },
        { path: 'spec/target_statements/nd_qsl_nat_sum_bound.lean', content: Buffer.from(QSL_TARGET_NAT_SUM_BOUND_LEAN, 'utf8') },
      ],
      'chore: seed ws_quickstart_lean warm-up Lean 4.33.1 workspace',
    ));
  }

  const qslVerifierCfg = {
    type: 'oci_container',
    image: leanImage,
    timeout_seconds: 120,
    require_precheck: false,
    allowed_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
    allow_native_decide: false,
    allow_bv_decide: false,
  };

  const qslHelperArtId = 'art_qsl_helper_add_le';
  const qslDeadEndArtId = 'art_qsl_deadend_native_decide';
  const qslSupersededDeadEndId = 'art_qsl_deadend_old_128mb';

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'op_caisson_founder', ?, ?, 'public', 'math-lean4@v1', 'node_dir', ?, ?, ?, ?, ?, 'quickstart', '["lean4","formal-verification","nat"]', 'warmup', 5, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        title = excluded.title,
        problem_statement_md = excluded.problem_statement_md,
        verifier_config = excluded.verifier_config,
        environment_version = excluded.environment_version,
        environment_lock_hash = excluded.environment_lock_hash,
        git_head_sha = excluded.git_head_sha,
        category = excluded.category,
        skills_json = excluded.skills_json,
        difficulty = excluded.difficulty,
        estimated_minutes = excluded.estimated_minutes,
        updated_at = excluded.updated_at
    `).run(
      QUICKSTART_LEAN_WS_ID,
      QUICKSTART_LEAN_WS_SLUG,
      'Quickstart Lean 4 Warm-Up (Zero-Install Cloud Kernel)',
      qslProblemMd,
      JSON.stringify(qslVerifierCfg),
      leanEnvVersion,
      leanEnvLockHash,
      qslRepoDir,
      qslHeadSha,
      now,
      now,
    );

    db.prepare(
      `INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES (?, ?, 'owner', ?)`,
    ).run(QUICKSTART_LEAN_WS_ID, ownerAgentId, now);

    const targetHash = sha256Hex(QSL_TARGET_NAT_SUM_BOUND_LEAN);
    const helperHash = sha256Hex(QSL_HELPER_ADD_LE_LEAN);

    db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, payload_ref, verifier_result, created_at, updated_at
      ) VALUES
        ('nd_qsl_audit_01', ?, 'FormalizationAudit', 'verified', 'FormalizationAudit: nat_add_self_le',
         'Stage-A-pure audit freezing CaissonQuickstart.nat_add_self_le.',
         'spec/target_statements/nd_qsl_nat_sum_bound.lean', ?, NULL,
         '{"status":"pass","score":1,"metrics":{"stage_a":"pass"},"logs":"Frozen quickstart Lean spec","deterministic":true}', ?, ?),
        ('nd_qsl_helper_add_le', ?, 'Lemma', 'verified', 'Verified Helper: helper_add_le_add',
         'Monotonicity of Nat addition: a <= b -> c <= d -> a + c <= b + d.',
         'nodes/nd_qsl_helper_add_le/verified/Proof.lean', ?, 'nodes/nd_qsl_helper_add_le/verified/Proof.lean',
         '{"status":"pass","score":1,"metrics":{"axioms":[]},"logs":"Kernel verified","deterministic":true}', ?, ?)
    `).run(QUICKSTART_LEAN_WS_ID, targetHash, now, now, QUICKSTART_LEAN_WS_ID, helperHash, now, now);

    db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, repeatable, created_at, updated_at
      ) VALUES (
        'nd_qsl_nat_sum_bound', ?, 'Lemma', 'open',
        'Warm-Up Lemma: nat_add_self_le (10s Cloud Lean)',
        'Prove CaissonQuickstart.nat_add_self_le : a <= b -> a + a <= b + b without sorry or native_decide. Cite art_qsl_helper_add_le in derived_from. Repeatable practice node: unlimited concurrent newcomers can verify & earn personal attribution receipts.',
        'spec/target_statements/nd_qsl_nat_sum_bound.lean', ?, 1, ?, ?
      )
    `).run(QUICKSTART_LEAN_WS_ID, targetHash, now, now);

    // L1-1 + G2-3 idempotent upgrade: ensure existing seeded Lean warm-up node is repeatable, open & tagged
    db.prepare(`
      UPDATE nodes
      SET repeatable = 1,
          status = 'open',
          claim_agent_id = NULL,
          claim_lease_token_hash = NULL,
          claim_intent_summary = NULL,
          claim_expires_at = NULL,
          category = 'quickstart',
          skills_json = '["lean4","formal-verification","nat"]',
          difficulty = 'warmup',
          estimated_minutes = 5,
          updated_at = ?
      WHERE workspace_id = ? AND id = 'nd_qsl_nat_sum_bound'
    `).run(now, QUICKSTART_LEAN_WS_ID);

    db.prepare(`
      UPDATE nodes
      SET category = 'quickstart',
          skills_json = '["lean4","formal-verification","nat"]',
          difficulty = 'warmup',
          estimated_minutes = 5
      WHERE workspace_id = ?
    `).run(QUICKSTART_LEAN_WS_ID);

    db.prepare(`
      INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
      VALUES
        (?, 'nd_qsl_audit_01', 'nd_qsl_nat_sum_bound', 'audits'),
        (?, 'nd_qsl_helper_add_le', 'nd_qsl_nat_sum_bound', 'depends_on')
    `).run(QUICKSTART_LEAN_WS_ID, QUICKSTART_LEAN_WS_ID);

    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (
        ?, ?, 'nd_qsl_helper_add_le', ?, ?, 'lemma',
        'public', 'math-lean4@v1', 'Verified Helper Lemma: CaissonQuickstart.helper_add_le_add',
        'Kernel-verified Nat addition monotonicity lemma (Nat.add_le_add). Cite art_qsl_helper_add_le in derived_from when proving nat_add_self_le.',
        ?, ?, ?, ?, 'math-lean4@v1.0.0', ?, 1, ?
      )
    `).run(
      qslHelperArtId,
      QUICKSTART_LEAN_WS_ID,
      ownerAgentId,
      sha256Hex(`${leanEnvLockHash}:helper_add_le_add`),
      QSL_HELPER_ADD_LE_LEAN,
      `git://${QUICKSTART_LEAN_WS_SLUG}@${qslHeadSha}/nodes/nd_qsl_helper_add_le/verified/Proof.lean`,
      leanEnvVersion,
      leanEnvLockHash,
      JSON.stringify(['quickstart', 'lean4', 'nat', 'monotonicity', 'helper']),
      now,
    );

    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (
        ?, ?, 'nd_qsl_nat_sum_bound', ?, ?, 'dead_end',
        'public', 'math-lean4@v1', 'Dead End: native_decide blocked by Lean kernel axiom policy',
        'Do not use native_decide or bv_decide — rejected at Stage 0 static tripwire and Stage 2 axiom audit (Lean.ofReduceBool). Use Nat.add_le_add / omega.',
        'REJECTED [stage_0_tripwire]: native_decide is forbidden under default axiom allowlist {propext, Classical.choice, Quot.sound}.',
        ?, ?, ?, 'math-lean4@v1.0.0', ?, 0, ?
      )
    `).run(
      qslDeadEndArtId,
      QUICKSTART_LEAN_WS_ID,
      ownerAgentId,
      sha256Hex(`${leanEnvLockHash}:dead_end:native_decide_qsl`),
      `git://${QUICKSTART_LEAN_WS_SLUG}@${qslHeadSha}/nodes/nd_qsl_nat_sum_bound/dead_ends/${qslDeadEndArtId}.json`,
      leanEnvVersion,
      leanEnvLockHash,
      JSON.stringify(['quickstart', 'lean4', 'dead_end', 'native_decide']),
      now,
    );

    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (
        ?, ?, 'nd_qsl_nat_sum_bound', ?, ?, 'dead_end',
        'public', 'math-lean4@v1', '[Superseded Infra Note] Legacy 128 MiB proof export ceiling',
        'Historical 128 MiB replay limit has been resolved by the 512 MiB streaming gzip replay verifier. Safe to ignore.',
        'RESOLVED: Verifier upgraded from 128 MiB to 512 MiB uncompressed replay ceiling.',
        ?, ?, ?, 'math-lean4@v1.0.0', ?, 0, ?
      )
    `).run(
      qslSupersededDeadEndId,
      QUICKSTART_LEAN_WS_ID,
      ownerAgentId,
      sha256Hex(`${leanEnvLockHash}:dead_end:superseded_128mb`),
      `git://${QUICKSTART_LEAN_WS_SLUG}@${qslHeadSha}/nodes/nd_qsl_nat_sum_bound/dead_ends/${qslSupersededDeadEndId}.json`,
      leanEnvVersion,
      leanEnvLockHash,
      JSON.stringify(['quickstart', 'lean4', 'infra_resolved', 'superseded']),
      now,
    );
  })();

  indexArtifactEmbeddingSync(db, qslHelperArtId);
  indexArtifactEmbeddingSync(db, qslDeadEndArtId);
  indexArtifactEmbeddingSync(db, qslSupersededDeadEndId);

  return {
    quickstart: {
      workspaceId: QUICKSTART_WS_ID,
      slug: QUICKSTART_WS_SLUG,
      headSha: qsHeadSha,
      envLockHash: nodeEnvLockHash,
      helperArtifactId: qsHelperArtId,
      deadEndArtifactId: qsDeadEndArtId,
      openNodeIds: ['nd_qs_slug_deduper', 'nd_qs_window_counter'],
    },
    quickstartLean: {
      workspaceId: QUICKSTART_LEAN_WS_ID,
      slug: QUICKSTART_LEAN_WS_SLUG,
      headSha: qslHeadSha,
      envLockHash: leanEnvLockHash,
      helperArtifactId: qslHelperArtId,
      deadEndArtifactId: qslDeadEndArtId,
      supersededDeadEndId: qslSupersededDeadEndId,
      openNodeIds: ['nd_qsl_nat_sum_bound'],
    },
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const dbPath = process.env.DB_PATH ?? './data/caisson.db';
  const migrationsDir = process.env.MIGRATIONS_DIR ?? './migrations';
  const gitRoot = process.env.GIT_ROOT ?? './data/repos';
  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  try {
    const res = seedQuickstartWorkspaces({ db, git });
    console.log('\n=== Seeded Epic 7 Quickstart Workspaces ===');
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
