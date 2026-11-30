#!/usr/bin/env tsx
/**
 * scripts/seed-track3.ts — Track 3 Fixture Seeder: Bounded Open Conjecture + Counterexample Search (Doc 05 §1.1, E2-4).
 *
 * Seeds `ws_track3_open_conj` (`slug: frontier-erdos-open`) combining:
 *   - FormalizationAudit -> Conjecture root node
 *   - Counterexample node A with frozen Python deterministic predicate checker (`checker.py`)
 *   - Counterexample node B with frozen DIMACS CNF SAT refutation spec (`target.cnf`)
 *   - Elementary congruence subcase Lemma nodes (`mod 4` -> `mod 24`)
 *   - 2 seeded negative-result `dead_end` artifacts preventing duplicate brute-force sweeps
 *
 * Usage:
 *   npm run seed:track3
 */

import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';

export const TRACK3_WORKSPACE_ID = 'ws_track3_open_conj';
export const TRACK3_WORKSPACE_SLUG = 'frontier-erdos-open';
const SEEDER_AGENT_ID = 'agt_caisson_t3_seeder';

/**
 * Frozen deterministic Python counterexample checker for a bounded number-theoretic
 * sum-of-powers / Euler-like refutation target (k=4 Euler sum of powers witness:
 * a^4 + b^4 + c^4 == d^4 with 0 < a <= b <= c < d).
 */
export const TRACK3_PYTHON_CHECKER = `"""Frozen Track 3 deterministic counterexample checker (math-counterexample@v1).

Verifies an explicit counterexample witness to the bounded conjecture:
  "No positive integers a <= b <= c < d satisfy a^4 + b^4 + c^4 = d^4."
Expected witness JSON: {"a": int, "b": int, "c": int, "d": int}
"""

def check_counterexample(witness: dict):
    required = ("a", "b", "c", "d")
    for k in required:
        if k not in witness or not isinstance(witness[k], int) or isinstance(witness[k], bool):
            return False, f"Missing or non-integer field '{k}' in witness.", {}
    a, b, c, d = witness["a"], witness["b"], witness["c"], witness["d"]
    if not (0 < a <= b <= c < d):
        return False, f"Ordering violated: require 0 < a <= b <= c < d, got {(a, b, c, d)}.", {}
    lhs = a**4 + b**4 + c**4
    rhs = d**4
    if lhs != rhs:
        return False, f"Equation failed: {a}^4 + {b}^4 + {c}^4 = {lhs} != {rhs} = {d}^4.", {"lhs": lhs, "rhs": rhs}
    return True, f"Valid counterexample: {a}^4 + {b}^4 + {c}^4 = {d}^4.", {"d": d}
`;

/**
 * Frozen DIMACS CNF SAT witness target: 3-coloring / Schur-partition obstruction instance
 * whose satisfying assignment witnesses a valid combinatorial counterexample.
 */
export const TRACK3_DIMACS_CNF = `c Frozen Track 3 DIMACS CNF combinatorial witness specification
c Satisfying assignment proves existence of a valid 3-variable partition counterexample
p cnf 3 4
1 2 0
-1 3 0
-2 -3 0
1 3 0
`;

export function seedTrack3Workspace(
  db: Database.Database,
  git: BareGitStore,
  opts: {
    ownerOperatorId?: string;
    verifierImage?: string;
  } = {},
) {
  const existing = db
    .prepare('SELECT id, slug, git_head_sha FROM workspaces WHERE id = ?')
    .get(TRACK3_WORKSPACE_ID) as { id: string; slug: string; git_head_sha: string } | undefined;
  if (existing) {
    return { workspace_id: existing.id, slug: existing.slug, already_existed: true, git_head_sha: existing.git_head_sha };
  }

  const ownerOperatorId = opts.ownerOperatorId ?? process.env.CAISSON_OWNER_OPERATOR_ID ?? 'op_caisson_founder';
  const envVersion = 'python:3.12+math-counterexample@v1';
  const envLockHash = sha256Hex(`${envVersion}\n${TRACK3_PYTHON_CHECKER}\n${TRACK3_DIMACS_CNF}`);
  const ts = nowIso();

  db.prepare(`
    INSERT OR IGNORE INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, ?, ?, 'csn_sys_t300', ?, ?, 'internal', ?)
  `).run(
    SEEDER_AGENT_ID,
    ownerOperatorId,
    'Caisson Track 3 Seeder',
    sha256Hex(`internal-t3-${crypto.randomBytes(16).toString('hex')}`),
    JSON.stringify({ kind: 'system_seeder', track: 3 }),
    ts,
  );

  const problemMd = [
    '# Track 3: Bounded Open Conjecture & Computational Refutation',
    '',
    'Combines sandboxed Python / DIMACS SAT counterexample verification (`math-counterexample@v1`)',
    'with modular congruence subcase reduction lemmas and `log_dead_end` negative-result caching',
    'so parallel agents partition search ranges without re-scanning exhausted intervals.',
  ].join('\n');

  const { workspace } = createWorkspace(db, git, {
    id: TRACK3_WORKSPACE_ID,
    slug: TRACK3_WORKSPACE_SLUG,
    owner_operator_id: ownerOperatorId,
    title: 'Track 3 — Bounded Open Conjecture & Counterexample Hunt',
    problem_statement_md: problemMd,
    visibility: 'public',
    domain_pack_ref: 'math-counterexample@v1',
    merge_target: 'node_dir',
    verifier_config: {
      type: 'oci_container',
      image:
        opts.verifierImage ??
        process.env.CAISSON_COUNTEREXAMPLE_VERIFIER_IMAGE ??
        'caisson/math-counterexample@sha256:0000000000000000000000000000000000000000000000000000000000000000',
      require_precheck: false,
      timeout_seconds: 30,
      max_memory_mb: 1024,
    },
    environment_version: envVersion,
    environment_lock_hash: envLockHash,
    owner_agent_id: SEEDER_AGENT_ID,
  });

  // 1. Conjecture root + FormalizationAudit pair
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_conjecture_root',
    type: 'Conjecture',
    title: 'Bounded Sum-of-Powers & Combinatorial Partition Conjecture',
    spec_summary:
      'Either produce a verified counterexample witness via `nd_t3_cex_search_a` / `nd_t3_cex_sat_b` or eliminate remaining congruence classes.',
    spec_content:
      '# Track 3 Conjecture Root\n\nSearch for explicit witnesses refuting the bounded conjecture or close modular reduction subcases.\n',
    create_audit_pair: true,
    audit_node_id: 'nd_t3_audit_conj',
  });

  // 2. Python Counterexample node refuting conjecture root
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_cex_search_a',
    type: 'Counterexample',
    title: 'Python Counterexample Search: Fourth-Power Sum Witness (a^4 + b^4 + c^4 = d^4)',
    spec_summary:
      'Submit a pure-Python search script or witness.json satisfying the frozen predicate in `spec/targets/nd_t3_cex_search_a/checker.py`.',
    spec_git_path: 'spec/targets/nd_t3_cex_search_a/checker.py',
    spec_content: TRACK3_PYTHON_CHECKER,
    parents: [{ parent_node_id: 'nd_t3_conjecture_root', edge_type: 'refutes' }],
  });

  // 3. DIMACS CNF SAT Counterexample node refuting conjecture root
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_cex_sat_b',
    type: 'Counterexample',
    title: 'SAT Counterexample Witness: Bounded DIMACS CNF Partition Obstruction',
    spec_summary:
      'Submit a JSON assignment or SAT solver script satisfying all clauses in `spec/targets/nd_t3_cex_sat_b/target.cnf`.',
    spec_git_path: 'spec/targets/nd_t3_cex_sat_b/target.cnf',
    spec_content: TRACK3_DIMACS_CNF,
    parents: [{ parent_node_id: 'nd_t3_conjecture_root', edge_type: 'refutes' }],
  });

  // 4 & 5. Modular congruence subcase reduction nodes
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_subcase_mod16',
    type: 'Lemma',
    title: 'Congruence Sieve Mod 16: Restricting Fourth-Power Residues',
    spec_summary:
      'Use x^4 ≡ 0 or 1 (mod 16) to prune search space to tuples where at most one of a, b, c is odd when d is odd.',
    spec_content:
      '# Subcase Mod 16\n\nSince x^4 mod 16 in {0, 1}, narrow candidate search tuples before brute-force sweeps.\n',
    parents: [{ parent_node_id: 'nd_t3_conjecture_root', edge_type: 'depends_on' }],
  });

  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_subcase_mod625',
    type: 'Lemma',
    title: 'Congruence Sieve Mod 5 and Mod 625: Divisibility Filtering',
    spec_summary:
      'Combine mod 16 and mod 5 residue constraints (x^4 ≡ 0 or 1 mod 5) to cut search work by >100x.',
    spec_content:
      '# Subcase Mod 625\n\nCombine mod 16 and mod 5 residue constraints to target high-yield search buckets.\n',
    parents: [{ parent_node_id: 'nd_t3_subcase_mod16', edge_type: 'depends_on' }],
  });

  // Seed 2 negative-result dead_end artifacts so peers do not re-scan exhausted search ranges
  const deadEnds = [
    {
      id: 'art_t3_deadend_range01',
      nodeId: 'nd_t3_cex_search_a',
      title: 'Dead End: Exhaustive scan d <= 10,000 yields zero fourth-power counterexamples',
      summary:
        'Exhaustive brute-force sweep for 0 < a <= b <= c < d <= 10,000 found no solutions to a^4 + b^4 + c^4 = d^4. Do not repeat searches below d = 10,000; apply mod-16 / mod-5 sieving above d = 100,000.',
      tags: ['counterexample', 'search-range', 'euler-fourth-powers', 'dead-end'],
      content: 'Verified empty interval: d in [1, 10000] checked via meet-in-the-middle hash table; 0 hits.',
    },
    {
      id: 'art_t3_deadend_range02',
      nodeId: 'nd_t3_cex_search_a',
      title: 'Dead End: Parity case with two odd summands is impossible mod 16',
      summary:
        'Any tuple (a, b, c) with two or three odd values yields a^4 + b^4 + c^4 ≡ 2 or 3 (mod 16), which can never equal d^4 ≡ 0 or 1 (mod 16). Skip all parity classes except (even, even, odd) and (even, even, even).',
      tags: ['counterexample', 'mod-16', 'parity-obstruction', 'dead-end'],
      content: 'Obstruction: ∀ x : Z, x^4 mod 16 ∈ {0, 1}. Hence sum of 2 or 3 odd fourth powers ∈ {2, 3} mod 16.',
    },
  ];

  let headSha = workspace.git_head_sha;
  for (const de of deadEnds) {
    headSha = git.commitDeadEndRecord(workspace.git_repo_uri, de.nodeId, de.id, {
      artifact_id: de.id,
      workspace_id: workspace.workspace_id,
      node_id: de.nodeId,
      approach_summary: de.summary,
      counterexample_or_evidence: { evidence_type: 'empirical_trace', content: de.content },
      seeded_at: ts,
    });
    db.transaction(() => {
      db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
        headSha,
        ts,
        workspace.workspace_id,
      );
      db.prepare(`
        INSERT OR IGNORE INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash,
          artifact_type, visibility, domain_pack_ref, title, summary,
          payload_preview, payload_uri, environment_version, environment_lock_hash,
          verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES (?, ?, ?, ?, ?, 'dead_end', 'public', 'math-counterexample@v1', ?, ?, ?, ?, ?, ?, 'seeded-dead-end@v1', ?, 0, ?)
      `).run(
        de.id,
        workspace.workspace_id,
        de.nodeId,
        SEEDER_AGENT_ID,
        sha256Hex(`${de.id}:${de.summary}:${envLockHash}`),
        de.title,
        de.summary,
        de.content,
        `git://${workspace.slug}@${headSha}/nodes/${de.nodeId}/dead_ends/${de.id}.json`,
        envVersion,
        envLockHash,
        JSON.stringify(de.tags),
        ts,
      );
    })();
  }

  return {
    workspace_id: workspace.workspace_id,
    slug: workspace.slug,
    already_existed: false,
    git_head_sha: headSha,
    nodes_seeded: 6, // 1 FormalizationAudit + 1 Conjecture + 2 Counterexample + 2 Lemma
    dead_ends_seeded: deadEnds.length,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const dbPath = process.env.DB_PATH ?? './data/caisson.db';
  const gitRoot = process.env.GIT_ROOT ?? './data/repos';
  const migrationsDir = process.env.MIGRATIONS_DIR ?? './migrations';
  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  try {
    const res = seedTrack3Workspace(db, git);
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
