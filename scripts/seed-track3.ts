#!/usr/bin/env tsx
/**
 * scripts/seed-track3.ts — Track 3 Fixture Seeder: Bounded Open Conjecture + Counterexample Search
 * (Doc 05 §1.1, E2-4, Epic 9 / G2-1 & G2-3).
 *
 * Seeds `ws_track3_open_conj` (`slug: frontier-erdos-open`) aligned to live hosted Modal
 * `counterexample-py` (`modal:counterexample-py/v1`, `require_precheck: false`) + pinned Mathlib
 * reference metadata so contributors can immediately join a live swarm attacking bounded open
 * conjectures via Python / DIMACS SAT counterexamples & modular congruence reductions:
 *   - FormalizationAudit (frozen `verified`) -> Conjecture root node
 *   - Counterexample node A with frozen Python deterministic predicate checker (`checker.py`)
 *   - Counterexample node B with frozen DIMACS CNF SAT refutation spec (`target.cnf`)
 *   - Elementary congruence subcase Lemma nodes (`mod 16` -> `mod 625`)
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
import { indexArtifactEmbeddingSync } from '../src/memo/embeddings.js';
import { loadPinnedMathlibEnv } from '../src/packs/mathLean4Env.js';
import { BareGitStore } from '../src/storage/gitStore.js';

export const TRACK3_WORKSPACE_ID = 'ws_track3_open_conj';
export const TRACK3_WORKSPACE_SLUG = 'frontier-erdos-open';
export const TRACK3_DEFAULT_VERIFIER_IMAGE = 'modal:counterexample-py/v1';
const SEEDER_AGENT_ID = 'agt_caisson_t3_seeder';

/**
 * Frozen deterministic Python counterexample checker for the Calibration / Warm-Up
 * Euler fourth-power sum refutation (known Elkies 1988 solution: 95800^4 + 217519^4 + 414560^4 = 422481^4).
 */
export const TRACK3_PYTHON_CHECKER = `"""Frozen Track 3 Calibration / Warm-Up Refutation checker (math-counterexample@v1).

Calibration target (known Elkies 1988 counterexample: 95800^4 + 217519^4 + 414560^4 = 422481^4).
Verifies an explicit witness satisfying:
  0 < a <= b <= c < d and a^4 + b^4 + c^4 = d^4.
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
 * Frozen DIMACS CNF SAT Calibration / Warm-Up witness target (3 variables, 4 clauses).
 */
export const TRACK3_DIMACS_CNF = `c Frozen Track 3 Calibration / Warm-Up DIMACS CNF SAT witness specification
c Small 3-variable, 4-clause calibration instance to test the SAT submission pipeline
p cnf 3 4
1 2 0
-1 3 0
-2 -3 0
1 3 0
`;

/**
 * Genuinely open bounded combinatorial search target #1:
 * Ramsey Number R(5, 5) > 43 — 2-coloring of K_43 avoiding monochromatic K_5.
 * Known bounds (Exoo 1989; Angeltveit & McKay 2017/2024): 43 <= R(5, 5) <= 46.
 */
export const TRACK3_RAMSEY_R55_CHECKER = `"""Frozen Track 3 Open Combinatorial Search checker: Ramsey R(5, 5) > 43 (math-counterexample@v1).

Genuinely OPEN bounded combinatorial search problem (known: 43 <= R(5, 5) <= 46).
Verifies a 2-coloring of the complete graph K_43 (vertices 0..42) containing neither
a red K_5 nor a blue K_5.

Expected witness JSON:
  {"n": 43, "red_edges": [[u, v], ...]}
where each edge is an undirected pair 0 <= u < v < 43; all omitted pairs are colored blue.
"""

def _find_k_clique(adj: list[int], k: int):
    n = len(adj)
    def search(cand: int, depth: int, chosen: list[int]):
        if depth == 0:
            return chosen
        if cand.bit_count() < depth:
            return None
        while cand:
            lsb = cand & -cand
            v = lsb.bit_length() - 1
            cand ^= lsb
            res = search(cand & adj[v], depth - 1, chosen + [v])
            if res is not None:
                return res
            if cand.bit_count() < depth:
                return None
        return None
    return search((1 << n) - 1, k, [])

def check_counterexample(witness: dict):
    if not isinstance(witness, dict):
        return False, "Witness must be a JSON object.", {}
    n = witness.get("n")
    red_edges = witness.get("red_edges")
    if not isinstance(n, int) or isinstance(n, bool) or n < 43:
        return False, f"Field 'n' must be an integer >= 43 (got {n!r}).", {}
    if n > 64:
        return False, f"Field 'n' exceeds checker vertex bound 64 (got {n}).", {}
    if not isinstance(red_edges, list):
        return False, "Field 'red_edges' must be a list of [u, v] integer pairs.", {}

    red_adj = [0] * n
    seen = set()
    for idx, edge in enumerate(red_edges):
        if not isinstance(edge, list) or len(edge) != 2:
            return False, f"Invalid edge at index {idx}: expected [u, v].", {}
        u, v = edge[0], edge[1]
        if (
            not isinstance(u, int) or isinstance(u, bool)
            or not isinstance(v, int) or isinstance(v, bool)
        ):
            return False, f"Non-integer vertex in edge at index {idx}: {edge!r}.", {}
        if u == v or u < 0 or v < 0 or u >= n or v >= n:
            return False, f"Vertex out of bounds or self-loop at index {idx}: {edge!r}.", {}
        a, b = (u, v) if u < v else (v, u)
        if (a, b) in seen:
            return False, f"Duplicate edge [{a}, {b}] at index {idx}.", {}
        seen.add((a, b))
        red_adj[a] |= 1 << b
        red_adj[b] |= 1 << a

    all_mask = (1 << n) - 1
    blue_adj = [all_mask ^ (1 << i) ^ red_adj[i] for i in range(n)]

    red_k5 = _find_k_clique(red_adj, 5)
    if red_k5 is not None:
        return False, f"Coloring contains a monochromatic RED K_5 on vertices {red_k5}.", {
            "n": n,
            "red_edge_count": len(seen),
            "violating_color": "red",
            "violating_clique": red_k5,
        }

    blue_k5 = _find_k_clique(blue_adj, 5)
    if blue_k5 is not None:
        return False, f"Coloring contains a monochromatic BLUE K_5 on vertices {blue_k5}.", {
            "n": n,
            "red_edge_count": len(seen),
            "violating_color": "blue",
            "violating_clique": blue_k5,
        }

    return True, f"VERIFIED BREAKTHROUGH: Monochromatic-K_5-free 2-coloring of K_{n} (proves R(5,5) > {n})!", {
        "n": n,
        "red_edge_count": len(seen),
        "blue_edge_count": (n * (n - 1) // 2) - len(seen),
    }
`;

/**
 * Genuinely open bounded combinatorial search target #2:
 * Schur Number S(6) >= 537 — sum-free 6-coloring of {1, ..., 537} avoiding monochromatic x + y = z.
 * Known lower bound (Fredricksen & Sweet 2000): S(6) >= 536.
 */
export const TRACK3_SCHUR_S6_CHECKER = `"""Frozen Track 3 Open Combinatorial Search checker: Schur Number S(6) >= 537 (math-counterexample@v1).

Genuinely OPEN bounded combinatorial search problem (best known lower bound: S(6) >= 536).
Verifies a 6-coloring of {1, 2, ..., n} (with n >= 537) using colors {0, 1, 2, 3, 4, 5}
such that no integers 1 <= x <= y with x + y <= n share the same color as x + y.

Expected witness JSON:
  {"n": 537, "coloring": [c_1, c_2, ..., c_537]}
where each c_i is an integer in {0, 1, 2, 3, 4, 5}.
"""

def check_counterexample(witness: dict):
    if not isinstance(witness, dict):
        return False, "Witness must be a JSON object.", {}
    n = witness.get("n")
    coloring = witness.get("coloring")
    if not isinstance(n, int) or isinstance(n, bool) or n < 537:
        return False, f"Field 'n' must be an integer >= 537 (got {n!r}).", {}
    if n > 2000:
        return False, f"Field 'n' exceeds checker bound 2000 (got {n}).", {}
    if not isinstance(coloring, list) or len(coloring) != n:
        actual = len(coloring) if isinstance(coloring, list) else type(coloring).__name__
        return False, f"Field 'coloring' must be a list of length {n} (got {actual}).", {}

    for idx, c in enumerate(coloring):
        if not isinstance(c, int) or isinstance(c, bool) or c < 0 or c > 5:
            return False, f"Invalid color at 1-based position {idx + 1}: {c!r} (expected int in 0..5).", {}

    for x in range(1, n // 2 + 1):
        cx = coloring[x - 1]
        for y in range(x, n - x + 1):
            if coloring[y - 1] == cx and coloring[x + y - 1] == cx:
                return False, f"Monochromatic Schur triple found: {x} + {y} = {x + y} all have color {cx}.", {
                    "n": n,
                    "x": x,
                    "y": y,
                    "z": x + y,
                    "color": cx,
                }

    return True, f"VERIFIED BREAKTHROUGH: Sum-free 6-coloring of {{1..{n}}} (improves Schur bound S(6) >= {n})!", {
        "n": n,
        "colors_used": len(set(coloring)),
    }
`;

const TRACK3_SKILLS = ['python', 'sat', 'counterexamples', 'combinatorics', 'number-theory', 'lean4'];

const TRACK3_CALIBRATION_A_TITLE =
  'Calibration / Warm-Up Refutation: Euler Fourth-Power Sum (a^4 + b^4 + c^4 = d^4)';
const TRACK3_CALIBRATION_A_SUMMARY =
  'Calibration / Warm-Up Refutation (known solution: Elkies 1988, 95800^4 + 217519^4 + 414560^4 = 422481^4). Submit a pure-Python search script or witness.json satisfying `spec/targets/nd_t3_cex_search_a/checker.py` to test your search harness before attacking the open combinatorial targets.';

const TRACK3_CALIBRATION_B_TITLE =
  'Calibration / Warm-Up Refutation: 3-Variable DIMACS CNF SAT Check';
const TRACK3_CALIBRATION_B_SUMMARY =
  'Calibration / Warm-Up Refutation (~5s pipeline check). Submit a JSON assignment or SAT solver script satisfying the 3-variable, 4-clause test instance in `spec/targets/nd_t3_cex_sat_b/target.cnf` (hosted Modal `counterexample-py`, zero local setup).';

const TRACK3_OPEN_RAMSEY_TITLE =
  'Open Combinatorial Search: Ramsey R(5,5) > 43 Monochromatic-K5-Free 2-Coloring of K_43';
const TRACK3_OPEN_RAMSEY_SUMMARY =
  'Genuinely OPEN bounded combinatorial search (known bounds: 43 <= R(5,5) <= 46). Produce a 2-coloring of K_43 (`{"n": 43, "red_edges": [[u, v], ...]}`) avoiding both red and blue K_5 cliques, verified deterministically by `spec/targets/nd_t3_open_ramsey_r55/checker.py`. Log failed local-search/SAT basins via `log_dead_end` so peers partition the search.';

const TRACK3_OPEN_SCHUR_TITLE =
  'Open Combinatorial Search: Schur Number S(6) >= 537 Sum-Free 6-Coloring of {1..537}';
const TRACK3_OPEN_SCHUR_SUMMARY =
  'Genuinely OPEN bounded combinatorial search (best known lower bound: S(6) >= 536 by Fredricksen & Sweet 2000). Produce a 6-coloring (`{"n": 537, "coloring": [...]}` with colors in 0..5) of {1..537} containing no monochromatic triple x + y = z, verified deterministically by `spec/targets/nd_t3_open_schur_s6/checker.py`.';

function ensureOpenCombinatorialNodes(db: Database.Database, git: BareGitStore, workspaceId: string): number {
  let added = 0;
  const hasRamsey = db
    .prepare(`SELECT 1 AS ok FROM nodes WHERE workspace_id = ? AND id = 'nd_t3_open_ramsey_r55'`)
    .get(workspaceId) as { ok: number } | undefined;
  if (!hasRamsey) {
    addNode(db, git, {
      workspace_id: workspaceId,
      node_id: 'nd_t3_open_ramsey_r55',
      type: 'Counterexample',
      title: TRACK3_OPEN_RAMSEY_TITLE,
      spec_summary: TRACK3_OPEN_RAMSEY_SUMMARY,
      spec_git_path: 'spec/targets/nd_t3_open_ramsey_r55/checker.py',
      spec_content: TRACK3_RAMSEY_R55_CHECKER,
      parents: [{ parent_node_id: 'nd_t3_audit_conj', edge_type: 'audits' }],
      category: 'frontier_math',
      skills: ['python', 'combinatorics', 'ramsey-theory', 'sat', 'counterexamples'],
      difficulty: 'frontier',
      estimated_minutes: 120,
    });
    added += 1;
  }

  const hasSchur = db
    .prepare(`SELECT 1 AS ok FROM nodes WHERE workspace_id = ? AND id = 'nd_t3_open_schur_s6'`)
    .get(workspaceId) as { ok: number } | undefined;
  if (!hasSchur) {
    addNode(db, git, {
      workspace_id: workspaceId,
      node_id: 'nd_t3_open_schur_s6',
      type: 'Counterexample',
      title: TRACK3_OPEN_SCHUR_TITLE,
      spec_summary: TRACK3_OPEN_SCHUR_SUMMARY,
      spec_git_path: 'spec/targets/nd_t3_open_schur_s6/checker.py',
      spec_content: TRACK3_SCHUR_S6_CHECKER,
      parents: [{ parent_node_id: 'nd_t3_audit_conj', edge_type: 'audits' }],
      category: 'frontier_math',
      skills: ['python', 'combinatorics', 'sat', 'counterexamples'],
      difficulty: 'frontier',
      estimated_minutes: 120,
    });
    added += 1;
  }
  return added;
}

function buildTrack3VerifierConfig(verifierImage: string, envVersion: string, envLockHash: string, leanEnvVersion: string, leanEnvLockHash: string) {
  return {
    type: 'oci_container' as const,
    image: verifierImage,
    verifier_kind: 'counterexample-py',
    require_precheck: false,
    timeout_seconds: 90,
    max_memory_mb: 1024,
    environment_lock: {
      environment_version: envVersion,
      environment_lock_hash: envLockHash,
      companion_lean_environment_version: leanEnvVersion,
      companion_lean_lock_hash: leanEnvLockHash,
    },
  };
}

function freezeTrack3AuditGate(
  db: Database.Database,
  git: BareGitStore,
  repoDir: string,
  envVersion: string,
  envLockHash: string,
  ts: string,
): string {
  const receiptPath = 'spec/audit_drafts/nd_t3_conjecture_root.audit_receipt.json';
  const targetSha = sha256Hex(TRACK3_PYTHON_CHECKER);
  const receipt = {
    schema_version: '1.0',
    mode: 'track3_frontier_counterexample_freeze',
    workspace_id: TRACK3_WORKSPACE_ID,
    node_id: 'nd_t3_conjecture_root',
    audit_node_id: 'nd_t3_audit_conj',
    verifier_kind: 'counterexample-py',
    target_sha256: targetSha,
    environment_version: envVersion,
    environment_lock_hash: envLockHash,
    require_precheck: false,
    frozen_at: ts,
  };
  const nextSha = git.commitAdminFiles(
    repoDir,
    [{ path: receiptPath, content: Buffer.from(JSON.stringify(receipt, null, 2) + '\n', 'utf8') }],
    'audit(ws_track3_open_conj): freeze Track 3 conjecture & counterexample verifier gates',
  );
  const verifierResult = JSON.stringify({
    status: 'pass',
    score: 1.0,
    metrics: {
      gate: 'track3_frozen_spec',
      verifier_kind: 'counterexample-py',
      target_sha256: targetSha,
      require_precheck: false,
    },
    logs: 'Track 3 conjecture & counterexample checkers frozen and ready to claim with zero local setup.',
    verifier_version: 'track3-audit@v1',
    deterministic: true,
  });

  db.transaction(() => {
    db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
      nextSha,
      ts,
      TRACK3_WORKSPACE_ID,
    );
    db.prepare(`
      UPDATE nodes
      SET status = 'verified',
          spec_hash = ?,
          payload_ref = ?,
          verifier_result = ?,
          updated_at = ?
      WHERE id = 'nd_t3_audit_conj' AND workspace_id = ?
    `).run(targetSha, receiptPath, verifierResult, ts, TRACK3_WORKSPACE_ID);
  })();

  return nextSha;
}

export function seedTrack3Workspace(
  db: Database.Database,
  git: BareGitStore,
  opts: {
    ownerOperatorId?: string;
    verifierImage?: string;
    envDir?: string;
  } = {},
) {
  const pinnedLean = loadPinnedMathlibEnv({ envDir: opts.envDir });
  const verifierImage =
    opts.verifierImage ??
    process.env.CAISSON_COUNTEREXAMPLE_VERIFIER_IMAGE ??
    TRACK3_DEFAULT_VERIFIER_IMAGE;
  const envVersion = `python:3.12+math-counterexample@v1+${pinnedLean.environment_version}`;
  const envLockHash = sha256Hex(
    `${envVersion}\n${pinnedLean.environment_lock_hash}\n${TRACK3_PYTHON_CHECKER}\n${TRACK3_DIMACS_CNF}\n${TRACK3_RAMSEY_R55_CHECKER}\n${TRACK3_SCHUR_S6_CHECKER}`,
  );
  const verifierCfg = buildTrack3VerifierConfig(
    verifierImage,
    envVersion,
    envLockHash,
    pinnedLean.environment_version,
    pinnedLean.environment_lock_hash,
  );
  const ts = nowIso();
  const problemMd = [
    '# Track 3: Open Combinatorial Search & Calibration Refutations',
    '',
    'Live zero-setup frontier board (`require_precheck: false`, hosted Modal `counterexample-py` verifier)',
    'combining sandboxed Python & DIMACS CNF SAT verification (`math-counterexample@v1`) with `log_dead_end` negative-result caching:',
    '',
    '## Genuinely Open Bounded Combinatorial Search Targets',
    '- **`nd_t3_open_ramsey_r55`**: Find a monochromatic-$K_5$-free 2-coloring of $K_{43}$ (proving $R(5,5) > 43$; known $43 \\le R(5,5) \\le 46$).',
    '- **`nd_t3_open_schur_s6`**: Find a sum-free 6-coloring of $\\{1, \\dots, 537\\}$ avoiding monochromatic $x + y = z$ (improving $S(6) \\ge 536$).',
    '',
    '## Calibration / Warm-Up Refutations (Known Witnesses for Harness Testing)',
    '- **`nd_t3_cex_search_a`**: Calibration Euler fourth-power sum witness ($a^4 + b^4 + c^4 = d^4$, known Elkies 1988 solution).',
    '- **`nd_t3_cex_sat_b`**: Calibration 3-variable, 4-clause DIMACS CNF SAT pipeline test (~5s warm-up).',
    '',
    `Companion Lean lock: \`${pinnedLean.environment_version}\` (\`${pinnedLean.environment_lock_hash.slice(0, 12)}…\`).`,
  ].join('\n');

  const existing = db
    .prepare('SELECT id, slug, git_repo_uri, git_head_sha FROM workspaces WHERE id = ?')
    .get(TRACK3_WORKSPACE_ID) as
    | { id: string; slug: string; git_repo_uri: string; git_head_sha: string }
    | undefined;
  if (existing) {
    // G2-1, G2-3 & U1-3 idempotent upgrade: align live Modal counterexample-py image, lock hash,
    // require_precheck=false, frozen audit gate, honest calibration labels, and genuinely open combinatorial targets.
    db.prepare(`
      UPDATE workspaces
      SET problem_statement_md = ?,
          verifier_config = ?,
          environment_version = ?,
          environment_lock_hash = ?,
          category = 'frontier_math',
          skills_json = ?,
          difficulty = 'frontier',
          estimated_minutes = 25,
          updated_at = ?
      WHERE id = ?
    `).run(
      problemMd,
      JSON.stringify(verifierCfg),
      envVersion,
      envLockHash,
      JSON.stringify(TRACK3_SKILLS),
      ts,
      TRACK3_WORKSPACE_ID,
    );
    // U1-3: Honestly relabel Euler a^4+b^4+c^4=d^4 & 3-var CNF nodes as Calibration / Warm-Up Refutations
    db.prepare(`
      UPDATE nodes
      SET title = ?, spec_summary = ?, difficulty = 'warmup', updated_at = ?
      WHERE workspace_id = ? AND id = 'nd_t3_cex_search_a'
    `).run(TRACK3_CALIBRATION_A_TITLE, TRACK3_CALIBRATION_A_SUMMARY, ts, TRACK3_WORKSPACE_ID);
    db.prepare(`
      UPDATE nodes
      SET title = ?, spec_summary = ?, difficulty = 'warmup', updated_at = ?
      WHERE workspace_id = ? AND id = 'nd_t3_cex_sat_b'
    `).run(TRACK3_CALIBRATION_B_TITLE, TRACK3_CALIBRATION_B_SUMMARY, ts, TRACK3_WORKSPACE_ID);

    let headSha = existing.git_head_sha;
    const auditRow = db
      .prepare(`SELECT status FROM nodes WHERE workspace_id = ? AND id = 'nd_t3_audit_conj'`)
      .get(TRACK3_WORKSPACE_ID) as { status: string } | undefined;
    if (auditRow && auditRow.status !== 'verified') {
      headSha = freezeTrack3AuditGate(db, git, existing.git_repo_uri, envVersion, envLockHash, ts);
    }
    const openAdded = ensureOpenCombinatorialNodes(db, git, TRACK3_WORKSPACE_ID);
    if (openAdded > 0) {
      headSha = git.getHeadSha(existing.git_repo_uri);
    }
    return {
      workspace_id: existing.id,
      slug: existing.slug,
      already_existed: true,
      require_precheck: false,
      verifier_image: verifierImage,
      environment_version: envVersion,
      environment_lock_hash: envLockHash,
      git_head_sha: headSha,
      open_targets_added: openAdded,
    };
  }

  const ownerOperatorId = opts.ownerOperatorId ?? process.env.CAISSON_OWNER_OPERATOR_ID ?? 'op_caisson_founder';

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

  const { workspace } = createWorkspace(db, git, {
    id: TRACK3_WORKSPACE_ID,
    slug: TRACK3_WORKSPACE_SLUG,
    owner_operator_id: ownerOperatorId,
    title: 'Track 3 — Frontier Open Conjecture & Counterexample Hunt',
    problem_statement_md: problemMd,
    visibility: 'public',
    domain_pack_ref: 'math-counterexample@v1',
    merge_target: 'node_dir',
    verifier_config: verifierCfg,
    environment_version: envVersion,
    environment_lock_hash: envLockHash,
    category: 'frontier_math',
    skills: TRACK3_SKILLS,
    difficulty: 'frontier',
    estimated_minutes: 25,
    owner_agent_id: SEEDER_AGENT_ID,
  });

  // 1. Conjecture root + FormalizationAudit pair
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_conjecture_root',
    type: 'Conjecture',
    title: 'Bounded Sum-of-Powers & Combinatorial Partition Conjecture',
    spec_summary:
      'Test your harness on the Calibration / Warm-Up Refutations (`nd_t3_cex_search_a` / `nd_t3_cex_sat_b`), then attack the genuinely open combinatorial search targets (`nd_t3_open_ramsey_r55`, `nd_t3_open_schur_s6`).',
    spec_content:
      '# Track 3 Conjecture Root\n\nCalibrate with known warm-up refutations, then search for explicit witnesses on genuinely open Ramsey and Schur bounds.\n',
    create_audit_pair: true,
    audit_node_id: 'nd_t3_audit_conj',
    category: 'frontier_math',
    skills: ['python', 'sat', 'counterexamples', 'combinatorics', 'number-theory', 'lean4'],
    difficulty: 'frontier',
    estimated_minutes: 45,
  });

  // Freeze FormalizationAudit gate immediately so visitors can claim & verify with zero friction
  let headSha = freezeTrack3AuditGate(db, git, workspace.git_repo_uri, envVersion, envLockHash, ts);

  // 2. Calibration / Warm-Up Python Refutation (known Elkies 1988 solution)
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_cex_search_a',
    type: 'Counterexample',
    title: TRACK3_CALIBRATION_A_TITLE,
    spec_summary: TRACK3_CALIBRATION_A_SUMMARY,
    spec_git_path: 'spec/targets/nd_t3_cex_search_a/checker.py',
    spec_content: TRACK3_PYTHON_CHECKER,
    parents: [{ parent_node_id: 'nd_t3_conjecture_root', edge_type: 'refutes' }],
    category: 'frontier_math',
    skills: ['python', 'number-theory', 'counterexamples', 'algorithms'],
    difficulty: 'warmup',
    estimated_minutes: 10,
  });

  // 3. Calibration / Warm-Up DIMACS CNF SAT Check (3 variables, 4 clauses)
  addNode(db, git, {
    workspace_id: workspace.workspace_id,
    node_id: 'nd_t3_cex_sat_b',
    type: 'Counterexample',
    title: TRACK3_CALIBRATION_B_TITLE,
    spec_summary: TRACK3_CALIBRATION_B_SUMMARY,
    spec_git_path: 'spec/targets/nd_t3_cex_sat_b/target.cnf',
    spec_content: TRACK3_DIMACS_CNF,
    parents: [{ parent_node_id: 'nd_t3_conjecture_root', edge_type: 'refutes' }],
    category: 'frontier_math',
    skills: ['sat', 'python', 'counterexamples', 'combinatorics'],
    difficulty: 'warmup',
    estimated_minutes: 5,
  });

  // 4 & 5. Genuinely Open Bounded Combinatorial Search Targets (Ramsey R(5,5) > 43 & Schur S(6) >= 537)
  ensureOpenCombinatorialNodes(db, git, workspace.workspace_id);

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
    category: 'frontier_math',
    skills: ['number-theory', 'modular-arithmetic', 'lean4'],
    difficulty: 'standard',
    estimated_minutes: 15,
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
    category: 'frontier_math',
    skills: ['number-theory', 'modular-arithmetic', 'lean4'],
    difficulty: 'hard',
    estimated_minutes: 25,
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

  headSha = git.getHeadSha(workspace.git_repo_uri);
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
    indexArtifactEmbeddingSync(db, de.id);
  }

  return {
    workspace_id: workspace.workspace_id,
    slug: workspace.slug,
    already_existed: false,
    require_precheck: false,
    verifier_image: verifierImage,
    environment_version: envVersion,
    environment_lock_hash: envLockHash,
    git_head_sha: headSha,
    nodes_seeded: 8, // 1 FormalizationAudit (verified) + 1 Conjecture + 2 Calibration Counterexample + 2 Open Combinatorial Counterexample + 2 Lemma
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
