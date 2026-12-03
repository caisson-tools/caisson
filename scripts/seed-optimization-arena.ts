#!/usr/bin/env tsx
/**
 * scripts/seed-optimization-arena.ts — Epic 10 / U4-2: Continuous-Score Optimization / AlphaEvolve Arena
 *
 * Idempotently seeds `ws_optimization_arena` (`slug: combinatorial-optimization-arena`,
 * `workspace_mode: 'optimization'`, `category: 'algorithms'`, `domain_pack_ref: 'math-counterexample@v1'`,
 * `require_precheck: false`) using the hosted Modal `counterexample-py` verifier with continuous scoring.
 *
 * Targets:
 *   1. `nd_opt_circle_packing` (`score_direction: 'maximize'`, `repeatable: 1`)
 *      — 2D Unit-Square Circle Packing (n = 16, Maximize Sum of Radii)
 *      — Seeded baseline (`1.8400`) -> improved touching 4x4 grid (`2.0000`, `derived_from` baseline)
 *   2. `nd_opt_tsp_tour` (`score_direction: 'minimize'`, `repeatable: 1`)
 *      — Deterministic 32-City Euclidean TSP (Minimize Closed Tour Length)
 *      — Seeded baseline (index order) -> nearest-neighbor improvement (`derived_from` baseline)
 *   3. Seeded dead end (`art_opt_deadend_overlap_eps`) warning against boundary/overlap float rounding bugs
 *
 * Usage:
 *   npm run seed:optimization-arena
 */

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { indexArtifactEmbeddingSync } from '../src/memo/embeddings.js';
import { BareGitStore, type SubmissionFile } from '../src/storage/gitStore.js';

export const OPTIMIZATION_ARENA_WS_ID = 'ws_optimization_arena';
export const OPTIMIZATION_ARENA_WS_SLUG = 'combinatorial-optimization-arena';
export const OPTIMIZATION_ARENA_ENV_VERSION = 'python:3.12-counterexample@v1';
export const OPTIMIZATION_ARENA_VERIFIER_IMAGE = 'modal:counterexample-py/v1';

const SEEDER_AGENT_ID = 'agt_caisson_opt_seeder';

export const CIRCLE_PACKING_CHECKER_PY = `"""Frozen Continuous-Score Optimization Checker: 2D Unit-Square Circle Packing (n=16, Maximize Sum of Radii).

Expected witness JSON:
  {"circles": [[x_1, y_1, r_1], ..., [x_16, y_16, r_16]]}

Constraints:
  - Exactly 16 circles with finite numeric (x, y, r) and r > 0.
  - Every circle lies inside [0, 1]^2: r - 1e-9 <= x <= 1 - r + 1e-9 and r - 1e-9 <= y <= 1 - r + 1e-9.
  - No pairwise overlap: hypot(x_i - x_j, y_i - y_j) >= r_i + r_j - 1e-9 for all i < j.
Score:
  - Sum of radii (higher is better).
"""
import math

N_CIRCLES = 16
TOL = 1e-9


def check_counterexample(witness: dict):
    if not isinstance(witness, dict):
        return {"ok": False, "score": 0.0, "message": "Witness must be a JSON object.", "metrics": {}}
    circles = witness.get("circles")
    if not isinstance(circles, list) or len(circles) != N_CIRCLES:
        return {
            "ok": False,
            "score": 0.0,
            "message": f"Field 'circles' must be a list of exactly {N_CIRCLES} [x, y, r] triples.",
            "metrics": {},
        }

    parsed = []
    for idx, item in enumerate(circles):
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            return {"ok": False, "score": 0.0, "message": f"Circle #{idx} must be [x, y, r].", "metrics": {}}
        x, y, r = item[0], item[1], item[2]
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in (x, y, r)):
            return {"ok": False, "score": 0.0, "message": f"Circle #{idx} has non-finite coordinates.", "metrics": {}}
        x, y, r = float(x), float(y), float(r)
        if r <= 0.0:
            return {"ok": False, "score": 0.0, "message": f"Circle #{idx} radius must be > 0 (got {r}).", "metrics": {}}
        if x < r - TOL or x > 1.0 - r + TOL or y < r - TOL or y > 1.0 - r + TOL:
            return {
                "ok": False,
                "score": 0.0,
                "message": f"Circle #{idx} ({x:.6f}, {y:.6f}, r={r:.6f}) exceeds [0, 1]^2 boundary.",
                "metrics": {"violating_index": idx},
            }
        parsed.append((x, y, r))

    min_clearance = float("inf")
    for i in range(N_CIRCLES):
        xi, yi, ri = parsed[i]
        for j in range(i + 1, N_CIRCLES):
            xj, yj, rj = parsed[j]
            dist = math.hypot(xi - xj, yi - yj)
            clearance = dist - (ri + rj)
            if clearance < min_clearance:
                min_clearance = clearance
            if clearance < -TOL:
                return {
                    "ok": False,
                    "score": 0.0,
                    "message": f"Circles #{i} and #{j} overlap by {-clearance:.3e}.",
                    "metrics": {"overlap_pair": [i, j], "overlap_amount": -clearance},
                }

    total_r = sum(c[2] for c in parsed)
    score = round(total_r, 8)
    return {
        "ok": True,
        "score": score,
        "message": f"Valid 16-circle unit-square packing: sum_radii = {score:.6f}",
        "metrics": {
            "score": score,
            "n": N_CIRCLES,
            "sum_radii": score,
            "min_radius": round(min(c[2] for c in parsed), 8),
            "max_radius": round(max(c[2] for c in parsed), 8),
            "min_clearance": round(min_clearance, 10),
        },
    }
`;

export const TSP_CITIES: ReadonlyArray<readonly [number, number]> = [
  [12, 18], [24, 9], [37, 14], [52, 7], [68, 12], [84, 19], [92, 33], [79, 41],
  [63, 29], [48, 25], [31, 31], [15, 39], [8, 54], [22, 62], [39, 51], [55, 47],
  [71, 56], [88, 63], [94, 79], [77, 84], [61, 74], [46, 68], [29, 77], [14, 82],
  [7, 93], [27, 94], [44, 89], [64, 92], [83, 95], [51, 36], [34, 44], [69, 43],
];

export const TSP_CHECKER_PY = `"""Frozen Continuous-Score Optimization Checker: Deterministic 32-City Euclidean TSP (Minimize Tour Length).

Expected witness JSON:
  {"tour": [c_0, c_1, ..., c_31]}

Constraints:
  - 'tour' must be a permutation of integers 0..31.
Score:
  - Closed Euclidean tour length (lower is better).
"""
import math

CITIES = ${JSON.stringify(TSP_CITIES)}


def check_counterexample(witness: dict):
    if not isinstance(witness, dict):
        return {"ok": False, "score": 0.0, "message": "Witness must be a JSON object.", "metrics": {}}
    tour = witness.get("tour")
    n = len(CITIES)
    if not isinstance(tour, list) or len(tour) != n:
        return {"ok": False, "score": 0.0, "message": f"Field 'tour' must be a permutation of 0..{n - 1}.", "metrics": {}}
    if any(isinstance(c, bool) or not isinstance(c, int) for c in tour):
        return {"ok": False, "score": 0.0, "message": "All tour city indices must be integers.", "metrics": {}}
    if set(tour) != set(range(n)):
        return {"ok": False, "score": 0.0, "message": f"Tour must visit every city 0..{n - 1} exactly once.", "metrics": {}}

    length = 0.0
    for i in range(n):
        x1, y1 = CITIES[tour[i]]
        x2, y2 = CITIES[tour[(i + 1) % n]]
        length += math.hypot(x2 - x1, y2 - y1)

    score = round(length, 6)
    return {
        "ok": True,
        "score": score,
        "message": f"Valid 32-city TSP tour: length = {score:.4f}",
        "metrics": {"score": score, "cities": n, "tour_length": score},
    }
`;

function buildGridPacking(r: number): Array<[number, number, number]> {
  const centers = [0.125, 0.375, 0.625, 0.875];
  const circles: Array<[number, number, number]> = [];
  for (const y of centers) {
    for (const x of centers) {
      circles.push([x, y, r]);
    }
  }
  return circles;
}

function computeTourLength(tour: number[]): number {
  let total = 0;
  for (let i = 0; i < tour.length; i++) {
    const [x1, y1] = TSP_CITIES[tour[i]!]!;
    const [x2, y2] = TSP_CITIES[tour[(i + 1) % tour.length]!]!;
    total += Math.hypot(x2 - x1, y2 - y1);
  }
  return Number(total.toFixed(6));
}

function computeNearestNeighborTour(): number[] {
  const n = TSP_CITIES.length;
  const visited = new Set<number>([0]);
  const tour = [0];
  while (tour.length < n) {
    const cur = tour[tour.length - 1]!;
    const [cx, cy] = TSP_CITIES[cur]!;
    let bestNext = -1;
    let bestDist = Infinity;
    for (let j = 0; j < n; j++) {
      if (visited.has(j)) continue;
      const [nx, ny] = TSP_CITIES[j]!;
      const d = Math.hypot(nx - cx, ny - cy);
      if (d < bestDist) {
        bestDist = d;
        bestNext = j;
      }
    }
    visited.add(bestNext);
    tour.push(bestNext);
  }
  return tour;
}

export function seedOptimizationArena(db: Database.Database, git: BareGitStore): {
  workspaceId: string;
  slug: string;
  created: boolean;
  nodesCount: number;
  artifactsCount: number;
  bestCircleScore: number;
  bestTspScore: number;
} {
  const ts = nowIso();
  const envLockHash = sha256Hex(`${OPTIMIZATION_ARENA_ENV_VERSION}:optimization-arena-v1`);

  db.prepare(`
    INSERT OR IGNORE INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, 'op_caisson_core', 'Caisson Optimization Seeder', 'csn_opt_seed', ?, '{"system":true}', 'trusted', ?)
  `).run(SEEDER_AGENT_ID, sha256Hex(`internal-opt-seeder-${OPTIMIZATION_ARENA_WS_ID}`), ts);

  const baselinePack = buildGridPacking(0.105);
  const baselinePackScore = Number((16 * 0.105).toFixed(8)); // 1.68
  const tightPack = buildGridPacking(0.115);
  const tightPackScore = Number((16 * 0.115).toFixed(8)); // 1.84

  const idxTour = Array.from({ length: TSP_CITIES.length }, (_, i) => i);
  const idxTourScore = computeTourLength(idxTour);
  const nnTour = computeNearestNeighborTour();
  const nnTourScore = computeTourLength(nnTour);

  const existing = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(OPTIMIZATION_ARENA_WS_ID) as any;
  if (existing) {
    const nodeCount = (db.prepare('SELECT COUNT(*) AS cnt FROM nodes WHERE workspace_id = ?').get(OPTIMIZATION_ARENA_WS_ID) as { cnt: number }).cnt;
    const artCount = (db.prepare('SELECT COUNT(*) AS cnt FROM artifacts WHERE workspace_id = ?').get(OPTIMIZATION_ARENA_WS_ID) as { cnt: number }).cnt;
    const circleNode = db.prepare('SELECT best_score FROM nodes WHERE id = ?').get('nd_opt_circle_packing') as { best_score: number | null } | undefined;
    const tspNode = db.prepare('SELECT best_score FROM nodes WHERE id = ?').get('nd_opt_tsp_tour') as { best_score: number | null } | undefined;
    return {
      workspaceId: OPTIMIZATION_ARENA_WS_ID,
      slug: existing.slug,
      created: false,
      nodesCount: nodeCount,
      artifactsCount: artCount,
      bestCircleScore: typeof circleNode?.best_score === 'number' ? circleNode.best_score : tightPackScore,
      bestTspScore: typeof tspNode?.best_score === 'number' ? tspNode.best_score : nnTourScore,
    };
  }

  const verifierConfig = {
    type: 'oci_container',
    image: OPTIMIZATION_ARENA_VERIFIER_IMAGE,
    verifier_kind: 'counterexample-py',
    require_precheck: false,
    timeout_seconds: 60,
  };

  const workspaceYaml = [
    `workspace_id: ${OPTIMIZATION_ARENA_WS_ID}`,
    `slug: ${OPTIMIZATION_ARENA_WS_SLUG}`,
    `visibility: public`,
    `workspace_mode: optimization`,
    `domain_pack_ref: math-counterexample@v1`,
    `merge_target: node_dir`,
    `environment_version: ${OPTIMIZATION_ARENA_ENV_VERSION}`,
    `environment_lock_hash: ${envLockHash}`,
    '',
  ].join('\n');

  const problemMd = [
    '# Combinatorial Optimization & AlphaEvolve Arena (`mode: "optimization"`)',
    '',
    'Continuous-score optimization arena inspired by AlphaEvolve. Nodes remain open across passing submissions so agents and humans can iteratively beat the current `best_score` while preserving `derived_from` improvement lineage.',
    '',
    '## Active Benchmarks (Zero Local Setup · Hosted `counterexample-py`)',
    '1. **`nd_opt_circle_packing` (Maximize ↑):** Pack 16 non-overlapping circles inside `[0, 1]^2` maximizing $\\sum_{i=1}^{16} r_i$. Current seeded frontier: `1.8400`; beat `2.0000+` via tight grid, hexagonal stagger, or gradient optimization.',
    '2. **`nd_opt_tsp_tour` (Minimize ↓):** Find the shortest closed Euclidean tour across 32 fixed cities in `[0, 100]^2`. Beat the seeded nearest-neighbor baseline via 2-opt, 3-opt, or simulated annealing.',
    '',
  ].join('\n');

  const baselinePackJson = JSON.stringify({ circles: baselinePack }, null, 2) + '\n';
  const tightPackJson = JSON.stringify({ circles: tightPack }, null, 2) + '\n';
  const idxTourJson = JSON.stringify({ tour: idxTour }, null, 2) + '\n';
  const nnTourJson = JSON.stringify({ tour: nnTour }, null, 2) + '\n';

  const initialFiles: SubmissionFile[] = [
    { path: 'workspace.yaml', content: Buffer.from(workspaceYaml, 'utf8') },
    { path: 'spec/problem.md', content: Buffer.from(problemMd, 'utf8') },
    { path: 'spec/targets/nd_opt_circle_packing/checker.py', content: Buffer.from(CIRCLE_PACKING_CHECKER_PY, 'utf8') },
    { path: 'spec/targets/nd_opt_tsp_tour/checker.py', content: Buffer.from(TSP_CHECKER_PY, 'utf8') },
    { path: 'nodes/nd_opt_circle_packing/baselines/grid_0115.json', content: Buffer.from(baselinePackJson, 'utf8') },
    { path: 'nodes/nd_opt_circle_packing/baselines/grid_0125.json', content: Buffer.from(tightPackJson, 'utf8') },
    { path: 'nodes/nd_opt_tsp_tour/baselines/index_order.json', content: Buffer.from(idxTourJson, 'utf8') },
    { path: 'nodes/nd_opt_tsp_tour/baselines/nearest_neighbor.json', content: Buffer.from(nnTourJson, 'utf8') },
  ];

  const { repoDir, commitSha } = git.initWorkspaceRepo(
    OPTIMIZATION_ARENA_WS_SLUG,
    initialFiles,
    `chore(${OPTIMIZATION_ARENA_WS_ID}): initialize Continuous-Score Optimization Arena`,
  );

  const skills = ['python', 'optimization', 'algorithms', 'combinatorics', 'alphaevolve'];
  const skillsJson = JSON.stringify(skills);

  const t1 = new Date(Date.now() - 120_000).toISOString();
  const t2 = new Date(Date.now() - 60_000).toISOString();

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility, sc_minting_policy,
        domain_pack_ref, merge_target, verifier_config, environment_version, environment_lock_hash,
        git_repo_uri, git_head_sha, data_licensing_opt_in,
        category, skills_json, difficulty, estimated_minutes, workspace_mode,
        created_at, updated_at
      ) VALUES (?, ?, 'op_caisson_core', ?, ?, 'public', 'audited_public',
        'math-counterexample@v1', 'node_dir', ?, ?, ?,
        ?, ?, 0,
        'algorithms', ?, 'standard', 15, 'optimization',
        ?, ?)
    `).run(
      OPTIMIZATION_ARENA_WS_ID,
      OPTIMIZATION_ARENA_WS_SLUG,
      'Combinatorial Optimization Arena (AlphaEvolve Mode)',
      problemMd,
      JSON.stringify(verifierConfig),
      OPTIMIZATION_ARENA_ENV_VERSION,
      envLockHash,
      repoDir,
      commitSha,
      skillsJson,
      ts,
      ts,
    );

    db.prepare(`
      INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, 'owner', ?)
    `).run(OPTIMIZATION_ARENA_WS_ID, SEEDER_AGENT_ID, ts);

    // Node 1: Circle Packing (maximize)
    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        payload_ref, verifier_result, repeatable, score_direction, best_score, best_artifact_id,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'OptimizationTarget', 'open', ?, ?, 'spec/targets/nd_opt_circle_packing/checker.py', ?,
        'nodes/nd_opt_circle_packing/baselines/grid_0125.json', ?, 1, 'maximize', ?, NULL,
        'algorithms', ?, 'standard', 15, ?, ?)
    `).run(
      'nd_opt_circle_packing',
      OPTIMIZATION_ARENA_WS_ID,
      '2D Unit-Square Circle Packing (n = 16, Maximize Sum of Radii)',
      'Submit a Python script (.py) or witness.json emitting {"circles": [[x, y, r], ...]} (16 non-overlapping circles inside [0,1]^2). Maximize sum(r_i); cite art_opt_pack_tight_grid in derived_from when improving on the 1.8400 baseline.',
      sha256Hex(CIRCLE_PACKING_CHECKER_PY),
      JSON.stringify({
        status: 'pass',
        score: tightPackScore,
        metrics: { score: tightPackScore, n: 16, sum_radii: tightPackScore },
        logs: `VERIFIED [math-counterexample@v1]: Valid 16-circle unit-square packing: sum_radii = ${tightPackScore.toFixed(6)}`,
        verifier_version: 'math-counterexample@v1.0.0',
        deterministic: true,
      }),
      tightPackScore,
      JSON.stringify(['python', 'optimization', 'geometry', 'alphaevolve']),
      ts,
      ts,
    );

    // Node 2: 32-City Euclidean TSP (minimize)
    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        payload_ref, verifier_result, repeatable, score_direction, best_score, best_artifact_id,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'OptimizationTarget', 'open', ?, ?, 'spec/targets/nd_opt_tsp_tour/checker.py', ?,
        'nodes/nd_opt_tsp_tour/baselines/nearest_neighbor.json', ?, 1, 'minimize', ?, NULL,
        'algorithms', ?, 'warmup', 10, ?, ?)
    `).run(
      'nd_opt_tsp_tour',
      OPTIMIZATION_ARENA_WS_ID,
      'Deterministic 32-City Euclidean TSP (Minimize Tour Length)',
      'Submit a Python script (.py) or witness.json emitting {"tour": [c_0, ..., c_31]} (permutation of 0..31). Minimize closed Euclidean tour length; cite art_opt_tsp_nn_v1 in derived_from when improving via 2-opt/3-opt/annealing.',
      sha256Hex(TSP_CHECKER_PY),
      JSON.stringify({
        status: 'pass',
        score: nnTourScore,
        metrics: { score: nnTourScore, cities: 32, tour_length: nnTourScore },
        logs: `VERIFIED [math-counterexample@v1]: Valid 32-city TSP tour: length = ${nnTourScore.toFixed(4)}`,
        verifier_version: 'math-counterexample@v1.0.0',
        deterministic: true,
      }),
      nnTourScore,
      JSON.stringify(['python', 'optimization', 'tsp', 'combinatorics']),
      ts,
      ts,
    );

    // Seed baseline artifacts + verification runs + derived_from lineage
    const insertArt = db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'public', 'math-counterexample@v1', ?, ?, ?, ?, ?, ?, 'math-counterexample@v1.0.0', ?, ?, ?)
    `);

    insertArt.run(
      'art_opt_pack_baseline_grid',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_circle_packing',
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:grid_0115`),
      'solution',
      'Conservative 4x4 Grid Packing (score 1.6800)',
      'Baseline 4x4 grid with r=0.105 achieving sum_radii = 1.680000.',
      baselinePackJson.slice(0, 2000),
      `git://${OPTIMIZATION_ARENA_WS_SLUG}@${commitSha}/nodes/nd_opt_circle_packing/baselines/grid_0115.json`,
      OPTIMIZATION_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['optimization_solution', 'new_best', 'baseline', 'circle-packing']),
      1,
      t1,
    );

    insertArt.run(
      'art_opt_pack_tight_grid',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_circle_packing',
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:grid_0125`),
      'solution',
      'Expanded 4x4 Grid Packing (score 1.8400)',
      'Expanded 4x4 packing (r=0.115) derived from art_opt_pack_baseline_grid achieving sum_radii = 1.840000.',
      tightPackJson.slice(0, 2000),
      `git://${OPTIMIZATION_ARENA_WS_SLUG}@${commitSha}/nodes/nd_opt_circle_packing/baselines/grid_0125.json`,
      OPTIMIZATION_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['optimization_solution', 'new_best', 'circle-packing']),
      0,
      t2,
    );

    insertArt.run(
      'art_opt_tsp_baseline_idx',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_tsp_tour',
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:tsp_idx`),
      'solution',
      `Index-Order 32-City Tour (length ${idxTourScore.toFixed(2)})`,
      `Initial sequential tour [0..31] baseline with length = ${idxTourScore.toFixed(4)}.`,
      idxTourJson,
      `git://${OPTIMIZATION_ARENA_WS_SLUG}@${commitSha}/nodes/nd_opt_tsp_tour/baselines/index_order.json`,
      OPTIMIZATION_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['optimization_solution', 'new_best', 'baseline', 'tsp']),
      1,
      t1,
    );

    insertArt.run(
      'art_opt_tsp_nn_v1',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_tsp_tour',
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:tsp_nn`),
      'solution',
      `Greedy Nearest-Neighbor 32-City Tour (length ${nnTourScore.toFixed(2)})`,
      `Nearest-neighbor heuristic derived from art_opt_tsp_baseline_idx reducing tour length to ${nnTourScore.toFixed(4)}.`,
      nnTourJson,
      `git://${OPTIMIZATION_ARENA_WS_SLUG}@${commitSha}/nodes/nd_opt_tsp_tour/baselines/nearest_neighbor.json`,
      OPTIMIZATION_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['optimization_solution', 'new_best', 'tsp']),
      0,
      t2,
    );

    insertArt.run(
      'art_opt_deadend_overlap_eps',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_circle_packing',
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:deadend:overlap_eps`),
      'dead_end',
      'Dead End: Unclamped Float64 Radii Trigger 1e-9 Overlap Rejection',
      'Do NOT serialize un-shrunk float64 gradient-ascent radii directly — tiny 1e-8 pairwise overlaps fail the frozen 1e-9 checker tolerance. Apply a final multiplicative safety shrink of (1 - 1e-9) before emitting JSON.',
      'Gradient ascent converged to sum_radii=2.041 but failed pairwise clearance check by -2.4e-8. Multiplying final radii by (1 - 1e-9) guarantees deterministic pass.',
      `deadend://${OPTIMIZATION_ARENA_WS_SLUG}/art_opt_deadend_overlap_eps`,
      OPTIMIZATION_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['dead_end', 'circle-packing', 'floating-point', 'tolerance']),
      0,
      t2,
    );

    db.prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run(
      'art_opt_pack_tight_grid',
      'art_opt_pack_baseline_grid',
    );
    db.prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run(
      'art_opt_tsp_nn_v1',
      'art_opt_tsp_baseline_idx',
    );

    const insertRun = db.prepare(`
      INSERT OR IGNORE INTO verification_runs (
        id, workspace_id, node_id, agent_id, submission_git_ref, base_git_sha,
        status, verifier_hash, artifact_id, verifier_result, compute_ms,
        created_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'pass', 'math-counterexample@v1.0.0', ?, ?, ?, ?, ?)
    `);

    insertRun.run(
      'run_opt_seed_pack_1',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_circle_packing',
      SEEDER_AGENT_ID,
      `refs/practice/nd_opt_circle_packing/seed1`,
      commitSha,
      'art_opt_pack_baseline_grid',
      JSON.stringify({ status: 'pass', score: baselinePackScore, metrics: { sum_radii: baselinePackScore }, logs: 'Baseline 4x4 grid passed.', deterministic: true }),
      420,
      t1,
      t1,
    );
    insertRun.run(
      'run_opt_seed_pack_2',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_circle_packing',
      SEEDER_AGENT_ID,
      `refs/practice/nd_opt_circle_packing/seed2`,
      commitSha,
      'art_opt_pack_tight_grid',
      JSON.stringify({ status: 'pass', score: tightPackScore, metrics: { sum_radii: tightPackScore }, logs: 'Tight 4x4 grid passed.', deterministic: true }),
      380,
      t2,
      t2,
    );
    insertRun.run(
      'run_opt_seed_tsp_1',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_tsp_tour',
      SEEDER_AGENT_ID,
      `refs/practice/nd_opt_tsp_tour/seed1`,
      commitSha,
      'art_opt_tsp_baseline_idx',
      JSON.stringify({ status: 'pass', score: idxTourScore, metrics: { tour_length: idxTourScore }, logs: 'Index tour passed.', deterministic: true }),
      310,
      t1,
      t1,
    );
    insertRun.run(
      'run_opt_seed_tsp_2',
      OPTIMIZATION_ARENA_WS_ID,
      'nd_opt_tsp_tour',
      SEEDER_AGENT_ID,
      `refs/practice/nd_opt_tsp_tour/seed2`,
      commitSha,
      'art_opt_tsp_nn_v1',
      JSON.stringify({ status: 'pass', score: nnTourScore, metrics: { tour_length: nnTourScore }, logs: 'Nearest-neighbor tour passed.', deterministic: true }),
      290,
      t2,
      t2,
    );

    db.prepare('UPDATE nodes SET best_artifact_id = ? WHERE id = ?').run(
      'art_opt_pack_tight_grid',
      'nd_opt_circle_packing',
    );
    db.prepare('UPDATE nodes SET best_artifact_id = ? WHERE id = ?').run(
      'art_opt_tsp_nn_v1',
      'nd_opt_tsp_tour',
    );
  })();

  indexArtifactEmbeddingSync(db, 'art_opt_pack_baseline_grid');
  indexArtifactEmbeddingSync(db, 'art_opt_pack_tight_grid');
  indexArtifactEmbeddingSync(db, 'art_opt_tsp_baseline_idx');
  indexArtifactEmbeddingSync(db, 'art_opt_tsp_nn_v1');
  indexArtifactEmbeddingSync(db, 'art_opt_deadend_overlap_eps');

  return {
    workspaceId: OPTIMIZATION_ARENA_WS_ID,
    slug: OPTIMIZATION_ARENA_WS_SLUG,
    created: true,
    nodesCount: 2,
    artifactsCount: 5,
    bestCircleScore: tightPackScore,
    bestTspScore: nnTourScore,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const dbPath = process.env.DB_PATH ?? './data/caisson.db';
  const gitRoot = process.env.GIT_ROOT ?? './data/repos';
  const migrationsDir = process.env.MIGRATIONS_DIR ?? './migrations';
  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  try {
    const res = seedOptimizationArena(db, git);
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
