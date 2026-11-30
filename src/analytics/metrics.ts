// src/analytics/metrics.ts
// Phase 0 Pilot Exit-Gate Scorecard, Full Metric Catalog, Swarm Sprint Leaderboard S(o),
// and Automated Token-Savings Report (Doc 05 §4 & Doc 07 §5.2, E2-3).

import type Database from 'better-sqlite3';
import { nowIso } from '../db/sqlite.js';
import { scanLeanStaticTripwire } from '../preflight/leanTripwire.js';
import type { BareGitStore } from '../storage/gitStore.js';

export interface MetricsOptions {
  /** Restrict analytics to a single workspace ID or slug (Gate 1 still checks cross-workspace organic reuse globally). */
  workspaceId?: string;
  /** Optional solo-baseline workspace ID for paired Track 1 split-run token comparison (Gate 3). */
  baselineWorkspaceId?: string;
  /** Compute unit rate in USD per server verification second (default: $0.00055/s ~= 2 vCPU + 4 GiB Modal/gVisor). */
  computeUsdPerSecond?: number;
  /** Operator IDs to exclude from Gate 1 voluntary reuse count (e.g. founder/system accounts). */
  excludeOperatorIds?: string[];
  /** Optional BareGitStore to perform live soundness scan of committed `.lean` files on `main` for Gate 4. */
  git?: BareGitStore;
  /** Override current time (ISO-8601) for deterministic testing. */
  now?: string;
}

export type GateStatus = 'pass' | 'fail' | 'insufficient_data';

export interface ExitGateResult {
  id: number;
  name: string;
  status: GateStatus;
  threshold: string;
  actual: string;
  details: Record<string, unknown>;
}

export interface OperatorLeaderboardEntry {
  rank: number;
  operator_id: string;
  display_names: string[];
  verified_artifacts: number;
  base_points: number;
  external_reuse_points: number;
  external_reuse_count: number;
  self_citations_excluded: number;
  dead_end_points: number;
  dead_end_exposures_external: number;
  audit_defect_points: number;
  audit_defects_caught: number;
  slop_penalty_points: number;
  tripwire_bypasses: number;
  abandoned_leases: number;
  total_score: number;
  open_weight: boolean;
  badges: string[];
}

export interface TokenSavingsSummary {
  solo_runs_with_tokens: number;
  swarm_runs_with_tokens: number;
  solo_median_tokens: number | null;
  swarm_median_tokens: number | null;
  token_reduction_pct: number | null;
  estimated_total_tokens_saved: number;
  solo_runs_with_attempts: number;
  swarm_runs_with_attempts: number;
  solo_median_attempts: number | null;
  swarm_median_attempts: number | null;
  attempt_reduction_pct: number | null;
  total_cache_hits_reported: number;
  total_dead_ends_consulted_reported: number;
}

export interface Phase0MetricCatalog {
  verified_artifacts_total: number;
  verified_lemmas_total: number;
  verified_lemmas_per_week: number;
  lease_acquires: number;
  lease_conflicts: number;
  lease_expired_events: number;
  lease_completion_rate_pct: number | null;
  stale_timeout_rate_pct: number | null;
  dead_ends_logged_total: number;
  dead_ends_consumed_by_peers: number;
  dead_end_avoidance_rate_pct: number | null;
  cross_operator_reuse_artifacts: number;
  cross_operator_reuse_rate_pct: number | null;
  formalization_audits_total: number;
  formalization_audits_defects_caught: number;
  formalization_audit_defect_rate_pct: number | null;
  prechecked_submissions: number;
  prechecked_pass_rate_pct: number | null;
  verification_latency_p50_ms: number | null;
  verification_latency_p95_ms: number | null;
}

export interface PilotMetricsReport {
  generated_at: string;
  scope: {
    workspace_id: string | null;
    baseline_workspace_id: string | null;
    compute_usd_per_sec: number;
  };
  overall_phase1_ready: boolean;
  exit_gates: ExitGateResult[];
  catalog: Phase0MetricCatalog;
  token_savings: TokenSavingsSummary;
  leaderboard: OperatorLeaderboardEntry[];
}

const ALLOWED_LEAN_AXIOMS = new Set(['propext', 'Classical.choice', 'Quot.sound']);
const OPEN_WEIGHT_MODEL_RX = /(qwen|deepseek|llama|mistral|mixtral|gemma|phi-|yi-|command-r|olmo|open[-_]?weight)/i;

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function percentile(values: number[], p: number): number | null {
  if (values.length === 0) return null;
  if (p === 0.5) return median(values);
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function round4(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

function resolveOptionalWorkspaceId(db: Database.Database, idOrSlug?: string): string | null {
  if (!idOrSlug) return null;
  const row = db
    .prepare('SELECT id FROM workspaces WHERE id = ? OR slug = ?')
    .get(idOrSlug, idOrSlug) as { id: string } | undefined;
  return row?.id ?? idOrSlug;
}

/**
 * Computes the complete Phase 0 Exit-Gate Scorecard, Metric Catalog, Token-Savings Report,
 * and Swarm Sprint Leaderboard S(o) (strictly excluding self-citations).
 */
export function computePilotReport(
  db: Database.Database,
  opts: MetricsOptions = {},
): PilotMetricsReport {
  const generatedAt = opts.now ?? nowIso();
  const scopeWsId = resolveOptionalWorkspaceId(db, opts.workspaceId);
  const baselineWsId = resolveOptionalWorkspaceId(db, opts.baselineWorkspaceId);
  const computeUsdPerSec =
    opts.computeUsdPerSecond ??
    Number(process.env.CAISSON_COMPUTE_USD_PER_SEC ?? '0.00055');
  const excludedOps = new Set(opts.excludeOperatorIds ?? []);

  // Load agent -> operator directory
  const agents = db.prepare('SELECT * FROM agent_identities').all() as any[];
  const agentById = new Map<string, any>();
  const internalAgentIds = new Set<string>();
  const operatorDisplayNames = new Map<string, Set<string>>();
  const operatorOpenWeight = new Map<string, boolean>();

  for (const ag of agents) {
    agentById.set(ag.id, ag);
    if (ag.rate_limit_tier === 'internal') {
      internalAgentIds.add(ag.id);
    }
    const names = operatorDisplayNames.get(ag.operator_id) ?? new Set<string>();
    names.add(ag.display_name);
    operatorDisplayNames.set(ag.operator_id, names);

    const meta = safeJsonParse<Record<string, unknown>>(ag.model_metadata, {});
    const metaStr = JSON.stringify(meta);
    if (meta.open_weight === true || OPEN_WEIGHT_MODEL_RX.test(metaStr)) {
      operatorOpenWeight.set(ag.operator_id, true);
    }
  }

  const workspaces = db.prepare('SELECT * FROM workspaces').all() as any[];
  const wsById = new Map<string, any>(workspaces.map((w) => [w.id, w]));

  // ---------------------------------------------------------------------------
  // GATE 1: Voluntary Organic Reuse (>= 3 distinct teams in >= 2 workspaces)
  // ---------------------------------------------------------------------------
  const operatorWorkspaces = new Map<string, Set<string>>();
  for (const ws of workspaces) {
    if (!excludedOps.has(ws.owner_operator_id)) {
      const set = operatorWorkspaces.get(ws.owner_operator_id) ?? new Set<string>();
      set.add(ws.id);
      operatorWorkspaces.set(ws.owner_operator_id, set);
    }
  }
  const memberRows = db
    .prepare(`
      SELECT wm.workspace_id, a.operator_id, a.rate_limit_tier
      FROM workspace_members wm
      JOIN agent_identities a ON a.id = wm.agent_id
    `)
    .all() as Array<{ workspace_id: string; operator_id: string; rate_limit_tier: string }>;

  for (const m of memberRows) {
    if (m.rate_limit_tier === 'internal' || excludedOps.has(m.operator_id)) continue;
    const set = operatorWorkspaces.get(m.operator_id) ?? new Set<string>();
    set.add(m.workspace_id);
    operatorWorkspaces.set(m.operator_id, set);
  }

  const qualifyingReuseTeams = Array.from(operatorWorkspaces.entries())
    .filter(([, wsSet]) => wsSet.size >= 2)
    .map(([operator_id, wsSet]) => ({ operator_id, workspaces: Array.from(wsSet).sort() }))
    .sort((a, b) => b.workspaces.length - a.workspaces.length || a.operator_id.localeCompare(b.operator_id));

  const gate1: ExitGateResult = {
    id: 1,
    name: 'Voluntary Organic Reuse',
    status: qualifyingReuseTeams.length >= 3 ? 'pass' : 'fail',
    threshold: '>= 3 distinct teams in >= 2 workspaces',
    actual: `${qualifyingReuseTeams.length} distinct team(s)`,
    details: {
      qualifying_teams: qualifyingReuseTeams,
      total_active_teams: operatorWorkspaces.size,
    },
  };

  // Load scoped nodes, edges, artifacts, lineage, runs, events
  const wsWhere = scopeWsId ? 'WHERE workspace_id = ?' : '';
  const wsParams = scopeWsId ? [scopeWsId] : [];

  const nodes = db.prepare(`SELECT * FROM nodes ${wsWhere}`).all(...wsParams) as any[];
  const nodeById = new Map<string, any>(nodes.map((n) => [n.id, n]));

  const edges = db.prepare(`SELECT * FROM node_edges ${wsWhere}`).all(...wsParams) as any[];
  const dependsParentsByNode = new Map<string, Set<string>>();
  const dependsChildrenByNode = new Map<string, Set<string>>();
  for (const e of edges) {
    if (e.edge_type === 'depends_on') {
      const pSet = dependsParentsByNode.get(e.child_node_id) ?? new Set<string>();
      pSet.add(e.parent_node_id);
      dependsParentsByNode.set(e.child_node_id, pSet);

      const cSet = dependsChildrenByNode.get(e.parent_node_id) ?? new Set<string>();
      cSet.add(e.child_node_id);
      dependsChildrenByNode.set(e.parent_node_id, cSet);
    }
  }

  const artifacts = db.prepare(`SELECT * FROM artifacts ${wsWhere}`).all(...wsParams) as any[];
  const artifactById = new Map<string, any>(artifacts.map((a) => [a.id, a]));
  const verifiedArtifacts = artifacts.filter((a) => a.artifact_type !== 'dead_end');
  const deadEndArtifacts = artifacts.filter((a) => a.artifact_type === 'dead_end');

  const lineageRows = db.prepare('SELECT artifact_id, parent_artifact_id FROM artifact_lineage').all() as Array<{
    artifact_id: string;
    parent_artifact_id: string;
  }>;
  const parentsOfArt = new Map<string, string[]>();
  const childrenOfArt = new Map<string, string[]>();
  for (const l of lineageRows) {
    if (!artifactById.has(l.artifact_id) || !artifactById.has(l.parent_artifact_id)) continue;
    const pList = parentsOfArt.get(l.artifact_id) ?? [];
    pList.push(l.parent_artifact_id);
    parentsOfArt.set(l.artifact_id, pList);

    const cList = childrenOfArt.get(l.parent_artifact_id) ?? [];
    cList.push(l.artifact_id);
    childrenOfArt.set(l.parent_artifact_id, cList);
  }

  // ---------------------------------------------------------------------------
  // GATE 2: True Multi-Owner Closure (>= 3 sub-problems, >= 5 chained lemmas, >= 2 operators)
  // ---------------------------------------------------------------------------
  const verifiedArtIds = new Set(verifiedArtifacts.map((a) => a.id));
  const terminalVerified = verifiedArtifacts.filter((a) => {
    const kids = (childrenOfArt.get(a.id) ?? []).filter((cid) => verifiedArtIds.has(cid));
    return kids.length === 0;
  });

  const qualifyingSubproblems: Array<{
    root_artifact_id: string;
    workspace_id: string;
    chain_size: number;
    distinct_operators: string[];
  }> = [];

  for (const rootArt of terminalVerified) {
    const visited = new Set<string>([rootArt.id]);
    const queue = [rootArt.id];
    while (queue.length > 0) {
      const curr = queue.shift()!;
      for (const pId of parentsOfArt.get(curr) ?? []) {
        if (verifiedArtIds.has(pId) && !visited.has(pId)) {
          visited.add(pId);
          queue.push(pId);
        }
      }
    }
    const ops = new Set<string>();
    for (const id of visited) {
      const art = artifactById.get(id);
      const ag = art ? agentById.get(art.author_agent_id) : null;
      if (ag?.operator_id) ops.add(ag.operator_id);
    }
    if (visited.size >= 5 && ops.size >= 2) {
      qualifyingSubproblems.push({
        root_artifact_id: rootArt.id,
        workspace_id: rootArt.workspace_id,
        chain_size: visited.size,
        distinct_operators: Array.from(ops).sort(),
      });
    }
  }

  const gate2: ExitGateResult = {
    id: 2,
    name: 'True Multi-Owner Closure',
    status: qualifyingSubproblems.length >= 3 ? 'pass' : 'fail',
    threshold: '>= 3 sub-problems (>= 5 chained lemmas, >= 2 distinct operators)',
    actual: `${qualifyingSubproblems.length} qualifying sub-problem(s)`,
    details: {
      qualifying_subproblems: qualifyingSubproblems,
    },
  };

  // Load verification runs & MCP tool events
  const runsQuery =
    scopeWsId && baselineWsId && scopeWsId !== baselineWsId
      ? 'SELECT * FROM verification_runs WHERE workspace_id IN (?, ?)'
      : scopeWsId
        ? 'SELECT * FROM verification_runs WHERE workspace_id = ?'
        : 'SELECT * FROM verification_runs';
  const runsParams =
    scopeWsId && baselineWsId && scopeWsId !== baselineWsId
      ? [scopeWsId, baselineWsId]
      : scopeWsId
        ? [scopeWsId]
        : [];
  const allRuns = db.prepare(runsQuery).all(...runsParams) as any[];
  const scopedRuns = scopeWsId ? allRuns.filter((r) => r.workspace_id === scopeWsId) : allRuns;
  const passedScopedRuns = scopedRuns.filter((r) => r.status === 'pass');

  const events = db.prepare(`SELECT * FROM mcp_tool_events ${wsWhere}`).all(...wsParams) as any[];

  // ---------------------------------------------------------------------------
  // GATE 3: Measurable Efficiency Gain (>= 20% reduction in tokens or attempts vs solo)
  // ---------------------------------------------------------------------------
  const soloTokens: number[] = [];
  const swarmTokens: number[] = [];
  const soloAttempts: number[] = [];
  const swarmAttempts: number[] = [];
  let totalCacheHitsReported = 0;
  let totalDeadEndsConsultedReported = 0;

  for (const r of allRuns) {
    if (r.status !== 'pass') continue;
    const precheck = safeJsonParse<Record<string, any>>(r.precheck_proof, {});
    const tel = precheck?.client_telemetry ?? {};
    const payloadMeta = safeJsonParse<Record<string, any>>(r.payload_meta, {});
    const derivedFrom: string[] = Array.isArray(payloadMeta.derived_from) ? payloadMeta.derived_from : [];
    const cacheHits: string[] = Array.isArray(tel.cache_hits_used) ? tel.cache_hits_used : [];
    const deadEndsConsulted: string[] = Array.isArray(tel.dead_ends_consulted) ? tel.dead_ends_consulted : [];

    totalCacheHitsReported += cacheHits.length;
    totalDeadEndsConsultedReported += deadEndsConsulted.length;

    const hasTokenSample =
      typeof tel.estimated_input_tokens === 'number' || typeof tel.estimated_output_tokens === 'number';
    const tokenTotal =
      (typeof tel.estimated_input_tokens === 'number' ? tel.estimated_input_tokens : 0) +
      (typeof tel.estimated_output_tokens === 'number' ? tel.estimated_output_tokens : 0);
    const hasAttemptSample = typeof tel.local_compile_attempts === 'number';

    let cohort: 'solo' | 'swarm';
    if (baselineWsId) {
      cohort = r.workspace_id === baselineWsId ? 'solo' : 'swarm';
    } else if (tel.cohort === 'solo' || tel.cohort === 'baseline') {
      cohort = 'solo';
    } else if (tel.cohort === 'swarm') {
      cohort = 'swarm';
    } else {
      cohort =
        derivedFrom.length > 0 || cacheHits.length > 0 || deadEndsConsulted.length > 0
          ? 'swarm'
          : 'solo';
    }

    if (hasTokenSample) {
      if (cohort === 'solo') soloTokens.push(tokenTotal);
      else swarmTokens.push(tokenTotal);
    }
    if (hasAttemptSample) {
      if (cohort === 'solo') soloAttempts.push(tel.local_compile_attempts);
      else swarmAttempts.push(tel.local_compile_attempts);
    }
  }

  const soloMedianTokens = median(soloTokens);
  const swarmMedianTokens = median(swarmTokens);
  const tokenReductionPct =
    soloMedianTokens !== null && soloMedianTokens > 0 && swarmMedianTokens !== null
      ? round2(((soloMedianTokens - swarmMedianTokens) / soloMedianTokens) * 100)
      : null;

  const soloMedianAttempts = median(soloAttempts);
  const swarmMedianAttempts = median(swarmAttempts);
  const attemptReductionPct =
    soloMedianAttempts !== null && soloMedianAttempts > 0 && swarmMedianAttempts !== null
      ? round2(((soloMedianAttempts - swarmMedianAttempts) / soloMedianAttempts) * 100)
      : null;

  const estimatedTotalTokensSaved =
    soloMedianTokens !== null && swarmMedianTokens !== null
      ? Math.max(0, Math.round((soloMedianTokens - swarmMedianTokens) * swarmTokens.length))
      : 0;

  const tokenSavings: TokenSavingsSummary = {
    solo_runs_with_tokens: soloTokens.length,
    swarm_runs_with_tokens: swarmTokens.length,
    solo_median_tokens: soloMedianTokens !== null ? round2(soloMedianTokens) : null,
    swarm_median_tokens: swarmMedianTokens !== null ? round2(swarmMedianTokens) : null,
    token_reduction_pct: tokenReductionPct,
    estimated_total_tokens_saved: estimatedTotalTokensSaved,
    solo_runs_with_attempts: soloAttempts.length,
    swarm_runs_with_attempts: swarmAttempts.length,
    solo_median_attempts: soloMedianAttempts !== null ? round2(soloMedianAttempts) : null,
    swarm_median_attempts: swarmMedianAttempts !== null ? round2(swarmMedianAttempts) : null,
    attempt_reduction_pct: attemptReductionPct,
    total_cache_hits_reported: totalCacheHitsReported,
    total_dead_ends_consulted_reported: totalDeadEndsConsultedReported,
  };

  let gate3Status: GateStatus;
  if (tokenReductionPct === null && attemptReductionPct === null) {
    gate3Status = 'insufficient_data';
  } else if (
    (tokenReductionPct !== null && tokenReductionPct >= 20) ||
    (attemptReductionPct !== null && attemptReductionPct >= 20)
  ) {
    gate3Status = 'pass';
  } else {
    gate3Status = 'fail';
  }

  const gate3: ExitGateResult = {
    id: 3,
    name: 'Measurable Efficiency Gain',
    status: gate3Status,
    threshold: '>= 20% reduction in tokens or compile attempts vs. solo baseline',
    actual:
      tokenReductionPct !== null || attemptReductionPct !== null
        ? `tokens: ${tokenReductionPct !== null ? `${tokenReductionPct}%` : 'n/a'}, attempts: ${attemptReductionPct !== null ? `${attemptReductionPct}%` : 'n/a'}`
        : 'insufficient telemetry',
    details: { ...tokenSavings },
  };

  // ---------------------------------------------------------------------------
  // GATE 4: Zero-Slop Soundness (0 merges with sorry, disallowed axioms, or bypasses)
  // ---------------------------------------------------------------------------
  const soundnessViolations: Array<{ artifact_id: string; node_id: string; reason: string }> = [];

  for (const art of verifiedArtifacts) {
    const node = nodeById.get(art.source_node_id);
    const ws = wsById.get(art.workspace_id);
    const verifierCfg = safeJsonParse<Record<string, any>>(ws?.verifier_config, {});
    const envLockCfg = verifierCfg?.environment_lock ?? {};

    if (node?.verifier_result) {
      const vr = safeJsonParse<Record<string, any>>(node.verifier_result, {});
      if (vr.status && vr.status !== 'pass') {
        soundnessViolations.push({
          artifact_id: art.id,
          node_id: art.source_node_id,
          reason: `Verified artifact's node has non-pass verifier status '${vr.status}'`,
        });
      }
      const metrics = vr.metrics ?? {};
      if (metrics.statement_equivalent === false) {
        soundnessViolations.push({
          artifact_id: art.id,
          node_id: art.source_node_id,
          reason: 'Statement equivalence check failed',
        });
      }
      const axioms: unknown[] = Array.isArray(metrics.axioms)
        ? metrics.axioms
        : Array.isArray(metrics.disallowed_axioms)
          ? metrics.disallowed_axioms
          : [];
      const badAxioms = axioms
        .map(String)
        .filter((ax) => !ALLOWED_LEAN_AXIOMS.has(ax));
      if (badAxioms.length > 0) {
        soundnessViolations.push({
          artifact_id: art.id,
          node_id: art.source_node_id,
          reason: `Disallowed kernel axioms: ${badAxioms.join(', ')}`,
        });
      }
    }

    // Static tripwire check on committed Lean payload (live Git if provided, else payload_preview)
    const isLean =
      art.payload_uri.endsWith('.lean') ||
      Boolean(ws?.domain_pack_ref?.startsWith('math-lean4') && art.artifact_type === 'lemma');
    if (isLean) {
      let leanSrc: string | null = null;
      if (opts.git && ws && node?.payload_ref) {
        leanSrc = opts.git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.payload_ref);
      }
      if (leanSrc === null) {
        leanSrc = String(art.payload_preview ?? '');
      }
      const scan = scanLeanStaticTripwire(leanSrc, {
        allowNativeDecide: Boolean(envLockCfg.allow_native_decide),
        allowBvDecide: Boolean(envLockCfg.allow_bv_decide),
      });
      if (!scan.ok) {
        soundnessViolations.push({
          artifact_id: art.id,
          node_id: art.source_node_id,
          reason: `Lean static tripwire violation: ${scan.rule} at line ${scan.line}`,
        });
      }
    }
  }

  const gate4: ExitGateResult = {
    id: 4,
    name: 'Zero-Slop Soundness',
    status: soundnessViolations.length === 0 ? 'pass' : 'fail',
    threshold: '0 merges with sorry, disallowed axioms, or statement-weakening bypasses',
    actual: `${soundnessViolations.length} violation(s) across ${verifiedArtifacts.length} verified artifact(s)`,
    details: {
      verified_artifacts_checked: verifiedArtifacts.length,
      violations: soundnessViolations,
    },
  };

  // ---------------------------------------------------------------------------
  // GATE 5: Sustainable Sandbox Economics (< $0.15 median compute cost per verified lemma)
  // ---------------------------------------------------------------------------
  const computeMsValues = passedScopedRuns
    .map((r) => r.compute_ms)
    .filter((ms): ms is number => typeof ms === 'number' && ms >= 0);
  const costsUsd = computeMsValues.map((ms) => (ms / 1000) * computeUsdPerSec);
  const medianCostUsd = median(costsUsd);
  const totalCostUsd = costsUsd.reduce((sum, c) => sum + c, 0);

  const gate5: ExitGateResult = {
    id: 5,
    name: 'Sustainable Sandbox Economics',
    status:
      medianCostUsd === null
        ? 'insufficient_data'
        : medianCostUsd < 0.15
          ? 'pass'
          : 'fail',
    threshold: '< $0.15 median server verification cost per verified lemma',
    actual: medianCostUsd !== null ? `$${round4(medianCostUsd)} median` : 'no completed verification runs',
    details: {
      passed_runs_measured: computeMsValues.length,
      median_cost_usd: medianCostUsd !== null ? round4(medianCostUsd) : null,
      mean_cost_usd: costsUsd.length > 0 ? round4(totalCostUsd / costsUsd.length) : null,
      total_cost_usd: round4(totalCostUsd),
      compute_usd_per_sec: computeUsdPerSec,
    },
  };

  const exitGates = [gate1, gate2, gate3, gate4, gate5];

  // ---------------------------------------------------------------------------
  // FULL PHASE 0 METRIC CATALOG (Doc 05 §4.2)
  // ---------------------------------------------------------------------------
  const verifiedLemmas = verifiedArtifacts.filter(
    (a) => a.artifact_type === 'lemma' || nodeById.get(a.source_node_id)?.type === 'Lemma',
  );
  let verifiedLemmasPerWeek = verifiedLemmas.length;
  if (verifiedLemmas.length > 0) {
    const timestamps = verifiedLemmas.map((a) => Date.parse(a.created_at)).filter((t) => Number.isFinite(t));
    if (timestamps.length >= 2) {
      const spanWeeks = Math.max(1, (Math.max(...timestamps) - Math.min(...timestamps)) / (7 * 86_400_000));
      verifiedLemmasPerWeek = round2(verifiedLemmas.length / spanWeeks);
    }
  }

  const leaseAcquires = events.filter((e) => e.tool_name === 'claim_node' && e.outcome_code === 'OK').length;
  const leaseConflicts = events.filter((e) => e.tool_name === 'claim_node' && e.outcome_code === 'LEASE_CONFLICT').length;
  const leaseExpiredEvents = events.filter((e) => e.tool_name === 'claim_node' && e.outcome_code === 'LEASE_EXPIRED').length;
  const currentlyExpiredNodes = nodes.filter(
    (n) => n.status === 'claimed' && n.claim_expires_at && n.claim_expires_at < generatedAt,
  ).length;
  const totalLeaseTimeouts = leaseExpiredEvents + currentlyExpiredNodes;

  // Dead-end peer exposure tracking (used for both Metric Catalog & Leaderboard C_ext(d))
  const deadEndById = new Map<string, any>(deadEndArtifacts.map((d) => [d.id, d]));

  // Track earliest peer exposure per (deadEndId -> operator_id -> earliest_exposed_ts)
  const deadEndExposureTime = new Map<string, Map<string, string>>();
  // Track latest claim/submit timestamp per (workspace_id, operator_id) to ensure exposure was PRIOR to claiming/closing
  const operatorLatestActionByWs = new Map<string, string>();

  for (const ev of events) {
    const ag = agentById.get(ev.agent_id);
    if (!ag) continue;
    if ((ev.tool_name === 'claim_node' || ev.tool_name === 'submit_artifact') && ev.workspace_id) {
      const key = `${ev.workspace_id}:${ag.operator_id}`;
      const prev = operatorLatestActionByWs.get(key);
      if (!prev || ev.created_at > prev) {
        operatorLatestActionByWs.set(key, ev.created_at);
      }
    }
  }
  for (const ev of events) {
    if (ev.tool_name !== 'query_cache' && ev.tool_name !== 'read_graph') continue;
    const ag = agentById.get(ev.agent_id);
    if (!ag) continue;
    const returned = safeJsonParse<string[]>(ev.returned_ids, []);
    for (const id of returned) {
      const de = deadEndById.get(id);
      if (!de) continue;
      const authorOp = agentById.get(de.author_agent_id)?.operator_id;
      if (authorOp === ag.operator_id) continue; // strict self-exposure exclusion
      const byOp = deadEndExposureTime.get(id) ?? new Map<string, string>();
      const prev = byOp.get(ag.operator_id);
      if (!prev || ev.created_at < prev) {
        byOp.set(ag.operator_id, ev.created_at);
      }
      deadEndExposureTime.set(id, byOp);
    }
  }
  // Also include opt-in client_telemetry.dead_ends_consulted (explicitly reported prior consultation)
  for (const r of scopedRuns) {
    const ag = agentById.get(r.agent_id);
    if (!ag) continue;
    const precheck = safeJsonParse<Record<string, any>>(r.precheck_proof, {});
    const consulted: string[] = Array.isArray(precheck?.client_telemetry?.dead_ends_consulted)
      ? precheck.client_telemetry.dead_ends_consulted
      : [];
    for (const id of consulted) {
      const de = deadEndById.get(id);
      if (!de) continue;
      const authorOp = agentById.get(de.author_agent_id)?.operator_id;
      if (authorOp === ag.operator_id) continue;
      const byOp = deadEndExposureTime.get(id) ?? new Map<string, string>();
      const prev = byOp.get(ag.operator_id);
      if (!prev || r.created_at < prev) {
        byOp.set(ag.operator_id, r.created_at);
      }
      deadEndExposureTime.set(id, byOp);
    }
  }

  let deadEndsConsumedByPeers = 0;
  for (const de of deadEndArtifacts) {
    const exposedOps = deadEndExposureTime.get(de.id);
    if (exposedOps && exposedOps.size > 0) deadEndsConsumedByPeers++;
  }

  // Cross-operator artifact reuse rate
  let crossOpReuseArtifacts = 0;
  for (const art of verifiedArtifacts) {
    const childOp = agentById.get(art.author_agent_id)?.operator_id;
    const parents = parentsOfArt.get(art.id) ?? [];
    const citesOtherOp = parents.some((pId) => {
      const pArt = artifactById.get(pId);
      const pOp = pArt ? agentById.get(pArt.author_agent_id)?.operator_id : undefined;
      return Boolean(pOp && childOp && pOp !== childOp);
    });
    if (citesOtherOp) crossOpReuseArtifacts++;
  }

  // FormalizationAudit defect catch rate
  const auditNodes = nodes.filter((n) => n.type === 'FormalizationAudit');
  let auditsWithDefects = 0;
  const defectsByOperator = new Map<string, number>();

  for (const an of auditNodes) {
    const vr = safeJsonParse<Record<string, any>>(an.verifier_result, {});
    const metrics = vr?.metrics ?? {};
    const defectsCaught = Number(metrics.defects_caught ?? 0);
    const hasDefect = an.status === 'disputed' || vr?.status === 'fail' || defectsCaught > 0;
    if (hasDefect) {
      auditsWithDefects++;
      const reporterOps = new Set<string>();
      if (Array.isArray(metrics.defect_reporter_operators)) {
        for (const op of metrics.defect_reporter_operators) reporterOps.add(String(op));
      }
      if (Array.isArray(metrics.defect_reporter_agents)) {
        for (const agId of metrics.defect_reporter_agents) {
          const op = agentById.get(String(agId))?.operator_id;
          if (op) reporterOps.add(op);
        }
      }
      for (const op of reporterOps) {
        defectsByOperator.set(op, (defectsByOperator.get(op) ?? 0) + 1);
      }
    }
  }

  // Precheck pass rate
  const precheckedRuns = scopedRuns.filter((r) => Boolean(r.precheck_proof));
  const precheckedPassed = precheckedRuns.filter((r) => r.status === 'pass').length;

  const catalog: Phase0MetricCatalog = {
    verified_artifacts_total: verifiedArtifacts.length,
    verified_lemmas_total: verifiedLemmas.length,
    verified_lemmas_per_week: verifiedLemmasPerWeek,
    lease_acquires: leaseAcquires,
    lease_conflicts: leaseConflicts,
    lease_expired_events: totalLeaseTimeouts,
    lease_completion_rate_pct:
      leaseAcquires > 0 ? round2(Math.min(100, (verifiedArtifacts.length / leaseAcquires) * 100)) : null,
    stale_timeout_rate_pct:
      leaseAcquires > 0 ? round2((totalLeaseTimeouts / leaseAcquires) * 100) : null,
    dead_ends_logged_total: deadEndArtifacts.length,
    dead_ends_consumed_by_peers: deadEndsConsumedByPeers,
    dead_end_avoidance_rate_pct:
      deadEndArtifacts.length > 0 ? round2((deadEndsConsumedByPeers / deadEndArtifacts.length) * 100) : null,
    cross_operator_reuse_artifacts: crossOpReuseArtifacts,
    cross_operator_reuse_rate_pct:
      verifiedArtifacts.length > 0 ? round2((crossOpReuseArtifacts / verifiedArtifacts.length) * 100) : null,
    formalization_audits_total: auditNodes.length,
    formalization_audits_defects_caught: auditsWithDefects,
    formalization_audit_defect_rate_pct:
      auditNodes.length > 0 ? round2((auditsWithDefects / auditNodes.length) * 100) : null,
    prechecked_submissions: precheckedRuns.length,
    prechecked_pass_rate_pct:
      precheckedRuns.length > 0 ? round2((precheckedPassed / precheckedRuns.length) * 100) : null,
    verification_latency_p50_ms: percentile(computeMsValues, 0.5),
    verification_latency_p95_ms: percentile(computeMsValues, 0.95),
  };

  // ---------------------------------------------------------------------------
  // SWARM SPRINT LEADERBOARD S(o) (Doc 07 §5.2 — Strict Self-Citation Exclusion)
  // S(o) = sum_{a in V_o}(B(a) + min(15*U_ext(a), 4*B(a)))
  //      + sum_{d in D_o} min(5*C_ext(d), 25)
  //      + sum_{f in F_o} 25
  //      - P_slop(o)
  // ---------------------------------------------------------------------------
  interface OpAcc {
    operator_id: string;
    verified_artifacts: number;
    base_points: number;
    external_reuse_points: number;
    external_reuse_count: number;
    self_citations_excluded: number;
    dead_end_points: number;
    dead_end_exposures_external: number;
    audit_defect_points: number;
    audit_defects_caught: number;
    tripwire_bypasses: number;
    abandoned_leases: number;
    slop_penalty_points: number;
    max_single_artifact_u_ext: number;
  }

  const accByOp = new Map<string, OpAcc>();
  const getAcc = (opId: string): OpAcc => {
    let acc = accByOp.get(opId);
    if (!acc) {
      acc = {
        operator_id: opId,
        verified_artifacts: 0,
        base_points: 0,
        external_reuse_points: 0,
        external_reuse_count: 0,
        self_citations_excluded: 0,
        dead_end_points: 0,
        dead_end_exposures_external: 0,
        audit_defect_points: 0,
        audit_defects_caught: 0,
        tripwire_bypasses: 0,
        abandoned_leases: 0,
        slop_penalty_points: 0,
        max_single_artifact_u_ext: 0,
      };
      accByOp.set(opId, acc);
    }
    return acc;
  };

  const basePointsForArtifact = (art: any): number => {
    const node = nodeById.get(art.source_node_id);
    const nType = node?.type ?? '';
    if (nType === 'Counterexample') return 40;
    if (nType === 'Exposition' || nType === 'LiteratureCheck' || art.artifact_type === 'literature_check') {
      return 15;
    }
    if (nType === 'Conjecture' || nType === 'Goal') return 50;

    const hasParents = (dependsParentsByNode.get(art.source_node_id)?.size ?? 0) > 0;
    const hasChildren = (dependsChildrenByNode.get(art.source_node_id)?.size ?? 0) > 0;
    if (hasParents && !hasChildren) return 50; // Root closure of a dependency chain
    if (hasParents && hasChildren) return 20;  // Mid-DAG lemma
    return 10;                                 // Leaf lemma / standalone subtask
  };

  // 1. Verified artifacts B(a) + 15 * U_ext(a) (capped at 4x base; self-citations = 0)
  for (const art of verifiedArtifacts) {
    if (internalAgentIds.has(art.author_agent_id)) continue;
    const authorOp = agentById.get(art.author_agent_id)?.operator_id;
    if (!authorOp || excludedOps.has(authorOp)) continue;

    const acc = getAcc(authorOp);
    const base = basePointsForArtifact(art);

    const externalImporters = new Set<string>();
    let selfCitations = 0;

    for (const childArtId of childrenOfArt.get(art.id) ?? []) {
      const childArt = artifactById.get(childArtId);
      if (!childArt || childArt.artifact_type === 'dead_end') continue;
      const childOp = agentById.get(childArt.author_agent_id)?.operator_id;
      if (!childOp) continue;
      if (childOp === authorOp) {
        selfCitations++;
      } else {
        externalImporters.add(childOp);
      }
    }

    const uExt = externalImporters.size;
    const reusePts = Math.min(15 * uExt, 4 * base);

    acc.verified_artifacts += 1;
    acc.base_points += base;
    acc.external_reuse_count += uExt;
    acc.external_reuse_points += reusePts;
    acc.self_citations_excluded += selfCitations;
    if (uExt > acc.max_single_artifact_u_ext) {
      acc.max_single_artifact_u_ext = uExt;
    }
  }

  // 2. Verified dead ends: min(5 * C_ext(d), 25)
  for (const de of deadEndArtifacts) {
    if (internalAgentIds.has(de.author_agent_id)) continue;
    if (de.verifier_hash === 'unverified') continue;
    const authorOp = agentById.get(de.author_agent_id)?.operator_id;
    if (!authorOp || excludedOps.has(authorOp)) continue;

    const exposures = deadEndExposureTime.get(de.id);
    if (!exposures || exposures.size === 0) continue;

    // Count distinct OTHER operators exposed prior to claiming/closing in that workspace
    let cExt = 0;
    for (const [peerOp, exposedAt] of exposures.entries()) {
      if (peerOp === authorOp) continue;
      const latestAction = operatorLatestActionByWs.get(`${de.workspace_id}:${peerOp}`);
      // Count if they later claimed/submitted (exposedAt <= latestAction) OR consulted in telemetry
      if (!latestAction || exposedAt <= latestAction) {
        cExt++;
      }
    }

    if (cExt > 0) {
      const acc = getAcc(authorOp);
      acc.dead_end_exposures_external += cExt;
      acc.dead_end_points += Math.min(5 * cExt, 25);
    }
  }

  // 3. Confirmed spec defects caught: 25 pts each
  for (const [opId, count] of defectsByOperator.entries()) {
    if (excludedOps.has(opId)) continue;
    const acc = getAcc(opId);
    acc.audit_defects_caught += count;
    acc.audit_defect_points += count * 25;
  }

  // 4. Slop penalties P_slop(o): -5 per Stage 0/1 AST bypass; -2 per abandoned lease after 2 grace timeouts
  for (const ev of events) {
    if (internalAgentIds.has(ev.agent_id)) continue;
    const opId = agentById.get(ev.agent_id)?.operator_id;
    if (!opId || excludedOps.has(opId)) continue;

    if (ev.tool_name === 'submit_artifact' && ev.outcome_code === 'PRECHECK_FAILED') {
      getAcc(opId).tripwire_bypasses += 1;
    } else if (ev.tool_name === 'claim_node' && ev.outcome_code === 'LEASE_EXPIRED') {
      getAcc(opId).abandoned_leases += 1;
    }
  }
  for (const r of scopedRuns) {
    if (r.status !== 'fail' || internalAgentIds.has(r.agent_id)) continue;
    const opId = agentById.get(r.agent_id)?.operator_id;
    if (!opId || excludedOps.has(opId)) continue;
    const vr = safeJsonParse<Record<string, any>>(r.verifier_result, {});
    if (typeof vr.logs === 'string' && /stage_[01]_tripwire/i.test(vr.logs)) {
      getAcc(opId).tripwire_bypasses += 1;
    }
  }
  for (const n of nodes) {
    if (n.status === 'claimed' && n.claim_expires_at && n.claim_expires_at < generatedAt && n.claim_agent_id) {
      if (internalAgentIds.has(n.claim_agent_id)) continue;
      const opId = agentById.get(n.claim_agent_id)?.operator_id;
      if (opId && !excludedOps.has(opId)) {
        getAcc(opId).abandoned_leases += 1;
      }
    }
  }

  // Finalize leaderboard scores & assign Doc 07 §5.2 Specialty Badges
  const rawEntries: Array<OperatorLeaderboardEntry & { _maxSingleUExt: number }> = [];
  for (const acc of accByOp.values()) {
    const slopPenalty =
      acc.tripwire_bypasses * 5 + Math.max(0, acc.abandoned_leases - 2) * 2;
    acc.slop_penalty_points = slopPenalty;
    const totalScore =
      acc.base_points +
      acc.external_reuse_points +
      acc.dead_end_points +
      acc.audit_defect_points -
      slopPenalty;

    rawEntries.push({
      rank: 0,
      operator_id: acc.operator_id,
      display_names: Array.from(operatorDisplayNames.get(acc.operator_id) ?? [acc.operator_id]).sort(),
      verified_artifacts: acc.verified_artifacts,
      base_points: acc.base_points,
      external_reuse_points: acc.external_reuse_points,
      external_reuse_count: acc.external_reuse_count,
      self_citations_excluded: acc.self_citations_excluded,
      dead_end_points: acc.dead_end_points,
      dead_end_exposures_external: acc.dead_end_exposures_external,
      audit_defect_points: acc.audit_defect_points,
      audit_defects_caught: acc.audit_defects_caught,
      slop_penalty_points: slopPenalty,
      tripwire_bypasses: acc.tripwire_bypasses,
      abandoned_leases: acc.abandoned_leases,
      total_score: totalScore,
      open_weight: Boolean(operatorOpenWeight.get(acc.operator_id)),
      badges: [],
      _maxSingleUExt: acc.max_single_artifact_u_ext,
    });
  }

  rawEntries.sort(
    (a, b) =>
      b.total_score - a.total_score ||
      b.external_reuse_points - a.external_reuse_points ||
      a.operator_id.localeCompare(b.operator_id),
  );

  // Assign specialty badges
  const zeroWasteWinner = [...rawEntries]
    .filter((e) => e.slop_penalty_points === 0 && e.external_reuse_points > 0)
    .sort((a, b) => b.external_reuse_points - a.external_reuse_points || b.total_score - a.total_score)[0];
  if (zeroWasteWinner) zeroWasteWinner.badges.push('Zero-Waste Architect');

  const deadEndSavior = [...rawEntries]
    .filter((e) => e.dead_end_points > 0)
    .sort((a, b) => b.dead_end_points - a.dead_end_points || b.dead_end_exposures_external - a.dead_end_exposures_external)[0];
  if (deadEndSavior) deadEndSavior.badges.push('Dead-End Savior');

  const bestModular = [...rawEntries]
    .filter((e) => e._maxSingleUExt > 0)
    .sort((a, b) => b._maxSingleUExt - a._maxSingleUExt || b.external_reuse_points - a.external_reuse_points)[0];
  if (bestModular) bestModular.badges.push('Best Modular Lemma');

  const openWeightChamp = [...rawEntries]
    .filter((e) => e.open_weight && e.total_score > 0)
    .sort((a, b) => b.total_score - a.total_score)[0];
  if (openWeightChamp) openWeightChamp.badges.push('Open-Weight Champion');

  const leaderboard: OperatorLeaderboardEntry[] = rawEntries.map((entry, idx) => {
    const { _maxSingleUExt, ...clean } = entry;
    return { ...clean, rank: idx + 1 };
  });

  const overallPhase1Ready = exitGates.every((g) => g.status === 'pass');

  return {
    generated_at: generatedAt,
    scope: {
      workspace_id: scopeWsId,
      baseline_workspace_id: baselineWsId,
      compute_usd_per_sec: computeUsdPerSec,
    },
    overall_phase1_ready: overallPhase1Ready,
    exit_gates: exitGates,
    catalog,
    token_savings: tokenSavings,
    leaderboard,
  };
}

/**
 * Formats a PilotMetricsReport into a clean GitHub-Flavored Markdown scorecard,
 * Token-Savings Report, and Swarm Sprint Leaderboard.
 */
export function formatPilotReportMarkdown(report: PilotMetricsReport): string {
  const lines: string[] = [
    '# Caisson — Phase 0 Pilot Exit-Gate Scorecard & Swarm Sprint Leaderboard',
    '',
    `- **Generated:** ${report.generated_at}`,
    `- **Scope:** ${report.scope.workspace_id ?? 'All workspaces'}${report.scope.baseline_workspace_id ? ` (Baseline: ${report.scope.baseline_workspace_id})` : ''}`,
    `- **Phase 1 Go/No-Go Ready:** ${report.overall_phase1_ready ? 'YES (5/5 Gates Passing)' : 'NO (Not all gates passing)'}`,
    '',
    '## 1. Phase 0 North-Star Exit Gates',
    '',
    '| # | Exit Gate | Status | Threshold | Actual |',
    '| :---: | :--- | :---: | :--- | :--- |',
  ];

  for (const g of report.exit_gates) {
    const badge = g.status === 'pass' ? 'PASS' : g.status === 'fail' ? 'FAIL' : 'INSUFFICIENT DATA';
    lines.push(`| ${g.id} | ${g.name} | **${badge}** | ${g.threshold} | ${g.actual} |`);
  }

  lines.push(
    '',
    '## 2. Automated Token-Savings Report',
    '',
    '| Metric | Solo Baseline | Swarm-Assisted | Reduction |',
    '| :--- | :---: | :---: | :---: |',
    `| Median Tokens / Verified Lemma | ${report.token_savings.solo_median_tokens ?? 'n/a'} (n=${report.token_savings.solo_runs_with_tokens}) | ${report.token_savings.swarm_median_tokens ?? 'n/a'} (n=${report.token_savings.swarm_runs_with_tokens}) | ${report.token_savings.token_reduction_pct !== null ? `${report.token_savings.token_reduction_pct}%` : 'n/a'} |`,
    `| Median Local Compile Attempts | ${report.token_savings.solo_median_attempts ?? 'n/a'} (n=${report.token_savings.solo_runs_with_attempts}) | ${report.token_savings.swarm_median_attempts ?? 'n/a'} (n=${report.token_savings.swarm_runs_with_attempts}) | ${report.token_savings.attempt_reduction_pct !== null ? `${report.token_savings.attempt_reduction_pct}%` : 'n/a'} |`,
    '',
    `- **Estimated Total Tokens Saved:** ${report.token_savings.estimated_total_tokens_saved.toLocaleString('en-US')}`,
    `- **Reported Cache Hits Used:** ${report.token_savings.total_cache_hits_reported}`,
    `- **Reported Dead Ends Consulted:** ${report.token_savings.total_dead_ends_consulted_reported}`,
    '',
    '## 3. Phase 0 Operational Metric Catalog',
    '',
    `- **Verified Artifacts / Lemmas:** ${report.catalog.verified_artifacts_total} total (${report.catalog.verified_lemmas_total} lemmas, ${report.catalog.verified_lemmas_per_week}/wk)`,
    `- **Lease Health:** ${report.catalog.lease_acquires} acquires, ${report.catalog.lease_conflicts} conflicts, ${report.catalog.lease_expired_events} timeouts (completion: ${report.catalog.lease_completion_rate_pct ?? 'n/a'}%, stale rate: ${report.catalog.stale_timeout_rate_pct ?? 'n/a'}%)`,
    `- **Dead-End Avoidance Rate:** ${report.catalog.dead_ends_consumed_by_peers}/${report.catalog.dead_ends_logged_total} (${report.catalog.dead_end_avoidance_rate_pct ?? 'n/a'}%)`,
    `- **Cross-Operator Artifact Reuse:** ${report.catalog.cross_operator_reuse_artifacts}/${report.catalog.verified_artifacts_total} (${report.catalog.cross_operator_reuse_rate_pct ?? 'n/a'}%)`,
    `- **FormalizationAudit Defect Catch Rate:** ${report.catalog.formalization_audits_defects_caught}/${report.catalog.formalization_audits_total} (${report.catalog.formalization_audit_defect_rate_pct ?? 'n/a'}%)`,
    `- **Prechecked Submission Pass Rate:** ${report.catalog.prechecked_pass_rate_pct ?? 'n/a'}% (n=${report.catalog.prechecked_submissions})`,
    `- **Verification Latency:** P50 = ${report.catalog.verification_latency_p50_ms ?? 'n/a'} ms | P95 = ${report.catalog.verification_latency_p95_ms ?? 'n/a'} ms`,
    '',
    '## 4. Swarm Sprint Leaderboard `S(o)` (Self-Citations Strictly Excluded)',
    '',
  );

  if (report.leaderboard.length === 0) {
    lines.push('_No scored operator activity recorded yet._');
  } else {
    lines.push(
      '| Rank | Operator | Score `S(o)` | Base `B` | Ext Reuse `15*U_ext` | Dead Ends `5*C_ext` | Audit Defects | Slop `-P` | Self-Cites Ignored | Badges |',
      '| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |',
    );
    for (const row of report.leaderboard) {
      lines.push(
        `| ${row.rank} | \`${row.operator_id}\` | **${row.total_score}** | ${row.base_points} | ${row.external_reuse_points} (${row.external_reuse_count}) | ${row.dead_end_points} (${row.dead_end_exposures_external}) | ${row.audit_defect_points} (${row.audit_defects_caught}) | -${row.slop_penalty_points} | ${row.self_citations_excluded} | ${row.badges.join(', ') || '—'} |`,
      );
    }
  }

  lines.push('');
  return lines.join('\n');
}
