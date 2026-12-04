// src/analytics/benchmarks.ts
// Epic 11 / Group 3 (H3-3): Opt-In Model × Harness × Collaboration-Lift Benchmarks
//
// Computes strictly public-only aggregates (`workspaces.visibility = 'public'` AND
// `artifacts.visibility = 'public'` AND public cohort isolation):
//   - Verified solves, pass rate, median compute/verification time, dead-end cache hits
//   - Solo vs. Reused (`derived_from`) Collaboration Lift (pass-rate delta + speedup %)
//   - Grouped by model family, by harness, and by (model × harness) pair

import type Database from 'better-sqlite3';
import {
  PUBLIC_COHORT_ISOLATION_SQL,
  PUBLIC_RUN_COHORT_ISOLATION_SQL,
} from '../memo/artifactIndex.js';

export interface CollaborationLiftMetrics {
  solo_runs: number;
  solo_solves: number;
  solo_pass_rate_pct: number | null;
  solo_median_compute_ms: number | null;
  reused_runs: number;
  reused_solves: number;
  reused_pass_rate_pct: number | null;
  reused_median_compute_ms: number | null;
  /** Reused pass rate minus Solo pass rate (percentage points), null if either side has 0 attempts. */
  pass_rate_lift_pct_points: number | null;
  /** Percentage reduction in median verification time from Solo to Reused, null if insufficient data. */
  speedup_pct: number | null;
  /** Share of verified solves that reused at least one upstream artifact (%). */
  reuse_share_pct: number;
}

export interface BenchmarkGroupRow {
  key: string;
  label: string;
  model_name?: string;
  model_family?: string;
  harness_name?: string;
  is_tagged: boolean;
  total_runs: number;
  verified_solves: number;
  failed_runs: number;
  error_runs: number;
  pass_rate_pct: number | null;
  median_compute_ms: number | null;
  dead_end_cache_hits: number;
  dead_ends_logged: number;
  collaboration_lift: CollaborationLiftMetrics;
}

export interface PublicBenchmarksReport {
  last_updated_at: string | null;
  privacy_scope: 'public_only';
  workspace: {
    workspace_id: string;
    slug: string;
    title: string;
  } | null;
  summary: {
    total_public_runs: number;
    verified_solves: number;
    failed_runs: number;
    error_runs: number;
    pass_rate_pct: number | null;
    median_compute_ms: number | null;
    dead_end_cache_hits: number;
    dead_ends_logged: number;
    tagged_runs: number;
    untagged_runs: number;
    distinct_models: number;
    distinct_harnesses: number;
    collaboration_lift: CollaborationLiftMetrics;
  };
  by_model_family: BenchmarkGroupRow[];
  by_harness: BenchmarkGroupRow[];
  by_model_harness: BenchmarkGroupRow[];
}

function safeParseJsonObj(raw: unknown): Record<string, any> {
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function safeParseJsonArray(raw: unknown): string[] {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

export function normalizeBenchmarkTag(raw: unknown, maxLen = 96): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.replace(/[\x00-\x1F\x7F]/g, '').replace(/\s+/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.slice(0, maxLen);
}

/**
 * Derives a clean model family label from an opt-in `model_name` string.
 */
export function deriveModelFamily(modelName: string | null): string {
  if (!modelName) return 'Untagged';
  const lower = modelName.toLowerCase();
  if (lower.includes('claude')) return 'Claude';
  if (
    lower.includes('gpt-') ||
    lower.startsWith('gpt') ||
    /^o[134](?:[-_.]|$)/.test(lower) ||
    lower.includes('openai') ||
    lower.includes('codex')
  ) {
    return 'OpenAI';
  }
  if (lower.includes('gemini') || lower.includes('gemma')) return 'Gemini';
  if (lower.includes('deepseek')) return 'DeepSeek';
  if (lower.includes('qwen')) return 'Qwen';
  if (lower.includes('llama')) return 'Llama';
  if (lower.includes('mistral') || lower.includes('mixtral') || lower.includes('devstral')) return 'Mistral';
  if (lower.includes('grok')) return 'Grok';
  // Fall back to the normalized prefix before first version separator
  const prefix = modelName.split(/[-_/:@\s]/)[0]?.trim();
  return prefix ? prefix.slice(0, 32) : modelName.slice(0, 32);
}

function computeMedian(values: number[]): number | null {
  const valid = values.filter((v) => Number.isFinite(v) && v >= 0).sort((a, b) => a - b);
  if (valid.length === 0) return null;
  const mid = Math.floor(valid.length / 2);
  const med = valid.length % 2 === 1 ? valid[mid] : (valid[mid - 1] + valid[mid]) / 2;
  return Math.round(med);
}

function round1(val: number): number {
  return Math.round(val * 10) / 10;
}

interface MutableBucket {
  key: string;
  label: string;
  model_name?: string;
  model_family?: string;
  harness_name?: string;
  is_tagged: boolean;
  total_runs: number;
  verified_solves: number;
  failed_runs: number;
  error_runs: number;
  pass_compute_ms: number[];
  dead_end_cache_hits: number;
  dead_ends_logged: number;
  solo_runs: number;
  solo_solves: number;
  solo_decided: number;
  solo_compute_ms: number[];
  reused_runs: number;
  reused_solves: number;
  reused_decided: number;
  reused_compute_ms: number[];
}

function createBucket(init: {
  key: string;
  label: string;
  is_tagged: boolean;
  model_name?: string;
  model_family?: string;
  harness_name?: string;
}): MutableBucket {
  return {
    ...init,
    total_runs: 0,
    verified_solves: 0,
    failed_runs: 0,
    error_runs: 0,
    pass_compute_ms: [],
    dead_end_cache_hits: 0,
    dead_ends_logged: 0,
    solo_runs: 0,
    solo_solves: 0,
    solo_decided: 0,
    solo_compute_ms: [],
    reused_runs: 0,
    reused_solves: 0,
    reused_decided: 0,
    reused_compute_ms: [],
  };
}

function finalizeLift(b: MutableBucket): CollaborationLiftMetrics {
  const soloPassRate = b.solo_decided > 0 ? round1((b.solo_solves / b.solo_decided) * 100) : null;
  const reusedPassRate = b.reused_decided > 0 ? round1((b.reused_solves / b.reused_decided) * 100) : null;
  const soloMed = computeMedian(b.solo_compute_ms);
  const reusedMed = computeMedian(b.reused_compute_ms);

  const passRateLift =
    soloPassRate !== null && reusedPassRate !== null
      ? round1(reusedPassRate - soloPassRate)
      : null;

  const speedupPct =
    soloMed !== null && reusedMed !== null && soloMed > 0
      ? round1(((soloMed - reusedMed) / soloMed) * 100)
      : null;

  const totalSolves = b.solo_solves + b.reused_solves;
  const reuseSharePct = totalSolves > 0 ? round1((b.reused_solves / totalSolves) * 100) : 0;

  return {
    solo_runs: b.solo_runs,
    solo_solves: b.solo_solves,
    solo_pass_rate_pct: soloPassRate,
    solo_median_compute_ms: soloMed,
    reused_runs: b.reused_runs,
    reused_solves: b.reused_solves,
    reused_pass_rate_pct: reusedPassRate,
    reused_median_compute_ms: reusedMed,
    pass_rate_lift_pct_points: passRateLift,
    speedup_pct: speedupPct,
    reuse_share_pct: reuseSharePct,
  };
}

function finalizeBucket(b: MutableBucket): BenchmarkGroupRow {
  const decided = b.verified_solves + b.failed_runs;
  return {
    key: b.key,
    label: b.label,
    ...(b.model_name !== undefined ? { model_name: b.model_name } : {}),
    ...(b.model_family !== undefined ? { model_family: b.model_family } : {}),
    ...(b.harness_name !== undefined ? { harness_name: b.harness_name } : {}),
    is_tagged: b.is_tagged,
    total_runs: b.total_runs,
    verified_solves: b.verified_solves,
    failed_runs: b.failed_runs,
    error_runs: b.error_runs,
    pass_rate_pct: decided > 0 ? round1((b.verified_solves / decided) * 100) : null,
    median_compute_ms: computeMedian(b.pass_compute_ms),
    dead_end_cache_hits: b.dead_end_cache_hits,
    dead_ends_logged: b.dead_ends_logged,
    collaboration_lift: finalizeLift(b),
  };
}

function sortBuckets(rows: BenchmarkGroupRow[]): BenchmarkGroupRow[] {
  return rows.sort((a, b) => {
    if (a.is_tagged !== b.is_tagged) return a.is_tagged ? -1 : 1;
    if (b.verified_solves !== a.verified_solves) return b.verified_solves - a.verified_solves;
    const rateA = a.pass_rate_pct ?? -1;
    const rateB = b.pass_rate_pct ?? -1;
    if (rateB !== rateA) return rateB - rateA;
    if (b.total_runs !== a.total_runs) return b.total_runs - a.total_runs;
    return a.label.localeCompare(b.label);
  });
}

function resolveTagsFromMetadata(
  runPayloadMetaRaw: unknown,
  agentModelMetaRaw: unknown,
): { modelName: string | null; modelFamily: string; harnessName: string | null } {
  const runMeta = safeParseJsonObj(runPayloadMetaRaw);
  const agentMeta = safeParseJsonObj(agentModelMetaRaw);

  const modelName =
    normalizeBenchmarkTag(runMeta.model_name, 128) ??
    normalizeBenchmarkTag(runMeta.model, 128) ??
    normalizeBenchmarkTag(agentMeta.model_name, 128) ??
    normalizeBenchmarkTag(agentMeta.model, 128) ??
    null;

  const harnessName =
    normalizeBenchmarkTag(runMeta.harness_name, 64) ??
    normalizeBenchmarkTag(runMeta.harness, 64) ??
    normalizeBenchmarkTag(agentMeta.harness_name, 64) ??
    normalizeBenchmarkTag(agentMeta.harness, 64) ??
    normalizeBenchmarkTag(agentMeta.client, 64) ??
    null;

  return {
    modelName,
    modelFamily: deriveModelFamily(modelName),
    harnessName,
  };
}

/**
 * Computes strictly public-only Model × Harness × Collaboration-Lift benchmarks.
 * Privacy Airlock:
 *   - Only includes runs/artifacts/events from `workspaces.visibility = 'public'`
 *   - Only includes `artifacts.visibility = 'public'`
 *   - Excludes student submissions in `cohort_isolation = 'independent'` workspaces
 *   - If `workspaceSlug` is supplied and refers to a private or nonexistent workspace, returns `null` (404).
 */
export function computePublicBenchmarks(
  db: Database.Database,
  opts?: { workspaceSlug?: string },
): PublicBenchmarksReport | null {
  let workspaceMeta: { workspace_id: string; slug: string; title: string } | null = null;
  if (opts?.workspaceSlug) {
    const wsRow = db
      .prepare(`SELECT id, slug, title FROM workspaces WHERE (slug = ? OR id = ?) AND visibility = 'public'`)
      .get(opts.workspaceSlug, opts.workspaceSlug) as { id: string; slug: string; title: string } | undefined;
    if (!wsRow) return null;
    workspaceMeta = { workspace_id: wsRow.id, slug: wsRow.slug, title: wsRow.title };
  }

  const wsFilterRun = workspaceMeta ? 'AND r.workspace_id = ?' : '';
  const wsFilterArt = workspaceMeta ? 'AND a.workspace_id = ?' : '';
  const wsParams = workspaceMeta ? [workspaceMeta.workspace_id] : [];

  // 1. Collect all public non-dead-end artifact IDs that have public upstream lineage (to catch lineage even if payload_meta omitted it)
  const publicLineageParents = new Set<string>(
    (
      db
        .prepare(`
          SELECT DISTINCT al.artifact_id
          FROM artifact_lineage al
          JOIN artifacts child_a ON child_a.id = al.artifact_id
          JOIN workspaces cw ON cw.id = child_a.workspace_id
          JOIN artifacts parent_a ON parent_a.id = al.parent_artifact_id
          JOIN workspaces pw ON pw.id = parent_a.workspace_id
          WHERE child_a.visibility = 'public' AND cw.visibility = 'public'
            AND parent_a.visibility = 'public' AND pw.visibility = 'public'
            AND child_a.artifact_type <> 'dead_end'
            AND parent_a.artifact_type <> 'dead_end'
        `)
        .all() as Array<{ artifact_id: string }>
    ).map((r) => String(r.artifact_id)),
  );

  // 2. Collect all public dead-end artifact IDs (for counting dead-end cache hits safely)
  const publicDeadEndIds = new Set<string>(
    (
      db
        .prepare(`
          SELECT a.id
          FROM artifacts a
          JOIN workspaces w ON w.id = a.workspace_id
          WHERE a.visibility = 'public' AND w.visibility = 'public'
            AND a.artifact_type = 'dead_end'
            AND ${PUBLIC_COHORT_ISOLATION_SQL}
            ${wsFilterArt}
        `)
        .all(...wsParams) as Array<{ id: string }>
    ).map((r) => String(r.id)),
  );

  // 3. Query terminal public verification runs (strictly excluding private workspaces, private artifacts & independent cohort student runs)
  const runRows = db
    .prepare(`
      SELECT
        r.id,
        r.workspace_id,
        r.agent_id,
        r.status,
        r.artifact_id,
        r.payload_meta,
        r.compute_ms,
        COALESCE(r.completed_at, r.created_at) AS ts,
        ag.model_metadata AS agent_model_metadata,
        a.visibility AS artifact_visibility
      FROM verification_runs r
      JOIN workspaces w ON w.id = r.workspace_id
      JOIN agent_identities ag ON ag.id = r.agent_id
      LEFT JOIN artifacts a ON a.id = r.artifact_id
      WHERE w.visibility = 'public'
        AND r.status IN ('pass', 'fail', 'error')
        AND (r.artifact_id IS NULL OR a.visibility = 'public')
        AND ${PUBLIC_RUN_COHORT_ISOLATION_SQL}
        ${wsFilterRun}
    `)
    .all(...wsParams) as Array<{
    id: string;
    workspace_id: string;
    agent_id: string;
    status: 'pass' | 'fail' | 'error';
    artifact_id: string | null;
    payload_meta: string;
    compute_ms: number | null;
    ts: string | null;
    agent_model_metadata: string;
    artifact_visibility: string | null;
  }>;

  const overall = createBucket({ key: 'overall', label: 'All Public Runs', is_tagged: true });
  const familyBuckets = new Map<string, MutableBucket>();
  const harnessBuckets = new Map<string, MutableBucket>();
  const pairBuckets = new Map<string, MutableBucket>();

  const getOrCreate = (
    map: Map<string, MutableBucket>,
    key: string,
    init: Parameters<typeof createBucket>[0],
  ): MutableBucket => {
    let b = map.get(key);
    if (!b) {
      b = createBucket(init);
      map.set(key, b);
    }
    return b;
  };

  let taggedRuns = 0;
  let untaggedRuns = 0;
  let lastUpdatedAt: string | null = null;
  const trackTimestamp = (ts: string | null | undefined) => {
    if (ts && (!lastUpdatedAt || ts > lastUpdatedAt)) {
      lastUpdatedAt = ts;
    }
  };
  const distinctModels = new Set<string>();
  const distinctHarnesses = new Set<string>();

  const recordRunInBucket = (
    b: MutableBucket,
    status: 'pass' | 'fail' | 'error',
    computeMs: number | null,
    isReused: boolean,
  ) => {
    b.total_runs += 1;
    if (status === 'pass') {
      b.verified_solves += 1;
      if (typeof computeMs === 'number' && Number.isFinite(computeMs) && computeMs >= 0) {
        b.pass_compute_ms.push(computeMs);
      }
    } else if (status === 'fail') {
      b.failed_runs += 1;
    } else {
      b.error_runs += 1;
    }

    if (isReused) {
      b.reused_runs += 1;
      if (status === 'pass') {
        b.reused_solves += 1;
        b.reused_decided += 1;
        if (typeof computeMs === 'number' && Number.isFinite(computeMs) && computeMs >= 0) {
          b.reused_compute_ms.push(computeMs);
        }
      } else if (status === 'fail') {
        b.reused_decided += 1;
      }
    } else {
      b.solo_runs += 1;
      if (status === 'pass') {
        b.solo_solves += 1;
        b.solo_decided += 1;
        if (typeof computeMs === 'number' && Number.isFinite(computeMs) && computeMs >= 0) {
          b.solo_compute_ms.push(computeMs);
        }
      } else if (status === 'fail') {
        b.solo_decided += 1;
      }
    }
  };

  for (const r of runRows) {
    trackTimestamp(r.ts);
    const { modelName, modelFamily, harnessName } = resolveTagsFromMetadata(
      r.payload_meta,
      r.agent_model_metadata,
    );
    const meta = safeParseJsonObj(r.payload_meta);
    const derivedFromList = Array.isArray(meta.derived_from)
      ? meta.derived_from.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      : [];
    const isReused =
      derivedFromList.length > 0 || Boolean(r.artifact_id && publicLineageParents.has(r.artifact_id));

    if (modelName) distinctModels.add(modelName);
    if (harnessName) distinctHarnesses.add(harnessName);
    if (modelName || harnessName) taggedRuns += 1;
    else untaggedRuns += 1;

    recordRunInBucket(overall, r.status, r.compute_ms, isReused);

    const famKey = modelName ? modelFamily.toLowerCase() : '__untagged__';
    const famBucket = getOrCreate(familyBuckets, famKey, {
      key: famKey,
      label: modelName ? modelFamily : 'Untagged Model',
      model_family: modelName ? modelFamily : 'Untagged',
      is_tagged: Boolean(modelName),
    });
    recordRunInBucket(famBucket, r.status, r.compute_ms, isReused);

    const harKey = harnessName ? harnessName.toLowerCase() : '__untagged__';
    const harBucket = getOrCreate(harnessBuckets, harKey, {
      key: harKey,
      label: harnessName ?? 'Untagged Harness',
      harness_name: harnessName ?? 'untagged',
      is_tagged: Boolean(harnessName),
    });
    recordRunInBucket(harBucket, r.status, r.compute_ms, isReused);

    const pairModelLabel = modelName ?? 'untagged';
    const pairHarnessLabel = harnessName ?? 'untagged';
    const pairKey = `${pairModelLabel.toLowerCase()}::${pairHarnessLabel.toLowerCase()}`;
    const pairBucket = getOrCreate(pairBuckets, pairKey, {
      key: pairKey,
      label: `${pairModelLabel} × ${pairHarnessLabel}`,
      model_name: pairModelLabel,
      model_family: modelName ? modelFamily : 'Untagged',
      harness_name: pairHarnessLabel,
      is_tagged: Boolean(modelName || harnessName),
    });
    recordRunInBucket(pairBucket, r.status, r.compute_ms, isReused);
  }

  // 4. Attribute public dead ends logged by agent metadata
  const deadEndRows = db
    .prepare(`
      SELECT a.id, a.created_at, ag.model_metadata AS agent_model_metadata
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE a.visibility = 'public' AND w.visibility = 'public'
        AND a.artifact_type = 'dead_end'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
        ${wsFilterArt}
    `)
    .all(...wsParams) as Array<{ id: string; created_at: string | null; agent_model_metadata: string }>;

  for (const d of deadEndRows) {
    trackTimestamp(d.created_at);
    overall.dead_ends_logged += 1;
    const { modelName, modelFamily, harnessName } = resolveTagsFromMetadata(null, d.agent_model_metadata);
    const famKey = modelName ? modelFamily.toLowerCase() : '__untagged__';
    const harKey = harnessName ? harnessName.toLowerCase() : '__untagged__';
    const pairKey = `${(modelName ?? 'untagged').toLowerCase()}::${(harnessName ?? 'untagged').toLowerCase()}`;

    const famBucket = familyBuckets.get(famKey);
    if (famBucket) famBucket.dead_ends_logged += 1;
    const harBucket = harnessBuckets.get(harKey);
    if (harBucket) harBucket.dead_ends_logged += 1;
    const pairBucket = pairBuckets.get(pairKey);
    if (pairBucket) pairBucket.dead_ends_logged += 1;
  }

  // 5. Attribute dead-end cache hits from `mcp_tool_events` (`query_cache` / `read_graph`) on public workspaces
  if (publicDeadEndIds.size > 0) {
    const evtRows = db
      .prepare(`
        SELECT e.returned_ids, ag.model_metadata AS agent_model_metadata
        FROM mcp_tool_events e
        JOIN agent_identities ag ON ag.id = e.agent_id
        LEFT JOIN workspaces w ON w.id = e.workspace_id
        WHERE e.tool_name IN ('query_cache', 'read_graph')
          AND e.outcome_code = 'OK'
          AND (e.workspace_id IS NULL OR w.visibility = 'public')
          ${workspaceMeta ? 'AND e.workspace_id = ?' : ''}
      `)
      .all(...wsParams) as Array<{ returned_ids: string; agent_model_metadata: string }>;

    for (const ev of evtRows) {
      const ids = safeParseJsonArray(ev.returned_ids);
      let hits = 0;
      for (const id of ids) {
        if (publicDeadEndIds.has(id)) hits += 1;
      }
      if (hits === 0) continue;

      overall.dead_end_cache_hits += hits;
      const { modelName, modelFamily, harnessName } = resolveTagsFromMetadata(null, ev.agent_model_metadata);
      const famKey = modelName ? modelFamily.toLowerCase() : '__untagged__';
      const harKey = harnessName ? harnessName.toLowerCase() : '__untagged__';
      const pairKey = `${(modelName ?? 'untagged').toLowerCase()}::${(harnessName ?? 'untagged').toLowerCase()}`;

      const famBucket = familyBuckets.get(famKey);
      if (famBucket) famBucket.dead_end_cache_hits += hits;
      const harBucket = harnessBuckets.get(harKey);
      if (harBucket) harBucket.dead_end_cache_hits += hits;
      const pairBucket = pairBuckets.get(pairKey);
      if (pairBucket) pairBucket.dead_end_cache_hits += hits;
    }
  }

  const overallFinal = finalizeBucket(overall);

  return {
    last_updated_at: lastUpdatedAt,
    privacy_scope: 'public_only',
    workspace: workspaceMeta,
    summary: {
      total_public_runs: overallFinal.total_runs,
      verified_solves: overallFinal.verified_solves,
      failed_runs: overallFinal.failed_runs,
      error_runs: overallFinal.error_runs,
      pass_rate_pct: overallFinal.pass_rate_pct,
      median_compute_ms: overallFinal.median_compute_ms,
      dead_end_cache_hits: overallFinal.dead_end_cache_hits,
      dead_ends_logged: overallFinal.dead_ends_logged,
      tagged_runs: taggedRuns,
      untagged_runs: untaggedRuns,
      distinct_models: distinctModels.size,
      distinct_harnesses: distinctHarnesses.size,
      collaboration_lift: overallFinal.collaboration_lift,
    },
    by_model_family: sortBuckets(Array.from(familyBuckets.values()).map(finalizeBucket)),
    by_harness: sortBuckets(Array.from(harnessBuckets.values()).map(finalizeBucket)),
    by_model_harness: sortBuckets(Array.from(pairBuckets.values()).map(finalizeBucket)),
  };
}
