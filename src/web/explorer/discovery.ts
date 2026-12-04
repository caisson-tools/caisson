// src/web/explorer/discovery.ts
// Epic 9 / G2-3: Strict Public-Only Discovery Query Engine for:
//   - Filtered `GET /explore?q=&category=&skill=&difficulty=&zero_setup=1&has_open=1`
//   - Cross-workspace `GET /explore/tasks` ("Open Tasks Ready to Claim")
//   - Machine-readable `GET /explore/api/discover.json`
//   - MCP Resource `caisson://discover`
//
// SECURITY INVARIANT: Every SQL query in this module enforces `w.visibility = 'public'`.
// Private workspaces, private nodes, and private artifacts are NEVER returned.

import type Database from 'better-sqlite3';
import {
  DifficultyTierSchema,
  parseSkillsJson,
  type DifficultyTier,
} from '../../admin/workspaceAdmin.js';
import { PUBLIC_COHORT_ISOLATION_SQL } from '../../memo/artifactIndex.js';

export const DIFFICULTY_TIERS: ReadonlyArray<DifficultyTier> = [
  'warmup',
  'standard',
  'hard',
  'frontier',
];

const DIFFICULTY_ORDER: Record<DifficultyTier, number> = {
  warmup: 0,
  standard: 1,
  hard: 2,
  frontier: 3,
};

const CATEGORY_LABELS: Record<string, string> = {
  quickstart: 'Quickstart',
  formal_math: 'Formal Math',
  frontier_math: 'Frontier Math',
  oss_engineering: 'OSS Engineering',
  algorithms: 'Algorithms',
  security_audit: 'Security Audit',
  education: 'Education / Cohort',
  general: 'General',
};

const NON_TASK_GATE_TYPES = new Set([
  'FormalizationAudit',
  'SpecAndTests',
  'AuditSpec',
  'SafetySpec',
]);

export interface DiscoveryFilter {
  q?: string;
  category?: string;
  skill?: string;
  difficulty?: DifficultyTier;
  zero_setup?: boolean;
  has_open?: boolean;
  workspace?: string;
  limit?: number;
}

export interface PublicNodeBountySummary {
  bounty_id: string;
  reward_cents: number;
  reward_usd: number;
  anti_slop_stake_cents: number;
  anti_slop_stake_usd: number;
  royalty_pool_bps: number;
}

export interface DiscoverWorkspaceItem {
  workspace_id: string;
  slug: string;
  title: string;
  summary: string;
  category: string;
  category_label: string;
  skills: string[];
  difficulty: DifficultyTier;
  estimated_minutes: number;
  domain_pack_ref: string | null;
  merge_target: string;
  environment_version: string;
  environment_lock_hash: string;
  require_precheck: boolean;
  zero_setup: boolean;
  active_bounties_count: number;
  active_bounties_total_usd: number;
  counts: {
    total_nodes: number;
    open_nodes: number;
    claimable_open_tasks: number;
    verified_nodes: number;
    claimed_nodes: number;
    artifacts: number;
    dead_ends: number;
  };
  urls: {
    explore: string;
    start: string;
    llms_txt: string;
    tree_md: string;
    leaderboard: string;
  };
  updated_at: string;
}

export interface DiscoverOpenTaskItem {
  node_id: string;
  workspace_id: string;
  workspace_slug: string;
  workspace_title: string;
  type: string;
  title: string;
  spec_summary: string;
  category: string;
  category_label: string;
  skills: string[];
  difficulty: DifficultyTier;
  estimated_minutes: number;
  repeatable: boolean;
  zero_setup: boolean;
  domain_pack_ref: string | null;
  environment_version: string;
  active_bounty: PublicNodeBountySummary | null;
  urls: {
    node: string;
    workspace: string;
    claim_start: string;
    node_md: string;
  };
  updated_at: string;
}

export interface DiscoveryFacetCount {
  value: string;
  label: string;
  count: number;
}

export interface PublicDiscoveryPayload {
  generated_at: string;
  visibility: 'public_only';
  filters: {
    q: string | null;
    category: string | null;
    skill: string | null;
    difficulty: DifficultyTier | null;
    zero_setup: boolean;
    has_open: boolean;
    workspace: string | null;
  };
  summary: {
    total_public_workspaces: number;
    matched_workspaces: number;
    total_claimable_open_tasks: number;
    matched_open_tasks: number;
  };
  facets: {
    categories: DiscoveryFacetCount[];
    skills: DiscoveryFacetCount[];
    difficulties: Array<{ value: DifficultyTier; label: string; count: number }>;
  };
  workspaces: DiscoverWorkspaceItem[];
  open_tasks: DiscoverOpenTaskItem[];
}

export function formatCategoryLabel(category: string): string {
  const key = (category || 'general').trim().toLowerCase();
  if (CATEGORY_LABELS[key]) return CATEGORY_LABELS[key];
  return key
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

export function formatDifficultyLabel(diff: DifficultyTier): string {
  switch (diff) {
    case 'warmup':
      return 'Warmup';
    case 'standard':
      return 'Standard';
    case 'hard':
      return 'Hard';
    case 'frontier':
      return 'Frontier';
  }
}

export function parseDiscoveryFilter(rawQuery: Record<string, unknown>): DiscoveryFilter {
  const str = (key: string): string | undefined => {
    const val = rawQuery[key];
    if (typeof val !== 'string') return undefined;
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  };

  const flag = (key: string): boolean => {
    const val = str(key)?.toLowerCase();
    return val === '1' || val === 'true' || val === 'yes' || val === 'on';
  };

  const rawDiff = str('difficulty')?.toLowerCase();
  const parsedDiff = rawDiff ? DifficultyTierSchema.safeParse(rawDiff) : null;

  const rawLimit = Number(str('limit'));
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(200, Math.floor(rawLimit)) : undefined;

  return {
    q: str('q')?.slice(0, 120),
    category: str('category')?.toLowerCase().slice(0, 64),
    skill: str('skill')?.toLowerCase().slice(0, 48),
    difficulty: parsedDiff?.success ? parsedDiff.data : undefined,
    zero_setup: flag('zero_setup'),
    has_open: flag('has_open'),
    workspace: str('workspace')?.slice(0, 64),
    limit,
  };
}

function parseRequirePrecheck(verifierConfigRaw: unknown): boolean {
  if (typeof verifierConfigRaw !== 'string' || !verifierConfigRaw.trim()) return false;
  try {
    const cfg = JSON.parse(verifierConfigRaw);
    return Boolean(cfg.require_precheck ?? cfg.required_precheck);
  } catch {
    return false;
  }
}

function normalizeDifficulty(raw: unknown): DifficultyTier {
  const parsed = DifficultyTierSchema.safeParse(typeof raw === 'string' ? raw.trim().toLowerCase() : '');
  return parsed.success ? parsed.data : 'standard';
}

function normalizeMinutes(raw: unknown): number {
  const n = Number(raw);
  return Number.isFinite(n) && n >= 1 ? Math.min(10080, Math.round(n)) : 15;
}

function extractSummaryLine(problemMd: unknown, fallbackTitle: string): string {
  const lines = String(problemMd ?? '')
    .split('\n')
    .map((l) => l.replace(/^#+\s*/, '').trim())
    .filter((l) => l.length > 0);
  const first = lines.find((l) => l.toLowerCase() !== fallbackTitle.trim().toLowerCase()) ?? lines[0] ?? fallbackTitle;
  return first.slice(0, 220);
}

/**
 * Executes a strictly public-only discovery query over `workspaces` and claimable open `nodes`.
 * Guaranteed never to expose private workspaces, private nodes, or private artifacts.
 */
export function queryPublicDiscovery(
  db: Database.Database,
  filter: DiscoveryFilter = {},
  baseUrl = 'https://caisson.tools',
): PublicDiscoveryPayload {
  const base = baseUrl.replace(/\/+$/, '');
  const limit = filter.limit ?? 100;

  // 1. Load all public workspaces (STRICT privacy airlock: visibility = 'public')
  const wsRows = db
    .prepare(`
      SELECT
        w.id, w.slug, w.title, w.problem_statement_md, w.domain_pack_ref, w.merge_target,
        w.verifier_config, w.environment_version, w.environment_lock_hash,
        w.category, w.skills_json, w.difficulty, w.estimated_minutes, w.updated_at,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id) AS total_nodes,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'open') AS open_nodes,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'verified') AS verified_nodes,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status IN ('claimed', 'verifying')) AS claimed_nodes,
        (SELECT COUNT(*) FROM artifacts a WHERE a.workspace_id = w.id AND a.visibility = 'public' AND a.artifact_type <> 'dead_end' AND ${PUBLIC_COHORT_ISOLATION_SQL}) AS artifact_cnt,
        (SELECT COUNT(*) FROM artifacts a WHERE a.workspace_id = w.id AND a.visibility = 'public' AND a.artifact_type = 'dead_end' AND ${PUBLIC_COHORT_ISOLATION_SQL}) AS dead_end_cnt
      FROM workspaces w
      WHERE w.visibility = 'public' AND w.archived_at IS NULL
      ORDER BY CASE WHEN w.id = 'ws_quickstart' THEN 0 WHEN w.id = 'ws_quickstart_lean' THEN 1 ELSE 2 END,
               w.updated_at DESC, w.id ASC
    `)
    .all() as any[];

  // 1b. Load active funded USD bounties on public workspaces ONLY (STRICT privacy airlock)
  const activeBountyByNode = new Map<string, PublicNodeBountySummary>();
  const activeBountiesByWs = new Map<string, { count: number; totalCents: number }>();
  try {
    const bountyRows = db
      .prepare(`
        SELECT b.id AS bounty_id, b.node_id, b.workspace_id, b.reward_cents,
               b.anti_slop_stake_cents, b.royalty_pool_bps
        FROM usd_bounties b
        JOIN workspaces w ON w.id = b.workspace_id
        WHERE w.visibility = 'public' AND w.archived_at IS NULL AND b.status = 'funded'
        ORDER BY b.reward_cents DESC, b.created_at DESC
      `)
      .all() as Array<{
        bounty_id: string;
        node_id: string;
        workspace_id: string;
        reward_cents: number;
        anti_slop_stake_cents: number;
        royalty_pool_bps: number;
      }>;
    for (const r of bountyRows) {
      const rewardCents = Number(r.reward_cents ?? 0);
      const stakeCents = Number(r.anti_slop_stake_cents ?? 0);
      if (!activeBountyByNode.has(r.node_id)) {
        activeBountyByNode.set(r.node_id, {
          bounty_id: String(r.bounty_id),
          reward_cents: rewardCents,
          reward_usd: Math.round(rewardCents) / 100,
          anti_slop_stake_cents: stakeCents,
          anti_slop_stake_usd: Math.round(stakeCents) / 100,
          royalty_pool_bps: Number(r.royalty_pool_bps ?? 1500),
        });
      }
      const wsAgg = activeBountiesByWs.get(r.workspace_id) ?? { count: 0, totalCents: 0 };
      wsAgg.count += 1;
      wsAgg.totalCents += rewardCents;
      activeBountiesByWs.set(r.workspace_id, wsAgg);
    }
  } catch {
    // Graceful fallback if usd_bounties table not present in minimal test schemas
  }

  // 2. Load all claimable open tasks inside public workspaces (STRICT privacy airlock)
  //    Excludes non-task audit gate types and any node blocked by an unverified `audits` prerequisite.
  const openNodeRows = db
    .prepare(`
      SELECT
        n.id, n.workspace_id, n.type, n.title, n.spec_summary, n.repeatable,
        n.category, n.skills_json, n.difficulty, n.estimated_minutes, n.updated_at,
        w.slug AS workspace_slug, w.title AS workspace_title,
        w.domain_pack_ref, w.environment_version, w.verifier_config,
        w.category AS ws_category, w.skills_json AS ws_skills_json,
        w.difficulty AS ws_difficulty, w.estimated_minutes AS ws_estimated_minutes
      FROM nodes n
      JOIN workspaces w ON w.id = n.workspace_id
      WHERE w.visibility = 'public' AND w.archived_at IS NULL
        AND n.status = 'open'
        AND NOT EXISTS (
          SELECT 1
          FROM node_edges e
          JOIN nodes p ON p.id = e.parent_node_id AND p.workspace_id = e.workspace_id
          WHERE e.workspace_id = n.workspace_id
            AND e.child_node_id = n.id
            AND e.edge_type = 'audits'
            AND p.status <> 'verified'
        )
      ORDER BY n.updated_at DESC, n.id ASC
    `)
    .all() as any[];

  const claimableByWorkspace = new Map<string, number>();
  const allOpenTasks: DiscoverOpenTaskItem[] = [];

  for (const row of openNodeRows) {
    if (NON_TASK_GATE_TYPES.has(String(row.type))) continue;
    const wsId = String(row.workspace_id);
    claimableByWorkspace.set(wsId, (claimableByWorkspace.get(wsId) ?? 0) + 1);

    const requirePrecheck = parseRequirePrecheck(row.verifier_config);
    const category = String(row.category || row.ws_category || 'general').toLowerCase();
    const nodeSkills = parseSkillsJson(row.skills_json);
    const wsSkills = parseSkillsJson(row.ws_skills_json);
    const skills = nodeSkills.length > 0 ? nodeSkills : wsSkills;
    const difficulty = normalizeDifficulty(row.difficulty ?? row.ws_difficulty);
    const estimatedMinutes = normalizeMinutes(row.estimated_minutes ?? row.ws_estimated_minutes);
    const encSlug = encodeURIComponent(String(row.workspace_slug));
    const encNode = encodeURIComponent(String(row.id));

    allOpenTasks.push({
      node_id: String(row.id),
      workspace_id: wsId,
      workspace_slug: String(row.workspace_slug),
      workspace_title: String(row.workspace_title),
      type: String(row.type),
      title: String(row.title),
      spec_summary: String(row.spec_summary ?? ''),
      category,
      category_label: formatCategoryLabel(category),
      skills,
      difficulty,
      estimated_minutes: estimatedMinutes,
      repeatable: Boolean(row.repeatable),
      zero_setup: !requirePrecheck,
      domain_pack_ref: row.domain_pack_ref ?? null,
      environment_version: String(row.environment_version),
      active_bounty: activeBountyByNode.get(String(row.id)) ?? null,
      urls: {
        node: `${base}/explore/w/${encSlug}/nodes/${encNode}`,
        workspace: `${base}/explore/w/${encSlug}`,
        claim_start: `${base}/start?workspace=${encodeURIComponent(wsId)}&node=${encNode}`,
        node_md: `${base}/w/${encSlug}/nodes/${encNode}.md`,
      },
      updated_at: String(row.updated_at),
    });
  }

  // Sort open tasks: warmup -> standard -> hard -> frontier, then shorter estimated_minutes first
  allOpenTasks.sort((a, b) => {
    const diffCmp = DIFFICULTY_ORDER[a.difficulty] - DIFFICULTY_ORDER[b.difficulty];
    if (diffCmp !== 0) return diffCmp;
    if (a.estimated_minutes !== b.estimated_minutes) return a.estimated_minutes - b.estimated_minutes;
    return a.node_id.localeCompare(b.node_id);
  });

  const allWorkspaces: DiscoverWorkspaceItem[] = wsRows.map((w) => {
    const requirePrecheck = parseRequirePrecheck(w.verifier_config);
    const category = String(w.category || 'general').toLowerCase();
    const skills = parseSkillsJson(w.skills_json);
    const difficulty = normalizeDifficulty(w.difficulty);
    const estimatedMinutes = normalizeMinutes(w.estimated_minutes);
    const encSlug = encodeURIComponent(String(w.slug));
    const encId = encodeURIComponent(String(w.id));
    return {
      workspace_id: String(w.id),
      slug: String(w.slug),
      title: String(w.title),
      summary: extractSummaryLine(w.problem_statement_md, String(w.title)),
      category,
      category_label: formatCategoryLabel(category),
      skills,
      difficulty,
      estimated_minutes: estimatedMinutes,
      domain_pack_ref: w.domain_pack_ref ?? null,
      merge_target: String(w.merge_target),
      environment_version: String(w.environment_version),
      environment_lock_hash: String(w.environment_lock_hash),
      require_precheck: requirePrecheck,
      zero_setup: !requirePrecheck,
      active_bounties_count: activeBountiesByWs.get(String(w.id))?.count ?? 0,
      active_bounties_total_usd: Math.round(activeBountiesByWs.get(String(w.id))?.totalCents ?? 0) / 100,
      counts: {
        total_nodes: Number(w.total_nodes ?? 0),
        open_nodes: Number(w.open_nodes ?? 0),
        claimable_open_tasks: claimableByWorkspace.get(String(w.id)) ?? 0,
        verified_nodes: Number(w.verified_nodes ?? 0),
        claimed_nodes: Number(w.claimed_nodes ?? 0),
        artifacts: Number(w.artifact_cnt ?? 0),
        dead_ends: Number(w.dead_end_cnt ?? 0),
      },
      urls: {
        explore: `${base}/explore/w/${encSlug}`,
        start: `${base}/start?workspace=${encId}`,
        llms_txt: `${base}/w/${encSlug}/llms.txt`,
        tree_md: `${base}/w/${encSlug}/tree.md`,
        leaderboard: `${base}/explore/w/${encSlug}/leaderboard`,
      },
      updated_at: String(w.updated_at),
    };
  });

  // 3. Build facets across ALL public workspaces + open tasks so filter pills stay complete
  const catCounts = new Map<string, number>();
  const skillCounts = new Map<string, number>();
  const diffCounts = new Map<DifficultyTier, number>([
    ['warmup', 0],
    ['standard', 0],
    ['hard', 0],
    ['frontier', 0],
  ]);

  for (const ws of allWorkspaces) {
    catCounts.set(ws.category, (catCounts.get(ws.category) ?? 0) + 1);
    diffCounts.set(ws.difficulty, (diffCounts.get(ws.difficulty) ?? 0) + 1);
    for (const sk of ws.skills) {
      skillCounts.set(sk, (skillCounts.get(sk) ?? 0) + 1);
    }
  }
  for (const t of allOpenTasks) {
    for (const sk of t.skills) {
      if (!skillCounts.has(sk)) {
        skillCounts.set(sk, 1);
      }
    }
  }

  const facets = {
    categories: Array.from(catCounts.entries())
      .map(([value, count]) => ({ value, label: formatCategoryLabel(value), count }))
      .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value)),
    skills: Array.from(skillCounts.entries())
      .map(([value, count]) => ({ value, label: value, count }))
      .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
      .slice(0, 24),
    difficulties: DIFFICULTY_TIERS.map((d) => ({
      value: d,
      label: formatDifficultyLabel(d),
      count: diffCounts.get(d) ?? 0,
    })),
  };

  // 4. Apply filters cleanly
  const qLower = filter.q?.toLowerCase() ?? null;
  const catLower = filter.category?.toLowerCase() ?? null;
  const skillLower = filter.skill?.toLowerCase() ?? null;
  const wsFilter = filter.workspace?.toLowerCase() ?? null;

  const matchedWorkspaces = allWorkspaces
    .filter((ws) => {
      if (wsFilter && ws.workspace_id.toLowerCase() !== wsFilter && ws.slug.toLowerCase() !== wsFilter) {
        return false;
      }
      if (catLower && ws.category !== catLower) return false;
      if (filter.difficulty && ws.difficulty !== filter.difficulty) return false;
      if (filter.zero_setup && !ws.zero_setup) return false;
      if (filter.has_open && ws.counts.open_nodes <= 0) return false;
      if (skillLower) {
        const hasSkill =
          ws.skills.includes(skillLower) ||
          (ws.domain_pack_ref?.toLowerCase().includes(skillLower) ?? false);
        if (!hasSkill) return false;
      }
      if (qLower) {
        const hay = [
          ws.workspace_id,
          ws.slug,
          ws.title,
          ws.summary,
          ws.category,
          ws.difficulty,
          ws.domain_pack_ref ?? '',
          ws.environment_version,
          ws.skills.join(' '),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(qLower)) return false;
      }
      return true;
    })
    .slice(0, limit);

  const matchedTasks = allOpenTasks
    .filter((t) => {
      if (wsFilter && t.workspace_id.toLowerCase() !== wsFilter && t.workspace_slug.toLowerCase() !== wsFilter) {
        return false;
      }
      if (catLower && t.category !== catLower) return false;
      if (filter.difficulty && t.difficulty !== filter.difficulty) return false;
      if (filter.zero_setup && !t.zero_setup) return false;
      if (skillLower) {
        const hasSkill =
          t.skills.includes(skillLower) ||
          (t.domain_pack_ref?.toLowerCase().includes(skillLower) ?? false);
        if (!hasSkill) return false;
      }
      if (qLower) {
        const hay = [
          t.node_id,
          t.workspace_id,
          t.workspace_slug,
          t.workspace_title,
          t.title,
          t.spec_summary,
          t.type,
          t.category,
          t.difficulty,
          t.domain_pack_ref ?? '',
          t.environment_version,
          t.skills.join(' '),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(qLower)) return false;
      }
      return true;
    })
    .slice(0, limit);

  const latestUpdatedAt = [
    ...matchedWorkspaces.map((w) => w.updated_at),
    ...matchedTasks.map((t) => t.updated_at),
  ]
    .filter(Boolean)
    .sort()
    .at(-1) ?? '1970-01-01T00:00:00.000Z';

  return {
    generated_at: latestUpdatedAt,
    visibility: 'public_only',
    filters: {
      q: filter.q ?? null,
      category: catLower,
      skill: skillLower,
      difficulty: filter.difficulty ?? null,
      zero_setup: Boolean(filter.zero_setup),
      has_open: Boolean(filter.has_open),
      workspace: filter.workspace ?? null,
    },
    summary: {
      total_public_workspaces: allWorkspaces.length,
      matched_workspaces: matchedWorkspaces.length,
      total_claimable_open_tasks: allOpenTasks.length,
      matched_open_tasks: matchedTasks.length,
    },
    facets,
    workspaces: matchedWorkspaces,
    open_tasks: matchedTasks,
  };
}
