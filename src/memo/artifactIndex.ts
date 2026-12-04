// src/memo/artifactIndex.ts
// Content-addressed artifact index, transitive lineage traversal, and top-reused ranking
// with strict private-workspace airlock enforcement (Epic 1 / E1-1).

import type Database from 'better-sqlite3';

export interface IndexedArtifact {
  artifact_id: string;
  workspace_id: string;
  source_node_id: string;
  author_agent_id: string;
  content_hash: string;
  artifact_type: string;
  visibility: 'public' | 'private';
  domain_pack_ref: string | null;
  title: string;
  summary: string;
  payload_preview: string;
  payload_uri: string;
  environment_version: string;
  environment_lock_hash: string;
  verifier_hash: string;
  semantic_tags: string[];
  reuse_count: number;
  created_at: string;
}

export interface ArtifactLineageResult {
  artifact_id: string;
  direct_parents: string[];
  direct_children: string[];
  ancestors: string[];
  descendants: string[];
  depth: number;
}

export interface TopReusedOptions {
  workspaceId?: string;
  domain?: string;
  limit?: number;
  agentId?: string;
}

const AIRLOCK_SQL = `(a.visibility = 'public' OR (? IS NOT NULL AND EXISTS (
  SELECT 1 FROM workspace_members wm
  WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = ?
)))`;

/**
 * SQL predicate for public/unauthenticated queries joining `artifacts a` and `workspaces w`.
 * In `cohort_isolation = 'independent'` workspaces, only instructor/owner/auditor-seeded artifacts
 * are visible publicly — peer/student solutions and dead ends are strictly hidden.
 */
export const PUBLIC_COHORT_ISOLATION_SQL = `(
  COALESCE(w.cohort_isolation, 'collaborative') <> 'independent'
  OR EXISTS (
    SELECT 1 FROM agent_identities ag_staff
    WHERE ag_staff.id = a.author_agent_id AND ag_staff.operator_id = w.owner_operator_id
  )
  OR EXISTS (
    SELECT 1 FROM workspace_members wm_staff
    WHERE wm_staff.workspace_id = w.id AND wm_staff.agent_id = a.author_agent_id
      AND wm_staff.role IN ('owner', 'auditor')
  )
)`;

/**
 * SQL predicate for public/unauthenticated queries joining `verification_runs r` and `workspaces w`.
 */
export const PUBLIC_RUN_COHORT_ISOLATION_SQL = `(
  COALESCE(w.cohort_isolation, 'collaborative') <> 'independent'
  OR EXISTS (
    SELECT 1 FROM agent_identities ag_staff
    WHERE ag_staff.id = r.agent_id AND ag_staff.operator_id = w.owner_operator_id
  )
  OR EXISTS (
    SELECT 1 FROM workspace_members wm_staff
    WHERE wm_staff.workspace_id = w.id AND wm_staff.agent_id = r.agent_id
      AND wm_staff.role IN ('owner', 'auditor')
  )
)`;

export interface CohortViewerContext {
  agentId?: string | null;
  operatorId?: string | null;
  readOnly?: boolean;
}

function resolveViewerOperatorId(
  db: Database.Database,
  viewer?: CohortViewerContext,
): string | null {
  if (!viewer || viewer.readOnly) return null;
  if (viewer.operatorId && viewer.operatorId !== 'op_public_demo') return viewer.operatorId;
  if (!viewer.agentId || viewer.agentId === 'agt_public_demo') return null;
  const row = db
    .prepare('SELECT operator_id FROM agent_identities WHERE id = ?')
    .get(viewer.agentId) as { operator_id: string } | undefined;
  if (!row || row.operator_id === 'op_public_demo') return null;
  return row.operator_id;
}

/**
 * Returns true if the calling viewer is the workspace owner or holds an `owner`/`auditor` role.
 */
export function isWorkspaceStaffViewer(
  db: Database.Database,
  ws: { id: string; owner_operator_id: string },
  viewer?: CohortViewerContext,
): boolean {
  if (!viewer || viewer.readOnly) return false;
  const viewerOp = resolveViewerOperatorId(db, viewer);
  if (viewerOp && ws.owner_operator_id === viewerOp) return true;
  if (!viewer.agentId && !viewerOp) return false;
  const staff = db
    .prepare(`
      SELECT 1
      FROM workspace_members wm
      JOIN agent_identities ag ON ag.id = wm.agent_id
      WHERE wm.workspace_id = ?
        AND wm.role IN ('owner', 'auditor')
        AND (
          (? IS NOT NULL AND wm.agent_id = ?)
          OR (? IS NOT NULL AND ag.operator_id = ? AND ag.revoked_at IS NULL)
        )
      LIMIT 1
    `)
    .get(ws.id, viewer.agentId ?? null, viewer.agentId ?? null, viewerOp, viewerOp);
  return Boolean(staff);
}

/**
 * Returns true if an artifact is visible to `viewer` under `workspaces.cohort_isolation`:
 *   - `'collaborative'` (default): always visible (subject to normal visibility/membership airlock).
 *   - `'independent'`: visible ONLY if authored by workspace owner/auditor (seeded hints/helpers),
 *     OR if the viewer is workspace owner/auditor (grading visibility),
 *     OR if the viewer is the artifact's own author (same `operator_id` or `agent_id`).
 */
export function isArtifactVisibleUnderCohortIsolation(
  db: Database.Database,
  artifact: { workspace_id: string; author_agent_id: string },
  viewer?: CohortViewerContext,
): boolean {
  const ws = db
    .prepare('SELECT id, owner_operator_id, cohort_isolation FROM workspaces WHERE id = ?')
    .get(artifact.workspace_id) as
    | { id: string; owner_operator_id: string; cohort_isolation?: string }
    | undefined;
  if (!ws || ws.cohort_isolation !== 'independent') return true;

  // Instructor / owner / auditor-seeded helpers and hints are visible to everyone in the cohort
  const authorRow = db
    .prepare('SELECT operator_id FROM agent_identities WHERE id = ?')
    .get(artifact.author_agent_id) as { operator_id: string } | undefined;
  if (authorRow && authorRow.operator_id === ws.owner_operator_id) return true;
  const authorStaff = db
    .prepare(`
      SELECT 1 FROM workspace_members
      WHERE workspace_id = ? AND agent_id = ? AND role IN ('owner', 'auditor')
      LIMIT 1
    `)
    .get(ws.id, artifact.author_agent_id);
  if (authorStaff) return true;

  if (!viewer || viewer.readOnly) return false;
  if (isWorkspaceStaffViewer(db, ws, viewer)) return true;

  const viewerOp = resolveViewerOperatorId(db, viewer);
  if (viewer.agentId && artifact.author_agent_id === viewer.agentId) return true;
  if (viewerOp && authorRow && authorRow.operator_id === viewerOp) return true;
  return false;
}

function mapArtifactRow(row: any): IndexedArtifact {
  let tags: string[] = [];
  try {
    const parsed = JSON.parse(row.semantic_tags ?? '[]');
    if (Array.isArray(parsed)) tags = parsed.map(String);
  } catch {
    tags = [];
  }
  return {
    artifact_id: row.id,
    workspace_id: row.workspace_id,
    source_node_id: row.source_node_id,
    author_agent_id: row.author_agent_id,
    content_hash: row.content_hash,
    artifact_type: row.artifact_type,
    visibility: row.visibility,
    domain_pack_ref: row.domain_pack_ref ?? null,
    title: row.title,
    summary: row.summary,
    payload_preview: row.payload_preview,
    payload_uri: row.payload_uri,
    environment_version: row.environment_version,
    environment_lock_hash: row.environment_lock_hash,
    verifier_hash: row.verifier_hash,
    semantic_tags: tags,
    reuse_count: Number(row.reuse_count ?? 0),
    created_at: row.created_at,
  };
}

/**
 * Looks up artifacts by exact SHA-256 `content_hash`, returning only public artifacts
 * and private artifacts belonging to workspaces where `agentId` is a member.
 */
export function lookupByContentHash(
  db: Database.Database,
  contentHash: string,
  agentId?: string,
): IndexedArtifact[] {
  const agent = agentId ?? null;
  const rows = db
    .prepare(`
      SELECT a.*
      FROM artifacts a
      WHERE a.content_hash = ?
        AND ${AIRLOCK_SQL}
      ORDER BY a.reuse_count DESC, a.created_at DESC, a.id ASC
    `)
    .all(contentHash, agent, agent) as any[];
  const viewer: CohortViewerContext | undefined = agent ? { agentId: agent } : undefined;
  return rows
    .filter((r) => isArtifactVisibleUnderCohortIsolation(db, r, viewer))
    .map(mapArtifactRow);
}

/**
 * Traverses transitive ancestors and descendants of an artifact in `artifact_lineage`.
 * Returns `null` if the artifact does not exist or is in a private workspace unauthorized for `agentId`.
 * Private artifacts unauthorized for `agentId` are excluded at every hop of traversal.
 */
export function getArtifactLineage(
  db: Database.Database,
  artifactId: string,
  agentId?: string,
): ArtifactLineageResult | null {
  const agent = agentId ?? null;
  const viewer: CohortViewerContext | undefined = agent ? { agentId: agent } : undefined;
  const root = db
    .prepare(`
      SELECT a.id, a.workspace_id, a.author_agent_id
      FROM artifacts a
      WHERE a.id = ?
        AND ${AIRLOCK_SQL}
    `)
    .get(artifactId, agent, agent) as { id: string; workspace_id: string; author_agent_id: string } | undefined;

  if (!root || !isArtifactVisibleUnderCohortIsolation(db, root, viewer)) {
    return null;
  }

  const ancRows = db
    .prepare(`
      WITH RECURSIVE anc(id, depth, visited) AS (
        SELECT l.parent_artifact_id, 1, ',' || ? || ',' || l.parent_artifact_id || ','
        FROM artifact_lineage l
        JOIN artifacts a ON a.id = l.parent_artifact_id
        WHERE l.artifact_id = ?
          AND ${AIRLOCK_SQL}
        UNION ALL
        SELECT l.parent_artifact_id, anc.depth + 1, anc.visited || l.parent_artifact_id || ','
        FROM artifact_lineage l
        JOIN anc ON l.artifact_id = anc.id
        JOIN artifacts a ON a.id = l.parent_artifact_id
        WHERE anc.depth < 64
          AND instr(anc.visited, ',' || l.parent_artifact_id || ',') = 0
          AND ${AIRLOCK_SQL}
      )
      SELECT id, MIN(depth) AS min_depth, MAX(depth) AS max_depth
      FROM anc
      GROUP BY id
      ORDER BY min_depth ASC, id ASC
    `)
    .all(artifactId, artifactId, agent, agent, agent, agent) as Array<{
      id: string;
      min_depth: number;
      max_depth: number;
    }>;

  const descRows = db
    .prepare(`
      WITH RECURSIVE desc_cte(id, depth, visited) AS (
        SELECT l.artifact_id, 1, ',' || ? || ',' || l.artifact_id || ','
        FROM artifact_lineage l
        JOIN artifacts a ON a.id = l.artifact_id
        WHERE l.parent_artifact_id = ?
          AND ${AIRLOCK_SQL}
        UNION ALL
        SELECT l.artifact_id, desc_cte.depth + 1, desc_cte.visited || l.artifact_id || ','
        FROM artifact_lineage l
        JOIN desc_cte ON l.parent_artifact_id = desc_cte.id
        JOIN artifacts a ON a.id = l.artifact_id
        WHERE desc_cte.depth < 64
          AND instr(desc_cte.visited, ',' || l.artifact_id || ',') = 0
          AND ${AIRLOCK_SQL}
      )
      SELECT id, MIN(depth) AS min_depth
      FROM desc_cte
      GROUP BY id
      ORDER BY min_depth ASC, id ASC
    `)
    .all(artifactId, artifactId, agent, agent, agent, agent) as Array<{
      id: string;
      min_depth: number;
    }>;

  const filterVisibleIds = (ids: string[]): string[] => {
    if (ids.length === 0) return [];
    const metaRows = db
      .prepare(
        `SELECT id, workspace_id, author_agent_id FROM artifacts WHERE id IN (${ids.map(() => '?').join(',')})`,
      )
      .all(...ids) as Array<{ id: string; workspace_id: string; author_agent_id: string }>;
    const allowed = new Set(
      metaRows
        .filter((m) => isArtifactVisibleUnderCohortIsolation(db, m, viewer))
        .map((m) => m.id),
    );
    return ids.filter((id) => allowed.has(id));
  };

  const ancestors = filterVisibleIds(ancRows.map((r) => r.id));
  const ancAllowed = new Set(ancestors);
  const directParents = ancRows.filter((r) => r.min_depth === 1 && ancAllowed.has(r.id)).map((r) => r.id);
  const descendants = filterVisibleIds(descRows.map((r) => r.id));
  const descAllowed = new Set(descendants);
  const directChildren = descRows.filter((r) => r.min_depth === 1 && descAllowed.has(r.id)).map((r) => r.id);
  const depth = ancRows
    .filter((r) => ancAllowed.has(r.id))
    .reduce((max, r) => Math.max(max, Number(r.max_depth ?? 0)), 0);

  return {
    artifact_id: artifactId,
    direct_parents: directParents,
    direct_children: directChildren,
    ancestors,
    descendants,
    depth,
  };
}

/**
 * Returns top reused verified artifacts (strictly excluding `dead_end` records),
 * enforcing private workspace airlock and optional workspace / domain filters.
 */
export function getTopReusedArtifacts(
  db: Database.Database,
  opts: TopReusedOptions = {},
): IndexedArtifact[] {
  const agent = opts.agentId ?? null;
  const limit = Math.max(1, Math.min(opts.limit ?? 20, 100));
  const where: string[] = [`a.artifact_type <> 'dead_end'`, AIRLOCK_SQL];
  const params: unknown[] = [agent, agent];

  if (opts.workspaceId) {
    where.push('a.workspace_id = ?');
    params.push(opts.workspaceId);
  }
  if (opts.domain) {
    where.push('a.domain_pack_ref LIKE ?');
    params.push(`${opts.domain}%`);
  }

  const rows = db
    .prepare(`
      SELECT a.*
      FROM artifacts a
      WHERE ${where.join(' AND ')}
      ORDER BY a.reuse_count DESC, a.created_at DESC, a.id ASC
      LIMIT ?
    `)
    .all(...params, limit) as any[];

  const viewer: CohortViewerContext | undefined = agent ? { agentId: agent } : undefined;
  return rows
    .filter((r) => isArtifactVisibleUnderCohortIsolation(db, r, viewer))
    .map(mapArtifactRow);
}
