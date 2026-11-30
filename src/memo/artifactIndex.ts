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
  return rows.map(mapArtifactRow);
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
  const root = db
    .prepare(`
      SELECT a.id
      FROM artifacts a
      WHERE a.id = ?
        AND ${AIRLOCK_SQL}
    `)
    .get(artifactId, agent, agent) as { id: string } | undefined;

  if (!root) {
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

  const ancestors = ancRows.map((r) => r.id);
  const directParents = ancRows.filter((r) => r.min_depth === 1).map((r) => r.id);
  const descendants = descRows.map((r) => r.id);
  const directChildren = descRows.filter((r) => r.min_depth === 1).map((r) => r.id);
  const depth = ancRows.reduce((max, r) => Math.max(max, Number(r.max_depth ?? 0)), 0);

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

  return rows.map(mapArtifactRow);
}
