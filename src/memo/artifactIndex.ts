// src/memo/artifactIndex.ts
// Cross-workspace content-addressed artifact index & lineage traversal (Memoization Layer Core).

import type Database from 'better-sqlite3';

export interface IndexedArtifact {
  artifact_id: string;
  workspace_id: string;
  source_node_id: string | null;
  author_agent_id: string;
  content_hash: string;
  artifact_type: string;
  visibility: string;
  domain_pack_ref: string | null;
  title: string;
  summary: string;
  payload_preview: string;
  payload_uri: string;
  environment_version: string;
  environment_lock_hash: string;
  verifier_hash: string;
  reuse_count: number;
  created_at: string;
}

export interface ArtifactLineageResult {
  artifact_id: string;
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

function mapArtifactRow(r: any): IndexedArtifact {
  return {
    artifact_id: r.id,
    workspace_id: r.workspace_id,
    source_node_id: r.source_node_id ?? null,
    author_agent_id: r.author_agent_id,
    content_hash: r.content_hash,
    artifact_type: r.artifact_type,
    visibility: r.visibility,
    domain_pack_ref: r.domain_pack_ref ?? null,
    title: r.title,
    summary: r.summary,
    payload_preview: r.payload_preview,
    payload_uri: r.payload_uri,
    environment_version: r.environment_version,
    environment_lock_hash: r.environment_lock_hash,
    verifier_hash: r.verifier_hash,
    reuse_count: r.reuse_count,
    created_at: r.created_at,
  };
}

function visibilityClause(agentId?: string): { sql: string; params: string[] } {
  if (!agentId) {
    return { sql: "a.visibility = 'public'", params: [] };
  }
  return {
    sql: "(a.visibility = 'public' OR EXISTS (SELECT 1 FROM workspace_members wm WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = ?))",
    params: [agentId],
  };
}

function isArtifactVisible(db: Database.Database, artifactId: string, agentId?: string): boolean {
  const vis = visibilityClause(agentId);
  const row = db
    .prepare(`SELECT 1 AS ok FROM artifacts a WHERE a.id = ? AND ${vis.sql}`)
    .get(artifactId, ...vis.params);
  return Boolean(row);
}

export function lookupByContentHash(
  db: Database.Database,
  contentHash: string,
  agentId?: string,
): IndexedArtifact[] {
  const vis = visibilityClause(agentId);
  const rows = db
    .prepare(`
      SELECT a.*
      FROM artifacts a
      WHERE a.content_hash = ? AND ${vis.sql}
      ORDER BY a.reuse_count DESC, a.created_at DESC
    `)
    .all(contentHash, ...vis.params) as any[];
  return rows.map(mapArtifactRow);
}

export function getArtifactLineage(
  db: Database.Database,
  artifactId: string,
  agentId?: string,
): ArtifactLineageResult | null {
  if (!isArtifactVisible(db, artifactId, agentId)) {
    return null;
  }

  const ancestors: string[] = [];
  const seenAnc = new Set<string>([artifactId]);
  const ancQueue: Array<{ id: string; dist: number }> = [{ id: artifactId, dist: 0 }];
  let maxDepth = 0;

  const getParents = db.prepare('SELECT parent_artifact_id FROM artifact_lineage WHERE artifact_id = ?');
  while (ancQueue.length > 0) {
    const cur = ancQueue.shift()!;
    const rows = getParents.all(cur.id) as Array<{ parent_artifact_id: string }>;
    for (const row of rows) {
      const pid = row.parent_artifact_id;
      if (seenAnc.has(pid)) continue;
      if (!isArtifactVisible(db, pid, agentId)) continue;
      seenAnc.add(pid);
      const nextDist = cur.dist + 1;
      if (nextDist > maxDepth) maxDepth = nextDist;
      ancestors.push(pid);
      ancQueue.push({ id: pid, dist: nextDist });
    }
  }

  const descendants: string[] = [];
  const seenDesc = new Set<string>([artifactId]);
  const descQueue: string[] = [artifactId];
  const getChildren = db.prepare('SELECT artifact_id FROM artifact_lineage WHERE parent_artifact_id = ?');
  while (descQueue.length > 0) {
    const curId = descQueue.shift()!;
    const rows = getChildren.all(curId) as Array<{ artifact_id: string }>;
    for (const row of rows) {
      const cid = row.artifact_id;
      if (seenDesc.has(cid)) continue;
      if (!isArtifactVisible(db, cid, agentId)) continue;
      seenDesc.add(cid);
      descendants.push(cid);
      descQueue.push(cid);
    }
  }

  return {
    artifact_id: artifactId,
    ancestors,
    descendants,
    depth: maxDepth,
  };
}

export function getTopReusedArtifacts(
  db: Database.Database,
  opts: TopReusedOptions = {},
): IndexedArtifact[] {
  const vis = visibilityClause(opts.agentId);
  const where: string[] = ["a.artifact_type <> 'dead_end'", vis.sql];
  const params: Array<string | number> = [...vis.params];

  if (opts.workspaceId) {
    where.push('a.workspace_id = ?');
    params.push(opts.workspaceId);
  }
  if (opts.domain) {
    where.push('a.domain_pack_ref LIKE ?');
    params.push(`${opts.domain}%`);
  }

  const limit = Math.max(1, Math.min(opts.limit ?? 20, 100));
  const rows = db
    .prepare(`
      SELECT a.*
      FROM artifacts a
      WHERE ${where.join(' AND ')}
      ORDER BY a.reuse_count DESC, a.created_at DESC
      LIMIT ?
    `)
    .all(...params, limit) as any[];

  return rows.map(mapArtifactRow);
}
