// src/memo/dependencyBundle.ts
// Verified dependency bundle resolver for auto-mounting `derived_from` parent artifacts
// with environment-lock, privacy-airlock, and dead-end checks (Epic 1 / E1-2).

import fs from 'node:fs';
import type Database from 'better-sqlite3';
import { assertSafeRelPath, type BareGitStore } from '../storage/gitStore.js';
import { isArtifactVisibleUnderCohortIsolation } from './artifactIndex.js';

export interface ResolvedDependencyArtifact {
  artifact_id: string;
  content_hash: string;
  payload_path: string;
  content: string;
  environment_lock_hash: string;
}

export type DependencyBundleErrorReason =
  | 'NOT_FOUND'
  | 'UNAUTHORIZED'
  | 'LOCK_MISMATCH'
  | 'DEAD_END_NOT_MOUNTABLE';

export type DependencyBundleResult =
  | {
      ok: true;
      artifacts: ResolvedDependencyArtifact[];
    }
  | {
      ok: false;
      reason: DependencyBundleErrorReason;
      artifactId: string;
    };

export interface ResolveDependencyBundleOptions {
  artifactIds: string[];
  environmentLockHash: string;
  agentId?: string;
}

function parseGitPayloadUri(uri: string): { slug: string; ref: string; relPath: string } | null {
  const match = /^git:\/\/([^@/]+)@([^/]+)\/(.+)$/.exec(uri);
  if (!match) return null;
  const [, slug, ref, rawPath] = match;
  try {
    const relPath = assertSafeRelPath(rawPath);
    return { slug, ref, relPath };
  } catch {
    return null;
  }
}

/**
 * Resolves a list of upstream `artifactIds` into verified file payloads from `BareGitStore`.
 * Enforces:
 *   1. Artifact existence (`NOT_FOUND`)
 *   2. Private-workspace airlock (`UNAUTHORIZED`)
 *   3. Verified-only mountability (`DEAD_END_NOT_MOUNTABLE`)
 *   4. Pinned toolchain compatibility (`LOCK_MISMATCH`)
 * Deduplicates `artifactIds` while preserving first-seen order.
 */
export function resolveDependencyBundle(
  db: Database.Database,
  git: BareGitStore,
  opts: ResolveDependencyBundleOptions,
): DependencyBundleResult {
  const uniqueIds: string[] = [];
  const seen = new Set<string>();
  for (const id of opts.artifactIds) {
    if (!seen.has(id)) {
      seen.add(id);
      uniqueIds.push(id);
    }
  }

  const artifacts: ResolvedDependencyArtifact[] = [];

  const getArtifact = db.prepare(`
    SELECT a.*, w.git_repo_uri, w.slug AS workspace_slug
    FROM artifacts a
    JOIN workspaces w ON w.id = a.workspace_id
    WHERE a.id = ?
  `);
  const checkMember = db.prepare(`
    SELECT 1 FROM workspace_members
    WHERE workspace_id = ? AND agent_id = ?
  `);

  for (const artifactId of uniqueIds) {
    const row = getArtifact.get(artifactId) as any;
    if (!row) {
      return { ok: false, reason: 'NOT_FOUND', artifactId };
    }

    if (row.visibility !== 'public') {
      const authorized = opts.agentId ? Boolean(checkMember.get(row.workspace_id, opts.agentId)) : false;
      if (!authorized) {
        return { ok: false, reason: 'UNAUTHORIZED', artifactId };
      }
    }

    if (
      !isArtifactVisibleUnderCohortIsolation(
        db,
        { workspace_id: row.workspace_id, author_agent_id: row.author_agent_id },
        opts.agentId ? { agentId: opts.agentId } : undefined,
      )
    ) {
      return { ok: false, reason: 'UNAUTHORIZED', artifactId };
    }

    if (row.artifact_type === 'dead_end') {
      return { ok: false, reason: 'DEAD_END_NOT_MOUNTABLE', artifactId };
    }

    if (row.environment_lock_hash !== opts.environmentLockHash) {
      return { ok: false, reason: 'LOCK_MISMATCH', artifactId };
    }

    const parsed = parseGitPayloadUri(String(row.payload_uri ?? ''));
    if (!parsed) {
      return { ok: false, reason: 'NOT_FOUND', artifactId };
    }

    const repoDir =
      row.git_repo_uri && fs.existsSync(row.git_repo_uri)
        ? row.git_repo_uri
        : git.repoPath(parsed.slug);

    const content = git.readFileAtCommit(repoDir, parsed.ref, parsed.relPath);
    if (content === null) {
      return { ok: false, reason: 'NOT_FOUND', artifactId };
    }

    artifacts.push({
      artifact_id: row.id,
      content_hash: row.content_hash,
      payload_path: parsed.relPath,
      content,
      environment_lock_hash: row.environment_lock_hash,
    });
  }

  return { ok: true, artifacts };
}
