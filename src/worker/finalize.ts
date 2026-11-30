import { triggerPostMergeSync } from './postMergeSync.js';
import type Database from 'better-sqlite3';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import {
  resolveStakeOnNonPass,
  settleBountyOnVerificationPass,
  type BountySettlementOutcome,
} from '../economy/bountyEngine.js';
import { indexArtifactEmbeddingSync } from '../memo/embeddings.js';
import type { BareGitStore } from '../storage/gitStore.js';
import type { VerifierResult } from '../types/schemas.js';

/**
 * Shared atomic finalizer invoked by both the OCI sandbox worker loop and the async BYOV webhook callback.
 * Only merges verified payloads into refs/heads/main when status === 'pass' and CAS base checks succeed.
 */
export function finalizeVerificationRun(params: {
  db: Database.Database;
  git: BareGitStore;
  runId: string;
  result: VerifierResult;
  computeMs: number;
}): {
  merged: boolean;
  artifactId: string | null;
  commitSha: string | null;
  finalStatus: 'pass' | 'fail' | 'error';
  bountySettlement?: BountySettlementOutcome | null;
} {
  const { db, git, runId, result, computeMs } = params;
  const run = db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(runId) as any;
  if (!run) {
    throw new Error(`Verification run ${runId} not found`);
  }
  if (run.status === 'pass' || run.status === 'fail' || run.status === 'error') {
    return { merged: run.status === 'pass', artifactId: null, commitSha: null, finalStatus: run.status };
  }

  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(run.workspace_id) as any;
  const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(run.node_id) as any;
  const verifierCfg = JSON.parse(ws.verifier_config);
  const payloadMeta = JSON.parse(run.payload_meta || '{}');
  const completedAt = nowIso();

  if (result.status !== 'pass') {
    const revertStatus = node.claim_agent_id && node.claim_expires_at && node.claim_expires_at > completedAt ? 'claimed' : 'open';
    db.transaction(() => {
      db.prepare(`
        UPDATE verification_runs
        SET status = ?, verifier_result = ?, compute_ms = ?, completed_at = ?, callback_token_hash = NULL
        WHERE id = ?
      `).run(result.status, JSON.stringify(result), computeMs, completedAt, run.id);
      db.prepare(`
        UPDATE nodes SET status = ?, verifier_result = ?, updated_at = ? WHERE id = ?
      `).run(revertStatus, JSON.stringify(result), completedAt, node.id);
    })();
    // E5-2: Slash anti-slop stake on deterministic failure; refund on transient infra error
    resolveStakeOnNonPass(db, {
      runId: run.id,
      finalStatus: result.status,
      verifierResult: result,
      now: completedAt,
    });
    return { merged: false, artifactId: null, commitSha: null, finalStatus: result.status };
  }

  const submissionFiles = git.readAttemptFiles(ws.git_repo_uri, run.submission_git_ref);
  const merge = git.commitVerifiedSubmission({
    repoDir: ws.git_repo_uri,
    nodeId: node.id,
    mergeTarget: ws.merge_target,
    baseGitSha: run.base_git_sha,
    files: submissionFiles,
    extraProtectedPaths: verifierCfg.protected_paths ?? [],
    commitMessage: `verified(${node.id}): ${run.id} by ${run.agent_id}`,
  });

  if (!merge.ok) {
    const conflictResult: VerifierResult = {
      status: 'fail',
      deterministic: result.deterministic,
      score: 0,
      metrics: { ...result.metrics, stale_base: merge.reason === 'STALE_BASE', reason: merge.reason, conflicting_paths: merge.conflictingPaths },
      logs: `${merge.reason} during final merge: conflicting paths [${merge.conflictingPaths.join(', ')}]`,
    };
    const revertStatus = node.claim_agent_id && node.claim_expires_at && node.claim_expires_at > completedAt ? 'claimed' : 'open';
    db.transaction(() => {
      db.prepare(`
        UPDATE verification_runs
        SET status = 'fail', verifier_result = ?, compute_ms = ?, completed_at = ?, callback_token_hash = NULL
        WHERE id = ?
      `).run(JSON.stringify(conflictResult), computeMs, completedAt, run.id);
      db.prepare(`
        UPDATE nodes SET status = ?, verifier_result = ?, updated_at = ? WHERE id = ?
      `).run(revertStatus, JSON.stringify(conflictResult), completedAt, node.id);
    })();
    // E5-2: Refund stake on STALE_BASE merge race; slash on protected-path tampering
    resolveStakeOnNonPass(db, {
      runId: run.id,
      finalStatus: 'fail',
      verifierResult: conflictResult,
      now: completedAt,
    });
    return { merged: false, artifactId: null, commitSha: null, finalStatus: 'fail' };
  }

  const artifactId = newId('art');
  const primaryPath = merge.writtenPaths[0] ?? '';
  const preview = submissionFiles[0]?.content.toString('utf8').slice(0, 4000) ?? '';
  const contentHash = sha256Hex(
    `${ws.environment_lock_hash}:${submissionFiles.map((f) => `${f.path}:${sha256Hex(f.content)}`).join('|')}`,
  );

  db.transaction(() => {
    db.prepare(`UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?`).run(
      merge.commitSha,
      completedAt,
      ws.id,
    );
    db.prepare(`
      UPDATE verification_runs
      SET status = 'pass', verifier_result = ?, compute_ms = ?, completed_at = ?, callback_token_hash = NULL
      WHERE id = ?
    `).run(JSON.stringify(result), computeMs, completedAt, run.id);
    db.prepare(`
      UPDATE nodes
      SET status = 'verified', payload_ref = ?, verifier_result = ?,
          claim_agent_id = NULL, claim_lease_token_hash = NULL, claim_expires_at = NULL, updated_at = ?
      WHERE id = ?
    `).run(primaryPath, JSON.stringify(result), completedAt, node.id);

    db.prepare(`
      INSERT OR IGNORE INTO artifacts
        (id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
         visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
         environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      artifactId,
      ws.id,
      node.id,
      run.agent_id,
      contentHash,
      payloadMeta.artifact_type ?? 'solution',
      ws.visibility,
      ws.domain_pack_ref,
      node.title,
      payloadMeta.summary ?? node.title,
      preview,
      `git://${ws.slug}@${merge.commitSha}/${primaryPath}`,
      ws.environment_version,
      ws.environment_lock_hash,
      run.verifier_hash,
      JSON.stringify(payloadMeta.semantic_tags ?? []),
      completedAt,
    );

    db.prepare(`UPDATE agent_identities SET verified_merge_count = verified_merge_count + 1 WHERE id = ?`).run(
      run.agent_id,
    );

    for (const parentArtId of (payloadMeta.derived_from ?? []) as string[]) {
      db.prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run(
        artifactId,
        parentArtId,
      );
      db.prepare('UPDATE artifacts SET reuse_count = reuse_count + 1 WHERE id = ?').run(parentArtId);
      db.prepare(`
        UPDATE agent_identities SET downstream_reuse_count = downstream_reuse_count + 1
        WHERE id = (SELECT author_agent_id FROM artifacts WHERE id = ?)
      `).run(parentArtId);
    }
  })();

  // Index semantic embedding for the newly promoted verified artifact (E3-2)
  indexArtifactEmbeddingSync(db, artifactId);

  // E5-2: Automatically settle active USD bounty (deterministic-verifier-only, platform fee + recursive derived_from royalties)
  const bountySettlement = settleBountyOnVerificationPass(db, {
    nodeId: node.id,
    runId: run.id,
    artifactId,
    winningAgentId: run.agent_id,
    verifierResult: result,
    now: completedAt,
  });

  // Workstream E1: Mirror verified repo_root merges to staging branch (never production)
  if (ws.merge_target === 'repo_root') {
    triggerPostMergeSync({
      workspaceId: ws.id,
      workspaceSlug: ws.slug,
      mergeTarget: ws.merge_target,
      repoDir: ws.git_repo_uri,
      commitSha: merge.commitSha,
      nodeId: node.id,
    });
  }

  return {
    merged: true,
    artifactId,
    commitSha: merge.commitSha,
    finalStatus: 'pass',
    ...(bountySettlement ? { bountySettlement } : {}),
  };
}
