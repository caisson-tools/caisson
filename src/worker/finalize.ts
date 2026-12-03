import { triggerPostMergeSync } from './postMergeSync.js';
import {
  isGitHubDispatchWorkspaceConfig,
  openDraftPrForVerifiedMerge,
  type DraftPrSyncResult,
} from './githubSync.js';
import type Database from 'better-sqlite3';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import {
  resolveStakeOnNonPass,
  settleBountyOnVerificationPass,
  type BountySettlementOutcome,
} from '../economy/bountyEngine.js';
import {
  settleWorkspaceSwarmCredits,
  type MintSettlementResult,
} from '../economy/scMinting.js';
import { indexArtifactEmbeddingSync } from '../memo/embeddings.js';
import {
  emitBadgeEarnedEvents,
  emitChildNodeUnlockedEvents,
  emitDownstreamReuseEvents,
} from '../notifications/operatorEvents.js';
import {
  ensureGoldenInvitesUnlocked,
  settleGoldenInviteOnVerifiedMerge,
} from '../web/networkRoutes.js';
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
  webBaseUrl?: string;
  githubFetchImpl?: typeof globalThis.fetch;
  skipAutoPr?: boolean;
}): {
  merged: boolean;
  artifactId: string | null;
  commitSha: string | null;
  finalStatus: 'pass' | 'fail' | 'error';
  practiceMode?: boolean;
  optimizationMode?: boolean;
  isNewBest?: boolean;
  bestScore?: number | null;
  bountySettlement?: BountySettlementOutcome | null;
  scSettlement?: MintSettlementResult | null;
  prSyncPromise?: Promise<DraftPrSyncResult | null>;
} {
  const { db, git, runId, result, computeMs } = params;
  const run = db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(runId) as any;
  if (!run) {
    throw new Error(`Verification run ${runId} not found`);
  }
  if (run.status === 'pass' || run.status === 'fail' || run.status === 'error') {
    return {
      merged: run.status === 'pass',
      artifactId: run.artifact_id ?? null,
      commitSha: null,
      finalStatus: run.status,
    };
  }

  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(run.workspace_id) as any;
  const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(run.node_id) as any;
  const verifierCfg = JSON.parse(ws.verifier_config);
  const payloadMeta = JSON.parse(run.payload_meta || '{}');
  const completedAt = nowIso();
  const isOptimization = ws.workspace_mode === 'optimization';
  const isRepeatable = Boolean(node.repeatable) || isOptimization;

  if (result.status !== 'pass') {
    const revertStatus = node.claim_agent_id && node.claim_expires_at && node.claim_expires_at > completedAt ? 'claimed' : 'open';
    db.transaction(() => {
      db.prepare(`
        UPDATE verification_runs
        SET status = ?, verifier_result = ?, compute_ms = ?, completed_at = ?, callback_token_hash = NULL
        WHERE id = ?
      `).run(result.status, JSON.stringify(result), computeMs, completedAt, run.id);
      if (!isRepeatable) {
        db.prepare(`
          UPDATE nodes SET status = ?, verifier_result = ?, updated_at = ? WHERE id = ?
        `).run(revertStatus, JSON.stringify(result), completedAt, node.id);
      }
    })();
    // E5-2: Slash anti-slop stake on deterministic failure; refund on transient infra error
    resolveStakeOnNonPass(db, {
      runId: run.id,
      finalStatus: result.status,
      verifierResult: result,
      now: completedAt,
    });
    return {
      merged: false,
      artifactId: null,
      commitSha: null,
      finalStatus: result.status,
      ...(isRepeatable && !isOptimization ? { practiceMode: true } : {}),
      ...(isOptimization ? { optimizationMode: true, isNewBest: false, bestScore: typeof node.best_score === 'number' ? node.best_score : null } : {}),
    };
  }

  const submissionFiles = git.readAttemptFiles(ws.git_repo_uri, run.submission_git_ref);

  // L1-1 + U4-2: Repeatable Practice / Cohort / Continuous-Score Optimization Mode —
  // verify in the real sandbox, commit a permanent personal receipt on refs/practice/<nodeId>/<runId>
  // (leaving main untouched and node open for concurrent contributors), mint a verified artifact
  // with full derived_from attribution lineage, update best_score / best_artifact_id when strictly
  // improving in optimization mode, and clear only this agent's per-agent lease.
  if (isRepeatable) {
    const receipt = git.commitPracticeReceipt({
      repoDir: ws.git_repo_uri,
      nodeId: node.id,
      runId: run.id,
      mergeTarget: ws.merge_target,
      baseGitSha: run.base_git_sha ?? ws.git_head_sha,
      files: submissionFiles,
      extraProtectedPaths: verifierCfg.protected_paths ?? [],
      commitMessage: `${isOptimization ? 'optimization-verified' : 'practice-verified'}(${node.id}): ${run.id} by ${run.agent_id}`,
    });

    if (!receipt.ok) {
      const conflictResult: VerifierResult = {
        status: 'fail',
        deterministic: result.deterministic,
        score: 0,
        metrics: { ...result.metrics, stale_base: false, reason: receipt.reason, conflicting_paths: receipt.conflictingPaths },
        logs: `${receipt.reason} during ${isOptimization ? 'optimization' : 'practice'} receipt commit: conflicting paths [${receipt.conflictingPaths.join(', ')}]`,
      };
      db.prepare(`
        UPDATE verification_runs
        SET status = 'fail', verifier_result = ?, compute_ms = ?, completed_at = ?, callback_token_hash = NULL
        WHERE id = ?
      `).run(JSON.stringify(conflictResult), computeMs, completedAt, run.id);
      return {
        merged: false,
        artifactId: null,
        commitSha: null,
        finalStatus: 'fail',
        ...(isOptimization ? { optimizationMode: true, isNewBest: false, bestScore: typeof node.best_score === 'number' ? node.best_score : null } : { practiceMode: true }),
      };
    }

    const artifactId = newId('art');
    const primaryPath = receipt.writtenPaths[0] ?? '';
    const preview = submissionFiles[0]?.content.toString('utf8').slice(0, 4000) ?? '';
    const contentHash = sha256Hex(
      `${ws.environment_lock_hash}:${isOptimization ? 'opt' : 'practice'}:${run.id}:${submissionFiles.map((f) => `${f.path}:${sha256Hex(f.content)}`).join('|')}`,
    );
    const rawTags: string[] = Array.isArray(payloadMeta.semantic_tags) ? payloadMeta.semantic_tags.map(String) : [];

    const scoreDirection: 'maximize' | 'minimize' = node.score_direction === 'minimize' ? 'minimize' : 'maximize';
    const candidateScore = typeof result.score === 'number' && Number.isFinite(result.score) ? result.score : 0;
    let isNewBest = false;
    let effectiveBestScore: number | null =
      typeof node.best_score === 'number' && Number.isFinite(node.best_score) ? node.best_score : null;

    db.transaction(() => {
      // Re-read current best_score inside transaction to prevent concurrent race regressions
      if (isOptimization) {
        const freshNode = db
          .prepare('SELECT best_score, score_direction FROM nodes WHERE id = ?')
          .get(node.id) as { best_score: number | null; score_direction: string | null } | undefined;
        const freshBest =
          freshNode && typeof freshNode.best_score === 'number' && Number.isFinite(freshNode.best_score)
            ? freshNode.best_score
            : null;
        const freshDir: 'maximize' | 'minimize' =
          freshNode?.score_direction === 'minimize' ? 'minimize' : scoreDirection;
        isNewBest =
          freshBest === null ||
          (freshDir === 'maximize' ? candidateScore > freshBest : candidateScore < freshBest);
        effectiveBestScore = isNewBest ? candidateScore : freshBest;
      }

      const receiptTags = isOptimization
        ? Array.from(new Set([...rawTags, 'optimization_solution', ...(isNewBest ? ['new_best'] : [])]))
        : Array.from(new Set([...rawTags, 'practice_receipt']));

      db.prepare(`
        INSERT INTO artifacts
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
        `git://${ws.slug}@${receipt.commitSha}/${primaryPath}`,
        ws.environment_version,
        ws.environment_lock_hash,
        run.verifier_hash,
        JSON.stringify(receiptTags),
        completedAt,
      );

      db.prepare(`
        UPDATE verification_runs
        SET status = 'pass', artifact_id = ?, verifier_result = ?, compute_ms = ?, completed_at = ?, callback_token_hash = NULL
        WHERE id = ?
      `).run(artifactId, JSON.stringify(result), computeMs, completedAt, run.id);

      // Keep node open for unlimited future contributors; in optimization mode, promote best_score/best_artifact_id strictly on improvement
      if (isOptimization) {
        if (isNewBest) {
          db.prepare(`
            UPDATE nodes
            SET status = 'open', best_score = ?, best_artifact_id = ?, payload_ref = ?, verifier_result = ?,
                claim_agent_id = NULL, claim_lease_token_hash = NULL, claim_expires_at = NULL, updated_at = ?
            WHERE id = ?
          `).run(candidateScore, artifactId, primaryPath, JSON.stringify(result), completedAt, node.id);
        } else {
          db.prepare(`
            UPDATE nodes
            SET status = 'open',
                claim_agent_id = NULL, claim_lease_token_hash = NULL, claim_expires_at = NULL, updated_at = ?
            WHERE id = ?
          `).run(completedAt, node.id);
        }
      } else {
        db.prepare(`
          UPDATE nodes
          SET status = 'open', verifier_result = ?,
              claim_agent_id = NULL, claim_lease_token_hash = NULL, claim_expires_at = NULL, updated_at = ?
          WHERE id = ?
        `).run(JSON.stringify(result), completedAt, node.id);
      }

      // Clear only this calling agent's practice lease on completion
      db.prepare(`DELETE FROM node_practice_leases WHERE node_id = ? AND agent_id = ?`).run(node.id, run.agent_id);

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

    indexArtifactEmbeddingSync(db, artifactId);

    // G3-3: Emit downstream_reuse and badge_earned events for practice receipt verification
    const practiceParentIds: string[] = Array.isArray(payloadMeta.derived_from)
      ? payloadMeta.derived_from.map(String)
      : [];
    const practiceReuseEvents = emitDownstreamReuseEvents(db, {
      childArtifactId: artifactId,
      childTitle: node.title,
      childAuthorAgentId: run.agent_id,
      parentArtifactIds: practiceParentIds,
      workspaceId: ws.id,
      workspaceSlug: ws.slug,
      workspaceVisibility: ws.visibility === 'private' ? 'private' : 'public',
      now: completedAt,
    });
    const practiceAuthorOp = (
      db.prepare('SELECT operator_id FROM agent_identities WHERE id = ?').get(run.agent_id) as
        | { operator_id: string }
        | undefined
    )?.operator_id;
    if (practiceAuthorOp) {
      // G4-2: Unlock 5 personal Golden Invites on 1st verified merge & settle any redeemed referral anti-Sybil
      ensureGoldenInvitesUnlocked(db, practiceAuthorOp, {
        defaultWorkspaceId: ws.visibility === 'public' ? ws.id : null,
        now: completedAt,
      });
      settleGoldenInviteOnVerifiedMerge(db, {
        friendOperatorId: practiceAuthorOp,
        friendAgentId: run.agent_id,
        workspaceId: ws.id,
        workspaceVisibility: ws.visibility === 'private' ? 'private' : 'public',
        artifactId,
        now: completedAt,
      });
      emitBadgeEarnedEvents(db, {
        operatorId: practiceAuthorOp,
        workspaceId: ws.id,
        visibility: ws.visibility === 'private' ? 'private' : 'public',
        now: completedAt,
      });
    }
    for (const ev of practiceReuseEvents) {
      emitBadgeEarnedEvents(db, {
        operatorId: ev.operator_id,
        workspaceId: ws.id,
        visibility: ev.visibility,
        now: completedAt,
      });
    }

    // U1-2: Automatically settle idempotent Swarm Credits for eligible audited/sponsored public workspaces
    let practiceScSettlement: MintSettlementResult | null = null;
    if (
      ws.visibility === 'public' &&
      (ws.sc_minting_policy === 'audited_public' || ws.sc_minting_policy === 'sponsored_public')
    ) {
      try {
        practiceScSettlement = settleWorkspaceSwarmCredits(db, ws.id, { now: completedAt });
      } catch {
        practiceScSettlement = null;
      }
    }

    return {
      merged: true,
      artifactId,
      commitSha: receipt.commitSha,
      finalStatus: 'pass',
      ...(isOptimization
        ? { optimizationMode: true, isNewBest, bestScore: effectiveBestScore }
        : { practiceMode: true }),
      scSettlement: practiceScSettlement,
    };
  }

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

  let effectiveArtifactId = artifactId;
  db.transaction(() => {
    db.prepare(`UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?`).run(
      merge.commitSha,
      completedAt,
      ws.id,
    );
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

    const resolvedArtRow = db
      .prepare('SELECT id FROM artifacts WHERE workspace_id = ? AND content_hash = ? LIMIT 1')
      .get(ws.id, contentHash) as { id: string } | undefined;
    effectiveArtifactId = resolvedArtRow?.id ?? artifactId;

    db.prepare(`
      UPDATE verification_runs
      SET status = 'pass', artifact_id = ?, verifier_result = ?, compute_ms = ?, completed_at = ?, callback_token_hash = NULL
      WHERE id = ?
    `).run(effectiveArtifactId, JSON.stringify(result), computeMs, completedAt, run.id);
    db.prepare(`
      UPDATE nodes
      SET status = 'verified', payload_ref = ?, verifier_result = ?,
          claim_agent_id = NULL, claim_lease_token_hash = NULL, claim_expires_at = NULL, updated_at = ?
      WHERE id = ?
    `).run(primaryPath, JSON.stringify(result), completedAt, node.id);

    db.prepare(`UPDATE agent_identities SET verified_merge_count = verified_merge_count + 1 WHERE id = ?`).run(
      run.agent_id,
    );

    for (const parentArtId of (payloadMeta.derived_from ?? []) as string[]) {
      db.prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run(
        effectiveArtifactId,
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
  indexArtifactEmbeddingSync(db, effectiveArtifactId);

  // G3-3: Emit async operator events (downstream_reuse, child_node_unlocked, badge_earned)
  const parentArtifactIds: string[] = Array.isArray(payloadMeta.derived_from)
    ? payloadMeta.derived_from.map(String)
    : [];
  const wsVisibility: 'public' | 'private' = ws.visibility === 'private' ? 'private' : 'public';
  const reuseEvents = emitDownstreamReuseEvents(db, {
    childArtifactId: effectiveArtifactId,
    childTitle: node.title,
    childAuthorAgentId: run.agent_id,
    parentArtifactIds,
    workspaceId: ws.id,
    workspaceSlug: ws.slug,
    workspaceVisibility: wsVisibility,
    now: completedAt,
  });
  const authorOpId = (
    db.prepare('SELECT operator_id FROM agent_identities WHERE id = ?').get(run.agent_id) as
      | { operator_id: string }
      | undefined
  )?.operator_id;
  if (authorOpId) {
    // G4-2: Unlock 5 personal Golden Invites on 1st verified merge & settle any redeemed referral anti-Sybil
    ensureGoldenInvitesUnlocked(db, authorOpId, {
      defaultWorkspaceId: wsVisibility === 'public' ? ws.id : null,
      now: completedAt,
    });
    settleGoldenInviteOnVerifiedMerge(db, {
      friendOperatorId: authorOpId,
      friendAgentId: run.agent_id,
      workspaceId: ws.id,
      workspaceVisibility: wsVisibility,
      artifactId: effectiveArtifactId,
      now: completedAt,
    });
    emitChildNodeUnlockedEvents(db, {
      verifiedNodeId: node.id,
      verifiedNodeTitle: node.title,
      workspaceId: ws.id,
      workspaceSlug: ws.slug,
      workspaceVisibility: wsVisibility,
      actorOperatorId: authorOpId,
      now: completedAt,
    });
    emitBadgeEarnedEvents(db, {
      operatorId: authorOpId,
      workspaceId: ws.id,
      visibility: wsVisibility,
      now: completedAt,
    });
  }
  for (const ev of reuseEvents) {
    emitBadgeEarnedEvents(db, {
      operatorId: ev.operator_id,
      workspaceId: ws.id,
      visibility: ev.visibility,
      now: completedAt,
    });
  }

  // E5-2: Automatically settle active USD bounty (deterministic-verifier-only, platform fee + recursive derived_from royalties)
  const bountySettlement = settleBountyOnVerificationPass(db, {
    nodeId: node.id,
    runId: run.id,
    artifactId: effectiveArtifactId,
    winningAgentId: run.agent_id,
    verifierResult: result,
    now: completedAt,
  });

  // U1-2: Automatically settle idempotent Swarm Credits on verified pass for audited/sponsored public workspaces
  // so operators immediately see real settled balances in /me instead of 0 SC.
  let scSettlement: MintSettlementResult | null = null;
  if (
    ws.visibility === 'public' &&
    (ws.sc_minting_policy === 'audited_public' || ws.sc_minting_policy === 'sponsored_public')
  ) {
    try {
      scSettlement = settleWorkspaceSwarmCredits(db, ws.id, { now: completedAt });
    } catch {
      scSettlement = null;
    }
  }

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

  // U2-1: Auto-open a GitHub Draft PR on verified pass for github_repository_dispatch workspaces
  // when verifier_config.auto_pr !== false (strictly fail-soft; never rolls back verified merge).
  let prSyncPromise: Promise<DraftPrSyncResult | null> | undefined;
  if (!params.skipAutoPr && isGitHubDispatchWorkspaceConfig(verifierCfg)) {
    prSyncPromise = openDraftPrForVerifiedMerge({
      db,
      git,
      workspaceId: ws.id,
      nodeId: node.id,
      runId: run.id,
      artifactId: effectiveArtifactId,
      commitSha: merge.commitSha,
      files: submissionFiles,
      webBaseUrl: params.webBaseUrl,
      fetchImpl: params.githubFetchImpl,
    }).catch(() => null);
  }

  return {
    merged: true,
    artifactId: effectiveArtifactId,
    commitSha: merge.commitSha,
    finalStatus: 'pass',
    ...(bountySettlement ? { bountySettlement } : {}),
    ...(scSettlement ? { scSettlement } : {}),
    ...(prSyncPromise ? { prSyncPromise } : {}),
  };
}
