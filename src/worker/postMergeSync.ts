// src/worker/postMergeSync.ts
// Worker post-merge hook mirroring verified repo_root commits to CAISSON_STAGING_REMOTE (never production).

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export interface PostMergeSyncParams {
  workspaceId: string;
  workspaceSlug: string;
  mergeTarget: 'node_dir' | 'repo_root';
  repoDir: string;
  commitSha: string;
  nodeId: string;
}

export interface PostMergeSyncOutcome {
  synced: boolean;
  skipped?: boolean;
  branch: string;
  commitSha: string;
  output?: string;
  error?: string;
}

const FORBIDDEN_BRANCHES = new Set(['main', 'master', 'prod', 'production', 'release']);

export function triggerPostMergeSync(params: PostMergeSyncParams): PostMergeSyncOutcome {
  const targetBranch = (process.env.CAISSON_STAGING_BRANCH ?? 'staging').trim();
  const remoteUrl = (process.env.CAISSON_STAGING_REMOTE ?? '').trim();

  if (params.mergeTarget !== 'repo_root') {
    return { synced: false, skipped: true, branch: targetBranch, commitSha: params.commitSha };
  }

  if (FORBIDDEN_BRANCHES.has(targetBranch.toLowerCase()) || targetBranch.toLowerCase().startsWith('release/')) {
    const err = `REFUSED: CAISSON_STAGING_BRANCH='${targetBranch}' is a protected production branch.`;
    console.error(`[caisson-post-merge-sync] ${err}`);
    return { synced: false, branch: targetBranch, commitSha: params.commitSha, error: err };
  }

  if (!remoteUrl) {
    return {
      synced: false,
      skipped: true,
      branch: targetBranch,
      commitSha: params.commitSha,
      output: 'CAISSON_STAGING_REMOTE not set; skipping remote staging mirror.',
    };
  }

  const scriptPath = path.resolve(process.env.CAISSON_SYNC_SCRIPT ?? './scripts/git-post-merge-sync.sh');
  if (!fs.existsSync(scriptPath)) {
    const err = `Post-merge sync script not found at ${scriptPath}`;
    console.error(`[caisson-post-merge-sync] ${err}`);
    return { synced: false, branch: targetBranch, commitSha: params.commitSha, error: err };
  }

  try {
    const out = execFileSync('bash', [scriptPath, params.repoDir, params.commitSha], {
      env: {
        ...process.env,
        CAISSON_STAGING_REMOTE: remoteUrl,
        CAISSON_STAGING_BRANCH: targetBranch,
      },
      encoding: 'utf8',
      timeout: 30_000,
    }).trim();

    console.log(`[caisson-post-merge-sync] Mirrored ${params.workspaceSlug}@${params.commitSha.slice(0, 12)} -> ${targetBranch} (${params.nodeId})`);
    return { synced: true, branch: targetBranch, commitSha: params.commitSha, output: out };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`[caisson-post-merge-sync] Mirror failed for ${params.commitSha}: ${message}`);
    return { synced: false, branch: targetBranch, commitSha: params.commitSha, error: message };
  }
}
