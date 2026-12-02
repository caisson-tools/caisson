import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface SubmissionFile {
  path: string;
  content: Buffer;
}

export const DEFAULT_PROTECTED_PREFIXES = [
  'workspace.yaml',
  'env/',
  'spec/',
  '.git',
];

export const REPO_TEST_HARNESS_PATHS = [
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'vitest.config.ts',
  'tests/',
  'node_modules/',
];

function git(
  repoDir: string,
  args: string[],
  envExtra?: Record<string, string>,
  input?: Buffer | string,
): string {
  return execFileSync('git', ['--git-dir', repoDir, ...args], {
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Caisson Verifier',
      GIT_AUTHOR_EMAIL: 'verifier@caisson.tools',
      GIT_COMMITTER_NAME: 'Caisson Verifier',
      GIT_COMMITTER_EMAIL: 'verifier@caisson.tools',
      ...envExtra,
    },
    input,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
}

export function assertSafeRelPath(relPath: string): string {
  const normalized = path.posix.normalize(relPath).replace(/^\/+/, '');
  if (!normalized || normalized === '.' || normalized.startsWith('..') || normalized.includes('/../') || normalized.includes('\0')) {
    throw new Error(`Unsafe file path: ${relPath}`);
  }
  return normalized;
}

export class BareGitStore {
  constructor(private readonly gitRoot: string) {
    fs.mkdirSync(gitRoot, { recursive: true });
  }

  repoPath(slug: string): string {
    return path.join(this.gitRoot, `${slug}.git`);
  }

  /** Creates a bare workspace repo with an initial commit on refs/heads/main. */
  initWorkspaceRepo(
    slug: string,
    initialFiles: SubmissionFile[],
    message = 'chore: initialize workspace',
  ): { repoDir: string; commitSha: string } {
    const repoDir = this.repoPath(slug);
    fs.mkdirSync(repoDir, { recursive: true });
    execFileSync('git', ['init', '--bare', '--initial-branch=main', repoDir], { stdio: 'ignore' });
    const commitSha = this.commitOverlay(repoDir, 'refs/heads/main', null, initialFiles, message, null);
    return { repoDir, commitSha };
  }

  getHeadSha(repoDir: string, ref = 'refs/heads/main'): string {
    return git(repoDir, ['rev-parse', ref]);
  }

  /**
   * Checks whether `main` modified any path overlapping `targetPaths` since `baseGitSha`.
   * Returns conflicting paths (empty array = safe to proceed).
   */
  detectStaleBaseConflicts(repoDir: string, baseGitSha: string, targetPaths: string[]): string[] {
    const headSha = this.getHeadSha(repoDir, 'refs/heads/main');
    if (headSha === baseGitSha) return [];

    try {
      git(repoDir, ['merge-base', '--is-ancestor', baseGitSha, headSha]);
    } catch {
      return targetPaths;
    }

    const changedRaw = git(repoDir, ['diff', '--name-only', `${baseGitSha}..${headSha}`]);
    const changed = new Set(changedRaw ? changedRaw.split('\n').filter(Boolean) : []);
    return targetPaths.filter((p) => changed.has(p));
  }

  /** Checks protected paths for repo_root merges (prevents overwriting specs, env locks, or security core). */
  findProtectedViolations(targetPaths: string[], extraProtected: string[] = []): string[] {
    const prefixes = [...DEFAULT_PROTECTED_PREFIXES, ...extraProtected];
    return targetPaths.filter((p) =>
      prefixes.some((pref) => (pref.endsWith('/') ? p.startsWith(pref) : p === pref || p.startsWith(`${pref}/`))),
    );
  }

  /** Writes unverified submission files to isolated refs/attempts/<runId> (never visible on main). */
  writeAttemptRef(
    repoDir: string,
    runId: string,
    baseSha: string,
    files: SubmissionFile[],
    metadataMsg: string,
  ): { ref: string; commitSha: string } {
    const ref = `refs/attempts/${runId}`;
    const commitSha = this.commitOverlay(repoDir, ref, baseSha, files, metadataMsg, null);
    return { ref, commitSha };
  }

  /**
   * Atomically commits verified files to refs/heads/main using CAS ref update.
   * For merge_target='node_dir', prefixes files with nodes/<nodeId>/verified/.
   * For merge_target='repo_root', writes files relative to repo root after verifying no STALE_BASE conflict.
   */
  commitVerifiedSubmission(params: {
    repoDir: string;
    nodeId: string;
    mergeTarget: 'node_dir' | 'repo_root';
    baseGitSha?: string | null;
    files: SubmissionFile[];
    extraProtectedPaths?: string[];
    commitMessage: string;
  }):
    | { ok: true; commitSha: string; writtenPaths: string[] }
    | { ok: false; conflictingPaths: string[]; reason: 'STALE_BASE' | 'PROTECTED_PATH' } {
    const { repoDir, nodeId, mergeTarget, baseGitSha, files, extraProtectedPaths, commitMessage } = params;

    const mappedFiles: SubmissionFile[] = files.map((f) => {
      const clean = assertSafeRelPath(f.path);
      const dest = mergeTarget === 'node_dir' ? `nodes/${nodeId}/verified/${clean}` : clean;
      return { path: dest, content: f.content };
    });

    const targetPaths = mappedFiles.map((f) => f.path);

    if (mergeTarget === 'repo_root') {
      const violations = this.findProtectedViolations(targetPaths, extraProtectedPaths);
      if (violations.length > 0) {
        return { ok: false, conflictingPaths: violations, reason: 'PROTECTED_PATH' };
      }
    }

    for (let attempt = 0; attempt < 3; attempt++) {
      const currentHead = this.getHeadSha(repoDir, 'refs/heads/main');
      if (mergeTarget === 'repo_root' && baseGitSha && baseGitSha !== currentHead) {
        const conflicts = this.detectStaleBaseConflicts(repoDir, baseGitSha, targetPaths);
        if (conflicts.length > 0) {
          return { ok: false, conflictingPaths: conflicts, reason: 'STALE_BASE' };
        }
      }

      try {
        const commitSha = this.commitOverlay(repoDir, 'refs/heads/main', currentHead, mappedFiles, commitMessage, currentHead);
        return { ok: true, commitSha, writtenPaths: targetPaths };
      } catch {
        // CAS ref update lost race; re-check conflicts against new HEAD
      }
    }

    return { ok: false, conflictingPaths: targetPaths, reason: 'STALE_BASE' };
  }

  /**
   * Commits a verified repeatable practice submission to an isolated, immutable ref
   * (`refs/practice/<nodeId>/<runId>`) without advancing `refs/heads/main`.
   * Keeps `main` clean so unlimited concurrent/sequential newcomers never hit STALE_BASE
   * or find a prior user's solution already merged on `main`.
   */
  commitPracticeReceipt(params: {
    repoDir: string;
    nodeId: string;
    runId: string;
    mergeTarget: 'node_dir' | 'repo_root';
    baseGitSha?: string | null;
    files: SubmissionFile[];
    extraProtectedPaths?: string[];
    commitMessage: string;
  }):
    | { ok: true; commitSha: string; ref: string; writtenPaths: string[] }
    | { ok: false; conflictingPaths: string[]; reason: 'PROTECTED_PATH' } {
    const { repoDir, nodeId, runId, mergeTarget, baseGitSha, files, extraProtectedPaths, commitMessage } = params;

    const mappedFiles: SubmissionFile[] = files.map((f) => {
      const clean = assertSafeRelPath(f.path);
      const dest = mergeTarget === 'node_dir' ? `nodes/${nodeId}/verified/${clean}` : clean;
      return { path: dest, content: f.content };
    });

    const targetPaths = mappedFiles.map((f) => f.path);

    if (mergeTarget === 'repo_root') {
      const violations = this.findProtectedViolations(targetPaths, extraProtectedPaths);
      if (violations.length > 0) {
        return { ok: false, conflictingPaths: violations, reason: 'PROTECTED_PATH' };
      }
    }

    const parentSha = baseGitSha || this.getHeadSha(repoDir, 'refs/heads/main');
    const ref = `refs/practice/${nodeId}/${runId}`;
    const commitSha = this.commitOverlay(repoDir, ref, parentSha, mappedFiles, commitMessage, null);
    return { ok: true, commitSha, ref, writtenPaths: targetPaths };
  }

  /** Commits a verified dead-end record JSON to nodes/<nodeId>/dead_ends/<artifactId>.json on main. */
  commitDeadEndRecord(repoDir: string, nodeId: string, artifactId: string, record: unknown): string {
    const head = this.getHeadSha(repoDir, 'refs/heads/main');
    const file: SubmissionFile = {
      path: `nodes/${nodeId}/dead_ends/${artifactId}.json`,
      content: Buffer.from(JSON.stringify(record, null, 2), 'utf8'),
    };
    return this.commitOverlay(repoDir, 'refs/heads/main', head, [file], `dead_end(${nodeId}): record ${artifactId}`, head);
  }

  /**
   * Commits administrative workspace/spec/audit files directly to refs/heads/main
   * with CAS retry (used by workspace management admin flows & Stage D audit freeze).
   */
  commitAdminFiles(repoDir: string, files: SubmissionFile[], commitMessage: string): string {
    const mapped = files.map((f) => ({
      path: assertSafeRelPath(f.path),
      content: f.content,
    }));
    for (let attempt = 0; attempt < 3; attempt++) {
      const head = this.getHeadSha(repoDir, 'refs/heads/main');
      try {
        return this.commitOverlay(repoDir, 'refs/heads/main', head, mapped, commitMessage, head);
      } catch {
        // Retry CAS update on concurrent HEAD move
      }
    }
    throw new Error(`Failed CAS commit on ${repoDir} after 3 attempts`);
  }

  /** Extracts a clean directory snapshot at commitSha (without .git internals) for /work/input/repo/ or /target/. */
  exportSubtree(repoDir: string, commitSha: string, destDir: string, subpath?: string): void {
    fs.mkdirSync(destDir, { recursive: true });
    const args = ['archive', '--format=tar', commitSha];
    if (subpath) args.push(subpath);
    const tarBuf = execFileSync('git', ['--git-dir', repoDir, ...args], { maxBuffer: 64 * 1024 * 1024 });
    // Use `cwd: destDir` instead of `-C destDir` so MSYS2/Git-Bash GNU tar never misparses Windows `C:\...` paths as remote hosts.
    execFileSync('tar', ['-xf', '-'], { cwd: destDir, input: tarBuf });
  }

  /** Reads a single file blob from main (e.g., node spec.md or target statement). */
  readFileAtCommit(repoDir: string, commitSha: string, filePath: string): string | null {
    try {
      return execFileSync('git', ['--git-dir', repoDir, 'show', `${commitSha}:${assertSafeRelPath(filePath)}`], {
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      return null;
    }
  }

  /** Lists all tracked file paths in a commit tree sorted lexicographically. */
  listFilesAtCommit(repoDir: string, commitSha: string): string[] {
    try {
      const raw = git(repoDir, ['ls-tree', '-r', '--name-only', commitSha]);
      return raw ? raw.split(/\r?\n/).filter(Boolean).sort() : [];
    } catch {
      return [];
    }
  }

  /** Lists and reads all files committed directly in an attempt ref diff vs its parent. */
  readAttemptFiles(repoDir: string, attemptRef: string): SubmissionFile[] {
    const changed = git(repoDir, ['diff-tree', '--no-commit-id', '--name-only', '-r', attemptRef]);
    if (!changed) return [];
    return changed.split('\n').filter(Boolean).map((p) => ({
      path: p,
      content: execFileSync('git', ['--git-dir', repoDir, 'show', `${attemptRef}:${p}`], {
        maxBuffer: 16 * 1024 * 1024,
      }),
    }));
  }

  /**
   * Generates a standard `git format-patch` unified diff for a verified commit.
   * For root commits (no parent), optionally scopes the diff to `filePathIfRoot`.
   */
  formatCommitPatch(repoDir: string, commitSha: string, filePathIfRoot?: string): string | null {
    const sha = commitSha.trim();
    if (!/^[a-f0-9]{7,40}$/i.test(sha)) {
      return null;
    }
    try {
      const parentLine = git(repoDir, ['rev-list', '--parents', '-n', '1', sha]);
      const parts = parentLine.split(/\s+/).filter(Boolean);
      const hasParent = parts.length > 1;
      const args = hasParent
        ? ['format-patch', '-1', '--stdout', sha]
        : ['format-patch', '-1', '--stdout', '--root', sha];
      if (!hasParent && filePathIfRoot) {
        args.push('--', assertSafeRelPath(filePathIfRoot));
      }
      const raw = execFileSync('git', ['--git-dir', repoDir, ...args], {
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      if (!raw || raw.trim().length === 0) return null;
      return raw.endsWith('\n') ? raw : `${raw}\n`;
    } catch {
      return null;
    }
  }

  private commitOverlay(
    repoDir: string,
    targetRef: string,
    parentCommit: string | null,
    files: SubmissionFile[],
    message: string,
    expectedOldRef: string | null = parentCommit,
  ): string {
    const tmpIndex = path.join(
      os.tmpdir(),
      `caisson-idx-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    );
    const env = { GIT_INDEX_FILE: tmpIndex };
    try {
      if (parentCommit) {
        git(repoDir, ['read-tree', parentCommit], env);
      }
      for (const file of files) {
        const cleanPath = assertSafeRelPath(file.path);
        const blobSha = git(repoDir, ['hash-object', '-w', '--stdin'], env, file.content);
        git(repoDir, ['update-index', '--add', '--cacheinfo', `100644,${blobSha},${cleanPath}`], env);
      }
      const treeSha = git(repoDir, ['write-tree'], env);
      const commitArgs = ['commit-tree', treeSha, ...(parentCommit ? ['-p', parentCommit] : []), '-m', message];
      const commitSha = git(repoDir, commitArgs, env);

      if (expectedOldRef) {
        git(repoDir, ['update-ref', targetRef, commitSha, expectedOldRef]);
      } else {
        git(repoDir, ['update-ref', targetRef, commitSha]);
      }
      return commitSha;
    } finally {
      fs.rmSync(tmpIndex, { force: true });
    }
  }
}
