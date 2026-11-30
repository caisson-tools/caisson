import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { BareGitStore } from '../src/storage/gitStore.js';

describe('BareGitStore isolation, merge_target, protected paths & STALE_BASE', () => {
  let tmpDir: string;
  let git: BareGitStore;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarm-git-test-'));
    git = new BareGitStore(tmpDir);
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('isolates attempts on refs/attempts and merges node_dir cleanly', () => {
    const { repoDir, commitSha: baseSha } = git.initWorkspaceRepo('math-ws', [
      { path: 'workspace.yaml', content: Buffer.from('slug: math-ws\n') },
      { path: 'spec/target.lean', content: Buffer.from('theorem t : True := by sorry\n') },
    ]);

    const { ref } = git.writeAttemptRef(
      repoDir,
      'run_01TEST0000000001',
      baseSha,
      [{ path: 'Proofs/L1.lean', content: Buffer.from('theorem t : True := trivial\n') }],
      'attempt',
    );
    expect(ref).toBe('refs/attempts/run_01TEST0000000001');
    expect(git.getHeadSha(repoDir)).toBe(baseSha); // main untouched

    const merge = git.commitVerifiedSubmission({
      repoDir,
      nodeId: 'nd_01TESTNODE0001',
      mergeTarget: 'node_dir',
      baseGitSha: baseSha,
      files: [{ path: 'Proofs/L1.lean', content: Buffer.from('theorem t : True := trivial\n') }],
      commitMessage: 'verified L1',
    });
    expect(merge.ok).toBe(true);
    if (merge.ok) {
      expect(merge.writtenPaths).toEqual(['nodes/nd_01TESTNODE0001/verified/Proofs/L1.lean']);
      expect(git.readFileAtCommit(repoDir, merge.commitSha, 'nodes/nd_01TESTNODE0001/verified/Proofs/L1.lean')).toContain('trivial');
    }
  });

  it('enforces STALE_BASE on overlapping repo_root writes and blocks protected paths', () => {
    const { repoDir, commitSha: baseSha } = git.initWorkspaceRepo('self-asm', [
      { path: 'workspace.yaml', content: Buffer.from('merge_target: repo_root\n') },
      { path: 'src/a.ts', content: Buffer.from('export const a = 1;\n') },
      { path: 'src/b.ts', content: Buffer.from('export const b = 1;\n') },
    ]);

    // Protected path check
    const prot = git.commitVerifiedSubmission({
      repoDir,
      nodeId: 'nd_01TESTNODE0002',
      mergeTarget: 'repo_root',
      baseGitSha: baseSha,
      files: [{ path: 'src/auth/agentAuth.ts', content: Buffer.from('// hack') }],
      extraProtectedPaths: ['src/auth/'],
      commitMessage: 'bad',
    });
    expect(prot.ok).toBe(false);
    if (!prot.ok) expect(prot.reason).toBe('PROTECTED_PATH');

    // First agent updates src/a.ts from baseSha -> succeeds
    const m1 = git.commitVerifiedSubmission({
      repoDir,
      nodeId: 'nd_01TESTNODE0003',
      mergeTarget: 'repo_root',
      baseGitSha: baseSha,
      files: [{ path: 'src/a.ts', content: Buffer.from('export const a = 2;\n') }],
      commitMessage: 'update a',
    });
    expect(m1.ok).toBe(true);

    // Second agent updates unrelated src/b.ts from old baseSha -> succeeds without conflict
    const m2 = git.commitVerifiedSubmission({
      repoDir,
      nodeId: 'nd_01TESTNODE0004',
      mergeTarget: 'repo_root',
      baseGitSha: baseSha,
      files: [{ path: 'src/b.ts', content: Buffer.from('export const b = 2;\n') }],
      commitMessage: 'update b',
    });
    expect(m2.ok).toBe(true);

    // Third agent updates conflicting src/a.ts from stale baseSha -> STALE_BASE
    const m3 = git.commitVerifiedSubmission({
      repoDir,
      nodeId: 'nd_01TESTNODE0005',
      mergeTarget: 'repo_root',
      baseGitSha: baseSha,
      files: [{ path: 'src/a.ts', content: Buffer.from('export const a = 999;\n') }],
      commitMessage: 'clobber a',
    });
    expect(m3.ok).toBe(false);
    if (!m3.ok) {
      expect(m3.reason).toBe('STALE_BASE');
      expect(m3.conflictingPaths).toEqual(['src/a.ts']);
    }
  });
});
