// tests/bootstrapOverlay.test.ts
// Automated Vitest verification for Workstream E1 overlay components:
//   - verifiers/node-ts-repo/verify.mjs (protected path blocking + canonical JSON output)
//   - scripts/git-post-merge-sync.sh (staging mirror + refusal of production/main branches)
//   - src/worker/executionAdapter.ts (Docker+gVisor hardened flags)
//   - scripts/provision-invite.ts (zero-injection Pasteable Workspace Invite Card)

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildDockerSandboxArgs } from '../src/worker/executionAdapter.js';
import { buildPasteableInviteCard } from '../scripts/provision-invite.js';

describe('Workstream E1 Overlay Components', () => {
  it('verifiers/node-ts-repo/verify.mjs rejects submissions touching protected paths', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-verifier-test-'));
    try {
      const inputDir = path.join(tmp, 'input');
      const outputFile = path.join(tmp, 'output', 'result.json');
      const workTmp = path.join(tmp, 'tmp');
      fs.mkdirSync(path.join(inputDir, 'repo'), { recursive: true });
      fs.mkdirSync(path.join(inputDir, 'submission', 'src', 'auth'), { recursive: true });
      fs.writeFileSync(path.join(inputDir, 'manifest.json'), JSON.stringify({ run_id: 'run_test_01' }));
      fs.writeFileSync(path.join(inputDir, 'repo', 'package.json'), JSON.stringify({ name: 'mock' }));
      fs.writeFileSync(path.join(inputDir, 'submission', 'src', 'auth', 'agentAuth.ts'), '// backdoor');

      const proc = spawnSync(process.execPath, [path.resolve('./verifiers/node-ts-repo/verify.mjs')], {
        env: {
          ...process.env,
          CAISSON_WORK_INPUT: inputDir,
          CAISSON_WORK_TMP: workTmp,
          CAISSON_WORK_OUTPUT: outputFile,
        },
        encoding: 'utf8',
      });

      expect(proc.status).toBe(1);
      const result = JSON.parse(fs.readFileSync(outputFile, 'utf8'));
      expect(result.status).toBe('fail');
      expect(result.score).toBe(0);
      expect(result.metrics.stage_failed).toBe('protected_path_check');
      expect(result.metrics.violated_paths).toContain('src/auth/agentAuth.ts');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('requires passing assertions from the frozen acceptance tests', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-verifier-acceptance-'));
    try {
      const input = path.join(tmp, 'input');
      const repo = path.join(input, 'repo');
      const target = path.join(input, 'target');
      const submission = path.join(input, 'submission', 'src');
      const output = path.join(tmp, 'result.json');
      fs.mkdirSync(repo, { recursive: true });
      fs.mkdirSync(target, { recursive: true });
      fs.mkdirSync(submission, { recursive: true });
      fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'acceptance-fixture', type: 'module' }));
      fs.writeFileSync(path.join(repo, 'tsconfig.json'), JSON.stringify({ include: ['src/**/*.ts'], compilerOptions: { types: [] } }));
      fs.writeFileSync(path.join(repo, 'vitest.config.ts'), 'export default { test: { maxWorkers: 1 } };\n');
      fs.writeFileSync(path.join(submission, 'answer.ts'), 'export const answer = 42;\n');
      const targetPath = path.join(target, 'answer.acceptance.test.ts');
      const acceptance = `import { it, expect } from 'vitest';
import { answer } from '../src/answer';
it('uses the agreed answer', () => expect(answer).toBe(42));\n`;
      const verify = (testSource: string) => {
        fs.writeFileSync(targetPath, testSource);
        const proc = spawnSync(process.execPath, [path.resolve('./verifiers/node-ts-repo/verify.mjs')], {
          encoding: 'utf8',
          env: {
            ...process.env,
            CAISSON_WORK_INPUT: input,
            CAISSON_WORK_TMP: path.join(tmp, 'scratch'),
            CAISSON_WORK_OUTPUT: output,
            CAISSON_ENV_CACHE: process.cwd(),
          },
        });
        return { exitCode: proc.status, result: JSON.parse(fs.readFileSync(output, 'utf8')) };
      };
      expect(verify(acceptance)).toMatchObject({ exitCode: 0, result: { status: 'pass', metrics: { test_pass_count: 1 } } });
      expect(verify(acceptance.replace("it('uses", "it.skip('uses"))).toMatchObject({
        exitCode: 1,
        result: { status: 'fail', metrics: { stage_failed: 'test' } },
      });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);

  it('scripts/git-post-merge-sync.sh mirrors bare main -> staging and refuses production/main', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-sync-test-'));
    try {
      const srcBare = path.join(tmp, 'src.git');
      const dstBare = path.join(tmp, 'remote.git');
      const work = path.join(tmp, 'work');
      execFileSync('git', ['init', '--bare', '--initial-branch=main', srcBare]);
      execFileSync('git', ['init', '--bare', '--initial-branch=main', dstBare]);
      execFileSync('git', ['clone', srcBare, work]);
      fs.writeFileSync(path.join(work, 'README.md'), '# test\n');
      execFileSync('git', ['-C', work, 'add', 'README.md']);
      execFileSync('git', ['-C', work, '-c', 'user.name=Test', '-c', 'user.email=test@caisson.tools', 'commit', '-m', 'init']);
      execFileSync('git', ['-C', work, 'push', 'origin', 'main']);

      const scriptPath = path.resolve('./scripts/git-post-merge-sync.sh');
      const bashBin =
        process.env.CAISSON_TEST_BASH ??
        (process.platform === 'win32' && fs.existsSync('C:\\Program Files\\Git\\bin\\bash.exe')
          ? 'C:\\Program Files\\Git\\bin\\bash.exe'
          : 'bash');

      for (const forbidden of ['production', 'main', 'master']) {
        const refused = spawnSync(bashBin, [scriptPath, srcBare, 'main'], {
          env: { ...process.env, CAISSON_STAGING_REMOTE: dstBare, CAISSON_STAGING_BRANCH: forbidden },
          encoding: 'utf8',
        });
        expect(refused.status).toBe(3);
        expect(refused.stderr).toContain('REFUSED');
      }

      const synced = spawnSync(bashBin, [scriptPath, srcBare, 'main'], {
        env: { ...process.env, CAISSON_STAGING_REMOTE: dstBare, CAISSON_STAGING_BRANCH: 'staging' },
        encoding: 'utf8',
      });
      expect(synced.status).toBe(0);
      const out = JSON.parse(synced.stdout.trim());
      expect(out.synced).toBe(true);
      expect(out.target_branch).toBe('staging');

      const remoteSha = execFileSync('git', ['--git-dir', dstBare, 'rev-parse', 'refs/heads/staging'], { encoding: 'utf8' }).trim();
      expect(remoteSha).toBe(out.commit_sha);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('executionAdapter constructs hardened zero-network gVisor Docker args', () => {
    const prevRuntime = process.env.OCI_RUNTIME;
    process.env.OCI_RUNTIME = 'runsc';
    try {
      const args = buildDockerSandboxArgs({
        imageRef: 'caisson/verifier-math-lean4@sha256:deadbeef',
        inputDir: '/tmp/in',
        outputDir: '/tmp/out',
        timeoutSec: 120,
      });
      expect(args).toContain('--runtime=runsc');
      expect(args).toContain('--network');
      expect(args).toContain('none');
      expect(args).toContain('--read-only');
      expect(args).toContain('--cap-drop=ALL');
      expect(args).toContain('65532:65532');
    } finally {
      if (prevRuntime === undefined) delete process.env.OCI_RUNTIME;
      else process.env.OCI_RUNTIME = prevRuntime;
    }
  });

  it('provision-invite builds zero-injection Pasteable Invite Cards for Math and Self-Assembly', () => {
    const mathCard = buildPasteableInviteCard({
      workspaceId: 'ws_math_mvp',
      workspaceTitle: 'Track 1 Open Math',
      mergeTarget: 'node_dir',
      domainPackRef: 'math-lean4@v1',
      environmentVersion: 'lean4:v4.29.0',
      apiUrl: 'https://api.caisson.tools/mcp',
      token: 'csn_live_example1234567890',
    });
    expect(mathCard).toContain('https://api.caisson.tools/mcp');
    expect(mathCard).toContain('csn_live_example1234567890');
    expect(mathCard).toContain('caisson-lean precheck');
    expect(mathCard).not.toMatch(/curl\s+[^\n]*\|\s*(?:ba)?sh/i);

    const selfCard = buildPasteableInviteCard({
      workspaceId: 'ws_caisson_self_assembly',
      workspaceTitle: 'Caisson Self-Assembly',
      mergeTarget: 'repo_root',
      domainPackRef: null,
      environmentVersion: 'node:22-ts:5.8',
      apiUrl: 'https://api.caisson.tools/mcp',
      token: 'csn_live_example9876543210',
    });
    expect(selfCard).toContain('base_git_sha');
    expect(selfCard).toContain('npm run typecheck && npm test');
  });
});
