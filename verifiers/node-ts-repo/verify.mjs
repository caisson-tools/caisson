#!/usr/bin/env node
/**
 * verifiers/node-ts-repo/verify.mjs
 * Zero-dependency BYOV oci_container verifier implementing Doc 04 v1.1 for merge_target = 'repo_root'.
 *
 * Contract:
 *   - Read-only inputs:
 *       /work/input/manifest.json
 *       /work/input/repo/        (clean main checkout at base_git_sha)
 *       /work/input/submission/  (candidate files from refs/attempts/<run_id>)
 *       /work/input/target/      (frozen acceptance tests from SpecAndTests)
 *       /work/env_cache/         (optional read-only pre-installed node_modules)
 *   - Writable scratch: /work/tmp/work/
 *   - Canonical output: /work/output/result.json ({status, score, metrics, logs, verifier_version, deterministic})
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const INPUT_DIR = path.resolve(process.env.CAISSON_WORK_INPUT ?? '/work/input');
const ENV_CACHE_DIR = path.resolve(process.env.CAISSON_ENV_CACHE ?? '/work/env_cache');
const TMP_DIR = path.resolve(process.env.CAISSON_WORK_TMP ?? '/work/tmp');
const OUTPUT_FILE = path.resolve(process.env.CAISSON_WORK_OUTPUT ?? '/work/output/result.json');

const VERIFIER_VERSION = 'node-ts-repo@v1.0.0';

// Hard-enforced protected paths (Decision 13 + Workstream E1 security boundary)
const MANDATORY_PROTECTED_PATHS = [
  'src/auth/',
  'src/worker/',
  'verifiers/',
  'workspace.yaml',
  'spec/',
  '.git',
  'migrations/',
  'env/',
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'vitest.config.ts',
  'tests/',
  'node_modules/',
];

function writeResult(status, score, metrics, logs) {
  const payload = {
    status,
    score,
    metrics,
    logs: String(logs ?? '').slice(0, 65536),
    verifier_version: VERIFIER_VERSION,
    deterministic: true,
  };
  fs.mkdirSync(path.dirname(OUTPUT_FILE), { recursive: true });
  fs.writeFileSync(OUTPUT_FILE, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  process.stdout.write(JSON.stringify(payload) + '\n');
  process.exit(status === 'pass' ? 0 : 1);
}

function normalizeRelPath(rel) {
  const posix = rel.split(path.sep).join('/').replace(/^\/+/, '');
  const normalized = path.posix.normalize(posix);
  if (!normalized || normalized === '.' || normalized.startsWith('..') || normalized.includes('/../') || normalized.includes('\0')) {
    throw new Error(`Unsafe relative path detected: ${rel}`);
  }
  return normalized;
}

function listFilesRecursive(rootDir) {
  const out = [];
  if (!fs.existsSync(rootDir)) return out;
  function walk(cur) {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, entry.name);
      if (entry.isSymbolicLink()) {
        throw new Error(`Symlinks are forbidden inside submission/target bundles: ${path.relative(rootDir, full)}`);
      }
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        out.push(normalizeRelPath(path.relative(rootDir, full)));
      }
    }
  }
  walk(rootDir);
  return out.sort();
}

function matchesProtectedPath(relPath, protectedPrefixes) {
  return protectedPrefixes.some((pref) => {
    const cleanPref = pref.replace(/^\/+/, '');
    if (cleanPref.endsWith('/')) {
      return relPath.startsWith(cleanPref) || relPath === cleanPref.slice(0, -1);
    }
    return relPath === cleanPref || relPath.startsWith(`${cleanPref}/`);
  });
}

function copyDirClean(srcDir, destDir, skipNames = new Set(['.git'])) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (skipNames.has(entry.name)) continue;
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      copyDirClean(srcPath, destPath, skipNames);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    } else if (entry.isSymbolicLink()) {
      throw new Error(`Symlinks are forbidden in the repository snapshot: ${srcPath}`);
    }
  }
}

function main() {
  const t0 = Date.now();

  const manifestPath = path.join(INPUT_DIR, 'manifest.json');
  let manifest = {};
  if (fs.existsSync(manifestPath)) {
    try {
      manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    } catch (err) {
      writeResult('error', 0.0, { stage_failed: 'manifest_parse' }, `Invalid manifest.json: ${err.message}`);
    }
  }

  const repoDir = path.join(INPUT_DIR, 'repo');
  const submissionDir = path.join(INPUT_DIR, 'submission');
  const targetDir = path.join(INPUT_DIR, 'target');
  const workDir = path.join(TMP_DIR, 'work');

  if (!fs.existsSync(repoDir)) {
    writeResult('error', 0.0, { stage_failed: 'missing_repo_snapshot' }, 'Required /work/input/repo/ snapshot not mounted.');
  }

  let submissionFiles;
  try {
    submissionFiles = listFilesRecursive(submissionDir);
  } catch (err) {
    writeResult('fail', 0.0, { stage_failed: 'submission_path_validation' }, err.message);
  }

  if (submissionFiles.length === 0) {
    writeResult('fail', 0.0, { stage_failed: 'empty_submission' }, 'Submission contains zero files.');
  }

  // 1. Enforce protected-path boundaries BEFORE any overlay or code execution
  const extraProtected = Array.isArray(manifest.protected_paths)
    ? manifest.protected_paths
    : Array.isArray(manifest.environment_lock?.protected_paths)
      ? manifest.environment_lock.protected_paths
      : [];
  const allProtected = Array.from(new Set([...MANDATORY_PROTECTED_PATHS, ...extraProtected]));

  const violatedPaths = submissionFiles.filter((p) => matchesProtectedPath(p, allProtected));
  if (violatedPaths.length > 0) {
    writeResult(
      'fail',
      0.0,
      {
        stage_failed: 'protected_path_check',
        violated_paths: violatedPaths,
        duration_ms: Date.now() - t0,
      },
      `REJECTED [protected_path_check]: Submission attempted to modify protected paths: ${violatedPaths.join(', ')}`,
    );
  }

  // 2. Copy read-only /work/input/repo/ into writable /work/tmp/work/
  fs.rmSync(workDir, { recursive: true, force: true });
  copyDirClean(repoDir, workDir);

  // Attach pre-warmed read-only node_modules cache if not present in repo snapshot (zero-network execution)
  const cachedModules = path.join(ENV_CACHE_DIR, 'node_modules');
  const workModules = path.join(workDir, 'node_modules');
  const tsc = path.join(cachedModules, 'typescript', 'bin', 'tsc');
  const vitest = path.join(cachedModules, 'vitest', 'vitest.mjs');
  if (fs.existsSync(workModules) || !fs.existsSync(tsc) || !fs.existsSync(vitest)) {
    writeResult('error', 0, { stage_failed: 'toolchain_cache' }, 'A verifier-owned TypeScript and Vitest dependency cache is required.');
  }
  fs.symlinkSync(cachedModules, workModules, process.platform === 'win32' ? 'junction' : 'dir');

  // 3. Overlay /work/input/submission/ onto /work/tmp/work/
  for (const rel of submissionFiles) {
    const dest = path.join(workDir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(submissionDir, rel), dest);
  }

  // 4. Inject frozen acceptance tests from /work/input/target/ AFTER submission overlay
  //    (guarantees submission can never weaken or shadow frozen SpecAndTests files)
  const injectedTargetTests = [];
  if (fs.existsSync(targetDir)) {
    const targetFiles = listFilesRecursive(targetDir);
    for (const rel of targetFiles) {
      const src = path.join(targetDir, rel);
      let destRel = rel;
      if (!rel.startsWith('tests/') && (rel.endsWith('.test.ts') || rel.endsWith('.spec.ts'))) {
        destRel = path.posix.join('tests', path.posix.basename(rel));
      }
      const dest = path.join(workDir, destRel);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.copyFileSync(src, dest);
      if (destRel.startsWith('tests/') && /\.(test|spec)\.ts$/.test(destRel)) {
        injectedTargetTests.push(destRel);
      }
    }
  }
  if (injectedTargetTests.length === 0 || injectedTargetTests.length !== new Set(injectedTargetTests).size) {
    writeResult('error', 0, { stage_failed: 'frozen_tests' }, 'Expected one or more uniquely named frozen acceptance tests.');
  }

  const runEnv = {
    ...process.env,
    CI: 'true',
    NODE_ENV: 'test',
    HOME: TMP_DIR,
    NPM_CONFIG_CACHE: path.join(TMP_DIR, '.npm'),
  };

  // 5. Run the verifier's compiler against the frozen project configuration.
  const tcStart = Date.now();
  const tc = spawnSync(process.execPath, [tsc, '--noEmit', '--project', 'tsconfig.json'], {
    cwd: workDir,
    env: runEnv,
    encoding: 'utf8',
    timeout: 90_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  const typecheckMs = Date.now() - tcStart;

  if (tc.error || tc.status !== 0) {
    writeResult(
      'fail',
      0.0,
      {
        stage_failed: 'typecheck',
        exit_code: tc.status,
        typecheck_ms: typecheckMs,
        duration_ms: Date.now() - t0,
        submitted_files: submissionFiles.length,
        injected_target_tests: injectedTargetTests,
      },
      `FAILED [TypeScript] (exit=${tc.status}):\n${tc.stdout ?? ''}\n${tc.stderr ?? ''}\n${tc.error?.message ?? ''}`,
    );
  }

  // 6. Require the report to record passing assertions for each frozen suite.
  const testStart = Date.now();
  const reportPath = path.join(TMP_DIR, 'vitest-report.json');
  fs.rmSync(reportPath, { force: true });
  const tst = spawnSync(process.execPath, [vitest, 'run', '--no-cache', '--config', 'vitest.config.ts', '--reporter=json', '--outputFile', reportPath], {
    cwd: workDir,
    env: runEnv,
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  const testMs = Date.now() - testStart;
  const combinedTestOut = `${tst.stdout ?? ''}\n${tst.stderr ?? ''}`;
  let report;
  if (fs.existsSync(reportPath)) {
    try {
      report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    } catch {
      writeResult('error', 0, { stage_failed: 'test_report' }, 'Vitest produced an invalid JSON report.');
    }
  }
  const suites = new Map((report?.testResults ?? []).map((suite) => [path.normalize(suite.name), suite]));
  const frozenTestsPassed = injectedTargetTests.every((relativePath) => {
    const suite = suites.get(path.join(workDir, relativePath));
    return suite?.status === 'passed'
      && suite.assertionResults.length > 0
      && suite.assertionResults.every((test) => test.status === 'passed');
  });
  const vitestMetrics = {
    test_pass_count: report?.numPassedTests ?? 0,
    test_fail_count: report?.numFailedTests ?? 0,
  };

  if (tst.error || tst.status !== 0 || report?.success !== true || !frozenTestsPassed) {
    const failedDetails = [];
    for (const suite of report?.testResults ?? []) {
      if (suite.status !== 'passed') {
        if (suite.message) failedDetails.push(`${path.basename(suite.name)}: ${suite.message}`);
        for (const t of suite.assertionResults ?? []) {
          if (t.status === 'failed') {
            failedDetails.push(`FAIL ${t.fullName}:\n${(t.failureMessages ?? []).join('\n')}`);
          }
        }
      }
    }
    const detailText = failedDetails.length ? `\n\nFailed assertions:\n${failedDetails.join('\n\n')}` : '';
    writeResult(
      'fail',
      0.0,
      {
        stage_failed: 'test',
        exit_code: tst.status,
        typecheck_ms: typecheckMs,
        test_ms: testMs,
        duration_ms: Date.now() - t0,
        ...vitestMetrics,
        injected_target_tests: injectedTargetTests,
      },
      `FAILED [Vitest] (exit=${tst.status}, frozen tests passed=${frozenTestsPassed}):\n${combinedTestOut}${detailText}\n${tst.error?.message ?? ''}`,
    );
  }

  const totalMs = Date.now() - t0;
  writeResult(
    'pass',
    1.0,
    {
      typecheck_ms: typecheckMs,
      test_ms: testMs,
      duration_ms: totalMs,
      submitted_files: submissionFiles.length,
      injected_target_tests: injectedTargetTests,
      ...vitestMetrics,
    },
    `VERIFIED [node-ts-repo@v1]: typecheck + full test suite (${vitestMetrics.test_pass_count} tests) passed in ${totalMs}ms.\n${combinedTestOut.slice(-4000)}`,
  );
}

main();
