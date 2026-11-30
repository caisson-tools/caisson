#!/usr/bin/env node
/**
 * Cross-platform Vitest launcher.
 * If the active Node binary cannot load the native `better-sqlite3` addon due to an ABI mismatch
 * (for example, Windows host Node 26 vs Node 22 prebuild) and a bundled Node 22 binary exists
 * under `../.e2-tools/node_modules/node-win-x64/bin/node.exe`, seamlessly re-exec with Node 22.
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const vitestEntry = path.join(repoRoot, 'node_modules', 'vitest', 'vitest.mjs');

function canLoadBetterSqlite() {
  try {
    const req = createRequire(import.meta.url);
    const Database = req('better-sqlite3');
    const db = new Database(':memory:');
    db.close();
    return true;
  } catch {
    return false;
  }
}

function resolveNodeExecutable() {
  if (canLoadBetterSqlite()) {
    return process.execPath;
  }
  const candidates = [
    process.env.CAISSON_NODE22_BIN,
    path.resolve(repoRoot, '..', '.e2-tools', 'node_modules', 'node-win-x64', 'bin', 'node.exe'),
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return process.execPath;
}

const nodeBin = resolveNodeExecutable();
const env = { ...process.env };

if (process.platform === 'win32') {
  const pathAdditions = [];
  const nodeDir = path.dirname(nodeBin);
  if (nodeBin !== process.execPath) {
    pathAdditions.push(nodeDir);
  }
  const gitBashBin = 'C:\\Program Files\\Git\\bin';
  if (fs.existsSync(path.join(gitBashBin, 'bash.exe'))) {
    pathAdditions.push(gitBashBin);
  }
  if (pathAdditions.length > 0) {
    env.PATH = `${pathAdditions.join(path.delimiter)}${path.delimiter}${env.PATH ?? ''}`;
  }
  if (!env.CAISSON_TEST_PYTHON) {
    const bundledPy = path.resolve(repoRoot, '..', '.e2-tools', 'python', 'python.exe');
    if (fs.existsSync(bundledPy)) {
      env.CAISSON_TEST_PYTHON = bundledPy;
    }
  }
}

const extraArgs = process.argv.slice(2);
const res = spawnSync(nodeBin, [vitestEntry, 'run', ...extraArgs], {
  cwd: repoRoot,
  env,
  stdio: 'inherit',
});

process.exit(res.status ?? 1);
