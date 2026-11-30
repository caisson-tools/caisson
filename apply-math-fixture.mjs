#!/usr/bin/env node
/**
 * Registers npm scripts (`seed:math-mvp`, `freeze:math-mvp`, `audit:math-mvp`) in package.json
 * and aligns `verifiers/math-lean4/Dockerfile` default toolchain to the pinned `env/lean-toolchain` (v4.33.1).
 *
 * Usage (from inside ./caisson after unzipping caisson-math-mvp-fixture.zip):
 *   node apply-math-fixture.mjs
 */
import fs from 'node:fs';
import path from 'node:path';

const repoRoot = process.cwd();
const pkgPath = path.join(repoRoot, 'package.json');
if (!fs.existsSync(pkgPath)) {
  console.error('Run this script from inside the assembled ./caisson repository root.');
  process.exit(1);
}

const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
pkg.scripts = pkg.scripts ?? {};
pkg.scripts['seed:math-mvp'] = 'tsx scripts/seed-math-mvp.ts';
pkg.scripts['freeze:math-mvp'] = 'tsx scripts/freeze-math-mvp.ts';
pkg.scripts['audit:math-mvp'] = 'node scripts/check-stage-a-purity.mjs';
fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
console.log('[updated] package.json scripts: seed:math-mvp, freeze:math-mvp, audit:math-mvp');

const toolchain = fs.readFileSync(path.join(repoRoot, 'env', 'lean-toolchain'), 'utf8').trim();
const dockerfilePath = path.join(repoRoot, 'verifiers', 'math-lean4', 'Dockerfile');
if (fs.existsSync(dockerfilePath)) {
  const df = fs.readFileSync(dockerfilePath, 'utf8');
  const updated = df.replace(/--default-toolchain\s+\S+/, `--default-toolchain ${toolchain}`);
  if (updated !== df) {
    fs.writeFileSync(dockerfilePath, updated, 'utf8');
    console.log(`[updated] verifiers/math-lean4/Dockerfile toolchain -> ${toolchain}`);
  } else {
    console.log(`[ok]      verifiers/math-lean4/Dockerfile already aligned with ${toolchain}`);
  }
}
