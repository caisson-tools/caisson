#!/usr/bin/env tsx
/**
 * scripts/report-metrics.ts
 * Generates the Phase 0 Pilot Exit-Gate Scorecard, Token-Savings Report,
 * and Swarm Sprint Leaderboard S(o) from SQLite + Bare Git (E2-3).
 *
 * Usage:
 *   npm run report:metrics
 *   npm run report:metrics -- --workspace ws_math_mvp --json
 *   npm run report:metrics -- --workspace ws_swarm --baseline-workspace ws_solo --out scorecard.md
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { computePilotReport, formatPilotReportMarkdown } from '../src/analytics/metrics.js';
import { openDatabase } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';

function flag(argv: string[], name: string): string | undefined {
  const idx = argv.indexOf(name);
  return idx >= 0 ? argv[idx + 1] : undefined;
}

function main(): void {
  const argv = process.argv.slice(2);
  const dbPath = flag(argv, '--db') ?? process.env.DB_PATH ?? './data/caisson.db';
  const gitRoot = flag(argv, '--git-root') ?? process.env.GIT_ROOT ?? './data/repos';
  const migrationsDir = flag(argv, '--migrations') ?? process.env.MIGRATIONS_DIR ?? './migrations';
  const workspaceId = flag(argv, '--workspace');
  const baselineWorkspaceId = flag(argv, '--baseline-workspace');
  const rateRaw = flag(argv, '--rate');
  const excludeRaw = flag(argv, '--exclude-operators');
  const outFile = flag(argv, '--out');
  const jsonMode = argv.includes('--json');

  const db = openDatabase(dbPath, migrationsDir);
  const git = fs.existsSync(gitRoot) ? new BareGitStore(gitRoot) : undefined;

  try {
    const report = computePilotReport(db, {
      workspaceId,
      baselineWorkspaceId,
      computeUsdPerSecond: rateRaw ? Number(rateRaw) : undefined,
      excludeOperatorIds: excludeRaw
        ? excludeRaw.split(',').map((s) => s.trim()).filter(Boolean)
        : undefined,
      git,
    });

    const output = jsonMode
      ? JSON.stringify(report, null, 2) + '\n'
      : formatPilotReportMarkdown(report);

    if (outFile) {
      fs.writeFileSync(path.resolve(outFile), output, 'utf8');
      console.error(`[report-metrics] Wrote report to ${path.resolve(outFile)}`);
    } else {
      process.stdout.write(output);
    }
  } finally {
    db.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
