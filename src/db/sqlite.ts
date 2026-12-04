import type Database from 'better-sqlite3';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ulid } from 'ulid';

const require = createRequire(import.meta.url);

export function openDatabase(dbPath: string, migrationsDir: string): Database.Database {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const BetterSqlite3 = require('better-sqlite3') as typeof Database;
  const db = new BetterSqlite3(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');

  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
  `);

  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const applied = new Set(
    db.prepare('SELECT version FROM schema_migrations').all().map((r: any) => r.version),
  );

  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    db.transaction(() => {
      db.exec(sql);
      db.prepare('INSERT OR IGNORE INTO schema_migrations (version) VALUES (?)').run(file);
    })();
  }
  return db;
}

export const sha256Hex = (input: string | Buffer): string =>
  crypto.createHash('sha256').update(input).digest('hex');

export const newId = (
  prefix:
    | 'ws'
    | 'nd'
    | 'art'
    | 'agt'
    | 'run'
    | 'evt'
    | 'scj'
    | 'scl'
    | 'sub'
    | 'usj'
    | 'usl'
    | 'bty'
    | 'stk'
    | 'bpo'
    | 'op'
    | 'oevt'
    | 'rcd'
    | 'wlt'
    | 'pay'
    | 'prp',
): string => `${prefix}_${ulid()}`;

export const nowIso = (): string => new Date().toISOString();

/** Enforces DAG acyclicity before inserting a parent -> child edge. */
export function assertEdgeAcyclic(
  db: Database.Database,
  workspaceId: string,
  parentNodeId: string,
  childNodeId: string,
): void {
  if (parentNodeId === childNodeId) {
    throw new Error('Self-loop edge not permitted');
  }
  const cycle = db.prepare(`
    WITH RECURSIVE reach(node_id) AS (
      SELECT ?
      UNION
      SELECT e.child_node_id
      FROM node_edges e
      JOIN reach r ON e.parent_node_id = r.node_id
      WHERE e.workspace_id = ?
    )
    SELECT 1 AS hit FROM reach WHERE node_id = ? LIMIT 1
  `).get(childNodeId, workspaceId, parentNodeId);

  if (cycle) {
    throw new Error(`Edge ${parentNodeId} -> ${childNodeId} would introduce a cycle in workspace ${workspaceId}`);
  }
}
