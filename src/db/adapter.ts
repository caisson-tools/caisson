// src/db/adapter.ts
// Unified Storage Adapter Layer for SQLite WAL (local dev/tests) and PostgreSQL + pgvector (production).
// Epic 3 / E3-1: Provides 100% behavioral parity across SQLite and PostgreSQL backends including:
//   - Parameter placeholder normalization (? <-> $1, $2, ...)
//   - Schema migrations (migrations/ vs migrations_pg/)
//   - Transactional execution with optional tenant RLS scoping
//   - Native vector storage & cosine similarity search (BLOB+JS cosine on SQLite, pgvector <=> on Postgres)
//   - SKIP LOCKED resilient worker queue claiming, heartbeat tracking & stall recovery

import type Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';
import type { SwarmConfig } from '../config.js';
import { nowIso, openDatabase } from './sqlite.js';

export type StorageDialect = 'sqlite' | 'postgres';

export interface QueryResultRow {
  [column: string]: unknown;
}

export interface ExecuteResult {
  changes: number;
}

/**
 * Minimal structural interface satisfied by `pg.Pool` and `pg.PoolClient`,
 * plus in-process PostgreSQL test doubles for CI parity testing without a live daemon.
 */
export interface PgQueryResult<T extends QueryResultRow = QueryResultRow> {
  rows: T[];
  rowCount: number | null;
}

export interface PgQueryable {
  query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: unknown[],
  ): Promise<PgQueryResult<T>>;
}

export interface PgClientLike extends PgQueryable {
  release(): void;
}

export interface PgPoolLike extends PgQueryable {
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
}

export interface StorageTx {
  readonly dialect: StorageDialect;
  query<T extends QueryResultRow = QueryResultRow>(sql: string, params?: unknown[]): Promise<T[]>;
  queryOne<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params?: unknown[],
  ): Promise<T | null>;
  execute(sql: string, params?: unknown[]): Promise<ExecuteResult>;
}

export interface ArtifactEmbeddingRecord {
  artifactId: string;
  model: string;
  dimensions: number;
  vector: Float32Array;
  contentSha256: string;
  updatedAt?: string;
}

export interface VectorSearchParams {
  queryVector: Float32Array;
  agentId?: string;
  workspaceId?: string;
  domain?: string;
  environmentVersion?: string;
  environmentLockHash?: string;
  includeDeadEnds?: boolean;
  artifactTypes?: string[];
  tags?: string[];
  limit?: number;
}

export interface VectorSearchHit {
  artifact: Record<string, unknown>;
  similarity: number;
}

export interface ClaimRunParams {
  workerId: string;
  now?: string;
  tierConcurrencyCaps?: Record<string, number>;
}

export interface ClaimedRunRow extends QueryResultRow {
  id: string;
  workspace_id: string;
  node_id: string;
  agent_id: string;
  base_git_sha: string | null;
  submission_git_ref: string;
  precheck_proof: string | null;
  payload_meta: string;
  verifier_hash: string;
  status: string;
  worker_id: string | null;
  claimed_at: string | null;
  heartbeat_at: string | null;
  attempt_count: number;
  max_attempts: number;
  next_attempt_at: string | null;
  last_error: string | null;
  created_at: string;
  rate_limit_tier?: string;
}

export interface StorageAdapter extends StorageTx {
  readonly dialect: StorageDialect;
  migrate(migrationsDir?: string): Promise<string[]>;
  transaction<T>(
    fn: (tx: StorageTx) => Promise<T>,
    opts?: { tenantAgentId?: string },
  ): Promise<T>;
  healthCheck(): Promise<{ ok: boolean; dialect: StorageDialect; latencyMs: number }>;
  close(): Promise<void>;

  /** Returns the underlying SQLite instance if dialect === 'sqlite', otherwise null. */
  rawSqlite(): Database.Database | null;

  /** Upserts a dense embedding vector for an artifact (verified or dead end). */
  upsertArtifactEmbedding(record: ArtifactEmbeddingRecord): Promise<void>;

  /** Retrieves a stored artifact embedding, or null if not yet indexed. */
  getArtifactEmbedding(artifactId: string): Promise<ArtifactEmbeddingRecord | null>;

  /**
   * Executes semantic vector search with strict private-workspace airlock and filter enforcement.
   * Uses pgvector `<=>` cosine distance on PostgreSQL and exact Float32 cosine similarity on SQLite.
   */
  vectorSearchArtifacts(params: VectorSearchParams): Promise<VectorSearchHit[]>;

  /**
   * Atomically claims the next eligible queued verification run respecting `next_attempt_at`
   * and per-tier concurrency caps. Uses `FOR UPDATE SKIP LOCKED` on PostgreSQL and
   * `BEGIN IMMEDIATE` on SQLite.
   */
  claimNextVerificationRun(params: ClaimRunParams): Promise<ClaimedRunRow | null>;

  /** Updates heartbeat timestamp for an in-flight verification run owned by `workerId`. */
  heartbeatVerificationRun(runId: string, workerId: string, now?: string): Promise<boolean>;

  /** Returns active running counts grouped by agent `rate_limit_tier`. */
  countActiveRunsByTier(): Promise<Record<string, number>>;
}

/**
 * Converts SQLite-style `?` positional placeholders into PostgreSQL `$1, $2, ...` placeholders
 * while leaving `?` inside single-quoted string literals and `--` / `/* *\/` comments untouched.
 */
export function toPgPlaceholders(sql: string): string {
  let out = '';
  let paramIndex = 0;
  let inSingle = false;
  let inDouble = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (inLineComment) {
      out += ch;
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      out += ch;
      if (ch === '*' && next === '/') {
        out += '/';
        i++;
        inBlockComment = false;
      }
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === '-' && next === '-') {
        out += '--';
        i++;
        inLineComment = true;
        continue;
      }
      if (ch === '/' && next === '*') {
        out += '/*';
        i++;
        inBlockComment = true;
        continue;
      }
    }
    if (ch === "'" && !inDouble) {
      out += ch;
      if (inSingle && next === "'") {
        out += "'";
        i++;
      } else {
        inSingle = !inSingle;
      }
      continue;
    }
    if (ch === '"' && !inSingle) {
      out += ch;
      inDouble = !inDouble;
      continue;
    }
    if (ch === '?' && !inSingle && !inDouble) {
      paramIndex += 1;
      out += `$${paramIndex}`;
      continue;
    }
    out += ch;
  }

  return out;
}

/** Serializes a Float32Array into pgvector text wire format: `[0.123456,-0.234567,...]`. */
export function formatPgVector(vector: Float32Array | number[]): string {
  const parts: string[] = new Array(vector.length);
  for (let i = 0; i < vector.length; i++) {
    const v = Number.isFinite(vector[i]) ? vector[i] : 0;
    parts[i] = Number(v).toFixed(6);
  }
  return `[${parts.join(',')}]`;
}

/** Parses a pgvector string (`[0.1,0.2]`), number[], or Buffer into a Float32Array. */
export function parsePgVector(raw: string | number[] | Float32Array | Buffer): Float32Array {
  if (raw instanceof Float32Array) return raw;
  if (Buffer.isBuffer(raw)) {
    const ab = raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength);
    return new Float32Array(ab);
  }
  if (Array.isArray(raw)) {
    return Float32Array.from(raw);
  }
  const trimmed = raw.trim().replace(/^\[/, '').replace(/\]$/, '');
  if (!trimmed) return new Float32Array(0);
  const nums = trimmed.split(',').map((s) => Number(s.trim()));
  return Float32Array.from(nums);
}

/** Encodes a Float32Array into a compact little-endian Buffer for SQLite BLOB storage. */
export function encodeFloat32Blob(vec: Float32Array): Buffer {
  const buf = Buffer.allocUnsafe(vec.length * 4);
  for (let i = 0; i < vec.length; i++) {
    buf.writeFloatLE(vec[i], i * 4);
  }
  return buf;
}

/** Decodes a SQLite BLOB Buffer back into a Float32Array. */
export function decodeFloat32Blob(buf: Buffer | Uint8Array): Float32Array {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = Math.floor(b.byteLength / 4);
  const out = new Float32Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = b.readFloatLE(i * 4);
  }
  return out;
}

/** Computes cosine similarity in [-1, 1] between two equal-length Float32Arrays. */
export function dotCosineSimilarity(a: Float32Array, b: Float32Array): number {
  const len = Math.min(a.length, b.length);
  if (len === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i++) {
    const av = a[i];
    const bv = b[i];
    dot += av * bv;
    normA += av * av;
    normB += bv * bv;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom > 0 ? dot / denom : 0;
}

function normalizeSemanticTags(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.map(String);
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }
  return [];
}

/**
 * SQLite WAL implementation of `StorageAdapter`.
 * Wraps `better-sqlite3` and exposes async parity with `PostgresStorageAdapter`.
 */
export class SqliteStorageAdapter implements StorageAdapter {
  readonly dialect: StorageDialect = 'sqlite';
  private readonly ownsDb: boolean;

  constructor(
    private readonly db: Database.Database,
    private readonly defaultMigrationsDir?: string,
    ownsDb = false,
  ) {
    this.ownsDb = ownsDb;
  }

  static open(dbPath: string, migrationsDir: string): SqliteStorageAdapter {
    const db = openDatabase(dbPath, migrationsDir);
    return new SqliteStorageAdapter(db, migrationsDir, true);
  }

  rawSqlite(): Database.Database {
    return this.db;
  }

  async migrate(migrationsDir?: string): Promise<string[]> {
    const dir = migrationsDir ?? this.defaultMigrationsDir;
    if (!dir || !fs.existsSync(dir)) return [];

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
      );
    `);

    const files = fs
      .readdirSync(dir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    const applied = new Set(
      this.db
        .prepare('SELECT version FROM schema_migrations')
        .all()
        .map((r: any) => String(r.version)),
    );

    const newlyApplied: string[] = [];
    for (const file of files) {
      if (applied.has(file)) continue;
      const sql = fs.readFileSync(path.join(dir, file), 'utf8');
      this.db.transaction(() => {
        this.db.exec(sql);
        this.db.prepare('INSERT OR IGNORE INTO schema_migrations (version) VALUES (?)').run(file);
      })();
      newlyApplied.push(file);
    }
    return newlyApplied;
  }

  async query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T[]> {
    return this.db.prepare(sql).all(...params) as T[];
  }

  async queryOne<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    const row = this.db.prepare(sql).get(...params) as T | undefined;
    return row ?? null;
  }

  async execute(sql: string, params: unknown[] = []): Promise<ExecuteResult> {
    const info = this.db.prepare(sql).run(...params);
    return { changes: info.changes };
  }

  async transaction<T>(fn: (tx: StorageTx) => Promise<T>): Promise<T> {
    // SQLite transactions in better-sqlite3 are synchronous at the driver level;
    // use explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK so async callbacks work cleanly.
    const inTx = this.db.inTransaction;
    if (!inTx) {
      this.db.exec('BEGIN IMMEDIATE');
    }
    try {
      const result = await fn(this);
      if (!inTx) {
        this.db.exec('COMMIT');
      }
      return result;
    } catch (err) {
      if (!inTx && this.db.inTransaction) {
        this.db.exec('ROLLBACK');
      }
      throw err;
    }
  }

  async healthCheck(): Promise<{ ok: boolean; dialect: StorageDialect; latencyMs: number }> {
    const t0 = performance.now();
    const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
    return {
      ok: row?.ok === 1,
      dialect: 'sqlite',
      latencyMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  async close(): Promise<void> {
    if (this.ownsDb && this.db.open) {
      this.db.close();
    }
  }

  async upsertArtifactEmbedding(record: ArtifactEmbeddingRecord): Promise<void> {
    const updatedAt = record.updatedAt ?? nowIso();
    this.db
      .prepare(`
        INSERT INTO artifact_embeddings (artifact_id, model, dimensions, vector_blob, content_sha256, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(artifact_id) DO UPDATE SET
          model = excluded.model,
          dimensions = excluded.dimensions,
          vector_blob = excluded.vector_blob,
          content_sha256 = excluded.content_sha256,
          updated_at = excluded.updated_at
      `)
      .run(
        record.artifactId,
        record.model,
        record.dimensions,
        encodeFloat32Blob(record.vector),
        record.contentSha256,
        updatedAt,
      );
  }

  async getArtifactEmbedding(artifactId: string): Promise<ArtifactEmbeddingRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM artifact_embeddings WHERE artifact_id = ?')
      .get(artifactId) as any;
    if (!row) return null;
    return {
      artifactId: row.artifact_id,
      model: row.model,
      dimensions: Number(row.dimensions),
      vector: decodeFloat32Blob(row.vector_blob),
      contentSha256: row.content_sha256,
      updatedAt: row.updated_at,
    };
  }

  async vectorSearchArtifacts(params: VectorSearchParams): Promise<VectorSearchHit[]> {
    const agent = params.agentId ?? null;
    const filters: string[] = [
      `(a.visibility = 'public' OR (? IS NOT NULL AND EXISTS (
          SELECT 1 FROM workspace_members wm
          WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = ?
      )))`,
    ];
    const sqlParams: unknown[] = [agent, agent];

    if (params.workspaceId) {
      filters.push('a.workspace_id = ?');
      sqlParams.push(params.workspaceId);
    }
    if (params.domain) {
      filters.push('a.domain_pack_ref LIKE ?');
      sqlParams.push(`${params.domain}%`);
    }
    if (params.environmentVersion) {
      filters.push('a.environment_version LIKE ?');
      sqlParams.push(`${params.environmentVersion}%`);
    }
    if (params.environmentLockHash) {
      filters.push('a.environment_lock_hash = ?');
      sqlParams.push(params.environmentLockHash);
    }
    if (params.includeDeadEnds === false) {
      filters.push(`a.artifact_type <> 'dead_end'`);
    }
    if (params.artifactTypes?.length) {
      filters.push(`a.artifact_type IN (${params.artifactTypes.map(() => '?').join(',')})`);
      sqlParams.push(...params.artifactTypes);
    }

    const rows = this.db
      .prepare(`
        SELECT a.*, e.vector_blob
        FROM artifact_embeddings e
        JOIN artifacts a ON a.id = e.artifact_id
        WHERE ${filters.join(' AND ')}
      `)
      .all(...sqlParams) as any[];

    const scored: VectorSearchHit[] = [];
    for (const row of rows) {
      if (params.tags?.length) {
        const rowTags = normalizeSemanticTags(row.semantic_tags);
        if (!params.tags.every((t) => rowTags.includes(t))) continue;
      }
      const vec = decodeFloat32Blob(row.vector_blob);
      const sim = dotCosineSimilarity(params.queryVector, vec);
      const { vector_blob: _blob, ...artifact } = row;
      scored.push({ artifact, similarity: sim });
    }

    scored.sort(
      (a, b) =>
        b.similarity - a.similarity || String(a.artifact.id).localeCompare(String(b.artifact.id)),
    );
    const limit = Math.max(1, params.limit ?? 50);
    return scored.slice(0, limit);
  }

  async claimNextVerificationRun(params: ClaimRunParams): Promise<ClaimedRunRow | null> {
    const now = params.now ?? nowIso();
    const caps = params.tierConcurrencyCaps ?? {};

    const claimTx = this.db.transaction(() => {
      const activeCounts = new Map<string, number>();
      const activeRows = this.db
        .prepare(`
          SELECT a.rate_limit_tier AS tier, COUNT(*) AS cnt
          FROM verification_runs r
          JOIN agent_identities a ON a.id = r.agent_id
          WHERE r.status = 'running'
          GROUP BY a.rate_limit_tier
        `)
        .all() as Array<{ tier: string; cnt: number }>;
      for (const r of activeRows) {
        activeCounts.set(r.tier, Number(r.cnt));
      }

      const candidates = this.db
        .prepare(`
          SELECT r.*, a.rate_limit_tier
          FROM verification_runs r
          JOIN agent_identities a ON a.id = r.agent_id
          WHERE r.status = 'queued'
            AND (r.next_attempt_at IS NULL OR r.next_attempt_at <= ?)
          ORDER BY
            CASE a.rate_limit_tier
              WHEN 'pro_team' THEN 100
              WHEN 'pro' THEN 50
              ELSE 0
            END DESC,
            r.created_at ASC,
            r.id ASC
          LIMIT 50
        `)
        .all(now) as ClaimedRunRow[];

      for (const cand of candidates) {
        const tier = cand.rate_limit_tier ?? 'standard';
        const cap = caps[tier];
        const active = activeCounts.get(tier) ?? 0;
        if (typeof cap === 'number' && cap >= 0 && active >= cap) {
          continue;
        }
        const upd = this.db
          .prepare(`
            UPDATE verification_runs
            SET status = 'running',
                worker_id = ?,
                claimed_at = ?,
                heartbeat_at = ?,
                attempt_count = attempt_count + 1
            WHERE id = ? AND status = 'queued'
          `)
          .run(params.workerId, now, now, cand.id);
        if (upd.changes === 1) {
          return {
            ...cand,
            status: 'running',
            worker_id: params.workerId,
            claimed_at: now,
            heartbeat_at: now,
            attempt_count: Number(cand.attempt_count ?? 0) + 1,
          };
        }
      }
      return null;
    });

    return claimTx.immediate();
  }

  async heartbeatVerificationRun(
    runId: string,
    workerId: string,
    now = nowIso(),
  ): Promise<boolean> {
    const info = this.db
      .prepare(`
        UPDATE verification_runs
        SET heartbeat_at = ?
        WHERE id = ? AND status = 'running' AND worker_id = ?
      `)
      .run(now, runId, workerId);
    return info.changes === 1;
  }

  async countActiveRunsByTier(): Promise<Record<string, number>> {
    const rows = this.db
      .prepare(`
        SELECT a.rate_limit_tier AS tier, COUNT(*) AS cnt
        FROM verification_runs r
        JOIN agent_identities a ON a.id = r.agent_id
        WHERE r.status = 'running'
        GROUP BY a.rate_limit_tier
      `)
      .all() as Array<{ tier: string; cnt: number }>;
    const counts: Record<string, number> = {};
    for (const r of rows) counts[r.tier] = Number(r.cnt);
    return counts;
  }
}

class PostgresTxAdapter implements StorageTx {
  readonly dialect: StorageDialect = 'postgres';

  constructor(private readonly client: PgQueryable) {}

  async query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T[]> {
    const pgSql = toPgPlaceholders(sql);
    const res = await this.client.query<T>(pgSql, params);
    return res.rows;
  }

  async queryOne<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    const rows = await this.query<T>(sql, params);
    return rows[0] ?? null;
  }

  async execute(sql: string, params: unknown[] = []): Promise<ExecuteResult> {
    const pgSql = toPgPlaceholders(sql);
    const res = await this.client.query(pgSql, params);
    return { changes: res.rowCount ?? 0 };
  }
}

/**
 * PostgreSQL 16+ & `pgvector` implementation of `StorageAdapter`.
 * Works with any `pg.Pool` (`node-postgres`) or compatible `PgPoolLike` driver.
 */
export class PostgresStorageAdapter implements StorageAdapter {
  readonly dialect: StorageDialect = 'postgres';

  constructor(
    private readonly pool: PgPoolLike,
    private readonly defaultMigrationsDir?: string,
  ) {}

  /**
   * Opens a PostgreSQL connection pool via dynamic `import('pg')` so `pg` remains optional
   * in lightweight SQLite-only dev environments.
   */
  static async connect(
    databaseUrl: string,
    migrationsDir?: string,
    poolOpts?: { max?: number; idleTimeoutMillis?: number; connectionTimeoutMillis?: number },
  ): Promise<PostgresStorageAdapter> {
    let pgMod: any;
    try {
      // Dynamic specifier prevents tsc from requiring @types/pg when pg is installed as optional prod dep
      const moduleName = 'pg';
      pgMod = await import(moduleName);
    } catch {
      throw new Error(
        'PostgreSQL driver "pg" is not installed. Run `npm install pg` to use DATABASE_URL / CAISSON_DB_DRIVER=postgres.',
      );
    }
    const PoolCtor = pgMod.Pool ?? pgMod.default?.Pool;
    if (!PoolCtor) {
      throw new Error('Could not resolve Pool constructor from "pg" package.');
    }
    const pool: PgPoolLike = new PoolCtor({
      connectionString: databaseUrl,
      max: poolOpts?.max ?? Number(process.env.CAISSON_PG_POOL_MAX ?? 20),
      idleTimeoutMillis: poolOpts?.idleTimeoutMillis ?? 30_000,
      connectionTimeoutMillis: poolOpts?.connectionTimeoutMillis ?? 10_000,
    });
    const adapter = new PostgresStorageAdapter(pool, migrationsDir);
    if (migrationsDir) {
      await adapter.migrate(migrationsDir);
    }
    return adapter;
  }

  rawSqlite(): Database.Database | null {
    return null;
  }

  async migrate(migrationsDir?: string): Promise<string[]> {
    const dir = migrationsDir ?? this.defaultMigrationsDir;
    if (!dir || !fs.existsSync(dir)) return [];

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const files = fs
      .readdirSync(dir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    const appliedRes = await this.pool.query<{ version: string }>(
      'SELECT version FROM schema_migrations',
    );
    const applied = new Set(appliedRes.rows.map((r) => String(r.version)));

    const newlyApplied: string[] = [];
    for (const file of files) {
      if (applied.has(file)) continue;
      const sql = fs.readFileSync(path.join(dir, file), 'utf8');
      await this.transaction(async (tx) => {
        await tx.execute(sql);
        await tx.execute(
          'INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING',
          [file],
        );
      });
      newlyApplied.push(file);
    }
    return newlyApplied;
  }

  async query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T[]> {
    const pgSql = toPgPlaceholders(sql);
    const res = await this.pool.query<T>(pgSql, params);
    return res.rows;
  }

  async queryOne<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    const rows = await this.query<T>(sql, params);
    return rows[0] ?? null;
  }

  async execute(sql: string, params: unknown[] = []): Promise<ExecuteResult> {
    const pgSql = toPgPlaceholders(sql);
    const res = await this.pool.query(pgSql, params);
    return { changes: res.rowCount ?? 0 };
  }

  async transaction<T>(
    fn: (tx: StorageTx) => Promise<T>,
    opts?: { tenantAgentId?: string },
  ): Promise<T> {
    const client = await this.pool.connect();
    const tx = new PostgresTxAdapter(client);
    try {
      await client.query('BEGIN');
      if (opts?.tenantAgentId) {
        await client.query(`SELECT set_config('caisson.enforce_rls', 'on', true)`);
        await client.query(`SELECT set_config('caisson.agent_id', $1, true)`, [
          opts.tenantAgentId,
        ]);
      }
      const result = await fn(tx);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async healthCheck(): Promise<{ ok: boolean; dialect: StorageDialect; latencyMs: number }> {
    const t0 = performance.now();
    const res = await this.pool.query<{ ok: number }>('SELECT 1 AS ok');
    return {
      ok: Number(res.rows[0]?.ok) === 1,
      dialect: 'postgres',
      latencyMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  async upsertArtifactEmbedding(record: ArtifactEmbeddingRecord): Promise<void> {
    const updatedAt = record.updatedAt ?? nowIso();
    const vectorLiteral = formatPgVector(record.vector);
    await this.pool.query(
      `
        INSERT INTO artifact_embeddings (artifact_id, model, dimensions, embedding, content_sha256, updated_at)
        VALUES ($1, $2, $3, $4::vector, $5, $6)
        ON CONFLICT (artifact_id) DO UPDATE SET
          model = EXCLUDED.model,
          dimensions = EXCLUDED.dimensions,
          embedding = EXCLUDED.embedding,
          content_sha256 = EXCLUDED.content_sha256,
          updated_at = EXCLUDED.updated_at
      `,
      [record.artifactId, record.model, record.dimensions, vectorLiteral, record.contentSha256, updatedAt],
    );
  }

  async getArtifactEmbedding(artifactId: string): Promise<ArtifactEmbeddingRecord | null> {
    const res = await this.pool.query<any>(
      'SELECT artifact_id, model, dimensions, embedding, content_sha256, updated_at FROM artifact_embeddings WHERE artifact_id = $1',
      [artifactId],
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      artifactId: String(row.artifact_id),
      model: String(row.model),
      dimensions: Number(row.dimensions),
      vector: parsePgVector(row.embedding),
      contentSha256: String(row.content_sha256),
      updatedAt: String(row.updated_at),
    };
  }

  async vectorSearchArtifacts(params: VectorSearchParams): Promise<VectorSearchHit[]> {
    const vectorLiteral = formatPgVector(params.queryVector);
    const agent = params.agentId ?? null;
    const limit = Math.max(1, params.limit ?? 50);

    const values: unknown[] = [vectorLiteral, agent];
    let idx = 2;
    const nextParam = (val: unknown): string => {
      values.push(val);
      idx += 1;
      return `$${idx}`;
    };

    const filters: string[] = [
      `(a.visibility = 'public' OR ($2::text IS NOT NULL AND EXISTS (
          SELECT 1 FROM workspace_members wm
          WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = $2
      )))`,
    ];

    if (params.workspaceId) {
      filters.push(`a.workspace_id = ${nextParam(params.workspaceId)}`);
    }
    if (params.domain) {
      filters.push(`a.domain_pack_ref LIKE ${nextParam(`${params.domain}%`)}`);
    }
    if (params.environmentVersion) {
      filters.push(`a.environment_version LIKE ${nextParam(`${params.environmentVersion}%`)}`);
    }
    if (params.environmentLockHash) {
      filters.push(`a.environment_lock_hash = ${nextParam(params.environmentLockHash)}`);
    }
    if (params.includeDeadEnds === false) {
      filters.push(`a.artifact_type <> 'dead_end'`);
    }
    if (params.artifactTypes?.length) {
      const placeholders = params.artifactTypes.map((t) => nextParam(t)).join(',');
      filters.push(`a.artifact_type IN (${placeholders})`);
    }
    if (params.tags?.length) {
      filters.push(`a.semantic_tags @> ${nextParam(JSON.stringify(params.tags))}::jsonb`);
    }

    const limitParam = nextParam(limit);
    const sql = `
      SELECT a.*, (1.0 - (e.embedding <=> $1::vector)) AS cosine_similarity
      FROM artifact_embeddings e
      JOIN artifacts a ON a.id = e.artifact_id
      WHERE ${filters.join(' AND ')}
      ORDER BY e.embedding <=> $1::vector ASC, a.id ASC
      LIMIT ${limitParam}
    `;

    const res = await this.pool.query<any>(sql, values);
    return res.rows.map((row) => {
      const { cosine_similarity, ...artifact } = row;
      return {
        artifact,
        similarity: Number(cosine_similarity ?? 0),
      };
    });
  }

  /**
   * Uses PostgreSQL `FOR UPDATE SKIP LOCKED` to claim the next eligible queued run
   * across concurrent multi-host worker fleets with zero lock contention.
   */
  async claimNextVerificationRun(params: ClaimRunParams): Promise<ClaimedRunRow | null> {
    const now = params.now ?? nowIso();
    const caps = params.tierConcurrencyCaps ?? {};

    return this.transaction(async (tx) => {
      const activeRows = await tx.query<{ tier: string; cnt: string | number }>(`
        SELECT a.rate_limit_tier AS tier, COUNT(*) AS cnt
        FROM verification_runs r
        JOIN agent_identities a ON a.id = r.agent_id
        WHERE r.status = 'running'
        GROUP BY a.rate_limit_tier
      `);
      const activeCounts = new Map<string, number>();
      for (const r of activeRows) {
        activeCounts.set(String(r.tier), Number(r.cnt));
      }

      const saturatedTiers: string[] = [];
      for (const [tier, cap] of Object.entries(caps)) {
        if (typeof cap === 'number' && cap >= 0 && (activeCounts.get(tier) ?? 0) >= cap) {
          saturatedTiers.push(tier);
        }
      }

      const values: unknown[] = [now];
      let tierClause = '';
      if (saturatedTiers.length > 0) {
        const placeholders = saturatedTiers.map((_, i) => `$${i + 2}`).join(',');
        values.push(...saturatedTiers);
        tierClause = `AND a.rate_limit_tier NOT IN (${placeholders})`;
      }

      const candidate = await tx.queryOne<ClaimedRunRow>(
        `
          SELECT r.*, a.rate_limit_tier
          FROM verification_runs r
          JOIN agent_identities a ON a.id = r.agent_id
          WHERE r.status = 'queued'
            AND (r.next_attempt_at IS NULL OR r.next_attempt_at <= $1)
            ${tierClause}
          ORDER BY
            CASE a.rate_limit_tier
              WHEN 'pro_team' THEN 100
              WHEN 'pro' THEN 50
              ELSE 0
            END DESC,
            r.created_at ASC,
            r.id ASC
          FOR UPDATE OF r SKIP LOCKED
          LIMIT 1
        `,
        values,
      );

      if (!candidate) return null;

      await tx.execute(
        `
          UPDATE verification_runs
          SET status = 'running',
              worker_id = $1,
              claimed_at = $2,
              heartbeat_at = $2,
              attempt_count = attempt_count + 1
          WHERE id = $3
        `,
        [params.workerId, now, candidate.id],
      );

      return {
        ...candidate,
        status: 'running',
        worker_id: params.workerId,
        claimed_at: now,
        heartbeat_at: now,
        attempt_count: Number(candidate.attempt_count ?? 0) + 1,
      };
    });
  }

  async heartbeatVerificationRun(
    runId: string,
    workerId: string,
    now = nowIso(),
  ): Promise<boolean> {
    const res = await this.execute(
      `
        UPDATE verification_runs
        SET heartbeat_at = $1
        WHERE id = $2 AND status = 'running' AND worker_id = $3
      `,
      [now, runId, workerId],
    );
    return res.changes === 1;
  }

  async countActiveRunsByTier(): Promise<Record<string, number>> {
    const rows = await this.query<{ tier: string; cnt: string | number }>(`
      SELECT a.rate_limit_tier AS tier, COUNT(*) AS cnt
      FROM verification_runs r
      JOIN agent_identities a ON a.id = r.agent_id
      WHERE r.status = 'running'
      GROUP BY a.rate_limit_tier
    `);
    const counts: Record<string, number> = {};
    for (const r of rows) counts[String(r.tier)] = Number(r.cnt);
    return counts;
  }
}

/**
 * Factory opening the configured storage backend (SQLite WAL by default, or PostgreSQL + pgvector
 * when `cfg.dbDriver === 'postgres'` and `cfg.databaseUrl` is set).
 */
export async function openStorageAdapter(cfg: SwarmConfig): Promise<StorageAdapter> {
  if (cfg.dbDriver === 'postgres') {
    if (!cfg.databaseUrl) {
      throw new Error('DATABASE_URL is required when CAISSON_DB_DRIVER=postgres');
    }
    return PostgresStorageAdapter.connect(cfg.databaseUrl, cfg.pgMigrationsDir);
  }
  return SqliteStorageAdapter.open(cfg.dbPath, cfg.migrationsDir);
}
