// src/worker/queue.ts
// Resilient Concurrent Worker Queue (Epic 3 / E3-3):
//   - Multi-worker SKIP LOCKED job claiming (Postgres) / BEGIN IMMEDIATE CAS (SQLite)
//   - Per-tier concurrency caps (`standard`, `pro`, `trusted`, `internal`)
//   - Stalled-run heartbeat monitoring & automatic recovery
//   - Exponential backoff scheduling for transient (non-deterministic) `error`s

import type Database from 'better-sqlite3';
import crypto from 'node:crypto';
import os from 'node:os';
import {
  SqliteStorageAdapter,
  type ClaimedRunRow,
  type StorageAdapter,
} from '../db/adapter.js';
import { nowIso } from '../db/sqlite.js';
import type { VerifierResult } from '../types/schemas.js';

export const DEFAULT_TIER_CONCURRENCY_CAPS: Readonly<Record<string, number>> = {
  standard: 2,
  pro: 6,
  pro_team: 12,
  trusted: 8,
  internal: 16,
};

export interface BackoffOptions {
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterRatio?: number;
  random?: () => number;
}

export interface WorkerQueueConfig {
  workerId?: string;
  stallTimeoutMs?: number;
  heartbeatIntervalMs?: number;
  defaultMaxAttempts?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterRatio?: number;
  tierConcurrencyCaps?: Record<string, number>;
}

export interface ReclaimStalledResult {
  requeued: string[];
  failed: string[];
}

export interface TransientRetryDecision {
  retried: boolean;
  nextAttemptAt?: string;
  backoffMs?: number;
  attemptCount: number;
  maxAttempts: number;
}

export interface QueueStats {
  queuedReady: number;
  queuedDelayed: number;
  running: number;
  stalled: number;
  activeByTier: Record<string, number>;
}

export function generateWorkerId(prefix = 'wrk'): string {
  const host = os
    .hostname()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '')
    .slice(0, 16);
  const rand = crypto.randomBytes(4).toString('hex');
  return `${prefix}_${host || 'node'}_${process.pid}_${rand}`;
}

/**
 * Computes exponential backoff delay: `min(maxBackoffMs, baseBackoffMs * 2^(attempt - 1))`
 * with optional symmetric jitter `±jitterRatio`.
 */
export function computeExponentialBackoffMs(
  attempt: number,
  opts: BackoffOptions = {},
): number {
  const base = Math.max(100, opts.baseBackoffMs ?? 2_000);
  const max = Math.max(base, opts.maxBackoffMs ?? 120_000);
  const exp = Math.max(0, Math.floor(attempt) - 1);
  const raw = Math.min(max, base * 2 ** exp);
  const jitterRatio = Math.max(0, Math.min(0.5, opts.jitterRatio ?? 0));
  if (jitterRatio === 0) return Math.round(raw);
  const rnd = (opts.random ?? Math.random)();
  const factor = 1 + (rnd * 2 - 1) * jitterRatio;
  return Math.max(100, Math.round(raw * factor));
}

export function parseTierCapsFromEnv(env: NodeJS.ProcessEnv = process.env): Record<string, number> {
  const caps: Record<string, number> = { ...DEFAULT_TIER_CONCURRENCY_CAPS };
  const raw = env.CAISSON_TIER_CONCURRENCY_CAPS?.trim();
  if (!raw) return caps;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      for (const [tier, val] of Object.entries(parsed)) {
        const n = Number(val);
        if (Number.isInteger(n) && n >= 0) caps[tier] = n;
      }
    }
  } catch {
    // Support compact `standard=2,trusted=8` syntax too
    for (const part of raw.split(',')) {
      const [tier, val] = part.split('=').map((s) => s.trim());
      const n = Number(val);
      if (tier && Number.isInteger(n) && n >= 0) caps[tier] = n;
    }
  }
  return caps;
}

function isStorageAdapter(dbOrAdapter: Database.Database | StorageAdapter): dbOrAdapter is StorageAdapter {
  return typeof (dbOrAdapter as StorageAdapter).claimNextVerificationRun === 'function';
}

/**
 * Multi-worker verification queue coordinator backed by `StorageAdapter` (SQLite WAL or PostgreSQL).
 */
export class ResilientWorkerQueue {
  readonly workerId: string;
  readonly stallTimeoutMs: number;
  readonly heartbeatIntervalMs: number;
  readonly defaultMaxAttempts: number;
  private readonly explicitMaxAttempts?: number;
  readonly baseBackoffMs: number;
  readonly maxBackoffMs: number;
  readonly jitterRatio: number;
  readonly tierConcurrencyCaps: Record<string, number>;
  readonly adapter: StorageAdapter;

  constructor(
    dbOrAdapter: Database.Database | StorageAdapter,
    cfg: WorkerQueueConfig = {},
  ) {
    this.adapter = isStorageAdapter(dbOrAdapter)
      ? dbOrAdapter
      : new SqliteStorageAdapter(dbOrAdapter);
    this.workerId = cfg.workerId ?? generateWorkerId();
    this.stallTimeoutMs = cfg.stallTimeoutMs ?? Number(process.env.CAISSON_STALL_TIMEOUT_MS ?? 60_000);
    this.heartbeatIntervalMs =
      cfg.heartbeatIntervalMs ?? Number(process.env.CAISSON_HEARTBEAT_INTERVAL_MS ?? 15_000);
    this.defaultMaxAttempts = cfg.defaultMaxAttempts ?? Number(process.env.CAISSON_RUN_MAX_ATTEMPTS ?? 3);
    this.explicitMaxAttempts = cfg.defaultMaxAttempts;
    this.baseBackoffMs = cfg.baseBackoffMs ?? Number(process.env.CAISSON_RETRY_BASE_MS ?? 2_000);
    this.maxBackoffMs = cfg.maxBackoffMs ?? Number(process.env.CAISSON_RETRY_MAX_MS ?? 120_000);
    this.jitterRatio = cfg.jitterRatio ?? 0;
    this.tierConcurrencyCaps = cfg.tierConcurrencyCaps ?? parseTierCapsFromEnv();
  }

  /** Atomically claims the next eligible queued run honoring `next_attempt_at` and per-tier concurrency caps. */
  async claimNextRun(now?: string): Promise<ClaimedRunRow | null> {
    return this.adapter.claimNextVerificationRun({
      workerId: this.workerId,
      now: now ?? nowIso(),
      tierConcurrencyCaps: this.tierConcurrencyCaps,
    });
  }

  /** Renews `heartbeat_at` on an in-flight run owned by this worker. */
  async heartbeat(runId: string, now?: string): Promise<boolean> {
    return this.adapter.heartbeatVerificationRun(runId, this.workerId, now ?? nowIso());
  }

  /**
   * Starts a periodic background heartbeat timer for an active run and returns a `stop()` disposer.
   */
  startHeartbeatLoop(runId: string): () => void {
    const interval = Math.max(250, this.heartbeatIntervalMs);
    const timer = setInterval(() => {
      void this.heartbeat(runId).catch(() => {});
    }, interval);
    if (typeof timer.unref === 'function') timer.unref();
    return () => clearInterval(timer);
  }

  /**
   * Evaluates whether a verification `error` is transient and retryable.
   * Deterministic failures (`fail`) or deterministic errors are NEVER retried.
   * When retryable, requeues the run with exponential backoff (`next_attempt_at`).
   */
  async maybeRequeueTransientError(
    run: Pick<ClaimedRunRow, 'id' | 'attempt_count' | 'max_attempts'>,
    result: VerifierResult,
    now?: string,
  ): Promise<TransientRetryDecision> {
    const attemptCount = Math.max(1, Number(run.attempt_count ?? 1));
    const maxAttempts = Math.max(
      1,
      this.explicitMaxAttempts ?? Number(run.max_attempts ?? this.defaultMaxAttempts),
    );

    const isTransient = result.status === 'error' && result.deterministic !== true;
    if (!isTransient || attemptCount >= maxAttempts) {
      return { retried: false, attemptCount, maxAttempts };
    }

    const nowMs = now ? Date.parse(now) : Date.now();
    const backoffMs = computeExponentialBackoffMs(attemptCount, {
      baseBackoffMs: this.baseBackoffMs,
      maxBackoffMs: this.maxBackoffMs,
      jitterRatio: this.jitterRatio,
    });
    const nextAttemptAt = new Date(nowMs + backoffMs).toISOString();
    const errSnippet = String(result.logs ?? 'Transient verifier error').slice(0, 1000);

    const upd = await this.adapter.execute(
      `
        UPDATE verification_runs
        SET status = 'queued',
            worker_id = NULL,
            heartbeat_at = NULL,
            next_attempt_at = ?,
            last_error = ?
        WHERE id = ? AND status = 'running'
      `,
      [nextAttemptAt, errSnippet, run.id],
    );

    if (upd.changes === 0) {
      return { retried: false, attemptCount, maxAttempts };
    }

    return {
      retried: true,
      nextAttemptAt,
      backoffMs,
      attemptCount,
      maxAttempts,
    };
  }

  /**
   * Scans `running` verification runs whose heartbeat has expired beyond `stallTimeoutMs`
   * (excluding active async BYOV webhooks with an unexpired callback token).
   * Re-queues runs with remaining attempts (with exponential backoff) and terminates exhausted runs.
   */
  async reclaimStalledRuns(now?: string): Promise<ReclaimStalledResult> {
    const nowStr = now ?? nowIso();
    const nowMs = Date.parse(nowStr);
    const cutoffIso = new Date(nowMs - this.stallTimeoutMs).toISOString();

    const requeued: string[] = [];
    const failed: string[] = [];

    await this.adapter.transaction(async (tx) => {
      const stalled = await tx.query<any>(
        `
          SELECT r.id, r.node_id, r.worker_id, r.attempt_count, r.max_attempts,
                 r.heartbeat_at, r.claimed_at, r.created_at,
                 r.callback_token_hash, r.callback_expires_at
          FROM verification_runs r
          WHERE r.status = 'running'
            AND COALESCE(r.heartbeat_at, r.claimed_at, r.created_at) < ?
            AND (
              r.callback_token_hash IS NULL
              OR r.callback_expires_at IS NULL
              OR r.callback_expires_at < ?
            )
          ORDER BY COALESCE(r.heartbeat_at, r.claimed_at, r.created_at) ASC
        `,
        [cutoffIso, nowStr],
      );

      for (const run of stalled) {
        const attemptCount = Math.max(1, Number(run.attempt_count ?? 1));
        const maxAttempts = Math.max(
          1,
          this.explicitMaxAttempts ?? Number(run.max_attempts ?? this.defaultMaxAttempts),
        );

        if (attemptCount < maxAttempts) {
          const backoffMs = computeExponentialBackoffMs(attemptCount, {
            baseBackoffMs: this.baseBackoffMs,
            maxBackoffMs: this.maxBackoffMs,
            jitterRatio: this.jitterRatio,
          });
          const nextAttemptAt = new Date(nowMs + backoffMs).toISOString();
          const res = await tx.execute(
            `
              UPDATE verification_runs
              SET status = 'queued',
                  worker_id = NULL,
                  heartbeat_at = NULL,
                  next_attempt_at = ?,
                  last_error = ?
              WHERE id = ? AND status = 'running'
            `,
            [
              nextAttemptAt,
              `STALLED_HEARTBEAT_RECLAIMED (prev worker=${run.worker_id ?? 'unknown'}, attempt=${attemptCount}/${maxAttempts})`,
              run.id,
            ],
          );
          if (res.changes === 1) {
            requeued.push(String(run.id));
          }
        } else {
          const terminalResult: VerifierResult = {
            status: 'error',
            deterministic: false,
            score: 0,
            metrics: {
              stalled_reclaimed: true,
              attempts: attemptCount,
              max_attempts: maxAttempts,
              last_worker_id: run.worker_id ?? null,
            },
            logs: `Verification run stalled without heartbeat after ${attemptCount}/${maxAttempts} attempts and was terminated.`,
          };
          const res = await tx.execute(
            `
              UPDATE verification_runs
              SET status = 'error',
                  worker_id = NULL,
                  verifier_result = ?,
                  last_error = 'STALLED_MAX_ATTEMPTS_EXCEEDED',
                  completed_at = ?,
                  callback_token_hash = NULL
              WHERE id = ? AND status = 'running'
            `,
            [JSON.stringify(terminalResult), nowStr, run.id],
          );
          if (res.changes === 1) {
            failed.push(String(run.id));
            const node = await tx.queryOne<any>(
              'SELECT id, claim_agent_id, claim_expires_at FROM nodes WHERE id = ?',
              [run.node_id],
            );
            if (node) {
              const revertStatus =
                node.claim_agent_id && node.claim_expires_at && String(node.claim_expires_at) > nowStr
                  ? 'claimed'
                  : 'open';
              await tx.execute(
                `UPDATE nodes SET status = ?, verifier_result = ?, updated_at = ? WHERE id = ? AND status = 'verifying'`,
                [revertStatus, JSON.stringify(terminalResult), nowStr, run.node_id],
              );
            }
          }
        }
      }
    });

    return { requeued, failed };
  }

  /** Returns live queue depth, delayed retry count, stalled count, and per-tier active concurrency. */
  async getQueueStats(now?: string): Promise<QueueStats> {
    const nowStr = now ?? nowIso();
    const cutoffIso = new Date(Date.parse(nowStr) - this.stallTimeoutMs).toISOString();

    const row = await this.adapter.queryOne<any>(
      `
        SELECT
          SUM(CASE WHEN status = 'queued' AND (next_attempt_at IS NULL OR next_attempt_at <= ?) THEN 1 ELSE 0 END) AS queued_ready,
          SUM(CASE WHEN status = 'queued' AND next_attempt_at > ? THEN 1 ELSE 0 END) AS queued_delayed,
          SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running,
          SUM(CASE WHEN status = 'running' AND COALESCE(heartbeat_at, claimed_at, created_at) < ? THEN 1 ELSE 0 END) AS stalled
        FROM verification_runs
      `,
      [nowStr, nowStr, cutoffIso],
    );

    const activeByTier = await this.adapter.countActiveRunsByTier();

    return {
      queuedReady: Number(row?.queued_ready ?? 0),
      queuedDelayed: Number(row?.queued_delayed ?? 0),
      running: Number(row?.running ?? 0),
      stalled: Number(row?.stalled ?? 0),
      activeByTier,
    };
  }
}
