import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import { loadConfig, type SwarmConfig } from '../config.js';
import { openDatabase, sha256Hex } from '../db/sqlite.js';
import { unitsToSc } from '../economy/scLedger.js';
import { settleWorkspaceSwarmCredits } from '../economy/scMinting.js';
import { BareGitStore, DEFAULT_PROTECTED_PREFIXES } from '../storage/gitStore.js';
import { finalizeVerificationRun } from './finalize.js';
import { prepareOciInputDir } from './prepareInput.js';
import { ResilientWorkerQueue, type WorkerQueueConfig } from './queue.js';
import { runOciVerifier } from './sandbox.js';
import {
  buildGitHubDispatchUrl,
  dispatchByovWebhook,
  isGitHubDispatchUrl,
  type WebhookDispatchMode,
} from './webhook.js';

export interface ProcessNextRunDeps {
  db: Database.Database;
  git: BareGitStore;
  cfg: SwarmConfig;
  runVerifier?: typeof runOciVerifier;
  queue?: ResilientWorkerQueue;
  /** Disable transient error retry (useful when callers want immediate terminal error on attempt 1). */
  disableRetry?: boolean;
  /** Optional deterministic timestamp override for testing. */
  now?: string;
}

export async function processNextRun(deps: ProcessNextRunDeps): Promise<boolean> {
  const { db, git, cfg } = deps;
  const execVerifier = deps.runVerifier ?? runOciVerifier;
  const queue =
    deps.queue ??
    new ResilientWorkerQueue(db, {
      // Single-shot processNextRun calls default to immediate finality unless a persistent queue is provided
      defaultMaxAttempts: deps.disableRetry ? 1 : undefined,
    });

  const run = await queue.claimNextRun(deps.now);
  if (!run) return false;

  const stopHeartbeat = queue.startHeartbeatLoop(run.id);
  const t0 = Date.now();

  try {
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(run.workspace_id) as any;
    const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(run.node_id) as any;
    const verifierCfg = JSON.parse(ws.verifier_config);
    const payloadMeta = JSON.parse(run.payload_meta || '{}');
    const baseSha = run.base_git_sha ?? ws.git_head_sha;

    if (verifierCfg.type === 'webhook') {
      const webhookUrl =
        typeof verifierCfg.webhook_url === 'string' && verifierCfg.webhook_url.trim().length > 0
          ? verifierCfg.webhook_url.trim()
          : typeof verifierCfg.github_repo === 'string' && verifierCfg.github_repo.trim().length > 0
            ? buildGitHubDispatchUrl(verifierCfg.github_repo)
            : '';

      const webhookMode: WebhookDispatchMode =
        verifierCfg.webhook_mode === 'github_repository_dispatch' ||
        verifierCfg.webhook_mode === 'generic'
          ? verifierCfg.webhook_mode
          : verifierCfg.github_repo || isGitHubDispatchUrl(webhookUrl)
            ? 'github_repository_dispatch'
            : 'generic';

      const callbackTtlMs =
        webhookMode === 'github_repository_dispatch' ? 30 * 60_000 : 15 * 60_000;
      const callbackToken = `cbk_${crypto.randomBytes(24).toString('hex')}`;
      const callbackExpires = new Date(Date.now() + callbackTtlMs).toISOString();
      db.prepare(`UPDATE verification_runs SET callback_token_hash = ?, callback_expires_at = ? WHERE id = ?`).run(
        sha256Hex(callbackToken),
        callbackExpires,
        run.id,
      );

      const files = git.readAttemptFiles(ws.git_repo_uri, run.submission_git_ref);
      const submissionSha256 = sha256Hex(files.map((f) => `${f.path}:${sha256Hex(f.content)}`).join('|'));
      const extraProtected = Array.isArray(verifierCfg.protected_paths)
        ? verifierCfg.protected_paths.map(String)
        : [];
      const protectedPaths = Array.from(new Set([...DEFAULT_PROTECTED_PREFIXES, ...extraProtected]));
      const bundleBaseUrl = `${cfg.publicBaseUrl}/v1/runs/${run.id}/bundle`;

      const outcome = await dispatchByovWebhook({
        webhookUrl,
        webhookSecret: verifierCfg.github_token ?? verifierCfg.webhook_secret ?? '',
        runId: run.id,
        allowInsecure: cfg.allowInsecureWebhooks,
        mode: webhookMode,
        eventType: typeof verifierCfg.github_event_type === 'string' ? verifierCfg.github_event_type : undefined,
        protectedPaths,
        payload: {
          run_id: run.id,
          workspace_id: ws.id,
          node_id: node.id,
          node_type: node.type,
          merge_target: ws.merge_target,
          base_git_sha: baseSha,
          bundle_url: `${bundleBaseUrl}?format=tar.gz`,
          submission_bundle_url: bundleBaseUrl,
          submission_sha256: submissionSha256,
          target_spec_sha256: node.spec_hash,
          protected_paths: protectedPaths,
          test_command: typeof verifierCfg.test_command === 'string' ? verifierCfg.test_command : undefined,
          precheck_proof: run.precheck_proof ? JSON.parse(run.precheck_proof) : null,
          callback_url: `${cfg.publicBaseUrl}/v1/verifications/${run.id}/callback`,
          callback_token: callbackToken,
        },
      });

      if (outcome.mode === 'sync') {
        if (!deps.disableRetry && deps.queue) {
          const retry = await queue.maybeRequeueTransientError(run, outcome.result, deps.now);
          if (retry.retried) return true;
        }
        const fin = finalizeVerificationRun({
          db,
          git,
          runId: run.id,
          result: outcome.result,
          computeMs: Date.now() - t0,
          webBaseUrl: process.env.CAISSON_WEB_BASE_URL ?? cfg.publicBaseUrl,
        });
        if (fin.prSyncPromise) {
          await fin.prSyncPromise;
        }
      }
      return true;
    }

    // Default: oci_container (Docker/gVisor, Modal, or Firecracker microVM via executionAdapter)
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), `caisson-run-${run.id}-`));
    const inputDir = path.join(workDir, 'input');
    const outputDir = path.join(workDir, 'output');
    fs.mkdirSync(inputDir, { recursive: true });
    fs.mkdirSync(outputDir, { recursive: true });
    // The sandbox runs under a separate UID and needs to create its result file.
    fs.chmodSync(outputDir, 0o733);

    try {
      const prepared = prepareOciInputDir({
        db,
        git,
        inputDir,
        ws,
        node,
        run,
        verifierCfg,
        payloadMeta,
        baseSha,
      });

      if (!prepared.ok) {
        finalizeVerificationRun({ db, git, runId: run.id, result: prepared.errorResult, computeMs: Date.now() - t0 });
        return true;
      }

      const envCacheDir = path.join(cfg.envCacheRoot, ws.environment_lock_hash);
      const inferredVerifierKind =
        typeof verifierCfg.verifier_kind === 'string' && verifierCfg.verifier_kind.trim()
          ? verifierCfg.verifier_kind.trim()
          : ws.domain_pack_ref === 'foundry-evm@v1'
            ? 'foundry-evm'
            : undefined;
      const result = execVerifier({
        imageRef: verifierCfg.image,
        inputDir,
        outputDir,
        envCacheDir,
        timeoutSec: verifierCfg.timeout_seconds ?? 120,
        ociRuntime: cfg.ociRuntime,
        allowTmpExec: verifierCfg.allow_tmp_exec,
        verifierKind: inferredVerifierKind,
      });

      // Retry transient non-deterministic errors with exponential backoff when queue retries are enabled
      if (!deps.disableRetry && deps.queue) {
        const retry = await queue.maybeRequeueTransientError(run, result, deps.now);
        if (retry.retried) {
          return true;
        }
      }

      finalizeVerificationRun({ db, git, runId: run.id, result, computeMs: Date.now() - t0 });
    } finally {
      fs.rmSync(workDir, { recursive: true, force: true });
    }

    return true;
  } finally {
    stopHeartbeat();
  }
}

export interface WorkerPoolOptions {
  db: Database.Database;
  git: BareGitStore;
  cfg: SwarmConfig;
  maxConcurrency?: number;
  pollIntervalMs?: number;
  reclaimIntervalMs?: number;
  scSettleIntervalMs?: number;
  queueConfig?: WorkerQueueConfig;
  runVerifier?: typeof runOciVerifier;
}

/**
 * U1-2: Idempotently settles newly accrued Swarm Credits across all eligible public workspaces.
 * Private or zero-sum workspaces are skipped strictly by SQL filter and ledger policy.
 */
export function settleEligiblePublicWorkspaces(
  db: Database.Database,
  now?: string,
): { workspaces_checked: number; total_newly_minted_sc: number; total_newly_minted_units: number } {
  const rows = db
    .prepare(
      `SELECT id FROM workspaces WHERE visibility = 'public' AND sc_minting_policy IN ('audited_public', 'sponsored_public') ORDER BY id ASC`,
    )
    .all() as Array<{ id: string }>;

  let totalUnits = 0;
  for (const row of rows) {
    try {
      const res = settleWorkspaceSwarmCredits(db, row.id, { now });
      totalUnits += res.total_newly_minted_units;
    } catch {
      // Fail-soft per workspace so one bad row never blocks periodic worker ticks
    }
  }
  return {
    workspaces_checked: rows.length,
    total_newly_minted_units: totalUnits,
    total_newly_minted_sc: unitsToSc(totalUnits),
  };
}

/**
 * Multi-slot resilient worker pool supporting concurrent run execution,
 * periodic stalled-run heartbeat recovery, periodic idempotent SC settlement,
 * and graceful shutdown (E3-3, U1-2).
 */
export class WorkerPool {
  readonly queue: ResilientWorkerQueue;
  readonly maxConcurrency: number;
  private readonly pollIntervalMs: number;
  private readonly reclaimIntervalMs: number;
  private readonly scSettleIntervalMs: number;
  private readonly deps: WorkerPoolOptions;
  private running = false;
  private inFlight = 0;
  private activePromises = new Set<Promise<void>>();
  private pollTimer: NodeJS.Timeout | null = null;
  private reclaimTimer: NodeJS.Timeout | null = null;
  private scSettleTimer: NodeJS.Timeout | null = null;

  processedCount = 0;
  reclaimedRequeuedCount = 0;
  reclaimedFailedCount = 0;
  settledScUnitsCount = 0;

  constructor(opts: WorkerPoolOptions) {
    this.deps = opts;
    this.maxConcurrency = Math.max(1, opts.maxConcurrency ?? opts.cfg.workerConcurrency ?? 2);
    this.pollIntervalMs = Math.max(50, opts.pollIntervalMs ?? 500);
    this.reclaimIntervalMs = Math.max(1_000, opts.reclaimIntervalMs ?? 15_000);
    this.scSettleIntervalMs = Math.max(1_000, opts.scSettleIntervalMs ?? 60_000);
    this.queue = new ResilientWorkerQueue(opts.db, opts.queueConfig);
  }

  get inFlightCount(): number {
    return this.inFlight;
  }

  /** Fills available concurrency slots up to `maxConcurrency`. */
  async pump(): Promise<number> {
    let started = 0;
    while (this.inFlight < this.maxConcurrency) {
      this.inFlight += 1;
      let didWork = false;
      const task = processNextRun({
        db: this.deps.db,
        git: this.deps.git,
        cfg: this.deps.cfg,
        runVerifier: this.deps.runVerifier,
        queue: this.queue,
      })
        .then((worked) => {
          didWork = worked;
          if (worked) this.processedCount += 1;
        })
        .catch((err) => {
          console.error(`[caisson-worker:${this.queue.workerId}] slot error:`, err);
        })
        .finally(() => {
          this.inFlight -= 1;
          this.activePromises.delete(task);
        });

      this.activePromises.add(task);
      // Allow synchronous claim phase to run so we break cleanly when queue is empty
      await Promise.resolve();
      if (!didWork && this.inFlight === 0) {
        break;
      }
      started += 1;
      if (started >= this.maxConcurrency) break;
    }
    return started;
  }

  async runReclaimSweep(now?: string): Promise<{ requeued: string[]; failed: string[] }> {
    const res = await this.queue.reclaimStalledRuns(now);
    this.reclaimedRequeuedCount += res.requeued.length;
    this.reclaimedFailedCount += res.failed.length;
    return res;
  }

  runSwarmCreditSettlementSweep(now?: string): {
    workspaces_checked: number;
    total_newly_minted_sc: number;
    total_newly_minted_units: number;
  } {
    const res = settleEligiblePublicWorkspaces(this.deps.db, now);
    this.settledScUnitsCount += res.total_newly_minted_units;
    return res;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.pollTimer = setInterval(() => {
      if (!this.running) return;
      void this.pump();
    }, this.pollIntervalMs);
    this.reclaimTimer = setInterval(() => {
      if (!this.running) return;
      void this.runReclaimSweep().catch((err) => {
        console.error(`[caisson-worker:${this.queue.workerId}] reclaim error:`, err);
      });
    }, this.reclaimIntervalMs);
    this.scSettleTimer = setInterval(() => {
      if (!this.running) return;
      try {
        this.runSwarmCreditSettlementSweep();
      } catch (err) {
        console.error(`[caisson-worker:${this.queue.workerId}] sc settlement error:`, err);
      }
    }, this.scSettleIntervalMs);
  }

  async stop(): Promise<void> {
    this.running = false;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.reclaimTimer) {
      clearInterval(this.reclaimTimer);
      this.reclaimTimer = null;
    }
    if (this.scSettleTimer) {
      clearInterval(this.scSettleTimer);
      this.scSettleTimer = null;
    }
    await Promise.allSettled(Array.from(this.activePromises));
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  const cfg = loadConfig();
  const db = openDatabase(cfg.dbPath, cfg.migrationsDir);
  const git = new BareGitStore(cfg.gitRoot);
  const pool = new WorkerPool({ db, git, cfg, maxConcurrency: cfg.workerConcurrency });

  console.log(
    `[caisson-worker] started pool worker=${pool.queue.workerId} concurrency=${pool.maxConcurrency} backend=${cfg.sandboxBackend}`,
  );
  pool.start();

  const shutdown = async (signal: string) => {
    console.log(`[caisson-worker] received ${signal}, draining in-flight runs...`);
    await pool.stop();
    db.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}
