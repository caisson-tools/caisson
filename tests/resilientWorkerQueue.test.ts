// tests/resilientWorkerQueue.test.ts
// Epic 3 / E3-3: Resilient Concurrent Worker Queue (SKIP LOCKED / CAS claiming,
// stalled-run heartbeat recovery, exponential backoff for transient errors, per-tier caps, WorkerPool).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { loadConfig, type SwarmConfig } from '../src/config.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { processNextRun, WorkerPool } from '../src/worker/loop.js';
import {
  computeExponentialBackoffMs,
  ResilientWorkerQueue,
} from '../src/worker/queue.js';

describe('E3-3: Resilient Concurrent Worker Queue', () => {
  let tmpDir: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  let handlers: SwarmToolHandlers;
  let cfg: SwarmConfig;
  let wsId: string;
  let stdAgent: { agentId: string; operatorId: string; rateLimitTier: string };
  let trustedAgent: { agentId: string; operatorId: string; rateLimitTier: string };

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-queue-test-'));
    db = openDatabase(path.join(tmpDir, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmpDir, 'repos'));
    handlers = new SwarmToolHandlers(db, git);
    cfg = {
      ...loadConfig(),
      dbPath: path.join(tmpDir, 'test.db'),
      gitRoot: path.join(tmpDir, 'repos'),
      blobRoot: path.join(tmpDir, 'blobs'),
      envCacheRoot: path.join(tmpDir, 'env_cache'),
    };

    const a = createAgentIdentity(db, { operatorId: 'op_std', displayName: 'Std', rateLimitTier: 'standard' });
    const b = createAgentIdentity(db, { operatorId: 'op_tr', displayName: 'Trusted', rateLimitTier: 'trusted' });
    stdAgent = { agentId: a.agentId, operatorId: 'op_std', rateLimitTier: 'standard' };
    trustedAgent = { agentId: b.agentId, operatorId: 'op_tr', rateLimitTier: 'trusted' };

    const { repoDir, commitSha } = git.initWorkspaceRepo('queue-ws', [
      { path: 'spec/n.lean', content: Buffer.from('theorem demo : True := by sorry\n') },
    ]);
    wsId = newId('ws');
    const now = nowIso();
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility, domain_pack_ref,
        merge_target, verifier_config, environment_version, environment_lock_hash,
        git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES (?, 'queue-ws', 'op_std', 'Queue WS', 'Body', 'public', 'math-lean4@v1', 'node_dir',
        '{"type":"oci_container","image":"caisson-math:v1","require_precheck":false}',
        'lean4:v4.33.1', ?, ?, ?, ?, ?)
    `).run(wsId, sha256Hex('lock-q'), repoDir, commitSha, now, now);

    db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'contributor')")
      .run(wsId, stdAgent.agentId);
    db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'contributor')")
      .run(wsId, trustedAgent.agentId);
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function createOpenNode(title: string): string {
    const id = newId('nd');
    const now = nowIso();
    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES (?, ?, 'Lemma', 'open', ?, 'Spec', 'spec/n.lean', ?, ?, ?)
    `).run(id, wsId, title, sha256Hex(title), now, now);
    return id;
  }

  async function enqueueSubmission(nodeId: string, agent: typeof stdAgent): Promise<string> {
    const claim = handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, agent);
    const sub = await handlers.submitArtifact(
      {
        node_id: nodeId,
        lease_token: claim.lease_token,
        derived_from: [],
        payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem demo : True := trivial\n' }] },
        wait_timeout_seconds: 0,
      },
      agent,
    );
    return sub.run_id;
  }

  it('computes exponential backoff with cap and bounded jitter', () => {
    expect(computeExponentialBackoffMs(1, { baseBackoffMs: 2000, maxBackoffMs: 30_000 })).toBe(2000);
    expect(computeExponentialBackoffMs(2, { baseBackoffMs: 2000, maxBackoffMs: 30_000 })).toBe(4000);
    expect(computeExponentialBackoffMs(3, { baseBackoffMs: 2000, maxBackoffMs: 30_000 })).toBe(8000);
    expect(computeExponentialBackoffMs(6, { baseBackoffMs: 2000, maxBackoffMs: 30_000 })).toBe(30_000);

    const low = computeExponentialBackoffMs(2, { baseBackoffMs: 2000, jitterRatio: 0.25, random: () => 0 });
    const high = computeExponentialBackoffMs(2, { baseBackoffMs: 2000, jitterRatio: 0.25, random: () => 1 });
    expect(low).toBe(3000);
    expect(high).toBe(5000);
  });

  it('enforces per-tier concurrency caps across multiple competing workers without double-claiming', async () => {
    const n1 = createOpenNode('Std 1');
    const n2 = createOpenNode('Std 2');
    const n3 = createOpenNode('Trusted 1');
    const r1 = await enqueueSubmission(n1, stdAgent);
    const r2 = await enqueueSubmission(n2, stdAgent);
    const r3 = await enqueueSubmission(n3, trustedAgent);

    const caps = { standard: 1, trusted: 2 };
    const w1 = new ResilientWorkerQueue(db, { workerId: 'wrk_a', tierConcurrencyCaps: caps });
    const w2 = new ResilientWorkerQueue(db, { workerId: 'wrk_b', tierConcurrencyCaps: caps });

    const c1 = await w1.claimNextRun();
    expect(c1?.id).toBe(r1);
    expect(c1?.worker_id).toBe('wrk_a');

    // Standard tier is capped at 1 -> w2 skips r2 (standard) and claims r3 (trusted)!
    const c2 = await w2.claimNextRun();
    expect(c2?.id).toBe(r3);
    expect(c2?.worker_id).toBe('wrk_b');

    // No other eligible run while standard is still at cap
    expect(await w1.claimNextRun()).toBeNull();

    const stats = await w1.getQueueStats();
    expect(stats.queuedReady).toBe(1);
    expect(stats.running).toBe(2);
    expect(stats.activeByTier).toEqual({ standard: 1, trusted: 1 });

    // Once r1 finishes, r2 becomes claimable
    db.prepare("UPDATE verification_runs SET status = 'pass' WHERE id = ?").run(r1);
    const c3 = await w1.claimNextRun();
    expect(c3?.id).toBe(r2);
  });

  it('reclaims stalled runs after heartbeat timeout, respects active heartbeats & webhooks, and fails after max_attempts', async () => {
    const nAlive = createOpenNode('Alive');
    const nStalled = createOpenNode('Stalled');
    const nWebhook = createOpenNode('Async Webhook');

    const rAlive = await enqueueSubmission(nAlive, stdAgent);
    const rStalled = await enqueueSubmission(nStalled, stdAgent);
    const rWebhook = await enqueueSubmission(nWebhook, trustedAgent);

    const t0 = '2026-11-28T02:00:00.000Z';
    const queue = new ResilientWorkerQueue(db, {
      workerId: 'wrk_1',
      stallTimeoutMs: 30_000,
      baseBackoffMs: 5_000,
      defaultMaxAttempts: 2,
      tierConcurrencyCaps: { standard: 5, trusted: 5 },
    });

    // Claim all 3 at t0
    expect((await queue.claimNextRun(t0))?.id).toBe(rAlive);
    expect((await queue.claimNextRun(t0))?.id).toBe(rStalled);
    expect((await queue.claimNextRun(t0))?.id).toBe(rWebhook);

    // rAlive sends a fresh heartbeat at t0 + 35s; rWebhook has an unexpired async callback
    const tFresh = '2026-11-28T02:00:35.000Z';
    expect(await queue.heartbeat(rAlive, tFresh)).toBe(true);
    db.prepare('UPDATE verification_runs SET callback_token_hash = ?, callback_expires_at = ? WHERE id = ?')
      .run(sha256Hex('cbk_live'), '2026-11-28T02:15:00.000Z', rWebhook);

    // At t0 + 45s (> 30s stall timeout), ONLY rStalled should be reclaimed & requeued (attempt 1 < max 2)
    const tSweep1 = '2026-11-28T02:00:45.000Z';
    const sweep1 = await queue.reclaimStalledRuns(tSweep1);
    expect(sweep1.requeued).toEqual([rStalled]);
    expect(sweep1.failed).toEqual([]);

    // rStalled has next_attempt_at = tSweep1 + 5s -> cannot be claimed at tSweep1 + 2s
    expect(await queue.claimNextRun('2026-11-28T02:00:47.000Z')).toBeNull();

    // At tSweep1 + 6s, rStalled IS claimable again as attempt 2/2
    const tRetry = '2026-11-28T02:00:51.000Z';
    const reclaimedClaim = await queue.claimNextRun(tRetry);
    expect(reclaimedClaim?.id).toBe(rStalled);
    expect(reclaimedClaim?.attempt_count).toBe(2);

    // If rStalled stalls AGAIN at attempt 2/2, reclaim terminates it as error and reverts node status
    const tSweep2 = '2026-11-28T02:01:30.000Z';
    await queue.heartbeat(rAlive, tSweep2);
    const sweep2 = await queue.reclaimStalledRuns(tSweep2);
    expect(sweep2.requeued).toEqual([]);
    expect(sweep2.failed).toEqual([rStalled]);

    const runRow = db.prepare('SELECT status, last_error FROM verification_runs WHERE id = ?').get(rStalled) as any;
    expect(runRow.status).toBe('error');
    expect(runRow.last_error).toBe('STALLED_MAX_ATTEMPTS_EXCEEDED');

    const nodeRow = db.prepare('SELECT status FROM nodes WHERE id = ?').get(nStalled) as any;
    expect(nodeRow.status).not.toBe('verifying');
  });

  it('retries transient errors with exponential backoff in processNextRun and never retries deterministic fails', async () => {
    const nTransient = createOpenNode('Transient Flake');
    const nDetFail = createOpenNode('Deterministic Fail');
    const rTransient = await enqueueSubmission(nTransient, stdAgent);
    const rDetFail = await enqueueSubmission(nDetFail, stdAgent);

    const queue = new ResilientWorkerQueue(db, {
      workerId: 'wrk_retry',
      baseBackoffMs: 4_000,
      defaultMaxAttempts: 3,
    });

    let calls = 0;
    const t0 = '2026-11-28T03:00:00.000Z';

    // Attempt 1 on rTransient returns transient non-deterministic error -> requeued with 4s backoff
    await processNextRun({
      db,
      git,
      cfg,
      queue,
      now: t0,
      runVerifier: () => {
        calls += 1;
        return {
          status: 'error',
          deterministic: false,
          score: 0,
          metrics: { transient: true },
          logs: 'Modal 503 temporary dispatch outage',
        };
      },
    });
    const afterTransient = db.prepare('SELECT status, attempt_count, next_attempt_at FROM verification_runs WHERE id = ?').get(rTransient) as any;
    expect(afterTransient.status).toBe('queued');
    expect(afterTransient.attempt_count).toBe(1);
    expect(afterTransient.next_attempt_at).toBe('2026-11-28T03:00:04.000Z');

    // Next immediate call processes rDetFail (since rTransient is backed off) and returns deterministic fail -> NO retry!
    await processNextRun({
      db,
      git,
      cfg,
      queue,
      now: '2026-11-28T03:00:01.000Z',
      runVerifier: () => ({
        status: 'fail',
        deterministic: true,
        score: 0,
        metrics: { reason: 'type_mismatch' },
        logs: 'Lean type error',
      }),
    });
    const detRow = db.prepare('SELECT status, attempt_count FROM verification_runs WHERE id = ?').get(rDetFail) as any;
    expect(detRow.status).toBe('fail');
    expect(detRow.attempt_count).toBe(1);

    // After backoff expires (+5s), rTransient runs attempt 2 and passes!
    await processNextRun({
      db,
      git,
      cfg,
      queue,
      now: '2026-11-28T03:00:05.000Z',
      runVerifier: () => {
        calls += 1;
        return {
          status: 'pass',
          deterministic: true,
          score: 1,
          metrics: { recovered: true },
          logs: 'verified on retry',
        };
      },
    });
    const passedRow = db.prepare('SELECT status, attempt_count FROM verification_runs WHERE id = ?').get(rTransient) as any;
    expect(passedRow.status).toBe('pass');
    expect(passedRow.attempt_count).toBe(2);
    expect(calls).toBe(2);
  });

  it('drains multiple queued runs via WorkerPool and shuts down cleanly', async () => {
    const n1 = createOpenNode('Pool 1');
    const n2 = createOpenNode('Pool 2');
    await enqueueSubmission(n1, trustedAgent);
    await enqueueSubmission(n2, trustedAgent);

    const pool = new WorkerPool({
      db,
      git,
      cfg,
      maxConcurrency: 2,
      runVerifier: () => ({
        status: 'pass',
        deterministic: true,
        score: 1,
        metrics: {},
        logs: 'ok',
      }),
    });

    await pool.pump();
    await pool.stop();
    expect(pool.processedCount).toBe(2);
    expect(pool.inFlightCount).toBe(0);
  });
});
