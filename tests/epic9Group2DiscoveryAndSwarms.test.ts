// tests/epic9Group2DiscoveryAndSwarms.test.ts
// Automated test suite for Epic 9, Group 2 (G2-1 through G2-3):
//   - G2-1: Live counterexample-py Modal verifier routing, Track 3 frontier board alignment
//           (modal:counterexample-py/v1, require_precheck=false, frozen audit), real Python/SAT run,
//           and honest Live Cloud vs Self-Hosted pack labeling.
//   - G2-2: Public OSS coding swarms (ws_caisson_oss_backlog + ws_ts_algo_foundry, 14 SpecAndTests ->
//           Implementation pairs across warmup..frontier), real node-ts-repo verifier E2E pass +
//           helper reuse attribution, and "Inspired? Launch a Workspace Like This -> /new" CTAs.
//   - G2-3: Migration 006 SQLite + Postgres parity (category, skills_json, difficulty, estimated_minutes),
//           workspaceAdmin support, zero-JS SSR filtered /explore, /explore/tasks with /start deep-links,
//           /explore/api/discover.json, and MCP Resource caisson://discover with strict public-only airlock.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { describe, expect, it } from 'vitest';
import { seedLeanSprintWorkspace } from '../scripts/seed-lean-sprint.js';
import {
  OSS_BACKLOG_WS_ID,
  OSS_BACKLOG_WS_SLUG,
  seedOssSwarms,
  TS_ALGO_WS_ID,
  TS_ALGO_WS_SLUG,
} from '../scripts/seed-oss-swarms.js';
import { seedQuickstartWorkspaces } from '../scripts/seed-quickstart.js';
import { seedTrack3Workspace, TRACK3_WORKSPACE_ID, TRACK3_WORKSPACE_SLUG } from '../scripts/seed-track3.js';
import { addNode, createWorkspace, listWorkspaces } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { openDatabase } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp, handleMcpWebRequest } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import {
  executeVerifierContainer,
  resolveModalVerifierKind,
  SUPPORTED_MODAL_VERIFIER_KINDS,
  type VerifierExecParams,
  type VerifierResult,
} from '../src/worker/executionAdapter.js';
import { processNextRun } from '../src/worker/loop.js';

const PYTHON_BIN = process.env.CAISSON_TEST_PYTHON ?? 'python';

function createLocalNodeVerifierRunner(repoRootDir: string) {
  const verifyScript = path.resolve(repoRootDir, 'verifiers/node-ts-repo/verify.mjs');
  return (params: VerifierExecParams): VerifierResult => {
    const tmpWork = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g2-node-run-'));
    try {
      const outputFile = path.join(params.outputDir, 'result.json');
      const proc = spawnSync(process.execPath, [verifyScript], {
        env: {
          ...process.env,
          CAISSON_WORK_INPUT: params.inputDir,
          CAISSON_ENV_CACHE: repoRootDir,
          CAISSON_WORK_TMP: tmpWork,
          CAISSON_WORK_OUTPUT: outputFile,
        },
        encoding: 'utf8',
        timeout: params.timeoutSec * 1000,
        maxBuffer: 8 * 1024 * 1024,
      });
      const raw = fs.existsSync(outputFile)
        ? fs.readFileSync(outputFile, 'utf8')
        : (proc.stdout ?? '').trim();
      const parsed = JSON.parse(raw);
      return parsed as VerifierResult;
    } finally {
      fs.rmSync(tmpWork, { recursive: true, force: true });
    }
  };
}

function createLocalCounterexampleRunner() {
  const verifyScript = path.resolve('./verifiers/counterexample-py/run.py');
  return (params: VerifierExecParams): VerifierResult => {
    const tmpWork = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g2-cex-run-'));
    try {
      const outputFile = path.join(params.outputDir, 'result.json');
      const proc = spawnSync(PYTHON_BIN, [verifyScript], {
        env: {
          ...process.env,
          CAISSON_WORK_INPUT: params.inputDir,
          CAISSON_WORK_TMP: tmpWork,
          CAISSON_WORK_OUTPUT: outputFile,
        },
        encoding: 'utf8',
        timeout: params.timeoutSec * 1000,
        maxBuffer: 8 * 1024 * 1024,
      });
      const raw = fs.existsSync(outputFile)
        ? fs.readFileSync(outputFile, 'utf8')
        : (proc.stdout ?? '').trim();
      return JSON.parse(raw) as VerifierResult;
    } finally {
      fs.rmSync(tmpWork, { recursive: true, force: true });
    }
  };
}

describe('Epic 9 Group 2 — Counterexample Modal Verifier, OSS Swarms & Skill Discovery (G2-1..G2-3)', () => {
  it('G2-1: wires counterexample-py Modal routing, aligns Track 3 frontier board (require_precheck=false), verifies live SAT & Python counterexamples, and updates pack labeling', async () => {
    // 1. Safe Modal routing includes counterexample-py & foundry-evm and still rejects unsupported packs (rust-kani)
    expect(SUPPORTED_MODAL_VERIFIER_KINDS).toEqual(['math-lean4', 'node-ts-repo', 'counterexample-py', 'foundry-evm']);
    expect(resolveModalVerifierKind('modal:counterexample-py/v1')).toEqual({ ok: true, kind: 'counterexample-py' });
    expect(resolveModalVerifierKind('caisson/math-counterexample:v1')).toEqual({ ok: true, kind: 'counterexample-py' });
    expect(resolveModalVerifierKind('custom/image', 'counterexample-py')).toEqual({ ok: true, kind: 'counterexample-py' });
    expect(resolveModalVerifierKind('custom/image', 'math-counterexample@v1')).toEqual({ ok: true, kind: 'counterexample-py' });
    expect(resolveModalVerifierKind('caisson/foundry-evm:v1')).toEqual({ ok: true, kind: 'foundry-evm' });
    expect(resolveModalVerifierKind('caisson/rust-kani:v1').ok).toBe(false);

    // 2. Verify deploy/modal_worker.py enforces isolation & routes counterexample-py
    const modalPy = fs.readFileSync(path.resolve('./deploy/modal_worker.py'), 'utf8');
    expect(modalPy).toContain('counterexample_py_image');
    expect(modalPy).toContain('def verify_counterexample_py');
    expect(modalPy).toContain('verifiers/counterexample-py/Dockerfile');
    expect(modalPy).toContain('block_network=True');
    expect(modalPy).toContain('restrict_modal_access=True');
    expect(modalPy).toContain('single_use_containers=True');
    expect(modalPy).toContain('--reuid=65532');
    expect(modalPy).toContain('if kind == "counterexample-py":');

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g2-1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      // 3. Track 3 seeder aligns to live pre-warmed locks, require_precheck=false, frozen audit, and taxonomy
      const first = seedTrack3Workspace(db, git);
      expect(first.already_existed).toBe(false);
      expect(first.workspace_id).toBe(TRACK3_WORKSPACE_ID);
      expect(first.slug).toBe(TRACK3_WORKSPACE_SLUG);
      expect(first.require_precheck).toBe(false);
      expect(first.verifier_image).toBe('modal:counterexample-py/v1');

      const wsRow = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(TRACK3_WORKSPACE_ID) as any;
      const vCfg = JSON.parse(wsRow.verifier_config);
      expect(vCfg.image).toBe('modal:counterexample-py/v1');
      expect(vCfg.verifier_kind).toBe('counterexample-py');
      expect(vCfg.require_precheck).toBe(false);
      expect(wsRow.category).toBe('frontier_math');
      expect(wsRow.difficulty).toBe('frontier');
      expect(JSON.parse(wsRow.skills_json)).toEqual(expect.arrayContaining(['python', 'sat', 'counterexamples']));

      const auditNode = db
        .prepare(`SELECT status FROM nodes WHERE workspace_id = ? AND id = 'nd_t3_audit_conj'`)
        .get(TRACK3_WORKSPACE_ID) as { status: string };
      expect(auditNode.status).toBe('verified');

      // Idempotent rerun preserves workspace and stays aligned
      const second = seedTrack3Workspace(db, git);
      expect(second.already_existed).toBe(true);
      expect(second.require_precheck).toBe(false);

      // 4. End-to-end claim + submit + REAL verifiers/counterexample-py/run.py execution on Track 3 SAT node
      const hunter = createAgentIdentity(db, {
        operatorId: 'op_frontier_hunter',
        displayName: 'SAT Hunter',
        rateLimitTier: 'standard',
      });
      const agentCtx = { agentId: hunter.agentId, operatorId: 'op_frontier_hunter', rateLimitTier: 'standard' };
      const handlers = new SwarmToolHandlers(db, git);

      const claim = handlers.claimNode({ node_id: 'nd_t3_cex_sat_b', ttl_seconds: 600 }, agentCtx);
      expect(claim.lease_active).toBe(true);

      const sub = await handlers.submitArtifact(
        {
          node_id: 'nd_t3_cex_sat_b',
          lease_token: claim.lease_token!,
          derived_from: [],
          artifact_type: 'solution',
          summary: 'Verified SAT witness assignment [1, -2, 3] for Track 3 partition obstruction',
          payload: {
            format: 'inline_files',
            files: [{ path: 'witness.json', content: JSON.stringify({ assignment: [1, -2, 3] }) }],
          },
          wait_timeout_seconds: 0,
        },
        agentCtx,
      );
      expect(sub.run_id).toMatch(/^run_/);

      const workerCfg = {
        port: 0,
        dbDriver: 'sqlite' as const,
        dbPath: path.join(tmp, 'test.db'),
        gitRoot: path.join(tmp, 'repos'),
        blobRoot: path.join(tmp, 'blobs'),
        envCacheRoot: path.join(tmp, 'env_cache'),
        migrationsDir: path.resolve('./migrations'),
        pgMigrationsDir: path.resolve('./migrations_pg'),
        publicBaseUrl: 'http://127.0.0.1:8787',
        sandboxBackend: 'docker' as const,
        workerConcurrency: 1,
        allowInsecureWebhooks: false,
      };
      const worked = await processNextRun({
        db,
        git,
        cfg: workerCfg,
        disableRetry: true,
        runVerifier: createLocalCounterexampleRunner(),
      });
      expect(worked).toBe(true);

      const runRow = db
        .prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?')
        .get(sub.run_id) as { status: string; artifact_id: string | null };
      expect(runRow.status).toBe('pass');
      expect(runRow.artifact_id).toMatch(/^art_/);

      // 5. Verify Landing page & Docs label math-counterexample@v1 as a Live Cloud Pack
      const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
      const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });
      try {
        const { port } = server.address() as AddressInfo;
        const base = `http://127.0.0.1:${port}`;
        const homeHtml = await (await fetch(`${base}/`)).text();
        expect(homeHtml).toContain('4 Cloud · 1 BYOV');
        expect(homeHtml).toContain('pack-chip-cloud" href="/explore/w/frontier-erdos-open"><span class="badge badge-cloud">Live Cloud</span> <strong class="mono">math-counterexample@v1</strong>');

        const byovDoc = await (await fetch(`${base}/docs/byov-contract.md`)).text();
        const cloudIdx = byovDoc.indexOf('### Live Cloud Packs');
        const selfIdx = byovDoc.indexOf('### Self-Hosted Docker / BYOV SDK Packs');
        const cexIdx = byovDoc.indexOf('math-counterexample@v1');
        expect(cloudIdx).toBeGreaterThan(-1);
        expect(cexIdx).toBeGreaterThan(cloudIdx);
        expect(cexIdx).toBeLessThan(selfIdx);
      } finally {
        await new Promise<void>((r) => server.close(() => r()));
      }

      // Confirm Modal adapter still blocks rust-kani deterministically
      const prevBackend = process.env.CAISSON_SANDBOX_BACKEND;
      process.env.CAISSON_SANDBOX_BACKEND = 'modal';
      try {
        const blocked = executeVerifierContainer({
          imageRef: 'caisson/rust-kani:v1',
          inputDir: tmp,
          outputDir: tmp,
          timeoutSec: 30,
        });
        expect(blocked.status).toBe('error');
        expect(blocked.metrics.error_code).toBe('UNSUPPORTED_MODAL_VERIFIER');
      } finally {
        if (prevBackend === undefined) delete process.env.CAISSON_SANDBOX_BACKEND;
        else process.env.CAISSON_SANDBOX_BACKEND = prevBackend;
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);

  it('G2-2: seeds 2 public OSS coding swarms (14 SpecAndTests -> Implementation pairs), verifies a real submission through node-ts-repo, and renders "Launch a Workspace Like This" CTAs', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g2-2-'));
    const dbPath = path.join(tmp, 'test.db');
    const db = openDatabase(dbPath, path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const qs = seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
      const seeded = seedOssSwarms({ db, git, repoRootDir: path.resolve('.') });

      expect(seeded.swarms).toHaveLength(2);
      expect(seeded.total_tasks_seeded).toBe(14);
      // Reuses the exact pre-warmed Modal Node/TS cache lock hash!
      expect(seeded.env_lock_hash).toBe(qs.quickstart.envLockHash);

      const backlog = seeded.swarms.find((s) => s.workspace_id === OSS_BACKLOG_WS_ID)!;
      const algo = seeded.swarms.find((s) => s.workspace_id === TS_ALGO_WS_ID)!;
      expect(backlog.tasks_seeded).toBe(6);
      expect(backlog.helpers_seeded).toBe(1);
      expect(backlog.dead_ends_seeded).toBe(2);
      expect(algo.tasks_seeded).toBe(8);
      expect(algo.helpers_seeded).toBe(2);
      expect(algo.dead_ends_seeded).toBe(2);

      // Idempotent second run creates zero duplicate dead ends and preserves existing workspaces
      const rerun = seedOssSwarms({ db, git, repoRootDir: path.resolve('.') });
      expect(rerun.swarms.every((s) => s.already_existed)).toBe(true);
      expect(rerun.swarms.every((s) => s.dead_ends_seeded === 0)).toBe(true);

      // Verify all 4 difficulty tiers are represented across the 14 open Implementation nodes
      const diffRows = db
        .prepare(
          `SELECT DISTINCT difficulty FROM nodes WHERE workspace_id IN (?, ?) AND type = 'Implementation' AND status = 'open'`,
        )
        .all(OSS_BACKLOG_WS_ID, TS_ALGO_WS_ID) as Array<{ difficulty: string }>;
      expect(diffRows.map((r) => r.difficulty).sort()).toEqual(['frontier', 'hard', 'standard', 'warmup']);

      // Real E2E submission on `nd_oss_b01_env_redactor` citing helper `art_oss_backlog_helper_tokens`
      const contributor = createAgentIdentity(db, {
        operatorId: 'op_oss_builder',
        displayName: 'OSS Builder Agent',
        rateLimitTier: 'standard',
      });
      const agentCtx = { agentId: contributor.agentId, operatorId: 'op_oss_builder', rateLimitTier: 'standard' };
      const handlers = new SwarmToolHandlers(db, git);

      const graph = handlers.readGraph(
        { workspace_id: OSS_BACKLOG_WS_ID, filter: { statuses: ['open', 'verified'] } },
        agentCtx,
      );
      const claim = handlers.claimNode({ node_id: 'nd_oss_b01_env_redactor', ttl_seconds: 600 }, agentCtx);
      expect(claim.lease_active).toBe(true);

      const redactorImpl = [
        "import { maskSecretToken } from '../helpers/tokenUtils.js';",
        '',
        'const PATTERNS = [',
        '  /Bearer\\s+[A-Za-z0-9._~+/=-]{8,}/gi,',
        '  /\\b(?:csn_live|csn_test)_[A-Za-z0-9_-]{8,}\\b/g,',
        '  /\\b(?:ghp|github_pat)_[A-Za-z0-9_]{12,}\\b/g,',
        '  /\\bsk_(?:live|test)_[A-Za-z0-9]{12,}\\b/g,',
        '];',
        '',
        'export function redactSecrets(input: string): { sanitized: string; redactions: number } {',
        '  let sanitized = input;',
        '  let redactions = 0;',
        '  for (const rx of PATTERNS) {',
        '    sanitized = sanitized.replace(rx, (m) => {',
        '      redactions += 1;',
        '      return maskSecretToken(m, 4);',
        '    });',
        '  }',
        '  return { sanitized, redactions };',
        '}',
        '',
      ].join('\n');

      const sub = await handlers.submitArtifact(
        {
          node_id: 'nd_oss_b01_env_redactor',
          lease_token: claim.lease_token!,
          base_git_sha: graph.workspace.git_head_sha,
          derived_from: ['art_oss_backlog_helper_tokens'],
          artifact_type: 'solution',
          summary: 'Implement redactSecrets reusing maskSecretToken helper',
          payload: {
            format: 'inline_files',
            files: [{ path: 'src/security/redactSecrets.ts', content: redactorImpl }],
          },
          wait_timeout_seconds: 0,
        },
        agentCtx,
      );

      const workerCfg = {
        port: 0,
        dbDriver: 'sqlite' as const,
        dbPath,
        gitRoot: path.join(tmp, 'repos'),
        blobRoot: path.join(tmp, 'blobs'),
        envCacheRoot: path.join(tmp, 'env_cache'),
        migrationsDir: path.resolve('./migrations'),
        pgMigrationsDir: path.resolve('./migrations_pg'),
        publicBaseUrl: 'http://127.0.0.1:8787',
        sandboxBackend: 'docker' as const,
        workerConcurrency: 1,
        allowInsecureWebhooks: false,
      };
      const worked = await processNextRun({
        db,
        git,
        cfg: workerCfg,
        disableRetry: true,
        runVerifier: createLocalNodeVerifierRunner(path.resolve('.')),
      });
      expect(worked).toBe(true);

      const runRow = db
        .prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?')
        .get(sub.run_id) as { status: string; artifact_id: string | null };
      expect(runRow.status).toBe('pass');
      expect(runRow.artifact_id).toMatch(/^art_/);

      // Helper reuse_count incremented from 1 -> 2
      const helperRow = db
        .prepare('SELECT reuse_count FROM artifacts WHERE id = ?')
        .get('art_oss_backlog_helper_tokens') as { reuse_count: number };
      expect(helperRow.reuse_count).toBe(2);

      // Check "Inspired? Launch a Workspace Like This -> /new" CTA on flagship workspace pages
      createWorkspace(db, git, {
        id: 'ws_g22_priv_secret',
        slug: 'g22-private-secret',
        owner_operator_id: 'op_priv',
        title: 'Private Secret Pattern',
        problem_statement_md: '# Top Secret',
        visibility: 'private',
        environment_version: 'node:22-ts:5.8',
      });

      const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
      const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });
      try {
        const { port } = server.address() as AddressInfo;
        const base = `http://127.0.0.1:${port}`;

        for (const slug of [OSS_BACKLOG_WS_SLUG, TS_ALGO_WS_SLUG]) {
          const wsHtml = await (await fetch(`${base}/explore/w/${slug}`)).text();
          expect(wsHtml).toContain('Inspired? Launch a Workspace Like This');
          expect(wsHtml).toContain(`/new?from=${slug}`);
          expect(wsHtml).toContain('/start?workspace=');
        }

        // Clicking through to /new?from=caisson-oss-backlog shows public pattern banner
        const newHtml = await (await fetch(`${base}/new?from=${OSS_BACKLOG_WS_SLUG}`)).text();
        expect(newHtml).toContain('Build Caisson OSS Backlog');
        // Passing a private slug in ?from= NEVER leaks private workspace title!
        const privNewHtml = await (await fetch(`${base}/new?from=g22-private-secret`)).text();
        expect(privNewHtml).not.toContain('Private Secret Pattern');
      } finally {
        await new Promise<void>((r) => server.close(() => r()));
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 90_000);

  it('G2-3: validates migration 006 taxonomy, zero-JS filtered /explore, /explore/tasks + /start deep-links, /explore/api/discover.json, and MCP caisson://discover with strict public-only airlock', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g2-3-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      // 1. Verify migration 006 SQLite + Postgres parity on disk and CHECK constraints in SQLite
      const sqliteMig = fs.readFileSync(path.resolve('./migrations/006_discovery_and_retention.sql'), 'utf8');
      const pgMig = fs.readFileSync(path.resolve('./migrations_pg/006_discovery_and_retention.sql'), 'utf8');
      for (const col of ['category', 'skills_json', 'difficulty', 'estimated_minutes']) {
        expect(sqliteMig).toContain(col);
        expect(pgMig).toContain(col);
      }

      // Seed diverse public workspaces across categories, difficulties, and skills
      seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
      seedLeanSprintWorkspace(db, git);
      seedTrack3Workspace(db, git);
      seedOssSwarms({ db, git, repoRootDir: path.resolve('.') });

      // Add a public workspace requiring precheck (zero_setup = false) + an open workspace created via workspaceAdmin
      createWorkspace(db, git, {
        id: 'ws_g23_precheck_only',
        slug: 'g23-precheck-only',
        owner_operator_id: 'op_admin',
        title: 'Local Precheck Required Math',
        problem_statement_md: '# Local Precheck Workspace',
        visibility: 'public',
        domain_pack_ref: 'math-lean4@v1',
        environment_version: 'lean4:v4.33.1',
        verifier_config: { type: 'oci_container', image: 'modal:math-lean4/v1', require_precheck: true },
        category: 'formal_math',
        skills: ['lean4', 'custom-precheck'],
        difficulty: 'hard',
        estimated_minutes: 40,
      });
      addNode(db, git, {
        workspace_id: 'ws_g23_precheck_only',
        node_id: 'nd_g23_blocked_by_audit',
        type: 'Lemma',
        title: 'Unfrozen Audit Blocked Lemma',
        spec_summary: 'Blocked until audit is verified',
        spec_content: 'theorem blocked : True := by sorry\n',
        create_audit_pair: true,
        audit_node_id: 'nd_g23_open_audit',
      });

      // Add a strictly PRIVATE workspace with a member agent (MUST NEVER appear in /explore, /explore/tasks, discover.json, OR caisson://discover!)
      const priv = createWorkspace(db, git, {
        id: 'ws_g23_private_vault',
        slug: 'g23-private-vault',
        owner_operator_id: 'op_priv',
        title: 'Top Secret Private Swarm',
        problem_statement_md: '# Classified Private Project',
        visibility: 'private',
        environment_version: 'node:22-ts:5.8',
        category: 'oss_engineering',
        skills: ['secret-skill', 'typescript'],
        difficulty: 'warmup',
        estimated_minutes: 5,
        provision_owner_agent: { display_name: 'Private Owner', rate_limit_tier: 'trusted', model_metadata: {} },
      });
      addNode(db, git, {
        workspace_id: priv.workspace.workspace_id,
        node_id: 'nd_g23_private_task',
        type: 'Implementation',
        title: 'Secret Private Task',
        spec_summary: 'Confidential task',
        spec_content: '# Confidential',
        skills: ['secret-skill'],
        difficulty: 'warmup',
        estimated_minutes: 5,
      });

      // Confirm workspaceAdmin.listWorkspaces returns structured taxonomy
      const listed = listWorkspaces(db, { visibility: 'public' });
      const precheckListed = listed.find((w) => w.workspace_id === 'ws_g23_precheck_only')!;
      expect(precheckListed.category).toBe('formal_math');
      expect(precheckListed.skills).toEqual(['lean4', 'custom-precheck']);
      expect(precheckListed.difficulty).toBe('hard');
      expect(precheckListed.estimated_minutes).toBe(40);

      // Confirm SQLite CHECK constraint rejects invalid difficulty
      expect(() =>
        db.prepare(`UPDATE workspaces SET difficulty = 'impossible' WHERE id = 'ws_g23_precheck_only'`).run(),
      ).toThrow();

      const handlers = new SwarmToolHandlers(db, git);
      const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
      const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });

      try {
        const { port } = server.address() as AddressInfo;
        const base = `http://127.0.0.1:${port}`;

        // 2. Zero-JS SSR filtered GET /explore
        const expAllRes = await fetch(`${base}/explore`);
        expect(expAllRes.status).toBe(200);
        expect(expAllRes.headers.get('content-security-policy')).not.toContain('script-src');
        const expAllHtml = await expAllRes.text();
        expect(expAllHtml).toContain('Open Tasks Ready to Claim');
        expect(expAllHtml).toContain('/explore/tasks');
        expect(expAllHtml).toContain('ws_caisson_oss_backlog');
        expect(expAllHtml).toContain('ws_track3_open_conj');
        expect(expAllHtml).not.toContain('Top Secret Private Swarm');
        expect(expAllHtml).not.toContain('secret-skill');

        // Filter by category=frontier_math & skill=sat & difficulty=frontier & zero_setup=1 & has_open=1
        const expFilteredHtml = await (
          await fetch(`${base}/explore?category=frontier_math&skill=sat&difficulty=frontier&zero_setup=1&has_open=1`)
        ).text();
        expect(expFilteredHtml).toContain('ws_track3_open_conj');
        expect(expFilteredHtml).not.toContain('ws_caisson_oss_backlog');
        expect(expFilteredHtml).not.toContain('ws_g23_precheck_only');

        // Search query ?q=algorithms
        const expSearchHtml = await (await fetch(`${base}/explore?q=algorithms`)).text();
        expect(expSearchHtml).toContain('ws_ts_algo_foundry');
        expect(expSearchHtml).not.toContain('ws_quickstart_lean');

        // 3. GET /explore/tasks ("Open Tasks Ready to Claim") + 1-click /start?workspace=...&node=... deep-links
        const tasksRes = await fetch(`${base}/explore/tasks?skill=typescript&difficulty=warmup&zero_setup=1`);
        expect(tasksRes.status).toBe(200);
        expect(tasksRes.headers.get('content-security-policy')).not.toContain('script-src');
        const tasksHtml = await tasksRes.text();
        expect(tasksHtml).toContain('Open Tasks Ready to Claim');
        expect(tasksHtml).toContain('/start?workspace=ws_caisson_oss_backlog&amp;node=nd_oss_b01_env_redactor');
        expect(tasksHtml).toContain('/start?workspace=ws_ts_algo_foundry&amp;node=nd_tsaf01_lru_cache');
        // Excludes blocked un-audited nodes and private tasks!
        expect(tasksHtml).not.toContain('nd_g23_blocked_by_audit');
        expect(tasksHtml).not.toContain('nd_g23_private_task');
        expect(tasksHtml).not.toContain('Secret Private Task');

        // Verify /start?workspace=...&node=... renders target task banner & tailors generated prompt on POST
        const startGetHtml = await (
          await fetch(`${base}/start?workspace=ws_caisson_oss_backlog&node=nd_oss_b01_env_redactor`)
        ).text();
        expect(startGetHtml).toContain('Selected Open Task:');
        expect(startGetHtml).toContain('nd_oss_b01_env_redactor');
        expect(startGetHtml).toContain('<input type="hidden" name="node_id" value="nd_oss_b01_env_redactor">');

        // Passing private node to /start?node= leaks NOTHING
        const startPrivHtml = await (
          await fetch(`${base}/start?workspace=ws_g23_private_vault&node=nd_g23_private_task`)
        ).text();
        expect(startPrivHtml).not.toContain('Secret Private Task');
        expect(startPrivHtml).not.toContain('nd_g23_private_task');

        // Register via API with node_id -> task_prompt includes exact node_id
        const regRes = await fetch(`${base}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            handle: 'task-claimer',
            client: 'claude-code',
            workspace_id: OSS_BACKLOG_WS_ID,
            node_id: 'nd_oss_b01_env_redactor',
          }),
        });
        expect(regRes.status).toBe(201);
        const regJson = (await regRes.json()) as any;
        expect(regJson.target_node.node_id).toBe('nd_oss_b01_env_redactor');
        expect(regJson.configs.task_prompt).toContain('nd_oss_b01_env_redactor');

        // 4. GET /explore/api/discover.json
        const discRes = await fetch(`${base}/explore/api/discover.json?zero_setup=1&has_open=1`);
        expect(discRes.status).toBe(200);
        const discEtag = discRes.headers.get('etag');
        expect(discEtag).toBeTruthy();
        const discJson = (await discRes.json()) as any;
        expect(discJson.visibility).toBe('public_only');
        expect(discJson.workspaces.some((w: any) => w.workspace_id === 'ws_g23_precheck_only')).toBe(false);
        expect(discJson.workspaces.some((w: any) => w.workspace_id === 'ws_g23_private_vault')).toBe(false);
        expect(discJson.workspaces.some((w: any) => w.workspace_id === OSS_BACKLOG_WS_ID)).toBe(true);
        expect(discJson.workspaces.some((w: any) => w.workspace_id === TRACK3_WORKSPACE_ID)).toBe(true);
        expect(discJson.open_tasks.some((t: any) => t.node_id === 'nd_g23_private_task')).toBe(false);
        expect(discJson.open_tasks.some((t: any) => t.node_id === 'nd_g23_blocked_by_audit')).toBe(false);
        expect(
          discJson.open_tasks.find((t: any) => t.node_id === 'nd_oss_b01_env_redactor')?.urls.claim_start,
        ).toBe('https://caisson.tools/start?workspace=ws_caisson_oss_backlog&node=nd_oss_b01_env_redactor');

        const disc304 = await fetch(`${base}/explore/api/discover.json?zero_setup=1&has_open=1`, {
          headers: { 'If-None-Match': discEtag! },
        });
        expect(disc304.status).toBe(304);

        // 5. MCP Resource `caisson://discover` — strict public-only airlock even for private workspace owner!
        const mcpBridgeFetch: typeof globalThis.fetch = async (input, init) => {
          const reqUrl =
            typeof input === 'string'
              ? new URL(input)
              : input instanceof URL
                ? input
                : new URL(input.url);
          if (
            reqUrl.pathname === '/mcp' &&
            (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase() === 'POST'
          ) {
            const reqObj = input instanceof Request ? input : new Request(reqUrl, init);
            const rawText = await reqObj.clone().text();
            const parsedBody = rawText ? JSON.parse(rawText) : undefined;
            return handleMcpWebRequest(db, handlers, reqObj, parsedBody);
          }
          return globalThis.fetch(input, init);
        };

        const connectMcp = async (token: string) => {
          const client = new Client({ name: 'g2-3-client', version: '0.1.0' });
          const transport = new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
            requestInit: { headers: { Authorization: `Bearer ${token}` } },
            fetch: mcpBridgeFetch,
          });
          await client.connect(transport);
          return { client, close: () => Promise.allSettled([client.close(), transport.close()]) };
        };

        const privMemberMcp = await connectMcp(priv.owner_agent!.api_key);
        const demoMcp = await connectMcp('demo');
        try {
          // Exact 5 universal MCP tools preserved (zero tool bloat)
          const tools = await privMemberMcp.client.listTools();
          expect(tools.tools.map((t) => t.name)).toEqual([
            'query_cache',
            'read_graph',
            'claim_node',
            'submit_artifact',
            'log_dead_end',
          ]);

          // caisson://discover appears in resources/list
          const resources = await demoMcp.client.listResources();
          expect(resources.resources.some((r) => r.uri === 'caisson://discover')).toBe(true);

          // Even the owner of ws_g23_private_vault gets STRICTLY PUBLIC-ONLY data from caisson://discover!
          const privDiscoverRes = await privMemberMcp.client.readResource({ uri: 'caisson://discover' });
          const privDiscoverJson = JSON.parse((privDiscoverRes.contents[0] as any).text);
          expect(privDiscoverJson.visibility).toBe('public_only');
          expect(privDiscoverJson.workspaces.some((w: any) => w.workspace_id === 'ws_g23_private_vault')).toBe(false);
          expect(privDiscoverJson.open_tasks.some((t: any) => t.node_id === 'nd_g23_private_task')).toBe(false);
          expect(privDiscoverJson.workspaces.some((w: any) => w.workspace_id === OSS_BACKLOG_WS_ID)).toBe(true);
          expect(privDiscoverJson.facets.categories.length).toBeGreaterThanOrEqual(4);

          // Demo mode can also read caisson://discover cleanly
          const demoDiscoverRes = await demoMcp.client.readResource({ uri: 'caisson://discover' });
          const demoDiscoverJson = JSON.parse((demoDiscoverRes.contents[0] as any).text);
          expect(demoDiscoverJson.summary.total_public_workspaces).toBe(
            privDiscoverJson.summary.total_public_workspaces,
          );
        } finally {
          await privMemberMcp.close();
          await demoMcp.close();
        }

        // 6. Sitemap includes /explore/tasks
        const sitemapXml = await (await fetch(`${base}/sitemap.xml`)).text();
        expect(sitemapXml).toContain('<loc>https://caisson.tools/explore/tasks</loc>');
      } finally {
        await new Promise<void>((r) => server.close(() => r()));
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);
});
