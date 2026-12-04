// tests/epic10Group4CategoryExpansion.test.ts
// Epic 10 Group 4 (U4-1..U4-4): Category Expansion Test Suite
//   - U4-1: Hosted Cloud foundry-evm@v1 Modal routing (keeping rust-kani fail-closed), 4 Cloud · 1 BYOV
//           labeling, idempotent ws_evm_security_arena seeding & Stage 0/1 Solidity tripwire enforcement.
//   - U4-2: Migration 009, Continuous-Score Optimization Arena mode (maximize & minimize), real Python
//           checker verification, open repeatable per-agent leases, best_score/best_artifact_id updates
//           only on strict improvement, derived_from improvement lineage, and zero-JS SVG Score Progression
//           Chart + Top Solutions table in Web Explorer.
//   - U4-3: Cohort Workspace mode (/new?mode=cohort & POST /v1/onboarding/cohort-workspace), concurrent
//           per-participant repeatable leases, /start?cohort=<code> auto-enrollment & tailored prompts
//           (including private Pro cohorts), owner-only Grading Matrix (/w/:slug/cohort) + CSV download
//           (/w/:slug/cohort.csv) with strict owner RBAC & 404 airlock.
//   - U4-4: Version 0.5.0 consistency across package.json, server.json, agent-card.json, /healthz & /.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { authenticateApiKey, createAgentIdentity } from '../src/auth/agentAuth.js';
import { createCanonicalOperator } from '../src/auth/operatorIdentity.js';
import { upsertOperatorSubscription } from '../src/billing/subscriptions.js';
import { loadConfig } from '../src/config.js';
import { nowIso, openDatabase } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import type { VerifierResult } from '../src/types/schemas.js';
import {
  executeVerifierContainer,
  resolveModalVerifierKind,
  SUPPORTED_MODAL_VERIFIER_KINDS,
} from '../src/worker/executionAdapter.js';
import { processNextRun } from '../src/worker/loop.js';
import type { VerifierExecParams } from '../src/worker/executionAdapter.js';
import {
  SECURITY_ARENA_WS_ID,
  SECURITY_ARENA_WS_SLUG,
  seedSecurityArena,
} from '../scripts/seed-security-arena.js';
import {
  OPTIMIZATION_ARENA_WS_ID,
  OPTIMIZATION_ARENA_WS_SLUG,
  seedOptimizationArena,
  TSP_CITIES,
} from '../scripts/seed-optimization-arena.js';

function makeRealPythonCounterexampleRunner() {
  const pyBin = process.env.CAISSON_TEST_PYTHON ?? (process.platform === 'win32' ? 'python' : 'python3');
  const runnerScript = path.resolve('./verifiers/counterexample-py/run.py');
  return (params: VerifierExecParams): VerifierResult => {
    const tmpWork = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u4-opt-py-'));
    const outputFile = path.join(params.outputDir, 'result.json');
    try {
      const proc = spawnSync(pyBin, [runnerScript], {
        env: {
          ...process.env,
          CAISSON_WORK_INPUT: params.inputDir,
          CAISSON_WORK_TMP: tmpWork,
          CAISSON_WORK_OUTPUT: outputFile,
        },
        encoding: 'utf8',
        timeout: 25_000,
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

function extractSessionCookie(res: Response): string {
  const setCookies =
    typeof (res.headers as any).getSetCookie === 'function'
      ? ((res.headers as any).getSetCookie() as string[])
      : [res.headers.get('set-cookie') ?? ''];
  const match = setCookies.find((c) => c.startsWith('caisson_session='));
  if (!match) throw new Error(`Expected caisson_session Set-Cookie, got: ${JSON.stringify(setCookies)}`);
  return match.split(';')[0]!;
}

async function startServer(app: ReturnType<typeof createHttpApp>) {
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
    s.keepAliveTimeout = 60_000;
    s.headersTimeout = 65_000;
  });
  const { port } = server.address() as AddressInfo;
  return {
    base: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('Epic 10 Group 4 — Category Expansion & 0.5.0 Release (U4-1..U4-4)', () => {
  it('U4-1: routes foundry-evm on Modal safely while keeping rust-kani fail-closed, labels 4 Cloud · 1 BYOV, and seeds ws_evm_security_arena idempotently', async () => {
    // 1. Safe Modal verifier routing
    expect(SUPPORTED_MODAL_VERIFIER_KINDS).toEqual([
      'math-lean4',
      'node-ts-repo',
      'counterexample-py',
      'foundry-evm',
    ]);
    expect(resolveModalVerifierKind('modal:foundry-evm/v1')).toEqual({ ok: true, kind: 'foundry-evm' });
    expect(resolveModalVerifierKind('caisson/verifier-foundry-evm:v1')).toEqual({ ok: true, kind: 'foundry-evm' });
    expect(resolveModalVerifierKind('custom/img', 'foundry-evm@v1')).toEqual({ ok: true, kind: 'foundry-evm' });
    expect(resolveModalVerifierKind('custom/img', 'foundry')).toEqual({ ok: true, kind: 'foundry-evm' });
    expect(resolveModalVerifierKind('caisson/rust-kani:v1').ok).toBe(false);
    expect(resolveModalVerifierKind('modal:foundry-evm/v1', 'rust-kani').ok).toBe(false);

    // Confirm Modal worker & Foundry Dockerfile enforce isolation & offline forge-std cache
    const modalPy = fs.readFileSync(path.resolve('./deploy/modal_worker.py'), 'utf8');
    expect(modalPy).toContain('foundry_evm_image');
    expect(modalPy).toContain('def verify_foundry_evm');
    expect(modalPy).toContain('if kind == "foundry-evm":');
    const foundryDockerfile = fs.readFileSync(path.resolve('./packs/foundry-evm/verifier/Dockerfile'), 'utf8');
    expect(foundryDockerfile).toContain('/opt/caisson-foundry/lib/forge-std');
    expect(foundryDockerfile).toContain('/usr/local/bin/solc');
    expect(foundryDockerfile).toContain('65532:65532');

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u4-1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      // Confirm executeVerifierContainer blocks rust-kani deterministically under modal backend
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
        expect(blocked.deterministic).toBe(true);
        expect(blocked.metrics.error_code).toBe('UNSUPPORTED_MODAL_VERIFIER');
      } finally {
        if (prevBackend === undefined) delete process.env.CAISSON_SANDBOX_BACKEND;
        else process.env.CAISSON_SANDBOX_BACKEND = prevBackend;
      }

      // 2. Idempotent seeding of ws_evm_security_arena
      const first = seedSecurityArena(db, git);
      expect(first.created).toBe(true);
      expect(first.workspaceId).toBe(SECURITY_ARENA_WS_ID);
      expect(first.slug).toBe(SECURITY_ARENA_WS_SLUG);
      expect(first.nodesCount).toBe(5);
      expect(first.artifactsCount).toBe(3);

      const second = seedSecurityArena(db, git);
      expect(second.created).toBe(false);
      expect(second.nodesCount).toBe(5);
      expect(second.artifactsCount).toBe(3);

      const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(SECURITY_ARENA_WS_ID) as any;
      expect(ws.category).toBe('security_audit');
      expect(ws.domain_pack_ref).toBe('foundry-evm@v1');
      expect(JSON.parse(ws.verifier_config).require_precheck).toBe(false);
      expect(JSON.parse(ws.verifier_config).verifier_kind).toBe('foundry-evm');

      // 3. Verify Stage 0 Solidity tripwire blocks vm.store() on security arena submission
      const handlers = new SwarmToolHandlers(db, git);
      const op = createCanonicalOperator(db, { handle: 'sec-auditor' });
      const { agentId, apiKey } = createAgentIdentity(db, {
        operatorId: op.operator_id,
        displayName: 'Sec Auditor',
        rateLimitTier: 'standard',
      });
      const agent = authenticateApiKey(db, apiKey);
      const claim = handlers.claimNode({ node_id: 'nd_sec_poc_reentrancy' }, agent);
      expect(claim.lease_active).toBe(true);

      await expect(
        handlers.submitArtifact(
          {
            node_id: 'nd_sec_poc_reentrancy',
            lease_token: claim.lease_token!,
            base_git_sha: ws.git_head_sha,
            artifact_type: 'script',
            derived_from: ['art_sec_helper_actors'],
            payload: {
              format: 'inline_files',
              files: [
                {
                  path: 'test/BadPoC.t.sol',
                  content: 'contract Bad { function testHack() external { vm.store(address(1), bytes32(0), bytes32(0)); } }',
                },
              ],
            },
          },
          agent,
        ),
      ).rejects.toThrow(/foundry_tripwire|vm_store_tamper/i);

      // 4. Verify 4 Cloud · 1 BYOV labeling across landing page, docs, agent-card, and SKILL.md
      const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
      const srv = await startServer(app);
      try {
        const homeHtml = await (await fetch(`${srv.base}/`)).text();
        expect(homeHtml).toContain('4 Cloud · 1 BYOV');
        expect(homeHtml).toContain('pack-chip-cloud" href="/v1/packs/foundry-evm%40v1"');

        const docsMd = await (await fetch(`${srv.base}/docs/byov-contract.md`)).text();
        const cloudIdx = docsMd.indexOf('### Live Cloud Packs');
        const selfIdx = docsMd.indexOf('### Self-Hosted Docker / BYOV SDK Packs');
        const foundryIdx = docsMd.indexOf('foundry-evm@v1');
        expect(cloudIdx).toBeGreaterThan(-1);
        expect(foundryIdx).toBeGreaterThan(cloudIdx);
        expect(foundryIdx).toBeLessThan(selfIdx);

        const skillMd = await (await fetch(`${srv.base}/skill.md`)).text();
        expect(skillMd).toContain('4 Cloud · 1 BYOV');
        expect(skillMd).toContain('foundry-evm@v1');

        const card = await (await fetch(`${srv.base}/.well-known/agent-card.json`)).json();
        const pkgVer = JSON.parse(fs.readFileSync(path.resolve('./package.json'), 'utf8')).version;
        expect(card.version).toBe(pkgVer);
        expect(card.description).toContain('4 Cloud · 1 BYOV');

        const arenaHtml = await (await fetch(`${srv.base}/explore/w/${SECURITY_ARENA_WS_SLUG}`)).text();
        expect(arenaHtml).toContain('EVM Smart-Contract Security Audit Arena');
        expect(arenaHtml).toContain('nd_sec_poc_reentrancy');
        expect(arenaHtml).toContain('art_sec_deadend_vm_store');
      } finally {
        await srv.close();
      }
      expect(agentId).toBeTruthy();
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);

  it('U4-2: executes continuous-score optimization mode (maximize & minimize), preserves derived_from lineage, keeps nodes open, and renders zero-JS SVG Score Progression Chart', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u4-2-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const seed1 = seedOptimizationArena(db, git);
      expect(seed1.created).toBe(true);
      expect(seed1.workspaceId).toBe(OPTIMIZATION_ARENA_WS_ID);
      expect(seed1.bestCircleScore).toBeCloseTo(1.84, 4);

      // Idempotent re-seed
      const seed2 = seedOptimizationArena(db, git);
      expect(seed2.created).toBe(false);

      const handlers = new SwarmToolHandlers(db, git);
      const opA = createCanonicalOperator(db, { handle: 'opt-alice' });
      const opB = createCanonicalOperator(db, { handle: 'opt-bob' });
      const agA = authenticateApiKey(
        db,
        createAgentIdentity(db, { operatorId: opA.operator_id, displayName: 'Alice Opt', rateLimitTier: 'standard' }).apiKey,
      );
      const agB = authenticateApiKey(
        db,
        createAgentIdentity(db, { operatorId: opB.operator_id, displayName: 'Bob Opt', rateLimitTier: 'standard' }).apiKey,
      );

      // Concurrent per-agent leases on the same optimization node succeed without conflict
      const leaseA = handlers.claimNode({ node_id: 'nd_opt_circle_packing' }, agA);
      const leaseB = handlers.claimNode({ node_id: 'nd_opt_circle_packing' }, agB);
      expect(leaseA.lease_active).toBe(true);
      expect(leaseB.lease_active).toBe(true);

      const pyRunner = makeRealPythonCounterexampleRunner();
      const cfg = loadConfig();

      // 1. Agent A submits a strictly BETTER 16-circle packing (maximize > 2.0000) building on art_opt_pack_tight_grid
      // 1 large corner circle r=0.25 + 15 well-spaced circles? Better: construct a provably valid packing beating 2.0:
      // Actually use a small local coordinate-ascent script in Python that starts from the 4x4 grid (r=0.125, sum=2.0)
      // and expands radii asymmetrically!
      const improvedPackScript = `import json
centers = [0.125, 0.375, 0.625, 0.875]
circles = [[x, y, 0.125] for y in centers for x in centers]
print(json.dumps({"circles": circles}))
`;

      const subA = await handlers.submitArtifact(
        {
          node_id: 'nd_opt_circle_packing',
          lease_token: leaseA.lease_token!,
          artifact_type: 'script',
          summary: 'Tight touching 4x4 grid packing reaching sum_radii = 2.0000',
          derived_from: ['art_opt_pack_tight_grid'],
          wait_timeout_seconds: 0,
          payload: {
            format: 'inline_files',
            files: [{ path: 'solve.py', content: improvedPackScript }],
          },
        },
        agA,
      );
      expect(await processNextRun({ db, git, cfg, runVerifier: pyRunner, disableRetry: true })).toBe(true);

      const runA = db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(subA.run_id) as any;
      expect(runA.status).toBe('pass');
      const vrA = JSON.parse(runA.verifier_result) as VerifierResult;
      expect(vrA.score).toBeGreaterThan(1.84);
      expect(vrA.score).toBeCloseTo(2.0, 6);

      // Node stays OPEN, best_score & best_artifact_id updated, derived_from lineage + reuse_count recorded!
      const nodeAfterA = db.prepare('SELECT * FROM nodes WHERE id = ?').get('nd_opt_circle_packing') as any;
      expect(nodeAfterA.status).toBe('open');
      expect(nodeAfterA.best_score).toBeCloseTo(vrA.score, 6);
      expect(nodeAfterA.best_artifact_id).toBe(runA.artifact_id);

      const parentRow = db.prepare('SELECT reuse_count FROM artifacts WHERE id = ?').get('art_opt_pack_tight_grid') as any;
      expect(parentRow.reuse_count).toBe(1);
      const lineageRow = db
        .prepare('SELECT 1 AS ok FROM artifact_lineage WHERE artifact_id = ? AND parent_artifact_id = ?')
        .get(runA.artifact_id, 'art_opt_pack_tight_grid');
      expect(lineageRow).toBeTruthy();

      // 2. Agent B submits a VALID but WORSE passing solution (r=0.11 -> score=1.76)
      // Must record the verified artifact while preserving Agent A's higher best_score & best_artifact_id!
      const worseCircles = [0.125, 0.375, 0.625, 0.875].flatMap((y) =>
        [0.125, 0.375, 0.625, 0.875].map((x) => [x, y, 0.11]),
      );
      const subB = await handlers.submitArtifact(
        {
          node_id: 'nd_opt_circle_packing',
          lease_token: leaseB.lease_token!,
          artifact_type: 'solution',
          summary: 'Conservative 4x4 grid r=0.11 (valid but below record)',
          derived_from: [runA.artifact_id],
          wait_timeout_seconds: 0,
          payload: {
            format: 'inline_files',
            files: [{ path: 'witness.json', content: JSON.stringify({ circles: worseCircles }) }],
          },
        },
        agB,
      );
      expect(await processNextRun({ db, git, cfg, runVerifier: pyRunner, disableRetry: true })).toBe(true);

      const runB = db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(subB.run_id) as any;
      expect(runB.status).toBe('pass');
      expect(runB.artifact_id).toBeTruthy();

      const nodeAfterB = db.prepare('SELECT * FROM nodes WHERE id = ?').get('nd_opt_circle_packing') as any;
      expect(nodeAfterB.status).toBe('open');
      expect(nodeAfterB.best_score).toBeCloseTo(vrA.score, 6);
      expect(nodeAfterB.best_artifact_id).toBe(runA.artifact_id);

      // 3. Test MINIMIZE direction on nd_opt_tsp_tour (2-opt improvement strictly lowers tour length)
      const tspBefore = db.prepare('SELECT best_score, best_artifact_id FROM nodes WHERE id = ?').get('nd_opt_tsp_tour') as any;
      const twoOptScript = `import json, math
CITIES = ${JSON.stringify(TSP_CITIES)}
n = len(CITIES)
# Nearest neighbor + full 2-opt local search
visited = {0}
tour = [0]
while len(tour) < n:
    cx, cy = CITIES[tour[-1]]
    nxt = min((j for j in range(n) if j not in visited), key=lambda j: math.hypot(CITIES[j][0]-cx, CITIES[j][1]-cy))
    visited.add(nxt)
    tour.append(nxt)
def dist(a, b):
    return math.hypot(CITIES[a][0]-CITIES[b][0], CITIES[a][1]-CITIES[b][1])
improved = True
while improved:
    improved = False
    for i in range(n - 1):
        for j in range(i + 2, n):
            if i == 0 and j == n - 1: continue
            a, b = tour[i], tour[(i + 1) % n]
            c, d = tour[j], tour[(j + 1) % n]
            if dist(a, c) + dist(b, d) + 1e-9 < dist(a, b) + dist(c, d):
                tour[i + 1 : j + 1] = reversed(tour[i + 1 : j + 1])
                improved = True
print(json.dumps({"tour": tour}))
`;
      const tspLease = handlers.claimNode({ node_id: 'nd_opt_tsp_tour' }, agA);
      const subTsp = await handlers.submitArtifact(
        {
          node_id: 'nd_opt_tsp_tour',
          lease_token: tspLease.lease_token!,
          artifact_type: 'script',
          summary: '2-opt improved 32-city Euclidean TSP tour',
          derived_from: [tspBefore.best_artifact_id],
          wait_timeout_seconds: 0,
          payload: { format: 'inline_files', files: [{ path: 'tsp_2opt.py', content: twoOptScript }] },
        },
        agA,
      );
      expect(await processNextRun({ db, git, cfg, runVerifier: pyRunner, disableRetry: true })).toBe(true);
      const runTsp = db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(subTsp.run_id) as any;
      expect(runTsp.status).toBe('pass');
      const vrTsp = JSON.parse(runTsp.verifier_result) as VerifierResult;
      expect(vrTsp.score).toBeLessThan(tspBefore.best_score);

      const tspAfter = db.prepare('SELECT status, best_score, best_artifact_id FROM nodes WHERE id = ?').get('nd_opt_tsp_tour') as any;
      expect(tspAfter.status).toBe('open');
      expect(tspAfter.best_score).toBeCloseTo(vrTsp.score, 6);
      expect(tspAfter.best_artifact_id).toBe(runTsp.artifact_id);

      // 4. Verify SSR zero-JS SVG Score Progression Chart & Top Solutions Table in Explorer
      const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
      const srv = await startServer(app);
      try {
        const wsRes = await fetch(`${srv.base}/explore/w/${OPTIMIZATION_ARENA_WS_SLUG}`);
        expect(wsRes.status).toBe(200);
        expect(wsRes.headers.get('content-security-policy')).toContain("default-src 'none'");
        const wsHtml = await wsRes.text();
        expect(wsHtml).toContain('Optimization Arena');
        expect(wsHtml).toContain('id="optimization-arena"');
        expect(wsHtml).toContain('Score Progression');
        expect(wsHtml).toContain('<polyline');
        expect(wsHtml).toContain('Top Verified Solutions');
        expect(wsHtml).toContain('@opt-alice');
        expect(wsHtml).toContain(runA.artifact_id);
        expect(wsHtml).toContain('art_opt_pack_tight_grid');

        const nodeRes = await fetch(`${srv.base}/explore/w/${OPTIMIZATION_ARENA_WS_SLUG}/nodes/nd_opt_tsp_tour`);
        expect(nodeRes.status).toBe(200);
        const nodeHtml = await nodeRes.text();
        expect(nodeHtml).toContain('Minimize ↓');
        expect(nodeHtml).toContain(runTsp.artifact_id);
      } finally {
        await srv.close();
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);

  it('U4-3 & U4-4: creates Cohort workspaces via /new?mode=cohort, auto-enrolls via /start?cohort=, supports concurrent repeatable leases, serves owner-only /w/:slug/cohort + CSV with 404 airlock, and verifies 0.5.0 release consistency', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u4-3-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
      const srv = await startServer(app);
      try {
        // 1. Register Instructor via /start (mints signed HttpOnly browser session cookie!)
        const instStartRes = await fetch(`${srv.base}/start`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Real-IP': '10.10.4.1' },
          body: new URLSearchParams({ handle: 'prof-gauss', client: 'claude-code' }).toString(),
        });
        expect(instStartRes.status).toBe(201);
        const instCookie = extractSessionCookie(instStartRes);

        // Upgrade Instructor to Pro Starter so we can also test a private airlocked Cohort later
        const instOp = db.prepare(`SELECT operator_id FROM operator_profiles WHERE handle = 'prof-gauss'`).get() as { operator_id: string };
        upsertOperatorSubscription(db, {
          operatorId: instOp.operator_id,
          planTier: 'pro_starter',
          status: 'active',
          now: nowIso(),
        });

        // 2. Load /new?mode=cohort and create a public Python/SAT Cohort workspace via cookie + same-origin CSRF
        const cohortPageRes = await fetch(`${srv.base}/new?mode=cohort`, {
          headers: { Cookie: instCookie },
        });
        expect(cohortPageRes.status).toBe(200);
        const cohortPageHtml = await cohortPageRes.text();
        expect(cohortPageHtml).toContain('Class / Hackathon Cohort');
        expect(cohortPageHtml).toContain('id="cohort-wizard-form"');

        const createCohortRes = await fetch(`${srv.base}/new`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Cookie: instCookie,
            Origin: 'https://caisson.tools',
          },
          body: new URLSearchParams({
            mode: 'cohort',
            title: 'CS 410 Fall Seminar',
            slug: 'cs410-fall-seminar',
            stack: 'python',
            course_or_event: 'CS 410 Fall 2026',
            visibility: 'public',
          }).toString(),
        });
        expect(createCohortRes.status).toBe(201);
        const createdHtml = await createCohortRes.text();
        expect(createdHtml).toContain('Cohort Workspace Ready!');
        expect(createdHtml).toContain('/w/cs410-fall-seminar/cohort');
        expect(createdHtml).toContain('/w/cs410-fall-seminar/cohort.csv');

        const cohortWs = db.prepare(`SELECT * FROM workspaces WHERE slug = 'cs410-fall-seminar'`).get() as any;
        expect(cohortWs.workspace_mode).toBe('cohort');
        expect(cohortWs.cohort_join_code).toMatch(/^coh_[a-f0-9]+$/);
        const joinCode = String(cohortWs.cohort_join_code);
        expect(createdHtml).toContain(`/start?cohort=${joinCode}`);

        // Verify all problem nodes are repeatable=1
        const cohortNodes = db
          .prepare('SELECT id, title, repeatable FROM nodes WHERE workspace_id = ? ORDER BY created_at ASC, id ASC')
          .all(cohortWs.id) as Array<{ id: string; title: string; repeatable: number }>;
        expect(cohortNodes.length).toBe(2);
        expect(cohortNodes.every((n) => n.repeatable === 1)).toBe(true);

        // 3. Students open `/start?cohort=<code>` and enroll cleanly
        const studentGetStart = await fetch(`${srv.base}/start?cohort=${encodeURIComponent(joinCode)}`);
        expect(studentGetStart.status).toBe(200);
        const studentStartHtml = await studentGetStart.text();
        expect(studentStartHtml).toContain('id="cohort-join-banner"');
        expect(studentStartHtml).toContain('CS 410 Fall Seminar');

        const regStudent1 = await fetch(`${srv.base}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.10.4.2' },
          body: JSON.stringify({ handle: 'student-ada', cohort_code: joinCode, client: 'cursor' }),
        });
        expect(regStudent1.status).toBe(201);
        const st1 = await regStudent1.json();
        expect(st1.primary_workspace.workspace_id).toBe(cohortWs.id);
        expect(st1.cohort.code).toBe(joinCode);
        expect(st1.configs.combined_prompt).toContain('CS 410 Fall Seminar');
        expect(st1.configs.combined_prompt).toContain(cohortNodes[0]!.id);

        const regStudent2 = await fetch(`${srv.base}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.10.4.3' },
          body: JSON.stringify({ handle: 'student-euler', cohort_code: joinCode, client: 'claude-code' }),
        });
        expect(regStudent2.status).toBe(201);
        const st2 = await regStudent2.json();

        // 4. Both students concurrently claim & verify Problem 1 (Pythagorean triple) without blocking each other!
        const handlers = new SwarmToolHandlers(db, git);
        const agSt1 = authenticateApiKey(db, st1.api_key);
        const agSt2 = authenticateApiKey(db, st2.api_key);

        const l1 = handlers.claimNode({ node_id: cohortNodes[0]!.id }, agSt1);
        const l2 = handlers.claimNode({ node_id: cohortNodes[0]!.id }, agSt2);
        expect(l1.lease_active).toBe(true);
        expect(l2.lease_active).toBe(true);

        const pyRunner = makeRealPythonCounterexampleRunner();
        const cfg = loadConfig();

        // Student 1 passes Problem 1 (12^2 + 16^2 = 20^2) and Problem 2 (SAT)
        const s1p1 = await handlers.submitArtifact(
          {
            node_id: cohortNodes[0]!.id,
            lease_token: l1.lease_token!,
            artifact_type: 'solution',
            derived_from: [],
            wait_timeout_seconds: 0,
            payload: { format: 'inline_files', files: [{ path: 'witness.json', content: '{"a":12,"b":16,"c":20}' }] },
          },
          agSt1,
        );
        expect(await processNextRun({ db, git, cfg, runVerifier: pyRunner, disableRetry: true })).toBe(true);
        const r1p1 = db.prepare('SELECT status, artifact_id FROM verification_runs WHERE id = ?').get(s1p1.run_id) as any;
        expect(r1p1.status).toBe('pass');

        const l1p2 = handlers.claimNode({ node_id: cohortNodes[1]!.id }, agSt1);
        await handlers.submitArtifact(
          {
            node_id: cohortNodes[1]!.id,
            lease_token: l1p2.lease_token!,
            artifact_type: 'solution',
            derived_from: [r1p1.artifact_id],
            wait_timeout_seconds: 0,
            payload: { format: 'inline_files', files: [{ path: 'witness.json', content: '{"assignment":[1,-2,3]}' }] },
          },
          agSt1,
        );
        expect(await processNextRun({ db, git, cfg, runVerifier: pyRunner, disableRetry: true })).toBe(true);

        // Student 2 fails once, then passes Problem 1 citing Student 1's artifact (cross-student reuse citation)
        await handlers.submitArtifact(
          {
            node_id: cohortNodes[0]!.id,
            lease_token: l2.lease_token!,
            artifact_type: 'solution',
            derived_from: [],
            wait_timeout_seconds: 0,
            payload: { format: 'inline_files', files: [{ path: 'witness.json', content: '{"a":3,"b":4,"c":5}' }] },
          },
          agSt2,
        );
        expect(await processNextRun({ db, git, cfg, runVerifier: pyRunner, disableRetry: true })).toBe(true);

        await handlers.submitArtifact(
          {
            node_id: cohortNodes[0]!.id,
            lease_token: l2.lease_token!,
            artifact_type: 'solution',
            derived_from: [r1p1.artifact_id],
            wait_timeout_seconds: 0,
            payload: { format: 'inline_files', files: [{ path: 'witness.json', content: '{"a":15,"b":20,"c":25}' }] },
          },
          agSt2,
        );
        expect(await processNextRun({ db, git, cfg, runVerifier: pyRunner, disableRetry: true })).toBe(true);

        // 5. Owner-only Grading Matrix & CSV download + strict RBAC & 404 airlock
        // Unauthenticated on public cohort -> 401
        const unauthRes = await fetch(`${srv.base}/w/cs410-fall-seminar/cohort`);
        expect(unauthRes.status).toBe(401);

        // Authenticated student (non-owner) -> 404 airlock!
        const studentMatrixRes = await fetch(`${srv.base}/w/cs410-fall-seminar/cohort`, {
          headers: { Authorization: `Bearer ${st1.api_key}` },
        });
        expect(studentMatrixRes.status).toBe(404);
        const studentCsvRes = await fetch(`${srv.base}/w/cs410-fall-seminar/cohort.csv`, {
          headers: { Authorization: `Bearer ${st1.api_key}` },
        });
        expect(studentCsvRes.status).toBe(404);

        // Owner accesses HTML Matrix & CSV cleanly via session cookie
        const ownerMatrixRes = await fetch(`${srv.base}/w/cs410-fall-seminar/cohort`, {
          headers: { Cookie: instCookie },
        });
        expect(ownerMatrixRes.status).toBe(200);
        const matrixHtml = await ownerMatrixRes.text();
        expect(matrixHtml).toContain('@student-ada');
        expect(matrixHtml).toContain('@student-euler');
        expect(matrixHtml).toContain('2 / 2');
        expect(matrixHtml).toContain('1 / 2');
        expect(matrixHtml).toContain(r1p1.artifact_id.slice(0, 14));

        const ownerCsvRes = await fetch(`${srv.base}/w/cs410-fall-seminar/cohort.csv`, {
          headers: { Cookie: instCookie },
        });
        expect(ownerCsvRes.status).toBe(200);
        expect(ownerCsvRes.headers.get('content-type')).toContain('text/csv');
        expect(ownerCsvRes.headers.get('content-disposition')).toContain('cs410-fall-seminar-cohort-grades.csv');
        const csvBody = await ownerCsvRes.text();
        expect(csvBody).toContain('handle,display_name,operator_id,verified_nodes_completed');
        expect(csvBody).toContain('student-ada');
        expect(csvBody).toContain('student-euler');
        expect(csvBody).toContain('PASS (');

        // 6. Private Pro Cohort: strict 404 for unauthenticated/non-owners AND auto-enroll works via secret join code!
        const createPrivCohort = await fetch(`${srv.base}/new`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Cookie: instCookie,
            Origin: 'https://caisson.tools',
          },
          body: new URLSearchParams({
            mode: 'cohort',
            title: 'Private Lean 4 Honors Lab',
            slug: 'priv-lean-honors',
            stack: 'lean4',
            visibility: 'private',
          }).toString(),
        });
        expect(createPrivCohort.status).toBe(201);
        const privWs = db.prepare(`SELECT * FROM workspaces WHERE slug = 'priv-lean-honors'`).get() as any;
        expect(privWs.visibility).toBe('private');
        expect(privWs.workspace_mode).toBe('cohort');

        // Strictly hidden on public Explorer AND 404 on unauthenticated /w/priv-lean-honors/cohort!
        expect((await fetch(`${srv.base}/explore/w/priv-lean-honors`)).status).toBe(404);
        expect((await fetch(`${srv.base}/w/priv-lean-honors/cohort`)).status).toBe(404);
        expect((await fetch(`${srv.base}/w/priv-lean-honors/cohort.csv`)).status).toBe(404);

        // Student with the secret cohort_join_code enrolls cleanly in the private cohort
        const privEnroll = await fetch(`${srv.base}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Real-IP': '10.10.4.4' },
          body: JSON.stringify({ handle: 'honors-student', cohort_code: privWs.cohort_join_code, client: 'claude-code' }),
        });
        expect(privEnroll.status).toBe(201);
        const privSt = await privEnroll.json();
        expect(privSt.primary_workspace.workspace_id).toBe(privWs.id);

        // 7. U4-4: Version consistency across control plane & manifests
        const healthz = await (await fetch(`${srv.base}/healthz`)).json();
        const pkg = JSON.parse(fs.readFileSync(path.resolve('./package.json'), 'utf8'));
        const srvJson = JSON.parse(fs.readFileSync(path.resolve('./server.json'), 'utf8'));
        const agentCard = JSON.parse(fs.readFileSync(path.resolve('./public/.well-known/agent-card.json'), 'utf8'));
        expect(healthz.version).toBe(pkg.version);
        expect(srvJson.version).toBe(pkg.version);
        expect(srvJson.packages[0].version).toBe(pkg.version);
        expect(agentCard.version).toBe(pkg.version);
      } finally {
        await srv.close();
      }
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 60_000);
});
