// tests/counterexampleAndTracks.test.ts
// Covers E2-4: Sandboxed Python/SAT counterexample BYOV verifier (`math-counterexample@v1`)
// and ready-to-seed Track 2 (Slop-to-Gold) & Track 3 (Open Conjecture) workspaces.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { seedTrack2Workspace, TRACK2_WORKSPACE_ID } from '../scripts/seed-track2.js';
import {
  seedTrack3Workspace,
  TRACK3_DIMACS_CNF,
  TRACK3_PYTHON_CHECKER,
  TRACK3_WORKSPACE_ID,
} from '../scripts/seed-track3.js';
import { runStageAStaticCheck } from '../src/audit/stageA.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { openDatabase } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';

const PYTHON_BIN = process.env.CAISSON_TEST_PYTHON ?? 'python';
const VERIFIER_SCRIPT = path.resolve('./verifiers/counterexample-py/run.py');

function runCounterexampleVerifier(params: {
  targetFiles: Record<string, string>;
  submissionFiles: Record<string, string>;
  manifest?: Record<string, unknown>;
}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-cex-test-'));
  const inputDir = path.join(tmp, 'input');
  const targetDir = path.join(inputDir, 'target');
  const subDir = path.join(inputDir, 'submission');
  const workTmp = path.join(tmp, 'tmp');
  const outputFile = path.join(tmp, 'output', 'result.json');

  fs.mkdirSync(targetDir, { recursive: true });
  fs.mkdirSync(subDir, { recursive: true });
  fs.mkdirSync(workTmp, { recursive: true });

  fs.writeFileSync(
    path.join(inputDir, 'manifest.json'),
    JSON.stringify({ timeout_seconds: 15, ...(params.manifest ?? {}) }),
  );
  for (const [name, content] of Object.entries(params.targetFiles)) {
    fs.writeFileSync(path.join(targetDir, name), content);
  }
  for (const [name, content] of Object.entries(params.submissionFiles)) {
    fs.writeFileSync(path.join(subDir, name), content);
  }

  try {
    const proc = spawnSync(PYTHON_BIN, [VERIFIER_SCRIPT], {
      env: {
        ...process.env,
        CAISSON_WORK_INPUT: inputDir,
        CAISSON_WORK_TMP: workTmp,
        CAISSON_WORK_OUTPUT: outputFile,
      },
      encoding: 'utf8',
    });
    const result = fs.existsSync(outputFile)
      ? JSON.parse(fs.readFileSync(outputFile, 'utf8'))
      : null;
    return { exitCode: proc.status, result, stdout: proc.stdout, stderr: proc.stderr };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

describe('E2-4: Sandboxed Python/SAT Counterexample Verifier (math-counterexample@v1)', () => {
  it('verifies a valid Python script counterexample witness against frozen checker.py', () => {
    // Elkies (1988) counterexample: 95800^4 + 217519^4 + 414560^4 = 422481^4
    const res = runCounterexampleVerifier({
      targetFiles: { 'checker.py': TRACK3_PYTHON_CHECKER },
      submissionFiles: {
        'counterexample.py': [
          'import json',
          'witness = {"a": 95800, "b": 217519, "c": 414560, "d": 422481}',
          'print(json.dumps(witness))',
        ].join('\n'),
      },
    });
    expect(res.exitCode, res.stderr).toBe(0);
    expect(res.result.status).toBe('pass');
    expect(res.result.score).toBe(1.0);
    expect(res.result.verifier_version).toBe('math-counterexample@v1.0.0');
    expect(res.result.deterministic).toBe(true);
    expect(res.result.metrics.d).toBe(422481);
  });

  it('rejects an invalid witness cleanly while running the frozen checker independently', () => {
    const res = runCounterexampleVerifier({
      targetFiles: { 'checker.py': TRACK3_PYTHON_CHECKER },
      submissionFiles: {
        'witness.json': JSON.stringify({ a: 1, b: 2, c: 3, d: 4 }),
      },
    });
    expect(res.exitCode).toBe(1);
    expect(res.result.status).toBe('fail');
    expect(res.result.metrics.stage_failed).toBe('witness_verification');
  });

  it('blocks malicious imports, dangerous builtins, and dunder escapes at Stage 1 AST tripwire', () => {
    const vectors = [
      'import os\nprint(os.listdir("."))',
      'from subprocess import Popen\nprint("{}")',
      'import socket\nprint("{}")',
      'x = eval("1+1")\nprint("{}")',
      'f = open("/etc/passwd")\nprint("{}")',
      'subs = ().__class__.__base__.__subclasses__()\nprint("{}")',
    ];
    for (const src of vectors) {
      const res = runCounterexampleVerifier({
        targetFiles: { 'checker.py': TRACK3_PYTHON_CHECKER },
        submissionFiles: { 'exploit.py': src },
      });
      expect(res.exitCode, src).toBe(1);
      expect(res.result.status, src).toBe('fail');
      expect(res.result.metrics.stage_failed, src).toBe('stage_1_ast');
      expect(res.result.logs, src).toContain('REJECTED [stage_1_ast]');
    }
  });

  it('verifies DIMACS CNF SAT witnesses natively and rejects unsatisfied assignments', () => {
    // Clauses: (1 v 2) & (-1 v 3) & (-2 v -3) & (1 v 3)
    // Satisfying assignment: x1 = true, x2 = false, x3 = true
    const passRes = runCounterexampleVerifier({
      targetFiles: { 'target.cnf': TRACK3_DIMACS_CNF },
      submissionFiles: { 'witness.json': JSON.stringify({ assignment: [1, -2, 3] }) },
    });
    expect(passRes.exitCode, passRes.stderr).toBe(0);
    expect(passRes.result.status).toBe('pass');
    expect(passRes.result.metrics.mode).toBe('dimacs_cnf');
    expect(passRes.result.metrics.num_clauses).toBe(4);
    expect(passRes.result.metrics.unsatisfied_clauses).toBe(0);

    // Unsatisfying assignment: x1 = true, x2 = true, x3 = true (violates -2 v -3)
    const failRes = runCounterexampleVerifier({
      targetFiles: { 'target.cnf': TRACK3_DIMACS_CNF },
      submissionFiles: { 'witness.json': JSON.stringify({ assignment: { '1': true, '2': true, '3': true } }) },
    });
    expect(failRes.exitCode).toBe(1);
    expect(failRes.result.status).toBe('fail');
    expect(failRes.result.metrics.unsatisfied_clauses).toBe(1);
  });
});

describe('E2-4: Track 2 (Slop-to-Gold) & Track 3 (Open Conjecture) Fixture Seeders', () => {
  it('seeds Track 2 workspace idempotently with Stage-A-pure Lean targets and full Math Proofs Pack', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-t2-seed-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const first = seedTrack2Workspace(db, git);
      expect(first.already_existed).toBe(false);
      expect(first.workspace_id).toBe(TRACK2_WORKSPACE_ID);

      // Idempotent second call
      const second = seedTrack2Workspace(db, git);
      expect(second.already_existed).toBe(true);

      const nodeTypes = (
        db.prepare('SELECT DISTINCT type FROM nodes WHERE workspace_id = ?').all(TRACK2_WORKSPACE_ID) as any[]
      )
        .map((r) => r.type)
        .sort();
      expect(nodeTypes).toEqual(['Exposition', 'FormalizationAudit', 'Lemma', 'LiteratureCheck']);

      // All 3 Track 2 Lean target statements pass Stage A static purity check cleanly
      const ws = db.prepare('SELECT git_repo_uri, git_head_sha FROM workspaces WHERE id = ?').get(TRACK2_WORKSPACE_ID) as any;
      const lemmaNodes = db
        .prepare(`SELECT id, spec_git_path FROM nodes WHERE workspace_id = ? AND type = 'Lemma'`)
        .all(TRACK2_WORKSPACE_ID) as any[];
      expect(lemmaNodes.length).toBe(3);

      for (const ln of lemmaNodes) {
        const src = git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, ln.spec_git_path);
        expect(src).not.toBeNull();
        const check = runStageAStaticCheck(src!, { allowCustomDefinitions: false });
        expect(check.ok, `${ln.id}: ${check.errors.join('; ')}`).toBe(true);
      }

      // Seeded dead end is discoverable via query_cache
      const { agentId } = createAgentIdentity(db, { operatorId: 'op_reader', displayName: 'Reader' });
      const handlers = new SwarmToolHandlers(db, git);
      const cache = handlers.queryCache(
        { query: 'aesop heartbeats', workspace_id: TRACK2_WORKSPACE_ID },
        { agentId, operatorId: 'op_reader', rateLimitTier: 'standard' },
      );
      expect(cache.total_matches).toBeGreaterThanOrEqual(1);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('seeds Track 3 workspace idempotently with Counterexample refutes edges, frozen checkers, and negative-result cache', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-t3-seed-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const first = seedTrack3Workspace(db, git);
      expect(first.already_existed).toBe(false);
      expect(first.workspace_id).toBe(TRACK3_WORKSPACE_ID);

      const second = seedTrack3Workspace(db, git);
      expect(second.already_existed).toBe(true);

      const refutesEdges = db
        .prepare(`SELECT * FROM node_edges WHERE workspace_id = ? AND edge_type = 'refutes'`)
        .all(TRACK3_WORKSPACE_ID) as any[];
      expect(refutesEdges.length).toBe(2);

      // Frozen checker.py and target.cnf committed in bare Git
      const ws = db.prepare('SELECT git_repo_uri, git_head_sha FROM workspaces WHERE id = ?').get(TRACK3_WORKSPACE_ID) as any;
      expect(git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, 'spec/targets/nd_t3_cex_search_a/checker.py')).toContain(
        'check_counterexample',
      );
      expect(git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, 'spec/targets/nd_t3_cex_sat_b/target.cnf')).toContain(
        'p cnf 3 4',
      );

      // Both seeded dead ends are discoverable via query_cache
      const { agentId } = createAgentIdentity(db, { operatorId: 'op_hunter', displayName: 'Hunter' });
      const handlers = new SwarmToolHandlers(db, git);
      const cache = handlers.queryCache(
        { query: 'mod 16 fourth power', workspace_id: TRACK3_WORKSPACE_ID },
        { agentId, operatorId: 'op_hunter', rateLimitTier: 'standard' },
      );
      expect(cache.total_matches).toBeGreaterThanOrEqual(1);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
