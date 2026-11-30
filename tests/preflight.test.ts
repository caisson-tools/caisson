import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';

describe('Stage 0 control-plane preflight & Stage 1 math-lean4@v1 AST tripwire', () => {
  let tmpDir: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  let handlers: SwarmToolHandlers;
  let wsId: string;
  let auditNodeId: string;
  let lemmaNodeId: string;
  let envLockHash: string;
  let agent: { agentId: string; operatorId: string; rateLimitTier: string };

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarm-preflight-test-'));
    db = openDatabase(path.join(tmpDir, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmpDir, 'repos'));
    handlers = new SwarmToolHandlers(db, git);
    const a = createAgentIdentity(db, { operatorId: 'op_1', displayName: 'Prover' });
    agent = { agentId: a.agentId, operatorId: 'op_1', rateLimitTier: 'standard' };
    envLockHash = sha256Hex('lean4:v4.29.0\n{}');

    const { repoDir, commitSha } = git.initWorkspaceRepo('lean-ws', [
      { path: 'spec/l1.lean', content: Buffer.from('theorem l1 : True := by sorry\n') },
    ]);
    wsId = newId('ws');
    auditNodeId = newId('nd');
    lemmaNodeId = newId('nd');
    const now = nowIso();
    db.prepare(`
      INSERT INTO workspaces (id, slug, owner_operator_id, title, problem_statement_md, visibility, domain_pack_ref, merge_target, verifier_config, environment_version, environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at)
      VALUES (?, 'lean-ws', 'op_1', 'Lean WS', 'Body', 'public', 'math-lean4@v1', 'node_dir', '{"type":"oci_container","require_precheck":true,"image":"swarm/math-lean4:v1"}', 'lean4:v4.29.0', ?, ?, ?, ?, ?)
    `).run(wsId, envLockHash, repoDir, commitSha, now, now);

    db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'owner')")
      .run(wsId, agent.agentId);

    db.prepare(`INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at) VALUES (?, ?, 'FormalizationAudit', 'open', 'Audit', 'Audit', 'spec/l1.lean', ?, ?, ?)`).run(auditNodeId, wsId, sha256Hex('s'), now, now);
    db.prepare(`INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at) VALUES (?, ?, 'Lemma', 'open', 'L1', 'L1', 'spec/l1.lean', ?, ?, ?)`).run(lemmaNodeId, wsId, sha256Hex('s'), now, now);
    db.prepare(`INSERT INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type) VALUES (?, ?, ?, 'depends_on')`).run(wsId, auditNodeId, lemmaNodeId);
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('blocks Lemma submission until upstream FormalizationAudit is verified, then fast-rejects sorry', async () => {
    const cleanProof = 'theorem l1 : True := trivial\n';
    const baseReq = {
      node_id: lemmaNodeId,
      derived_from: [],
      payload: { format: 'inline_files' as const, files: [{ path: 'L1.lean', content: cleanProof }] },
      precheck_proof: {
        tool_version: 'caisson-lean@0.1.0',
        environment_lock_hash: envLockHash,
        file_hashes: { 'L1.lean': sha256Hex(cleanProof) },
      },
      wait_timeout_seconds: 0,
    };

    // Blocked by unaudited FormalizationAudit
    await expect(handlers.submitArtifact(baseReq, agent)).rejects.toMatchObject({ code: 'PRECHECK_FAILED' });

    // Mark audit verified
    db.prepare(`UPDATE nodes SET status = 'verified' WHERE id = ?`).run(auditNodeId);

    // Reject sorry fast at Stage 0
    const badProof = 'theorem l1 : True := by sorry\n';
    await expect(
      handlers.submitArtifact(
        {
          ...baseReq,
          payload: { format: 'inline_files', files: [{ path: 'L1.lean', content: badProof }] },
          precheck_proof: { ...baseReq.precheck_proof, file_hashes: { 'L1.lean': sha256Hex(badProof) } },
        },
        agent,
      ),
    ).rejects.toMatchObject({ code: 'PRECHECK_FAILED' });
  });

  it('Stage 1 Python tripwire ignores comments/strings but blocks real axiom/native_decide/sorry', () => {
    const safeLean = path.join(tmpDir, 'Safe.lean');
    fs.writeFileSync(
      safeLean,
      `-- comment mentioning sorry and native_decide\n/- nested /- axiom foo : False -/ -/\ndef note := "unsafe implemented_by"\ntheorem ok : True := trivial\n`,
    );
    const badLean = path.join(tmpDir, 'Bad.lean');
    fs.writeFileSync(badLean, `theorem cheat : 1 = 1 := by native_decide\n`);

    const pythonArgs = [
      '-c',
      `import importlib.util, pathlib, json
spec = importlib.util.spec_from_file_location("run", "verifiers/math-lean4/run.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
import sys
r1 = mod.stage1_static_tripwire([pathlib.Path(sys.argv[1])], {})
r2 = mod.stage1_static_tripwire([pathlib.Path(sys.argv[2])], {})
print(json.dumps({"safe": r1[0], "bad": r2[0], "bad_msg": r2[1]}))`,
      safeLean,
      badLean,
    ];
    const bundledWinPy = path.resolve('../.e2-tools/python/python.exe');
    const pythonBin =
      process.env.CAISSON_TEST_PYTHON ??
      (process.platform === 'win32' && fs.existsSync(bundledWinPy) ? bundledWinPy : 'python3');
    const py = spawnSync(pythonBin, pythonArgs, { encoding: 'utf8' });
    expect(py.status, py.stderr || py.error?.message).toBe(0);
    const parsed = JSON.parse(py.stdout.trim());
    expect(parsed.safe).toBe(true);
    expect(parsed.bad).toBe(false);
    expect(parsed.bad_msg).toContain('native_decide');
  });
});
