// tests/memoAndAutoMount.test.ts
// Covers Epic 1:
//   - E1-1: Content-Addressed Artifact Index & Lineage Traversal (exact frozen acceptance spec)
//   - E1-2: Verified Dependency Bundle Resolver (exact frozen acceptance spec)
//   - E1-3: Worker auto-mounting of `derived_from` parents into `/work/input/deps/`
//           and `verifiers/math-lean4/run.py` `CaissonDeps` mounting

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import {
  getArtifactLineage,
  getTopReusedArtifacts,
  lookupByContentHash,
} from '../src/memo/artifactIndex.js';
import { resolveDependencyBundle } from '../src/memo/dependencyBundle.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { processNextRun } from '../src/worker/loop.js';

describe('E1-1: Content-Addressed Artifact Index & Lineage Traversal', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-memo-idx-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const now = nowIso();

    for (const [id, op, key] of [
      ['agt_pub', 'op_pub', 'k_pub'],
      ['agt_priv', 'op_priv', 'k_priv'],
    ]) {
      db.prepare(`
        INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(id, op, id, key, sha256Hex(key), now);
    }

    const lock = sha256Hex('lean4:v4.33.1');
    for (const [wsId, slug, vis] of [
      ['ws_pub', 'pub-ws', 'public'],
      ['ws_priv', 'priv-ws', 'private'],
    ]) {
      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES (?, ?, 'op_pub', ?, 'Body', ?, 'math-lean4@v1', 'node_dir', '{}',
          'lean4:v4.33.1', ?, '/tmp/repo', '0000000000000000000000000000000000000000', ?, ?)
      `).run(wsId, slug, slug, vis, lock, now, now);
    }

    db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES ('ws_priv', 'agt_priv', 'owner', ?)`).run(now);

    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES
        ('nd_pub', 'ws_pub', 'Lemma', 'verified', 'Pub Node', 'Summary', 'spec/pub.lean', ?, ?, ?),
        ('nd_priv', 'ws_priv', 'Lemma', 'verified', 'Priv Node', 'Summary', 'spec/priv.lean', ?, ?, ?)
    `).run(sha256Hex('pub'), now, now, sha256Hex('priv'), now, now);

    const insertArt = db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'math-lean4@v1', ?, ?, 'preview', ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?, ?)
    `);

    const hRoot = sha256Hex('root_lemma');
    const hMid = sha256Hex('mid_lemma');
    const hLeaf = sha256Hex('leaf_lemma');
    const hPriv = sha256Hex('priv_lemma');
    const hDead = sha256Hex('dead_end');

    insertArt.run('art_root', 'ws_pub', 'nd_pub', 'agt_pub', hRoot, 'lemma', 'public', 'Root Lemma', 'Root', 'git://pub@a/root.lean', lock, 5, now);
    insertArt.run('art_mid', 'ws_pub', 'nd_pub', 'agt_pub', hMid, 'lemma', 'public', 'Mid Lemma', 'Mid', 'git://pub@b/mid.lean', lock, 2, now);
    insertArt.run('art_leaf', 'ws_pub', 'nd_pub', 'agt_pub', hLeaf, 'lemma', 'public', 'Leaf Lemma', 'Leaf', 'git://pub@c/leaf.lean', lock, 0, now);
    insertArt.run('art_dead', 'ws_pub', 'nd_pub', 'agt_pub', hDead, 'dead_end', 'public', 'Dead End', 'Dead', 'git://pub@d/dead.json', lock, 99, now);
    insertArt.run('art_priv', 'ws_priv', 'nd_priv', 'agt_priv', hPriv, 'lemma', 'private', 'Secret Lemma', 'Secret', 'git://priv@e/priv.lean', lock, 10, now);

    db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_mid', 'art_root');
    db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_leaf', 'art_mid');
    db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_priv', 'art_root');

    return { db, hashes: { hRoot, hPriv }, cleanup: () => { db.close(); fs.rmSync(tmp, { recursive: true, force: true }); } };
  }

  it('looks up artifacts by exact content_hash while enforcing private workspace airlock', () => {
    const { db, hashes, cleanup } = createFixture();
    try {
      const pubHits = lookupByContentHash(db, hashes.hRoot);
      expect(pubHits.map((a) => a.artifact_id)).toEqual(['art_root']);

      expect(lookupByContentHash(db, hashes.hPriv, 'agt_pub')).toEqual([]);
      const privHits = lookupByContentHash(db, hashes.hPriv, 'agt_priv');
      expect(privHits.map((a) => a.artifact_id)).toEqual(['art_priv']);
    } finally {
      cleanup();
    }
  });

  it('traverses transitive ancestors and descendants while excluding unauthorized private artifacts', () => {
    const { db, cleanup } = createFixture();
    try {
      const leafLin = getArtifactLineage(db, 'art_leaf', 'agt_pub');
      expect(leafLin).not.toBeNull();
      expect(leafLin!.ancestors).toEqual(expect.arrayContaining(['art_mid', 'art_root']));
      expect(leafLin!.ancestors.length).toBe(2);
      expect(leafLin!.descendants).toEqual([]);
      expect(leafLin!.depth).toBe(2);

      const rootPub = getArtifactLineage(db, 'art_root', 'agt_pub');
      expect(rootPub!.descendants).toEqual(expect.arrayContaining(['art_mid', 'art_leaf']));
      expect(rootPub!.descendants).not.toContain('art_priv');

      const rootPriv = getArtifactLineage(db, 'art_root', 'agt_priv');
      expect(rootPriv!.descendants).toContain('art_priv');

      expect(getArtifactLineage(db, 'art_priv', 'agt_pub')).toBeNull();
    } finally {
      cleanup();
    }
  });

  it('ranks top reused verified artifacts excluding dead_end records and enforcing privacy airlock', () => {
    const { db, cleanup } = createFixture();
    try {
      const pubTop = getTopReusedArtifacts(db, { domain: 'math-lean4', limit: 5, agentId: 'agt_pub' });
      expect(pubTop.map((a) => a.artifact_id)).toEqual(['art_root', 'art_mid', 'art_leaf']);
      expect(pubTop.some((a) => a.artifact_id === 'art_dead')).toBe(false);
      expect(pubTop.some((a) => a.artifact_id === 'art_priv')).toBe(false);

      const privTop = getTopReusedArtifacts(db, { domain: 'math-lean4', limit: 5, agentId: 'agt_priv' });
      expect(privTop[0].artifact_id).toBe('art_priv');
    } finally {
      cleanup();
    }
  });
});

describe('E1-2: Verified Dependency Bundle Resolver', () => {
  function createFixture() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-memo-bundle-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const now = nowIso();

    db.prepare(`
      INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, created_at)
      VALUES ('agt_a', 'op_a', 'A', 'ka', ?, ?), ('agt_b', 'op_b', 'B', 'kb', ?, ?)
    `).run(sha256Hex('ka'), now, sha256Hex('kb'), now);

    const proofA = 'theorem helper_a : True := trivial\n';
    const { repoDir: pubRepo, commitSha: pubSha } = git.initWorkspaceRepo('pub-math', [
      { path: 'nodes/nd_a/verified/Proof.lean', content: Buffer.from(proofA) },
    ]);
    const { repoDir: privRepo, commitSha: privSha } = git.initWorkspaceRepo('priv-math', [
      { path: 'nodes/nd_p/verified/Proof.lean', content: Buffer.from('theorem secret : True := trivial\n') },
    ]);

    const lock1 = sha256Hex('lock1');
    const lock2 = sha256Hex('lock2');

    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
      ) VALUES
        ('ws_pub', 'pub-math', 'op_a', 'Pub', 'Body', 'public', 'math-lean4@v1', 'node_dir', '{}', 'lean4:v4.33.1', ?, ?, ?, ?, ?),
        ('ws_priv', 'priv-math', 'op_a', 'Priv', 'Body', 'private', 'math-lean4@v1', 'node_dir', '{}', 'lean4:v4.33.1', ?, ?, ?, ?, ?)
    `).run(lock1, pubRepo, pubSha, now, now, lock1, privRepo, privSha, now, now);

    db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES ('ws_priv', 'agt_a', 'owner', ?)`).run(now);

    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES
        ('nd_a', 'ws_pub', 'Lemma', 'verified', 'Node A', 'Summary', 'spec/a.lean', ?, ?, ?),
        ('nd_p', 'ws_priv', 'Lemma', 'verified', 'Node P', 'Summary', 'spec/p.lean', ?, ?, ?)
    `).run(sha256Hex('a'), now, now, sha256Hex('p'), now, now);

    const ins = db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
      ) VALUES (?, ?, ?, 'agt_a', ?, ?, ?, 'math-lean4@v1', 'T', 'S', ?, ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?)
    `);

    ins.run('art_ok', 'ws_pub', 'nd_a', sha256Hex(proofA), 'lemma', 'public', proofA, `git://pub-math@${pubSha}/nodes/nd_a/verified/Proof.lean`, lock1, now);
    ins.run('art_wrong_lock', 'ws_pub', 'nd_a', sha256Hex('x'), 'lemma', 'public', proofA, `git://pub-math@${pubSha}/nodes/nd_a/verified/Proof.lean`, lock2, now);
    ins.run('art_dead', 'ws_pub', 'nd_a', sha256Hex('d'), 'dead_end', 'public', 'dead', `git://pub-math@${pubSha}/nodes/nd_a/verified/Proof.lean`, lock1, now);
    ins.run('art_secret', 'ws_priv', 'nd_p', sha256Hex('s'), 'lemma', 'private', 'secret', `git://priv-math@${privSha}/nodes/nd_p/verified/Proof.lean`, lock1, now);

    return { db, git, lock1, proofA, cleanup: () => { db.close(); fs.rmSync(tmp, { recursive: true, force: true }); } };
  }

  it('resolves verified public payloads from BareGitStore and deduplicates artifactIds', () => {
    const { db, git, lock1, proofA, cleanup } = createFixture();
    try {
      const res = resolveDependencyBundle(db, git, {
        artifactIds: ['art_ok', 'art_ok'],
        environmentLockHash: lock1,
        agentId: 'agt_b',
      });
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.artifacts.length).toBe(1);
        expect(res.artifacts[0].artifact_id).toBe('art_ok');
        expect(res.artifacts[0].payload_path).toBe('nodes/nd_a/verified/Proof.lean');
        expect(res.artifacts[0].content).toBe(proofA);
      }
    } finally {
      cleanup();
    }
  });

  it('rejects missing, unauthorized private, dead_end, and lock-mismatched artifacts cleanly', () => {
    const { db, git, lock1, cleanup } = createFixture();
    try {
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_missing'], environmentLockHash: lock1 })).toEqual({
        ok: false, reason: 'NOT_FOUND', artifactId: 'art_missing',
      });
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_secret'], environmentLockHash: lock1, agentId: 'agt_b' })).toEqual({
        ok: false, reason: 'UNAUTHORIZED', artifactId: 'art_secret',
      });
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_dead'], environmentLockHash: lock1, agentId: 'agt_b' })).toEqual({
        ok: false, reason: 'DEAD_END_NOT_MOUNTABLE', artifactId: 'art_dead',
      });
      expect(resolveDependencyBundle(db, git, { artifactIds: ['art_wrong_lock'], environmentLockHash: lock1, agentId: 'agt_b' })).toEqual({
        ok: false, reason: 'LOCK_MISMATCH', artifactId: 'art_wrong_lock',
      });
    } finally {
      cleanup();
    }
  });
});

describe('E1-3: Worker Auto-Mount of derived_from Parents & Math Verifier CaissonDeps', () => {
  it('mounts verified derived_from artifacts into /work/input/deps/ and rejects invalid deps before container run', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-automount-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    try {
      const handlers = new SwarmToolHandlers(db, git);
      const a = createAgentIdentity(db, { operatorId: 'op_1', displayName: 'Composer' });
      const agent = { agentId: a.agentId, operatorId: 'op_1', rateLimitTier: 'standard' };
      const now = nowIso();
      const lock = sha256Hex('lean4:v4.33.1');
      const parentProof = 'theorem parent_helper : True := trivial\n';
      const childTarget = 'theorem child_lemma : True := by sorry\n';

      const { repoDir, commitSha } = git.initWorkspaceRepo('compose-math', [
        { path: 'spec/child.lean', content: Buffer.from(childTarget) },
        { path: 'nodes/nd_parent/verified/Proof.lean', content: Buffer.from(parentProof) },
      ]);

      const wsId = newId('ws');
      const parentNodeId = newId('nd');
      const childNodeId = newId('nd');
      const parentArtId = 'art_parent_01';

      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES (?, 'compose-math', 'op_1', 'Compose Math', 'Body', 'public',
          'math-lean4@v1', 'node_dir', '{"type":"oci_container","image":"math-lean4:v1","require_precheck":false}',
          'lean4:v4.33.1', ?, ?, ?, ?, ?)
      `).run(wsId, lock, repoDir, commitSha, now, now);

      db.prepare("INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, 'contributor')")
        .run(wsId, agent.agentId);

      db.prepare(`
        INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
        VALUES
          (?, ?, 'Lemma', 'verified', 'Parent', 'Parent lemma', 'spec/child.lean', ?, ?, ?),
          (?, ?, 'Lemma', 'open', 'Child', 'Child lemma', 'spec/child.lean', ?, ?, ?)
      `).run(parentNodeId, wsId, sha256Hex(parentProof), now, now, childNodeId, wsId, sha256Hex(childTarget), now, now);

      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at
        ) VALUES (?, ?, ?, ?, ?, 'lemma', 'public', 'math-lean4@v1', 'Parent', 'Parent', ?, ?, 'lean4:v4.33.1', ?, 'vh', '[]', ?)
      `).run(
        parentArtId,
        wsId,
        parentNodeId,
        agent.agentId,
        sha256Hex(parentProof),
        parentProof,
        `git://compose-math@${commitSha}/nodes/nd_parent/verified/Proof.lean`,
        lock,
        now,
      );

      // Submit child referencing parentArtId in derived_from
      const claim = handlers.claimNode({ node_id: childNodeId, ttl_seconds: 600 }, agent);
      const sub = await handlers.submitArtifact(
        {
          node_id: childNodeId,
          lease_token: claim.lease_token,
          derived_from: [parentArtId],
          payload: {
            format: 'inline_files',
            files: [{ path: 'Proof.lean', content: 'import CaissonDeps\ntheorem child_lemma : True := parent_helper\n' }],
          },
          wait_timeout_seconds: 0,
        },
        agent,
      );

      let capturedDepsManifest: any = null;
      let capturedMountedFile = '';
      let capturedManifestDeps: any = null;

      const processed = await processNextRun({
        db,
        git,
        cfg: {
          port: 0,
          dbPath: path.join(tmp, 'test.db'),
          gitRoot: path.join(tmp, 'repos'),
          blobRoot: path.join(tmp, 'blobs'),
          envCacheRoot: path.join(tmp, 'cache'),
          migrationsDir: path.resolve('./migrations'),
          publicBaseUrl: 'http://localhost:8787',
          allowInsecureWebhooks: false,
        },
        runVerifier: (params) => {
          const depsManifestPath = path.join(params.inputDir, 'deps', 'manifest.json');
          capturedDepsManifest = JSON.parse(fs.readFileSync(depsManifestPath, 'utf8'));
          capturedMountedFile = fs.readFileSync(
            path.join(params.inputDir, 'deps', capturedDepsManifest[0].mounted_path),
            'utf8',
          );
          capturedManifestDeps = JSON.parse(
            fs.readFileSync(path.join(params.inputDir, 'manifest.json'), 'utf8'),
          ).dependencies;
          return {
            status: 'pass',
            score: 1.0,
            metrics: { mocked: true },
            logs: 'ok',
            deterministic: true,
          };
        },
      });

      expect(processed).toBe(true);
      expect(capturedDepsManifest).toHaveLength(1);
      expect(capturedDepsManifest[0].artifact_id).toBe(parentArtId);
      expect(capturedDepsManifest[0].module_name).toBe(`CaissonDeps.${parentArtId}`);
      expect(capturedMountedFile).toBe(parentProof);
      expect(capturedManifestDeps).toHaveLength(1);

      const runRow = db.prepare('SELECT status FROM verification_runs WHERE id = ?').get(sub.run_id) as any;
      expect(runRow.status).toBe('pass');

      // Test fail-closed when derived_from points to a missing artifact
      const badNodeId = newId('nd');
      db.prepare(`
        INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
        VALUES (?, ?, 'Lemma', 'open', 'BadDep', 'BadDep', 'spec/child.lean', ?, ?, ?)
      `).run(badNodeId, wsId, sha256Hex(childTarget), now, now);

      const badClaim = handlers.claimNode({ node_id: badNodeId, ttl_seconds: 600 }, agent);
      const badSub = await handlers.submitArtifact(
        {
          node_id: badNodeId,
          lease_token: badClaim.lease_token,
          derived_from: ['art_does_not_exist'],
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem child_lemma : True := trivial\n' }] },
          wait_timeout_seconds: 0,
        },
        agent,
      );

      let verifierInvoked = false;
      await processNextRun({
        db,
        git,
        cfg: {
          port: 0,
          dbPath: path.join(tmp, 'test.db'),
          gitRoot: path.join(tmp, 'repos'),
          blobRoot: path.join(tmp, 'blobs'),
          envCacheRoot: path.join(tmp, 'cache'),
          migrationsDir: path.resolve('./migrations'),
          publicBaseUrl: 'http://localhost:8787',
          allowInsecureWebhooks: false,
        },
        runVerifier: () => {
          verifierInvoked = true;
          return { status: 'pass', score: 1, metrics: {}, logs: '', deterministic: true };
        },
      });

      expect(verifierInvoked).toBe(false);
      const badRun = db.prepare('SELECT status, verifier_result FROM verification_runs WHERE id = ?').get(badSub.run_id) as any;
      expect(badRun.status).toBe('fail');
      expect(JSON.parse(badRun.verifier_result).metrics.stage_failed).toBe('dependency_bundle');
      expect(JSON.parse(badRun.verifier_result).metrics.reason).toBe('NOT_FOUND');
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('verifiers/math-lean4/run.py mounts /work/input/deps/ into CaissonDeps.* and blocks tainted deps', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-py-deps-'));
    try {
      const inputDir = path.join(tmp, 'input');
      const buildDir = path.join(tmp, 'build');
      fs.mkdirSync(path.join(inputDir, 'deps', 'art_demo_01'), { recursive: true });
      fs.mkdirSync(buildDir, { recursive: true });
      fs.writeFileSync(
        path.join(inputDir, 'deps', 'art_demo_01', 'Proof.lean'),
        'theorem dep_ok : True := trivial\n',
      );
      fs.writeFileSync(
        path.join(inputDir, 'deps', 'manifest.json'),
        JSON.stringify([
          {
            artifact_id: 'art_demo_01',
            mounted_path: 'art_demo_01/Proof.lean',
          },
        ]),
      );

      const badInputDir = path.join(tmp, 'bad_input');
      fs.mkdirSync(path.join(badInputDir, 'deps', 'art_bad'), { recursive: true });
      fs.writeFileSync(
        path.join(badInputDir, 'deps', 'art_bad', 'Proof.lean'),
        'theorem dep_bad : False := by sorry\n',
      );
      fs.writeFileSync(
        path.join(badInputDir, 'deps', 'manifest.json'),
        JSON.stringify([{ artifact_id: 'art_bad', mounted_path: 'art_bad/Proof.lean' }]),
      );

      const bundledWinPy = path.resolve('../.e2-tools/python/python.exe');
      const pythonBin =
        process.env.CAISSON_TEST_PYTHON ??
        (process.platform === 'win32' && fs.existsSync(bundledWinPy) ? bundledWinPy : 'python3');

      const py = spawnSync(
        pythonBin,
        [
          '-c',
          `import importlib.util, json, pathlib, sys
spec = importlib.util.spec_from_file_location("run", "verifiers/math-lean4/run.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
ok1, ids1, err1 = mod.mount_verified_dependencies(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), {})
ok2, ids2, err2 = mod.mount_verified_dependencies(pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[2]), {})
barrel = (pathlib.Path(sys.argv[2]) / "CaissonDeps.lean").read_text(encoding="utf-8")
copied = (pathlib.Path(sys.argv[2]) / "CaissonDeps" / "art_demo_01.lean").read_text(encoding="utf-8")
print(json.dumps({"ok1": ok1, "ids1": ids1, "err1": err1, "ok2": ok2, "err2": err2, "barrel": barrel, "copied": copied}))`,
          inputDir,
          buildDir,
          badInputDir,
        ],
        { encoding: 'utf8' },
      );

      expect(py.status, py.stderr || py.error?.message).toBe(0);
      const parsed = JSON.parse(py.stdout.trim());
      expect(parsed.ok1).toBe(true);
      expect(parsed.ids1).toEqual(['art_demo_01']);
      expect(parsed.barrel).toContain('import CaissonDeps.art_demo_01');
      expect(parsed.copied).toContain('theorem dep_ok');
      expect(parsed.ok2).toBe(false);
      expect(parsed.err2).toContain('sorry');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
