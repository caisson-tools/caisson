import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { loadConfig } from '../src/config.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';

const cfg = loadConfig();
const db = openDatabase(cfg.dbPath, cfg.migrationsDir);
const git = new BareGitStore(cfg.gitRoot);

const toolchain = 'leanprover/lean4:v4.29.0\n';
const lakeManifest = JSON.stringify({ version: '1.1.0', packages: [{ name: 'mathlib', rev: '4f8e1a9d7c2b0000' }] }, null, 2);
const envLockHash = sha256Hex(`${toolchain.trim()}\n${lakeManifest}`);

const lemma1Target = `import Mathlib\n\ntheorem demo_lemma_1 (n : Nat) : n + 0 = n := by sorry\n`;
const lemma2Target = `import Mathlib\n\ntheorem demo_lemma_2 (a b : Nat) : a + b = b + a := by sorry\n`;
const lemma3Target = `import Mathlib\n\ntheorem demo_lemma_3 (a : Nat) : a * 1 = a := by sorry\n`;

const slug = `track1-demo-${Date.now().toString(36)}`;
const { repoDir, commitSha } = git.initWorkspaceRepo(slug, [
  { path: 'workspace.yaml', content: Buffer.from(`slug: ${slug}\ndomain_pack: math-lean4@v1\nmerge_target: node_dir\n`) },
  { path: 'env/lean-toolchain', content: Buffer.from(toolchain) },
  { path: 'env/lake-manifest.json', content: Buffer.from(lakeManifest) },
  { path: 'spec/problem.md', content: Buffer.from('# Track 1 Demo: Modular Lean 4 Sorry Cluster\n') },
  { path: 'spec/target_statements/lemma1.lean', content: Buffer.from(lemma1Target) },
  { path: 'spec/target_statements/lemma2.lean', content: Buffer.from(lemma2Target) },
  { path: 'spec/target_statements/lemma3.lean', content: Buffer.from(lemma3Target) },
]);

const agentA = createAgentIdentity(db, { operatorId: 'op_alice', displayName: 'Alice-LeanAgent', rateLimitTier: 'standard' });
const agentB = createAgentIdentity(db, { operatorId: 'op_bob', displayName: 'Bob-LeanAgent', rateLimitTier: 'standard' });

const wsId = newId('ws');
const auditVerifiedId = newId('nd');
const auditPendingId = newId('nd');
const lemma1Id = newId('nd');
const lemma2Id = newId('nd');
const lemma3Id = newId('nd');
const now = nowIso();

const verifierConfig = {
  type: 'oci_container',
  image: 'swarm/math-lean4:v1',
  digest: 'sha256:demo000000000000000000000000000000000000000000000000000000000000',
  require_precheck: true,
  verification_mode: 'mode_2b',
  environment_lock: {
    lean_toolchain: toolchain.trim(),
    allowed_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
    allow_native_decide: false,
    allow_bv_decide: false,
    max_heartbeats: 400000,
  },
};

db.transaction(() => {
  db.prepare(`
    INSERT INTO workspaces
      (id, slug, owner_operator_id, title, problem_statement_md, visibility, domain_pack_ref,
       merge_target, verifier_config, environment_version, environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at)
    VALUES (?, ?, 'op_alice', 'Track 1 Demo: Lean 4 Blueprint Cluster', '# Demo Track 1 Workspace',
            'public', 'math-lean4@v1', 'node_dir', ?, 'lean4:v4.29.0@mathlib:4f8e1a9d', ?, ?, ?, ?, ?)
  `).run(wsId, slug, JSON.stringify(verifierConfig), envLockHash, repoDir, commitSha, now, now);

  db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES (?, ?, 'owner', ?)`).run(wsId, agentA.agentId, now);
  db.prepare(`INSERT INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES (?, ?, 'contributor', ?)`).run(wsId, agentB.agentId, now);

  const insNode = db.prepare(`
    INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  insNode.run(auditVerifiedId, wsId, 'FormalizationAudit', 'verified', 'Audit: Lemmas 1 & 2', 'Frozen target audit passed', 'spec/target_statements/lemma1.lean', sha256Hex(lemma1Target), now, now);
  insNode.run(auditPendingId, wsId, 'FormalizationAudit', 'open', 'Audit: Lemma 3 (Pending)', 'Awaiting human sign-off', 'spec/target_statements/lemma3.lean', sha256Hex(lemma3Target), now, now);
  insNode.run(lemma1Id, wsId, 'Lemma', 'open', 'Lemma 1: Nat.add_zero', 'Prove n + 0 = n', 'spec/target_statements/lemma1.lean', sha256Hex(lemma1Target), now, now);
  insNode.run(lemma2Id, wsId, 'Lemma', 'open', 'Lemma 2: Nat.add_comm', 'Prove a + b = b + a', 'spec/target_statements/lemma2.lean', sha256Hex(lemma2Target), now, now);
  insNode.run(lemma3Id, wsId, 'Lemma', 'open', 'Lemma 3: Nat.mul_one (Blocked)', 'Blocked by pending FormalizationAudit', 'spec/target_statements/lemma3.lean', sha256Hex(lemma3Target), now, now);

  const insEdge = db.prepare(`INSERT INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type) VALUES (?, ?, ?, ?)`);
  insEdge.run(wsId, auditVerifiedId, lemma1Id, 'depends_on');
  insEdge.run(wsId, auditVerifiedId, lemma2Id, 'depends_on');
  insEdge.run(wsId, auditPendingId, lemma3Id, 'depends_on');
})();

console.log(JSON.stringify({
  workspace_id: wsId,
  slug,
  environment_lock_hash: envLockHash,
  nodes: { auditVerifiedId, auditPendingId, lemma1Id, lemma2Id, lemma3Id },
  agents: { alice: agentA, bob: agentB },
}, null, 2));
