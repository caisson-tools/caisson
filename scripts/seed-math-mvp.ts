// scripts/seed-math-mvp.ts
// Drop-in Track 1 Math MVP workspace seeder for Caisson Stage-0 (SQLite WAL+FTS5 + Bare Git).
// Seeds ws_math_mvp (PrimeNumberTheoremAnd @ f55e8555, Lean v4.33.1 / Mathlib 0df444a),
// 10 FormalizationAudit -> Lemma DAG pairs, dependency edges, pinned env files, and 2 high-signal dead_ends.
//
// Usage:
//   npx tsx scripts/seed-math-mvp.ts
//   npx tsx scripts/seed-math-mvp.ts --freeze --operator op_founder_01   # Optional immediate Stage-C freeze

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { openDatabase, sha256Hex, nowIso } from '../src/db/sqlite.js';
import { BareGitStore, type SubmissionFile } from '../src/storage/gitStore.js';

const WORKSPACE_ID = 'ws_math_mvp';
const WORKSPACE_SLUG = 'pnt-zeta-mvp';
const SYSTEM_AGENT_ID = 'agt_caisson_math_seeder';
const OWNER_OPERATOR_ID = process.env.CAISSON_OWNER_OPERATOR_ID ?? 'op_caisson_founder';

interface AuditReceiptDraft {
  node_id: string;
  audit_node_id: string;
  target_declaration: string;
  target_file: string;
  target_sha256: string;
  source_reference: string;
  edge_case_notes: string;
  human_signoff: { required: boolean; operator_id: string | null; signed_at: string | null };
}

interface EnvLock {
  upstream_repo: string;
  upstream_commit_sha: string;
  lean_toolchain: string;
  mathlib_rev: string;
  environment_version: string;
  lake_manifest_sha256: string;
  environment_lock_hash: string;
  allowed_axioms: string[];
  allow_native_decide: boolean;
  allow_bv_decide: boolean;
  max_heartbeats: number;
  mode_2b_timeout_seconds: number;
}

const LEMMA_META: Array<{
  nodeId: string;
  auditNodeId: string;
  title: string;
  dependsOn: string[];
  tags: string[];
}> = [
  { nodeId: 'nd_math01_one_div_cpow', auditNodeId: 'nd_audit01_one_div_cpow', title: 'Reciprocal of complex power: 1 / x^s = x^(-s)', dependsOn: [], tags: ['lean4', 'cpow', 'pnt'] },
  { nodeId: 'nd_math02_div_rpow_neg', auditNodeId: 'nd_audit02_div_rpow_neg', title: 'Quotient of real powers: x^s / y^s = (y / x)^(-s)', dependsOn: [], tags: ['lean4', 'rpow', 'pnt'] },
  { nodeId: 'nd_math03_harmonic_icc0', auditNodeId: 'nd_audit03_harmonic_icc0', title: 'Harmonic sum index shift dropping i = 0 term', dependsOn: [], tags: ['lean4', 'finset', 'harmonic-sum'] },
  { nodeId: 'nd_math04_conj_zeta_conj', auditNodeId: 'nd_audit04_conj_zeta_conj', title: 'Schwarz reflection of zeta: conj (zeta (conj s)) = zeta s', dependsOn: [], tags: ['lean4', 'riemann-zeta', 'schwarz-reflection'] },
  { nodeId: 'nd_math05_zeta_conj', auditNodeId: 'nd_audit05_zeta_conj', title: 'Conjugation equivariance: zeta (conj s) = conj (zeta s)', dependsOn: ['nd_math04_conj_zeta_conj'], tags: ['lean4', 'riemann-zeta', 'dependent-lemma'] },
  { nodeId: 'nd_math06_sawtooth_bound', auditNodeId: 'nd_audit06_sawtooth_bound', title: 'Euler-Maclaurin sawtooth bound: |floor(x) + 1/2 - x| <= 1/2', dependsOn: [], tags: ['lean4', 'euler-maclaurin', 'floor'] },
  { nodeId: 'nd_math07_tail_integrable', auditNodeId: 'nd_audit07_tail_integrable', title: 'Integrability of Euler-Maclaurin zeta tail on (N, inf)', dependsOn: ['nd_math06_sawtooth_bound'], tags: ['lean4', 'measure-theory', 'euler-maclaurin'] },
  { nodeId: 'nd_math08_zeta_tail_deriv', auditNodeId: 'nd_audit08_zeta_tail_deriv', title: 'Differentiation under integral sign for zeta tail', dependsOn: ['nd_math06_sawtooth_bound', 'nd_math07_tail_integrable'], tags: ['lean4', 'leibniz-rule', 'euler-maclaurin'] },
  { nodeId: 'nd_math09_log_deriv_residue', auditNodeId: 'nd_audit09_log_deriv_residue', title: "Abstract simple-pole log-derivative residue: f'/f + 1/(s-p) = O(1)", dependsOn: [], tags: ['lean4', 'asymptotics', 'meromorphic'] },
  { nodeId: 'nd_math10_zeta_log_deriv_res', auditNodeId: 'nd_audit10_zeta_log_deriv_res', title: "Riemann zeta log-derivative simple pole at s = 1", dependsOn: ['nd_math09_log_deriv_residue'], tags: ['lean4', 'riemann-zeta', 'milestone'] },
];

function main(): void {
  const repoRoot = process.cwd();
  const dbPath = process.env.DB_PATH ?? path.join(repoRoot, 'data', 'caisson.db');
  const gitRoot = process.env.GIT_ROOT ?? path.join(repoRoot, 'data', 'repos');
  const migrationsDir = path.join(repoRoot, 'migrations');

  const envLock: EnvLock = JSON.parse(
    fs.readFileSync(path.join(repoRoot, 'env', 'environment-lock.json'), 'utf8'),
  );
  const leanToolchain = fs.readFileSync(path.join(repoRoot, 'env', 'lean-toolchain'), 'utf8');
  const lakeManifest = fs.readFileSync(path.join(repoRoot, 'env', 'lake-manifest.json'), 'utf8');
  const lakefileToml = fs.readFileSync(path.join(repoRoot, 'env', 'lakefile.toml'), 'utf8');
  const problemMd = fs.readFileSync(path.join(repoRoot, 'spec', 'problem.md'), 'utf8');

  // Recompute deterministic lock hash from disk to guarantee exact parity with caisson-lean precheck
  const computedLockHash = sha256Hex(`${leanToolchain.trim()}\n${lakeManifest}`);
  if (computedLockHash !== envLock.environment_lock_hash) {
    throw new Error(
      `environment_lock_hash mismatch: expected ${envLock.environment_lock_hash}, got ${computedLockHash}`,
    );
  }

  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  const ts = nowIso();

  // Ensure seeder system identity exists for dead-end provenance
  const seederPrefix = 'csn_sys_seed';
  db.prepare(`
    INSERT OR IGNORE INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'internal', ?)
  `).run(
    SYSTEM_AGENT_ID,
    OWNER_OPERATOR_ID,
    'Caisson Math Fixture Seeder',
    seederPrefix,
    sha256Hex(`internal-non-login-${crypto.randomBytes(16).toString('hex')}`),
    JSON.stringify({ kind: 'system_seeder' }),
    ts,
  );

  // Build initial files for the bare Git repository
  const verifierImage =
    process.env.CAISSON_MATH_VERIFIER_IMAGE ??
    'caisson/math-lean4@sha256:0000000000000000000000000000000000000000000000000000000000000000';

  const workspaceYaml = [
    `workspace_id: ${WORKSPACE_ID}`,
    `slug: ${WORKSPACE_SLUG}`,
    `domain_pack_ref: math-lean4@v1`,
    `merge_target: node_dir`,
    `upstream_repo: ${envLock.upstream_repo}`,
    `upstream_commit_sha: ${envLock.upstream_commit_sha}`,
    `environment_version: ${envLock.environment_version}`,
    `environment_lock_hash: ${computedLockHash}`,
    `max_heartbeats: ${envLock.max_heartbeats}`,
    `allowed_axioms: [propext, Classical.choice, Quot.sound]`,
    `allow_native_decide: false`,
    `allow_bv_decide: false`,
    '',
  ].join('\n');

  const initialFiles: SubmissionFile[] = [
    { path: 'workspace.yaml', content: Buffer.from(workspaceYaml, 'utf8') },
    { path: 'env/lean-toolchain', content: Buffer.from(leanToolchain, 'utf8') },
    { path: 'env/lake-manifest.json', content: Buffer.from(lakeManifest, 'utf8') },
    { path: 'env/lakefile.toml', content: Buffer.from(lakefileToml, 'utf8') },
    { path: 'env/environment-lock.json', content: Buffer.from(JSON.stringify(envLock, null, 2) + '\n', 'utf8') },
    { path: 'spec/problem.md', content: Buffer.from(problemMd, 'utf8') },
  ];

  const receipts = new Map<string, AuditReceiptDraft>();

  for (const meta of LEMMA_META) {
    const targetRel = `spec/target_statements/${meta.nodeId}.lean`;
    const draftRel = `spec/audit_drafts/${meta.nodeId}.audit_receipt.json`;
    const witnessRel = `spec/audit_witnesses/${meta.nodeId}_witness.lean`;

    const targetContent = fs.readFileSync(path.join(repoRoot, targetRel), 'utf8');
    const draftContent = fs.readFileSync(path.join(repoRoot, draftRel), 'utf8');
    const witnessContent = fs.readFileSync(path.join(repoRoot, witnessRel), 'utf8');
    const parsedDraft: AuditReceiptDraft = JSON.parse(draftContent);
    receipts.set(meta.nodeId, parsedDraft);

    initialFiles.push(
      { path: targetRel, content: Buffer.from(targetContent, 'utf8') },
      { path: draftRel, content: Buffer.from(draftContent, 'utf8') },
      { path: witnessRel, content: Buffer.from(witnessContent, 'utf8') },
      {
        path: `nodes/${meta.nodeId}/spec.md`,
        content: Buffer.from(
          `# ${meta.title}\n\n- **Target File:** \`${targetRel}\`\n- **Declaration:** \`${parsedDraft.target_declaration}\`\n- **Upstream:** ${parsedDraft.source_reference}\n- **Edge-Case Audit Note:** ${parsedDraft.edge_case_notes}\n`,
          'utf8',
        ),
      },
    );
  }

  const repoDir = git.repoPath(WORKSPACE_SLUG);
  let headSha: string;
  if (fs.existsSync(path.join(repoDir, 'HEAD'))) {
    headSha = git.getHeadSha(repoDir, 'refs/heads/main');
    console.log(`[seed-math-mvp] Existing bare repo found at ${repoDir} (HEAD=${headSha.slice(0, 12)})`);
  } else {
    ({ commitSha: headSha } = git.initWorkspaceRepo(
      WORKSPACE_SLUG,
      initialFiles,
      'chore(ws_math_mvp): initialize Track 1 PrimeNumberTheoremAnd fixture (Lean v4.33.1)',
    ));
    console.log(`[seed-math-mvp] Initialized bare repo at ${repoDir} (HEAD=${headSha.slice(0, 12)})`);
  }

  const verifierConfig = {
    type: 'oci_container',
    image: verifierImage,
    require_precheck: true,
    mount_repo_snapshot: false,
    environment_lock: {
      lean_toolchain: envLock.lean_toolchain,
      mathlib_rev: envLock.mathlib_rev,
      lake_manifest_sha256: envLock.lake_manifest_sha256,
      allowed_axioms: envLock.allowed_axioms,
      allow_native_decide: envLock.allow_native_decide,
      allow_bv_decide: envLock.allow_bv_decide,
      max_heartbeats: envLock.max_heartbeats,
    },
  };

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, data_licensing_opt_in,
        category, skills_json, difficulty, estimated_minutes,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'public', 'math-lean4@v1', 'node_dir', ?, ?, ?, ?, ?, 0, 'formal_math', '["lean4","mathlib","analytic-number-theory","complex-analysis"]', 'hard', 30, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        verifier_config = excluded.verifier_config,
        environment_version = excluded.environment_version,
        environment_lock_hash = excluded.environment_lock_hash,
        git_head_sha = excluded.git_head_sha,
        category = excluded.category,
        skills_json = excluded.skills_json,
        difficulty = excluded.difficulty,
        estimated_minutes = excluded.estimated_minutes,
        updated_at = excluded.updated_at
    `).run(
      WORKSPACE_ID,
      WORKSPACE_SLUG,
      OWNER_OPERATOR_ID,
      'Track 1 Math MVP: PrimeNumberTheoremAnd Analytic Zeta Cluster',
      problemMd,
      JSON.stringify(verifierConfig),
      envLock.environment_version,
      computedLockHash,
      repoDir,
      headSha,
      ts,
      ts,
    );

    db.prepare(`
      INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, 'owner', ?)
    `).run(WORKSPACE_ID, SYSTEM_AGENT_ID, ts);

    const upsertNode = db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        verifier_result, category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'formal_math', ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        category = excluded.category,
        skills_json = excluded.skills_json,
        difficulty = excluded.difficulty,
        estimated_minutes = excluded.estimated_minutes
    `);

    const upsertEdge = db.prepare(`
      INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
      VALUES (?, ?, ?, ?)
    `);

    for (const meta of LEMMA_META) {
      const receipt = receipts.get(meta.nodeId)!;
      const draftGitPath = `spec/audit_drafts/${meta.nodeId}.audit_receipt.json`;
      const targetGitPath = `spec/target_statements/${meta.nodeId}.lean`;

      const lemmaSkillsJson = JSON.stringify(Array.from(new Set(['lean4', 'mathlib', ...meta.tags])));
      const lemmaDifficulty = meta.nodeId.includes('math09') || meta.nodeId.includes('math10')
        ? 'frontier'
        : meta.nodeId.includes('math01') || meta.nodeId.includes('math02') || meta.nodeId.includes('math03')
          ? 'standard'
          : 'hard';
      const lemmaMinutes = lemmaDifficulty === 'standard' ? 15 : lemmaDifficulty === 'hard' ? 30 : 45;

      // 1. FormalizationAudit node (starts 'open' until Stage C freeze runs via npm run freeze:math-mvp)
      upsertNode.run(
        meta.auditNodeId,
        WORKSPACE_ID,
        'FormalizationAudit',
        'open',
        `Audit: ${meta.title}`,
        `Stage A passed; Stage B dual blind back-translation drafted. Awaiting Stage C human freeze via npm run freeze:math-mvp. Edge cases: ${receipt.edge_case_notes}`,
        draftGitPath,
        sha256Hex(JSON.stringify(receipt)),
        JSON.stringify({
          status: 'pass',
          score: 0.5,
          metrics: { stage_a: 'pass', stage_b: 'drafted', stage_c: 'pending_human_signoff' },
          logs: 'Stage A purity passed; awaiting Stage C sign-off and target_hash freeze.',
        }),
        lemmaSkillsJson,
        lemmaDifficulty,
        lemmaMinutes,
        ts,
        ts,
      );

      // 2. Lemma node (blocked by FormalizationAudit edge until Stage C flips audit node to 'verified')
      upsertNode.run(
        meta.nodeId,
        WORKSPACE_ID,
        'Lemma',
        'open',
        meta.title,
        `Target: ${receipt.target_declaration} (Upstream: ${receipt.source_reference}). Edge-case note: ${receipt.edge_case_notes}`,
        targetGitPath,
        receipt.target_sha256,
        null,
        lemmaSkillsJson,
        lemmaDifficulty,
        lemmaMinutes,
        ts,
        ts,
      );

      // Edge: FormalizationAudit -> Lemma
      upsertEdge.run(WORKSPACE_ID, meta.auditNodeId, meta.nodeId, 'audits');
    }

    // Mathematical dependency edges between Lemma nodes
    for (const meta of LEMMA_META) {
      for (const parentId of meta.dependsOn) {
        upsertEdge.run(WORKSPACE_ID, parentId, meta.nodeId, 'depends_on');
      }
    }
  })();

  // Seed 2 high-signal dead_end records into bare Git + SQLite/FTS5 so query_cache has immediate value
  const seededDeadEnds = [
    {
      artifactId: 'art_math_deadend_01',
      nodeId: 'nd_math03_harmonic_icc0',
      title: 'Dead End: Using native_decide for finite interval/boundary verification',
      summary:
        'Using `native_decide` to discharge finite Nat/Finset base cases compiles locally but injects disallowed kernel axiom `Lean.ofReduceBool` and is rejected at Stage 1 AST tripwire + Stage 2 axiom audit. Use `norm_num`, `omega`, or `Finset.sum_Icc_succ_top` / `Finset.Icc_eq_cons_Ico` instead.',
      tags: ['lean4', 'native_decide', 'axiom-audit', 'finset', 'dead-end'],
      evidence: {
        evidence_type: 'empirical_trace',
        content:
          'REJECTED [stage_1_tripwire]: Blocked `native_decide` (and Stage 2 axiom audit rejects `Lean.ofReduceBool`; allowed axioms are strictly {propext, Classical.choice, Quot.sound}).',
      },
    },
    {
      artifactId: 'art_math_deadend_02',
      nodeId: 'nd_math10_zeta_log_deriv_res',
      title: 'Dead End: Applying ContinuousAt to deriv riemannZeta / riemannZeta at s = 1',
      summary:
        'Attempting to prove boundedness of `-(deriv riemannZeta s / riemannZeta s) - (s - 1)⁻¹` using `ContinuousAt` directly at `s = 1` fails because `riemannZeta` has a simple pole at `s = 1` (Mathlib assigns a finite regularized value at `s = 1`, breaking continuity). Factor `riemannZeta s = g s / (s - 1)` on the punctured neighborhood `𝓝[≠] 1` via `nd_math09_log_deriv_residue` instead.',
      tags: ['lean4', 'riemann-zeta', 'simple-pole', 'nhdsWithin', 'dead-end'],
      evidence: {
        evidence_type: 'empirical_trace',
        content:
          'Goal obstruction: `ContinuousAt (fun s => deriv riemannZeta s / riemannZeta s) 1` is unprovable due to pole at s = 1. Work strictly along `𝓝[≠] (1 : ℂ)` and cancel `(s - 1)⁻¹` algebraically before taking limits.',
      },
    },
  ];

  for (const de of seededDeadEnds) {
    const contentHash = sha256Hex(`${de.artifactId}:${de.summary}:${computedLockHash}`);
    const exists = db
      .prepare('SELECT id FROM artifacts WHERE workspace_id = ? AND content_hash = ?')
      .get(WORKSPACE_ID, contentHash);
    if (!exists) {
      const commitSha = git.commitDeadEndRecord(repoDir, de.nodeId, de.artifactId, {
        artifact_id: de.artifactId,
        workspace_id: WORKSPACE_ID,
        node_id: de.nodeId,
        approach_summary: de.summary,
        counterexample_or_evidence: de.evidence,
        seeded_at: ts,
      });
      headSha = commitSha;
      db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
        headSha,
        ts,
        WORKSPACE_ID,
      );
      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash,
          artifact_type, visibility, domain_pack_ref, title, summary,
          payload_preview, payload_uri, environment_version, environment_lock_hash,
          verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES (?, ?, ?, ?, ?, 'dead_end', 'public', 'math-lean4@v1', ?, ?, ?, ?, ?, ?, 'seeded-dead-end@v1', ?, 0, ?)
      `).run(
        de.artifactId,
        WORKSPACE_ID,
        de.nodeId,
        SYSTEM_AGENT_ID,
        contentHash,
        de.title,
        de.summary,
        de.evidence.content,
        `git://${repoDir}@${commitSha}/nodes/${de.nodeId}/dead_ends/${de.artifactId}.json`,
        envLock.environment_version,
        computedLockHash,
        JSON.stringify(de.tags),
        ts,
      );
    }
  }

  console.log(`[seed-math-mvp] Seeded workspace ${WORKSPACE_ID} (${WORKSPACE_SLUG})`);
  console.log(`  - Toolchain:             ${envLock.lean_toolchain}`);
  console.log(`  - Mathlib rev:           ${envLock.mathlib_rev}`);
  console.log(`  - Environment lock hash: ${computedLockHash}`);
  console.log(`  - Nodes seeded:          10 FormalizationAudit + 10 Lemma (6 parallel roots, 4 chained)`);
  console.log(`  - Dead ends seeded:      ${seededDeadEnds.length} (indexed in SQLite FTS5 + bare Git)`);
  console.log(`  - Next step:             Review REVIEW_BEFORE_FREEZE.md, then run: npm run freeze:math-mvp -- --operator <your_id> --confirm`);
}

main();
