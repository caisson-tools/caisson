// scripts/freeze-math-mvp.ts
// Executes Stage C human sign-off + Stage D cryptographic target freeze for ws_math_mvp.
// Verifies Stage A purity, updates audit_receipt.json with operator_id & signed_at,
// commits verified audit receipts to main in the bare Git repo, locks nodes.spec_hash,
// and transitions all 10 FormalizationAudit nodes to status = 'verified' to unlock Lemma claims.
//
// Usage:
//   npm run freeze:math-mvp -- --operator op_matt --confirm
//   npm run freeze:math-mvp -- --operator op_matt --nodes nd_math01_one_div_cpow,nd_math02_div_rpow_neg --confirm

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { openDatabase, sha256Hex, nowIso } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';

const WORKSPACE_ID = 'ws_math_mvp';
const WORKSPACE_SLUG = 'pnt-zeta-mvp';

function parseArgs(argv: string[]): { operator: string; confirm: boolean; onlyNodes: Set<string> | null; checkOnly: boolean } {
  let operator = process.env.CAISSON_AUDITOR_OPERATOR_ID ?? '';
  let confirm = false;
  let onlyNodes: Set<string> | null = null;
  let checkOnly = false;

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--operator' && argv[i + 1]) operator = argv[++i];
    else if (argv[i] === '--confirm') confirm = true;
    else if (argv[i] === '--check') checkOnly = true;
    else if (argv[i] === '--nodes' && argv[i + 1]) {
      onlyNodes = new Set(argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    }
  }
  return { operator, confirm, onlyNodes, checkOnly };
}

function main(): void {
  const { operator, confirm, onlyNodes, checkOnly } = parseArgs(process.argv.slice(2));
  if (!checkOnly && (!operator || !confirm)) {
    console.error('Stage C human sign-off required. First review REVIEW_BEFORE_FREEZE.md, then run:');
    console.error('  npm run freeze:math-mvp -- --operator <your_operator_id> --confirm');
    process.exit(2);
  }

  const repoRoot = process.cwd();
  const dbPath = process.env.DB_PATH ?? path.join(repoRoot, 'data', 'caisson.db');
  const gitRoot = process.env.GIT_ROOT ?? path.join(repoRoot, 'data', 'repos');
  const migrationsDir = path.join(repoRoot, 'migrations');

  // Re-run Stage A purity check before freezing anything
  execFileSync(process.execPath, [path.join(repoRoot, 'scripts', 'check-stage-a-purity.mjs')], {
    cwd: repoRoot,
    stdio: 'inherit',
  });

  const envDir = path.join(repoRoot, 'env');
  const toolchain = fs.readFileSync(path.join(envDir, 'lean-toolchain'), 'utf8').trim();
  const lakeManifest = fs.readFileSync(path.join(envDir, 'lake-manifest.json'), 'utf8');
  const lockHash = sha256Hex(`${toolchain}\n${lakeManifest}`);
  const lock = JSON.parse(fs.readFileSync(path.join(envDir, 'environment-lock.json'), 'utf8'));
  if (lockHash !== lock.environment_lock_hash) throw new Error('The local Lean environment does not match the fixture lock.');

  const draftDir = path.join(repoRoot, 'spec', 'audit_drafts');
  const draftFiles = fs.readdirSync(draftDir).filter((f) => f.endsWith('.audit_receipt.json')).sort();
  const drafts = draftFiles
    .map((file) => JSON.parse(fs.readFileSync(path.join(draftDir, file), 'utf8')))
    .filter((receipt) => !onlyNodes || onlyNodes.has(receipt.node_id));
  if (drafts.length === 0 || (onlyNodes && drafts.length !== onlyNodes.size)) {
    throw new Error('Requested audit drafts are missing.');
  }
  const version = execFileSync('lake', ['env', 'lean', '--version'], { cwd: envDir, encoding: 'utf8' });
  if (version.match(/Lean \(version ([^, ]+)/)?.[1] !== toolchain.split(':v').at(-1)) {
    throw new Error(`Unexpected Lean toolchain: ${version.trim()}. Expected ${toolchain}.`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-freeze-'));
  try {
    // Validate every selected target before writing any receipt.
    for (const receipt of drafts) {
      const targetPath = path.join(repoRoot, receipt.target_file);
      if (sha256Hex(fs.readFileSync(targetPath)) !== receipt.target_sha256 || receipt.environment_lock_hash !== lockHash) {
        throw new Error(`Target or environment differs from the draft audit for ${receipt.node_id}.`);
      }
      const target = path.join(tmpDir, path.basename(targetPath));
      const witness = path.join(tmpDir, `${receipt.node_id}_witness.lean`);
      fs.copyFileSync(targetPath, target);
      fs.copyFileSync(path.join(repoRoot, 'spec', 'audit_witnesses', path.basename(witness)), witness);
      const olean = target.replace(/\.lean$/, '.olean');
      execFileSync('lake', ['env', 'lean', `--root=${tmpDir}`, '-o', olean, target], { cwd: envDir, stdio: 'inherit' });
      execFileSync('lake', ['env', 'lean', `--root=${tmpDir}`, '-DwarningAsError=true', witness], { cwd: envDir, stdio: 'inherit' });
      receipt.target_olean_sha256 = sha256Hex(fs.readFileSync(olean));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  if (checkOnly) {
    console.log(`[freeze-math-mvp] Compiled ${drafts.length} targets and witnesses.`);
    return;
  }

  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  const repoDir = git.repoPath(WORKSPACE_SLUG);
  const signedAt = nowIso();
  const head = git.getHeadSha(repoDir);
  for (const receipt of drafts) {
    const seeded = git.readFileAtCommit(repoDir, head, receipt.target_file);
    if (seeded === null || sha256Hex(seeded) !== receipt.target_sha256) {
      throw new Error(`Seeded target differs from audited source for ${receipt.node_id}.`);
    }
  }

  let frozenCount = 0;
  for (const receipt of drafts) {
    const liveSha = receipt.target_sha256;
    const targetOleanSha = receipt.target_olean_sha256;

    receipt.status = 'verified';
    receipt.target_olean_sha256 = targetOleanSha;
    receipt.checklist_18_point_detail['18_immutable_audit_receipt'] = 'pass';
    receipt.human_signoff = {
      ...receipt.human_signoff,
      operator_id: operator,
      signed_at: signedAt,
    };

    const receiptJson = JSON.stringify(receipt, null, 2) + '\n';
    const mergeRes = git.commitVerifiedSubmission({
      repoDir,
      nodeId: receipt.audit_node_id,
      mergeTarget: 'node_dir',
      files: [{ path: 'audit_receipt.json', content: Buffer.from(receiptJson, 'utf8') }],
      commitMessage: `audit(${receipt.audit_node_id}): Stage C sign-off by ${operator} & Stage D freeze for ${receipt.node_id}`,
    });

    if (!mergeRes.ok) {
      throw new Error(`Failed to commit audit receipt for ${receipt.audit_node_id}: ${mergeRes.reason}`);
    }

    const combinedSpecHash = sha256Hex(`${liveSha}:${targetOleanSha}`);

    db.transaction(() => {
      db.prepare(`
        UPDATE nodes
        SET status = 'verified',
            payload_ref = ?,
            verifier_result = ?,
            version = version + 1,
            updated_at = ?
        WHERE id = ? AND workspace_id = ?
      `).run(
        `nodes/${receipt.audit_node_id}/verified/audit_receipt.json`,
        JSON.stringify({
          status: 'pass',
          score: 1.0,
          metrics: {
            stage_a: 'pass',
            stage_b: 'pass',
            stage_c_operator: operator,
            stage_d_frozen: true,
            target_sha256: liveSha,
            target_olean_sha256: targetOleanSha,
          },
          logs: `FormalizationAudit verified and frozen by ${operator} at ${signedAt}.`,
        }),
        signedAt,
        receipt.audit_node_id,
        WORKSPACE_ID,
      );

      db.prepare(`
        UPDATE nodes
        SET spec_hash = ?,
            version = version + 1,
            updated_at = ?
        WHERE id = ? AND workspace_id = ?
      `).run(combinedSpecHash, signedAt, receipt.node_id, WORKSPACE_ID);

      db.prepare(`
        UPDATE workspaces
        SET git_head_sha = ?, updated_at = ?
        WHERE id = ?
      `).run(mergeRes.commitSha, signedAt, WORKSPACE_ID);
    })();

    frozenCount++;
    console.log(`[FROZEN] ${receipt.audit_node_id} -> ${receipt.node_id} (spec_hash=${combinedSpecHash.slice(0, 12)}...)`);
  }

  console.log(`\n[freeze-math-mvp] Completed Stage C/D freeze for ${frozenCount} target lemmas in ${WORKSPACE_ID}.`);
  console.log('Downstream Lemma nodes are now unlocked for agent claim_node & submit_artifact calls.');
}

main();
