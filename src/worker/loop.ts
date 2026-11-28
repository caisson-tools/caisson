import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../config.js';
import { openDatabase, sha256Hex } from '../db/sqlite.js';
import { BareGitStore } from '../storage/gitStore.js';
import { finalizeVerificationRun } from './finalize.js';
import { runOciVerifier } from './sandbox.js';
import { dispatchByovWebhook } from './webhook.js';

const cfg = loadConfig();
const db = openDatabase(cfg.dbPath, cfg.migrationsDir);
const git = new BareGitStore(cfg.gitRoot);

async function processNextRun(): Promise<boolean> {
  const run = db.transaction(() => {
    const next = db
      .prepare(`SELECT * FROM verification_runs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1`)
      .get() as any;
    if (!next) return null;
    db.prepare(`UPDATE verification_runs SET status = 'running' WHERE id = ?`).run(next.id);
    return next;
  })();

  if (!run) return false;

  const t0 = Date.now();
  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(run.workspace_id) as any;
  const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(run.node_id) as any;
  const verifierCfg = JSON.parse(ws.verifier_config);
  const payloadMeta = JSON.parse(run.payload_meta || '{}');
  const baseSha = run.base_git_sha ?? ws.git_head_sha;

  if (verifierCfg.type === 'webhook') {
    const callbackToken = `cbk_${crypto.randomBytes(24).toString('hex')}`;
    const callbackExpires = new Date(Date.now() + 15 * 60_000).toISOString();
    db.prepare(`UPDATE verification_runs SET callback_token_hash = ?, callback_expires_at = ? WHERE id = ?`).run(
      sha256Hex(callbackToken),
      callbackExpires,
      run.id,
    );

    const files = git.readAttemptFiles(ws.git_repo_uri, run.submission_git_ref);
    const submissionSha256 = sha256Hex(files.map((f) => `${f.path}:${sha256Hex(f.content)}`).join('|'));

    const outcome = await dispatchByovWebhook({
      webhookUrl: verifierCfg.webhook_url,
      webhookSecret: verifierCfg.webhook_secret ?? '',
      runId: run.id,
      allowInsecure: cfg.allowInsecureWebhooks,
      payload: {
        run_id: run.id,
        workspace_id: ws.id,
        node_id: node.id,
        node_type: node.type,
        merge_target: ws.merge_target,
        base_git_sha: baseSha,
        submission_bundle_url: `${cfg.publicBaseUrl}/v1/runs/${run.id}/bundle`,
        submission_sha256: submissionSha256,
        target_spec_sha256: node.spec_hash,
        precheck_proof: run.precheck_proof ? JSON.parse(run.precheck_proof) : null,
        callback_url: `${cfg.publicBaseUrl}/v1/verifications/${run.id}/callback`,
        callback_token: callbackToken,
      },
    });

    if (outcome.mode === 'sync') {
      finalizeVerificationRun({ db, git, runId: run.id, result: outcome.result, computeMs: Date.now() - t0 });
    }
    return true;
  }

  // Default: oci_container
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), `caisson-run-${run.id}-`));
  const inputDir = path.join(workDir, 'input');
  const outputDir = path.join(workDir, 'output');
  fs.mkdirSync(path.join(inputDir, 'target'), { recursive: true });
  fs.mkdirSync(path.join(inputDir, 'submission'), { recursive: true });
  fs.mkdirSync(outputDir, { recursive: true });
  // The sandbox runs under a separate UID and needs to create its result file.
  fs.chmodSync(outputDir, 0o733);

  try {
    // Node-directory proofs always answer the workspace's current frozen target.
    const targetSha = ws.merge_target === 'node_dir' ? ws.git_head_sha : baseSha;
    const targetContent = git.readFileAtCommit(ws.git_repo_uri, targetSha, node.spec_git_path);
    if (targetContent !== null) {
      fs.writeFileSync(path.join(inputDir, 'target', path.basename(node.spec_git_path)), targetContent);
    }

    const submissionFiles = git.readAttemptFiles(ws.git_repo_uri, run.submission_git_ref);
    for (const f of submissionFiles) {
      const dest = path.join(inputDir, 'submission', f.path);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, f.content);
    }

    // Optional read-only /work/input/repo/ snapshot (04 v1.1 for repo_root / full regression BYOV)
    if (ws.merge_target === 'repo_root' || verifierCfg.mount_repo_snapshot === true) {
      git.exportSubtree(ws.git_repo_uri, baseSha, path.join(inputDir, 'repo'));
    }

    fs.writeFileSync(
      path.join(inputDir, 'manifest.json'),
      JSON.stringify(
        {
          run_id: run.id,
          workspace_id: ws.id,
          node_id: node.id,
          node_type: node.type,
          merge_target: ws.merge_target,
          base_git_sha: baseSha,
          environment_lock_hash: ws.environment_lock_hash,
          environment_lock: verifierCfg.environment_lock ?? {
            environment_version: ws.environment_version,
            environment_lock_hash: ws.environment_lock_hash,
          },
          precheck_proof: run.precheck_proof ? JSON.parse(run.precheck_proof) : null,
          entrypoint: payloadMeta.entrypoint,
          verification_mode: verifierCfg.verification_mode ?? 'mode_2b',
        },
        null,
        2,
      ),
    );

    const envCacheDir = path.join(cfg.envCacheRoot, ws.environment_lock_hash);
    const result = runOciVerifier({
      imageRef: verifierCfg.image,
      inputDir,
      outputDir,
      envCacheDir,
      timeoutSec: verifierCfg.timeout_seconds ?? 120,
      ociRuntime: cfg.ociRuntime,
      allowTmpExec: verifierCfg.allow_tmp_exec,
    });

    finalizeVerificationRun({ db, git, runId: run.id, result, computeMs: Date.now() - t0 });
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }

  return true;
}

console.log('[caisson-worker] polling verification_runs...');
let busy = false;
setInterval(async () => {
  if (busy) return;
  busy = true;
  try {
    while (await processNextRun()) {}
  } catch (err) {
    console.error('[caisson-worker] loop error:', err);
  } finally {
    busy = false;
  }
}, 500);
