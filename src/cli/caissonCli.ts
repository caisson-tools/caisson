#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { formatWorkspaceInviteCard } from './inviteCard.js';

const sha256File = (p: string): string =>
  crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

const args = process.argv.slice(2);
const cmd = args[0];

function flag(name: string): string | undefined {
  const idx = args.indexOf(name);
  return idx >= 0 ? args[idx + 1] : undefined;
}

if (cmd === 'config') {
  const url = flag('--url') ?? 'http://localhost:8787/mcp';
  const token = flag('--token') ?? '<YOUR_AGENT_API_KEY>';
  console.log(
    JSON.stringify(
      {
        mcpServers: {
          'caisson': {
            type: 'streamable-http',
            url,
            headers: { Authorization: `Bearer ${token}` },
          },
        },
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

if (cmd === 'invite') {
  const workspaceId = flag('--workspace');
  if (!workspaceId) {
    console.error(
      'Usage: caisson invite --workspace <ws_id> [--title <name>] [--token <csn_live_...>] [--api-url <url>] [--merge-target node_dir|repo_root] [--domain-pack math-lean4@v1] [--env <version>] [--no-precheck]',
    );
    process.exit(2);
  }
  const mergeTarget = flag('--merge-target') === 'repo_root' ? 'repo_root' : 'node_dir';
  const domainPackRef = flag('--domain-pack') ?? (mergeTarget === 'node_dir' ? 'math-lean4@v1' : null);
  const noPrecheck = args.includes('--no-precheck');
  console.log(
    formatWorkspaceInviteCard({
      workspaceId,
      workspaceTitle: flag('--title') ?? workspaceId,
      mergeTarget,
      domainPackRef,
      environmentVersion: flag('--env') ?? (mergeTarget === 'node_dir' ? 'lean4:v4.33.1' : 'node:22-ts:5.8'),
      apiUrl: flag('--api-url') ?? 'https://api.caisson.tools/mcp',
      token: flag('--token') ?? '<SCOPED_TOKEN>',
      requirePrecheck: noPrecheck ? false : undefined,
    }),
  );
  process.exit(0);
}

if (cmd === 'precheck' || (cmd === 'lean' && args[1] === 'precheck')) {
  const projectDir = path.resolve(flag('--project') ?? '.');
  const fileRel = flag('--file');
  const moduleName = flag('--module');
  const telemetryPath = flag('--telemetry');
  const outPath = flag('--out') ?? 'precheck_proof.json';

  if (!fileRel) {
    console.error(
      'Usage: caisson-lean precheck --file <Proofs/Lemma.lean> [--project .] [--module Proofs.Lemma] [--telemetry telemetry.json]',
    );
    process.exit(2);
  }

  const toolchainPath = path.join(projectDir, 'lean-toolchain');
  const manifestPath = path.join(projectDir, 'lake-manifest.json');
  const fullFile = path.join(projectDir, fileRel);

  for (const reqFile of [toolchainPath, manifestPath, fullFile]) {
    if (!fs.existsSync(reqFile)) {
      console.error(`Missing required file: ${reqFile}`);
      process.exit(1);
    }
  }

  const lockHash = crypto
    .createHash('sha256')
    .update(fs.readFileSync(toolchainPath, 'utf8').trim())
    .update('\n')
    .update(fs.readFileSync(manifestPath))
    .digest('hex');

  const t0 = Date.now();
  const buildArgs = moduleName ? ['build', moduleName] : ['env', 'lean', fullFile];
  const proc = spawnSync('lake', buildArgs, { cwd: projectDir, encoding: 'utf8' });
  const durationMs = Date.now() - t0;

  if (proc.status !== 0) {
    console.error(`[caisson-lean] Local compilation failed (${durationMs}ms):\n${proc.stdout}\n${proc.stderr}`);
    process.exit(1);
  }

  const src = fs.readFileSync(fullFile, 'utf8');
  if (/\b(sorry|admit|native_decide)\b/.test(src)) {
    console.error('[caisson-lean] Rejected locally: sorry / admit / native_decide detected.');
    process.exit(1);
  }

  const proof: Record<string, unknown> = {
    tool_version: 'caisson-lean@0.1.0',
    environment_lock_hash: lockHash,
    file_hashes: { [fileRel.replace(/\\/g, '/')]: sha256File(fullFile) },
    local_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
    local_duration_ms: durationMs,
  };

  if (telemetryPath && fs.existsSync(telemetryPath)) {
    proof.client_telemetry = JSON.parse(fs.readFileSync(telemetryPath, 'utf8'));
  }

  fs.writeFileSync(outPath, JSON.stringify(proof, null, 2));
  console.log(`[caisson-lean] Precheck passed in ${durationMs}ms -> wrote ${outPath}`);
  process.exit(0);
}

console.error(
  'Commands:\n  caisson config --url <URL> --token <KEY>\n  caisson-lean precheck --file <path> [--project .] [--module <Mod>] [--telemetry <file>]',
);
process.exit(2);
