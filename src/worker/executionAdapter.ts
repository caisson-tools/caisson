// src/worker/executionAdapter.ts
// Multi-backend sandboxed verifier execution adapter (Workstream E1 + Epic 3 E3-4):
//   - CAISSON_SANDBOX_BACKEND=docker (default): Hardened local Docker + gVisor (runsc), --network=none, RO cache mount
//   - CAISSON_SANDBOX_BACKEND=modal: Drop-in Modal Starter serverless dispatch via deploy/modal_worker.py or HTTPS endpoint
//   - CAISSON_SANDBOX_BACKEND=firecracker: Bare-metal KVM microVM with pre-warmed rootfs + RO Mathlib ext4 (E3-4)

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { VerifierResultSchema, type VerifierResult } from '../types/schemas.js';
import { runFirecrackerVerifier } from './firecrackerAdapter.js';

export type { VerifierResult } from '../types/schemas.js';

export const SUPPORTED_MODAL_VERIFIER_KINDS = ['math-lean4', 'node-ts-repo', 'counterexample-py', 'foundry-evm'] as const;
export type ModalVerifierKind = (typeof SUPPORTED_MODAL_VERIFIER_KINDS)[number];

export interface VerifierExecParams {
  imageRef: string;
  inputDir: string;
  outputDir: string;
  envCacheDir?: string;
  timeoutSec: number;
  ociRuntime?: string;
  allowTmpExec?: boolean;
  verifierKind?: string;
}

/**
 * Explicitly resolves which hosted Modal verifier image/kind should run (L1-3 + G2-1 + U4-1).
 * Supports `math-lean4`, `node-ts-repo`, `counterexample-py` (aliases: `math-counterexample`),
 * and `foundry-evm` (aliases: `foundry-evm@v1`, `foundry`).
 * Never silently falls back to `math-lean4` for unsupported self-hosted Docker / BYOV SDK packs
 * (e.g., `rust-kani`, or arbitrary custom images).
 */
export function resolveModalVerifierKind(
  imageRef: string,
  explicitKind?: string,
): { ok: true; kind: ModalVerifierKind } | { ok: false; requested: string; reason: string } {
  if (explicitKind !== undefined && explicitKind.trim() !== '') {
    const normalized = explicitKind.trim().toLowerCase();
    if (
      normalized === 'math-lean4' ||
      normalized === 'node-ts-repo' ||
      normalized === 'counterexample-py' ||
      normalized === 'foundry-evm'
    ) {
      return { ok: true, kind: normalized };
    }
    if (normalized === 'math-counterexample' || normalized === 'math-counterexample@v1') {
      return { ok: true, kind: 'counterexample-py' };
    }
    if (normalized === 'foundry-evm@v1' || normalized === 'foundry') {
      return { ok: true, kind: 'foundry-evm' };
    }
    return {
      ok: false,
      requested: explicitKind.trim(),
      reason: `Unsupported Modal verifier kind '${explicitKind.trim()}'. Hosted Modal only supports: ${SUPPORTED_MODAL_VERIFIER_KINDS.join(', ')}. Use CAISSON_SANDBOX_BACKEND=docker (self-hosted Docker/gVisor) or a BYOV webhook verifier for this pack.`,
    };
  }

  const lower = (imageRef ?? '').trim().toLowerCase();
  if (lower.includes('foundry-evm') || lower.includes('verifier-foundry')) {
    return { ok: true, kind: 'foundry-evm' };
  }
  if (lower.includes('counterexample-py') || lower.includes('math-counterexample')) {
    return { ok: true, kind: 'counterexample-py' };
  }
  if (lower.includes('node-ts-repo')) {
    return { ok: true, kind: 'node-ts-repo' };
  }
  if (lower.includes('math-lean4') || lower.includes('lean4')) {
    return { ok: true, kind: 'math-lean4' };
  }

  const requested = imageRef?.trim() || '(empty)';
  return {
    ok: false,
    requested,
    reason: `Unsupported Modal verifier image '${requested}'. Hosted Modal only supports: ${SUPPORTED_MODAL_VERIFIER_KINDS.join(', ')}. Run '${requested}' via self-hosted Docker/gVisor (CAISSON_SANDBOX_BACKEND=docker) or an async BYOV webhook verifier.`,
  };
}

function validateVerifierResult(parsed: unknown, exitCode: number | null): VerifierResult {
  const result = VerifierResultSchema.parse(parsed);
  if (result.status === 'pass' && exitCode !== 0) {
    throw new Error(`Verifier returned pass without a clean exit (status ${exitCode}).`);
  }
  return result;
}

export function buildDockerSandboxArgs(params: VerifierExecParams): string[] {
  const runtime = params.ociRuntime ?? process.env.OCI_RUNTIME ?? '';
  const needsTmpExec = params.allowTmpExec ?? params.imageRef.includes('node-ts-repo');
  const tmpfsOpts = needsTmpExec
    ? 'rw,nosuid,nodev,size=512m'
    : 'rw,noexec,nosuid,nodev,size=512m';

  const args = [
    'run',
    '--rm',
    ...(runtime ? [`--runtime=${runtime}`] : []),
    '--network', 'none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt', 'no-new-privileges',
    '--user', '65532:65532',
    '--cpus', process.env.CAISSON_SANDBOX_CPUS ?? '2',
    '--memory', process.env.CAISSON_SANDBOX_MEMORY ?? '4g',
    '--pids-limit', process.env.CAISSON_SANDBOX_PIDS ?? '64',
    '--tmpfs', `/work/tmp:${tmpfsOpts}`,
    '-v', `${path.resolve(params.inputDir)}:/work/input:ro`,
    '-v', `${path.resolve(params.outputDir)}:/work/output:rw`,
  ];

  if (params.envCacheDir && fs.existsSync(params.envCacheDir)) {
    args.push('-v', `${path.resolve(params.envCacheDir)}:/work/env_cache:ro`);
  }

  args.push(params.imageRef);
  return args;
}

function runLocalDockerGvisor(params: VerifierExecParams): VerifierResult {
  const args = buildDockerSandboxArgs(params);
  const proc = spawnSync('docker', args, {
    timeout: params.timeoutSec * 1000,
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
  });

  if (proc.error) {
    return {
      status: 'error',
      deterministic: false,
      score: 0,
      metrics: { backend: 'docker', timeout: proc.error.message.includes('ETIMEDOUT') },
      logs: `Sandbox execution error: ${proc.error.message}`,
    };
  }

  const resultPath = path.join(params.outputDir, 'result.json');
  try {
    const raw = fs.existsSync(resultPath) ? fs.readFileSync(resultPath, 'utf8') : (proc.stdout ?? '').trim();
    const lastLine = raw.startsWith('{') ? raw : raw.split('\n').reverse().find((l) => l.trim().startsWith('{')) ?? raw;
    return validateVerifierResult(JSON.parse(lastLine), proc.status);
  } catch {
    return {
      status: 'error',
      deterministic: false,
      score: 0,
      metrics: { backend: 'docker', exit_code: proc.status },
      logs: `Malformed verifier output. stderr: ${(proc.stderr ?? '').slice(0, 4000)}`,
    };
  }
}

function runModalStarter(params: VerifierExecParams): VerifierResult {
  const resolved = resolveModalVerifierKind(params.imageRef, params.verifierKind);
  if (!resolved.ok) {
    return {
      status: 'error',
      deterministic: true,
      score: 0,
      metrics: {
        backend: 'modal',
        error_code: 'UNSUPPORTED_MODAL_VERIFIER',
        requested_verifier: resolved.requested,
        supported_modal_verifiers: [...SUPPORTED_MODAL_VERIFIER_KINDS],
      },
      logs: `UNSUPPORTED_MODAL_VERIFIER: ${resolved.reason}`,
    };
  }

  const tarBuf = execFileSync('tar', ['-czf', '-', '.'], {
    cwd: params.inputDir,
    maxBuffer: 32 * 1024 * 1024,
  });
  const bundleB64 = tarBuf.toString('base64');
  const kind = resolved.kind;

  const modalEndpoint = process.env.CAISSON_MODAL_WEBHOOK_URL?.trim();
  const modalToken = process.env.CAISSON_MODAL_AUTH_TOKEN?.trim();

  if (modalEndpoint) {
    const body = JSON.stringify({ verifier_kind: kind, image_ref: params.imageRef, bundle_tar_b64: bundleB64 });
    const curlArgs = [
      '-sS', '-L', '--max-redirs', '10', '--fail-with-body',
      '--max-time', String(params.timeoutSec),
      '-H', 'Content-Type: application/json',
      ...(modalToken ? ['-H', `Authorization: Bearer ${modalToken}`] : []),
      '--data-binary', '@-',
      modalEndpoint,
    ];
    const proc = spawnSync('curl', curlArgs, {
      input: body,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    });
    if (proc.error || proc.status !== 0) {
      return {
        status: 'error',
        deterministic: false,
        score: 0,
        metrics: { backend: 'modal_http', exit_code: proc.status },
        logs: `Modal HTTP dispatch failed: ${proc.stderr || proc.error?.message || proc.stdout}`.slice(0, 8000),
      };
    }
    try {
      return validateVerifierResult(JSON.parse(proc.stdout.trim()), 0);
    } catch {
      return {
        status: 'error',
        deterministic: false,
        score: 0,
        metrics: { backend: 'modal_http' },
        logs: `Malformed Modal HTTP response: ${proc.stdout.slice(0, 4000)}`,
      };
    }
  }

  const modalScript = path.resolve(process.env.CAISSON_MODAL_SCRIPT ?? './deploy/modal_worker.py');
  const proc = spawnSync(
    'modal',
    ['run', '--quiet', `${modalScript}::run_verification_cli`, '--verifier-kind', kind, '--bundle-b64', bundleB64],
    {
      timeout: params.timeoutSec * 1000,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    },
  );
  if (proc.error) {
    return {
      status: 'error',
      deterministic: false,
      score: 0,
      metrics: { backend: 'modal_cli' },
      logs: `Modal CLI execution error: ${proc.error.message}`,
    };
  }
  try {
    const jsonLine = (proc.stdout ?? '').trim().split('\n').reverse().find((l) => l.trim().startsWith('{')) ?? '';
    return validateVerifierResult(JSON.parse(jsonLine), proc.status);
  } catch {
    return {
      status: 'error',
      deterministic: false,
      score: 0,
      metrics: { backend: 'modal_cli', exit_code: proc.status },
      logs: `Malformed Modal CLI output. stderr: ${(proc.stderr ?? '').slice(0, 4000)}`,
    };
  }
}

export function executeVerifierContainer(params: VerifierExecParams): VerifierResult {
  const backend = (process.env.CAISSON_SANDBOX_BACKEND ?? 'docker').toLowerCase();
  if (backend === 'modal') {
    return runModalStarter(params);
  }
  if (backend === 'firecracker') {
    const fcKind =
      params.verifierKind === 'math-lean4' || params.verifierKind === 'node-ts-repo'
        ? params.verifierKind
        : undefined;
    return runFirecrackerVerifier({ ...params, verifierKind: fcKind });
  }
  return runLocalDockerGvisor(params);
}
