// src/worker/firecrackerAdapter.ts
// Bare-metal KVM Firecracker MicroVM Sandbox Backend (Epic 3 / E3-4).
// Activated via `CAISSON_SANDBOX_BACKEND=firecracker`.
//   - Pre-warmed read-only verifier rootfs ext4
//   - Shared read-only Mathlib ext4 image (zero-copy host page cache across concurrent microVMs)
//   - Hardware-enforced airgap (zero network interfaces)
//   - Firecracker Jailer chroot + UID/GID 65532 + cgroup v2 CPU/memory limits + drive I/O rate limiters
//   - Targets < $0.09 fully-loaded cost per verified artifact at scale (Doc 08 §1.1)

import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { VerifierResultSchema, type VerifierResult } from '../types/schemas.js';

export interface FirecrackerRateLimiter {
  bandwidth: { size: number; one_time_burst?: number; refill_time: number };
  ops: { size: number; one_time_burst?: number; refill_time: number };
}

export interface FirecrackerDriveConfig {
  drive_id: string;
  path_on_host: string;
  is_root_device: boolean;
  is_read_only: boolean;
  partuuid?: string;
  rate_limiter?: FirecrackerRateLimiter;
}

export interface FirecrackerVmConfig {
  'boot-source': {
    kernel_image_path: string;
    boot_args: string;
  };
  'machine-config': {
    vcpu_count: number;
    mem_size_mib: number;
    smt: boolean;
    track_dirty_pages: boolean;
  };
  drives: FirecrackerDriveConfig[];
  'network-interfaces': [];
  entropy?: Record<string, never>;
}

export interface FirecrackerConfig {
  firecrackerBin: string;
  jailerBin: string;
  useJailer: boolean;
  chrootBaseDir: string;
  kernelImagePath: string;
  rootfsImagePath: string;
  mathlibExt4Path?: string;
  snapshotDir?: string;
  vcpuCount: number;
  memSizeMib: number;
  workDiskMib: number;
  uid: number;
  gid: number;
  hostMonthlyUsd: number;
  hostTotalVcpus: number;
  hostTotalMemGib: number;
}

export interface FirecrackerExecRequest {
  imageRef: string;
  inputDir: string;
  outputDir: string;
  envCacheDir?: string;
  timeoutSec: number;
  verifierKind?: 'math-lean4' | 'node-ts-repo';
}

export interface FirecrackerRunOutput {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  resultJsonRaw?: string;
  bootMs?: number;
  wallMs: number;
  timedOut?: boolean;
}

export interface FirecrackerRuntimeDriver {
  /** Verifies KVM/binary availability or executes the microVM with the generated config & work bundle. */
  execute(args: {
    vmId: string;
    vmConfig: FirecrackerVmConfig;
    vmConfigPath: string;
    jailerArgs: string[] | null;
    workDir: string;
    inputDir: string;
    outputDir: string;
    timeoutSec: number;
    config: FirecrackerConfig;
  }): FirecrackerRunOutput;
}

export interface FirecrackerUnitEconomicsInput {
  /** Monthly bare-metal KVM node cost in USD (Doc 08 §1.1: ~$220/mo for 16-core / 64 GiB). */
  nodeMonthlyUsd?: number;
  /** Total physical/vCPU cores on one bare-metal KVM host. */
  nodeVcpus?: number;
  /** Total RAM on one host in GiB. */
  nodeMemGib?: number;
  /** vCPUs allocated per microVM sandbox. */
  vmVcpus?: number;
  /** RAM allocated per microVM sandbox in MiB. */
  vmMemMib?: number;
  /** Average verification execution duration in seconds (compute + boot). */
  avgRunSeconds?: number;
  /** MicroVM boot overhead in seconds (pre-warmed rootfs ~0.25s; snapshot ~0.05s). */
  bootSeconds?: number;
  /** Average fleet utilization (0..1], e.g. 0.10–0.45. */
  utilization?: number;
  /** Share of server runs that pass verification (e.g. 0.70). */
  passRate?: number;
  /** Non-sandbox fixed overhead allocated per verified artifact (control plane/storage/egress). */
  fixedOverheadPerArtifactUsd?: number;
  /** Safety margin multiplier (default 1.35x per Doc 08). */
  safetyBuffer?: number;
}

export interface FirecrackerUnitEconomicsReport {
  maxConcurrentVmsPerNode: number;
  nodeHourlyUsd: number;
  slotHourlyUsd: number;
  effectiveRunSeconds: number;
  marginalCostPerRunUsd: number;
  amortizedCostPerRunUsd: number;
  fullyLoadedCostPerArtifactUsd: number;
  underTargetCeiling: boolean;
  targetCeilingUsd: number;
}

export function loadFirecrackerConfig(env: NodeJS.ProcessEnv = process.env): FirecrackerConfig {
  const num = (key: string, fallback: number): number => {
    const parsed = Number(env[key]);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
  };
  return {
    firecrackerBin: env.CAISSON_FC_BIN?.trim() || '/usr/local/bin/firecracker',
    jailerBin: env.CAISSON_FC_JAILER_BIN?.trim() || '/usr/local/bin/jailer',
    useJailer: env.CAISSON_FC_USE_JAILER !== '0',
    chrootBaseDir: env.CAISSON_FC_CHROOT_DIR?.trim() || '/srv/jailer',
    kernelImagePath: env.CAISSON_FC_KERNEL?.trim() || '/opt/caisson/firecracker/vmlinux.bin',
    rootfsImagePath: env.CAISSON_FC_ROOTFS?.trim() || '/opt/caisson/firecracker/rootfs-verifier.ext4',
    mathlibExt4Path: env.CAISSON_FC_MATHLIB_EXT4?.trim() || undefined,
    snapshotDir: env.CAISSON_FC_SNAPSHOT_DIR?.trim() || undefined,
    vcpuCount: Math.floor(num('CAISSON_FC_VCPUS', 2)),
    memSizeMib: Math.floor(num('CAISSON_FC_MEM_MIB', 4096)),
    workDiskMib: Math.floor(num('CAISSON_FC_WORK_DISK_MIB', 512)),
    uid: Math.floor(num('CAISSON_FC_UID', 65532)),
    gid: Math.floor(num('CAISSON_FC_GID', 65532)),
    hostMonthlyUsd: num('CAISSON_FC_HOST_MONTHLY_USD', 220),
    hostTotalVcpus: Math.floor(num('CAISSON_FC_HOST_VCPUS', 16)),
    hostTotalMemGib: Math.floor(num('CAISSON_FC_HOST_MEM_GIB', 64)),
  };
}

const DEFAULT_RO_RATE_LIMITER: FirecrackerRateLimiter = {
  bandwidth: { size: 100 * 1024 * 1024, one_time_burst: 200 * 1024 * 1024, refill_time: 1000 },
  ops: { size: 4000, one_time_burst: 8000, refill_time: 1000 },
};

const DEFAULT_RW_RATE_LIMITER: FirecrackerRateLimiter = {
  bandwidth: { size: 50 * 1024 * 1024, one_time_burst: 100 * 1024 * 1024, refill_time: 1000 },
  ops: { size: 2000, one_time_burst: 4000, refill_time: 1000 },
};

/**
 * Builds a hardened, strictly airgapped Firecracker v1.x VM configuration JSON.
 * Guarantees:
 *   - `network-interfaces` is ALWAYS empty (`[]`) — no virtio-net device exists in guest
 *   - `rootfs` and `mathlib_cache` are mounted strictly read-only (`is_read_only: true`)
 *   - `work_io` is an isolated ephemeral RW disk with bounded IOPS/bandwidth rate limiting
 *   - `smt: false` prevents sibling-thread side-channel leaks in multi-tenant bare-metal hosts
 */
export function buildFirecrackerVmConfig(opts: {
  config: FirecrackerConfig;
  workDiskPath: string;
  mathlibExt4Path?: string;
  verifierKind?: 'math-lean4' | 'node-ts-repo';
  timeoutSec: number;
}): FirecrackerVmConfig {
  const { config, workDiskPath, verifierKind = 'math-lean4', timeoutSec } = opts;
  const mathlibPath = opts.mathlibExt4Path ?? config.mathlibExt4Path;

  const drives: FirecrackerDriveConfig[] = [
    {
      drive_id: 'rootfs',
      path_on_host: config.rootfsImagePath,
      is_root_device: true,
      is_read_only: true,
      rate_limiter: DEFAULT_RO_RATE_LIMITER,
    },
    {
      drive_id: 'work_io',
      path_on_host: workDiskPath,
      is_root_device: false,
      is_read_only: false,
      rate_limiter: DEFAULT_RW_RATE_LIMITER,
    },
  ];

  if (mathlibPath) {
    drives.push({
      drive_id: 'mathlib_cache',
      path_on_host: mathlibPath,
      is_root_device: false,
      is_read_only: true,
      rate_limiter: DEFAULT_RO_RATE_LIMITER,
    });
  }

  const bootArgs = [
    'console=ttyS0',
    'reboot=k',
    'panic=1',
    'pci=off',
    'nomodules',
    'quiet',
    'ro',
    'init=/sbin/caisson-guest-init',
    `caisson.verifier=${verifierKind}`,
    `caisson.timeout=${Math.max(5, Math.floor(timeoutSec))}`,
    mathlibPath ? 'caisson.mathlib_dev=/dev/vdc' : 'caisson.mathlib_dev=none',
  ].join(' ');

  return {
    'boot-source': {
      kernel_image_path: config.kernelImagePath,
      boot_args: bootArgs,
    },
    'machine-config': {
      vcpu_count: config.vcpuCount,
      mem_size_mib: config.memSizeMib,
      smt: false,
      track_dirty_pages: false,
    },
    drives,
    'network-interfaces': [],
    entropy: {},
  };
}

/**
 * Builds hardened Firecracker Jailer CLI arguments with unprivileged UID/GID,
 * PID namespace isolation, cgroup v2 CPU/memory ceilings, and chroot containment.
 */
export function buildJailerArgs(opts: {
  vmId: string;
  vmConfigPath: string;
  config: FirecrackerConfig;
}): string[] {
  const { vmId, vmConfigPath, config } = opts;
  const cpuQuotaUs = config.vcpuCount * 100_000;
  const memMaxBytes = (config.memSizeMib + 256) * 1024 * 1024;
  return [
    '--id', vmId,
    '--exec-file', config.firecrackerBin,
    '--uid', String(config.uid),
    '--gid', String(config.gid),
    '--chroot-base-dir', config.chrootBaseDir,
    '--new-pid-ns',
    '--cgroup-version', '2',
    '--cgroup', `cpu.max=${cpuQuotaUs} 100000`,
    '--cgroup', `memory.max=${memMaxBytes}`,
    '--',
    '--no-api',
    '--seccomp-level', '2',
    '--config-file', vmConfigPath,
  ];
}

/**
 * Computes bare-metal Firecracker unit economics and checks compliance with the
 * Epic 3 / Doc 08 target (< $0.09 fully-loaded cost per verified artifact at scale).
 */
export function estimateFirecrackerUnitEconomics(
  input: FirecrackerUnitEconomicsInput = {},
): FirecrackerUnitEconomicsReport {
  const nodeMonthlyUsd = input.nodeMonthlyUsd ?? 220;
  const nodeVcpus = input.nodeVcpus ?? 16;
  const nodeMemGib = input.nodeMemGib ?? 64;
  const vmVcpus = input.vmVcpus ?? 2;
  const vmMemMib = input.vmMemMib ?? 4096;
  const avgRunSeconds = input.avgRunSeconds ?? 12;
  const bootSeconds = input.bootSeconds ?? 0.25;
  const utilization = Math.max(0.01, Math.min(1, input.utilization ?? 0.25));
  const passRate = Math.max(0.05, Math.min(1, input.passRate ?? 0.7));
  const fixedOverheadPerArtifactUsd = input.fixedOverheadPerArtifactUsd ?? 0.04;
  const safetyBuffer = input.safetyBuffer ?? 1.35;
  const targetCeilingUsd = 0.09;

  const byCpu = Math.floor(nodeVcpus / vmVcpus);
  const byMem = Math.floor((nodeMemGib * 1024) / vmMemMib);
  const maxConcurrentVmsPerNode = Math.max(1, Math.min(byCpu, byMem));

  const hoursPerMonth = 730;
  const nodeHourlyUsd = nodeMonthlyUsd / hoursPerMonth;
  const slotHourlyUsd = nodeHourlyUsd / maxConcurrentVmsPerNode;
  const effectiveRunSeconds = avgRunSeconds + bootSeconds;

  const marginalCostPerRunUsd = slotHourlyUsd * (effectiveRunSeconds / 3600);
  const amortizedCostPerRunUsd = marginalCostPerRunUsd / utilization;
  const runsPerVerifiedArtifact = 1 / passRate;
  const fullyLoadedCostPerArtifactUsd =
    amortizedCostPerRunUsd * runsPerVerifiedArtifact * safetyBuffer + fixedOverheadPerArtifactUsd;

  const round6 = (n: number) => Math.round(n * 1_000_000) / 1_000_000;
  const fullyLoadedRounded = round6(fullyLoadedCostPerArtifactUsd);

  return {
    maxConcurrentVmsPerNode,
    nodeHourlyUsd: round6(nodeHourlyUsd),
    slotHourlyUsd: round6(slotHourlyUsd),
    effectiveRunSeconds: Math.round(effectiveRunSeconds * 100) / 100,
    marginalCostPerRunUsd: round6(marginalCostPerRunUsd),
    amortizedCostPerRunUsd: round6(amortizedCostPerRunUsd),
    fullyLoadedCostPerArtifactUsd: fullyLoadedRounded,
    underTargetCeiling: fullyLoadedRounded < targetCeilingUsd,
    targetCeilingUsd,
  };
}

/**
 * Resolves a pre-built read-only Mathlib ext4 image path for a workspace's `envCacheDir`
 * or global `CAISSON_FC_MATHLIB_EXT4` configuration.
 */
export function resolveMathlibExt4Path(
  config: FirecrackerConfig,
  envCacheDir?: string,
): string | undefined {
  if (envCacheDir) {
    const lockSpecific = path.join(envCacheDir, 'mathlib.ext4');
    if (fs.existsSync(lockSpecific)) return lockSpecific;
    const siblingExt4 = `${envCacheDir}.ext4`;
    if (fs.existsSync(siblingExt4)) return siblingExt4;
  }
  if (config.mathlibExt4Path && fs.existsSync(config.mathlibExt4Path)) {
    return config.mathlibExt4Path;
  }
  return undefined;
}

/**
 * Default production Linux KVM driver invoking Firecracker (or Jailer -> Firecracker)
 * with an ephemeral ext4 work disk containing `input.tar.gz` and reading `result.json` on exit.
 */
export class LinuxKvmFirecrackerDriver implements FirecrackerRuntimeDriver {
  execute(args: {
    vmId: string;
    vmConfig: FirecrackerVmConfig;
    vmConfigPath: string;
    jailerArgs: string[] | null;
    workDir: string;
    inputDir: string;
    outputDir: string;
    timeoutSec: number;
    config: FirecrackerConfig;
  }): FirecrackerRunOutput {
    const t0 = Date.now();

    if (process.platform !== 'linux') {
      return {
        exitCode: 1,
        stdout: '',
        stderr: `Firecracker KVM backend requires Linux with /dev/kvm (current platform: ${process.platform}).`,
        wallMs: Date.now() - t0,
      };
    }

    if (!fs.existsSync('/dev/kvm')) {
      return {
        exitCode: 1,
        stdout: '',
        stderr: 'Firecracker KVM backend requires /dev/kvm device access on bare-metal host.',
        wallMs: Date.now() - t0,
      };
    }

    if (!fs.existsSync(args.config.kernelImagePath) || !fs.existsSync(args.config.rootfsImagePath)) {
      return {
        exitCode: 1,
        stdout: '',
        stderr: `Missing Firecracker kernel (${args.config.kernelImagePath}) or rootfs (${args.config.rootfsImagePath}). Run deploy/firecracker/build-rootfs.sh.`,
        wallMs: Date.now() - t0,
      };
    }

    const workDiskDrive = args.vmConfig.drives.find((d) => d.drive_id === 'work_io');
    if (!workDiskDrive) {
      return {
        exitCode: 1,
        stdout: '',
        stderr: 'Internal error: work_io drive missing from Firecracker VM config.',
        wallMs: Date.now() - t0,
      };
    }

    // Populate ephemeral ext4 work disk with /input directory & empty /output directory using mke2fs -d
    const stageDir = path.join(args.workDir, 'disk_stage');
    const stageInput = path.join(stageDir, 'input');
    const stageOutput = path.join(stageDir, 'output');
    fs.mkdirSync(stageInput, { recursive: true });
    fs.mkdirSync(stageOutput, { recursive: true });
    fs.cpSync(args.inputDir, stageInput, { recursive: true });

    try {
      execFileSync('truncate', ['-s', `${args.config.workDiskMib}M`, workDiskDrive.path_on_host]);
      execFileSync('mke2fs', ['-t', 'ext4', '-q', '-F', '-d', stageDir, workDiskDrive.path_on_host]);
    } catch (err) {
      return {
        exitCode: 1,
        stdout: '',
        stderr: `Failed to build ephemeral ext4 work disk: ${err instanceof Error ? err.message : String(err)}`,
        wallMs: Date.now() - t0,
      };
    }

    const bin = args.jailerArgs ? args.config.jailerBin : args.config.firecrackerBin;
    const cliArgs = args.jailerArgs ?? [
      '--no-api',
      '--seccomp-level', '2',
      '--config-file', args.vmConfigPath,
    ];

    const proc = spawnSync(bin, cliArgs, {
      timeout: args.timeoutSec * 1000,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    });

    const wallMs = Date.now() - t0;
    const timedOut = Boolean(proc.error && proc.error.message.includes('ETIMEDOUT'));

    // Extract /output/result.json from the ephemeral ext4 work disk via debugfs (no root mount required!)
    let resultJsonRaw: string | undefined;
    const extractedPath = path.join(args.outputDir, 'result.json');
    try {
      execFileSync('debugfs', [
        '-R',
        `dump /output/result.json ${extractedPath}`,
        workDiskDrive.path_on_host,
      ]);
      if (fs.existsSync(extractedPath)) {
        resultJsonRaw = fs.readFileSync(extractedPath, 'utf8');
      }
    } catch {
      // Fallback: check if guest emitted result JSON line on serial console stdout
    }

    return {
      exitCode: proc.status,
      stdout: proc.stdout ?? '',
      stderr: proc.stderr ?? (proc.error?.message ?? ''),
      resultJsonRaw,
      wallMs,
      timedOut,
    };
  }
}

const DEFAULT_DRIVER = new LinuxKvmFirecrackerDriver();

/**
 * Executes a verification workload inside an isolated, airgapped Firecracker microVM.
 * Accepts an optional `driver` and `config` override for deterministic testing and custom host setups.
 */
export function runFirecrackerVerifier(
  params: FirecrackerExecRequest,
  opts: {
    config?: Partial<FirecrackerConfig>;
    driver?: FirecrackerRuntimeDriver;
  } = {},
): VerifierResult {
  const baseCfg = loadFirecrackerConfig();
  const config: FirecrackerConfig = { ...baseCfg, ...(opts.config ?? {}) };
  const driver = opts.driver ?? DEFAULT_DRIVER;

  const vmId = `csn-${crypto.randomBytes(8).toString('hex')}`;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), `caisson-fc-${vmId}-`));
  const workDiskPath = path.join(workDir, 'work_io.ext4');
  const vmConfigPath = path.join(workDir, 'vm-config.json');

  const verifierKind =
    params.verifierKind ??
    (params.imageRef.includes('node-ts-repo') ? 'node-ts-repo' : 'math-lean4');
  const mathlibExt4Path = resolveMathlibExt4Path(config, params.envCacheDir);

  const vmConfig = buildFirecrackerVmConfig({
    config,
    workDiskPath,
    mathlibExt4Path,
    verifierKind,
    timeoutSec: params.timeoutSec,
  });

  // Defense-in-depth invariant: Firecracker sandbox MUST NEVER attach a network interface
  if (vmConfig['network-interfaces'].length !== 0) {
    fs.rmSync(workDir, { recursive: true, force: true });
    return {
      status: 'error',
      deterministic: false,
      score: 0,
      metrics: { backend: 'firecracker', security_invariant_violation: 'network_interfaces_non_empty' },
      logs: 'Security invariant violation: Firecracker VM configuration attempted to attach a network interface.',
    };
  }

  fs.writeFileSync(vmConfigPath, JSON.stringify(vmConfig, null, 2), 'utf8');
  const jailerArgs = config.useJailer
    ? buildJailerArgs({ vmId, vmConfigPath, config })
    : null;

  try {
    const out = driver.execute({
      vmId,
      vmConfig,
      vmConfigPath,
      jailerArgs,
      workDir,
      inputDir: params.inputDir,
      outputDir: params.outputDir,
      timeoutSec: params.timeoutSec,
      config,
    });

    const econ = estimateFirecrackerUnitEconomics({
      nodeMonthlyUsd: config.hostMonthlyUsd,
      nodeVcpus: config.hostTotalVcpus,
      nodeMemGib: config.hostTotalMemGib,
      vmVcpus: config.vcpuCount,
      vmMemMib: config.memSizeMib,
      avgRunSeconds: Math.max(0.5, out.wallMs / 1000),
    });

    if (out.timedOut) {
      return {
        status: 'error',
        deterministic: false,
        score: 0,
        metrics: {
          backend: 'firecracker',
          vm_id: vmId,
          timeout: true,
          wall_ms: out.wallMs,
          estimated_run_cost_usd: econ.amortizedCostPerRunUsd,
        },
        logs: `Firecracker microVM timed out after ${params.timeoutSec}s. ${out.stderr}`.slice(0, 8000),
      };
    }

    const rawCandidate =
      out.resultJsonRaw?.trim() ||
      (fs.existsSync(path.join(params.outputDir, 'result.json'))
        ? fs.readFileSync(path.join(params.outputDir, 'result.json'), 'utf8').trim()
        : '') ||
      out.stdout
        .trim()
        .split('\n')
        .reverse()
        .find((l) => l.trim().startsWith('{')) ||
      '';

    if (!rawCandidate) {
      return {
        status: 'error',
        deterministic: false,
        score: 0,
        metrics: {
          backend: 'firecracker',
          vm_id: vmId,
          exit_code: out.exitCode,
          wall_ms: out.wallMs,
        },
        logs: `Firecracker microVM produced no verifier result. stderr: ${out.stderr.slice(0, 4000)}`,
      };
    }

    const parsed = VerifierResultSchema.parse(JSON.parse(rawCandidate));
    if (parsed.status === 'pass' && out.exitCode !== 0) {
      throw new Error(`Firecracker verifier returned pass without a clean VM exit (status ${out.exitCode}).`);
    }

    return {
      ...parsed,
      metrics: {
        ...parsed.metrics,
        backend: 'firecracker',
        vm_id: vmId,
        wall_ms: out.wallMs,
        ...(out.bootMs !== undefined ? { boot_ms: out.bootMs } : {}),
        mathlib_ro_attached: Boolean(mathlibExt4Path),
        estimated_run_cost_usd: econ.amortizedCostPerRunUsd,
      },
    };
  } catch (err) {
    return {
      status: 'error',
      deterministic: false,
      score: 0,
      metrics: { backend: 'firecracker', vm_id: vmId },
      logs: `Firecracker execution error: ${err instanceof Error ? err.message : String(err)}`.slice(0, 8000),
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}
