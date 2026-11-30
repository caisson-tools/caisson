// tests/firecrackerAdapter.test.ts
// Epic 3 / E3-4: Firecracker MicroVM Sandbox Backend, Jailer hardening,
// read-only Mathlib ext4 attachment, unit economics (< $0.09/artifact), and deploy tooling.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { executeVerifierContainer } from '../src/worker/executionAdapter.js';
import {
  buildFirecrackerVmConfig,
  buildJailerArgs,
  estimateFirecrackerUnitEconomics,
  loadFirecrackerConfig,
  runFirecrackerVerifier,
  type FirecrackerRuntimeDriver,
} from '../src/worker/firecrackerAdapter.js';

describe('E3-4: Firecracker MicroVM Sandbox Backend', () => {
  it('builds strictly airgapped VM config with read-only rootfs, read-only Mathlib ext4, rate limiters & SMT disabled', () => {
    const cfg = loadFirecrackerConfig({
      CAISSON_FC_KERNEL: '/opt/fc/vmlinux.bin',
      CAISSON_FC_ROOTFS: '/opt/fc/rootfs.ext4',
      CAISSON_FC_MATHLIB_EXT4: '/data/env_cache/lock1/mathlib.ext4',
      CAISSON_FC_VCPUS: '2',
      CAISSON_FC_MEM_MIB: '4096',
    });

    const vmCfg = buildFirecrackerVmConfig({
      config: cfg,
      workDiskPath: '/tmp/work_io.ext4',
      verifierKind: 'math-lean4',
      timeoutSec: 120,
    });

    // Hardware airgap invariant
    expect(vmCfg['network-interfaces']).toEqual([]);
    // Side-channel hardening
    expect(vmCfg['machine-config']).toEqual({
      vcpu_count: 2,
      mem_size_mib: 4096,
      smt: false,
      track_dirty_pages: false,
    });

    // Drives: RO rootfs, RW work_io, RO mathlib_cache
    const byId = new Map(vmCfg.drives.map((d) => [d.drive_id, d]));
    expect(byId.get('rootfs')?.is_root_device).toBe(true);
    expect(byId.get('rootfs')?.is_read_only).toBe(true);
    expect(byId.get('rootfs')?.rate_limiter?.ops.size).toBeGreaterThan(0);

    expect(byId.get('work_io')?.is_root_device).toBe(false);
    expect(byId.get('work_io')?.is_read_only).toBe(false);
    expect(byId.get('work_io')?.rate_limiter?.bandwidth.size).toBeGreaterThan(0);

    expect(byId.get('mathlib_cache')?.is_root_device).toBe(false);
    expect(byId.get('mathlib_cache')?.is_read_only).toBe(true);
    expect(vmCfg['boot-source'].boot_args).toContain('init=/sbin/caisson-guest-init');
    expect(vmCfg['boot-source'].boot_args).toContain('caisson.mathlib_dev=/dev/vdc');
    expect(vmCfg['boot-source'].boot_args).toContain('nomodules');
  });

  it('generates hardened Jailer arguments with UID/GID 65532, PID namespace, cgroup v2 & seccomp level 2', () => {
    const cfg = loadFirecrackerConfig({});
    const args = buildJailerArgs({
      vmId: 'csn-1234abcd',
      vmConfigPath: '/tmp/vm-config.json',
      config: cfg,
    });

    expect(args).toContain('--uid');
    expect(args).toContain('65532');
    expect(args).toContain('--gid');
    expect(args).toContain('--new-pid-ns');
    expect(args).toContain('--cgroup-version');
    expect(args).toContain('2');
    expect(args).toContain('--seccomp-level');
    expect(args).toContain('2');
    expect(args).toContain('--no-api');
  });

  it('executes full microVM lifecycle via FirecrackerRuntimeDriver, validates exit code, handles timeouts & cleans up', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-fc-test-'));
    const inputDir = path.join(tmp, 'input');
    const outputDir = path.join(tmp, 'output');
    const envCacheDir = path.join(tmp, 'env_cache');
    fs.mkdirSync(inputDir, { recursive: true });
    fs.mkdirSync(outputDir, { recursive: true });
    fs.mkdirSync(envCacheDir, { recursive: true });
    fs.writeFileSync(path.join(inputDir, 'Proof.lean'), 'theorem t : True := trivial\n');
    const mathlibImg = path.join(envCacheDir, 'mathlib.ext4');
    fs.writeFileSync(mathlibImg, 'fake-ext4-image');

    let capturedWorkDir = '';
    const passingDriver: FirecrackerRuntimeDriver = {
      execute(args) {
        capturedWorkDir = args.workDir;
        expect(fs.existsSync(args.vmConfigPath)).toBe(true);
        expect(args.vmConfig['network-interfaces']).toEqual([]);
        expect(args.vmConfig.drives.some((d) => d.drive_id === 'mathlib_cache' && d.path_on_host === mathlibImg)).toBe(true);
        expect(args.jailerArgs).not.toBeNull();
        return {
          exitCode: 0,
          stdout: '',
          stderr: '',
          resultJsonRaw: JSON.stringify({
            status: 'pass',
            deterministic: true,
            score: 1,
            metrics: { axioms: ['propext'] },
            logs: 'lean4checker + comparator passed inside microVM',
          }),
          bootMs: 145,
          wallMs: 12_400,
        };
      },
    };

    try {
      const passRes = runFirecrackerVerifier(
        {
          imageRef: 'caisson-math-lean4:v1',
          inputDir,
          outputDir,
          envCacheDir,
          timeoutSec: 120,
        },
        { driver: passingDriver },
      );

      expect(passRes.status).toBe('pass');
      expect(passRes.metrics.backend).toBe('firecracker');
      expect(passRes.metrics.mathlib_ro_attached).toBe(true);
      expect(passRes.metrics.boot_ms).toBe(145);
      expect(typeof passRes.metrics.estimated_run_cost_usd).toBe('number');
      // Ephemeral workDir must be cleaned up automatically
      expect(fs.existsSync(capturedWorkDir)).toBe(false);

      // Non-zero exit with pass status MUST fail closed as error
      const dirtyExitDriver: FirecrackerRuntimeDriver = {
        execute: () => ({
          exitCode: 137,
          stdout: '',
          stderr: 'killed',
          resultJsonRaw: JSON.stringify({ status: 'pass', deterministic: true, score: 1, metrics: {}, logs: 'spoofed' }),
          wallMs: 2000,
        }),
      };
      const dirtyRes = runFirecrackerVerifier(
        { imageRef: 'caisson-math-lean4:v1', inputDir, outputDir, timeoutSec: 60 },
        { driver: dirtyExitDriver },
      );
      expect(dirtyRes.status).toBe('error');

      // Timeout handling
      const timeoutDriver: FirecrackerRuntimeDriver = {
        execute: () => ({
          exitCode: null,
          stdout: '',
          stderr: 'ETIMEDOUT',
          wallMs: 60_000,
          timedOut: true,
        }),
      };
      const timeoutRes = runFirecrackerVerifier(
        { imageRef: 'caisson-math-lean4:v1', inputDir, outputDir, timeoutSec: 60 },
        { driver: timeoutDriver },
      );
      expect(timeoutRes.status).toBe('error');
      expect(timeoutRes.metrics.timeout).toBe(true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('routes CAISSON_SANDBOX_BACKEND=firecracker through executeVerifierContainer', () => {
    const prev = process.env.CAISSON_SANDBOX_BACKEND;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-fc-route-'));
    const inputDir = path.join(tmp, 'input');
    const outputDir = path.join(tmp, 'output');
    fs.mkdirSync(inputDir, { recursive: true });
    fs.mkdirSync(outputDir, { recursive: true });
    try {
      process.env.CAISSON_SANDBOX_BACKEND = 'firecracker';
      // On non-KVM hosts (e.g. Windows dev), returns a structured firecracker error rather than invoking docker
      const res = executeVerifierContainer({
        imageRef: 'caisson-math-lean4:v1',
        inputDir,
        outputDir,
        timeoutSec: 30,
      });
      expect(res.status).toBe('error');
      expect(res.metrics.backend).toBe('firecracker');
    } finally {
      if (prev === undefined) delete process.env.CAISSON_SANDBOX_BACKEND;
      else process.env.CAISSON_SANDBOX_BACKEND = prev;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('meets the < $0.09/artifact fully-loaded unit economics target at scale and ships deploy/firecracker assets', () => {
    const econ = estimateFirecrackerUnitEconomics({
      nodeMonthlyUsd: 220,
      nodeVcpus: 16,
      nodeMemGib: 64,
      vmVcpus: 2,
      vmMemMib: 4096,
      avgRunSeconds: 12,
      bootSeconds: 0.25,
      utilization: 0.25,
      passRate: 0.7,
      fixedOverheadPerArtifactUsd: 0.04,
      safetyBuffer: 1.35,
    });
    expect(econ.maxConcurrentVmsPerNode).toBe(8);
    expect(econ.fullyLoadedCostPerArtifactUsd).toBeLessThan(0.09);
    expect(econ.underTargetCeiling).toBe(true);

    // Verify deployment artifacts exist & template JSON is valid
    const fcDir = path.resolve('./deploy/firecracker');
    expect(fs.existsSync(path.join(fcDir, 'README.md'))).toBe(true);
    expect(fs.existsSync(path.join(fcDir, 'build-rootfs.sh'))).toBe(true);
    expect(fs.existsSync(path.join(fcDir, 'build-mathlib-ext4.sh'))).toBe(true);
    expect(fs.existsSync(path.join(fcDir, 'guest-init.sh'))).toBe(true);
    const tpl = JSON.parse(fs.readFileSync(path.join(fcDir, 'vm-config.template.json'), 'utf8'));
    expect(tpl['network-interfaces']).toEqual([]);
    expect(tpl['machine-config'].smt).toBe(false);
  });
});
