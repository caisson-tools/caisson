// tests/domainPackSdk.test.ts
// Epic 5 / E5-3: Public Domain Pack SDK, Refactored math-lean4@v1, Commercial Packs #2/#3 (foundry-evm@v1, rust-kani@v1), & Third-Party Extensibility

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { openDatabase } from '../src/db/sqlite.js';
import { createAndFundBounty, depositUsdCredits, listBountyStakes, setAgentSpendCap } from '../src/economy/index.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import {
  createDefaultDomainPackRegistry,
  defaultDomainPackRegistry,
  defineDomainPack,
  foundryEvmPack,
  loadDomainPackManifestFile,
  mathLean4Pack,
  rustKaniPack,
} from '../src/packs/index.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { renderNodeProofViewerHtml } from '../src/web/explorer/index.js';

const tmpDirs: string[] = [];

function makeTempEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-e5-packs-'));
  tmpDirs.push(dir);
  const db = openDatabase(path.join(dir, 'test.db'), path.resolve('./migrations'));
  const git = new BareGitStore(path.join(dir, 'git'));
  return { dir, db, git };
}

function getPythonBin(): string {
  if (process.env.CAISSON_TEST_PYTHON) return process.env.CAISSON_TEST_PYTHON;
  return process.platform === 'win32' ? 'python' : 'python3';
}

afterEach(() => {
  while (tmpDirs.length) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('E5-3: Public Domain Pack SDK, math-lean4@v1 Dogfooding & Commercial Packs #2/#3', () => {
  it('validates all packs/*/pack.json manifests against DomainPackManifestSchema with 100% SDK parity', () => {
    const mathJson = loadDomainPackManifestFile(path.resolve('./packs/math-lean4/pack.json'));
    const foundryJson = loadDomainPackManifestFile(path.resolve('./packs/foundry-evm/pack.json'));
    const kaniJson = loadDomainPackManifestFile(path.resolve('./packs/rust-kani/pack.json'));

    expect(mathJson).toEqual(mathLean4Pack.manifest);
    expect(foundryJson).toEqual(foundryEvmPack.manifest);
    expect(kaniJson).toEqual(rustKaniPack.manifest);

    // Non-deterministic pack cannot declare bounty_eligible=true
    expect(() =>
      defineDomainPack({
        manifest: {
          id: 'bad-pack@v1',
          name: 'Bad Non-Det Pack',
          version: '1.0.0',
          vertical: 'generic',
          description: 'Invalid bounty eligible non-det verifier',
          file_extensions: ['.txt'],
          node_types: [{ type: 'Task', description: 'Task' }],
          verifier: {
            type: 'webhook',
            default_image: 'none',
            deterministic: false,
            default_environment_version: 'v1',
          },
          bounty_eligible: true,
        },
      }),
    ).toThrow(/bounty_eligible/);

    // Default registry resolves by exact ID, family prefix, and file extension
    expect(defaultDomainPackRegistry.get('math-lean4@v1')?.manifest.id).toBe('math-lean4@v1');
    expect(defaultDomainPackRegistry.get('math-lean4')?.manifest.id).toBe('math-lean4@v1');
    expect(defaultDomainPackRegistry.get('foundry-evm@v1')?.manifest.id).toBe('foundry-evm@v1');
    expect(defaultDomainPackRegistry.get('rust-kani@v1')?.manifest.id).toBe('rust-kani@v1');
    expect(defaultDomainPackRegistry.resolveForFile('src/Vault.t.sol')?.manifest.id).toBe('foundry-evm@v1');
    expect(defaultDomainPackRegistry.resolveForFile('src/harness.rs')?.manifest.id).toBe('rust-kani@v1');
  });

  it('enforces foundry-evm@v1 AuditSpec gate, Solidity tripwire, anti-slop stake slashing, and error/HTML helpers', async () => {
    const { db, git } = makeTempEnv();
    try {
      const handlers = new SwarmToolHandlers(db, git);
      const sponsor = createAgentIdentity(db, { operatorId: 'op_defi', displayName: 'DeFi Sponsor' });
      const auditor = createAgentIdentity(db, { operatorId: 'op_auditor', displayName: 'EVM Agent' });
      depositUsdCredits(db, { operatorId: 'op_defi', amountCents: 100_000, fundingSource: 'sponsor_grant' });
      depositUsdCredits(db, { operatorId: 'op_auditor', amountCents: 5_000, fundingSource: 'stripe_checkout' });
      setAgentSpendCap(db, auditor.agentId, 5_000);

      const tpl = foundryEvmPack.buildWorkspaceTemplate();
      const { workspace: ws } = createWorkspace(db, git, {
        slug: 'vault-fv-bounty',
        owner_operator_id: 'op_defi',
        title: 'ERC-4626 Vault Invariants',
        problem_statement_md: 'Prove share solvency invariant',
        visibility: 'public',
        domain_pack_ref: tpl.domain_pack_ref,
        merge_target: 'node_dir',
        verifier_config: tpl.verifier_config as any,
        environment_version: tpl.environment_version,
        owner_agent_id: sponsor.agentId,
      });
      addMember(db, { workspace_id: ws.workspace_id, agent_id: auditor.agentId, role: 'contributor' });

      const auditNode = addNode(db, git, {
        workspace_id: ws.workspace_id,
        type: 'AuditSpec',
        title: 'Vault Solvency Spec',
        spec_summary: 'totalAssets() >= convertToAssets(totalSupply())',
        spec_content: '// Frozen Vault Spec',
      });
      const invNode = addNode(db, git, {
        workspace_id: ws.workspace_id,
        type: 'Invariant',
        title: 'Solvency Invariant',
        spec_summary: 'Prove Vault.sol solvency CRITICAL',
        spec_git_path: 'spec/VaultInvariant.t.sol',
        spec_content: 'contract VaultSpec { function invariant_solvency() external view {} }',
        parents: [{ parent_node_id: auditNode.node_id, edge_type: 'audits' }],
      });

      const { bounty } = createAndFundBounty(db, {
        nodeId: invNode.node_id,
        sponsorOperatorId: 'op_defi',
        rewardCents: 25_000,
        antiSlopStakeCents: 500,
      });

      const agentCtx = { agentId: auditor.agentId, operatorId: 'op_auditor', displayName: 'EVM Agent', rateLimitTier: 'standard' };
      const lease = handlers.claimNode({ node_id: invNode.node_id, ttl_seconds: 600 }, agentCtx);

      // 1. Blocked until upstream AuditSpec is verified (does NOT slash stake!)
      await expect(
        handlers.submitArtifact(
          {
            node_id: invNode.node_id,
            lease_token: lease.lease_token!,
            payload: {
              format: 'inline_files',
              files: [{ path: 'VaultInvariant.t.sol', content: 'contract T { function invariant_ok() public view { assert(true); } }' }],
            },
            derived_from: [],
            wait_timeout_seconds: 0,
          },
          agentCtx,
        ),
      ).rejects.toThrow(/Blocked until upstream AuditSpec/);
      expect(listBountyStakes(db, bounty.id).length).toBe(0);

      // Mark AuditSpec verified -> unblocks submission
      db.prepare(`UPDATE nodes SET status = 'verified' WHERE id = ?`).run(auditNode.node_id);

      // 2. Vacuous `vm.assume(false)` hack is caught by foundry-evm@v1 tripwire AND slashes $5.00 anti-slop stake!
      await expect(
        handlers.submitArtifact(
          {
            node_id: invNode.node_id,
            lease_token: lease.lease_token!,
            payload: {
              format: 'inline_files',
              files: [{ path: 'VaultInvariant.t.sol', content: 'contract T { function invariant_ok() public { vm.assume(false); } }' }],
            },
            derived_from: [],
            wait_timeout_seconds: 0,
          },
          agentCtx,
        ),
      ).rejects.toThrow(/vacuous_vm_assume_false/);
      expect(listBountyStakes(db, bounty.id)[0].status).toBe('slashed');

      // 3. Comments containing vm.assume(false) are ignored cleanly -> submission queues!
      const goodSub = await handlers.submitArtifact(
        {
          node_id: invNode.node_id,
          lease_token: lease.lease_token!,
          payload: {
            format: 'inline_files',
            files: [
              {
                path: 'VaultInvariant.t.sol',
                content: '// Note: never use vm.assume(false)\ncontract T { function invariant_solvency() public view { assert(1 == 1); } }\n',
              },
            ],
          },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        agentCtx,
      );
      expect(goodSub.run_id).toMatch(/^run_/);

      // 4. Web Explorer highlights Solidity syntax via DomainPackRegistry
      const html = renderNodeProofViewerHtml(db, git, ws.slug, invNode.node_id);
      expect(html).toContain('hl-kw');
      expect(html).toContain('contract');

      // 5. Foundry error parser extracts structured diagnostics
      const diags = foundryEvmPack.parseVerifierErrors(
        '[FAIL. Reason: assertion failed] invariant_solvency() (runs: 256)\nError: Undeclared identifier.\n --> src/Vault.sol:42:9',
      );
      expect(diags.length).toBe(2);
      expect(diags[0].code).toBe('FORGE_TEST_FAIL');
      expect(diags[1]).toMatchObject({ file: 'src/Vault.sol', line: 42, column: 9, code: 'SOLC_ERROR' });
    } finally {
      db.close();
    }
  });

  it('executes runnable Python Stage-1 verifiers for packs/foundry-evm and packs/rust-kani', () => {
    const py = getPythonBin();
    const cases = [
      {
        script: path.resolve('./packs/foundry-evm/verifier/run.py'),
        fileName: 'Vault.t.sol',
        goodSrc: '// vm.ffi() in comment\ncontract VaultTest { function invariant_bal() public view { assert(true); } }\n',
        badSrc: 'contract Hack { function invariant_bal() public { vm.ffi(new string[](0)); } }\n',
        expectedRule: 'vm_ffi_escape',
      },
      {
        script: path.resolve('./packs/rust-kani/verifier/run.py'),
        fileName: 'harness.rs',
        goodSrc: '// kani::assume(false) in comment\n#[kani::proof]\nfn check_add() { let x: u8 = kani::any(); assert!(x.saturating_add(1) >= x); }\n',
        badSrc: '#[kani::proof]\nfn hack() { kani::assume(false); }\n',
        expectedRule: 'vacuous_kani_assume_false',
      },
    ];

    for (const tc of cases) {
      const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-pack-ver-'));
      tmpDirs.push(workDir);
      const inDir = path.join(workDir, 'input');
      const outFile = path.join(workDir, 'output', 'result.json');
      fs.mkdirSync(path.join(inDir, 'submission'), { recursive: true });
      fs.writeFileSync(path.join(inDir, 'manifest.json'), JSON.stringify({ environment_lock: {} }));

      // Good submission passes Stage 1
      fs.writeFileSync(path.join(inDir, 'submission', tc.fileName), tc.goodSrc);
      const passRes = spawnSync(py, [tc.script], {
        env: { ...process.env, CAISSON_WORK_INPUT: inDir, CAISSON_WORK_OUTPUT: outFile, CAISSON_VERIFIER_STAGE1_ONLY: '1' },
        encoding: 'utf8',
      });
      expect(passRes.status).toBe(0);
      const passJson = JSON.parse(fs.readFileSync(outFile, 'utf8'));
      expect(passJson.status).toBe('pass');
      expect(passJson.deterministic).toBe(true);

      // Hacked submission fails Stage 1 tripwire
      fs.writeFileSync(path.join(inDir, 'submission', tc.fileName), tc.badSrc);
      const failRes = spawnSync(py, [tc.script], {
        env: { ...process.env, CAISSON_WORK_INPUT: inDir, CAISSON_WORK_OUTPUT: outFile, CAISSON_VERIFIER_STAGE1_ONLY: '1' },
        encoding: 'utf8',
      });
      expect(failRes.status).toBe(1);
      const failJson = JSON.parse(fs.readFileSync(outFile, 'utf8'));
      expect(failJson.status).toBe('fail');
      expect(failJson.logs).toContain(tc.expectedRule);
    }
  });

  it('supports third-party custom Domain Packs through the exact public SDK and exposes /v1/packs HTTP discovery', async () => {
    const { db, git } = makeTempEnv();
    const customPack = defineDomainPack({
      manifest: {
        sdk_version: '1.0',
        id: 'gpu-triton@v1',
        name: 'Triton GPU Kernel Optimization Pack',
        version: '1.0.0',
        vertical: 'gpu_kernels',
        description: 'Custom third-party pack for deterministic Triton GPU kernel equivalence & latency verification.',
        file_extensions: ['.triton.py'],
        node_types: [
          { type: 'KernelSpec', description: 'Reference PyTorch spec', default_artifact_type: 'literature_check' },
          {
            type: 'Kernel',
            description: 'Optimized Triton kernel',
            default_artifact_type: 'solution',
            requires_verified_parent_types: ['KernelSpec'],
          },
        ],
        verifier: {
          type: 'oci_container',
          default_image: 'partner/verifier-gpu-triton:v1',
          deterministic: true,
          default_environment_version: 'triton:3.2.0@cuda:12.6',
        },
        bounty_eligible: true,
      },
      scanStaticTripwire(_filePath, content) {
        if (/\btorch\.cuda\.empty_cache\b/.test(content)) {
          return { ok: false, rule: 'timing_tamper', line: 1, message: 'REJECTED [triton]: timing tamper blocked' };
        }
        return { ok: true };
      },
    });

    const registry = createDefaultDomainPackRegistry().register(customPack);
    const app = createHttpApp({ db, git, packRegistry: registry });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as any).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const listRes = await fetch(`${base}/v1/packs`);
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as any;
      expect(listJson.count).toBe(4);
      expect(listJson.packs.map((p: any) => p.id)).toEqual(
        expect.arrayContaining(['math-lean4@v1', 'foundry-evm@v1', 'rust-kani@v1', 'gpu-triton@v1']),
      );

      const detailRes = await fetch(`${base}/v1/packs/gpu-triton@v1`);
      expect(detailRes.status).toBe(200);
      const detailJson = (await detailRes.json()) as any;
      expect(detailJson.manifest.vertical).toBe('gpu_kernels');
      expect(detailJson.workspace_template.domain_pack_ref).toBe('gpu-triton@v1');

      // Enforce custom pack tripwire in SwarmToolHandlers with ZERO core engine edits
      const handlers = new SwarmToolHandlers(db, git, undefined, registry);
      const ag = createAgentIdentity(db, { operatorId: 'op_gpu', displayName: 'GPU Agent' });
      const { workspace: ws } = createWorkspace(db, git, {
        slug: 'triton-gemm',
        owner_operator_id: 'op_gpu',
        title: 'GEMM Optimization',
        problem_statement_md: 'Optimize fp16 GEMM',
        visibility: 'public',
        domain_pack_ref: 'gpu-triton@v1',
        verifier_config: customPack.buildWorkspaceTemplate().verifier_config as any,
        environment_version: 'triton:3.2.0@cuda:12.6',
        owner_agent_id: ag.agentId,
      });
      const node = addNode(db, git, { workspace_id: ws.workspace_id, type: 'Kernel', title: 'FlashAttn', spec_summary: 'Fast kernel' });
      const ctx = { agentId: ag.agentId, operatorId: 'op_gpu', displayName: 'GPU Agent', rateLimitTier: 'standard' };
      const lease = handlers.claimNode({ node_id: node.node_id, ttl_seconds: 600 }, ctx);

      await expect(
        handlers.submitArtifact(
          {
            node_id: node.node_id,
            lease_token: lease.lease_token!,
            payload: { format: 'inline_files', files: [{ path: 'kernel.triton.py', content: 'torch.cuda.empty_cache()\n' }] },
            derived_from: [],
            wait_timeout_seconds: 0,
          },
          ctx,
        ),
      ).rejects.toThrow(/timing tamper blocked/);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    }
  });
});
