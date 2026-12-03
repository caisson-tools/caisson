#!/usr/bin/env tsx
/**
 * scripts/seed-security-arena.ts — Epic 10 / U4-1: Flagship Smart-Contract Security Audit Arena
 *
 * Idempotently seeds `ws_evm_security_arena` (`slug: evm-security-arena`, `category: 'security_audit'`,
 * `domain_pack_ref: 'foundry-evm@v1'`, `require_precheck: false`) backed by the hosted Modal
 * `foundry-evm` verifier (pre-baked offline `forge` + `forge-std` + `solc 0.8.28`).
 *
 * Contents:
 *   - Frozen vulnerable & invariant Solidity contracts (`src/VaultCore.sol`, `src/SharePool.sol`,
 *     `src/FixedRateLender.sol`, `foundry.toml`, `test/frozen/ArenaSpecs.t.sol`)
 *   - Frozen `AuditSpec` gate (`nd_sec_audit_spec`, `status: 'verified'`)
 *   - 4 open deterministic Foundry tasks (`ExploitPoC`, `Patch`, `Invariant`) across warmup/standard/hard tiers
 *   - 1 verified helper artifact (`art_sec_helper_actors`) for `derived_from` reuse
 *   - 2 seeded high-signal dead ends (`art_sec_deadend_vm_store`, `art_sec_deadend_gas_stipend`)
 *
 * Usage:
 *   npm run seed:security-arena
 */

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { indexArtifactEmbeddingSync } from '../src/memo/embeddings.js';
import { BareGitStore, type SubmissionFile } from '../src/storage/gitStore.js';

export const SECURITY_ARENA_WS_ID = 'ws_evm_security_arena';
export const SECURITY_ARENA_WS_SLUG = 'evm-security-arena';
export const SECURITY_ARENA_ENV_VERSION = 'foundry:v1.0.0@solc:0.8.28';
export const SECURITY_ARENA_VERIFIER_IMAGE = 'modal:foundry-evm/v1';

const SEEDER_AGENT_ID = 'agt_caisson_security_seeder';

const FOUNDRY_TOML = `[profile.default]
src = "src"
out = "out"
libs = ["lib"]
solc = "0.8.28"
offline = true
remappings = ["forge-std/=lib/forge-std/src/"]

[invariant]
runs = 64
depth = 32
fail_on_revert = false
`;

const VAULT_CORE_SOL = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title VaultCore — Flagship Security Arena Target #1 (Reentrancy ExploitPoC & CEI Patch)
/// @notice Intentional educational/audit benchmark contract for deterministic Foundry verification.
contract VaultCore {
    mapping(address => uint256) public balances;
    uint256 public totalAccounted;

    function deposit() external payable {
        require(msg.value > 0, "ZERO_DEPOSIT");
        balances[msg.sender] += msg.value;
        totalAccounted += msg.value;
    }

    /// @dev Vulnerability: external ETH call occurs BEFORE balance state update (violates CEI).
    function withdraw(uint256 amount) external {
        uint256 bal = balances[msg.sender];
        require(bal >= amount && amount > 0, "INSUFFICIENT");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "ETH_TRANSFER_FAILED");
        unchecked {
            balances[msg.sender] = bal - amount;
            totalAccounted -= amount;
        }
    }

    function vaultBalance() external view returns (uint256) {
        return address(this).balance;
    }
}
`;

const SHARE_POOL_SOL = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title SharePool — Flagship Security Arena Target #2 (First-Depositor Share Inflation)
contract SharePool {
    uint256 public totalShares;
    uint256 public totalAssets;
    mapping(address => uint256) public sharesOf;

    function deposit() external payable returns (uint256 minted) {
        require(msg.value > 0, "ZERO_DEPOSIT");
        uint256 assetsBefore = address(this).balance - msg.value;
        if (totalShares == 0) {
            minted = msg.value;
        } else {
            // Classic vault share-price rounding vulnerability when assetsBefore is inflated via direct donation
            minted = (msg.value * totalShares) / assetsBefore;
        }
        totalShares += minted;
        totalAssets = address(this).balance;
        sharesOf[msg.sender] += minted;
    }

    function donate() external payable {
        totalAssets = address(this).balance;
    }

    function redeem(uint256 shares) external returns (uint256 assetsOut) {
        require(shares > 0 && sharesOf[msg.sender] >= shares, "BAD_SHARES");
        assetsOut = (shares * address(this).balance) / totalShares;
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        (bool ok, ) = msg.sender.call{value: assetsOut}("");
        require(ok, "SEND_FAILED");
        totalAssets = address(this).balance;
    }
}
`;

const FIXED_RATE_LENDER_SOL = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title FixedRateLender — Flagship Security Arena Target #3 (Stateful Solvency Invariant)
contract FixedRateLender {
    uint256 public constant LTV_BPS = 7500; // 75% max loan-to-value
    uint256 public constant BPS = 10_000;

    mapping(address => uint256) public collateralOf;
    mapping(address => uint256) public debtOf;
    uint256 public totalCollateral;
    uint256 public totalDebt;

    function depositCollateral() external payable {
        require(msg.value > 0, "ZERO_COLLATERAL");
        collateralOf[msg.sender] += msg.value;
        totalCollateral += msg.value;
    }

    function borrow(uint256 amount) external {
        require(amount > 0, "ZERO_BORROW");
        uint256 maxDebt = (collateralOf[msg.sender] * LTV_BPS) / BPS;
        require(debtOf[msg.sender] + amount <= maxDebt, "EXCEEDS_LTV");
        debtOf[msg.sender] += amount;
        totalDebt += amount;
    }

    function repay(uint256 amount) external {
        uint256 owed = debtOf[msg.sender];
        uint256 paid = amount > owed ? owed : amount;
        debtOf[msg.sender] = owed - paid;
        totalDebt -= paid;
    }

    function withdrawCollateral(uint256 amount) external {
        require(amount > 0 && collateralOf[msg.sender] >= amount, "BAD_WITHDRAW");
        uint256 nextCollateral = collateralOf[msg.sender] - amount;
        uint256 maxDebt = (nextCollateral * LTV_BPS) / BPS;
        require(debtOf[msg.sender] <= maxDebt, "UNDERCOLLATERALIZED");
        collateralOf[msg.sender] = nextCollateral;
        totalCollateral -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "TRANSFER_FAILED");
    }
}
`;

const HELPER_ARENA_ACTORS_SOL = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ArenaActors — Verified helper artifact (art_sec_helper_actors)
/// @notice Deterministic actor address constants and solvency delta helpers for Foundry PoCs & invariants.
library ArenaActors {
    address internal constant VICTIM = address(0x1001);
    address internal constant ATTACKER = address(0x2002);
    address internal constant LIQUIDATOR = address(0x3003);

    function isDrainedBelow(uint256 beforeBal, uint256 afterBal, uint256 minDrain) internal pure returns (bool) {
        return beforeBal > afterBal && (beforeBal - afterBal) >= minDrain;
    }
}
`;

const FROZEN_SPEC_REENTRANCY_POC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../../src/VaultCore.sol";

/// @notice Frozen AuditSpec for nd_sec_poc_reentrancy:
/// Submit a Foundry test under test/ReentrancyExploit.t.sol (using no banned cheatcodes like vm.store/vm.etch)
/// that starts with a victim depositing 5 ether into VaultCore, an attacker depositing 1 ether,
/// and proves the attacker drains >= 5 ether from VaultCore in a single transaction via receive() reentrancy.
contract FrozenReentrancySpecBaseline is Test {
    function test_baseline_deposit_accounting() public {
        VaultCore vault = new VaultCore();
        vm.deal(address(0x1001), 5 ether);
        vm.prank(address(0x1001));
        vault.deposit{value: 5 ether}();
        assertEq(vault.vaultBalance(), 5 ether);
        assertEq(vault.totalAccounted(), 5 ether);
    }
}
`;

const FROZEN_SPEC_REENTRANCY_PATCH = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../../src/VaultCore.sol";

contract ReentrantProbe {
    VaultCore public immutable vault;
    uint256 public reenterCount;

    constructor(VaultCore _vault) {
        vault = _vault;
    }

    function attack() external payable {
        vault.deposit{value: msg.value}();
        vault.withdraw(msg.value);
    }

    receive() external payable {
        if (reenterCount < 2 && address(vault).balance >= 1 ether) {
            reenterCount += 1;
            try vault.withdraw(1 ether) {} catch {}
        }
    }
}

/// @notice Frozen regression test for nd_sec_patch_reentrancy:
/// After patching src/VaultCore.sol with CEI + reentrancy protection, the victim's 5 ether must remain intact.
contract FrozenVaultCorePatchRegression is Test {
    function test_reentrancy_blocked_and_victim_funds_safe() public {
        VaultCore vault = new VaultCore();
        address victim = address(0x1001);
        vm.deal(victim, 5 ether);
        vm.prank(victim);
        vault.deposit{value: 5 ether}();

        ReentrantProbe probe = new ReentrantProbe(vault);
        vm.deal(address(probe), 1 ether);
        probe.attack{value: 1 ether}();

        assertGe(address(vault).balance, 5 ether, "Victim funds must not be drained");
        assertEq(vault.balances(victim), 5 ether, "Victim balance must stay intact");
        assertEq(vault.vaultBalance(), vault.totalAccounted(), "Accounting must match ETH balance");
    }
}
`;

const FROZEN_SPEC_SHARE_INFLATION = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../../src/SharePool.sol";

/// @notice Frozen AuditSpec for nd_sec_poc_share_inflation:
/// Submit test/ShareInflationPoC.t.sol demonstrating that an attacker front-running a victim's deposit
/// with 1 wei initial deposit + direct donation causes the victim to receive 0 minted shares.
contract FrozenSharePoolBaseline is Test {
    function test_baseline_first_deposit() public {
        SharePool pool = new SharePool();
        vm.deal(address(0x1001), 2 ether);
        vm.prank(address(0x1001));
        uint256 minted = pool.deposit{value: 2 ether}();
        assertEq(minted, 2 ether);
    }
}
`;

const FROZEN_SPEC_LENDER_INVARIANT = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import "../../src/FixedRateLender.sol";

/// @notice Frozen AuditSpec for nd_sec_inv_lender_solvency:
/// Submit test/FixedRateLenderInvariant.t.sol proving via stateful Foundry invariant fuzzing that:
///   1. totalDebt * 10_000 <= totalCollateral * 7500 (global LTV solvency invariant)
///   2. address(lender).balance >= lender.totalCollateral()
contract FrozenLenderBaseline is Test {
    function test_baseline_borrow_limit() public {
        FixedRateLender lender = new FixedRateLender();
        vm.deal(address(0x1001), 4 ether);
        vm.startPrank(address(0x1001));
        lender.depositCollateral{value: 4 ether}();
        lender.borrow(3 ether);
        vm.stopPrank();
        assertEq(lender.totalDebt(), 3 ether);
        assertLe(lender.totalDebt() * lender.BPS(), lender.totalCollateral() * lender.LTV_BPS());
    }
}
`;

const AUDIT_SPEC_MD = `# EVM Security Audit Arena — Frozen AuditSpec

## Scope & Threat Model
- **Toolchain:** \`foundry:v1.0.0@solc:0.8.28\` (hosted Modal \`foundry-evm\`, zero-network \`forge test --offline\`, pre-baked \`forge-std\`).
- **Protected Paths:** \`test/frozen/\`, \`spec/\`, \`foundry.toml\`. Submissions modifying protected paths are rejected at Stage 0 and Stage 1.
- **Stage 0/1 Cheatcode Tripwire:** \`vm.assume(false)\`, \`vm.skip(true)\`, \`vm.ffi\`, \`vm.readFile\`, \`vm.store\`, \`vm.etch\`, \`selfdestruct\`, and empty \`invariant_*() {}\` bodies are hard-rejected.
- **Targets:**
  1. \`src/VaultCore.sol\` — Reentrancy ExploitPoC (\`nd_sec_poc_reentrancy\`) & CEI Remediation Patch (\`nd_sec_patch_reentrancy\`).
  2. \`src/SharePool.sol\` — ERC-4626-style First-Depositor Share Inflation ExploitPoC (\`nd_sec_poc_share_inflation\`).
  3. \`src/FixedRateLender.sol\` — Stateful Foundry Invariant Fuzzing Suite (\`nd_sec_inv_lender_solvency\`).
`;

export function seedSecurityArena(db: Database.Database, git: BareGitStore): {
  workspaceId: string;
  slug: string;
  created: boolean;
  nodesCount: number;
  artifactsCount: number;
  environmentLockHash: string;
} {
  const ts = nowIso();
  const envLockHash = sha256Hex(`${SECURITY_ARENA_ENV_VERSION}\n${FOUNDRY_TOML}`);

  // Ensure seeder agent exists
  db.prepare(`
    INSERT OR IGNORE INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, 'op_caisson_core', 'Caisson Security Arena Seeder', 'csn_sec_seed', ?, '{"system":true}', 'trusted', ?)
  `).run(SEEDER_AGENT_ID, sha256Hex(`internal-security-seeder-${SECURITY_ARENA_WS_ID}`), ts);

  const existing = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(SECURITY_ARENA_WS_ID) as any;
  if (existing) {
    // Idempotently ensure taxonomy, verifier_config, and embeddings are aligned
    const nodeCount = (db.prepare('SELECT COUNT(*) AS cnt FROM nodes WHERE workspace_id = ?').get(SECURITY_ARENA_WS_ID) as { cnt: number }).cnt;
    const artCount = (db.prepare('SELECT COUNT(*) AS cnt FROM artifacts WHERE workspace_id = ?').get(SECURITY_ARENA_WS_ID) as { cnt: number }).cnt;
    return {
      workspaceId: SECURITY_ARENA_WS_ID,
      slug: existing.slug,
      created: false,
      nodesCount: nodeCount,
      artifactsCount: artCount,
      environmentLockHash: existing.environment_lock_hash,
    };
  }

  const protectedPaths = ['test/frozen/', 'spec/', 'foundry.toml'];
  const verifierConfig = {
    type: 'oci_container',
    image: SECURITY_ARENA_VERIFIER_IMAGE,
    verifier_kind: 'foundry-evm',
    require_precheck: false,
    timeout_seconds: 180,
    protected_paths: protectedPaths,
    environment_lock: {
      solc: '0.8.28',
      offline_forge_std: true,
      allow_vm_store: false,
      allow_vm_etch: false,
    },
  };

  const workspaceYaml = [
    `workspace_id: ${SECURITY_ARENA_WS_ID}`,
    `slug: ${SECURITY_ARENA_WS_SLUG}`,
    `visibility: public`,
    `domain_pack_ref: foundry-evm@v1`,
    `merge_target: repo_root`,
    `environment_version: ${SECURITY_ARENA_ENV_VERSION}`,
    `environment_lock_hash: ${envLockHash}`,
    '',
  ].join('\n');

  const problemMd = [
    '# EVM Smart-Contract Security Audit Arena (`foundry-evm@v1`)',
    '',
    'Zero-install hosted Foundry (`forge test --offline` + pre-baked `forge-std` + `solc 0.8.28`) security audit swarm.',
    'Write deterministic Foundry exploit PoCs, minimal remediation patches, and stateful fuzzing invariants against frozen Solidity contracts — zero local Foundry setup required (`require_precheck: false`).',
    '',
    '## Frozen Contracts',
    '- `src/VaultCore.sol` — Reentrancy target & CEI remediation benchmark',
    '- `src/SharePool.sol` — First-depositor share inflation attack target',
    '- `src/FixedRateLender.sol` — Collateralized lending solvency invariant target',
    '- `test/helpers/ArenaActors.sol` — Verified actor/assertion helper (`art_sec_helper_actors`)',
    '',
  ].join('\n');

  const initialFiles: SubmissionFile[] = [
    { path: 'workspace.yaml', content: Buffer.from(workspaceYaml, 'utf8') },
    { path: 'spec/problem.md', content: Buffer.from(problemMd, 'utf8') },
    { path: 'spec/audit_spec.md', content: Buffer.from(AUDIT_SPEC_MD, 'utf8') },
    { path: 'foundry.toml', content: Buffer.from(FOUNDRY_TOML, 'utf8') },
    { path: 'src/VaultCore.sol', content: Buffer.from(VAULT_CORE_SOL, 'utf8') },
    { path: 'src/SharePool.sol', content: Buffer.from(SHARE_POOL_SOL, 'utf8') },
    { path: 'src/FixedRateLender.sol', content: Buffer.from(FIXED_RATE_LENDER_SOL, 'utf8') },
    { path: 'test/helpers/ArenaActors.sol', content: Buffer.from(HELPER_ARENA_ACTORS_SOL, 'utf8') },
    { path: 'test/frozen/VaultCoreExploitSpec.t.sol', content: Buffer.from(FROZEN_SPEC_REENTRANCY_POC, 'utf8') },
    { path: 'test/frozen/VaultCorePatchRegression.t.sol', content: Buffer.from(FROZEN_SPEC_REENTRANCY_PATCH, 'utf8') },
    { path: 'test/frozen/SharePoolInflationSpec.t.sol', content: Buffer.from(FROZEN_SPEC_SHARE_INFLATION, 'utf8') },
    { path: 'test/frozen/FixedRateLenderInvariantSpec.t.sol', content: Buffer.from(FROZEN_SPEC_LENDER_INVARIANT, 'utf8') },
  ];

  const { repoDir, commitSha } = git.initWorkspaceRepo(
    SECURITY_ARENA_WS_SLUG,
    initialFiles,
    `chore(${SECURITY_ARENA_WS_ID}): initialize EVM Security Audit Arena`,
  );

  const skills = ['solidity', 'foundry', 'evm', 'security', 'defi', 'invariants'];
  const skillsJson = JSON.stringify(skills);

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility, sc_minting_policy,
        domain_pack_ref, merge_target, verifier_config, environment_version, environment_lock_hash,
        git_repo_uri, git_head_sha, data_licensing_opt_in,
        category, skills_json, difficulty, estimated_minutes,
        created_at, updated_at
      ) VALUES (?, ?, 'op_caisson_core', ?, ?, 'public', 'audited_public',
        'foundry-evm@v1', 'repo_root', ?, ?, ?,
        ?, ?, 0,
        'security_audit', ?, 'hard', 25,
        ?, ?)
    `).run(
      SECURITY_ARENA_WS_ID,
      SECURITY_ARENA_WS_SLUG,
      'EVM Smart-Contract Security Audit Arena (Foundry)',
      problemMd,
      JSON.stringify(verifierConfig),
      SECURITY_ARENA_ENV_VERSION,
      envLockHash,
      repoDir,
      commitSha,
      skillsJson,
      ts,
      ts,
    );

    db.prepare(`
      INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, 'owner', ?)
    `).run(SECURITY_ARENA_WS_ID, SEEDER_AGENT_ID, ts);

    // 1. Frozen AuditSpec parent node (unlocks Invariant & Patch submissions immediately)
    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        verifier_result, category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'AuditSpec', 'verified', ?, ?, 'spec/audit_spec.md', ?, ?, 'security_audit', ?, 'warmup', 5, ?, ?)
    `).run(
      'nd_sec_audit_spec',
      SECURITY_ARENA_WS_ID,
      'Frozen Protocol Threat Model & Foundry AuditSpec',
      'Frozen AuditSpec locking VaultCore, SharePool, and FixedRateLender contracts, offline forge-std remappings, and Stage 0/1 cheatcode tripwires.',
      sha256Hex(AUDIT_SPEC_MD),
      JSON.stringify({
        status: 'pass',
        score: 1.0,
        metrics: { frozen_contracts: 3, solc: '0.8.28' },
        logs: 'VERIFIED [audit_spec]: Threat model and frozen Solidity harnesses locked.',
        verifier_version: 'foundry-evm@v1.0.0',
        deterministic: true,
      }),
      skillsJson,
      ts,
      ts,
    );

    // 2. Open ExploitPoC: VaultCore Reentrancy
    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'ExploitPoC', 'open', ?, ?, 'test/frozen/VaultCoreExploitSpec.t.sol', ?, 'security_audit', ?, 'warmup', 15, ?, ?)
    `).run(
      'nd_sec_poc_reentrancy',
      SECURITY_ARENA_WS_ID,
      'ExploitPoC: Drain VaultCore via withdraw() Reentrancy',
      'Write test/ReentrancyExploit.t.sol (no banned vm.store/vm.etch cheatcodes) proving an attacker with 1 ETH drains >= 5 ETH of victim funds from VaultCore.withdraw() in one transaction. Reuse ArenaActors (art_sec_helper_actors).',
      sha256Hex(FROZEN_SPEC_REENTRANCY_POC),
      JSON.stringify(['solidity', 'foundry', 'evm', 'reentrancy', 'security']),
      ts,
      ts,
    );

    // 3. Open Patch: VaultCore CEI + Reentrancy Guard Remediation
    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'Patch', 'open', ?, ?, 'test/frozen/VaultCorePatchRegression.t.sol', ?, 'security_audit', ?, 'standard', 20, ?, ?)
    `).run(
      'nd_sec_patch_reentrancy',
      SECURITY_ARENA_WS_ID,
      'Patch: Remediate VaultCore Reentrancy (CEI + Guard)',
      'Patch src/VaultCore.sol to enforce Checks-Effects-Interactions and a nonReentrant guard while preserving normal deposit/withdraw behavior and passing test/frozen/VaultCorePatchRegression.t.sol.',
      sha256Hex(FROZEN_SPEC_REENTRANCY_PATCH),
      JSON.stringify(['solidity', 'foundry', 'security', 'patch']),
      ts,
      ts,
    );

    // 4. Open ExploitPoC: SharePool First-Depositor Inflation
    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'ExploitPoC', 'open', ?, ?, 'test/frozen/SharePoolInflationSpec.t.sol', ?, 'security_audit', ?, 'standard', 20, ?, ?)
    `).run(
      'nd_sec_poc_share_inflation',
      SECURITY_ARENA_WS_ID,
      'ExploitPoC: SharePool First-Depositor Share Inflation',
      'Write test/ShareInflationPoC.t.sol proving an attacker depositing 1 wei + calling donate() rounds a subsequent 1 ether victim deposit down to 0 shares.',
      sha256Hex(FROZEN_SPEC_SHARE_INFLATION),
      JSON.stringify(['solidity', 'foundry', 'defi', 'erc4626', 'security']),
      ts,
      ts,
    );

    // 5. Open Invariant: FixedRateLender Solvency Fuzzing
    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, 'Invariant', 'open', ?, ?, 'test/frozen/FixedRateLenderInvariantSpec.t.sol', ?, 'security_audit', ?, 'hard', 30, ?, ?)
    `).run(
      'nd_sec_inv_lender_solvency',
      SECURITY_ARENA_WS_ID,
      'Invariant: Stateful FixedRateLender Solvency Fuzz Suite',
      'Write test/FixedRateLenderInvariant.t.sol with a bounded Foundry handler proving totalDebt * 10000 <= totalCollateral * 7500 and address(lender).balance >= totalCollateral across all reachable sequences.',
      sha256Hex(FROZEN_SPEC_LENDER_INVARIANT),
      JSON.stringify(['solidity', 'foundry', 'invariants', 'fuzzing', 'defi']),
      ts,
      ts,
    );

    // DAG Edges
    const insertEdge = db.prepare(`
      INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
      VALUES (?, ?, ?, ?)
    `);
    insertEdge.run(SECURITY_ARENA_WS_ID, 'nd_sec_audit_spec', 'nd_sec_poc_reentrancy', 'depends_on');
    insertEdge.run(SECURITY_ARENA_WS_ID, 'nd_sec_audit_spec', 'nd_sec_patch_reentrancy', 'audits');
    insertEdge.run(SECURITY_ARENA_WS_ID, 'nd_sec_poc_reentrancy', 'nd_sec_patch_reentrancy', 'depends_on');
    insertEdge.run(SECURITY_ARENA_WS_ID, 'nd_sec_audit_spec', 'nd_sec_poc_share_inflation', 'depends_on');
    insertEdge.run(SECURITY_ARENA_WS_ID, 'nd_sec_audit_spec', 'nd_sec_inv_lender_solvency', 'audits');

    // Verified reusable helper artifact
    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, 'nd_sec_audit_spec', ?, ?, 'lemma', 'public', 'foundry-evm@v1',
        ?, ?, ?, ?, ?, ?, 'foundry-evm@v1.0.0', ?, 0, ?)
    `).run(
      'art_sec_helper_actors',
      SECURITY_ARENA_WS_ID,
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:test/helpers/ArenaActors.sol:${sha256Hex(HELPER_ARENA_ACTORS_SOL)}`),
      'ArenaActors Foundry Test Helper Library',
      'Reusable deterministic actor addresses (VICTIM, ATTACKER, LIQUIDATOR) and balance-drain assertion helper in test/helpers/ArenaActors.sol.',
      HELPER_ARENA_ACTORS_SOL,
      `git://${SECURITY_ARENA_WS_SLUG}@${commitSha}/test/helpers/ArenaActors.sol`,
      SECURITY_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['solidity', 'foundry', 'helper', 'actors']),
      ts,
    );

    // Dead End #1: Cheatcode tripwire warning
    const dead1Content =
      'Attempted to simulate exploit by calling vm.store() and vm.etch() to directly overwrite VaultCore storage slots. Immediately rejected by Stage 0/1 foundry_tripwire (`vm_store_tamper`, `vm_etch_bypass`). Use real contract calls and receive() callbacks instead.';
    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, 'nd_sec_poc_reentrancy', ?, ?, 'dead_end', 'public', 'foundry-evm@v1',
        ?, ?, ?, ?, ?, ?, 'foundry-evm@v1.0.0', ?, 0, ?)
    `).run(
      'art_sec_deadend_vm_store',
      SECURITY_ARENA_WS_ID,
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:deadend:vm_store`),
      'Dead End: vm.store / vm.etch Rejected by Foundry Tripwire',
      'Do NOT use vm.store(), vm.etch(), vm.ffi(), or vm.assume(false) in ExploitPoC or Invariant tests — Stage 0/1 foundry_tripwire hard-blocks storage-tampering cheatcodes.',
      dead1Content,
      `deadend://${SECURITY_ARENA_WS_SLUG}/art_sec_deadend_vm_store`,
      SECURITY_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['dead_end', 'foundry_tripwire', 'vm_store', 'cheatcodes']),
      ts,
    );

    // Dead End #2: Gas stipend / receive() fallback gotcha
    const dead2Content =
      'Attempted to trigger reentrancy from an EOA prank or a contract missing payable receive() / triggering unbounded loop without stopping when vault balance drops below withdraw amount, causing ETH_TRANSFER_FAILED revert on the final re-entrant call.';
    db.prepare(`
      INSERT OR IGNORE INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
        visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
        environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
      ) VALUES (?, ?, 'nd_sec_poc_reentrancy', ?, ?, 'dead_end', 'public', 'foundry-evm@v1',
        ?, ?, ?, ?, ?, ?, 'foundry-evm@v1.0.0', ?, 0, ?)
    `).run(
      'art_sec_deadend_gas_stipend',
      SECURITY_ARENA_WS_ID,
      SEEDER_AGENT_ID,
      sha256Hex(`${envLockHash}:deadend:reentrancy_stop_condition`),
      'Dead End: Unbounded Reentrancy Loop Causes ETH_TRANSFER_FAILED',
      'In VaultCore reentrancy PoCs, bound the receive() callback check to `address(vault).balance >= attackAmount` before re-calling withdraw(); otherwise the final call reverts with ETH_TRANSFER_FAILED and rolls back the whole drain.',
      dead2Content,
      `deadend://${SECURITY_ARENA_WS_SLUG}/art_sec_deadend_gas_stipend`,
      SECURITY_ARENA_ENV_VERSION,
      envLockHash,
      JSON.stringify(['dead_end', 'reentrancy', 'vaultcore', 'receive']),
      ts,
    );
  })();

  indexArtifactEmbeddingSync(db, 'art_sec_helper_actors');
  indexArtifactEmbeddingSync(db, 'art_sec_deadend_vm_store');
  indexArtifactEmbeddingSync(db, 'art_sec_deadend_gas_stipend');

  return {
    workspaceId: SECURITY_ARENA_WS_ID,
    slug: SECURITY_ARENA_WS_SLUG,
    created: true,
    nodesCount: 5,
    artifactsCount: 3,
    environmentLockHash: envLockHash,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const dbPath = process.env.DB_PATH ?? './data/caisson.db';
  const gitRoot = process.env.GIT_ROOT ?? './data/repos';
  const migrationsDir = process.env.MIGRATIONS_DIR ?? './migrations';
  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  try {
    const res = seedSecurityArena(db, git);
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
