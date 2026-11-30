// src/packs/mathLean4Env.ts
// Shared canonical loader for the live pre-warmed Lean 4.33.1 / Mathlib 0df444a environment lock.
// Ensures /new/lean, Track 2 (ws_track2_slop_audit), and Lean Sprint (ws_lean_sprint) always bind
// to the exact pre-warmed Modal Mathlib cache hash with require_precheck = false.

import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '../db/sqlite.js';

export const DEFAULT_MATHLIB_LOCK_HASH =
  'a3df8afd8af493dc4b6b99b210a2e9a1ff230272ab1580f7c2b524029c827cb8';
export const DEFAULT_MATHLIB_ENV_VERSION = 'lean4:v4.33.1@mathlib:0df444a';
export const DEFAULT_LEAN_TOOLCHAIN = 'leanprover/lean4:v4.33.1';
export const DEFAULT_MATHLIB_REV = '0df444a360eaa60ab8c11dca51a86af692955474';
export const DEFAULT_ALLOWED_AXIOMS = ['propext', 'Classical.choice', 'Quot.sound'] as const;

export interface PinnedMathlibEnv {
  lean_toolchain: string;
  lean_toolchain_raw: string;
  lake_manifest_raw: string;
  lakefile_toml_raw: string | null;
  environment_lock_json_raw: string;
  mathlib_rev: string;
  lake_manifest_sha256: string;
  environment_version: string;
  environment_lock_hash: string;
  allowed_axioms: string[];
  allow_native_decide: boolean;
  allow_bv_decide: boolean;
  max_heartbeats: number;
  verifier_image: string;
}

export function loadPinnedMathlibEnv(opts?: {
  envDir?: string;
  verifierImage?: string;
}): PinnedMathlibEnv {
  const envDir = path.resolve(opts?.envDir ?? process.env.CAISSON_ENV_DIR ?? './env');
  const lockPath = path.join(envDir, 'environment-lock.json');
  const toolchainPath = path.join(envDir, 'lean-toolchain');
  const manifestPath = path.join(envDir, 'lake-manifest.json');
  const lakefilePath = path.join(envDir, 'lakefile.toml');

  const lockJson: Record<string, any> = fs.existsSync(lockPath)
    ? JSON.parse(fs.readFileSync(lockPath, 'utf8'))
    : {};

  const leanToolchainRaw = fs.existsSync(toolchainPath)
    ? fs.readFileSync(toolchainPath, 'utf8')
    : `${lockJson.lean_toolchain ?? DEFAULT_LEAN_TOOLCHAIN}\n`;
  const leanToolchain = leanToolchainRaw.trim() || DEFAULT_LEAN_TOOLCHAIN;

  const lakeManifestRaw = fs.existsSync(manifestPath)
    ? fs.readFileSync(manifestPath, 'utf8')
    : '{}\n';
  const lakefileTomlRaw = fs.existsSync(lakefilePath)
    ? fs.readFileSync(lakefilePath, 'utf8')
    : null;

  const lakeManifestSha =
    typeof lockJson.lake_manifest_sha256 === 'string' && /^[a-f0-9]{64}$/.test(lockJson.lake_manifest_sha256)
      ? lockJson.lake_manifest_sha256
      : sha256Hex(lakeManifestRaw);

  // Prefer the exact pre-warmed lock hash from env/environment-lock.json; when both files are present,
  // recompute to confirm parity (and fall back cleanly when envDir is synthetic in tests).
  let environmentLockHash: string;
  if (
    typeof lockJson.environment_lock_hash === 'string' &&
    /^[a-f0-9]{64}$/.test(lockJson.environment_lock_hash)
  ) {
    environmentLockHash = lockJson.environment_lock_hash;
  } else if (fs.existsSync(toolchainPath) && fs.existsSync(manifestPath)) {
    environmentLockHash = sha256Hex(`${leanToolchain}\n${lakeManifestRaw}`);
  } else {
    environmentLockHash = DEFAULT_MATHLIB_LOCK_HASH;
  }

  const allowedAxioms =
    Array.isArray(lockJson.allowed_axioms) && lockJson.allowed_axioms.length > 0
      ? lockJson.allowed_axioms.map(String)
      : [...DEFAULT_ALLOWED_AXIOMS];

  const environmentVersion =
    typeof lockJson.environment_version === 'string' && lockJson.environment_version.trim()
      ? lockJson.environment_version.trim()
      : DEFAULT_MATHLIB_ENV_VERSION;

  const mathlibRev =
    typeof lockJson.mathlib_rev === 'string' && lockJson.mathlib_rev.trim()
      ? lockJson.mathlib_rev.trim()
      : DEFAULT_MATHLIB_REV;

  const maxHeartbeats =
    Number.isFinite(Number(lockJson.max_heartbeats)) && Number(lockJson.max_heartbeats) > 0
      ? Number(lockJson.max_heartbeats)
      : 400_000;

  const verifierImage =
    opts?.verifierImage ??
    process.env.CAISSON_LEAN_VERIFIER_IMAGE ??
    process.env.CAISSON_MATH_VERIFIER_IMAGE ??
    'modal:math-lean4/v1';

  const normalizedLockPayload = {
    lean_toolchain: leanToolchain,
    mathlib_rev: mathlibRev,
    environment_version: environmentVersion,
    lake_manifest_sha256: lakeManifestSha,
    environment_lock_hash: environmentLockHash,
    allowed_axioms: allowedAxioms,
    allow_native_decide: false,
    allow_bv_decide: false,
    max_heartbeats: maxHeartbeats,
    ...lockJson,
  };

  return {
    lean_toolchain: leanToolchain,
    lean_toolchain_raw: leanToolchainRaw,
    lake_manifest_raw: lakeManifestRaw,
    lakefile_toml_raw: lakefileTomlRaw,
    environment_lock_json_raw: JSON.stringify(normalizedLockPayload, null, 2) + '\n',
    mathlib_rev: mathlibRev,
    lake_manifest_sha256: lakeManifestSha,
    environment_version: environmentVersion,
    environment_lock_hash: environmentLockHash,
    allowed_axioms: allowedAxioms,
    allow_native_decide: false,
    allow_bv_decide: false,
    max_heartbeats: maxHeartbeats,
    verifier_image: verifierImage,
  };
}

export interface ZeroSetupLeanVerifierConfig {
  type: 'oci_container';
  image: string;
  require_precheck: false;
  mount_repo_snapshot: false;
  timeout_seconds: number;
  allowed_axioms: string[];
  allow_native_decide: false;
  allow_bv_decide: false;
  environment_lock: {
    lean_toolchain: string;
    mathlib_rev: string;
    lake_manifest_sha256: string;
    allowed_axioms: string[];
    allow_native_decide: false;
    allow_bv_decide: false;
    max_heartbeats: number;
  };
  [key: string]: unknown;
}

export function buildZeroSetupLeanVerifierConfig(
  pinned: PinnedMathlibEnv,
  opts?: { timeoutSeconds?: number },
): ZeroSetupLeanVerifierConfig {
  return {
    type: 'oci_container',
    image: pinned.verifier_image,
    require_precheck: false,
    mount_repo_snapshot: false,
    timeout_seconds: opts?.timeoutSeconds ?? 180,
    allowed_axioms: pinned.allowed_axioms,
    allow_native_decide: false,
    allow_bv_decide: false,
    environment_lock: {
      lean_toolchain: pinned.lean_toolchain,
      mathlib_rev: pinned.mathlib_rev,
      lake_manifest_sha256: pinned.lake_manifest_sha256,
      allowed_axioms: pinned.allowed_axioms,
      allow_native_decide: false,
      allow_bv_decide: false,
      max_heartbeats: pinned.max_heartbeats,
    },
  };
}
