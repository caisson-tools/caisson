// src/worker/prepareInput.ts
// Prepares the read-only `/work/input` directory for OCI/Modal verifier execution,
// including automatic mounting of verified `derived_from` parent artifacts under `/work/input/deps/`.

import fs from 'node:fs';
import path from 'node:path';
import type Database from 'better-sqlite3';
import { resolveDependencyBundle, type ResolvedDependencyArtifact } from '../memo/dependencyBundle.js';
import {
  defaultDomainPackRegistry,
  type DomainPack,
  type DomainPackRegistry,
} from '../packs/index.js';
import { assertSafeRelPath, type BareGitStore } from '../storage/gitStore.js';
import type { VerifierResult } from '../types/schemas.js';

export interface MountedDependencyEntry {
  artifact_id: string;
  content_hash: string;
  payload_path: string;
  mounted_path: string;
  module_name: string;
  environment_lock_hash: string;
}

export interface PrepareOciInputParams {
  db: Database.Database;
  git: BareGitStore;
  inputDir: string;
  ws: any;
  node: any;
  run: any;
  verifierCfg: Record<string, any>;
  payloadMeta: Record<string, any>;
  baseSha: string;
  packRegistry?: DomainPackRegistry;
}

export type PrepareOciInputResult =
  | { ok: true; mountedDependencies: MountedDependencyEntry[] }
  | { ok: false; errorResult: VerifierResult };

export function sanitizeLeanModuleIdent(artifactId: string): string {
  const cleaned = artifactId.replace(/[^A-Za-z0-9_]/g, '_');
  return /^[A-Za-z_]/.test(cleaned) ? cleaned : `Dep_${cleaned}`;
}

export function writeMountedDependencies(
  depsDir: string,
  artifacts: ResolvedDependencyArtifact[],
  pack?: DomainPack | null,
): MountedDependencyEntry[] {
  if (artifacts.length === 0) return [];
  fs.mkdirSync(depsDir, { recursive: true });
  const entries: MountedDependencyEntry[] = [];

  for (const art of artifacts) {
    const cleanPayloadPath = assertSafeRelPath(art.payload_path);
    const formatted = pack
      ? pack.formatMountedDependency({
          artifact_id: art.artifact_id,
          content_hash: art.content_hash,
          payload_path: cleanPayloadPath,
          environment_lock_hash: art.environment_lock_hash,
        })
      : (() => {
          const safeArtDir = sanitizeLeanModuleIdent(art.artifact_id);
          const fileName = path.posix.basename(cleanPayloadPath);
          return {
            safe_dir: safeArtDir,
            file_name: fileName,
            mounted_path: `${safeArtDir}/${fileName}`,
            module_name: `CaissonDeps.${safeArtDir}`,
          };
        })();
    const dest = path.join(depsDir, formatted.safe_dir, formatted.file_name);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, art.content, 'utf8');

    entries.push({
      artifact_id: art.artifact_id,
      content_hash: art.content_hash,
      payload_path: art.payload_path,
      mounted_path: formatted.mounted_path,
      module_name: formatted.module_name,
      environment_lock_hash: art.environment_lock_hash,
    });
  }

  fs.writeFileSync(path.join(depsDir, 'manifest.json'), JSON.stringify(entries, null, 2), 'utf8');
  return entries;
}

/**
 * Populates `/work/input/{target,submission,repo?,deps?,manifest.json}` for a verification run.
 * If `payloadMeta.derived_from` lists parent artifact IDs, resolves them through the Memoization
 * Dependency Bundle Resolver (enforcing privacy airlock, env lock, and non-dead-end checks)
 * and mounts them read-only under `/work/input/deps/`.
 */
export function prepareOciInputDir(params: PrepareOciInputParams): PrepareOciInputResult {
  const { db, git, inputDir, ws, node, run, verifierCfg, payloadMeta, baseSha } = params;
  const pack = (params.packRegistry ?? defaultDomainPackRegistry).get(ws.domain_pack_ref);

  fs.mkdirSync(path.join(inputDir, 'target'), { recursive: true });
  fs.mkdirSync(path.join(inputDir, 'submission'), { recursive: true });

  // 1. Resolve & mount `derived_from` parent artifacts before copying large repo trees
  const derivedFrom: string[] = Array.isArray(payloadMeta.derived_from)
    ? payloadMeta.derived_from.map(String)
    : [];

  let mountedDependencies: MountedDependencyEntry[] = [];
  if (derivedFrom.length > 0) {
    const bundle = resolveDependencyBundle(db, git, {
      artifactIds: derivedFrom,
      environmentLockHash: ws.environment_lock_hash,
      agentId: run.agent_id,
    });
    if (!bundle.ok) {
      return {
        ok: false,
        errorResult: {
          status: 'fail',
          score: 0,
          deterministic: true,
          metrics: {
            stage_failed: 'dependency_bundle',
            reason: bundle.reason,
            artifact_id: bundle.artifactId,
          },
          logs: `REJECTED [dependency_bundle]: Cannot mount derived_from artifact ${bundle.artifactId} (${bundle.reason}).`,
        },
      };
    }
    mountedDependencies = writeMountedDependencies(path.join(inputDir, 'deps'), bundle.artifacts, pack);
  }

  // 2. Frozen target spec (node_dir always answers workspace HEAD; repo_root answers baseSha)
  const targetSha = ws.merge_target === 'node_dir' ? ws.git_head_sha : baseSha;
  const targetContent = git.readFileAtCommit(ws.git_repo_uri, targetSha, node.spec_git_path);
  if (targetContent !== null) {
    fs.writeFileSync(path.join(inputDir, 'target', path.basename(node.spec_git_path)), targetContent);
  }

  // 3. Candidate submission files from refs/attempts/<runId>
  const submissionFiles = git.readAttemptFiles(ws.git_repo_uri, run.submission_git_ref);
  for (const f of submissionFiles) {
    const cleanRel = assertSafeRelPath(f.path);
    const dest = path.join(inputDir, 'submission', cleanRel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, f.content);
  }

  // 4. Optional read-only /work/input/repo/ snapshot (04 v1.1 for repo_root / full regression BYOV)
  if (ws.merge_target === 'repo_root' || verifierCfg.mount_repo_snapshot === true) {
    git.exportSubtree(ws.git_repo_uri, baseSha, path.join(inputDir, 'repo'));
  }

  // 5. Canonical verifier manifest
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
        target_spec_path: node.spec_git_path ?? null,
        protected_paths: Array.isArray(verifierCfg.protected_paths) ? verifierCfg.protected_paths : [],
        environment_lock_hash: ws.environment_lock_hash,
        environment_lock: verifierCfg.environment_lock ?? {
          environment_version: ws.environment_version,
          environment_lock_hash: ws.environment_lock_hash,
        },
        precheck_proof: run.precheck_proof ? JSON.parse(run.precheck_proof) : null,
        entrypoint: payloadMeta.entrypoint,
        verification_mode: verifierCfg.verification_mode ?? 'mode_2b',
        dependencies: mountedDependencies,
      },
      null,
      2,
    ),
  );

  return { ok: true, mountedDependencies };
}
