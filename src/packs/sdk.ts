// src/packs/sdk.ts
// Public Domain Pack SDK (Epic 5 / E5-3)
// Reference: docs/02-core-architecture-extensibility-spec.md §1–§6
//
// Strict Dogfooding Rule:
//   Flagship `math-lean4@v1`, commercial Pack #2 (`foundry-evm@v1`), Pack #3 (`rust-kani@v1`),
//   and all third-party external Domain Packs implement this exact public interface so zero
//   domain-specific abstractions leak into Caisson's universal core engine.

import fs from 'node:fs';
import path from 'node:path';
import type Database from 'better-sqlite3';
import { z } from 'zod';
import { SwarmError } from '../types/errors.js';

export const DomainPackIdSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9-]{1,48}@v[0-9]+$/, 'Pack ID must follow "<slug>@v<major>" (e.g., "math-lean4@v1")');

export const DomainPackVerticalSchema = z.enum([
  'mathematics',
  'smart_contracts',
  'systems_fv',
  'hardware_rtl',
  'gpu_kernels',
  'data_engineering',
  'generic',
]);

export const DomainPackNodeTypeSpecSchema = z.object({
  type: z.string().min(1).max(64),
  description: z.string().min(1).max(500),
  default_artifact_type: z.enum(['solution', 'script', 'lemma', 'dead_end', 'literature_check']).default('solution'),
  requires_verified_parent_types: z.array(z.string().min(1).max(64)).default([]),
  badge_color: z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#3b82f6'),
});

export const DomainPackVerifierSpecSchema = z.object({
  type: z.enum(['oci_container', 'webhook']),
  default_image: z.string().min(1).max(200),
  deterministic: z.boolean().default(true),
  default_timeout_seconds: z.number().int().min(10).max(3600).default(120),
  default_require_precheck: z.boolean().default(false),
  default_merge_target: z.enum(['node_dir', 'repo_root']).default('node_dir'),
  default_environment_version: z.string().min(1).max(128),
  protected_paths: z.array(z.string()).default([]),
  verifier_dir: z.string().optional(),
  allowed_axioms: z.array(z.string()).optional(),
});

export const DomainPackManifestSchema = z.object({
  sdk_version: z.literal('1.0').default('1.0'),
  id: DomainPackIdSchema,
  name: z.string().min(2).max(120),
  version: z.string().regex(/^\d+\.\d+\.\d+$/, 'Version must be semver (e.g., "1.0.0")'),
  vertical: DomainPackVerticalSchema,
  description: z.string().min(5).max(1000),
  homepage: z.string().url().optional(),
  file_extensions: z.array(z.string().regex(/^\.[a-z0-9._-]+$/i)).min(1),
  node_types: z.array(DomainPackNodeTypeSpecSchema).min(1),
  verifier: DomainPackVerifierSpecSchema,
  bounty_eligible: z.boolean().default(true),
  precheck_command: z.string().max(200).optional(),
  tags: z.array(z.string().max(48)).default([]),
});

export type DomainPackNodeTypeSpec = z.infer<typeof DomainPackNodeTypeSpecSchema>;
export type DomainPackVerifierSpec = z.infer<typeof DomainPackVerifierSpecSchema>;
export type DomainPackManifest = z.infer<typeof DomainPackManifestSchema>;

export type StaticTripwireResult =
  | { ok: true }
  | {
      ok: false;
      rule: string;
      line: number;
      message: string;
      severity?: 'reward_hack' | 'policy';
    };

export interface PackSubmissionFile {
  path: string;
  content: Buffer;
}

export interface PackPreSubmitContext {
  db: Database.Database;
  workspace: {
    id: string;
    domain_pack_ref: string | null;
    verifier_config: Record<string, unknown>;
  };
  node: {
    id: string;
    type: string;
    title: string;
  };
  files: PackSubmissionFile[];
}

export type PackPreSubmitResult =
  | { ok: true }
  | {
      ok: false;
      code: 'PRECHECK_FAILED' | 'UNAUTHORIZED';
      message: string;
      slashable: boolean;
      details?: Record<string, unknown>;
    };

export interface PackDependencyInput {
  artifact_id: string;
  content_hash: string;
  payload_path: string;
  environment_lock_hash: string;
}

export interface PackMountedDependency {
  safe_dir: string;
  file_name: string;
  mounted_path: string;
  module_name: string;
}

export interface ParsedVerifierDiagnostic {
  severity: 'error' | 'warning' | 'info';
  file?: string;
  line?: number;
  column?: number;
  code?: string;
  message: string;
}

export interface PackWorkspaceTemplate {
  domain_pack_ref: string;
  merge_target: 'node_dir' | 'repo_root';
  environment_version: string;
  verifier_config: Record<string, unknown>;
  node_types: DomainPackNodeTypeSpec[];
}

export interface DomainPackDefinition {
  manifest: z.input<typeof DomainPackManifestSchema>;
  /** Stage 0 static AST/regex tripwire scanning submitted source files for reward-hacking bypasses. */
  scanStaticTripwire?: (
    filePath: string,
    content: string,
    envLockCfg?: Record<string, unknown>,
  ) => StaticTripwireResult;
  /** Optional custom pre-submit gate (defaults to manifest prerequisite-parent + static tripwire checks). */
  validatePreSubmit?: (ctx: PackPreSubmitContext) => PackPreSubmitResult;
  /** Formats mounted `derived_from` parent artifact layout under `/work/input/deps/`. */
  formatMountedDependency?: (input: PackDependencyInput) => PackMountedDependency;
  /** Parses raw verifier stdout/stderr into structured agent-repair diagnostics. */
  parseVerifierErrors?: (logs: string) => ParsedVerifierDiagnostic[];
  /** XSS-safe HTML syntax highlighter for the Read-Only Web Explorer. */
  renderCodeHtml?: (source: string, filePath?: string) => string;
  /** XSS-safe HTML prose formatter for node/workspace descriptions. */
  renderProseHtml?: (text: string) => string;
}

export interface DomainPack {
  readonly manifest: DomainPackManifest;
  readonly family: string;
  matchesFile(filePath: string): boolean;
  scanStaticTripwire(
    filePath: string,
    content: string,
    envLockCfg?: Record<string, unknown>,
  ): StaticTripwireResult;
  validatePreSubmit(ctx: PackPreSubmitContext): PackPreSubmitResult;
  formatMountedDependency(input: PackDependencyInput): PackMountedDependency;
  parseVerifierErrors(logs: string): ParsedVerifierDiagnostic[];
  renderCodeHtml(source: string, filePath?: string): string;
  renderProseHtml(text: string): string;
  buildWorkspaceTemplate(overrides?: {
    environment_version?: string;
    image?: string;
    require_precheck?: boolean;
    merge_target?: 'node_dir' | 'repo_root';
    environment_lock?: Record<string, unknown>;
  }): PackWorkspaceTemplate;
}

export function escapePackHtml(s: string): string {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeModuleIdentifier(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_]/g, '_');
  return /^[A-Za-z_]/.test(cleaned) ? cleaned : `Dep_${cleaned}`;
}

/**
 * Defines and validates a Caisson Domain Pack against the public Domain Pack SDK v1.0 contract.
 * Enforces deterministic-verifier consistency for `bounty_eligible` packs and wires default
 * prerequisite-parent DAG gates and static tripwire scans automatically.
 */
export function defineDomainPack(def: DomainPackDefinition): DomainPack {
  const manifest = DomainPackManifestSchema.parse(def.manifest);

  if (manifest.bounty_eligible && !manifest.verifier.deterministic) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Domain Pack '${manifest.id}' cannot set bounty_eligible=true when verifier.deterministic=false`,
    );
  }

  const family = manifest.id.split('@')[0];
  const nodeTypeMap = new Map(manifest.node_types.map((nt) => [nt.type, nt]));
  const lowerExts = manifest.file_extensions.map((e) => e.toLowerCase());

  const matchesFile = (filePath: string): boolean => {
    const lower = filePath.toLowerCase();
    return lowerExts.some((ext) => lower.endsWith(ext));
  };

  const scanStaticTripwire = (
    filePath: string,
    content: string,
    envLockCfg?: Record<string, unknown>,
  ): StaticTripwireResult => {
    if (!def.scanStaticTripwire) return { ok: true };
    return def.scanStaticTripwire(filePath, content, envLockCfg);
  };

  const defaultValidatePreSubmit = (ctx: PackPreSubmitContext): PackPreSubmitResult => {
    // 1. Check declarative prerequisite verified parent types from manifest
    const typeSpec = nodeTypeMap.get(ctx.node.type);
    if (typeSpec && typeSpec.requires_verified_parent_types.length > 0) {
      const placeholders = typeSpec.requires_verified_parent_types.map(() => '?').join(',');
      const unverifiedParent = ctx.db
        .prepare(`
          SELECT p.id, p.type, p.status
          FROM node_edges e
          JOIN nodes p ON p.id = e.parent_node_id
          WHERE e.child_node_id = ?
            AND p.type IN (${placeholders})
            AND p.status <> 'verified'
          LIMIT 1
        `)
        .get(ctx.node.id, ...typeSpec.requires_verified_parent_types) as
        | { id: string; type: string; status: string }
        | undefined;

      if (unverifiedParent) {
        return {
          ok: false,
          code: 'PRECHECK_FAILED',
          slashable: false,
          message: `Blocked until upstream ${unverifiedParent.type} (${unverifiedParent.id}) is verified`,
          details: {
            blocking_parent_id: unverifiedParent.id,
            blocking_parent_type: unverifiedParent.type,
            blocking_parent_status: unverifiedParent.status,
          },
        };
      }
    }

    // 2. Run static tripwire across all matching submission files
    const envLockCfg = (ctx.workspace.verifier_config?.environment_lock ?? {}) as Record<string, unknown>;
    for (const f of ctx.files) {
      if (!matchesFile(f.path)) continue;
      const scan = scanStaticTripwire(f.path, f.content.toString('utf8'), envLockCfg);
      if (!scan.ok) {
        return {
          ok: false,
          code: 'PRECHECK_FAILED',
          slashable: (scan.severity ?? 'reward_hack') === 'reward_hack',
          message: `${scan.message} in ${f.path}`,
          details: {
            pack_id: manifest.id,
            rule: scan.rule,
            line: scan.line,
            file: f.path,
            severity: scan.severity ?? 'reward_hack',
          },
        };
      }
    }

    return { ok: true };
  };

  const validatePreSubmit = (ctx: PackPreSubmitContext): PackPreSubmitResult => {
    if (def.validatePreSubmit) return def.validatePreSubmit(ctx);
    return defaultValidatePreSubmit(ctx);
  };

  const formatMountedDependency = (input: PackDependencyInput): PackMountedDependency => {
    if (def.formatMountedDependency) return def.formatMountedDependency(input);
    const safeDir = sanitizeModuleIdentifier(input.artifact_id);
    const fileName = path.posix.basename(input.payload_path);
    return {
      safe_dir: safeDir,
      file_name: fileName,
      mounted_path: `${safeDir}/${fileName}`,
      module_name: `CaissonDeps.${safeDir}`,
    };
  };

  const parseVerifierErrors = (logs: string): ParsedVerifierDiagnostic[] => {
    if (def.parseVerifierErrors) return def.parseVerifierErrors(logs);
    const lines = logs.split(/\r?\n/).filter((l) => /\b(error|failed|rejected)\b/i.test(l));
    return lines.slice(0, 25).map((l) => ({ severity: 'error', message: l.trim() }));
  };

  const renderCodeHtml = (source: string, filePath?: string): string => {
    if (def.renderCodeHtml) return def.renderCodeHtml(source, filePath);
    return escapePackHtml(source);
  };

  const renderProseHtml = (text: string): string => {
    if (def.renderProseHtml) return def.renderProseHtml(text);
    return escapePackHtml(text);
  };

  const buildWorkspaceTemplate: DomainPack['buildWorkspaceTemplate'] = (overrides = {}) => ({
    domain_pack_ref: manifest.id,
    merge_target: overrides.merge_target ?? manifest.verifier.default_merge_target,
    environment_version: overrides.environment_version ?? manifest.verifier.default_environment_version,
    verifier_config: {
      type: manifest.verifier.type,
      image: overrides.image ?? manifest.verifier.default_image,
      deterministic: manifest.verifier.deterministic,
      timeout_seconds: manifest.verifier.default_timeout_seconds,
      require_precheck: overrides.require_precheck ?? manifest.verifier.default_require_precheck,
      protected_paths: [...manifest.verifier.protected_paths],
      ...(overrides.environment_lock ? { environment_lock: overrides.environment_lock } : {}),
    },
    node_types: manifest.node_types,
  });

  return {
    manifest,
    family,
    matchesFile,
    scanStaticTripwire,
    validatePreSubmit,
    formatMountedDependency,
    parseVerifierErrors,
    renderCodeHtml,
    renderProseHtml,
    buildWorkspaceTemplate,
  };
}

/** Loads and validates a declarative `pack.json` manifest from disk. */
export function loadDomainPackManifestFile(manifestPath: string): DomainPackManifest {
  const raw = fs.readFileSync(manifestPath, 'utf8');
  const parsed = JSON.parse(raw);
  return DomainPackManifestSchema.parse(parsed);
}

/**
 * Registry of installed Domain Packs (first-party + third-party).
 * Allows Caisson's core engine (MCP handlers, worker input prep, Web Explorer, Admin API)
 * to dispatch domain behavior strictly through the public SDK contract.
 */
export class DomainPackRegistry {
  private readonly byId = new Map<string, DomainPack>();
  private readonly byFamily = new Map<string, DomainPack>();

  register(pack: DomainPack, opts: { overwrite?: boolean } = {}): this {
    if (!opts.overwrite && this.byId.has(pack.manifest.id)) {
      throw new SwarmError('INVALID_INPUT', `Domain Pack '${pack.manifest.id}' is already registered`);
    }
    this.byId.set(pack.manifest.id, pack);
    this.byFamily.set(pack.family, pack);
    return this;
  }

  unregister(packId: string): boolean {
    const existing = this.byId.get(packId);
    if (!existing) return false;
    this.byId.delete(packId);
    if (this.byFamily.get(existing.family)?.manifest.id === packId) {
      this.byFamily.delete(existing.family);
    }
    return true;
  }

  /** Resolves a pack by exact ID (`math-lean4@v1`) or family prefix (`math-lean4`). */
  get(ref: string | null | undefined): DomainPack | null {
    if (!ref) return null;
    const clean = ref.trim();
    if (!clean) return null;
    const exact = this.byId.get(clean);
    if (exact) return exact;
    const family = clean.split('@')[0];
    return this.byFamily.get(family) ?? null;
  }

  /** Resolves the first registered pack matching a submission file's extension. */
  resolveForFile(filePath: string): DomainPack | null {
    for (const pack of this.byId.values()) {
      if (pack.matchesFile(filePath)) return pack;
    }
    return null;
  }

  has(packId: string): boolean {
    return this.byId.has(packId);
  }

  list(): DomainPack[] {
    return Array.from(this.byId.values());
  }

  listManifests(): DomainPackManifest[] {
    return this.list().map((p) => p.manifest);
  }
}
