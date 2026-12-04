// src/admin/workspaceAdmin.ts
// Workspace & DAG self-service administration (E2-1).
// Eliminates manual SQLite edits so partners can spin up workspaces, add DAG nodes/edges,
// provision members, and approve/freeze FormalizationAudit gates cleanly.

import crypto from 'node:crypto';
import fs from 'node:fs';
import type Database from 'better-sqlite3';
import { z } from 'zod';
import {
  freezeFormalizationAudit,
  type AuditReceipt,
  type FreezeAuditResult,
} from '../audit/index.js';
import { formatWorkspaceInviteCard } from '../cli/inviteCard.js';
import { assertEdgeAcyclic, newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { assertSafeRelPath, type BareGitStore, type SubmissionFile } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';

const SlugSchema = z
  .string()
  .min(2)
  .max(64)
  .regex(/^[a-z0-9][a-z0-9_-]*$/, 'Slug must be lowercase alphanumeric with hyphens/underscores');

const WsIdSchema = z.string().regex(/^ws_[a-zA-Z0-9_-]{4,48}$/);
const NdIdSchema = z.string().regex(/^nd_[a-zA-Z0-9_-]{4,48}$/);
const Sha256Schema = z.string().regex(/^[a-f0-9]{64}$/);

export const DifficultyTierSchema = z.enum(['warmup', 'standard', 'hard', 'frontier']);
export type DifficultyTier = z.infer<typeof DifficultyTierSchema>;

export const WorkspaceModeSchema = z.enum(['standard', 'cohort', 'optimization']);
export type WorkspaceMode = z.infer<typeof WorkspaceModeSchema>;

export const CohortIsolationSchema = z.enum(['collaborative', 'independent']);
export type CohortIsolation = z.infer<typeof CohortIsolationSchema>;

export function normalizeSubmissionDeadlineIso(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  // Accept HTML datetime-local ("YYYY-MM-DDTHH:MM" or "YYYY-MM-DDTHH:MM:SS") as UTC if no timezone offset is present
  const withZone = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/.test(trimmed)
    ? `${trimmed}Z`
    : trimmed;
  const ms = Date.parse(withZone);
  if (!Number.isFinite(ms)) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Invalid submission_deadline_at '${trimmed}'. Expected an ISO-8601 timestamp (e.g. 2026-12-31T23:59:00Z).`,
    );
  }
  return new Date(ms).toISOString();
}

export const ScoreDirectionSchema = z.enum(['maximize', 'minimize']);
export type ScoreDirection = z.infer<typeof ScoreDirectionSchema>;

export const CategorySlugSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9][a-z0-9_-]*$/, 'Category must be lowercase alphanumeric with hyphens or underscores');

export function normalizeSkillsList(raw: ReadonlyArray<string> | undefined | null): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const clean = String(item ?? '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._+-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48);
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= 20) break;
  }
  return out;
}

export function parseSkillsJson(raw: unknown): string[] {
  if (Array.isArray(raw)) return normalizeSkillsList(raw.map(String));
  if (typeof raw !== 'string' || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? normalizeSkillsList(parsed.map(String)) : [];
  } catch {
    return [];
  }
}

export const VerifierConfigSchema = z
  .object({
    type: z.enum(['oci_container', 'webhook', 'peer_review', 'owner_signoff']),
    image: z.string().optional(),
    digest: z.string().optional(),
    webhook_url: z.string().url().optional(),
    require_precheck: z.boolean().optional(),
    mount_repo_snapshot: z.boolean().optional(),
    protected_paths: z.array(z.string()).optional(),
    environment_lock: z.record(z.unknown()).optional(),
  })
  .passthrough();

export const CreateWorkspaceInputSchema = z.object({
  id: WsIdSchema.optional(),
  slug: SlugSchema,
  owner_operator_id: z.string().min(2).max(128),
  title: z.string().min(2).max(200),
  problem_statement_md: z.string().min(1).max(262_144),
  visibility: z.enum(['public', 'private']).default('public'),
  sc_minting_policy: z.enum(['audited_public', 'sponsored_public', 'zero_sum_only']).optional(),
  domain_pack_ref: z.string().min(1).max(64).nullable().default(null),
  merge_target: z.enum(['node_dir', 'repo_root']).default('node_dir'),
  verifier_config: VerifierConfigSchema.default({ type: 'oci_container', require_precheck: false }),
  environment_version: z.string().min(1).max(128),
  environment_lock_hash: Sha256Schema.optional(),
  lean_toolchain: z.string().optional(),
  lake_manifest: z.string().optional(),
  data_licensing_opt_in: z.boolean().default(false),
  category: CategorySlugSchema.default('general'),
  skills: z.array(z.string().trim().min(1).max(48)).max(20).default([]),
  difficulty: DifficultyTierSchema.default('standard'),
  estimated_minutes: z.number().int().min(1).max(10080).default(15),
  workspace_mode: WorkspaceModeSchema.default('standard'),
  cohort_join_code: z
    .string()
    .trim()
    .min(4)
    .max(64)
    .regex(/^[a-zA-Z0-9_-]+$/, 'cohort_join_code must be alphanumeric with hyphens or underscores')
    .nullable()
    .optional(),
  cohort_isolation: CohortIsolationSchema.default('collaborative'),
  submission_deadline_at: z.string().trim().max(64).nullable().optional(),
  initial_files: z
    .array(
      z.object({
        path: z.string().min(1),
        content: z.string(),
      }),
    )
    .default([]),
  owner_agent_id: z.string().min(4).optional(),
  provision_owner_agent: z
    .object({
      display_name: z.string().min(1).max(128),
      rate_limit_tier: z.enum(['standard', 'trusted']).default('trusted'),
      model_metadata: z.record(z.unknown()).default({}),
    })
    .optional(),
});

export type CreateWorkspaceInput = z.input<typeof CreateWorkspaceInputSchema>;

export const AddNodeInputSchema = z.object({
  workspace_id: z.string().min(1),
  node_id: NdIdSchema.optional(),
  type: z.string().min(1).max(64).default('Subtask'),
  title: z.string().min(2).max(240),
  spec_summary: z.string().min(1).max(4000),
  spec_git_path: z.string().min(1).optional(),
  spec_content: z.string().optional(),
  spec_hash: Sha256Schema.optional(),
  parents: z
    .array(
      z.object({
        parent_node_id: NdIdSchema,
        edge_type: z.enum(['depends_on', 'blocks', 'audits', 'refutes']).default('depends_on'),
      }),
    )
    .default([]),
  create_audit_pair: z.boolean().default(false),
  audit_node_id: NdIdSchema.optional(),
  bounty_config: z.record(z.unknown()).nullable().optional(),
  category: CategorySlugSchema.optional(),
  skills: z.array(z.string().trim().min(1).max(48)).max(20).optional(),
  difficulty: DifficultyTierSchema.optional(),
  estimated_minutes: z.number().int().min(1).max(10080).optional(),
  repeatable: z.boolean().optional(),
  score_direction: ScoreDirectionSchema.default('maximize'),
});

export type AddNodeInput = z.input<typeof AddNodeInputSchema>;

export const AddEdgeInputSchema = z.object({
  workspace_id: z.string().min(1),
  parent_node_id: NdIdSchema,
  child_node_id: NdIdSchema,
  edge_type: z.enum(['depends_on', 'blocks', 'audits', 'refutes']).default('depends_on'),
});

export type AddEdgeInput = z.input<typeof AddEdgeInputSchema>;

export const AddMemberInputSchema = z.object({
  workspace_id: z.string().min(1),
  role: z.enum(['owner', 'auditor', 'contributor', 'reader']).default('contributor'),
  agent_id: z.string().min(4).optional(),
  operator_id: z.string().min(2).max(128).optional(),
  display_name: z.string().min(1).max(128).optional(),
  rate_limit_tier: z.enum(['standard', 'trusted']).default('standard'),
  model_metadata: z.record(z.unknown()).default({}),
  api_url: z.string().url().optional(),
});

export type AddMemberInput = z.input<typeof AddMemberInputSchema>;

export const ApproveAuditInputSchema = z.object({
  workspace_id: z.string().min(1),
  audit_node_id: NdIdSchema,
  operator_id: z.string().min(2).max(128).optional(),
  actor_agent_id: z.string().min(4).optional(),
  receipt: z.unknown().optional(),
  scope_caveats: z.array(z.string()).optional(),
  target_olean_sha256: Sha256Schema.nullable().optional(),
  require_olean_hash: z.boolean().default(false),
  allow_custom_definitions: z.boolean().default(true),
});

export type ApproveAuditInput = z.input<typeof ApproveAuditInputSchema>;

export function resolveWorkspaceRow(db: Database.Database, idOrSlug: string): any {
  const ws = db
    .prepare('SELECT * FROM workspaces WHERE id = ? OR slug = ?')
    .get(idOrSlug, idOrSlug) as any;
  if (!ws) {
    throw new SwarmError('NOT_FOUND', `Workspace '${idOrSlug}' not found`);
  }
  return ws;
}

export function assertWorkspaceRole(
  db: Database.Database,
  workspaceId: string,
  agentId: string,
  allowedRoles: Array<'owner' | 'auditor' | 'contributor' | 'reader'>,
): { role: string } {
  const member = db
    .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
    .get(workspaceId, agentId) as { role: string } | undefined;
  if (!member || !allowedRoles.includes(member.role as any)) {
    throw new SwarmError(
      'UNAUTHORIZED',
      `Operation requires workspace role [${allowedRoles.join(' | ')}] in ${workspaceId}`,
    );
  }
  return member;
}

function mintScopedAgent(
  db: Database.Database,
  params: {
    operatorId: string;
    displayName: string;
    rateLimitTier: 'standard' | 'trusted';
    modelMetadata: Record<string, unknown>;
  },
): { agent_id: string; operator_id: string; api_key: string; api_key_prefix: string } {
  const agentId = newId('agt');
  // 8 random hex chars inside the 12-char api_key_prefix prevents birthday collisions on UNIQUE(api_key_prefix).
  const apiKey = `csn_${crypto.randomBytes(24).toString('hex')}`;
  const prefix = apiKey.slice(0, 12);
  db.prepare(`
    INSERT INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    agentId,
    params.operatorId,
    params.displayName,
    prefix,
    sha256Hex(apiKey),
    JSON.stringify(params.modelMetadata),
    params.rateLimitTier,
    nowIso(),
  );
  return {
    agent_id: agentId,
    operator_id: params.operatorId,
    api_key: apiKey,
    api_key_prefix: prefix,
  };
}

/**
 * Creates a new Caisson workspace: initializes its bare Git repository with `workspace.yaml`,
 * `spec/problem.md`, and optional pinned env/initial files, inserts the SQLite workspace row,
 * and optionally attaches or provisions an owner agent identity.
 */
export function createWorkspace(
  db: Database.Database,
  git: BareGitStore,
  rawInput: CreateWorkspaceInput,
) {
  const input = CreateWorkspaceInputSchema.parse(rawInput);
  const workspaceId = input.id ?? newId('ws');

  const existing = db
    .prepare('SELECT id, slug FROM workspaces WHERE id = ? OR slug = ?')
    .get(workspaceId, input.slug) as { id: string; slug: string } | undefined;
  if (existing) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Workspace already exists (id=${existing.id}, slug=${existing.slug})`,
    );
  }

  const envLockHash =
    input.environment_lock_hash ??
    (input.lean_toolchain && input.lake_manifest
      ? sha256Hex(`${input.lean_toolchain.trim()}\n${input.lake_manifest}`)
      : sha256Hex(input.environment_version));

  const workspaceYaml = [
    `workspace_id: ${workspaceId}`,
    `slug: ${input.slug}`,
    `visibility: ${input.visibility}`,
    `domain_pack_ref: ${input.domain_pack_ref ?? 'null'}`,
    `merge_target: ${input.merge_target}`,
    `environment_version: ${input.environment_version}`,
    `environment_lock_hash: ${envLockHash}`,
    '',
  ].join('\n');

  const fileMap = new Map<string, Buffer>();
  fileMap.set('workspace.yaml', Buffer.from(workspaceYaml, 'utf8'));
  fileMap.set('spec/problem.md', Buffer.from(input.problem_statement_md, 'utf8'));
  if (input.lean_toolchain) {
    fileMap.set('env/lean-toolchain', Buffer.from(input.lean_toolchain, 'utf8'));
  }
  if (input.lake_manifest) {
    fileMap.set('env/lake-manifest.json', Buffer.from(input.lake_manifest, 'utf8'));
  }
  for (const f of input.initial_files) {
    fileMap.set(assertSafeRelPath(f.path), Buffer.from(f.content, 'utf8'));
  }

  const initialFiles: SubmissionFile[] = Array.from(fileMap.entries()).map(([p, content]) => ({
    path: p,
    content,
  }));

  const { repoDir, commitSha } = git.initWorkspaceRepo(
    input.slug,
    initialFiles,
    `chore(${workspaceId}): initialize workspace ${input.slug}`,
  );

  const ts = nowIso();
  let provisionedOwner: {
    agent_id: string;
    operator_id: string;
    api_key: string;
    api_key_prefix: string;
  } | null = null;

  const scMintingPolicy =
    input.visibility === 'private' ? 'zero_sum_only' : (input.sc_minting_policy ?? 'audited_public');
  const normalizedSkills = normalizeSkillsList(input.skills);
  const skillsJson = JSON.stringify(normalizedSkills);
  const submissionDeadlineAt = normalizeSubmissionDeadlineIso(input.submission_deadline_at);

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility, sc_minting_policy,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, data_licensing_opt_in,
        category, skills_json, difficulty, estimated_minutes,
        workspace_mode, cohort_join_code, cohort_isolation, submission_deadline_at,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      workspaceId,
      input.slug,
      input.owner_operator_id,
      input.title,
      input.problem_statement_md,
      input.visibility,
      scMintingPolicy,
      input.domain_pack_ref,
      input.merge_target,
      JSON.stringify(input.verifier_config),
      input.environment_version,
      envLockHash,
      repoDir,
      commitSha,
      input.data_licensing_opt_in ? 1 : 0,
      input.category,
      skillsJson,
      input.difficulty,
      input.estimated_minutes,
      input.workspace_mode,
      input.cohort_join_code ?? null,
      input.cohort_isolation,
      submissionDeadlineAt,
      ts,
      ts,
    );

    if (input.owner_agent_id) {
      db.prepare(`
        INSERT OR REPLACE INTO workspace_members (workspace_id, agent_id, role, created_at)
        VALUES (?, ?, 'owner', ?)
      `).run(workspaceId, input.owner_agent_id, ts);
    } else if (input.provision_owner_agent) {
      provisionedOwner = mintScopedAgent(db, {
        operatorId: input.owner_operator_id,
        displayName: input.provision_owner_agent.display_name,
        rateLimitTier: input.provision_owner_agent.rate_limit_tier,
        modelMetadata: input.provision_owner_agent.model_metadata,
      });
      db.prepare(`
        INSERT INTO workspace_members (workspace_id, agent_id, role, created_at)
        VALUES (?, ?, 'owner', ?)
      `).run(workspaceId, provisionedOwner.agent_id, ts);
    }
  })();

  return {
    workspace: {
      workspace_id: workspaceId,
      slug: input.slug,
      owner_operator_id: input.owner_operator_id,
      title: input.title,
      visibility: input.visibility,
      domain_pack_ref: input.domain_pack_ref,
      merge_target: input.merge_target,
      environment_version: input.environment_version,
      environment_lock_hash: envLockHash,
      git_repo_uri: repoDir,
      git_head_sha: commitSha,
      category: input.category,
      skills: normalizedSkills,
      difficulty: input.difficulty,
      estimated_minutes: input.estimated_minutes,
      workspace_mode: input.workspace_mode,
      cohort_join_code: input.cohort_join_code ?? null,
      cohort_isolation: input.cohort_isolation,
      submission_deadline_at: submissionDeadlineAt,
      created_at: ts,
    },
    owner_agent: provisionedOwner,
  };
}

/** Lists workspaces with node and member summary counts. */
export function listWorkspaces(
  db: Database.Database,
  opts: { visibility?: 'public' | 'private'; agentId?: string } = {},
) {
  const where: string[] = [];
  const params: unknown[] = [];
  if (opts.visibility) {
    where.push('w.visibility = ?');
    params.push(opts.visibility);
  }
  if (opts.agentId) {
    where.push(`EXISTS (SELECT 1 FROM workspace_members wm WHERE wm.workspace_id = w.id AND wm.agent_id = ?)`);
    params.push(opts.agentId);
  }
  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  const rows = db
    .prepare(`
      SELECT
        w.id, w.slug, w.owner_operator_id, w.title, w.visibility,
        w.domain_pack_ref, w.merge_target, w.environment_version, w.git_head_sha,
        w.category, w.skills_json, w.difficulty, w.estimated_minutes,
        w.workspace_mode, w.cohort_join_code, w.cohort_isolation, w.submission_deadline_at, w.archived_at,
        w.created_at, w.updated_at,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id) AS total_nodes,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'open') AS open_nodes,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'verified') AS verified_nodes,
        (SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id = w.id) AS member_count
      FROM workspaces w
      ${whereSql}
      ORDER BY w.created_at DESC, w.id ASC
    `)
    .all(...params) as any[];

  return rows.map((r) => ({
    workspace_id: r.id,
    slug: r.slug,
    owner_operator_id: r.owner_operator_id,
    title: r.title,
    visibility: r.visibility,
    domain_pack_ref: r.domain_pack_ref,
    merge_target: r.merge_target,
    environment_version: r.environment_version,
    git_head_sha: r.git_head_sha,
    category: r.category ?? 'general',
    skills: parseSkillsJson(r.skills_json),
    difficulty: (r.difficulty ?? 'standard') as DifficultyTier,
    estimated_minutes: Number(r.estimated_minutes ?? 15),
    workspace_mode: (r.workspace_mode ?? 'standard') as WorkspaceMode,
    cohort_join_code: r.cohort_join_code ?? null,
    cohort_isolation: (r.cohort_isolation ?? 'collaborative') as CohortIsolation,
    submission_deadline_at: r.submission_deadline_at ?? null,
    archived_at: r.archived_at ?? null,
    counts: {
      total_nodes: Number(r.total_nodes),
      open_nodes: Number(r.open_nodes),
      verified_nodes: Number(r.verified_nodes),
      members: Number(r.member_count),
    },
    created_at: r.created_at,
    updated_at: r.updated_at,
  }));
}

/**
 * Adds a DAG node to an existing workspace, optionally committing its spec file to Git HEAD,
 * wiring acyclic parent edges, and optionally creating a paired `FormalizationAudit` gate node.
 */
export function addNode(db: Database.Database, git: BareGitStore, rawInput: AddNodeInput) {
  const input = AddNodeInputSchema.parse(rawInput);
  const ws = resolveWorkspaceRow(db, input.workspace_id);
  const nodeId = input.node_id ?? newId('nd');

  const existingNode = db.prepare('SELECT id FROM nodes WHERE id = ?').get(nodeId);
  if (existingNode) {
    throw new SwarmError('INVALID_INPUT', `Node '${nodeId}' already exists`);
  }

  for (const parent of input.parents) {
    const pRow = db
      .prepare('SELECT id FROM nodes WHERE id = ? AND workspace_id = ?')
      .get(parent.parent_node_id, ws.id);
    if (!pRow) {
      throw new SwarmError(
        'NOT_FOUND',
        `Parent node '${parent.parent_node_id}' not found in workspace '${ws.id}'`,
      );
    }
  }

  const isMathLeanTarget =
    Boolean(ws.domain_pack_ref?.startsWith('math-lean4')) &&
    (input.type === 'Lemma' || input.type === 'Conjecture');

  const specGitPath = assertSafeRelPath(
    input.spec_git_path ??
      (isMathLeanTarget ? `spec/target_statements/${nodeId}.lean` : `nodes/${nodeId}/spec.md`),
  );

  const specContentStr =
    input.spec_content ??
    (specGitPath.endsWith('.md') ? `# ${input.title}\n\n${input.spec_summary}\n` : undefined);

  const gitFilesToCommit: SubmissionFile[] = [];
  if (specContentStr !== undefined) {
    gitFilesToCommit.push({
      path: specGitPath,
      content: Buffer.from(specContentStr, 'utf8'),
    });
  }

  let specHash = input.spec_hash;
  if (!specHash) {
    if (specContentStr !== undefined) {
      specHash = sha256Hex(specContentStr);
    } else {
      const existingFile = git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, specGitPath);
      specHash = existingFile !== null ? sha256Hex(existingFile) : sha256Hex(input.spec_summary);
    }
  }

  let auditNodeId: string | null = null;
  let auditSpecPath: string | null = null;
  if (input.create_audit_pair) {
    auditNodeId = input.audit_node_id ?? newId('nd');
    if (db.prepare('SELECT id FROM nodes WHERE id = ?').get(auditNodeId)) {
      throw new SwarmError('INVALID_INPUT', `Audit node '${auditNodeId}' already exists`);
    }
    auditSpecPath = `spec/audit_drafts/${nodeId}.audit_receipt.json`;
  }

  let nextHeadSha: string = ws.git_head_sha;
  if (gitFilesToCommit.length > 0) {
    nextHeadSha = git.commitAdminFiles(
      ws.git_repo_uri,
      gitFilesToCommit,
      `node(${nodeId}): add ${input.type} spec at ${specGitPath}`,
    );
  }

  const ts = nowIso();
  const nodeCategory = input.category ?? (typeof ws.category === 'string' && ws.category ? ws.category : 'general');
  const nodeSkills = input.skills !== undefined ? normalizeSkillsList(input.skills) : parseSkillsJson(ws.skills_json);
  const nodeSkillsJson = JSON.stringify(nodeSkills);
  const nodeDifficulty: DifficultyTier =
    input.difficulty ?? (DifficultyTierSchema.safeParse(ws.difficulty).success ? ws.difficulty : 'standard');
  const nodeEstimatedMinutes =
    input.estimated_minutes ??
    (Number.isFinite(Number(ws.estimated_minutes)) && Number(ws.estimated_minutes) >= 1
      ? Number(ws.estimated_minutes)
      : 15);
  const isGateNodeType =
    input.type === 'FormalizationAudit' ||
    input.type === 'SpecAndTests' ||
    input.type === 'AuditSpec' ||
    input.type === 'SafetySpec';
  const nodeRepeatable =
    input.repeatable !== undefined
      ? input.repeatable
      : !isGateNodeType && (ws.workspace_mode === 'cohort' || ws.workspace_mode === 'optimization');

  db.transaction(() => {
    if (nextHeadSha !== ws.git_head_sha) {
      db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
        nextHeadSha,
        ts,
        ws.id,
      );
    }

    db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        bounty_config, category, skills_json, difficulty, estimated_minutes,
        repeatable, score_direction, created_at, updated_at
      ) VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      nodeId,
      ws.id,
      input.type,
      input.title,
      input.spec_summary,
      specGitPath,
      specHash,
      input.bounty_config ? JSON.stringify(input.bounty_config) : null,
      nodeCategory,
      nodeSkillsJson,
      nodeDifficulty,
      nodeEstimatedMinutes,
      nodeRepeatable ? 1 : 0,
      input.score_direction,
      ts,
      ts,
    );

    for (const parent of input.parents) {
      assertEdgeAcyclic(db, ws.id, parent.parent_node_id, nodeId);
      db.prepare(`
        INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
        VALUES (?, ?, ?, ?)
      `).run(ws.id, parent.parent_node_id, nodeId, parent.edge_type);
    }

    if (auditNodeId && auditSpecPath) {
      db.prepare(`
        INSERT INTO nodes (
          id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
          category, skills_json, difficulty, estimated_minutes, created_at, updated_at
        ) VALUES (?, ?, 'FormalizationAudit', 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        auditNodeId,
        ws.id,
        `Audit: ${input.title}`,
        `FormalizationAudit gate for ${nodeId} (${specGitPath}). Must reach status='verified' before Lemma submissions unlock.`,
        auditSpecPath,
        specHash,
        nodeCategory,
        nodeSkillsJson,
        nodeDifficulty,
        nodeEstimatedMinutes,
        ts,
        ts,
      );
      assertEdgeAcyclic(db, ws.id, auditNodeId, nodeId);
      db.prepare(`
        INSERT INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
        VALUES (?, ?, ?, 'audits')
      `).run(ws.id, auditNodeId, nodeId);
    }
  })();

  return {
    workspace_id: ws.id,
    node_id: nodeId,
    type: input.type,
    status: 'open',
    title: input.title,
    spec_git_path: specGitPath,
    spec_hash: specHash,
    git_head_sha: nextHeadSha,
    audit_node_id: auditNodeId,
    parents: input.parents,
    category: nodeCategory,
    skills: nodeSkills,
    difficulty: nodeDifficulty,
    estimated_minutes: nodeEstimatedMinutes,
  };
}

/** Adds an acyclic directed edge between two existing nodes in the same workspace. */
export function addEdge(db: Database.Database, rawInput: AddEdgeInput) {
  const input = AddEdgeInputSchema.parse(rawInput);
  const ws = resolveWorkspaceRow(db, input.workspace_id);

  const parent = db
    .prepare('SELECT id FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(input.parent_node_id, ws.id);
  const child = db
    .prepare('SELECT id FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(input.child_node_id, ws.id);
  if (!parent || !child) {
    throw new SwarmError(
      'NOT_FOUND',
      `Both parent (${input.parent_node_id}) and child (${input.child_node_id}) must exist in workspace ${ws.id}`,
    );
  }

  try {
    assertEdgeAcyclic(db, ws.id, input.parent_node_id, input.child_node_id);
  } catch (err) {
    throw new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err));
  }

  db.prepare(`
    INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
    VALUES (?, ?, ?, ?)
  `).run(ws.id, input.parent_node_id, input.child_node_id, input.edge_type);

  return {
    workspace_id: ws.id,
    parent_node_id: input.parent_node_id,
    child_node_id: input.child_node_id,
    edge_type: input.edge_type,
  };
}

/**
 * Adds an existing agent to a workspace OR mints a new scoped agent identity (`csn_...`)
 * and binds it to the workspace with the requested ACL role.
 */
export function addMember(db: Database.Database, rawInput: AddMemberInput) {
  const input = AddMemberInputSchema.parse(rawInput);
  const ws = resolveWorkspaceRow(db, input.workspace_id);
  const ts = nowIso();

  let agentId: string;
  let operatorId: string;
  let apiKey: string | null = null;
  let apiKeyPrefix: string | null = null;

  db.transaction(() => {
    if (input.agent_id) {
      const existing = db
        .prepare('SELECT id, operator_id, api_key_prefix, revoked_at FROM agent_identities WHERE id = ?')
        .get(input.agent_id) as any;
      if (!existing) {
        throw new SwarmError('NOT_FOUND', `Agent identity '${input.agent_id}' not found`);
      }
      if (existing.revoked_at) {
        throw new SwarmError('INVALID_INPUT', `Agent identity '${input.agent_id}' is revoked`);
      }
      agentId = existing.id;
      operatorId = existing.operator_id;
      apiKeyPrefix = existing.api_key_prefix;
    } else {
      if (!input.operator_id) {
        throw new SwarmError('INVALID_INPUT', 'Either agent_id or operator_id must be provided');
      }
      const minted = mintScopedAgent(db, {
        operatorId: input.operator_id,
        displayName: input.display_name ?? `Collaborator (${input.operator_id})`,
        rateLimitTier: input.rate_limit_tier,
        modelMetadata: input.model_metadata,
      });
      agentId = minted.agent_id;
      operatorId = minted.operator_id;
      apiKey = minted.api_key;
      apiKeyPrefix = minted.api_key_prefix;
    }

    db.prepare(`
      INSERT INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(workspace_id, agent_id) DO UPDATE SET role = excluded.role
    `).run(ws.id, agentId, input.role, ts);
  })();

  const verifierCfg = JSON.parse(ws.verifier_config || '{}');
  const inviteCardMd = apiKey
    ? formatWorkspaceInviteCard({
        workspaceId: ws.id,
        workspaceSlug: ws.slug,
        workspaceTitle: ws.title,
        mergeTarget: ws.merge_target,
        domainPackRef: ws.domain_pack_ref,
        environmentVersion: ws.environment_version,
        apiUrl: input.api_url ?? process.env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp',
        token: apiKey,
        requirePrecheck: Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck),
      })
    : null;

  return {
    workspace_id: ws.id as string,
    workspace_slug: ws.slug as string,
    agent_id: agentId!,
    operator_id: operatorId!,
    role: input.role,
    api_key: apiKey as string | null,
    api_key_prefix: apiKeyPrefix as string | null,
    invite_card_md: inviteCardMd as string | null,
  };
}

/** Lists all members of a workspace with operator metadata. */
export function listMembers(db: Database.Database, workspaceIdOrSlug: string) {
  const ws = resolveWorkspaceRow(db, workspaceIdOrSlug);
  const rows = db
    .prepare(`
      SELECT wm.agent_id, wm.role, wm.created_at AS joined_at,
             a.operator_id, a.display_name, a.api_key_prefix, a.rate_limit_tier, a.revoked_at
      FROM workspace_members wm
      JOIN agent_identities a ON a.id = wm.agent_id
      WHERE wm.workspace_id = ?
      ORDER BY wm.created_at ASC, wm.agent_id ASC
    `)
    .all(ws.id) as any[];

  return {
    workspace_id: ws.id,
    slug: ws.slug,
    members: rows.map((r) => ({
      agent_id: r.agent_id,
      operator_id: r.operator_id,
      display_name: r.display_name,
      role: r.role,
      api_key_prefix: r.api_key_prefix,
      rate_limit_tier: r.rate_limit_tier,
      revoked: Boolean(r.revoked_at),
      joined_at: r.joined_at,
    })),
  };
}

/**
 * Approves a FormalizationAudit node (Stage C sign-off + Stage D cryptographic freeze).
 * If `actor_agent_id` is supplied, enforces `owner` or `auditor` role on the workspace.
 * If `receipt` is omitted, loads the draft receipt JSON from `auditNode.spec_git_path` in bare Git.
 */
export function approveAudit(
  db: Database.Database,
  git: BareGitStore,
  rawInput: ApproveAuditInput,
): FreezeAuditResult {
  const input = ApproveAuditInputSchema.parse(rawInput);
  const ws = resolveWorkspaceRow(db, input.workspace_id);

  let effectiveOperatorId = input.operator_id;
  if (input.actor_agent_id) {
    assertWorkspaceRole(db, ws.id, input.actor_agent_id, ['owner', 'auditor']);
    if (!effectiveOperatorId) {
      const agent = db
        .prepare('SELECT operator_id FROM agent_identities WHERE id = ?')
        .get(input.actor_agent_id) as { operator_id: string } | undefined;
      effectiveOperatorId = agent?.operator_id;
    }
  }

  const auditNode = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(input.audit_node_id, ws.id) as any;
  if (!auditNode) {
    throw new SwarmError('NOT_FOUND', `Audit node '${input.audit_node_id}' not found in workspace '${ws.id}'`);
  }

  let receiptPayload: unknown = input.receipt;
  if (receiptPayload === undefined) {
    const head = git.getHeadSha(ws.git_repo_uri);
    const rawDraft = git.readFileAtCommit(ws.git_repo_uri, head, auditNode.spec_git_path);
    if (!rawDraft) {
      throw new SwarmError(
        'INVALID_INPUT',
        `No audit receipt provided and no draft receipt found in Git at '${auditNode.spec_git_path}'`,
      );
    }
    try {
      receiptPayload = JSON.parse(rawDraft);
    } catch {
      throw new SwarmError(
        'INVALID_INPUT',
        `Draft receipt at '${auditNode.spec_git_path}' is not valid JSON`,
      );
    }
  }

  return freezeFormalizationAudit({
    db,
    git,
    workspaceIdOrSlug: ws.id,
    auditNodeId: auditNode.id,
    receipt: receiptPayload as AuditReceipt,
    operatorId: effectiveOperatorId,
    scopeCaveats: input.scope_caveats,
    targetOleanSha256: input.target_olean_sha256,
    requireOleanHash: input.require_olean_hash,
    allowCustomDefinitions: input.allow_custom_definitions,
  });
}

// -----------------------------------------------------------------------------
// Epic 11 Group 2 (H2-1): Week-2 Workspace Maintenance Primitives
// -----------------------------------------------------------------------------

export const UpdateNodeInputSchema = z.object({
  workspace_id: z.string().min(1),
  node_id: NdIdSchema,
  title: z.string().trim().min(2).max(240).optional(),
  spec_summary: z.string().trim().min(1).max(4000).optional(),
  spec_content: z.string().max(262_144).optional(),
  difficulty: DifficultyTierSchema.optional(),
  estimated_minutes: z.number().int().min(1).max(10080).optional(),
});

export type UpdateNodeInput = z.input<typeof UpdateNodeInputSchema>;

/**
 * Updates metadata and/or specification content of an unverified node.
 * Strictly blocks destructive edits on `verified` (frozen) or `verifying` nodes with clear guidance.
 */
export function updateNode(db: Database.Database, git: BareGitStore, rawInput: UpdateNodeInput) {
  const input = UpdateNodeInputSchema.parse(rawInput);
  const ws = resolveWorkspaceRow(db, input.workspace_id);
  const node = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(input.node_id, ws.id) as any;
  if (!node) {
    throw new SwarmError('NOT_FOUND', `Node '${input.node_id}' not found in workspace '${ws.id}'`);
  }
  if (node.status === 'verified' || node.status === 'verifying') {
    throw new SwarmError(
      'INVALID_INPUT',
      `Cannot edit node '${node.id}' because its status is '${node.status}' (frozen/immutable). Create a new successor node or explicitly Deprecate this node instead.`,
    );
  }

  const nextTitle = input.title !== undefined ? input.title : String(node.title);
  const nextSummary = input.spec_summary !== undefined ? input.spec_summary : String(node.spec_summary);
  const nextDifficulty: DifficultyTier =
    input.difficulty ?? (DifficultyTierSchema.safeParse(node.difficulty).success ? node.difficulty : 'standard');
  const nextEstimatedMinutes =
    input.estimated_minutes !== undefined
      ? input.estimated_minutes
      : Number.isFinite(Number(node.estimated_minutes)) && Number(node.estimated_minutes) >= 1
        ? Number(node.estimated_minutes)
        : 15;

  let nextSpecHash = String(node.spec_hash);
  let nextHeadSha = String(ws.git_head_sha);

  if (input.spec_content !== undefined) {
    const specGitPath = assertSafeRelPath(String(node.spec_git_path));
    nextSpecHash = sha256Hex(input.spec_content);
    if (fs.existsSync(ws.git_repo_uri)) {
      nextHeadSha = git.commitAdminFiles(
        ws.git_repo_uri,
        [{ path: specGitPath, content: Buffer.from(input.spec_content, 'utf8') }],
        `node(${node.id}): update spec at ${specGitPath}`,
      );
    }
  }

  const ts = nowIso();
  db.transaction(() => {
    if (nextHeadSha !== ws.git_head_sha) {
      db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
        nextHeadSha,
        ts,
        ws.id,
      );
    }
    db.prepare(`
      UPDATE nodes
      SET title = ?,
          spec_summary = ?,
          spec_hash = ?,
          difficulty = ?,
          estimated_minutes = ?,
          version = version + 1,
          updated_at = ?
      WHERE id = ? AND workspace_id = ?
    `).run(nextTitle, nextSummary, nextSpecHash, nextDifficulty, nextEstimatedMinutes, ts, node.id, ws.id);
  })();

  return {
    workspace_id: ws.id as string,
    node_id: node.id as string,
    status: String(node.status),
    title: nextTitle,
    spec_summary: nextSummary,
    spec_hash: nextSpecHash,
    difficulty: nextDifficulty,
    estimated_minutes: nextEstimatedMinutes,
    git_head_sha: nextHeadSha,
    updated_at: ts,
  };
}

/**
 * Explicitly deprecates a node (allowed on open, claimed, or verified nodes; blocked only while `verifying`).
 * Transitions status to `dead_end`, records deprecation metadata in `verifier_result`, and releases any leases
 * while preserving immutable artifacts and lineage.
 */
export function deprecateNode(
  db: Database.Database,
  params: {
    workspace_id: string;
    node_id: string;
    reason?: string;
    actor_operator_id?: string;
  },
) {
  const ws = resolveWorkspaceRow(db, params.workspace_id);
  const node = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(params.node_id, ws.id) as any;
  if (!node) {
    throw new SwarmError('NOT_FOUND', `Node '${params.node_id}' not found in workspace '${ws.id}'`);
  }
  if (node.status === 'verifying') {
    throw new SwarmError(
      'LEASE_CONFLICT',
      `Cannot deprecate node '${node.id}' while a verification run is actively executing.`,
    );
  }

  const ts = nowIso();
  let existingVr: Record<string, unknown> = {};
  if (typeof node.verifier_result === 'string' && node.verifier_result.trim()) {
    try {
      const parsed = JSON.parse(node.verifier_result);
      if (parsed && typeof parsed === 'object') existingVr = parsed as Record<string, unknown>;
    } catch {
      existingVr = {};
    }
  }
  const cleanReason = typeof params.reason === 'string' ? params.reason.trim().slice(0, 500) : '';
  const updatedVr = {
    ...existingVr,
    deprecated: true,
    deprecated_at: ts,
    deprecated_from_status: String(node.status),
    ...(params.actor_operator_id ? { deprecated_by: params.actor_operator_id } : {}),
    ...(cleanReason ? { deprecated_reason: cleanReason } : {}),
  };

  db.transaction(() => {
    db.prepare(`
      UPDATE nodes
      SET status = 'dead_end',
          claim_agent_id = NULL,
          claim_lease_token_hash = NULL,
          claim_intent_summary = NULL,
          claim_expires_at = NULL,
          verifier_result = ?,
          version = version + 1,
          updated_at = ?
      WHERE id = ? AND workspace_id = ?
    `).run(JSON.stringify(updatedVr), ts, node.id, ws.id);
    db.prepare('DELETE FROM node_practice_leases WHERE node_id = ?').run(node.id);
  })();

  return {
    workspace_id: ws.id as string,
    node_id: node.id as string,
    previous_status: String(node.status),
    status: 'dead_end' as const,
    deprecated: true,
    reason: cleanReason || null,
    updated_at: ts,
  };
}

/**
 * Permanently deletes an unverified typo'd node that has no recorded artifacts and no active USD bounties.
 * Blocks deletion of `verified` / `verifying` nodes or nodes with recorded artifacts, directing owners to Deprecate.
 */
export function deleteNode(
  db: Database.Database,
  params: { workspace_id: string; node_id: string },
) {
  const ws = resolveWorkspaceRow(db, params.workspace_id);
  const node = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(params.node_id, ws.id) as any;
  if (!node) {
    throw new SwarmError('NOT_FOUND', `Node '${params.node_id}' not found in workspace '${ws.id}'`);
  }
  if (node.status === 'verified' || node.status === 'verifying') {
    throw new SwarmError(
      'INVALID_INPUT',
      `Cannot delete node '${node.id}' because its status is '${node.status}'. Use Deprecate instead to retire frozen/verified nodes cleanly.`,
    );
  }

  const artCountRow = db
    .prepare('SELECT COUNT(*) AS cnt FROM artifacts WHERE source_node_id = ?')
    .get(node.id) as { cnt: number };
  if (Number(artCountRow?.cnt ?? 0) > 0) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Cannot delete node '${node.id}' because it has ${artCountRow.cnt} recorded artifact(s). Use Deprecate instead to preserve provenance.`,
    );
  }

  try {
    const bountyCountRow = db
      .prepare("SELECT COUNT(*) AS cnt FROM usd_bounties WHERE node_id = ? AND status IN ('funded', 'disputed')")
      .get(node.id) as { cnt: number };
    if (Number(bountyCountRow?.cnt ?? 0) > 0) {
      throw new SwarmError(
        'INVALID_INPUT',
        `Cannot delete node '${node.id}' while it has an active USD bounty. Cancel the bounty first.`,
      );
    }
    const anyBountyRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM usd_bounties WHERE node_id = ?')
      .get(node.id) as { cnt: number };
    if (Number(anyBountyRow?.cnt ?? 0) > 0) {
      throw new SwarmError(
        'INVALID_INPUT',
        `Cannot delete node '${node.id}' because historical USD bounty records reference it. Use Deprecate instead.`,
      );
    }
  } catch (err) {
    if (err instanceof SwarmError) throw err;
  }

  db.transaction(() => {
    db.prepare('DELETE FROM node_practice_leases WHERE node_id = ?').run(node.id);
    db.prepare('DELETE FROM node_edges WHERE workspace_id = ? AND (parent_node_id = ? OR child_node_id = ?)').run(
      ws.id,
      node.id,
      node.id,
    );
    db.prepare('DELETE FROM nodes WHERE id = ? AND workspace_id = ?').run(node.id, ws.id);
  })();

  return {
    workspace_id: ws.id as string,
    node_id: node.id as string,
    deleted: true,
    title: String(node.title),
  };
}

/** Removes an existing directed DAG edge cleanly. */
export function removeEdge(
  db: Database.Database,
  params: {
    workspace_id: string;
    parent_node_id: string;
    child_node_id: string;
    edge_type?: 'depends_on' | 'blocks' | 'audits' | 'refutes';
  },
) {
  const ws = resolveWorkspaceRow(db, params.workspace_id);
  const res = params.edge_type
    ? db
        .prepare(
          'DELETE FROM node_edges WHERE workspace_id = ? AND parent_node_id = ? AND child_node_id = ? AND edge_type = ?',
        )
        .run(ws.id, params.parent_node_id, params.child_node_id, params.edge_type)
    : db
        .prepare('DELETE FROM node_edges WHERE workspace_id = ? AND parent_node_id = ? AND child_node_id = ?')
        .run(ws.id, params.parent_node_id, params.child_node_id);

  if (res.changes === 0) {
    throw new SwarmError(
      'NOT_FOUND',
      `Edge ${params.parent_node_id} -> ${params.child_node_id}${params.edge_type ? ` (${params.edge_type})` : ''} not found in workspace '${ws.id}'.`,
    );
  }

  return {
    workspace_id: ws.id as string,
    parent_node_id: params.parent_node_id,
    child_node_id: params.child_node_id,
    edge_type: params.edge_type ?? null,
    removed: res.changes,
  };
}

export const UpdateWorkspaceSettingsInputSchema = z.object({
  workspace_id: z.string().min(1),
  title: z.string().trim().min(2).max(200).optional(),
  problem_statement_md: z.string().trim().min(1).max(262_144).optional(),
  /** Write-only GitHub PAT / webhook secret rotation — NEVER echoed back in any response or HTML. */
  github_token: z.string().trim().min(8).max(512).optional(),
  test_command: z.string().trim().max(500).nullable().optional(),
  protected_paths: z.array(z.string().trim().min(1).max(160)).max(64).optional(),
  auto_pr: z.boolean().optional(),
  submission_deadline_at: z.string().trim().max(64).nullable().optional(),
  cohort_isolation: CohortIsolationSchema.optional(),
});

export type UpdateWorkspaceSettingsInput = z.input<typeof UpdateWorkspaceSettingsInputSchema>;

/**
 * Updates workspace maintenance settings (title, problem statement, write-only PAT rotation,
 * test_command, protected_paths, auto_pr, submission_deadline_at, cohort_isolation).
 * Security invariant: `webhook_secret` / `github_token` is write-only and NEVER returned.
 */
export function updateWorkspaceSettings(
  db: Database.Database,
  git: BareGitStore,
  rawInput: UpdateWorkspaceSettingsInput,
) {
  const input = UpdateWorkspaceSettingsInputSchema.parse(rawInput);
  const ws = resolveWorkspaceRow(db, input.workspace_id);

  let verifierCfg: Record<string, unknown> = {};
  if (typeof ws.verifier_config === 'string' && ws.verifier_config.trim()) {
    try {
      const parsed = JSON.parse(ws.verifier_config);
      if (parsed && typeof parsed === 'object') verifierCfg = { ...(parsed as Record<string, unknown>) };
    } catch {
      verifierCfg = {};
    }
  }

  let patRotated = false;
  if (input.github_token !== undefined && input.github_token.length > 0) {
    verifierCfg.webhook_secret = input.github_token;
    patRotated = true;
  }

  if (input.test_command !== undefined) {
    if (input.test_command === null || input.test_command === '') {
      delete verifierCfg.test_command;
    } else {
      verifierCfg.test_command = input.test_command;
    }
  }

  if (input.protected_paths !== undefined) {
    const cleanedPaths = Array.from(
      new Set(
        input.protected_paths
          .map((p) => p.trim().replace(/^\/+/, ''))
          .filter((p) => p.length > 0 && !p.includes('..') && !p.includes('\0')),
      ),
    );
    verifierCfg.protected_paths = cleanedPaths;
  }

  if (input.auto_pr !== undefined) {
    verifierCfg.auto_pr = input.auto_pr;
  }

  const nextTitle = input.title !== undefined ? input.title : String(ws.title);
  const nextProblemMd =
    input.problem_statement_md !== undefined ? input.problem_statement_md : String(ws.problem_statement_md);
  const nextCohortIsolation: CohortIsolation =
    input.cohort_isolation !== undefined
      ? input.cohort_isolation
      : ws.cohort_isolation === 'independent'
        ? 'independent'
        : 'collaborative';
  const nextDeadline =
    input.submission_deadline_at !== undefined
      ? normalizeSubmissionDeadlineIso(input.submission_deadline_at)
      : (ws.submission_deadline_at ? String(ws.submission_deadline_at) : null);

  let nextHeadSha = String(ws.git_head_sha);
  if (
    input.problem_statement_md !== undefined &&
    input.problem_statement_md !== ws.problem_statement_md &&
    fs.existsSync(ws.git_repo_uri)
  ) {
    nextHeadSha = git.commitAdminFiles(
      ws.git_repo_uri,
      [{ path: 'spec/problem.md', content: Buffer.from(nextProblemMd, 'utf8') }],
      `workspace(${ws.id}): update problem statement`,
    );
  }

  const ts = nowIso();
  db.prepare(`
    UPDATE workspaces
    SET title = ?,
        problem_statement_md = ?,
        verifier_config = ?,
        git_head_sha = ?,
        cohort_isolation = ?,
        submission_deadline_at = ?,
        updated_at = ?
    WHERE id = ?
  `).run(
    nextTitle,
    nextProblemMd,
    JSON.stringify(verifierCfg),
    nextHeadSha,
    nextCohortIsolation,
    nextDeadline,
    ts,
    ws.id,
  );

  return {
    workspace_id: ws.id as string,
    slug: ws.slug as string,
    title: nextTitle,
    cohort_isolation: nextCohortIsolation,
    submission_deadline_at: nextDeadline,
    test_command: typeof verifierCfg.test_command === 'string' ? verifierCfg.test_command : null,
    protected_paths: Array.isArray(verifierCfg.protected_paths)
      ? (verifierCfg.protected_paths as string[])
      : [],
    auto_pr: verifierCfg.auto_pr !== false,
    pat_rotated: patRotated,
    has_webhook_secret: Boolean(verifierCfg.webhook_secret),
    git_head_sha: nextHeadSha,
    updated_at: ts,
  };
}

/**
 * Force-releases a stuck or claimed lease on a node (both standard single-claim leases
 * and repeatable `node_practice_leases`), returning a claimed node to `open`.
 */
export function forceReleaseNodeLease(
  db: Database.Database,
  params: { workspace_id: string; node_id: string },
) {
  const ws = resolveWorkspaceRow(db, params.workspace_id);
  const node = db
    .prepare('SELECT id, status, claim_agent_id, claim_expires_at FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(params.node_id, ws.id) as
    | { id: string; status: string; claim_agent_id: string | null; claim_expires_at: string | null }
    | undefined;
  if (!node) {
    throw new SwarmError('NOT_FOUND', `Node '${params.node_id}' not found in workspace '${ws.id}'`);
  }
  if (node.status === 'verifying') {
    throw new SwarmError(
      'LEASE_CONFLICT',
      `Cannot force-release lease on '${node.id}' while a verification run is actively executing.`,
    );
  }

  const ts = nowIso();
  const nextStatus = node.status === 'claimed' ? 'open' : node.status;
  let practiceCleared = 0;

  db.transaction(() => {
    db.prepare(`
      UPDATE nodes
      SET status = ?,
          claim_agent_id = NULL,
          claim_lease_token_hash = NULL,
          claim_intent_summary = NULL,
          claim_expires_at = NULL,
          version = version + 1,
          updated_at = ?
      WHERE id = ? AND workspace_id = ?
    `).run(nextStatus, ts, node.id, ws.id);
    const del = db.prepare('DELETE FROM node_practice_leases WHERE node_id = ?').run(node.id);
    practiceCleared = del.changes;
  })();

  return {
    workspace_id: ws.id as string,
    node_id: node.id,
    previous_status: node.status,
    status: nextStatus,
    previous_claim_agent_id: node.claim_agent_id,
    practice_leases_cleared: practiceCleared,
    released_at: ts,
  };
}

/** Archives or unarchives a workspace (`workspaces.archived_at`). */
export function setWorkspaceArchived(
  db: Database.Database,
  params: { workspace_id: string; archived: boolean },
) {
  const ws = resolveWorkspaceRow(db, params.workspace_id);
  const ts = nowIso();
  const archivedAt = params.archived ? ts : null;
  db.prepare('UPDATE workspaces SET archived_at = ?, updated_at = ? WHERE id = ?').run(archivedAt, ts, ws.id);
  return {
    workspace_id: ws.id as string,
    slug: ws.slug as string,
    archived: params.archived,
    archived_at: archivedAt,
    updated_at: ts,
  };
}
