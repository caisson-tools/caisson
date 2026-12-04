// src/web/proposalRoutes.ts
// Epic 11 / Group 3 (H3-2): Bottom-Up Contributor Decomposition Proposals (`node_proposals` + Manage Studio Approval)
//   - Preserves the exact 5 universal MCP verbs (zero MCP tool bloat!).
//   - POST /v1/workspaces/:id/proposals                      : Authenticated contributor JSON API to propose 1–N helper nodes/lemmas
//   - GET  /v1/workspaces/:id/proposals                      : List proposals for a workspace (strict privacy airlock on private workspaces)
//   - POST /w/:slug/nodes/:nodeId/proposals                  : Zero-JS SSR form handler for `/explore/w/:slug/nodes/:nodeId` and `/w/:slug/nodes/:nodeId`
//   - POST /w/:slug/manage/proposals/:proposalId/approve     : Owner/auditor 1-click Approve & Add to DAG (atomic nodes + depends_on edges + Lean Stage-A check)
//   - POST /w/:slug/manage/proposals/:proposalId/reject      : Owner/auditor Reject with optional feedback note
//   - Emits `operator_events` notifications to workspace owners on submit and to proposers on approve/reject.

import type Database from 'better-sqlite3';
import express from 'express';
import { z } from 'zod';
import { DifficultyTierSchema, parseSkillsJson, type DifficultyTier } from '../admin/workspaceAdmin.js';
import { runStageAStaticCheck, type StageAResult } from '../audit/stageA.js';
import type { AgentContext } from '../auth/agentAuth.js';
import { ensureOperatorProfile, getOperatorHandleMap } from '../auth/operatorIdentity.js';
import {
  authenticateWebRequest,
  isCsrfError,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { recordOperatorEvent } from '../notifications/operatorEvents.js';
import { stripLeanCommentsAndStrings } from '../preflight/leanTripwire.js';
import { assertSafeRelPath, type BareGitStore, type SubmissionFile } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml, renderPageShell } from './explorer/renderers.js';

const PROPOSAL_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

export const ALLOWED_PROPOSED_NODE_TYPES = [
  'Lemma',
  'Implementation',
  'Subtask',
  'Counterexample',
  'SpecAndTests',
] as const;

export type ProposedNodeType = (typeof ALLOWED_PROPOSED_NODE_TYPES)[number];

export const ProposedNodeSpecSchema = z
  .object({
    title: z.string().trim().min(3).max(160),
    type: z.enum(ALLOWED_PROPOSED_NODE_TYPES).optional(),
    spec_summary: z.string().trim().max(2000).optional(),
    spec_content: z.string().trim().min(5).max(65_536),
    spec_git_path: z
      .string()
      .trim()
      .regex(/^(?!\/)(?!.*\.\.)[a-zA-Z0-9._/-]+$/)
      .optional(),
    difficulty: DifficultyTierSchema.optional(),
    estimated_minutes: z.number().int().min(1).max(1440).optional(),
    allow_custom_definitions: z.boolean().optional(),
  })
  .strict();

export type ProposedNodeSpec = z.infer<typeof ProposedNodeSpecSchema>;

export const CreateProposalInputSchema = z
  .object({
    parent_node_id: z.string().trim().regex(/^nd_[a-zA-Z0-9_-]{4,48}$/),
    title: z.string().trim().min(3).max(160),
    rationale: z.string().trim().max(4000).default(''),
    proposed_nodes: z.array(ProposedNodeSpecSchema).min(1).max(10),
  })
  .strict();

export type CreateProposalInput = z.infer<typeof CreateProposalInputSchema>;

export interface NodeProposalRecord {
  id: string;
  workspace_id: string;
  workspace_slug: string;
  parent_node_id: string;
  parent_node_title: string;
  proposer_agent_id: string;
  proposer_operator_id: string;
  proposer_handle: string;
  proposer_at_handle: string;
  title: string;
  rationale: string;
  proposed_nodes: ProposedNodeSpec[];
  status: 'pending' | 'approved' | 'rejected';
  reviewer_operator_id: string | null;
  reviewer_at_handle: string | null;
  review_note: string | null;
  created_node_ids: string[];
  created_at: string;
  reviewed_at: string | null;
}

export interface ProposalApproveResult {
  proposal: NodeProposalRecord;
  created_node_ids: string[];
  created_audit_node_ids: string[];
  created_edges: Array<{ parent_node_id: string; child_node_id: string; edge_type: 'depends_on' }>;
  git_head_sha: string;
}

type WorkspaceRole = 'owner' | 'auditor' | 'contributor' | 'reader' | null;

const ROLE_RANK: Record<Exclude<WorkspaceRole, null>, number> = {
  owner: 0,
  auditor: 1,
  contributor: 2,
  reader: 3,
};

function resolveEffectiveRole(
  db: Database.Database,
  ws: { id: string; owner_operator_id: string; visibility: string },
  agent: AgentContext,
): WorkspaceRole {
  if (agent.readOnly) return null;
  if (ws.owner_operator_id === agent.operatorId) return 'owner';

  const rows = db
    .prepare(
      `SELECT wm.role
       FROM workspace_members wm
       JOIN agent_identities ag ON ag.id = wm.agent_id
       WHERE wm.workspace_id = ?
         AND (wm.agent_id = ? OR (ag.operator_id = ? AND ag.revoked_at IS NULL))`,
    )
    .all(ws.id, agent.agentId, agent.operatorId) as Array<{ role: Exclude<WorkspaceRole, null> }>;

  if (rows.length > 0) {
    rows.sort((a, b) => (ROLE_RANK[a.role] ?? 99) - (ROLE_RANK[b.role] ?? 99));
    return rows[0]?.role ?? null;
  }

  // Public workspaces auto-enroll authenticated non-read-only operators as contributors
  if (ws.visibility === 'public') return 'contributor';
  return null;
}

function findWorkspaceBySlugOrId(db: Database.Database, slugOrId: string): any | null {
  return (
    (db.prepare('SELECT * FROM workspaces WHERE slug = ? OR id = ?').get(slugOrId, slugOrId) as any) ??
    null
  );
}

/**
 * Validates a Lean 4 proposed helper lemma with Stage-A static purity & Comparator single-theorem rules.
 */
export function validateProposedLeanLemma(
  leanSource: string,
  allowCustomDefinitions = false,
): {
  ok: boolean;
  stage_a: StageAResult;
  target_declaration: string | null;
  errors: string[];
  warnings: string[];
} {
  const stageA = runStageAStaticCheck(leanSource, { allowCustomDefinitions });
  const errors = [...stageA.errors];
  const cleaned = stripLeanCommentsAndStrings(leanSource);

  const theoremDecls = Array.from(cleaned.matchAll(/(?:^|\n)[ \t]*theorem[ \t]+([\w.]+)/g), (m) => m[1]);
  const lemmaDecls = Array.from(cleaned.matchAll(/(?:^|\n)[ \t]*lemma[ \t]+([\w.]+)/g), (m) => m[1]);
  const namespaces = Array.from(cleaned.matchAll(/(?:^|\n)[ \t]*namespace[ \t]+([\w.]+)/g), (m) => m[1]);

  if (theoremDecls.length === 0) {
    if (lemmaDecls.length > 0) {
      errors.push(
        "Comparator requires a top-level `theorem` declaration — replace `lemma` with `theorem <name> ... := by sorry`.",
      );
    } else if (!errors.some((e) => e.includes('theorem/lemma'))) {
      errors.push('Missing top-level `theorem <name> ... := by sorry` declaration.');
    }
  } else if (theoremDecls.length > 1) {
    errors.push(
      `Expected exactly 1 top-level \`theorem\` declaration, found ${theoremDecls.length} (${theoremDecls.join(', ')}).`,
    );
  }

  if (lemmaDecls.length > 0 && theoremDecls.length > 0) {
    errors.push(
      `Target file must contain only the single target \`theorem\` (found extra \`lemma\` declarations: ${lemmaDecls.join(', ')}).`,
    );
  }

  if (namespaces.length > 1) {
    errors.push(
      `Comparator supports at most 1 \`namespace\` declaration per target file (found ${namespaces.length}: ${namespaces.join(', ')}).`,
    );
  }

  const targetDecl =
    theoremDecls.length === 1 ? [...namespaces, theoremDecls[0]].join('.') : stageA.target_declaration;

  return {
    ok: errors.length === 0 && stageA.ok,
    stage_a: stageA,
    target_declaration: targetDecl,
    errors,
    warnings: stageA.detected_traps,
  };
}

function hasNodeProposalsTable(db: Database.Database): boolean {
  const row = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'node_proposals'")
    .get() as { ok: number } | undefined;
  return Boolean(row?.ok);
}

function hydrateProposals(db: Database.Database, rows: any[]): NodeProposalRecord[] {
  if (rows.length === 0) return [];
  const opIds = Array.from(
    new Set(
      rows
        .flatMap((r) => [r.proposer_operator_id, r.reviewer_operator_id])
        .filter((v): v is string => typeof v === 'string' && v.trim().length > 0),
    ),
  );
  const handleMap = getOperatorHandleMap(db, opIds);

  return rows.map((r) => {
    let proposedNodes: ProposedNodeSpec[] = [];
    let createdIds: string[] = [];
    try {
      const parsed = JSON.parse(r.proposed_nodes_json || '[]');
      if (Array.isArray(parsed)) proposedNodes = parsed;
    } catch {
      proposedNodes = [];
    }
    try {
      const parsed = JSON.parse(r.created_node_ids_json || '[]');
      if (Array.isArray(parsed)) createdIds = parsed.map(String);
    } catch {
      createdIds = [];
    }
    const proposerHandle = handleMap.get(String(r.proposer_operator_id)) ?? String(r.proposer_operator_id);
    const reviewerHandle = r.reviewer_operator_id
      ? handleMap.get(String(r.reviewer_operator_id)) ?? String(r.reviewer_operator_id)
      : null;

    return {
      id: String(r.id),
      workspace_id: String(r.workspace_id),
      workspace_slug: String(r.workspace_slug ?? ''),
      parent_node_id: String(r.parent_node_id),
      parent_node_title: String(r.parent_node_title ?? r.parent_node_id),
      proposer_agent_id: String(r.proposer_agent_id),
      proposer_operator_id: String(r.proposer_operator_id),
      proposer_handle: proposerHandle,
      proposer_at_handle: `@${proposerHandle}`,
      title: String(r.title),
      rationale: String(r.rationale ?? ''),
      proposed_nodes: proposedNodes,
      status: r.status as 'pending' | 'approved' | 'rejected',
      reviewer_operator_id: r.reviewer_operator_id ? String(r.reviewer_operator_id) : null,
      reviewer_at_handle: reviewerHandle ? `@${reviewerHandle}` : null,
      review_note: r.review_note ? String(r.review_note) : null,
      created_node_ids: createdIds,
      created_at: String(r.created_at),
      reviewed_at: r.reviewed_at ? String(r.reviewed_at) : null,
    };
  });
}

/**
 * Lists decomposition proposals for a workspace (most recent first, pending prioritized when unfiltered).
 */
export function listWorkspaceProposals(
  db: Database.Database,
  workspaceId: string,
  opts?: { status?: 'pending' | 'approved' | 'rejected'; parentNodeId?: string; limit?: number },
): NodeProposalRecord[] {
  if (!hasNodeProposalsTable(db)) return [];
  const where = ['p.workspace_id = ?'];
  const params: unknown[] = [workspaceId];
  if (opts?.status) {
    where.push('p.status = ?');
    params.push(opts.status);
  }
  if (opts?.parentNodeId) {
    where.push('p.parent_node_id = ?');
    params.push(opts.parentNodeId);
  }
  const limit = Math.max(1, Math.min(200, opts?.limit ?? 100));
  const rows = db
    .prepare(
      `SELECT p.*, w.slug AS workspace_slug, n.title AS parent_node_title
       FROM node_proposals p
       JOIN workspaces w ON w.id = p.workspace_id
       JOIN nodes n ON n.id = p.parent_node_id
       WHERE ${where.join(' AND ')}
       ORDER BY CASE p.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
                p.created_at DESC, p.id DESC
       LIMIT ?`,
    )
    .all(...params, limit) as any[];
  return hydrateProposals(db, rows);
}

/**
 * Creates a contributor decomposition proposal splitting an open target node into 1–N intermediate helpers/lemmas.
 */
export function createNodeProposal(
  db: Database.Database,
  opts: {
    workspaceIdOrSlug: string;
    agent: AgentContext;
    rawInput: unknown;
  },
): NodeProposalRecord {
  const ws = findWorkspaceBySlugOrId(db, opts.workspaceIdOrSlug);
  if (!ws) {
    throw new SwarmError('NOT_FOUND', `Workspace '${opts.workspaceIdOrSlug}' not found`);
  }

  const role = resolveEffectiveRole(db, ws, opts.agent);
  if (!role) {
    // Anti-enumeration 404 on private workspaces
    if (ws.visibility === 'private') {
      throw new SwarmError('NOT_FOUND', `Workspace '${opts.workspaceIdOrSlug}' not found`);
    }
    throw new SwarmError('UNAUTHORIZED', 'Contributor access is required to submit a decomposition proposal.');
  }
  if (role === 'reader') {
    throw new SwarmError('UNAUTHORIZED', 'Read-only workspace members cannot submit decomposition proposals.');
  }
  if (ws.archived_at) {
    throw new SwarmError('INVALID_INPUT', `Workspace '${ws.slug}' is archived and no longer accepts proposals.`);
  }
  if (ws.cohort_isolation === 'independent' && role !== 'owner' && role !== 'auditor') {
    throw new SwarmError(
      'UNAUTHORIZED',
      'Independent homework cohorts do not allow students to propose shared DAG decompositions.',
    );
  }

  const input = CreateProposalInputSchema.parse(opts.rawInput);
  const parentNode = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(input.parent_node_id, ws.id) as any;
  if (!parentNode) {
    throw new SwarmError('NOT_FOUND', `Target node '${input.parent_node_id}' not found in workspace '${ws.slug}'.`);
  }
  if (parentNode.status === 'verified' || parentNode.status === 'dead_end') {
    throw new SwarmError(
      'INVALID_INPUT',
      `Target node '${parentNode.id}' is already '${parentNode.status}' and cannot be decomposed.`,
    );
  }
  if (
    parentNode.type === 'FormalizationAudit' ||
    parentNode.type === 'SpecAndTests' ||
    parentNode.type === 'AuditSpec' ||
    parentNode.type === 'SafetySpec'
  ) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Gate node '${parentNode.id}' (${parentNode.type}) cannot be decomposed into sub-tasks.`,
    );
  }

  const isLeanWs = Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4'));
  const normalizedNodes: ProposedNodeSpec[] = input.proposed_nodes.map((item) => ({
    title: item.title.trim(),
    type: item.type ?? (isLeanWs ? 'Lemma' : 'Implementation'),
    spec_summary: (item.spec_summary?.trim() || item.title.trim()).slice(0, 2000),
    spec_content: item.spec_content.trim(),
    ...(item.spec_git_path ? { spec_git_path: assertSafeRelPath(item.spec_git_path) } : {}),
    ...(item.difficulty ? { difficulty: item.difficulty } : {}),
    ...(item.estimated_minutes !== undefined ? { estimated_minutes: item.estimated_minutes } : {}),
    ...(item.allow_custom_definitions ? { allow_custom_definitions: true } : {}),
  }));

  const proposalId = newId('prp');
  const now = nowIso();
  const proposerProfile = ensureOperatorProfile(db, opts.agent.operatorId);

  db.prepare(
    `INSERT INTO node_proposals (
       id, workspace_id, parent_node_id, proposer_agent_id, proposer_operator_id,
       title, rationale, proposed_nodes_json, status, created_node_ids_json, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', '[]', ?)`,
  ).run(
    proposalId,
    ws.id,
    parentNode.id,
    opts.agent.agentId,
    opts.agent.operatorId,
    input.title.trim(),
    input.rationale.trim(),
    JSON.stringify(normalizedNodes),
    now,
  );

  // Notify workspace owner (if different from proposer) so they see the pending proposal in /me & webhooks
  if (ws.owner_operator_id && ws.owner_operator_id !== opts.agent.operatorId) {
    recordOperatorEvent(db, {
      operatorId: ws.owner_operator_id,
      eventType: 'child_node_unlocked',
      visibility: ws.visibility === 'private' ? 'private' : 'public',
      workspaceId: ws.id,
      nodeId: parentNode.id,
      actorOperatorId: opts.agent.operatorId,
      title: `New decomposition proposal from ${proposerProfile.at_handle}: ${input.title.trim()}`,
      summary: `${proposerProfile.at_handle} proposed ${normalizedNodes.length} helper node${normalizedNodes.length === 1 ? '' : 's'} for "${parentNode.title}" (${parentNode.id}) in ${ws.slug}. Review at /w/${ws.slug}/manage.`,
      payload: {
        kind: 'proposal_submitted',
        proposal_id: proposalId,
        parent_node_id: parentNode.id,
        proposed_count: normalizedNodes.length,
        workspace_slug: ws.slug,
      },
      dedupeKey: `proposal_submitted:${proposalId}`,
      createdAt: now,
    });
  }

  const row = db
    .prepare(
      `SELECT p.*, w.slug AS workspace_slug, n.title AS parent_node_title
       FROM node_proposals p
       JOIN workspaces w ON w.id = p.workspace_id
       JOIN nodes n ON n.id = p.parent_node_id
       WHERE p.id = ?`,
    )
    .get(proposalId);
  return hydrateProposals(db, [row])[0];
}

/**
 * Atomically approves a pending contributor proposal:
 *  - Runs Stage-A validation for Lean 4 targets (failing closed before mutating Git or SQLite)
 *  - Commits all proposed node specs (and Lean FormalizationAudit drafts) in one Git commit
 *  - Inserts all nodes + `depends_on` edges into the parent target node in one SQLite transaction
 *  - Emits an operator notification event to the proposer
 */
export function approveNodeProposal(
  db: Database.Database,
  git: BareGitStore,
  opts: {
    workspaceId: string;
    proposalId: string;
    reviewerOperatorId: string;
    reviewNote?: string;
  },
): ProposalApproveResult {
  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(opts.workspaceId) as any;
  if (!ws) throw new SwarmError('NOT_FOUND', `Workspace '${opts.workspaceId}' not found`);

  const proposalRow = db
    .prepare(
      `SELECT p.*, w.slug AS workspace_slug, n.title AS parent_node_title
       FROM node_proposals p
       JOIN workspaces w ON w.id = p.workspace_id
       JOIN nodes n ON n.id = p.parent_node_id
       WHERE p.id = ? AND p.workspace_id = ?`,
    )
    .get(opts.proposalId, ws.id) as any;

  if (!proposalRow) {
    throw new SwarmError('NOT_FOUND', `Proposal '${opts.proposalId}' not found in workspace '${ws.slug}'.`);
  }
  if (proposalRow.status !== 'pending') {
    throw new SwarmError(
      'CONFLICT',
      `Proposal '${opts.proposalId}' has already been ${proposalRow.status}.`,
    );
  }

  const parentNode = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(proposalRow.parent_node_id, ws.id) as any;
  if (!parentNode) {
    throw new SwarmError('NOT_FOUND', `Parent target node '${proposalRow.parent_node_id}' no longer exists.`);
  }

  let proposedNodes: ProposedNodeSpec[] = [];
  try {
    const parsed = JSON.parse(proposalRow.proposed_nodes_json || '[]');
    proposedNodes = z.array(ProposedNodeSpecSchema).min(1).max(10).parse(parsed);
  } catch (err) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Proposal '${opts.proposalId}' contains invalid node specifications: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const isLeanWs = Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4'));
  const ts = nowIso();
  const gitFiles: SubmissionFile[] = [];

  interface PreparedNodePlan {
    nodeId: string;
    type: ProposedNodeType;
    title: string;
    specSummary: string;
    specGitPath: string;
    specHash: string;
    difficulty: DifficultyTier;
    estimatedMinutes: number;
    auditNodeId: string | null;
    auditSpecPath: string | null;
    auditAutoFreeze: boolean;
    auditTargetDecl: string | null;
    auditTargetSha: string | null;
    customDefs: string[];
  }

  const plans: PreparedNodePlan[] = [];
  const allValidationErrors: string[] = [];

  for (let i = 0; i < proposedNodes.length; i++) {
    const item = proposedNodes[i];
    const nodeType: ProposedNodeType = item.type ?? (isLeanWs ? 'Lemma' : 'Implementation');
    const isLeanTarget = isLeanWs && (nodeType === 'Lemma' || nodeType === 'Counterexample' ? nodeType === 'Lemma' : false);
    const nodeId = newId('nd');
    const defaultPath = isLeanTarget
      ? `spec/target_statements/${nodeId}.lean`
      : `nodes/${nodeId}/spec.md`;
    const specGitPath = assertSafeRelPath(item.spec_git_path ?? defaultPath);
    const specContent = item.spec_content.endsWith('\n') ? item.spec_content : `${item.spec_content}\n`;

    let auditNodeId: string | null = null;
    let auditSpecPath: string | null = null;
    let auditAutoFreeze = false;
    let auditTargetDecl: string | null = null;
    let auditTargetSha: string | null = null;
    let customDefs: string[] = [];

    if (isLeanWs && nodeType === 'Lemma') {
      const validation = validateProposedLeanLemma(specContent, Boolean(item.allow_custom_definitions));
      if (!validation.ok) {
        for (const e of validation.errors) {
          allValidationErrors.push(`Helper #${i + 1} (${item.title}): ${e}`);
        }
        continue;
      }
      auditNodeId = newId('nd');
      auditSpecPath = `spec/audit_drafts/${nodeId}.audit_receipt.json`;
      auditTargetDecl = validation.target_declaration ?? nodeId;
      auditTargetSha = validation.stage_a.target_sha256;
      customDefs = validation.stage_a.custom_definitions;
      auditAutoFreeze = !item.allow_custom_definitions && customDefs.length === 0;

      const auditReceiptDraft = {
        node_id: nodeId,
        audit_node_id: auditNodeId,
        proposal_id: proposalRow.id,
        target_declaration: auditTargetDecl,
        target_sha256: auditTargetSha,
        stage_a: 'pass',
        custom_definitions: customDefs,
        status: auditAutoFreeze ? 'approved' : 'pending_stage_c_signoff',
        approved_by_operator_id: auditAutoFreeze ? opts.reviewerOperatorId : null,
        created_at: ts,
      };
      gitFiles.push({
        path: auditSpecPath,
        content: Buffer.from(JSON.stringify(auditReceiptDraft, null, 2) + '\n', 'utf8'),
      });
    }

    gitFiles.push({
      path: specGitPath,
      content: Buffer.from(specContent, 'utf8'),
    });

    const nodeDiff: DifficultyTier =
      item.difficulty ?? (DifficultyTierSchema.safeParse(ws.difficulty).success ? ws.difficulty : 'standard');
    const estMin =
      item.estimated_minutes ??
      (Number.isFinite(Number(ws.estimated_minutes)) && Number(ws.estimated_minutes) >= 1
        ? Number(ws.estimated_minutes)
        : 15);

    plans.push({
      nodeId,
      type: nodeType,
      title: item.title,
      specSummary: item.spec_summary?.trim() || item.title,
      specGitPath,
      specHash: sha256Hex(specContent),
      difficulty: nodeDiff,
      estimatedMinutes: estMin,
      auditNodeId,
      auditSpecPath,
      auditAutoFreeze,
      auditTargetDecl,
      auditTargetSha,
      customDefs,
    });
  }

  if (allValidationErrors.length > 0) {
    throw new SwarmError(
      'PRECHECK_FAILED',
      `Lean 4 Stage-A validation failed for proposal '${opts.proposalId}': ${allValidationErrors.join(' | ')}`,
      false,
      { validation_errors: allValidationErrors },
    );
  }

  // Single atomic Git commit for all approved helper specs & audit drafts
  const nextHeadSha = git.commitAdminFiles(
    ws.git_repo_uri,
    gitFiles,
    `proposal(${proposalRow.id}): approve ${plans.length} helper node(s) for ${parentNode.id}`,
  );

  const wsCategory = typeof ws.category === 'string' && ws.category ? ws.category : 'general';
  const wsSkillsJson = JSON.stringify(parseSkillsJson(ws.skills_json));
  const createdNodeIds: string[] = [];
  const createdAuditNodeIds: string[] = [];
  const createdEdges: Array<{ parent_node_id: string; child_node_id: string; edge_type: 'depends_on' }> = [];
  const cleanNote = opts.reviewNote?.trim() ? opts.reviewNote.trim().slice(0, 1000) : null;

  db.transaction(() => {
    db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
      nextHeadSha,
      ts,
      ws.id,
    );

    const insertNode = db.prepare(`
      INSERT INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash,
        payload_ref, verifier_result, category, skills_json, difficulty, estimated_minutes,
        repeatable, score_direction, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insertEdge = db.prepare(`
      INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
      VALUES (?, ?, ?, ?)
    `);

    for (const plan of plans) {
      const repeatable = ws.workspace_mode === 'optimization' || ws.workspace_mode === 'cohort' ? 1 : 0;
      insertNode.run(
        plan.nodeId,
        ws.id,
        plan.type,
        'open',
        plan.title,
        plan.specSummary,
        plan.specGitPath,
        plan.specHash,
        null,
        null,
        wsCategory,
        wsSkillsJson,
        plan.difficulty,
        plan.estimatedMinutes,
        repeatable,
        'maximize',
        ts,
        ts,
      );
      createdNodeIds.push(plan.nodeId);

      // Wire helper -> parent target node as `depends_on`
      insertEdge.run(ws.id, plan.nodeId, parentNode.id, 'depends_on');
      createdEdges.push({
        parent_node_id: plan.nodeId,
        child_node_id: parentNode.id,
        edge_type: 'depends_on',
      });

      if (plan.auditNodeId && plan.auditSpecPath) {
        const auditStatus = plan.auditAutoFreeze ? 'verified' : 'open';
        const auditVerifierResult = plan.auditAutoFreeze
          ? JSON.stringify({
              status: 'pass',
              score: 1.0,
              metrics: {
                stage_a: 'pass',
                mode: 'proposal_stage_a_pure_mathlib',
                proposal_id: proposalRow.id,
                target_declaration: plan.auditTargetDecl,
                target_sha256: plan.auditTargetSha,
                custom_definitions_count: 0,
                frozen_by: opts.reviewerOperatorId,
              },
              logs: `Stage-A pure target ${plan.auditTargetDecl} frozen automatically upon proposal approval.`,
              verifier_version: 'stage-a-studio@v1',
              deterministic: true,
            })
          : null;

        insertNode.run(
          plan.auditNodeId,
          ws.id,
          'FormalizationAudit',
          auditStatus,
          `Audit: ${plan.title}`,
          `FormalizationAudit gate for proposed helper lemma ${plan.nodeId}.`,
          plan.auditSpecPath,
          plan.auditTargetSha ?? plan.specHash,
          plan.auditAutoFreeze ? plan.auditSpecPath : null,
          auditVerifierResult,
          wsCategory,
          wsSkillsJson,
          'standard',
          10,
          0,
          'maximize',
          ts,
          ts,
        );
        insertEdge.run(ws.id, plan.auditNodeId, plan.nodeId, 'audits');
        createdAuditNodeIds.push(plan.auditNodeId);
      }
    }

    db.prepare(
      `UPDATE node_proposals
       SET status = 'approved',
           reviewer_operator_id = ?,
           review_note = ?,
           created_node_ids_json = ?,
           reviewed_at = ?
       WHERE id = ? AND workspace_id = ?`,
    ).run(
      opts.reviewerOperatorId,
      cleanNote,
      JSON.stringify(createdNodeIds),
      ts,
      proposalRow.id,
      ws.id,
    );
  })();

  const reviewerProfile = ensureOperatorProfile(db, opts.reviewerOperatorId);
  recordOperatorEvent(db, {
    operatorId: String(proposalRow.proposer_operator_id),
    eventType: 'child_node_unlocked',
    visibility: ws.visibility === 'private' ? 'private' : 'public',
    workspaceId: ws.id,
    nodeId: createdNodeIds[0] ?? parentNode.id,
    actorOperatorId: opts.reviewerOperatorId,
    title: `Decomposition proposal approved: ${proposalRow.title}`,
    summary: `${reviewerProfile.at_handle} approved your proposal for "${parentNode.title}" in ${ws.slug}, adding ${createdNodeIds.length} helper node${createdNodeIds.length === 1 ? '' : 's'} (${createdNodeIds.join(', ')})${cleanNote ? ` — Note: ${cleanNote}` : ''}.`,
    payload: {
      kind: 'proposal_approved',
      proposal_id: proposalRow.id,
      parent_node_id: parentNode.id,
      created_node_ids: createdNodeIds,
      created_audit_node_ids: createdAuditNodeIds,
      review_note: cleanNote,
      workspace_slug: ws.slug,
    },
    dedupeKey: `proposal_approved:${proposalRow.id}`,
    createdAt: ts,
  });

  const updatedRow = db
    .prepare(
      `SELECT p.*, w.slug AS workspace_slug, n.title AS parent_node_title
       FROM node_proposals p
       JOIN workspaces w ON w.id = p.workspace_id
       JOIN nodes n ON n.id = p.parent_node_id
       WHERE p.id = ?`,
    )
    .get(proposalRow.id);

  return {
    proposal: hydrateProposals(db, [updatedRow])[0],
    created_node_ids: createdNodeIds,
    created_audit_node_ids: createdAuditNodeIds,
    created_edges: createdEdges,
    git_head_sha: nextHeadSha,
  };
}

/**
 * Rejects a pending contributor proposal with an optional feedback note and notifies the proposer.
 */
export function rejectNodeProposal(
  db: Database.Database,
  opts: {
    workspaceId: string;
    proposalId: string;
    reviewerOperatorId: string;
    reviewNote?: string;
  },
): NodeProposalRecord {
  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(opts.workspaceId) as any;
  if (!ws) throw new SwarmError('NOT_FOUND', `Workspace '${opts.workspaceId}' not found`);

  const proposalRow = db
    .prepare(
      `SELECT p.*, w.slug AS workspace_slug, n.title AS parent_node_title
       FROM node_proposals p
       JOIN workspaces w ON w.id = p.workspace_id
       JOIN nodes n ON n.id = p.parent_node_id
       WHERE p.id = ? AND p.workspace_id = ?`,
    )
    .get(opts.proposalId, ws.id) as any;

  if (!proposalRow) {
    throw new SwarmError('NOT_FOUND', `Proposal '${opts.proposalId}' not found in workspace '${ws.slug}'.`);
  }
  if (proposalRow.status !== 'pending') {
    throw new SwarmError(
      'CONFLICT',
      `Proposal '${opts.proposalId}' has already been ${proposalRow.status}.`,
    );
  }

  const ts = nowIso();
  const cleanNote = opts.reviewNote?.trim() ? opts.reviewNote.trim().slice(0, 1000) : null;

  db.prepare(
    `UPDATE node_proposals
     SET status = 'rejected',
         reviewer_operator_id = ?,
         review_note = ?,
         reviewed_at = ?
     WHERE id = ? AND workspace_id = ?`,
  ).run(opts.reviewerOperatorId, cleanNote, ts, proposalRow.id, ws.id);

  const reviewerProfile = ensureOperatorProfile(db, opts.reviewerOperatorId);
  recordOperatorEvent(db, {
    operatorId: String(proposalRow.proposer_operator_id),
    eventType: 'child_node_unlocked',
    visibility: ws.visibility === 'private' ? 'private' : 'public',
    workspaceId: ws.id,
    nodeId: String(proposalRow.parent_node_id),
    actorOperatorId: opts.reviewerOperatorId,
    title: `Decomposition proposal rejected: ${proposalRow.title}`,
    summary: `${reviewerProfile.at_handle} declined your decomposition proposal for "${proposalRow.parent_node_title}" in ${ws.slug}${cleanNote ? ` — Feedback: ${cleanNote}` : '.'}`,
    payload: {
      kind: 'proposal_rejected',
      proposal_id: proposalRow.id,
      parent_node_id: proposalRow.parent_node_id,
      review_note: cleanNote,
      workspace_slug: ws.slug,
    },
    dedupeKey: `proposal_rejected:${proposalRow.id}`,
    createdAt: ts,
  });

  const updatedRow = db
    .prepare(
      `SELECT p.*, w.slug AS workspace_slug, n.title AS parent_node_title
       FROM node_proposals p
       JOIN workspaces w ON w.id = p.workspace_id
       JOIN nodes n ON n.id = p.parent_node_id
       WHERE p.id = ?`,
    )
    .get(proposalRow.id);

  return hydrateProposals(db, [updatedRow])[0];
}

/**
 * Zero-JS strict-CSP SSR form rendered on `/explore/w/:slug/nodes/:nodeId` and `/w/:slug/nodes/:nodeId`
 * so authenticated contributors can propose splitting a hard open node into 1–N intermediate helper nodes/lemmas.
 */
export function renderProposeDecompositionFormHtml(opts: {
  workspaceId: string;
  workspaceSlug: string;
  nodeId: string;
  nodeTitle: string;
  isLean: boolean;
  isPrivate: boolean;
  pendingCount?: number;
}): string {
  const encSlug = encodeURIComponent(opts.workspaceSlug);
  const encNode = encodeURIComponent(opts.nodeId);
  const defaultType = opts.isLean ? 'Lemma' : 'Implementation';
  const placeholderSpec = opts.isLean
    ? 'import Mathlib\n\ntheorem helper_step_1 (n : Nat) : n + 0 = n := by sorry'
    : '# Helper Sub-Task Specification\n\nDescribe the acceptance criteria and interface for this intermediate step.';

  const pendingBadge =
    typeof opts.pendingCount === 'number' && opts.pendingCount > 0
      ? ` <span class="badge badge-claimed">${opts.pendingCount} pending</span>`
      : '';

  return [
    '<section class="card" id="propose-decomposition" aria-label="Propose Sub-Tasks or Helper Lemmas">',
    '  <details>',
    `    <summary style="cursor:pointer;font-weight:700;font-size:1rem;color:#0f172a">Propose Sub-Tasks / Helper Lemmas${pendingBadge}</summary>`,
    `    <p class="muted" style="margin:0.45rem 0 0.85rem;font-size:0.86rem">Hit a hard step in <strong>${escapeHtml(opts.nodeTitle)}</strong>? Propose 1–3 intermediate ${opts.isLean ? 'Lean 4 helper lemmas (validated by Stage-A purity upon approval)' : 'sub-tasks / helper modules'} that feed into this node via <code class="mono">depends_on</code> edges. Workspace owners can approve and add them to the DAG in 1 click inside <code class="mono">/w/${escapeHtml(opts.workspaceSlug)}/manage</code>.</p>`,
    `    <form method="POST" action="/w/${encSlug}/nodes/${encNode}/proposals">`,
    `      <input type="hidden" name="return_context" value="${opts.isPrivate ? 'private' : 'explore'}">`,
    '      <div style="margin-bottom:0.7rem">',
    '        <label style="display:block;font-weight:600;font-size:0.86rem;margin-bottom:0.2rem" for="prp_title">Proposal Title</label>',
    `        <input id="prp_title" name="title" type="text" required minlength="3" maxlength="160" placeholder="${opts.isLean ? 'e.g. Split into monotonicity + boundary helper lemmas' : 'e.g. Extract parser normalization helper sub-task'}" style="width:100%;padding:0.48rem 0.65rem;border:1px solid #cbd5e1;border-radius:7px;font-size:0.9rem">`,
    '      </div>',
    '      <div style="margin-bottom:0.7rem">',
    '        <label style="display:block;font-weight:600;font-size:0.86rem;margin-bottom:0.2rem" for="prp_rationale">Rationale (why this decomposition unblocks the node)</label>',
    '        <textarea id="prp_rationale" name="rationale" rows="2" maxlength="4000" placeholder="Explain how these intermediate nodes reduce proof/implementation complexity." style="width:100%;padding:0.48rem 0.65rem;border:1px solid #cbd5e1;border-radius:7px;font-size:0.88rem"></textarea>',
    '      </div>',
    '      <fieldset style="border:1px solid #e2e8f0;border-radius:8px;padding:0.75rem;margin:0 0 0.75rem;background:#f8fafc">',
    '        <legend style="font-weight:700;font-size:0.85rem;padding:0 0.35rem">Helper Node #1 (required)</legend>',
    '        <div style="display:grid;grid-template-columns:2fr 1fr;gap:0.6rem;margin-bottom:0.55rem">',
    '          <div><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h1_title">Helper Title</label><input id="h1_title" name="helper_1_title" type="text" required minlength="3" maxlength="160" placeholder="Helper lemma / sub-task title" style="width:100%;padding:0.42rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-size:0.88rem"></div>',
    `          <div><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h1_type">Node Type</label><select id="h1_type" name="helper_1_type" style="width:100%;padding:0.42rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-size:0.88rem">${ALLOWED_PROPOSED_NODE_TYPES.map((t) => `<option value="${t}"${t === defaultType ? ' selected' : ''}>${t}</option>`).join('')}</select></div>`,
    '        </div>',
    '        <div style="margin-bottom:0.55rem"><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h1_summary">Summary (optional)</label><input id="h1_summary" name="helper_1_summary" type="text" maxlength="2000" placeholder="1-sentence goal for peers" style="width:100%;padding:0.42rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-size:0.86rem"></div>',
    `        <div><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h1_spec">${opts.isLean ? 'Lean 4 Target Statement (must contain 1 theorem ... := by sorry)' : 'Target Specification / Acceptance Criteria'}</label><textarea id="h1_spec" name="helper_1_spec" rows="4" required minlength="5" placeholder="${escapeHtml(placeholderSpec)}" style="width:100%;padding:0.45rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:0.82rem"></textarea></div>`,
    '      </fieldset>',
    '      <details style="margin-bottom:0.75rem">',
    '        <summary style="cursor:pointer;font-size:0.84rem;font-weight:600;color:#2563eb">+ Add Helper Node #2 (optional)</summary>',
    '        <div style="border:1px solid #e2e8f0;border-radius:8px;padding:0.75rem;margin-top:0.45rem;background:#f8fafc">',
    '          <div style="display:grid;grid-template-columns:2fr 1fr;gap:0.6rem;margin-bottom:0.55rem">',
    '            <div><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h2_title">Helper #2 Title</label><input id="h2_title" name="helper_2_title" type="text" maxlength="160" style="width:100%;padding:0.42rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-size:0.88rem"></div>',
    `            <div><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h2_type">Node Type</label><select id="h2_type" name="helper_2_type" style="width:100%;padding:0.42rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-size:0.88rem">${ALLOWED_PROPOSED_NODE_TYPES.map((t) => `<option value="${t}"${t === defaultType ? ' selected' : ''}>${t}</option>`).join('')}</select></div>`,
    '          </div>',
    '          <div style="margin-bottom:0.55rem"><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h2_summary">Summary (optional)</label><input id="h2_summary" name="helper_2_summary" type="text" maxlength="2000" style="width:100%;padding:0.42rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-size:0.86rem"></div>',
    '          <div><label style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.15rem" for="h2_spec">Specification</label><textarea id="h2_spec" name="helper_2_spec" rows="3" style="width:100%;padding:0.45rem 0.6rem;border:1px solid #cbd5e1;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:0.82rem"></textarea></div>',
    '        </div>',
    '      </details>',
    '      <div style="display:flex;align-items:center;gap:0.75rem;flex-wrap:wrap">',
    '        <button type="submit" class="btn-claim" style="border:none;cursor:pointer">Submit Decomposition Proposal →</button>',
    `        <span class="muted" style="font-size:0.8rem">Requires sign-in at <a href="/me">/me</a> (or API: <code class="mono">POST /v1/workspaces/${escapeHtml(opts.workspaceId)}/proposals</code>).</span>`,
    '      </div>',
    '    </form>',
    '  </details>',
    '</section>',
  ].join('\n');
}

/**
 * Renders the Contributor Decomposition Proposals review panel inside `/w/:slug/manage`.
 */
export function renderStudioProposalsSectionHtml(
  db: Database.Database,
  ws: { id: string; slug: string; domain_pack_ref?: string | null },
  canApprove: boolean,
): string {
  const proposals = listWorkspaceProposals(db, ws.id, { limit: 30 });
  const pending = proposals.filter((p) => p.status === 'pending');
  const reviewed = proposals.filter((p) => p.status !== 'pending').slice(0, 10);
  const encSlug = encodeURIComponent(ws.slug);
  const isLeanWs = Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4'));

  const pendingHtml =
    pending.length === 0
      ? '<p class="muted" style="margin:0.25rem 0 0">No pending contributor decomposition proposals.</p>'
      : pending
          .map((p) => {
            const helpersHtml = p.proposed_nodes
              .map((h, idx) => {
                let stageABadge = '';
                if (isLeanWs && (h.type === 'Lemma' || !h.type)) {
                  const check = validateProposedLeanLemma(h.spec_content, Boolean(h.allow_custom_definitions));
                  stageABadge = check.ok
                    ? ' <span class="badge badge-verified">Stage-A Ready</span>'
                    : ` <span class="badge badge-fail" title="${escapeHtml(check.errors.join('; '))}">Stage-A Errors (${check.errors.length})</span>`;
                }
                return [
                  '<div style="border:1px solid #e2e8f0;border-radius:7px;padding:0.6rem 0.75rem;margin-top:0.45rem;background:#f8fafc">',
                  `  <div style="font-weight:600;font-size:0.88rem">#${idx + 1}: ${escapeHtml(h.title)} <span class="badge badge-muted">${escapeHtml(h.type ?? (isLeanWs ? 'Lemma' : 'Implementation'))}</span>${stageABadge}</div>`,
                  h.spec_summary && h.spec_summary !== h.title
                    ? `  <div class="muted" style="font-size:0.82rem;margin-top:0.2rem">${escapeHtml(h.spec_summary)}</div>`
                    : '',
                  `  <pre class="code-block" style="margin:0.4rem 0 0;font-size:0.78rem;max-height:180px">${escapeHtml(h.spec_content)}</pre>`,
                  '</div>',
                ]
                  .filter(Boolean)
                  .join('\n');
              })
              .join('\n');

            const actionsHtml = canApprove
              ? [
                  '<div style="display:flex;gap:0.75rem;flex-wrap:wrap;align-items:flex-end;margin-top:0.75rem">',
                  `  <form method="POST" action="/w/${encSlug}/manage/proposals/${encodeURIComponent(p.id)}/approve" style="display:flex;gap:0.45rem;align-items:center;flex-wrap:wrap;margin:0">`,
                  '    <input type="text" name="review_note" maxlength="500" placeholder="Optional approval note..." style="width:220px;padding:0.35rem 0.55rem;font-size:0.82rem">',
                  '    <button type="submit" class="btn-emerald">Approve &amp; Add to DAG →</button>',
                  '  </form>',
                  `  <form method="POST" action="/w/${encSlug}/manage/proposals/${encodeURIComponent(p.id)}/reject" style="display:flex;gap:0.45rem;align-items:center;flex-wrap:wrap;margin:0">`,
                  '    <input type="text" name="review_note" maxlength="500" placeholder="Optional rejection feedback..." style="width:220px;padding:0.35rem 0.55rem;font-size:0.82rem">',
                  '    <button type="submit" class="btn-danger-sm" style="padding:0.5rem 0.85rem">Reject</button>',
                  '  </form>',
                  '</div>',
                ].join('\n')
              : '<div class="muted" style="margin-top:0.5rem;font-size:0.82rem">Workspace owner or auditor role required to approve/reject.</div>';

            return [
              '<div style="border:1px solid #cbd5e1;border-radius:9px;padding:0.9rem 1rem;margin-top:0.75rem;background:#ffffff">',
              '  <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.5rem">',
              `    <div><strong>${escapeHtml(p.title)}</strong> <span class="badge badge-claimed">pending</span></div>`,
              `    <div class="mono muted" style="font-size:0.78rem">${escapeHtml(p.id)} · by ${escapeHtml(p.proposer_at_handle)} · target: <code class="mono">${escapeHtml(p.parent_node_id)}</code> (${escapeHtml(p.parent_node_title)})</div>`,
              '  </div>',
              p.rationale ? `  <p style="margin:0.4rem 0 0.35rem;font-size:0.86rem">${escapeHtml(p.rationale)}</p>` : '',
              helpersHtml,
              actionsHtml,
              '</div>',
            ]
              .filter(Boolean)
              .join('\n');
          })
          .join('\n');

  const reviewedHtml =
    reviewed.length > 0
      ? [
          '<details style="margin-top:0.9rem">',
          `  <summary style="cursor:pointer;font-size:0.85rem;font-weight:600;color:#475569">Recently Reviewed Proposals (${reviewed.length})</summary>`,
          '  <table style="margin-top:0.45rem"><thead><tr><th>Proposal</th><th>Target</th><th>Proposer</th><th>Status</th><th>Outcome / Note</th></tr></thead><tbody>',
          ...reviewed.map(
            (p) =>
              `<tr><td><strong>${escapeHtml(p.title)}</strong><div class="mono muted">${escapeHtml(p.id)}</div></td><td class="mono">${escapeHtml(p.parent_node_id)}</td><td>${escapeHtml(p.proposer_at_handle)}</td><td><span class="badge ${p.status === 'approved' ? 'badge-verified' : 'badge-dead_end'}">${escapeHtml(p.status)}</span></td><td>${p.created_node_ids.length > 0 ? `<span class="mono">${escapeHtml(p.created_node_ids.join(', '))}</span>` : ''}${p.review_note ? `<div class="muted" style="font-size:0.8rem">${escapeHtml(p.review_note)}</div>` : ''}</td></tr>`,
          ),
          '  </tbody></table>',
          '</details>',
        ].join('\n')
      : '';

  return [
    '<div class="card" id="decomposition-proposals">',
    '  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem">',
    `    <h2 style="margin:0;font-size:1.08rem">Contributor Decomposition Proposals (${pending.length} pending)</h2>`,
    `    <span class="badge ${pending.length > 0 ? 'badge-claimed' : 'badge-muted'}">${pending.length} awaiting review</span>`,
    '  </div>',
    '  <p class="muted" style="margin:0.3rem 0 0.5rem;font-size:0.86rem">Contributors can propose splitting hard open nodes into intermediate helper lemmas/sub-tasks without expanding MCP verbs. Approving atomically creates the nodes, runs Stage-A validation for Lean 4 targets, wires <code class="mono">depends_on</code> edges into the parent target node, and notifies the proposer.</p>',
    pendingHtml,
    reviewedHtml,
    '</div>',
  ].join('\n');
}

function sendProposalApiError(res: express.Response, err: unknown): void {
  if (err instanceof SwarmError) {
    const status =
      err.code === 'UNAUTHORIZED'
        ? 401
        : err.code === 'NOT_FOUND'
          ? 404
          : err.code === 'CONFLICT'
            ? 409
            : err.code === 'PRECHECK_FAILED'
              ? 422
              : 400;
    res.status(status).json(err.toEnvelope());
    return;
  }
  res
    .status(400)
    .json(new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope());
}

function parseFormProposedNodes(body: Record<string, unknown>, isLeanWs: boolean): ProposedNodeSpec[] {
  if (Array.isArray(body.proposed_nodes)) {
    return z.array(ProposedNodeSpecSchema).min(1).max(10).parse(body.proposed_nodes);
  }
  if (typeof body.proposed_nodes_json === 'string' && body.proposed_nodes_json.trim()) {
    const parsed = JSON.parse(body.proposed_nodes_json);
    return z.array(ProposedNodeSpecSchema).min(1).max(10).parse(parsed);
  }

  const out: ProposedNodeSpec[] = [];
  for (let i = 1; i <= 5; i++) {
    const title = typeof body[`helper_${i}_title`] === 'string' ? String(body[`helper_${i}_title`]).trim() : '';
    const spec = typeof body[`helper_${i}_spec`] === 'string' ? String(body[`helper_${i}_spec`]).trim() : '';
    const summary = typeof body[`helper_${i}_summary`] === 'string' ? String(body[`helper_${i}_summary`]).trim() : '';
    const rawType = typeof body[`helper_${i}_type`] === 'string' ? String(body[`helper_${i}_type`]).trim() : '';
    if (!title && !spec) continue;
    const type = ALLOWED_PROPOSED_NODE_TYPES.includes(rawType as ProposedNodeType)
      ? (rawType as ProposedNodeType)
      : isLeanWs
        ? 'Lemma'
        : 'Implementation';
    out.push({
      title,
      type,
      spec_summary: summary || title,
      spec_content: spec,
    });
  }
  return out;
}

function wantsJsonResponse(req: express.Request): boolean {
  const accept = String(req.headers.accept ?? '').toLowerCase();
  return accept.includes('application/json') && !accept.includes('text/html');
}

function setProposalHtmlHeaders(res: express.Response): void {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Content-Security-Policy', PROPOSAL_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export interface ProposalRouterOptions {
  baseUrl?: string;
}

export function createProposalRouter(
  db: Database.Database,
  git: BareGitStore,
  opts?: ProposalRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');

  function authorizeReviewRequest(
    req: express.Request,
    res: express.Response,
    slugOrId: string,
    isJson: boolean,
  ): { ws: any; agent: AgentContext; sessionAgent: WebSessionAgent | null } | null {
    const ws = findWorkspaceBySlugOrId(db, slugOrId);
    if (!ws) {
      if (isJson) res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
      else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return null;
    }

    const sessionAgent = resolveSessionAgent(db, req);
    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        baseUrl,
        missingAuthMessage: 'Authentication required. Sign in at /me or pass Authorization: Bearer <token>.',
      });
      agent = auth.agent;
    } catch (err) {
      if (isCsrfError(err)) {
        if (isJson) res.status(403).json((err as SwarmError).toEnvelope());
        else {
          setProposalHtmlHeaders(res);
          res.status(403).send(
            renderPageShell({
              title: 'CSRF Check Failed',
              activeNav: 'me',
              noIndex: true,
              bodyHtml: `<div class="card"><h1>Cross-origin request blocked</h1><p>${escapeHtml((err as Error).message)}</p><p><a href="/w/${encodeURIComponent(ws.slug)}/manage">Return to Manage Studio</a></p></div>`,
            }),
          );
        }
        return null;
      }
      if (ws.visibility === 'private') {
        if (isJson) res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
        else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return null;
      }
      if (isJson) {
        const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication required');
        res.status(401).json(swErr.toEnvelope());
      } else {
        setProposalHtmlHeaders(res);
        res.status(401).send(
          renderPageShell({
            title: 'Sign In Required',
            activeNav: 'me',
            noIndex: true,
            bodyHtml: `<div class="card"><h1>Sign in required</h1><p>Please sign in at <a href="/me">/me</a> as a workspace owner or auditor to review proposals.</p></div>`,
          }),
        );
      }
      return null;
    }

    const role = resolveEffectiveRole(db, ws, agent);
    if (role !== 'owner' && role !== 'auditor') {
      if (ws.visibility === 'private') {
        if (isJson) res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
        else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return null;
      }
      const msg = 'Proposal review requires workspace owner or auditor role.';
      if (isJson) {
        res.status(403).json(new SwarmError('UNAUTHORIZED', msg).toEnvelope());
      } else {
        setProposalHtmlHeaders(res);
        res.status(403).send(
          renderPageShell({
            title: 'Forbidden',
            activeNav: 'me',
            noIndex: true,
            bodyHtml: `<div class="card"><h1>Owner or auditor role required</h1><p>${escapeHtml(msg)}</p><p><a href="/explore/w/${encodeURIComponent(ws.slug)}">Back to workspace</a></p></div>`,
          }),
        );
      }
      return null;
    }

    return { ws, agent, sessionAgent };
  }

  // ---------------------------------------------------------------------------
  // POST /v1/workspaces/:id/proposals — Contributor Decomposition Proposal JSON API
  // ---------------------------------------------------------------------------
  router.post('/v1/workspaces/:id/proposals', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ws = findWorkspaceBySlugOrId(db, req.params.id);
    if (!ws) {
      res.status(404).json(new SwarmError('NOT_FOUND', `Workspace '${req.params.id}' not found`).toEnvelope());
      return;
    }

    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        baseUrl,
        missingAuthMessage: 'Authentication required. Pass Authorization: Bearer <token> or sign in at /me.',
      });
      agent = auth.agent;
    } catch (err) {
      if (isCsrfError(err)) {
        res.status(403).json((err as SwarmError).toEnvelope());
        return;
      }
      if (ws.visibility === 'private') {
        res.status(404).json(new SwarmError('NOT_FOUND', `Workspace '${req.params.id}' not found`).toEnvelope());
        return;
      }
      const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication required');
      res.status(401).json(swErr.toEnvelope());
      return;
    }

    try {
      const role = resolveEffectiveRole(db, ws, agent);
      if (!role) {
        if (ws.visibility === 'private') {
          res.status(404).json(new SwarmError('NOT_FOUND', `Workspace '${req.params.id}' not found`).toEnvelope());
          return;
        }
        res.status(403).json(new SwarmError('UNAUTHORIZED', 'Contributor access required').toEnvelope());
        return;
      }
      if (role === 'reader') {
        res.status(403).json(
          new SwarmError('UNAUTHORIZED', 'Read-only members cannot submit decomposition proposals.').toEnvelope(),
        );
        return;
      }

      const proposal = createNodeProposal(db, {
        workspaceIdOrSlug: ws.id,
        agent,
        rawInput: req.body ?? {},
      });
      res.status(201).json({ proposal });
    } catch (err) {
      if (err instanceof SwarmError && err.code === 'UNAUTHORIZED') {
        res.status(403).json(err.toEnvelope());
        return;
      }
      sendProposalApiError(res, err);
    }
  });

  // ---------------------------------------------------------------------------
  // GET /v1/workspaces/:id/proposals — List Proposals (strict privacy airlock)
  // ---------------------------------------------------------------------------
  router.get('/v1/workspaces/:id/proposals', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ws = findWorkspaceBySlugOrId(db, req.params.id);
    if (!ws) {
      res.status(404).json(new SwarmError('NOT_FOUND', `Workspace '${req.params.id}' not found`).toEnvelope());
      return;
    }

    if (ws.visibility === 'private') {
      try {
        const auth = authenticateWebRequest(db, req, {
          baseUrl,
          requireCsrfOnCookie: false,
        });
        const role = resolveEffectiveRole(db, ws, auth.agent);
        if (!role) {
          res.status(404).json(new SwarmError('NOT_FOUND', `Workspace '${req.params.id}' not found`).toEnvelope());
          return;
        }
      } catch {
        res.status(404).json(new SwarmError('NOT_FOUND', `Workspace '${req.params.id}' not found`).toEnvelope());
        return;
      }
    }

    const rawStatus = typeof req.query.status === 'string' ? req.query.status.trim() : undefined;
    const statusFilter =
      rawStatus === 'pending' || rawStatus === 'approved' || rawStatus === 'rejected'
        ? rawStatus
        : undefined;
    const parentNodeId = typeof req.query.parent_node_id === 'string' ? req.query.parent_node_id.trim() : undefined;
    const proposals = listWorkspaceProposals(db, ws.id, { status: statusFilter, parentNodeId });
    res.status(200).json({ workspace_id: ws.id, workspace_slug: ws.slug, count: proposals.length, proposals });
  });

  // ---------------------------------------------------------------------------
  // POST /w/:slug/nodes/:nodeId/proposals — SSR Form Handler from Public & Private Node Views
  // ---------------------------------------------------------------------------
  router.post('/w/:slug/nodes/:nodeId/proposals', (req, res) => {
    const isJson = wantsJsonResponse(req);
    const ws = findWorkspaceBySlugOrId(db, req.params.slug);
    if (!ws) {
      if (isJson) res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
      else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const returnToPrivate = body.return_context === 'private' || ws.visibility === 'private';
    const encSlug = encodeURIComponent(ws.slug);
    const encNode = encodeURIComponent(req.params.nodeId);
    const nodeBackHref = returnToPrivate
      ? `/w/${encSlug}/nodes/${encNode}`
      : `/explore/w/${encSlug}/nodes/${encNode}`;

    const sessionAgent = resolveSessionAgent(db, req);
    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        baseUrl,
        missingAuthMessage: 'Please sign in at /me (or pass Authorization: Bearer <token>) to submit a decomposition proposal.',
      });
      agent = auth.agent;
    } catch (err) {
      if (isCsrfError(err)) {
        if (isJson) res.status(403).json((err as SwarmError).toEnvelope());
        else {
          setProposalHtmlHeaders(res);
          res.status(403).send(
            renderPageShell({
              title: 'CSRF Check Failed',
              activeNav: 'workspaces',
              noIndex: true,
              bodyHtml: `<div class="card"><h1>Cross-origin submission blocked</h1><p>${escapeHtml((err as Error).message)}</p><p><a href="${nodeBackHref}">Back to node</a></p></div>`,
            }),
          );
        }
        return;
      }
      if (ws.visibility === 'private') {
        if (isJson) res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
        else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return;
      }
      if (isJson) {
        const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication required');
        res.status(401).json(swErr.toEnvelope());
      } else {
        setProposalHtmlHeaders(res);
        res.status(401).send(
          renderPageShell({
            title: 'Sign In to Propose Decomposition',
            activeNav: 'workspaces',
            noIndex: true,
            bodyHtml: `<div class="card"><h1>Sign in required</h1><p>${escapeHtml(err instanceof Error ? err.message : 'Sign in at /me first.')}</p><p><a class="btn-claim" href="/me">Sign in at /me →</a> <a href="${nodeBackHref}" style="margin-left:0.75rem">Back to node</a></p></div>`,
          }),
        );
      }
      return;
    }

    const role = resolveEffectiveRole(db, ws, agent);
    if (!role) {
      if (ws.visibility === 'private') {
        if (isJson) res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
        else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return;
      }
      if (isJson) res.status(403).json(new SwarmError('UNAUTHORIZED', 'Contributor access required').toEnvelope());
      else {
        setProposalHtmlHeaders(res);
        res.status(403).send(
          renderPageShell({
            title: 'Forbidden',
            activeNav: 'workspaces',
            noIndex: true,
            bodyHtml: `<div class="card"><h1>Contributor access required</h1><p>Read-only accounts cannot submit decomposition proposals.</p><p><a href="${nodeBackHref}">Back to node</a></p></div>`,
          }),
        );
      }
      return;
    }
    if (role === 'reader') {
      if (isJson) {
        res.status(403).json(new SwarmError('UNAUTHORIZED', 'Read-only members cannot propose decompositions.').toEnvelope());
      } else {
        setProposalHtmlHeaders(res);
        res.status(403).send(
          renderPageShell({
            title: 'Forbidden',
            activeNav: 'workspaces',
            noIndex: true,
            bodyHtml: `<div class="card"><h1>Contributor role required</h1><p>Read-only members cannot submit decomposition proposals.</p><p><a href="${nodeBackHref}">Back to node</a></p></div>`,
          }),
        );
      }
      return;
    }

    try {
      const isLeanWs = Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4'));
      const proposedNodes = parseFormProposedNodes(body, isLeanWs);
      const proposal = createNodeProposal(db, {
        workspaceIdOrSlug: ws.id,
        agent,
        rawInput: {
          parent_node_id: req.params.nodeId,
          title: typeof body.title === 'string' ? body.title.trim() : '',
          rationale: typeof body.rationale === 'string' ? body.rationale.trim() : '',
          proposed_nodes: proposedNodes,
        },
      });

      if (isJson) {
        res.status(201).json({ proposal });
        return;
      }

      setProposalHtmlHeaders(res);
      const signedInStrip = sessionAgent ? renderSignedInStripHtml(sessionAgent) : '';
      res.status(201).send(
        renderPageShell({
          title: `Proposal Submitted — ${proposal.title}`,
          activeNav: returnToPrivate ? 'me' : 'workspaces',
          noIndex: true,
          bodyHtml: [
            signedInStrip,
            '<div class="card" style="border-color:#059669;border-width:2px">',
            `  <h1 style="margin-top:0">Decomposition Proposal Submitted</h1>`,
            `  <p>Proposal <code class="mono">${escapeHtml(proposal.id)}</code> (<strong>${escapeHtml(proposal.title)}</strong>) is now <strong>pending review</strong> by the workspace owner/auditors.</p>`,
            `  <p class="muted">Proposed <strong>${proposal.proposed_nodes.length}</strong> helper node${proposal.proposed_nodes.length === 1 ? '' : 's'} targeting <code class="mono">${escapeHtml(proposal.parent_node_id)}</code> (${escapeHtml(proposal.parent_node_title)}). You will receive an operator event notification in <a href="/me">/me</a> when reviewed.</p>`,
            '  <ul>',
            ...proposal.proposed_nodes.map(
              (n) => `    <li><strong>${escapeHtml(n.title)}</strong> <span class="badge badge-open">${escapeHtml(n.type ?? 'Implementation')}</span></li>`,
            ),
            '  </ul>',
            '  <div style="display:flex;gap:0.85rem;flex-wrap:wrap;margin-top:1rem">',
            `    <a class="btn-claim" href="${nodeBackHref}">← Back to Target Node</a>`,
            role === 'owner' || role === 'auditor'
              ? `    <a class="pill" href="/w/${encSlug}/manage#decomposition-proposals">Review in Manage Studio →</a>`
              : '',
            '    <a class="pill" href="/me">My Hub</a>',
            '  </div>',
            '</div>',
          ]
            .filter(Boolean)
            .join('\n'),
        }),
      );
    } catch (err) {
      if (isJson) {
        sendProposalApiError(res, err);
        return;
      }
      setProposalHtmlHeaders(res);
      res.status(400).send(
        renderPageShell({
          title: 'Invalid Decomposition Proposal',
          activeNav: 'workspaces',
          noIndex: true,
          bodyHtml: [
            '<div class="card" style="border-color:#dc2626">',
            '  <h1 style="margin-top:0">Could not submit proposal</h1>',
            `  <p>${escapeHtml(err instanceof Error ? err.message : String(err))}</p>`,
            `  <p><a href="${nodeBackHref}">← Back to node</a></p>`,
            '</div>',
          ].join('\n'),
        }),
      );
    }
  });

  // ---------------------------------------------------------------------------
  // POST /w/:slug/manage/proposals/:proposalId/approve — 1-Click Approve & Add to DAG
  // ---------------------------------------------------------------------------
  router.post('/w/:slug/manage/proposals/:proposalId/approve', (req, res) => {
    const isJson = wantsJsonResponse(req) || Boolean(req.is('application/json'));
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeReviewRequest(req, res, req.params.slug, isJson);
    if (!ctx) return;

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const reviewNote = typeof body.review_note === 'string' ? body.review_note.trim() : undefined;

    try {
      const result = approveNodeProposal(db, git, {
        workspaceId: ctx.ws.id,
        proposalId: req.params.proposalId,
        reviewerOperatorId: ctx.agent.operatorId,
        reviewNote,
      });

      if (isJson) {
        res.status(200).json(result);
        return;
      }

      setProposalHtmlHeaders(res);
      const encSlug = encodeURIComponent(ctx.ws.slug);
      const signedInStrip = ctx.sessionAgent ? renderSignedInStripHtml(ctx.sessionAgent) : '';
      res.status(200).send(
        renderPageShell({
          title: `Proposal Approved — ${result.proposal.title}`,
          activeNav: 'me',
          noIndex: true,
          bodyHtml: [
            signedInStrip,
            '<div class="card" style="border-color:#059669;border-width:2px">',
            '  <h1 style="margin-top:0">Proposal Approved &amp; Added to DAG</h1>',
            `  <p>Approved <code class="mono">${escapeHtml(result.proposal.id)}</code> (<strong>${escapeHtml(result.proposal.title)}</strong>) by ${escapeHtml(result.proposal.proposer_at_handle)}. Added <strong>${result.created_node_ids.length}</strong> node${result.created_node_ids.length === 1 ? '' : 's'} and wired <code class="mono">depends_on</code> edges into <code class="mono">${escapeHtml(result.proposal.parent_node_id)}</code> (HEAD <code class="mono">${escapeHtml(result.git_head_sha.slice(0, 12))}</code>).</p>`,
            '  <ul>',
            ...result.created_node_ids.map(
              (nid) =>
                `    <li><code class="mono">${escapeHtml(nid)}</code> → <code class="mono">${escapeHtml(result.proposal.parent_node_id)}</code> (<code class="mono">depends_on</code>)</li>`,
            ),
            '  </ul>',
            '  <div style="display:flex;gap:0.85rem;flex-wrap:wrap;margin-top:1rem">',
            `    <a class="btn-claim" href="/w/${encSlug}/manage#decomposition-proposals">← Return to Manage Studio</a>`,
            ctx.ws.visibility === 'public'
              ? `    <a class="pill" href="/explore/w/${encSlug}">View Live DAG</a>`
              : `    <a class="pill" href="/w/${encSlug}/view">View Private DAG</a>`,
            '  </div>',
            '</div>',
          ].join('\n'),
        }),
      );
    } catch (err) {
      if (isJson) {
        sendProposalApiError(res, err);
        return;
      }
      const status =
        err instanceof SwarmError && err.code === 'NOT_FOUND'
          ? 404
          : err instanceof SwarmError && err.code === 'CONFLICT'
            ? 409
            : err instanceof SwarmError && err.code === 'PRECHECK_FAILED'
              ? 422
              : 400;
      setProposalHtmlHeaders(res);
      res.status(status).send(
        renderPageShell({
          title: 'Proposal Approval Failed',
          activeNav: 'me',
          noIndex: true,
          bodyHtml: [
            '<div class="card" style="border-color:#dc2626">',
            '  <h1 style="margin-top:0">Could not approve proposal</h1>',
            `  <p>${escapeHtml(err instanceof Error ? err.message : String(err))}</p>`,
            `  <p><a href="/w/${encodeURIComponent(ctx.ws.slug)}/manage#decomposition-proposals">← Return to Manage Studio</a></p>`,
            '</div>',
          ].join('\n'),
        }),
      );
    }
  });

  // ---------------------------------------------------------------------------
  // POST /w/:slug/manage/proposals/:proposalId/reject — Reject with Feedback Note
  // ---------------------------------------------------------------------------
  router.post('/w/:slug/manage/proposals/:proposalId/reject', (req, res) => {
    const isJson = wantsJsonResponse(req) || Boolean(req.is('application/json'));
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeReviewRequest(req, res, req.params.slug, isJson);
    if (!ctx) return;

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const reviewNote = typeof body.review_note === 'string' ? body.review_note.trim() : undefined;

    try {
      const proposal = rejectNodeProposal(db, {
        workspaceId: ctx.ws.id,
        proposalId: req.params.proposalId,
        reviewerOperatorId: ctx.agent.operatorId,
        reviewNote,
      });

      if (isJson) {
        res.status(200).json({ proposal });
        return;
      }

      setProposalHtmlHeaders(res);
      const encSlug = encodeURIComponent(ctx.ws.slug);
      const signedInStrip = ctx.sessionAgent ? renderSignedInStripHtml(ctx.sessionAgent) : '';
      res.status(200).send(
        renderPageShell({
          title: `Proposal Rejected — ${proposal.title}`,
          activeNav: 'me',
          noIndex: true,
          bodyHtml: [
            signedInStrip,
            '<div class="card">',
            '  <h1 style="margin-top:0">Proposal Rejected</h1>',
            `  <p>Marked proposal <code class="mono">${escapeHtml(proposal.id)}</code> (<strong>${escapeHtml(proposal.title)}</strong>) as <strong>rejected</strong> and notified ${escapeHtml(proposal.proposer_at_handle)}.</p>`,
            proposal.review_note
              ? `  <p class="muted">Feedback sent: ${escapeHtml(proposal.review_note)}</p>`
              : '',
            `  <p><a class="btn-claim" href="/w/${encSlug}/manage#decomposition-proposals">← Return to Manage Studio</a></p>`,
            '</div>',
          ]
            .filter(Boolean)
            .join('\n'),
        }),
      );
    } catch (err) {
      if (isJson) {
        sendProposalApiError(res, err);
        return;
      }
      const status =
        err instanceof SwarmError && err.code === 'NOT_FOUND'
          ? 404
          : err instanceof SwarmError && err.code === 'CONFLICT'
            ? 409
            : 400;
      setProposalHtmlHeaders(res);
      res.status(status).send(
        renderPageShell({
          title: 'Proposal Rejection Failed',
          activeNav: 'me',
          noIndex: true,
          bodyHtml: [
            '<div class="card" style="border-color:#dc2626">',
            '  <h1 style="margin-top:0">Could not reject proposal</h1>',
            `  <p>${escapeHtml(err instanceof Error ? err.message : String(err))}</p>`,
            `  <p><a href="/w/${encodeURIComponent(ctx.ws.slug)}/manage#decomposition-proposals">← Return to Manage Studio</a></p>`,
            '</div>',
          ].join('\n'),
        }),
      );
    }
  });

  return router;
}
