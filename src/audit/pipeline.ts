// src/audit/pipeline.ts
// Automated FormalizationAudit Pipeline (Stages A–D) & Stage D Cryptographic Target Freeze (E2-2).

import type Database from 'better-sqlite3';
import { nowIso, sha256Hex } from '../db/sqlite.js';
import type { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import {
  CHECKLIST_18_KEYS,
  validateAuditReceiptForFreeze,
  type AuditReceipt,
  type BlindAuditorVerdict,
} from './receiptSchema.js';
import { runStageAStaticCheck, type StageAResult } from './stageA.js';
import { runStageBBlindAudit, type BlindAuditorProvider, type StageBResult } from './stageB.js';

export interface BuildDraftReceiptParams {
  nodeId: string;
  auditNodeId: string;
  targetFile: string;
  sourceReference: string;
  environmentLockHash: string;
  stageA: StageAResult;
  stageB: StageBResult;
  targetNodeType?: string;
  nonVacuityWitnessDecl: string;
  sanityExampleDecls?: string[];
  edgeCaseNotes?: string;
  humanSignoff?: {
    required?: boolean;
    operator_id?: string | null;
    signed_at?: string | null;
    scope_caveats?: string[];
  };
}

/**
 * Constructs a canonical 18-point `audit_receipt.json` from Stage A and Stage B outputs.
 */
export function buildAuditReceiptFromStages(params: BuildDraftReceiptParams): AuditReceipt {
  const { stageA, stageB } = params;
  const customDefCount = stageA.custom_definitions_count;
  const requiresHuman =
    params.humanSignoff?.required ??
    (params.targetNodeType === 'Conjecture' || customDefCount > 0 || stageB.status !== 'pass');

  const stageAOk = stageA.ok;
  const stageBOk = stageB.status === 'pass';
  const hasNatSub = stageA.detected_traps.some((t) => t.startsWith('nat_truncated_subtraction'));
  const hasJunk = stageA.detected_traps.some((t) => t.startsWith('total_function_junk_values'));

  const detail: Record<(typeof CHECKLIST_18_KEYS)[number], string> = {
    '01_pinned_toolchain_match': stageAOk ? 'pass' : 'fail',
    '02_definition_purity': stageAOk && stageA.disallowed_tokens_found.length === 0 ? 'pass' : 'fail',
    '03_no_notation_hijacking': !stageA.disallowed_tokens_found.includes('notation_override') ? 'pass' : 'fail',
    '04_comparator_ready_packaging': stageA.target_declaration ? 'pass' : 'fail',
    '05_nat_truncated_subtraction': hasNatSub ? (stageBOk ? 'pass_reviewed_see_edge_cases' : 'pending_review') : 'na_no_nat_sub',
    '06_zero_origin_indexing': stageBOk ? 'pass_verified' : 'pending_review',
    '07_total_function_junk_values': hasJunk ? (stageBOk ? 'pass_reviewed_see_edge_cases' : 'pending_review') : 'pass_verified',
    '08_coercions_and_casts': stageBOk ? 'pass_verified' : 'pending_review',
    '09_mandatory_typeclass_audit': stageBOk ? 'pass' : 'pending_review',
    '10_non_vacuity_witness': params.nonVacuityWitnessDecl ? 'pass' : 'fail',
    '11_no_hypothesis_strengthening': stageBOk ? 'pass' : 'pending_review',
    '12_quantifier_order_dependency': stageBOk ? 'pass' : 'pending_review',
    '13_prop_vs_type_alignment': stageBOk ? 'pass' : 'pending_review',
    '14_transitive_definition_unfolding': customDefCount === 0 ? 'pass_pure_mathlib' : stageBOk ? 'pass' : 'pending_review',
    '15_positive_negative_sanity_examples':
      customDefCount === 0
        ? 'na_zero_custom_defs'
        : (params.sanityExampleDecls?.length ?? 0) >= 2
          ? 'pass'
          : 'fail_missing_sanity_examples',
    '16_boundary_degenerate_cases': stageBOk ? 'pass_reviewed_see_edge_cases' : 'pending_review',
    '17_dual_blind_back_translation_diff': stageBOk ? 'pass' : stageB.status === 'fail' ? 'fail' : 'disputed',
    '18_immutable_audit_receipt': 'pending_stage_d_freeze',
  };

  const status: AuditReceipt['status'] = !stageAOk || stageB.status === 'fail'
    ? 'failed'
    : stageB.status === 'disputed'
      ? 'disputed'
      : requiresHuman && !params.humanSignoff?.operator_id
        ? 'pending_human_stage_c'
        : 'verified';

  return {
    audit_version: 'formalization-audit@v1',
    status,
    node_id: params.nodeId,
    audit_node_id: params.auditNodeId,
    target_declaration: stageA.target_declaration ?? undefined,
    target_file: params.targetFile,
    target_sha256: stageA.target_sha256,
    target_olean_sha256: stageA.target_olean_sha256,
    source_reference: params.sourceReference,
    environment_lock_hash: params.environmentLockHash,
    stage_a_automated_preflight: {
      status: stageAOk ? 'pass' : 'fail',
      checked_at: stageA.checked_at,
      custom_definitions_count: customDefCount,
      disallowed_tokens_found: stageA.disallowed_tokens_found,
      sorry_locations: stageA.sorry_locations,
    },
    checklist_results: {
      A_mechanical_integrity: stageAOk ? 'pass' : 'fail',
      B_junk_values_and_domains: stageBOk ? 'pass' : stageB.status,
      C_hypotheses_and_non_vacuity: stageBOk && Boolean(params.nonVacuityWitnessDecl) ? 'pass' : stageB.status,
      D_definitions_and_sanity_examples:
        customDefCount === 0
          ? 'pass_pure_mathlib'
          : (params.sanityExampleDecls?.length ?? 0) >= 2 && stageBOk
            ? 'pass'
            : 'fail',
      E_blind_back_translation: stageBOk ? 'pass' : stageB.status,
    },
    checklist_18_point_detail: detail,
    edge_case_notes: params.edgeCaseNotes ?? stageA.detected_traps.join(' '),
    non_vacuity_witness_decl: params.nonVacuityWitnessDecl,
    sanity_example_decls: params.sanityExampleDecls ?? [],
    blind_auditors: stageB.auditors,
    human_signoff: {
      required: requiresHuman,
      operator_id: params.humanSignoff?.operator_id ?? null,
      signed_at: params.humanSignoff?.signed_at ?? null,
      scope_caveats: params.humanSignoff?.scope_caveats ?? [],
    },
  };
}

export interface FreezeAuditParams {
  db: Database.Database;
  git: BareGitStore;
  workspaceIdOrSlug: string;
  auditNodeId: string;
  receipt: AuditReceipt;
  operatorId?: string;
  scopeCaveats?: string[];
  targetOleanSha256?: string | null;
  requireOleanHash?: boolean;
  allowCustomDefinitions?: boolean;
}

export interface FreezeAuditResult {
  workspace_id: string;
  audit_node_id: string;
  target_node_id: string;
  spec_hash: string;
  git_commit_sha: string;
  receipt_path: string;
  receipt: AuditReceipt;
}

/**
 * Executes Stage C sign-off validation & Stage D cryptographic target freeze:
 * 1. Verifies target `.lean` file in bare Git passes Stage A purity & matches `target_sha256`.
 * 2. Validates the 18-point `audit_receipt.json` (Stage B dual distinct model families, Stage C sign-off).
 * 3. Commits immutable `audit_receipt.json` to `nodes/<auditNodeId>/verified/audit_receipt.json` on `main`.
 * 4. Locks `nodes.spec_hash` on the target node and sets `FormalizationAudit` node to `status = 'verified'`.
 */
export function freezeFormalizationAudit(params: FreezeAuditParams): FreezeAuditResult {
  const { db, git } = params;
  const ws = db
    .prepare('SELECT * FROM workspaces WHERE id = ? OR slug = ?')
    .get(params.workspaceIdOrSlug, params.workspaceIdOrSlug) as any;
  if (!ws) {
    throw new SwarmError('NOT_FOUND', `Workspace '${params.workspaceIdOrSlug}' not found`);
  }

  const auditNode = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(params.auditNodeId, ws.id) as any;
  if (!auditNode) {
    throw new SwarmError('NOT_FOUND', `Audit node '${params.auditNodeId}' not found in workspace '${ws.id}'`);
  }
  if (auditNode.type !== 'FormalizationAudit') {
    throw new SwarmError('INVALID_INPUT', `Node '${auditNode.id}' is of type '${auditNode.type}', expected 'FormalizationAudit'`);
  }

  const edge = db
    .prepare(`SELECT child_node_id FROM node_edges WHERE workspace_id = ? AND parent_node_id = ? AND edge_type = 'audits'`)
    .get(ws.id, auditNode.id) as { child_node_id: string } | undefined;
  const targetNodeId = edge?.child_node_id ?? params.receipt.node_id;
  const targetNode = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(targetNodeId, ws.id) as any;
  if (!targetNode) {
    throw new SwarmError('NOT_FOUND', `Target node '${targetNodeId}' audited by '${auditNode.id}' not found`);
  }

  // Read live target source from workspace bare Git HEAD
  const headSha = git.getHeadSha(ws.git_repo_uri);
  const targetPath = params.receipt.target_file || targetNode.spec_git_path;
  const targetSource = git.readFileAtCommit(ws.git_repo_uri, headSha, targetPath);
  if (targetSource === null) {
    throw new SwarmError('NOT_FOUND', `Target file '${targetPath}' not found at HEAD ${headSha.slice(0, 12)}`);
  }

  const liveTargetSha = sha256Hex(targetSource);
  let stageACustomDefs = params.receipt.stage_a_automated_preflight?.custom_definitions_count ?? 0;

  // Enforce Stage A purity on Lean targets
  if (targetPath.endsWith('.lean')) {
    const stageA = runStageAStaticCheck(targetSource, {
      allowCustomDefinitions: params.allowCustomDefinitions ?? true,
    });
    if (!stageA.ok) {
      throw new SwarmError('PRECHECK_FAILED', `Stage A purity failed for ${targetPath}: ${stageA.errors.join('; ')}`, false, {
        errors: stageA.errors,
      });
    }
    stageACustomDefs = stageA.custom_definitions_count;
  }

  const signedAt = nowIso();
  const mergedReceipt: AuditReceipt = {
    ...params.receipt,
    audit_node_id: auditNode.id,
    node_id: targetNode.id,
    target_file: targetPath,
    target_olean_sha256: params.targetOleanSha256 ?? params.receipt.target_olean_sha256 ?? null,
    human_signoff: {
      required:
        params.receipt.human_signoff.required ||
        targetNode.type === 'Conjecture' ||
        stageACustomDefs > 0 ||
        auditNode.status === 'disputed',
      operator_id: params.operatorId ?? params.receipt.human_signoff.operator_id ?? null,
      signed_at: params.operatorId
        ? signedAt
        : params.receipt.human_signoff.signed_at ?? null,
      scope_caveats: params.scopeCaveats ?? params.receipt.human_signoff.scope_caveats ?? [],
    },
  };

  const validation = validateAuditReceiptForFreeze(mergedReceipt, {
    expectedNodeId: targetNode.id,
    expectedTargetSha256: liveTargetSha,
    expectedEnvironmentLockHash: ws.environment_lock_hash,
    targetNodeType: targetNode.type,
    customDefinitionsCount: stageACustomDefs,
    requireOleanHash: params.requireOleanHash ?? false,
    allowPendingItem18: true,
  });

  if (!validation.ok) {
    throw new SwarmError('PRECHECK_FAILED', `Audit receipt validation failed: ${validation.errors.join('; ')}`, false, {
      errors: validation.errors,
    });
  }

  // Finalize Stage D receipt fields
  mergedReceipt.status = 'verified';
  if (mergedReceipt.checklist_18_point_detail) {
    mergedReceipt.checklist_18_point_detail['18_immutable_audit_receipt'] = 'pass';
  }

  const receiptJson = JSON.stringify(mergedReceipt, null, 2) + '\n';
  const mergeRes = git.commitVerifiedSubmission({
    repoDir: ws.git_repo_uri,
    nodeId: auditNode.id,
    mergeTarget: 'node_dir',
    files: [{ path: 'audit_receipt.json', content: Buffer.from(receiptJson, 'utf8') }],
    commitMessage: `audit(${auditNode.id}): Stage C/D freeze for ${targetNode.id} (${mergedReceipt.human_signoff.operator_id ?? 'auto-stage-ab'})`,
  });

  if (!mergeRes.ok) {
    throw new SwarmError('STALE_BASE', `Failed to commit audit receipt for ${auditNode.id}: ${mergeRes.reason}`);
  }

  const combinedSpecHash = mergedReceipt.target_olean_sha256
    ? sha256Hex(`${liveTargetSha}:${mergedReceipt.target_olean_sha256}`)
    : liveTargetSha;
  const receiptPath = `nodes/${auditNode.id}/verified/audit_receipt.json`;

  db.transaction(() => {
    db.prepare(`
      UPDATE nodes
      SET status = 'verified',
          payload_ref = ?,
          verifier_result = ?,
          version = version + 1,
          updated_at = ?
      WHERE id = ? AND workspace_id = ?
    `).run(
      receiptPath,
      JSON.stringify({
        status: 'pass',
        score: 1.0,
        metrics: {
          stage_a: 'pass',
          stage_b: 'pass',
          stage_b_model_families: validation.distinctModelFamilies,
          stage_c_operator: mergedReceipt.human_signoff.operator_id,
          stage_d_frozen: true,
          target_sha256: liveTargetSha,
          target_olean_sha256: mergedReceipt.target_olean_sha256 ?? null,
        },
        logs: `FormalizationAudit verified and frozen at ${signedAt}.`,
      }),
      signedAt,
      auditNode.id,
      ws.id,
    );

    db.prepare(`
      UPDATE nodes
      SET spec_hash = ?,
          version = version + 1,
          updated_at = ?
      WHERE id = ? AND workspace_id = ?
    `).run(combinedSpecHash, signedAt, targetNode.id, ws.id);

    db.prepare(`UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?`).run(
      mergeRes.commitSha,
      signedAt,
      ws.id,
    );
  })();

  return {
    workspace_id: ws.id,
    audit_node_id: auditNode.id,
    target_node_id: targetNode.id,
    spec_hash: combinedSpecHash,
    git_commit_sha: mergeRes.commitSha,
    receipt_path: receiptPath,
    receipt: mergedReceipt,
  };
}

export interface RunAuditPipelineParams {
  db: Database.Database;
  git: BareGitStore;
  workspaceIdOrSlug: string;
  auditNodeId: string;
  sourceReference?: string;
  nonVacuityWitnessDecl?: string;
  sanityExampleDecls?: string[];
  providers?: BlindAuditorProvider[];
  recordedVerdicts?: BlindAuditorVerdict[];
  operatorId?: string;
  scopeCaveats?: string[];
  targetOleanSha256?: string | null;
  allowCustomDefinitions?: boolean;
  autoFreeze?: boolean;
  requireOleanHash?: boolean;
}

export interface RunAuditPipelineResult {
  workspace_id: string;
  audit_node_id: string;
  target_node_id: string;
  stage_a: StageAResult;
  stage_b: StageBResult | null;
  receipt: AuditReceipt | null;
  frozen: FreezeAuditResult | null;
  final_audit_status: 'verified' | 'disputed' | 'pending_human_stage_c' | 'failed';
}

/**
 * Orchestrates the full FormalizationAudit pipeline (Stages A -> B -> C -> D)
 * for a workspace's FormalizationAudit node.
 * Marks the audit node `disputed` and records caught defects if Stage A or Stage B fails.
 */
export async function runFormalizationAuditPipeline(
  params: RunAuditPipelineParams,
): Promise<RunAuditPipelineResult> {
  const { db, git } = params;
  const ws = db
    .prepare('SELECT * FROM workspaces WHERE id = ? OR slug = ?')
    .get(params.workspaceIdOrSlug, params.workspaceIdOrSlug) as any;
  if (!ws) {
    throw new SwarmError('NOT_FOUND', `Workspace '${params.workspaceIdOrSlug}' not found`);
  }

  const auditNode = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(params.auditNodeId, ws.id) as any;
  if (!auditNode || auditNode.type !== 'FormalizationAudit') {
    throw new SwarmError('NOT_FOUND', `FormalizationAudit node '${params.auditNodeId}' not found in workspace '${ws.id}'`);
  }

  const edge = db
    .prepare(`SELECT child_node_id FROM node_edges WHERE workspace_id = ? AND parent_node_id = ? AND edge_type = 'audits'`)
    .get(ws.id, auditNode.id) as { child_node_id: string } | undefined;
  if (!edge) {
    throw new SwarmError('NOT_FOUND', `No target node linked via 'audits' edge from '${auditNode.id}'`);
  }

  const targetNode = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(edge.child_node_id, ws.id) as any;
  const headSha = git.getHeadSha(ws.git_repo_uri);
  const targetSource = git.readFileAtCommit(ws.git_repo_uri, headSha, targetNode.spec_git_path);
  if (targetSource === null) {
    throw new SwarmError('NOT_FOUND', `Target spec file '${targetNode.spec_git_path}' missing in Git HEAD`);
  }

  // Stage A
  const stageA = runStageAStaticCheck(targetSource, {
    allowCustomDefinitions: params.allowCustomDefinitions ?? true,
  });
  if (params.targetOleanSha256) {
    stageA.target_olean_sha256 = params.targetOleanSha256;
  }

  if (!stageA.ok) {
    const ts = nowIso();
    db.prepare(`
      UPDATE nodes
      SET status = 'disputed', verifier_result = ?, version = version + 1, updated_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify({
        status: 'fail',
        score: 0,
        metrics: {
          stage_a: 'fail',
          defects_caught: stageA.errors.length,
          disallowed_tokens: stageA.disallowed_tokens_found,
        },
        logs: `Stage A automated purity failed: ${stageA.errors.join('; ')}`,
      }),
      ts,
      auditNode.id,
    );
    return {
      workspace_id: ws.id,
      audit_node_id: auditNode.id,
      target_node_id: targetNode.id,
      stage_a: stageA,
      stage_b: null,
      receipt: null,
      frozen: null,
      final_audit_status: 'failed',
    };
  }

  // Stage B
  const stageB = await runStageBBlindAudit({
    promptInput: {
      nodeId: targetNode.id,
      targetLeanSource: targetSource,
      environmentVersion: ws.environment_version,
      detectedTraps: stageA.detected_traps,
    },
    providers: params.providers,
    recordedVerdicts: params.recordedVerdicts,
  });

  const receipt = buildAuditReceiptFromStages({
    nodeId: targetNode.id,
    auditNodeId: auditNode.id,
    targetFile: targetNode.spec_git_path,
    sourceReference: params.sourceReference ?? targetNode.spec_summary,
    environmentLockHash: ws.environment_lock_hash,
    stageA,
    stageB,
    targetNodeType: targetNode.type,
    nonVacuityWitnessDecl: params.nonVacuityWitnessDecl ?? `Audit.${targetNode.id}_non_vacuous`,
    sanityExampleDecls: params.sanityExampleDecls,
    humanSignoff: {
      operator_id: params.operatorId ?? null,
      signed_at: params.operatorId ? nowIso() : null,
      scope_caveats: params.scopeCaveats,
    },
  });

  if (stageB.status !== 'pass') {
    const ts = nowIso();
    db.prepare(`
      UPDATE nodes
      SET status = 'disputed', verifier_result = ?, version = version + 1, updated_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify({
        status: 'fail',
        score: 0,
        metrics: {
          stage_a: 'pass',
          stage_b: stageB.status,
          defects_caught: Math.max(1, stageB.defects_found.length),
          defects: stageB.defects_found,
          defect_reporter_agents: stageB.auditors
            .filter((a) => a.verdict !== 'faithful')
            .map((a) => a.agent_id),
        },
        logs: `Stage B blind audit flagged ${stageB.status}: ${[...stageB.errors, ...stageB.defects_found].join('; ')}`,
      }),
      ts,
      auditNode.id,
    );
    return {
      workspace_id: ws.id,
      audit_node_id: auditNode.id,
      target_node_id: targetNode.id,
      stage_a: stageA,
      stage_b: stageB,
      receipt,
      frozen: null,
      final_audit_status: stageB.status === 'fail' ? 'failed' : 'disputed',
    };
  }

  // Stage C & D
  const needsHuman = receipt.human_signoff.required && !params.operatorId;
  if (params.autoFreeze === false || needsHuman) {
    const ts = nowIso();
    db.prepare(`
      UPDATE nodes
      SET verifier_result = ?, version = version + 1, updated_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify({
        status: 'pass',
        score: 0.75,
        metrics: {
          stage_a: 'pass',
          stage_b: 'pass',
          stage_b_model_families: stageB.distinct_model_families,
          stage_c: needsHuman ? 'pending_human_signoff' : 'ready_for_freeze',
        },
        logs: needsHuman
          ? 'Stage A & B passed; awaiting mandatory Stage C human auditor sign-off.'
          : 'Stage A & B passed; ready for Stage D freeze.',
      }),
      ts,
      auditNode.id,
    );
    return {
      workspace_id: ws.id,
      audit_node_id: auditNode.id,
      target_node_id: targetNode.id,
      stage_a: stageA,
      stage_b: stageB,
      receipt,
      frozen: null,
      final_audit_status: 'pending_human_stage_c',
    };
  }

  const frozen = freezeFormalizationAudit({
    db,
    git,
    workspaceIdOrSlug: ws.id,
    auditNodeId: auditNode.id,
    receipt,
    operatorId: params.operatorId,
    scopeCaveats: params.scopeCaveats,
    targetOleanSha256: params.targetOleanSha256,
    requireOleanHash: params.requireOleanHash,
    allowCustomDefinitions: params.allowCustomDefinitions,
  });

  return {
    workspace_id: ws.id,
    audit_node_id: auditNode.id,
    target_node_id: targetNode.id,
    stage_a: stageA,
    stage_b: stageB,
    receipt: frozen.receipt,
    frozen,
    final_audit_status: 'verified',
  };
}
