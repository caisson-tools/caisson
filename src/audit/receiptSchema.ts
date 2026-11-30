// src/audit/receiptSchema.ts
// Canonical 18-point FormalizationAudit receipt schema & freeze validator (Doc 05 §2.2–2.3, E2-2).

import { z } from 'zod';

const sha256HexSchema = z.string().regex(/^[a-f0-9]{64}$/, 'Expected 64-char lowercase SHA-256 hex digest');

export const CHECKLIST_18_KEYS = [
  '01_pinned_toolchain_match',
  '02_definition_purity',
  '03_no_notation_hijacking',
  '04_comparator_ready_packaging',
  '05_nat_truncated_subtraction',
  '06_zero_origin_indexing',
  '07_total_function_junk_values',
  '08_coercions_and_casts',
  '09_mandatory_typeclass_audit',
  '10_non_vacuity_witness',
  '11_no_hypothesis_strengthening',
  '12_quantifier_order_dependency',
  '13_prop_vs_type_alignment',
  '14_transitive_definition_unfolding',
  '15_positive_negative_sanity_examples',
  '16_boundary_degenerate_cases',
  '17_dual_blind_back_translation_diff',
  '18_immutable_audit_receipt',
] as const;

export type Checklist18Key = (typeof CHECKLIST_18_KEYS)[number];

export const BlindAuditorVerdictSchema = z.object({
  agent_id: z.string().min(1),
  model_family: z.string().min(1),
  verdict: z.enum(['faithful', 'disputed', 'defective']),
  notes: z.string().min(1),
  back_translation: z.string().optional(),
  defects_found: z.array(z.string()).optional(),
});

export type BlindAuditorVerdict = z.infer<typeof BlindAuditorVerdictSchema>;

export const StageAPreflightRecordSchema = z.object({
  status: z.enum(['pass', 'fail']),
  checked_at: z.string().min(1),
  custom_definitions_count: z.number().int().min(0),
  disallowed_tokens_found: z.array(z.string()),
  sorry_locations: z.array(z.string()),
  note: z.string().optional(),
});

export const ChecklistSectionsSchema = z.object({
  A_mechanical_integrity: z.string().min(1),
  B_junk_values_and_domains: z.string().min(1),
  C_hypotheses_and_non_vacuity: z.string().min(1),
  D_definitions_and_sanity_examples: z.string().min(1),
  E_blind_back_translation: z.string().min(1),
});

export const Checklist18DetailSchema = z.object({
  '01_pinned_toolchain_match': z.string().min(1),
  '02_definition_purity': z.string().min(1),
  '03_no_notation_hijacking': z.string().min(1),
  '04_comparator_ready_packaging': z.string().min(1),
  '05_nat_truncated_subtraction': z.string().min(1),
  '06_zero_origin_indexing': z.string().min(1),
  '07_total_function_junk_values': z.string().min(1),
  '08_coercions_and_casts': z.string().min(1),
  '09_mandatory_typeclass_audit': z.string().min(1),
  '10_non_vacuity_witness': z.string().min(1),
  '11_no_hypothesis_strengthening': z.string().min(1),
  '12_quantifier_order_dependency': z.string().min(1),
  '13_prop_vs_type_alignment': z.string().min(1),
  '14_transitive_definition_unfolding': z.string().min(1),
  '15_positive_negative_sanity_examples': z.string().min(1),
  '16_boundary_degenerate_cases': z.string().min(1),
  '17_dual_blind_back_translation_diff': z.string().min(1),
  '18_immutable_audit_receipt': z.string().min(1),
});

export const HumanSignoffSchema = z.object({
  required: z.boolean(),
  operator_id: z.string().min(1).nullable(),
  signed_at: z.string().min(1).nullable(),
  scope_caveats: z.array(z.string()).default([]),
});

export const AuditReceiptSchema = z.object({
  audit_version: z.literal('formalization-audit@v1'),
  status: z.enum(['draft', 'pending_human_stage_c', 'verified', 'disputed', 'failed']).optional(),
  node_id: z.string().min(1),
  audit_node_id: z.string().min(1).optional(),
  target_declaration: z.string().min(1).optional(),
  target_file: z.string().min(1),
  target_sha256: sha256HexSchema,
  target_olean_sha256: sha256HexSchema.nullable().optional(),
  source_reference: z.string().min(1),
  environment_lock_hash: sha256HexSchema,
  stage_a_automated_preflight: StageAPreflightRecordSchema.optional(),
  checklist_results: ChecklistSectionsSchema,
  checklist_18_point_detail: Checklist18DetailSchema.optional(),
  edge_case_notes: z.string().optional(),
  non_vacuity_witness_decl: z.string().min(1),
  sanity_example_decls: z.array(z.string()).default([]),
  blind_auditors: z.array(BlindAuditorVerdictSchema).min(2),
  human_signoff: HumanSignoffSchema,
});

export type AuditReceipt = z.infer<typeof AuditReceiptSchema>;

export interface AuditValidationResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
  distinctModelFamilies: string[];
  requiresHumanSignoff: boolean;
}

function isPassingValue(val: string, allowNa = false): boolean {
  const norm = val.trim().toLowerCase();
  if (norm === 'pass' || norm.startsWith('pass_')) return true;
  if (allowNa && (norm === 'na' || norm.startsWith('na_'))) return true;
  return false;
}

/**
 * Validates an audit_receipt.json payload against all Doc 05 §2.1–2.3 rules
 * prior to Stage D cryptographic target freeze.
 */
export function validateAuditReceiptForFreeze(
  rawReceipt: unknown,
  opts: {
    expectedNodeId?: string;
    expectedTargetSha256?: string;
    expectedEnvironmentLockHash?: string;
    targetNodeType?: string;
    customDefinitionsCount?: number;
    requireOleanHash?: boolean;
    require18PointDetail?: boolean;
    allowPendingItem18?: boolean;
  } = {},
): AuditValidationResult {
  const parsed = AuditReceiptSchema.safeParse(rawReceipt);
  if (!parsed.success) {
    return {
      ok: false,
      errors: parsed.error.issues.map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`),
      warnings: [],
      distinctModelFamilies: [],
      requiresHumanSignoff: true,
    };
  }

  const receipt = parsed.data;
  const errors: string[] = [];
  const warnings: string[] = [];

  if (opts.expectedNodeId && receipt.node_id !== opts.expectedNodeId) {
    errors.push(`node_id mismatch: expected '${opts.expectedNodeId}', got '${receipt.node_id}'`);
  }
  if (opts.expectedTargetSha256 && receipt.target_sha256 !== opts.expectedTargetSha256) {
    errors.push(`target_sha256 mismatch: expected '${opts.expectedTargetSha256}', got '${receipt.target_sha256}'`);
  }
  if (
    opts.expectedEnvironmentLockHash &&
    receipt.environment_lock_hash !== opts.expectedEnvironmentLockHash
  ) {
    errors.push(
      `environment_lock_hash mismatch: expected '${opts.expectedEnvironmentLockHash}', got '${receipt.environment_lock_hash}'`,
    );
  }
  if (opts.requireOleanHash && !receipt.target_olean_sha256) {
    errors.push('target_olean_sha256 is required before Stage D freeze');
  }

  if (receipt.stage_a_automated_preflight) {
    if (receipt.stage_a_automated_preflight.status !== 'pass') {
      errors.push(`stage_a_automated_preflight.status is '${receipt.stage_a_automated_preflight.status}', expected 'pass'`);
    }
    if (receipt.stage_a_automated_preflight.disallowed_tokens_found.length > 0) {
      errors.push(
        `stage_a_automated_preflight recorded disallowed tokens: ${receipt.stage_a_automated_preflight.disallowed_tokens_found.join(', ')}`,
      );
    }
  }

  // Validate all 5 top-level checklist sections
  for (const [section, value] of Object.entries(receipt.checklist_results)) {
    if (!isPassingValue(value, false)) {
      errors.push(`checklist_results.${section} must pass (got '${value}')`);
    }
  }

  // Validate all 18 checklist points when present or required
  const customDefCount =
    opts.customDefinitionsCount ?? receipt.stage_a_automated_preflight?.custom_definitions_count ?? 0;

  if (opts.require18PointDetail && !receipt.checklist_18_point_detail) {
    errors.push('checklist_18_point_detail is required');
  } else if (receipt.checklist_18_point_detail) {
    for (const key of CHECKLIST_18_KEYS) {
      const value = receipt.checklist_18_point_detail[key];
      const allowNa =
        key === '05_nat_truncated_subtraction' ||
        (key === '15_positive_negative_sanity_examples' && customDefCount === 0);
      if (
        key === '18_immutable_audit_receipt' &&
        opts.allowPendingItem18 &&
        value.toLowerCase().startsWith('pending')
      ) {
        continue;
      }
      if (!isPassingValue(value, allowNa)) {
        errors.push(`checklist_18_point_detail.${key} did not pass (got '${value}')`);
      }
    }
  }

  // If custom definitions exist, require >= 2 sanity examples (positive & negative per item 15)
  if (customDefCount > 0 && receipt.sanity_example_decls.length < 2) {
    errors.push(
      `Custom definitions (${customDefCount}) require >= 2 compiling sanity_example_decls (positive & negative)`,
    );
  }

  // Stage B: >= 2 distinct model families and unanimous 'faithful' verdict
  const distinctFamilies = Array.from(
    new Set(receipt.blind_auditors.map((b) => b.model_family.trim().toLowerCase())),
  );
  if (distinctFamilies.length < 2) {
    errors.push(
      `Stage B requires >= 2 distinct blind auditor model families; found [${distinctFamilies.join(', ')}]`,
    );
  }
  const nonFaithful = receipt.blind_auditors.filter((b) => b.verdict !== 'faithful');
  if (nonFaithful.length > 0) {
    errors.push(
      `Stage B blind auditors did not reach unanimous 'faithful' consensus: ${nonFaithful
        .map((b) => `${b.model_family}=${b.verdict}`)
        .join(', ')}`,
    );
  }

  // Stage C human sign-off policy (Doc 05 §2.1):
  // Mandatory for top-level Conjecture nodes, any node introducing custom definitions,
  // or whenever receipt.human_signoff.required is true / previously disputed.
  const requiresHumanSignoff =
    receipt.human_signoff.required ||
    opts.targetNodeType === 'Conjecture' ||
    customDefCount > 0 ||
    receipt.status === 'disputed';

  if (requiresHumanSignoff) {
    if (!receipt.human_signoff.operator_id) {
      errors.push('Stage C human sign-off required: human_signoff.operator_id is missing');
    }
    if (!receipt.human_signoff.signed_at) {
      errors.push('Stage C human sign-off required: human_signoff.signed_at is missing');
    }
  } else if (!receipt.human_signoff.operator_id) {
    warnings.push('Pure-Mathlib helper lemma unblocked via Stage A+B agreement without mandatory Stage C sign-off');
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    distinctModelFamilies: distinctFamilies,
    requiresHumanSignoff,
  };
}
