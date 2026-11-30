// src/packs/mathLean4.ts
// Flagship v1 Domain Pack: `math-lean4@v1` (Math Proofs Pack)
// Refactored exclusively onto the exact public Domain Pack SDK interface (`defineDomainPack`).
// Reference: docs/02-core-architecture-extensibility-spec.md §1, §2, §6

import path from 'node:path';
import { scanLeanStaticTripwire } from '../preflight/leanTripwire.js';
import { highlightLean4, renderLatexProse } from '../web/explorer/renderers.js';
import {
  defineDomainPack,
  sanitizeModuleIdentifier,
  type ParsedVerifierDiagnostic,
} from './sdk.js';

/**
 * Parses Lean 4 / Lake / Comparator verification logs into structured diagnostics
 * (file, line, column, error category, and tactic goal state context).
 */
export function parseLeanVerifierErrors(logs: string): ParsedVerifierDiagnostic[] {
  const diagnostics: ParsedVerifierDiagnostic[] = [];
  const lines = logs.split(/\r?\n/);
  const diagRx = /^([^:\s][^:]*\.lean):(\d+):(\d+):\s*(error|warning|info):\s*(.+)$/;
  const tripwireRx = /^REJECTED\s+\[([^\]]+)\]:\s*(.+)$/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const m = diagRx.exec(line);
    if (m) {
      diagnostics.push({
        file: m[1],
        line: Number(m[2]),
        column: Number(m[3]),
        severity: m[4] as 'error' | 'warning' | 'info',
        message: m[5].trim(),
      });
      continue;
    }
    const tm = tripwireRx.exec(line);
    if (tm) {
      diagnostics.push({
        severity: 'error',
        code: tm[1],
        message: tm[2].trim(),
      });
    }
  }
  return diagnostics;
}

export const mathLean4Pack = defineDomainPack({
  manifest: {
    sdk_version: '1.0',
    id: 'math-lean4@v1',
    name: 'Lean 4 Formal Mathematics Pack',
    version: '1.0.0',
    vertical: 'mathematics',
    description:
      'Flagship v1 Domain Pack for formally verified mathematics in Lean 4 + Mathlib using Mode 2B Comparator kernel replay and zero-sorry static tripwires.',
    file_extensions: ['.lean'],
    node_types: [
      {
        type: 'Conjecture',
        description: 'Top-level human mathematical statement + formal Lean 4 target.',
        default_artifact_type: 'lemma',
        requires_verified_parent_types: ['FormalizationAudit'],
        badge_color: '#8b5cf6',
      },
      {
        type: 'FormalizationAudit',
        description: 'Gated 4-stage audit verifying the Lean 4 statement faithfully matches the intended human mathematics.',
        default_artifact_type: 'literature_check',
        requires_verified_parent_types: [],
        badge_color: '#f59e0b',
      },
      {
        type: 'LiteratureCheck',
        description: 'Deduplication node verifying whether the statement already exists in Mathlib or prior papers.',
        default_artifact_type: 'literature_check',
        requires_verified_parent_types: [],
        badge_color: '#06b6d4',
      },
      {
        type: 'Lemma',
        description: 'Modular proof subgoal compiling cleanly against pinned Mathlib with {propext, Classical.choice, Quot.sound}.',
        default_artifact_type: 'lemma',
        requires_verified_parent_types: ['FormalizationAudit'],
        badge_color: '#10b981',
      },
      {
        type: 'Counterexample',
        description: 'Executable Python/SAT/SMT script falsifying a conjecture or sub-hypothesis.',
        default_artifact_type: 'script',
        requires_verified_parent_types: [],
        badge_color: '#ef4444',
      },
      {
        type: 'Exposition',
        description: 'Human-readable LaTeX proof synthesized from verified Lean 4 proof terms.',
        default_artifact_type: 'solution',
        requires_verified_parent_types: [],
        badge_color: '#6366f1',
      },
    ],
    verifier: {
      type: 'oci_container',
      default_image: 'caisson/verifier-math-lean4:v1',
      deterministic: true,
      default_timeout_seconds: 120,
      default_require_precheck: false,
      default_merge_target: 'node_dir',
      default_environment_version: 'lean4:v4.33.1@mathlib:0df444a',
      protected_paths: ['spec/target_statements/', 'env/environment-lock.json'],
      verifier_dir: 'verifiers/math-lean4',
      allowed_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
    },
    bounty_eligible: true,
    precheck_command: 'caisson-lean precheck',
    tags: ['lean4', 'mathlib', 'formal-math', 'comparator', 'mode-2b'],
  },

  scanStaticTripwire(_filePath, content, envLockCfg = {}) {
    const scan = scanLeanStaticTripwire(content, {
      allowNativeDecide: Boolean(envLockCfg.allow_native_decide),
      allowBvDecide: Boolean(envLockCfg.allow_bv_decide),
    });
    if (!scan.ok) {
      return {
        ok: false,
        rule: scan.rule,
        line: scan.line,
        message: scan.message,
        severity: 'reward_hack',
      };
    }
    return { ok: true };
  },

  formatMountedDependency(input) {
    const safeDir = sanitizeModuleIdentifier(input.artifact_id);
    const fileName = path.posix.basename(input.payload_path);
    return {
      safe_dir: safeDir,
      file_name: fileName,
      mounted_path: `${safeDir}/${fileName}`,
      module_name: `CaissonDeps.${safeDir}`,
    };
  },

  parseVerifierErrors: parseLeanVerifierErrors,

  renderCodeHtml(source) {
    return highlightLean4(source);
  },

  renderProseHtml(text) {
    return renderLatexProse(text);
  },
});
