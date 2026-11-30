// src/audit/stageA.ts
// Stage A — Automated Spec Preflight for FormalizationAudit (Doc 05 §2.1–2.2, E2-2).

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256Hex, nowIso } from '../db/sqlite.js';
import { stripLeanCommentsAndStrings } from '../preflight/leanTripwire.js';

export interface StageACheckOptions {
  /** Allow custom def/structure/inductive/abbrev declarations (forces mandatory Stage C human sign-off). */
  allowCustomDefinitions?: boolean;
  /** Optional expected environment lock hash to verify against env/lean-toolchain + env/lake-manifest.json. */
  envDir?: string;
  /** Optional witness file path to compile alongside the target when `runLean` is true. */
  witnessPath?: string;
  /** When true, invokes `lake env lean` to elaborate target & witness and compute target_olean_sha256. */
  runLean?: boolean;
  /** Injectable command runner for deterministic testing of Lean elaboration. */
  execCommand?: (
    cmd: string,
    args: string[],
    cwd: string,
  ) => { status: number | null; stdout: string; stderr: string };
}

export interface StageAResult {
  ok: boolean;
  checked_at: string;
  target_sha256: string;
  target_olean_sha256: string | null;
  target_declaration: string | null;
  custom_definitions: string[];
  custom_definitions_count: number;
  disallowed_tokens_found: string[];
  sorry_count: number;
  sorry_locations: string[];
  detected_traps: string[];
  requires_human_signoff: boolean;
  errors: string[];
  lean_elaboration?: {
    ran: boolean;
    ok: boolean;
    toolchain_version?: string;
    logs?: string;
  };
}

const STAGE_A_BANNED_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['admit', /\badmit\b/],
  ['axiom', /(?:^|\n)[ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped)\s+)*axiom\b/],
  ['unsafe', /\bunsafe\b/],
  ['partial', /(?:^|\n)[ \t]*(?:(?:private|protected)\s+)?partial\b/],
  ['implemented_by', /\bimplemented_by\b/],
  ['extern_attr', /@\[[^\]]*\bextern\b/],
  ['native_decide', /\bnative_decide\b/],
  ['bv_decide', /\bbv_decide\b/],
  ['open_private', /\bopen\s+private\b/],
  ['debug_option', /\bset_option\s+debug\./],
  ['elab_env_mutation', /\bLean\.Elab\.Command\b|\bmodifyEnv\b|\baddDecl\b/],
  ['notation_override', /(?:^|\n)[ \t]*(?:local|scoped)\s+(?:notation|infix|prefix|postfix|macro)\b/],
];

const CUSTOM_DEF_RX =
  /(?:^|\n)[ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|scoped|local)\s+)*(?:def|structure|inductive|abbrev|class)\s+([A-Za-z_][A-Za-z0-9_'.]*)/g;

const THEOREM_DECL_RX =
  /(?:^|\n)[ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected)\s+)*(?:theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_'.]*)/g;

const NAMESPACE_RX = /(?:^|\n)[ \t]*namespace\s+([A-Za-z_][A-Za-z0-9_'.]*)/;

function detectDomainTraps(cleaned: string): string[] {
  const traps: string[] = [];
  if (/:\s*(?:ℕ|Nat)\b/.test(cleaned) && /\s-\s/.test(cleaned)) {
    traps.push('nat_truncated_subtraction: Verify natural-number subtraction cannot underflow to 0.');
  }
  if (/\bFinset\.range\b|\bFin\b|\bIcc\s+0\b|\bIco\s+0\b/.test(cleaned)) {
    traps.push('zero_origin_indexing: Confirm 0-based indexing / boundary terms match intended math statement.');
  }
  if (/\/|⁻¹|\bReal\.log\b|\bNat\.sqrt\b|\bFinset\.sup'\b|\bsInf\b|\bsSup\b|\btsum\b|\^\s*\(/.test(cleaned)) {
    traps.push('total_function_junk_values: Check Mathlib total-function conventions (x/0=0, 0^0=1, Real.log 0=0, etc.).');
  }
  if (/↑|\bNat\.cast\b|\bInt\.cast\b|\bReal\.ofRat\b|\(\s*[^:()]+:\s*[ℝℂℤℚ]\s*\)/.test(cleaned)) {
    traps.push('coercions_and_casts: Inspect explicit coercions (pp.coercions true) for unintended cast order.');
  }
  return traps;
}

/**
 * Pure static Stage A preflight check on Lean 4 target statement source text.
 * Mirrors `scripts/check-stage-a-purity.mjs` and Doc 05 §2.1–2.2 while additionally
 * verifying that `sorry` never appears inside a custom definition body.
 */
export function runStageAStaticCheck(
  rawSource: string,
  opts: { allowCustomDefinitions?: boolean } = {},
): StageAResult {
  const checkedAt = nowIso();
  const targetSha256 = sha256Hex(rawSource);
  const cleaned = stripLeanCommentsAndStrings(rawSource);
  const errors: string[] = [];
  const disallowed: string[] = [];

  for (const [name, rx] of STAGE_A_BANNED_PATTERNS) {
    if (rx.test(cleaned)) {
      disallowed.push(name);
      errors.push(`Disallowed token '${name}' found in target statement`);
    }
  }

  // Extract custom definitions and their positions
  const customDefs: Array<{ name: string; index: number }> = [];
  CUSTOM_DEF_RX.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CUSTOM_DEF_RX.exec(cleaned)) !== null) {
    customDefs.push({ name: m[1], index: m.index });
  }

  if (customDefs.length > 0 && !opts.allowCustomDefinitions) {
    errors.push(
      `Unexpected custom definitions [${customDefs.map((d) => d.name).join(', ')}] in pure-Mathlib target`,
    );
  }

  // Extract top-level theorem/lemma declarations
  const theorems: Array<{ name: string; index: number }> = [];
  THEOREM_DECL_RX.lastIndex = 0;
  while ((m = THEOREM_DECL_RX.exec(cleaned)) !== null) {
    theorems.push({ name: m[1], index: m.index });
  }

  const nsMatch = NAMESPACE_RX.exec(cleaned);
  const targetTheorem = theorems.length > 0 ? theorems[theorems.length - 1] : null;
  const targetDecl = targetTheorem
    ? nsMatch
      ? `${nsMatch[1]}.${targetTheorem.name}`
      : targetTheorem.name
    : null;

  if (!targetTheorem) {
    errors.push('Missing top-level theorem/lemma declaration');
  }

  // Check sorry occurrences: must be strictly 1 and strictly inside the target theorem body (after theorem header)
  const sorryIndices: number[] = [];
  const sorryRx = /\bsorry\b/g;
  while ((m = sorryRx.exec(cleaned)) !== null) {
    sorryIndices.push(m.index);
  }

  const sorryLocations: string[] = [];
  if (sorryIndices.length !== 1) {
    errors.push(`Expected exactly 1 target sorry, found ${sorryIndices.length}`);
  }

  // Ensure no sorry occurs before the target theorem (e.g. inside a custom definition!)
  if (targetTheorem) {
    for (const idx of sorryIndices) {
      if (idx < targetTheorem.index) {
        const line = cleaned.slice(0, idx).split('\n').length;
        errors.push(`Disallowed 'sorry' before target theorem (line ${line} — possible definition impurity)`);
        sorryLocations.push(`before_target_theorem:line_${line}`);
      } else {
        // Also ensure no custom def starts between targetTheorem and the sorry
        const interveningDef = customDefs.find((d) => d.index > targetTheorem.index && d.index < idx);
        if (interveningDef) {
          errors.push(`Disallowed 'sorry' inside definition '${interveningDef.name}'`);
          sorryLocations.push(`definition_${interveningDef.name}`);
        } else {
          sorryLocations.push('target_theorem_body_only');
        }
      }
    }
  }

  const detectedTraps = detectDomainTraps(cleaned);

  return {
    ok: errors.length === 0,
    checked_at: checkedAt,
    target_sha256: targetSha256,
    target_olean_sha256: null,
    target_declaration: targetDecl,
    custom_definitions: customDefs.map((d) => d.name),
    custom_definitions_count: customDefs.length,
    disallowed_tokens_found: disallowed,
    sorry_count: sorryIndices.length,
    sorry_locations: sorryLocations,
    detected_traps: detectedTraps,
    requires_human_signoff: customDefs.length > 0,
    errors,
  };
}

/**
 * Runs Stage A purity check on a target `.lean` file, optionally executing live Lean 4
 * elaboration (target `.olean` + non-vacuity witness `-DwarningAsError=true`).
 */
export function runStageAFileCheck(
  targetFilePath: string,
  opts: StageACheckOptions = {},
): StageAResult {
  const raw = fs.readFileSync(targetFilePath, 'utf8');
  const result = runStageAStaticCheck(raw, {
    allowCustomDefinitions: opts.allowCustomDefinitions,
  });

  if (!opts.runLean || !result.ok) {
    return result;
  }

  const envDir = opts.envDir ? path.resolve(opts.envDir) : path.resolve('env');
  const execCmd =
    opts.execCommand ??
    ((cmd, args, cwd) => {
      const proc = spawnSync(cmd, args, { cwd, encoding: 'utf8' });
      return { status: proc.status, stdout: proc.stdout ?? '', stderr: proc.stderr ?? '' };
    });

  const toolchainFile = path.join(envDir, 'lean-toolchain');
  const expectedToolchain = fs.existsSync(toolchainFile)
    ? fs.readFileSync(toolchainFile, 'utf8').trim()
    : '';

  const verProc = execCmd('lake', ['env', 'lean', '--version'], envDir);
  if (verProc.status !== 0) {
    result.ok = false;
    result.errors.push(`Lean toolchain check failed: ${(verProc.stderr || verProc.stdout).trim()}`);
    result.lean_elaboration = { ran: true, ok: false, logs: `${verProc.stdout}\n${verProc.stderr}`.trim() };
    return result;
  }

  const actualVer = verProc.stdout.match(/Lean \(version ([^, ]+)/)?.[1];
  const expectedVer = expectedToolchain ? expectedToolchain.split(':v').at(-1) : undefined;
  if (expectedVer && actualVer && actualVer !== expectedVer) {
    result.ok = false;
    result.errors.push(`Toolchain mismatch: expected ${expectedVer}, got ${actualVer}`);
    result.lean_elaboration = { ran: true, ok: false, toolchain_version: actualVer, logs: verProc.stdout.trim() };
    return result;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-stage-a-'));
  try {
    const tmpTarget = path.join(tmpDir, path.basename(targetFilePath));
    const tmpOlean = tmpTarget.replace(/\.lean$/, '.olean');
    fs.copyFileSync(targetFilePath, tmpTarget);

    const compileTarget = execCmd('lake', ['env', 'lean', `--root=${tmpDir}`, '-o', tmpOlean, tmpTarget], envDir);
    if (compileTarget.status !== 0) {
      result.ok = false;
      result.errors.push(`Target elaboration failed: ${(compileTarget.stderr || compileTarget.stdout).trim()}`);
      result.lean_elaboration = {
        ran: true,
        ok: false,
        toolchain_version: actualVer,
        logs: `${compileTarget.stdout}\n${compileTarget.stderr}`.trim(),
      };
      return result;
    }

    if (fs.existsSync(tmpOlean)) {
      result.target_olean_sha256 = sha256Hex(fs.readFileSync(tmpOlean));
    }

    if (opts.witnessPath) {
      const tmpWitness = path.join(tmpDir, path.basename(opts.witnessPath));
      fs.copyFileSync(opts.witnessPath, tmpWitness);
      const compileWitness = execCmd(
        'lake',
        ['env', 'lean', `--root=${tmpDir}`, '-DwarningAsError=true', tmpWitness],
        envDir,
      );
      if (compileWitness.status !== 0) {
        result.ok = false;
        result.errors.push(
          `Non-vacuity witness elaboration failed: ${(compileWitness.stderr || compileWitness.stdout).trim()}`,
        );
        result.lean_elaboration = {
          ran: true,
          ok: false,
          toolchain_version: actualVer,
          logs: `${compileWitness.stdout}\n${compileWitness.stderr}`.trim(),
        };
        return result;
      }
    }

    result.lean_elaboration = {
      ran: true,
      ok: true,
      toolchain_version: actualVer,
      logs: 'Target and witness elaborated cleanly.',
    };
    return result;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
