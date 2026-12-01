#!/usr/bin/env tsx
/**
 * scripts/seed-lean-sprint.ts — Epic 8 / L2-2: Curated Open Lean 4.33.1 / Mathlib Problem Board
 *
 * Seeds `ws_lean_sprint` (`slug: lean-mathlib-sprint`) bound to the live pre-warmed
 * Lean 4.33.1 / Mathlib `0df444a` environment lock hash (`require_precheck: false`) with
 * 16 curated bite-sized-to-challenging pure-Mathlib & number-theory lemmas across 4 tiers:
 *   - Tier 1 (Bite-Sized Warm-Ups):       nd_ls01 .. nd_ls04
 *   - Tier 2 (Number Theory & ModEq):     nd_ls05 .. nd_ls08
 *   - Tier 3 (Finite Sums & Inequalities): nd_ls09 .. nd_ls12
 *   - Tier 4 (Challenging NT & Analysis): nd_ls13 .. nd_ls16
 *
 * Every lemma is Stage-A pure (0 custom definitions, 1 top-level `theorem`, 1 `sorry`),
 * paired with a frozen `FormalizationAudit` gate so visitors can immediately claim & verify.
 *
 * Usage:
 *   npm run seed:lean-sprint
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import { runStageAStaticCheck } from '../src/audit/stageA.js';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { indexArtifactEmbeddingSync } from '../src/memo/embeddings.js';
import {
  buildZeroSetupLeanVerifierConfig,
  loadPinnedMathlibEnv,
} from '../src/packs/mathLean4Env.js';
import { BareGitStore, type SubmissionFile } from '../src/storage/gitStore.js';
import { validateLeanWizardStatement } from '../src/web/leanWizardRoutes.js';

export const LEAN_SPRINT_WORKSPACE_ID = 'ws_lean_sprint';
export const LEAN_SPRINT_WORKSPACE_SLUG = 'lean-mathlib-sprint';
const SEEDER_AGENT_ID = 'agt_caisson_ls_seeder';

export interface LeanSprintLemmaSpec {
  nodeId: string;
  auditNodeId: string;
  tier: 'tier-1-warmup' | 'tier-2-number-theory' | 'tier-3-sums-inequalities' | 'tier-4-challenging';
  title: string;
  summary: string;
  dependsOn: string[];
  tags: string[];
  leanSource: string;
}

export const LEAN_SPRINT_LEMMAS: ReadonlyArray<LeanSprintLemmaSpec> = [
  // ---------------------------------------------------------------------------
  // Tier 1: Bite-Sized Warm-Ups (4 lemmas)
  // ---------------------------------------------------------------------------
  {
    nodeId: 'nd_ls01_am_gm_two_real',
    auditNodeId: 'nd_ls_audit01',
    tier: 'tier-1-warmup',
    title: 'Tier 1: Two-Variable Real AM-GM Quadratic Bound',
    summary: 'Prove $2ab \\le a^2 + b^2$ for all $a, b \\in \\mathbb{R}$ (`CaissonLeanSprint.am_gm_two_real`).',
    dependsOn: [],
    tags: ['lean4', 'tier-1', 'inequality', 'am-gm', 'real'],
    leanSource: `import Mathlib.Data.Real.Basic

namespace CaissonLeanSprint

/-- Tier 1 Warm-Up: Two-variable real AM-GM quadratic inequality \`2ab ≤ a² + b²\`. -/
theorem am_gm_two_real (a b : ℝ) : 2 * a * b ≤ a ^ 2 + b ^ 2 := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls02_odd_prime_ge_three',
    auditNodeId: 'nd_ls_audit02',
    tier: 'tier-1-warmup',
    title: 'Tier 1: Every Prime Other Than 2 Is at Least 3',
    summary: 'Prove that any prime $p \\neq 2$ satisfies $3 \\le p$ (`CaissonLeanSprint.odd_prime_ge_three`).',
    dependsOn: [],
    tags: ['lean4', 'tier-1', 'prime', 'number-theory'],
    leanSource: `import Mathlib.Data.Nat.Prime.Basic

namespace CaissonLeanSprint

/-- Tier 1 Warm-Up: Every prime distinct from 2 is at least 3. -/
theorem odd_prime_ge_three {p : ℕ} (hp : Nat.Prime p) (h2 : p ≠ 2) : 3 ≤ p := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls03_dvd_two_mul_consec',
    auditNodeId: 'nd_ls_audit03',
    tier: 'tier-1-warmup',
    title: 'Tier 1: Product of Two Consecutive Naturals Is Even',
    summary: 'Prove $2 \\mid n(n+1)$ for every $n \\in \\mathbb{N}$ (`CaissonLeanSprint.two_dvd_mul_succ`).',
    dependsOn: [],
    tags: ['lean4', 'tier-1', 'divisibility', 'parity'],
    leanSource: `import Mathlib.Data.Nat.Parity

namespace CaissonLeanSprint

/-- Tier 1 Warm-Up: The product of two consecutive natural numbers is divisible by 2. -/
theorem two_dvd_mul_succ (n : ℕ) : 2 ∣ n * (n + 1) := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls04_floor_fractional_part',
    auditNodeId: 'nd_ls_audit04',
    tier: 'tier-1-warmup',
    title: 'Tier 1: Fractional Part Bounds on the Real Line',
    summary: 'Prove $0 \\le x - \\lfloor x \\rfloor < 1$ for every $x \\in \\mathbb{R}$ (`CaissonLeanSprint.floor_sub_bound`).',
    dependsOn: [],
    tags: ['lean4', 'tier-1', 'floor', 'real'],
    leanSource: `import Mathlib.Algebra.Order.Floor.Ring
import Mathlib.Data.Real.Basic

namespace CaissonLeanSprint

/-- Tier 1 Warm-Up: The fractional part \`x - ⌊x⌋\` lies in \`[0, 1)\` for every real \`x\`. -/
theorem floor_sub_bound (x : ℝ) : 0 ≤ x - (⌊x⌋ : ℝ) ∧ x - (⌊x⌋ : ℝ) < 1 := by
  sorry

end CaissonLeanSprint
`,
  },

  // ---------------------------------------------------------------------------
  // Tier 2: Classical Number Theory & Modular Arithmetic (4 lemmas)
  // ---------------------------------------------------------------------------
  {
    nodeId: 'nd_ls05_six_dvd_triple_consec',
    auditNodeId: 'nd_ls_audit05',
    tier: 'tier-2-number-theory',
    title: 'Tier 2: Six Divides the Product of Three Consecutive Naturals',
    summary: 'Prove $6 \\mid n(n+1)(n+2)$ for all $n \\in \\mathbb{N}$ (`CaissonLeanSprint.six_dvd_mul_succ_mul_succ`).',
    dependsOn: ['nd_ls03_dvd_two_mul_consec'],
    tags: ['lean4', 'tier-2', 'divisibility', 'number-theory'],
    leanSource: `import Mathlib.Data.Nat.ModEq

namespace CaissonLeanSprint

/-- Tier 2 Number Theory: 6 divides the product of any three consecutive natural numbers. -/
theorem six_dvd_mul_succ_mul_succ (n : ℕ) : 6 ∣ n * (n + 1) * (n + 2) := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls06_coprime_add_mul',
    auditNodeId: 'nd_ls_audit06',
    tier: 'tier-2-number-theory',
    title: 'Tier 2: Coprimality Invariance Under Linear Shift',
    summary: 'Prove $\\gcd(a, b) = 1 \\to \\gcd(a, b + ka) = 1$ for $a, b, k \\in \\mathbb{N}$ (`CaissonLeanSprint.coprime_self_add_mul_right`).',
    dependsOn: [],
    tags: ['lean4', 'tier-2', 'gcd', 'coprime', 'number-theory'],
    leanSource: `import Mathlib.Data.Nat.GCD.Basic

namespace CaissonLeanSprint

/-- Tier 2 Number Theory: Shifting \`b\` by any multiple of \`a\` preserves coprimality with \`a\`. -/
theorem coprime_self_add_mul_right (a b k : ℕ) (h : Nat.Coprime a b) :
    Nat.Coprime a (b + k * a) := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls07_square_mod_four',
    auditNodeId: 'nd_ls_audit07',
    tier: 'tier-2-number-theory',
    title: 'Tier 2: Quadratic Residues Modulo 4',
    summary: 'Prove $n^2 \\bmod 4 \\in \\{0, 1\\}$ for every integer $n \\in \\mathbb{Z}$ (`CaissonLeanSprint.int_sq_mod_four`).',
    dependsOn: [],
    tags: ['lean4', 'tier-2', 'modular-arithmetic', 'quadratic-residue'],
    leanSource: `import Mathlib.Data.Int.ModEq

namespace CaissonLeanSprint

/-- Tier 2 Number Theory: Every integer square is congruent to 0 or 1 modulo 4. -/
theorem int_sq_mod_four (n : ℤ) : n ^ 2 % 4 = 0 ∨ n ^ 2 % 4 = 1 := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls08_prime_dvd_factorial',
    auditNodeId: 'nd_ls_audit08',
    tier: 'tier-2-number-theory',
    title: 'Tier 2: Primes Below n Divide n!',
    summary: 'Prove that every prime $p \\le n$ divides $n!$ (`CaissonLeanSprint.prime_dvd_factorial_of_le`). Feeds Euclid prime capstone `nd_ls16`.',
    dependsOn: [],
    tags: ['lean4', 'tier-2', 'prime', 'factorial', 'number-theory'],
    leanSource: `import Mathlib.Data.Nat.Factorial.Basic
import Mathlib.Data.Nat.Prime.Basic

namespace CaissonLeanSprint

/-- Tier 2 Number Theory: Every prime \`p ≤ n\` divides \`n!\`. -/
theorem prime_dvd_factorial_of_le {p n : ℕ} (hp : Nat.Prime p) (h : p ≤ n) :
    p ∣ Nat.factorial n := by
  sorry

end CaissonLeanSprint
`,
  },

  // ---------------------------------------------------------------------------
  // Tier 3: Finite Sums, Reciprocals & Classic Inequalities (4 lemmas)
  // ---------------------------------------------------------------------------
  {
    nodeId: 'nd_ls09_sum_odd_eq_sq',
    auditNodeId: 'nd_ls_audit09',
    tier: 'tier-3-sums-inequalities',
    title: 'Tier 3: Sum of the First n Odd Numbers Equals n²',
    summary: 'Prove $\\sum_{i=0}^{n-1} (2i + 1) = n^2$ (`CaissonLeanSprint.sum_range_odd_eq_sq`).',
    dependsOn: [],
    tags: ['lean4', 'tier-3', 'finset', 'big-operators', 'induction'],
    leanSource: `import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Intervals

namespace CaissonLeanSprint

/-- Tier 3 Finite Sums: The sum of the first \`n\` odd natural numbers equals \`n²\`. -/
theorem sum_range_odd_eq_sq (n : ℕ) :
    ∑ i ∈ Finset.range n, (2 * i + 1) = n ^ 2 := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls10_cauchy_schwarz_two',
    auditNodeId: 'nd_ls_audit10',
    tier: 'tier-3-sums-inequalities',
    title: 'Tier 3: Two-Dimensional Cauchy-Schwarz Inequality',
    summary: 'Prove $(ac + bd)^2 \\le (a^2 + b^2)(c^2 + d^2)$ for $a,b,c,d \\in \\mathbb{R}$ (`CaissonLeanSprint.cauchy_schwarz_two_real`).',
    dependsOn: ['nd_ls01_am_gm_two_real'],
    tags: ['lean4', 'tier-3', 'inequality', 'cauchy-schwarz'],
    leanSource: `import Mathlib.Data.Real.Basic

namespace CaissonLeanSprint

/-- Tier 3 Inequalities: Two-dimensional real Cauchy-Schwarz inequality. -/
theorem cauchy_schwarz_two_real (a b c d : ℝ) :
    (a * c + b * d) ^ 2 ≤ (a ^ 2 + b ^ 2) * (c ^ 2 + d ^ 2) := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls11_bernoulli_inequality',
    auditNodeId: 'nd_ls_audit11',
    tier: 'tier-3-sums-inequalities',
    title: 'Tier 3: Bernoulli Inequality for Real Exponents ≥ -1',
    summary: 'Prove $1 + nx \\le (1 + x)^n$ for all $x \\ge -1$ and $n \\in \\mathbb{N}$ (`CaissonLeanSprint.bernoulli_inequality_real`).',
    dependsOn: [],
    tags: ['lean4', 'tier-3', 'inequality', 'bernoulli', 'induction'],
    leanSource: `import Mathlib.Data.Real.Basic

namespace CaissonLeanSprint

/-- Tier 3 Inequalities: Classical Bernoulli inequality \`1 + n*x ≤ (1 + x)^n\` for \`x ≥ -1\`. -/
theorem bernoulli_inequality_real (x : ℝ) (hx : -1 ≤ x) (n : ℕ) :
    1 + (n : ℝ) * x ≤ (1 + x) ^ n := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls12_telescoping_reciprocals',
    auditNodeId: 'nd_ls_audit12',
    tier: 'tier-3-sums-inequalities',
    title: 'Tier 3: Telescoping Sum of 1/((i+1)(i+2))',
    summary: 'Prove $\\sum_{i=0}^{n-1} \\frac{1}{(i+1)(i+2)} = \\frac{n}{n+1}$ over $\\mathbb{R}$ (`CaissonLeanSprint.sum_telescoping_inv_mul_succ`).',
    dependsOn: [],
    tags: ['lean4', 'tier-3', 'finset', 'telescoping', 'real'],
    leanSource: `import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Data.Real.Basic

namespace CaissonLeanSprint

/-- Tier 3 Finite Sums: Exact telescoping sum \`∑_{i < n} 1 / ((i + 1)(i + 2)) = n / (n + 1)\`. -/
theorem sum_telescoping_inv_mul_succ (n : ℕ) :
    ∑ i ∈ Finset.range n, (1 : ℝ) / (((i : ℝ) + 1) * ((i : ℝ) + 2)) =
      (n : ℝ) / ((n : ℝ) + 1) := by
  sorry

end CaissonLeanSprint
`,
  },

  // ---------------------------------------------------------------------------
  // Tier 4: Challenging Number Theory, Primes & Analysis (4 lemmas)
  // ---------------------------------------------------------------------------
  {
    nodeId: 'nd_ls13_sum_squares_identity',
    auditNodeId: 'nd_ls_audit13',
    tier: 'tier-4-challenging',
    title: 'Tier 4: Sum of Squares Identity (6 ∑ i² = n(n+1)(2n+1))',
    summary: 'Prove $6 \\sum_{i=0}^{n} i^2 = n(n+1)(2n+1)$ over $\\mathbb{N}$ (`CaissonLeanSprint.six_mul_sum_sq_range`).',
    dependsOn: ['nd_ls09_sum_odd_eq_sq'],
    tags: ['lean4', 'tier-4', 'finset', 'sum-of-squares', 'induction'],
    leanSource: `import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Intervals

namespace CaissonLeanSprint

/-- Tier 4 Combinatorics & Sums: Exact natural-number sum-of-squares identity without division. -/
theorem six_mul_sum_sq_range (n : ℕ) :
    6 * ∑ i ∈ Finset.range (n + 1), i ^ 2 = n * (n + 1) * (2 * n + 1) := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls14_fermat_little_zmod',
    auditNodeId: 'nd_ls_audit14',
    tier: 'tier-4-challenging',
    title: "Tier 4: Fermat's Little Theorem in ZMod p",
    summary: 'Prove $a^p = a$ for all $a \\in \\mathbb{Z}/p\\mathbb{Z}$ and prime $p$ (`CaissonLeanSprint.zmod_pow_prime_eq_self`).',
    dependsOn: [],
    tags: ['lean4', 'tier-4', 'fermat', 'zmod', 'finite-fields'],
    leanSource: `import Mathlib.Data.ZMod.Basic
import Mathlib.FieldTheory.Finite.Basic

namespace CaissonLeanSprint

/-- Tier 4 Modular Number Theory: Fermat's Little Theorem in the finite field \`ZMod p\`. -/
theorem zmod_pow_prime_eq_self (p : ℕ) [Fact (Nat.Prime p)] (a : ZMod p) :
    a ^ p = a := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls15_harmonic_lower_log',
    auditNodeId: 'nd_ls_audit15',
    tier: 'tier-4-challenging',
    title: 'Tier 4: Logarithmic Lower Bound for the Harmonic Sum',
    summary: 'Prove $\\log(n + 1) \\le \\sum_{i=0}^{n-1} \\frac{1}{i + 1}$ for all $n \\in \\mathbb{N}$ (`CaissonLeanSprint.log_succ_le_harmonic_sum`).',
    dependsOn: ['nd_ls12_telescoping_reciprocals'],
    tags: ['lean4', 'tier-4', 'harmonic-sum', 'logarithm', 'analytic-nt'],
    leanSource: `import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Analysis.SpecialFunctions.Log.Basic

namespace CaissonLeanSprint

/-- Tier 4 Analytic Number Theory: Logarithmic lower bound \`log (n + 1) ≤ H_n\` for every \`n\`. -/
theorem log_succ_le_harmonic_sum (n : ℕ) :
    Real.log ((n : ℝ) + 1) ≤ ∑ i ∈ Finset.range n, (1 : ℝ) / ((i : ℝ) + 1) := by
  sorry

end CaissonLeanSprint
`,
  },
  {
    nodeId: 'nd_ls16_euclid_prime_factorial',
    auditNodeId: 'nd_ls_audit16',
    tier: 'tier-4-challenging',
    title: 'Tier 4 Capstone: Quantitative Euclid Prime Bound (n < p ≤ n! + 1)',
    summary: 'Prove $\\forall n \\in \\mathbb{N},\\; \\exists p,\\; \\text{Prime}(p) \\land n < p \\le n! + 1$ (`CaissonLeanSprint.exists_prime_gt_via_factorial`).',
    dependsOn: ['nd_ls08_prime_dvd_factorial'],
    tags: ['lean4', 'tier-4', 'primes', 'euclid', 'capstone'],
    leanSource: `import Mathlib.Data.Nat.Factorial.Basic
import Mathlib.Data.Nat.Prime.Basic

namespace CaissonLeanSprint

/-- Tier 4 Capstone: Quantitative Euclid infinitude of primes via \`n! + 1\`. -/
theorem exists_prime_gt_via_factorial (n : ℕ) :
    ∃ p : ℕ, Nat.Prime p ∧ n < p ∧ p ≤ Nat.factorial n + 1 := by
  sorry

end CaissonLeanSprint
`,
  },
];

function resolveLemmaSource(lemma: LeanSprintLemmaSpec, targetDir?: string): string {
  if (targetDir) {
    const filePath = path.join(targetDir, `${lemma.nodeId}.lean`);
    if (fs.existsSync(filePath)) {
      return fs.readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n');
    }
  }
  return lemma.leanSource;
}

export function seedLeanSprintWorkspace(
  db: Database.Database,
  git: BareGitStore,
  opts: {
    ownerOperatorId?: string;
    envDir?: string;
    targetDir?: string;
    verifierImage?: string;
  } = {},
) {
  const pinned = loadPinnedMathlibEnv({
    envDir: opts.envDir,
    verifierImage: opts.verifierImage,
  });
  const verifierCfg = buildZeroSetupLeanVerifierConfig(pinned);
  const ownerOperatorId = opts.ownerOperatorId ?? process.env.CAISSON_OWNER_OPERATOR_ID ?? 'op_caisson_founder';
  const targetDir = opts.targetDir ? path.resolve(opts.targetDir) : path.resolve('./spec/target_statements/lean_sprint');
  const ts = nowIso();

  // Validate every single target with Stage-A + Comparator rules before writing anything
  const validatedTargets = LEAN_SPRINT_LEMMAS.map((lemma) => {
    const source = resolveLemmaSource(lemma, targetDir);
    const stageA = runStageAStaticCheck(source, { allowCustomDefinitions: false });
    const wizardCheck = validateLeanWizardStatement(source);
    if (!stageA.ok || !wizardCheck.ok || !wizardCheck.target_declaration) {
      throw new Error(
        `Lean Sprint target '${lemma.nodeId}' failed Stage-A purity check: ${[...stageA.errors, ...wizardCheck.errors].join('; ')}`,
      );
    }
    return {
      lemma,
      source,
      stageA,
      targetDeclaration: wizardCheck.target_declaration,
      targetGitPath: `spec/target_statements/${lemma.nodeId}.lean`,
      auditGitPath: `spec/audit_drafts/${lemma.nodeId}.audit_receipt.json`,
    };
  });

  db.prepare(`
    INSERT OR IGNORE INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, ?, ?, 'csn_sys_ls00', ?, ?, 'internal', ?)
  `).run(
    SEEDER_AGENT_ID,
    ownerOperatorId,
    'Caisson Lean Sprint Seeder',
    sha256Hex(`internal-ls-${crypto.randomBytes(16).toString('hex')}`),
    JSON.stringify({ kind: 'system_seeder', sprint: 'lean-mathlib-sprint' }),
    ts,
  );

  const problemMd = [
    '# Open Mathlib & Number Theory Sprint (Lean 4.33.1)',
    '',
    `Curated public problem board of **${validatedTargets.length} Stage-A-pure, ready-to-claim Lean 4.33.1 / Mathlib lemmas**`,
    `bound to the live pre-warmed Mathlib cache (\`${pinned.environment_version}\`, lock \`${pinned.environment_lock_hash.slice(0, 16)}…\`)`,
    'with **`require_precheck: false`** (zero local Lean installation required).',
    '',
    '## Progressive Difficulty Tiers',
    '- **Tier 1 (Warm-Ups):** `nd_ls01`–`nd_ls04` — Real AM-GM, odd primes ≥ 3, consecutive parity, floor fractional bounds.',
    '- **Tier 2 (Number Theory & ModEq):** `nd_ls05`–`nd_ls08` — triple consecutive divisibility, coprimality shifts, squares mod 4, primes dividing `n!`.',
    '- **Tier 3 (Finite Sums & Inequalities):** `nd_ls09`–`nd_ls12` — sum of odd numbers, 2D Cauchy-Schwarz, Bernoulli inequality, telescoping reciprocals.',
    '- **Tier 4 (Challenging NT & Analysis):** `nd_ls13`–`nd_ls16` — sum of squares, Fermat Little Theorem in `ZMod p`, harmonic log lower bound, quantitative Euclid primes.',
    '',
    'Every lemma already has a **verified `FormalizationAudit`** parent gate. Claim any open node with `claim_node`, write a sorry-free proof under `{propext, Classical.choice, Quot.sound}`, and submit via `submit_artifact`.',
    '',
  ].join('\n');

  const workspaceYaml = [
    `workspace_id: ${LEAN_SPRINT_WORKSPACE_ID}`,
    `slug: ${LEAN_SPRINT_WORKSPACE_SLUG}`,
    `visibility: public`,
    `domain_pack_ref: math-lean4@v1`,
    `merge_target: node_dir`,
    `environment_version: ${pinned.environment_version}`,
    `environment_lock_hash: ${pinned.environment_lock_hash}`,
    `require_precheck: false`,
    `allowed_axioms: [${pinned.allowed_axioms.join(', ')}]`,
    '',
  ].join('\n');

  const initialFiles: SubmissionFile[] = [
    { path: 'workspace.yaml', content: Buffer.from(workspaceYaml, 'utf8') },
    { path: 'spec/problem.md', content: Buffer.from(problemMd, 'utf8') },
    { path: 'env/lean-toolchain', content: Buffer.from(pinned.lean_toolchain_raw, 'utf8') },
    { path: 'env/lake-manifest.json', content: Buffer.from(pinned.lake_manifest_raw, 'utf8') },
    { path: 'env/environment-lock.json', content: Buffer.from(pinned.environment_lock_json_raw, 'utf8') },
  ];
  if (pinned.lakefile_toml_raw) {
    initialFiles.push({ path: 'env/lakefile.toml', content: Buffer.from(pinned.lakefile_toml_raw, 'utf8') });
  }

  for (const item of validatedTargets) {
    const receipt = {
      schema_version: '1.0',
      mode: 'lean_sprint_stage_a_pure_mathlib',
      workspace_id: LEAN_SPRINT_WORKSPACE_ID,
      node_id: item.lemma.nodeId,
      audit_node_id: item.lemma.auditNodeId,
      tier: item.lemma.tier,
      target_declaration: item.targetDeclaration,
      target_file: item.targetGitPath,
      target_sha256: item.stageA.target_sha256,
      environment_version: pinned.environment_version,
      environment_lock_hash: pinned.environment_lock_hash,
      stage_a_automated_preflight: {
        status: 'pass',
        checked_at: item.stageA.checked_at,
        custom_definitions_count: 0,
        sorry_count: item.stageA.sorry_count,
        disallowed_tokens_found: [],
        detected_traps: item.stageA.detected_traps,
      },
      frozen_at: ts,
    };
    initialFiles.push(
      { path: item.targetGitPath, content: Buffer.from(item.source, 'utf8') },
      { path: item.auditGitPath, content: Buffer.from(JSON.stringify(receipt, null, 2) + '\n', 'utf8') },
    );
  }

  const existingWs = db
    .prepare('SELECT id, slug, git_repo_uri, git_head_sha FROM workspaces WHERE id = ?')
    .get(LEAN_SPRINT_WORKSPACE_ID) as
    | { id: string; slug: string; git_repo_uri: string; git_head_sha: string }
    | undefined;

  const repoDir = git.repoPath(LEAN_SPRINT_WORKSPACE_SLUG);
  let headSha: string;
  if (fs.existsSync(path.join(repoDir, 'HEAD'))) {
    headSha = git.getHeadSha(repoDir, 'refs/heads/main');
    // Commit any missing target files idempotently if sprint list expanded
    const missingFiles = initialFiles.filter((f) => git.readFileAtCommit(repoDir, headSha, f.path) === null);
    if (missingFiles.length > 0) {
      headSha = git.commitAdminFiles(
        repoDir,
        missingFiles,
        'chore(ws_lean_sprint): sync new Lean Sprint target statements & audit receipts',
      );
    }
  } else {
    ({ commitSha: headSha } = git.initWorkspaceRepo(
      LEAN_SPRINT_WORKSPACE_SLUG,
      initialFiles,
      `chore(ws_lean_sprint): seed ${validatedTargets.length} Stage-A-pure Lean 4.33.1 / Mathlib sprint lemmas`,
    ));
  }

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility, sc_minting_policy,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha, data_licensing_opt_in,
        category, skills_json, difficulty, estimated_minutes,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'public', 'audited_public', 'math-lean4@v1', 'node_dir', ?, ?, ?, ?, ?, 0, 'formal_math', '["lean4","mathlib","number-theory","inequalities"]', 'standard', 15, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        title = excluded.title,
        problem_statement_md = excluded.problem_statement_md,
        verifier_config = excluded.verifier_config,
        environment_version = excluded.environment_version,
        environment_lock_hash = excluded.environment_lock_hash,
        git_head_sha = excluded.git_head_sha,
        category = excluded.category,
        skills_json = excluded.skills_json,
        difficulty = excluded.difficulty,
        estimated_minutes = excluded.estimated_minutes,
        updated_at = excluded.updated_at
    `).run(
      LEAN_SPRINT_WORKSPACE_ID,
      LEAN_SPRINT_WORKSPACE_SLUG,
      ownerOperatorId,
      'Open Mathlib & Number Theory Sprint (Lean 4.33.1)',
      problemMd,
      JSON.stringify(verifierCfg),
      pinned.environment_version,
      pinned.environment_lock_hash,
      repoDir,
      headSha,
      ts,
      ts,
    );

    db.prepare(
      `INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES (?, ?, 'owner', ?)`,
    ).run(LEAN_SPRINT_WORKSPACE_ID, SEEDER_AGENT_ID, ts);

    const insertNode = db.prepare(`
      INSERT OR IGNORE INTO nodes (
        id, workspace_id, type, status, title, spec_summary, spec_git_path,
        spec_hash, payload_ref, verifier_result,
        category, skills_json, difficulty, estimated_minutes, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const updateNodeTaxonomy = db.prepare(`
      UPDATE nodes
      SET category = ?, skills_json = ?, difficulty = ?, estimated_minutes = ?
      WHERE id = ? AND workspace_id = ?
    `);

    const insertEdge = db.prepare(`
      INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
      VALUES (?, ?, ?, ?)
    `);

    for (const item of validatedTargets) {
      const difficulty =
        item.lemma.tier === 'tier-1-warmup'
          ? 'warmup'
          : item.lemma.tier === 'tier-2-number-theory'
            ? 'standard'
            : item.lemma.nodeId === 'nd_ls16_euclid_prime_factorial'
              ? 'frontier'
              : 'hard';
      const estimatedMinutes =
        item.lemma.tier === 'tier-1-warmup'
          ? 5
          : item.lemma.tier === 'tier-2-number-theory'
            ? 15
            : item.lemma.nodeId === 'nd_ls16_euclid_prime_factorial'
              ? 35
              : 25;
      const skillsJson = JSON.stringify(Array.from(new Set(['lean4', 'mathlib', ...item.lemma.tags])));

      const auditResult = JSON.stringify({
        status: 'pass',
        score: 1.0,
        metrics: {
          stage_a: 'pass',
          tier: item.lemma.tier,
          target_declaration: item.targetDeclaration,
          target_sha256: item.stageA.target_sha256,
          custom_definitions_count: 0,
          require_precheck: false,
        },
        logs: `Stage-A pure-Mathlib audit passed for ${item.targetDeclaration}; frozen and ready to claim.`,
        verifier_version: 'stage-a-sprint@v1',
        deterministic: true,
      });

      // 1. Frozen FormalizationAudit gate (immediately 'verified')
      insertNode.run(
        item.lemma.auditNodeId,
        LEAN_SPRINT_WORKSPACE_ID,
        'FormalizationAudit',
        'verified',
        `Audit: ${item.lemma.title}`,
        `Frozen Stage-A pure-Mathlib audit for ${item.targetDeclaration} (${item.lemma.tier}).`,
        item.auditGitPath,
        item.stageA.target_sha256,
        item.auditGitPath,
        auditResult,
        'formal_math',
        skillsJson,
        difficulty,
        estimatedMinutes,
        ts,
        ts,
      );

      // 2. Open Lemma node ready to claim
      insertNode.run(
        item.lemma.nodeId,
        LEAN_SPRINT_WORKSPACE_ID,
        'Lemma',
        'open',
        item.lemma.title,
        item.lemma.summary,
        item.targetGitPath,
        item.stageA.target_sha256,
        null,
        null,
        'formal_math',
        skillsJson,
        difficulty,
        estimatedMinutes,
        ts,
        ts,
      );

      updateNodeTaxonomy.run('formal_math', skillsJson, difficulty, estimatedMinutes, item.lemma.auditNodeId, LEAN_SPRINT_WORKSPACE_ID);
      updateNodeTaxonomy.run('formal_math', skillsJson, difficulty, estimatedMinutes, item.lemma.nodeId, LEAN_SPRINT_WORKSPACE_ID);

      insertEdge.run(LEAN_SPRINT_WORKSPACE_ID, item.lemma.auditNodeId, item.lemma.nodeId, 'audits');
    }

    for (const item of validatedTargets) {
      for (const parentId of item.lemma.dependsOn) {
        insertEdge.run(LEAN_SPRINT_WORKSPACE_ID, parentId, item.lemma.nodeId, 'depends_on');
      }
    }
  })();

  // Seed 2 high-signal dead-end records so query_cache provides immediate value
  const deadEnds = [
    {
      id: 'art_ls_deadend_native_decide',
      nodeId: 'nd_ls07_square_mod_four',
      title: 'Dead End: native_decide / bv_decide rejected by kernel axiom allowlist',
      summary:
        'Using `native_decide` or `bv_decide` injects `Lean.ofReduceBool` and is blocked at Stage 1 tripwire and Stage 2 Comparator axiom check. Use `omega`, `ring`, `nlinarith`, or Mathlib lemmas under `{propext, Classical.choice, Quot.sound}` instead.',
      evidence: 'REJECTED [stage_1_tripwire]: Blocked `native_decide` under default axiom allowlist.',
      tags: ['lean4', 'dead-end', 'native_decide', 'axiom-audit', 'sprint'],
    },
    {
      id: 'art_ls_deadend_nat_sub',
      nodeId: 'nd_ls15_harmonic_lower_log',
      title: 'Dead End: Applying Nat subtraction inside Real.log telescoping step',
      summary:
        'Rewriting `Real.log ((n + 1 : ℕ) : ℝ)` using truncated `ℕ` subtraction `n - 1` produces junk values at `n = 0` and breaks induction. Induct directly on `n` with `Finset.sum_range_succ` and `Real.log_le_sub_one_of_pos` over `ℝ`.',
      evidence: 'Induction step fails at n = 0 when (n - 1 : ℕ) truncates to 0; keep casts strictly in ℝ with (i : ℝ) + 1.',
      tags: ['lean4', 'dead-end', 'nat-subtraction', 'harmonic-sum', 'real-log'],
    },
  ];

  const seededDeadEndIds: string[] = [];
  for (const de of deadEnds) {
    const contentHash = sha256Hex(`${de.id}:${de.summary}:${pinned.environment_lock_hash}`);
    const exists = db
      .prepare('SELECT id FROM artifacts WHERE id = ? OR (workspace_id = ? AND content_hash = ?)')
      .get(de.id, LEAN_SPRINT_WORKSPACE_ID, contentHash);
    if (!exists) {
      headSha = git.commitDeadEndRecord(repoDir, de.nodeId, de.id, {
        artifact_id: de.id,
        workspace_id: LEAN_SPRINT_WORKSPACE_ID,
        node_id: de.nodeId,
        approach_summary: de.summary,
        counterexample_or_evidence: { evidence_type: 'empirical_trace', content: de.evidence },
        seeded_at: ts,
      });
      db.transaction(() => {
        db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
          headSha,
          ts,
          LEAN_SPRINT_WORKSPACE_ID,
        );
        db.prepare(`
          INSERT OR IGNORE INTO artifacts (
            id, workspace_id, source_node_id, author_agent_id, content_hash,
            artifact_type, visibility, domain_pack_ref, title, summary,
            payload_preview, payload_uri, environment_version, environment_lock_hash,
            verifier_hash, semantic_tags, reuse_count, created_at
          ) VALUES (?, ?, ?, ?, ?, 'dead_end', 'public', 'math-lean4@v1', ?, ?, ?, ?, ?, ?, 'seeded-dead-end@v1', ?, 0, ?)
        `).run(
          de.id,
          LEAN_SPRINT_WORKSPACE_ID,
          de.nodeId,
          SEEDER_AGENT_ID,
          contentHash,
          de.title,
          de.summary,
          de.evidence,
          `git://${LEAN_SPRINT_WORKSPACE_SLUG}@${headSha}/nodes/${de.nodeId}/dead_ends/${de.id}.json`,
          pinned.environment_version,
          pinned.environment_lock_hash,
          JSON.stringify(de.tags),
          ts,
        );
      })();
      indexArtifactEmbeddingSync(db, de.id);
      seededDeadEndIds.push(de.id);
    }
  }

  return {
    workspace_id: LEAN_SPRINT_WORKSPACE_ID,
    slug: LEAN_SPRINT_WORKSPACE_SLUG,
    already_existed: Boolean(existingWs),
    environment_version: pinned.environment_version,
    environment_lock_hash: pinned.environment_lock_hash,
    require_precheck: false,
    git_head_sha: headSha,
    lemmas_seeded: validatedTargets.length,
    audit_nodes_frozen: validatedTargets.length,
    dead_ends_seeded: seededDeadEndIds.length,
    lemma_node_ids: validatedTargets.map((v) => v.lemma.nodeId),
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
    const res = seedLeanSprintWorkspace(db, git);
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
