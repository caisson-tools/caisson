# Stage-C Human FormalizationAudit Review Sheet (`ws_math_mvp`)

**Review Budget:** ~10–15 minutes | **Upstream Pin:** `AlexKontorovich/PrimeNumberTheoremAnd` @ `f55e85551ac10e96d98262a354cfcaac2825f2da` (Apache-2.0)  
**Toolchain:** `leanprover/lean4:v4.33.1` | **Mathlib 4:** `0df444a360eaa60ab8c11dca51a86af692955474` (`lean4:v4.33.1@mathlib:0df444a`)  
**Environment Lock Hash:** `a3df8afd8af493dc4b6b99b210a2e9a1ff230272ab1580f7c2b524029c827cb8`

## Gate Readiness Summary (Doc 05 Selection Rubric)
- **Zero Heavy Custom Foundations:** PASS — 0 custom `def`/`structure`/`inductive` across all 10 targets (100% pure Mathlib 4 types).
- **Natural DAG Fan-Out (>= 8 Subgoals):** PASS — 10 targets (6 parallel independent roots + 4 chained downstream nodes).
- **Under-30s Mode 2B Budget (`max_heartbeats = 400000`):** PASS — 4–18s estimated per isolated module against pre-warmed Mathlib `.olean` cache.
- **Stage A Purity Preflight:** PASS on all 10/10 files (zero `sorry` in defs, zero `axiom`/`unsafe`/`native_decide`/notation hijacking).
- **Stage B Dual Blind Back-Translation:** DRAFTED across all 10/10 `spec/audit_drafts/*.audit_receipt.json` files (Claude + GPT families, 18-point checklist populated).

## Priority Flags to Eyeball Before Freezing (4 Key Edge Cases)
1. **`nd_math02_div_rpow_neg` & `nd_math03_harmonic_icc0`:** Intentionally preserve upstream Lean total-function conventions (`0^0 = 1`, `x / 0 = 0`, `(0 : ℝ)⁻¹ = 0`) at `x = 0` / `y = 0` / `i = 0`. Confirm you want verbatim upstream signatures rather than adding `0 < x` / `0 < y`.
2. **`nd_math04_conj_zeta_conj`:** Global on all `s : ℂ` including `s = 1` (works because Mathlib defines `riemannZeta 1` as a real scalar).
3. **`nd_math07_tail_integrable` & `nd_math08_zeta_tail_deriv`:** Both enforce `hN : 0 < N` and `hs : 0 < s.re`, strictly ruling out `0^(-s-1)` and `Real.log 0 = 0` junk values on `Set.Ioi (N : ℝ)`.
4. **`nd_math09_log_deriv_residue` & `nd_math10_zeta_log_deriv_res`:** Both operate on punctured neighborhoods (`𝓝[≠] p` and `U \ {1}`), preventing the simple pole at `s = 1` from leaking Mathlib's regularized point value.

---

## Side-by-Side Target Verification List (10 Lemmas)

### 01. `nd_math01_one_div_cpow` — Reciprocal of a complex power: 1 / x^s = x^(-s)
- **Stage C Gate:** Auto-eligible (Stage A+B) | **Depends On:** None (Root) | **Difficulty:** Warm-up (Tier 1) | **Est. Mode 2B:** ~4s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L19-L20
- **Plain English:** For all complex numbers x and s, the reciprocal 1 / x^s equals x^(-s).
- **Lean 4 Statement:**
  ```lean
  theorem one_div_cpow_eq_cpow_neg (x s : ℂ) : 1 / x ^ s = x ^ (-s) := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** Junk-value check at x = 0: in Mathlib, (0 : C)^0 = 1 and (0 : C)^s = 0 for s != 0, while 1/0 = 0. Both sides equal 1 when s = 0 and 0 when s != 0, so the unconditional statement holds without x != 0.
- **Target SHA-256:** `f0ce876a0000247707fd2ae118ad7cf1d14f11ca48bf9146d7453f2a7449b88c`

### 02. `nd_math02_div_rpow_neg` — Quotient of real powers: x^s / y^s = (y / x)^(-s)
- **Stage C Gate:** **MANDATORY** | **Depends On:** None (Root) | **Difficulty:** Warm-up (Tier 1) | **Est. Mode 2B:** ~5s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L29-L31
- **Plain English:** For non-negative real numbers x, y >= 0 and any real exponent s, x^s / y^s = (y / x)^(-s).
- **Lean 4 Statement:**
  ```lean
  theorem div_rpow_eq_rpow_div_neg {x y s : ℝ} (hx : 0 ≤ x) (hy : 0 ≤ y) : x ^ s / y ^ s = (y / x) ^ (-s) := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** FLAG FOR STAGE-C REVIEW: Relies on Mathlib total-function junk values when x = 0 or y = 0 (e.g., x = 0, y = 1, s = 0 gives 0^0/1^0 = 1 = (1/0)^0; x = 1, y = 0, s = 1 gives 1/0 = 0 = 0^(-1)). Faithful to upstream ZetaBounds.lean#L29-L31, which uses `0 <= x`, `0 <= y` rather than strict positivity.
- **Target SHA-256:** `a34dc5471d9130e8567eeafb550f5f7ae27102889f62053bd97c7ace6fbe21bf`

### 03. `nd_math03_harmonic_icc0` — Harmonic sum index shift dropping the i = 0 term
- **Stage C Gate:** **MANDATORY** | **Depends On:** None (Root) | **Difficulty:** Warm-up (Tier 1) | **Est. Mode 2B:** ~5s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L1440-L1445
- **Plain English:** For every natural number N, summing (i : R)^(-1) over i in [0, N] equals summing over i in [1, N].
- **Lean 4 Statement:**
  ```lean
  theorem harmonic_eq_sum_Icc0_aux (N : ℕ) : ∑ i ∈ Finset.Icc 0 N, (i : ℝ)⁻¹ = ∑ i ∈ Finset.Icc 1 N, (i : ℝ)⁻¹ := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** FLAG FOR STAGE-C REVIEW: Zero-origin indexing + total-function convention `(0 : R)^(-1) = 0`. At N = 0, LHS is `(0 : R)^(-1) = 0` and RHS is the empty sum `0`. This is an intentional Lean-idiomatic bridge lemma from upstream ZetaBounds.lean#L1440-L1445.
- **Target SHA-256:** `93a96b98ac0f984c6e3a66ae34c90bfe988cd699f4a9f0c66210dbae074bde29`

### 04. `nd_math04_conj_zeta_conj` — Schwarz reflection of Riemann zeta: conj (zeta (conj s)) = zeta s
- **Stage C Gate:** **MANDATORY** | **Depends On:** None (Root) | **Difficulty:** Medium (Tier 2) | **Est. Mode 2B:** ~14s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaConj.lean#L29-L64
- **Plain English:** For every complex number s, taking the complex conjugate of zeta(conj s) recovers zeta(s).
- **Lean 4 Statement:**
  ```lean
  theorem conj_riemannZeta_conj (s : ℂ) : conj (riemannZeta (conj s)) = riemannZeta s := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** Pole at s = 1: In Mathlib, `riemannZeta 1` is assigned its real finite part `(eulerMascheroni - log(4*pi)) / 2` (via completedRiemannZeta), so `conj (riemannZeta (conj 1)) = conj (riemannZeta 1) = riemannZeta 1` holds globally for all `s : C` without excluding `s = 1`.
- **Target SHA-256:** `69a97daf300c2157334d09cb682ea5621ab60cb47993b629ddd34d19b019e82d`

### 05. `nd_math05_zeta_conj` — Conjugation equivariance of zeta: zeta (conj s) = conj (zeta s)
- **Stage C Gate:** Auto-eligible (Stage A+B) | **Depends On:** `nd_math04_conj_zeta_conj` | **Difficulty:** Warm-up / Dependent (Tier 1) | **Est. Mode 2B:** ~6s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaConj.lean#L66-L67
- **Plain English:** For every complex number s, zeta(conj s) = conj(zeta s) (corollary of conj_riemannZeta_conj).
- **Lean 4 Statement:**
  ```lean
  theorem riemannZeta_conj (s : ℂ) : riemannZeta (conj s) = conj (riemannZeta s) := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** Direct corollary of `nd_math04_conj_zeta_conj` via `star_involutive` / applying `conj` to both sides. Included explicitly to exercise cross-operator `depends_on` and `derived_from` DAG lineage.
- **Target SHA-256:** `e00914fbcc632d4ae3f53c1c0198c22863fdde1e163ca7bc40d09b4943f0d03e`

### 06. `nd_math06_sawtooth_bound` — Euler-Maclaurin sawtooth uniform bound: |floor(x) + 1/2 - x| <= 1/2
- **Stage C Gate:** Auto-eligible (Stage A+B) | **Depends On:** None (Root) | **Difficulty:** Warm-up (Tier 1) | **Est. Mode 2B:** ~4s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L951-L1040
- **Plain English:** For every real number x, the centered Euler-Maclaurin sawtooth term satisfies |floor(x) + 1/2 - x| <= 1/2.
- **Lean 4 Statement:**
  ```lean
  theorem sawtooth_abs_le_half (x : ℝ) : |((⌊x⌋ : ℝ) + 1 / 2 - x)| ≤ 1 / 2 := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** Checked integer boundaries (e.g., x = 0 gives |0 + 1/2 - 0| = 1/2 <= 1/2; x = -1 gives |-1 + 1/2 - (-1)| = 1/2 <= 1/2) and non-integer x = 0.99 (|0 + 0.5 - 0.99| = 0.49 <= 0.5). Coercion `(⌊x⌋ : ℝ)` casts Int.floor to Real before addition.
- **Target SHA-256:** `882f4ebbb69a512583128feab2f07c50f7cb56e303877bc339dc3a2bb5625b4d`

### 07. `nd_math07_tail_integrable` — Integrability of Euler-Maclaurin zeta tail integrand on (N, inf)
- **Stage C Gate:** **MANDATORY** | **Depends On:** `nd_math06_sawtooth_bound` | **Difficulty:** Medium (Tier 2) | **Est. Mode 2B:** ~12s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L951-L1040
- **Plain English:** For any integer N > 0 and complex number s with Re(s) > 0, the Euler-Maclaurin tail integrand (floor(x) + 1/2 - x) * x^(-s - 1) is Lebesgue-integrable on (N, +inf).
- **Lean 4 Statement:**
  ```lean
  theorem sawtooth_mul_cpow_integrableOn {N : ℕ} (hN : 0 < N) {s : ℂ} (hs : 0 < s.re) : MeasureTheory.IntegrableOn (fun x : ℝ => (((⌊x⌋ : ℝ) + 1 / 2 - x : ℝ) : ℂ) * (x : ℂ) ^ (-s - 1)) (Set.Ioi (N : ℝ)) := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** Crucial domain guards verified: `hN : 0 < N` prevents the singularity at x = 0 (without `0 < N`, x^(-s-1) fails to be integrable near 0 when Re(s) > 0); `hs : 0 < s.re` ensures `-s.re - 1 < -1` so the tail decays faster than 1/x. Uses default Lebesgue volume measure on `Set.Ioi (N : ℝ)`.
- **Target SHA-256:** `cc702e58e81ed89713edd421df26260f7f27f22b2cf5069e62767b4e66f71b41`

### 08. `nd_math08_zeta_tail_deriv` — Differentiation under the integral sign for Euler-Maclaurin zeta tail
- **Stage C Gate:** **MANDATORY** | **Depends On:** `nd_math06_sawtooth_bound`, `nd_math07_tail_integrable` | **Difficulty:** Hard (Tier 3) | **Est. Mode 2B:** ~18s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L951-L1040
- **Plain English:** For N > 0 and Re(s) > 0, F(z) = int_N^inf (floor(x) + 1/2 - x) * x^(-z-1) dx is complex differentiable at s with F'(s) = int_N^inf (floor(x) + 1/2 - x) * x^(-s-1) * (-log x) dx.
- **Lean 4 Statement:**
  ```lean
  theorem hasDerivAt_zeta0_tail_integral {N : ℕ} (hN : 0 < N) {s : ℂ} (hs : 0 < s.re) : HasDerivAt (fun z : ℂ => ∫ x in Set.Ioi (N : ℝ), (((⌊x⌋ : ℝ) + 1 / 2 - x : ℝ) : ℂ) * (x : ℂ) ^ (-z - 1)) (∫ x in Set.Ioi (N : ℝ), (((⌊x⌋ : ℝ) + 1 / 2 - x : ℝ) : ℂ) * (x : ℂ) ^ (-s - 1) * (-(Real.log x : ℂ))) s := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** FLAG FOR STAGE-C REVIEW: Verified `Real.log x` is evaluated strictly for `x > N >= 1 > 0` (never hits `Real.log 0 = 0`), and `(-z - 1)` differentiates to `-log x` since `x > 0` makes `(x : C)^(-z-1) = exp((-z-1) * (Real.log x : C))`. Bochner integral defaults to 0 if non-integrable, so the derivative integral is genuinely integrable for Re(s) > 0 (since log x grows slower than any power x^eps).
- **Target SHA-256:** `350d42b81cc86aa3b4a5d4fc3f36206354b15304e18e78d7d18821bb03a98017`

### 09. `nd_math09_log_deriv_residue` — Abstract logarithmic derivative residue near a simple pole: f'/f + 1/(s-p) = O(1)
- **Stage C Gate:** **MANDATORY** | **Depends On:** None (Root) | **Difficulty:** Medium (Tier 2) | **Est. Mode 2B:** ~11s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L372-L391
- **Plain English:** If f(s) = g(s) / (s - p) on a punctured neighborhood of p in C where g is analytic at p with g(p) != 0, then f'(s)/f(s) + (s - p)^(-1) = O(1) as s -> p along punctured neighborhoods.
- **Lean 4 Statement:**
  ```lean
  theorem logDerivResidue_of_simple_pole {f g : ℂ → ℂ} {p : ℂ} (hg_an : AnalyticAt ℂ g p) (hg_ne : g p ≠ 0) (hfg : ∀ᶠ s in 𝓝[≠] p, f s = g s / (s - p)) : (fun s : ℂ => deriv f s / f s + (s - p)⁻¹) =O[𝓝[≠] p] (fun _ => (1 : ℝ)) := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** Checked punctured filter `𝓝[≠] p` (not `𝓝 p`), which prevents the value of `f p` or `(p - p)⁻¹ = 0` at `s = p` from polluting the asymptotic bound. Since `g` is continuous and `g p ≠ 0`, `f s ≠ 0` eventually on `𝓝[≠] p`, so `deriv f s / f s` never hits division by 0.
- **Target SHA-256:** `3f32f63b36a6a7df9190da7e018fb0b6b655f80a686acc9adb65065748941d78`

### 10. `nd_math10_zeta_log_deriv_res` — Riemann zeta logarithmic derivative simple pole at s = 1: -(zeta'/zeta) - 1/(s-1) bounded
- **Stage C Gate:** **MANDATORY** | **Depends On:** `nd_math09_log_deriv_residue` | **Difficulty:** Hard / Milestone (Tier 3) | **Est. Mode 2B:** ~16s
- **Upstream:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd/blob/f55e85551ac10e96d98262a354cfcaac2825f2da/PrimeNumberTheoremAnd/ZetaBounds.lean#L476-L512
- **Plain English:** There exists a neighborhood U of 1 in C such that norm(-(zeta'(s)/zeta(s)) - (s - 1)^(-1)) is bounded above on the punctured neighborhood U \ {1}.
- **Lean 4 Statement:**
  ```lean
  theorem riemannZetaLogDerivResidue : ∃ U ∈ 𝓝 (1 : ℂ), BddAbove (norm ∘ (fun s : ℂ => -(deriv riemannZeta s / riemannZeta s) - (s - 1)⁻¹) '' (U \ {1})) := by sorry
  ```
- **Junk-Value / Coercion / Typeclass Audit Notes:** TOP-LEVEL MILESTONE (MANDATORY STAGE-C HUMAN SIGN-OFF): Uses `U \ {1}` so the value at `s = 1` is excluded. Checked sign carefully: near `s = 1`, `zeta(s) ~ 1/(s-1)`, so `zeta'(s)/zeta(s) ~ -1/(s-1)`, meaning `-(zeta'(s)/zeta(s)) ~ +1/(s-1)`, and therefore `-(zeta'(s)/zeta(s)) - (s-1)^(-1)` is bounded! Note: uses explicit `riemannZeta` and `deriv riemannZeta` without any custom `ζ` / `ζ'` notation.
- **Target SHA-256:** `84b27ae6168baaf616efd8a05d677408f620a80c775e910ff857966e9bdce8ee`


---

## One-Command Stage-C Approval & Stage-D Cryptographic Freeze

After reviewing the 10 statements above:

```bash
# 1. Seed the workspace (leaves FormalizationAudit nodes 'open' until approved)
npm run seed:math-mvp

# 2. With Lean v4.33.1 and the pinned Mathlib cache available, record Stage C and freeze the targets.
npm run freeze:math-mvp -- --operator <your_operator_id> --confirm
```
