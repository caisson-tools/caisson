import Mathlib.Analysis.Calculus.ParametricIntegral
import Mathlib.Analysis.SpecialFunctions.Pow.Complex
import Mathlib.MeasureTheory.Integral.Bochner.Set

namespace CaissonMathMVP

/-- Upstream: `hasDerivAt_Zeta0Integral` in
`PrimeNumberTheoremAnd/ZetaBounds.lean#L951-L1040` (`f55e8555`).
Differentiation under the integral sign for the Euler-Maclaurin zeta tail integral. -/
theorem hasDerivAt_zeta0_tail_integral {N : ℕ} (hN : 0 < N) {s : ℂ} (hs : 0 < s.re) :
    HasDerivAt
      (fun z : ℂ => ∫ x in Set.Ioi (N : ℝ),
        (((⌊x⌋ : ℝ) + 1 / 2 - x : ℝ) : ℂ) * (x : ℂ) ^ (-z - 1))
      (∫ x in Set.Ioi (N : ℝ),
        (((⌊x⌋ : ℝ) + 1 / 2 - x : ℝ) : ℂ) * (x : ℂ) ^ (-s - 1) * (-(Real.log x : ℂ)))
      s := by
  sorry

end CaissonMathMVP
