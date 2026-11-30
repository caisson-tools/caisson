import Mathlib.Analysis.SpecialFunctions.ImproperIntegrals
import Mathlib.Analysis.SpecialFunctions.Pow.Complex
import Mathlib.MeasureTheory.Integral.Bochner.Basic

namespace CaissonMathMVP

/-- Integrability subgoal feeding `hasDerivAt_Zeta0Integral` in
`PrimeNumberTheoremAnd/ZetaBounds.lean#L951-L1040` (`f55e8555`). -/
theorem sawtooth_mul_cpow_integrableOn {N : ℕ} (hN : 0 < N) {s : ℂ} (hs : 0 < s.re) :
    MeasureTheory.IntegrableOn
      (fun x : ℝ => (((⌊x⌋ : ℝ) + 1 / 2 - x : ℝ) : ℂ) * (x : ℂ) ^ (-s - 1))
      (Set.Ioi (N : ℝ)) := by
  sorry

end CaissonMathMVP
