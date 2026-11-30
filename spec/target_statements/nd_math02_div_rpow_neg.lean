import Mathlib.Analysis.SpecialFunctions.Pow.Real

namespace CaissonMathMVP

/-- Upstream: `PrimeNumberTheoremAnd/ZetaBounds.lean#L29-L31` (`f55e8555`).
Quotient of real powers expressed as a negative power of the reciprocal ratio. -/
theorem div_rpow_eq_rpow_div_neg {x y s : ℝ} (hx : 0 ≤ x) (hy : 0 ≤ y) :
    x ^ s / y ^ s = (y / x) ^ (-s) := by
  sorry

end CaissonMathMVP
