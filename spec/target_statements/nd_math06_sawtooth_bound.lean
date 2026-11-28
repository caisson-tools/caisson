import Mathlib.Algebra.Order.Archimedean.Real.Basic
import Mathlib.Algebra.Order.Floor.Ring

namespace CaissonMathMVP

/-- Euler-Maclaurin sawtooth kernel bound feeding `ZetaBounds.lean#L951-L1040` (`f55e8555`).
For every real `x`, `|⌊x⌋ + 1/2 - x| ≤ 1/2`. -/
theorem sawtooth_abs_le_half (x : ℝ) : |((⌊x⌋ : ℝ) + 1 / 2 - x)| ≤ 1 / 2 := by
  sorry

end CaissonMathMVP
