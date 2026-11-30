import Mathlib.Algebra.Order.Floor.Ring
import Mathlib.Data.Real.Basic

namespace CaissonLeanSprint

/-- Tier 1 Warm-Up: The fractional part `x - ⌊x⌋` lies in `[0, 1)` for every real `x`. -/
theorem floor_sub_bound (x : ℝ) : 0 ≤ x - (⌊x⌋ : ℝ) ∧ x - (⌊x⌋ : ℝ) < 1 := by
  sorry

end CaissonLeanSprint
