import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Intervals

namespace CaissonLeanSprint

/-- Tier 3 Finite Sums: The sum of the first `n` odd natural numbers equals `n²`. -/
theorem sum_range_odd_eq_sq (n : ℕ) :
    ∑ i ∈ Finset.range n, (2 * i + 1) = n ^ 2 := by
  sorry

end CaissonLeanSprint
