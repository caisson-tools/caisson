import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Data.Real.Basic

namespace CaissonLeanSprint

/-- Tier 3 Finite Sums: Exact telescoping sum `∑_{i < n} 1 / ((i + 1)(i + 2)) = n / (n + 1)`. -/
theorem sum_telescoping_inv_mul_succ (n : ℕ) :
    ∑ i ∈ Finset.range n, (1 : ℝ) / (((i : ℝ) + 1) * ((i : ℝ) + 2)) =
      (n : ℝ) / ((n : ℝ) + 1) := by
  sorry

end CaissonLeanSprint
