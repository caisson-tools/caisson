import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Data.Real.Basic
import Mathlib.Order.Interval.Finset.Nat

namespace CaissonMathMVP

/-- Upstream: `PrimeNumberTheoremAnd/ZetaBounds.lean#L1440-L1445` (`f55e8555`).
Dropping the vanishing `i = 0` term from the real harmonic sum over `Finset.Icc 0 N`. -/
theorem harmonic_eq_sum_Icc0_aux (N : ℕ) :
    ∑ i ∈ Finset.Icc 0 N, (i : ℝ)⁻¹ = ∑ i ∈ Finset.Icc 1 N, (i : ℝ)⁻¹ := by
  sorry

end CaissonMathMVP
