import Mathlib.Data.Nat.Factorial.Basic
import Mathlib.Data.Nat.Prime.Basic

namespace CaissonLeanSprint

/-- Tier 4 Capstone: Quantitative Euclid infinitude of primes via `n! + 1`. -/
theorem exists_prime_gt_via_factorial (n : ℕ) :
    ∃ p : ℕ, Nat.Prime p ∧ n < p ∧ p ≤ Nat.factorial n + 1 := by
  sorry

end CaissonLeanSprint
