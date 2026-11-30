import Mathlib.Data.Nat.Factorial.Basic
import Mathlib.Data.Nat.Prime.Basic

namespace CaissonLeanSprint

/-- Tier 2 Number Theory: Every prime `p ≤ n` divides `n!`. -/
theorem prime_dvd_factorial_of_le {p n : ℕ} (hp : Nat.Prime p) (h : p ≤ n) :
    p ∣ Nat.factorial n := by
  sorry

end CaissonLeanSprint
