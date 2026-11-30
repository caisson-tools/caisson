import Mathlib.Data.Nat.Prime.Basic

namespace CaissonLeanSprint

/-- Tier 1 Warm-Up: Every prime distinct from 2 is at least 3. -/
theorem odd_prime_ge_three {p : ℕ} (hp : Nat.Prime p) (h2 : p ≠ 2) : 3 ≤ p := by
  sorry

end CaissonLeanSprint
