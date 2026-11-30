import Mathlib.Data.Nat.GCD.Basic

namespace CaissonLeanSprint

/-- Tier 2 Number Theory: Shifting `b` by any multiple of `a` preserves coprimality with `a`. -/
theorem coprime_self_add_mul_right (a b k : ℕ) (h : Nat.Coprime a b) :
    Nat.Coprime a (b + k * a) := by
  sorry

end CaissonLeanSprint
