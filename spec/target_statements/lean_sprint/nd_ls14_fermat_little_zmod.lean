import Mathlib.Data.ZMod.Basic
import Mathlib.FieldTheory.Finite.Basic

namespace CaissonLeanSprint

/-- Tier 4 Modular Number Theory: Fermat's Little Theorem in the finite field `ZMod p`. -/
theorem zmod_pow_prime_eq_self (p : ℕ) [Fact (Nat.Prime p)] (a : ZMod p) :
    a ^ p = a := by
  sorry

end CaissonLeanSprint
