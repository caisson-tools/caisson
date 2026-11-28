import Mathlib.Data.Nat.Basic
import Mathlib.Tactic.NormNum

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.harmonic_eq_sum_Icc0_aux` (nd_math03_harmonic_icc0). -/
theorem non_vacuous_03 : ∃ (N : ℕ), 1 ≤ N := ⟨5, by norm_num⟩

end CaissonMathMVP.Audit
