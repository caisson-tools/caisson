import Mathlib.Analysis.Complex.Basic
import Mathlib.Tactic.NormNum

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.sawtooth_mul_cpow_integrableOn` (nd_math07_tail_integrable). -/
theorem non_vacuous_07 : ∃ (N : ℕ) (s : ℂ), 0 < N ∧ 0 < s.re := ⟨1, (1 : ℂ), Nat.one_pos, by norm_num⟩

end CaissonMathMVP.Audit
