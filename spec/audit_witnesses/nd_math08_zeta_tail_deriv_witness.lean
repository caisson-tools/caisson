import Mathlib.Analysis.Complex.Basic
import Mathlib.Tactic.NormNum

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.hasDerivAt_zeta0_tail_integral` (nd_math08_zeta_tail_deriv). -/
theorem non_vacuous_08 : ∃ (N : ℕ) (s : ℂ), 0 < N ∧ 0 < s.re := ⟨2, (1 / 2 : ℂ), by norm_num, by norm_num⟩

end CaissonMathMVP.Audit
