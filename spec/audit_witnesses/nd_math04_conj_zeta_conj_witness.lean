import Mathlib.Analysis.Complex.Basic
import Mathlib.Tactic.NormNum

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.conj_riemannZeta_conj` (nd_math04_conj_zeta_conj). -/
theorem non_vacuous_04 : ∃ (s : ℂ), s ≠ 1 ∧ 1 < s.re := ⟨(2 : ℂ), by norm_num, by norm_num⟩

end CaissonMathMVP.Audit
