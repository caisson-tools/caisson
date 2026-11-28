import Mathlib.Analysis.Complex.Basic
import Mathlib.Tactic.NormNum

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.one_div_cpow_eq_cpow_neg` (nd_math01_one_div_cpow). -/
theorem non_vacuous_01 : ∃ (x s : ℂ), x ≠ 0 ∧ s ≠ 0 := ⟨(2 : ℂ), (3 : ℂ), by norm_num, by norm_num⟩

end CaissonMathMVP.Audit
