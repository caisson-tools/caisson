import Mathlib.Data.Real.Basic
import Mathlib.Tactic.NormNum

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.div_rpow_eq_rpow_div_neg` (nd_math02_div_rpow_neg). -/
theorem non_vacuous_02 : ∃ (x y _s : ℝ), 0 ≤ x ∧ 0 ≤ y := ⟨2, 3, 1 / 2, by norm_num, by norm_num⟩

end CaissonMathMVP.Audit
