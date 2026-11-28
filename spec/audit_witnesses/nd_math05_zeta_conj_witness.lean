import Mathlib.Analysis.Complex.Basic

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.riemannZeta_conj` (nd_math05_zeta_conj). -/
theorem non_vacuous_05 : ∃ (s : ℂ), s.im ≠ 0 := ⟨Complex.I, by simp⟩

end CaissonMathMVP.Audit
