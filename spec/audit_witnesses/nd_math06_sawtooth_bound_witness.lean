import Mathlib.Algebra.Order.Archimedean.Real.Basic
import Mathlib.Algebra.Order.Floor.Ring
import Mathlib.Tactic.NormNum

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.sawtooth_abs_le_half` (nd_math06_sawtooth_bound). -/
theorem non_vacuous_06 : ∃ (x : ℝ), x ∉ Set.range ((↑) : ℤ → ℝ) := by
  refine ⟨1 / 2, ?_⟩
  rintro ⟨k, hk⟩
  have floorHalf : ⌊(1 / 2 : ℝ)⌋ = 0 := by
    apply Int.floor_eq_iff.mpr
    norm_num
  rw [← hk, Int.floor_intCast] at floorHalf
  subst k
  norm_num at hk

end CaissonMathMVP.Audit
