import Mathlib.Analysis.Analytic.Constructions
import Mathlib.Analysis.Complex.Basic
import Mathlib.Topology.NhdsWithin

open scoped Topology

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.logDerivResidue_of_simple_pole` (nd_math09_log_deriv_residue). -/
theorem non_vacuous_09 : ∃ (f g : ℂ → ℂ) (p : ℂ), AnalyticAt ℂ g p ∧ g p ≠ 0 ∧ (∀ᶠ s in 𝓝[≠] p, f s = g s / (s - p)) := ⟨fun s => 1 / (s - 1), fun _ => 1, 1, analyticAt_const, one_ne_zero, Filter.Eventually.of_forall fun _ => rfl⟩

end CaissonMathMVP.Audit
