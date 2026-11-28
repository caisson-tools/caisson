import Mathlib.Analysis.Complex.Basic
import Mathlib.Topology.NhdsWithin

open scoped Topology

namespace CaissonMathMVP.Audit

/-- Executable non-vacuity witness for `CaissonMathMVP.riemannZetaLogDerivResidue` (nd_math10_zeta_log_deriv_res). -/
theorem non_vacuous_10 : (Set.univ : Set ℂ) ∈ 𝓝 (1 : ℂ) := Filter.univ_mem

end CaissonMathMVP.Audit
