import Mathlib.Analysis.Calculus.Deriv.Basic
import Mathlib.NumberTheory.LSeries.RiemannZeta
import Mathlib.Order.Bounds.Defs
import Mathlib.Topology.MetricSpace.Basic

open scoped Topology

namespace CaissonMathMVP

/-- Upstream: `riemannZetaLogDerivResidue` in
`PrimeNumberTheoremAnd/ZetaBounds.lean#L476-L512` (`f55e8555`).
`-ζ'/ζ(s) - (s - 1)⁻¹` is bounded on a punctured neighborhood of `s = 1`. -/
theorem riemannZetaLogDerivResidue :
    ∃ U ∈ 𝓝 (1 : ℂ),
      BddAbove
        (norm ∘ (fun s : ℂ => -(deriv riemannZeta s / riemannZeta s) - (s - 1)⁻¹) '' (U \ {1})) := by
  sorry

end CaissonMathMVP
