import Mathlib.Analysis.Analytic.Basic
import Mathlib.Analysis.Asymptotics.Defs
import Mathlib.Analysis.Calculus.Deriv.Basic
import Mathlib.Analysis.Complex.Basic
import Mathlib.Topology.NhdsWithin

open scoped Topology

namespace CaissonMathMVP

/-- Upstream: `logDerivResidue` in
`PrimeNumberTheoremAnd/ZetaBounds.lean#L372-L391` (`f55e8555`).
Logarithmic derivative of a function with a simple pole at `p` satisfies
`f'(s)/f(s) + (s - p)⁻¹ = O(1)` along `𝓝[≠] p`. -/
theorem logDerivResidue_of_simple_pole {f g : ℂ → ℂ} {p : ℂ}
    (hg_an : AnalyticAt ℂ g p) (hg_ne : g p ≠ 0)
    (hfg : ∀ᶠ s in 𝓝[≠] p, f s = g s / (s - p)) :
    (fun s : ℂ => deriv f s / f s + (s - p)⁻¹) =O[𝓝[≠] p] (fun _ => (1 : ℝ)) := by
  sorry

end CaissonMathMVP
