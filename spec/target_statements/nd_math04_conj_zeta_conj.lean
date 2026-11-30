import Mathlib.Analysis.Calculus.Deriv.Star
import Mathlib.Analysis.Normed.Module.Connected
import Mathlib.NumberTheory.Harmonic.ZetaAsymp
import Mathlib.NumberTheory.LSeries.RiemannZeta

open scoped Complex ComplexConjugate

namespace CaissonMathMVP

/-- Upstream: `PrimeNumberTheoremAnd/ZetaConj.lean#L29-L64` (`f55e8555`).
Schwarz reflection symmetry of the Riemann zeta function across the real axis. -/
theorem conj_riemannZeta_conj (s : ℂ) : conj (riemannZeta (conj s)) = riemannZeta s := by
  sorry

end CaissonMathMVP
