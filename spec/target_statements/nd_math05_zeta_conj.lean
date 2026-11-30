import Mathlib.NumberTheory.LSeries.RiemannZeta

open scoped Complex ComplexConjugate

namespace CaissonMathMVP

/-- Upstream: `PrimeNumberTheoremAnd/ZetaConj.lean#L66-L67` (`f55e8555`).
Direct equivariant form of Schwarz reflection for `riemannZeta`. -/
theorem riemannZeta_conj (s : ℂ) : riemannZeta (conj s) = conj (riemannZeta s) := by
  sorry

end CaissonMathMVP
