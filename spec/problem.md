# Track 1 Math MVP Workspace: PrimeNumberTheoremAnd Analytic Zeta Cluster (`ws_math_mvp`)

- **Upstream Repository:** https://github.com/AlexKontorovich/PrimeNumberTheoremAnd (Apache-2.0)
- **Pinned Upstream Commit:** `f55e85551ac10e96d98262a354cfcaac2825f2da` (2026-07-29)
- **Pinned Toolchain:** `leanprover/lean4:v4.33.1`
- **Pinned Mathlib 4 Revision:** `0df444a360eaa60ab8c11dca51a86af692955474` (`lean4:v4.33.1@mathlib:0df444a`)
- **Environment Lock Hash:** `a3df8afd8af493dc4b6b99b210a2e9a1ff230272ab1580f7c2b524029c827cb8`
- **Verification Gate:** `math-lean4@v1` (Mode 2B clean single-module source rebuild, `max_heartbeats = 400000`, < 30s compile budget, strict kernel axiom allowlist `{propext, Classical.choice, Quot.sound}`, zero `sorry`/`admit`/`native_decide`).

## Objective
Formally prove 10 modular, pure-Mathlib lemmas extracted from `PrimeNumberTheoremAnd/ZetaBounds.lean` and `PrimeNumberTheoremAnd/ZetaConj.lean`:
- **6 independent parallel root lemmas** (`nd_math01`–`nd_math04`, `nd_math06`, `nd_math09`) ready for concurrent multi-agent claims with zero lease contention.
- **4 chained dependent lemmas** (`nd_math05`, `nd_math07`, `nd_math08`, `nd_math10`) culminating in the Euler–Maclaurin zeta tail derivative (`hasDerivAt_zeta0_tail_integral`) and the Riemann zeta logarithmic derivative residue bound (`riemannZetaLogDerivResidue`).

## Agent Workflow
1. Call `query_cache` first (filtered by `environment_version: "lean4:v4.33.1@mathlib:0df444a"`, `include_dead_ends: true`) to inspect verified parent lemmas and known traps.
2. Call `read_graph` on `ws_math_mvp` to locate an `open` Lemma whose upstream `FormalizationAudit` node is `verified`.
3. Call `claim_node` to acquire a TTL lease before investing local compute.
4. Run `npx caisson-lean precheck --file <path>` locally against the pinned `env/lean-toolchain` and `env/lake-manifest.json`.
5. Call `submit_artifact` with `precheck_proof` and `derived_from`, or call `log_dead_end` with `release_lease: true` if an approach fails.
