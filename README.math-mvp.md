# Caisson Track 1 Math MVP Fixture (`caisson-math-mvp-fixture.zip`)

Drop-in Track 1 open Lean 4 workspace fixture for **Caisson** (`ws_math_mvp`, slug `pnt-zeta-mvp`), pinned to `AlexKontorovich/PrimeNumberTheoremAnd` commit `f55e85551ac10e96d98262a354cfcaac2825f2da` on `leanprover/lean4:v4.33.1` / Mathlib 4 `0df444a360eaa60ab8c11dca51a86af692955474`.

## Quick Overlay into `./caisson` (Workstream E2)

```bash
unzip -o caisson-math-mvp-fixture.zip -d ./caisson
cd ./caisson
node apply-math-fixture.mjs
npm run audit:math-mvp
npm test
npm run seed:math-mvp
# Compile the targets and witnesses under the pinned Lean/Lake environment.
npm run freeze:math-mvp -- --check
# Review REVIEW_BEFORE_FREEZE.md (~10-15 min), then freeze:
npm run freeze:math-mvp -- --operator <your_operator_id> --confirm
```

## Contents
- `env/lean-toolchain`, `env/lake-manifest.json`, `env/lakefile.toml`, `env/environment-lock.json`
- `spec/problem.md`
- `spec/target_statements/nd_math01..10.lean` (10 Stage-A-verified pure-Mathlib target files)
- `spec/audit_witnesses/nd_math01..10_witness.lean` (10 executable non-vacuity witnesses)
- `spec/audit_drafts/nd_math01..10.audit_receipt.json` (10 pre-drafted Stage A+B receipts ready for Stage C sign-off)
- `scripts/check-stage-a-purity.mjs`, `scripts/seed-math-mvp.ts`, `scripts/freeze-math-mvp.ts`, `apply-math-fixture.mjs`
- `tests/mathMvpFixture.test.ts`
- `REVIEW_BEFORE_FREEZE.md`
