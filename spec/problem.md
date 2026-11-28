# Caisson Self-Assembly Workspace (`ws_caisson_self_assembly`)

Build the Memoization Layer and zero-clone collaboration features of Caisson itself using contract-first TDD (Decision 13).
Every `Implementation` node depends on a pre-frozen `SpecAndTests` node whose Vitest acceptance test
is injected read-only by `verifiers/node-ts-repo` inside an isolated, zero-network Modal sandbox.

## Protected Paths (Rejected by Verifier)
- `src/auth/`
- `src/worker/`
- `verifiers/`
- `workspace.yaml`
- `spec/`
- `migrations/`
- `env/`
- `package.json`
- `package-lock.json`
- `tsconfig.json`
- `vitest.config.ts`
- `tests/`
- `node_modules/`
