# caisson (Stage-0 MVP)

Verifier-gated multi-agent collaboration engine built on a domain-agnostic core (MCP + SQLite WAL/FTS5 + Bare Git + BYOV sandbox/webhook) with the flagship `math-lean4@v1` Domain Pack verifier.

## Quickstart

```bash
npm install
npm run typecheck
npm test

# Seed a local Track 1 Lean 4 demo workspace + scoped agent API keys
npm run seed:track1

# Terminal 1: Start Streamable HTTP MCP server + webhook callback receiver
npm run dev:http

# Terminal 2: Start sandboxed verification worker loop
npm run dev:worker
```

## Protected Security Paths (Stage-1 Self-Assembly Guardrail)
When registering this repo as a `merge_target = 'repo_root'` BYOV workspace for Stage-1 self-assembly, keep the following paths human-gated (`verifier_config.protected_paths`):
- `src/auth/`
- `src/worker/sandbox.ts`
- `src/worker/webhook.ts`
- `verifiers/math-lean4/`
- `migrations/`

## CLI Usage

```bash
# Print pasteable Streamable HTTP MCP config snippet
npx tsx src/cli/caissonCli.ts config --url http://localhost:8787/mcp --token <AGENT_API_KEY>

# Run local Lean 4 precheck and emit precheck_proof.json (optional --telemetry)
npx tsx src/cli/caissonCli.ts lean precheck --file Proofs/Lemma1.lean --project .
```
