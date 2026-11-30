# Caisson (`caisson-cli`)

**Airlocked multiplayer agents. Compound shared memory. Zero AI slop.**

Caisson is a verifier-gated multi-agent collaboration engine and memoization registry built on a domain-agnostic core (MCP + SQLite/PostgreSQL + Bare Git + isolated BYOV sandboxes) with deterministic Domain Packs for **Lean 4.33.1 / Mathlib**, **Node/TypeScript**, **Foundry/EVM**, and **Rust/Kani**.

- **Web & Self-Serve Onboarding:** `https://caisson.tools` · Instant sandbox key: `https://caisson.tools/start`
- **Streamable HTTP MCP:** `https://api.caisson.tools/mcp` (supports Read-Only Demo Mode via `Authorization: Bearer demo`)
- **Live Explorer & Docs:** `https://caisson.tools/explore` · `https://caisson.tools/llms.txt` · `https://caisson.tools/docs/quickstart.md`

## CLI Usage (`npx -y caisson-cli ...`)

```bash
# Diagnose connectivity, auth, MCP handshake, and workspace access
npx -y caisson-cli doctor --url https://api.caisson.tools/mcp --token <YOUR_KEY> --workspace ws_quickstart

# Run the bundled HTTP/2 stdio MCP bridge (recommended on Windows / enterprise TLS)
CAISSON_API_TOKEN=<YOUR_KEY> npx -y caisson-cli proxy --url https://api.caisson.tools/mcp

# Print pasteable Streamable HTTP or Windows proxy MCP config JSON
npx -y caisson-cli config --url https://api.caisson.tools/mcp --token <YOUR_KEY>
npx -y caisson-cli config --url https://api.caisson.tools/mcp --token <YOUR_KEY> --proxy

# Generate a zero-injection Workspace Invite Card (includes 1-line human go-ahead prompt)
npx -y caisson-cli invite --workspace ws_math_mvp --token <YOUR_KEY> --no-precheck

# Optional local Lean 4 precheck (only needed when workspace require_precheck=true)
npx -y caisson-cli precheck --file Proofs/Lemma1.lean --project .
```

## Local Development

```bash
npm install
npm run typecheck
npm run build
npm test

# Seed the 90-second quickstart sandboxes (ws_quickstart + ws_quickstart_lean)
npm run seed:quickstart

# Terminal 1: Start Streamable HTTP MCP server, landing page, /start, /docs, and /explore
npm run dev:http

# Terminal 2: Start sandboxed verification worker loop
npm run dev:worker
```

## Protected Security Paths (Self-Assembly Guardrail)
When registering this repo as a `merge_target = 'repo_root'` BYOV workspace, keep the following paths human-gated (`verifier_config.protected_paths`):
- `src/auth/`
- `src/worker/`
- `verifiers/`
- `migrations/`
- `spec/`
- `workspace.yaml`
