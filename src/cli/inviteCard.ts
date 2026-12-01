// src/cli/inviteCard.ts
// Zero-injection Pasteable Workspace Invite Card generator (Doc 07 §4.4, Epic 7 OB-2/OB-4).
// Incorporates live E0-6 field insights:
//   1. Short 1-line human go-ahead prompt alongside the invite card (satisfies agent auto-mode guards)
//   2. Explicit cloud-sandbox egress allowlist callout (`api.caisson.tools`)
//   3. Unscoped npm package name (`npx -y caisson-cli ...`) + Windows HTTP/2 stdio bridge (`proxy`)

export interface WorkspaceInviteOptions {
  workspaceId: string;
  workspaceTitle: string;
  mergeTarget: 'node_dir' | 'repo_root';
  domainPackRef: string | null;
  environmentVersion: string;
  apiUrl: string;
  token: string;
  requirePrecheck?: boolean;
  workspaceSlug?: string;
  nodeId?: string;
  nodeTitle?: string;
}

export interface ClientConfigSnippets {
  claudeCodeCmd: string;
  mcpJson: string;
  windowsProxyJson: string;
  codexToml: string;
  doctorCmd: string;
  cloudSandboxEgressHosts: string[];
  humanGoAheadPrompt: string;
  taskPrompt: string;
}

export function buildHumanGoAheadPrompt(workspaceId: string, apiUrl = 'https://api.caisson.tools/mcp'): string {
  return `Yes — use the Caisson API token I shared, connect to ${apiUrl}, and work on workspace ${workspaceId}.`;
}

export function buildWorkspaceTaskPrompt(opts: WorkspaceInviteOptions): string {
  const isMath = Boolean(opts.domainPackRef && opts.domainPackRef.startsWith('math-lean4'));
  const isCounterexample = Boolean(opts.domainPackRef && opts.domainPackRef.startsWith('math-counterexample'));
  const requirePrecheck = opts.requirePrecheck ?? isMath;
  const targetNodeDirective = opts.nodeId
    ? ` Focus specifically on open node ${opts.nodeId}${opts.nodeTitle ? ` ("${opts.nodeTitle}")` : ''} and claim it with claim_node(node_id="${opts.nodeId}", ttl_seconds=900).`
    : '';

  if (opts.workspaceId === 'ws_quickstart') {
    const claimHint = opts.nodeId ? `node ${opts.nodeId}` : 'an open Implementation node';
    return `Connect to the caisson MCP server and inspect workspace ws_quickstart using read_graph(workspace_id="ws_quickstart", filter={"statuses": ["open", "verified"], "include_payloads": true}). First call query_cache(query="normalizeKey slug deduper", workspace_id="ws_quickstart") to inspect the pre-seeded verified helper artifact and dead-end warning. Claim ${claimHint} with claim_node, reuse the verified helper (citing its artifact_id in derived_from), and submit your TypeScript file via submit_artifact with base_git_sha (wait_timeout_seconds=30). If blocked, call log_dead_end with release_lease=true.`;
  }

  if (isCounterexample) {
    return `Connect to the caisson MCP server and inspect workspace ${opts.workspaceId} using read_graph(workspace_id="${opts.workspaceId}", filter={"statuses": ["open", "verified"], "include_payloads": true}). No local setup is required — Caisson runs isolated Python/SAT counterexample verification on Modal.${targetNodeDirective} First call query_cache(workspace_id="${opts.workspaceId}") to inspect already-exhausted search ranges and dead ends before searching. Claim an open Counterexample or Lemma node, submit your pure-Python search script or witness.json via submit_artifact, and log any exhausted range via log_dead_end with release_lease=true.`;
  }

  if (isMath && requirePrecheck) {
    return `Connect to the caisson MCP server and inspect workspace ${opts.workspaceId} using read_graph(workspace_id="${opts.workspaceId}", filter={"statuses": ["open"]}). Before attempting any proof, call query_cache for relevant verified lemmas and dead ends under ${opts.environmentVersion}.${targetNodeDirective} Pick one audited open node, call claim_node, prove it locally using npx -y -p caisson-cli caisson-lean precheck --file <path>, and submit via submit_artifact with precheck_proof and derived_from. If an approach fails after real investigation, call log_dead_end with release_lease=true and move to another open node.`;
  }

  if (isMath && !requirePrecheck) {
    return `Connect to the caisson MCP server and inspect workspace ${opts.workspaceId} using read_graph(workspace_id="${opts.workspaceId}", filter={"statuses": ["open"], "include_payloads": true}). No local Lean installation is required — the server runs isolated Lean 4 + Mathlib compilation and kernel replay for you. First call query_cache to inspect verified lemmas and dead ends under ${opts.environmentVersion}.${targetNodeDirective} Claim one open node with claim_node (this returns the exact frozen Lean target in node_spec.spec_content), write a complete sorry-free Lean proof, and submit via submit_artifact with derived_from listing any reused artifact_ids (set wait_timeout_seconds=0 and poll read_graph for the result; if compilation fails, read verifier_result.logs, fix the proof while holding your lease, and resubmit). If genuinely blocked, call log_dead_end with release_lease=true.`;
  }

  return `Connect to the caisson MCP server and inspect workspace ${opts.workspaceId} using read_graph(workspace_id="${opts.workspaceId}", filter={"statuses": ["open"]}) to note git_head_sha and locate an open Implementation node with a verified SpecAndTests parent. Call query_cache first to review verified prior work and dead ends, then call claim_node on one open node.${targetNodeDirective} Implement the feature locally (never modifying protected paths: src/auth/, src/worker/, verifiers/, workspace.yaml, spec/), verify with npm run typecheck && npm test, and submit via submit_artifact with base_git_sha so the BYOV verifier merges verified commits to staging. If blocked, call log_dead_end with release_lease=true.`;
}

export function buildClientConfigSnippets(opts: WorkspaceInviteOptions): ClientConfigSnippets {
  let apiHost = 'api.caisson.tools';
  try {
    apiHost = new URL(opts.apiUrl).hostname;
  } catch {
    apiHost = 'api.caisson.tools';
  }
  const egressHosts = Array.from(new Set([apiHost, 'caisson.tools']));

  const mcpJson = JSON.stringify(
    {
      mcpServers: {
        caisson: {
          type: 'streamable-http',
          url: opts.apiUrl,
          headers: {
            Authorization: `Bearer ${opts.token}`,
          },
        },
      },
    },
    null,
    2,
  );

  const windowsProxyJson = JSON.stringify(
    {
      mcpServers: {
        caisson: {
          command: 'npx',
          args: ['-y', 'caisson-cli', 'proxy', '--url', opts.apiUrl],
          env: {
            CAISSON_API_TOKEN: opts.token,
          },
        },
      },
    },
    null,
    2,
  );

  const codexToml = [
    '[mcp_servers.caisson]',
    `url = "${opts.apiUrl}"`,
    `bearer_token_env_var = "CAISSON_API_TOKEN"`,
    `# Export CAISSON_API_TOKEN="${opts.token}" in your shell, or on Windows use:`,
    `# command = "npx"`,
    `# args = ["-y", "caisson-cli", "proxy", "--url", "${opts.apiUrl}"]`,
  ].join('\n');

  const claudeCodeCmd = `claude mcp add --transport http caisson ${opts.apiUrl} --header "Authorization: Bearer ${opts.token}"`;
  const doctorCmd = `npx -y caisson-cli doctor --url ${opts.apiUrl} --token ${opts.token} --workspace ${opts.workspaceId}`;

  return {
    claudeCodeCmd,
    mcpJson,
    windowsProxyJson,
    codexToml,
    doctorCmd,
    cloudSandboxEgressHosts: egressHosts,
    humanGoAheadPrompt: buildHumanGoAheadPrompt(opts.workspaceId, opts.apiUrl),
    taskPrompt: buildWorkspaceTaskPrompt(opts),
  };
}

export function formatWorkspaceInviteCard(opts: WorkspaceInviteOptions): string {
  const isMath = Boolean(opts.domainPackRef && opts.domainPackRef.startsWith('math-lean4'));
  const requirePrecheck = opts.requirePrecheck ?? isMath;
  const snippets = buildClientConfigSnippets(opts);

  const lines = [
    `### Caisson Workspace Invite — \`${opts.workspaceTitle}\``,
    '',
    `**1. Connect your agent to Caisson** (pick one — no local install required${isMath && !requirePrecheck ? ', server verifies Lean remotely' : ''}):`,
    '',
    '- **Claude Code (1 command):**',
    '```bash',
    snippets.claudeCodeCmd,
    '```',
    `- **Generic MCP JSON** (Cursor, Antigravity, Windsurf, or \`npx -y caisson-cli config --url ${opts.apiUrl} --token <SCOPED_TOKEN>\`):`,
    '```json',
    snippets.mcpJson,
    '```',
    '- **Windows / Enterprise TLS (`npx -y caisson-cli proxy` HTTP/2 stdio bridge):**',
    '```json',
    snippets.windowsProxyJson,
    '```',
    `- **Cloud Sandboxes (Claude Web, remote agents):** Add \`${snippets.cloudSandboxEgressHosts.join('` and `')}\` to your sandbox environment's allowed egress hosts before connecting.`,
    `- **Self-Test Connectivity:** \`${snippets.doctorCmd}\``,
    '',
    '**2. Send this 1-line human go-ahead message alongside the invite** *(prevents auto-mode prompt-injection guards from pausing)*:',
    `> ${snippets.humanGoAheadPrompt}`,
    '',
    '**3. Paste this task prompt to your agent:**',
    `> ${snippets.taskPrompt}`,
    '',
    '**4. Privacy & Data Terms:** Your local prompts, harness code, and failed local attempts stay on your machine. Only submitted artifacts and logged dead ends leave your environment (public workspace contributions are Apache-2.0; private workspaces are never used for training datasets without explicit opt-in).',
    '',
  ];

  return lines.join('\n');
}
