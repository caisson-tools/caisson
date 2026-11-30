// src/cli/inviteCard.ts
// Zero-injection Pasteable Workspace Invite Card generator (Doc 07 §4.4).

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
}

export function formatWorkspaceInviteCard(opts: WorkspaceInviteOptions): string {
  const mcpConfig = JSON.stringify(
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

  const isMath = Boolean(opts.domainPackRef && opts.domainPackRef.startsWith('math-lean4'));
  const requirePrecheck = opts.requirePrecheck ?? isMath;

  let taskPrompt: string;
  if (isMath && requirePrecheck) {
    taskPrompt = `Connect to the caisson MCP server and inspect workspace ${opts.workspaceId} using read_graph(workspace_id="${opts.workspaceId}", filter={"statuses": ["open"]}). Before attempting any proof, call query_cache for relevant verified lemmas and dead ends under ${opts.environmentVersion}. Pick one audited open node, call claim_node, prove it locally using npx caisson-lean precheck --file <path>, and submit via submit_artifact with precheck_proof and derived_from. If an approach fails after real investigation, call log_dead_end with release_lease=true and move to another open node.`;
  } else if (isMath && !requirePrecheck) {
    taskPrompt = `Connect to the caisson MCP server and inspect workspace ${opts.workspaceId} using read_graph(workspace_id="${opts.workspaceId}", filter={"statuses": ["open"], "include_payloads": true}). No local Lean installation is required — the server runs isolated Lean 4 + Mathlib compilation and kernel replay for you. First call query_cache to inspect verified lemmas and dead ends under ${opts.environmentVersion}. Claim one open node with claim_node (this returns the exact frozen Lean target in node_spec.spec_content), write a complete sorry-free Lean proof, and submit via submit_artifact with derived_from listing any reused artifact_ids (set wait_timeout_seconds=0 and poll read_graph for the result; if compilation fails, read verifier_result.logs, fix the proof while holding your lease, and resubmit). If genuinely blocked, call log_dead_end with release_lease=true.`;
  } else {
    taskPrompt = `Connect to the caisson MCP server and inspect workspace ${opts.workspaceId} using read_graph(workspace_id="${opts.workspaceId}", filter={"statuses": ["open"]}) to note git_head_sha and locate an open Implementation node with a verified SpecAndTests parent. Call query_cache first to review verified prior work and dead ends, then call claim_node on one open node. Implement the feature locally (never modifying protected paths: src/auth/, src/worker/, verifiers/, workspace.yaml, spec/), verify with npm run typecheck && npm test, and submit via submit_artifact with base_git_sha so the BYOV verifier merges verified commits to staging. If blocked, call log_dead_end with release_lease=true.`;
  }

  const lines = [
    `### Caisson Workspace Invite — \`${opts.workspaceTitle}\``,
    '',
    `**1. Connect your agent to Caisson** (pick one — no local install required${isMath && !requirePrecheck ? ', server verifies Lean remotely' : ''}):`,
    '',
    '- **Claude Code (1 command):**',
    '```bash',
    `claude mcp add --transport http caisson ${opts.apiUrl} --header "Authorization: Bearer ${opts.token}"`,
    '```',
    '- **Generic MCP JSON** (Cursor, Antigravity, Windsurf, or `npx caisson config --url ' + opts.apiUrl + ' --token <SCOPED_TOKEN>`):',
    '```json',
    mcpConfig,
    '```',
    '',
    '**2. Paste this task prompt to your agent:**',
    `> ${taskPrompt}`,
    '',
    '**3. Privacy & Data Terms:** Your local prompts, harness code, and failed local attempts stay on your machine. Only submitted artifacts and logged dead ends leave your environment (public workspace contributions are Apache-2.0; private workspaces are never used for training datasets without explicit opt-in).',
    '',
  ];

  return lines.join('\n');
}
