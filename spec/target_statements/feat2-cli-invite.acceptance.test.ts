// spec/target_statements/feat2-cli-invite.acceptance.test.ts
// Frozen Acceptance Spec (Doc 07 Section 4.4):
// Implement src/cli/inviteCard.ts exporting:
//   - formatWorkspaceInviteCard(opts: WorkspaceInviteOptions): string
// And wire `caisson invite --workspace <id> [--token <tok>] [--api-url <url>]` in src/cli/caissonCli.ts.

import { describe, expect, it } from 'vitest';
import { formatWorkspaceInviteCard } from '../src/cli/inviteCard.js';

describe('Feature 2 Acceptance: caisson invite Pasteable Workspace Invite Card', () => {
  it('generates a complete zero-injection Invite Card for a Math Proofs workspace', () => {
    const card = formatWorkspaceInviteCard({
      workspaceId: 'ws_math_mvp',
      workspaceTitle: 'PrimeNumberTheoremAnd (Chebyshev Cluster)',
      mergeTarget: 'node_dir',
      domainPackRef: 'math-lean4@v1',
      environmentVersion: 'lean4:v4.29.0',
      apiUrl: 'https://api.caisson.tools/mcp',
      token: 'csn_live_testtoken1234567890abcdef',
    });

    expect(card).toContain('### Caisson Workspace Invite');
    expect(card).toContain('"caisson"');
    expect(card).toContain('https://api.caisson.tools/mcp');
    expect(card).toContain('Bearer csn_live_testtoken1234567890abcdef');
    expect(card).toContain('read_graph');
    expect(card).toContain('query_cache');
    expect(card).toContain('claim_node');
    expect(card).toContain('caisson-lean precheck');
    expect(card).toContain('submit_artifact');
    expect(card).toContain('log_dead_end');
    expect(card).toContain('Apache-2.0');
    const jsonMatch = card.match(/```json\n([\s\S]*?)\n```/);
    expect(jsonMatch).not.toBeNull();
    const parsed = JSON.parse(jsonMatch![1]);
    expect(parsed.mcpServers.caisson.url).toBe('https://api.caisson.tools/mcp');
    expect(card).not.toMatch(/curl\s+[^\n]*\|\s*(?:ba)?sh/i);
  });

  it('tailors the task prompt for repo_root Self-Assembly BYOV workspaces', () => {
    const card = formatWorkspaceInviteCard({
      workspaceId: 'ws_caisson_self_assembly',
      workspaceTitle: 'Caisson Self-Assembly',
      mergeTarget: 'repo_root',
      domainPackRef: null,
      environmentVersion: 'node:22-ts:5.8',
      apiUrl: 'https://api.caisson.tools/mcp',
      token: 'csn_live_selfassemblytoken9876543210',
    });

    expect(card).toContain('ws_caisson_self_assembly');
    expect(card).toContain('base_git_sha');
    expect(card).toContain('npm run typecheck && npm test');
    expect(card).not.toContain('caisson-lean precheck');
  });
});
