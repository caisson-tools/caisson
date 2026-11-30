// tests/mcpMetadata.test.ts
import { describe, expect, it } from 'vitest';
import { MCP_TOOL_METADATA, MCP_TOOL_ORDER } from '../src/mcp/toolMetadata.js';
import {
  ClaimNodeInput,
  LogDeadEndInput,
  QueryCacheInput,
  ReadGraphInput,
  SubmitArtifactInput,
} from '../src/types/schemas.js';

describe('Workstream C router-optimized MCP tool metadata', () => {
  it('defines all 5 universal tools with cache-first registration order', () => {
    expect(MCP_TOOL_ORDER).toEqual([
      'query_cache',
      'read_graph',
      'claim_node',
      'submit_artifact',
      'log_dead_end',
    ]);
    for (const name of MCP_TOOL_ORDER) {
      const meta = MCP_TOOL_METADATA[name];
      expect(meta.name).toBe(name);
      expect(meta.title.length).toBeGreaterThan(5);
      expect(meta.description.length).toBeGreaterThan(150);
    }
  });

  it('sets accurate non-destructive behavioral annotations to prevent unnecessary host modals', () => {
    expect(MCP_TOOL_METADATA.query_cache.annotations).toMatchObject({
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
    expect(MCP_TOOL_METADATA.read_graph.annotations).toMatchObject({
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
    for (const mutating of ['claim_node', 'submit_artifact', 'log_dead_end'] as const) {
      expect(MCP_TOOL_METADATA[mutating].annotations).toMatchObject({
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      });
    }
  });

  it('includes high-signal routing cues in tool descriptions', () => {
    expect(MCP_TOOL_METADATA.query_cache.description).toContain('CALL THIS FIRST');
    expect(MCP_TOOL_METADATA.read_graph.description).toContain('CALL THIS BEFORE claim_node');
    expect(MCP_TOOL_METADATA.claim_node.description).toContain('LEASE_CONFLICT');
    expect(MCP_TOOL_METADATA.submit_artifact.description).toContain('STALE_BASE');
    expect(MCP_TOOL_METADATA.submit_artifact.description).toContain('caisson-lean precheck');
    expect(MCP_TOOL_METADATA.submit_artifact.description).toContain('require_precheck=true');
    expect(MCP_TOOL_METADATA.query_cache.description).toContain('lean4:v4.33.1');
    expect(MCP_TOOL_METADATA.query_cache.description).not.toContain('lean4:v4.29.0');
    expect(MCP_TOOL_METADATA.log_dead_end.description).toContain('release_lease=true');
  });

  it('attaches .describe() guidance to key Zod schema parameters', () => {
    expect(QueryCacheInput.shape.query.description).toContain('Nat.Prime');
    expect(QueryCacheInput.shape.environment_version.description).toContain('lean4:v4.33.1');
    expect(QueryCacheInput.shape.include_dead_ends.description).toContain('failed approaches');
    expect(ReadGraphInput.shape.filter.unwrap().shape.include_payloads.description).toContain('context bloat');
    expect(ClaimNodeInput.shape.intent_summary.description).toContain('planned approach');
    expect(SubmitArtifactInput.shape.base_git_sha.description).toContain('repo_root');
    expect(SubmitArtifactInput.shape.derived_from.description).toContain('provenance');
    expect(SubmitArtifactInput.shape.precheck_proof.description).toContain('caisson-lean precheck');
    expect(LogDeadEndInput.shape.release_lease.description).toContain('open');
  });
});
