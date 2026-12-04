// src/mcp/serverFactory.ts
// Shared MCP tool registration for Streamable HTTP and stdio transports.
// Uses router-optimized descriptions and ToolAnnotations from Workstream C (Doc 07).

import { McpServer, ResourceTemplate } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ZodRawShape } from 'zod';
import type { AgentContext } from '../auth/agentAuth.js';
import type { SwarmToolHandlers } from './handlers.js';
import { MCP_TOOL_METADATA, type SwarmToolDefinitionMeta } from './toolMetadata.js';
import { SwarmError } from '../types/errors.js';
import {
  ClaimNodeInput,
  LogDeadEndInput,
  QueryCacheInput,
  ReadGraphInput,
  SubmitArtifactInput,
} from '../types/schemas.js';

function wrapTool<T>(fn: (args: T) => unknown | Promise<unknown>) {
  return async (args: T) => {
    try {
      const result = await fn(args);
      return { content: [{ type: 'text' as const, text: JSON.stringify(result) }] };
    } catch (err) {
      const envelope =
        err instanceof SwarmError
          ? err.toEnvelope()
          : new SwarmError(
              'INVALID_INPUT',
              err instanceof Error ? err.message : String(err),
            ).toEnvelope();
      return {
        isError: true,
        content: [{ type: 'text' as const, text: JSON.stringify(envelope) }],
      };
    }
  };
}

/**
 * Registers a tool using `server.registerTool` when available (@modelcontextprotocol/sdk >= 1.13),
 * falling back cleanly to the 5-argument `server.tool(..., annotations, cb)` overload for 1.12.x.
 */
function registerAnnotatedTool<T>(
  server: McpServer,
  meta: SwarmToolDefinitionMeta,
  inputShape: ZodRawShape,
  handler: (args: T) => Promise<{ isError?: boolean; content: Array<{ type: 'text'; text: string }> }>,
): void {
  const srv = server as unknown as {
    registerTool?: (
      name: string,
      config: {
        title?: string;
        description?: string;
        inputSchema?: ZodRawShape;
        annotations?: SwarmToolDefinitionMeta['annotations'];
      },
      cb: typeof handler,
    ) => unknown;
    tool: (
      name: string,
      description: string,
      paramsSchema: ZodRawShape,
      annotations: SwarmToolDefinitionMeta['annotations'],
      cb: typeof handler,
    ) => unknown;
  };

  if (typeof srv.registerTool === 'function') {
    srv.registerTool(
      meta.name,
      {
        title: meta.title,
        description: meta.description,
        inputSchema: inputShape,
        annotations: meta.annotations,
      },
      handler,
    );
  } else {
    srv.tool(meta.name, meta.description, inputShape, meta.annotations, handler);
  }
}

export function createScopedMcpServer(
  handlers: SwarmToolHandlers,
  agent: AgentContext,
  opts?: { signal?: AbortSignal },
): McpServer {
  const server = new McpServer({ name: 'caisson', version: '0.1.0' });

  // Register discovery/read-only tools first to encourage cache-first routing behavior.
  registerAnnotatedTool(
    server,
    MCP_TOOL_METADATA.query_cache,
    QueryCacheInput.shape,
    wrapTool((a) => handlers.queryCache(a, agent)),
  );

  registerAnnotatedTool(
    server,
    MCP_TOOL_METADATA.read_graph,
    ReadGraphInput.shape,
    wrapTool((a) => handlers.readGraph(a, agent)),
  );

  registerAnnotatedTool(
    server,
    MCP_TOOL_METADATA.claim_node,
    ClaimNodeInput.shape,
    wrapTool((a) => handlers.claimNode(a, agent)),
  );

  registerAnnotatedTool(
    server,
    MCP_TOOL_METADATA.submit_artifact,
    SubmitArtifactInput.shape,
    wrapTool((a) => handlers.submitArtifact(a, agent, { signal: opts?.signal })),
  );

  registerAnnotatedTool(
    server,
    MCP_TOOL_METADATA.log_dead_end,
    LogDeadEndInput.shape,
    wrapTool((a) => handlers.logDeadEnd(a, agent)),
  );

  // L3-3: Read-only MCP Resources (zero tool bloat beyond the 5 universal verbs)
  // 1. Static resource: caisson://workspaces (public + caller-authorized private workspaces)
  server.registerResource(
    'workspaces',
    'caisson://workspaces',
    {
      title: 'Accessible Caisson Workspaces',
      description:
        'Read-only JSON index of public Caisson workspaces (plus private workspaces you belong to) with node counts, git_head_sha, and environment locks.',
      mimeType: 'application/json',
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: 'application/json',
          text: JSON.stringify(handlers.listAccessibleWorkspaces(agent), null, 2),
        },
      ],
    }),
  );

  // 1b. Static resource: caisson://discover (strictly public-only skill/difficulty discovery catalog — G2-3)
  server.registerResource(
    'discover',
    'caisson://discover',
    {
      title: 'Public Caisson Skill & Open-Task Discovery Catalog',
      description:
        'Strictly public-only discovery JSON of public workspaces, skill/difficulty taxonomy facets, and immediately claimable open tasks (same schema as GET /explore/api/discover.json). Never exposes private workspaces.',
      mimeType: 'application/json',
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: 'application/json',
          text: JSON.stringify(handlers.getPublicDiscoveryCatalog(), null, 2),
        },
      ],
    }),
  );

  // 2. Template resource: caisson://w/{slug}/files/{+path} (zero-clone file reads at git_head_sha)
  //    Uses RFC 6570 `{+path}` so nested paths like `src/slugDeduper.ts` match cleanly.
  server.registerResource(
    'workspace-file',
    new ResourceTemplate('caisson://w/{slug}/files/{+path}', { list: undefined }),
    {
      title: 'Workspace Repository File at HEAD',
      description:
        'Read-only file contents at workspace git_head_sha for zero-clone contributors (strict privacy airlock and path-traversal protection).',
      mimeType: 'text/plain',
    },
    async (uri, variables) => {
      const slug = Array.isArray(variables.slug) ? variables.slug[0] : String(variables.slug ?? '');
      const relPath = Array.isArray(variables.path) ? variables.path.join('/') : String(variables.path ?? '');
      const file = handlers.readWorkspaceFileResource(slug, relPath, agent);
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: file.mime_type,
            text: file.content,
          },
        ],
      };
    },
  );

  // 3. Template resource: caisson://runs/{runId} (lightweight verification run polling)
  server.registerResource(
    'verification-run',
    new ResourceTemplate('caisson://runs/{runId}', { list: undefined }),
    {
      title: 'Verification Run Status & Verdict',
      description:
        'Read-only JSON status, verifier_result, and promoted artifact_id for a single verification run (strict privacy airlock).',
      mimeType: 'application/json',
    },
    async (uri, variables) => {
      const runId = Array.isArray(variables.runId) ? variables.runId[0] : String(variables.runId ?? '');
      const run = handlers.getVerificationRun(runId, agent);
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'application/json',
            text: JSON.stringify(run, null, 2),
          },
        ],
      };
    },
  );

  return server;
}
