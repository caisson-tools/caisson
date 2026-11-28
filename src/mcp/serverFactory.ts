// src/mcp/serverFactory.ts
// Shared MCP tool registration for Streamable HTTP and stdio transports.
// Uses router-optimized descriptions and ToolAnnotations from Workstream C (Doc 07).

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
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

export function createScopedMcpServer(handlers: SwarmToolHandlers, agent: AgentContext): McpServer {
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
    wrapTool((a) => handlers.submitArtifact(a, agent)),
  );

  registerAnnotatedTool(
    server,
    MCP_TOOL_METADATA.log_dead_end,
    LogDeadEndInput.shape,
    wrapTool((a) => handlers.logDeadEnd(a, agent)),
  );

  return server;
}
