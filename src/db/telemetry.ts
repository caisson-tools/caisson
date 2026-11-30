import type Database from 'better-sqlite3';
import { newId, nowIso } from './sqlite.js';

export type McpToolName =
  | 'read_graph'
  | 'query_cache'
  | 'claim_node'
  | 'submit_artifact'
  | 'log_dead_end';

export function logMcpEvent(
  db: Database.Database,
  params: {
    agentId: string;
    workspaceId?: string | null;
    nodeId?: string | null;
    toolName: McpToolName;
    outcomeCode: string;
    returnedIds?: string[];
    latencyMs: number;
  },
): void {
  db.prepare(`
    INSERT INTO mcp_tool_events
      (id, agent_id, workspace_id, node_id, tool_name, outcome_code, returned_ids, latency_ms, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    newId('evt'),
    params.agentId,
    params.workspaceId ?? null,
    params.nodeId ?? null,
    params.toolName,
    params.outcomeCode,
    JSON.stringify(params.returnedIds ?? []),
    Math.max(0, Math.round(params.latencyMs)),
    nowIso(),
  );
}
