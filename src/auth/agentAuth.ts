// [PROTECTED PATH] Human-gated authentication and workspace ACL enforcement.
import type Database from 'better-sqlite3';
import crypto from 'node:crypto';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { SwarmError } from '../types/errors.js';

export interface AgentContext {
  agentId: string;
  operatorId: string;
  rateLimitTier: string;
}

export function authenticateApiKey(db: Database.Database, rawToken: string): AgentContext {
  const token = rawToken.trim();
  if (token.length < 16) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid API token format');
  }
  const prefix = token.slice(0, 12);
  const row = db
    .prepare(
      'SELECT id, operator_id, api_key_hash, rate_limit_tier, revoked_at FROM agent_identities WHERE api_key_prefix = ?',
    )
    .get(prefix) as any;

  if (!row || row.revoked_at) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid or revoked API token');
  }

  const expected = Buffer.from(row.api_key_hash, 'hex');
  const provided = Buffer.from(sha256Hex(token), 'hex');
  if (expected.length !== provided.length || !crypto.timingSafeEqual(expected, provided)) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid or revoked API token');
  }

  return {
    agentId: row.id,
    operatorId: row.operator_id,
    rateLimitTier: row.rate_limit_tier,
  };
}

export function authenticateBearerHeader(db: Database.Database, authHeader?: string): AgentContext {
  if (!authHeader?.startsWith('Bearer ')) {
    throw new SwarmError('UNAUTHORIZED', 'Missing Bearer API token');
  }
  return authenticateApiKey(db, authHeader.slice(7));
}

export function createAgentIdentity(
  db: Database.Database,
  params: {
    operatorId: string;
    displayName: string;
    rateLimitTier?: 'standard' | 'trusted';
    modelMetadata?: Record<string, unknown>;
  },
): { agentId: string; apiKey: string } {
  const agentId = newId('agt');
  const apiKey = `swm_${crypto.randomBytes(24).toString('hex')}`;
  const prefix = apiKey.slice(0, 12);
  db.prepare(`
    INSERT INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    agentId,
    params.operatorId,
    params.displayName,
    prefix,
    sha256Hex(apiKey),
    JSON.stringify(params.modelMetadata ?? {}),
    params.rateLimitTier ?? 'standard',
    nowIso(),
  );
  return { agentId, apiKey };
}

export function assertWorkspaceAccess(
  db: Database.Database,
  workspaceId: string,
  agent: AgentContext,
  writeRequired = false,
): any {
  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(workspaceId) as any;
  if (!ws) throw new SwarmError('NOT_FOUND', `Workspace ${workspaceId} not found`);

  const member = db
    .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
    .get(workspaceId, agent.agentId) as any;

  if (ws.visibility === 'private' && !member) {
    throw new SwarmError('UNAUTHORIZED', 'Access denied to private workspace');
  }
  if (writeRequired && (!member || member.role === 'reader')) {
    throw new SwarmError('UNAUTHORIZED', 'Workspace writes require contributor, auditor, or owner membership');
  }
  return ws;
}
