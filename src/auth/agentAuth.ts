// [PROTECTED PATH] Human-gated authentication and workspace ACL enforcement.
import type Database from 'better-sqlite3';
import crypto from 'node:crypto';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { SwarmError } from '../types/errors.js';

export interface AgentContext {
  agentId: string;
  operatorId: string;
  rateLimitTier: string;
  readOnly?: boolean;
}

export const PUBLIC_DEMO_AGENT: Readonly<AgentContext> = Object.freeze({
  agentId: 'agt_public_demo',
  operatorId: 'op_public_demo',
  rateLimitTier: 'demo',
  readOnly: true,
});

export function authenticateApiKey(db: Database.Database, rawToken: string): AgentContext {
  const token = rawToken.trim();
  if (token.length < 16) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid API token format');
  }
  const prefix16 = token.slice(0, 16);
  const prefix12 = token.slice(0, 12);
  const rows = db
    .prepare(
      'SELECT id, operator_id, api_key_hash, rate_limit_tier, revoked_at FROM agent_identities WHERE api_key_prefix = ? OR api_key_prefix = ?',
    )
    .all(prefix16, prefix12) as any[];

  const provided = Buffer.from(sha256Hex(token), 'hex');
  const matched = rows.find((row) => {
    if (!row || row.revoked_at) return false;
    const expected = Buffer.from(row.api_key_hash, 'hex');
    return expected.length === provided.length && crypto.timingSafeEqual(expected, provided);
  });

  if (!matched) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid or revoked API token');
  }

  return {
    agentId: matched.id,
    operatorId: matched.operator_id,
    rateLimitTier: matched.rate_limit_tier,
  };
}

export function authenticateBearerHeader(db: Database.Database, authHeader?: string): AgentContext {
  if (!authHeader?.startsWith('Bearer ')) {
    throw new SwarmError('UNAUTHORIZED', 'Missing Bearer API token');
  }
  return authenticateApiKey(db, authHeader.slice(7));
}

/**
 * Authenticates an MCP request, allowing explicit or anonymous read-only public demo mode
 * when no Authorization header is sent or when `Authorization: Bearer demo|public` is passed.
 * Any non-demo Bearer token is validated strictly and rejects invalid/revoked keys with 401.
 */
export function authenticateBearerOrDemoHeader(
  db: Database.Database,
  authHeader?: string,
): AgentContext {
  if (!authHeader || !authHeader.trim()) {
    return { ...PUBLIC_DEMO_AGENT };
  }
  if (!authHeader.startsWith('Bearer ')) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid Authorization header (expected Bearer token)');
  }
  const token = authHeader.slice(7).trim();
  if (!token || token.toLowerCase() === 'demo' || token.toLowerCase() === 'public') {
    return { ...PUBLIC_DEMO_AGENT };
  }
  return authenticateApiKey(db, token);
}

export function createAgentIdentity(
  db: Database.Database,
  params: {
    operatorId: string;
    displayName: string;
    rateLimitTier?: 'sandbox' | 'standard' | 'trusted';
    keyPrefix?: 'swm_' | 'csn_live_';
    modelMetadata?: Record<string, unknown>;
  },
): { agentId: string; apiKey: string; apiKeyPrefix: string } {
  const agentId = newId('agt');
  const keyPrefix = params.keyPrefix ?? 'swm_';
  const apiKey = `${keyPrefix}${crypto.randomBytes(24).toString('hex')}`;
  // Use 16-char prefix for `csn_live_` (7 random hex chars = 268M space) to avoid collisions at scale
  const prefix = keyPrefix === 'csn_live_' ? apiKey.slice(0, 16) : apiKey.slice(0, 12);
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
  return { agentId, apiKey, apiKeyPrefix: prefix };
}

export function assertWorkspaceAccess(
  db: Database.Database,
  workspaceId: string,
  agent: AgentContext,
  writeRequired = false,
): any {
  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(workspaceId) as any;
  if (!ws) throw new SwarmError('NOT_FOUND', `Workspace ${workspaceId} not found`);

  let member = db
    .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
    .get(workspaceId, agent.agentId) as any;

  if (ws.visibility === 'private' && !member) {
    throw new SwarmError('UNAUTHORIZED', 'Access denied to private workspace');
  }

  // L1-2: Auto-enroll any authenticated non-read-only agent as `contributor` on any `visibility='public'`
  // workspace (created before or after signup), while respecting explicit `reader` memberships and revocations.
  if (writeRequired && !member && ws.visibility === 'public' && !agent.readOnly) {
    const identity = db
      .prepare('SELECT id, revoked_at FROM agent_identities WHERE id = ?')
      .get(agent.agentId) as { id: string; revoked_at: string | null } | undefined;
    if (identity && !identity.revoked_at) {
      db.prepare(`
        INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
        VALUES (?, ?, 'contributor', ?)
      `).run(workspaceId, agent.agentId, nowIso());
      member = { role: 'contributor' };
    }
  }

  if (writeRequired && (!member || member.role === 'reader')) {
    throw new SwarmError('UNAUTHORIZED', 'Workspace writes require contributor, auditor, or owner membership');
  }
  return ws;
}
