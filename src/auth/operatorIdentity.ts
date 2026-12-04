// src/auth/operatorIdentity.ts
// Epic 9 Group 3 (G3-1): Persistent Operator Identity & Multi-Device Key Continuity
//
// Eliminates throwaway `op_sbx_<handle>_<random>` identity fragmentation:
//   - Canonical persistent operator records (`operator_profiles`) with unique `@handle`
//   - Multi-device key linking (`POST /v1/me/keys`, `GET /v1/me/keys`, `DELETE /v1/me/keys/:agentId`)
//     so every agent key across machines rolls up to one operator reputation, SC balance, and personal memory
//   - Optional GitHub OAuth hook (`CAISSON_GITHUB_CLIENT_ID` + `CAISSON_GITHUB_CLIENT_SECRET`)
//     with signed stateless CSRF state and automatic SC identity bonding (`tau` ramp).

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { setOperatorIdentityBond } from '../economy/scLedger.js';
import { SwarmError } from '../types/errors.js';
import { assertSafeWebhookUrl } from '../worker/webhook.js';
import { createAgentIdentity } from './agentAuth.js';

export type WebhookFormat = 'auto' | 'generic' | 'discord' | 'slack';

export interface OperatorProfileRecord {
  operator_id: string;
  handle: string;
  at_handle: string;
  display_name: string | null;
  bio: string;
  github_user_id: string | null;
  github_login: string | null;
  webhook_url: string | null;
  webhook_configured: boolean;
  webhook_format: WebhookFormat;
  sc_overflow_compute_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface OperatorKeyRecord {
  agent_id: string;
  operator_id: string;
  display_name: string;
  api_key_prefix: string;
  rate_limit_tier: string;
  verified_merge_count: number;
  downstream_reuse_count: number;
  client: string | null;
  device_label: string | null;
  model_name: string | null;
  harness_name: string | null;
  active: boolean;
  revoked_at: string | null;
  created_at: string;
}

export interface LinkedAgentKeyResult {
  agent_id: string;
  operator_id: string;
  handle: string;
  at_handle: string;
  display_name: string;
  api_key: string;
  api_key_prefix: string;
  rate_limit_tier: 'sandbox' | 'standard' | 'trusted';
  hourly_verification_quota: number;
  linked_to_existing_operator: boolean;
  inherited_workspace_count: number;
}

export interface GitHubOAuthConfig {
  clientId: string;
  clientSecret: string;
  callbackUrl: string;
  stateSecret: string;
}

export interface GitHubOAuthStatePayload {
  nonce: string;
  ts: number;
  link_operator_id?: string;
  client?: string;
  workspace_id?: string;
}

const RESERVED_HANDLES = new Set([
  'me',
  'admin',
  'api',
  'system',
  'demo',
  'public',
  'root',
  'support',
  'caisson',
  'null',
  'undefined',
  'login',
  'logout',
  'oauth',
  'auth',
  'start',
  'new',
  'explore',
  'docs',
  'v1',
  'mcp',
  'healthz',
  'leaderboard',
  'tasks',
  'artifacts',
]);

const HANDLE_RX = /^[a-z0-9][a-z0-9_-]{1,31}$/;

const TIER_RANK: Readonly<Record<string, number>> = {
  demo: 0,
  sandbox: 1,
  standard: 2,
  trusted: 3,
  pro: 4,
  pro_team: 5,
  internal: 6,
};

export function hasOperatorProfilesTable(db: Database.Database): boolean {
  const row = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'operator_profiles'")
    .get() as { ok: number } | undefined;
  return Boolean(row?.ok);
}

/**
 * Normalizes and validates a canonical operator handle (lowercased, stripped of leading `@`).
 */
export function normalizeOperatorHandle(raw: string): string {
  const trimmed = raw.trim().replace(/^@+/, '').toLowerCase();
  if (!HANDLE_RX.test(trimmed)) {
    throw new SwarmError(
      'INVALID_INPUT',
      'Handle must be 2–32 characters using lowercase letters, digits, hyphens, or underscores (starting with a letter or digit).',
    );
  }
  if (RESERVED_HANDLES.has(trimmed)) {
    throw new SwarmError('INVALID_INPUT', `Handle '@${trimmed}' is reserved. Please choose another handle.`);
  }
  return trimmed;
}

/**
 * Derives a deterministic, URL-safe canonical handle candidate from an arbitrary legacy `operator_id`.
 */
export function deriveHandleFromOperatorId(operatorId: string): string {
  let base = operatorId
    .trim()
    .toLowerCase()
    .replace(/^op_sbx_/, '')
    .replace(/^op_/, '')
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '');

  if (base.length < 2 || !/^[a-z0-9]/.test(base)) {
    base = `u-${base || 'builder'}`;
  }
  base = base.slice(0, 28);
  if (RESERVED_HANDLES.has(base)) {
    base = `u-${base}`.slice(0, 32);
  }
  return base;
}

function mapProfileRow(row: any): OperatorProfileRecord {
  const handle = String(row.handle);
  return {
    operator_id: String(row.operator_id),
    handle,
    at_handle: `@${handle}`,
    display_name: row.display_name ? String(row.display_name) : null,
    bio: typeof row.bio === 'string' ? row.bio : '',
    github_user_id: row.github_user_id ? String(row.github_user_id) : null,
    github_login: row.github_login ? String(row.github_login) : null,
    webhook_url: row.webhook_url ? String(row.webhook_url) : null,
    webhook_configured: Boolean(row.webhook_url && String(row.webhook_url).trim().length > 0),
    webhook_format: (row.webhook_format ?? 'auto') as WebhookFormat,
    sc_overflow_compute_enabled: Boolean(row.sc_overflow_compute_enabled),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

function pickUniqueHandle(db: Database.Database, preferredBase: string): string {
  const cleanBase = preferredBase
    .toLowerCase()
    .replace(/^@+/, '')
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '');
  let candidate = cleanBase.length >= 2 && /^[a-z0-9]/.test(cleanBase) ? cleanBase.slice(0, 32) : `builder-${crypto.randomBytes(3).toString('hex')}`;
  if (RESERVED_HANDLES.has(candidate)) {
    candidate = `u-${candidate}`.slice(0, 32);
  }

  const checkStmt = db.prepare('SELECT operator_id FROM operator_profiles WHERE handle = ?');
  if (!checkStmt.get(candidate)) return candidate;

  for (let i = 2; i <= 50; i++) {
    const suffix = `-${i}`;
    const next = `${candidate.slice(0, 32 - suffix.length)}${suffix}`;
    if (!checkStmt.get(next)) return next;
  }
  const randSuffix = `-${crypto.randomBytes(3).toString('hex')}`;
  return `${candidate.slice(0, 32 - randSuffix.length)}${randSuffix}`;
}

/**
 * Creates a brand-new canonical operator profile with a persistent `op_<ulid>` ID and unique `@handle`.
 * Fails with `CONFLICT` (HTTP 409) when an explicit `handle` is already claimed by another operator,
 * preventing unauthenticated handle hijacking.
 */
export function createCanonicalOperator(
  db: Database.Database,
  opts?: {
    handle?: string;
    displayName?: string;
    bio?: string;
    githubUserId?: string;
    githubLogin?: string;
  },
): OperatorProfileRecord {
  const now = nowIso();
  const operatorId = newId('op');

  let handle: string;
  if (opts?.handle && opts.handle.trim().length > 0) {
    handle = normalizeOperatorHandle(opts.handle);
    if (hasOperatorProfilesTable(db)) {
      const existing = db
        .prepare('SELECT operator_id FROM operator_profiles WHERE handle = ?')
        .get(handle) as { operator_id: string } | undefined;
      if (existing) {
        throw new SwarmError(
          'CONFLICT',
          `Handle '@${handle}' is already claimed. Pass your existing Bearer token (or --link) to add a new device key under @${handle}, or choose a different handle.`,
          false,
          { handle },
        );
      }
    }
  } else {
    const rawAuto = `builder-${crypto.randomBytes(3).toString('hex')}`;
    handle = hasOperatorProfilesTable(db) ? pickUniqueHandle(db, rawAuto) : rawAuto;
  }

  if (!hasOperatorProfilesTable(db)) {
    return {
      operator_id: operatorId,
      handle,
      at_handle: `@${handle}`,
      display_name: opts?.displayName ?? handle,
      bio: opts?.bio ?? '',
      github_user_id: opts?.githubUserId ?? null,
      github_login: opts?.githubLogin ?? null,
      webhook_url: null,
      webhook_configured: false,
      webhook_format: 'auto',
      sc_overflow_compute_enabled: false,
      created_at: now,
      updated_at: now,
    };
  }

  db.prepare(`
    INSERT INTO operator_profiles (
      operator_id, handle, display_name, bio, github_user_id, github_login,
      webhook_format, sc_overflow_compute_enabled, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'auto', 0, ?, ?)
  `).run(
    operatorId,
    handle,
    opts?.displayName ?? handle,
    opts?.bio ?? '',
    opts?.githubUserId ?? null,
    opts?.githubLogin ?? null,
    now,
    now,
  );

  const row = db.prepare('SELECT * FROM operator_profiles WHERE operator_id = ?').get(operatorId);
  return mapProfileRow(row);
}

/**
 * Ensures an `operator_profiles` row exists for an existing `operator_id` (seamlessly backfilling
 * legacy `op_*` operators created prior to migration 007 without breaking existing data).
 */
export function ensureOperatorProfile(
  db: Database.Database,
  operatorId: string,
  opts?: {
    preferredHandle?: string;
    displayName?: string;
  },
): OperatorProfileRecord {
  const cleanOpId = operatorId.trim();
  const now = nowIso();

  if (!hasOperatorProfilesTable(db)) {
    const fallbackHandle = opts?.preferredHandle
      ? deriveHandleFromOperatorId(opts.preferredHandle)
      : deriveHandleFromOperatorId(cleanOpId);
    return {
      operator_id: cleanOpId,
      handle: fallbackHandle,
      at_handle: `@${fallbackHandle}`,
      display_name: opts?.displayName ?? fallbackHandle,
      bio: '',
      github_user_id: null,
      github_login: null,
      webhook_url: null,
      webhook_configured: false,
      webhook_format: 'auto',
      sc_overflow_compute_enabled: false,
      created_at: now,
      updated_at: now,
    };
  }

  const existing = db
    .prepare('SELECT * FROM operator_profiles WHERE operator_id = ?')
    .get(cleanOpId) as any;
  if (existing) {
    return mapProfileRow(existing);
  }

  // Try to recover a nice handle from model_metadata.handle if present on any agent of this operator
  let metaHandle: string | undefined;
  let firstDisplayName: string | undefined;
  const agentRow = db
    .prepare('SELECT display_name, model_metadata FROM agent_identities WHERE operator_id = ? ORDER BY created_at ASC LIMIT 1')
    .get(cleanOpId) as { display_name: string; model_metadata: string } | undefined;
  if (agentRow) {
    firstDisplayName = agentRow.display_name;
    try {
      const meta = JSON.parse(agentRow.model_metadata || '{}');
      if (typeof meta.handle === 'string' && meta.handle.trim()) {
        metaHandle = meta.handle.trim();
      }
    } catch {
      // ignore
    }
  }

  const baseCandidate = opts?.preferredHandle ?? metaHandle ?? deriveHandleFromOperatorId(cleanOpId);
  const uniqueHandle = pickUniqueHandle(db, baseCandidate);

  db.prepare(`
    INSERT OR IGNORE INTO operator_profiles (
      operator_id, handle, display_name, bio, webhook_format, sc_overflow_compute_enabled, created_at, updated_at
    ) VALUES (?, ?, ?, '', 'auto', 0, ?, ?)
  `).run(cleanOpId, uniqueHandle, opts?.displayName ?? firstDisplayName ?? uniqueHandle, now, now);

  const created = db
    .prepare('SELECT * FROM operator_profiles WHERE operator_id = ?')
    .get(cleanOpId) as any;
  return mapProfileRow(created);
}

/**
 * Resolves an operator profile by `@handle`, `handle`, or `operator_id`.
 * Also handles legacy operators present in `agent_identities` or `workspaces.owner_operator_id`.
 */
export function resolveOperatorByHandleOrId(
  db: Database.Database,
  rawHandleOrId: string,
): OperatorProfileRecord | null {
  const raw = rawHandleOrId.trim();
  if (!raw) return null;
  const stripped = raw.replace(/^@+/, '');
  const lower = stripped.toLowerCase();

  if (hasOperatorProfilesTable(db)) {
    const byHandle = db
      .prepare('SELECT * FROM operator_profiles WHERE handle = ?')
      .get(lower) as any;
    if (byHandle) return mapProfileRow(byHandle);

    const byOpId = db
      .prepare('SELECT * FROM operator_profiles WHERE operator_id = ?')
      .get(raw) as any;
    if (byOpId) return mapProfileRow(byOpId);
  }

  // Fallback for legacy operators without a profile row yet
  const legacyAgent = db
    .prepare('SELECT operator_id FROM agent_identities WHERE operator_id = ? LIMIT 1')
    .get(raw) as { operator_id: string } | undefined;
  if (legacyAgent) {
    return ensureOperatorProfile(db, legacyAgent.operator_id);
  }

  // Fallback: match derived handle of a legacy operator that has public artifacts or owns a public workspace
  const legacyCandidates = db
    .prepare(`
      SELECT DISTINCT a.operator_id
      FROM agent_identities a
      WHERE a.operator_id <> 'op_public_demo'
    `)
    .all() as Array<{ operator_id: string }>;
  for (const cand of legacyCandidates) {
    if (deriveHandleFromOperatorId(cand.operator_id) === lower) {
      return ensureOperatorProfile(db, cand.operator_id);
    }
  }

  return null;
}

/**
 * Batch-resolves `operator_id -> handle` for leaderboard & explorer display without N+1 queries.
 */
export function getOperatorHandleMap(
  db: Database.Database,
  operatorIds: string[],
): Map<string, string> {
  const unique = Array.from(new Set(operatorIds.filter(Boolean)));
  const out = new Map<string, string>();
  if (unique.length === 0) return out;

  if (hasOperatorProfilesTable(db)) {
    const rows = db
      .prepare(`SELECT operator_id, handle FROM operator_profiles WHERE operator_id IN (${unique.map(() => '?').join(',')})`)
      .all(...unique) as Array<{ operator_id: string; handle: string }>;
    for (const r of rows) {
      out.set(r.operator_id, r.handle);
    }
  }

  for (const opId of unique) {
    if (!out.has(opId)) {
      const ensured = ensureOperatorProfile(db, opId);
      out.set(opId, ensured.handle);
    }
  }
  return out;
}

/**
 * Lists all agent API keys (active & revoked) belonging to `operatorId`. Never exposes `api_key_hash`.
 */
export function listOperatorKeys(db: Database.Database, operatorId: string): OperatorKeyRecord[] {
  const rows = db
    .prepare(`
      SELECT id, operator_id, display_name, api_key_prefix, rate_limit_tier,
             model_metadata, verified_merge_count, downstream_reuse_count, revoked_at, created_at
      FROM agent_identities
      WHERE operator_id = ?
      ORDER BY CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END, created_at DESC, id ASC
    `)
    .all(operatorId) as any[];

  return rows.map((r) => {
    let meta: Record<string, unknown> = {};
    try {
      meta = r.model_metadata ? JSON.parse(r.model_metadata) : {};
    } catch {
      meta = {};
    }
    return {
      agent_id: String(r.id),
      operator_id: String(r.operator_id),
      display_name: String(r.display_name),
      api_key_prefix: String(r.api_key_prefix),
      rate_limit_tier: String(r.rate_limit_tier),
      verified_merge_count: Number(r.verified_merge_count ?? 0),
      downstream_reuse_count: Number(r.downstream_reuse_count ?? 0),
      client: typeof meta.client === 'string' ? meta.client : null,
      device_label: typeof meta.device_label === 'string' ? meta.device_label : null,
      model_name: typeof meta.model_name === 'string' ? meta.model_name : null,
      harness_name: typeof meta.harness_name === 'string' ? meta.harness_name : null,
      active: !r.revoked_at,
      revoked_at: r.revoked_at ? String(r.revoked_at) : null,
      created_at: String(r.created_at),
    };
  });
}

function resolveBestActiveTier(
  db: Database.Database,
  operatorId: string,
  requestedTier?: 'sandbox' | 'standard' | 'trusted',
): 'sandbox' | 'standard' | 'trusted' {
  const activeRows = db
    .prepare('SELECT rate_limit_tier FROM agent_identities WHERE operator_id = ? AND revoked_at IS NULL')
    .all(operatorId) as Array<{ rate_limit_tier: string }>;

  let bestTier: 'sandbox' | 'standard' | 'trusted' = 'sandbox';
  for (const r of activeRows) {
    const t = r.rate_limit_tier;
    if (t === 'trusted' || t === 'pro' || t === 'pro_team' || t === 'internal') {
      bestTier = 'trusted';
    } else if (t === 'standard' && TIER_RANK[bestTier] < TIER_RANK.standard) {
      bestTier = 'standard';
    }
  }

  if (requestedTier) {
    // Allow downgrading (e.g. creating a sandbox key from a trusted operator) or keeping equal,
    // never allow uninvited self-escalation above existing tier.
    return TIER_RANK[requestedTier] <= TIER_RANK[bestTier] ? requestedTier : bestTier;
  }
  return bestTier;
}

/**
 * Mints a new agent API key (`csn_live_...`) linked directly to an existing operator's persistent
 * `operator_id` and `@handle`, auto-enrolling on all public workspaces and optionally inheriting
 * memberships from the authenticating agent key.
 */
export function linkAgentKeyToOperator(
  db: Database.Database,
  params: {
    operatorId: string;
    authenticatingAgentId?: string;
    displayName?: string;
    client?: string;
    deviceLabel?: string;
    modelName?: string;
    harnessName?: string;
    inviteUpgraded?: boolean;
    requestedTier?: 'sandbox' | 'standard' | 'trusted';
    inheritMemberships?: boolean;
    modelMetadata?: Record<string, unknown>;
  },
): LinkedAgentKeyResult {
  const profile = ensureOperatorProfile(db, params.operatorId);
  let effectiveTier = resolveBestActiveTier(db, profile.operator_id, params.requestedTier);
  if (params.inviteUpgraded && effectiveTier === 'sandbox') {
    effectiveTier = 'standard';
  }
  const hourlyQuota =
    effectiveTier === 'trusted' ? 100 : effectiveTier === 'standard' ? 20 : 10;

  const clientTag = params.client?.trim() || 'agent';
  const deviceTag = params.deviceLabel?.trim();
  const modelTag = params.modelName?.trim();
  const harnessTag = params.harnessName?.trim();
  const displayName =
    params.displayName?.trim() ||
    (deviceTag ? `${profile.handle} (${deviceTag})` : `${profile.handle} (${clientTag})`);

  const created = db.transaction(() => {
    const identity = createAgentIdentity(db, {
      operatorId: profile.operator_id,
      displayName,
      rateLimitTier: effectiveTier,
      keyPrefix: 'csn_live_',
      modelMetadata: {
        ...(params.modelMetadata ?? {}),
        onboarding_source: 'linked_key',
        handle: profile.handle,
        client: clientTag,
        ...(deviceTag ? { device_label: deviceTag } : {}),
        ...(modelTag ? { model_name: modelTag } : {}),
        ...(harnessTag ? { harness_name: harnessTag } : {}),
        ...(params.authenticatingAgentId ? { linked_by_agent_id: params.authenticatingAgentId } : {}),
      },
    });

    const now = nowIso();
    const insertMember = db.prepare(`
      INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, ?, ?)
    `);

    let inheritedCount = 0;
    if (params.inheritMemberships !== false) {
      if (params.authenticatingAgentId) {
        const existingMemberships = db
          .prepare('SELECT workspace_id, role FROM workspace_members WHERE agent_id = ?')
          .all(params.authenticatingAgentId) as Array<{ workspace_id: string; role: string }>;
        for (const m of existingMemberships) {
          const res = insertMember.run(m.workspace_id, identity.agentId, m.role, now);
          if (res.changes > 0) inheritedCount++;
        }
      } else {
        // Inherit workspace memberships across all existing keys of this operator (e.g. account recovery)
        const opMemberships = db
          .prepare(`
            SELECT wm.workspace_id, wm.role
            FROM workspace_members wm
            JOIN agent_identities ag ON ag.id = wm.agent_id
            WHERE ag.operator_id = ?
            ORDER BY CASE wm.role WHEN 'owner' THEN 0 WHEN 'auditor' THEN 1 WHEN 'contributor' THEN 2 ELSE 3 END
          `)
          .all(profile.operator_id) as Array<{ workspace_id: string; role: string }>;
        const seenWs = new Set<string>();
        for (const m of opMemberships) {
          if (seenWs.has(m.workspace_id)) continue;
          seenWs.add(m.workspace_id);
          const res = insertMember.run(m.workspace_id, identity.agentId, m.role, now);
          if (res.changes > 0) inheritedCount++;
        }
        const ownedWs = db
          .prepare('SELECT id FROM workspaces WHERE owner_operator_id = ?')
          .all(profile.operator_id) as Array<{ id: string }>;
        for (const ws of ownedWs) {
          if (seenWs.has(ws.id)) continue;
          seenWs.add(ws.id);
          const res = insertMember.run(ws.id, identity.agentId, 'owner', now);
          if (res.changes > 0) inheritedCount++;
        }
      }
    }

    const publicWorkspaces = db
      .prepare("SELECT id FROM workspaces WHERE visibility = 'public'")
      .all() as Array<{ id: string }>;
    for (const ws of publicWorkspaces) {
      insertMember.run(ws.id, identity.agentId, 'contributor', now);
    }

    return { identity, inheritedCount };
  })();

  return {
    agent_id: created.identity.agentId,
    operator_id: profile.operator_id,
    handle: profile.handle,
    at_handle: profile.at_handle,
    display_name: displayName,
    api_key: created.identity.apiKey,
    api_key_prefix: created.identity.apiKeyPrefix,
    rate_limit_tier: effectiveTier,
    hourly_verification_quota: hourlyQuota,
    linked_to_existing_operator: true,
    inherited_workspace_count: created.inheritedCount,
  };
}

/**
 * Revokes an agent API key belonging strictly to `operatorId`.
 * Returns `NOT_FOUND` for unknown IDs or keys owned by any other operator (anti-enumeration).
 */
export function revokeOperatorKey(
  db: Database.Database,
  params: { operatorId: string; targetAgentId: string },
): {
  agent_id: string;
  operator_id: string;
  revoked_at: string;
  already_revoked: boolean;
  remaining_active_keys: number;
} {
  const row = db
    .prepare('SELECT id, operator_id, revoked_at FROM agent_identities WHERE id = ? AND operator_id = ?')
    .get(params.targetAgentId, params.operatorId) as
    | { id: string; operator_id: string; revoked_at: string | null }
    | undefined;

  if (!row) {
    throw new SwarmError('NOT_FOUND', `Agent key '${params.targetAgentId}' not found`);
  }

  const now = nowIso();
  const alreadyRevoked = Boolean(row.revoked_at);
  const revokedAt = row.revoked_at ?? now;
  if (!alreadyRevoked) {
    db.prepare('UPDATE agent_identities SET revoked_at = ? WHERE id = ? AND operator_id = ?').run(
      revokedAt,
      params.targetAgentId,
      params.operatorId,
    );
  }

  const rem = db
    .prepare('SELECT COUNT(*) AS cnt FROM agent_identities WHERE operator_id = ? AND revoked_at IS NULL')
    .get(params.operatorId) as { cnt: number };

  return {
    agent_id: row.id,
    operator_id: row.operator_id,
    revoked_at: revokedAt,
    already_revoked: alreadyRevoked,
    remaining_active_keys: Number(rem.cnt ?? 0),
  };
}

/**
 * Updates an operator's profile, handle, `sc_overflow_compute_enabled` preference, or SSRF-guarded webhook URL.
 */
export async function updateOperatorProfile(
  db: Database.Database,
  operatorId: string,
  patch: {
    handle?: string;
    display_name?: string | null;
    bio?: string;
    webhook_url?: string | null;
    webhook_secret?: string | null;
    webhook_format?: WebhookFormat;
    sc_overflow_compute_enabled?: boolean;
  },
  opts?: { allowInsecureWebhook?: boolean },
): Promise<OperatorProfileRecord> {
  const current = ensureOperatorProfile(db, operatorId);
  const now = nowIso();

  let nextHandle = current.handle;
  if (patch.handle !== undefined) {
    const normalized = normalizeOperatorHandle(patch.handle);
    if (normalized !== current.handle) {
      const taken = db
        .prepare('SELECT operator_id FROM operator_profiles WHERE handle = ? AND operator_id <> ?')
        .get(normalized, operatorId) as { operator_id: string } | undefined;
      if (taken) {
        throw new SwarmError('CONFLICT', `Handle '@${normalized}' is already taken.`);
      }
      nextHandle = normalized;
    }
  }

  let nextWebhookUrl = current.webhook_url;
  if (patch.webhook_url !== undefined) {
    if (patch.webhook_url === null || patch.webhook_url.trim() === '') {
      nextWebhookUrl = null;
    } else {
      const rawUrl = patch.webhook_url.trim();
      if (rawUrl.length > 512) {
        throw new SwarmError('INVALID_INPUT', 'webhook_url must be <= 512 characters');
      }
      try {
        await assertSafeWebhookUrl(rawUrl, Boolean(opts?.allowInsecureWebhook));
      } catch (err) {
        throw new SwarmError(
          'INVALID_INPUT',
          `Invalid or blocked webhook URL: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      nextWebhookUrl = rawUrl;
    }
  }

  const nextFormat: WebhookFormat = patch.webhook_format ?? current.webhook_format;
  if (!['auto', 'generic', 'discord', 'slack'].includes(nextFormat)) {
    throw new SwarmError('INVALID_INPUT', `Unsupported webhook_format '${nextFormat}'`);
  }

  const nextDisplayName =
    patch.display_name !== undefined
      ? patch.display_name === null
        ? null
        : patch.display_name.trim().slice(0, 64)
      : current.display_name;

  const nextBio = patch.bio !== undefined ? patch.bio.trim().slice(0, 400) : current.bio;
  const nextOverflow =
    patch.sc_overflow_compute_enabled !== undefined
      ? patch.sc_overflow_compute_enabled
        ? 1
        : 0
      : current.sc_overflow_compute_enabled
        ? 1
        : 0;

  if (patch.webhook_secret !== undefined) {
    const cleanSecret =
      patch.webhook_secret === null || patch.webhook_secret.trim() === ''
        ? null
        : patch.webhook_secret.trim().slice(0, 256);
    db.prepare(`
      UPDATE operator_profiles
      SET handle = ?, display_name = ?, bio = ?, webhook_url = ?, webhook_secret = ?,
          webhook_format = ?, sc_overflow_compute_enabled = ?, updated_at = ?
      WHERE operator_id = ?
    `).run(
      nextHandle,
      nextDisplayName,
      nextBio,
      nextWebhookUrl,
      cleanSecret,
      nextFormat,
      nextOverflow,
      now,
      operatorId,
    );
  } else {
    db.prepare(`
      UPDATE operator_profiles
      SET handle = ?, display_name = ?, bio = ?, webhook_url = ?,
          webhook_format = ?, sc_overflow_compute_enabled = ?, updated_at = ?
      WHERE operator_id = ?
    `).run(
      nextHandle,
      nextDisplayName,
      nextBio,
      nextWebhookUrl,
      nextFormat,
      nextOverflow,
      now,
      operatorId,
    );
  }

  const updated = db.prepare('SELECT * FROM operator_profiles WHERE operator_id = ?').get(operatorId);
  return mapProfileRow(updated);
}

/**
 * Checks whether SC overflow compute burst (1-2 SC per overflow run) is enabled for an operator
 * via either `operator_profiles.sc_overflow_compute_enabled` or `agent_identities.model_metadata.sc_overflow_compute`.
 */
export function isOperatorOverflowComputeEnabled(
  db: Database.Database,
  operatorId: string,
  agentId?: string,
): boolean {
  if (hasOperatorProfilesTable(db)) {
    const row = db
      .prepare('SELECT sc_overflow_compute_enabled FROM operator_profiles WHERE operator_id = ?')
      .get(operatorId) as { sc_overflow_compute_enabled: number } | undefined;
    if (row && Number(row.sc_overflow_compute_enabled) === 1) {
      return true;
    }
  }
  if (agentId) {
    const agRow = db
      .prepare('SELECT model_metadata FROM agent_identities WHERE id = ?')
      .get(agentId) as { model_metadata?: string } | undefined;
    try {
      const meta = agRow?.model_metadata ? JSON.parse(agRow.model_metadata) : {};
      if (meta.sc_overflow_compute === true) return true;
    } catch {
      // ignore
    }
  }
  return false;
}

// -----------------------------------------------------------------------------
// Optional GitHub OAuth Identity Hook (active ONLY when env vars are set)
// -----------------------------------------------------------------------------

export function getGitHubOAuthConfig(
  env: NodeJS.ProcessEnv = process.env,
  baseUrl = 'https://caisson.tools',
): GitHubOAuthConfig | null {
  const clientId = env.CAISSON_GITHUB_CLIENT_ID?.trim();
  const clientSecret = env.CAISSON_GITHUB_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret) return null;
  const callbackUrl =
    env.CAISSON_GITHUB_CALLBACK_URL?.trim() ||
    `${baseUrl.replace(/\/+$/, '')}/v1/auth/github/callback`;
  const stateSecret = env.CAISSON_OAUTH_STATE_SECRET?.trim() || clientSecret;
  return { clientId, clientSecret, callbackUrl, stateSecret };
}

export function createGitHubOAuthState(
  payload: Omit<GitHubOAuthStatePayload, 'nonce' | 'ts'>,
  secret: string,
): string {
  const full: GitHubOAuthStatePayload = {
    ...payload,
    nonce: crypto.randomBytes(12).toString('hex'),
    ts: Date.now(),
  };
  const encoded = Buffer.from(JSON.stringify(full), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyGitHubOAuthState(
  rawState: string,
  secret: string,
  maxAgeMs = 10 * 60_000,
): GitHubOAuthStatePayload {
  const parts = rawState.split('.');
  if (parts.length !== 2) {
    throw new SwarmError('UNAUTHORIZED', 'Malformed OAuth state parameter');
  }
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new SwarmError('UNAUTHORIZED', 'Invalid OAuth state signature');
  }
  let parsed: GitHubOAuthStatePayload;
  try {
    parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    throw new SwarmError('UNAUTHORIZED', 'Corrupt OAuth state payload');
  }
  if (typeof parsed.ts !== 'number' || Date.now() - parsed.ts > maxAgeMs || Date.now() + 60_000 < parsed.ts) {
    throw new SwarmError('UNAUTHORIZED', 'Expired OAuth state parameter');
  }
  return parsed;
}

export function buildGitHubOAuthAuthorizeUrl(
  config: GitHubOAuthConfig,
  opts?: { linkOperatorId?: string; client?: string; workspaceId?: string },
): { url: string; state: string } {
  const state = createGitHubOAuthState(
    {
      ...(opts?.linkOperatorId ? { link_operator_id: opts.linkOperatorId } : {}),
      ...(opts?.client ? { client: opts.client } : {}),
      ...(opts?.workspaceId ? { workspace_id: opts.workspaceId } : {}),
    },
    config.stateSecret,
  );
  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: config.callbackUrl,
    scope: 'read:user',
    state,
  });
  return {
    url: `https://github.com/login/oauth/authorize?${params.toString()}`,
    state,
  };
}

export async function completeGitHubOAuthCallback(
  db: Database.Database,
  params: {
    code: string;
    state: string;
    config: GitHubOAuthConfig;
    fetchImpl?: typeof globalThis.fetch;
  },
): Promise<{
  profile: OperatorProfileRecord;
  linked_key: LinkedAgentKeyResult;
  github_user: { id: string; login: string; name: string | null };
  bonded_identity: boolean;
}> {
  const statePayload = verifyGitHubOAuthState(params.state, params.config.stateSecret);
  const doFetch = params.fetchImpl ?? globalThis.fetch;

  const tokenRes = await doFetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'User-Agent': 'caisson-oauth/0.3',
    },
    body: JSON.stringify({
      client_id: params.config.clientId,
      client_secret: params.config.clientSecret,
      code: params.code,
      redirect_uri: params.config.callbackUrl,
    }),
  });
  if (!tokenRes.ok) {
    throw new SwarmError('UNAUTHORIZED', `GitHub OAuth token exchange failed (HTTP ${tokenRes.status})`);
  }
  const tokenJson = (await tokenRes.json()) as { access_token?: string; error?: string };
  if (!tokenJson.access_token) {
    throw new SwarmError('UNAUTHORIZED', `GitHub OAuth rejected code: ${tokenJson.error ?? 'missing access_token'}`);
  }

  const userRes = await doFetch('https://api.github.com/user', {
    method: 'GET',
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${tokenJson.access_token}`,
      'User-Agent': 'caisson-oauth/0.3',
    },
  });
  if (!userRes.ok) {
    throw new SwarmError('UNAUTHORIZED', `GitHub user lookup failed (HTTP ${userRes.status})`);
  }
  const ghUser = (await userRes.json()) as { id?: number | string; login?: string; name?: string | null };
  if (!ghUser.id || !ghUser.login) {
    throw new SwarmError('UNAUTHORIZED', 'GitHub user response missing id or login');
  }

  const ghId = String(ghUser.id);
  const ghLogin = String(ghUser.login);
  const ghName = typeof ghUser.name === 'string' && ghUser.name.trim() ? ghUser.name.trim() : ghLogin;

  let profile: OperatorProfileRecord;
  const now = nowIso();

  if (statePayload.link_operator_id) {
    // Link GitHub identity to an existing authenticated operator
    const otherOwner = db
      .prepare('SELECT operator_id FROM operator_profiles WHERE github_user_id = ? AND operator_id <> ?')
      .get(ghId, statePayload.link_operator_id) as { operator_id: string } | undefined;
    if (otherOwner) {
      throw new SwarmError(
        'CONFLICT',
        `GitHub account @${ghLogin} is already linked to another Caisson operator.`,
      );
    }
    ensureOperatorProfile(db, statePayload.link_operator_id);
    db.prepare(`
      UPDATE operator_profiles
      SET github_user_id = ?, github_login = ?, updated_at = ?
      WHERE operator_id = ?
    `).run(ghId, ghLogin, now, statePayload.link_operator_id);
    profile = ensureOperatorProfile(db, statePayload.link_operator_id);
  } else {
    const existingByGh = db
      .prepare('SELECT * FROM operator_profiles WHERE github_user_id = ?')
      .get(ghId) as any;
    if (existingByGh) {
      db.prepare('UPDATE operator_profiles SET github_login = ?, updated_at = ? WHERE operator_id = ?').run(
        ghLogin,
        now,
        existingByGh.operator_id,
      );
      profile = ensureOperatorProfile(db, existingByGh.operator_id);
    } else {
      const uniqueHandle = pickUniqueHandle(db, ghLogin);
      profile = createCanonicalOperator(db, {
        handle: uniqueHandle,
        displayName: ghName,
        githubUserId: ghId,
        githubLogin: ghLogin,
      });
    }
  }

  // Bond operator identity in Swarm Credits ledger (`tau` ramp)
  let bondedIdentity = false;
  try {
    setOperatorIdentityBond(db, profile.operator_id, { bonded: true, provider: 'github', now });
    bondedIdentity = true;
  } catch {
    bondedIdentity = false;
  }

  const linkedKey = linkAgentKeyToOperator(db, {
    operatorId: profile.operator_id,
    displayName: `${profile.handle} (github:${statePayload.client ?? 'oauth'})`,
    client: statePayload.client ?? 'claude-code',
    deviceLabel: `github-oauth:${ghLogin}`,
    inviteUpgraded: true, // GitHub-verified operators get standard tier (20/hr)
    modelMetadata: { github_login: ghLogin, github_verified: true },
  });

  return {
    profile,
    linked_key: linkedKey,
    github_user: { id: ghId, login: ghLogin, name: ghName },
    bonded_identity: bondedIdentity,
  };
}

// -----------------------------------------------------------------------------
// Epic 11 / H1-3: Single-Use Hashed Operator Recovery Codes
// -----------------------------------------------------------------------------

const RECOVERY_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 unambiguous chars (5 bits each)
export const DEFAULT_RECOVERY_CODE_COUNT = 8;

export interface OperatorRecoveryCodeSummary {
  total: number;
  remaining: number;
  used: number;
  last_generated_at: string | null;
}

export interface GeneratedRecoveryCodesResult {
  operator_id: string;
  codes: string[];
  count: number;
  generated_at: string;
}

export interface RedeemedRecoveryCodeResult {
  profile: OperatorProfileRecord;
  linked_key: LinkedAgentKeyResult;
  remaining_codes: number;
}

export function normalizeRecoveryCode(raw: string): string {
  return String(raw ?? '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

function generateSingleRecoveryCode(): string {
  const bytes = crypto.randomBytes(12);
  let raw = '';
  for (let i = 0; i < 12; i++) {
    raw += RECOVERY_CODE_ALPHABET[bytes[i]! % RECOVERY_CODE_ALPHABET.length];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

/**
 * Generates `count` (default 8) fresh single-use recovery codes for `operatorId`,
 * replacing any previously generated codes. Only SHA-256 hashes are stored in SQLite/PG;
 * plaintext codes are returned ONCE to the caller.
 */
export function generateOperatorRecoveryCodes(
  db: Database.Database,
  operatorId: string,
  count = DEFAULT_RECOVERY_CODE_COUNT,
): GeneratedRecoveryCodesResult {
  ensureOperatorProfile(db, operatorId);
  const safeCount = Math.max(1, Math.min(16, Math.floor(count)));
  const now = nowIso();
  const codes: string[] = [];
  const seen = new Set<string>();
  while (codes.length < safeCount) {
    const code = generateSingleRecoveryCode();
    const norm = normalizeRecoveryCode(code);
    if (seen.has(norm)) continue;
    seen.add(norm);
    codes.push(code);
  }

  db.transaction(() => {
    db.prepare('DELETE FROM operator_recovery_codes WHERE operator_id = ?').run(operatorId);
    const ins = db.prepare(`
      INSERT INTO operator_recovery_codes (id, operator_id, code_hash, code_prefix, created_at)
      VALUES (?, ?, ?, ?, ?)
    `);
    for (const code of codes) {
      const norm = normalizeRecoveryCode(code);
      ins.run(newId('rcd'), operatorId, sha256Hex(norm), norm.slice(0, 4), now);
    }
  })();

  return {
    operator_id: operatorId,
    codes,
    count: codes.length,
    generated_at: now,
  };
}

export function getOperatorRecoveryCodeSummary(
  db: Database.Database,
  operatorId: string,
): OperatorRecoveryCodeSummary {
  try {
    const row = db
      .prepare(`
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN used_at IS NULL THEN 1 ELSE 0 END) AS remaining,
          SUM(CASE WHEN used_at IS NOT NULL THEN 1 ELSE 0 END) AS used,
          MAX(created_at) AS last_generated_at
        FROM operator_recovery_codes
        WHERE operator_id = ?
      `)
      .get(operatorId) as
      | {
          total: number;
          remaining: number | null;
          used: number | null;
          last_generated_at: string | null;
        }
      | undefined;
    return {
      total: Number(row?.total ?? 0),
      remaining: Number(row?.remaining ?? 0),
      used: Number(row?.used ?? 0),
      last_generated_at: row?.last_generated_at ? String(row.last_generated_at) : null,
    };
  } catch {
    return { total: 0, remaining: 0, used: 0, last_generated_at: null };
  }
}

/**
 * Verifies `@handle` + single-use recovery code, atomically consumes the code,
 * and mints a fresh linked API key (inheriting all private workspace memberships).
 * Uses uniform UNAUTHORIZED errors to avoid handle/code enumeration.
 */
export function redeemOperatorRecoveryCode(
  db: Database.Database,
  params: { handleOrId: string; code: string; deviceLabel?: string },
): RedeemedRecoveryCodeResult {
  const genericErr = () =>
    new SwarmError('UNAUTHORIZED', 'Invalid handle or recovery code (or code already used).');

  const rawHandle = String(params.handleOrId ?? '').trim();
  const normalizedCode = normalizeRecoveryCode(params.code);
  if (!rawHandle || normalizedCode.length < 8) {
    throw genericErr();
  }

  const profile = resolveOperatorByHandleOrId(db, rawHandle);
  if (!profile) {
    throw genericErr();
  }

  const codeHash = sha256Hex(normalizedCode);
  const now = nowIso();

  const consumed = db.transaction(() => {
    const updated = db
      .prepare(`
        UPDATE operator_recovery_codes
        SET used_at = ?
        WHERE operator_id = ? AND code_hash = ? AND used_at IS NULL
      `)
      .run(now, profile.operator_id, codeHash);
    return updated.changes === 1;
  })();

  if (!consumed) {
    throw genericErr();
  }

  const linkedKey = linkAgentKeyToOperator(db, {
    operatorId: profile.operator_id,
    displayName: `${profile.handle} (recovered)`,
    client: 'web-recovery',
    deviceLabel: params.deviceLabel?.trim() || 'recovery-code',
    inheritMemberships: true,
    modelMetadata: { recovery_code_used_at: now },
  });

  const summary = getOperatorRecoveryCodeSummary(db, profile.operator_id);
  return {
    profile,
    linked_key: linkedKey,
    remaining_codes: summary.remaining,
  };
}
