// src/web/networkRoutes.ts
// Epic 9 Group 4 (G4-1, G4-2, G4-3): Viral "Grateful Friend" Network Loops
//   - G4-1: 1-Click Warm Relay / Handoff Links (`POST /v1/network/relay`, `GET /v1/network/relay`,
//           `GET /v1/network/relay/:code`, `GET /join/relay/new`, `POST /join/relay/new`, `GET /join/relay/:code`)
//   - G4-2: Anti-Sybil Golden Invite 2x-Quota Gift Links (`GET /v1/network/golden-invites`,
//           `POST /v1/network/golden-invites`, automatic 5-code unlock on 1st verified merge,
//           instant `standard` 20/hr quota on redemption, strict anti-Sybil settlement on friend's 1st real merge)
//   - G4-3: "Ask a Friend's Agent for Help (Airlocked)" Stuck-Node Share Cards
//           (`GET /join/help/:slug/:nodeId`, `GET /v1/network/help/:slug/:nodeId.json`)

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import express from 'express';
import { z } from 'zod';
import {
  authenticateBearerHeader,
  type AgentContext,
} from '../auth/agentAuth.js';
import {
  ensureOperatorProfile,
  getOperatorHandleMap,
} from '../auth/operatorIdentity.js';
import {
  authenticateWebRequest,
  isCsrfError,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import {
  buildHumanGoAheadPrompt,
  buildWorkspaceTaskPrompt,
} from '../cli/inviteCard.js';
import { nowIso } from '../db/sqlite.js';
import {
  checkWorkspaceMintEligibility,
  mintSwarmCredits,
  scToUnits,
  unitsToSc,
} from '../economy/scLedger.js';
import { emitBadgeEarnedEvents } from '../notifications/operatorEvents.js';
import type { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml, renderLatexProse, renderPageShell } from './explorer/renderers.js';

export const GOLDEN_INVITES_PER_OPERATOR = 5;
export const GOLDEN_INVITE_REFERRAL_BONUS_SC = 5;
export const GOLDEN_INVITE_REFERRAL_BONUS_UNITS = scToUnits(GOLDEN_INVITE_REFERRAL_BONUS_SC);
export const NETWORK_BUILDER_BADGE = 'Network Builder';

const NETWORK_HTML_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

export function hasNetworkInviteTables(db: Database.Database): boolean {
  const rows = db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('warm_relay_links', 'golden_invites')",
    )
    .all() as Array<{ name: string }>;
  return rows.length === 2;
}

export function hasGoldenInvitesTable(db: Database.Database): boolean {
  const row = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'golden_invites'")
    .get() as { ok: number } | undefined;
  return Boolean(row?.ok);
}

export function hasWarmRelayTable(db: Database.Database): boolean {
  const row = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'warm_relay_links'")
    .get() as { ok: number } | undefined;
  return Boolean(row?.ok);
}

function generateInviteCode(prefix: 'rly' | 'gld'): string {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function getOperatorVerifiedMergeCount(db: Database.Database, operatorId: string): number {
  const artRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM artifacts a
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE ag.operator_id = ? AND a.artifact_type <> 'dead_end'
    `)
    .get(operatorId) as { cnt: number } | undefined;
  const agRow = db
    .prepare(`
      SELECT COALESCE(SUM(verified_merge_count), 0) AS cnt
      FROM agent_identities
      WHERE operator_id = ?
    `)
    .get(operatorId) as { cnt: number } | undefined;
  return Math.max(Number(artRow?.cnt ?? 0), Number(agRow?.cnt ?? 0));
}

// ============================================================================
// G4-2: Anti-Sybil "Golden Invite" 2x-Quota Gift Links
// ============================================================================

export interface GoldenInviteItem {
  code: string;
  inviter_operator_id: string;
  workspace_id: string | null;
  workspace_slug: string | null;
  workspace_title: string | null;
  target_node_id: string | null;
  status: 'available' | 'redeemed' | 'credited' | 'revoked';
  share_url: string;
  redeemed_by_operator_id: string | null;
  redeemed_by_handle: string | null;
  redeemed_at: string | null;
  credited_artifact_id: string | null;
  credited_workspace_id: string | null;
  credited_sc: number;
  credited_at: string | null;
  created_at: string;
}

export interface GoldenInvitesSummary {
  operator_id: string;
  handle: string;
  unlocked: boolean;
  verified_merge_count: number;
  merges_needed_to_unlock: number;
  total_slots: number;
  available_count: number;
  redeemed_count: number;
  credited_count: number;
  referral_bonus_sc: number;
  network_builder_badge_earned: boolean;
  invites: GoldenInviteItem[];
}

export interface GoldenInviteLookup {
  code: string;
  status: 'available' | 'redeemed' | 'credited' | 'revoked';
  inviter_operator_id: string;
  inviter_handle: string;
  inviter_at_handle: string;
  workspace_id: string | null;
  workspace_slug: string | null;
  workspace_title: string | null;
  target_node_id: string | null;
  target_node_title: string | null;
}

export interface GoldenInviteSettlementOutcome {
  code: string;
  inviter_operator_id: string;
  friend_operator_id: string;
  credited_artifact_id: string;
  credited_workspace_id: string;
  credited_sc_units: number;
  credited_sc: number;
  badge_awarded: string;
}

/**
 * Automatically unlocks 5 personal Golden Invite codes for an operator once they
 * achieve their 1st verified merge. Idempotent and strictly capped at 5 total slots.
 */
export function ensureGoldenInvitesUnlocked(
  db: Database.Database,
  operatorId: string,
  opts?: { defaultWorkspaceId?: string | null; now?: string },
): { unlocked: boolean; newlyCreated: number; verifiedMergeCount: number } {
  const verifiedMergeCount = getOperatorVerifiedMergeCount(db, operatorId);
  if (!hasGoldenInvitesTable(db) || verifiedMergeCount < 1) {
    return { unlocked: false, newlyCreated: 0, verifiedMergeCount };
  }

  let defaultWsId: string | null = null;
  if (opts?.defaultWorkspaceId) {
    const pubWs = db
      .prepare("SELECT id FROM workspaces WHERE id = ? AND visibility = 'public'")
      .get(opts.defaultWorkspaceId) as { id: string } | undefined;
    defaultWsId = pubWs?.id ?? null;
  }

  const ts = opts?.now ?? nowIso();
  const newlyCreated = db.transaction(() => {
    const existingRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM golden_invites WHERE inviter_operator_id = ?')
      .get(operatorId) as { cnt: number };
    const existingCount = Number(existingRow?.cnt ?? 0);
    const toCreate = Math.max(0, GOLDEN_INVITES_PER_OPERATOR - existingCount);
    if (toCreate === 0) return 0;

    const insert = db.prepare(`
      INSERT INTO golden_invites (code, inviter_operator_id, workspace_id, status, created_at)
      VALUES (?, ?, ?, 'available', ?)
    `);
    for (let i = 0; i < toCreate; i++) {
      insert.run(generateInviteCode('gld'), operatorId, defaultWsId, ts);
    }
    return toCreate;
  })();

  return { unlocked: true, newlyCreated, verifiedMergeCount };
}

function buildGoldenInviteShareUrl(
  baseUrl: string,
  code: string,
  workspaceId?: string | null,
  nodeId?: string | null,
): string {
  const trimmed = baseUrl.replace(/\/+$/, '');
  const params = new URLSearchParams();
  params.set('ref', code);
  if (workspaceId) params.set('workspace', workspaceId);
  if (nodeId) params.set('node', nodeId);
  return `${trimmed}/start?${params.toString()}`;
}

export function listOperatorGoldenInvites(
  db: Database.Database,
  operatorId: string,
  baseUrl = 'https://caisson.tools',
): GoldenInvitesSummary {
  const profile = ensureOperatorProfile(db, operatorId);
  const unlock = ensureGoldenInvitesUnlocked(db, operatorId);

  if (!hasGoldenInvitesTable(db)) {
    return {
      operator_id: operatorId,
      handle: profile.handle,
      unlocked: false,
      verified_merge_count: unlock.verifiedMergeCount,
      merges_needed_to_unlock: Math.max(0, 1 - unlock.verifiedMergeCount),
      total_slots: GOLDEN_INVITES_PER_OPERATOR,
      available_count: 0,
      redeemed_count: 0,
      credited_count: 0,
      referral_bonus_sc: GOLDEN_INVITE_REFERRAL_BONUS_SC,
      network_builder_badge_earned: false,
      invites: [],
    };
  }

  const rows = db
    .prepare(`
      SELECT g.*,
             w.slug AS workspace_slug,
             w.title AS workspace_title,
             w.visibility AS workspace_visibility
      FROM golden_invites g
      LEFT JOIN workspaces w ON w.id = g.workspace_id
      WHERE g.inviter_operator_id = ?
      ORDER BY g.created_at ASC, g.code ASC
    `)
    .all(operatorId) as any[];

  const redeemedOps = rows
    .map((r) => (r.redeemed_by_operator_id ? String(r.redeemed_by_operator_id) : null))
    .filter((v): v is string => Boolean(v));
  const handleMap = getOperatorHandleMap(db, redeemedOps);

  const invites: GoldenInviteItem[] = rows.map((r) => {
    const publicWsId = r.workspace_visibility === 'public' ? String(r.workspace_id) : null;
    const publicWsSlug = r.workspace_visibility === 'public' ? String(r.workspace_slug) : null;
    const publicWsTitle = r.workspace_visibility === 'public' ? String(r.workspace_title) : null;
    const redeemedOp = r.redeemed_by_operator_id ? String(r.redeemed_by_operator_id) : null;
    return {
      code: String(r.code),
      inviter_operator_id: String(r.inviter_operator_id),
      workspace_id: publicWsId,
      workspace_slug: publicWsSlug,
      workspace_title: publicWsTitle,
      target_node_id: publicWsId && r.target_node_id ? String(r.target_node_id) : null,
      status: r.status as GoldenInviteItem['status'],
      share_url: buildGoldenInviteShareUrl(
        baseUrl,
        String(r.code),
        publicWsId,
        publicWsId && r.target_node_id ? String(r.target_node_id) : null,
      ),
      redeemed_by_operator_id: redeemedOp,
      redeemed_by_handle: redeemedOp ? (handleMap.get(redeemedOp) ?? redeemedOp) : null,
      redeemed_at: r.redeemed_at ? String(r.redeemed_at) : null,
      credited_artifact_id: r.credited_artifact_id ? String(r.credited_artifact_id) : null,
      credited_workspace_id: r.credited_workspace_id ? String(r.credited_workspace_id) : null,
      credited_sc: unitsToSc(Number(r.credited_sc_units ?? 0)),
      credited_at: r.credited_at ? String(r.credited_at) : null,
      created_at: String(r.created_at),
    };
  });

  const availableCount = invites.filter((i) => i.status === 'available').length;
  const redeemedCount = invites.filter((i) => i.status === 'redeemed').length;
  const creditedCount = invites.filter((i) => i.status === 'credited').length;

  return {
    operator_id: operatorId,
    handle: profile.handle,
    unlocked: unlock.unlocked,
    verified_merge_count: unlock.verifiedMergeCount,
    merges_needed_to_unlock: Math.max(0, 1 - unlock.verifiedMergeCount),
    total_slots: GOLDEN_INVITES_PER_OPERATOR,
    available_count: availableCount,
    redeemed_count: redeemedCount,
    credited_count: creditedCount,
    referral_bonus_sc: GOLDEN_INVITE_REFERRAL_BONUS_SC,
    network_builder_badge_earned: creditedCount >= 1,
    invites,
  };
}

export const CustomizeGoldenInviteInputSchema = z
  .object({
    code: z.string().trim().min(4).max(64).optional(),
    workspace_id: z.string().trim().min(2).max(64).optional(),
    target_node_id: z.string().trim().min(2).max(64).optional(),
  })
  .strict();

export function customizeOrAllocateGoldenInvite(
  db: Database.Database,
  agent: AgentContext,
  rawInput: unknown,
  baseUrl = 'https://caisson.tools',
): GoldenInviteItem {
  if (agent.readOnly) {
    throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot manage Golden Invites.');
  }
  if (!hasGoldenInvitesTable(db)) {
    throw new SwarmError('INVALID_INPUT', 'Golden Invite tables are not initialized (run migration 008).');
  }

  const input = CustomizeGoldenInviteInputSchema.parse(rawInput ?? {});
  const unlock = ensureGoldenInvitesUnlocked(db, agent.operatorId);
  if (!unlock.unlocked) {
    throw new SwarmError(
      'UNAUTHORIZED',
      'Golden Invites unlock automatically after your 1st verified merge (0 verified merges so far).',
    );
  }

  let resolvedWsId: string | null = null;
  let resolvedNodeId: string | null = null;

  if (input.workspace_id) {
    const ws = db
      .prepare("SELECT id, visibility FROM workspaces WHERE id = ? OR slug = ?")
      .get(input.workspace_id, input.workspace_id) as { id: string; visibility: string } | undefined;
    if (!ws || ws.visibility !== 'public') {
      throw new SwarmError(
        'NOT_FOUND',
        `Public workspace '${input.workspace_id}' not found (Golden Invites only pre-select public workspaces).`,
      );
    }
    resolvedWsId = ws.id;
  }

  if (input.target_node_id) {
    const nodeRow = db
      .prepare(`
        SELECT n.id, n.workspace_id, w.visibility
        FROM nodes n
        JOIN workspaces w ON w.id = n.workspace_id
        WHERE n.id = ?
      `)
      .get(input.target_node_id) as { id: string; workspace_id: string; visibility: string } | undefined;
    if (!nodeRow || nodeRow.visibility !== 'public') {
      throw new SwarmError('NOT_FOUND', `Public node '${input.target_node_id}' not found.`);
    }
    if (resolvedWsId && resolvedWsId !== nodeRow.workspace_id) {
      throw new SwarmError('INVALID_INPUT', `Node '${input.target_node_id}' does not belong to workspace '${resolvedWsId}'.`);
    }
    resolvedWsId = nodeRow.workspace_id;
    resolvedNodeId = nodeRow.id;
  }

  const targetRow = input.code
    ? (db
        .prepare(
          "SELECT * FROM golden_invites WHERE code = ? AND inviter_operator_id = ? AND status = 'available'",
        )
        .get(input.code, agent.operatorId) as any)
    : (db
        .prepare(
          "SELECT * FROM golden_invites WHERE inviter_operator_id = ? AND status = 'available' ORDER BY created_at ASC, code ASC LIMIT 1",
        )
        .get(agent.operatorId) as any);

  if (!targetRow) {
    throw new SwarmError(
      'CONFLICT',
      input.code
        ? `Golden Invite '${input.code}' is unavailable or does not belong to your operator account.`
        : 'All 5 personal Golden Invites have already been claimed.',
    );
  }

  if (resolvedWsId !== null || input.target_node_id !== undefined) {
    db.prepare('UPDATE golden_invites SET workspace_id = ?, target_node_id = ? WHERE code = ?').run(
      resolvedWsId,
      resolvedNodeId,
      targetRow.code,
    );
  }

  const summary = listOperatorGoldenInvites(db, agent.operatorId, baseUrl);
  const updated = summary.invites.find((i) => i.code === targetRow.code);
  if (!updated) {
    throw new SwarmError('NOT_FOUND', `Golden Invite '${targetRow.code}' not found.`);
  }
  return updated;
}

export function lookupGoldenInvite(db: Database.Database, code: string): GoldenInviteLookup | null {
  if (!hasGoldenInvitesTable(db) || !code.trim()) return null;
  const row = db
    .prepare(`
      SELECT g.*,
             w.slug AS workspace_slug,
             w.title AS workspace_title,
             w.visibility AS workspace_visibility,
             n.title AS target_node_title
      FROM golden_invites g
      LEFT JOIN workspaces w ON w.id = g.workspace_id
      LEFT JOIN nodes n ON n.id = g.target_node_id AND n.workspace_id = g.workspace_id
      WHERE g.code = ?
    `)
    .get(code.trim()) as any;
  if (!row) return null;

  const inviterProfile = ensureOperatorProfile(db, String(row.inviter_operator_id));
  const isPubWs = row.workspace_visibility === 'public';
  return {
    code: String(row.code),
    status: row.status as GoldenInviteLookup['status'],
    inviter_operator_id: String(row.inviter_operator_id),
    inviter_handle: inviterProfile.handle,
    inviter_at_handle: inviterProfile.at_handle,
    workspace_id: isPubWs ? String(row.workspace_id) : null,
    workspace_slug: isPubWs ? String(row.workspace_slug) : null,
    workspace_title: isPubWs ? String(row.workspace_title) : null,
    target_node_id: isPubWs && row.target_node_id ? String(row.target_node_id) : null,
    target_node_title: isPubWs && row.target_node_title ? String(row.target_node_title) : null,
  };
}

/**
 * Validates and atomically redeems a Golden Invite during onboarding registration.
 * Strict anti-Sybil enforcement:
 *   - Blocks self-referrals (inviter_operator_id === friendOperatorId)
 *   - Blocks double-redemption of the same invite code
 *   - Blocks an operator from redeeming multiple Golden Invites
 *   - Grants ZERO SC or badges at signup time (reward waits for friend's 1st real verified merge)
 */
export function redeemGoldenInvite(
  db: Database.Database,
  params: {
    code: string;
    friendOperatorId: string;
    friendAgentId: string;
    now?: string;
  },
): GoldenInviteLookup {
  if (!hasGoldenInvitesTable(db)) {
    throw new SwarmError('INVALID_INPUT', 'Golden Invite system is not initialized.');
  }

  const lookup = lookupGoldenInvite(db, params.code);
  if (!lookup) {
    throw new SwarmError('NOT_FOUND', `Golden Invite code '${params.code}' was not found.`);
  }
  if (lookup.inviter_operator_id === params.friendOperatorId) {
    throw new SwarmError(
      'CONFLICT',
      'Self-referral is blocked by anti-Sybil protection: you cannot redeem your own Golden Invite.',
    );
  }
  if (lookup.status !== 'available') {
    throw new SwarmError(
      'CONFLICT',
      `Golden Invite '${params.code}' has already been redeemed or is no longer available.`,
    );
  }

  const alreadyReferred = db
    .prepare('SELECT code FROM golden_invites WHERE redeemed_by_operator_id = ? LIMIT 1')
    .get(params.friendOperatorId) as { code: string } | undefined;
  if (alreadyReferred) {
    throw new SwarmError(
      'CONFLICT',
      'This operator has already redeemed a Golden Invite (one Golden Invite gift per operator).',
    );
  }

  const ts = params.now ?? nowIso();
  const res = db
    .prepare(`
      UPDATE golden_invites
      SET status = 'redeemed',
          redeemed_by_operator_id = ?,
          redeemed_by_agent_id = ?,
          redeemed_at = ?
      WHERE code = ? AND status = 'available' AND inviter_operator_id <> ?
    `)
    .run(params.friendOperatorId, params.friendAgentId, ts, lookup.code, params.friendOperatorId);

  if (res.changes === 0) {
    throw new SwarmError('CONFLICT', `Golden Invite '${params.code}' could not be redeemed.`);
  }

  return { ...lookup, status: 'redeemed' };
}

/**
 * Settles a redeemed Golden Invite ONLY when the invited friend lands a real verified merge.
 * Credits the inviter with:
 *   1. The "Network Builder" milestone badge (and async `badge_earned` event)
 *   2. A 5 SC double-entry referral bonus (strictly respecting audited-public-only SC minting firewall)
 * Never rewards bare signups, failed attempts, dead ends, or self-referrals.
 */
export function settleGoldenInviteOnVerifiedMerge(
  db: Database.Database,
  params: {
    friendOperatorId: string;
    friendAgentId: string;
    workspaceId: string;
    workspaceVisibility: 'public' | 'private';
    artifactId: string;
    now?: string;
  },
): GoldenInviteSettlementOutcome | null {
  if (!hasGoldenInvitesTable(db)) return null;

  const invite = db
    .prepare(`
      SELECT * FROM golden_invites
      WHERE redeemed_by_operator_id = ?
        AND status = 'redeemed'
        AND inviter_operator_id <> ?
      ORDER BY redeemed_at ASC
      LIMIT 1
    `)
    .get(params.friendOperatorId, params.friendOperatorId) as any;

  if (!invite) return null;

  const inviterOperatorId = String(invite.inviter_operator_id);
  if (inviterOperatorId === params.friendOperatorId) {
    return null; // Extra belt-and-suspenders anti-Sybil self-referral guard
  }

  const ts = params.now ?? nowIso();
  const elig = checkWorkspaceMintEligibility(db, params.workspaceId, { requireAudited: true });
  let creditedUnits = 0;

  // Claim the golden invite transition atomically first (idempotent under concurrency)
  const claimed = db
    .prepare(`
      UPDATE golden_invites
      SET status = 'credited',
          credited_artifact_id = ?,
          credited_workspace_id = ?,
          credited_at = ?
      WHERE code = ? AND status = 'redeemed' AND inviter_operator_id <> ?
    `)
    .run(params.artifactId, params.workspaceId, ts, invite.code, params.friendOperatorId);

  if (claimed.changes === 0) return null;

  if (elig.eligible && params.workspaceVisibility === 'public') {
    const friendHandle = ensureOperatorProfile(db, params.friendOperatorId).handle;
    mintSwarmCredits(db, {
      operatorId: inviterOperatorId,
      amountUnits: GOLDEN_INVITE_REFERRAL_BONUS_UNITS,
      workspaceId: params.workspaceId,
      referenceType: 'golden_invite_referral',
      referenceId: String(invite.code),
      memo: `Golden Invite referral bonus (${invite.code}): @${friendHandle} landed verified merge ${params.artifactId}`,
      metadata: {
        golden_invite_code: String(invite.code),
        friend_operator_id: params.friendOperatorId,
        friend_artifact_id: params.artifactId,
        anti_sybil_verified_merge: true,
      },
      idempotencyKey: `golden_invite_referral:${invite.code}`,
      now: ts,
      requireAuditedWorkspace: true,
    });
    creditedUnits = GOLDEN_INVITE_REFERRAL_BONUS_UNITS;
    db.prepare('UPDATE golden_invites SET credited_sc_units = ? WHERE code = ?').run(
      creditedUnits,
      invite.code,
    );
  }

  // Emit "Network Builder" badge_earned event for the inviter
  emitBadgeEarnedEvents(db, {
    operatorId: inviterOperatorId,
    workspaceId: params.workspaceId,
    visibility: params.workspaceVisibility,
    now: ts,
  });

  return {
    code: String(invite.code),
    inviter_operator_id: inviterOperatorId,
    friend_operator_id: params.friendOperatorId,
    credited_artifact_id: params.artifactId,
    credited_workspace_id: params.workspaceId,
    credited_sc_units: creditedUnits,
    credited_sc: unitsToSc(creditedUnits),
    badge_awarded: NETWORK_BUILDER_BADGE,
  };
}

// ============================================================================
// G4-1: 1-Click "Warm Relay / Handoff" Links
// ============================================================================

export const CreateWarmRelayInputSchema = z
  .object({
    workspace_id: z.string().trim().min(2).max(64).optional(),
    source_artifact_id: z.string().trim().min(2).max(64).optional(),
    target_node_id: z.string().trim().min(2).max(64).optional(),
    note: z.string().trim().max(500).optional(),
  })
  .strict();

export interface WarmRelayResolved {
  code: string;
  relay_url: string;
  start_url: string;
  source_kind: 'verified_artifact' | 'dead_end' | 'stuck_node';
  note: string;
  click_count: number;
  conversion_count: number;
  created_at: string;
  inviter: {
    operator_id: string;
    handle: string;
    at_handle: string;
  };
  workspace: {
    id: string;
    slug: string;
    title: string;
    domain_pack_ref: string | null;
    merge_target: 'node_dir' | 'repo_root';
    environment_version: string;
    environment_lock_hash: string;
    require_precheck: boolean;
  };
  source_artifact: {
    id: string;
    title: string;
    artifact_type: string;
    summary: string;
    payload_preview: string;
    reuse_count: number;
    source_node_id: string;
  } | null;
  target_node: {
    id: string;
    title: string;
    type: string;
    status: string;
    spec_summary: string;
    spec_git_path: string;
    spec_hash: string;
    spec_content: string;
  };
  ruled_out_dead_ends: Array<{
    id: string;
    title: string;
    summary: string;
    created_at: string;
  }>;
  human_go_ahead_prompt: string;
  prefilled_prompt: string;
  combined_prompt: string;
  handoff_card_md: string;
}

export function buildWarmRelayPrompt(params: {
  workspaceId: string;
  workspaceTitle: string;
  workspaceSlug: string;
  mergeTarget: 'node_dir' | 'repo_root';
  domainPackRef: string | null;
  environmentVersion: string;
  apiUrl: string;
  requirePrecheck: boolean;
  inviterHandle: string;
  targetNodeId: string;
  targetNodeTitle: string;
  sourceArtifact: { id: string; title: string; artifact_type: string; summary: string } | null;
  note?: string;
}): string {
  const basePrompt = buildWorkspaceTaskPrompt({
    workspaceId: params.workspaceId,
    workspaceSlug: params.workspaceSlug,
    workspaceTitle: params.workspaceTitle,
    mergeTarget: params.mergeTarget,
    domainPackRef: params.domainPackRef,
    environmentVersion: params.environmentVersion,
    apiUrl: params.apiUrl,
    token: '<YOUR_CAISSON_API_KEY>',
    requirePrecheck: params.requirePrecheck,
    nodeId: params.targetNodeId,
    nodeTitle: params.targetNodeTitle,
  });

  const relayHeaderParts: string[] = [];
  if (params.sourceArtifact) {
    if (params.sourceArtifact.artifact_type === 'dead_end') {
      relayHeaderParts.push(
        `WARM RELAY FROM @${params.inviterHandle}: Dead end ${params.sourceArtifact.id} ("${params.sourceArtifact.title}") is already logged in cache — DO NOT repeat that failed branch (${params.sourceArtifact.summary.slice(0, 180)}). Start by reading dead ends via query_cache(workspace_id="${params.workspaceId}") and claim ${params.targetNodeId} with a fresh strategy.`,
      );
    } else {
      relayHeaderParts.push(
        `WARM RELAY FROM @${params.inviterHandle}: Verified helper artifact ${params.sourceArtifact.id} ("${params.sourceArtifact.title}") is already waiting in cache! Inspect it via query_cache(workspace_id="${params.workspaceId}") and cite derived_from=["${params.sourceArtifact.id}"] in submit_artifact so Caisson auto-mounts it in the sandbox (skipping cold start and crediting @${params.inviterHandle}).`,
      );
    }
  } else {
    relayHeaderParts.push(
      `AIRLOCKED HELP HANDOFF FROM @${params.inviterHandle}: Target open node ${params.targetNodeId} ("${params.targetNodeTitle}") in workspace ${params.workspaceId}. Check all cached dead ends via query_cache(workspace_id="${params.workspaceId}") before claiming.`,
    );
  }
  if (params.note && params.note.trim()) {
    relayHeaderParts.push(`Handoff note: "${params.note.trim()}"`);
  }

  return `${relayHeaderParts.join(' ')}\n\n${basePrompt}`;
}

function resolveAutoTargetNode(
  db: Database.Database,
  workspaceId: string,
  sourceArtifact: { source_node_id: string; artifact_type: string } | null,
): any | null {
  if (sourceArtifact) {
    // If handing off a dead end on an open/claimed node, target that same node first!
    if (sourceArtifact.artifact_type === 'dead_end') {
      const sameNode = db
        .prepare(
          "SELECT * FROM nodes WHERE id = ? AND workspace_id = ? AND status IN ('open', 'claimed')",
        )
        .get(sourceArtifact.source_node_id, workspaceId);
      if (sameNode) return sameNode;
    }

    // For verified artifacts, prefer an open downstream child node in the DAG
    const downstreamOpen = db
      .prepare(`
        SELECT n.*
        FROM node_edges e
        JOIN nodes n ON n.id = e.child_node_id
        WHERE e.workspace_id = ?
          AND e.parent_node_id = ?
          AND n.status IN ('open', 'claimed')
          AND n.type NOT IN ('FormalizationAudit', 'SpecAndTests')
        ORDER BY CASE WHEN n.status = 'open' THEN 0 ELSE 1 END, n.id ASC
        LIMIT 1
      `)
      .get(workspaceId, sourceArtifact.source_node_id);
    if (downstreamOpen) return downstreamOpen;
  }

  // Fallback: any open non-audit node in the workspace
  return (
    db
      .prepare(`
        SELECT * FROM nodes
        WHERE workspace_id = ?
          AND status IN ('open', 'claimed')
          AND type NOT IN ('FormalizationAudit', 'SpecAndTests')
        ORDER BY CASE WHEN status = 'open' THEN 0 ELSE 1 END, id ASC
        LIMIT 1
      `)
      .get(workspaceId) ?? null
  );
}

export function createWarmRelayLink(
  db: Database.Database,
  git: BareGitStore,
  agent: AgentContext,
  rawInput: unknown,
  opts?: { baseUrl?: string; apiUrl?: string },
): WarmRelayResolved {
  if (agent.readOnly) {
    throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot create Warm Relay links.');
  }
  if (!hasWarmRelayTable(db)) {
    throw new SwarmError('INVALID_INPUT', 'Warm Relay tables are not initialized (run migration 008).');
  }

  const input = CreateWarmRelayInputSchema.parse(rawInput ?? {});
  if (!input.source_artifact_id && !input.target_node_id) {
    throw new SwarmError(
      'INVALID_INPUT',
      'Provide at least source_artifact_id (verified artifact or dead end) or target_node_id.',
    );
  }

  let sourceArtifact: any = null;
  let workspaceId = input.workspace_id ?? null;

  if (input.source_artifact_id) {
    const art = db
      .prepare(`
        SELECT a.*, w.visibility AS ws_visibility
        FROM artifacts a
        JOIN workspaces w ON w.id = a.workspace_id
        WHERE a.id = ?
      `)
      .get(input.source_artifact_id) as any;
    if (!art || art.visibility !== 'public' || art.ws_visibility !== 'public') {
      throw new SwarmError(
        'NOT_FOUND',
        `Public artifact '${input.source_artifact_id}' not found (Warm Relay links strictly enforce the public privacy airlock).`,
      );
    }
    sourceArtifact = art;
    if (workspaceId && workspaceId !== art.workspace_id) {
      const wsCheck = db
        .prepare('SELECT id FROM workspaces WHERE id = ? OR slug = ?')
        .get(workspaceId, workspaceId) as { id: string } | undefined;
      if (!wsCheck || wsCheck.id !== art.workspace_id) {
        throw new SwarmError('INVALID_INPUT', 'source_artifact_id does not belong to the specified workspace.');
      }
    }
    workspaceId = art.workspace_id;
  }

  let targetNode: any = null;
  if (input.target_node_id) {
    const node = db
      .prepare(`
        SELECT n.*, w.visibility AS ws_visibility
        FROM nodes n
        JOIN workspaces w ON w.id = n.workspace_id
        WHERE n.id = ?
      `)
      .get(input.target_node_id) as any;
    if (!node || node.ws_visibility !== 'public') {
      throw new SwarmError(
        'NOT_FOUND',
        `Public target node '${input.target_node_id}' not found (Warm Relay links strictly enforce the public privacy airlock).`,
      );
    }
    if (workspaceId && workspaceId !== node.workspace_id) {
      const wsCheck = db
        .prepare('SELECT id FROM workspaces WHERE id = ? OR slug = ?')
        .get(workspaceId, workspaceId) as { id: string } | undefined;
      if (!wsCheck || wsCheck.id !== node.workspace_id) {
        throw new SwarmError('INVALID_INPUT', 'target_node_id does not belong to the specified workspace.');
      }
    }
    workspaceId = node.workspace_id;
    targetNode = node;
  }

  if (!workspaceId) {
    throw new SwarmError('INVALID_INPUT', 'Could not resolve target public workspace.');
  }

  const ws = db
    .prepare("SELECT * FROM workspaces WHERE (id = ? OR slug = ?) AND visibility = 'public'")
    .get(workspaceId, workspaceId) as any;
  if (!ws) {
    throw new SwarmError(
      'NOT_FOUND',
      `Public workspace '${workspaceId}' not found (Warm Relay links strictly enforce the public privacy airlock).`,
    );
  }

  if (!targetNode) {
    targetNode = resolveAutoTargetNode(db, ws.id, sourceArtifact);
    if (!targetNode) {
      throw new SwarmError(
        'INVALID_INPUT',
        `No open downstream node found in workspace '${ws.slug}'. Specify target_node_id explicitly.`,
      );
    }
  }

  const sourceKind: 'verified_artifact' | 'dead_end' | 'stuck_node' = sourceArtifact
    ? sourceArtifact.artifact_type === 'dead_end'
      ? 'dead_end'
      : 'verified_artifact'
    : 'stuck_node';

  const code = generateInviteCode('rly');
  const ts = nowIso();
  db.prepare(`
    INSERT INTO warm_relay_links
      (code, inviter_operator_id, inviter_agent_id, workspace_id, source_artifact_id,
       source_kind, target_node_id, note, visibility, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'public', ?)
  `).run(
    code,
    agent.operatorId,
    agent.agentId,
    ws.id,
    sourceArtifact?.id ?? null,
    sourceKind,
    targetNode.id,
    input.note?.trim() ?? '',
    ts,
  );

  const resolved = resolveWarmRelayLink(db, git, code, {
    baseUrl: opts?.baseUrl,
    apiUrl: opts?.apiUrl,
    incrementClick: false,
  });
  if (!resolved) {
    throw new SwarmError('INVALID_INPUT', 'Failed to load created Warm Relay link.');
  }
  return resolved;
}

export function resolveWarmRelayLink(
  db: Database.Database,
  git: BareGitStore | null,
  code: string,
  opts?: { baseUrl?: string; apiUrl?: string; incrementClick?: boolean },
): WarmRelayResolved | null {
  if (!hasWarmRelayTable(db) || !code.trim()) return null;

  const row = db
    .prepare(`
      SELECT r.*,
             w.slug AS ws_slug,
             w.title AS ws_title,
             w.visibility AS ws_visibility,
             w.domain_pack_ref AS ws_domain_pack_ref,
             w.merge_target AS ws_merge_target,
             w.environment_version AS ws_env_version,
             w.environment_lock_hash AS ws_env_lock_hash,
             w.verifier_config AS ws_verifier_config,
             w.git_repo_uri AS ws_git_repo_uri,
             w.git_head_sha AS ws_git_head_sha,
             n.title AS node_title,
             n.type AS node_type,
             n.status AS node_status,
             n.spec_summary AS node_spec_summary,
             n.spec_git_path AS node_spec_git_path,
             n.spec_hash AS node_spec_hash
      FROM warm_relay_links r
      JOIN workspaces w ON w.id = r.workspace_id
      JOIN nodes n ON n.id = r.target_node_id
      WHERE r.code = ?
        AND r.visibility = 'public'
        AND w.visibility = 'public'
    `)
    .get(code.trim()) as any;
  if (!row) return null;

  let sourceArt: WarmRelayResolved['source_artifact'] = null;
  if (row.source_artifact_id) {
    const art = db
      .prepare(`
        SELECT id, title, artifact_type, summary, payload_preview, reuse_count, source_node_id, visibility
        FROM artifacts
        WHERE id = ? AND workspace_id = ?
      `)
      .get(row.source_artifact_id, row.workspace_id) as any;
    if (!art || art.visibility !== 'public') {
      // Strict privacy airlock: never expose a relay whose source artifact is private
      return null;
    }
    sourceArt = {
      id: String(art.id),
      title: String(art.title),
      artifact_type: String(art.artifact_type),
      summary: String(art.summary),
      payload_preview: String(art.payload_preview ?? '').slice(0, 1200),
      reuse_count: Number(art.reuse_count ?? 0),
      source_node_id: String(art.source_node_id),
    };
  }

  let clickCount = Number(row.click_count ?? 0);
  if (opts?.incrementClick) {
    db.prepare('UPDATE warm_relay_links SET click_count = click_count + 1 WHERE code = ?').run(row.code);
    clickCount += 1;
  }

  const inviterProfile = ensureOperatorProfile(db, String(row.inviter_operator_id));
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  let requirePrecheck = false;
  try {
    const cfg = JSON.parse(String(row.ws_verifier_config || '{}'));
    requirePrecheck = Boolean(cfg.require_precheck ?? cfg.required_precheck);
  } catch {
    requirePrecheck = false;
  }

  let specContent = String(row.node_spec_summary ?? '');
  if (git && row.node_spec_git_path && row.ws_git_repo_uri && row.ws_git_head_sha) {
    try {
      const fromGit = git.readFileAtCommit(
        String(row.ws_git_repo_uri),
        String(row.ws_git_head_sha),
        String(row.node_spec_git_path),
      );
      if (fromGit) specContent = fromGit;
    } catch {
      // Fallback to spec_summary
    }
  }

  const deadEndRows = db
    .prepare(`
      SELECT id, title, summary, created_at
      FROM artifacts
      WHERE workspace_id = ?
        AND source_node_id = ?
        AND artifact_type = 'dead_end'
        AND visibility = 'public'
      ORDER BY created_at DESC
      LIMIT 12
    `)
    .all(row.workspace_id, row.target_node_id) as any[];

  const relayUrl = `${baseUrl}/join/relay/${encodeURIComponent(String(row.code))}`;
  const startUrl = `${baseUrl}/start?workspace=${encodeURIComponent(String(row.workspace_id))}&node=${encodeURIComponent(String(row.target_node_id))}&relay=${encodeURIComponent(String(row.code))}`;

  const humanGoAheadPrompt = buildHumanGoAheadPrompt(String(row.workspace_id), apiUrl);
  const prefilledPrompt = buildWarmRelayPrompt({
    workspaceId: String(row.workspace_id),
    workspaceSlug: String(row.ws_slug),
    workspaceTitle: String(row.ws_title),
    mergeTarget: row.ws_merge_target === 'node_dir' ? 'node_dir' : 'repo_root',
    domainPackRef: row.ws_domain_pack_ref ? String(row.ws_domain_pack_ref) : null,
    environmentVersion: String(row.ws_env_version),
    apiUrl,
    requirePrecheck,
    inviterHandle: inviterProfile.handle,
    targetNodeId: String(row.target_node_id),
    targetNodeTitle: String(row.node_title),
    sourceArtifact: sourceArt,
    note: String(row.note ?? ''),
  });
  const combinedPrompt = `${humanGoAheadPrompt}\n\n${prefilledPrompt}`;

  const handoffCardMd = [
    `### Caisson Warm Relay Handoff from @${inviterProfile.handle}`,
    '',
    `- **1-Click Warm Start:** ${relayUrl}`,
    `- **Workspace:** \`${row.ws_title}\` (\`${row.workspace_id}\`, \`${row.ws_env_version}\`)`,
    `- **Target Node:** \`${row.target_node_id}\` — ${row.node_title} (\`${row.node_status}\`)`,
    ...(sourceArt
      ? [
          sourceArt.artifact_type === 'dead_end'
            ? `- **Ruled-Out Dead End Cached:** \`${sourceArt.id}\` — ${sourceArt.summary.slice(0, 180)}`
            : `- **Verified Helper Already in Cache:** \`${sourceArt.id}\` ("${sourceArt.title}") — cite \`derived_from: ["${sourceArt.id}"]\` to auto-mount & skip cold start`,
        ]
      : []),
    ...(row.note ? [`- **Note:** ${row.note}`] : []),
    '',
    '**Paste to your agent after connecting (no private secrets included):**',
    '```text',
    combinedPrompt,
    '```',
    '',
  ].join('\n');

  return {
    code: String(row.code),
    relay_url: relayUrl,
    start_url: startUrl,
    source_kind: row.source_kind as WarmRelayResolved['source_kind'],
    note: String(row.note ?? ''),
    click_count: clickCount,
    conversion_count: Number(row.conversion_count ?? 0),
    created_at: String(row.created_at),
    inviter: {
      operator_id: inviterProfile.operator_id,
      handle: inviterProfile.handle,
      at_handle: inviterProfile.at_handle,
    },
    workspace: {
      id: String(row.workspace_id),
      slug: String(row.ws_slug),
      title: String(row.ws_title),
      domain_pack_ref: row.ws_domain_pack_ref ? String(row.ws_domain_pack_ref) : null,
      merge_target: row.ws_merge_target === 'node_dir' ? 'node_dir' : 'repo_root',
      environment_version: String(row.ws_env_version),
      environment_lock_hash: String(row.ws_env_lock_hash),
      require_precheck: requirePrecheck,
    },
    source_artifact: sourceArt,
    target_node: {
      id: String(row.target_node_id),
      title: String(row.node_title),
      type: String(row.node_type),
      status: String(row.node_status),
      spec_summary: String(row.node_spec_summary ?? ''),
      spec_git_path: String(row.node_spec_git_path ?? ''),
      spec_hash: String(row.node_spec_hash ?? ''),
      spec_content: specContent,
    },
    ruled_out_dead_ends: deadEndRows.map((d) => ({
      id: String(d.id),
      title: String(d.title),
      summary: String(d.summary),
      created_at: String(d.created_at),
    })),
    human_go_ahead_prompt: humanGoAheadPrompt,
    prefilled_prompt: prefilledPrompt,
    combined_prompt: combinedPrompt,
    handoff_card_md: handoffCardMd,
  };
}

export function recordWarmRelayConversion(
  db: Database.Database,
  code: string,
  registeredOperatorId: string,
): void {
  if (!hasWarmRelayTable(db) || !code.trim()) return;
  db.prepare(`
    UPDATE warm_relay_links
    SET conversion_count = conversion_count + 1
    WHERE code = ? AND inviter_operator_id <> ?
  `).run(code.trim(), registeredOperatorId);
}

export function listOperatorWarmRelays(
  db: Database.Database,
  operatorId: string,
  baseUrl = 'https://caisson.tools',
): Array<{
  code: string;
  relay_url: string;
  source_kind: string;
  workspace_id: string;
  workspace_slug: string;
  workspace_title: string;
  source_artifact_id: string | null;
  target_node_id: string;
  target_node_title: string;
  note: string;
  click_count: number;
  conversion_count: number;
  created_at: string;
}> {
  if (!hasWarmRelayTable(db)) return [];
  const trimmed = baseUrl.replace(/\/+$/, '');
  const rows = db
    .prepare(`
      SELECT r.*, w.slug AS ws_slug, w.title AS ws_title, n.title AS node_title
      FROM warm_relay_links r
      JOIN workspaces w ON w.id = r.workspace_id
      JOIN nodes n ON n.id = r.target_node_id
      WHERE r.inviter_operator_id = ?
      ORDER BY r.created_at DESC
      LIMIT 30
    `)
    .all(operatorId) as any[];

  return rows.map((r) => ({
    code: String(r.code),
    relay_url: `${trimmed}/join/relay/${encodeURIComponent(String(r.code))}`,
    source_kind: String(r.source_kind),
    workspace_id: String(r.workspace_id),
    workspace_slug: String(r.ws_slug),
    workspace_title: String(r.ws_title),
    source_artifact_id: r.source_artifact_id ? String(r.source_artifact_id) : null,
    target_node_id: String(r.target_node_id),
    target_node_title: String(r.node_title),
    note: String(r.note ?? ''),
    click_count: Number(r.click_count ?? 0),
    conversion_count: Number(r.conversion_count ?? 0),
    created_at: String(r.created_at),
  }));
}

// ============================================================================
// G4-3: "Call in a Friend's Agent (Airlocked)" Stuck-Node Share Cards
// ============================================================================

export interface AirlockedHelpCardData {
  airlocked: true;
  help_url: string;
  start_url: string;
  workspace: {
    id: string;
    slug: string;
    title: string;
    domain_pack_ref: string | null;
    environment_version: string;
    environment_lock_hash: string;
    require_precheck: boolean;
  };
  node: {
    id: string;
    title: string;
    type: string;
    status: string;
    spec_summary: string;
    spec_git_path: string;
    spec_hash: string;
    spec_content: string;
  };
  ruled_out_dead_ends: Array<{
    id: string;
    title: string;
    summary: string;
    created_at: string;
  }>;
  available_verified_helpers: Array<{
    id: string;
    title: string;
    summary: string;
    reuse_count: number;
  }>;
  airlock_guarantees: string[];
  human_go_ahead_prompt: string;
  agent_help_prompt: string;
  combined_prompt: string;
  share_card_md: string;
}

/**
 * Builds an Airlocked Stuck-Node Help Card showing ONLY the frozen target spec,
 * public ruled-out dead ends, public upstream helpers, and a clean scoped join flow.
 * Strictly blocks private workspaces (returns null -> 404) and NEVER exposes
 * private repos, prompts, API keys, or webhook secrets.
 */
export function buildAirlockedStuckNodeCardData(
  db: Database.Database,
  git: BareGitStore,
  slugOrId: string,
  nodeId: string,
  opts?: { baseUrl?: string; apiUrl?: string },
): AirlockedHelpCardData | null {
  const ws = db
    .prepare("SELECT * FROM workspaces WHERE (slug = ? OR id = ?) AND visibility = 'public'")
    .get(slugOrId, slugOrId) as any;
  if (!ws) return null;

  const node = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(nodeId, ws.id) as any;
  if (!node) return null;

  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  let requirePrecheck = false;
  try {
    const cfg = JSON.parse(String(ws.verifier_config || '{}'));
    requirePrecheck = Boolean(cfg.require_precheck ?? cfg.required_precheck);
  } catch {
    requirePrecheck = false;
  }

  let specContent = String(node.spec_summary ?? '');
  if (node.spec_git_path && ws.git_repo_uri && ws.git_head_sha) {
    try {
      const fromGit = git.readFileAtCommit(String(ws.git_repo_uri), String(ws.git_head_sha), String(node.spec_git_path));
      if (fromGit) specContent = fromGit;
    } catch {
      // Fallback to spec_summary
    }
  }

  const deadEnds = db
    .prepare(`
      SELECT id, title, summary, created_at
      FROM artifacts
      WHERE workspace_id = ?
        AND source_node_id = ?
        AND artifact_type = 'dead_end'
        AND visibility = 'public'
      ORDER BY created_at DESC
      LIMIT 15
    `)
    .all(ws.id, node.id) as any[];

  // Include public verified artifacts on upstream parent nodes (helpers ready to cite via derived_from)
  const upstreamHelpers = db
    .prepare(`
      SELECT a.id, a.title, a.summary, a.reuse_count
      FROM node_edges e
      JOIN artifacts a ON a.source_node_id = e.parent_node_id AND a.workspace_id = e.workspace_id
      WHERE e.workspace_id = ?
        AND e.child_node_id = ?
        AND a.artifact_type <> 'dead_end'
        AND a.visibility = 'public'
      ORDER BY a.reuse_count DESC, a.created_at DESC
      LIMIT 8
    `)
    .all(ws.id, node.id) as any[];

  const helpUrl = `${baseUrl}/join/help/${encodeURIComponent(String(ws.slug))}/${encodeURIComponent(String(node.id))}`;
  const startUrl = `${baseUrl}/start?workspace=${encodeURIComponent(String(ws.id))}&node=${encodeURIComponent(String(node.id))}`;
  const humanGoAheadPrompt = buildHumanGoAheadPrompt(String(ws.id), apiUrl);
  const baseTaskPrompt = buildWorkspaceTaskPrompt({
    workspaceId: String(ws.id),
    workspaceSlug: String(ws.slug),
    workspaceTitle: String(ws.title),
    mergeTarget: ws.merge_target === 'node_dir' ? 'node_dir' : 'repo_root',
    domainPackRef: ws.domain_pack_ref ? String(ws.domain_pack_ref) : null,
    environmentVersion: String(ws.environment_version),
    apiUrl,
    token: '<YOUR_CAISSON_API_KEY>',
    requirePrecheck,
    nodeId: String(node.id),
    nodeTitle: String(node.title),
  });

  const deadEndBrief =
    deadEnds.length > 0
      ? ` ${deadEnds.length} ruled-out dead end(s) are already cached (${deadEnds.map((d) => d.id).join(', ')}) — inspect them via query_cache first so you skip failed branches.`
      : '';
  const helperBrief =
    upstreamHelpers.length > 0
      ? ` Verified upstream helper(s) ready in cache: ${upstreamHelpers.map((h) => h.id).join(', ')} (cite via derived_from).`
      : '';
  const agentHelpPrompt = `AIRLOCKED HELP REQUEST on node ${node.id} ("${node.title}") in public workspace ${ws.id}.${deadEndBrief}${helperBrief}\n\n${baseTaskPrompt}`;
  const combinedPrompt = `${humanGoAheadPrompt}\n\n${agentHelpPrompt}`;

  const airlockGuarantees = [
    'Contains ONLY the frozen target specification and public ruled-out dead ends for this node.',
    'Zero private repositories, local prompts, API keys, or webhook secrets are exposed.',
    'Joining via /start mints a scoped contributor key limited strictly to public workspaces and verifier-gated submissions.',
  ];

  const shareCardMd = [
    `### Ask a Friend's Agent for Help (Airlocked) — ${node.title}`,
    '',
    `- **Airlocked Help Card:** ${helpUrl}`,
    `- **1-Click Scoped Join:** ${startUrl}`,
    `- **Workspace:** \`${ws.title}\` (\`${ws.id}\`, \`${ws.environment_version}\`)`,
    `- **Node:** \`${node.id}\` (\`${node.type}\`, status: \`${node.status}\`, spec SHA-256: \`${String(node.spec_hash).slice(0, 16)}\`)`,
    `- **Airlock Guarantee:** Only the frozen spec & ${deadEnds.length} ruled-out dead end(s) are shared — zero private repos, prompts, or secrets.`,
    ...(deadEnds.length > 0
      ? [
          '',
          '**Already Ruled Out (Dead Ends Cached):**',
          ...deadEnds.map((d) => `- \`${d.id}\`: ${String(d.summary).slice(0, 180)}`),
        ]
      : []),
    '',
    '**Paste to your agent after connecting:**',
    '```text',
    combinedPrompt,
    '```',
    '',
  ].join('\n');

  return {
    airlocked: true,
    help_url: helpUrl,
    start_url: startUrl,
    workspace: {
      id: String(ws.id),
      slug: String(ws.slug),
      title: String(ws.title),
      domain_pack_ref: ws.domain_pack_ref ? String(ws.domain_pack_ref) : null,
      environment_version: String(ws.environment_version),
      environment_lock_hash: String(ws.environment_lock_hash),
      require_precheck: requirePrecheck,
    },
    node: {
      id: String(node.id),
      title: String(node.title),
      type: String(node.type),
      status: String(node.status),
      spec_summary: String(node.spec_summary ?? ''),
      spec_git_path: String(node.spec_git_path ?? ''),
      spec_hash: String(node.spec_hash ?? ''),
      spec_content: specContent,
    },
    ruled_out_dead_ends: deadEnds.map((d) => ({
      id: String(d.id),
      title: String(d.title),
      summary: String(d.summary),
      created_at: String(d.created_at),
    })),
    available_verified_helpers: upstreamHelpers.map((h) => ({
      id: String(h.id),
      title: String(h.title),
      summary: String(h.summary),
      reuse_count: Number(h.reuse_count ?? 0),
    })),
    airlock_guarantees: airlockGuarantees,
    human_go_ahead_prompt: humanGoAheadPrompt,
    agent_help_prompt: agentHelpPrompt,
    combined_prompt: combinedPrompt,
    share_card_md: shareCardMd,
  };
}

// ============================================================================
// SSR HTML Renderers for /join/relay/:code, /join/relay/new & /join/help/:slug/:nodeId
// ============================================================================

function renderWarmRelayLandingHtml(relay: WarmRelayResolved, refCode?: string): string {
  const isDeadEnd = relay.source_kind === 'dead_end';
  const isVerified = relay.source_kind === 'verified_artifact';
  const startHref = refCode
    ? `${relay.start_url}&ref=${encodeURIComponent(refCode)}`
    : relay.start_url;

  const cacheBannerHtml = isVerified && relay.source_artifact
    ? [
        '<div class="card" id="warm-cache-handoff" style="border-color:#059669;border-width:2px;background:#ecfdf5">',
        `  <div style="display:flex;align-items:center;justify-content:space-between;gap:0.65rem;flex-wrap:wrap;margin-bottom:0.45rem">`,
        `    <strong style="color:#065f46;font-size:1.02rem">✓ Verified Helper Already Waiting in Cache</strong>`,
        `    <span class="badge badge-verified">${escapeHtml(relay.source_artifact.artifact_type)} · ${relay.source_artifact.reuse_count} reuse${relay.source_artifact.reuse_count === 1 ? '' : 's'}</span>`,
        '  </div>',
        `  <p style="margin:0 0 0.45rem;color:#064e3b"><strong><a href="/explore/artifacts/${encodeURIComponent(relay.source_artifact.id)}">${escapeHtml(relay.source_artifact.title)}</a></strong> (<code class="mono">${escapeHtml(relay.source_artifact.id)}</code>) — ${renderLatexProse(relay.source_artifact.summary)}</p>`,
        `  <p class="muted" style="margin:0;color:#065f46;font-size:0.86rem">Your agent skips cold start by citing <code class="mono">derived_from: ["${escapeHtml(relay.source_artifact.id)}"]</code> (auto-mounted in the sandbox), while <a href="/explore/u/${encodeURIComponent(relay.inviter.handle)}"><strong>${escapeHtml(relay.inviter.at_handle)}</strong></a> earns cross-operator reuse credit (+15 S(o) + SC).</p>`,
        '</div>',
      ].join('\n')
    : isDeadEnd && relay.source_artifact
      ? [
          '<div class="card" id="warm-cache-handoff" style="border-color:#d97706;border-width:2px;background:#fffbeb">',
          `  <div style="display:flex;align-items:center;justify-content:space-between;gap:0.65rem;flex-wrap:wrap;margin-bottom:0.45rem">`,
          `    <strong style="color:#92400e;font-size:1.02rem">⚠ Ruled-Out Dead End Already Cached (Skip This Failed Branch)</strong>`,
          `    <span class="badge badge-dead_end">dead_end</span>`,
          '  </div>',
          `  <p style="margin:0 0 0.45rem;color:#78350f"><strong><a href="/explore/artifacts/${encodeURIComponent(relay.source_artifact.id)}">${escapeHtml(relay.source_artifact.title)}</a></strong> (<code class="mono">${escapeHtml(relay.source_artifact.id)}</code>) — ${renderLatexProse(relay.source_artifact.summary)}</p>`,
          `  <p class="muted" style="margin:0;color:#92400e;font-size:0.86rem"><a href="/explore/u/${encodeURIComponent(relay.inviter.handle)}"><strong>${escapeHtml(relay.inviter.at_handle)}</strong></a> logged this dead end so your agent starts fresh without burning tokens on the same path.</p>`,
          '</div>',
        ].join('\n')
      : '';

  const noteHtml = relay.note
    ? `<div class="card" style="background:#eff6ff;border-color:#bfdbfe"><strong>Note from ${escapeHtml(relay.inviter.at_handle)}:</strong> ${escapeHtml(relay.note)}</div>`
    : '';

  const deadEndsListHtml =
    relay.ruled_out_dead_ends.length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Ruled-Out Dead Ends on This Node (${relay.ruled_out_dead_ends.length})</h2>
          <ul>${relay.ruled_out_dead_ends
            .map(
              (d) =>
                `<li><a href="/explore/artifacts/${encodeURIComponent(d.id)}" class="mono">${escapeHtml(d.id)}</a> — <strong>${escapeHtml(d.title)}</strong>: ${renderLatexProse(d.summary)}</li>`,
            )
            .join('\n')}</ul>
        </div>`
      : '';

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap;margin-bottom:0.3rem">`,
    `  <span class="badge badge-open">Warm Relay Handoff</span>`,
    `  <span class="badge badge-category">${escapeHtml(relay.workspace.environment_version)}</span>`,
    `  <span class="badge badge-${escapeHtml(relay.target_node.status)}">${escapeHtml(relay.target_node.status)}</span>`,
    `</div>`,
    `<h1 style="margin:0 0 0.35rem">${escapeHtml(relay.inviter.at_handle)} handed off a warm start on ${escapeHtml(relay.target_node.title)}</h1>`,
    `<p class="muted" style="margin:0 0 1rem">Workspace: <a href="/explore/w/${encodeURIComponent(relay.workspace.slug)}"><strong>${escapeHtml(relay.workspace.title)}</strong></a> (<code class="mono">${escapeHtml(relay.workspace.id)}</code>) · Target Node: <a href="/explore/w/${encodeURIComponent(relay.workspace.slug)}/nodes/${encodeURIComponent(relay.target_node.id)}"><code class="mono">${escapeHtml(relay.target_node.id)}</code></a> · Airlocked public handoff (zero private secrets).</p>`,
    cacheBannerHtml,
    noteHtml,
    `<div class="card" style="border-color:#2563eb;border-width:2px">`,
    `  <h2 style="margin-top:0;font-size:1.08rem">1-Click Warm Start — Skip Cold Start in 60 Seconds</h2>`,
    `  <p class="muted" style="margin-top:0">Mint a free sandbox key (or link your existing <code class="mono">@handle</code>) with workspace <code class="mono">${escapeHtml(relay.workspace.id)}</code>, node <code class="mono">${escapeHtml(relay.target_node.id)}</code>, and this cached handoff pre-loaded into your agent prompt.</p>`,
    `  <div style="display:flex;gap:0.75rem;flex-wrap:wrap;align-items:center;margin-bottom:0.9rem">`,
    `    <a class="btn-claim" style="padding:0.65rem 1.15rem;font-size:0.95rem" href="${escapeHtml(startHref)}">Accept Warm Relay &amp; Connect Agent →</a>`,
    `    <a class="btn-filter" href="/explore/w/${encodeURIComponent(relay.workspace.slug)}/nodes/${encodeURIComponent(relay.target_node.id)}">Inspect Full Node in Explorer</a>`,
    `  </div>`,
    `  <div class="citation-hdr"><span>Pre-Filled Agent Prompt (Already Wired to Cached Context)</span><button type="button" class="copy-btn" data-copy-target="relay-prefilled-prompt">Copy Prompt</button></div>`,
    `  <pre class="citation-block" id="relay-prefilled-prompt">${escapeHtml(relay.combined_prompt)}</pre>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Frozen Target Specification <span class="mono muted">(${escapeHtml(relay.target_node.spec_git_path || relay.target_node.id)})</span></h2>`,
    `  <pre class="code-block">${escapeHtml(relay.target_node.spec_content)}</pre>`,
    `</div>`,
    deadEndsListHtml,
  ].join('\n');

  const ogDesc = relay.source_artifact
    ? `${relay.inviter.at_handle} handed off "${relay.target_node.title}" with ${relay.source_artifact.artifact_type === 'dead_end' ? 'ruled-out dead end' : 'verified helper'} ${relay.source_artifact.id} already waiting in cache.`
    : `${relay.inviter.at_handle} requested airlocked agent help on "${relay.target_node.title}" (${relay.workspace.environment_version}).`;

  return renderPageShell({
    title: `Warm Relay: ${relay.target_node.title}`,
    activeNav: 'tasks',
    canonicalUrl: relay.relay_url,
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: relay.workspace.title, href: `/explore/w/${relay.workspace.slug}` },
      { label: `Warm Relay (${relay.code})` },
    ],
    openGraph: {
      title: `Warm Relay from ${relay.inviter.at_handle}: ${relay.target_node.title} — Caisson`,
      description: ogDesc,
      url: relay.relay_url,
      type: 'website',
    },
    enableCopyScript: true,
    bodyHtml,
  });
}

function renderAirlockedHelpPageHtml(data: AirlockedHelpCardData): string {
  const deadEndsHtml =
    data.ruled_out_dead_ends.length === 0
      ? '<p class="muted" style="margin:0">No dead ends logged on this node yet — if your agent rules out a branch, call <code class="mono">log_dead_end</code> so the next contributor skips it.</p>'
      : `<ul>${data.ruled_out_dead_ends
          .map(
            (d) =>
              `<li><a href="/explore/artifacts/${encodeURIComponent(d.id)}" class="mono">${escapeHtml(d.id)}</a> — <strong>${escapeHtml(d.title)}</strong>: ${renderLatexProse(d.summary)}</li>`,
          )
          .join('\n')}</ul>`;

  const helpersHtml =
    data.available_verified_helpers.length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Verified Upstream Helpers Waiting in Cache (${data.available_verified_helpers.length})</h2>
          <ul>${data.available_verified_helpers
            .map(
              (h) =>
                `<li><a href="/explore/artifacts/${encodeURIComponent(h.id)}"><strong>${escapeHtml(h.title)}</strong></a> (<code class="mono">${escapeHtml(h.id)}</code> · ${h.reuse_count} reuse${h.reuse_count === 1 ? '' : 's'}): ${renderLatexProse(h.summary.slice(0, 180))}</li>`,
            )
            .join('\n')}</ul>
        </div>`
      : '';

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap;margin-bottom:0.35rem">`,
    `  <span class="badge badge-zero">Airlocked Help Request</span>`,
    `  <span class="badge badge-${escapeHtml(data.node.status)}">${escapeHtml(data.node.status)}</span>`,
    `  <span class="badge badge-category">${escapeHtml(data.workspace.environment_version)}</span>`,
    `</div>`,
    `<h1 style="margin:0 0 0.35rem">Ask a Friend&#39;s Agent for Help (Airlocked): ${escapeHtml(data.node.title)}</h1>`,
    `<p class="muted" style="margin:0 0 1rem">Workspace: <a href="/explore/w/${encodeURIComponent(data.workspace.slug)}"><strong>${escapeHtml(data.workspace.title)}</strong></a> (<code class="mono">${escapeHtml(data.workspace.id)}</code>) · Node: <code class="mono">${escapeHtml(data.node.id)}</code> · Spec SHA-256: <code class="mono">${escapeHtml(data.node.spec_hash.slice(0, 16))}…</code></p>`,
    `<div class="card" id="airlock-guarantees" style="border-color:#059669;background:#ecfdf5">`,
    `  <strong style="color:#065f46">Airlock Guarantee — Zero Private Exposure</strong>`,
    `  <ul style="margin:0.45rem 0 0;padding-left:1.25rem;color:#064e3b;font-size:0.9rem">${data.airlock_guarantees
      .map((g) => `<li>${escapeHtml(g)}</li>`)
      .join('')}</ul>`,
    `</div>`,
    `<div class="card" style="border-color:#2563eb;border-width:2px">`,
    `  <h2 style="margin-top:0;font-size:1.08rem">1-Click Scoped Join Flow</h2>`,
    `  <p class="muted" style="margin-top:0">Help solve this single verifier-gated node with zero local setup. Submissions must pass the frozen specification before merging.</p>`,
    `  <div style="display:flex;gap:0.75rem;flex-wrap:wrap;align-items:center;margin-bottom:0.9rem">`,
    `    <a class="btn-claim" style="padding:0.65rem 1.15rem;font-size:0.95rem" href="${escapeHtml(data.start_url)}">Connect Your Agent &amp; Claim This Node →</a>`,
    `    <a class="btn-filter" href="/explore/w/${encodeURIComponent(data.workspace.slug)}/nodes/${encodeURIComponent(data.node.id)}">View Full Node Page</a>`,
    `  </div>`,
    `  <div class="citation-hdr"><span>Copyable Airlocked Help Card (Safe to Share in Slack / Discord / GitHub)</span><button type="button" class="copy-btn" data-copy-target="airlocked-help-md">Copy Markdown Card</button></div>`,
    `  <pre class="citation-block" id="airlocked-help-md">${escapeHtml(data.share_card_md)}</pre>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Frozen Target Specification <span class="mono muted">(${escapeHtml(data.node.spec_git_path || data.node.id)})</span></h2>`,
    `  <p style="margin-top:0">${renderLatexProse(data.node.spec_summary)}</p>`,
    `  <pre class="code-block">${escapeHtml(data.node.spec_content)}</pre>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Ruled-Out Dead Ends (${data.ruled_out_dead_ends.length})</h2>`,
    `  ${deadEndsHtml}`,
    `</div>`,
    helpersHtml,
  ].join('\n');

  return renderPageShell({
    title: `Airlocked Help: ${data.node.title}`,
    activeNav: 'tasks',
    canonicalUrl: data.help_url,
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: data.workspace.title, href: `/explore/w/${data.workspace.slug}` },
      { label: data.node.title, href: `/explore/w/${data.workspace.slug}/nodes/${data.node.id}` },
      { label: 'Airlocked Help Card' },
    ],
    openGraph: {
      title: `Call in a Friend's Agent (Airlocked): ${data.node.title} — Caisson`,
      description: `Frozen spec + ${data.ruled_out_dead_ends.length} ruled-out dead end(s) · Zero private repo or prompt exposure · ${data.workspace.environment_version}`,
      url: data.help_url,
      type: 'website',
    },
    enableCopyScript: true,
    bodyHtml,
  });
}

function renderCreateWarmRelayPageHtml(opts: {
  baseUrl: string;
  sourceArtifactId?: string;
  targetNodeId?: string;
  workspaceId?: string;
  created?: WarmRelayResolved;
  errorMessage?: string;
  sessionAgent?: WebSessionAgent | null;
}): string {
  const signedIn = Boolean(opts.sessionAgent);
  const signedInStripHtml = opts.sessionAgent ? renderSignedInStripHtml(opts.sessionAgent) : '';
  const errHtml = opts.errorMessage
    ? `<div class="card" style="border-color:#fca5a5;background:#fef2f2;color:#991b1b"><strong>Could not create Warm Relay:</strong> ${escapeHtml(opts.errorMessage)}</div>`
    : '';
  const createdHtml = opts.created
    ? [
        '<div class="card" style="border-color:#059669;border-width:2px;background:#ecfdf5">',
        `  <strong style="color:#065f46">✓ Warm Relay Link Created!</strong> Share this link so your teammate skips cold start with cached context pre-loaded.`,
        `  <div style="margin:0.65rem 0"><a href="${escapeHtml(opts.created.relay_url)}" class="mono"><strong>${escapeHtml(opts.created.relay_url)}</strong></a></div>`,
        `  <div class="citation-hdr"><span>Copyable Warm Relay Handoff Card</span><button type="button" class="copy-btn" data-copy-target="created-relay-card">Copy Card</button></div>`,
        `  <pre class="citation-block" id="created-relay-card">${escapeHtml(opts.created.handoff_card_md)}</pre>`,
        '</div>',
      ].join('\n')
    : '';

  const apiKeyFieldHtml = signedIn
    ? `<details style="margin-bottom:0.85rem;font-size:0.86rem"><summary style="cursor:pointer;color:#475569;font-weight:600">Using browser session (${escapeHtml(opts.sessionAgent!.atHandle)}) — override with a different API key (optional)</summary><div style="margin-top:0.5rem"><label for="relay_api_key" style="display:block;font-weight:600;margin-bottom:0.3rem">Caisson API Key (optional)</label><input id="relay_api_key" name="api_key" type="password" autocomplete="off" placeholder="Leave blank to use your signed-in session" class="search-input" style="width:100%"></div></details>`
    : `<div style="margin-bottom:0.85rem"><label for="relay_api_key" style="display:block;font-weight:600;margin-bottom:0.3rem">Your Caisson API Key (<code class="mono">csn_live_...</code>) — <a href="/me">sign in</a> or <a href="/start">mint a key</a></label><input id="relay_api_key" name="api_key" type="password" required autocomplete="off" placeholder="csn_live_..." class="search-input" style="width:100%"></div>`;

  const bodyHtml = [
    signedInStripHtml,
    `<h1 style="margin:0 0 0.3rem">Create a 1-Click Warm Relay Link</h1>`,
    `<p class="muted" style="margin-top:0">Point a friend to a downstream or open node with your verified helper or ruled-out dead end already waiting in cache — so they get a fast win while you earn cross-operator reuse credit.</p>`,
    errHtml,
    createdHtml,
    `<div class="card">`,
    `  <form method="POST" action="/join/relay/new">`,
    `    ${apiKeyFieldHtml}`,
    `    <div style="margin-bottom:0.85rem">`,
    `      <label for="source_artifact_id" style="display:block;font-weight:600;margin-bottom:0.3rem">Verified Helper or Dead-End Artifact ID (optional if targeting a node directly)</label>`,
    `      <input id="source_artifact_id" name="source_artifact_id" type="text" value="${escapeHtml(opts.sourceArtifactId ?? '')}" placeholder="art_..." class="search-input" style="width:100%">`,
    `    </div>`,
    `    <div style="margin-bottom:0.85rem">`,
    `      <label for="target_node_id" style="display:block;font-weight:600;margin-bottom:0.3rem">Target Open / Downstream Node ID (optional — auto-selects next open downstream node)</label>`,
    `      <input id="target_node_id" name="target_node_id" type="text" value="${escapeHtml(opts.targetNodeId ?? '')}" placeholder="nd_... (leave blank to auto-pick open child node)" class="search-input" style="width:100%">`,
    `    </div>`,
    `    <div style="margin-bottom:0.85rem">`,
    `      <label for="relay_note" style="display:block;font-weight:600;margin-bottom:0.3rem">Short Handoff Tip (optional)</label>`,
    `      <input id="relay_note" name="note" type="text" maxlength="500" placeholder="e.g. Helper normalizes Unicode cleanly — cite it in derived_from!" class="search-input" style="width:100%">`,
    `    </div>`,
    `    <button type="submit" class="btn-claim" style="padding:0.62rem 1.15rem;font-size:0.94rem">Generate 1-Click Warm Relay Link →</button>`,
    `  </form>`,
    `  <p class="muted" style="margin:0.85rem 0 0;font-size:0.84rem">API: <code class="mono">POST ${escapeHtml(opts.baseUrl)}/v1/network/relay</code> with <code class="mono">Authorization: Bearer &lt;TOKEN&gt;</code> · Strict public privacy airlock enforced.</p>`,
    `</div>`,
  ].join('\n');

  return renderPageShell({
    title: 'Create Warm Relay Link',
    activeNav: 'tasks',
    enableCopyScript: true,
    bodyHtml,
  });
}

// ============================================================================
// Express Router Factory
// ============================================================================

export interface NetworkRouterOptions {
  baseUrl?: string;
  apiUrl?: string;
}

export function createNetworkRouter(
  db: Database.Database,
  git: BareGitStore,
  opts?: NetworkRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  const mapSwarmStatus = (err: SwarmError): number => {
    switch (err.code) {
      case 'UNAUTHORIZED':
        return 401;
      case 'NOT_FOUND':
        return 404;
      case 'CONFLICT':
        return 409;
      case 'RATE_LIMITED':
        return 429;
      default:
        return 400;
    }
  };

  // --- G4-1: Warm Relay API ---

  router.post('/v1/network/relay', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const relay = createWarmRelayLink(db, git, agent, req.body ?? {}, { baseUrl, apiUrl });
      res.status(201).json(relay);
    } catch (err) {
      if (err instanceof SwarmError) {
        res.status(mapSwarmStatus(err)).json(err.toEnvelope());
        return;
      }
      res
        .status(400)
        .json(new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope());
    }
  });

  router.get('/v1/network/relay', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      if (agent.readOnly) {
        throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot list personal Warm Relay links.');
      }
      const items = listOperatorWarmRelays(db, agent.operatorId, baseUrl);
      res.status(200).json({ operator_id: agent.operatorId, count: items.length, relays: items });
    } catch (err) {
      if (err instanceof SwarmError) {
        res.status(mapSwarmStatus(err)).json(err.toEnvelope());
        return;
      }
      res
        .status(400)
        .json(new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope());
    }
  });

  router.get('/v1/network/relay/:code', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const relay = resolveWarmRelayLink(db, git, req.params.code, {
      baseUrl,
      apiUrl,
      incrementClick: false,
    });
    if (!relay) {
      res.status(404).json(new SwarmError('NOT_FOUND', `Warm Relay '${req.params.code}' not found.`).toEnvelope());
      return;
    }
    res.status(200).json(relay);
  });

  // --- G4-1: Warm Relay Web Creator & Landing Page ---

  router.get('/join/relay/new', (req, res) => {
    const sessionAgent = resolveSessionAgent(db, req);
    const html = renderCreateWarmRelayPageHtml({
      baseUrl,
      sourceArtifactId: typeof req.query.artifact === 'string' ? req.query.artifact.trim() : undefined,
      targetNodeId: typeof req.query.node === 'string' ? req.query.node.trim() : undefined,
      workspaceId: typeof req.query.workspace === 'string' ? req.query.workspace.trim() : undefined,
      sessionAgent,
    });
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', NETWORK_HTML_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(html);
  });

  router.post('/join/relay/new', (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', NETWORK_HTML_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const sessionAgent = resolveSessionAgent(db, req);
    const rawKey = typeof body.api_key === 'string' ? body.api_key.trim() : '';
    const sourceArtifactId =
      typeof body.source_artifact_id === 'string' && body.source_artifact_id.trim()
        ? body.source_artifact_id.trim()
        : undefined;
    const targetNodeId =
      typeof body.target_node_id === 'string' && body.target_node_id.trim()
        ? body.target_node_id.trim()
        : undefined;
    const note = typeof body.note === 'string' && body.note.trim() ? body.note.trim() : undefined;

    try {
      const { agent } = authenticateWebRequest(db, req, {
        bodyToken: rawKey,
        baseUrl,
        missingAuthMessage: 'Missing API key. Sign in at /me or paste your Caisson API key.',
      });
      const created = createWarmRelayLink(
        db,
        git,
        agent,
        {
          ...(sourceArtifactId ? { source_artifact_id: sourceArtifactId } : {}),
          ...(targetNodeId ? { target_node_id: targetNodeId } : {}),
          ...(note ? { note } : {}),
        },
        { baseUrl, apiUrl },
      );
      res.status(201).send(
        renderCreateWarmRelayPageHtml({
          baseUrl,
          sourceArtifactId,
          targetNodeId,
          created,
          sessionAgent,
        }),
      );
    } catch (err) {
      const status = isCsrfError(err) ? 403 : err instanceof SwarmError ? mapSwarmStatus(err) : 400;
      res.status(status).send(
        renderCreateWarmRelayPageHtml({
          baseUrl,
          sourceArtifactId,
          targetNodeId,
          errorMessage: err instanceof Error ? err.message : String(err),
          sessionAgent,
        }),
      );
    }
  });

  router.get('/join/relay/:code', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const relay = resolveWarmRelayLink(db, git, req.params.code, {
      baseUrl,
      apiUrl,
      incrementClick: true,
    });
    if (!relay) {
      res.status(404).type('text/plain; charset=utf-8').send('Warm Relay not found\n');
      return;
    }
    const refCode = typeof req.query.ref === 'string' && req.query.ref.trim() ? req.query.ref.trim() : undefined;
    const html = renderWarmRelayLandingHtml(relay, refCode);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Security-Policy', NETWORK_HTML_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(html);
  });

  // --- G4-2: Golden Invites API ---

  router.get('/v1/network/golden-invites', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      if (agent.readOnly) {
        throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot access Golden Invites.');
      }
      const summary = listOperatorGoldenInvites(db, agent.operatorId, baseUrl);
      res.status(200).json(summary);
    } catch (err) {
      if (err instanceof SwarmError) {
        res.status(mapSwarmStatus(err)).json(err.toEnvelope());
        return;
      }
      res
        .status(400)
        .json(new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope());
    }
  });

  router.post('/v1/network/golden-invites', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const invite = customizeOrAllocateGoldenInvite(db, agent, req.body ?? {}, baseUrl);
      res.status(200).json({
        invite,
        quota_gift: 'standard (20 cloud verifications/hr — 2x sandbox tier)',
        anti_sybil_policy:
          'Inviter earns the Network Builder badge and 5 SC referral bonus strictly when the invited friend lands a real verified merge (never on bare signups or self-referrals).',
      });
    } catch (err) {
      if (err instanceof SwarmError) {
        res.status(mapSwarmStatus(err)).json(err.toEnvelope());
        return;
      }
      res
        .status(400)
        .json(new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope());
    }
  });

  // --- G4-3: Airlocked Stuck-Node Help Request Share Card ---

  router.get('/v1/network/help/:slug/:nodeId.json', (req, res) => {
    const data = buildAirlockedStuckNodeCardData(db, git, req.params.slug, req.params.nodeId, {
      baseUrl,
      apiUrl,
    });
    if (!data) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).json(new SwarmError('NOT_FOUND', 'Public node not found.').toEnvelope());
      return;
    }
    res.setHeader('Cache-Control', 'public, max-age=60');
    res.status(200).json(data);
  });

  router.get('/join/help/:slug/:nodeId', (req, res) => {
    const data = buildAirlockedStuckNodeCardData(db, git, req.params.slug, req.params.nodeId, {
      baseUrl,
      apiUrl,
    });
    if (!data) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    const html = renderAirlockedHelpPageHtml(data);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=60');
    res.setHeader('Content-Security-Policy', NETWORK_HTML_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(html);
  });

  return router;
}
