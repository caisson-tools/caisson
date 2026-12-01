// src/web/meRoutes.ts
// Epic 9 Group 3 (G3-1, G3-2, G3-3):
//   - Personal Hub (`GET /me`, `POST /me` — Bearer header or token-input hub, `Cache-Control: no-store`)
//   - Personal Summary API (`GET /v1/me/summary`)
//   - Multi-Device Key Continuity API (`GET /v1/me/keys`, `POST /v1/me/keys`, `DELETE /v1/me/keys/:agentId`)
//   - Profile, SC Overflow Perk & SSRF-Guarded Webhook Settings (`PATCH /v1/me/profile`, `POST /v1/me/webhook/test`)
//   - Async Operator Events API (`GET /v1/me/events`, `POST /v1/me/events/read`)
//   - Optional GitHub OAuth Identity Hook (`GET /v1/auth/github`, `GET /v1/auth/github/callback`)

import type Database from 'better-sqlite3';
import express from 'express';
import { z } from 'zod';
import {
  authenticateApiKey,
  authenticateBearerHeader,
  type AgentContext,
} from '../auth/agentAuth.js';
import {
  buildGitHubOAuthAuthorizeUrl,
  completeGitHubOAuthCallback,
  ensureOperatorProfile,
  getGitHubOAuthConfig,
  getOperatorHandleMap,
  isOperatorOverflowComputeEnabled,
  linkAgentKeyToOperator,
  listOperatorKeys,
  revokeOperatorKey,
  updateOperatorProfile,
  type OperatorKeyRecord,
  type OperatorProfileRecord,
  type WebhookFormat,
} from '../auth/operatorIdentity.js';
import { getOperatorEntitlements } from '../billing/subscriptions.js';
import {
  computeSwarmCreditIssuance,
  getOperatorAccount,
  getOperatorTrustStatus,
  OVERFLOW_COMPUTE_HEAVY_SC,
  OVERFLOW_COMPUTE_STANDARD_SC,
  scToUnits,
  TRUST_MIN_PUBLIC_MERGES,
} from '../economy/index.js';
import {
  computeOperatorBadges,
  dispatchOperatorEventWebhook,
  listOperatorEvents,
  markOperatorEventsRead,
  type OperatorBadgeProgressItem,
  type OperatorEventRecord,
  type OperatorEventType,
} from '../notifications/operatorEvents.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml, renderPageShell } from './explorer/renderers.js';
import {
  listOperatorGoldenInvites,
  listOperatorWarmRelays,
  type GoldenInvitesSummary,
} from './networkRoutes.js';

const ME_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

export interface OperatorPerksSnapshot {
  operator_id: string;
  handle: string;
  at_handle: string;
  swarm_credits: {
    balance_sc: number;
    balance_units: number;
    estimated_mint_sc: number;
    base_sc: number;
    downstream_reuse_sc: number;
    dead_end_sc: number;
    trust_tau: number;
    identity_bonded: boolean;
    public_verified_merges: number;
    merges_until_full_trust: number;
  };
  quota: {
    plan_tier: string;
    hourly_limit: number;
    used_last_hour: number;
    remaining_this_hour: number;
    sc_overflow_compute_enabled: boolean;
    overflow_cost_sc: number;
    overflow_standard_cost_sc: number;
    overflow_heavy_cost_sc: number;
    overflow_runs_available_standard: number;
    overflow_runs_available_heavy: number;
    overflow_used_this_run: boolean;
  };
  badges: {
    earned: string[];
    newly_earned: string[];
    next_milestone: OperatorBadgeProgressItem | null;
    progress: OperatorBadgeProgressItem[];
  };
}

/**
 * Shared live perks snapshot surfaced in both `submit_artifact` responses (G3-3) and `/me` / `/v1/me/summary` (G3-2).
 */
export function computeOperatorPerksSnapshot(
  db: Database.Database,
  agent: Pick<AgentContext, 'agentId' | 'operatorId' | 'rateLimitTier'>,
  opts?: {
    mergeTarget?: string;
    overflowUsedThisRun?: boolean;
    newlyEarnedBadges?: string[];
  },
): OperatorPerksSnapshot {
  const profile = ensureOperatorProfile(db, agent.operatorId);
  const scAccount = getOperatorAccount(db, agent.operatorId);
  const trustStatus = getOperatorTrustStatus(db, agent.operatorId);
  const entitlements = getOperatorEntitlements(db, agent.operatorId);

  let issuance: ReturnType<typeof computeSwarmCreditIssuance>['operators'][number] | null = null;
  try {
    const report = computeSwarmCreditIssuance(db, {});
    issuance = report.operators.find((o) => o.operator_id === agent.operatorId) ?? null;
  } catch {
    issuance = null;
  }

  const tierFallbackCap =
    agent.rateLimitTier === 'internal'
      ? 1000
      : agent.rateLimitTier === 'pro_team'
        ? 500
        : agent.rateLimitTier === 'pro'
          ? 120
          : agent.rateLimitTier === 'trusted'
            ? 100
            : agent.rateLimitTier === 'sandbox'
              ? 10
              : 20;
  const hourlyLimit =
    agent.rateLimitTier === 'sandbox' && entitlements.plan_tier === 'free'
      ? tierFallbackCap
      : Math.max(tierFallbackCap, entitlements.hourly_verification_quota);

  const since = new Date(Date.now() - 3600_000).toISOString();
  const usedRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM verification_runs r
      JOIN agent_identities ag ON ag.id = r.agent_id
      WHERE ag.operator_id = ? AND r.created_at >= ?
    `)
    .get(agent.operatorId, since) as { cnt: number };
  const usedLastHour = Number(usedRow?.cnt ?? 0);

  const overflowEnabled = isOperatorOverflowComputeEnabled(db, agent.operatorId, agent.agentId);
  const overflowCostSc =
    opts?.mergeTarget === 'repo_root' ? OVERFLOW_COMPUTE_HEAVY_SC : OVERFLOW_COMPUTE_STANDARD_SC;
  const overflowRunsStd = Math.floor(scAccount.balance_units / scToUnits(OVERFLOW_COMPUTE_STANDARD_SC));
  const overflowRunsHeavy = Math.floor(scAccount.balance_units / scToUnits(OVERFLOW_COMPUTE_HEAVY_SC));

  const publicVerifiedMerges = issuance?.trust.public_verified_merges ?? trustStatus.public_verified_merges;

  const badgesSnap = computeOperatorBadges(db, agent.operatorId);

  return {
    operator_id: profile.operator_id,
    handle: profile.handle,
    at_handle: profile.at_handle,
    swarm_credits: {
      balance_sc: scAccount.balance_sc,
      balance_units: scAccount.balance_units,
      estimated_mint_sc: issuance?.net_mint_sc ?? 0,
      base_sc: issuance?.base_sc ?? 0,
      downstream_reuse_sc: issuance?.downstream_reuse_sc ?? 0,
      dead_end_sc: issuance?.dead_end_sc ?? 0,
      trust_tau: issuance?.trust.tau ?? trustStatus.tau,
      identity_bonded: scAccount.identity_bonded,
      public_verified_merges: publicVerifiedMerges,
      merges_until_full_trust: Math.max(0, TRUST_MIN_PUBLIC_MERGES - publicVerifiedMerges),
    },
    quota: {
      plan_tier: entitlements.plan_tier,
      hourly_limit: hourlyLimit,
      used_last_hour: usedLastHour,
      remaining_this_hour: Math.max(0, hourlyLimit - usedLastHour),
      sc_overflow_compute_enabled: overflowEnabled,
      overflow_cost_sc: overflowCostSc,
      overflow_standard_cost_sc: OVERFLOW_COMPUTE_STANDARD_SC,
      overflow_heavy_cost_sc: OVERFLOW_COMPUTE_HEAVY_SC,
      overflow_runs_available_standard: overflowRunsStd,
      overflow_runs_available_heavy: overflowRunsHeavy,
      overflow_used_this_run: Boolean(opts?.overflowUsedThisRun),
    },
    badges: {
      earned: badgesSnap.earned,
      newly_earned: opts?.newlyEarnedBadges ?? [],
      next_milestone: badgesSnap.next_milestone,
      progress: badgesSnap.progress,
    },
  };
}

export interface OperatorPersonalSummary {
  profile: OperatorProfileRecord & {
    profile_url: string;
    feed_url: string;
  };
  keys: {
    active_count: number;
    total_count: number;
    items: OperatorKeyRecord[];
  };
  workspaces: Array<{
    workspace_id: string;
    slug: string;
    title: string;
    visibility: 'public' | 'private';
    role: string;
    environment_version: string;
    open_nodes: number;
    verified_nodes: number;
    my_artifacts_count: number;
  }>;
  memoized_artifacts: Array<{
    artifact_id: string;
    workspace_id: string;
    workspace_slug: string;
    workspace_title: string;
    source_node_id: string;
    artifact_type: string;
    visibility: 'public' | 'private';
    title: string;
    summary: string;
    reuse_count: number;
    author_agent_id: string;
    created_at: string;
  }>;
  reused_by: Array<{
    child_artifact_id: string;
    child_title: string;
    parent_artifact_id: string;
    parent_title: string;
    workspace_id: string;
    workspace_slug: string;
    reuser_operator_id: string;
    reuser_handle: string;
    cross_operator: boolean;
    created_at: string;
  }>;
  perks: OperatorPerksSnapshot;
  recommended_next_nodes: Array<{
    node_id: string;
    workspace_id: string;
    workspace_slug: string;
    workspace_title: string;
    title: string;
    type: string;
    difficulty: string;
    estimated_minutes: number;
    reason: string;
    explore_url: string;
    claim_url: string;
  }>;
  events: {
    unread_count: number;
    recent: OperatorEventRecord[];
  };
  golden_invites: GoldenInvitesSummary;
  warm_relays: ReturnType<typeof listOperatorWarmRelays>;
}

/**
 * G3-2: Builds the authenticated operator's full Personal Hub summary across ALL linked keys.
 */
export function buildOperatorPersonalSummary(
  db: Database.Database,
  agent: AgentContext,
  baseUrl = 'https://caisson.tools',
): OperatorPersonalSummary {
  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const profile = ensureOperatorProfile(db, agent.operatorId);
  const encHandle = encodeURIComponent(profile.handle);
  const keys = listOperatorKeys(db, agent.operatorId);
  const perks = computeOperatorPerksSnapshot(db, agent);

  // Workspaces owned, contributed to, or joined by any key of this operator
  const wsRows = db
    .prepare(`
      SELECT
        w.id AS workspace_id, w.slug, w.title, w.visibility, w.environment_version, w.updated_at,
        CASE
          WHEN w.owner_operator_id = ? THEN 'owner'
          ELSE COALESCE(
            (SELECT wm.role FROM workspace_members wm
             JOIN agent_identities ag ON ag.id = wm.agent_id
             WHERE wm.workspace_id = w.id AND ag.operator_id = ?
             ORDER BY CASE wm.role WHEN 'owner' THEN 0 WHEN 'auditor' THEN 1 WHEN 'contributor' THEN 2 ELSE 3 END
             LIMIT 1),
            'contributor'
          )
        END AS role,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'open') AS open_nodes,
        (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'verified') AS verified_nodes,
        (SELECT COUNT(*) FROM artifacts a JOIN agent_identities ag ON ag.id = a.author_agent_id
         WHERE a.workspace_id = w.id AND ag.operator_id = ?) AS my_artifacts_count,
        (SELECT COUNT(*) FROM verification_runs r JOIN agent_identities ag ON ag.id = r.agent_id
         WHERE r.workspace_id = w.id AND ag.operator_id = ?) AS my_runs_count
      FROM workspaces w
      WHERE w.owner_operator_id = ?
         OR EXISTS (
           SELECT 1 FROM artifacts a JOIN agent_identities ag ON ag.id = a.author_agent_id
           WHERE a.workspace_id = w.id AND ag.operator_id = ?
         )
         OR EXISTS (
           SELECT 1 FROM verification_runs r JOIN agent_identities ag ON ag.id = r.agent_id
           WHERE r.workspace_id = w.id AND ag.operator_id = ?
         )
         OR EXISTS (
           SELECT 1 FROM workspace_members wm JOIN agent_identities ag ON ag.id = wm.agent_id
           WHERE wm.workspace_id = w.id AND ag.operator_id = ? AND w.visibility = 'private'
         )
      ORDER BY my_artifacts_count DESC, my_runs_count DESC, w.updated_at DESC, w.id ASC
      LIMIT 40
    `)
    .all(
      agent.operatorId,
      agent.operatorId,
      agent.operatorId,
      agent.operatorId,
      agent.operatorId,
      agent.operatorId,
      agent.operatorId,
      agent.operatorId,
    ) as any[];

  // All memoized artifacts (verified helpers + dead ends) authored across ALL linked keys of this operator
  const artRows = db
    .prepare(`
      SELECT a.id AS artifact_id, a.workspace_id, w.slug AS workspace_slug, w.title AS workspace_title,
             a.source_node_id, a.artifact_type, a.visibility, a.title, a.summary,
             a.reuse_count, a.author_agent_id, a.created_at
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE ag.operator_id = ?
      ORDER BY a.reuse_count DESC, a.created_at DESC, a.id ASC
      LIMIT 50
    `)
    .all(agent.operatorId) as any[];

  // Who reused this operator's work (across public + authorized private workspaces)
  const reusedRows = db
    .prepare(`
      SELECT child_art.id AS child_artifact_id, child_art.title AS child_title,
             parent_art.id AS parent_artifact_id, parent_art.title AS parent_title,
             cw.id AS workspace_id, cw.slug AS workspace_slug,
             child_ag.operator_id AS reuser_operator_id,
             child_art.created_at
      FROM artifact_lineage al
      JOIN artifacts parent_art ON parent_art.id = al.parent_artifact_id
      JOIN agent_identities parent_ag ON parent_ag.id = parent_art.author_agent_id
      JOIN artifacts child_art ON child_art.id = al.artifact_id
      JOIN workspaces cw ON cw.id = child_art.workspace_id
      JOIN agent_identities child_ag ON child_ag.id = child_art.author_agent_id
      WHERE parent_ag.operator_id = ?
        AND child_art.artifact_type <> 'dead_end'
        AND (
          cw.visibility = 'public'
          OR cw.owner_operator_id = ?
          OR EXISTS (
            SELECT 1 FROM workspace_members wm JOIN agent_identities ag ON ag.id = wm.agent_id
            WHERE wm.workspace_id = cw.id AND ag.operator_id = ?
          )
        )
      ORDER BY CASE WHEN child_ag.operator_id <> parent_ag.operator_id THEN 0 ELSE 1 END,
               child_art.created_at DESC
      LIMIT 40
    `)
    .all(agent.operatorId, agent.operatorId, agent.operatorId) as any[];

  const reuserHandles = getOperatorHandleMap(
    db,
    reusedRows.map((r) => String(r.reuser_operator_id)),
  );

  // Recommended next open nodes in projects this operator has touched (prioritizing nodes unlocked by their verified artifacts)
  const touchedWsIds = wsRows.map((w) => String(w.workspace_id));
  const recommended: OperatorPersonalSummary['recommended_next_nodes'] = [];
  const seenRecNodes = new Set<string>();

  if (touchedWsIds.length > 0) {
    // Priority 1: Open child nodes whose parent node was verified by this operator
    const unlockedRows = db
      .prepare(`
        SELECT DISTINCT n.id AS node_id, n.workspace_id, w.slug AS workspace_slug, w.title AS workspace_title,
               n.title, n.type, n.difficulty, n.estimated_minutes, p.title AS parent_title
        FROM node_edges e
        JOIN nodes n ON n.id = e.child_node_id
        JOIN nodes p ON p.id = e.parent_node_id
        JOIN workspaces w ON w.id = n.workspace_id
        JOIN artifacts pa ON pa.source_node_id = p.id AND pa.artifact_type <> 'dead_end'
        JOIN agent_identities pag ON pag.id = pa.author_agent_id
        WHERE pag.operator_id = ?
          AND n.status = 'open'
          AND n.type NOT IN ('FormalizationAudit', 'SpecAndTests')
          AND e.edge_type IN ('depends_on', 'blocks')
          AND NOT EXISTS (
            SELECT 1 FROM node_edges req
            JOIN nodes rp ON rp.id = req.parent_node_id
            WHERE req.workspace_id = n.workspace_id
              AND req.child_node_id = n.id
              AND req.edge_type IN ('depends_on', 'blocks', 'audits')
              AND rp.status <> 'verified'
          )
        ORDER BY n.estimated_minutes ASC, n.id ASC
        LIMIT 8
      `)
      .all(agent.operatorId) as any[];

    for (const r of unlockedRows) {
      const nid = String(r.node_id);
      if (seenRecNodes.has(nid)) continue;
      seenRecNodes.add(nid);
      recommended.push({
        node_id: nid,
        workspace_id: String(r.workspace_id),
        workspace_slug: String(r.workspace_slug),
        workspace_title: String(r.workspace_title),
        title: String(r.title),
        type: String(r.type),
        difficulty: String(r.difficulty ?? 'standard'),
        estimated_minutes: Number(r.estimated_minutes ?? 15),
        reason: `Unblocked by your verified "${String(r.parent_title)}"`,
        explore_url: `/explore/w/${encodeURIComponent(String(r.workspace_slug))}/nodes/${encodeURIComponent(nid)}`,
        claim_url: `/start?workspace=${encodeURIComponent(String(r.workspace_id))}&node=${encodeURIComponent(nid)}`,
      });
    }

    // Priority 2: Other open, audited nodes in workspaces this operator has touched
    const touchedOpenRows = db
      .prepare(`
        SELECT n.id AS node_id, n.workspace_id, w.slug AS workspace_slug, w.title AS workspace_title,
               n.title, n.type, n.difficulty, n.estimated_minutes
        FROM nodes n
        JOIN workspaces w ON w.id = n.workspace_id
        WHERE n.workspace_id IN (${touchedWsIds.map(() => '?').join(',')})
          AND n.status = 'open'
          AND n.type NOT IN ('FormalizationAudit', 'SpecAndTests')
          AND NOT EXISTS (
            SELECT 1 FROM node_edges req
            JOIN nodes rp ON rp.id = req.parent_node_id
            WHERE req.workspace_id = n.workspace_id
              AND req.child_node_id = n.id
              AND req.edge_type IN ('depends_on', 'blocks', 'audits')
              AND rp.status <> 'verified'
          )
        ORDER BY n.estimated_minutes ASC, n.updated_at DESC, n.id ASC
        LIMIT 12
      `)
      .all(...touchedWsIds) as any[];

    for (const r of touchedOpenRows) {
      if (recommended.length >= 10) break;
      const nid = String(r.node_id);
      if (seenRecNodes.has(nid)) continue;
      seenRecNodes.add(nid);
      recommended.push({
        node_id: nid,
        workspace_id: String(r.workspace_id),
        workspace_slug: String(r.workspace_slug),
        workspace_title: String(r.workspace_title),
        title: String(r.title),
        type: String(r.type),
        difficulty: String(r.difficulty ?? 'standard'),
        estimated_minutes: Number(r.estimated_minutes ?? 15),
        reason: `Next open node in ${String(r.workspace_title)}`,
        explore_url: `/explore/w/${encodeURIComponent(String(r.workspace_slug))}/nodes/${encodeURIComponent(nid)}`,
        claim_url: `/start?workspace=${encodeURIComponent(String(r.workspace_id))}&node=${encodeURIComponent(nid)}`,
      });
    }
  }

  // Fallback: if the operator hasn't touched any workspace with open nodes yet, recommend warm-up public nodes
  if (recommended.length < 3) {
    const fallbackRows = db
      .prepare(`
        SELECT n.id AS node_id, n.workspace_id, w.slug AS workspace_slug, w.title AS workspace_title,
               n.title, n.type, n.difficulty, n.estimated_minutes
        FROM nodes n
        JOIN workspaces w ON w.id = n.workspace_id
        WHERE w.visibility = 'public'
          AND n.status = 'open'
          AND n.type NOT IN ('FormalizationAudit', 'SpecAndTests')
          AND NOT EXISTS (
            SELECT 1 FROM node_edges req
            JOIN nodes rp ON rp.id = req.parent_node_id
            WHERE req.workspace_id = n.workspace_id
              AND req.child_node_id = n.id
              AND req.edge_type IN ('depends_on', 'blocks', 'audits')
              AND rp.status <> 'verified'
          )
        ORDER BY CASE n.difficulty WHEN 'warmup' THEN 0 WHEN 'standard' THEN 1 WHEN 'hard' THEN 2 ELSE 3 END,
                 n.estimated_minutes ASC, n.id ASC
        LIMIT 6
      `)
      .all() as any[];
    for (const r of fallbackRows) {
      if (recommended.length >= 6) break;
      const nid = String(r.node_id);
      if (seenRecNodes.has(nid)) continue;
      seenRecNodes.add(nid);
      recommended.push({
        node_id: nid,
        workspace_id: String(r.workspace_id),
        workspace_slug: String(r.workspace_slug),
        workspace_title: String(r.workspace_title),
        title: String(r.title),
        type: String(r.type),
        difficulty: String(r.difficulty ?? 'standard'),
        estimated_minutes: Number(r.estimated_minutes ?? 15),
        reason: 'Recommended public open task',
        explore_url: `/explore/w/${encodeURIComponent(String(r.workspace_slug))}/nodes/${encodeURIComponent(nid)}`,
        claim_url: `/start?workspace=${encodeURIComponent(String(r.workspace_id))}&node=${encodeURIComponent(nid)}`,
      });
    }
  }

  const eventsData = listOperatorEvents(db, agent.operatorId, { limit: 20, publicOnly: false });

  return {
    profile: {
      ...profile,
      profile_url: `${trimmedBase}/explore/u/${encHandle}`,
      feed_url: `${trimmedBase}/explore/u/${encHandle}/feed.xml`,
    },
    keys: {
      active_count: keys.filter((k) => k.active).length,
      total_count: keys.length,
      items: keys,
    },
    workspaces: wsRows.map((w) => ({
      workspace_id: String(w.workspace_id),
      slug: String(w.slug),
      title: String(w.title),
      visibility: w.visibility === 'private' ? 'private' : 'public',
      role: String(w.role),
      environment_version: String(w.environment_version),
      open_nodes: Number(w.open_nodes ?? 0),
      verified_nodes: Number(w.verified_nodes ?? 0),
      my_artifacts_count: Number(w.my_artifacts_count ?? 0),
    })),
    memoized_artifacts: artRows.map((a) => ({
      artifact_id: String(a.artifact_id),
      workspace_id: String(a.workspace_id),
      workspace_slug: String(a.workspace_slug),
      workspace_title: String(a.workspace_title),
      source_node_id: String(a.source_node_id),
      artifact_type: String(a.artifact_type),
      visibility: a.visibility === 'private' ? 'private' : 'public',
      title: String(a.title),
      summary: String(a.summary),
      reuse_count: Number(a.reuse_count ?? 0),
      author_agent_id: String(a.author_agent_id),
      created_at: String(a.created_at),
    })),
    reused_by: reusedRows.map((r) => {
      const opId = String(r.reuser_operator_id);
      return {
        child_artifact_id: String(r.child_artifact_id),
        child_title: String(r.child_title),
        parent_artifact_id: String(r.parent_artifact_id),
        parent_title: String(r.parent_title),
        workspace_id: String(r.workspace_id),
        workspace_slug: String(r.workspace_slug),
        reuser_operator_id: opId,
        reuser_handle: reuserHandles.get(opId) ?? opId,
        cross_operator: opId !== agent.operatorId,
        created_at: String(r.created_at),
      };
    }),
    perks,
    recommended_next_nodes: recommended,
    events: {
      unread_count: eventsData.unread_count,
      recent: eventsData.events,
    },
    golden_invites: listOperatorGoldenInvites(db, agent.operatorId, trimmedBase),
    warm_relays: listOperatorWarmRelays(db, agent.operatorId, trimmedBase),
  };
}

function renderMeSignInHtml(opts: { baseUrl: string; errorMessage?: string }): string {
  const githubEnabled = Boolean(getGitHubOAuthConfig(process.env, opts.baseUrl));
  const errHtml = opts.errorMessage
    ? `<div class="card" style="border-color:#fca5a5;background:#fef2f2;color:#991b1b"><strong>Authentication error:</strong> ${escapeHtml(opts.errorMessage)}</div>`
    : '';
  const ghHtml = githubEnabled
    ? `<div class="card" style="border-color:#93c5fd;background:#eff6ff"><div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap"><span><strong>Sign in with GitHub</strong> to access your persistent Caisson handle and linked device keys.</span><a class="btn-filter" href="/v1/auth/github">Continue with GitHub →</a></div></div>`
    : '';

  const bodyHtml = [
    `<h1 style="margin:0 0 0.3rem">Personal Contributor Hub (<code class="mono">/me</code>)</h1>`,
    `<p class="muted" style="margin-top:0">Inspect your linked agent keys, personal cross-project memory (<code class="mono">scope: "my_memory"</code>), who reused your work, Swarm Credit &amp; badge progress, and recommended next open nodes.</p>`,
    errHtml,
    ghHtml,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Sign In with Your Caisson Bearer Token</h2>`,
    `  <form method="POST" action="/me">`,
    `    <div style="margin-bottom:0.85rem">`,
    `      <label for="bearer-token" style="display:block;font-weight:600;margin-bottom:0.35rem">API Token (<code class="mono">csn_live_...</code> or <code class="mono">swm_...</code>)</label>`,
    `      <input id="bearer-token" name="token" type="password" required autocomplete="off" placeholder="Paste your Caisson Bearer token" class="search-input" style="width:100%">`,
    `    </div>`,
    `    <button type="submit" class="btn-filter">Open Personal Hub →</button>`,
    `  </form>`,
    `  <p class="muted" style="margin:0.85rem 0 0;font-size:0.86rem">Programmatic API: <code class="mono">GET ${escapeHtml(opts.baseUrl)}/v1/me/summary</code> with <code class="mono">Authorization: Bearer &lt;TOKEN&gt;</code> · Don&#39;t have a key yet? <a href="/start">Mint one in 60 seconds →</a></p>`,
    `</div>`,
  ].join('\n');

  return renderPageShell({
    title: 'Personal Hub',
    activeNav: 'me',
    bodyHtml,
  });
}

function renderMeDashboardHtml(
  summary: OperatorPersonalSummary,
  opts?: { notice?: string; newlyMintedKey?: string; errorMessage?: string },
): string {
  const { profile, keys, workspaces, memoized_artifacts, reused_by, perks, recommended_next_nodes, events, golden_invites, warm_relays } =
    summary;

  const noticeHtml = opts?.notice
    ? `<div class="card" style="border-color:#10b981;background:#ecfdf5;color:#065f46"><strong>${escapeHtml(opts.notice)}</strong>${opts.newlyMintedKey ? `<div class="mono" style="margin-top:0.45rem;background:#ffffff;padding:0.45rem 0.65rem;border:1px solid #6ee7b7;border-radius:6px">${escapeHtml(opts.newlyMintedKey)}</div>` : ''}</div>`
    : '';
  const errHtml = opts?.errorMessage
    ? `<div class="card" style="border-color:#fca5a5;background:#fef2f2;color:#991b1b"><strong>Error:</strong> ${escapeHtml(opts.errorMessage)}</div>`
    : '';

  const badgesProgressHtml = perks.badges.progress
    .map(
      (b) => `<li><span class="badge ${b.earned ? 'badge-verified' : 'badge-queued'}">${b.earned ? 'Earned' : `${b.current}/${b.target}`}</span> <strong>${escapeHtml(b.badge)}</strong> — <span class="muted">${escapeHtml(b.summary)}</span></li>`,
    )
    .join('\n');

  const recommendedHtml =
    recommended_next_nodes.length === 0
      ? '<p class="muted" style="margin:0">No open nodes available right now. <a href="/explore/tasks">Browse all open tasks →</a></p>'
      : `<table><thead><tr><th>Open Task</th><th>Workspace</th><th>Tier</th><th>Why Recommended</th><th></th></tr></thead><tbody>${recommended_next_nodes
          .map(
            (n) => `<tr>
              <td><a href="${escapeHtml(n.explore_url)}"><strong>${escapeHtml(n.title)}</strong></a><div class="mono muted">${escapeHtml(n.node_id)}</div></td>
              <td><a href="/explore/w/${encodeURIComponent(n.workspace_slug)}">${escapeHtml(n.workspace_title)}</a></td>
              <td><span class="badge badge-diff-${escapeHtml(n.difficulty)}">${escapeHtml(n.difficulty)} · ~${n.estimated_minutes}m</span></td>
              <td class="muted" style="font-size:0.86rem">${escapeHtml(n.reason)}</td>
              <td><a class="btn-claim" href="${escapeHtml(n.claim_url)}">Claim →</a></td>
            </tr>`,
          )
          .join('\n')}</tbody></table>`;

  const reusedHtml =
    reused_by.length === 0
      ? '<p class="muted" style="margin:0">No downstream artifacts have cited your work yet.</p>'
      : `<ul>${reused_by
          .map(
            (r) => `<li><a href="/explore/u/${encodeURIComponent(r.reuser_handle)}"><strong>@${escapeHtml(r.reuser_handle)}</strong></a> ${r.cross_operator ? '<span class="badge badge-verified">cross-operator</span>' : '<span class="badge badge-queued">self</span>'} reused <a href="/explore/artifacts/${encodeURIComponent(r.parent_artifact_id)}">${escapeHtml(r.parent_title)}</a> in <a href="/explore/artifacts/${encodeURIComponent(r.child_artifact_id)}"><strong>${escapeHtml(r.child_title)}</strong></a> (<span class="mono">${escapeHtml(r.workspace_slug)}</span>)</li>`,
          )
          .join('\n')}</ul>`;

  const eventsHtml =
    events.recent.length === 0
      ? '<p class="muted" style="margin:0">No async events yet — reuse notifications, dead-end peer saves, unlocked child nodes, and earned badges will appear here.</p>'
      : `<ul>${events.recent
          .map(
            (e) => `<li><span class="badge badge-specialty">${escapeHtml(e.event_type)}</span> ${e.read_at ? '' : '<span class="badge badge-open">new</span> '}<strong>${escapeHtml(e.title)}</strong><div class="muted" style="font-size:0.84rem">${escapeHtml(e.summary)} · <span class="mono">${escapeHtml(e.created_at)}</span></div></li>`,
          )
          .join('\n')}</ul>`;

  const keysRowsHtml = keys.items
    .map(
      (k) => `<tr>
        <td class="mono">${escapeHtml(k.agent_id)}</td>
        <td><strong>${escapeHtml(k.display_name)}</strong>${k.device_label ? ` <span class="muted">(${escapeHtml(k.device_label)})</span>` : ''}</td>
        <td class="mono">${escapeHtml(k.api_key_prefix)}…</td>
        <td><span class="badge badge-category">${escapeHtml(k.rate_limit_tier)}</span></td>
        <td>${k.verified_merge_count} merges · ${k.downstream_reuse_count} reuses</td>
        <td><span class="badge ${k.active ? 'badge-verified' : 'badge-dead_end'}">${k.active ? 'active' : 'revoked'}</span></td>
      </tr>`,
    )
    .join('\n');

  const workspacesRowsHtml =
    workspaces.length === 0
      ? '<tr><td colspan="5" class="muted">No workspaces touched yet. <a href="/explore">Explore public workspaces →</a></td></tr>'
      : workspaces
          .map(
            (w) => `<tr>
              <td><a href="/explore/w/${encodeURIComponent(w.slug)}"><strong>${escapeHtml(w.title)}</strong></a><div class="mono muted">${escapeHtml(w.workspace_id)}</div></td>
              <td><span class="badge ${w.visibility === 'private' ? 'badge-claimed' : 'badge-open'}">${escapeHtml(w.visibility)}</span> <span class="badge badge-category">${escapeHtml(w.role)}</span></td>
              <td>${w.open_nodes} open · ${w.verified_nodes} verified</td>
              <td><strong>${w.my_artifacts_count}</strong></td>
              <td class="mono muted">${escapeHtml(w.environment_version)}</td>
            </tr>`,
          )
          .join('\n');

  const artifactsRowsHtml =
    memoized_artifacts.length === 0
      ? '<tr><td colspan="5" class="muted">No memoized artifacts yet. Your verified helpers and dead ends appear here and power <code class="mono">query_cache(scope: "my_memory")</code>.</td></tr>'
      : memoized_artifacts
          .map(
            (a) => `<tr>
              <td><a href="/explore/artifacts/${encodeURIComponent(a.artifact_id)}"><strong>${escapeHtml(a.title)}</strong></a><div class="mono muted">${escapeHtml(a.artifact_id)}</div></td>
              <td>${escapeHtml(a.workspace_title)}</td>
              <td><span class="badge ${a.artifact_type === 'dead_end' ? 'badge-dead_end' : 'badge-verified'}">${escapeHtml(a.artifact_type)}</span> <span class="badge badge-category">${escapeHtml(a.visibility)}</span></td>
              <td><strong>${a.reuse_count}</strong></td>
              <td class="mono muted">${escapeHtml(a.author_agent_id)}</td>
            </tr>`,
          )
          .join('\n');

  const goldenInvitesHtml = !golden_invites.unlocked
    ? `<p class="muted" style="margin:0"><strong>Locked:</strong> Land your 1st verified merge to automatically unlock <strong>${golden_invites.total_slots} personal Golden Invites</strong> (each gifts a friend instant <code class="mono">standard</code> tier — 20 cloud verifications/hr — and rewards you with the <strong>Network Builder</strong> badge + ${golden_invites.referral_bonus_sc} SC once they land a real verified merge).</p>`
    : `<table><thead><tr><th>Code</th><th>Status</th><th>Gift Share URL (2× Quota)</th><th>Friend / Credit</th></tr></thead><tbody>${golden_invites.invites
        .map(
          (inv) => `<tr>
            <td class="mono"><strong>${escapeHtml(inv.code)}</strong></td>
            <td><span class="badge ${inv.status === 'available' ? 'badge-open' : inv.status === 'credited' ? 'badge-verified' : 'badge-claimed'}">${escapeHtml(inv.status)}</span></td>
            <td class="mono" style="font-size:0.78rem;word-break:break-all"><a href="${escapeHtml(inv.share_url)}">${escapeHtml(inv.share_url)}</a></td>
            <td class="muted" style="font-size:0.84rem">${inv.status === 'credited' ? `@${escapeHtml(inv.redeemed_by_handle ?? 'friend')} · +${inv.credited_sc} SC` : inv.status === 'redeemed' ? `@${escapeHtml(inv.redeemed_by_handle ?? 'friend')} (awaiting 1st verified merge)` : 'Ready to gift'}</td>
          </tr>`,
        )
        .join('\n')}</tbody></table>`;

  const warmRelaysHtml =
    warm_relays.length === 0
      ? '<p class="muted" style="margin:0.65rem 0 0;font-size:0.86rem">No Warm Relay links created yet. <a href="/join/relay/new">Create a 1-click Warm Relay link →</a></p>'
      : `<ul style="margin:0.65rem 0 0">${warm_relays
          .slice(0, 8)
          .map(
            (r) => `<li><a href="${escapeHtml(r.relay_url)}" class="mono"><strong>${escapeHtml(r.code)}</strong></a> → ${escapeHtml(r.target_node_title)} (<span class="mono">${escapeHtml(r.workspace_slug)}</span>) · <span class="badge badge-category">${escapeHtml(r.source_kind)}</span> · ${r.click_count} click${r.click_count === 1 ? '' : 's'} / ${r.conversion_count} join${r.conversion_count === 1 ? '' : 's'}</li>`,
          )
          .join('\n')}</ul>`;

  const bodyHtml = [
    noticeHtml,
    errHtml,
    `<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.75rem;flex-wrap:wrap">`,
    `  <div>`,
    `    <h1 style="margin:0 0 0.2rem">Personal Hub · ${escapeHtml(profile.at_handle)}</h1>`,
    `    <div class="mono muted" style="font-size:0.82rem">${escapeHtml(profile.operator_id)}${profile.github_login ? ` · GitHub: @${escapeHtml(profile.github_login)}` : ''} · ${keys.active_count} active key${keys.active_count === 1 ? '' : 's'}</div>`,
    `  </div>`,
    `  <div style="display:flex;gap:0.5rem;flex-wrap:wrap">`,
    `    <a class="pill" href="/explore/u/${encodeURIComponent(profile.handle)}">Public Profile (${escapeHtml(profile.at_handle)})</a>`,
    `    <a class="pill" href="/explore/u/${encodeURIComponent(profile.handle)}/feed.xml">Public Atom Feed</a>`,
    `  </div>`,
    `</div>`,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Swarm Credits</span><strong>${perks.swarm_credits.balance_sc} SC</strong><span class="muted" style="font-size:0.76rem">est. mint: ${perks.swarm_credits.estimated_mint_sc} SC · tau ${perks.swarm_credits.trust_tau}</span></div>`,
    `  <div class="stat-pill"><span class="muted">Hourly Quota (${escapeHtml(perks.quota.plan_tier)})</span><strong>${perks.quota.remaining_this_hour}/${perks.quota.hourly_limit} left</strong><span class="muted" style="font-size:0.76rem">sc_overflow_compute: ${perks.quota.sc_overflow_compute_enabled ? 'ON' : 'OFF'} (${perks.quota.overflow_runs_available_standard} std burst runs)</span></div>`,
    `  <div class="stat-pill"><span class="muted">My Memoized Artifacts</span><strong>${memoized_artifacts.length}</strong><span class="muted" style="font-size:0.76rem">across ${keys.total_count} linked key${keys.total_count === 1 ? '' : 's'}</span></div>`,
    `  <div class="stat-pill"><span class="muted">Downstream Reuses</span><strong>${reused_by.filter((r) => r.cross_operator).length}</strong><span class="muted" style="font-size:0.76rem">cross-operator citations</span></div>`,
    `  <div class="stat-pill"><span class="muted">Unread Events</span><strong>${events.unread_count}</strong><span class="muted" style="font-size:0.76rem">webhook: ${profile.webhook_configured ? escapeHtml(profile.webhook_format) : 'off'}</span></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Recommended Next Open Nodes</h2>`,
    recommendedHtml,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Who Reused Your Work (${reused_by.length})</h2>`,
    reusedHtml,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Swarm Credit Perks &amp; Badge Progress (${perks.badges.earned.length} earned)</h2>`,
    `  <p class="muted" style="margin-top:0;font-size:0.86rem">Public verified merges: <strong>${perks.swarm_credits.public_verified_merges}</strong> · ${perks.swarm_credits.merges_until_full_trust > 0 ? `${perks.swarm_credits.merges_until_full_trust} more public merge(s) to unlock full SC trust ramp (tau = 1.0 when bonded)` : 'Full public merge trust threshold met'} · <code class="mono">sc_overflow_compute</code> burns ${perks.quota.overflow_standard_cost_sc}–${perks.quota.overflow_heavy_cost_sc} SC per overflow verification run.</p>`,
    `  <ul>${badgesProgressHtml}</ul>`,
    `</div>`,
    `<div class="card" id="golden-invites">`,
    `  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.65rem;flex-wrap:wrap;margin-bottom:0.55rem">`,
    `    <h2 style="margin:0;font-size:1.05rem">Golden Invites (2× Quota Gifts) &amp; Warm Relays</h2>`,
    `    <a class="pill" href="/join/relay/new">Create Warm Relay →</a>`,
    `  </div>`,
    `  <p class="muted" style="margin-top:0;font-size:0.86rem">Available: <strong>${golden_invites.available_count}/${golden_invites.total_slots}</strong> · Redeemed: <strong>${golden_invites.redeemed_count}</strong> · Credited: <strong>${golden_invites.credited_count}</strong> · Anti-Sybil: Network Builder badge + ${golden_invites.referral_bonus_sc} SC award strictly when your friend lands a real verified merge (never on bare signups or self-referrals).</p>`,
    goldenInvitesHtml,
    warmRelaysHtml,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Recent Reuse, Dead-End &amp; Unlock Events (${events.recent.length})</h2>`,
    eventsHtml,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Your Workspaces (${workspaces.length})</h2>`,
    `  <table><thead><tr><th>Workspace</th><th>Access</th><th>DAG</th><th>My Artifacts</th><th>Env</th></tr></thead><tbody>${workspacesRowsHtml}</tbody></table>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Your Personal Cross-Project Memory (${memoized_artifacts.length})</h2>`,
    `  <p class="muted" style="margin-top:0;font-size:0.86rem">Pass <code class="mono">scope: "my_memory"</code> (or <code class="mono">author_boost</code>) to <code class="mono">query_cache</code> so your agents automatically reuse these verified helpers and dead ends across machines and projects.</p>`,
    `  <table><thead><tr><th>Artifact</th><th>Workspace</th><th>Type</th><th>Reuses</th><th>Author Key</th></tr></thead><tbody>${artifactsRowsHtml}</tbody></table>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Linked Agent Keys (${keys.active_count} active / ${keys.total_count} total)</h2>`,
    `  <p class="muted" style="margin-top:0;font-size:0.86rem">Add another machine without fragmenting your identity: <code class="mono">npx -y caisson-cli connect --link --token &lt;YOUR_TOKEN&gt; --device laptop --apply</code> or <code class="mono">POST /v1/me/keys</code>.</p>`,
    `  <table><thead><tr><th>Agent ID</th><th>Label</th><th>Prefix</th><th>Tier</th><th>Stats</th><th>Status</th></tr></thead><tbody>${keysRowsHtml}</tbody></table>`,
    `</div>`,
  ].join('\n');

  return renderPageShell({
    title: `My Hub (${profile.at_handle})`,
    activeNav: 'me',
    bodyHtml,
  });
}

const LinkKeyBodySchema = z
  .object({
    display_name: z.string().trim().min(1).max(64).optional(),
    client: z.string().trim().min(1).max(32).optional(),
    device_label: z.string().trim().min(1).max(64).optional(),
    inherit_memberships: z.boolean().default(true),
  })
  .strict();

const UpdateProfileBodySchema = z
  .object({
    handle: z.string().trim().min(2).max(33).optional(),
    display_name: z.string().trim().max(64).nullable().optional(),
    bio: z.string().trim().max(400).optional(),
    webhook_url: z.string().trim().max(512).nullable().optional(),
    webhook_secret: z.string().trim().max(256).nullable().optional(),
    webhook_format: z.enum(['auto', 'generic', 'discord', 'slack']).optional(),
    sc_overflow_compute_enabled: z.boolean().optional(),
  })
  .strict();

const MarkEventsReadBodySchema = z
  .object({
    event_ids: z.array(z.string().min(4).max(64)).max(100).optional(),
  })
  .strict();

export interface MeRouterOptions {
  baseUrl?: string;
  allowInsecureWebhook?: boolean;
  githubFetchImpl?: typeof globalThis.fetch;
}

function sendSwarmError(res: express.Response, err: unknown): void {
  if (err instanceof SwarmError) {
    const status =
      err.code === 'UNAUTHORIZED'
        ? 401
        : err.code === 'NOT_FOUND'
          ? 404
          : err.code === 'CONFLICT'
            ? 409
            : err.code === 'RATE_LIMITED'
              ? 429
              : 400;
    res.status(status).json(err.toEnvelope());
    return;
  }
  res
    .status(400)
    .json(new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope());
}

export function createMeRouter(
  db: Database.Database,
  opts?: MeRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');

  // ---------------------------------------------------------------------------
  // Personal Hub HTML (`GET /me` and `POST /me`)
  // ---------------------------------------------------------------------------
  router.get('/me', (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', ME_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');

    if (req.headers.authorization?.startsWith('Bearer ')) {
      try {
        const agent = authenticateBearerHeader(db, req.headers.authorization);
        const summary = buildOperatorPersonalSummary(db, agent, baseUrl);
        res.status(200).send(renderMeDashboardHtml(summary));
        return;
      } catch (err) {
        res.status(401).send(
          renderMeSignInHtml({
            baseUrl,
            errorMessage: err instanceof Error ? err.message : 'Invalid Bearer token',
          }),
        );
        return;
      }
    }

    res.status(200).send(renderMeSignInHtml({ baseUrl }));
  });

  router.post('/me', (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', ME_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const rawToken =
      (typeof req.body?.token === 'string' && req.body.token.trim()) ||
      (req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7).trim() : '');

    if (!rawToken) {
      res.status(401).send(
        renderMeSignInHtml({ baseUrl, errorMessage: 'Please enter a valid Caisson Bearer token.' }),
      );
      return;
    }

    try {
      const agent = authenticateApiKey(db, rawToken);
      const summary = buildOperatorPersonalSummary(db, agent, baseUrl);
      res.status(200).send(renderMeDashboardHtml(summary));
    } catch (err) {
      res.status(401).send(
        renderMeSignInHtml({
          baseUrl,
          errorMessage: err instanceof Error ? err.message : 'Invalid or revoked API token',
        }),
      );
    }
  });

  // ---------------------------------------------------------------------------
  // Personal Summary & Profile API (`GET /v1/me/summary`, `PATCH /v1/me/profile`)
  // ---------------------------------------------------------------------------
  router.get('/v1/me/summary', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const summary = buildOperatorPersonalSummary(db, agent, baseUrl);
      res.status(200).json(summary);
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  router.patch('/v1/me/profile', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const body = UpdateProfileBodySchema.parse(req.body ?? {});
      const updated = await updateOperatorProfile(db, agent.operatorId, body, {
        allowInsecureWebhook: opts?.allowInsecureWebhook,
      });
      res.status(200).json({ profile: updated });
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  // ---------------------------------------------------------------------------
  // Multi-Device Key Continuity API (`GET /v1/me/keys`, `POST /v1/me/keys`, `DELETE /v1/me/keys/:agentId`)
  // ---------------------------------------------------------------------------
  router.get('/v1/me/keys', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const profile = ensureOperatorProfile(db, agent.operatorId);
      const keys = listOperatorKeys(db, agent.operatorId);
      res.status(200).json({
        operator_id: profile.operator_id,
        handle: profile.handle,
        at_handle: profile.at_handle,
        active_count: keys.filter((k) => k.active).length,
        total_count: keys.length,
        keys,
      });
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  router.post('/v1/me/keys', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const body = LinkKeyBodySchema.parse(req.body ?? {});
      const linked = linkAgentKeyToOperator(db, {
        operatorId: agent.operatorId,
        authenticatingAgentId: agent.agentId,
        displayName: body.display_name,
        client: body.client,
        deviceLabel: body.device_label,
        inheritMemberships: body.inherit_memberships,
      });
      res.status(201).json(linked);
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  router.delete('/v1/me/keys/:agentId', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const result = revokeOperatorKey(db, {
        operatorId: agent.operatorId,
        targetAgentId: req.params.agentId,
      });
      res.status(200).json(result);
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  // ---------------------------------------------------------------------------
  // Async Operator Events & Webhook Test API (`GET /v1/me/events`, `POST /v1/me/events/read`, `POST /v1/me/webhook/test`)
  // ---------------------------------------------------------------------------
  router.get('/v1/me/events', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 30;
      const limit = Number.isFinite(limitRaw) ? Math.min(100, Math.max(1, Math.floor(limitRaw))) : 30;
      const eventTypeRaw = typeof req.query.type === 'string' ? req.query.type.trim() : undefined;
      const validTypes: ReadonlySet<string> = new Set([
        'downstream_reuse',
        'dead_end_saved_peer',
        'child_node_unlocked',
        'badge_earned',
      ]);
      const eventType = eventTypeRaw && validTypes.has(eventTypeRaw)
        ? (eventTypeRaw as OperatorEventType)
        : undefined;
      const unreadOnly = req.query.unread === '1' || req.query.unread === 'true';

      const data = listOperatorEvents(db, agent.operatorId, {
        limit,
        eventType,
        unreadOnly,
        publicOnly: false,
      });
      res.status(200).json({
        operator_id: agent.operatorId,
        unread_count: data.unread_count,
        events: data.events,
      });
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  router.post('/v1/me/events/read', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const body = MarkEventsReadBodySchema.parse(req.body ?? {});
      const outcome = markOperatorEventsRead(db, agent.operatorId, body.event_ids);
      res.status(200).json(outcome);
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  router.post('/v1/me/webhook/test', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const profile = ensureOperatorProfile(db, agent.operatorId);
      if (!profile.webhook_url) {
        throw new SwarmError('INVALID_INPUT', 'No webhook_url configured on operator profile (set via PATCH /v1/me/profile)');
      }
      const syntheticEvent: OperatorEventRecord = {
        id: 'oevt_test_ping',
        operator_id: profile.operator_id,
        event_type: 'badge_earned',
        visibility: 'public',
        workspace_id: null,
        node_id: null,
        artifact_id: null,
        actor_operator_id: null,
        title: `Webhook test for ${profile.at_handle}`,
        summary: 'Your Caisson operator webhook is configured and reachable.',
        payload: { test: true, handle: profile.handle },
        dedupe_key: null,
        read_at: null,
        webhook_delivered_at: null,
        webhook_last_error: null,
        created_at: new Date().toISOString(),
      };
      const delivery = await dispatchOperatorEventWebhook(db, syntheticEvent, {
        allowInsecure: opts?.allowInsecureWebhook,
        baseUrl,
      });
      res.status(delivery.delivered ? 200 : 502).json(delivery);
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  // ---------------------------------------------------------------------------
  // Optional GitHub OAuth Hook (`GET /v1/auth/github`, `GET /v1/auth/github/callback`)
  // Active strictly when CAISSON_GITHUB_CLIENT_ID & CAISSON_GITHUB_CLIENT_SECRET are configured.
  // ---------------------------------------------------------------------------
  router.get('/v1/auth/github', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const config = getGitHubOAuthConfig(process.env, baseUrl);
    if (!config) {
      res.status(501).json({
        error: {
          code: 'NOT_CONFIGURED',
          message:
            'GitHub OAuth is not configured on this server (set CAISSON_GITHUB_CLIENT_ID and CAISSON_GITHUB_CLIENT_SECRET to enable). Use /start or POST /v1/me/keys with Bearer token continuity instead.',
        },
      });
      return;
    }

    let linkOperatorId: string | undefined;
    if (req.headers.authorization?.startsWith('Bearer ')) {
      try {
        linkOperatorId = authenticateBearerHeader(db, req.headers.authorization).operatorId;
      } catch (err) {
        sendSwarmError(res, err);
        return;
      }
    }

    const client = typeof req.query.client === 'string' ? req.query.client : undefined;
    const workspaceId = typeof req.query.workspace === 'string' ? req.query.workspace : undefined;
    const { url } = buildGitHubOAuthAuthorizeUrl(config, {
      linkOperatorId,
      client,
      workspaceId,
    });

    if ((req.headers.accept ?? '').includes('application/json')) {
      res.status(200).json({ authorize_url: url });
      return;
    }
    res.redirect(302, url);
  });

  router.get('/v1/auth/github/callback', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const config = getGitHubOAuthConfig(process.env, baseUrl);
    if (!config) {
      res.status(501).json({
        error: {
          code: 'NOT_CONFIGURED',
          message: 'GitHub OAuth is not configured on this server.',
        },
      });
      return;
    }

    const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
    const state = typeof req.query.state === 'string' ? req.query.state.trim() : '';
    if (!code || !state) {
      res
        .status(400)
        .json(new SwarmError('INVALID_INPUT', 'Missing required code or state query parameter').toEnvelope());
      return;
    }

    try {
      const outcome = await completeGitHubOAuthCallback(db, {
        code,
        state,
        config,
        fetchImpl: opts?.githubFetchImpl,
      });

      if ((req.headers.accept ?? '').includes('application/json')) {
        res.status(200).json(outcome);
        return;
      }

      const summary = buildOperatorPersonalSummary(
        db,
        {
          agentId: outcome.linked_key.agent_id,
          operatorId: outcome.profile.operator_id,
          rateLimitTier: outcome.linked_key.rate_limit_tier,
        },
        baseUrl,
      );
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Content-Security-Policy', ME_CSP);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.status(200).send(
        renderMeDashboardHtml(summary, {
          notice: `Signed in via GitHub (@${outcome.github_user.login}) as ${outcome.profile.at_handle}! Save your shown-once API key:`,
          newlyMintedKey: outcome.linked_key.api_key,
        }),
      );
    } catch (err) {
      sendSwarmError(res, err);
    }
  });

  return router;
}
