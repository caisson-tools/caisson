// src/web/onboardingRoutes.ts
// Epic 7 / OB-2: Self-Serve Instant API Key (`/start` + `POST /v1/onboarding/register`)
//
// Eliminates manual SSH token minting:
//   - Rate-limited per-IP & global sliding window (`429 Too Many Requests` + `Retry-After`)
//   - Mints a sandbox-tier `csn_live_...` token (10 verifications/hr, public workspaces only)
//   - Optional invite code support (`CAISSON_INVITE_CODES`) to unlock `standard` tier (20/hr)
//   - Renders tailored 1-click Copy Config + 1-Line Human Go-Ahead Prompt + Cloud Sandbox
//     `api.caisson.tools` egress allowlist callout for Claude Code, Cursor, Codex, Antigravity,
//     Cloud Sandboxes, and Windows HTTP/2 Proxy (`npx -y caisson-cli proxy`).

import crypto from 'node:crypto';
import express from 'express';
import type Database from 'better-sqlite3';
import { z } from 'zod';
import { authenticateApiKey, createAgentIdentity } from '../auth/agentAuth.js';
import {
  createCanonicalOperator,
  ensureOperatorProfile,
  getGitHubOAuthConfig,
  linkAgentKeyToOperator,
} from '../auth/operatorIdentity.js';
import {
  renderSignedInStripHtml,
  resolveSessionAgent,
  setSessionCookie,
  type WebSessionAgent,
} from '../auth/webSession.js';
import { nowIso, sha256Hex } from '../db/sqlite.js';
import { centsToUsd, getActiveBountyForNode, getUsdOperatorAccount } from '../economy/index.js';
import {
  buildClientConfigSnippets,
  formatWorkspaceInviteCard,
  type ClientConfigSnippets,
} from '../cli/inviteCard.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml } from './explorer/renderers.js';
import {
  buildWarmRelayPrompt,
  lookupGoldenInvite,
  recordWarmRelayConversion,
  redeemGoldenInvite,
  resolveWarmRelayLink,
  type GoldenInviteLookup,
  type WarmRelayResolved,
} from './networkRoutes.js';
import { lookupCohortByJoinCode, type CohortLookupResult } from './cohortRoutes.js';

export type OnboardingClientKind =
  | 'claude-code'
  | 'cursor'
  | 'codex'
  | 'antigravity'
  | 'cloud-sandbox'
  | 'windows-proxy'
  | 'generic';

export const OnboardingRegisterInput = z
  .object({
    handle: z
      .string()
      .trim()
      .min(2)
      .max(33)
      .regex(/^@?[a-zA-Z0-9][a-zA-Z0-9_-]*$/, 'Handle must use letters, digits, hyphens, or underscores')
      .optional(),
    display_name: z.string().trim().min(1).max(64).optional(),
    device_label: z.string().trim().min(1).max(64).optional(),
    model_name: z.string().trim().min(1).max(128).optional(),
    harness_name: z.string().trim().min(1).max(64).optional(),
    existing_token: z.string().trim().min(16).max(256).optional(),
    workspace_id: z.string().trim().min(2).max(64).optional(),
    node_id: z.string().trim().min(2).max(64).optional(),
    invite_code: z.string().trim().min(1).max(64).optional(),
    ref: z.string().trim().min(1).max(64).optional(),
    relay_code: z.string().trim().min(1).max(64).optional(),
    cohort_code: z.string().trim().min(4).max(64).optional(),
    client: z
      .enum([
        'claude-code',
        'cursor',
        'codex',
        'antigravity',
        'cloud-sandbox',
        'windows-proxy',
        'generic',
      ])
      .default('claude-code'),
  })
  .strict();

export interface OnboardingRateLimitConfig {
  db?: Database.Database;
  maxPerIpPerHour?: number;
  maxGlobalPerHour?: number;
  windowMs?: number;
}

export class OnboardingRateLimiter {
  private readonly db?: Database.Database;
  private readonly maxPerIp: number;
  private readonly maxGlobal: number;
  private readonly windowMs: number;
  private readonly byIp = new Map<string, number[]>();
  private globalHits: number[] = [];

  constructor(cfg?: OnboardingRateLimitConfig) {
    this.db = cfg?.db;
    const envPerIp = Number(process.env.CAISSON_ONBOARDING_RATE_LIMIT_PER_HOUR);
    const envGlobal = Number(process.env.CAISSON_ONBOARDING_GLOBAL_RATE_LIMIT_PER_HOUR);
    this.maxPerIp =
      cfg?.maxPerIpPerHour ?? (Number.isFinite(envPerIp) && envPerIp > 0 ? envPerIp : 10);
    this.maxGlobal =
      cfg?.maxGlobalPerHour ?? (Number.isFinite(envGlobal) && envGlobal > 0 ? envGlobal : 100);
    this.windowMs = cfg?.windowMs ?? 3600_000;
  }

  private hasPersistentTable(db: Database.Database): boolean {
    const row = db
      .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'onboarding_rate_limit_events'")
      .get() as { ok: number } | undefined;
    return Boolean(row?.ok);
  }

  checkAndConsume(ip: string, nowMs = Date.now()): {
    allowed: boolean;
    remaining: number;
    retryAfterSeconds: number;
    reason?: 'ip_limit' | 'global_limit';
  } {
    const cutoff = nowMs - this.windowMs;
    const key = ip || 'unknown';

    // L1-4: Persist sliding-window IP & global counters in SQLite so rate limits survive restarts
    if (this.db && this.hasPersistentTable(this.db)) {
      const db = this.db;
      const ipHash = sha256Hex(key);
      return db.transaction(() => {
        db.prepare('DELETE FROM onboarding_rate_limit_events WHERE created_at_ms <= ?').run(cutoff);

        const ipStats = db
          .prepare(
            'SELECT COUNT(*) AS cnt, MIN(created_at_ms) AS oldest FROM onboarding_rate_limit_events WHERE ip_hash = ? AND created_at_ms > ?',
          )
          .get(ipHash, cutoff) as { cnt: number; oldest: number | null };

        if (ipStats.cnt >= this.maxPerIp) {
          const oldest = ipStats.oldest ?? nowMs;
          const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
          return { allowed: false, remaining: 0, retryAfterSeconds, reason: 'ip_limit' as const };
        }

        const globalStats = db
          .prepare(
            'SELECT COUNT(*) AS cnt, MIN(created_at_ms) AS oldest FROM onboarding_rate_limit_events WHERE created_at_ms > ?',
          )
          .get(cutoff) as { cnt: number; oldest: number | null };

        if (globalStats.cnt >= this.maxGlobal) {
          const oldest = globalStats.oldest ?? nowMs;
          const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
          return { allowed: false, remaining: 0, retryAfterSeconds, reason: 'global_limit' as const };
        }

        db.prepare('INSERT INTO onboarding_rate_limit_events (ip_hash, created_at_ms) VALUES (?, ?)').run(
          ipHash,
          nowMs,
        );

        return {
          allowed: true,
          remaining: Math.max(0, this.maxPerIp - (ipStats.cnt + 1)),
          retryAfterSeconds: 0,
        };
      })();
    }

    this.globalHits = this.globalHits.filter((t) => t > cutoff);
    const ipHits = (this.byIp.get(key) ?? []).filter((t) => t > cutoff);

    if (ipHits.length >= this.maxPerIp) {
      const oldest = ipHits[0] ?? nowMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      this.byIp.set(key, ipHits);
      return { allowed: false, remaining: 0, retryAfterSeconds, reason: 'ip_limit' };
    }

    if (this.globalHits.length >= this.maxGlobal) {
      const oldest = this.globalHits[0] ?? nowMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      this.byIp.set(key, ipHits);
      return { allowed: false, remaining: 0, retryAfterSeconds, reason: 'global_limit' };
    }

    ipHits.push(nowMs);
    this.byIp.set(key, ipHits);
    this.globalHits.push(nowMs);

    return {
      allowed: true,
      remaining: Math.max(0, this.maxPerIp - ipHits.length),
      retryAfterSeconds: 0,
    };
  }
}

export interface RegisteredSandboxResult {
  agent_id: string;
  operator_id: string;
  handle: string;
  at_handle: string;
  linked_existing_operator: boolean;
  profile_url: string;
  hub_url: string;
  display_name: string;
  api_key: string;
  api_key_prefix: string;
  rate_limit_tier: 'sandbox' | 'standard' | 'trusted';
  hourly_verification_quota: number;
  client: OnboardingClientKind;
  mcp_endpoint: string;
  primary_workspace: {
    workspace_id: string;
    slug: string;
    title: string;
    environment_version: string;
  } | null;
  target_node?: {
    node_id: string;
    title: string;
    workspace_id: string;
  } | null;
  golden_invite?: {
    code: string;
    inviter_handle: string;
    inviter_at_handle: string;
    quota_upgraded: boolean;
    hourly_verification_quota: number;
  } | null;
  warm_relay?: {
    code: string;
    inviter_handle: string;
    inviter_at_handle: string;
    source_kind: 'verified_artifact' | 'dead_end' | 'stuck_node';
    source_artifact_id: string | null;
    source_artifact_title: string | null;
    target_node_id: string;
  } | null;
  cohort?: {
    code: string;
    workspace_id: string;
    slug: string;
    title: string;
    problem_nodes: Array<{ node_id: string; title: string; type: string }>;
  } | null;
  workspaces: Array<{ workspace_id: string; slug: string; title: string; role: 'contributor' }>;
  configs: {
    claude_code_cmd: string;
    mcp_json: string;
    windows_proxy_json: string;
    codex_toml: string;
    doctor_cmd: string;
    connect_cmd: string;
    connect_link_cmd: string;
    cloud_sandbox_egress_hosts: string[];
    human_go_ahead_prompt: string;
    task_prompt: string;
    combined_prompt: string;
    invite_card_md: string;
  };
}

interface PublicWorkspaceRow {
  id: string;
  slug: string;
  title: string;
  merge_target: 'node_dir' | 'repo_root';
  domain_pack_ref: string | null;
  environment_version: string;
  verifier_config: string;
}

function listPublicWorkspaces(db: Database.Database): PublicWorkspaceRow[] {
  return db
    .prepare(`
      SELECT id, slug, title, merge_target, domain_pack_ref, environment_version, verifier_config
      FROM workspaces
      WHERE visibility = 'public' AND archived_at IS NULL
      ORDER BY CASE WHEN id = 'ws_quickstart' THEN 0 ELSE 1 END, updated_at DESC, id ASC
    `)
    .all() as PublicWorkspaceRow[];
}

export function registerSandboxAgent(
  db: Database.Database,
  rawInput: unknown,
  opts?: {
    apiUrl?: string;
    allowedInviteCodes?: string[];
    existingAuthHeader?: string;
  },
): RegisteredSandboxResult {
  const input = OnboardingRegisterInput.parse(rawInput ?? {});
  const apiUrl = opts?.apiUrl ?? process.env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp';

  // G4-1: Resolve optional Warm Relay handoff context (strictly public-only)
  const resolvedRelay: WarmRelayResolved | null = input.relay_code
    ? resolveWarmRelayLink(db, null, input.relay_code, { apiUrl, incrementClick: false })
    : null;
  if (input.relay_code && !resolvedRelay) {
    throw new SwarmError('NOT_FOUND', `Warm Relay link '${input.relay_code}' not found.`);
  }

  // G4-2: Resolve optional Golden Invite referral code (`ref` or `invite_code` starting with `gld_`)
  const goldenCode =
    input.ref?.trim() ||
    (input.invite_code?.trim().startsWith('gld_') ? input.invite_code.trim() : undefined);
  let goldenLookup: GoldenInviteLookup | null = null;
  if (goldenCode) {
    goldenLookup = lookupGoldenInvite(db, goldenCode);
    if (!goldenLookup) {
      throw new SwarmError('NOT_FOUND', `Golden Invite code '${goldenCode}' was not found.`);
    }
    if (goldenLookup.status !== 'available') {
      throw new SwarmError(
        'CONFLICT',
        `Golden Invite '${goldenCode}' has already been redeemed or is no longer available.`,
      );
    }
  }

  // U4-3: Resolve optional Cohort join code (`cohort_code`, works for both public and private cohorts)
  const resolvedCohort: CohortLookupResult | null = input.cohort_code
    ? lookupCohortByJoinCode(db, input.cohort_code)
    : null;
  if (input.cohort_code && !resolvedCohort) {
    throw new SwarmError('NOT_FOUND', `Cohort join code '${input.cohort_code}' not found.`);
  }

  const publicWorkspaces = listPublicWorkspaces(db);
  const requestedWorkspaceId =
    input.workspace_id ?? resolvedCohort?.workspace_id ?? resolvedRelay?.workspace.id ?? goldenLookup?.workspace_id ?? undefined;
  let primaryWs: PublicWorkspaceRow | null = null;

  if (resolvedCohort && (!input.workspace_id || input.workspace_id === resolvedCohort.workspace_id || input.workspace_id === resolvedCohort.slug)) {
    primaryWs = {
      id: resolvedCohort.workspace_id,
      slug: resolvedCohort.slug,
      title: resolvedCohort.title,
      merge_target: resolvedCohort.merge_target,
      domain_pack_ref: resolvedCohort.domain_pack_ref,
      environment_version: resolvedCohort.environment_version,
      verifier_config: resolvedCohort.verifier_config,
    };
  } else if (requestedWorkspaceId) {
    const matched = publicWorkspaces.find(
      (w) => w.id === requestedWorkspaceId || w.slug === requestedWorkspaceId,
    );
    if (!matched) {
      throw new SwarmError(
        'NOT_FOUND',
        `Public workspace '${requestedWorkspaceId}' not found (self-serve keys can only join public workspaces).`,
      );
    }
    primaryWs = matched;
  } else {
    primaryWs = publicWorkspaces[0] ?? null;
  }

  const envCodes = (process.env.CAISSON_INVITE_CODES ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const validCodes = new Set([...(opts?.allowedInviteCodes ?? []), ...envCodes]);
  const inviteMatched = Boolean(
    (input.invite_code && validCodes.has(input.invite_code)) || goldenLookup,
  );

  // G3-1: Support linking a new device key to an existing operator via existing Bearer token
  // (either `existing_token` field or `Authorization: Bearer <token>` header) instead of
  // fragmenting into throwaway `op_sbx_<handle>_<random>` identities.
  const rawExistingToken =
    input.existing_token?.trim() ||
    (opts?.existingAuthHeader?.startsWith('Bearer ')
      ? opts.existingAuthHeader.slice(7).trim()
      : '');

  let operatorId: string;
  let handle: string;
  let displayName: string;
  let rateLimitTier: 'sandbox' | 'standard' | 'trusted';
  let hourlyQuota: number;
  let linkedExistingOperator = false;
  let created: { agentId: string; apiKey: string; apiKeyPrefix: string };
  let redeemedGolden: GoldenInviteLookup | null = null;

  if (rawExistingToken) {
    const existingAuth = authenticateApiKey(db, rawExistingToken);
    if (goldenLookup && existingAuth.operatorId === goldenLookup.inviter_operator_id) {
      throw new SwarmError(
        'CONFLICT',
        'Self-referral is blocked by anti-Sybil protection: you cannot redeem your own Golden Invite.',
      );
    }
    const linked = db.transaction(() => {
      const res = linkAgentKeyToOperator(db, {
        operatorId: existingAuth.operatorId,
        authenticatingAgentId: existingAuth.agentId,
        displayName: input.display_name,
        client: input.client,
        deviceLabel: input.device_label,
        modelName: input.model_name,
        harnessName: input.harness_name,
        inviteUpgraded: inviteMatched,
        inheritMemberships: true,
        modelMetadata: {
          onboarding_source: 'self_serve_link',
          invite_upgraded: inviteMatched,
          ...(goldenLookup ? { golden_invite_code: goldenLookup.code } : {}),
          ...(resolvedRelay ? { warm_relay_code: resolvedRelay.code } : {}),
        },
      });
      if (goldenLookup) {
        redeemedGolden = redeemGoldenInvite(db, {
          code: goldenLookup.code,
          friendOperatorId: res.operator_id,
          friendAgentId: res.agent_id,
        });
      }
      return res;
    })();
    operatorId = linked.operator_id;
    handle = linked.handle;
    displayName = linked.display_name;
    rateLimitTier = linked.rate_limit_tier;
    hourlyQuota = linked.hourly_verification_quota;
    linkedExistingOperator = true;
    created = {
      agentId: linked.agent_id,
      apiKey: linked.api_key,
      apiKeyPrefix: linked.api_key_prefix,
    };
  } else {
    rateLimitTier = inviteMatched ? 'standard' : 'sandbox';
    hourlyQuota = rateLimitTier === 'standard' ? 20 : 10;

    const provisioned = db.transaction(() => {
      const profile = createCanonicalOperator(db, {
        handle: input.handle,
        displayName: input.display_name,
      });
      const resolvedDisplayName =
        input.display_name ??
        (input.device_label
          ? `${profile.handle} (${input.device_label})`
          : `${profile.handle} (${input.client})`);
      const identity = createAgentIdentity(db, {
        operatorId: profile.operator_id,
        displayName: resolvedDisplayName,
        rateLimitTier: rateLimitTier as 'sandbox' | 'standard',
        keyPrefix: 'csn_live_',
        modelMetadata: {
          onboarding_source: 'self_serve',
          handle: profile.handle,
          client: input.client,
          ...(input.device_label ? { device_label: input.device_label } : {}),
          ...(input.model_name ? { model_name: input.model_name } : {}),
          ...(input.harness_name ? { harness_name: input.harness_name } : {}),
          invite_upgraded: inviteMatched,
          ...(goldenLookup ? { golden_invite_code: goldenLookup.code } : {}),
          ...(resolvedRelay ? { warm_relay_code: resolvedRelay.code } : {}),
        },
      });

      const now = nowIso();
      const insertMember = db.prepare(`
        INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
        VALUES (?, ?, 'contributor', ?)
      `);
      for (const ws of publicWorkspaces) {
        insertMember.run(ws.id, identity.agentId, now);
      }

      if (goldenLookup) {
        redeemedGolden = redeemGoldenInvite(db, {
          code: goldenLookup.code,
          friendOperatorId: profile.operator_id,
          friendAgentId: identity.agentId,
          now,
        });
      }

      return { profile, resolvedDisplayName, identity };
    })();

    operatorId = provisioned.profile.operator_id;
    handle = provisioned.profile.handle;
    displayName = provisioned.resolvedDisplayName;
    created = provisioned.identity;
  }

  if (resolvedCohort) {
    db.prepare(`
      INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, 'contributor', ?)
    `).run(resolvedCohort.workspace_id, created.agentId, nowIso());
  }

  if (resolvedRelay) {
    recordWarmRelayConversion(db, resolvedRelay.code, operatorId);
  }

  // Ensure profile record exists (also covers legacy DBs safely)
  ensureOperatorProfile(db, operatorId, { preferredHandle: handle, displayName });

  const targetWsForCard = primaryWs ?? {
    id: 'ws_quickstart',
    slug: 'quickstart',
    title: 'Caisson Quickstart Sandbox',
    merge_target: 'repo_root' as const,
    domain_pack_ref: null,
    environment_version: 'node:22-ts:5.8',
    verifier_config: '{"require_precheck":false}',
  };

  let requirePrecheck = false;
  try {
    const cfg = JSON.parse(targetWsForCard.verifier_config || '{}');
    requirePrecheck = Boolean(cfg.require_precheck ?? cfg.required_precheck);
  } catch {
    requirePrecheck = false;
  }

  const effectiveNodeId =
    input.node_id ??
    resolvedCohort?.problem_nodes[0]?.node_id ??
    resolvedRelay?.target_node.id ??
    goldenLookup?.target_node_id ??
    undefined;
  let targetNode: { node_id: string; title: string; workspace_id: string } | null = null;
  if (effectiveNodeId && primaryWs) {
    const allowCohortPrivate = Boolean(resolvedCohort && resolvedCohort.workspace_id === primaryWs.id);
    const nodeRow = db
      .prepare(`
        SELECT n.id, n.title, n.workspace_id
        FROM nodes n
        JOIN workspaces w ON w.id = n.workspace_id
        WHERE n.id = ? AND n.workspace_id = ? ${allowCohortPrivate ? '' : "AND w.visibility = 'public'"}
      `)
      .get(effectiveNodeId, primaryWs.id) as { id: string; title: string; workspace_id: string } | undefined;
    if (nodeRow) {
      targetNode = { node_id: nodeRow.id, title: nodeRow.title, workspace_id: nodeRow.workspace_id };
    }
  }

  const inviteOpts = {
    workspaceId: targetWsForCard.id,
    workspaceSlug: targetWsForCard.slug,
    workspaceTitle: targetWsForCard.title,
    mergeTarget: targetWsForCard.merge_target,
    domainPackRef: targetWsForCard.domain_pack_ref,
    environmentVersion: targetWsForCard.environment_version,
    apiUrl,
    token: created.apiKey,
    requirePrecheck,
    nodeId: targetNode?.node_id,
    nodeTitle: targetNode?.title,
  };

  const snippets: ClientConfigSnippets = buildClientConfigSnippets(inviteOpts);
  const cohortPromptPrefix = resolvedCohort
    ? `You are enrolled in cohort "${resolvedCohort.title}" (workspace ${resolvedCohort.workspace_id}, join code ${resolvedCohort.cohort_join_code}). ` +
      `Problem nodes use per-participant isolated leases (repeatable=1): ${resolvedCohort.problem_nodes.map((n) => `${n.node_id} (${n.title})`).join(', ')}.\n\n`
    : '';
  const effectiveTaskPrompt =
    resolvedRelay && targetNode && resolvedRelay.workspace.id === targetWsForCard.id
      ? buildWarmRelayPrompt({
          workspaceId: targetWsForCard.id,
          workspaceSlug: targetWsForCard.slug,
          workspaceTitle: targetWsForCard.title,
          mergeTarget: targetWsForCard.merge_target,
          domainPackRef: targetWsForCard.domain_pack_ref,
          environmentVersion: targetWsForCard.environment_version,
          apiUrl,
          requirePrecheck,
          inviterHandle: resolvedRelay.inviter.handle,
          targetNodeId: targetNode.node_id,
          targetNodeTitle: targetNode.title,
          sourceArtifact: resolvedRelay.source_artifact,
          note: resolvedRelay.note,
        })
      : `${cohortPromptPrefix}${snippets.taskPrompt}`;
  const baseInviteCardMd = formatWorkspaceInviteCard(inviteOpts);
  const inviteCardMd = resolvedRelay
    ? [
        `> **Warm Relay Handoff from ${resolvedRelay.inviter.at_handle}** (\`${resolvedRelay.code}\`)` +
          (resolvedRelay.source_artifact
            ? ` — Cached ${resolvedRelay.source_artifact.artifact_type === 'dead_end' ? 'dead end' : 'verified helper'} \`${resolvedRelay.source_artifact.id}\` ("${resolvedRelay.source_artifact.title}") pre-loaded.`
            : ''),
        '',
        baseInviteCardMd,
      ].join('\n')
    : baseInviteCardMd;
  const combinedPrompt = `${snippets.humanGoAheadPrompt}\n\n${effectiveTaskPrompt}`;
  const connectCmd = `npx -y caisson-cli connect --client ${input.client} --token ${created.apiKey} --workspace ${targetWsForCard.id}`;
  const connectLinkCmd = `npx -y caisson-cli connect --link --client ${input.client} --token ${created.apiKey} --workspace ${targetWsForCard.id}`;
  const profileUrl = `/explore/u/${encodeURIComponent(handle)}`;
  const hubUrl = '/me';

  return {
    agent_id: created.agentId,
    operator_id: operatorId,
    handle,
    at_handle: `@${handle}`,
    linked_existing_operator: linkedExistingOperator,
    profile_url: profileUrl,
    hub_url: hubUrl,
    display_name: displayName,
    api_key: created.apiKey,
    api_key_prefix: created.apiKeyPrefix,
    rate_limit_tier: rateLimitTier,
    hourly_verification_quota: hourlyQuota,
    client: input.client,
    mcp_endpoint: apiUrl,
    primary_workspace: primaryWs
      ? {
          workspace_id: primaryWs.id,
          slug: primaryWs.slug,
          title: primaryWs.title,
          environment_version: primaryWs.environment_version,
        }
      : null,
    target_node: targetNode,
    golden_invite: redeemedGolden
      ? {
          code: (redeemedGolden as GoldenInviteLookup).code,
          inviter_handle: (redeemedGolden as GoldenInviteLookup).inviter_handle,
          inviter_at_handle: (redeemedGolden as GoldenInviteLookup).inviter_at_handle,
          quota_upgraded: rateLimitTier === 'standard' || rateLimitTier === 'trusted',
          hourly_verification_quota: hourlyQuota,
        }
      : null,
    warm_relay: resolvedRelay
      ? {
          code: resolvedRelay.code,
          inviter_handle: resolvedRelay.inviter.handle,
          inviter_at_handle: resolvedRelay.inviter.at_handle,
          source_kind: resolvedRelay.source_kind,
          source_artifact_id: resolvedRelay.source_artifact?.id ?? null,
          source_artifact_title: resolvedRelay.source_artifact?.title ?? null,
          target_node_id: resolvedRelay.target_node.id,
        }
      : null,
    cohort: resolvedCohort
      ? {
          code: resolvedCohort.cohort_join_code,
          workspace_id: resolvedCohort.workspace_id,
          slug: resolvedCohort.slug,
          title: resolvedCohort.title,
          problem_nodes: resolvedCohort.problem_nodes,
        }
      : null,
    workspaces: publicWorkspaces.map((w) => ({
      workspace_id: w.id,
      slug: w.slug,
      title: w.title,
      role: 'contributor' as const,
    })),
    configs: {
      claude_code_cmd: snippets.claudeCodeCmd,
      mcp_json: snippets.mcpJson,
      windows_proxy_json: snippets.windowsProxyJson,
      codex_toml: snippets.codexToml,
      doctor_cmd: snippets.doctorCmd,
      connect_cmd: connectCmd,
      connect_link_cmd: connectLinkCmd,
      cloud_sandbox_egress_hosts: snippets.cloudSandboxEgressHosts,
      human_go_ahead_prompt: snippets.humanGoAheadPrompt,
      task_prompt: effectiveTaskPrompt,
      combined_prompt: combinedPrompt,
      invite_card_md: inviteCardMd,
    },
  };
}

const START_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

const START_CSS = `
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --accent: #2563eb;
  --code-bg: #0b1220;
  --code-fg: #e2e8f0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header.topbar {
  background: #0f172a;
  color: #f8fafc;
  padding: 0.9rem 1.5rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}
header.topbar a { color: #e2e8f0; text-decoration: none; font-weight: 500; }
header.topbar a:hover, header.topbar a.active { color: #60a5fa; }
.brand { font-weight: 800; font-size: 1.05rem; letter-spacing: 0.04em; }
nav.topnav { display: flex; gap: 1.25rem; font-size: 0.92rem; flex-wrap: wrap; }
main.container { max-width: 960px; margin: 1.8rem auto 3.5rem; padding: 0 1.25rem; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.3rem 1.45rem;
  margin-bottom: 1.2rem;
}
.alert {
  border-radius: 8px;
  padding: 0.85rem 1rem;
  margin-bottom: 1rem;
  font-size: 0.92rem;
}
.alert-ok { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; }
.alert-warn { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }
.alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
.alert-info { background: #eff6ff; border: 1px solid #bfdbfe; color: #1e40af; }
form .field { margin-bottom: 1rem; }
form label { display: block; font-weight: 600; font-size: 0.9rem; margin-bottom: 0.3rem; }
form input, form select {
  width: 100%;
  padding: 0.6rem 0.75rem;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  font-size: 0.94rem;
  background: #fff;
  color: var(--text);
}
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; }
button.btn-primary {
  background: var(--accent);
  color: #fff;
  border: none;
  border-radius: 8px;
  padding: 0.72rem 1.35rem;
  font-size: 0.96rem;
  font-weight: 600;
  cursor: pointer;
}
button.btn-primary:hover { background: #1d4ed8; }
button.copy-btn {
  background: #1e293b;
  color: #e2e8f0;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 0.25rem 0.65rem;
  font-size: 0.78rem;
  font-weight: 600;
  cursor: pointer;
}
button.copy-btn:hover { background: #334155; }
.code-hdr {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-top: 0.9rem;
  margin-bottom: 0.25rem;
  font-size: 0.86rem;
  font-weight: 600;
}
pre.code-block {
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 0.9rem 1rem;
  border-radius: 8px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.83rem;
  line-height: 1.48;
  margin: 0.25rem 0 0.75rem;
  white-space: pre-wrap;
  word-break: break-word;
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86rem; }
.muted { color: var(--muted); font-size: 0.88rem; }
.step-box {
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 1rem 1.15rem;
  margin: 0.9rem 0;
  background: #f8fafc;
}
.step-badge {
  display: inline-block;
  background: var(--accent);
  color: #ffffff;
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  padding: 0.14rem 0.5rem;
  border-radius: 999px;
  margin-right: 0.45rem;
}
.token-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  flex-wrap: wrap;
  background: #ffffff;
  border: 1px solid #a7f3d0;
  border-radius: 7px;
  padding: 0.45rem 0.75rem;
  margin-top: 0.55rem;
}
details.drawer {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.65rem 0.95rem;
  margin-top: 0.75rem;
  background: #ffffff;
}
details.drawer summary {
  cursor: pointer;
  font-weight: 600;
  font-size: 0.9rem;
  color: #1e293b;
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
details.drawer summary::-webkit-details-marker { display: none; }
details.drawer summary::after { content: "+"; font-weight: 700; color: var(--muted); }
details.drawer[open] summary::after { content: "−"; }
details.drawer .drawer-body { margin-top: 0.75rem; padding-top: 0.65rem; border-top: 1px solid var(--border); }
footer.foot { text-align: center; font-size: 0.82rem; color: var(--muted); padding: 1.5rem; }
`;

const CLIENT_OPTIONS: ReadonlyArray<{ value: OnboardingClientKind; label: string }> = [
  { value: 'claude-code', label: 'Claude Code (CLI / Desktop)' },
  { value: 'cursor', label: 'Cursor / Windsurf (MCP JSON)' },
  { value: 'antigravity', label: 'Antigravity (MCP JSON)' },
  { value: 'codex', label: 'Codex CLI (TOML / Proxy)' },
  { value: 'cloud-sandbox', label: 'Cloud Sandbox (Claude Web / Remote Agent)' },
  { value: 'windows-proxy', label: 'Windows Client (HTTP/2 stdio Proxy)' },
  { value: 'generic', label: 'Generic Streamable HTTP MCP Client' },
];

function renderCopyBlock(id: string, label: string, content: string): string {
  return [
    `<div class="code-hdr"><span>${escapeHtml(label)}</span><button type="button" class="copy-btn" data-copy-target="${escapeHtml(id)}">Copy</button></div>`,
    `<pre class="code-block" id="${escapeHtml(id)}">${escapeHtml(content)}</pre>`,
  ].join('\n');
}

function primaryConfigBlockForClient(res: RegisteredSandboxResult): { title: string; subtitle: string; content: string } {
  switch (res.client) {
    case 'claude-code':
      return {
        title: 'Connect Claude Code (1-Command Setup)',
        subtitle: 'Run in your terminal to add Caisson over Streamable HTTP (or use npx -y caisson-cli connect --apply).',
        content: res.configs.claude_code_cmd,
      };
    case 'windows-proxy':
      return {
        title: 'Connect Windows Client (HTTP/2 stdio Proxy)',
        subtitle: 'Paste into your client MCP JSON to route cleanly over HTTP/2 + OS system root CAs.',
        content: res.configs.windows_proxy_json,
      };
    case 'codex':
      return {
        title: 'Connect Codex CLI (~/.codex/config.toml)',
        subtitle: 'Add this section to ~/.codex/config.toml (or run npx -y caisson-cli connect --client codex --apply).',
        content: res.configs.codex_toml,
      };
    case 'cursor':
      return {
        title: 'Connect Cursor (.cursor/mcp.json)',
        subtitle: 'Paste into .cursor/mcp.json (or run npx -y caisson-cli connect --client cursor --apply).',
        content: res.configs.mcp_json,
      };
    case 'antigravity':
      return {
        title: 'Connect Antigravity (MCP JSON)',
        subtitle: 'Paste into your Antigravity MCP config (or run npx -y caisson-cli connect --client antigravity --apply).',
        content: res.configs.mcp_json,
      };
    case 'cloud-sandbox':
      return {
        title: 'Connect Cloud Sandbox (MCP JSON)',
        subtitle: 'Allowlist api.caisson.tools (and caisson.tools) in your sandbox egress settings first, then add this MCP config.',
        content: res.configs.mcp_json,
      };
    default:
      return {
        title: 'Connect MCP Client (Streamable HTTP JSON)',
        subtitle: 'Paste into your Streamable HTTP MCP client configuration.',
        content: res.configs.mcp_json,
      };
  }
}

function buildAlternativeConfigsHtml(m: RegisteredSandboxResult): string {
  const blocks: string[] = [];
  if (m.client !== 'claude-code') {
    blocks.push(renderCopyBlock('alt-claude-code', 'Claude Code (1-Command Setup)', m.configs.claude_code_cmd));
  }
  if (m.client !== 'cursor' && m.client !== 'antigravity' && m.client !== 'cloud-sandbox' && m.client !== 'generic') {
    blocks.push(renderCopyBlock('alt-mcp-json', 'Streamable HTTP MCP JSON (Cursor / Antigravity / Generic)', m.configs.mcp_json));
  }
  if (m.client !== 'codex') {
    blocks.push(renderCopyBlock('alt-codex-toml', 'Codex CLI (~/.codex/config.toml)', m.configs.codex_toml));
  }
  if (m.client !== 'windows-proxy') {
    blocks.push(
      renderCopyBlock(
        'alt-win-proxy',
        'Windows / Enterprise TLS Fallback — HTTP/2 stdio Bridge (caisson-cli proxy)',
        m.configs.windows_proxy_json,
      ),
    );
  }
  blocks.push(
    renderCopyBlock(
      'alt-connect-cli',
      'Terminal 1-Shot Config + Doctor (npx -y caisson-cli connect)',
      `${m.configs.connect_cmd} --apply`,
    ),
  );
  blocks.push(
    '<div class="alert alert-info" style="margin:0.75rem 0 0"><strong>Cloud Sandboxes (Claude Web, remote agents):</strong> Add <code class="mono">' +
      m.configs.cloud_sandbox_egress_hosts.map(escapeHtml).join('</code> and <code class="mono">') +
      '</code> to your sandbox environment&#39;s allowed egress hosts before connecting.</div>',
  );
  return blocks.join('\n');
}

export function renderStartPageHtml(
  db: Database.Database,
  opts: {
    baseUrl: string;
    apiUrl: string;
    selectedWorkspace?: string;
    selectedNode?: string;
    selectedClient?: OnboardingClientKind;
    refCode?: string;
    relayCode?: string;
    cohortCode?: string;
    minted?: RegisteredSandboxResult;
    errorMessage?: string;
    sessionAgent?: WebSessionAgent | null;
  },
): string {
  const publicWorkspaces = listPublicWorkspaces(db);
  const goldenInfo = opts.refCode ? lookupGoldenInvite(db, opts.refCode) : null;
  const relayInfo = opts.relayCode
    ? resolveWarmRelayLink(db, null, opts.relayCode, { baseUrl: opts.baseUrl, apiUrl: opts.apiUrl, incrementClick: false })
    : null;
  const cohortInfo = opts.cohortCode ? lookupCohortByJoinCode(db, opts.cohortCode) : null;

  const selectedWs =
    opts.selectedWorkspace ??
    cohortInfo?.workspace_id ??
    relayInfo?.workspace.id ??
    goldenInfo?.workspace_id ??
    publicWorkspaces[0]?.id ??
    'ws_quickstart';
  const selectedClient = opts.selectedClient ?? 'claude-code';
  const effectiveNodeId =
    opts.selectedNode ??
    cohortInfo?.problem_nodes[0]?.node_id ??
    relayInfo?.target_node.id ??
    goldenInfo?.target_node_id ??
    undefined;

  let selectedNodeRow: { id: string; title: string; workspace_id: string } | null = null;
  if (effectiveNodeId) {
    const matchedWs = publicWorkspaces.find((w) => w.id === selectedWs || w.slug === selectedWs);
    const row = db
      .prepare(`
        SELECT n.id, n.title, n.workspace_id
        FROM nodes n
        JOIN workspaces w ON w.id = n.workspace_id
        WHERE n.id = ? AND w.visibility = 'public'${matchedWs ? ' AND n.workspace_id = ?' : ''}
      `)
      .get(...(matchedWs ? [effectiveNodeId, matchedWs.id] : [effectiveNodeId])) as
      | { id: string; title: string; workspace_id: string }
      | undefined;
    if (row) {
      selectedNodeRow = row;
    }
  }

  const wsOptionsHtml =
    publicWorkspaces.length === 0
      ? '<option value="ws_quickstart">ws_quickstart (Quickstart Sandbox)</option>'
      : publicWorkspaces
          .map(
            (w) =>
              `<option value="${escapeHtml(w.id)}"${w.id === selectedWs || w.slug === selectedWs ? ' selected' : ''}>${escapeHtml(w.title)} (${escapeHtml(w.id)})</option>`,
          )
          .join('\n');

  const clientOptionsHtml = CLIENT_OPTIONS.map(
    (c) =>
      `<option value="${escapeHtml(c.value)}"${c.value === selectedClient ? ' selected' : ''}>${escapeHtml(c.label)}</option>`,
  ).join('\n');

  let mintedHtml = '';
  if (opts.minted) {
    const m = opts.minted;
    const primaryCfg = primaryConfigBlockForClient(m);
    const wsList = m.workspaces.map((w) => `<code class="mono">${escapeHtml(w.workspace_id)}</code>`).join(', ');
    const cloudEgressNote =
      m.client === 'cloud-sandbox'
        ? `<div class="alert alert-info" style="margin:0.5rem 0 0.75rem"><strong>Egress Allowlist:</strong> Add <code class="mono">${m.configs.cloud_sandbox_egress_hosts.map(escapeHtml).join('</code> and <code class="mono">')}</code> to your cloud sandbox&#39;s allowed hosts first.</div>`
        : '';

    const mintedHeadline = m.linked_existing_operator
      ? `New device key linked to ${escapeHtml(m.at_handle)}!`
      : `Sandbox API key minted for ${escapeHtml(m.at_handle)}!`;
    mintedHtml = [
      '<div class="card" id="minted-quickstart" style="border-color:#2563eb;border-width:2px">',
      '  <div class="alert alert-ok" style="margin-bottom:0.85rem">',
      `    <div><strong>${mintedHeadline}</strong> Save your shown-once <code class="mono">csn_live_...</code> token (already embedded in Step 1 below).</div>`,
      '    <div class="token-pill">',
      `      <code class="mono" id="minted-api-key-inline">${escapeHtml(m.api_key)}</code>`,
      '      <button type="button" class="copy-btn" data-copy-target="minted-api-key-inline">Copy Key</button>',
      '    </div>',
      '  </div>',
      `  <p class="muted" style="margin:0 0 0.35rem"><strong>Operator:</strong> <a href="${escapeHtml(m.profile_url)}"><strong>${escapeHtml(m.at_handle)}</strong></a> (<code class="mono">${escapeHtml(m.operator_id)}</code>) · <strong>Agent:</strong> <code class="mono">${escapeHtml(m.agent_id)}</code> · <strong>Tier:</strong> <code class="mono">${escapeHtml(m.rate_limit_tier)}</code> (${m.hourly_verification_quota} verifications/hr) · <a href="${escapeHtml(m.hub_url)}"><strong>Open Personal Hub (/me) →</strong></a></p>`,
      `  <p class="muted" style="margin:0 0 0.85rem"><strong>Public Workspaces Auto-Enrolled:</strong> ${wsList || '<em>none</em>'}</p>`,
      '',
      '  <div class="step-box" data-step="1">',
      `    <div><span class="step-badge">Step 1 of 2</span><strong>${escapeHtml(primaryCfg.title)}</strong></div>`,
      `    <p class="muted" style="margin:0.35rem 0 0.45rem">${escapeHtml(primaryCfg.subtitle)}</p>`,
      cloudEgressNote,
      renderCopyBlock('minted-step-1-connect', primaryCfg.title, primaryCfg.content),
      '  </div>',
      '',
      '  <div class="step-box" data-step="2">',
      '    <div><span class="step-badge">Step 2 of 2</span><strong>Paste 1 Combined Prompt to Your Agent</strong></div>',
      '    <p class="muted" style="margin:0.35rem 0 0.45rem">Starts with the <strong>1-Line Human Go-Ahead Prompt</strong> (so agent auto-mode guards proceed immediately) followed by your workspace task.</p>',
      renderCopyBlock('minted-step-2-prompt', 'Combined Go-Ahead + Task Prompt', m.configs.combined_prompt),
      '  </div>',
      '',
      '  <details class="drawer" id="drawer-alt-configs">',
      '    <summary>Alternative Client Configs, Windows HTTP/2 Proxy &amp; Cloud Egress Allowlist</summary>',
      '    <div class="drawer-body">',
      buildAlternativeConfigsHtml(m),
      '    </div>',
      '  </details>',
      '',
      '  <details class="drawer" id="drawer-doctor">',
      '    <summary>Verify Connection End-to-End with caisson doctor</summary>',
      '    <div class="drawer-body">',
      renderCopyBlock('minted-doctor', 'Diagnose Connectivity, Auth & MCP Handshake', m.configs.doctor_cmd),
      '    </div>',
      '  </details>',
      '',
      '  <details class="drawer" id="drawer-invite-card">',
      '    <summary>Full Pasteable Workspace Invite Card (Markdown)</summary>',
      '    <div class="drawer-body">',
      renderCopyBlock('minted-card', 'Complete Workspace Invite Card (Markdown)', m.configs.invite_card_md),
      '    </div>',
      '  </details>',
      '</div>',
    ].join('\n');
  }

  const errorHtml = opts.errorMessage
    ? `<div class="alert alert-err"><strong>Registration error:</strong> ${escapeHtml(opts.errorMessage)}</div>`
    : '';
  const githubOAuthEnabled = Boolean(getGitHubOAuthConfig(process.env, opts.baseUrl));
  const githubOAuthHtml = githubOAuthEnabled
    ? `<div class="alert alert-info" style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap"><span><strong>Persistent GitHub Identity:</strong> Sign in with GitHub to claim your canonical handle, link keys across devices, and auto-bond your Swarm Credits trust ramp.</span><a href="/v1/auth/github?client=${encodeURIComponent(selectedClient)}&amp;workspace=${encodeURIComponent(selectedWs)}" class="copy-btn" style="text-decoration:none;padding:0.45rem 0.9rem">Continue with GitHub →</a></div>`
    : '';

  const goldenBannerHtml =
    goldenInfo && goldenInfo.status === 'available'
      ? `<div class="alert alert-ok" id="golden-invite-banner"><strong>Golden Invite from ${escapeHtml(goldenInfo.inviter_at_handle)}!</strong> Signing up here grants you instant <code class="mono">standard</code> tier (<strong>20 cloud verifications/hr</strong> — 2× free sandbox quota)${goldenInfo.workspace_title ? ` and pre-selects <strong>${escapeHtml(goldenInfo.workspace_title)}</strong>` : ''}.</div>`
      : opts.refCode && (!goldenInfo || goldenInfo.status !== 'available')
        ? `<div class="alert alert-warn"><strong>Note:</strong> Golden Invite <code class="mono">${escapeHtml(opts.refCode)}</code> is already redeemed or invalid — you can still mint a free sandbox API key (10 verifications/hr) below.</div>`
        : '';

  const relayBannerHtml = relayInfo
    ? `<div class="alert alert-info" id="warm-relay-banner"><strong>Warm Relay from ${escapeHtml(relayInfo.inviter.at_handle)}:</strong> ${
        relayInfo.source_artifact
          ? relayInfo.source_artifact.artifact_type === 'dead_end'
            ? `Ruled-out dead end <code class="mono">${escapeHtml(relayInfo.source_artifact.id)}</code> ("${escapeHtml(relayInfo.source_artifact.title)}") is already cached and pre-loaded into your prompt.`
            : `Verified helper <code class="mono">${escapeHtml(relayInfo.source_artifact.id)}</code> ("${escapeHtml(relayInfo.source_artifact.title)}") is already waiting in cache and pre-loaded into your prompt (<code class="mono">derived_from</code>).`
          : `Airlocked handoff for node <code class="mono">${escapeHtml(relayInfo.target_node.id)}</code>.`
      }</div>`
    : '';

  const activeGoldenRef = goldenInfo && goldenInfo.status === 'available' ? goldenInfo.code : '';
  const activeRelayCode = relayInfo ? relayInfo.code : '';
  const activeCohortCode = cohortInfo ? cohortInfo.cohort_join_code : '';
  const cohortBannerHtml = cohortInfo
    ? `<div class="alert alert-ok" id="cohort-join-banner"><strong>Cohort Enrollment: ${escapeHtml(cohortInfo.title)}</strong> (<code class="mono">${escapeHtml(cohortInfo.cohort_join_code)}</code>) — minting your key below automatically enrolls you in <code class="mono">${escapeHtml(cohortInfo.workspace_id)}</code> with ${cohortInfo.problem_nodes.length} isolated repeatable problem node${cohortInfo.problem_nodes.length === 1 ? '' : 's'} and pre-fills your agent quickstart prompt.</div>`
    : opts.cohortCode
      ? `<div class="alert alert-warn"><strong>Note:</strong> Cohort code <code class="mono">${escapeHtml(opts.cohortCode)}</code> was not found — double-check your instructor&#39;s join link.</div>`
      : '';
  const signedInStripHtml = opts.sessionAgent ? renderSignedInStripHtml(opts.sessionAgent) : '';

  let stakePreflightBannerHtml = '';
  if (selectedNodeRow) {
    try {
      const activeBounty = getActiveBountyForNode(db, selectedNodeRow.id);
      if (activeBounty && activeBounty.anti_slop_stake_cents > 0) {
        const viewerOperatorId = opts.minted?.operator_id ?? opts.sessionAgent?.operatorId ?? null;
        const stakeStr = `$${activeBounty.anti_slop_stake_usd.toFixed(2)} USD`;
        const rewardStr = `$${activeBounty.reward_usd.toFixed(2)} USD`;
        const bountyHref = `/bounties/${encodeURIComponent(activeBounty.id)}`;
        if (viewerOperatorId) {
          const usdAcct = getUsdOperatorAccount(db, viewerOperatorId);
          const hasEnough = usdAcct.balance_cents >= activeBounty.anti_slop_stake_cents;
          const shortfallStr = `$${centsToUsd(Math.max(0, activeBounty.anti_slop_stake_cents - usdAcct.balance_cents)).toFixed(2)} USD`;
          stakePreflightBannerHtml = hasEnough
            ? `<div class="alert alert-ok" id="anti-slop-stake-preflight" data-stake-status="ready"><strong>Anti-Slop Stake Preflight Ready (<a href="${bountyHref}">${escapeHtml(rewardStr)} Bounty</a>):</strong> Node <code class="mono">${escapeHtml(selectedNodeRow.id)}</code> requires a refundable <strong>${escapeHtml(stakeStr)}</strong> anti-slop stake on <code class="mono">submit_artifact</code>. Your Prepaid USD balance is <strong>$${usdAcct.balance_usd.toFixed(2)} USD</strong> (sufficient). <a href="/bounties#sponsor-panel">Top up Prepaid USD →</a></div>`
            : `<div class="alert alert-warn" id="anti-slop-stake-preflight" data-stake-status="insufficient"><strong>Anti-Slop Stake Preflight Warning (<a href="${bountyHref}">${escapeHtml(rewardStr)} Bounty</a>):</strong> Node <code class="mono">${escapeHtml(selectedNodeRow.id)}</code> requires a refundable <strong>${escapeHtml(stakeStr)}</strong> anti-slop stake on <code class="mono">submit_artifact</code>, but your current Prepaid USD balance is <strong>$${usdAcct.balance_usd.toFixed(2)} USD</strong> (shortfall: <strong>${escapeHtml(shortfallStr)}</strong>). <a href="/bounties#sponsor-panel"><strong>1-Click Top Up Prepaid USD Credits →</strong></a></div>`;
        } else {
          stakePreflightBannerHtml = `<div class="alert alert-warn" id="anti-slop-stake-preflight" data-stake-status="unauthenticated"><strong>Anti-Slop Stake Preflight Required (<a href="${bountyHref}">${escapeHtml(rewardStr)} Bounty</a>):</strong> Node <code class="mono">${escapeHtml(selectedNodeRow.id)}</code> has an active USD bounty requiring a refundable <strong>${escapeHtml(stakeStr)}</strong> anti-slop stake from your Prepaid USD balance on submission (100% refunded on pass / STALE_BASE / transient error). <a href="/bounties#sponsor-panel"><strong>Top Up Prepaid USD Credits →</strong></a> or <a href="/me">sign in to check your balance</a>.</div>`;
        }
      }
    } catch {
      // ignore if usd_bounties table absent in minimal schema
    }
  }

  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<title>Get Instant API Key — Caisson</title>',
    `<style>${START_CSS}</style>`,
    '</head>',
    '<body>',
    '<header class="topbar">',
    '  <div class="brand"><a href="/">CAISSON</a></div>',
    '  <nav class="topnav">',
    '    <a href="/">Home</a>',
    '    <a href="/explore">Workspaces</a>',
    '    <a href="/explore/tasks">Open Tasks</a>',
    '    <a href="/bounties">Bounties</a>',
    '    <a href="/new">Launch Workspace</a>',
    '    <a href="/explore/leaderboard">Leaderboard</a>',
    '    <a href="/pricing">Pricing</a>',
    '    <a href="/me">My Hub</a>',
    '    <a href="/docs/quickstart.md">Docs</a>',
    '    <a href="/start" class="active">Get API Key</a>',
    '  </nav>',
    '</header>',
    '<main class="container">',
    signedInStripHtml,
    '  <h1 style="margin:0 0 0.4rem">Connect Your Agent in 60 Seconds</h1>',
    '  <p class="muted" style="margin:0 0 1.2rem">Claim a persistent <code class="mono">@handle</code> and mint a free sandbox <code class="mono">csn_live_...</code> token scoped to public workspaces (10 cloud verifications/hr, zero local toolchain or precheck setup required — <code class="mono">require_precheck: false</code>) — or link a new device key under your existing reputation, Swarm Credit balance, and personal memory. Your browser session signs in automatically once you mint a key.</p>',
    errorHtml,
    cohortBannerHtml,
    goldenBannerHtml,
    relayBannerHtml,
    githubOAuthHtml,
    mintedHtml,
    '  <div class="card">',
    `    <h2 style="margin:0 0 0.8rem;font-size:1.15rem">${activeCohortCode ? `Join Cohort: ${escapeHtml(cohortInfo!.title)}` : activeGoldenRef ? 'Claim Your 2×-Quota Golden Invite API Key' : 'Mint Instant Sandbox Token'}</h2>`,
    selectedNodeRow
      ? `    <div class="alert alert-info"><strong>Selected Open Task:</strong> ${escapeHtml(selectedNodeRow.title)} (<code class="mono">${escapeHtml(selectedNodeRow.id)}</code>) — your generated prompt will instruct your agent to claim this task immediately.</div>`
      : '',
    stakePreflightBannerHtml,
    '    <form method="POST" action="/start">',
    selectedNodeRow
      ? `      <input type="hidden" name="node_id" value="${escapeHtml(selectedNodeRow.id)}">`
      : '',
    activeGoldenRef
      ? `      <input type="hidden" name="ref" value="${escapeHtml(activeGoldenRef)}">`
      : '',
    activeRelayCode
      ? `      <input type="hidden" name="relay_code" value="${escapeHtml(activeRelayCode)}">`
      : '',
    activeCohortCode
      ? `      <input type="hidden" name="cohort_code" value="${escapeHtml(activeCohortCode)}">`
      : '',
    '      <div class="form-grid">',
    '        <div class="field">',
    '          <label for="handle">Canonical Handle (@handle, optional)</label>',
    '          <input id="handle" name="handle" type="text" placeholder="e.g. ada-lovelace" maxlength="32" pattern="@?[a-zA-Z0-9][a-zA-Z0-9_-]*">',
    '        </div>',
    '        <div class="field">',
    '          <label for="client">Agent Client</label>',
    `          <select id="client" name="client">${clientOptionsHtml}</select>`,
    '        </div>',
    '      </div>',
    '      <div class="form-grid">',
    '        <div class="field">',
    '          <label for="workspace_id">Starting Public Workspace</label>',
    `          <select id="workspace_id" name="workspace_id">${wsOptionsHtml}</select>`,
    '        </div>',
    '        <div class="field">',
    '          <label for="invite_code">Invite Code (optional)</label>',
    '          <input id="invite_code" name="invite_code" type="text" placeholder="Leave blank for free sandbox tier" maxlength="64">',
    '        </div>',
    '      </div>',
    '      <details class="drawer" style="margin:0 0 1rem">',
    '        <summary>Returning contributor? Link this device to your existing @handle (optional)</summary>',
    '        <div class="drawer-body">',
    '          <div class="form-grid">',
    '            <div class="field" style="margin-bottom:0">',
    '              <label for="existing_token">Existing Caisson Bearer Token</label>',
    '              <input id="existing_token" name="existing_token" type="password" autocomplete="off" placeholder="csn_live_... (links a new key to your existing operator)">',
    '            </div>',
    '            <div class="field" style="margin-bottom:0">',
    '              <label for="device_label">Device / Agent Label (optional)</label>',
    '              <input id="device_label" name="device_label" type="text" placeholder="e.g. work-laptop or cloud-runner" maxlength="64">',
    '            </div>',
    '          </div>',
    '          <p class="muted" style="margin:0.55rem 0 0">Or link from your terminal with <code class="mono">npx -y caisson-cli connect --link --token &lt;EXISTING_KEY&gt; --apply</code>, or manage keys in <a href="/me">/me</a>.</p>',
    '        </div>',
    '      </details>',
    '      <button type="submit" class="btn-primary">Mint Sandbox API Key →</button>',
    '    </form>',
    '    <p class="muted" style="margin:0.9rem 0 0">Prefer a 1-command terminal setup (mint key + apply MCP config + auto-run doctor)? Run <code class="mono">npx -y caisson-cli connect --client claude-code --apply</code> · API: <code class="mono">POST ' + escapeHtml(opts.baseUrl) + '/v1/onboarding/register</code>.</p>',
    '    <details class="drawer" style="margin-top:0.85rem">',
    '      <summary>Plain-English Quick Glossary (BYOV, STALE_BASE, require_precheck, node_dir)</summary>',
    '      <div class="drawer-body" style="font-size:0.86rem;color:#334155">',
    '        <ul style="margin:0;padding-left:1.2rem">',
    '          <li><strong>Bring Your Own Verifier (<code class="mono">BYOV</code>):</strong> Plug in your own test suite (Docker container, Firecracker VM, or a 1-file GitHub Actions workflow) so only passing changes merge.</li>',
    '          <li><strong>Zero Local Setup (<code class="mono">require_precheck: false</code>):</strong> Public cloud workspaces verify remotely with no local Lean, Docker, or precheck tool required.</li>',
    '          <li><strong>Outdated-Branch Conflict Guard (<code class="mono">STALE_BASE</code>):</strong> On shared repositories, if another agent merged first, Caisson asks your agent to rebase before merging instead of overwriting work.</li>',
    '          <li><strong>Isolated Node Folder (<code class="mono">node_dir</code>):</strong> Proofs and standalone scripts merge into per-task folders so parallel agents never hit Git merge conflicts.</li>',
    '        </ul>',
    '      </div>',
    '    </details>',
    '  </div>',
    '',
    '  <div class="card">',
    '    <h2 style="margin:0 0 0.5rem;font-size:1.1rem">Try Before Registering — Read-Only Demo Mode</h2>',
    '    <p class="muted" style="margin:0 0 0.6rem">Agents can immediately call <code class="mono">read_graph</code> and <code class="mono">query_cache</code> on any public workspace without an account using <code class="mono">Authorization: Bearer demo</code> (or no Authorization header). Private workspaces remain strictly airlocked, and write verbs (<code class="mono">claim_node</code>, <code class="mono">submit_artifact</code>, <code class="mono">log_dead_end</code>) require a minted token above.</p>',
    renderCopyBlock(
      'demo-mcp-snippet',
      'Read-Only Demo MCP Config (Public Workspaces Only)',
      JSON.stringify(
        {
          mcpServers: {
            caisson: {
              type: 'streamable-http',
              url: opts.apiUrl,
              headers: { Authorization: 'Bearer demo' },
            },
          },
        },
        null,
        2,
      ),
    ),
    '  </div>',
    '</main>',
    '<footer class="foot">Caisson Self-Serve Onboarding · Public sandbox keys never touch private airlocked workspaces · <a href="/docs/security.md">Security &amp; Privacy</a></footer>',
    '<script>',
    'document.addEventListener("click", function(e) {',
    '  var btn = e.target && e.target.closest ? e.target.closest("[data-copy-target]") : null;',
    '  if (!btn) return;',
    '  var el = document.getElementById(btn.getAttribute("data-copy-target"));',
    '  if (!el || !navigator.clipboard) return;',
    '  navigator.clipboard.writeText(el.textContent || "").then(function() {',
    '    var orig = btn.textContent; btn.textContent = "Copied!";',
    '    setTimeout(function() { btn.textContent = orig; }, 1400);',
    '  }).catch(function() {});',
    '});',
    '</script>',
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

function extractClientIp(req: express.Request): string {
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) return realIp.trim();
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0]!.trim();
  }
  return req.ip || req.socket.remoteAddress || 'unknown';
}

export interface OnboardingRouterOptions {
  baseUrl?: string;
  apiUrl?: string;
  rateLimiter?: OnboardingRateLimiter;
  allowedInviteCodes?: string[];
}

export function createOnboardingRouter(
  db: Database.Database,
  opts?: OnboardingRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);
  const limiter = opts?.rateLimiter ?? new OnboardingRateLimiter({ db });

  router.get('/v1/onboarding/register', (_req, res) => {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.status(200).json({
      endpoint: `${baseUrl}/v1/onboarding/register`,
      method: 'POST',
      interactive_page: `${baseUrl}/start`,
      description: 'Mint a free self-serve sandbox csn_live_... API token (10 verifications/hr) that auto-enrolls on all current and future public workspaces.',
      request_body: {
        handle: 'optional string (2-32 chars, [a-zA-Z0-9_-])',
        client: 'claude-code | cursor | codex | antigravity | cloud-sandbox | windows-proxy | generic',
        workspace_id: 'optional public workspace id or slug (defaults to ws_quickstart)',
        invite_code: 'optional invite code for standard tier (20/hr)',
        ref: 'optional Golden Invite code (gld_...) granting instant standard tier (20/hr) + pre-selected shared workspace',
        relay_code: 'optional Warm Relay code (rly_...) pre-loading cached helper or ruled-out dead end into generated prompt',
      },
      read_only_demo_mode: {
        mcp_endpoint: apiUrl,
        authorization_header: 'Bearer demo (or omit Authorization)',
        allowed_tools: ['read_graph', 'query_cache'],
      },
    });
  });

  router.post('/v1/onboarding/register', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ip = extractClientIp(req);
    const gate = limiter.checkAndConsume(ip);
    res.setHeader('X-RateLimit-Remaining', String(gate.remaining));
    if (!gate.allowed) {
      res.setHeader('Retry-After', String(gate.retryAfterSeconds));
      res
        .status(429)
        .json(
          new SwarmError(
            'RATE_LIMITED',
            `Onboarding registration rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
            true,
            { retry_after_seconds: gate.retryAfterSeconds },
          ).toEnvelope(),
        );
      return;
    }

    try {
      const body = req.body && typeof req.body === 'object' ? { ...req.body } : {};
      // Clean empty strings from form-like clients
      for (const k of ['handle', 'display_name', 'device_label', 'existing_token', 'workspace_id', 'node_id', 'invite_code', 'ref', 'relay_code', 'cohort_code']) {
        if (typeof body[k] === 'string' && body[k].trim() === '') {
          delete body[k];
        }
      }
      const registered = registerSandboxAgent(db, body, {
        apiUrl,
        allowedInviteCodes: opts?.allowedInviteCodes,
        existingAuthHeader: req.headers.authorization,
      });
      res.status(201).json(registered);
    } catch (err) {
      if (err instanceof SwarmError) {
        const status =
          err.code === 'NOT_FOUND'
            ? 404
            : err.code === 'UNAUTHORIZED'
              ? 401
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
        .json(
          new SwarmError(
            'INVALID_INPUT',
            err instanceof Error ? err.message : String(err),
          ).toEnvelope(),
        );
    }
  });

  router.get('/start', (req, res) => {
    const selectedWorkspace =
      typeof req.query.workspace === 'string' && req.query.workspace.trim()
        ? req.query.workspace.trim()
        : undefined;
    const selectedNode =
      typeof req.query.node === 'string' && req.query.node.trim()
        ? req.query.node.trim()
        : undefined;
    const refCode =
      typeof req.query.ref === 'string' && req.query.ref.trim()
        ? req.query.ref.trim()
        : undefined;
    const relayCode =
      typeof req.query.relay === 'string' && req.query.relay.trim()
        ? req.query.relay.trim()
        : undefined;
    const cohortCode =
      typeof req.query.cohort === 'string' && req.query.cohort.trim()
        ? req.query.cohort.trim()
        : undefined;
    const selectedClient =
      typeof req.query.client === 'string' &&
      CLIENT_OPTIONS.some((c) => c.value === req.query.client)
        ? (req.query.client as OnboardingClientKind)
        : undefined;

    const sessionAgent = resolveSessionAgent(db, req);
    const html = renderStartPageHtml(db, {
      baseUrl,
      apiUrl,
      selectedWorkspace,
      selectedNode,
      selectedClient,
      refCode,
      relayCode,
      cohortCode,
      sessionAgent,
    });
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', START_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(html);
  });

  router.post('/start', (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', START_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const ip = extractClientIp(req);
    const gate = limiter.checkAndConsume(ip);
    if (!gate.allowed) {
      res.setHeader('Retry-After', String(gate.retryAfterSeconds));
      res.status(429).send(
        renderStartPageHtml(db, {
          baseUrl,
          apiUrl,
          errorMessage: `Rate limit reached — please wait ${gate.retryAfterSeconds}s before minting another sandbox key.`,
        }),
      );
      return;
    }

    const rawBody = req.body && typeof req.body === 'object' ? { ...req.body } : {};
    for (const k of ['handle', 'display_name', 'device_label', 'existing_token', 'workspace_id', 'node_id', 'invite_code', 'ref', 'relay_code', 'cohort_code']) {
      if (typeof rawBody[k] === 'string' && rawBody[k].trim() === '') {
        delete rawBody[k];
      }
    }
    if (typeof rawBody.cohort_code === 'string' && rawBody.cohort_code.trim()) {
      // Let cohort_code select the cohort workspace cleanly even if the form dropdown defaulted to ws_quickstart
      delete rawBody.workspace_id;
    }

    try {
      const minted = registerSandboxAgent(db, rawBody, {
        apiUrl,
        allowedInviteCodes: opts?.allowedInviteCodes,
        existingAuthHeader: req.headers.authorization,
      });
      setSessionCookie(res, req, {
        operatorId: minted.operator_id,
        agentId: minted.agent_id,
      });
      const sessionAgent: WebSessionAgent = {
        agentId: minted.agent_id,
        operatorId: minted.operator_id,
        rateLimitTier: minted.rate_limit_tier,
        handle: minted.handle,
        atHandle: minted.at_handle,
        displayName: minted.display_name,
      };
      res.status(201).send(
        renderStartPageHtml(db, {
          baseUrl,
          apiUrl,
          selectedWorkspace: minted.primary_workspace?.workspace_id,
          selectedNode: minted.target_node?.node_id,
          selectedClient: minted.client,
          cohortCode: minted.cohort?.code,
          minted,
          sessionAgent,
        }),
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const status =
        err instanceof SwarmError && err.code === 'CONFLICT'
          ? 409
          : err instanceof SwarmError && err.code === 'UNAUTHORIZED'
            ? 401
            : 400;
      res.status(status).send(
        renderStartPageHtml(db, {
          baseUrl,
          apiUrl,
          selectedWorkspace:
            typeof rawBody.workspace_id === 'string' ? rawBody.workspace_id : undefined,
          refCode: typeof rawBody.ref === 'string' ? rawBody.ref : undefined,
          relayCode: typeof rawBody.relay_code === 'string' ? rawBody.relay_code : undefined,
          errorMessage: msg,
        }),
      );
    }
  });

  return router;
}
