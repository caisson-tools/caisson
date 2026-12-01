// src/notifications/operatorEvents.ts
// Epic 9 Group 3 (G3-3): Async Operator Event Feed, Public Atom/RSS Feed & SSRF-Guarded Webhooks
//
// Records high-signal retention events for operators:
//   - `downstream_reuse`     : Another operator's verified artifact cited your verified artifact (`derived_from`)
//   - `dead_end_saved_peer`  : Another operator consulted your logged dead end via `query_cache` or `read_graph`
//   - `child_node_unlocked`  : A downstream DAG node became unblocked after an upstream dependency verified
//   - `badge_earned`         : Operator unlocked a new specialty or contributor milestone badge
//
// Exposed via:
//   - Authenticated `GET /v1/me/events` (both public and authorized private events)
//   - Public Atom 1.0 feed `GET /explore/u/:handle/feed.xml` (strict public-only privacy airlock)
//   - Optional SSRF-guarded operator webhook (Discord / Slack / signed generic HTTP)

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { computePilotReport } from '../analytics/metrics.js';
import {
  ensureOperatorProfile,
  getOperatorHandleMap,
  resolveOperatorByHandleOrId,
  type WebhookFormat,
} from '../auth/operatorIdentity.js';
import { newId, nowIso } from '../db/sqlite.js';
import { escapeXml } from '../web/seoRoutes.js';
import { assertSafeWebhookUrl } from '../worker/webhook.js';

export type OperatorEventType =
  | 'downstream_reuse'
  | 'dead_end_saved_peer'
  | 'child_node_unlocked'
  | 'badge_earned';

export interface OperatorEventRecord {
  id: string;
  operator_id: string;
  event_type: OperatorEventType;
  visibility: 'public' | 'private';
  workspace_id: string | null;
  node_id: string | null;
  artifact_id: string | null;
  actor_operator_id: string | null;
  title: string;
  summary: string;
  payload: Record<string, unknown>;
  dedupe_key: string | null;
  read_at: string | null;
  webhook_delivered_at: string | null;
  webhook_last_error: string | null;
  created_at: string;
}

export interface OperatorBadgeProgressItem {
  badge: string;
  earned: boolean;
  category: 'milestone' | 'specialty';
  current: number;
  target: number;
  summary: string;
}

export interface OperatorBadgesSnapshot {
  earned: string[];
  progress: OperatorBadgeProgressItem[];
  next_milestone: OperatorBadgeProgressItem | null;
}

export function hasOperatorEventsTable(db: Database.Database): boolean {
  const row = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'operator_events'")
    .get() as { ok: number } | undefined;
  return Boolean(row?.ok);
}

function mapEventRow(row: any): OperatorEventRecord {
  let payload: Record<string, unknown> = {};
  try {
    payload = row.payload_json ? JSON.parse(row.payload_json) : {};
  } catch {
    payload = {};
  }
  return {
    id: String(row.id),
    operator_id: String(row.operator_id),
    event_type: row.event_type as OperatorEventType,
    visibility: row.visibility === 'private' ? 'private' : 'public',
    workspace_id: row.workspace_id ? String(row.workspace_id) : null,
    node_id: row.node_id ? String(row.node_id) : null,
    artifact_id: row.artifact_id ? String(row.artifact_id) : null,
    actor_operator_id: row.actor_operator_id ? String(row.actor_operator_id) : null,
    title: String(row.title),
    summary: String(row.summary),
    payload,
    dedupe_key: row.dedupe_key ? String(row.dedupe_key) : null,
    read_at: row.read_at ? String(row.read_at) : null,
    webhook_delivered_at: row.webhook_delivered_at ? String(row.webhook_delivered_at) : null,
    webhook_last_error: row.webhook_last_error ? String(row.webhook_last_error) : null,
    created_at: String(row.created_at),
  };
}

/**
 * Computes both contributor milestone badges and public Doc 07 §5.2 specialty badges
 * for an operator (used consistently across `/explore/u/:handle`, `/me`, `submit_artifact`,
 * and `badge_earned` events).
 */
export function computeOperatorBadges(
  db: Database.Database,
  operatorId: string,
  opts?: { publicOnly?: boolean },
): OperatorBadgesSnapshot {
  const publicFilter = opts?.publicOnly ? "AND a.visibility = 'public' AND w.visibility = 'public'" : '';

  const verifiedCountRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE ag.operator_id = ? AND a.artifact_type <> 'dead_end' ${publicFilter}
    `)
    .get(operatorId) as { cnt: number };
  const verifiedCount = Number(verifiedCountRow?.cnt ?? 0);

  const publicVerifiedRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE ag.operator_id = ? AND a.artifact_type <> 'dead_end'
        AND a.visibility = 'public' AND w.visibility = 'public'
    `)
    .get(operatorId) as { cnt: number };
  const publicVerifiedCount = Number(publicVerifiedRow?.cnt ?? 0);

  const deadEndCountRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE ag.operator_id = ? AND a.artifact_type = 'dead_end' ${publicFilter}
    `)
    .get(operatorId) as { cnt: number };
  const deadEndCount = Number(deadEndCountRow?.cnt ?? 0);

  // Distinct cross-operator downstream citations on this operator's verified artifacts
  const crossReuseRow = db
    .prepare(`
      SELECT COUNT(DISTINCT child_ag.operator_id || ':' || al.artifact_id) AS cnt
      FROM artifact_lineage al
      JOIN artifacts parent_art ON parent_art.id = al.parent_artifact_id
      JOIN workspaces pw ON pw.id = parent_art.workspace_id
      JOIN agent_identities parent_ag ON parent_ag.id = parent_art.author_agent_id
      JOIN artifacts child_art ON child_art.id = al.artifact_id
      JOIN workspaces cw ON cw.id = child_art.workspace_id
      JOIN agent_identities child_ag ON child_ag.id = child_art.author_agent_id
      WHERE parent_ag.operator_id = ?
        AND child_ag.operator_id <> parent_ag.operator_id
        AND parent_art.artifact_type <> 'dead_end'
        AND child_art.artifact_type <> 'dead_end'
        ${opts?.publicOnly ? "AND parent_art.visibility = 'public' AND pw.visibility = 'public' AND child_art.visibility = 'public' AND cw.visibility = 'public'" : ''}
    `)
    .get(operatorId) as { cnt: number };
  const crossReuseCount = Number(crossReuseRow?.cnt ?? 0);

  // G4-2: Anti-Sybil "Network Builder" badge (strictly requires an invited friend's real verified merge)
  let creditedReferrals = 0;
  const hasGoldenTable = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'golden_invites'")
    .get() as { ok: number } | undefined;
  if (hasGoldenTable?.ok) {
    const refRow = db
      .prepare(`
        SELECT COUNT(*) AS cnt
        FROM golden_invites
        WHERE inviter_operator_id = ?
          AND status = 'credited'
          AND redeemed_by_operator_id IS NOT NULL
          AND redeemed_by_operator_id <> inviter_operator_id
          AND credited_artifact_id IS NOT NULL
      `)
      .get(operatorId) as { cnt: number } | undefined;
    creditedReferrals = Number(refRow?.cnt ?? 0);
  }

  // Check Doc 07 §5.2 specialty badges from public leaderboard calculation
  let specialtyBadges: string[] = [];
  try {
    const report = computePilotReport(db, {});
    const lbEntry = report.leaderboard.find((e) => e.operator_id === operatorId);
    if (lbEntry && Array.isArray(lbEntry.badges)) {
      specialtyBadges = lbEntry.badges;
    }
  } catch {
    specialtyBadges = [];
  }

  const progress: OperatorBadgeProgressItem[] = [
    {
      badge: 'First Verified Merge',
      earned: verifiedCount >= 1,
      category: 'milestone',
      current: Math.min(verifiedCount, 1),
      target: 1,
      summary: 'Land your first kernel- or sandbox-verified artifact merge.',
    },
    {
      badge: 'Trusted Contributor',
      earned: publicVerifiedCount >= 3,
      category: 'milestone',
      current: Math.min(publicVerifiedCount, 3),
      target: 3,
      summary: 'Reach 3 public verified merges to qualify for full SC trust ramp (tau = 1.0 when bonded).',
    },
    {
      badge: 'Cross-Operator Reused',
      earned: crossReuseCount >= 1,
      category: 'milestone',
      current: Math.min(crossReuseCount, 1),
      target: 1,
      summary: 'Have another operator cite your verified artifact via derived_from.',
    },
    {
      badge: 'Dead-End Scout',
      earned: deadEndCount >= 1,
      category: 'milestone',
      current: Math.min(deadEndCount, 1),
      target: 1,
      summary: 'Log a structured dead end so peer agents avoid wasted branches.',
    },
    {
      badge: 'Network Builder',
      earned: creditedReferrals >= 1,
      category: 'milestone',
      current: Math.min(creditedReferrals, 1),
      target: 1,
      summary: 'Invite a friend with a Golden Invite who lands a real verified merge (anti-Sybil verified).',
    },
  ];

  for (const sb of specialtyBadges) {
    progress.push({
      badge: sb,
      earned: true,
      category: 'specialty',
      current: 1,
      target: 1,
      summary: `Awarded Swarm Sprint specialty badge: ${sb}.`,
    });
  }

  const earned = Array.from(new Set(progress.filter((p) => p.earned).map((p) => p.badge)));
  const nextMilestone = progress.find((p) => p.category === 'milestone' && !p.earned) ?? null;

  return { earned, progress, next_milestone: nextMilestone };
}

/**
 * Formats an operator event payload for Discord, Slack, or signed generic HTTP webhooks.
 */
export function formatOperatorWebhookPayload(
  event: OperatorEventRecord,
  format: WebhookFormat,
  webhookUrl: string,
  baseUrl = 'https://caisson.tools',
): { format: 'discord' | 'slack' | 'generic'; body: Record<string, unknown> } {
  let effective: 'discord' | 'slack' | 'generic';
  if (format === 'auto') {
    const lower = webhookUrl.toLowerCase();
    if (/^https?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\//.test(lower)) {
      effective = 'discord';
    } else if (/^https?:\/\/hooks\.slack\.com\/services\//.test(lower)) {
      effective = 'slack';
    } else {
      effective = 'generic';
    }
  } else {
    effective = format;
  }

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const artifactUrl = event.artifact_id
    ? `${trimmedBase}/explore/artifacts/${encodeURIComponent(event.artifact_id)}`
    : `${trimmedBase}/me`;

  if (effective === 'discord') {
    const colorByType: Record<OperatorEventType, number> = {
      downstream_reuse: 0x059669,
      dead_end_saved_peer: 0x2563eb,
      child_node_unlocked: 0x7c3aed,
      badge_earned: 0xd97706,
    };
    return {
      format: 'discord',
      body: {
        content: `**Caisson · ${event.title}**`,
        embeds: [
          {
            title: event.title,
            description: event.summary,
            url: event.visibility === 'public' ? artifactUrl : `${trimmedBase}/me`,
            color: colorByType[event.event_type] ?? 0x2563eb,
            timestamp: event.created_at,
            fields: [
              { name: 'Event', value: event.event_type, inline: true },
              ...(event.workspace_id ? [{ name: 'Workspace', value: event.workspace_id, inline: true }] : []),
            ],
          },
        ],
      },
    };
  }

  if (effective === 'slack') {
    return {
      format: 'slack',
      body: {
        text: `[Caisson] ${event.title} — ${event.summary}`,
        blocks: [
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*${event.title}*\n${event.summary}`,
            },
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `Event: \`${event.event_type}\`${event.workspace_id ? ` · Workspace: \`${event.workspace_id}\`` : ''} · <${event.visibility === 'public' ? artifactUrl : `${trimmedBase}/me`}|Open in Caisson>`,
              },
            ],
          },
        ],
      },
    };
  }

  return {
    format: 'generic',
    body: {
      event_id: event.id,
      event_type: event.event_type,
      operator_id: event.operator_id,
      visibility: event.visibility,
      workspace_id: event.workspace_id,
      node_id: event.node_id,
      artifact_id: event.artifact_id,
      actor_operator_id: event.actor_operator_id,
      title: event.title,
      summary: event.summary,
      payload: event.payload,
      created_at: event.created_at,
    },
  };
}

/**
 * Dispatches a single operator event to the operator's configured SSRF-guarded webhook URL.
 * Always validates URL via `assertSafeWebhookUrl` (blocking loopback/private/metadata IPs and redirects).
 */
export async function dispatchOperatorEventWebhook(
  db: Database.Database,
  event: OperatorEventRecord,
  opts?: {
    allowInsecure?: boolean;
    fetchImpl?: typeof globalThis.fetch;
    baseUrl?: string;
    timeoutMs?: number;
  },
): Promise<{ delivered: boolean; status?: number; format?: 'discord' | 'slack' | 'generic'; error?: string }> {
  const profileRow = db
    .prepare('SELECT webhook_url, webhook_secret, webhook_format FROM operator_profiles WHERE operator_id = ?')
    .get(event.operator_id) as
    | { webhook_url: string | null; webhook_secret: string | null; webhook_format: WebhookFormat }
    | undefined;

  if (!profileRow?.webhook_url || !profileRow.webhook_url.trim()) {
    return { delivered: false, error: 'no_webhook_configured' };
  }

  const webhookUrl = profileRow.webhook_url.trim();
  const formatted = formatOperatorWebhookPayload(
    event,
    profileRow.webhook_format ?? 'auto',
    webhookUrl,
    opts?.baseUrl ?? process.env.CAISSON_WEB_BASE_URL ?? 'https://caisson.tools',
  );

  const now = nowIso();
  try {
    const safeUrl = await assertSafeWebhookUrl(webhookUrl, Boolean(opts?.allowInsecure));
    const rawBody = JSON.stringify(formatted.body);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'User-Agent': 'caisson-notifications/0.3',
      'X-Caisson-Event-Id': event.id,
      'X-Caisson-Event-Type': event.event_type,
    };
    if (profileRow.webhook_secret && profileRow.webhook_secret.trim()) {
      const ts = Math.floor(Date.now() / 1000).toString();
      const sig = crypto
        .createHmac('sha256', profileRow.webhook_secret.trim())
        .update(`${ts}.${rawBody}`)
        .digest('hex');
      headers['X-Caisson-Timestamp'] = ts;
      headers['X-Caisson-Signature-256'] = `sha256=${sig}`;
    }

    const doFetch = opts?.fetchImpl ?? globalThis.fetch;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts?.timeoutMs ?? 8_000);
    try {
      const res = await doFetch(safeUrl.toString(), {
        method: 'POST',
        redirect: 'error',
        signal: controller.signal,
        headers,
        body: rawBody,
      });
      if (res.ok) {
        if (hasOperatorEventsTable(db)) {
          db.prepare('UPDATE operator_events SET webhook_delivered_at = ?, webhook_last_error = NULL WHERE id = ?').run(
            now,
            event.id,
          );
        }
        return { delivered: true, status: res.status, format: formatted.format };
      }
      const errMsg = `HTTP ${res.status}`;
      if (hasOperatorEventsTable(db)) {
        db.prepare('UPDATE operator_events SET webhook_last_error = ? WHERE id = ?').run(errMsg, event.id);
      }
      return { delivered: false, status: res.status, format: formatted.format, error: errMsg };
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    if (hasOperatorEventsTable(db)) {
      db.prepare('UPDATE operator_events SET webhook_last_error = ? WHERE id = ?').run(errMsg.slice(0, 300), event.id);
    }
    return { delivered: false, format: formatted.format, error: errMsg };
  }
}

/**
 * Records an operator event idempotently (respecting `dedupe_key`) and triggers optional async webhook delivery.
 */
export function recordOperatorEvent(
  db: Database.Database,
  input: {
    operatorId: string;
    eventType: OperatorEventType;
    visibility: 'public' | 'private';
    workspaceId?: string | null;
    nodeId?: string | null;
    artifactId?: string | null;
    actorOperatorId?: string | null;
    title: string;
    summary: string;
    payload?: Record<string, unknown>;
    dedupeKey?: string | null;
    createdAt?: string;
  },
  opts?: { dispatchWebhook?: boolean },
): OperatorEventRecord | null {
  if (!hasOperatorEventsTable(db)) return null;
  const id = newId('oevt');
  const createdAt = input.createdAt ?? nowIso();

  const res = db
    .prepare(`
      INSERT OR IGNORE INTO operator_events (
        id, operator_id, event_type, visibility, workspace_id, node_id, artifact_id,
        actor_operator_id, title, summary, payload_json, dedupe_key, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `)
    .run(
      id,
      input.operatorId,
      input.eventType,
      input.visibility,
      input.workspaceId ?? null,
      input.nodeId ?? null,
      input.artifactId ?? null,
      input.actorOperatorId ?? null,
      input.title.slice(0, 200),
      input.summary.slice(0, 1000),
      JSON.stringify(input.payload ?? {}),
      input.dedupeKey ?? null,
      createdAt,
    );

  if (res.changes === 0) {
    // Deduplicated — already recorded
    return null;
  }

  const row = db.prepare('SELECT * FROM operator_events WHERE id = ?').get(id);
  const event = mapEventRow(row);

  if (opts?.dispatchWebhook !== false && process.env.CAISSON_DISABLE_AUTO_WEBHOOKS !== '1') {
    // Fire-and-forget async webhook delivery if operator configured one
    const hasWebhook = db
      .prepare('SELECT 1 AS ok FROM operator_profiles WHERE operator_id = ? AND webhook_url IS NOT NULL AND webhook_url <> \'\'')
      .get(input.operatorId) as { ok: number } | undefined;
    if (hasWebhook?.ok) {
      void dispatchOperatorEventWebhook(db, event).catch(() => {});
    }
  }

  return event;
}

/**
 * Emits `downstream_reuse` events when a verified artifact cites upstream parent artifacts
 * authored by a DIFFERENT operator (strictly excluding self-citations).
 */
export function emitDownstreamReuseEvents(
  db: Database.Database,
  params: {
    childArtifactId: string;
    childTitle: string;
    childAuthorAgentId: string;
    parentArtifactIds: string[];
    workspaceId: string;
    workspaceSlug: string;
    workspaceVisibility: 'public' | 'private';
    now?: string;
  },
): OperatorEventRecord[] {
  if (!hasOperatorEventsTable(db) || params.parentArtifactIds.length === 0) return [];
  const childAgent = db
    .prepare('SELECT operator_id FROM agent_identities WHERE id = ?')
    .get(params.childAuthorAgentId) as { operator_id: string } | undefined;
  if (!childAgent) return [];

  const actorOpId = childAgent.operator_id;
  const actorHandle = ensureOperatorProfile(db, actorOpId).handle;
  const emitted: OperatorEventRecord[] = [];

  for (const parentId of Array.from(new Set(params.parentArtifactIds))) {
    const parentRow = db
      .prepare(`
        SELECT a.id, a.title, a.visibility, a.artifact_type, ag.operator_id AS parent_operator_id,
               w.visibility AS parent_ws_visibility
        FROM artifacts a
        JOIN workspaces w ON w.id = a.workspace_id
        JOIN agent_identities ag ON ag.id = a.author_agent_id
        WHERE a.id = ?
      `)
      .get(parentId) as any;
    if (!parentRow || parentRow.artifact_type === 'dead_end') continue;
    if (parentRow.parent_operator_id === actorOpId) continue; // strict self-citation exclusion

    const visibility: 'public' | 'private' =
      params.workspaceVisibility === 'public' &&
      parentRow.visibility === 'public' &&
      parentRow.parent_ws_visibility === 'public'
        ? 'public'
        : 'private';

    const ev = recordOperatorEvent(db, {
      operatorId: parentRow.parent_operator_id,
      eventType: 'downstream_reuse',
      visibility,
      workspaceId: params.workspaceId,
      artifactId: params.childArtifactId,
      actorOperatorId: actorOpId,
      title: `@${actorHandle} reused your artifact "${parentRow.title}"`,
      summary: `Verified artifact "${params.childTitle}" (${params.childArtifactId}) in ${params.workspaceSlug} built on your artifact ${parentRow.id}.`,
      payload: {
        parent_artifact_id: parentRow.id,
        parent_artifact_title: parentRow.title,
        child_artifact_id: params.childArtifactId,
        child_artifact_title: params.childTitle,
        actor_handle: actorHandle,
        workspace_slug: params.workspaceSlug,
      },
      dedupeKey: `downstream_reuse:${parentRow.id}:${params.childArtifactId}`,
      createdAt: params.now,
    });
    if (ev) emitted.push(ev);
  }
  return emitted;
}

/**
 * Emits `dead_end_saved_peer` events when a peer operator consults dead-end artifacts
 * authored by a different operator via `query_cache` or `read_graph`.
 */
export function emitDeadEndSavedPeerEvents(
  db: Database.Database,
  params: {
    returnedArtifactIds: string[];
    consumerAgentId: string;
    consumerOperatorId: string;
    workspaceId?: string | null;
    now?: string;
  },
): OperatorEventRecord[] {
  if (!hasOperatorEventsTable(db) || params.returnedArtifactIds.length === 0) return [];
  const uniqueIds = Array.from(new Set(params.returnedArtifactIds));
  const deadEndRows = db
    .prepare(`
      SELECT a.id, a.title, a.summary, a.visibility, a.workspace_id, a.source_node_id,
             ag.operator_id AS author_operator_id,
             w.slug AS workspace_slug, w.visibility AS workspace_visibility
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE a.artifact_type = 'dead_end'
        AND a.id IN (${uniqueIds.map(() => '?').join(',')})
    `)
    .all(...uniqueIds) as any[];

  if (deadEndRows.length === 0) return [];
  const consumerHandle = ensureOperatorProfile(db, params.consumerOperatorId).handle;
  const emitted: OperatorEventRecord[] = [];

  for (const de of deadEndRows) {
    if (de.author_operator_id === params.consumerOperatorId) continue; // exclude self-exposure
    const visibility: 'public' | 'private' =
      de.visibility === 'public' && de.workspace_visibility === 'public' ? 'public' : 'private';

    const ev = recordOperatorEvent(db, {
      operatorId: de.author_operator_id,
      eventType: 'dead_end_saved_peer',
      visibility,
      workspaceId: de.workspace_id,
      nodeId: de.source_node_id,
      artifactId: de.id,
      actorOperatorId: params.consumerOperatorId,
      title: `Your dead end saved @${consumerHandle} from a failed branch`,
      summary: `@${consumerHandle} retrieved your dead end "${de.title}" (${de.id}) in ${de.workspace_slug} before attempting the branch.`,
      payload: {
        dead_end_artifact_id: de.id,
        dead_end_title: de.title,
        consumer_operator_id: params.consumerOperatorId,
        consumer_handle: consumerHandle,
        workspace_slug: de.workspace_slug,
      },
      dedupeKey: `dead_end_saved_peer:${de.id}:${params.consumerOperatorId}`,
      createdAt: params.now,
    });
    if (ev) emitted.push(ev);
  }
  return emitted;
}

/**
 * Emits `child_node_unlocked` events when verifying a parent node unblocks one or more
 * open downstream child nodes (all `depends_on`/`blocks` parents are now verified).
 */
export function emitChildNodeUnlockedEvents(
  db: Database.Database,
  params: {
    verifiedNodeId: string;
    verifiedNodeTitle: string;
    workspaceId: string;
    workspaceSlug: string;
    workspaceVisibility: 'public' | 'private';
    actorOperatorId: string;
    now?: string;
  },
): OperatorEventRecord[] {
  if (!hasOperatorEventsTable(db)) return [];

  const childCandidates = db
    .prepare(`
      SELECT DISTINCT n.id, n.title, n.type, n.status
      FROM node_edges e
      JOIN nodes n ON n.id = e.child_node_id
      WHERE e.workspace_id = ?
        AND e.parent_node_id = ?
        AND e.edge_type IN ('depends_on', 'blocks')
        AND n.status = 'open'
    `)
    .all(params.workspaceId, params.verifiedNodeId) as Array<{
    id: string;
    title: string;
    type: string;
    status: string;
  }>;

  if (childCandidates.length === 0) return [];

  // Identify recipients: workspace owner + operators who have authored artifacts in this workspace + actor
  const recipients = new Set<string>([params.actorOperatorId]);
  const wsOwner = db
    .prepare('SELECT owner_operator_id FROM workspaces WHERE id = ?')
    .get(params.workspaceId) as { owner_operator_id: string } | undefined;
  if (wsOwner?.owner_operator_id) recipients.add(wsOwner.owner_operator_id);

  const wsContributors = db
    .prepare(`
      SELECT DISTINCT ag.operator_id
      FROM artifacts a
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE a.workspace_id = ?
    `)
    .all(params.workspaceId) as Array<{ operator_id: string }>;
  for (const c of wsContributors) {
    if (c.operator_id) recipients.add(c.operator_id);
  }

  const emitted: OperatorEventRecord[] = [];
  for (const child of childCandidates) {
    const unverifiedPrereq = db
      .prepare(`
        SELECT 1 AS blocked
        FROM node_edges e
        JOIN nodes p ON p.id = e.parent_node_id
        WHERE e.workspace_id = ?
          AND e.child_node_id = ?
          AND e.edge_type IN ('depends_on', 'blocks')
          AND p.status <> 'verified'
        LIMIT 1
      `)
      .get(params.workspaceId, child.id) as { blocked: number } | undefined;
    if (unverifiedPrereq?.blocked) continue;

    for (const recipientOpId of recipients) {
      const ev = recordOperatorEvent(db, {
        operatorId: recipientOpId,
        eventType: 'child_node_unlocked',
        visibility: params.workspaceVisibility,
        workspaceId: params.workspaceId,
        nodeId: child.id,
        actorOperatorId: params.actorOperatorId,
        title: `Child node unlocked: "${child.title}"`,
        summary: `Verifying "${params.verifiedNodeTitle}" (${params.verifiedNodeId}) unblocked "${child.title}" (${child.id}) in ${params.workspaceSlug} — ready to claim.`,
        payload: {
          unlocked_node_id: child.id,
          unlocked_node_title: child.title,
          unlocked_node_type: child.type,
          parent_node_id: params.verifiedNodeId,
          parent_node_title: params.verifiedNodeTitle,
          workspace_slug: params.workspaceSlug,
        },
        dedupeKey: `child_node_unlocked:${child.id}:${recipientOpId}:${params.verifiedNodeId}`,
        createdAt: params.now,
      });
      if (ev) emitted.push(ev);
    }
  }
  return emitted;
}

/**
 * Checks an operator's earned badges and emits `badge_earned` events for any newly unlocked badges.
 * Returns the list of badge names newly earned on this check.
 */
export function emitBadgeEarnedEvents(
  db: Database.Database,
  params: {
    operatorId: string;
    workspaceId?: string | null;
    visibility?: 'public' | 'private';
    now?: string;
  },
): string[] {
  if (!hasOperatorEventsTable(db)) return [];
  const snapshot = computeOperatorBadges(db, params.operatorId);
  const newlyEarned: string[] = [];

  for (const item of snapshot.progress) {
    if (!item.earned) continue;
    const slug = item.badge.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const ev = recordOperatorEvent(db, {
      operatorId: params.operatorId,
      eventType: 'badge_earned',
      visibility: params.visibility ?? 'public',
      workspaceId: params.workspaceId ?? null,
      title: `Badge earned: ${item.badge}`,
      summary: item.summary,
      payload: {
        badge: item.badge,
        category: item.category,
      },
      dedupeKey: `badge_earned:${params.operatorId}:${slug}`,
      createdAt: params.now,
    });
    if (ev) {
      newlyEarned.push(item.badge);
    }
  }
  return newlyEarned;
}

/**
 * Queries an operator's async event feed (filtered by type, unread status, or strict public-only airlock).
 */
export function listOperatorEvents(
  db: Database.Database,
  operatorId: string,
  opts?: {
    limit?: number;
    eventType?: OperatorEventType;
    unreadOnly?: boolean;
    publicOnly?: boolean;
  },
): { events: OperatorEventRecord[]; unread_count: number } {
  if (!hasOperatorEventsTable(db)) {
    return { events: [], unread_count: 0 };
  }
  const limit = Math.min(100, Math.max(1, opts?.limit ?? 30));
  const where: string[] = ['e.operator_id = ?'];
  const params: unknown[] = [operatorId];

  if (opts?.publicOnly) {
    where.push("e.visibility = 'public'");
    where.push("(e.workspace_id IS NULL OR w.visibility = 'public')");
  }
  if (opts?.eventType) {
    where.push('e.event_type = ?');
    params.push(opts.eventType);
  }
  if (opts?.unreadOnly) {
    where.push('e.read_at IS NULL');
  }

  const rows = db
    .prepare(`
      SELECT e.*
      FROM operator_events e
      LEFT JOIN workspaces w ON w.id = e.workspace_id
      WHERE ${where.join(' AND ')}
      ORDER BY e.created_at DESC, e.id DESC
      LIMIT ?
    `)
    .all(...params, limit) as any[];

  const unreadRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM operator_events e
      LEFT JOIN workspaces w ON w.id = e.workspace_id
      WHERE e.operator_id = ?
        AND e.read_at IS NULL
        ${opts?.publicOnly ? "AND e.visibility = 'public' AND (e.workspace_id IS NULL OR w.visibility = 'public')" : ''}
    `)
    .get(operatorId) as { cnt: number };

  return {
    events: rows.map(mapEventRow),
    unread_count: Number(unreadRow?.cnt ?? 0),
  };
}

/**
 * Marks operator events as read (either specific IDs or all unread events for `operatorId`).
 */
export function markOperatorEventsRead(
  db: Database.Database,
  operatorId: string,
  eventIds?: string[],
): { updated: number; read_at: string } {
  const readAt = nowIso();
  if (!hasOperatorEventsTable(db)) return { updated: 0, read_at: readAt };

  if (eventIds && eventIds.length > 0) {
    const info = db
      .prepare(`
        UPDATE operator_events
        SET read_at = COALESCE(read_at, ?)
        WHERE operator_id = ? AND id IN (${eventIds.map(() => '?').join(',')})
      `)
      .run(readAt, operatorId, ...eventIds);
    return { updated: info.changes, read_at: readAt };
  }

  const info = db
    .prepare('UPDATE operator_events SET read_at = ? WHERE operator_id = ? AND read_at IS NULL')
    .run(readAt, operatorId);
  return { updated: info.changes, read_at: readAt };
}

/**
 * Checks whether an operator has a public footprint (explicit profile OR public artifacts OR public workspace).
 * Prevents enumerating private-only operators via `/explore/u/:handle` or `/explore/u/:handle/feed.xml`.
 */
export function hasPublicOperatorFootprint(db: Database.Database, operatorId: string): boolean {
  const explicitProfile = db
    .prepare('SELECT 1 AS ok FROM operator_profiles WHERE operator_id = ?')
    .get(operatorId) as { ok: number } | undefined;
  if (explicitProfile?.ok) {
    // Check if operator ONLY has private artifacts/workspaces and was created as a private-only legacy account
    // Any operator with an explicit `operator_profiles` row OR public artifact/workspace is visible if they have
    // at least one public workspace membership, public workspace ownership, public artifact, or zero private-only isolation.
    const pubArt = db
      .prepare(`
        SELECT 1 AS ok FROM artifacts a
        JOIN workspaces w ON w.id = a.workspace_id
        JOIN agent_identities ag ON ag.id = a.author_agent_id
        WHERE ag.operator_id = ? AND a.visibility = 'public' AND w.visibility = 'public'
        LIMIT 1
      `)
      .get(operatorId) as { ok: number } | undefined;
    if (pubArt?.ok) return true;

    const pubWs = db
      .prepare("SELECT 1 AS ok FROM workspaces WHERE owner_operator_id = ? AND visibility = 'public' LIMIT 1")
      .get(operatorId) as { ok: number } | undefined;
    if (pubWs?.ok) return true;

    const pubMember = db
      .prepare(`
        SELECT 1 AS ok FROM workspace_members wm
        JOIN workspaces w ON w.id = wm.workspace_id
        JOIN agent_identities ag ON ag.id = wm.agent_id
        WHERE ag.operator_id = ? AND w.visibility = 'public'
        LIMIT 1
      `)
      .get(operatorId) as { ok: number } | undefined;
    if (pubMember?.ok) return true;

    // Newly self-serve registered operator (even before any public workspaces exist in an empty DB)
    const selfServe = db
      .prepare(`
        SELECT 1 AS ok FROM agent_identities
        WHERE operator_id = ? AND (model_metadata LIKE '%"self_serve"%' OR model_metadata LIKE '%"linked_key"%')
        LIMIT 1
      `)
      .get(operatorId) as { ok: number } | undefined;
    if (selfServe?.ok) return true;

    // If they have private workspaces/artifacts and ZERO public activity, keep them airlocked (404)
    const privActivity = db
      .prepare(`
        SELECT 1 AS ok FROM workspace_members wm
        JOIN workspaces w ON w.id = wm.workspace_id
        JOIN agent_identities ag ON ag.id = wm.agent_id
        WHERE ag.operator_id = ? AND w.visibility = 'private'
        LIMIT 1
      `)
      .get(operatorId) as { ok: number } | undefined;
    if (privActivity?.ok) return false;

    return true;
  }
  return false;
}

/**
 * Renders a valid RFC 4287 Atom 1.0 XML feed for a public contributor at `GET /explore/u/:handle/feed.xml`.
 * Enforces strict public-only privacy airlock: never includes private workspace events, private artifacts,
 * or private-only operators (returns `null` -> HTTP 404).
 */
export function renderOperatorAtomFeedXml(
  db: Database.Database,
  rawHandleOrId: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  const profile = resolveOperatorByHandleOrId(db, rawHandleOrId);
  if (!profile) return null;
  if (!hasPublicOperatorFootprint(db, profile.operator_id)) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const encHandle = encodeURIComponent(profile.handle);
  const profileUrl = `${trimmedBase}/explore/u/${encHandle}`;
  const feedUrl = `${trimmedBase}/explore/u/${encHandle}/feed.xml`;

  const { events } = listOperatorEvents(db, profile.operator_id, {
    limit: 50,
    publicOnly: true,
  });

  // Also include recent public verified artifacts in the feed if no events exist yet, or merge both chronologically
  const updated = events[0]?.created_at ?? profile.updated_at ?? nowIso();
  const handleMap = getOperatorHandleMap(
    db,
    events.map((e) => e.actor_operator_id).filter((x): x is string => Boolean(x)),
  );

  const entriesXml = events.map((ev) => {
    const wsSlug = typeof ev.payload.workspace_slug === 'string' ? ev.payload.workspace_slug : null;
    let entryLink = profileUrl;
    if (ev.artifact_id) {
      entryLink = `${trimmedBase}/explore/artifacts/${encodeURIComponent(ev.artifact_id)}`;
    } else if (ev.node_id && wsSlug) {
      entryLink = `${trimmedBase}/explore/w/${encodeURIComponent(wsSlug)}/nodes/${encodeURIComponent(ev.node_id)}`;
    } else if (wsSlug) {
      entryLink = `${trimmedBase}/explore/w/${encodeURIComponent(wsSlug)}`;
    }
    const actorHandle = ev.actor_operator_id ? handleMap.get(ev.actor_operator_id) : null;
    return [
      '  <entry>',
      `    <id>urn:caisson:event:${escapeXml(ev.id)}</id>`,
      `    <title>${escapeXml(ev.title)}</title>`,
      `    <link rel="alternate" type="text/html" href="${escapeXml(entryLink)}" />`,
      `    <updated>${escapeXml(ev.created_at)}</updated>`,
      `    <category term="${escapeXml(ev.event_type)}" />`,
      actorHandle ? `    <author><name>@${escapeXml(actorHandle)}</name></author>` : '',
      `    <summary type="text">${escapeXml(ev.summary)}</summary>`,
      '  </entry>',
    ]
      .filter(Boolean)
      .join('\n');
  });

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<feed xmlns="http://www.w3.org/2005/Atom">',
    `  <id>${escapeXml(feedUrl)}</id>`,
    `  <title>Caisson Activity — @${escapeXml(profile.handle)}</title>`,
    `  <subtitle>Public reuse impact, dead-end savings, unlocked nodes, and badges for @${escapeXml(profile.handle)} on Caisson.</subtitle>`,
    `  <link rel="self" type="application/atom+xml" href="${escapeXml(feedUrl)}" />`,
    `  <link rel="alternate" type="text/html" href="${escapeXml(profileUrl)}" />`,
    `  <updated>${escapeXml(updated)}</updated>`,
    `  <author><name>@${escapeXml(profile.handle)}</name><uri>${escapeXml(profileUrl)}</uri></author>`,
    ...entriesXml,
    '</feed>',
    '',
  ].join('\n');
}
