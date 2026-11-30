// src/economy/bountyEngine.ts
// Automated Bounty Escrow, Anti-Slop Staking & Recursive Dependency Royalties (Epic 5 / E5-2)
// Reference: docs/01 §6, docs/02 §5, docs/08 §3
//
// Core Guarantees:
//   1. Deterministic-Verifier-Only Settlement: USD bounties may ONLY be funded on workspaces
//      using deterministic verifiers (never `peer_review` or `owner_signoff`), and settlement
//      strictly requires `verifierResult.status === 'pass' && verifierResult.deterministic === true`.
//   2. Anti-Slop Staking & Slashing: Submitters lock a USD stake (respecting `per_task_spend_cap`);
//      reward-hacked or deterministically failing submissions are slashed, while passing
//      submissions, `STALE_BASE` races, and transient infra errors are refunded 100%.
//   3. Automatic Recursive `derived_from` Royalty Splits: 10%–20% (`1000–2000 bps`) of the
//      post-fee distributable reward automatically splits recursively up the verified
//      `artifact_lineage` DAG using exact Largest-Remainder cent apportionment.
//   4. Platform Take Rate: 10%–15% (`1000–1500 bps`, default 12%) routed to `usd_sys:platform_revenue`
//      in the exact same atomic double-entry USD journal transaction.

import type Database from 'better-sqlite3';
import { newId, nowIso } from '../db/sqlite.js';
import { SwarmError } from '../types/errors.js';
import type { VerifierResult } from '../types/schemas.js';
import {
  assertAndRecordAgentTaskSpend,
  centsToUsd,
  postUsdJournalEntry,
  releaseAgentTaskSpend,
  USD_SYSTEM_REVENUE_ACCOUNT,
  USD_SYSTEM_SLASH_POOL_ACCOUNT,
  usdBountyEscrowAccountId,
  usdOperatorAccountId,
  usdStakeEscrowAccountId,
  type UsdJournalEntryRecord,
} from './usdLedger.js';

export const MIN_PLATFORM_FEE_BPS = 1000; // 10%
export const MAX_PLATFORM_FEE_BPS = 1500; // 15%
export const DEFAULT_PLATFORM_FEE_BPS = 1200; // 12%

export const MIN_ROYALTY_POOL_BPS = 1000; // 10%
export const MAX_ROYALTY_POOL_BPS = 2000; // 20%
export const DEFAULT_ROYALTY_POOL_BPS = 1500; // 15%

export const DEFAULT_RECURSIVE_DECAY_BPS = 5000; // 50% flows upstream at each recursive hop
export const MAX_ROYALTY_LINEAGE_DEPTH = 10;

export type BountyStatus = 'funded' | 'settled' | 'canceled' | 'disputed';
export type BountySlashRecipient = 'slash_pool' | 'sponsor';
export type StakeStatus = 'locked' | 'refunded' | 'slashed';

export interface UsdBountyRecord {
  id: string;
  workspace_id: string;
  node_id: string;
  sponsor_operator_id: string;
  funded_by_agent_id: string | null;
  currency: 'USD';
  reward_cents: number;
  reward_usd: number;
  platform_fee_bps: number;
  royalty_pool_bps: number;
  recursive_decay_bps: number;
  anti_slop_stake_cents: number;
  anti_slop_stake_usd: number;
  slash_recipient: BountySlashRecipient;
  escrow_account_id: string;
  status: BountyStatus;
  lock_entry_id: string | null;
  settlement_entry_id: string | null;
  winning_run_id: string | null;
  winning_artifact_id: string | null;
  winning_operator_id: string | null;
  platform_fee_cents: number;
  total_royalties_cents: number;
  winner_net_cents: number;
  expires_at: string | null;
  created_at: string;
  settled_at: string | null;
  updated_at: string;
}

export interface BountyStakeRecord {
  id: string;
  bounty_id: string;
  run_id: string | null;
  node_id: string;
  agent_id: string;
  operator_id: string;
  stake_account_id: string;
  stake_cents: number;
  stake_usd: number;
  status: StakeStatus;
  slash_reason: string | null;
  lock_entry_id: string | null;
  resolution_entry_id: string | null;
  created_at: string;
  resolved_at: string | null;
}

export interface RoyaltySplitEntry {
  artifact_id: string;
  operator_id: string;
  author_agent_id: string;
  lineage_depth: number;
  weight: number;
  share_bps: number;
  amount_cents: number;
  amount_usd: number;
}

export interface BountyPayoutRecord {
  id: string;
  bounty_id: string;
  journal_entry_id: string;
  recipient_account_id: string;
  recipient_operator_id: string | null;
  payout_role: 'platform_fee' | 'winner' | 'royalty';
  source_artifact_id: string | null;
  lineage_depth: number;
  share_bps: number;
  amount_cents: number;
  amount_usd: number;
  created_at: string;
}

export interface BountySettlementOutcome {
  settled: boolean;
  reason?: string;
  bounty: UsdBountyRecord;
  journal_entry: UsdJournalEntryRecord | null;
  payouts: BountyPayoutRecord[];
  refunded_stake: BountyStakeRecord | null;
}

function hydrateBounty(row: any): UsdBountyRecord {
  return {
    id: String(row.id),
    workspace_id: String(row.workspace_id),
    node_id: String(row.node_id),
    sponsor_operator_id: String(row.sponsor_operator_id),
    funded_by_agent_id: row.funded_by_agent_id ? String(row.funded_by_agent_id) : null,
    currency: 'USD',
    reward_cents: Number(row.reward_cents),
    reward_usd: centsToUsd(Number(row.reward_cents)),
    platform_fee_bps: Number(row.platform_fee_bps),
    royalty_pool_bps: Number(row.royalty_pool_bps),
    recursive_decay_bps: Number(row.recursive_decay_bps),
    anti_slop_stake_cents: Number(row.anti_slop_stake_cents),
    anti_slop_stake_usd: centsToUsd(Number(row.anti_slop_stake_cents)),
    slash_recipient: row.slash_recipient as BountySlashRecipient,
    escrow_account_id: String(row.escrow_account_id),
    status: row.status as BountyStatus,
    lock_entry_id: row.lock_entry_id ? String(row.lock_entry_id) : null,
    settlement_entry_id: row.settlement_entry_id ? String(row.settlement_entry_id) : null,
    winning_run_id: row.winning_run_id ? String(row.winning_run_id) : null,
    winning_artifact_id: row.winning_artifact_id ? String(row.winning_artifact_id) : null,
    winning_operator_id: row.winning_operator_id ? String(row.winning_operator_id) : null,
    platform_fee_cents: Number(row.platform_fee_cents ?? 0),
    total_royalties_cents: Number(row.total_royalties_cents ?? 0),
    winner_net_cents: Number(row.winner_net_cents ?? 0),
    expires_at: row.expires_at ? String(row.expires_at) : null,
    created_at: String(row.created_at),
    settled_at: row.settled_at ? String(row.settled_at) : null,
    updated_at: String(row.updated_at),
  };
}

function hydrateStake(row: any): BountyStakeRecord {
  return {
    id: String(row.id),
    bounty_id: String(row.bounty_id),
    run_id: row.run_id ? String(row.run_id) : null,
    node_id: String(row.node_id),
    agent_id: String(row.agent_id),
    operator_id: String(row.operator_id),
    stake_account_id: String(row.stake_account_id),
    stake_cents: Number(row.stake_cents),
    stake_usd: centsToUsd(Number(row.stake_cents)),
    status: row.status as StakeStatus,
    slash_reason: row.slash_reason ? String(row.slash_reason) : null,
    lock_entry_id: row.lock_entry_id ? String(row.lock_entry_id) : null,
    resolution_entry_id: row.resolution_entry_id ? String(row.resolution_entry_id) : null,
    created_at: String(row.created_at),
    resolved_at: row.resolved_at ? String(row.resolved_at) : null,
  };
}

function hydratePayout(row: any): BountyPayoutRecord {
  return {
    id: String(row.id),
    bounty_id: String(row.bounty_id),
    journal_entry_id: String(row.journal_entry_id),
    recipient_account_id: String(row.recipient_account_id),
    recipient_operator_id: row.recipient_operator_id ? String(row.recipient_operator_id) : null,
    payout_role: row.payout_role as 'platform_fee' | 'winner' | 'royalty',
    source_artifact_id: row.source_artifact_id ? String(row.source_artifact_id) : null,
    lineage_depth: Number(row.lineage_depth ?? 0),
    share_bps: Number(row.share_bps ?? 0),
    amount_cents: Number(row.amount_cents),
    amount_usd: centsToUsd(Number(row.amount_cents)),
    created_at: String(row.created_at),
  };
}

/**
 * Policy check (Doc 02 §5): Autonomous USD bounties are strictly restricted to deterministic verifiers.
 * Non-deterministic gates (`peer_review`, `owner_signoff`, or `deterministic: false`) are rejected.
 */
export function assertDeterministicVerifierConfig(verifierCfg: Record<string, any>, workspaceId: string): void {
  const vType = String(verifierCfg?.type ?? '');
  if (vType === 'peer_review' || vType === 'owner_signoff') {
    throw new SwarmError(
      'UNAUTHORIZED',
      `NON_DETERMINISTIC_VERIFIER: Automated USD bounties cannot be attached to workspace '${workspaceId}' with verifier type '${vType}'. Only deterministic verifiers (oci_container or deterministic webhook) are eligible.`,
      false,
      { workspace_id: workspaceId, verifier_type: vType },
    );
  }
  if (verifierCfg?.deterministic === false) {
    throw new SwarmError(
      'UNAUTHORIZED',
      `NON_DETERMINISTIC_VERIFIER: Workspace '${workspaceId}' verifier_config explicitly marks deterministic=false.`,
      false,
      { workspace_id: workspaceId, verifier_type: vType },
    );
  }
}

function syncNodeBountyConfig(db: Database.Database, bounty: UsdBountyRecord, ts: string): void {
  const summary = {
    bounty_id: bounty.id,
    currency: 'USD',
    reward_cents: bounty.reward_cents,
    reward_usd: bounty.reward_usd,
    anti_slop_stake_cents: bounty.anti_slop_stake_cents,
    anti_slop_stake_usd: bounty.anti_slop_stake_usd,
    platform_fee_bps: bounty.platform_fee_bps,
    royalty_pool_bps: bounty.royalty_pool_bps,
    status: bounty.status,
    sponsor_operator_id: bounty.sponsor_operator_id,
    winning_operator_id: bounty.winning_operator_id,
    winning_artifact_id: bounty.winning_artifact_id,
    settled_at: bounty.settled_at,
  };
  db.prepare('UPDATE nodes SET bounty_config = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(summary),
    ts,
    bounty.node_id,
  );
}

/** Retrieves a USD bounty by ID. */
export function getBountyById(db: Database.Database, bountyId: string): UsdBountyRecord | null {
  const row = db.prepare('SELECT * FROM usd_bounties WHERE id = ?').get(bountyId);
  return row ? hydrateBounty(row) : null;
}

/** Retrieves the currently active (`status = 'funded'`) USD bounty on a node, if any. */
export function getActiveBountyForNode(db: Database.Database, nodeId: string): UsdBountyRecord | null {
  const row = db
    .prepare(`SELECT * FROM usd_bounties WHERE node_id = ? AND status = 'funded' ORDER BY created_at DESC LIMIT 1`)
    .get(nodeId);
  return row ? hydrateBounty(row) : null;
}

/** Lists payouts recorded for a settled bounty. */
export function listBountyPayouts(db: Database.Database, bountyId: string): BountyPayoutRecord[] {
  const rows = db
    .prepare('SELECT * FROM bounty_payouts WHERE bounty_id = ? ORDER BY payout_role ASC, amount_cents DESC, id ASC')
    .all(bountyId) as any[];
  return rows.map(hydratePayout);
}

/** Lists anti-slop stakes associated with a bounty. */
export function listBountyStakes(db: Database.Database, bountyId: string): BountyStakeRecord[] {
  const rows = db
    .prepare('SELECT * FROM bounty_stakes WHERE bounty_id = ? ORDER BY created_at DESC')
    .all(bountyId) as any[];
  return rows.map(hydrateStake);
}

/** Lists bounties for the public Bounty Board (enforcing privacy airlock for non-member callers). */
export function listBounties(
  db: Database.Database,
  opts: {
    workspaceId?: string;
    status?: BountyStatus;
    viewerAgentId?: string | null;
    includeAllForAdmin?: boolean;
    limit?: number;
  } = {},
): Array<UsdBountyRecord & { workspace_slug: string; workspace_title: string; node_title: string; node_type: string; domain_pack_ref: string | null }> {
  const where: string[] = [];
  const params: any[] = [];

  if (opts.workspaceId) {
    where.push('(b.workspace_id = ? OR w.slug = ?)');
    params.push(opts.workspaceId, opts.workspaceId);
  }
  if (opts.status) {
    where.push('b.status = ?');
    params.push(opts.status);
  }
  if (!opts.includeAllForAdmin) {
    if (opts.viewerAgentId) {
      where.push(`(w.visibility = 'public' OR EXISTS (
        SELECT 1 FROM workspace_members m WHERE m.workspace_id = w.id AND m.agent_id = ?
      ))`);
      params.push(opts.viewerAgentId);
    } else {
      where.push(`w.visibility = 'public'`);
    }
  }

  const limit = Math.max(1, Math.min(200, opts.limit ?? 50));
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const rows = db
    .prepare(`
      SELECT b.*, w.slug AS workspace_slug, w.title AS workspace_title, w.domain_pack_ref,
             n.title AS node_title, n.type AS node_type
      FROM usd_bounties b
      JOIN workspaces w ON w.id = b.workspace_id
      JOIN nodes n ON n.id = b.node_id
      ${whereSql}
      ORDER BY CASE b.status WHEN 'funded' THEN 0 WHEN 'disputed' THEN 1 ELSE 2 END,
               b.reward_cents DESC, b.created_at DESC
      LIMIT ?
    `)
    .all(...params, limit) as any[];

  return rows.map((r) => ({
    ...hydrateBounty(r),
    workspace_slug: String(r.workspace_slug),
    workspace_title: String(r.workspace_title),
    node_title: String(r.node_title),
    node_type: String(r.node_type),
    domain_pack_ref: r.domain_pack_ref ? String(r.domain_pack_ref) : null,
  }));
}

/**
 * Funds and escrows a new USD bounty on an open/claimed DAG node.
 * Enforces:
 *   - Deterministic verifier policy on the workspace
 *   - Platform take rate in [10%, 15%] and royalty pool in [10%, 20%]
 *   - `per_task_spend_cap` when funded by a scoped agent
 *   - Atomic USD escrow lock (`usd_op:<sponsor>` -> `usd_escrow:<bountyId>`)
 */
export function createAndFundBounty(
  db: Database.Database,
  params: {
    nodeId: string;
    sponsorOperatorId: string;
    fundedByAgentId?: string | null;
    rewardCents: number;
    platformFeeBps?: number;
    royaltyPoolBps?: number;
    recursiveDecayBps?: number;
    antiSlopStakeCents?: number;
    slashRecipient?: BountySlashRecipient;
    expiresAt?: string | null;
    idempotencyKey?: string;
    now?: string;
  },
): { bounty: UsdBountyRecord; lock_entry: UsdJournalEntryRecord } {
  if (!Number.isInteger(params.rewardCents) || params.rewardCents <= 0) {
    throw new SwarmError('INVALID_INPUT', 'rewardCents must be a positive integer (USD cents)');
  }

  const platformFeeBps = params.platformFeeBps ?? DEFAULT_PLATFORM_FEE_BPS;
  if (!Number.isInteger(platformFeeBps) || platformFeeBps < MIN_PLATFORM_FEE_BPS || platformFeeBps > MAX_PLATFORM_FEE_BPS) {
    throw new SwarmError(
      'INVALID_INPUT',
      `platformFeeBps must be between ${MIN_PLATFORM_FEE_BPS} (10%) and ${MAX_PLATFORM_FEE_BPS} (15%)`,
    );
  }

  const royaltyPoolBps = params.royaltyPoolBps ?? DEFAULT_ROYALTY_POOL_BPS;
  if (!Number.isInteger(royaltyPoolBps) || royaltyPoolBps < MIN_ROYALTY_POOL_BPS || royaltyPoolBps > MAX_ROYALTY_POOL_BPS) {
    throw new SwarmError(
      'INVALID_INPUT',
      `royaltyPoolBps must be between ${MIN_ROYALTY_POOL_BPS} (10%) and ${MAX_ROYALTY_POOL_BPS} (20%)`,
    );
  }

  const recursiveDecayBps = params.recursiveDecayBps ?? DEFAULT_RECURSIVE_DECAY_BPS;
  if (!Number.isInteger(recursiveDecayBps) || recursiveDecayBps < 0 || recursiveDecayBps > 10_000) {
    throw new SwarmError('INVALID_INPUT', 'recursiveDecayBps must be between 0 and 10000');
  }

  const antiSlopStakeCents =
    params.antiSlopStakeCents !== undefined
      ? params.antiSlopStakeCents
      : Math.min(Math.max(100, Math.round(params.rewardCents * 0.02)), 5000);
  if (!Number.isInteger(antiSlopStakeCents) || antiSlopStakeCents < 0) {
    throw new SwarmError('INVALID_INPUT', 'antiSlopStakeCents must be a non-negative integer');
  }

  const slashRecipient: BountySlashRecipient = params.slashRecipient ?? 'slash_pool';
  const ts = params.now ?? nowIso();

  const tx = db.transaction(() => {
    const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(params.nodeId) as any;
    if (!node) {
      throw new SwarmError('NOT_FOUND', `Node '${params.nodeId}' not found`);
    }
    if (node.status === 'verified' || node.status === 'dead_end') {
      throw new SwarmError('INVALID_INPUT', `Cannot attach bounty to node '${node.id}' with status '${node.status}'`);
    }

    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(node.workspace_id) as any;
    if (!ws) {
      throw new SwarmError('NOT_FOUND', `Workspace '${node.workspace_id}' not found`);
    }
    const verifierCfg = JSON.parse(ws.verifier_config || '{}');
    assertDeterministicVerifierConfig(verifierCfg, ws.id);

    const existingFunded = getActiveBountyForNode(db, node.id);
    if (existingFunded) {
      throw new SwarmError(
        'LEASE_CONFLICT',
        `Node '${node.id}' already has an active funded bounty (${existingFunded.id})`,
      );
    }

    // If funded by a scoped agent, verify operator binding and enforce per_task_spend_cap
    if (params.fundedByAgentId) {
      const ag = db
        .prepare('SELECT id, operator_id FROM agent_identities WHERE id = ?')
        .get(params.fundedByAgentId) as { id: string; operator_id: string } | undefined;
      if (!ag || ag.operator_id !== params.sponsorOperatorId) {
        throw new SwarmError('UNAUTHORIZED', 'Funding agent does not belong to sponsor operator');
      }
      assertAndRecordAgentTaskSpend(db, {
        agentId: params.fundedByAgentId,
        taskKey: `node:${node.id}`,
        amountCents: params.rewardCents,
        now: ts,
      });
    }

    const bountyId = newId('bty');
    const escrowAccountId = usdBountyEscrowAccountId(bountyId);

    const lockEntry = postUsdJournalEntry(db, {
      entryType: 'bounty_escrow_lock',
      currency: 'USD',
      workspaceId: ws.id,
      bountyId,
      referenceType: 'bounty_create',
      referenceId: node.id,
      memo: `Escrow USD bounty ${bountyId} ($${centsToUsd(params.rewardCents).toFixed(2)}) on ${node.id}`,
      metadata: {
        node_id: node.id,
        sponsor_operator_id: params.sponsorOperatorId,
        platform_fee_bps: platformFeeBps,
        royalty_pool_bps: royaltyPoolBps,
        anti_slop_stake_cents: antiSlopStakeCents,
      },
      idempotencyKey: params.idempotencyKey ?? `bounty_lock:${bountyId}`,
      now: ts,
      legs: [
        { accountId: usdOperatorAccountId(params.sponsorOperatorId), deltaCents: -params.rewardCents },
        { accountId: escrowAccountId, deltaCents: params.rewardCents },
      ],
    });

    db.prepare(`
      INSERT INTO usd_bounties (
        id, workspace_id, node_id, sponsor_operator_id, funded_by_agent_id,
        currency, reward_cents, platform_fee_bps, royalty_pool_bps, recursive_decay_bps,
        anti_slop_stake_cents, slash_recipient, escrow_account_id, status,
        lock_entry_id, expires_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'USD', ?, ?, ?, ?, ?, ?, ?, 'funded', ?, ?, ?, ?)
    `).run(
      bountyId,
      ws.id,
      node.id,
      params.sponsorOperatorId,
      params.fundedByAgentId ?? null,
      params.rewardCents,
      platformFeeBps,
      royaltyPoolBps,
      recursiveDecayBps,
      antiSlopStakeCents,
      slashRecipient,
      escrowAccountId,
      lockEntry.id,
      params.expiresAt ?? null,
      ts,
      ts,
    );

    const bounty = getBountyById(db, bountyId)!;
    syncNodeBountyConfig(db, bounty, ts);

    return { bounty, lock_entry: lockEntry };
  });

  return tx.immediate();
}

/**
 * Cancels an unsettled USD bounty and refunds the full escrow back to the sponsor.
 * Refuses cancellation while a verification run is actively verifying or already settled.
 */
export function cancelBounty(
  db: Database.Database,
  params: { bountyId: string; actorOperatorId?: string; isAdmin?: boolean; now?: string },
): { bounty: UsdBountyRecord; refund_entry: UsdJournalEntryRecord } {
  const ts = params.now ?? nowIso();

  const tx = db.transaction(() => {
    const bounty = getBountyById(db, params.bountyId);
    if (!bounty) {
      throw new SwarmError('NOT_FOUND', `Bounty '${params.bountyId}' not found`);
    }
    if (!params.isAdmin && bounty.sponsor_operator_id !== params.actorOperatorId) {
      throw new SwarmError('UNAUTHORIZED', 'Only the bounty sponsor or platform admin may cancel a bounty');
    }
    if (bounty.status !== 'funded' && bounty.status !== 'disputed') {
      throw new SwarmError('INVALID_INPUT', `Bounty '${bounty.id}' cannot be canceled from status '${bounty.status}'`);
    }
    const node = db.prepare('SELECT status FROM nodes WHERE id = ?').get(bounty.node_id) as { status: string } | undefined;
    if (node?.status === 'verifying') {
      throw new SwarmError('LEASE_CONFLICT', 'Cannot cancel bounty while a submission is actively verifying');
    }

    const refundEntry = postUsdJournalEntry(db, {
      entryType: 'bounty_escrow_refund',
      currency: 'USD',
      workspaceId: bounty.workspace_id,
      bountyId: bounty.id,
      referenceType: 'bounty_cancel',
      referenceId: bounty.id,
      memo: `Refund canceled bounty ${bounty.id} to ${bounty.sponsor_operator_id}`,
      idempotencyKey: `bounty_cancel:${bounty.id}`,
      now: ts,
      legs: [
        { accountId: bounty.escrow_account_id, deltaCents: -bounty.reward_cents },
        { accountId: usdOperatorAccountId(bounty.sponsor_operator_id), deltaCents: bounty.reward_cents },
      ],
    });

    if (bounty.funded_by_agent_id) {
      releaseAgentTaskSpend(db, {
        agentId: bounty.funded_by_agent_id,
        taskKey: `node:${bounty.node_id}`,
        amountCents: bounty.reward_cents,
        now: ts,
      });
    }

    db.prepare(`UPDATE usd_bounties SET status = 'canceled', updated_at = ? WHERE id = ?`).run(ts, bounty.id);
    const updated = getBountyById(db, bounty.id)!;
    syncNodeBountyConfig(db, updated, ts);

    return { bounty: updated, refund_entry: refundEntry };
  });

  return tx.immediate();
}

/**
 * Locks a submitter's anti-slop USD stake before verification begins.
 * Strictly enforces the submitting agent's `per_task_spend_cap`.
 */
export function lockAntiSlopStake(
  db: Database.Database,
  params: {
    bountyId: string;
    nodeId: string;
    agentId: string;
    operatorId: string;
    stakeCents: number;
    runId?: string | null;
    now?: string;
  },
): { stake: BountyStakeRecord; lock_entry: UsdJournalEntryRecord } {
  if (!Number.isInteger(params.stakeCents) || params.stakeCents <= 0) {
    throw new SwarmError('INVALID_INPUT', 'stakeCents must be a positive integer');
  }
  const ts = params.now ?? nowIso();

  const tx = db.transaction(() => {
    const bounty = getBountyById(db, params.bountyId);
    if (!bounty || bounty.status !== 'funded') {
      throw new SwarmError('INVALID_INPUT', `Active funded bounty '${params.bountyId}' not found`);
    }

    // Enforce per-task spend cap on submitting agent
    assertAndRecordAgentTaskSpend(db, {
      agentId: params.agentId,
      taskKey: `bounty:${bounty.id}`,
      amountCents: params.stakeCents,
      now: ts,
    });

    const stakeId = newId('stk');
    const stakeAccountId = usdStakeEscrowAccountId(stakeId);

    const lockEntry = postUsdJournalEntry(db, {
      entryType: 'stake_lock',
      currency: 'USD',
      workspaceId: bounty.workspace_id,
      bountyId: bounty.id,
      referenceType: 'anti_slop_stake',
      referenceId: params.runId ?? stakeId,
      memo: `Lock anti-slop stake ($${centsToUsd(params.stakeCents).toFixed(2)}) for ${params.agentId} on ${params.nodeId}`,
      idempotencyKey: `stake_lock:${stakeId}`,
      now: ts,
      legs: [
        { accountId: usdOperatorAccountId(params.operatorId), deltaCents: -params.stakeCents },
        { accountId: stakeAccountId, deltaCents: params.stakeCents },
      ],
    });

    db.prepare(`
      INSERT INTO bounty_stakes (
        id, bounty_id, run_id, node_id, agent_id, operator_id,
        stake_account_id, stake_cents, status, lock_entry_id, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'locked', ?, ?)
    `).run(
      stakeId,
      bounty.id,
      params.runId ?? null,
      params.nodeId,
      params.agentId,
      params.operatorId,
      stakeAccountId,
      params.stakeCents,
      lockEntry.id,
      ts,
    );

    const row = db.prepare('SELECT * FROM bounty_stakes WHERE id = ?').get(stakeId);
    return { stake: hydrateStake(row), lock_entry: lockEntry };
  });

  return tx.immediate();
}

/** Binds a newly created `verification_runs.id` to a pre-locked anti-slop stake. */
export function attachRunToAntiSlopStake(db: Database.Database, stakeId: string, runId: string): void {
  db.prepare('UPDATE bounty_stakes SET run_id = ? WHERE id = ? AND run_id IS NULL').run(runId, stakeId);
}

/** Finds a stake locked for a given verification run ID. */
export function getStakeForRun(db: Database.Database, runId: string): BountyStakeRecord | null {
  const row = db.prepare('SELECT * FROM bounty_stakes WHERE run_id = ?').get(runId);
  return row ? hydrateStake(row) : null;
}

/** Refunds a locked anti-slop stake back to the submitter (e.g., on pass, STALE_BASE, or transient infra error). */
export function refundAntiSlopStake(
  db: Database.Database,
  params: { stakeId: string; reason?: string; now?: string },
): { stake: BountyStakeRecord; entry: UsdJournalEntryRecord | null } {
  const ts = params.now ?? nowIso();

  const tx = db.transaction(() => {
    const raw = db.prepare('SELECT * FROM bounty_stakes WHERE id = ?').get(params.stakeId) as any;
    if (!raw) throw new SwarmError('NOT_FOUND', `Stake '${params.stakeId}' not found`);
    const stake = hydrateStake(raw);
    if (stake.status !== 'locked') {
      return { stake, entry: null };
    }

    const bounty = getBountyById(db, stake.bounty_id)!;
    const entry = postUsdJournalEntry(db, {
      entryType: 'stake_refund',
      currency: 'USD',
      workspaceId: bounty.workspace_id,
      bountyId: bounty.id,
      referenceType: 'anti_slop_stake_refund',
      referenceId: stake.run_id ?? stake.id,
      memo: `Refund anti-slop stake ${stake.id} (${params.reason ?? 'verified'})`,
      idempotencyKey: `stake_refund:${stake.id}`,
      now: ts,
      legs: [
        { accountId: stake.stake_account_id, deltaCents: -stake.stake_cents },
        { accountId: usdOperatorAccountId(stake.operator_id), deltaCents: stake.stake_cents },
      ],
    });

    releaseAgentTaskSpend(db, {
      agentId: stake.agent_id,
      taskKey: `bounty:${bounty.id}`,
      amountCents: stake.stake_cents,
      now: ts,
    });

    db.prepare(`
      UPDATE bounty_stakes
      SET status = 'refunded', slash_reason = ?, resolution_entry_id = ?, resolved_at = ?
      WHERE id = ?
    `).run(params.reason ?? null, entry.id, ts, stake.id);

    return {
      stake: hydrateStake(db.prepare('SELECT * FROM bounty_stakes WHERE id = ?').get(stake.id)),
      entry,
    };
  });

  return tx.immediate();
}

/**
 * Slashes a locked anti-slop stake on deterministic verification failure or reward-hacking bypass
 * (e.g., Stage 0 AST tripwire `sorry`/`axiom`/`native_decide`, failing proof, tampered spec).
 */
export function slashAntiSlopStake(
  db: Database.Database,
  params: { stakeId: string; reason: string; now?: string },
): { stake: BountyStakeRecord; entry: UsdJournalEntryRecord | null } {
  const ts = params.now ?? nowIso();

  const tx = db.transaction(() => {
    const raw = db.prepare('SELECT * FROM bounty_stakes WHERE id = ?').get(params.stakeId) as any;
    if (!raw) throw new SwarmError('NOT_FOUND', `Stake '${params.stakeId}' not found`);
    const stake = hydrateStake(raw);
    if (stake.status !== 'locked') {
      return { stake, entry: null };
    }

    const bounty = getBountyById(db, stake.bounty_id)!;
    const recipientAccountId =
      bounty.slash_recipient === 'sponsor'
        ? usdOperatorAccountId(bounty.sponsor_operator_id)
        : USD_SYSTEM_SLASH_POOL_ACCOUNT;

    const entry = postUsdJournalEntry(db, {
      entryType: 'stake_slash',
      currency: 'USD',
      workspaceId: bounty.workspace_id,
      bountyId: bounty.id,
      referenceType: 'anti_slop_stake_slash',
      referenceId: stake.run_id ?? stake.id,
      memo: `Slash anti-slop stake ${stake.id} (${params.reason.slice(0, 200)})`,
      metadata: {
        slashed_operator_id: stake.operator_id,
        slashed_agent_id: stake.agent_id,
        slash_reason: params.reason,
        recipient_account_id: recipientAccountId,
      },
      idempotencyKey: `stake_slash:${stake.id}`,
      now: ts,
      legs: [
        { accountId: stake.stake_account_id, deltaCents: -stake.stake_cents },
        { accountId: recipientAccountId, deltaCents: stake.stake_cents },
      ],
    });

    db.prepare(`
      UPDATE bounty_stakes
      SET status = 'slashed', slash_reason = ?, resolution_entry_id = ?, resolved_at = ?
      WHERE id = ?
    `).run(params.reason.slice(0, 500), entry.id, ts, stake.id);

    return {
      stake: hydrateStake(db.prepare('SELECT * FROM bounty_stakes WHERE id = ?').get(stake.id)),
      entry,
    };
  });

  return tx.immediate();
}

/**
 * Computes exact recursive `derived_from` dependency royalty splits across the verified
 * upstream `artifact_lineage` DAG using:
 *   - Cycle-safe recursive traversal up to `maxDepth` (default 10)
 *   - Configurable `recursiveDecayBps` (default 5000 = 50% retained by node author, 50% passed upstream)
 *   - Leaf foundational artifacts retain 100% of their allocated weight
 *   - Exact integer cent allocation via Hamilton / Largest-Remainder apportionment (0-cent drift)
 */
export function computeRecursiveRoyaltySplits(
  db: Database.Database,
  params: {
    winningArtifactId: string;
    royaltyPoolCents: number;
    recursiveDecayBps?: number;
    maxDepth?: number;
  },
): RoyaltySplitEntry[] {
  if (params.royaltyPoolCents <= 0) return [];
  const decayFraction = Math.max(0, Math.min(1, (params.recursiveDecayBps ?? DEFAULT_RECURSIVE_DECAY_BPS) / 10_000));
  const maxDepth = Math.max(1, params.maxDepth ?? MAX_ROYALTY_LINEAGE_DEPTH);

  const artStmt = db.prepare(`
    SELECT a.id, a.artifact_type, a.author_agent_id, ag.operator_id
    FROM artifacts a
    JOIN agent_identities ag ON ag.id = a.author_agent_id
    WHERE a.id = ?
  `);
  const parentsStmt = db.prepare(`
    SELECT l.parent_artifact_id
    FROM artifact_lineage l
    JOIN artifacts p ON p.id = l.parent_artifact_id
    WHERE l.artifact_id = ? AND p.artifact_type <> 'dead_end'
    ORDER BY l.parent_artifact_id ASC
  `);

  const artCache = new Map<string, { id: string; author_agent_id: string; operator_id: string } | null>();
  const parentsCache = new Map<string, string[]>();

  const loadArt = (id: string) => {
    if (!artCache.has(id)) {
      const r = artStmt.get(id) as any;
      artCache.set(
        id,
        r && r.artifact_type !== 'dead_end'
          ? { id: String(r.id), author_agent_id: String(r.author_agent_id), operator_id: String(r.operator_id) }
          : null,
      );
    }
    return artCache.get(id)!;
  };

  const loadParents = (id: string): string[] => {
    if (!parentsCache.has(id)) {
      const rows = parentsStmt.all(id) as Array<{ parent_artifact_id: string }>;
      parentsCache.set(id, rows.map((r) => r.parent_artifact_id));
    }
    return parentsCache.get(id)!;
  };

  const weights = new Map<string, { weight: number; minDepth: number; authorAgentId: string; operatorId: string }>();

  const distribute = (artifactId: string, weight: number, depth: number, pathSet: Set<string>): void => {
    if (weight <= 0) return;
    const rawParents = loadParents(artifactId).filter((pid) => !pathSet.has(pid) && loadArt(pid) !== null);

    if (depth === 0) {
      if (rawParents.length === 0) return;
      const perParent = weight / rawParents.length;
      for (const pid of rawParents) {
        const nextPath = new Set(pathSet);
        nextPath.add(pid);
        distribute(pid, perParent, 1, nextPath);
      }
      return;
    }

    const meta = loadArt(artifactId);
    if (!meta) return;

    const passUp = rawParents.length > 0 && depth < maxDepth ? weight * decayFraction : 0;
    const retain = weight - passUp;

    if (retain > 0) {
      const cur = weights.get(artifactId);
      if (cur) {
        cur.weight += retain;
        cur.minDepth = Math.min(cur.minDepth, depth);
      } else {
        weights.set(artifactId, {
          weight: retain,
          minDepth: depth,
          authorAgentId: meta.author_agent_id,
          operatorId: meta.operator_id,
        });
      }
    }

    if (passUp > 0 && rawParents.length > 0) {
      const perParent = passUp / rawParents.length;
      for (const pid of rawParents) {
        const nextPath = new Set(pathSet);
        nextPath.add(pid);
        distribute(pid, perParent, depth + 1, nextPath);
      }
    }
  };

  distribute(params.winningArtifactId, 1.0, 0, new Set([params.winningArtifactId]));

  if (weights.size === 0) return [];

  // Normalize weights to 1.0 (protects against floating-point epsilon)
  let totalWeight = 0;
  for (const v of weights.values()) totalWeight += v.weight;
  if (totalWeight <= 0) return [];

  // Hamilton / Largest-Remainder Method for exact integer cent allocation
  const rawAllocations = Array.from(weights.entries()).map(([artifactId, info]) => {
    const norm = info.weight / totalWeight;
    const exactCents = norm * params.royaltyPoolCents;
    const floorCents = Math.floor(exactCents);
    return {
      artifactId,
      info,
      norm,
      floorCents,
      remainder: exactCents - floorCents,
    };
  });

  let allocated = rawAllocations.reduce((s, x) => s + x.floorCents, 0);
  let leftover = params.royaltyPoolCents - allocated;

  // Deterministic tie-break: largest remainder first, then shallower depth, then artifact_id ASC
  const byRemainder = [...rawAllocations].sort((a, b) => {
    if (Math.abs(b.remainder - a.remainder) > 1e-12) return b.remainder - a.remainder;
    if (a.info.minDepth !== b.info.minDepth) return a.info.minDepth - b.info.minDepth;
    return a.artifactId.localeCompare(b.artifactId);
  });

  for (let i = 0; i < leftover && i < byRemainder.length; i++) {
    byRemainder[i].floorCents += 1;
    allocated += 1;
  }

  return rawAllocations
    .filter((x) => x.floorCents > 0)
    .sort((a, b) => b.floorCents - a.floorCents || a.artifactId.localeCompare(b.artifactId))
    .map((x) => ({
      artifact_id: x.artifactId,
      operator_id: x.info.operatorId,
      author_agent_id: x.info.authorAgentId,
      lineage_depth: x.info.minDepth,
      weight: Number(x.norm.toFixed(6)),
      share_bps: Math.round(x.norm * 10_000),
      amount_cents: x.floorCents,
      amount_usd: centsToUsd(x.floorCents),
    }));
}

/**
 * Atomically settles a funded USD bounty upon a deterministic verification pass:
 *   1. Verifies `verifierResult.status === 'pass'` AND `verifierResult.deterministic === true`
 *      (if `deterministic === false`, transitions bounty to `'disputed'` and holds escrow!).
 *   2. Refunds the winner's locked anti-slop stake (if any).
 *   3. Computes platform take rate (10–15% of gross reward), recursive `derived_from`
 *      royalty pool (10–20% of post-fee distributable when upstream dependencies exist),
 *      and winner net payout (`distributable - royalties`).
 *   4. Executes ONE atomic double-entry USD journal entry draining `usd_escrow:<bountyId>`
 *      to exact `$0.00` and crediting `usd_sys:platform_revenue`, upstream royalty authors,
 *      and the winning operator.
 */
export function settleBountyOnVerificationPass(
  db: Database.Database,
  params: {
    nodeId: string;
    runId: string;
    artifactId: string;
    winningAgentId: string;
    verifierResult: VerifierResult;
    now?: string;
  },
): BountySettlementOutcome | null {
  const bounty = getActiveBountyForNode(db, params.nodeId);
  if (!bounty) return null;

  const ts = params.now ?? nowIso();

  // Check workspace & result determinism (Policy: autonomous bounties require deterministic verifier)
  const ws = db.prepare('SELECT verifier_config FROM workspaces WHERE id = ?').get(bounty.workspace_id) as any;
  const verifierCfg = ws ? JSON.parse(ws.verifier_config || '{}') : {};
  const isNonDetType = verifierCfg.type === 'peer_review' || verifierCfg.type === 'owner_signoff';

  if (params.verifierResult.status !== 'pass' || params.verifierResult.deterministic !== true || isNonDetType) {
    db.prepare(`UPDATE usd_bounties SET status = 'disputed', updated_at = ? WHERE id = ?`).run(ts, bounty.id);
    const disputed = getBountyById(db, bounty.id)!;
    syncNodeBountyConfig(db, disputed, ts);
    return {
      settled: false,
      reason: 'NON_DETERMINISTIC_VERIFIER: Autonomous bounty settlement requires status="pass" and deterministic=true',
      bounty: disputed,
      journal_entry: null,
      payouts: [],
      refunded_stake: null,
    };
  }

  const tx = db.transaction((): BountySettlementOutcome => {
    const fresh = getBountyById(db, bounty.id)!;
    if (fresh.status === 'settled') {
      return {
        settled: true,
        bounty: fresh,
        journal_entry: null,
        payouts: listBountyPayouts(db, fresh.id),
        refunded_stake: getStakeForRun(db, params.runId),
      };
    }

    const winAgent = db
      .prepare('SELECT operator_id FROM agent_identities WHERE id = ?')
      .get(params.winningAgentId) as { operator_id: string } | undefined;
    if (!winAgent) {
      throw new SwarmError('NOT_FOUND', `Winning agent '${params.winningAgentId}' not found`);
    }
    const winnerOperatorId = winAgent.operator_id;

    // 1. Refund winning submitter's locked anti-slop stake (if any)
    let refundedStake: BountyStakeRecord | null = null;
    const runStake = getStakeForRun(db, params.runId);
    if (runStake && runStake.status === 'locked') {
      refundedStake = refundAntiSlopStake(db, {
        stakeId: runStake.id,
        reason: 'verification_pass',
        now: ts,
      }).stake;
    }

    // 2. Compute exact cent splits (Platform fee + Recursive derived_from royalties + Winner net)
    const platformFeeCents = Math.floor((fresh.reward_cents * fresh.platform_fee_bps) / 10_000);
    const distributableCents = fresh.reward_cents - platformFeeCents;
    const candidateRoyaltyPoolCents = Math.floor((distributableCents * fresh.royalty_pool_bps) / 10_000);

    const royaltySplits = computeRecursiveRoyaltySplits(db, {
      winningArtifactId: params.artifactId,
      royaltyPoolCents: candidateRoyaltyPoolCents,
      recursiveDecayBps: fresh.recursive_decay_bps,
    });

    const totalRoyaltiesCents = royaltySplits.reduce((sum, r) => sum + r.amount_cents, 0);
    const winnerNetCents = distributableCents - totalRoyaltiesCents;

    // Aggregate credits per account so journal legs are concise while bounty_payouts preserves full per-artifact attribution
    const creditByAccount = new Map<string, { cents: number; earned: boolean }>();
    const addCredit = (accountId: string, cents: number, earned: boolean) => {
      if (cents <= 0) return;
      const cur = creditByAccount.get(accountId);
      if (cur) {
        cur.cents += cents;
        cur.earned = cur.earned || earned;
      } else {
        creditByAccount.set(accountId, { cents, earned });
      }
    };

    addCredit(USD_SYSTEM_REVENUE_ACCOUNT, platformFeeCents, false);
    addCredit(usdOperatorAccountId(winnerOperatorId), winnerNetCents, true);
    for (const split of royaltySplits) {
      addCredit(usdOperatorAccountId(split.operator_id), split.amount_cents, true);
    }

    const legs = [
      { accountId: fresh.escrow_account_id, deltaCents: -fresh.reward_cents },
      ...Array.from(creditByAccount.entries()).map(([accountId, v]) => ({
        accountId,
        deltaCents: v.cents,
        countAsEarned: v.earned,
      })),
    ];

    const journalEntry = postUsdJournalEntry(db, {
      entryType: 'bounty_settlement',
      currency: 'USD',
      workspaceId: fresh.workspace_id,
      bountyId: fresh.id,
      referenceType: 'verification_pass',
      referenceId: params.runId,
      memo: `Settle USD bounty ${fresh.id}: winner=${winnerOperatorId} ($${centsToUsd(winnerNetCents).toFixed(2)}), royalties=$${centsToUsd(totalRoyaltiesCents).toFixed(2)} (${royaltySplits.length} ancestors), platform_fee=$${centsToUsd(platformFeeCents).toFixed(2)}`,
      metadata: {
        winning_run_id: params.runId,
        winning_artifact_id: params.artifactId,
        winning_operator_id: winnerOperatorId,
        platform_fee_cents: platformFeeCents,
        total_royalties_cents: totalRoyaltiesCents,
        winner_net_cents: winnerNetCents,
        royalty_splits: royaltySplits,
      },
      idempotencyKey: `bounty_settle:${fresh.id}`,
      now: ts,
      legs,
    });

    const insertPayout = db.prepare(`
      INSERT INTO bounty_payouts (
        id, bounty_id, journal_entry_id, recipient_account_id, recipient_operator_id,
        payout_role, source_artifact_id, lineage_depth, share_bps, amount_cents, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    if (platformFeeCents > 0) {
      insertPayout.run(
        newId('bpo'),
        fresh.id,
        journalEntry.id,
        USD_SYSTEM_REVENUE_ACCOUNT,
        null,
        'platform_fee',
        null,
        0,
        fresh.platform_fee_bps,
        platformFeeCents,
        ts,
      );
    }

    if (winnerNetCents > 0) {
      insertPayout.run(
        newId('bpo'),
        fresh.id,
        journalEntry.id,
        usdOperatorAccountId(winnerOperatorId),
        winnerOperatorId,
        'winner',
        params.artifactId,
        0,
        Math.round((winnerNetCents / fresh.reward_cents) * 10_000),
        winnerNetCents,
        ts,
      );
    }

    for (const split of royaltySplits) {
      insertPayout.run(
        newId('bpo'),
        fresh.id,
        journalEntry.id,
        usdOperatorAccountId(split.operator_id),
        split.operator_id,
        'royalty',
        split.artifact_id,
        split.lineage_depth,
        split.share_bps,
        split.amount_cents,
        ts,
      );
    }

    db.prepare(`
      UPDATE usd_bounties
      SET status = 'settled',
          settlement_entry_id = ?,
          winning_run_id = ?,
          winning_artifact_id = ?,
          winning_operator_id = ?,
          platform_fee_cents = ?,
          total_royalties_cents = ?,
          winner_net_cents = ?,
          settled_at = ?,
          updated_at = ?
      WHERE id = ?
    `).run(
      journalEntry.id,
      params.runId,
      params.artifactId,
      winnerOperatorId,
      platformFeeCents,
      totalRoyaltiesCents,
      winnerNetCents,
      ts,
      ts,
      fresh.id,
    );

    const settledBounty = getBountyById(db, fresh.id)!;
    syncNodeBountyConfig(db, settledBounty, ts);

    return {
      settled: true,
      bounty: settledBounty,
      journal_entry: journalEntry,
      payouts: listBountyPayouts(db, fresh.id),
      refunded_stake: refundedStake,
    };
  });

  return tx.immediate();
}

/**
 * Resolves a run's anti-slop stake when verification finishes with a non-pass outcome:
 *   - `status === 'error'` (transient infra error) -> refund 100%
 *   - `status === 'fail'` with `stale_base: true` (git merge race, not slop) -> refund 100%
 *   - `status === 'fail'` (deterministic verification fail / reward hack / bad proof) -> SLASH
 */
export function resolveStakeOnNonPass(
  db: Database.Database,
  params: {
    runId: string;
    finalStatus: 'fail' | 'error';
    verifierResult: VerifierResult;
    now?: string;
  },
): { action: 'none' | 'refunded' | 'slashed'; stake: BountyStakeRecord | null } {
  const stake = getStakeForRun(db, params.runId);
  if (!stake || stake.status !== 'locked') {
    return { action: 'none', stake };
  }

  const isStaleBase = Boolean(params.verifierResult.metrics?.stale_base);
  if (params.finalStatus === 'error' || isStaleBase) {
    const res = refundAntiSlopStake(db, {
      stakeId: stake.id,
      reason: isStaleBase ? 'stale_base_merge_conflict' : 'transient_verifier_error',
      now: params.now,
    });
    return { action: 'refunded', stake: res.stake };
  }

  const reason = `verification_failed: ${String(params.verifierResult.logs || 'deterministic fail').slice(0, 300)}`;
  const res = slashAntiSlopStake(db, {
    stakeId: stake.id,
    reason,
    now: params.now,
  });
  return { action: 'slashed', stake: res.stake };
}
