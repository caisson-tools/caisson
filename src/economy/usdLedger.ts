// src/economy/usdLedger.ts
// Dual-Ledger Firewall & Prepaid USD Credit Ledger (Epic 5 / E5-1)
// Reference: docs/01 §6, docs/08 §2–§3
//
// Core Invariants:
//   1. Completely separate double-entry ledger (`usd_accounts`, `usd_journal_entries`,
//      `usd_ledger_lines`) from Swarm Credits (`sc_*`). Every journal entry has >= 2 legs
//      whose `delta_cents` sum to strictly 0.
//   2. Hard DB + Code Dual-Ledger Firewall: currency is permanently locked to `'USD'`,
//      account IDs must start with `'usd_'`, and any attempt to convert SC <-> USD is
//      permanently rejected.
//   3. Balances are strictly human-funded (Stripe Checkout prepaid top-up, sponsor grants,
//      wire transfers) or earned via deterministic verified bounties/royalties.
//   4. Operator and escrow accounts can never go negative (overdraft protection).
//   5. Scoped agent spend-cap enforcement (`agent_identities.per_task_spend_cap` in cents)
//      with per-task cumulative tracking (`usd_agent_task_spend`) prevents split-spend bypasses.

import type Database from 'better-sqlite3';
import { newId, nowIso } from '../db/sqlite.js';
import { SwarmError } from '../types/errors.js';

/** Integer cent scale: 1 USD = 100 cents (exact integer arithmetic, zero float drift). */
export const USD_CENTS_PER_DOLLAR = 100;

/** Default human funding bounds: $1.00 min, $1,000,000.00 max per deposit. */
export const MIN_USD_DEPOSIT_CENTS = 100;
export const MAX_USD_DEPOSIT_CENTS = 100_000_000;

export const USD_SYSTEM_FUNDING_ACCOUNT = 'usd_sys:stripe_funding';
export const USD_SYSTEM_REVENUE_ACCOUNT = 'usd_sys:platform_revenue';
export const USD_SYSTEM_SLASH_POOL_ACCOUNT = 'usd_sys:slash_pool';
export const USD_SYSTEM_PAYOUT_ACCOUNT = 'usd_sys:payout_clearing';

export type UsdAccountType =
  | 'operator'
  | 'bounty_escrow'
  | 'stake_escrow'
  | 'system_funding'
  | 'system_revenue'
  | 'system_slash_pool'
  | 'system_payout';

export type UsdEntryType =
  | 'stripe_deposit'
  | 'sponsor_funding'
  | 'bounty_escrow_lock'
  | 'bounty_escrow_refund'
  | 'bounty_settlement'
  | 'stake_lock'
  | 'stake_refund'
  | 'stake_slash'
  | 'payout_withdrawal';

export type UsdFundingSource = 'stripe_checkout' | 'sponsor_grant' | 'wire_transfer';

export type UsdPayoutStatus = 'pending' | 'processing' | 'paid' | 'failed';

export interface UsdPayoutRequestRecord {
  id: string;
  operator_id: string;
  amount_cents: number;
  amount_usd: number;
  payout_method: string;
  payout_destination: string;
  status: UsdPayoutStatus;
  ledger_tx_id: string | null;
  notes: string | null;
  created_at: string;
  updated_at: string;
  processed_at: string | null;
}

export interface UsdAccountRecord {
  account_id: string;
  account_type: UsdAccountType;
  operator_id: string | null;
  currency: 'USD';
  balance_cents: number;
  balance_usd: number;
  lifetime_funded_cents: number;
  lifetime_earned_cents: number;
  created_at: string;
  updated_at: string;
}

export interface UsdLedgerLegInput {
  accountId: string;
  deltaCents: number;
  /** Optional accounting flags for operator lifetime totals. */
  countAsFunded?: boolean;
  countAsEarned?: boolean;
}

export interface UsdLedgerLineRecord {
  id: string;
  entry_id: string;
  account_id: string;
  delta_cents: number;
  delta_usd: number;
  balance_after_cents: number;
  balance_after_usd: number;
  created_at: string;
}

export interface UsdJournalEntryRecord {
  id: string;
  idempotency_key: string | null;
  entry_type: UsdEntryType;
  currency: 'USD';
  workspace_id: string | null;
  bounty_id: string | null;
  reference_type: string | null;
  reference_id: string | null;
  memo: string;
  metadata: Record<string, unknown>;
  created_at: string;
  lines: UsdLedgerLineRecord[];
}

export interface UsdLedgerIntegrityReport {
  ok: boolean;
  currency: 'USD';
  firewall_intact: boolean;
  total_accounts: number;
  total_entries: number;
  total_lines: number;
  trial_balance_cents: number;
  total_funded_cents: number;
  total_funded_usd: number;
  operator_balances_cents: number;
  operator_balances_usd: number;
  escrowed_bounties_cents: number;
  escrowed_bounties_usd: number;
  locked_stakes_cents: number;
  locked_stakes_usd: number;
  platform_revenue_cents: number;
  platform_revenue_usd: number;
  slash_pool_cents: number;
  slash_pool_usd: number;
  payout_clearing_cents: number;
  payout_clearing_usd: number;
  violations: string[];
}

export interface AgentSpendCapStatus {
  agent_id: string;
  operator_id: string;
  per_task_spend_cap_cents: number;
  per_task_spend_cap_usd: number;
  task_key?: string;
  task_spent_cents?: number;
  task_remaining_cents?: number;
}

/** Converts a decimal USD dollar amount to exact integer cents (`1 USD = 100 cents`). */
export function usdToCents(usd: number): number {
  if (!Number.isFinite(usd)) {
    throw new SwarmError('INVALID_INPUT', `Invalid USD amount: ${usd}`);
  }
  return Math.round(usd * USD_CENTS_PER_DOLLAR);
}

/** Converts integer cents to a decimal USD amount (2 decimal places). */
export function centsToUsd(cents: number): number {
  return Math.round(cents) / USD_CENTS_PER_DOLLAR;
}

/** Canonical USD account ID for a human operator. */
export function usdOperatorAccountId(operatorId: string): string {
  const clean = operatorId.trim();
  if (!clean) {
    throw new SwarmError('INVALID_INPUT', 'operatorId must be non-empty');
  }
  if (clean.startsWith('op:') || clean.startsWith('sys:') || clean.startsWith('escrow:')) {
    throw new SwarmError(
      'UNAUTHORIZED',
      `DUAL_LEDGER_FIREWALL: Swarm Credit account '${clean}' cannot be used in the USD ledger`,
    );
  }
  return clean.startsWith('usd_op:') ? clean : `usd_op:${clean}`;
}

/** Canonical USD account ID for a bounty escrow hold. */
export function usdBountyEscrowAccountId(bountyId: string): string {
  const clean = bountyId.trim();
  if (!clean) {
    throw new SwarmError('INVALID_INPUT', 'bountyId must be non-empty');
  }
  return clean.startsWith('usd_escrow:') ? clean : `usd_escrow:${clean}`;
}

/** Canonical USD account ID for an anti-slop submission stake hold. */
export function usdStakeEscrowAccountId(stakeId: string): string {
  const clean = stakeId.trim();
  if (!clean) {
    throw new SwarmError('INVALID_INPUT', 'stakeId must be non-empty');
  }
  return clean.startsWith('usd_stake:') ? clean : `usd_stake:${clean}`;
}

/**
 * Dual-Ledger Firewall guard (USD side): permanently blocks any non-USD currency,
 * Swarm Credit account prefix, or SC↔USD conversion reference.
 */
export function assertUsdLedgerFirewall(
  currency?: string,
  accountId?: string,
  referenceType?: string | null,
  actionDescription?: string,
): void {
  if (currency !== undefined && currency !== 'USD') {
    throw new SwarmError(
      'UNAUTHORIZED',
      `DUAL_LEDGER_FIREWALL: Prepaid USD ledger only accepts currency 'USD' (rejected '${currency}'${actionDescription ? ` for ${actionDescription}` : ''}). Swarm Credits (SC) and USD are permanently non-convertible.`,
    );
  }
  if (accountId !== undefined && !accountId.startsWith('usd_')) {
    throw new SwarmError(
      'UNAUTHORIZED',
      `DUAL_LEDGER_FIREWALL: Account '${accountId}' violates USD account namespace ('usd_*' required; SC accounts are strictly isolated).`,
    );
  }
  if (referenceType) {
    const lower = referenceType.toLowerCase();
    if (lower.includes('swarm_credit') || lower.includes('sc_convert') || lower === 'sc') {
      throw new SwarmError(
        'UNAUTHORIZED',
        `DUAL_LEDGER_FIREWALL: Reference '${referenceType}' attempted prohibited SC<->USD conversion.`,
      );
    }
  }
}

/** Explicitly rejects any attempt to convert USD Prepaid Credits into Swarm Credits (or vice versa). */
export function rejectScToUsdConversion(): never {
  throw new SwarmError(
    'UNAUTHORIZED',
    'DUAL_LEDGER_FIREWALL: Swarm Credits (SC) and Prepaid USD Credits are permanently non-convertible in both directions.',
  );
}

function hydrateUsdAccount(row: any): UsdAccountRecord {
  const balanceCents = Number(row.balance_cents);
  return {
    account_id: String(row.account_id),
    account_type: row.account_type as UsdAccountType,
    operator_id: row.operator_id ? String(row.operator_id) : null,
    currency: 'USD',
    balance_cents: balanceCents,
    balance_usd: centsToUsd(balanceCents),
    lifetime_funded_cents: Number(row.lifetime_funded_cents ?? 0),
    lifetime_earned_cents: Number(row.lifetime_earned_cents ?? 0),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

/** Ensures all four USD system contra accounts exist idempotently. */
export function ensureUsdSystemAccounts(db: Database.Database, now = nowIso()): void {
  const stmt = db.prepare(`
    INSERT OR IGNORE INTO usd_accounts
      (account_id, account_type, operator_id, currency, balance_cents, created_at, updated_at)
    VALUES (?, ?, NULL, 'USD', 0, ?, ?)
  `);
  stmt.run(USD_SYSTEM_FUNDING_ACCOUNT, 'system_funding', now, now);
  stmt.run(USD_SYSTEM_REVENUE_ACCOUNT, 'system_revenue', now, now);
  stmt.run(USD_SYSTEM_SLASH_POOL_ACCOUNT, 'system_slash_pool', now, now);
  stmt.run(USD_SYSTEM_PAYOUT_ACCOUNT, 'system_payout', now, now);
}

/** Idempotently creates or retrieves an operator's Prepaid USD account. */
export function ensureUsdOperatorAccount(
  db: Database.Database,
  operatorId: string,
  opts: { now?: string } = {},
): UsdAccountRecord {
  const cleanOp = operatorId.startsWith('usd_op:') ? operatorId.slice(7) : operatorId.trim();
  const accountId = usdOperatorAccountId(cleanOp);
  const ts = opts.now ?? nowIso();

  db.prepare(`
    INSERT OR IGNORE INTO usd_accounts
      (account_id, account_type, operator_id, currency, balance_cents, created_at, updated_at)
    VALUES (?, 'operator', ?, 'USD', 0, ?, ?)
  `).run(accountId, cleanOp, ts, ts);

  const row = db.prepare('SELECT * FROM usd_accounts WHERE account_id = ?').get(accountId);
  return hydrateUsdAccount(row);
}

/** Idempotently creates or retrieves a bounty escrow USD account. */
export function ensureUsdBountyEscrowAccount(
  db: Database.Database,
  bountyId: string,
  opts: { now?: string } = {},
): UsdAccountRecord {
  const accountId = usdBountyEscrowAccountId(bountyId);
  const ts = opts.now ?? nowIso();

  db.prepare(`
    INSERT OR IGNORE INTO usd_accounts
      (account_id, account_type, operator_id, currency, balance_cents, created_at, updated_at)
    VALUES (?, 'bounty_escrow', NULL, 'USD', 0, ?, ?)
  `).run(accountId, ts, ts);

  const row = db.prepare('SELECT * FROM usd_accounts WHERE account_id = ?').get(accountId);
  return hydrateUsdAccount(row);
}

/** Idempotently creates or retrieves an anti-slop stake escrow USD account. */
export function ensureUsdStakeEscrowAccount(
  db: Database.Database,
  stakeId: string,
  opts: { now?: string } = {},
): UsdAccountRecord {
  const accountId = usdStakeEscrowAccountId(stakeId);
  const ts = opts.now ?? nowIso();

  db.prepare(`
    INSERT OR IGNORE INTO usd_accounts
      (account_id, account_type, operator_id, currency, balance_cents, created_at, updated_at)
    VALUES (?, 'stake_escrow', NULL, 'USD', 0, ?, ?)
  `).run(accountId, ts, ts);

  const row = db.prepare('SELECT * FROM usd_accounts WHERE account_id = ?').get(accountId);
  return hydrateUsdAccount(row);
}

/** Returns an operator's Prepaid USD account (materializing a read-only zero view if not yet created). */
export function getUsdOperatorAccount(db: Database.Database, operatorId: string): UsdAccountRecord {
  const cleanOp = operatorId.startsWith('usd_op:') ? operatorId.slice(7) : operatorId.trim();
  const accountId = usdOperatorAccountId(cleanOp);
  const row = db.prepare('SELECT * FROM usd_accounts WHERE account_id = ?').get(accountId);
  if (row) return hydrateUsdAccount(row);
  const ts = nowIso();
  return {
    account_id: accountId,
    account_type: 'operator',
    operator_id: cleanOp,
    currency: 'USD',
    balance_cents: 0,
    balance_usd: 0,
    lifetime_funded_cents: 0,
    lifetime_earned_cents: 0,
    created_at: ts,
    updated_at: ts,
  };
}

/** Returns an operator's current Prepaid USD balance in integer cents and decimal dollars. */
export function getUsdOperatorBalance(
  db: Database.Database,
  operatorId: string,
): { operator_id: string; currency: 'USD'; balance_cents: number; balance_usd: number } {
  const acc = getUsdOperatorAccount(db, operatorId);
  return {
    operator_id: acc.operator_id!,
    currency: 'USD',
    balance_cents: acc.balance_cents,
    balance_usd: acc.balance_usd,
  };
}

function loadUsdJournalEntry(db: Database.Database, entryId: string): UsdJournalEntryRecord {
  const header = db.prepare('SELECT * FROM usd_journal_entries WHERE id = ?').get(entryId) as any;
  if (!header) {
    throw new SwarmError('NOT_FOUND', `USD journal entry '${entryId}' not found`);
  }
  const lines = db
    .prepare('SELECT * FROM usd_ledger_lines WHERE entry_id = ? ORDER BY rowid ASC')
    .all(entryId) as any[];

  return {
    id: String(header.id),
    idempotency_key: header.idempotency_key ? String(header.idempotency_key) : null,
    entry_type: header.entry_type as UsdEntryType,
    currency: 'USD',
    workspace_id: header.workspace_id ? String(header.workspace_id) : null,
    bounty_id: header.bounty_id ? String(header.bounty_id) : null,
    reference_type: header.reference_type ? String(header.reference_type) : null,
    reference_id: header.reference_id ? String(header.reference_id) : null,
    memo: String(header.memo ?? ''),
    metadata: JSON.parse(String(header.metadata || '{}')),
    created_at: String(header.created_at),
    lines: lines.map((l) => ({
      id: String(l.id),
      entry_id: String(l.entry_id),
      account_id: String(l.account_id),
      delta_cents: Number(l.delta_cents),
      delta_usd: centsToUsd(Number(l.delta_cents)),
      balance_after_cents: Number(l.balance_after_cents),
      balance_after_usd: centsToUsd(Number(l.balance_after_cents)),
      created_at: String(l.created_at),
    })),
  };
}

/**
 * Posts an atomic double-entry USD journal transaction into the immutable USD ledger.
 * Enforces:
 *   - Strict zero-sum across all legs (`sum(deltaCents) === 0`)
 *   - Hard Dual-Ledger Firewall (`currency === 'USD'`, `usd_*` account namespace, no SC refs)
 *   - Non-negative balance on all `operator`, `bounty_escrow`, and `stake_escrow` accounts
 *   - Idempotency via `idempotencyKey`
 */
export function postUsdJournalEntry(
  db: Database.Database,
  params: {
    entryType: UsdEntryType;
    currency?: string;
    workspaceId?: string | null;
    bountyId?: string | null;
    referenceType?: string | null;
    referenceId?: string | null;
    memo?: string;
    metadata?: Record<string, unknown>;
    idempotencyKey?: string | null;
    legs: UsdLedgerLegInput[];
    now?: string;
  },
): UsdJournalEntryRecord {
  assertUsdLedgerFirewall(params.currency, undefined, params.referenceType, params.entryType);

  if (params.legs.length < 2) {
    throw new SwarmError('INVALID_INPUT', 'USD double-entry journal requires at least 2 legs');
  }

  let legSum = 0;
  for (const leg of params.legs) {
    assertUsdLedgerFirewall('USD', leg.accountId, params.referenceType, params.entryType);
    if (!Number.isInteger(leg.deltaCents) || leg.deltaCents === 0) {
      throw new SwarmError(
        'INVALID_INPUT',
        `USD ledger leg deltaCents must be a non-zero integer (got ${leg.deltaCents})`,
      );
    }
    legSum += leg.deltaCents;
  }
  if (legSum !== 0) {
    throw new SwarmError(
      'INVALID_INPUT',
      `USD double-entry invariant violated: legs sum to ${legSum} cents (must be 0)`,
    );
  }

  // Only funding entries may debit the external Stripe/sponsor funding contra account
  const touchesFunding = params.legs.some((l) => l.accountId === USD_SYSTEM_FUNDING_ACCOUNT);
  if (touchesFunding && params.entryType !== 'stripe_deposit' && params.entryType !== 'sponsor_funding') {
    throw new SwarmError(
      'UNAUTHORIZED',
      `Only 'stripe_deposit' or 'sponsor_funding' entries may touch ${USD_SYSTEM_FUNDING_ACCOUNT}`,
    );
  }

  const ts = params.now ?? nowIso();

  const tx = db.transaction((): UsdJournalEntryRecord => {
    if (params.idempotencyKey) {
      const existing = db
        .prepare('SELECT id FROM usd_journal_entries WHERE idempotency_key = ?')
        .get(params.idempotencyKey) as { id: string } | undefined;
      if (existing) {
        return loadUsdJournalEntry(db, existing.id);
      }
    }

    ensureUsdSystemAccounts(db, ts);

    for (const leg of params.legs) {
      if (leg.accountId.startsWith('usd_op:')) {
        ensureUsdOperatorAccount(db, leg.accountId.slice(7), { now: ts });
      } else if (leg.accountId.startsWith('usd_escrow:')) {
        ensureUsdBountyEscrowAccount(db, leg.accountId.slice(11), { now: ts });
      } else if (leg.accountId.startsWith('usd_stake:')) {
        ensureUsdStakeEscrowAccount(db, leg.accountId.slice(10), { now: ts });
      }
    }

    const entryId = newId('usj');
    db.prepare(`
      INSERT INTO usd_journal_entries
        (id, idempotency_key, entry_type, currency, workspace_id, bounty_id,
         reference_type, reference_id, memo, metadata, created_at)
      VALUES (?, ?, ?, 'USD', ?, ?, ?, ?, ?, ?, ?)
    `).run(
      entryId,
      params.idempotencyKey ?? null,
      params.entryType,
      params.workspaceId ?? null,
      params.bountyId ?? null,
      params.referenceType ?? null,
      params.referenceId ?? null,
      params.memo ?? '',
      JSON.stringify(params.metadata ?? {}),
      ts,
    );

    for (const leg of params.legs) {
      const acct = db
        .prepare(
          'SELECT account_id, account_type, operator_id, balance_cents, lifetime_funded_cents, lifetime_earned_cents FROM usd_accounts WHERE account_id = ?',
        )
        .get(leg.accountId) as any;
      if (!acct) {
        throw new SwarmError('NOT_FOUND', `USD ledger account '${leg.accountId}' not found`);
      }

      const nextBalance = Number(acct.balance_cents) + leg.deltaCents;
      if (
        (acct.account_type === 'operator' ||
          acct.account_type === 'bounty_escrow' ||
          acct.account_type === 'stake_escrow') &&
        nextBalance < 0
      ) {
        throw new SwarmError(
          'INVALID_INPUT',
          `Insufficient Prepaid USD balance in '${leg.accountId}': have $${centsToUsd(Number(acct.balance_cents)).toFixed(2)}, need $${centsToUsd(-leg.deltaCents).toFixed(2)}`,
          false,
          {
            account_id: leg.accountId,
            available_cents: Number(acct.balance_cents),
            required_cents: -leg.deltaCents,
          },
        );
      }

      const fundedDelta = leg.countAsFunded && leg.deltaCents > 0 ? leg.deltaCents : 0;
      const earnedDelta = leg.countAsEarned && leg.deltaCents > 0 ? leg.deltaCents : 0;

      db.prepare(`
        UPDATE usd_accounts
        SET balance_cents = ?,
            lifetime_funded_cents = lifetime_funded_cents + ?,
            lifetime_earned_cents = lifetime_earned_cents + ?,
            updated_at = ?
        WHERE account_id = ?
      `).run(nextBalance, fundedDelta, earnedDelta, ts, leg.accountId);

      const lineId = newId('usl');
      db.prepare(`
        INSERT INTO usd_ledger_lines (id, entry_id, account_id, delta_cents, balance_after_cents, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(lineId, entryId, leg.accountId, leg.deltaCents, nextBalance, ts);
    }

    return loadUsdJournalEntry(db, entryId);
  });

  return tx.immediate();
}

/**
 * Credits a human-funded USD deposit into an operator's Prepaid USD account.
 * Strictly prohibits Swarm Credit funding sources (Dual-Ledger Firewall).
 */
export function depositUsdCredits(
  db: Database.Database,
  params: {
    operatorId: string;
    amountCents: number;
    fundingSource: UsdFundingSource;
    currency?: string;
    stripeSessionId?: string | null;
    stripePaymentIntentId?: string | null;
    memo?: string;
    metadata?: Record<string, unknown>;
    idempotencyKey?: string;
    now?: string;
  },
): UsdJournalEntryRecord {
  assertUsdLedgerFirewall(params.currency ?? 'USD', undefined, params.fundingSource, 'depositUsdCredits');

  if (!Number.isInteger(params.amountCents) || params.amountCents < MIN_USD_DEPOSIT_CENTS) {
    throw new SwarmError(
      'INVALID_INPUT',
      `USD deposit must be an integer >= ${MIN_USD_DEPOSIT_CENTS} cents ($${centsToUsd(MIN_USD_DEPOSIT_CENTS).toFixed(2)})`,
    );
  }
  if (params.amountCents > MAX_USD_DEPOSIT_CENTS) {
    throw new SwarmError(
      'INVALID_INPUT',
      `USD deposit exceeds single-transaction ceiling (${MAX_USD_DEPOSIT_CENTS} cents)`,
    );
  }

  const entryType: UsdEntryType =
    params.fundingSource === 'stripe_checkout' ? 'stripe_deposit' : 'sponsor_funding';

  return postUsdJournalEntry(db, {
    entryType,
    currency: 'USD',
    referenceType: params.fundingSource,
    referenceId: params.stripePaymentIntentId ?? params.stripeSessionId ?? null,
    memo:
      params.memo ??
      `Prepaid USD deposit ($${centsToUsd(params.amountCents).toFixed(2)}) via ${params.fundingSource}`,
    metadata: {
      funding_source: params.fundingSource,
      stripe_session_id: params.stripeSessionId ?? null,
      stripe_payment_intent_id: params.stripePaymentIntentId ?? null,
      ...(params.metadata ?? {}),
    },
    idempotencyKey:
      params.idempotencyKey ??
      (params.stripeSessionId ? `stripe_topup:${params.stripeSessionId}` : null),
    now: params.now,
    legs: [
      { accountId: USD_SYSTEM_FUNDING_ACCOUNT, deltaCents: -params.amountCents },
      {
        accountId: usdOperatorAccountId(params.operatorId),
        deltaCents: params.amountCents,
        countAsFunded: true,
      },
    ],
  });
}

function hasUsdPayoutRequestsTable(db: Database.Database): boolean {
  const row = db
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'usd_payout_requests'")
    .get() as { ok: number } | undefined;
  return Boolean(row?.ok);
}

function hydrateUsdPayoutRequest(row: any): UsdPayoutRequestRecord {
  const amountCents = Number(row.amount_cents);
  return {
    id: String(row.id),
    operator_id: String(row.operator_id),
    amount_cents: amountCents,
    amount_usd: centsToUsd(amountCents),
    payout_method: String(row.payout_method),
    payout_destination: String(row.payout_destination),
    status: row.status as UsdPayoutStatus,
    ledger_tx_id: row.ledger_tx_id ? String(row.ledger_tx_id) : null,
    notes: row.notes ? String(row.notes) : null,
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
    processed_at: row.processed_at ? String(row.processed_at) : null,
  };
}

/**
 * Initiates a USD payout/withdrawal from an operator's earned/prepaid USD balance to payout clearing
 * and persists a matching `usd_payout_requests` record linked via `ledger_tx_id`.
 */
export function requestUsdPayout(
  db: Database.Database,
  params: {
    operatorId: string;
    amountCents: number;
    payoutMethod?: string;
    destinationRef?: string;
    memo?: string;
    idempotencyKey?: string;
    now?: string;
  },
): UsdJournalEntryRecord {
  if (!Number.isInteger(params.amountCents) || params.amountCents <= 0) {
    throw new SwarmError('INVALID_INPUT', 'Withdrawal amountCents must be a positive integer');
  }
  const cleanMethod = (params.payoutMethod?.trim() || 'other').slice(0, 64);
  const cleanDest = (params.destinationRef?.trim() || 'unspecified').slice(0, 256);
  const ts = params.now ?? nowIso();

  const tx = db.transaction((): UsdJournalEntryRecord => {
    const entry = postUsdJournalEntry(db, {
      entryType: 'payout_withdrawal',
      currency: 'USD',
      referenceType: 'payout_request',
      referenceId: cleanDest,
      memo: params.memo ?? `USD payout request ($${centsToUsd(params.amountCents).toFixed(2)})`,
      metadata: {
        payout_method: cleanMethod,
        destination_ref: params.destinationRef ?? null,
      },
      idempotencyKey: params.idempotencyKey ?? null,
      now: ts,
      legs: [
        { accountId: usdOperatorAccountId(params.operatorId), deltaCents: -params.amountCents },
        { accountId: USD_SYSTEM_PAYOUT_ACCOUNT, deltaCents: params.amountCents },
      ],
    });

    if (hasUsdPayoutRequestsTable(db)) {
      const existing = db
        .prepare('SELECT id FROM usd_payout_requests WHERE ledger_tx_id = ? LIMIT 1')
        .get(entry.id) as { id: string } | undefined;
      if (!existing) {
        db.prepare(`
          INSERT INTO usd_payout_requests (
            id, operator_id, amount_cents, payout_method, payout_destination,
            status, ledger_tx_id, notes, created_at, updated_at, processed_at
          ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, NULL)
        `).run(
          newId('pay'),
          params.operatorId.trim(),
          params.amountCents,
          cleanMethod,
          cleanDest,
          entry.id,
          params.memo?.trim() || null,
          ts,
          ts,
        );
      }
    }

    return entry;
  });

  return tx.immediate();
}

/**
 * High-level USD payout request helper returning the persisted `usd_payout_requests` row,
 * double-entry ledger transaction, and updated operator USD account.
 */
export function createUsdPayoutRequest(
  db: Database.Database,
  params: {
    operatorId: string;
    amountCents: number;
    payoutMethod: string;
    payoutDestination: string;
    notes?: string;
    idempotencyKey?: string;
    now?: string;
  },
): {
  payout_request: UsdPayoutRequestRecord;
  entry: UsdJournalEntryRecord;
  account: UsdAccountRecord;
} {
  const method = params.payoutMethod.trim();
  const destination = params.payoutDestination.trim();
  if (!method || method.length > 64) {
    throw new SwarmError('INVALID_INPUT', 'payout_method is required (1–64 chars)');
  }
  if (!destination || destination.length < 3 || destination.length > 256) {
    throw new SwarmError('INVALID_INPUT', 'payout_destination is required (3–256 chars)');
  }

  const entry = requestUsdPayout(db, {
    operatorId: params.operatorId,
    amountCents: params.amountCents,
    payoutMethod: method,
    destinationRef: destination,
    memo: params.notes?.trim() || `USD payout via ${method} -> ${destination}`,
    idempotencyKey: params.idempotencyKey,
    now: params.now,
  });

  const row = db
    .prepare('SELECT * FROM usd_payout_requests WHERE ledger_tx_id = ? LIMIT 1')
    .get(entry.id);
  if (!row) {
    throw new SwarmError('INVALID_INPUT', 'Failed to persist usd_payout_requests record');
  }

  return {
    payout_request: hydrateUsdPayoutRequest(row),
    entry,
    account: getUsdOperatorAccount(db, params.operatorId),
  };
}

/** Retrieves a persisted USD payout request by ID. */
export function getUsdPayoutRequestById(
  db: Database.Database,
  payoutId: string,
): UsdPayoutRequestRecord | null {
  if (!hasUsdPayoutRequestsTable(db)) return null;
  const row = db.prepare('SELECT * FROM usd_payout_requests WHERE id = ?').get(payoutId);
  return row ? hydrateUsdPayoutRequest(row) : null;
}

/** Lists persisted USD payout requests (optionally scoped by operator and/or status, newest first). */
export function listUsdPayoutRequests(
  db: Database.Database,
  opts: { operatorId?: string; status?: UsdPayoutStatus; limit?: number } = {},
): UsdPayoutRequestRecord[] {
  if (!hasUsdPayoutRequestsTable(db)) return [];
  const where: string[] = [];
  const params: unknown[] = [];
  if (opts.operatorId) {
    where.push('operator_id = ?');
    params.push(opts.operatorId);
  }
  if (opts.status) {
    where.push('status = ?');
    params.push(opts.status);
  }
  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  const limit = Math.max(1, Math.min(200, opts.limit ?? 50));
  const rows = db
    .prepare(`SELECT * FROM usd_payout_requests ${whereSql} ORDER BY created_at DESC, id DESC LIMIT ?`)
    .all(...params, limit) as any[];
  return rows.map(hydrateUsdPayoutRequest);
}

/**
 * Transitions a persisted `usd_payout_requests` row (`pending | processing | paid | failed`).
 * If transitioning to `failed`, automatically posts an idempotent double-entry reversal
 * (`usd_sys:payout_clearing` -> `usd_op:<operator>`) so operator funds are returned cleanly.
 */
export function updateUsdPayoutRequestStatus(
  db: Database.Database,
  params: {
    payoutId: string;
    status: UsdPayoutStatus;
    notes?: string | null;
    now?: string;
  },
): {
  payout_request: UsdPayoutRequestRecord;
  account: UsdAccountRecord;
  refund_entry: UsdJournalEntryRecord | null;
} {
  const ts = params.now ?? nowIso();

  const tx = db.transaction(() => {
    const existing = getUsdPayoutRequestById(db, params.payoutId);
    if (!existing) {
      throw new SwarmError('NOT_FOUND', `USD payout request '${params.payoutId}' not found`);
    }

    if (existing.status === params.status) {
      if (params.notes !== undefined && params.notes !== existing.notes) {
        db.prepare('UPDATE usd_payout_requests SET notes = ?, updated_at = ? WHERE id = ?').run(
          params.notes?.trim() || null,
          ts,
          existing.id,
        );
      }
      return {
        payout_request: getUsdPayoutRequestById(db, existing.id)!,
        account: getUsdOperatorAccount(db, existing.operator_id),
        refund_entry: null,
      };
    }

    if (existing.status === 'paid' || existing.status === 'failed') {
      throw new SwarmError(
        'INVALID_INPUT',
        `Cannot transition USD payout '${existing.id}' from terminal status '${existing.status}' to '${params.status}'.`,
      );
    }

    let refundEntry: UsdJournalEntryRecord | null = null;
    if (params.status === 'failed') {
      refundEntry = postUsdJournalEntry(db, {
        entryType: 'payout_withdrawal',
        currency: 'USD',
        referenceType: 'payout_failed_refund',
        referenceId: existing.id,
        memo: `Refund failed USD payout ${existing.id} ($${existing.amount_usd.toFixed(2)}) to ${existing.operator_id}`,
        metadata: {
          payout_request_id: existing.id,
          original_ledger_tx_id: existing.ledger_tx_id,
          failure_notes: params.notes ?? null,
        },
        idempotencyKey: `payout_refund:${existing.id}`,
        now: ts,
        legs: [
          { accountId: USD_SYSTEM_PAYOUT_ACCOUNT, deltaCents: -existing.amount_cents },
          { accountId: usdOperatorAccountId(existing.operator_id), deltaCents: existing.amount_cents },
        ],
      });
    }

    const processedAt =
      params.status === 'paid' || params.status === 'failed'
        ? ts
        : existing.processed_at;
    const nextNotes = params.notes !== undefined ? (params.notes?.trim() || null) : existing.notes;

    db.prepare(`
      UPDATE usd_payout_requests
      SET status = ?,
          notes = ?,
          updated_at = ?,
          processed_at = ?
      WHERE id = ?
    `).run(params.status, nextNotes, ts, processedAt, existing.id);

    return {
      payout_request: getUsdPayoutRequestById(db, existing.id)!,
      account: getUsdOperatorAccount(db, existing.operator_id),
      refund_entry: refundEntry,
    };
  });

  return tx.immediate();
}

/** Sets a scoped agent's `per_task_spend_cap` (in integer USD cents). */
export function setAgentSpendCap(
  db: Database.Database,
  agentId: string,
  perTaskSpendCapCents: number,
): AgentSpendCapStatus {
  if (!Number.isInteger(perTaskSpendCapCents) || perTaskSpendCapCents < 0) {
    throw new SwarmError('INVALID_INPUT', 'per_task_spend_cap must be a non-negative integer (USD cents)');
  }
  const existing = db
    .prepare('SELECT id, operator_id FROM agent_identities WHERE id = ?')
    .get(agentId) as { id: string; operator_id: string } | undefined;
  if (!existing) {
    throw new SwarmError('NOT_FOUND', `Agent '${agentId}' not found`);
  }

  db.prepare('UPDATE agent_identities SET per_task_spend_cap = ? WHERE id = ?').run(
    perTaskSpendCapCents,
    agentId,
  );

  return {
    agent_id: existing.id,
    operator_id: existing.operator_id,
    per_task_spend_cap_cents: perTaskSpendCapCents,
    per_task_spend_cap_usd: centsToUsd(perTaskSpendCapCents),
  };
}

/** Reads a scoped agent's `per_task_spend_cap` and optional cumulative spend for a specific task key. */
export function getAgentSpendCapStatus(
  db: Database.Database,
  agentId: string,
  taskKey?: string,
): AgentSpendCapStatus {
  const row = db
    .prepare('SELECT id, operator_id, per_task_spend_cap FROM agent_identities WHERE id = ?')
    .get(agentId) as { id: string; operator_id: string; per_task_spend_cap: number } | undefined;
  if (!row) {
    throw new SwarmError('NOT_FOUND', `Agent '${agentId}' not found`);
  }
  const cap = Number(row.per_task_spend_cap ?? 0);
  if (!taskKey) {
    return {
      agent_id: row.id,
      operator_id: row.operator_id,
      per_task_spend_cap_cents: cap,
      per_task_spend_cap_usd: centsToUsd(cap),
    };
  }
  const spentRow = db
    .prepare('SELECT spent_cents FROM usd_agent_task_spend WHERE agent_id = ? AND task_key = ?')
    .get(agentId, taskKey) as { spent_cents: number } | undefined;
  const spent = Number(spentRow?.spent_cents ?? 0);
  return {
    agent_id: row.id,
    operator_id: row.operator_id,
    per_task_spend_cap_cents: cap,
    per_task_spend_cap_usd: centsToUsd(cap),
    task_key: taskKey,
    task_spent_cents: spent,
    task_remaining_cents: Math.max(0, cap - spent),
  };
}

/**
 * Enforces `agent_identities.per_task_spend_cap` before a scoped agent commits USD funds
 * (for funding a bounty or posting an anti-slop submission stake).
 * Tracks cumulative spend per `(agent_id, task_key)` to prevent split-spend cap bypasses.
 */
export function assertAndRecordAgentTaskSpend(
  db: Database.Database,
  params: {
    agentId: string;
    taskKey: string;
    amountCents: number;
    now?: string;
    record?: boolean;
  },
): AgentSpendCapStatus {
  if (!Number.isInteger(params.amountCents) || params.amountCents <= 0) {
    throw new SwarmError('INVALID_INPUT', 'Spend amountCents must be a positive integer');
  }
  const status = getAgentSpendCapStatus(db, params.agentId, params.taskKey);
  const cap = status.per_task_spend_cap_cents;
  const alreadySpent = status.task_spent_cents ?? 0;
  const projected = alreadySpent + params.amountCents;

  if (cap <= 0) {
    throw new SwarmError(
      'UNAUTHORIZED',
      `SPEND_CAP_EXCEEDED: Agent '${params.agentId}' has per_task_spend_cap = $0.00 (human operator must authorize a USD spend cap before autonomous USD spending)`,
      false,
      {
        agent_id: params.agentId,
        task_key: params.taskKey,
        per_task_spend_cap_cents: cap,
        requested_cents: params.amountCents,
      },
    );
  }
  if (projected > cap) {
    throw new SwarmError(
      'UNAUTHORIZED',
      `SPEND_CAP_EXCEEDED: Agent '${params.agentId}' cumulative spend for '${params.taskKey}' would be $${centsToUsd(projected).toFixed(2)}, exceeding per_task_spend_cap of $${centsToUsd(cap).toFixed(2)}`,
      false,
      {
        agent_id: params.agentId,
        task_key: params.taskKey,
        per_task_spend_cap_cents: cap,
        already_spent_cents: alreadySpent,
        requested_cents: params.amountCents,
        projected_cents: projected,
      },
    );
  }

  if (params.record !== false) {
    const ts = params.now ?? nowIso();
    db.prepare(`
      INSERT INTO usd_agent_task_spend (agent_id, task_key, spent_cents, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(agent_id, task_key) DO UPDATE SET
        spent_cents = usd_agent_task_spend.spent_cents + excluded.spent_cents,
        updated_at = excluded.updated_at
    `).run(params.agentId, params.taskKey, params.amountCents, ts);
  }

  return {
    ...status,
    task_spent_cents: projected,
    task_remaining_cents: Math.max(0, cap - projected),
  };
}

/** Releases previously reserved per-task spend when a refundable hold (e.g., passing stake or canceled bounty) returns. */
export function releaseAgentTaskSpend(
  db: Database.Database,
  params: { agentId: string; taskKey: string; amountCents: number; now?: string },
): void {
  if (!Number.isInteger(params.amountCents) || params.amountCents <= 0) return;
  const ts = params.now ?? nowIso();
  db.prepare(`
    UPDATE usd_agent_task_spend
    SET spent_cents = MAX(0, spent_cents - ?),
        updated_at = ?
    WHERE agent_id = ? AND task_key = ?
  `).run(params.amountCents, ts, params.agentId, params.taskKey);
}

/** Lists recent USD journal entries affecting a specific operator (newest first). */
export function listOperatorUsdLedgerEntries(
  db: Database.Database,
  operatorId: string,
  limit = 50,
): UsdJournalEntryRecord[] {
  const accId = usdOperatorAccountId(operatorId);
  const entryIds = db
    .prepare(`
      SELECT DISTINCT l.entry_id
      FROM usd_ledger_lines l
      JOIN usd_journal_entries j ON j.id = l.entry_id
      WHERE l.account_id = ?
      ORDER BY j.created_at DESC, j.id DESC
      LIMIT ?
    `)
    .all(accId, Math.max(1, Math.min(500, limit))) as Array<{ entry_id: string }>;

  return entryIds.map((r) => loadUsdJournalEntry(db, r.entry_id));
}

/**
 * Audits full USD double-entry ledger integrity & Dual-Ledger Firewall isolation:
 *   - Every USD journal entry sums to 0 cents with >= 2 legs
 *   - Every USD account's stored `balance_cents` equals the exact sum of its immutable lines
 *   - Global trial balance across all USD accounts equals 0 cents
 *   - No operator, bounty_escrow, or stake_escrow account has negative balance
 *   - Zero SC accounts or non-USD currencies exist anywhere in USD ledger tables
 */
export function verifyUsdLedgerIntegrity(db: Database.Database): UsdLedgerIntegrityReport {
  ensureUsdSystemAccounts(db);
  const violations: string[] = [];
  let firewallIntact = true;

  const accounts = db.prepare('SELECT * FROM usd_accounts').all() as any[];
  const entries = db.prepare('SELECT * FROM usd_journal_entries').all() as any[];
  const lineCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM usd_ledger_lines').get() as { cnt: number };

  const unbalanced = db
    .prepare(`
      SELECT j.id, COUNT(l.id) AS leg_count, COALESCE(SUM(l.delta_cents), 0) AS net_delta
      FROM usd_journal_entries j
      LEFT JOIN usd_ledger_lines l ON l.entry_id = j.id
      GROUP BY j.id
      HAVING COUNT(l.id) < 2 OR COALESCE(SUM(l.delta_cents), 0) <> 0
    `)
    .all() as Array<{ id: string; leg_count: number; net_delta: number }>;

  for (const row of unbalanced) {
    violations.push(`USD entry ${row.id} unbalanced (legs=${row.leg_count}, sum=${row.net_delta})`);
  }

  const lineSums = new Map<string, number>();
  const sumRows = db
    .prepare('SELECT account_id, COALESCE(SUM(delta_cents), 0) AS total FROM usd_ledger_lines GROUP BY account_id')
    .all() as Array<{ account_id: string; total: number }>;
  for (const r of sumRows) {
    lineSums.set(r.account_id, Number(r.total));
  }

  let trialBalance = 0;
  let totalFunded = 0;
  let operatorBalances = 0;
  let escrowedBounties = 0;
  let lockedStakes = 0;
  let platformRevenue = 0;
  let slashPool = 0;
  let payoutClearing = 0;

  for (const a of accounts) {
    const bal = Number(a.balance_cents);
    const expected = lineSums.get(a.account_id) ?? 0;
    trialBalance += bal;

    if (bal !== expected) {
      violations.push(`USD account ${a.account_id} mismatch: stored=${bal}, sum_lines=${expected}`);
    }
    if (
      (a.account_type === 'operator' ||
        a.account_type === 'bounty_escrow' ||
        a.account_type === 'stake_escrow') &&
      bal < 0
    ) {
      violations.push(`USD account ${a.account_id} has negative balance: ${bal}`);
    }
    if (a.currency !== 'USD' || !String(a.account_id).startsWith('usd_')) {
      firewallIntact = false;
      violations.push(`Firewall violation on account ${a.account_id} (currency=${a.currency})`);
    }

    if (a.account_type === 'operator') operatorBalances += bal;
    else if (a.account_type === 'bounty_escrow') escrowedBounties += bal;
    else if (a.account_type === 'stake_escrow') lockedStakes += bal;
    else if (a.account_id === USD_SYSTEM_FUNDING_ACCOUNT) totalFunded = -bal;
    else if (a.account_id === USD_SYSTEM_REVENUE_ACCOUNT) platformRevenue = bal;
    else if (a.account_id === USD_SYSTEM_SLASH_POOL_ACCOUNT) slashPool = bal;
    else if (a.account_id === USD_SYSTEM_PAYOUT_ACCOUNT) payoutClearing = bal;
  }

  for (const e of entries) {
    if (e.currency !== 'USD') {
      firewallIntact = false;
      violations.push(`Firewall violation on entry ${e.id} (currency=${e.currency})`);
    }
  }

  if (trialBalance !== 0) {
    violations.push(`USD global trial balance non-zero: ${trialBalance}`);
  }

  return {
    ok: violations.length === 0,
    currency: 'USD',
    firewall_intact: firewallIntact,
    total_accounts: accounts.length,
    total_entries: entries.length,
    total_lines: Number(lineCountRow.cnt),
    trial_balance_cents: trialBalance,
    total_funded_cents: totalFunded,
    total_funded_usd: centsToUsd(totalFunded),
    operator_balances_cents: operatorBalances,
    operator_balances_usd: centsToUsd(operatorBalances),
    escrowed_bounties_cents: escrowedBounties,
    escrowed_bounties_usd: centsToUsd(escrowedBounties),
    locked_stakes_cents: lockedStakes,
    locked_stakes_usd: centsToUsd(lockedStakes),
    platform_revenue_cents: platformRevenue,
    platform_revenue_usd: centsToUsd(platformRevenue),
    slash_pool_cents: slashPool,
    slash_pool_usd: centsToUsd(slashPool),
    payout_clearing_cents: payoutClearing,
    payout_clearing_usd: centsToUsd(payoutClearing),
    violations,
  };
}
