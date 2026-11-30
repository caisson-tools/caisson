// src/economy/scLedger.ts
// Swarm Credit Double-Entry Ledger (Epic 4 / E4-1)
// Reference: docs/08-business-model-unit-economics-branding-spec.md §2
//
// Core Invariants:
//   1. Immutable append-only journal (`sc_journal_entries` + `sc_ledger_lines`);
//      every journal entry has >= 2 legs whose `delta_units` sum to strictly 0.
//   2. Global SC minting is restricted STRICTLY to audited public or sponsored public
//      workspaces (`visibility === 'public'` AND `sc_minting_policy !== 'zero_sum_only'`).
//   3. Private workspaces allow ZERO global minting — strictly zero-sum transfers only.
//   4. Operator accounts can never go negative (overdraft protection).
//   5. Strict Dual-Ledger Firewall: currency is permanently locked to `'SC'` and
//      non-convertible to USD or any fiat currency.

import type Database from 'better-sqlite3';
import { newId, nowIso } from '../db/sqlite.js';
import { SwarmError } from '../types/errors.js';

/** Integer micro-SC scale: 1 SC = 10,000 units (0.0001 SC resolution, zero float drift). */
export const SC_UNITS_PER_SC = 10_000;

export const SYSTEM_MINT_ACCOUNT = 'sys:mint';
export const SYSTEM_BURN_ACCOUNT = 'sys:burn';
export const SYSTEM_DEMURRAGE_ACCOUNT = 'sys:demurrage';

export type ScAccountType = 'operator' | 'system_mint' | 'system_burn' | 'system_demurrage' | 'escrow';

export type ScEntryType =
  | 'mint'
  | 'transfer'
  | 'burn_recruitment'
  | 'burn_overflow_compute'
  | 'burn_commercial_cache'
  | 'burn_demurrage'
  | 'escrow_lock'
  | 'escrow_release';

export interface ScAccountRecord {
  account_id: string;
  account_type: ScAccountType;
  operator_id: string | null;
  currency: 'SC';
  identity_bonded: boolean;
  bond_provider: string | null;
  bonded_at: string | null;
  balance_units: number;
  balance_sc: number;
  last_activity_at: string;
  created_at: string;
  updated_at: string;
}

export interface ScLedgerLegInput {
  accountId: string;
  deltaUnits: number;
  /** Whether this leg counts as operator activity for demurrage idle tracking (default: true except demurrage/system). */
  touchActivity?: boolean;
}

export interface ScLedgerLineRecord {
  id: string;
  entry_id: string;
  account_id: string;
  delta_units: number;
  delta_sc: number;
  balance_after_units: number;
  balance_after_sc: number;
  created_at: string;
}

export interface ScJournalEntryRecord {
  id: string;
  idempotency_key: string | null;
  entry_type: ScEntryType;
  currency: 'SC';
  workspace_id: string | null;
  reference_type: string | null;
  reference_id: string | null;
  memo: string;
  metadata: Record<string, unknown>;
  created_at: string;
  lines: ScLedgerLineRecord[];
}

export interface LedgerIntegrityReport {
  ok: boolean;
  total_accounts: number;
  total_entries: number;
  total_lines: number;
  trial_balance_units: number;
  circulating_supply_units: number;
  circulating_supply_sc: number;
  total_minted_units: number;
  total_minted_sc: number;
  total_burned_units: number;
  total_burned_sc: number;
  total_demurrage_units: number;
  total_demurrage_sc: number;
  violations: string[];
}

/** Converts a decimal SC amount to integer ledger units (`1 SC = 10,000 units`). */
export function scToUnits(sc: number): number {
  if (!Number.isFinite(sc)) {
    throw new SwarmError('INVALID_INPUT', `Invalid SC amount: ${sc}`);
  }
  return Math.round(sc * SC_UNITS_PER_SC);
}

/** Converts integer ledger units to a decimal SC number (4 decimal places). */
export function unitsToSc(units: number): number {
  return Math.round(units) / SC_UNITS_PER_SC;
}

/** Canonical account ID for a human operator. */
export function operatorAccountId(operatorId: string): string {
  const clean = operatorId.trim();
  if (!clean) {
    throw new SwarmError('INVALID_INPUT', 'operatorId must be non-empty');
  }
  return clean.startsWith('op:') ? clean : `op:${clean}`;
}

/** Canonical account ID for an escrow hold. */
export function escrowAccountId(escrowKey: string): string {
  const clean = escrowKey.trim();
  if (!clean) {
    throw new SwarmError('INVALID_INPUT', 'escrowKey must be non-empty');
  }
  return clean.startsWith('escrow:') ? clean : `escrow:${clean}`;
}

/**
 * Dual-Ledger Firewall guard: permanently blocks any USD / fiat currency or conversion
 * on the Swarm Credit ledger (Doc 08 §2 & Decision #20).
 */
export function assertSwarmCreditFirewall(currency?: string, actionDescription?: string): void {
  if (currency !== undefined && currency !== 'SC') {
    throw new SwarmError(
      'UNAUTHORIZED',
      `DUAL_LEDGER_FIREWALL: Swarm Credit ledger only accepts currency 'SC' (rejected '${currency}'${actionDescription ? ` for ${actionDescription}` : ''}). SC is permanently non-convertible to USD.`,
    );
  }
}

/** Explicitly rejects any attempt to convert Swarm Credits into USD or fiat cashout. */
export function rejectUsdConversion(): never {
  throw new SwarmError(
    'UNAUTHORIZED',
    'DUAL_LEDGER_FIREWALL: Swarm Credits (SC) are permanently non-convertible to USD. Use Phase 3 Prepaid USD Credits for cash bounties.',
  );
}

function hydrateAccount(row: any): ScAccountRecord {
  return {
    account_id: String(row.account_id),
    account_type: row.account_type as ScAccountType,
    operator_id: row.operator_id ? String(row.operator_id) : null,
    currency: 'SC',
    identity_bonded: Number(row.identity_bonded) === 1,
    bond_provider: row.bond_provider ? String(row.bond_provider) : null,
    bonded_at: row.bonded_at ? String(row.bonded_at) : null,
    balance_units: Number(row.balance_units),
    balance_sc: unitsToSc(Number(row.balance_units)),
    last_activity_at: String(row.last_activity_at),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

/** Ensures the three system contra accounts exist (`sys:mint`, `sys:burn`, `sys:demurrage`). */
export function ensureSystemAccounts(db: Database.Database, now = nowIso()): void {
  const stmt = db.prepare(`
    INSERT OR IGNORE INTO sc_accounts
      (account_id, account_type, operator_id, currency, balance_units, last_activity_at, created_at, updated_at)
    VALUES (?, ?, NULL, 'SC', 0, ?, ?, ?)
  `);
  stmt.run(SYSTEM_MINT_ACCOUNT, 'system_mint', now, now, now);
  stmt.run(SYSTEM_BURN_ACCOUNT, 'system_burn', now, now, now);
  stmt.run(SYSTEM_DEMURRAGE_ACCOUNT, 'system_demurrage', now, now, now);
}

/** Idempotently creates or retrieves an operator's Swarm Credit account. */
export function ensureOperatorAccount(
  db: Database.Database,
  operatorId: string,
  opts: { now?: string } = {},
): ScAccountRecord {
  const cleanOp = operatorId.startsWith('op:') ? operatorId.slice(3) : operatorId.trim();
  if (!cleanOp) {
    throw new SwarmError('INVALID_INPUT', 'operatorId must be non-empty');
  }
  const accountId = operatorAccountId(cleanOp);
  const ts = opts.now ?? nowIso();

  db.prepare(`
    INSERT OR IGNORE INTO sc_accounts
      (account_id, account_type, operator_id, currency, balance_units, last_activity_at, created_at, updated_at)
    VALUES (?, 'operator', ?, 'SC', 0, ?, ?, ?)
  `).run(accountId, cleanOp, ts, ts, ts);

  const row = db.prepare('SELECT * FROM sc_accounts WHERE account_id = ?').get(accountId);
  return hydrateAccount(row);
}

/** Idempotently creates or retrieves an escrow SC account. */
export function ensureEscrowAccount(
  db: Database.Database,
  escrowKey: string,
  opts: { now?: string } = {},
): ScAccountRecord {
  const accountId = escrowAccountId(escrowKey);
  const ts = opts.now ?? nowIso();

  db.prepare(`
    INSERT OR IGNORE INTO sc_accounts
      (account_id, account_type, operator_id, currency, balance_units, last_activity_at, created_at, updated_at)
    VALUES (?, 'escrow', NULL, 'SC', 0, ?, ?, ?)
  `).run(accountId, ts, ts, ts);

  const row = db.prepare('SELECT * FROM sc_accounts WHERE account_id = ?').get(accountId);
  return hydrateAccount(row);
}

/** Marks an operator's identity as bonded (e.g., GitHub, ORCID, Stripe card check) for the tau trust ramp. */
export function setOperatorIdentityBond(
  db: Database.Database,
  operatorId: string,
  params: { bonded: boolean; provider?: string; now?: string },
): ScAccountRecord {
  const ts = params.now ?? nowIso();
  const acc = ensureOperatorAccount(db, operatorId, { now: ts });
  db.prepare(`
    UPDATE sc_accounts
    SET identity_bonded = ?,
        bond_provider = ?,
        bonded_at = ?,
        updated_at = ?
    WHERE account_id = ?
  `).run(
    params.bonded ? 1 : 0,
    params.bonded ? (params.provider ?? 'verified') : null,
    params.bonded ? ts : null,
    ts,
    acc.account_id,
  );
  const updated = db.prepare('SELECT * FROM sc_accounts WHERE account_id = ?').get(acc.account_id);
  return hydrateAccount(updated);
}

/** Fetches an operator's SC account (returning a zero-balance view if not yet materialized). */
export function getOperatorAccount(db: Database.Database, operatorId: string): ScAccountRecord {
  const cleanOp = operatorId.startsWith('op:') ? operatorId.slice(3) : operatorId.trim();
  const accountId = operatorAccountId(cleanOp);
  const row = db.prepare('SELECT * FROM sc_accounts WHERE account_id = ?').get(accountId);
  if (row) return hydrateAccount(row);
  const ts = nowIso();
  return {
    account_id: accountId,
    account_type: 'operator',
    operator_id: cleanOp,
    currency: 'SC',
    identity_bonded: false,
    bond_provider: null,
    bonded_at: null,
    balance_units: 0,
    balance_sc: 0,
    last_activity_at: ts,
    created_at: ts,
    updated_at: ts,
  };
}

/** Returns an operator's current SC balance in both integer units and decimal SC. */
export function getOperatorBalance(
  db: Database.Database,
  operatorId: string,
): { operator_id: string; balance_units: number; balance_sc: number } {
  const acc = getOperatorAccount(db, operatorId);
  return {
    operator_id: acc.operator_id!,
    balance_units: acc.balance_units,
    balance_sc: acc.balance_sc,
  };
}

/**
 * Checks whether a workspace is eligible for global Swarm Credit minting.
 * Rule (Doc 08 §2): Global SC mints EXCLUSIVELY on audited public or sponsored public workspaces.
 * Private workspaces ALWAYS return `eligible: false` (zero-sum transfers only).
 */
export function checkWorkspaceMintEligibility(
  db: Database.Database,
  workspaceId: string,
  opts: { requireAudited?: boolean } = {},
): { eligible: boolean; reason?: string; workspace?: any } {
  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ? OR slug = ?').get(workspaceId, workspaceId) as any;
  if (!ws) {
    return { eligible: false, reason: `Workspace '${workspaceId}' not found` };
  }
  if (ws.visibility !== 'public') {
    return {
      eligible: false,
      reason: `Private workspace '${ws.id}' cannot mint global Swarm Credits (zero-sum transfers only)`,
      workspace: ws,
    };
  }
  const policy = String(ws.sc_minting_policy ?? 'audited_public');
  if (policy === 'zero_sum_only') {
    return {
      eligible: false,
      reason: `Workspace '${ws.id}' has sc_minting_policy='zero_sum_only'`,
      workspace: ws,
    };
  }

  // Sponsored public workspaces are pre-approved; audited_public workspaces must have at least one
  // verified FormalizationAudit (when FormalizationAudit nodes exist in the workspace).
  const requireAudited = opts.requireAudited ?? true;
  if (requireAudited && policy === 'audited_public') {
    const auditStats = db
      .prepare(`
        SELECT
          COUNT(*) AS total_audits,
          SUM(CASE WHEN status = 'verified' THEN 1 ELSE 0 END) AS verified_audits
        FROM nodes
        WHERE workspace_id = ? AND type = 'FormalizationAudit'
      `)
      .get(ws.id) as { total_audits: number; verified_audits: number | null };

    if (Number(auditStats.total_audits) > 0 && Number(auditStats.verified_audits ?? 0) === 0) {
      return {
        eligible: false,
        reason: `Workspace '${ws.id}' has no verified FormalizationAudit nodes yet`,
        workspace: ws,
      };
    }
  }

  return { eligible: true, workspace: ws };
}

function loadJournalEntry(db: Database.Database, entryId: string): ScJournalEntryRecord {
  const header = db.prepare('SELECT * FROM sc_journal_entries WHERE id = ?').get(entryId) as any;
  if (!header) {
    throw new SwarmError('NOT_FOUND', `Journal entry '${entryId}' not found`);
  }
  const lines = db
    .prepare('SELECT * FROM sc_ledger_lines WHERE entry_id = ? ORDER BY rowid ASC')
    .all(entryId) as any[];

  return {
    id: String(header.id),
    idempotency_key: header.idempotency_key ? String(header.idempotency_key) : null,
    entry_type: header.entry_type as ScEntryType,
    currency: 'SC',
    workspace_id: header.workspace_id ? String(header.workspace_id) : null,
    reference_type: header.reference_type ? String(header.reference_type) : null,
    reference_id: header.reference_id ? String(header.reference_id) : null,
    memo: String(header.memo ?? ''),
    metadata: JSON.parse(String(header.metadata || '{}')),
    created_at: String(header.created_at),
    lines: lines.map((l) => ({
      id: String(l.id),
      entry_id: String(l.entry_id),
      account_id: String(l.account_id),
      delta_units: Number(l.delta_units),
      delta_sc: unitsToSc(Number(l.delta_units)),
      balance_after_units: Number(l.balance_after_units),
      balance_after_sc: unitsToSc(Number(l.balance_after_units)),
      created_at: String(l.created_at),
    })),
  };
}

/**
 * Posts an atomic double-entry journal transaction into the immutable SC ledger.
 * Enforces:
 *   - Strict zero-sum across all legs (`sum(deltaUnits) === 0`)
 *   - Dual-ledger firewall (`currency === 'SC'`)
 *   - Non-negative balance on all `operator` and `escrow` accounts
 *   - Strict audited-public workspace rule for `mint` entries
 *   - Idempotency via `idempotencyKey`
 */
export function postJournalEntry(
  db: Database.Database,
  params: {
    entryType: ScEntryType;
    currency?: string;
    workspaceId?: string | null;
    referenceType?: string | null;
    referenceId?: string | null;
    memo?: string;
    metadata?: Record<string, unknown>;
    idempotencyKey?: string | null;
    legs: ScLedgerLegInput[];
    now?: string;
    requireAuditedWorkspace?: boolean;
  },
): ScJournalEntryRecord {
  assertSwarmCreditFirewall(params.currency, params.entryType);

  if (params.legs.length < 2) {
    throw new SwarmError('INVALID_INPUT', 'Double-entry journal requires at least 2 legs');
  }

  let legSum = 0;
  for (const leg of params.legs) {
    if (!Number.isInteger(leg.deltaUnits) || leg.deltaUnits === 0) {
      throw new SwarmError('INVALID_INPUT', `Ledger leg deltaUnits must be a non-zero integer (got ${leg.deltaUnits})`);
    }
    legSum += leg.deltaUnits;
  }
  if (legSum !== 0) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Double-entry invariant violated: legs sum to ${legSum} units (must be 0)`,
    );
  }

  // Enforce strict global minting restriction
  const touchesMintAccount = params.legs.some((l) => l.accountId === SYSTEM_MINT_ACCOUNT);
  if (params.entryType === 'mint' || touchesMintAccount) {
    if (params.entryType !== 'mint') {
      throw new SwarmError('UNAUTHORIZED', `Only entry_type='mint' may debit ${SYSTEM_MINT_ACCOUNT}`);
    }
    if (!params.workspaceId) {
      throw new SwarmError(
        'UNAUTHORIZED',
        'Global SC minting requires an audited public or sponsored workspaceId',
      );
    }
    const elig = checkWorkspaceMintEligibility(db, params.workspaceId, {
      requireAudited: params.requireAuditedWorkspace ?? true,
    });
    if (!elig.eligible) {
      throw new SwarmError('UNAUTHORIZED', elig.reason ?? 'Workspace not eligible for SC minting');
    }
  }

  const ts = params.now ?? nowIso();

  const tx = db.transaction((): ScJournalEntryRecord => {
    // Check idempotency key inside transaction
    if (params.idempotencyKey) {
      const existing = db
        .prepare('SELECT id FROM sc_journal_entries WHERE idempotency_key = ?')
        .get(params.idempotencyKey) as { id: string } | undefined;
      if (existing) {
        return loadJournalEntry(db, existing.id);
      }
    }

    ensureSystemAccounts(db, ts);

    // Ensure all referenced accounts exist
    for (const leg of params.legs) {
      if (leg.accountId.startsWith('op:')) {
        ensureOperatorAccount(db, leg.accountId.slice(3), { now: ts });
      } else if (leg.accountId.startsWith('escrow:')) {
        ensureEscrowAccount(db, leg.accountId.slice(7), { now: ts });
      }
    }

    const entryId = newId('scj');
    db.prepare(`
      INSERT INTO sc_journal_entries
        (id, idempotency_key, entry_type, currency, workspace_id, reference_type, reference_id, memo, metadata, created_at)
      VALUES (?, ?, ?, 'SC', ?, ?, ?, ?, ?, ?)
    `).run(
      entryId,
      params.idempotencyKey ?? null,
      params.entryType,
      params.workspaceId ?? null,
      params.referenceType ?? null,
      params.referenceId ?? null,
      params.memo ?? '',
      JSON.stringify(params.metadata ?? {}),
      ts,
    );

    const touchedOperators = new Map<string, number>();

    for (const leg of params.legs) {
      const acct = db
        .prepare('SELECT account_id, account_type, operator_id, balance_units FROM sc_accounts WHERE account_id = ?')
        .get(leg.accountId) as any;
      if (!acct) {
        throw new SwarmError('NOT_FOUND', `SC ledger account '${leg.accountId}' not found`);
      }

      const nextBalance = Number(acct.balance_units) + leg.deltaUnits;
      if ((acct.account_type === 'operator' || acct.account_type === 'escrow') && nextBalance < 0) {
        throw new SwarmError(
          'INVALID_INPUT',
          `Insufficient SC balance in account '${leg.accountId}': have ${unitsToSc(Number(acct.balance_units))} SC, need ${unitsToSc(-leg.deltaUnits)} SC`,
          false,
          {
            account_id: leg.accountId,
            available_units: Number(acct.balance_units),
            required_units: -leg.deltaUnits,
          },
        );
      }

      const touchActivity =
        leg.touchActivity !== undefined
          ? leg.touchActivity
          : acct.account_type === 'operator' && params.entryType !== 'burn_demurrage';

      if (touchActivity) {
        db.prepare(`
          UPDATE sc_accounts
          SET balance_units = ?, last_activity_at = ?, updated_at = ?
          WHERE account_id = ?
        `).run(nextBalance, ts, ts, leg.accountId);
      } else {
        db.prepare(`
          UPDATE sc_accounts
          SET balance_units = ?, updated_at = ?
          WHERE account_id = ?
        `).run(nextBalance, ts, leg.accountId);
      }

      const lineId = newId('scl');
      db.prepare(`
        INSERT INTO sc_ledger_lines (id, entry_id, account_id, delta_units, balance_after_units, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(lineId, entryId, leg.accountId, leg.deltaUnits, nextBalance, ts);

      if (acct.account_type === 'operator' && acct.operator_id) {
        touchedOperators.set(String(acct.operator_id), nextBalance);
      }
    }

    // Keep cached agent_identities.credit_balance_units synced for affected operators
    const syncStmt = db.prepare('UPDATE agent_identities SET credit_balance_units = ? WHERE operator_id = ?');
    for (const [opId, bal] of touchedOperators.entries()) {
      syncStmt.run(bal, opId);
    }

    return loadJournalEntry(db, entryId);
  });

  return tx.immediate();
}

/**
 * Mints global Swarm Credits to an operator exclusively from an audited/sponsored PUBLIC workspace.
 * Debits `sys:mint` and credits `op:<operatorId>`.
 */
export function mintSwarmCredits(
  db: Database.Database,
  params: {
    operatorId: string;
    amountUnits: number;
    workspaceId: string;
    referenceType?: string;
    referenceId?: string;
    memo?: string;
    metadata?: Record<string, unknown>;
    idempotencyKey?: string;
    now?: string;
    requireAuditedWorkspace?: boolean;
  },
): ScJournalEntryRecord {
  if (!Number.isInteger(params.amountUnits) || params.amountUnits <= 0) {
    throw new SwarmError('INVALID_INPUT', `Mint amountUnits must be a positive integer (got ${params.amountUnits})`);
  }

  return postJournalEntry(db, {
    entryType: 'mint',
    currency: 'SC',
    workspaceId: params.workspaceId,
    referenceType: params.referenceType ?? 'issuance',
    referenceId: params.referenceId ?? null,
    memo: params.memo ?? `SC mint for ${params.operatorId} in ${params.workspaceId}`,
    metadata: params.metadata,
    idempotencyKey: params.idempotencyKey ?? null,
    now: params.now,
    requireAuditedWorkspace: params.requireAuditedWorkspace,
    legs: [
      { accountId: SYSTEM_MINT_ACCOUNT, deltaUnits: -params.amountUnits, touchActivity: false },
      { accountId: operatorAccountId(params.operatorId), deltaUnits: params.amountUnits, touchActivity: true },
    ],
  });
}

/**
 * Zero-sum peer-to-peer Swarm Credit transfer between two operators.
 * Permitted in BOTH public and private workspaces (never mints new SC).
 */
export function transferSwarmCredits(
  db: Database.Database,
  params: {
    fromOperatorId: string;
    toOperatorId: string;
    amountUnits: number;
    workspaceId?: string | null;
    referenceType?: string;
    referenceId?: string;
    memo?: string;
    metadata?: Record<string, unknown>;
    idempotencyKey?: string;
    now?: string;
  },
): ScJournalEntryRecord {
  const fromAcc = operatorAccountId(params.fromOperatorId);
  const toAcc = operatorAccountId(params.toOperatorId);
  if (fromAcc === toAcc) {
    throw new SwarmError('INVALID_INPUT', 'Cannot transfer Swarm Credits to the same operator');
  }
  if (!Number.isInteger(params.amountUnits) || params.amountUnits <= 0) {
    throw new SwarmError('INVALID_INPUT', `Transfer amountUnits must be a positive integer (got ${params.amountUnits})`);
  }

  return postJournalEntry(db, {
    entryType: 'transfer',
    currency: 'SC',
    workspaceId: params.workspaceId ?? null,
    referenceType: params.referenceType ?? 'p2p_transfer',
    referenceId: params.referenceId ?? null,
    memo: params.memo ?? `Zero-sum transfer ${fromAcc} -> ${toAcc}`,
    metadata: params.metadata,
    idempotencyKey: params.idempotencyKey ?? null,
    now: params.now,
    legs: [
      { accountId: fromAcc, deltaUnits: -params.amountUnits, touchActivity: true },
      { accountId: toAcc, deltaUnits: params.amountUnits, touchActivity: true },
    ],
  });
}

/** Lists recent journal entries affecting a specific operator (newest first). */
export function listOperatorLedgerEntries(
  db: Database.Database,
  operatorId: string,
  limit = 50,
): ScJournalEntryRecord[] {
  const accId = operatorAccountId(operatorId);
  const entryIds = db
    .prepare(`
      SELECT DISTINCT l.entry_id
      FROM sc_ledger_lines l
      JOIN sc_journal_entries j ON j.id = l.entry_id
      WHERE l.account_id = ?
      ORDER BY j.created_at DESC, j.id DESC
      LIMIT ?
    `)
    .all(accId, Math.max(1, Math.min(500, limit))) as Array<{ entry_id: string }>;

  return entryIds.map((r) => loadJournalEntry(db, r.entry_id));
}

/**
 * Audits full double-entry ledger integrity:
 *   - Every journal entry sums to 0 with >= 2 legs
 *   - Every account's cached `balance_units` equals the sum of its ledger lines
 *   - Global trial balance across all accounts equals 0
 *   - No operator/escrow account has negative balance
 *   - No `mint` entry references a private workspace or non-SC currency
 */
export function verifyLedgerIntegrity(db: Database.Database): LedgerIntegrityReport {
  ensureSystemAccounts(db);
  const violations: string[] = [];

  const accounts = db.prepare('SELECT * FROM sc_accounts').all() as any[];
  const entries = db.prepare('SELECT * FROM sc_journal_entries').all() as any[];
  const lineCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM sc_ledger_lines').get() as { cnt: number };

  // 1. Every journal entry sums to 0 and has >= 2 lines
  const unbalancedEntries = db
    .prepare(`
      SELECT j.id, COUNT(l.id) AS leg_count, COALESCE(SUM(l.delta_units), 0) AS net_delta
      FROM sc_journal_entries j
      LEFT JOIN sc_ledger_lines l ON l.entry_id = j.id
      GROUP BY j.id
      HAVING COUNT(l.id) < 2 OR COALESCE(SUM(l.delta_units), 0) <> 0
    `)
    .all() as Array<{ id: string; leg_count: number; net_delta: number }>;

  for (const row of unbalancedEntries) {
    violations.push(`Entry ${row.id} unbalanced (legs=${row.leg_count}, sum=${row.net_delta})`);
  }

  // 2. Account balance reconciliation against immutable lines
  const lineSums = new Map<string, number>();
  const sumRows = db
    .prepare('SELECT account_id, COALESCE(SUM(delta_units), 0) AS total FROM sc_ledger_lines GROUP BY account_id')
    .all() as Array<{ account_id: string; total: number }>;
  for (const r of sumRows) {
    lineSums.set(r.account_id, Number(r.total));
  }

  let trialBalance = 0;
  let circulatingUnits = 0;
  let totalMintedUnits = 0;
  let totalBurnedUnits = 0;
  let totalDemurrageUnits = 0;

  for (const a of accounts) {
    const bal = Number(a.balance_units);
    const expected = lineSums.get(a.account_id) ?? 0;
    trialBalance += bal;

    if (bal !== expected) {
      violations.push(`Account ${a.account_id} balance mismatch: stored=${bal}, sum_lines=${expected}`);
    }
    if ((a.account_type === 'operator' || a.account_type === 'escrow') && bal < 0) {
      violations.push(`Account ${a.account_id} has negative balance: ${bal}`);
    }
    if (a.currency !== 'SC') {
      violations.push(`Account ${a.account_id} violates SC currency firewall: ${a.currency}`);
    }

    if (a.account_type === 'operator' || a.account_type === 'escrow') {
      circulatingUnits += bal;
    } else if (a.account_id === SYSTEM_MINT_ACCOUNT) {
      totalMintedUnits = -bal;
    } else if (a.account_id === SYSTEM_BURN_ACCOUNT) {
      totalBurnedUnits = bal;
    } else if (a.account_id === SYSTEM_DEMURRAGE_ACCOUNT) {
      totalDemurrageUnits = bal;
    }
  }

  if (trialBalance !== 0) {
    violations.push(`Global trial balance non-zero: ${trialBalance}`);
  }

  // 3. Mint entries must strictly reference public workspaces
  const illegalMints = db
    .prepare(`
      SELECT j.id, j.workspace_id, w.visibility
      FROM sc_journal_entries j
      LEFT JOIN workspaces w ON w.id = j.workspace_id
      WHERE j.entry_type = 'mint'
        AND (j.workspace_id IS NULL OR w.id IS NULL OR w.visibility <> 'public')
    `)
    .all() as Array<{ id: string; workspace_id: string | null; visibility: string | null }>;

  for (const row of illegalMints) {
    violations.push(
      `Illegal mint entry ${row.id}: workspace=${row.workspace_id ?? 'NULL'}, visibility=${row.visibility ?? 'MISSING'}`,
    );
  }

  return {
    ok: violations.length === 0,
    total_accounts: accounts.length,
    total_entries: entries.length,
    total_lines: Number(lineCountRow.cnt),
    trial_balance_units: trialBalance,
    circulating_supply_units: circulatingUnits,
    circulating_supply_sc: unitsToSc(circulatingUnits),
    total_minted_units: totalMintedUnits,
    total_minted_sc: unitsToSc(totalMintedUnits),
    total_burned_units: totalBurnedUnits,
    total_burned_sc: unitsToSc(totalBurnedUnits),
    total_demurrage_units: totalDemurrageUnits,
    total_demurrage_sc: unitsToSc(totalDemurrageUnits),
    violations,
  };
}
