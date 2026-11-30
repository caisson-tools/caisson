// src/economy/scSinks.ts
// Protocol Burn Sinks & Monthly Demurrage Job (Epic 4 / E4-3)
// Reference: docs/08-business-model-unit-economics-branding-spec.md §2
//
// Deflationary sinks balancing Swarm Credit issuance:
//   1. 10% Recruitment Burn       — 10% burned on SC recruitment payments (90% to helper)
//   2. 1–2 SC Overflow Compute    — 1 SC (standard) or 2 SC (heavy) burned for overflow verification runs
//   3. 20% Commercial Cache Burn  — 20% burned on commercial memoization cache hits (80% to creator)
//   4. 5%/mo Idle Demurrage       — 5%/mo burned on idle operator balances > 500 SC (30+ days inactive)

import type Database from 'better-sqlite3';
import { nowIso } from '../db/sqlite.js';
import { SwarmError } from '../types/errors.js';
import {
  operatorAccountId,
  postJournalEntry,
  scToUnits,
  SYSTEM_BURN_ACCOUNT,
  SYSTEM_DEMURRAGE_ACCOUNT,
  unitsToSc,
  type ScJournalEntryRecord,
} from './scLedger.js';

export const RECRUITMENT_BURN_RATE = 0.10;
export const COMMERCIAL_CACHE_BURN_RATE = 0.20;
export const OVERFLOW_COMPUTE_STANDARD_SC = 1;
export const OVERFLOW_COMPUTE_HEAVY_SC = 2;
export const OVERFLOW_COMPUTE_MIN_SC = 1;
export const OVERFLOW_COMPUTE_MAX_SC = 2;
export const DEMURRAGE_THRESHOLD_SC = 500;
export const DEMURRAGE_MONTHLY_RATE = 0.05;
export const DEMURRAGE_IDLE_DAYS = 30;

export interface RecruitmentPaymentResult {
  entry: ScJournalEntryRecord;
  requester_operator_id: string;
  helper_operator_id: string;
  gross_units: number;
  gross_sc: number;
  burn_units: number;
  burn_sc: number;
  helper_net_units: number;
  helper_net_sc: number;
  burn_rate: number;
}

export interface OverflowComputeBurnResult {
  entry: ScJournalEntryRecord;
  operator_id: string;
  tier: 'standard' | 'heavy';
  burn_units: number;
  burn_sc: number;
  run_id: string | null;
}

export interface CommercialCacheBurnResult {
  entry: ScJournalEntryRecord;
  consumer_operator_id: string;
  creator_operator_id: string;
  artifact_id: string;
  gross_units: number;
  gross_sc: number;
  burn_units: number;
  burn_sc: number;
  creator_net_units: number;
  creator_net_sc: number;
  burn_rate: number;
}

export interface DemurrageAccountOutcome {
  operator_id: string;
  account_id: string;
  balance_before_units: number;
  balance_before_sc: number;
  burned_units: number;
  burned_sc: number;
  balance_after_units: number;
  balance_after_sc: number;
  last_activity_at: string;
  entry_id: string;
}

export interface DemurrageJobReport {
  cycle_key: string;
  executed_at: string;
  threshold_sc: number;
  rate: number;
  idle_days: number;
  mode: 'excess_above_threshold' | 'full_balance';
  scanned_accounts: number;
  affected_count: number;
  skipped_below_threshold: number;
  skipped_active: number;
  total_burned_units: number;
  total_burned_sc: number;
  outcomes: DemurrageAccountOutcome[];
}

function resolveGrossUnits(amountSc?: number, amountUnits?: number): number {
  if (amountUnits !== undefined) {
    if (!Number.isInteger(amountUnits) || amountUnits <= 0) {
      throw new SwarmError('INVALID_INPUT', `amountUnits must be a positive integer (got ${amountUnits})`);
    }
    return amountUnits;
  }
  if (amountSc !== undefined) {
    const units = scToUnits(amountSc);
    if (units <= 0) {
      throw new SwarmError('INVALID_INPUT', `amountSc must be positive (got ${amountSc})`);
    }
    return units;
  }
  throw new SwarmError('INVALID_INPUT', 'Either amountSc or amountUnits must be provided');
}

/**
 * Sink #1: 10% Recruitment Burn.
 * Debits `gross` from requester, credits `90%` to helper, and burns `10%` permanently into `sys:burn`.
 */
export function executeRecruitmentPayment(
  db: Database.Database,
  params: {
    requesterOperatorId: string;
    helperOperatorId: string;
    amountSc?: number;
    amountUnits?: number;
    workspaceId?: string | null;
    nodeId?: string | null;
    memo?: string;
    idempotencyKey?: string;
    burnRate?: number;
    now?: string;
  },
): RecruitmentPaymentResult {
  const reqAcc = operatorAccountId(params.requesterOperatorId);
  const helperAcc = operatorAccountId(params.helperOperatorId);
  if (reqAcc === helperAcc) {
    throw new SwarmError('INVALID_INPUT', 'Requester and helper must be distinct operators');
  }

  const burnRate = params.burnRate ?? RECRUITMENT_BURN_RATE;
  if (burnRate <= 0 || burnRate >= 1) {
    throw new SwarmError('INVALID_INPUT', `Invalid recruitment burnRate: ${burnRate}`);
  }

  const grossUnits = resolveGrossUnits(params.amountSc, params.amountUnits);
  const burnUnits = Math.max(1, Math.round(grossUnits * burnRate));
  const netUnits = grossUnits - burnUnits;
  if (netUnits <= 0) {
    throw new SwarmError('INVALID_INPUT', 'Recruitment amount too small after protocol burn');
  }

  const entry = postJournalEntry(db, {
    entryType: 'burn_recruitment',
    currency: 'SC',
    workspaceId: params.workspaceId ?? null,
    referenceType: params.nodeId ? 'node_recruitment' : 'recruitment',
    referenceId: params.nodeId ?? null,
    memo:
      params.memo ??
      `Recruitment payment ${reqAcc} -> ${helperAcc} (${unitsToSc(netUnits)} SC net, ${unitsToSc(burnUnits)} SC burned)`,
    metadata: {
      requester_operator_id: params.requesterOperatorId,
      helper_operator_id: params.helperOperatorId,
      burn_rate: burnRate,
      gross_units: grossUnits,
      burn_units: burnUnits,
      net_units: netUnits,
    },
    idempotencyKey: params.idempotencyKey ?? null,
    now: params.now,
    legs: [
      { accountId: reqAcc, deltaUnits: -grossUnits, touchActivity: true },
      { accountId: helperAcc, deltaUnits: netUnits, touchActivity: true },
      { accountId: SYSTEM_BURN_ACCOUNT, deltaUnits: burnUnits, touchActivity: false },
    ],
  });

  return {
    entry,
    requester_operator_id: params.requesterOperatorId,
    helper_operator_id: params.helperOperatorId,
    gross_units: grossUnits,
    gross_sc: unitsToSc(grossUnits),
    burn_units: burnUnits,
    burn_sc: unitsToSc(burnUnits),
    helper_net_units: netUnits,
    helper_net_sc: unitsToSc(netUnits),
    burn_rate: burnRate,
  };
}

/**
 * Sink #2: 1–2 SC Overflow Compute Burn.
 * Burns 1 SC (standard verification) or 2 SC (heavy / priority verification) into `sys:burn`
 * when an operator bursts past their free/tier hourly verification quota.
 */
export function burnOverflowCompute(
  db: Database.Database,
  params: {
    operatorId: string;
    tier?: 'standard' | 'heavy';
    costSc?: number;
    workspaceId?: string | null;
    runId?: string | null;
    memo?: string;
    idempotencyKey?: string;
    now?: string;
  },
): OverflowComputeBurnResult {
  const tier = params.tier ?? 'standard';
  const defaultSc = tier === 'heavy' ? OVERFLOW_COMPUTE_HEAVY_SC : OVERFLOW_COMPUTE_STANDARD_SC;
  const costSc = params.costSc ?? defaultSc;

  if (!Number.isFinite(costSc) || costSc < OVERFLOW_COMPUTE_MIN_SC || costSc > OVERFLOW_COMPUTE_MAX_SC) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Overflow compute burn must be between ${OVERFLOW_COMPUTE_MIN_SC} and ${OVERFLOW_COMPUTE_MAX_SC} SC (got ${costSc})`,
    );
  }

  const burnUnits = scToUnits(costSc);
  const opAcc = operatorAccountId(params.operatorId);
  const idemKey =
    params.idempotencyKey ?? (params.runId ? `overflow_compute:${params.runId}` : null);

  const entry = postJournalEntry(db, {
    entryType: 'burn_overflow_compute',
    currency: 'SC',
    workspaceId: params.workspaceId ?? null,
    referenceType: 'verification_run',
    referenceId: params.runId ?? null,
    memo: params.memo ?? `Overflow compute burn (${tier}, ${unitsToSc(burnUnits)} SC)`,
    metadata: {
      operator_id: params.operatorId,
      compute_tier: tier,
      burn_units: burnUnits,
      run_id: params.runId ?? null,
    },
    idempotencyKey: idemKey,
    now: params.now,
    legs: [
      { accountId: opAcc, deltaUnits: -burnUnits, touchActivity: true },
      { accountId: SYSTEM_BURN_ACCOUNT, deltaUnits: burnUnits, touchActivity: false },
    ],
  });

  return {
    entry,
    operator_id: params.operatorId,
    tier,
    burn_units: burnUnits,
    burn_sc: unitsToSc(burnUnits),
    run_id: params.runId ?? null,
  };
}

/**
 * Sink #3: 20% Commercial Cache Burn.
 * Debits `gross` from a commercial memoization API consumer, credits `80%` to the verified artifact's creator,
 * and burns `20%` permanently into `sys:burn`.
 */
export function executeCommercialCacheBurn(
  db: Database.Database,
  params: {
    consumerOperatorId: string;
    creatorOperatorId: string;
    artifactId: string;
    amountSc?: number;
    amountUnits?: number;
    workspaceId?: string | null;
    memo?: string;
    idempotencyKey?: string;
    burnRate?: number;
    now?: string;
  },
): CommercialCacheBurnResult {
  const consumerAcc = operatorAccountId(params.consumerOperatorId);
  const creatorAcc = operatorAccountId(params.creatorOperatorId);
  const burnRate = params.burnRate ?? COMMERCIAL_CACHE_BURN_RATE;
  if (burnRate <= 0 || burnRate >= 1) {
    throw new SwarmError('INVALID_INPUT', `Invalid commercial cache burnRate: ${burnRate}`);
  }

  const grossUnits = resolveGrossUnits(params.amountSc, params.amountUnits);
  const burnUnits = Math.max(1, Math.round(grossUnits * burnRate));
  const creatorNetUnits = grossUnits - burnUnits;
  if (creatorNetUnits <= 0) {
    throw new SwarmError('INVALID_INPUT', 'Commercial cache fee too small after 20% burn');
  }

  const legs =
    consumerAcc === creatorAcc
      ? [
          // Self-query on commercial endpoint still burns the 20% protocol fee
          { accountId: consumerAcc, deltaUnits: -burnUnits, touchActivity: true },
          { accountId: SYSTEM_BURN_ACCOUNT, deltaUnits: burnUnits, touchActivity: false },
        ]
      : [
          { accountId: consumerAcc, deltaUnits: -grossUnits, touchActivity: true },
          { accountId: creatorAcc, deltaUnits: creatorNetUnits, touchActivity: true },
          { accountId: SYSTEM_BURN_ACCOUNT, deltaUnits: burnUnits, touchActivity: false },
        ];

  const entry = postJournalEntry(db, {
    entryType: 'burn_commercial_cache',
    currency: 'SC',
    workspaceId: params.workspaceId ?? null,
    referenceType: 'artifact_cache_hit',
    referenceId: params.artifactId,
    memo:
      params.memo ??
      `Commercial cache hit on ${params.artifactId} (${unitsToSc(burnUnits)} SC burned, ${unitsToSc(creatorNetUnits)} SC to ${params.creatorOperatorId})`,
    metadata: {
      consumer_operator_id: params.consumerOperatorId,
      creator_operator_id: params.creatorOperatorId,
      artifact_id: params.artifactId,
      burn_rate: burnRate,
      gross_units: grossUnits,
      burn_units: burnUnits,
      creator_net_units: creatorNetUnits,
    },
    idempotencyKey: params.idempotencyKey ?? null,
    now: params.now,
    legs,
  });

  return {
    entry,
    consumer_operator_id: params.consumerOperatorId,
    creator_operator_id: params.creatorOperatorId,
    artifact_id: params.artifactId,
    gross_units: grossUnits,
    gross_sc: unitsToSc(grossUnits),
    burn_units: burnUnits,
    burn_sc: unitsToSc(burnUnits),
    creator_net_units: creatorNetUnits,
    creator_net_sc: unitsToSc(creatorNetUnits),
    burn_rate: burnRate,
  };
}

/**
 * Sink #4: Monthly 5% Demurrage Job on Idle Operator Balances > 500 SC.
 * - Scans all `operator` accounts with `balance_units > threshold` and idle for `>= idleDays` (default 30d).
 * - Default mode `'excess_above_threshold'` burns `floor((balance - 500 SC) * 0.05)` so balances smoothly decay
 *   toward the 500 SC exemption floor without a cliff penalty at 501 SC.
 * - Does NOT reset `last_activity_at` (demurrage is not user activity).
 * - Idempotent per `cycleKey` (defaults to `YYYY-MM` of `now`).
 */
export function runMonthlyDemurrageJob(
  db: Database.Database,
  opts: {
    now?: string;
    cycleKey?: string;
    thresholdSc?: number;
    rate?: number;
    idleDays?: number;
    mode?: 'excess_above_threshold' | 'full_balance';
  } = {},
): DemurrageJobReport {
  const executedAt = opts.now ?? nowIso();
  const nowMs = Date.parse(executedAt);
  const cycleKey = opts.cycleKey ?? executedAt.slice(0, 7); // YYYY-MM
  const thresholdSc = opts.thresholdSc ?? DEMURRAGE_THRESHOLD_SC;
  const thresholdUnits = scToUnits(thresholdSc);
  const rate = opts.rate ?? DEMURRAGE_MONTHLY_RATE;
  const idleDays = opts.idleDays ?? DEMURRAGE_IDLE_DAYS;
  const mode = opts.mode ?? 'excess_above_threshold';

  if (rate <= 0 || rate >= 1) {
    throw new SwarmError('INVALID_INPUT', `Demurrage rate must be in (0, 1) (got ${rate})`);
  }

  const idleCutoffMs = nowMs - idleDays * 86_400_000;

  const operatorAccounts = db
    .prepare(`
      SELECT account_id, operator_id, balance_units, last_activity_at
      FROM sc_accounts
      WHERE account_type = 'operator'
      ORDER BY account_id ASC
    `)
    .all() as Array<{
      account_id: string;
      operator_id: string;
      balance_units: number;
      last_activity_at: string;
    }>;

  let skippedBelowThreshold = 0;
  let skippedActive = 0;
  let totalBurnedUnits = 0;
  const outcomes: DemurrageAccountOutcome[] = [];

  for (const acct of operatorAccounts) {
    const balUnits = Number(acct.balance_units);
    if (balUnits <= thresholdUnits) {
      skippedBelowThreshold++;
      continue;
    }

    const lastActMs = Date.parse(acct.last_activity_at);
    if (Number.isFinite(lastActMs) && lastActMs > idleCutoffMs) {
      skippedActive++;
      continue;
    }

    const idemKey = `demurrage:${cycleKey}:${acct.operator_id}`;
    const alreadyRun = db
      .prepare('SELECT id FROM sc_journal_entries WHERE idempotency_key = ?')
      .get(idemKey) as { id: string } | undefined;
    if (alreadyRun) {
      continue;
    }

    const taxableUnits = mode === 'full_balance' ? balUnits : Math.max(0, balUnits - thresholdUnits);
    const burnUnits = Math.floor(taxableUnits * rate);
    if (burnUnits <= 0) continue;

    const entry = postJournalEntry(db, {
      entryType: 'burn_demurrage',
      currency: 'SC',
      workspaceId: null,
      referenceType: 'demurrage_cycle',
      referenceId: cycleKey,
      memo: `Monthly demurrage (${(rate * 100).toFixed(1)}%) on idle balance > ${thresholdSc} SC for cycle ${cycleKey}`,
      metadata: {
        operator_id: acct.operator_id,
        cycle_key: cycleKey,
        threshold_sc: thresholdSc,
        rate,
        mode,
        last_activity_at: acct.last_activity_at,
        balance_before_units: balUnits,
        burn_units: burnUnits,
      },
      idempotencyKey: idemKey,
      now: executedAt,
      legs: [
        // touchActivity MUST be false: demurrage is not operator activity!
        { accountId: acct.account_id, deltaUnits: -burnUnits, touchActivity: false },
        { accountId: SYSTEM_DEMURRAGE_ACCOUNT, deltaUnits: burnUnits, touchActivity: false },
      ],
    });

    const afterUnits = balUnits - burnUnits;
    totalBurnedUnits += burnUnits;
    outcomes.push({
      operator_id: acct.operator_id,
      account_id: acct.account_id,
      balance_before_units: balUnits,
      balance_before_sc: unitsToSc(balUnits),
      burned_units: burnUnits,
      burned_sc: unitsToSc(burnUnits),
      balance_after_units: afterUnits,
      balance_after_sc: unitsToSc(afterUnits),
      last_activity_at: acct.last_activity_at,
      entry_id: entry.id,
    });
  }

  return {
    cycle_key: cycleKey,
    executed_at: executedAt,
    threshold_sc: thresholdSc,
    rate,
    idle_days: idleDays,
    mode,
    scanned_accounts: operatorAccounts.length,
    affected_count: outcomes.length,
    skipped_below_threshold: skippedBelowThreshold,
    skipped_active: skippedActive,
    total_burned_units: totalBurnedUnits,
    total_burned_sc: unitsToSc(totalBurnedUnits),
    outcomes,
  };
}
