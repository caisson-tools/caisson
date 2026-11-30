// src/economy/scMinting.ts
// Downstream-Utility Swarm Credit Issuance & Dual Sybil Gate (Epic 4 / E4-2)
// Reference: docs/08-business-model-unit-economics-branding-spec.md §2
//
// Formula:
//   SC_mint(o) = max(0,
//     sum_{a in V_o} [ M_base(a) + min(4 * M_base(a), 15 * sum_{k=1..n_a} w_eff(o_k, o) / sqrt(k)) ]
//     + sum_{d in D_o} min(20, 4 * sum_{o' != o} w_eff(o', o))
//     + sum_{f in F_o} 20
//     - P_slop(o)
//   )
//
// Base Mint M_base:
//   Leaf = 5 SC, Mid-DAG = 10 SC, Root Closure = 25 SC, Verified Counterexample / Audit Defect = 20 SC.
//
// Dual Sybil Gate:
//   w_eff(o', o) = tau(o') * (1 - clamp(2 * (e_{o'->o} - 0.5), 0, 1))
//   - tau(o') = 0.1 for new/unbonded accounts until identity_bonded = true AND >= 3 public verified merges, then 1.0
//   - e_{o'->o} = fraction of o''s outgoing external citations targeting o; > 50% linearly decays weight to 0.

import type Database from 'better-sqlite3';
import { nowIso } from '../db/sqlite.js';
import {
  checkWorkspaceMintEligibility,
  ensureOperatorAccount,
  mintSwarmCredits,
  scToUnits,
  unitsToSc,
} from './scLedger.js';

export type ArtifactMintTier = 'leaf' | 'mid_dag' | 'root_closure' | 'counterexample' | 'audit_defect';

export const BASE_MINT_SC: Readonly<Record<ArtifactMintTier, number>> = {
  leaf: 5,
  mid_dag: 10,
  root_closure: 25,
  counterexample: 20,
  audit_defect: 20,
};

export const REUSE_COEFF_SC = 15;
export const REUSE_CAP_MULTIPLIER = 4;
export const DEAD_END_COEFF_SC = 4;
export const DEAD_END_CAP_SC = 20;
export const NEW_ACCOUNT_TAU = 0.1;
export const TRUSTED_ACCOUNT_TAU = 1.0;
export const TRUST_MIN_PUBLIC_MERGES = 3;

export interface SlopPenaltyConfig {
  precheckBypassSc: number;
  abandonedLeaseSc: number;
  unprecheckedFailSc: number;
}

export const DEFAULT_SLOP_PENALTY_CONFIG: Readonly<SlopPenaltyConfig> = {
  precheckBypassSc: 10,
  abandonedLeaseSc: 5,
  unprecheckedFailSc: 5,
};

export interface OperatorTrustStatus {
  operator_id: string;
  identity_bonded: boolean;
  public_verified_merges: number;
  tau: number;
}

export interface CitationWeightTrace {
  citer_operator_id: string;
  target_operator_id: string;
  tau: number;
  exclusivity: number;
  exclusivity_multiplier: number;
  w_eff: number;
}

export interface ArtifactIssuanceDetail {
  artifact_id: string;
  workspace_id: string;
  node_id: string;
  tier: ArtifactMintTier;
  base_sc: number;
  reuse_cap_sc: number;
  raw_reuse_sc: number;
  capped_reuse_sc: number;
  total_sc: number;
  external_citers: CitationWeightTrace[];
  self_citations_excluded: number;
}

export interface DeadEndIssuanceDetail {
  artifact_id: string;
  workspace_id: string;
  node_id: string;
  raw_sc: number;
  capped_sc: number;
  external_consumers: CitationWeightTrace[];
  self_exposures_excluded: number;
}

export interface OperatorIssuanceBreakdown {
  operator_id: string;
  trust: OperatorTrustStatus;
  base_sc: number;
  downstream_reuse_sc: number;
  dead_end_sc: number;
  audit_defect_sc: number;
  gross_sc: number;
  slop_penalty_sc: number;
  slop_details: {
    precheck_bypasses: number;
    abandoned_leases: number;
    unprechecked_fails: number;
  };
  net_mint_sc: number;
  net_mint_units: number;
  self_citations_excluded: number;
  artifacts: ArtifactIssuanceDetail[];
  dead_ends: DeadEndIssuanceDetail[];
  audit_defects_caught: number;
}

export interface SwarmIssuanceReport {
  generated_at: string;
  scope_workspace_id: string | null;
  eligible_workspaces: string[];
  excluded_workspaces: Array<{ workspace_id: string; reason: string }>;
  operators: OperatorIssuanceBreakdown[];
  total_net_mint_sc: number;
  total_net_mint_units: number;
}

export interface MintSettlementItem {
  operator_id: string;
  workspace_id: string;
  target_units: number;
  previously_minted_units: number;
  newly_minted_units: number;
  newly_minted_sc: number;
  entry_id: string | null;
}

export interface MintSettlementResult {
  settled_at: string;
  workspace_id: string;
  total_newly_minted_units: number;
  total_newly_minted_sc: number;
  items: MintSettlementItem[];
}

export interface IssuanceOptions {
  /** Restrict calculation to a single workspace ID or slug (defaults to all eligible public workspaces). */
  workspaceId?: string;
  /** Override current timestamp (ISO-8601) for deterministic expired-lease checks. */
  now?: string;
  /** Custom slop penalty weights (defaults to DEFAULT_SLOP_PENALTY_CONFIG). */
  slopConfig?: Partial<SlopPenaltyConfig>;
  /** Whether to require verified FormalizationAudit when audit nodes exist (default: true). */
  requireAuditedWorkspace?: boolean;
}

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function round4(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

/**
 * Pure Dual Sybil Gate weight function from Doc 08 §2:
 *   `w_eff(o', o) = tau(o') * (1 - clamp(2 * (e_{o'->o} - 0.5), 0, 1))`
 */
export function computeExclusivityMultiplier(exclusivity: number): number {
  const e = clamp(exclusivity, 0, 1);
  return 1 - clamp(2 * (e - 0.5), 0, 1);
}

/**
 * Computes `w_eff(o', o)` from citer trust `tau` and citation exclusivity `e_{o' -> o}`.
 */
export function computeEffectiveCitationWeight(tau: number, exclusivity: number): number {
  return clamp(tau, 0, 1) * computeExclusivityMultiplier(exclusivity);
}

/**
 * Computes `tau(o')` for an operator:
 *   `0.1` for new/unbonded accounts until BOTH `identity_bonded === true` AND `public_verified_merges >= 3`,
 *   at which point `tau` graduates to `1.0`.
 */
export function computeTrustTau(identityBonded: boolean, publicVerifiedMerges: number): number {
  return identityBonded && publicVerifiedMerges >= TRUST_MIN_PUBLIC_MERGES
    ? TRUSTED_ACCOUNT_TAU
    : NEW_ACCOUNT_TAU;
}

/**
 * Computes concave reuse bonus for a single verified artifact given effective weights of distinct external citers:
 *   `min(4 * M_base, 15 * sum_{k=1..n} w_eff(o_k, o) / sqrt(k))`
 * Weights are sorted descending so honest high-trust citers are never diluted by low-trust sybils arriving earlier.
 */
export function computeConcaveReuseBonus(baseSc: number, externalWeights: number[]): {
  rawSc: number;
  cappedSc: number;
  capSc: number;
} {
  const capSc = REUSE_CAP_MULTIPLIER * baseSc;
  const sorted = [...externalWeights].filter((w) => w > 0).sort((a, b) => b - a);
  let sum = 0;
  for (let i = 0; i < sorted.length; i++) {
    sum += sorted[i] / Math.sqrt(i + 1);
  }
  const rawSc = REUSE_COEFF_SC * sum;
  const cappedSc = Math.min(capSc, rawSc);
  return { rawSc, cappedSc, capSc };
}

/**
 * Computes dead-end consultation bonus:
 *   `min(20, 4 * sum_{o' != o} w_eff(o', o))`
 */
export function computeDeadEndBonus(externalWeights: number[]): {
  rawSc: number;
  cappedSc: number;
  capSc: number;
} {
  const sum = externalWeights.filter((w) => w > 0).reduce((acc, w) => acc + w, 0);
  const rawSc = DEAD_END_COEFF_SC * sum;
  const cappedSc = Math.min(DEAD_END_CAP_SC, rawSc);
  return { rawSc, cappedSc, capSc: DEAD_END_CAP_SC };
}

/**
 * Classifies a verified artifact into its Doc 08 §2 base-mint tier:
 *   - Explicit override via `node.bounty_config.sc_tier` (if valid)
 *   - `Counterexample` node -> `'counterexample'` (20 SC)
 *   - `Goal` / `Conjecture` / `RootClosure` / terminal node with `depends_on` parents & no `depends_on` children -> `'root_closure'` (25 SC)
 *   - Node with no `depends_on` parents & no `depends_on` children -> `'leaf'` (5 SC) unless `mid_dag`
 *   - Intermediate node with `depends_on` parents or children -> `'mid_dag'` (10 SC)
 *   - Foundational leaf (0 `depends_on` parents, has `depends_on` children) -> `'leaf'` (5 SC)
 */
export function classifyArtifactMintTier(
  node: any,
  artifact: any,
  dependsParentsCount: number,
  dependsChildrenCount: number,
): ArtifactMintTier {
  const bountyCfg = safeJsonParse<Record<string, unknown>>(node?.bounty_config, {});
  const explicit = bountyCfg.sc_tier;
  if (
    explicit === 'leaf' ||
    explicit === 'mid_dag' ||
    explicit === 'root_closure' ||
    explicit === 'counterexample' ||
    explicit === 'audit_defect'
  ) {
    return explicit;
  }

  const nodeType = String(node?.type ?? '');
  if (nodeType === 'Counterexample') {
    return 'counterexample';
  }
  if (nodeType === 'FormalizationAudit') {
    return 'audit_defect';
  }
  if (
    nodeType === 'Goal' ||
    nodeType === 'RootClosure' ||
    nodeType === 'Conjecture' ||
    (dependsParentsCount > 0 && dependsChildrenCount === 0)
  ) {
    return 'root_closure';
  }
  if (artifact?.artifact_type === 'literature_check') {
    return 'leaf';
  }
  if (dependsParentsCount > 0 && dependsChildrenCount > 0) {
    return 'mid_dag';
  }
  return 'leaf';
}

/**
 * Computes global `tau(o)` trust status for an operator across all eligible audited/sponsored public workspaces.
 */
export function getOperatorTrustStatus(db: Database.Database, operatorId: string): OperatorTrustStatus {
  const acct = db
    .prepare('SELECT identity_bonded FROM sc_accounts WHERE operator_id = ?')
    .get(operatorId) as { identity_bonded: number } | undefined;
  const bonded = Number(acct?.identity_bonded ?? 0) === 1;

  const mergeRow = db
    .prepare(`
      SELECT COUNT(*) AS cnt
      FROM artifacts a
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE ag.operator_id = ?
        AND a.artifact_type <> 'dead_end'
        AND w.visibility = 'public'
        AND w.sc_minting_policy IN ('audited_public', 'sponsored_public')
    `)
    .get(operatorId) as { cnt: number };

  const merges = Number(mergeRow?.cnt ?? 0);
  return {
    operator_id: operatorId,
    identity_bonded: bonded,
    public_verified_merges: merges,
    tau: computeTrustTau(bonded, merges),
  };
}

/**
 * Evaluates the Doc 08 §2 concave `SC_mint(o)` formula across eligible audited/sponsored public workspaces
 * (or a specific workspace), enforcing:
 *   - Strict exclusion of private workspaces (`0.00 SC` global minting)
 *   - Strict exclusion of unaudited Lemma/Conjecture nodes blocked by an unverified FormalizationAudit
 *   - Strict exclusion of same-operator self-citations (even across multiple agents of the same operator)
 *   - Dual Sybil Gate: `tau(o')` trust ramp + `e_{o'->o}` citation exclusivity linear decay
 *   - Slop penalties (`PRECHECK_FAILED`, expired/abandoned leases, unprechecked fails) floored at 0 SC
 */
export function computeSwarmCreditIssuance(
  db: Database.Database,
  opts: IssuanceOptions = {},
): SwarmIssuanceReport {
  const generatedAt = opts.now ?? nowIso();
  const slopCfg: SlopPenaltyConfig = {
    ...DEFAULT_SLOP_PENALTY_CONFIG,
    ...(opts.slopConfig ?? {}),
  };
  const requireAudited = opts.requireAuditedWorkspace ?? true;

  // 1. Identify eligible vs excluded workspaces
  const allWorkspaces = opts.workspaceId
    ? (db.prepare('SELECT * FROM workspaces WHERE id = ? OR slug = ?').all(opts.workspaceId, opts.workspaceId) as any[])
    : (db.prepare('SELECT * FROM workspaces').all() as any[]);

  const scopeWsId = opts.workspaceId ? (allWorkspaces[0]?.id ?? opts.workspaceId) : null;

  const eligibleWsIds = new Set<string>();
  const excludedWorkspaces: Array<{ workspace_id: string; reason: string }> = [];

  for (const ws of allWorkspaces) {
    const check = checkWorkspaceMintEligibility(db, ws.id, { requireAudited });
    if (check.eligible) {
      eligibleWsIds.add(ws.id);
    } else {
      excludedWorkspaces.push({
        workspace_id: ws.id,
        reason: check.reason ?? 'Not eligible for global SC minting',
      });
    }
  }

  // Load agent -> operator map
  const agents = db.prepare('SELECT id, operator_id FROM agent_identities').all() as Array<{
    id: string;
    operator_id: string;
  }>;
  const agentToOp = new Map<string, string>(agents.map((a) => [a.id, a.operator_id]));

  // Load bonded flags from sc_accounts
  const scAccounts = db.prepare('SELECT operator_id, identity_bonded FROM sc_accounts WHERE operator_id IS NOT NULL').all() as Array<{
    operator_id: string;
    identity_bonded: number;
  }>;
  const bondedByOp = new Map<string, boolean>(scAccounts.map((a) => [a.operator_id, Number(a.identity_bonded) === 1]));

  // Compute global public verified merge count per operator (for tau trust ramp across all eligible public workspaces)
  const globalMergeRows = db
    .prepare(`
      SELECT ag.operator_id, COUNT(*) AS cnt
      FROM artifacts a
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.artifact_type <> 'dead_end'
        AND w.visibility = 'public'
        AND w.sc_minting_policy IN ('audited_public', 'sponsored_public')
      GROUP BY ag.operator_id
    `)
    .all() as Array<{ operator_id: string; cnt: number }>;
  const globalMergesByOp = new Map<string, number>(globalMergeRows.map((r) => [r.operator_id, Number(r.cnt)]));

  const getTrust = (opId: string): OperatorTrustStatus => {
    const bonded = bondedByOp.get(opId) ?? false;
    const merges = globalMergesByOp.get(opId) ?? 0;
    return {
      operator_id: opId,
      identity_bonded: bonded,
      public_verified_merges: merges,
      tau: computeTrustTau(bonded, merges),
    };
  };

  if (eligibleWsIds.size === 0) {
    return {
      generated_at: generatedAt,
      scope_workspace_id: scopeWsId,
      eligible_workspaces: [],
      excluded_workspaces: excludedWorkspaces,
      operators: [],
      total_net_mint_sc: 0,
      total_net_mint_units: 0,
    };
  }

  const wsIdList = Array.from(eligibleWsIds);
  const wsPlaceholders = wsIdList.map(() => '?').join(',');

  // Load nodes and edges for eligible workspaces
  const nodes = db
    .prepare(`SELECT * FROM nodes WHERE workspace_id IN (${wsPlaceholders})`)
    .all(...wsIdList) as any[];
  const nodeById = new Map<string, any>(nodes.map((n) => [n.id, n]));

  const edges = db
    .prepare(`SELECT * FROM node_edges WHERE workspace_id IN (${wsPlaceholders})`)
    .all(...wsIdList) as Array<{
      workspace_id: string;
      parent_node_id: string;
      child_node_id: string;
      edge_type: string;
    }>;

  const dependsParentsCount = new Map<string, number>();
  const dependsChildrenCount = new Map<string, number>();
  const unauditedNodeIds = new Set<string>();

  for (const e of edges) {
    if (e.edge_type === 'depends_on') {
      dependsParentsCount.set(e.child_node_id, (dependsParentsCount.get(e.child_node_id) ?? 0) + 1);
      dependsChildrenCount.set(e.parent_node_id, (dependsChildrenCount.get(e.parent_node_id) ?? 0) + 1);
    } else if (e.edge_type === 'audits') {
      const auditNode = nodeById.get(e.parent_node_id);
      if (requireAudited && auditNode && auditNode.status !== 'verified') {
        unauditedNodeIds.add(e.child_node_id);
      }
    }
  }

  // Load artifacts in eligible workspaces (excluding those attached to unaudited gated nodes)
  const rawArtifacts = db
    .prepare(`SELECT * FROM artifacts WHERE workspace_id IN (${wsPlaceholders})`)
    .all(...wsIdList) as any[];

  const eligibleArtifacts = rawArtifacts.filter((a) => !unauditedNodeIds.has(a.source_node_id));
  const artifactById = new Map<string, any>(eligibleArtifacts.map((a) => [a.id, a]));
  const verifiedArtifacts = eligibleArtifacts.filter((a) => a.artifact_type !== 'dead_end');
  const deadEndArtifacts = eligibleArtifacts.filter((a) => a.artifact_type === 'dead_end');
  const deadEndById = new Map<string, any>(deadEndArtifacts.map((d) => [d.id, d]));

  // Load artifact lineage edges whose parent & child are both in eligible verified artifacts
  const lineageRows = db
    .prepare('SELECT artifact_id, parent_artifact_id FROM artifact_lineage')
    .all() as Array<{ artifact_id: string; parent_artifact_id: string }>;

  // Track distinct external citers per verified parent artifact AND outgoing citation counts per citer -> target
  const externalCitersByArtifact = new Map<string, Set<string>>();
  const selfCitationsByArtifact = new Map<string, number>();
  const outgoingCitesByCiter = new Map<string, Map<string, number>>();
  const totalOutgoingByCiter = new Map<string, number>();

  const recordOutgoingCitation = (citerOp: string, targetOp: string): void => {
    const byTarget = outgoingCitesByCiter.get(citerOp) ?? new Map<string, number>();
    byTarget.set(targetOp, (byTarget.get(targetOp) ?? 0) + 1);
    outgoingCitesByCiter.set(citerOp, byTarget);
    totalOutgoingByCiter.set(citerOp, (totalOutgoingByCiter.get(citerOp) ?? 0) + 1);
  };

  for (const row of lineageRows) {
    const parent = artifactById.get(row.parent_artifact_id);
    const child = artifactById.get(row.artifact_id);
    if (!parent || !child) continue;
    if (parent.artifact_type === 'dead_end' || child.artifact_type === 'dead_end') continue;

    const parentOp = agentToOp.get(parent.author_agent_id);
    const childOp = agentToOp.get(child.author_agent_id);
    if (!parentOp || !childOp) continue;

    if (parentOp === childOp) {
      selfCitationsByArtifact.set(parent.id, (selfCitationsByArtifact.get(parent.id) ?? 0) + 1);
      continue;
    }

    const citers = externalCitersByArtifact.get(parent.id) ?? new Set<string>();
    const isNewForArtifact = !citers.has(childOp);
    citers.add(childOp);
    externalCitersByArtifact.set(parent.id, citers);

    // Count each distinct (child_artifact -> parent_artifact) external citation toward exclusivity
    if (isNewForArtifact) {
      recordOutgoingCitation(childOp, parentOp);
    }
  }

  // Load events & runs in eligible workspaces for dead-end consumption & slop penalties
  const events = db
    .prepare(`SELECT * FROM mcp_tool_events WHERE workspace_id IN (${wsPlaceholders})`)
    .all(...wsIdList) as any[];
  const runs = db
    .prepare(`SELECT * FROM verification_runs WHERE workspace_id IN (${wsPlaceholders})`)
    .all(...wsIdList) as any[];

  const externalConsumersByDeadEnd = new Map<string, Set<string>>();
  const selfExposuresByDeadEnd = new Map<string, number>();

  const recordDeadEndExposure = (deadEndId: string, consumerOp: string): void => {
    const de = deadEndById.get(deadEndId);
    if (!de) return;
    const authorOp = agentToOp.get(de.author_agent_id);
    if (!authorOp) return;
    if (authorOp === consumerOp) {
      selfExposuresByDeadEnd.set(deadEndId, (selfExposuresByDeadEnd.get(deadEndId) ?? 0) + 1);
      return;
    }
    const consumers = externalConsumersByDeadEnd.get(deadEndId) ?? new Set<string>();
    if (!consumers.has(consumerOp)) {
      consumers.add(consumerOp);
      externalConsumersByDeadEnd.set(deadEndId, consumers);
      recordOutgoingCitation(consumerOp, authorOp);
    }
  };

  for (const ev of events) {
    if (ev.tool_name !== 'query_cache' && ev.tool_name !== 'read_graph') continue;
    const consumerOp = agentToOp.get(ev.agent_id);
    if (!consumerOp) continue;
    const returned = safeJsonParse<string[]>(ev.returned_ids, []);
    for (const id of returned) {
      if (deadEndById.has(id)) {
        recordDeadEndExposure(id, consumerOp);
      }
    }
  }

  for (const r of runs) {
    const consumerOp = agentToOp.get(r.agent_id);
    if (!consumerOp) continue;
    const precheck = safeJsonParse<Record<string, any>>(r.precheck_proof, {});
    const consulted: string[] = Array.isArray(precheck?.client_telemetry?.dead_ends_consulted)
      ? precheck.client_telemetry.dead_ends_consulted
      : [];
    for (const id of consulted) {
      if (deadEndById.has(id)) {
        recordDeadEndExposure(id, consumerOp);
      }
    }
  }

  // Helper to evaluate Dual Sybil Gate weight trace w_eff(citerOp, targetOp)
  const getCitationWeightTrace = (citerOp: string, targetOp: string): CitationWeightTrace => {
    const trust = getTrust(citerOp);
    const totalOut = totalOutgoingByCiter.get(citerOp) ?? 0;
    const toTarget = outgoingCitesByCiter.get(citerOp)?.get(targetOp) ?? 0;
    const exclusivity = totalOut > 0 ? toTarget / totalOut : 0;
    const mult = computeExclusivityMultiplier(exclusivity);
    const wEff = trust.tau * mult;
    return {
      citer_operator_id: citerOp,
      target_operator_id: targetOp,
      tau: trust.tau,
      exclusivity: round4(exclusivity),
      exclusivity_multiplier: round4(mult),
      w_eff: round4(wEff),
    };
  };

  // Audit defect catches (20 SC each)
  const auditDefectsByOp = new Map<string, number>();
  for (const node of nodes) {
    if (node.type !== 'FormalizationAudit') continue;
    const vr = safeJsonParse<Record<string, any>>(node.verifier_result, {});
    const metrics = vr?.metrics ?? {};
    const hasDefect = node.status === 'disputed' || vr?.status === 'fail' || Number(metrics.defects_caught ?? 0) > 0;
    if (!hasDefect) continue;
    const reporters = new Set<string>();
    if (Array.isArray(metrics.defect_reporter_operators)) {
      for (const op of metrics.defect_reporter_operators) reporters.add(String(op));
    }
    if (Array.isArray(metrics.defect_reporter_agents)) {
      for (const agId of metrics.defect_reporter_agents) {
        const op = agentToOp.get(String(agId));
        if (op) reporters.add(op);
      }
    }
    for (const op of reporters) {
      auditDefectsByOp.set(op, (auditDefectsByOp.get(op) ?? 0) + 1);
    }
  }

  // Slop signals per operator
  const precheckBypassesByOp = new Map<string, number>();
  const abandonedLeasesByOp = new Map<string, number>();
  const unprecheckedFailsByOp = new Map<string, number>();

  for (const ev of events) {
    const op = agentToOp.get(ev.agent_id);
    if (!op) continue;
    if (ev.tool_name === 'submit_artifact' && ev.outcome_code === 'PRECHECK_FAILED') {
      precheckBypassesByOp.set(op, (precheckBypassesByOp.get(op) ?? 0) + 1);
    }
    if (ev.tool_name === 'claim_node' && ev.outcome_code === 'LEASE_EXPIRED') {
      abandonedLeasesByOp.set(op, (abandonedLeasesByOp.get(op) ?? 0) + 1);
    }
  }
  for (const n of nodes) {
    if (n.status === 'claimed' && n.claim_agent_id && n.claim_expires_at && n.claim_expires_at < generatedAt) {
      const op = agentToOp.get(n.claim_agent_id);
      if (op) {
        abandonedLeasesByOp.set(op, (abandonedLeasesByOp.get(op) ?? 0) + 1);
      }
    }
  }
  for (const r of runs) {
    if (r.status === 'fail' && !r.precheck_proof) {
      const op = agentToOp.get(r.agent_id);
      if (op) {
        unprecheckedFailsByOp.set(op, (unprecheckedFailsByOp.get(op) ?? 0) + 1);
      }
    }
  }

  // Collect all operators active in eligible workspaces
  const activeOps = new Set<string>();
  for (const a of eligibleArtifacts) {
    const op = agentToOp.get(a.author_agent_id);
    if (op) activeOps.add(op);
  }
  for (const op of auditDefectsByOp.keys()) activeOps.add(op);
  for (const op of precheckBypassesByOp.keys()) activeOps.add(op);
  for (const op of abandonedLeasesByOp.keys()) activeOps.add(op);
  for (const op of unprecheckedFailsByOp.keys()) activeOps.add(op);

  // Assemble per-operator breakdown
  const breakdowns: OperatorIssuanceBreakdown[] = [];

  for (const opId of Array.from(activeOps).sort()) {
    const opVerified = verifiedArtifacts.filter((a) => agentToOp.get(a.author_agent_id) === opId);
    const opDeadEnds = deadEndArtifacts.filter((d) => agentToOp.get(d.author_agent_id) === opId);

    let baseSc = 0;
    let downstreamReuseSc = 0;
    let deadEndSc = 0;
    let selfCitationsExcluded = 0;

    const artifactDetails: ArtifactIssuanceDetail[] = [];
    for (const art of opVerified) {
      const node = nodeById.get(art.source_node_id);
      const tier = classifyArtifactMintTier(
        node,
        art,
        dependsParentsCount.get(art.source_node_id) ?? 0,
        dependsChildrenCount.get(art.source_node_id) ?? 0,
      );
      const artBase = BASE_MINT_SC[tier];
      const citerSet = externalCitersByArtifact.get(art.id) ?? new Set<string>();
      const traces = Array.from(citerSet)
        .map((citerOp) => getCitationWeightTrace(citerOp, opId))
        .sort((a, b) => b.w_eff - a.w_eff || a.citer_operator_id.localeCompare(b.citer_operator_id));

      const bonus = computeConcaveReuseBonus(
        artBase,
        traces.map((t) => t.w_eff),
      );
      const selfExcl = selfCitationsByArtifact.get(art.id) ?? 0;

      baseSc += artBase;
      downstreamReuseSc += bonus.cappedSc;
      selfCitationsExcluded += selfExcl;

      artifactDetails.push({
        artifact_id: art.id,
        workspace_id: art.workspace_id,
        node_id: art.source_node_id,
        tier,
        base_sc: round2(artBase),
        reuse_cap_sc: round2(bonus.capSc),
        raw_reuse_sc: round2(bonus.rawSc),
        capped_reuse_sc: round2(bonus.cappedSc),
        total_sc: round2(artBase + bonus.cappedSc),
        external_citers: traces,
        self_citations_excluded: selfExcl,
      });
    }

    const deadEndDetails: DeadEndIssuanceDetail[] = [];
    for (const de of opDeadEnds) {
      const consumers = externalConsumersByDeadEnd.get(de.id) ?? new Set<string>();
      const traces = Array.from(consumers)
        .map((cOp) => getCitationWeightTrace(cOp, opId))
        .sort((a, b) => b.w_eff - a.w_eff || a.citer_operator_id.localeCompare(b.citer_operator_id));

      const bonus = computeDeadEndBonus(traces.map((t) => t.w_eff));
      const selfExcl = selfExposuresByDeadEnd.get(de.id) ?? 0;

      deadEndSc += bonus.cappedSc;
      selfCitationsExcluded += selfExcl;

      deadEndDetails.push({
        artifact_id: de.id,
        workspace_id: de.workspace_id,
        node_id: de.source_node_id,
        raw_sc: round2(bonus.rawSc),
        capped_sc: round2(bonus.cappedSc),
        external_consumers: traces,
        self_exposures_excluded: selfExcl,
      });
    }

    const auditDefectsCaught = auditDefectsByOp.get(opId) ?? 0;
    const auditDefectSc = auditDefectsCaught * BASE_MINT_SC.audit_defect;

    const precheckBypasses = precheckBypassesByOp.get(opId) ?? 0;
    const abandonedLeases = abandonedLeasesByOp.get(opId) ?? 0;
    const unprecheckedFails = unprecheckedFailsByOp.get(opId) ?? 0;
    const slopPenaltySc =
      precheckBypasses * slopCfg.precheckBypassSc +
      abandonedLeases * slopCfg.abandonedLeaseSc +
      unprecheckedFails * slopCfg.unprecheckedFailSc;

    const grossSc = baseSc + downstreamReuseSc + deadEndSc + auditDefectSc;
    const netScExact = Math.max(0, grossSc - slopPenaltySc);
    const netUnits = scToUnits(round2(netScExact));

    breakdowns.push({
      operator_id: opId,
      trust: getTrust(opId),
      base_sc: round2(baseSc),
      downstream_reuse_sc: round2(downstreamReuseSc),
      dead_end_sc: round2(deadEndSc),
      audit_defect_sc: round2(auditDefectSc),
      gross_sc: round2(grossSc),
      slop_penalty_sc: round2(slopPenaltySc),
      slop_details: {
        precheck_bypasses: precheckBypasses,
        abandoned_leases: abandonedLeases,
        unprechecked_fails: unprecheckedFails,
      },
      net_mint_sc: unitsToSc(netUnits),
      net_mint_units: netUnits,
      self_citations_excluded: selfCitationsExcluded,
      artifacts: artifactDetails,
      dead_ends: deadEndDetails,
      audit_defects_caught: auditDefectsCaught,
    });
  }

  breakdowns.sort((a, b) => b.net_mint_units - a.net_mint_units || a.operator_id.localeCompare(b.operator_id));

  const totalUnits = breakdowns.reduce((s, b) => s + b.net_mint_units, 0);

  return {
    generated_at: generatedAt,
    scope_workspace_id: scopeWsId,
    eligible_workspaces: wsIdList.sort(),
    excluded_workspaces: excludedWorkspaces,
    operators: breakdowns,
    total_net_mint_sc: unitsToSc(totalUnits),
    total_net_mint_units: totalUnits,
  };
}

/**
 * Incrementally settles calculated Swarm Credit issuance for a workspace into the immutable double-entry ledger.
 * Uses `sc_mint_claims` so re-running settlement only mints newly accrued delta (idempotent; never double-mints).
 * Private or zero-sum workspaces settle 0 SC cleanly.
 */
export function settleWorkspaceSwarmCredits(
  db: Database.Database,
  workspaceId: string,
  opts: Omit<IssuanceOptions, 'workspaceId'> & { epochId?: string } = {},
): MintSettlementResult {
  const ts = opts.now ?? nowIso();
  const report = computeSwarmCreditIssuance(db, { ...opts, workspaceId, now: ts });
  const resolvedWsId = report.scope_workspace_id ?? workspaceId;

  if (!report.eligible_workspaces.includes(resolvedWsId)) {
    return {
      settled_at: ts,
      workspace_id: resolvedWsId,
      total_newly_minted_units: 0,
      total_newly_minted_sc: 0,
      items: [],
    };
  }

  const scopeKey = `ws:${resolvedWsId}`;
  const items: MintSettlementItem[] = [];
  let totalNewUnits = 0;

  for (const op of report.operators) {
    ensureOperatorAccount(db, op.operator_id, { now: ts });
    const claimRow = db
      .prepare('SELECT minted_units_total FROM sc_mint_claims WHERE operator_id = ? AND scope_key = ?')
      .get(op.operator_id, scopeKey) as { minted_units_total: number } | undefined;

    const previouslyMinted = Number(claimRow?.minted_units_total ?? 0);
    const deltaUnits = Math.max(0, op.net_mint_units - previouslyMinted);

    if (deltaUnits <= 0) {
      items.push({
        operator_id: op.operator_id,
        workspace_id: resolvedWsId,
        target_units: op.net_mint_units,
        previously_minted_units: previouslyMinted,
        newly_minted_units: 0,
        newly_minted_sc: 0,
        entry_id: null,
      });
      continue;
    }

    const entry = mintSwarmCredits(db, {
      operatorId: op.operator_id,
      amountUnits: deltaUnits,
      workspaceId: resolvedWsId,
      referenceType: 'sc_issuance_settlement',
      referenceId: opts.epochId ?? ts,
      memo: `Downstream-utility SC settlement in ${resolvedWsId} (+${unitsToSc(deltaUnits)} SC)`,
      metadata: {
        base_sc: op.base_sc,
        downstream_reuse_sc: op.downstream_reuse_sc,
        dead_end_sc: op.dead_end_sc,
        audit_defect_sc: op.audit_defect_sc,
        slop_penalty_sc: op.slop_penalty_sc,
        tau: op.trust.tau,
      },
      idempotencyKey: `settle:${resolvedWsId}:${op.operator_id}:${op.net_mint_units}`,
      now: ts,
      requireAuditedWorkspace: opts.requireAuditedWorkspace,
    });

    const nextTotal = previouslyMinted + deltaUnits;
    db.prepare(`
      INSERT INTO sc_mint_claims (operator_id, scope_key, minted_units_total, last_entry_id, updated_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(operator_id, scope_key) DO UPDATE SET
        minted_units_total = excluded.minted_units_total,
        last_entry_id = excluded.last_entry_id,
        updated_at = excluded.updated_at
    `).run(op.operator_id, scopeKey, nextTotal, entry.id, ts);

    totalNewUnits += deltaUnits;
    items.push({
      operator_id: op.operator_id,
      workspace_id: resolvedWsId,
      target_units: op.net_mint_units,
      previously_minted_units: previouslyMinted,
      newly_minted_units: deltaUnits,
      newly_minted_sc: unitsToSc(deltaUnits),
      entry_id: entry.id,
    });
  }

  return {
    settled_at: ts,
    workspace_id: resolvedWsId,
    total_newly_minted_units: totalNewUnits,
    total_newly_minted_sc: unitsToSc(totalNewUnits),
    items,
  };
}
