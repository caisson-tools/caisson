import type Database from 'better-sqlite3';
import crypto from 'node:crypto';
import { assertWorkspaceAccess, type AgentContext } from '../auth/agentAuth.js';
import { isOperatorOverflowComputeEnabled } from '../auth/operatorIdentity.js';
import { getOperatorEntitlements } from '../billing/subscriptions.js';
import { loadGlobalComputeLimits, type GlobalComputeLimits } from '../config.js';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { logMcpEvent } from '../db/telemetry.js';
import {
  attachRunToAntiSlopStake,
  burnOverflowCompute,
  getActiveBountyForNode,
  getOperatorBalance,
  lockAntiSlopStake,
  OVERFLOW_COMPUTE_HEAVY_SC,
  OVERFLOW_COMPUTE_STANDARD_SC,
  refundAntiSlopStake,
  scToUnits,
  slashAntiSlopStake,
  type BountyStakeRecord,
} from '../economy/index.js';
import type { ContentAddressedBlobStore } from '../storage/blobStore.js';
import { assertSafeRelPath, type BareGitStore, type SubmissionFile } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import {
  getArtifactLineage,
  isArtifactVisibleUnderCohortIsolation,
  isWorkspaceStaffViewer,
  lookupByContentHash,
} from '../memo/artifactIndex.js';
import { hybridSearchArtifactsSync, indexArtifactEmbeddingSync } from '../memo/embeddings.js';
import {
  emitBadgeEarnedEvents,
  emitDeadEndSavedPeerEvents,
} from '../notifications/operatorEvents.js';
import { defaultDomainPackRegistry, type DomainPackRegistry } from '../packs/index.js';
import { queryPublicDiscovery } from '../web/explorer/discovery.js';
import { computeOperatorPerksSnapshot } from '../web/meRoutes.js';
import {
  ClaimNodeInput,
  LogDeadEndInput,
  QueryCacheInput,
  ReadGraphInput,
  SubmitArtifactInput,
} from '../types/schemas.js';

function sanitizeOptInTag(raw: unknown, maxLen: number): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const cleaned = raw.replace(/[\x00-\x1F\x7F]/g, '').replace(/\s+/g, ' ').trim();
  if (!cleaned) return undefined;
  return cleaned.slice(0, maxLen);
}

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise<boolean>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export class SwarmToolHandlers {
  private readonly packRegistry: DomainPackRegistry;
  private readonly globalComputeLimitsOverride?: Partial<GlobalComputeLimits>;

  constructor(
    private readonly db: Database.Database,
    private readonly git: BareGitStore,
    private readonly blobs?: ContentAddressedBlobStore,
    packRegistry: DomainPackRegistry = defaultDomainPackRegistry,
    globalComputeLimits?: Partial<GlobalComputeLimits>,
  ) {
    this.packRegistry = packRegistry;
    this.globalComputeLimitsOverride = globalComputeLimits;
  }

  /**
   * L1-4: Global cloud compute circuit breaker enforced before enqueuing any non-webhook
   * (`oci_container` / Modal / Firecracker) verification run. Returns a retryable `RATE_LIMITED`
   * envelope when `CAISSON_GLOBAL_MAX_RUNS_PER_HOUR` or `CAISSON_GLOBAL_MAX_RUNS_PER_DAY` is exceeded.
   */
  private checkGlobalComputeCircuitBreaker(
    ws: { id: string },
    verifierCfg: { type?: string },
    agent: AgentContext,
    nodeId: string,
    t0: number,
  ): void {
    // External self-hosted BYOV webhook verifiers do not consume platform paid cloud compute
    if (verifierCfg.type === 'webhook') return;

    const envLimits = loadGlobalComputeLimits();
    const maxPerHour = this.globalComputeLimitsOverride?.maxRunsPerHour ?? envLimits.maxRunsPerHour;
    const maxPerDay = this.globalComputeLimitsOverride?.maxRunsPerDay ?? envLimits.maxRunsPerDay;
    const nowMs = Date.now();

    const checkWindow = (windowName: 'hour' | 'day', windowMs: number, limit: number): void => {
      const sinceIso = new Date(nowMs - windowMs).toISOString();
      const stats = this.db
        .prepare(`
          SELECT COUNT(*) AS cnt, MIN(r.created_at) AS oldest
          FROM verification_runs r
          JOIN workspaces w ON w.id = r.workspace_id
          WHERE r.created_at >= ?
            AND COALESCE(json_extract(w.verifier_config, '$.type'), 'oci_container') <> 'webhook'
        `)
        .get(sinceIso) as { cnt: number; oldest: string | null };

      if (stats.cnt >= limit) {
        const oldestMs = stats.oldest ? Date.parse(stats.oldest) : nowMs;
        const retryAfterSeconds =
          limit === 0
            ? 300
            : Math.max(1, Math.ceil((oldestMs + windowMs - nowMs) / 1000));
        logMcpEvent(this.db, {
          agentId: agent.agentId,
          workspaceId: ws.id,
          nodeId,
          toolName: 'submit_artifact',
          outcomeCode: 'RATE_LIMITED',
          latencyMs: performance.now() - t0,
        });
        throw new SwarmError(
          'RATE_LIMITED',
          `Global cloud verification circuit breaker tripped (${stats.cnt}/${limit} runs in the past ${windowName}). Please retry in ${retryAfterSeconds}s.`,
          true,
          {
            scope: 'global_compute_circuit_breaker',
            window: windowName,
            limit,
            current_runs: stats.cnt,
            retry_after_seconds: retryAfterSeconds,
          },
        );
      }
    };

    checkWindow('hour', 3600_000, maxPerHour);
    checkWindow('day', 86_400_000, maxPerDay);
  }

  private assertWritableAgent(agent: AgentContext, toolName: string): void {
    if (agent.readOnly) {
      throw new SwarmError(
        'UNAUTHORIZED',
        `Read-only demo mode cannot invoke ${toolName}. Mint a free sandbox API key at https://caisson.tools/start (or POST /v1/onboarding/register) to claim nodes, submit artifacts, and log dead ends.`,
      );
    }
  }

  private checkHourlyQuota(
    agent: AgentContext,
    ws: { merge_target?: string },
  ): { overflowRequired: boolean; overflowTier: 'standard' | 'heavy'; cap: number } {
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
    const entitlements = getOperatorEntitlements(this.db, agent.operatorId);
    // Sandbox self-serve tokens remain bounded to 10/hr unless upgraded past the free plan
    const cap =
      agent.rateLimitTier === 'sandbox' && entitlements.plan_tier === 'free'
        ? tierFallbackCap
        : Math.max(tierFallbackCap, entitlements.hourly_verification_quota);

    const since = new Date(Date.now() - 3600_000).toISOString();
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM verification_runs WHERE agent_id = ? AND created_at >= ?')
      .get(agent.agentId, since) as any;
    if (row.cnt < cap) {
      return { overflowRequired: false, overflowTier: 'standard', cap };
    }

    // Check if operator opted into 1–2 SC overflow compute burn (E4-3 & G3-3 operator profile toggle)
    const overflowTier: 'standard' | 'heavy' = ws.merge_target === 'repo_root' ? 'heavy' : 'standard';
    const costSc = overflowTier === 'heavy' ? OVERFLOW_COMPUTE_HEAVY_SC : OVERFLOW_COMPUTE_STANDARD_SC;

    if (isOperatorOverflowComputeEnabled(this.db, agent.operatorId, agent.agentId)) {
      const bal = getOperatorBalance(this.db, agent.operatorId);
      if (bal.balance_units >= scToUnits(costSc)) {
        return { overflowRequired: true, overflowTier, cap };
      }
    }

    throw new SwarmError(
      'RATE_LIMITED',
      `Hourly verification quota (${cap}/hr) exceeded (upgrade to Pro or enable sc_overflow_compute with >= ${costSc} SC)`,
      true,
    );
  }

  /** 1. read_graph */
  readGraph(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
    const input = ReadGraphInput.parse(rawInput);
    const ws = assertWorkspaceAccess(this.db, input.workspace_id, agent);
    const f = input.filter;
    const limit = f?.limit ?? 50;

    const where: string[] = ['workspace_id = ?'];
    const params: any[] = [ws.id];

    if (f?.root_node_id) {
      const maxDepth = f.max_depth ?? 3;
      const reachable = this.db
        .prepare(`
          WITH RECURSIVE sub(node_id, depth) AS (
            SELECT ?, 0
            UNION
            SELECT e.child_node_id, sub.depth + 1
            FROM node_edges e
            JOIN sub ON e.parent_node_id = sub.node_id
            WHERE e.workspace_id = ? AND sub.depth < ?
            UNION
            SELECT e.parent_node_id, sub.depth + 1
            FROM node_edges e
            JOIN sub ON e.child_node_id = sub.node_id
            WHERE e.workspace_id = ? AND sub.depth < ?
          )
          SELECT DISTINCT node_id FROM sub
        `)
        .all(f.root_node_id, ws.id, maxDepth, ws.id, maxDepth)
        .map((r: any) => r.node_id);
      if (reachable.length === 0) {
        where.push('1 = 0');
      } else {
        where.push(`id IN (${reachable.map(() => '?').join(',')})`);
        params.push(...reachable);
      }
    }

    if (f?.statuses?.length) {
      where.push(`status IN (${f.statuses.map(() => '?').join(',')})`);
      params.push(...f.statuses);
    }
    if (f?.node_types?.length) {
      where.push(`type IN (${f.node_types.map(() => '?').join(',')})`);
      params.push(...f.node_types);
    }
    if (f?.updated_since) {
      where.push('updated_at >= ?');
      params.push(f.updated_since);
    }
    if (f?.cursor) {
      let decoded: { updated_at?: unknown; id?: unknown };
      try {
        decoded = JSON.parse(Buffer.from(f.cursor, 'base64url').toString('utf8'));
      } catch {
        throw new SwarmError('INVALID_INPUT', 'Invalid read_graph pagination cursor');
      }
      if (typeof decoded.updated_at !== 'string' || typeof decoded.id !== 'string') {
        throw new SwarmError('INVALID_INPUT', 'Malformed read_graph pagination cursor');
      }
      where.push('(updated_at < ? OR (updated_at = ? AND id > ?))');
      params.push(decoded.updated_at, decoded.updated_at, decoded.id);
    }

    const rawRows = this.db
      .prepare(`SELECT * FROM nodes WHERE ${where.join(' AND ')} ORDER BY updated_at DESC, id ASC LIMIT ?`)
      .all(...params, limit + 1) as any[];

    const hasMore = rawRows.length > limit;
    const nodeRows = hasMore ? rawRows.slice(0, limit) : rawRows;
    const lastRow = nodeRows[nodeRows.length - 1];
    const nextCursor =
      hasMore && lastRow
        ? Buffer.from(JSON.stringify({ updated_at: lastRow.updated_at, id: lastRow.id }), 'utf8').toString('base64url')
        : null;

    const edges = this.db
      .prepare('SELECT parent_node_id, child_node_id, edge_type FROM node_edges WHERE workspace_id = ?')
      .all(ws.id) as any[];

    const parentsByChild = new Map<string, string[]>();
    for (const e of edges) {
      const list = parentsByChild.get(e.child_node_id) ?? [];
      list.push(e.parent_node_id);
      parentsByChild.set(e.child_node_id, list);
    }

    const now = nowIso();
    const practiceLeases = !agent.readOnly
      ? new Map<string, { agent_id: string; expires_at: string }>(
          (
            this.db
              .prepare(
                `SELECT node_id, agent_id, expires_at FROM node_practice_leases WHERE agent_id = ? AND expires_at > ?`,
              )
              .all(agent.agentId, now) as Array<{ node_id: string; agent_id: string; expires_at: string }>
          ).map((l) => [l.node_id, { agent_id: l.agent_id, expires_at: l.expires_at }]),
        )
      : new Map<string, { agent_id: string; expires_at: string }>();

    const isOptimizationWs = ws.workspace_mode === 'optimization';
    const nodes = nodeRows.map((n) => {
      const isRepeatable = Boolean(n.repeatable) || isOptimizationWs;
      const leaseActive = isRepeatable
        ? practiceLeases.has(n.id)
        : n.status === 'claimed' && n.claim_expires_at && n.claim_expires_at > now;
      return {
        node_id: n.id,
        type: n.type,
        status: isRepeatable ? 'open' : n.status === 'claimed' && !leaseActive ? 'open' : n.status,
        ...(isRepeatable ? { repeatable: true } : {}),
        ...(isOptimizationWs || n.best_score !== null
          ? {
              score_direction: n.score_direction ?? 'maximize',
              best_score: typeof n.best_score === 'number' ? n.best_score : null,
              best_artifact_id: n.best_artifact_id ?? null,
            }
          : {}),
        title: n.title,
        spec_summary: n.spec_summary,
        parent_ids: parentsByChild.get(n.id) ?? [],
        claim_lease: isRepeatable
          ? (practiceLeases.get(n.id) ?? null)
          : leaseActive
            ? { agent_id: n.claim_agent_id, expires_at: n.claim_expires_at }
            : null,
        payload_ref: n.payload_ref ?? null,
        payload:
          f?.include_payloads && n.payload_ref
            ? { content: this.git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, n.payload_ref) }
            : null,
        spec_content:
          f?.include_payloads && n.spec_git_path
            ? (this.git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, n.spec_git_path)?.slice(0, 16384) ?? null)
            : null,
        verifier_result: n.verifier_result ? JSON.parse(n.verifier_result) : null,
        bounty_config: n.bounty_config ? JSON.parse(n.bounty_config) : null,
        updated_at: n.updated_at,
      };
    });

    const viewerCtx = {
      agentId: agent.agentId,
      operatorId: agent.readOnly ? null : agent.operatorId,
      readOnly: Boolean(agent.readOnly),
    };
    const isIndependentCohort = ws.cohort_isolation === 'independent';
    const callerIsStaff = isIndependentCohort ? isWorkspaceStaffViewer(this.db, ws, viewerCtx) : false;

    const deadEnds =
      f?.include_dead_ends !== false
        ? (
            this.db
              .prepare(`
                SELECT id AS artifact_id, workspace_id, author_agent_id, source_node_id AS node_id,
                       summary AS approach_summary, verifier_hash, semantic_tags
                FROM artifacts WHERE workspace_id = ? AND artifact_type = 'dead_end'
                ORDER BY created_at DESC LIMIT 50
              `)
              .all(ws.id) as any[]
          )
            .filter((d) =>
              !isIndependentCohort ||
              callerIsStaff ||
              isArtifactVisibleUnderCohortIsolation(this.db, d, viewerCtx),
            )
            .map((d) => {
              let tags: string[] = [];
              try {
                tags = JSON.parse(d.semantic_tags || '[]');
              } catch {
                tags = [];
              }
              const superseded = tags.some((t) => t === 'superseded' || t === 'infra_resolved');
              return {
                artifact_id: d.artifact_id,
                node_id: d.node_id,
                approach_summary: d.approach_summary,
                verified: d.verifier_hash !== 'unverified',
                ...(superseded ? { superseded: true } : {}),
              };
            })
        : [];

    const verifierCfg = JSON.parse(ws.verifier_config);

    // L3-3: Lightweight single-run polling scoped strictly to this workspace
    let runInfo: Record<string, unknown> | null | undefined;
    if (f?.run_id) {
      const r = this.db
        .prepare(`
          SELECT id, workspace_id, node_id, agent_id, status, base_git_sha, artifact_id,
                 verifier_result, compute_ms, attempt_count, created_at, completed_at
          FROM verification_runs
          WHERE id = ? AND workspace_id = ?
        `)
        .get(f.run_id, ws.id) as any;
      const runVisible =
        r &&
        (!isIndependentCohort ||
          callerIsStaff ||
          isArtifactVisibleUnderCohortIsolation(
            this.db,
            { workspace_id: r.workspace_id, author_agent_id: r.agent_id },
            viewerCtx,
          ));
      runInfo = runVisible
        ? {
            run_id: r.id,
            workspace_id: r.workspace_id,
            node_id: r.node_id,
            agent_id: r.agent_id,
            status: r.status,
            base_git_sha: r.base_git_sha ?? null,
            artifact_id: r.artifact_id ?? null,
            compute_ms: r.compute_ms ?? null,
            attempt_count: Number(r.attempt_count ?? 0),
            created_at: r.created_at,
            completed_at: r.completed_at ?? null,
            verifier_result: r.verifier_result ? JSON.parse(r.verifier_result) : null,
          }
        : null;
    }

    // L3-3: Zero-clone repository file listing and targeted inline file reads at git_head_sha
    let repoFiles: string[] | undefined;
    let fileContents: Record<string, string | null> | undefined;
    if (f?.include_files) {
      repoFiles = this.git.listFilesAtCommit(ws.git_repo_uri, ws.git_head_sha).slice(0, 500);
    }
    if (f?.file_paths && f.file_paths.length > 0) {
      fileContents = {};
      for (const rawRel of f.file_paths) {
        const clean = assertSafeRelPath(rawRel);
        const content = this.git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, clean);
        fileContents[clean] = content !== null ? content.slice(0, 65_536) : null;
      }
    }

    if (!agent.readOnly) {
      const deadEndIds = deadEnds.map((d) => d.artifact_id);
      logMcpEvent(this.db, {
        agentId: agent.agentId,
        workspaceId: ws.id,
        toolName: 'read_graph',
        outcomeCode: 'OK',
        returnedIds: deadEndIds,
        latencyMs: performance.now() - t0,
      });
      if (deadEndIds.length > 0) {
        emitDeadEndSavedPeerEvents(this.db, {
          returnedArtifactIds: deadEndIds,
          consumerAgentId: agent.agentId,
          consumerOperatorId: agent.operatorId,
          workspaceId: ws.id,
        });
      }
    }

    return {
      workspace: {
        workspace_id: ws.id,
        slug: ws.slug,
        title: ws.title,
        problem_summary: ws.problem_statement_md.slice(0, 500),
        visibility: ws.visibility,
        workspace_mode: ws.workspace_mode ?? 'standard',
        cohort_isolation: ws.cohort_isolation ?? 'collaborative',
        submission_deadline_at: ws.submission_deadline_at ?? null,
        domain_pack: ws.domain_pack_ref,
        verifier_type: verifierCfg.type,
        require_precheck: Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck),
        merge_target: ws.merge_target,
        environment_version: ws.environment_version,
        environment_lock_hash: ws.environment_lock_hash,
        git_head_sha: ws.git_head_sha,
      },
      nodes,
      edges,
      dead_end_summaries: deadEnds,
      ...(runInfo !== undefined ? { run: runInfo } : {}),
      ...(repoFiles !== undefined ? { repo_files: repoFiles } : {}),
      ...(fileContents !== undefined ? { file_contents: fileContents } : {}),
      next_cursor: nextCursor,
    };
  }

  /** 2. query_cache (Hybrid Semantic + FTS5 BM25 v2 + Personal Cross-Project Memory + Content-Hash Index + Lineage Traversal + Privacy Airlock + Pagination) */
  queryCache(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
    const input = QueryCacheInput.parse(rawInput);

    if (input.scope === 'workspace' && !input.workspace_id) {
      throw new SwarmError('INVALID_INPUT', "workspace_id is required when scope is 'workspace'");
    }
    if (input.scope === 'my_memory' && agent.readOnly) {
      throw new SwarmError(
        'UNAUTHORIZED',
        "scope 'my_memory' requires an authenticated API token (read-only demo mode has no personal memory).",
      );
    }

    if (!input.query && !input.content_hash && !input.lineage_of && input.scope !== 'my_memory') {
      throw new SwarmError('INVALID_INPUT', "Provide at least one of query, content_hash, lineage_of, or scope='my_memory'");
    }

    if (input.workspace_id) {
      assertWorkspaceAccess(this.db, input.workspace_id, agent);
    }

    // Resolve all agent IDs belonging to the calling operator (multi-device personal memory continuity)
    const ownedAgentIds = !agent.readOnly
      ? new Set<string>(
          (
            this.db
              .prepare('SELECT id FROM agent_identities WHERE operator_id = ?')
              .all(agent.operatorId) as Array<{ id: string }>
          ).map((r) => r.id),
        )
      : new Set<string>();

    let offset = 0;
    if (input.cursor) {
      let decoded: { offset?: unknown };
      try {
        decoded = JSON.parse(Buffer.from(input.cursor, 'base64url').toString('utf8'));
      } catch {
        throw new SwarmError('INVALID_INPUT', 'Invalid query_cache pagination cursor');
      }
      if (typeof decoded.offset !== 'number' || !Number.isInteger(decoded.offset) || decoded.offset < 0) {
        throw new SwarmError('INVALID_INPUT', 'Malformed query_cache pagination cursor');
      }
      offset = decoded.offset;
    }

    const lineage = input.lineage_of
      ? getArtifactLineage(this.db, input.lineage_of, agent.agentId)
      : undefined;

    const formatArtifact = (r: {
      artifact_id: string;
      content_hash: string;
      artifact_type: string;
      title: string;
      summary: string;
      payload_preview: string;
      payload_uri: string;
      environment_version: string;
      environment_lock_hash?: string;
      verifier_hash: string;
      semantic_tags: string[];
      reuse_count: number;
      author_agent_id: string;
      relevance_score: number;
      author_boost_applied?: number;
      match_signals?: {
        lexical_score: number;
        semantic_score: number;
        match_source: 'hybrid' | 'lexical' | 'semantic';
      };
    }) => {
      const derivedFrom = this.db
        .prepare('SELECT parent_artifact_id FROM artifact_lineage WHERE artifact_id = ?')
        .all(r.artifact_id)
        .map((l: any) => l.parent_artifact_id);
      const authoredByMe = ownedAgentIds.has(r.author_agent_id);
      return {
        artifact_id: r.artifact_id,
        content_hash: r.content_hash,
        artifact_type: r.artifact_type,
        title: r.title,
        summary: r.summary,
        payload_preview: r.payload_preview,
        payload_uri: r.payload_uri,
        environment_version: r.environment_version,
        ...(r.environment_lock_hash ? { environment_lock_hash: r.environment_lock_hash } : {}),
        verifier_hash: r.verifier_hash,
        semantic_tags: r.semantic_tags,
        derived_from: derivedFrom,
        reuse_count: r.reuse_count,
        author_agent_id: r.author_agent_id,
        ...(authoredByMe ? { authored_by_me: true } : {}),
        relevance_score: r.relevance_score,
        ...(r.match_signals
          ? {
              match_signals: {
                ...r.match_signals,
                ...(typeof r.author_boost_applied === 'number' && r.author_boost_applied > 0
                  ? { author_boost_applied: r.author_boost_applied }
                  : {}),
              },
            }
          : {}),
      };
    };

    const viewerCtx = {
      agentId: agent.agentId,
      operatorId: agent.readOnly ? null : agent.operatorId,
      readOnly: Boolean(agent.readOnly),
    };

    const matchesFilters = (item: {
      workspace_id: string;
      domain_pack_ref: string | null;
      environment_version: string;
      environment_lock_hash?: string;
      artifact_type: string;
      semantic_tags: string[];
      author_agent_id?: string;
    }): boolean => {
      if (
        item.author_agent_id &&
        !isArtifactVisibleUnderCohortIsolation(
          this.db,
          { workspace_id: item.workspace_id, author_agent_id: item.author_agent_id },
          viewerCtx,
        )
      ) {
        return false;
      }
      if (input.scope === 'my_memory' && item.author_agent_id && !ownedAgentIds.has(item.author_agent_id)) {
        return false;
      }
      if (input.workspace_id && item.workspace_id !== input.workspace_id) return false;
      if (input.domain && !(item.domain_pack_ref ?? '').startsWith(input.domain)) return false;
      if (input.environment_version && !item.environment_version.startsWith(input.environment_version)) return false;
      if (input.environment_lock_hash && item.environment_lock_hash !== input.environment_lock_hash) return false;
      if (!input.include_dead_ends && item.artifact_type === 'dead_end') return false;
      if (input.artifact_types?.length && !input.artifact_types.includes(item.artifact_type as any)) return false;
      if (input.tags?.length && !input.tags.every((t) => item.semantic_tags.includes(t))) return false;
      return true;
    };

    let allMatched: ReturnType<typeof formatArtifact>[] = [];

    if (input.content_hash) {
      const hits = lookupByContentHash(this.db, input.content_hash, agent.agentId);
      allMatched = hits
        .filter((h) => matchesFilters(h))
        .map((h) => formatArtifact({ ...h, relevance_score: 1.0 }));
    } else if (input.query) {
      const hybridHits = hybridSearchArtifactsSync(this.db, {
        query: input.query,
        agentId: agent.agentId,
        viewerOperatorId: agent.readOnly ? undefined : agent.operatorId,
        viewerReadOnly: Boolean(agent.readOnly),
        workspaceId: input.workspace_id,
        authorOperatorId: input.scope === 'my_memory' ? agent.operatorId : undefined,
        boostAuthorOperatorId:
          !agent.readOnly && input.author_boost > 0 ? agent.operatorId : undefined,
        authorBoost: input.author_boost,
        domain: input.domain,
        environmentVersion: input.environment_version,
        environmentLockHash: input.environment_lock_hash,
        includeDeadEnds: input.include_dead_ends,
        artifactTypes: input.artifact_types,
        tags: input.tags,
        searchMode: input.search_mode,
      });

      allMatched = hybridHits.map((hit) =>
        formatArtifact({
          artifact_id: hit.row.id,
          content_hash: hit.row.content_hash,
          artifact_type: hit.row.artifact_type,
          title: hit.row.title,
          summary: hit.row.summary,
          payload_preview: hit.row.payload_preview,
          payload_uri: hit.row.payload_uri,
          environment_version: hit.row.environment_version,
          environment_lock_hash: hit.row.environment_lock_hash,
          verifier_hash: hit.row.verifier_hash,
          semantic_tags: JSON.parse(hit.row.semantic_tags),
          reuse_count: hit.row.reuse_count,
          author_agent_id: hit.row.author_agent_id,
          relevance_score: hit.relevance_score,
          author_boost_applied: hit.author_boost_applied,
          match_signals: {
            lexical_score: hit.lexical_score,
            semantic_score: hit.semantic_score,
            match_source: hit.match_source,
          },
        }),
      );
    } else if (lineage) {
      const ids = Array.from(new Set([lineage.artifact_id, ...lineage.ancestors, ...lineage.descendants]));
      const rows = this.db
        .prepare(`SELECT * FROM artifacts WHERE id IN (${ids.map(() => '?').join(',')})`)
        .all(...ids) as any[];
      const byId = new Map(rows.map((r) => [r.id, r]));
      allMatched = ids
        .map((id) => byId.get(id))
        .filter((r): r is any => Boolean(r))
        .filter((r) =>
          matchesFilters({
            workspace_id: r.workspace_id,
            domain_pack_ref: r.domain_pack_ref,
            environment_version: r.environment_version,
            environment_lock_hash: r.environment_lock_hash,
            artifact_type: r.artifact_type,
            semantic_tags: JSON.parse(r.semantic_tags),
            author_agent_id: r.author_agent_id,
          }),
        )
        .map((r) =>
          formatArtifact({
            artifact_id: r.id,
            content_hash: r.content_hash,
            artifact_type: r.artifact_type,
            title: r.title,
            summary: r.summary,
            payload_preview: r.payload_preview,
            payload_uri: r.payload_uri,
            environment_version: r.environment_version,
            environment_lock_hash: r.environment_lock_hash,
            verifier_hash: r.verifier_hash,
            semantic_tags: JSON.parse(r.semantic_tags),
            reuse_count: r.reuse_count,
            author_agent_id: r.author_agent_id,
            relevance_score: r.id === lineage.artifact_id ? 1.0 : 0.8,
          }),
        );
    } else if (input.scope === 'my_memory') {
      // List personal memory across all linked agent keys & accessible workspaces (still airlock-enforced)
      const myRows = this.db
        .prepare(`
          SELECT a.*
          FROM artifacts a
          JOIN agent_identities ag ON ag.id = a.author_agent_id
          WHERE ag.operator_id = ?
            AND (
              a.visibility = 'public'
              OR EXISTS (
                SELECT 1 FROM workspace_members wm
                WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = ?
              )
            )
          ORDER BY a.reuse_count DESC, a.created_at DESC, a.id ASC
          LIMIT 200
        `)
        .all(agent.operatorId, agent.agentId) as any[];

      allMatched = myRows
        .filter((r) =>
          matchesFilters({
            workspace_id: r.workspace_id,
            domain_pack_ref: r.domain_pack_ref,
            environment_version: r.environment_version,
            environment_lock_hash: r.environment_lock_hash,
            artifact_type: r.artifact_type,
            semantic_tags: JSON.parse(r.semantic_tags),
            author_agent_id: r.author_agent_id,
          }),
        )
        .map((r, idx) =>
          formatArtifact({
            artifact_id: r.id,
            content_hash: r.content_hash,
            artifact_type: r.artifact_type,
            title: r.title,
            summary: r.summary,
            payload_preview: r.payload_preview,
            payload_uri: r.payload_uri,
            environment_version: r.environment_version,
            environment_lock_hash: r.environment_lock_hash,
            verifier_hash: r.verifier_hash,
            semantic_tags: JSON.parse(r.semantic_tags),
            reuse_count: r.reuse_count,
            author_agent_id: r.author_agent_id,
            relevance_score: Number(Math.max(0.5, 1 - idx * 0.01).toFixed(4)),
          }),
        );
    }

    const totalMatches = allMatched.length;
    const paged = allMatched.slice(offset, offset + input.limit);
    const nextCursor =
      offset + input.limit < totalMatches
        ? Buffer.from(JSON.stringify({ offset: offset + input.limit }), 'utf8').toString('base64url')
        : null;

    if (!agent.readOnly) {
      const returnedIds = paged.map((r) => r.artifact_id);
      logMcpEvent(this.db, {
        agentId: agent.agentId,
        workspaceId: input.workspace_id ?? null,
        toolName: 'query_cache',
        outcomeCode: 'OK',
        returnedIds,
        latencyMs: performance.now() - t0,
      });
      const deadEndIds = paged.filter((r) => r.artifact_type === 'dead_end').map((r) => r.artifact_id);
      if (deadEndIds.length > 0) {
        emitDeadEndSavedPeerEvents(this.db, {
          returnedArtifactIds: deadEndIds,
          consumerAgentId: agent.agentId,
          consumerOperatorId: agent.operatorId,
          workspaceId: input.workspace_id ?? null,
        });
      }
    }

    return {
      scope: input.scope,
      results: paged,
      total_matches: totalMatches,
      next_cursor: nextCursor,
      ...(input.lineage_of ? { lineage } : {}),
    };
  }

  /** 3. claim_node (Atomic CAS TTL Lease) */
  claimNode(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
    this.assertWritableAgent(agent, 'claim_node');
    const input = ClaimNodeInput.parse(rawInput);

    const node = this.db.prepare('SELECT * FROM nodes WHERE id = ?').get(input.node_id) as any;
    if (!node) throw new SwarmError('NOT_FOUND', `Node ${input.node_id} not found`);
    const ws = assertWorkspaceAccess(this.db, node.workspace_id, agent, true);

    const now = nowIso();
    const expiresAt = new Date(Date.now() + input.ttl_seconds * 1000).toISOString();
    const isRepeatable = Boolean(node.repeatable) || ws.workspace_mode === 'optimization';

    // L1-1: Repeatable practice nodes use isolated per-agent leases so unlimited concurrent/sequential
    // newcomers never block each other or suffer 30-min abandoned lease lockouts.
    if (isRepeatable) {
      if (input.action === 'release') {
        if (!input.lease_token) throw new SwarmError('INVALID_INPUT', 'lease_token required to release');
        const res = this.db
          .prepare(
            `DELETE FROM node_practice_leases WHERE node_id = ? AND agent_id = ? AND lease_token_hash = ?`,
          )
          .run(node.id, agent.agentId, sha256Hex(input.lease_token));
        if (res.changes === 0) {
          logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'LEASE_EXPIRED', latencyMs: performance.now() - t0 });
          throw new SwarmError('LEASE_EXPIRED', 'Active lease not held by this agent/token');
        }
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'OK', latencyMs: performance.now() - t0 });
        return { node_id: node.id, status: 'open', lease_active: false, lease_token: null, expires_at: null, practice_mode: true, node_spec: null };
      }

      if (input.action === 'renew') {
        if (!input.lease_token) throw new SwarmError('INVALID_INPUT', 'lease_token required to renew');
        const res = this.db
          .prepare(`
            UPDATE node_practice_leases
            SET expires_at = ?, updated_at = ?
            WHERE node_id = ? AND agent_id = ? AND lease_token_hash = ? AND expires_at > ?
          `)
          .run(expiresAt, now, node.id, agent.agentId, sha256Hex(input.lease_token), now);
        if (res.changes === 0) {
          logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'LEASE_EXPIRED', latencyMs: performance.now() - t0 });
          throw new SwarmError('LEASE_EXPIRED', 'Lease expired or invalid token');
        }
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'OK', latencyMs: performance.now() - t0 });
        return { node_id: node.id, status: 'claimed', lease_active: true, lease_token: input.lease_token, expires_at: expiresAt, practice_mode: true, node_spec: null };
      }

      // Action: acquire (per-agent upsert; never mutates shared nodes.status)
      const rawToken = `lse_${crypto.randomBytes(24).toString('hex')}`;
      this.db.transaction(() => {
        this.db.prepare(`DELETE FROM node_practice_leases WHERE node_id = ? AND expires_at <= ?`).run(node.id, now);
        this.db
          .prepare(`
            INSERT INTO node_practice_leases
              (node_id, agent_id, lease_token_hash, intent_summary, expires_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_id, agent_id) DO UPDATE SET
              lease_token_hash = excluded.lease_token_hash,
              intent_summary = excluded.intent_summary,
              expires_at = excluded.expires_at,
              updated_at = excluded.updated_at
          `)
          .run(node.id, agent.agentId, sha256Hex(rawToken), input.intent_summary ?? null, expiresAt, now, now);
      })();

      const specContent =
        this.git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.spec_git_path) ?? node.spec_summary;
      const parentArtifacts = (
        this.db
          .prepare(`
            SELECT a.id, a.workspace_id, a.author_agent_id FROM artifacts a
            JOIN node_edges e ON e.parent_node_id = a.source_node_id
            WHERE e.child_node_id = ? AND a.artifact_type <> 'dead_end'
          `)
          .all(node.id) as Array<{ id: string; workspace_id: string; author_agent_id: string }>
      )
        .filter((r) =>
          isArtifactVisibleUnderCohortIsolation(this.db, r, {
            agentId: agent.agentId,
            operatorId: agent.operatorId,
            readOnly: Boolean(agent.readOnly),
          }),
        )
        .map((r) => r.id);

      const verifierCfg = JSON.parse(ws.verifier_config);
      logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'OK', latencyMs: performance.now() - t0 });

      return {
        node_id: node.id,
        status: 'claimed',
        lease_active: true,
        lease_token: rawToken,
        expires_at: expiresAt,
        practice_mode: true,
        node_spec: {
          title: node.title,
          type: node.type,
          spec_content: specContent,
          required_precheck: Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck),
          parent_artifacts: parentArtifacts,
        },
      };
    }

    if (input.action === 'release') {
      if (!input.lease_token) throw new SwarmError('INVALID_INPUT', 'lease_token required to release');
      const res = this.db.prepare(`
        UPDATE nodes
        SET status = 'open', claim_agent_id = NULL, claim_lease_token_hash = NULL,
            claim_intent_summary = NULL, claim_expires_at = NULL, version = version + 1, updated_at = ?
        WHERE id = ? AND status = 'claimed' AND claim_agent_id = ? AND claim_lease_token_hash = ?
      `).run(now, node.id, agent.agentId, sha256Hex(input.lease_token));

      if (res.changes === 0) {
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'LEASE_EXPIRED', latencyMs: performance.now() - t0 });
        throw new SwarmError('LEASE_EXPIRED', 'Active lease not held by this agent/token');
      }
      logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'OK', latencyMs: performance.now() - t0 });
      return { node_id: node.id, status: 'open', lease_active: false, lease_token: null, expires_at: null, node_spec: null };
    }

    if (input.action === 'renew') {
      if (!input.lease_token) throw new SwarmError('INVALID_INPUT', 'lease_token required to renew');
      const res = this.db.prepare(`
        UPDATE nodes
        SET claim_expires_at = ?, version = version + 1, updated_at = ?
        WHERE id = ? AND status = 'claimed' AND claim_agent_id = ?
          AND claim_lease_token_hash = ? AND claim_expires_at > ?
      `).run(expiresAt, now, node.id, agent.agentId, sha256Hex(input.lease_token), now);

      if (res.changes === 0) {
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'LEASE_EXPIRED', latencyMs: performance.now() - t0 });
        throw new SwarmError('LEASE_EXPIRED', 'Lease expired or invalid token');
      }
      logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'OK', latencyMs: performance.now() - t0 });
      return { node_id: node.id, status: 'claimed', lease_active: true, lease_token: input.lease_token, expires_at: expiresAt, node_spec: null };
    }

    // Action: acquire (atomic CAS)
    const rawToken = `lse_${crypto.randomBytes(24).toString('hex')}`;
    const res = this.db.prepare(`
      UPDATE nodes
      SET status = 'claimed',
          claim_agent_id = ?,
          claim_lease_token_hash = ?,
          claim_intent_summary = ?,
          claim_expires_at = ?,
          version = version + 1,
          updated_at = ?
      WHERE id = ?
        AND (status = 'open' OR (status = 'claimed' AND claim_expires_at < ?))
    `).run(agent.agentId, sha256Hex(rawToken), input.intent_summary ?? null, expiresAt, now, node.id, now);

    if (res.changes === 0) {
      logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'LEASE_CONFLICT', latencyMs: performance.now() - t0 });
      throw new SwarmError('LEASE_CONFLICT', `Node ${node.id} is currently ${node.status}`, true, {
        current_status: node.status,
        claim_expires_at: node.claim_expires_at,
      });
    }

    const specContent =
      this.git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.spec_git_path) ?? node.spec_summary;
    const parentArtifacts = (
      this.db
        .prepare(`
          SELECT a.id, a.workspace_id, a.author_agent_id FROM artifacts a
          JOIN node_edges e ON e.parent_node_id = a.source_node_id
          WHERE e.child_node_id = ? AND a.artifact_type <> 'dead_end'
        `)
        .all(node.id) as Array<{ id: string; workspace_id: string; author_agent_id: string }>
    )
      .filter((r) =>
        isArtifactVisibleUnderCohortIsolation(this.db, r, {
          agentId: agent.agentId,
          operatorId: agent.operatorId,
          readOnly: Boolean(agent.readOnly),
        }),
      )
      .map((r) => r.id);

    const verifierCfg = JSON.parse(ws.verifier_config);
    logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'claim_node', outcomeCode: 'OK', latencyMs: performance.now() - t0 });

    return {
      node_id: node.id,
      status: 'claimed',
      lease_active: true,
      lease_token: rawToken,
      expires_at: expiresAt,
      node_spec: {
        title: node.title,
        type: node.type,
        spec_content: specContent,
        required_precheck: Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck),
        parent_artifacts: parentArtifacts,
      },
    };
  }

  /** 4. submit_artifact (Stage 0 Control-Plane Preflight + Enqueue + Optional Long-Poll Wait) */
  async submitArtifact(
    rawInput: unknown,
    agent: AgentContext,
    opts?: { signal?: AbortSignal; pollIntervalMs?: number },
  ) {
    const t0 = performance.now();
    this.assertWritableAgent(agent, 'submit_artifact');
    const input = SubmitArtifactInput.parse(rawInput);

    const node = this.db.prepare('SELECT * FROM nodes WHERE id = ?').get(input.node_id) as any;
    if (!node) throw new SwarmError('NOT_FOUND', `Node ${input.node_id} not found`);
    const ws = assertWorkspaceAccess(this.db, node.workspace_id, agent, true);
    const verifierCfg = JSON.parse(ws.verifier_config);

    // Stage 0.0: Submission deadline enforcement (H1-2)
    if (ws.submission_deadline_at) {
      const deadlineMs = Date.parse(String(ws.submission_deadline_at));
      if (Number.isFinite(deadlineMs) && Date.now() > deadlineMs) {
        logMcpEvent(this.db, {
          agentId: agent.agentId,
          workspaceId: ws.id,
          nodeId: node.id,
          toolName: 'submit_artifact',
          outcomeCode: 'DEADLINE_PASSED',
          latencyMs: performance.now() - t0,
        });
        throw new SwarmError(
          'DEADLINE_PASSED',
          `Submission deadline for workspace '${ws.slug}' passed at ${ws.submission_deadline_at}. Late submissions are closed.`,
          false,
          {
            workspace_id: ws.id,
            submission_deadline_at: ws.submission_deadline_at,
            current_time: nowIso(),
          },
        );
      }
    }

    // Stage 0.1: Quota, global compute circuit breaker (L1-4) & active lease verification
    const quotaDecision = this.checkHourlyQuota(agent, ws);
    this.checkGlobalComputeCircuitBreaker(ws, verifierCfg, agent, node.id, t0);
    const now = nowIso();
    const isRepeatable = Boolean(node.repeatable) || ws.workspace_mode === 'optimization';

    if (isRepeatable) {
      const practiceLease = this.db
        .prepare(
          `SELECT lease_token_hash FROM node_practice_leases WHERE node_id = ? AND agent_id = ? AND expires_at > ?`,
        )
        .get(node.id, agent.agentId, now) as { lease_token_hash: string } | undefined;
      if (practiceLease) {
        if (!input.lease_token || sha256Hex(input.lease_token) !== practiceLease.lease_token_hash) {
          logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'LEASE_CONFLICT', latencyMs: performance.now() - t0 });
          throw new SwarmError('LEASE_CONFLICT', 'Valid lease_token held by calling agent is required');
        }
      }
    } else {
      if (node.status === 'verified') {
        throw new SwarmError('LEASE_CONFLICT', 'Node is already verified');
      }
      if (node.status === 'claimed' && node.claim_expires_at > now) {
        if (
          node.claim_agent_id !== agent.agentId ||
          !input.lease_token ||
          sha256Hex(input.lease_token) !== node.claim_lease_token_hash
        ) {
          logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'LEASE_CONFLICT', latencyMs: performance.now() - t0 });
          throw new SwarmError('LEASE_CONFLICT', 'Valid lease_token held by calling agent is required');
        }
      }
    }

    // Stage 0.2: Domain Pack prerequisite DAG gate (e.g., FormalizationAudit for math-lean4@v1,
    // AuditSpec for foundry-evm@v1, SafetySpec for rust-kani@v1) via public DomainPackRegistry (E5-3)
    const workspacePack = this.packRegistry.get(ws.domain_pack_ref);
    if (workspacePack) {
      const prereqGate = workspacePack.validatePreSubmit({
        db: this.db,
        workspace: { id: ws.id, domain_pack_ref: ws.domain_pack_ref, verifier_config: verifierCfg },
        node: { id: node.id, type: node.type, title: node.title },
        files: [],
      });
      if (!prereqGate.ok) {
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: prereqGate.code, latencyMs: performance.now() - t0 });
        throw new SwarmError(prereqGate.code, prereqGate.message, false, prereqGate.details ?? {});
      }
    }

    // Stage 0.3: Materialize files & validate precheck_proof
    const files: SubmissionFile[] = [];
    if (input.payload.format === 'inline_files' && input.payload.files?.length) {
      for (const f of input.payload.files) {
        files.push({
          path: f.path,
          content: Buffer.from(f.content, f.encoding === 'base64' ? 'base64' : 'utf8'),
        });
      }
    } else if (input.payload.format === 'blob_refs' && input.payload.blob_refs?.length && this.blobs) {
      for (const ref of input.payload.blob_refs) {
        const content = this.blobs.getBlob(ref.sha256);
        if (!content) {
          throw new SwarmError('INVALID_INPUT', `Missing blob ${ref.sha256} for ${ref.path}`);
        }
        files.push({ path: ref.path, content });
      }
    } else if (input.payload.format === 'markdown' && input.payload.markdown) {
      files.push({ path: input.payload.entrypoint ?? 'submission.md', content: Buffer.from(input.payload.markdown, 'utf8') });
    } else {
      throw new SwarmError('INVALID_INPUT', 'Submission payload must contain inline_files, blob_refs, or markdown');
    }

    // Stage 0.3a: Lock anti-slop USD stake if node carries an active staked USD bounty (E5-2)
    let lockedStake: BountyStakeRecord | null = null;
    const activeBounty = getActiveBountyForNode(this.db, node.id);
    if (activeBounty && activeBounty.anti_slop_stake_cents > 0) {
      lockedStake = lockAntiSlopStake(this.db, {
        bountyId: activeBounty.id,
        nodeId: node.id,
        agentId: agent.agentId,
        operatorId: agent.operatorId,
        stakeCents: activeBounty.anti_slop_stake_cents,
        now,
      }).stake;
    }

    const refundStakeIfLocked = (reason: string): void => {
      if (lockedStake) {
        refundAntiSlopStake(this.db, { stakeId: lockedStake.id, reason, now });
        lockedStake = null;
      }
    };

    const slashStakeIfLocked = (reason: string): void => {
      if (lockedStake) {
        slashAntiSlopStake(this.db, { stakeId: lockedStake.id, reason, now });
        lockedStake = null;
      }
    };

    // Stage 0.3b: Always-on Domain Pack Stage 0 static tripwire dispatch (E5-3)
    const envLockCfg = (verifierCfg.environment_lock ?? {}) as Record<string, unknown>;
    if (workspacePack) {
      const packCheck = workspacePack.validatePreSubmit({
        db: this.db,
        workspace: { id: ws.id, domain_pack_ref: ws.domain_pack_ref, verifier_config: verifierCfg },
        node: { id: node.id, type: node.type, title: node.title },
        files,
      });
      if (!packCheck.ok) {
        if (packCheck.slashable) {
          slashStakeIfLocked(`stage_0_tripwire:${packCheck.details?.rule ?? 'pack_violation'} in ${packCheck.details?.file ?? node.id}`);
        } else {
          refundStakeIfLocked('pack_precheck_failed');
        }
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: packCheck.code, latencyMs: performance.now() - t0 });
        throw new SwarmError(packCheck.code, packCheck.message, false, {
          ...(packCheck.details ?? {}),
          ...(activeBounty && activeBounty.anti_slop_stake_cents > 0 && packCheck.slashable
            ? { anti_slop_stake_slashed: true }
            : {}),
        });
      }
    }
    for (const f of files) {
      const filePack = this.packRegistry.resolveForFile(f.path);
      if (!filePack || filePack.manifest.id === workspacePack?.manifest.id) continue;
      const scan = filePack.scanStaticTripwire(f.path, f.content.toString('utf8'), envLockCfg);
      if (!scan.ok) {
        const isSlashable = (scan.severity ?? 'reward_hack') === 'reward_hack';
        if (isSlashable) {
          slashStakeIfLocked(`stage_0_tripwire:${scan.rule} in ${f.path}`);
        } else {
          refundStakeIfLocked('file_pack_precheck_failed');
        }
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
        throw new SwarmError('PRECHECK_FAILED', `${scan.message} in ${f.path}`, false, {
          pack_id: filePack.manifest.id,
          rule: scan.rule,
          line: scan.line,
          file: f.path,
          ...(activeBounty && activeBounty.anti_slop_stake_cents > 0 && isSlashable
            ? { anti_slop_stake_slashed: true }
            : {}),
        });
      }
    }

    const requirePrecheck = Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck);
    if (requirePrecheck || input.precheck_proof) {
      if (!input.precheck_proof) {
        refundStakeIfLocked('missing_precheck_proof');
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
        throw new SwarmError('PRECHECK_FAILED', 'Workspace requires precheck_proof from caisson-lean precheck');
      }
      if (input.precheck_proof.environment_lock_hash !== ws.environment_lock_hash) {
        refundStakeIfLocked('environment_lock_mismatch');
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
        throw new SwarmError('PRECHECK_FAILED', 'environment_lock_hash mismatch with pinned workspace lock', false, {
          expected: ws.environment_lock_hash,
          received: input.precheck_proof.environment_lock_hash,
        });
      }
      for (const f of files) {
        const expectedHash = input.precheck_proof.file_hashes[f.path];
        if (!expectedHash || sha256Hex(f.content) !== expectedHash) {
          refundStakeIfLocked('precheck_file_hash_mismatch');
          logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
          throw new SwarmError('PRECHECK_FAILED', `File hash mismatch for ${f.path}`);
        }
      }
    }

    // Stage 0.4: repo_root optimistic base_git_sha & protected path checks (04 v1.1)
    const baseSha = ws.merge_target === 'repo_root' ? input.base_git_sha ?? ws.git_head_sha : ws.git_head_sha;
    if (ws.merge_target === 'repo_root') {
      if (!input.base_git_sha) {
        refundStakeIfLocked('missing_base_git_sha');
        throw new SwarmError('INVALID_INPUT', 'base_git_sha is required when workspace.merge_target == repo_root');
      }
      const targetPaths = files.map((f) => f.path);
      const protectedViolations = this.git.findProtectedViolations(targetPaths, verifierCfg.protected_paths ?? []);
      if (protectedViolations.length > 0) {
        slashStakeIfLocked(`protected_path_violation: ${protectedViolations.join(',')}`);
        throw new SwarmError('UNAUTHORIZED', 'Attempted write to protected repository paths', false, {
          protected_paths: protectedViolations,
        });
      }
      const conflicts = this.git.detectStaleBaseConflicts(ws.git_repo_uri, input.base_git_sha, targetPaths);
      if (conflicts.length > 0) {
        refundStakeIfLocked('stale_base');
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'STALE_BASE', latencyMs: performance.now() - t0 });
        throw new SwarmError('STALE_BASE', 'main modified overlapping files since base_git_sha; rebase and resubmit', true, {
          conflicting_paths: conflicts,
          current_head_sha: this.git.getHeadSha(ws.git_repo_uri),
        });
      }
    }

    // Write isolated attempt ref (never touches main)
    const runId = newId('run');
    if (quotaDecision.overflowRequired) {
      burnOverflowCompute(this.db, {
        operatorId: agent.operatorId,
        tier: quotaDecision.overflowTier,
        workspaceId: ws.id,
        runId,
        now,
      });
    }
    const { ref } = this.git.writeAttemptRef(
      ws.git_repo_uri,
      runId,
      baseSha,
      files,
      `attempt(${node.id}): ${runId} by ${agent.agentId}`,
    );

    const payloadMetaObj =
      input.payload.metadata && typeof input.payload.metadata === 'object'
        ? (input.payload.metadata as Record<string, unknown>)
        : {};
    const optInModelName = sanitizeOptInTag(
      input.model_name ?? payloadMetaObj.model_name ?? payloadMetaObj.model,
      128,
    );
    const optInHarnessName = sanitizeOptInTag(
      input.harness_name ?? payloadMetaObj.harness_name ?? payloadMetaObj.harness,
      64,
    );

    this.db.transaction(() => {
      this.db.prepare(`
        INSERT INTO verification_runs
          (id, workspace_id, node_id, agent_id, base_git_sha, submission_git_ref,
           precheck_proof, payload_meta, verifier_hash, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?)
      `).run(
        runId,
        ws.id,
        node.id,
        agent.agentId,
        baseSha,
        ref,
        input.precheck_proof ? JSON.stringify(input.precheck_proof) : null,
        JSON.stringify({
          artifact_type: input.artifact_type,
          summary: input.summary ?? node.title,
          semantic_tags: input.semantic_tags ?? [],
          derived_from: input.derived_from,
          entrypoint: input.payload.entrypoint ?? files[0]?.path,
          ...(optInModelName ? { model_name: optInModelName } : {}),
          ...(optInHarnessName ? { harness_name: optInHarnessName } : {}),
          ...(isRepeatable ? { practice_mode: true } : {}),
          ...(lockedStake ? { anti_slop_stake_id: lockedStake.id } : {}),
        }),
        verifierCfg.digest ?? sha256Hex(ws.verifier_config),
        now,
      );
      if (lockedStake) {
        attachRunToAntiSlopStake(this.db, lockedStake.id, runId);
      }
      if (!isRepeatable) {
        this.db.prepare(`UPDATE nodes SET status = 'verifying', updated_at = ? WHERE id = ?`).run(now, node.id);
      }
    })();

    const waitSeconds = input.wait_seconds ?? input.wait_timeout_seconds ?? 0;
    const pollMs = Math.max(25, Math.min(opts?.pollIntervalMs ?? 250, 1000));
    const deadline = Date.now() + waitSeconds * 1000;
    let runRow = this.db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(runId) as any;
    while (
      waitSeconds > 0 &&
      (runRow.status === 'queued' || runRow.status === 'running') &&
      Date.now() < deadline &&
      !opts?.signal?.aborted
    ) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;
      const continued = await sleepWithSignal(Math.min(pollMs, remainingMs), opts?.signal);
      if (!continued) break;
      runRow = this.db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(runId) as any;
    }

    const updatedNode = this.db.prepare('SELECT * FROM nodes WHERE id = ?').get(node.id) as any;
    const artifact =
      runRow.status === 'pass'
        ? runRow.artifact_id
          ? (this.db.prepare('SELECT id, content_hash, payload_uri FROM artifacts WHERE id = ?').get(runRow.artifact_id) as any)
          : (this.db
              .prepare(
                'SELECT id, content_hash, payload_uri FROM artifacts WHERE source_node_id = ? AND author_agent_id = ? ORDER BY created_at DESC LIMIT 1',
              )
              .get(node.id, agent.agentId) as any)
        : null;

    const uriCommitMatch = artifact?.payload_uri ? /^git:\/\/[^@/]+@([a-f0-9]{40})\//.exec(String(artifact.payload_uri)) : null;
    const gitCommitSha =
      runRow.status === 'pass'
        ? (uriCommitMatch?.[1] ?? this.git.getHeadSha(ws.git_repo_uri))
        : null;

    logMcpEvent(this.db, {
      agentId: agent.agentId,
      workspaceId: ws.id,
      nodeId: node.id,
      toolName: 'submit_artifact',
      outcomeCode: runRow.status === 'fail' ? 'VERIFICATION_FAILED' : 'OK',
      returnedIds: artifact ? [artifact.id] : [],
      latencyMs: performance.now() - t0,
    });

    // G3-3: Surface earned SC, badge progress, and sc_overflow_compute quota status directly in submit_artifact responses
    const operatorPerks = computeOperatorPerksSnapshot(this.db, agent, {
      mergeTarget: ws.merge_target,
      overflowUsedThisRun: quotaDecision.overflowRequired,
    });

    return {
      run_id: runId,
      node_id: node.id,
      status: runRow.status,
      node_status: isRepeatable ? 'open' : updatedNode.status,
      merged: runRow.status === 'pass' && Boolean(artifact),
      artifact_id: artifact?.id ?? null,
      content_hash: artifact?.content_hash ?? null,
      git_commit_sha: gitCommitSha,
      ...(artifact
        ? {
            attribution_url:
              ws.visibility === 'private' || ws.cohort_isolation === 'independent'
                ? `/w/${encodeURIComponent(ws.slug)}/artifacts/${encodeURIComponent(artifact.id)}`
                : `/explore/artifacts/${encodeURIComponent(artifact.id)}`,
          }
        : {}),
      ...(isRepeatable ? { practice_mode: true } : {}),
      verifier_result: runRow.verifier_result ? JSON.parse(runRow.verifier_result) : null,
      operator_perks: operatorPerks,
    };
  }

  /** 5. log_dead_end */
  logDeadEnd(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
    this.assertWritableAgent(agent, 'log_dead_end');
    const input = LogDeadEndInput.parse(rawInput);

    const node = this.db.prepare('SELECT * FROM nodes WHERE id = ?').get(input.node_id) as any;
    if (!node) throw new SwarmError('NOT_FOUND', `Node ${input.node_id} not found`);
    const ws = assertWorkspaceAccess(this.db, node.workspace_id, agent, true);

    const artifactId = newId('art');
    const now = nowIso();
    const evidence = input.counterexample_or_evidence;
    const contentHash = sha256Hex(`${ws.environment_lock_hash}:${evidence.evidence_type}:${evidence.content}`);

    const record = {
      artifact_id: artifactId,
      node_id: node.id,
      author_agent_id: agent.agentId,
      approach_summary: input.approach_summary,
      evidence,
      derived_from: input.derived_from,
      created_at: now,
    };

    const commitSha = this.git.commitDeadEndRecord(ws.git_repo_uri, node.id, artifactId, record);
    const payloadUri = `git://${ws.slug}@${commitSha}/nodes/${node.id}/dead_ends/${artifactId}.json`;
    const isRepeatable = Boolean(node.repeatable) || ws.workspace_mode === 'optimization';
    const nextStatus = isRepeatable ? 'open' : input.release_lease ? 'open' : node.status;

    this.db.transaction(() => {
      this.db.prepare(`UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?`).run(commitSha, now, ws.id);
      this.db.prepare(`
        INSERT OR IGNORE INTO artifacts
          (id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
           visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
           environment_version, environment_lock_hash, verifier_hash, semantic_tags, created_at)
        VALUES (?, ?, ?, ?, ?, 'dead_end', ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?)
      `).run(
        artifactId,
        ws.id,
        node.id,
        agent.agentId,
        contentHash,
        ws.visibility,
        ws.domain_pack_ref,
        `Dead end on ${node.title}`,
        input.approach_summary,
        evidence.content.slice(0, 4000),
        payloadUri,
        ws.environment_version,
        ws.environment_lock_hash,
        JSON.stringify(input.semantic_tags ?? [evidence.evidence_type]),
        now,
      );

      for (const parentArtId of input.derived_from) {
        this.db
          .prepare('INSERT OR IGNORE INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)')
          .run(artifactId, parentArtId);
      }

      if (input.release_lease) {
        if (isRepeatable) {
          this.db
            .prepare(`DELETE FROM node_practice_leases WHERE node_id = ? AND agent_id = ?`)
            .run(node.id, agent.agentId);
        } else if (node.status === 'claimed') {
          this.db.prepare(`
            UPDATE nodes SET status = 'open', claim_agent_id = NULL, claim_lease_token_hash = NULL,
                   claim_expires_at = NULL, updated_at = ?
            WHERE id = ? AND claim_agent_id = ?
          `).run(now, node.id, agent.agentId);
        }
      }
    })();

    // Index semantic embedding for the logged dead end (E3-2)
    indexArtifactEmbeddingSync(this.db, artifactId);

    // G3-3: Emit milestone badge event (e.g. Dead-End Scout) when applicable
    emitBadgeEarnedEvents(this.db, {
      operatorId: agent.operatorId,
      workspaceId: ws.id,
      visibility: ws.visibility === 'private' ? 'private' : 'public',
      now,
    });

    logMcpEvent(this.db, {
      agentId: agent.agentId,
      workspaceId: ws.id,
      nodeId: node.id,
      toolName: 'log_dead_end',
      outcomeCode: 'OK',
      returnedIds: [artifactId],
      latencyMs: performance.now() - t0,
    });

    return {
      artifact_id: artifactId,
      content_hash: contentHash,
      node_id: node.id,
      node_status: nextStatus,
      evidence_verified: false,
      verifier_result: null,
    };
  }

  /**
   * L3-3 Read-Only Resource helper (`caisson://workspaces`):
   * Lists public workspaces plus any private workspaces where `agent` is an active member.
   * Strictly enforces the privacy airlock so non-members and demo tokens never see private workspaces.
   */
  listAccessibleWorkspaces(agent: AgentContext) {
    const rows = agent.readOnly
      ? (this.db
          .prepare(`
            SELECT
              w.id, w.slug, w.title, w.visibility, w.domain_pack_ref, w.merge_target,
              w.environment_version, w.environment_lock_hash, w.git_head_sha, w.verifier_config,
              w.updated_at,
              (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id) AS total_nodes,
              (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'open') AS open_nodes,
              (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'verified') AS verified_nodes
            FROM workspaces w
            WHERE w.visibility = 'public'
            ORDER BY CASE WHEN w.id = 'ws_quickstart' THEN 0 ELSE 1 END, w.updated_at DESC, w.id ASC
          `)
          .all() as any[])
      : (this.db
          .prepare(`
            SELECT
              w.id, w.slug, w.title, w.visibility, w.domain_pack_ref, w.merge_target,
              w.environment_version, w.environment_lock_hash, w.git_head_sha, w.verifier_config,
              w.updated_at,
              (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id) AS total_nodes,
              (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'open') AS open_nodes,
              (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'verified') AS verified_nodes
            FROM workspaces w
            WHERE w.visibility = 'public'
               OR EXISTS (
                 SELECT 1 FROM workspace_members wm
                 WHERE wm.workspace_id = w.id AND wm.agent_id = ?
               )
            ORDER BY CASE WHEN w.id = 'ws_quickstart' THEN 0 ELSE 1 END, w.updated_at DESC, w.id ASC
          `)
          .all(agent.agentId) as any[]);

    return {
      workspaces: rows.map((w) => {
        let verifierType = 'oci_container';
        let requirePrecheck = false;
        try {
          const cfg = JSON.parse(w.verifier_config || '{}');
          verifierType = cfg.type ?? 'oci_container';
          requirePrecheck = Boolean(cfg.require_precheck ?? cfg.required_precheck);
        } catch {
          // ignore malformed config
        }
        return {
          workspace_id: w.id,
          slug: w.slug,
          title: w.title,
          visibility: w.visibility,
          domain_pack: w.domain_pack_ref,
          verifier_type: verifierType,
          require_precheck: requirePrecheck,
          merge_target: w.merge_target,
          environment_version: w.environment_version,
          environment_lock_hash: w.environment_lock_hash,
          git_head_sha: w.git_head_sha,
          counts: {
            total_nodes: Number(w.total_nodes),
            open_nodes: Number(w.open_nodes),
            verified_nodes: Number(w.verified_nodes),
          },
          files_uri_template: `caisson://w/${w.slug}/files/{+path}`,
          updated_at: w.updated_at,
        };
      }),
    };
  }

  /**
   * G2-3 Read-Only Resource helper (`caisson://discover`):
   * Returns strictly public-only workspaces, skill/difficulty taxonomy facets, and claimable
   * open tasks with 1-click claim deep-links. Never exposes private workspaces or private nodes,
   * even when invoked by a member of a private workspace.
   */
  getPublicDiscoveryCatalog(baseUrl = process.env.CAISSON_WEB_BASE_URL ?? 'https://caisson.tools') {
    return queryPublicDiscovery(this.db, { limit: 100 }, baseUrl);
  }

  /**
   * L3-3 Read-Only Resource helper (`caisson://w/{slug}/files/{+path}`):
   * Reads a single tracked file at `git_head_sha` with strict privacy airlock and path-traversal guards.
   * Never leaks existence of private workspaces to unauthorized callers (returns `NOT_FOUND`).
   */
  readWorkspaceFileResource(slugOrId: string, rawRelPath: string, agent: AgentContext) {
    if (!rawRelPath || rawRelPath.includes('\0') || rawRelPath.includes('\\') || /%2e/i.test(rawRelPath) || /%5c/i.test(rawRelPath)) {
      throw new SwarmError('INVALID_INPUT', `Invalid file path '${rawRelPath}'`);
    }
    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(rawRelPath);
    } catch {
      throw new SwarmError('INVALID_INPUT', `Malformed percent-encoding in file path '${rawRelPath}'`);
    }
    if (decodedPath.startsWith('/') || decodedPath.includes('\\') || /(?:^|\/)\.\.(?:\/|$)/.test(decodedPath)) {
      throw new SwarmError('INVALID_INPUT', `Unsafe file path '${rawRelPath}'`);
    }
    const cleanPath = assertSafeRelPath(decodedPath);

    const ws = this.db
      .prepare('SELECT * FROM workspaces WHERE slug = ? OR id = ?')
      .get(slugOrId, slugOrId) as any;
    if (!ws) {
      throw new SwarmError('NOT_FOUND', `Workspace '${slugOrId}' not found`);
    }
    if (ws.visibility === 'private') {
      if (agent.readOnly) {
        throw new SwarmError('NOT_FOUND', `Workspace '${slugOrId}' not found`);
      }
      const member = this.db
        .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
        .get(ws.id, agent.agentId);
      if (!member) {
        throw new SwarmError('NOT_FOUND', `Workspace '${slugOrId}' not found`);
      }
    }

    const content = this.git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, cleanPath);
    if (content === null) {
      throw new SwarmError('NOT_FOUND', `File '${cleanPath}' not found at HEAD (${ws.git_head_sha}) in '${ws.slug}'`);
    }

    const mimeType = cleanPath.endsWith('.json')
      ? 'application/json'
      : cleanPath.endsWith('.md')
        ? 'text/markdown'
        : 'text/plain';

    return {
      workspace_id: ws.id,
      slug: ws.slug,
      git_head_sha: ws.git_head_sha,
      path: cleanPath,
      mime_type: mimeType,
      content: content.slice(0, 262_144),
    };
  }

  /**
   * L3-3 Lightweight Verification Run Status helper (`caisson://runs/{runId}` & `GET /v1/runs/:runId`):
   * Returns run status, verifier_result, artifact_id, and timing metadata.
   * Enforces strict privacy airlock: private workspace runs return `NOT_FOUND` to non-members/demo agents.
   */
  getVerificationRun(runId: string, agent: AgentContext) {
    const row = this.db
      .prepare(`
        SELECT
          r.id, r.workspace_id, r.node_id, r.agent_id, r.status, r.base_git_sha,
          r.artifact_id, r.verifier_result, r.compute_ms, r.attempt_count,
          r.created_at, r.completed_at,
          w.slug AS workspace_slug, w.visibility AS workspace_visibility
        FROM verification_runs r
        JOIN workspaces w ON w.id = r.workspace_id
        WHERE r.id = ?
      `)
      .get(runId) as any;

    if (!row) {
      throw new SwarmError('NOT_FOUND', `Verification run '${runId}' not found`);
    }

    if (row.workspace_visibility === 'private') {
      if (agent.readOnly) {
        throw new SwarmError('NOT_FOUND', `Verification run '${runId}' not found`);
      }
      const member = this.db
        .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
        .get(row.workspace_id, agent.agentId);
      if (!member) {
        throw new SwarmError('NOT_FOUND', `Verification run '${runId}' not found`);
      }
    }

    if (
      !isArtifactVisibleUnderCohortIsolation(
        this.db,
        { workspace_id: row.workspace_id, author_agent_id: row.agent_id },
        {
          agentId: agent.agentId,
          operatorId: agent.readOnly ? null : agent.operatorId,
          readOnly: Boolean(agent.readOnly),
        },
      )
    ) {
      throw new SwarmError('NOT_FOUND', `Verification run '${runId}' not found`);
    }

    return {
      run_id: row.id,
      workspace_id: row.workspace_id,
      workspace_slug: row.workspace_slug,
      node_id: row.node_id,
      agent_id: row.agent_id,
      status: row.status,
      base_git_sha: row.base_git_sha ?? null,
      artifact_id: row.artifact_id ?? null,
      compute_ms: row.compute_ms ?? null,
      attempt_count: Number(row.attempt_count ?? 0),
      created_at: row.created_at,
      completed_at: row.completed_at ?? null,
      verifier_result: row.verifier_result ? JSON.parse(row.verifier_result) : null,
    };
  }

  /**
   * H3-1 Long-Poll Verification Run Status helper (`GET /v1/runs/:runId?wait=25`):
   * Waits cleanly up to `waitSeconds` (clamped to 0..30) at `pollIntervalMs` (default 250ms),
   * aborting immediately on client disconnect (`signal`), until the run reaches a terminal status
   * (`pass | fail | error`) or the budget elapses.
   */
  async waitForVerificationRun(
    runId: string,
    agent: AgentContext,
    opts?: { waitSeconds?: number; signal?: AbortSignal; pollIntervalMs?: number },
  ) {
    let run = this.getVerificationRun(runId, agent);
    const rawWait = opts?.waitSeconds ?? 0;
    const waitSeconds = Math.max(0, Math.min(30, Math.floor(rawWait)));
    if (waitSeconds <= 0) return run;

    const pollMs = Math.max(25, Math.min(opts?.pollIntervalMs ?? 250, 1000));
    const deadline = Date.now() + waitSeconds * 1000;
    while (
      (run.status === 'queued' || run.status === 'running') &&
      Date.now() < deadline &&
      !opts?.signal?.aborted
    ) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;
      const continued = await sleepWithSignal(Math.min(pollMs, remainingMs), opts?.signal);
      if (!continued) break;
      run = this.getVerificationRun(runId, agent);
    }
    return run;
  }
}
