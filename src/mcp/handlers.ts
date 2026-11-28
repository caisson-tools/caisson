import type Database from 'better-sqlite3';
import crypto from 'node:crypto';
import { assertWorkspaceAccess, type AgentContext } from '../auth/agentAuth.js';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { logMcpEvent } from '../db/telemetry.js';
import type { ContentAddressedBlobStore } from '../storage/blobStore.js';
import type { BareGitStore, SubmissionFile } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { scanLeanStaticTripwire } from '../preflight/leanTripwire.js';
import {
  ClaimNodeInput,
  LogDeadEndInput,
  QueryCacheInput,
  ReadGraphInput,
  SubmitArtifactInput,
} from '../types/schemas.js';

export class SwarmToolHandlers {
  constructor(
    private readonly db: Database.Database,
    private readonly git: BareGitStore,
    private readonly blobs?: ContentAddressedBlobStore,
  ) {}

  private checkHourlyQuota(agent: AgentContext): void {
    const cap = agent.rateLimitTier === 'trusted' ? 100 : 20;
    const since = new Date(Date.now() - 3600_000).toISOString();
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM verification_runs WHERE agent_id = ? AND created_at >= ?')
      .get(agent.agentId, since) as any;
    if (row.cnt >= cap) {
      throw new SwarmError('RATE_LIMITED', `Hourly verification quota (${cap}/hr) exceeded`, true);
    }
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

    const nodeRows = this.db
      .prepare(`SELECT * FROM nodes WHERE ${where.join(' AND ')} ORDER BY updated_at DESC LIMIT ?`)
      .all(...params, limit) as any[];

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
    const nodes = nodeRows.map((n) => {
      const leaseActive = n.status === 'claimed' && n.claim_expires_at && n.claim_expires_at > now;
      return {
        node_id: n.id,
        type: n.type,
        status: n.status === 'claimed' && !leaseActive ? 'open' : n.status,
        title: n.title,
        spec_summary: n.spec_summary,
        parent_ids: parentsByChild.get(n.id) ?? [],
        claim_lease: leaseActive ? { agent_id: n.claim_agent_id, expires_at: n.claim_expires_at } : null,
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

    const deadEnds =
      f?.include_dead_ends !== false
        ? (
            this.db
              .prepare(`
                SELECT id AS artifact_id, source_node_id AS node_id, summary AS approach_summary, verifier_hash
                FROM artifacts WHERE workspace_id = ? AND artifact_type = 'dead_end'
                ORDER BY created_at DESC LIMIT 50
              `)
              .all(ws.id) as any[]
          ).map((d) => ({
            artifact_id: d.artifact_id,
            node_id: d.node_id,
            approach_summary: d.approach_summary,
            verified: d.verifier_hash !== 'unverified',
          }))
        : [];

    const verifierCfg = JSON.parse(ws.verifier_config);
    logMcpEvent(this.db, {
      agentId: agent.agentId,
      workspaceId: ws.id,
      toolName: 'read_graph',
      outcomeCode: 'OK',
      returnedIds: deadEnds.map((d) => d.artifact_id),
      latencyMs: performance.now() - t0,
    });

    return {
      workspace: {
        workspace_id: ws.id,
        title: ws.title,
        problem_summary: ws.problem_statement_md.slice(0, 500),
        visibility: ws.visibility,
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
      next_cursor: null,
    };
  }

  /** 2. query_cache (FTS5 BM25 + Privacy Airlock) */
  queryCache(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
    const input = QueryCacheInput.parse(rawInput);

    if (input.workspace_id) {
      assertWorkspaceAccess(this.db, input.workspace_id, agent);
    }

    const safeFts = input.query
      .replace(/["*^():-]/g, ' ')
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .map((tok) => `"${tok}"`)
      .join(' OR ');

    if (!safeFts) {
      return { results: [], total_matches: 0 };
    }

    const filters: string[] = [
      `(a.visibility = 'public' OR EXISTS (
          SELECT 1 FROM workspace_members wm
          WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = ?
       ))`,
    ];
    const params: any[] = [safeFts, agent.agentId];

    if (input.workspace_id) {
      filters.push('a.workspace_id = ?');
      params.push(input.workspace_id);
    }
    if (input.domain) {
      filters.push('a.domain_pack_ref LIKE ?');
      params.push(`${input.domain}%`);
    }
    if (input.environment_version) {
      filters.push('a.environment_version LIKE ?');
      params.push(`${input.environment_version}%`);
    }
    if (!input.include_dead_ends) {
      filters.push(`a.artifact_type <> 'dead_end'`);
    }
    if (input.artifact_types?.length) {
      filters.push(`a.artifact_type IN (${input.artifact_types.map(() => '?').join(',')})`);
      params.push(...input.artifact_types);
    }

    const rows = this.db
      .prepare(`
        SELECT a.*, bm25(artifacts_fts, 4.0, 2.0, 2.0, 1.0) AS rank_score
        FROM artifacts_fts
        JOIN artifacts a ON a.rowid = artifacts_fts.rowid
        WHERE artifacts_fts MATCH ?
          AND ${filters.join(' AND ')}
        ORDER BY rank_score ASC
        LIMIT ?
      `)
      .all(...params, input.limit) as any[];

    const results = rows
      .filter((r) => {
        if (!input.tags?.length) return true;
        const rowTags: string[] = JSON.parse(r.semantic_tags);
        return input.tags.every((t) => rowTags.includes(t));
      })
      .map((r) => {
        const lineage = this.db
          .prepare('SELECT parent_artifact_id FROM artifact_lineage WHERE artifact_id = ?')
          .all(r.id)
          .map((l: any) => l.parent_artifact_id);
        return {
          artifact_id: r.id,
          content_hash: r.content_hash,
          artifact_type: r.artifact_type,
          title: r.title,
          summary: r.summary,
          payload_preview: r.payload_preview,
          payload_uri: r.payload_uri,
          environment_version: r.environment_version,
          verifier_hash: r.verifier_hash,
          semantic_tags: JSON.parse(r.semantic_tags),
          derived_from: lineage,
          reuse_count: r.reuse_count,
          author_agent_id: r.author_agent_id,
          relevance_score: Number((1 / (1 + Math.abs(r.rank_score ?? 0))).toFixed(4)),
        };
      });

    logMcpEvent(this.db, {
      agentId: agent.agentId,
      workspaceId: input.workspace_id ?? null,
      toolName: 'query_cache',
      outcomeCode: 'OK',
      returnedIds: results.map((r) => r.artifact_id),
      latencyMs: performance.now() - t0,
    });

    return { results, total_matches: results.length };
  }

  /** 3. claim_node (Atomic CAS TTL Lease) */
  claimNode(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
    const input = ClaimNodeInput.parse(rawInput);

    const node = this.db.prepare('SELECT * FROM nodes WHERE id = ?').get(input.node_id) as any;
    if (!node) throw new SwarmError('NOT_FOUND', `Node ${input.node_id} not found`);
    const ws = assertWorkspaceAccess(this.db, node.workspace_id, agent, true);

    const now = nowIso();
    const expiresAt = new Date(Date.now() + input.ttl_seconds * 1000).toISOString();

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
    const parentArtifacts = this.db
      .prepare(`
        SELECT a.id FROM artifacts a
        JOIN node_edges e ON e.parent_node_id = a.source_node_id
        WHERE e.child_node_id = ? AND a.artifact_type <> 'dead_end'
      `)
      .all(node.id)
      .map((r: any) => r.id);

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

  /** 4. submit_artifact (Stage 0 Control-Plane Preflight + Enqueue + Optional Sync Wait) */
  async submitArtifact(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
    const input = SubmitArtifactInput.parse(rawInput);

    const node = this.db.prepare('SELECT * FROM nodes WHERE id = ?').get(input.node_id) as any;
    if (!node) throw new SwarmError('NOT_FOUND', `Node ${input.node_id} not found`);
    const ws = assertWorkspaceAccess(this.db, node.workspace_id, agent, true);
    const verifierCfg = JSON.parse(ws.verifier_config);

    // Stage 0.1: Quota & active lease verification
    this.checkHourlyQuota(agent);
    const now = nowIso();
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

    // Stage 0.2: FormalizationAudit freeze check for Lean Lemma/Conjecture nodes (per 04 & 05)
    if (ws.domain_pack_ref?.startsWith('math-lean4') && (node.type === 'Lemma' || node.type === 'Conjecture')) {
      const unaudited = this.db
        .prepare(`
          SELECT p.id, p.status FROM node_edges e
          JOIN nodes p ON p.id = e.parent_node_id
          WHERE e.child_node_id = ? AND p.type = 'FormalizationAudit' AND p.status <> 'verified'
        `)
        .get(node.id) as any;
      if (unaudited) {
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
        throw new SwarmError('PRECHECK_FAILED', `Blocked until upstream FormalizationAudit (${unaudited.id}) is verified`, false);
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

    // Stage 0.3b: Always-on Lean 4 static tripwire (runs regardless of require_precheck)
    const envLockCfg = verifierCfg.environment_lock ?? {};
    for (const f of files) {
      if (f.path.endsWith('.lean')) {
        const scan = scanLeanStaticTripwire(f.content.toString('utf8'), {
          allowNativeDecide: Boolean(envLockCfg.allow_native_decide),
          allowBvDecide: Boolean(envLockCfg.allow_bv_decide),
        });
        if (!scan.ok) {
          logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
          throw new SwarmError('PRECHECK_FAILED', `${scan.message} in ${f.path}`, false, {
            rule: scan.rule,
            line: scan.line,
            file: f.path,
          });
        }
      }
    }

    const requirePrecheck = Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck);
    if (requirePrecheck || input.precheck_proof) {
      if (!input.precheck_proof) {
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
        throw new SwarmError('PRECHECK_FAILED', 'Workspace requires precheck_proof from caisson-lean precheck');
      }
      if (input.precheck_proof.environment_lock_hash !== ws.environment_lock_hash) {
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
        throw new SwarmError('PRECHECK_FAILED', 'environment_lock_hash mismatch with pinned workspace lock', false, {
          expected: ws.environment_lock_hash,
          received: input.precheck_proof.environment_lock_hash,
        });
      }
      for (const f of files) {
        const expectedHash = input.precheck_proof.file_hashes[f.path];
        if (!expectedHash || sha256Hex(f.content) !== expectedHash) {
          logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'PRECHECK_FAILED', latencyMs: performance.now() - t0 });
          throw new SwarmError('PRECHECK_FAILED', `File hash mismatch for ${f.path}`);
        }
      }
    }

    // Stage 0.4: repo_root optimistic base_git_sha & protected path checks (04 v1.1)
    const baseSha = ws.merge_target === 'repo_root' ? input.base_git_sha ?? ws.git_head_sha : ws.git_head_sha;
    if (ws.merge_target === 'repo_root') {
      if (!input.base_git_sha) {
        throw new SwarmError('INVALID_INPUT', 'base_git_sha is required when workspace.merge_target == repo_root');
      }
      const targetPaths = files.map((f) => f.path);
      const protectedViolations = this.git.findProtectedViolations(targetPaths, verifierCfg.protected_paths ?? []);
      if (protectedViolations.length > 0) {
        throw new SwarmError('UNAUTHORIZED', 'Attempted write to protected repository paths', false, {
          protected_paths: protectedViolations,
        });
      }
      const conflicts = this.git.detectStaleBaseConflicts(ws.git_repo_uri, input.base_git_sha, targetPaths);
      if (conflicts.length > 0) {
        logMcpEvent(this.db, { agentId: agent.agentId, workspaceId: ws.id, nodeId: node.id, toolName: 'submit_artifact', outcomeCode: 'STALE_BASE', latencyMs: performance.now() - t0 });
        throw new SwarmError('STALE_BASE', 'main modified overlapping files since base_git_sha; rebase and resubmit', true, {
          conflicting_paths: conflicts,
          current_head_sha: this.git.getHeadSha(ws.git_repo_uri),
        });
      }
    }

    // Write isolated attempt ref (never touches main)
    const runId = newId('run');
    const { ref } = this.git.writeAttemptRef(
      ws.git_repo_uri,
      runId,
      baseSha,
      files,
      `attempt(${node.id}): ${runId} by ${agent.agentId}`,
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
        }),
        verifierCfg.digest ?? sha256Hex(ws.verifier_config),
        now,
      );
      this.db.prepare(`UPDATE nodes SET status = 'verifying', updated_at = ? WHERE id = ?`).run(now, node.id);
    })();

    const deadline = Date.now() + input.wait_timeout_seconds * 1000;
    let runRow = this.db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(runId) as any;
    while ((runRow.status === 'queued' || runRow.status === 'running') && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 250));
      runRow = this.db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(runId) as any;
    }

    const updatedNode = this.db.prepare('SELECT * FROM nodes WHERE id = ?').get(node.id) as any;
    const artifact =
      runRow.status === 'pass'
        ? (this.db
            .prepare('SELECT id, content_hash, payload_uri FROM artifacts WHERE source_node_id = ? ORDER BY created_at DESC LIMIT 1')
            .get(node.id) as any)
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

    return {
      run_id: runId,
      node_id: node.id,
      node_status: updatedNode.status,
      merged: runRow.status === 'pass' && Boolean(artifact),
      artifact_id: artifact?.id ?? null,
      content_hash: artifact?.content_hash ?? null,
      git_commit_sha: runRow.status === 'pass' ? this.git.getHeadSha(ws.git_repo_uri) : null,
      verifier_result: runRow.verifier_result ? JSON.parse(runRow.verifier_result) : null,
    };
  }

  /** 5. log_dead_end */
  logDeadEnd(rawInput: unknown, agent: AgentContext) {
    const t0 = performance.now();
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
    const nextStatus = input.release_lease ? 'open' : node.status;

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

      if (input.release_lease && node.status === 'claimed') {
        this.db.prepare(`
          UPDATE nodes SET status = 'open', claim_agent_id = NULL, claim_lease_token_hash = NULL,
                 claim_expires_at = NULL, updated_at = ?
          WHERE id = ? AND claim_agent_id = ?
        `).run(now, node.id, agent.agentId);
      }
    })();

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
}
