// src/web/privateViewerRoutes.ts
// Epic 11 / Group 1 (H1-1): Authenticated Member-Only Private Workspace Viewer
//   - GET /w/:slug/view                   : Member-authenticated DAG, recent runs, dead ends, optimization progression
//   - GET /w/:slug/nodes/:nodeId          : Member-authenticated node spec, proof receipt, artifacts, runs & dead ends
//   - GET /w/:slug/artifacts/:artifactId  : Member-authenticated proof receipt, SVG attribution tree & /v1/artifacts/:id.patch link
//   - GET /w/:slug/runs/:runId            : Member-authenticated auto-refreshing live run status & sanitized pass/fail logs
//
// SECURITY INVARIANTS:
//   - `/explore/*` remains 100% public-only and CDN-safe.
//   - Every route here sets `Cache-Control: private, no-store`, `Vary: Cookie, Authorization`, and `noindex, nofollow`.
//   - Requires cookie (`caisson_session`) or `Authorization: Bearer <token>` auth and strict workspace member RBAC.
//   - Unauthorized or non-member callers ALWAYS receive anti-enumeration `404` on private workspaces/resources.
//   - Enforces `cohort_isolation = 'independent'` (students see only instructor-seeded helpers/hints + their own work;
//     owners/auditors retain full grading visibility).

import type Database from 'better-sqlite3';
import express from 'express';
import type { AgentContext } from '../auth/agentAuth.js';
import { getOperatorHandleMap } from '../auth/operatorIdentity.js';
import {
  authenticateWebRequest,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import {
  getArtifactLineage,
  isArtifactVisibleUnderCohortIsolation,
  isWorkspaceStaffViewer,
  type CohortViewerContext,
} from '../memo/artifactIndex.js';
import { defaultDomainPackRegistry } from '../packs/index.js';
import type { BareGitStore } from '../storage/gitStore.js';
import { prefersHtmlOverMarkdown } from './discoveryRoutes.js';
import { computeDagLayout, renderDagSvg } from './explorer/dagLayout.js';
import { formatCategoryLabel } from './explorer/discovery.js';
import {
  extractProofReceiptMeta,
  sanitizePublicRunLogs,
  sanitizePublicRunMetrics,
} from './explorer/index.js';
import {
  escapeHtml,
  formatDurationLabel,
  renderAttributionTreeSvg,
  renderLatexProse,
  renderPageShell,
  renderProofReceiptCard,
  renderScoreProgressionSvg,
  type AttributionNodeMeta,
  type ScoreProgressionPoint,
} from './explorer/renderers.js';
import { resolveEffectiveWorkspaceRole } from './workspaceManageRoutes.js';
import { listWorkspaceProposals, renderProposeDecompositionFormHtml } from './proposalRoutes.js';

const PRIVATE_VIEWER_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

const PRIVATE_VIEWER_RECEIPT_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

type MemberRole = 'owner' | 'auditor' | 'contributor' | 'reader';

interface AuthorizedMemberContext {
  ws: any;
  agent: AgentContext;
  role: MemberRole;
  sessionAgent: WebSessionAgent | null;
  viewer: CohortViewerContext;
  isStaff: boolean;
}

function safeParseJson(raw: unknown): Record<string, any> {
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function setPrivateNoStoreHeaders(res: express.Response, csp = PRIVATE_VIEWER_CSP): void {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Vary', 'Cookie, Authorization');
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

function sendAntiEnumeration404(res: express.Response): void {
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Vary', 'Cookie, Authorization');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
}

function resolveMemberAuthorization(
  db: Database.Database,
  req: express.Request,
  slugOrId: string,
  baseUrl: string,
): AuthorizedMemberContext | null {
  const ws = db
    .prepare('SELECT * FROM workspaces WHERE slug = ? OR id = ?')
    .get(slugOrId, slugOrId) as any;
  if (!ws) return null;

  const sessionAgent = resolveSessionAgent(db, req);
  let agent: AgentContext;
  try {
    const auth = authenticateWebRequest(db, req, {
      baseUrl,
      requireCsrfOnCookie: false,
    });
    agent = auth.agent;
  } catch {
    return null;
  }

  if (agent.readOnly) return null;

  let role = resolveEffectiveWorkspaceRole(db, ws, agent);
  if (!role && ws.visibility === 'public') {
    role = 'contributor';
  }
  if (!role) return null;

  const viewer: CohortViewerContext = {
    agentId: agent.agentId,
    operatorId: agent.operatorId,
    readOnly: false,
  };
  const isStaff = role === 'owner' || role === 'auditor' || isWorkspaceStaffViewer(db, ws, viewer);

  return { ws, agent, role, sessionAgent, viewer, isStaff };
}

function isRunVisibleToViewer(
  db: Database.Database,
  ws: any,
  run: { workspace_id: string; agent_id: string },
  ctx: AuthorizedMemberContext,
): boolean {
  if (ws.cohort_isolation !== 'independent' || ctx.isStaff) return true;
  return isArtifactVisibleUnderCohortIsolation(
    db,
    { workspace_id: run.workspace_id, author_agent_id: run.agent_id },
    ctx.viewer,
  );
}

function queryMemberOptimizationHistory(
  db: Database.Database,
  ctx: AuthorizedMemberContext,
  nodeId?: string,
) {
  const rows = db
    .prepare(`
      SELECT
        r.id AS run_id,
        r.node_id,
        n.title AS node_title,
        n.score_direction,
        r.artifact_id,
        r.verifier_result,
        COALESCE(r.completed_at, r.created_at) AS ts,
        a.summary,
        a.workspace_id,
        a.author_agent_id,
        ag.operator_id,
        ag.display_name
      FROM verification_runs r
      JOIN nodes n ON n.id = r.node_id
      JOIN artifacts a ON a.id = r.artifact_id AND a.artifact_type <> 'dead_end'
      LEFT JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE r.workspace_id = ?
        AND r.status = 'pass'
        ${nodeId ? 'AND r.node_id = ?' : ''}
      ORDER BY COALESCE(r.completed_at, r.created_at) ASC, r.id ASC
    `)
    .all(...(nodeId ? [ctx.ws.id, nodeId] : [ctx.ws.id])) as any[];

  const visibleRows = rows.filter((r) =>
    ctx.ws.cohort_isolation !== 'independent' ||
    ctx.isStaff ||
    isArtifactVisibleUnderCohortIsolation(db, r, ctx.viewer),
  );

  const operatorIds = Array.from(new Set(visibleRows.map((r) => String(r.operator_id ?? '')).filter(Boolean)));
  const handleMap = getOperatorHandleMap(db, operatorIds);
  const direction: 'maximize' | 'minimize' =
    visibleRows[0]?.score_direction === 'minimize' ? 'minimize' : 'maximize';

  const bestByNode = new Map<string, number>();
  const entries = visibleRows.map((r) => {
    const vr = safeParseJson(r.verifier_result);
    const score = typeof vr.score === 'number' && Number.isFinite(vr.score) ? vr.score : 0;
    const dir: 'maximize' | 'minimize' = r.score_direction === 'minimize' ? 'minimize' : 'maximize';
    const prevBest = bestByNode.get(r.node_id);
    const isNewBest =
      prevBest === undefined || (dir === 'maximize' ? score > prevBest : score < prevBest);
    if (isNewBest) bestByNode.set(r.node_id, score);

    const parents = (
      db
        .prepare(
          `SELECT al.parent_artifact_id, pa.workspace_id, pa.author_agent_id
           FROM artifact_lineage al
           JOIN artifacts pa ON pa.id = al.parent_artifact_id
           WHERE al.artifact_id = ?
           ORDER BY al.parent_artifact_id ASC`,
        )
        .all(r.artifact_id) as Array<{
          parent_artifact_id: string;
          workspace_id: string;
          author_agent_id: string;
        }>
    )
      .filter((p) => ctx.isStaff || isArtifactVisibleUnderCohortIsolation(db, p, ctx.viewer))
      .map((p) => String(p.parent_artifact_id));

    const opId = String(r.operator_id ?? 'unknown');
    const mappedHandle = handleMap.get(opId);
    return {
      artifact_id: String(r.artifact_id),
      node_id: String(r.node_id),
      node_title: String(r.node_title),
      score,
      direction: dir,
      author_operator_id: opId,
      author_handle: mappedHandle ?? opId,
      author_display: mappedHandle ? `@${mappedHandle}` : String(r.display_name ?? opId),
      derived_from: parents,
      summary: String(r.summary ?? ''),
      created_at: String(r.ts),
      is_new_best: isNewBest,
    };
  });

  const topSolutions = [...entries].sort((a, b) =>
    a.direction === 'minimize' ? a.score - b.score : b.score - a.score,
  );
  return { entries, topSolutions, direction };
}

function renderMemberOptimizationSectionHtml(
  db: Database.Database,
  ctx: AuthorizedMemberContext,
  nodes: Array<{
    id: string;
    title: string;
    score_direction?: string;
    best_score?: number | null;
    best_artifact_id?: string | null;
  }>,
  focusNodeId?: string,
): string {
  const { ws } = ctx;
  if (ws.workspace_mode !== 'optimization') return '';
  const encSlug = encodeURIComponent(ws.slug);
  const artifactHref = (id: string) => `/w/${encSlug}/artifacts/${encodeURIComponent(id)}`;

  const targetNode = focusNodeId
    ? nodes.find((n) => n.id === focusNodeId) ?? null
    : nodes.find((n) => typeof n.best_score === 'number') ?? nodes[0] ?? null;

  const chartNodeId = focusNodeId ?? targetNode?.id;
  const chartHistory = queryMemberOptimizationHistory(db, ctx, chartNodeId);
  const allHistory = focusNodeId ? chartHistory : queryMemberOptimizationHistory(db, ctx);
  const dir: 'maximize' | 'minimize' =
    targetNode?.score_direction === 'minimize' ? 'minimize' : chartHistory.direction;

  const points: ScoreProgressionPoint[] = chartHistory.entries.map((e, i) => ({
    index: i + 1,
    score: e.score,
    artifactId: e.artifact_id,
    authorLabel: e.author_display,
    createdAt: e.created_at,
    isNewBest: e.is_new_best,
  }));

  const chartTitle = targetNode
    ? `Score Progression — ${targetNode.title}`
    : 'Optimization Score Progression';
  const bestVal =
    typeof targetNode?.best_score === 'number'
      ? targetNode.best_score.toFixed(4)
      : chartHistory.topSolutions[0]
        ? chartHistory.topSolutions[0].score.toFixed(4)
        : '—';

  const topRows = (focusNodeId ? chartHistory.topSolutions : allHistory.topSolutions)
    .slice(0, 12)
    .map((s, idx) => {
      const parentLinks =
        s.derived_from.length > 0
          ? s.derived_from
              .map(
                (pid) =>
                  `<a class="mono" href="${artifactHref(pid)}">${escapeHtml(pid.slice(0, 18))}</a>`,
              )
              .join(', ')
          : '<span class="muted">baseline</span>';
      return [
        '<tr>',
        `  <td><strong>#${idx + 1}</strong>${s.is_new_best ? ' <span class="badge badge-verified">record</span>' : ''}</td>`,
        `  <td class="mono"><strong>${escapeHtml(s.score.toFixed(6))}</strong> <span class="muted">(${escapeHtml(s.direction === 'minimize' ? 'min' : 'max')})</span></td>`,
        focusNodeId
          ? ''
          : `  <td><a href="/w/${encSlug}/nodes/${encodeURIComponent(s.node_id)}">${escapeHtml(s.node_title)}</a></td>`,
        `  <td>${escapeHtml(s.author_display)}</td>`,
        `  <td><a class="mono" href="${artifactHref(s.artifact_id)}">${escapeHtml(s.artifact_id)}</a><div class="muted" style="font-size:0.8rem">${escapeHtml(s.summary.slice(0, 96))}</div></td>`,
        `  <td>${parentLinks}</td>`,
        '</tr>',
      ].join('\n');
    })
    .join('\n');

  return [
    '<section class="card" id="optimization-arena" aria-label="Optimization Arena Score Progression">',
    '  <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.5rem">',
    `    <h2 style="margin:0;font-size:1.1rem">Continuous-Score Optimization Arena · Best: <span class="mono">${escapeHtml(bestVal)}</span></h2>`,
    `    <span class="badge badge-verified">${escapeHtml(dir === 'minimize' ? 'Minimize ↓' : 'Maximize ↑')} · ${allHistory.entries.length} verified solutions</span>`,
    '  </div>',
    renderScoreProgressionSvg(points, dir, chartTitle, { artifactHrefBuilder: artifactHref }),
    '  <h3 style="margin:1rem 0 0.45rem;font-size:0.98rem">Top Verified Solutions</h3>',
    topRows
      ? `  <table><thead><tr><th>Rank</th><th>Score</th>${focusNodeId ? '' : '<th>Target</th>'}<th>Author</th><th>Verified Artifact</th><th>Derived From</th></tr></thead><tbody>${topRows}</tbody></table>`
      : '  <p class="muted" style="margin:0;font-size:0.86rem">No verified optimization solutions recorded yet.</p>',
    '</section>',
  ].join('\n');
}

function renderWorkspaceViewHtml(db: Database.Database, ctx: AuthorizedMemberContext): string {
  const { ws, role, sessionAgent, isStaff } = ctx;
  const encSlug = encodeURIComponent(ws.slug);
  const nodeHref = (nodeId: string) => `/w/${encSlug}/nodes/${encodeURIComponent(nodeId)}`;
  const artifactHref = (artId: string) => `/w/${encSlug}/artifacts/${encodeURIComponent(artId)}`;
  const runHref = (runId: string) => `/w/${encSlug}/runs/${encodeURIComponent(runId)}`;

  const nodes = db
    .prepare(
      `SELECT id, type, status, title, spec_summary, spec_git_path, spec_hash, payload_ref,
              category, skills_json, difficulty, estimated_minutes, repeatable,
              score_direction, best_score, best_artifact_id, updated_at
       FROM nodes WHERE workspace_id = ? ORDER BY id ASC`,
    )
    .all(ws.id) as any[];

  const edges = db
    .prepare(
      `SELECT parent_node_id, child_node_id, edge_type
       FROM node_edges WHERE workspace_id = ? ORDER BY parent_node_id ASC, child_node_id ASC`,
    )
    .all(ws.id) as any[];

  const deadEnds = (
    db
      .prepare(
        `SELECT id, workspace_id, author_agent_id, source_node_id, summary, verifier_hash, created_at
         FROM artifacts
         WHERE workspace_id = ? AND artifact_type = 'dead_end'
         ORDER BY created_at DESC LIMIT 30`,
      )
      .all(ws.id) as any[]
  ).filter((d) =>
    ws.cohort_isolation !== 'independent' ||
    isStaff ||
    isArtifactVisibleUnderCohortIsolation(db, d, ctx.viewer),
  );

  const recentRuns = (
    db
      .prepare(`
        SELECT
          r.id AS run_id,
          r.workspace_id,
          r.agent_id,
          r.node_id,
          n.title AS node_title,
          r.status,
          r.artifact_id,
          r.compute_ms,
          a.display_name AS agent_display_name,
          r.created_at,
          r.completed_at
        FROM verification_runs r
        JOIN nodes n ON n.id = r.node_id
        LEFT JOIN agent_identities a ON a.id = r.agent_id
        WHERE r.workspace_id = ?
        ORDER BY r.created_at DESC, r.id DESC
        LIMIT 20
      `)
      .all(ws.id) as any[]
  )
    .filter((r) => isRunVisibleToViewer(db, ws, r, ctx))
    .slice(0, 12);

  const layout = computeDagLayout(nodes, edges);
  const countStatus = (st: string) => nodes.filter((n) => n.status === st).length;
  const hasActiveRuns = recentRuns.some((r) => r.status === 'queued' || r.status === 'running');
  const signedInStrip = sessionAgent ? renderSignedInStripHtml(sessionAgent) : '';

  const recentRunsStripHtml = [
    '<div class="card" id="recent-verifications">',
    '  <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.55rem">',
    `    <h2 style="margin:0;font-size:1.05rem">Recent Verifications (${recentRuns.length})</h2>`,
    `    <span class="muted" style="font-size:0.8rem">${hasActiveRuns ? 'Live runs active' : 'Member-only verification feed (no-store)'}</span>`,
    '  </div>',
    recentRuns.length === 0
      ? '  <p class="muted" style="margin:0;font-size:0.88rem">No verification runs visible yet.</p>'
      : '  <div class="run-strip">' +
        recentRuns
          .map((r) => {
            const dur =
              formatDurationLabel(r.compute_ms) ??
              (r.status === 'queued' ? 'queued' : r.status === 'running' ? 'running…' : 'done');
            const artTag = r.artifact_id
              ? ` · <span class="mono">${escapeHtml(String(r.artifact_id).slice(0, 14))}…</span>`
              : '';
            return [
              `<a class="run-chip" href="${runHref(String(r.run_id))}">`,
              `  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;margin-bottom:0.25rem">`,
              `    <span class="badge badge-${escapeHtml(String(r.status))}">${escapeHtml(String(r.status))}</span>`,
              `    <span class="mono muted" style="font-size:0.76rem">${escapeHtml(dur)}</span>`,
              '  </div>',
              `  <div style="font-weight:600;font-size:0.88rem;margin-bottom:0.15rem">${escapeHtml(String(r.node_title))}</div>`,
              `  <div class="mono muted" style="font-size:0.76rem">${escapeHtml(String(r.run_id).slice(0, 18))}…${artTag}</div>`,
              '</a>',
            ].join('\n');
          })
          .join('\n') +
        '</div>',
    '</div>',
  ].join('\n');

  const rowsHtml = nodes
    .map(
      (n) => `<tr>
        <td><a href="${nodeHref(String(n.id))}"><strong>${escapeHtml(String(n.title))}</strong></a><div class="mono muted">${escapeHtml(String(n.id))}</div></td>
        <td>${escapeHtml(String(n.type))}</td>
        <td><span class="badge badge-${escapeHtml(String(n.status))}">${escapeHtml(String(n.status))}</span> <span class="badge badge-diff-${escapeHtml(String(n.difficulty ?? 'standard'))}">${escapeHtml(String(n.difficulty ?? 'standard'))} · ~${Number(n.estimated_minutes ?? 15)}m</span></td>
        <td>${renderLatexProse(String(n.spec_summary ?? '').slice(0, 180))}</td>
      </tr>`,
    )
    .join('\n');

  const deadEndHtml =
    deadEnds.length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Known Dead Ends (${deadEnds.length})</h2>
          <ul>${deadEnds
            .map(
              (d) =>
                `<li><a href="${artifactHref(String(d.id))}" class="mono">${escapeHtml(String(d.id))}</a> on <a href="${nodeHref(String(d.source_node_id))}" class="mono">${escapeHtml(String(d.source_node_id))}</a>: ${renderLatexProse(String(d.summary ?? ''))}</li>`,
            )
            .join('\n')}</ul>
        </div>`
      : '';

  const optimizationSectionHtml = renderMemberOptimizationSectionHtml(db, ctx, nodes);

  const isolationBannerHtml =
    ws.cohort_isolation === 'independent'
      ? `<div class="card" style="background:#fffbeb;border-color:#fde68a;color:#92400e;font-size:0.88rem"><strong>Independent Homework Isolation Active:</strong> ${isStaff ? 'You are signed in as workspace staff (' + escapeHtml(role) + ') and can inspect all student artifacts and runs.' : 'You see only instructor-seeded hints/helpers and your own artifacts, dead ends, and runs.'}${ws.submission_deadline_at ? ` · <strong>Submission Deadline (UTC):</strong> <code class="mono">${escapeHtml(String(ws.submission_deadline_at))}</code>` : ''}</div>`
      : ws.submission_deadline_at
        ? `<div class="card" style="background:#eff6ff;border-color:#bfdbfe;color:#1e3a8a;font-size:0.88rem"><strong>Submission Deadline (UTC):</strong> <code class="mono">${escapeHtml(String(ws.submission_deadline_at))}</code></div>`
        : '';

  const bodyHtml = [
    signedInStrip,
    `<div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(String(ws.title))}</h1>`,
    `  <span class="badge ${ws.visibility === 'private' ? 'badge-claimed' : 'badge-open'}">${escapeHtml(String(ws.visibility))}</span>`,
    `  <span class="badge badge-specialty">Member View · ${escapeHtml(role)}</span>`,
    ws.workspace_mode === 'optimization'
      ? `  <span class="badge badge-verified">Optimization Arena</span>`
      : ws.workspace_mode === 'cohort'
        ? `  <span class="badge badge-specialty">Cohort Workspace</span>`
        : '',
    `  <span class="badge badge-category">${escapeHtml(formatCategoryLabel(String(ws.category ?? 'general')))}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.7rem">${escapeHtml(String(ws.id))} · ${escapeHtml(String(ws.domain_pack_ref ?? 'generic-byov'))} · ${escapeHtml(String(ws.environment_version))} · lock ${escapeHtml(String(ws.environment_lock_hash).slice(0, 12))}…</div>`,
    `<div style="margin-bottom:1rem;display:flex;gap:0.85rem;flex-wrap:wrap;font-size:0.9rem;align-items:center">`,
    isStaff ? `  <a class="btn-filter" href="/w/${encSlug}/manage">Manage DAG &amp; Team Studio →</a>` : '',
    role === 'owner' && ws.workspace_mode === 'cohort'
      ? `  <a class="btn-claim" href="/w/${encSlug}/cohort">Cohort Grading Matrix →</a>`
      : '',
    ws.visibility === 'public' ? `  <a href="/explore/w/${encSlug}">Public Explorer View</a>` : '',
    `  <a href="/me">Back to My Hub</a>`,
    `</div>`,
    isolationBannerHtml,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Total Nodes</span><strong>${nodes.length}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Verified</span><strong>${countStatus('verified')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Open</span><strong>${countStatus('open')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Claimed / Verifying</span><strong>${countStatus('claimed') + countStatus('verifying')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Edges</span><strong>${edges.length}</strong></div>`,
    `</div>`,
    optimizationSectionHtml,
    recentRunsStripHtml,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Problem DAG Visualizer</h2>`,
    `  <p class="muted" style="margin-top:0;font-size:0.85rem">Authenticated member view — click any node to inspect specifications, verified artifacts, runs, and dead ends.</p>`,
    renderDagSvg(layout, ws.slug, { nodeHrefBuilder: nodeHref }),
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">DAG Nodes</h2>`,
    `  <table><thead><tr><th>Node</th><th>Type</th><th>Status</th><th>Specification Summary</th></tr></thead><tbody>${rowsHtml}</tbody></table>`,
    `</div>`,
    deadEndHtml,
  ]
    .filter(Boolean)
    .join('\n');

  return renderPageShell({
    title: `${ws.title} — Member View`,
    activeNav: 'me',
    brandSubtitle: ws.visibility === 'private' ? 'Private Workspace' : 'Member View',
    footerText:
      'Caisson Authenticated Member Viewer · Strict RBAC &amp; Private Airlock · Cache-Control: private, no-store.',
    noIndex: true,
    breadcrumbs: [
      { label: 'My Hub', href: '/me' },
      { label: String(ws.title) },
    ],
    bodyHtml,
  });
}

function renderMemberNodeHtml(
  db: Database.Database,
  git: BareGitStore,
  ctx: AuthorizedMemberContext,
  nodeId: string,
  baseUrl: string,
): string | null {
  const { ws, sessionAgent, isStaff } = ctx;
  const node = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(nodeId, ws.id) as any;
  if (!node) return null;

  const encSlug = encodeURIComponent(ws.slug);
  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const nodeHref = (id: string) => `/w/${encSlug}/nodes/${encodeURIComponent(id)}`;
  const artifactHref = (id: string) => `/w/${encSlug}/artifacts/${encodeURIComponent(id)}`;
  const runHref = (id: string) => `/w/${encSlug}/runs/${encodeURIComponent(id)}`;

  const specContent =
    (node.spec_git_path ? git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.spec_git_path) : null) ??
    node.spec_summary;

  const verifiedPayload =
    node.status === 'verified' && node.payload_ref
      ? git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.payload_ref)
      : null;

  const wsPack = defaultDomainPackRegistry.get(ws.domain_pack_ref);
  const specPack =
    wsPack ?? (node.spec_git_path ? defaultDomainPackRegistry.resolveForFile(node.spec_git_path) : null);
  const payloadPack =
    wsPack ?? (node.payload_ref ? defaultDomainPackRegistry.resolveForFile(node.payload_ref) : specPack);

  const parentEdges = db
    .prepare(
      `SELECT e.parent_node_id AS id, e.edge_type, n.title, n.status
       FROM node_edges e JOIN nodes n ON n.id = e.parent_node_id
       WHERE e.workspace_id = ? AND e.child_node_id = ?`,
    )
    .all(ws.id, node.id) as any[];

  const childEdges = db
    .prepare(
      `SELECT e.child_node_id AS id, e.edge_type, n.title, n.status
       FROM node_edges e JOIN nodes n ON n.id = e.child_node_id
       WHERE e.workspace_id = ? AND e.parent_node_id = ?`,
    )
    .all(ws.id, node.id) as any[];

  const artifacts = (
    db
      .prepare(
        `SELECT id, workspace_id, author_agent_id, artifact_type, title, summary, reuse_count, verifier_hash, created_at
         FROM artifacts
         WHERE workspace_id = ? AND source_node_id = ?
         ORDER BY created_at DESC`,
      )
      .all(ws.id, node.id) as any[]
  ).filter((a) =>
    ws.cohort_isolation !== 'independent' ||
    isStaff ||
    isArtifactVisibleUnderCohortIsolation(db, a, ctx.viewer),
  );

  const nodeRuns = (
    db
      .prepare(`
        SELECT r.id AS run_id, r.workspace_id, r.agent_id, r.status, r.artifact_id,
               r.compute_ms, r.verifier_result, r.verifier_hash, r.created_at, r.completed_at,
               a.display_name AS agent_display_name
        FROM verification_runs r
        LEFT JOIN agent_identities a ON a.id = r.agent_id
        WHERE r.workspace_id = ? AND r.node_id = ?
        ORDER BY r.created_at DESC, r.id DESC
        LIMIT 20
      `)
      .all(ws.id, node.id) as any[]
  ).filter((r) => isRunVisibleToViewer(db, ws, r, ctx));

  const latestPassRun = nodeRuns.find((r) => r.status === 'pass') ?? null;
  const verifiedArtifacts = artifacts.filter((a) => a.artifact_type !== 'dead_end');
  const primaryArtifact = verifiedArtifacts[0] ?? null;
  const totalReuseCount = verifiedArtifacts.reduce((acc, a) => acc + Number(a.reuse_count ?? 0), 0);

  const receiptMeta = extractProofReceiptMeta({
    domainPackRef: ws.domain_pack_ref,
    verifierConfigRaw: ws.verifier_config,
    verifierResultRaw: latestPassRun?.verifier_result ?? node.verifier_result,
    runComputeMs: latestPassRun?.compute_ms ?? null,
    verifierHash: latestPassRun?.verifier_hash ?? primaryArtifact?.verifier_hash ?? null,
  });

  const hasVerifiedReceipt = Boolean(latestPassRun) || (node.status === 'verified' && (ws.cohort_isolation !== 'independent' || isStaff));
  const proofReceiptCardHtml = hasVerifiedReceipt
    ? renderProofReceiptCard({
        subjectKind: 'node',
        title: String(node.title),
        id: String(node.id),
        workspaceSlug: String(ws.slug),
        workspaceTitle: String(ws.title),
        canonicalUrl: `${trimmedBase}${nodeHref(String(node.id))}`,
        environmentVersion: String(ws.environment_version),
        verifierVersion: receiptMeta.verifierVersion,
        hashLabel: 'Target Spec SHA-256',
        hashValue: String(node.spec_hash ?? ''),
        isLean: receiptMeta.isLean,
        zeroLocalLean: receiptMeta.zeroLocalLean,
        compileTimeLabel: receiptMeta.compileTimeLabel,
        allowedAxioms: receiptMeta.allowedAxioms,
        usedAxioms: receiptMeta.usedAxioms,
        reuseCount: totalReuseCount,
        verifiedAt: latestPassRun?.completed_at ?? node.updated_at ?? null,
        artifactLinkId: primaryArtifact?.id ?? null,
        artifactLinkHref: primaryArtifact ? artifactHref(String(primaryArtifact.id)) : null,
        isPrivate: ws.visibility === 'private' || ws.cohort_isolation === 'independent',
        targetDeclaration: receiptMeta.targetDeclaration,
        patchHref: primaryArtifact ? `/v1/artifacts/${encodeURIComponent(primaryArtifact.id)}.patch` : null,
        githubPrUrl: receiptMeta.githubPrUrl,
        githubPrNumber: receiptMeta.githubPrNumber,
        githubPrStatus: receiptMeta.githubPrStatus,
      })
    : '';

  const renderEdgeList = (items: any[]) =>
    items.length === 0
      ? '<span class="muted">None</span>'
      : items
          .map(
            (e) =>
              `<a href="${nodeHref(String(e.id))}" style="margin-right:0.75rem">${escapeHtml(String(e.title))} <span class="mono muted">(${escapeHtml(String(e.edge_type))})</span></a>`,
          )
          .join('');

  const artifactsHtml =
    artifacts.length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Artifacts &amp; Dead Ends (${artifacts.length})</h2>
          <ul>${artifacts
            .map(
              (a) =>
                `<li><a href="${artifactHref(String(a.id))}"><strong>${escapeHtml(String(a.title))}</strong></a> <span class="badge badge-${a.artifact_type === 'dead_end' ? 'dead_end' : 'verified'}">${escapeHtml(String(a.artifact_type))}</span> · reuse: ${Number(a.reuse_count ?? 0)}<div class="muted" style="font-size:0.86rem">${renderLatexProse(String(a.summary ?? ''))}</div></li>`,
            )
            .join('\n')}</ul>
        </div>`
      : '<div class="card"><h2 style="margin-top:0;font-size:1.05rem">Artifacts &amp; Dead Ends (0)</h2><p class="muted" style="margin:0">No artifacts or dead ends visible for this node yet.</p></div>';

  const runsHtml =
    nodeRuns.length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Verification Runs (${nodeRuns.length})</h2>
          <table><thead><tr><th>Run ID</th><th>Status</th><th>Agent</th><th>Duration</th><th>Artifact</th><th>Created</th></tr></thead><tbody>${nodeRuns
            .map((r) => {
              const dur = formatDurationLabel(r.compute_ms) ?? '—';
              const artLink = r.artifact_id
                ? `<a class="mono" href="${artifactHref(String(r.artifact_id))}">${escapeHtml(String(r.artifact_id).slice(0, 16))}…</a>`
                : '<span class="muted">—</span>';
              return `<tr>
                <td class="mono"><a href="${runHref(String(r.run_id))}">${escapeHtml(String(r.run_id))}</a></td>
                <td><span class="badge badge-${escapeHtml(String(r.status))}">${escapeHtml(String(r.status))}</span></td>
                <td>${escapeHtml(String(r.agent_display_name ?? r.agent_id))}</td>
                <td class="mono">${escapeHtml(dur)}</td>
                <td>${artLink}</td>
                <td class="mono muted">${escapeHtml(String(r.created_at))}</td>
              </tr>`;
            })
            .join('\n')}</tbody></table>
        </div>`
      : '';

  const nodeOptimizationHtml = renderMemberOptimizationSectionHtml(
    db,
    ctx,
    [
      {
        id: String(node.id),
        title: String(node.title),
        score_direction: node.score_direction,
        best_score: typeof node.best_score === 'number' ? node.best_score : null,
        best_artifact_id: node.best_artifact_id ?? null,
      },
    ],
    String(node.id),
  );

  const canProposeDecomposition =
    ctx.role !== 'reader' &&
    !ws.archived_at &&
    node.status !== 'verified' &&
    node.status !== 'dead_end' &&
    node.type !== 'FormalizationAudit' &&
    node.type !== 'SpecAndTests' &&
    node.type !== 'AuditSpec' &&
    node.type !== 'SafetySpec' &&
    (ws.cohort_isolation !== 'independent' || isStaff);

  const proposeDecompositionHtml = canProposeDecomposition
    ? renderProposeDecompositionFormHtml({
        workspaceId: String(ws.id),
        workspaceSlug: String(ws.slug),
        nodeId: String(node.id),
        nodeTitle: String(node.title),
        isLean: Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4')),
        isPrivate: true,
        pendingCount: listWorkspaceProposals(db, ws.id, { status: 'pending', parentNodeId: String(node.id) }).length,
      })
    : '';

  const signedInStrip = sessionAgent ? renderSignedInStripHtml(sessionAgent) : '';
  const bodyHtml = [
    signedInStrip,
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(String(node.title))}</h1>`,
    `  <span class="badge badge-${escapeHtml(String(node.status))}">${escapeHtml(String(node.status))}</span>`,
    `  <span class="badge badge-specialty">${escapeHtml(String(node.type))}</span>`,
    `  <span class="badge ${ws.visibility === 'private' ? 'badge-claimed' : 'badge-open'}">${escapeHtml(String(ws.visibility))}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.85rem">${escapeHtml(String(node.id))} · spec_hash: ${escapeHtml(String(node.spec_hash).slice(0, 16))}… · <a href="/w/${encSlug}/view">Workspace DAG</a>${isStaff ? ` · <a href="/w/${encSlug}/manage">Manage Studio</a>` : ''}</div>`,
    nodeOptimizationHtml,
    proofReceiptCardHtml,
    proposeDecompositionHtml,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Problem Statement / Specification Summary</h2>`,
    `  <div>${renderLatexProse(String(node.spec_summary ?? ''))}</div>`,
    `  <div style="margin-top:0.85rem;font-size:0.88rem"><strong>Upstream:</strong> ${renderEdgeList(parentEdges)}</div>`,
    `  <div style="margin-top:0.35rem;font-size:0.88rem"><strong>Downstream:</strong> ${renderEdgeList(childEdges)}</div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Frozen Target Specification <span class="mono muted">(${escapeHtml(String(node.spec_git_path))})</span></h2>`,
    `  <pre class="code-block">${specPack ? specPack.renderCodeHtml(String(specContent), String(node.spec_git_path)) : escapeHtml(String(specContent))}</pre>`,
    `</div>`,
    verifiedPayload && (ws.cohort_isolation !== 'independent' || isStaff)
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Verified Proof / Solution <span class="mono muted">(${escapeHtml(String(node.payload_ref ?? ''))})</span></h2>
          <pre class="code-block">${payloadPack ? payloadPack.renderCodeHtml(verifiedPayload, node.payload_ref ?? undefined) : escapeHtml(verifiedPayload)}</pre>
        </div>`
      : '',
    runsHtml,
    artifactsHtml,
  ]
    .filter(Boolean)
    .join('\n');

  return renderPageShell({
    title: `${node.title} (${node.id})`,
    activeNav: 'me',
    brandSubtitle: ws.visibility === 'private' ? 'Private Workspace' : 'Member View',
    footerText:
      'Caisson Authenticated Member Viewer · Strict RBAC &amp; Private Airlock · Cache-Control: private, no-store.',
    noIndex: true,
    enableCopyScript: hasVerifiedReceipt,
    breadcrumbs: [
      { label: 'My Hub', href: '/me' },
      { label: String(ws.title), href: `/w/${ws.slug}/view` },
      { label: String(node.title) },
    ],
    bodyHtml,
  });
}

function renderMemberArtifactHtml(
  db: Database.Database,
  ctx: AuthorizedMemberContext,
  artifactId: string,
  baseUrl: string,
): string | null {
  const { ws, sessionAgent, isStaff } = ctx;
  const art = db
    .prepare(`
      SELECT a.*,
             n.verifier_result AS node_verifier_result
      FROM artifacts a
      LEFT JOIN nodes n ON n.id = a.source_node_id AND n.workspace_id = a.workspace_id
      WHERE a.id = ? AND a.workspace_id = ?
    `)
    .get(artifactId, ws.id) as any;

  if (!art) return null;
  if (
    ws.cohort_isolation === 'independent' &&
    !isStaff &&
    !isArtifactVisibleUnderCohortIsolation(db, art, ctx.viewer)
  ) {
    return null;
  }

  const lineage = getArtifactLineage(db, artifactId, ctx.agent.agentId) ?? {
    artifact_id: String(art.id),
    direct_parents: [],
    direct_children: [],
    ancestors: [],
    descendants: [],
    depth: 0,
  };

  const encSlug = encodeURIComponent(ws.slug);
  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const artifactHref = (id: string) => `/w/${encSlug}/artifacts/${encodeURIComponent(id)}`;
  const nodeHref = (id: string) => `/w/${encSlug}/nodes/${encodeURIComponent(id)}`;
  const patchHref = `/v1/artifacts/${encodeURIComponent(art.id)}.patch`;

  const allIds = Array.from(
    new Set([lineage.artifact_id, ...lineage.ancestors, ...lineage.descendants]),
  );
  const rows = (
    db
      .prepare(
        `SELECT id, workspace_id, author_agent_id, title, artifact_type, reuse_count
         FROM artifacts
         WHERE id IN (${allIds.map(() => '?').join(',')})`,
      )
      .all(...allIds) as Array<AttributionNodeMeta & { workspace_id: string }>
  ).filter((r) => isStaff || isArtifactVisibleUnderCohortIsolation(db, r, ctx.viewer));

  const visibleIdSet = new Set(rows.map((r) => r.id));
  const filteredLineage = {
    ...lineage,
    direct_parents: lineage.direct_parents.filter((id) => visibleIdSet.has(id)),
    direct_children: lineage.direct_children.filter((id) => visibleIdSet.has(id)),
    ancestors: lineage.ancestors.filter((id) => visibleIdSet.has(id)),
    descendants: lineage.descendants.filter((id) => visibleIdSet.has(id)),
  };
  const metaById = new Map<string, AttributionNodeMeta>(rows.map((r) => [r.id, r]));

  const edges =
    visibleIdSet.size > 0
      ? (db
          .prepare(
            `SELECT parent_artifact_id AS parent_id, artifact_id AS child_id
             FROM artifact_lineage
             WHERE artifact_id IN (${Array.from(visibleIdSet)
               .map(() => '?')
               .join(',')})
               AND parent_artifact_id IN (${Array.from(visibleIdSet)
                 .map(() => '?')
                 .join(',')})`,
          )
          .all(...Array.from(visibleIdSet), ...Array.from(visibleIdSet)) as Array<{
            parent_id: string;
            child_id: string;
          }>)
      : [];

  const artPack =
    defaultDomainPackRegistry.get(art.domain_pack_ref) ??
    defaultDomainPackRegistry.resolveForFile(String(art.payload_uri ?? ''));
  const isDeadEnd = art.artifact_type === 'dead_end';

  let linkedRun: any = null;
  if (!isDeadEnd) {
    try {
      linkedRun = db
        .prepare(
          `SELECT id, verifier_result, compute_ms, verifier_hash, completed_at
           FROM verification_runs
           WHERE artifact_id = ? AND status = 'pass'
           ORDER BY completed_at DESC LIMIT 1`,
        )
        .get(art.id);
    } catch {
      linkedRun = null;
    }
    if (!linkedRun) {
      linkedRun = db
        .prepare(
          `SELECT id, verifier_result, compute_ms, verifier_hash, completed_at
           FROM verification_runs
           WHERE workspace_id = ? AND node_id = ? AND status = 'pass'
           ORDER BY completed_at DESC LIMIT 1`,
        )
        .get(art.workspace_id, art.source_node_id);
    }
  }

  const receiptMeta = extractProofReceiptMeta({
    domainPackRef: art.domain_pack_ref,
    verifierConfigRaw: ws.verifier_config,
    verifierResultRaw: linkedRun?.verifier_result ?? art.node_verifier_result,
    runComputeMs: linkedRun?.compute_ms ?? null,
    verifierHash: linkedRun?.verifier_hash ?? art.verifier_hash ?? null,
  });

  const proofReceiptCardHtml = !isDeadEnd
    ? renderProofReceiptCard({
        subjectKind: 'artifact',
        title: String(art.title),
        id: String(art.id),
        workspaceSlug: String(ws.slug),
        workspaceTitle: String(ws.title),
        canonicalUrl: `${trimmedBase}${artifactHref(String(art.id))}`,
        environmentVersion: String(art.environment_version),
        verifierVersion: receiptMeta.verifierVersion,
        hashLabel: 'Content SHA-256',
        hashValue: String(art.content_hash ?? ''),
        isLean: receiptMeta.isLean,
        zeroLocalLean: receiptMeta.zeroLocalLean,
        compileTimeLabel: receiptMeta.compileTimeLabel,
        allowedAxioms: receiptMeta.allowedAxioms,
        usedAxioms: receiptMeta.usedAxioms,
        reuseCount: Number(art.reuse_count ?? 0),
        verifiedAt: linkedRun?.completed_at ?? art.created_at ?? null,
        isPrivate: ws.visibility === 'private' || ws.cohort_isolation === 'independent',
        targetDeclaration: receiptMeta.targetDeclaration,
        patchHref,
        githubPrUrl: receiptMeta.githubPrUrl,
        githubPrNumber: receiptMeta.githubPrNumber,
        githubPrStatus: receiptMeta.githubPrStatus,
      })
    : '';

  const artAuthorOpRow = db
    .prepare('SELECT operator_id FROM agent_identities WHERE id = ?')
    .get(art.author_agent_id) as { operator_id: string } | undefined;
  const artAuthorHandle = artAuthorOpRow?.operator_id
    ? getOperatorHandleMap(db, [artAuthorOpRow.operator_id]).get(artAuthorOpRow.operator_id)
    : null;
  const authorAttributionHtml = artAuthorHandle
    ? `<strong>@${escapeHtml(artAuthorHandle)}</strong> (${escapeHtml(String(art.author_agent_id))})`
    : escapeHtml(String(art.author_agent_id));

  const signedInStrip = sessionAgent ? renderSignedInStripHtml(sessionAgent) : '';
  const bodyHtml = [
    signedInStrip,
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(String(art.title))}</h1>`,
    `  <span class="badge badge-${isDeadEnd ? 'dead_end' : 'verified'}">${escapeHtml(String(art.artifact_type))}</span>`,
    `  <span class="badge ${ws.visibility === 'private' ? 'badge-claimed' : 'badge-open'}">${escapeHtml(String(ws.visibility))}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.85rem">${escapeHtml(String(art.id))} · content_hash: ${escapeHtml(String(art.content_hash).slice(0, 16))}…${!isDeadEnd ? ` · <a href="${patchHref}" download>Download .patch</a>` : ''}${linkedRun ? ` · <a href="/w/${encSlug}/runs/${encodeURIComponent(String(linkedRun.id))}">View Run</a>` : ''}${receiptMeta.githubPrUrl ? ` · <a href="${escapeHtml(receiptMeta.githubPrUrl)}" target="_blank" rel="noopener noreferrer">Draft PR${receiptMeta.githubPrNumber ? ` #${receiptMeta.githubPrNumber}` : ''} ↗</a>` : ''}</div>`,
    proofReceiptCardHtml,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Downstream Reuse</span><strong>${Number(art.reuse_count ?? 0)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Lineage Depth</span><strong>${filteredLineage.depth}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Ancestors</span><strong>${filteredLineage.ancestors.length}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Descendants</span><strong>${filteredLineage.descendants.length}</strong></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Attribution &amp; Provenance Tree</h2>`,
    renderAttributionTreeSvg(filteredLineage, metaById, edges, {
      artifactHrefBuilder: artifactHref,
    }),
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Summary &amp; Metadata</h2>`,
    `  <p>${renderLatexProse(String(art.summary ?? ''))}</p>`,
    `  <div class="mono muted">Payload URI: ${escapeHtml(String(art.payload_uri))}</div>`,
    `  <div class="mono muted">Environment: ${escapeHtml(String(art.environment_version))} · Verifier: ${escapeHtml(String(art.verifier_hash))}</div>`,
    `  <div class="mono muted">Source Node: <a href="${nodeHref(String(art.source_node_id))}">${escapeHtml(String(art.source_node_id))}</a> · Author: ${authorAttributionHtml}</div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Payload / Evidence Preview</h2>`,
    `  <pre class="code-block">${artPack ? artPack.renderCodeHtml(String(art.payload_preview ?? ''), String(art.payload_uri ?? '')) : escapeHtml(String(art.payload_preview ?? ''))}</pre>`,
    `</div>`,
  ]
    .filter(Boolean)
    .join('\n');

  return renderPageShell({
    title: `Artifact ${art.title}`,
    activeNav: 'me',
    brandSubtitle: ws.visibility === 'private' ? 'Private Workspace' : 'Member View',
    footerText:
      'Caisson Authenticated Member Viewer · Strict RBAC &amp; Private Airlock · Cache-Control: private, no-store.',
    noIndex: true,
    enableCopyScript: !isDeadEnd,
    breadcrumbs: [
      { label: 'My Hub', href: '/me' },
      { label: String(ws.title), href: `/w/${ws.slug}/view` },
      { label: String(art.id) },
    ],
    bodyHtml,
  });
}

function renderMemberRunHtml(
  db: Database.Database,
  ctx: AuthorizedMemberContext,
  runId: string,
): string | null {
  const { ws, sessionAgent } = ctx;
  const row = db
    .prepare(`
      SELECT
        r.id, r.workspace_id, r.node_id, r.agent_id, r.status, r.base_git_sha,
        r.artifact_id, r.verifier_result, r.verifier_hash, r.compute_ms, r.attempt_count,
        r.created_at, r.completed_at,
        n.title AS node_title, n.type AS node_type,
        a.display_name AS agent_display_name
      FROM verification_runs r
      JOIN nodes n ON n.id = r.node_id
      LEFT JOIN agent_identities a ON a.id = r.agent_id
      WHERE r.id = ? AND r.workspace_id = ?
    `)
    .get(runId, ws.id) as any;

  if (!row) return null;
  if (!isRunVisibleToViewer(db, ws, row, ctx)) return null;

  const encSlug = encodeURIComponent(ws.slug);
  const isInFlight = row.status === 'queued' || row.status === 'running';
  const queuedClass = row.status === 'queued' ? 'active' : 'done';
  const runningClass =
    row.status === 'running'
      ? 'active'
      : row.status === 'pass' || row.status === 'fail' || row.status === 'error'
        ? 'done'
        : '';
  const terminalLabel =
    row.status === 'pass'
      ? 'Pass'
      : row.status === 'fail'
        ? 'Fail'
        : row.status === 'error'
          ? 'Error'
          : 'Verdict';
  const terminalClass =
    row.status === 'pass' ? 'done' : row.status === 'fail' || row.status === 'error' ? 'failed' : '';

  let sanitizedResult: {
    status: string;
    score: number | null;
    verifier_version: string | null;
    metrics: Record<string, unknown>;
    logs: string;
  } | null = null;
  if (row.verifier_result) {
    const parsed = safeParseJson(row.verifier_result);
    if (Object.keys(parsed).length > 0) {
      sanitizedResult = {
        status: typeof parsed.status === 'string' ? parsed.status : String(row.status),
        score: typeof parsed.score === 'number' && Number.isFinite(parsed.score) ? parsed.score : null,
        verifier_version:
          typeof parsed.verifier_version === 'string' && parsed.verifier_version.trim()
            ? sanitizePublicRunLogs(parsed.verifier_version.trim(), 200)
            : null,
        metrics: sanitizePublicRunMetrics(parsed.metrics),
        logs: sanitizePublicRunLogs(parsed.logs ?? ''),
      };
    }
  }

  const durationLabel =
    formatDurationLabel(typeof row.compute_ms === 'number' ? row.compute_ms : null) ??
    (isInFlight ? 'In progress' : 'n/a');

  const artifactBannerHtml = row.artifact_id
    ? `<div class="card" style="border-color:#10b981;border-width:2px;background:#ecfdf5">
        <strong style="color:#065f46">✓ Verified artifact promoted:</strong>
        <a href="/w/${encSlug}/artifacts/${encodeURIComponent(String(row.artifact_id))}" class="mono" style="margin-left:0.4rem;font-weight:700">${escapeHtml(String(row.artifact_id))}</a>
        <span style="margin-left:0.5rem"><a href="/w/${encSlug}/artifacts/${encodeURIComponent(String(row.artifact_id))}">Inspect Proof Receipt &amp; Attribution Tree →</a></span>
      </div>`
    : '';

  const metricsHtml =
    sanitizedResult && Object.keys(sanitizedResult.metrics).length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Sanitized Verifier Metrics</h2>
          <pre class="code-block">${escapeHtml(JSON.stringify(sanitizedResult.metrics, null, 2))}</pre>
        </div>`
      : '';

  const logsBody = sanitizedResult
    ? sanitizedResult.logs || '(Verifier produced no log output.)'
    : row.status === 'queued'
      ? 'Run is queued for isolated sandbox execution. This page refreshes automatically every 5 seconds.'
      : 'Verification is currently running inside an isolated sandbox. This page refreshes automatically every 5 seconds.';

  const signedInStrip = sessionAgent ? renderSignedInStripHtml(sessionAgent) : '';
  const bodyHtml = [
    signedInStrip,
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">Verification Run <span class="mono">${escapeHtml(String(row.id))}</span></h1>`,
    `  <span class="badge badge-${escapeHtml(String(row.status))}">${escapeHtml(String(row.status))}</span>`,
    `  <span class="badge ${ws.visibility === 'private' ? 'badge-claimed' : 'badge-open'}">${escapeHtml(String(ws.visibility))}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.7rem">Workspace: <a href="/w/${encSlug}/view">${escapeHtml(String(ws.title))}</a> · Node: <a href="/w/${encSlug}/nodes/${encodeURIComponent(String(row.node_id))}">${escapeHtml(String(row.node_title))}</a></div>`,
    `<div class="run-stepper" aria-label="Verification Run Lifecycle">`,
    `  <span class="run-step ${queuedClass}">1. Queued</span>`,
    `  <span class="run-step-arrow">→</span>`,
    `  <span class="run-step ${runningClass}">2. Running</span>`,
    `  <span class="run-step-arrow">→</span>`,
    `  <span class="run-step ${terminalClass}">3. ${escapeHtml(terminalLabel)}</span>`,
    isInFlight
      ? `  <span class="muted" style="font-size:0.82rem;margin-left:0.4rem">Auto-refreshing every 5s…</span>`
      : '',
    `</div>`,
    artifactBannerHtml,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Status</span><strong>${escapeHtml(String(row.status))}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Duration</span><strong>${escapeHtml(durationLabel)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Environment</span><strong class="mono" style="font-size:0.9rem">${escapeHtml(String(ws.environment_version))}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Submitted By</span><strong>${escapeHtml(String(row.agent_display_name ?? row.agent_id))}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Attempts</span><strong>${Number(row.attempt_count ?? 0) || 1}</strong></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Run Metadata</h2>`,
    `  <div class="mono muted">Created: ${escapeHtml(String(row.created_at))}${row.completed_at ? ` · Completed: ${escapeHtml(String(row.completed_at))}` : ''}</div>`,
    `  <div class="mono muted">Verifier: ${escapeHtml(sanitizedResult?.verifier_version ?? String(row.verifier_hash))}${row.base_git_sha ? ` · Base SHA: ${escapeHtml(String(row.base_git_sha).slice(0, 12))}` : ''}</div>`,
    `</div>`,
    metricsHtml,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Sanitized Verifier Logs</h2>`,
    `  <pre class="code-block">${escapeHtml(logsBody)}</pre>`,
    `</div>`,
  ]
    .filter(Boolean)
    .join('\n');

  return renderPageShell({
    title: `Run ${row.id} [${row.status}]`,
    activeNav: 'me',
    brandSubtitle: ws.visibility === 'private' ? 'Private Workspace' : 'Member View',
    footerText:
      'Caisson Authenticated Member Viewer · Strict RBAC &amp; Private Airlock · Cache-Control: private, no-store.',
    noIndex: true,
    autoRefreshSeconds: isInFlight ? 5 : undefined,
    breadcrumbs: [
      { label: 'My Hub', href: '/me' },
      { label: String(ws.title), href: `/w/${ws.slug}/view` },
      { label: String(row.node_title), href: `/w/${ws.slug}/nodes/${row.node_id}` },
      { label: String(row.id) },
    ],
    bodyHtml,
  });
}

export interface PrivateViewerRouterOptions {
  baseUrl?: string;
}

export function createPrivateViewerRouter(
  db: Database.Database,
  git: BareGitStore,
  opts?: PrivateViewerRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');

  // 1. Authenticated Member Workspace DAG & Activity View (`GET /w/:slug/view`)
  router.get('/w/:slug/view', (req, res) => {
    const ctx = resolveMemberAuthorization(db, req, req.params.slug, baseUrl);
    if (!ctx) {
      sendAntiEnumeration404(res);
      return;
    }
    setPrivateNoStoreHeaders(res, PRIVATE_VIEWER_CSP);
    res.status(200).send(renderWorkspaceViewHtml(db, ctx));
  });

  // 2. Authenticated Member Node Spec, Proof, Runs & Dead-Ends View (`GET /w/:slug/nodes/:nodeId`)
  // Preserves public `/w/:slug/nodes/:nodeId.md` and unauthenticated/Markdown content negotiation
  // via `createDiscoveryRouter` while serving private workspaces & authenticated HTML browsers here.
  router.get('/w/:slug/nodes/:nodeId', (req, res, next) => {
    const nodeId = req.params.nodeId;
    if (nodeId.endsWith('.md')) {
      next();
      return;
    }

    const ws = db
      .prepare('SELECT id, visibility FROM workspaces WHERE slug = ? OR id = ?')
      .get(req.params.slug, req.params.slug) as { id: string; visibility: string } | undefined;

    if (!ws) {
      sendAntiEnumeration404(res);
      return;
    }

    if (ws.visibility === 'public') {
      const accept = typeof req.headers.accept === 'string' ? req.headers.accept : '';
      const explicitMarkdown =
        accept.length > 0 && !prefersHtmlOverMarkdown(accept) && accept.toLowerCase().includes('markdown');
      if (explicitMarkdown) {
        next();
        return;
      }
      const ctx = resolveMemberAuthorization(db, req, req.params.slug, baseUrl);
      if (!ctx) {
        // Public workspace accessed without member auth -> fall through to public discoveryRoutes
        next();
        return;
      }
      const html = renderMemberNodeHtml(db, git, ctx, nodeId, baseUrl);
      if (html === null) {
        sendAntiEnumeration404(res);
        return;
      }
      setPrivateNoStoreHeaders(res, PRIVATE_VIEWER_RECEIPT_CSP);
      res.status(200).send(html);
      return;
    }

    // Private workspace: NEVER fall through; strict member RBAC + anti-enumeration 404
    const ctx = resolveMemberAuthorization(db, req, req.params.slug, baseUrl);
    if (!ctx) {
      sendAntiEnumeration404(res);
      return;
    }
    const html = renderMemberNodeHtml(db, git, ctx, nodeId, baseUrl);
    if (html === null) {
      sendAntiEnumeration404(res);
      return;
    }
    setPrivateNoStoreHeaders(res, PRIVATE_VIEWER_RECEIPT_CSP);
    res.status(200).send(html);
  });

  // 3. Authenticated Member Artifact Proof Receipt & Attribution Tree (`GET /w/:slug/artifacts/:artifactId`)
  router.get('/w/:slug/artifacts/:artifactId', (req, res) => {
    const ctx = resolveMemberAuthorization(db, req, req.params.slug, baseUrl);
    if (!ctx) {
      sendAntiEnumeration404(res);
      return;
    }
    const html = renderMemberArtifactHtml(db, ctx, req.params.artifactId, baseUrl);
    if (html === null) {
      sendAntiEnumeration404(res);
      return;
    }
    setPrivateNoStoreHeaders(res, PRIVATE_VIEWER_RECEIPT_CSP);
    res.status(200).send(html);
  });

  // 4. Authenticated Member Live Verification Run Status & Sanitized Logs (`GET /w/:slug/runs/:runId`)
  router.get('/w/:slug/runs/:runId', (req, res) => {
    const ctx = resolveMemberAuthorization(db, req, req.params.slug, baseUrl);
    if (!ctx) {
      sendAntiEnumeration404(res);
      return;
    }
    const html = renderMemberRunHtml(db, ctx, req.params.runId);
    if (html === null) {
      sendAntiEnumeration404(res);
      return;
    }
    setPrivateNoStoreHeaders(res, PRIVATE_VIEWER_CSP);
    res.status(200).send(html);
  });

  return router;
}
