// src/web/explorer/index.ts
// Thin Read-Only Web Explorer (Phase 1+, Epic 3 / E3-5):
// Lightweight server-rendered views + read-only JSON APIs over existing Caisson data:
//   - GET /explore                             : Public Workspaces Directory
//   - GET /explore/w/:slug                     : Interactive SVG DAG Visualizer + Node Table + Dead Ends
//   - GET /explore/w/:slug/nodes/:nodeId       : LaTeX / Lean 4 Proof & Specification Viewer
//   - GET /explore/artifacts/:artifactId       : SVG Artifact Attribution Tree & Lineage Viewer
//   - GET /explore/leaderboard                 : Global Public Swarm Sprint Leaderboard & Scorecard
//   - GET /explore/w/:slug/leaderboard         : Workspace-scoped Swarm Sprint Leaderboard
//   - GET /explore/api/w/:slug/dag.json        : Read-only JSON DAG + layout payload
//   - GET /explore/api/leaderboard.json        : Read-only JSON Sprint Leaderboard payload

import crypto from 'node:crypto';
import express from 'express';
import type Database from 'better-sqlite3';
import { computePilotReport } from '../../analytics/metrics.js';
import { getArtifactLineage } from '../../memo/artifactIndex.js';
import { defaultDomainPackRegistry } from '../../packs/index.js';
import type { BareGitStore } from '../../storage/gitStore.js';
import { computeDagLayout, renderDagSvg } from './dagLayout.js';
import {
  escapeHtml,
  formatDurationLabel,
  renderAttributionTreeSvg,
  renderLatexProse,
  renderPageShell,
  renderProofReceiptCard,
  type AttributionNodeMeta,
  type ProofReceiptData,
} from './renderers.js';

const EXPLORER_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'";

const EXPLORER_RECEIPT_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'";

const DEFAULT_LEAN_AXIOMS = ['propext', 'Classical.choice', 'Quot.sound'];

function safeParseJson(raw: unknown): Record<string, any> {
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function extractProofReceiptMeta(params: {
  domainPackRef: string | null;
  verifierConfigRaw: unknown;
  verifierResultRaw: unknown;
  runComputeMs?: number | null;
  verifierHash?: string | null;
}): {
  isLean: boolean;
  zeroLocalLean: boolean;
  compileTimeLabel: string;
  allowedAxioms: string[];
  usedAxioms?: string[];
  verifierVersion: string | null;
  targetDeclaration: string | null;
} {
  const cfg = safeParseJson(params.verifierConfigRaw);
  const vr = safeParseJson(params.verifierResultRaw);
  const metrics = vr.metrics && typeof vr.metrics === 'object' ? (vr.metrics as Record<string, any>) : {};

  const isLean = Boolean(
    params.domainPackRef?.startsWith('math-lean4') ||
      String(cfg.image ?? '').toLowerCase().includes('lean4') ||
      String(vr.verifier_version ?? params.verifierHash ?? '').toLowerCase().includes('math-lean4'),
  );
  const requirePrecheck = Boolean(cfg.require_precheck ?? cfg.required_precheck);
  const zeroLocalLean = !requirePrecheck;

  const kernelMs =
    typeof metrics.kernel_time_ms === 'number'
      ? metrics.kernel_time_ms
      : typeof metrics.compile_time_ms === 'number'
        ? metrics.compile_time_ms
        : typeof metrics.elapsed_ms === 'number'
          ? metrics.elapsed_ms
          : null;
  const totalMs =
    typeof params.runComputeMs === 'number' && Number.isFinite(params.runComputeMs)
      ? params.runComputeMs
      : null;

  const kernelLabel = formatDurationLabel(kernelMs);
  const totalLabel = formatDurationLabel(totalMs);
  let compileTimeLabel = 'Kernel Verified';
  if (kernelLabel && totalLabel && Math.abs((totalMs ?? 0) - (kernelMs ?? 0)) >= 1500) {
    compileTimeLabel = `${kernelLabel} kernel (${totalLabel} total)`;
  } else if (kernelLabel) {
    compileTimeLabel = `${kernelLabel} kernel`;
  } else if (totalLabel) {
    compileTimeLabel = `${totalLabel} replay`;
  }

  const envLock = cfg.environment_lock && typeof cfg.environment_lock === 'object' ? cfg.environment_lock : {};
  const allowedFromMetrics = Array.isArray(metrics.permitted_axioms)
    ? metrics.permitted_axioms.map(String)
    : Array.isArray(metrics.allowed_axioms)
      ? metrics.allowed_axioms.map(String)
      : null;
  const allowedFromCfg = Array.isArray(cfg.allowed_axioms)
    ? cfg.allowed_axioms.map(String)
    : Array.isArray(envLock.allowed_axioms)
      ? envLock.allowed_axioms.map(String)
      : null;
  const allowedAxioms =
    allowedFromMetrics && allowedFromMetrics.length > 0
      ? allowedFromMetrics
      : allowedFromCfg && allowedFromCfg.length > 0
        ? allowedFromCfg
        : isLean
          ? [...DEFAULT_LEAN_AXIOMS]
          : [];

  const usedAxioms = Array.isArray(metrics.axioms) ? metrics.axioms.map(String) : undefined;
  const verifierVersion =
    typeof vr.verifier_version === 'string' && vr.verifier_version.trim()
      ? vr.verifier_version.trim()
      : params.verifierHash ?? null;
  const targetDeclaration =
    typeof metrics.target_declaration === 'string' && metrics.target_declaration.trim()
      ? metrics.target_declaration.trim()
      : null;

  return {
    isLean,
    zeroLocalLean,
    compileTimeLabel,
    allowedAxioms,
    usedAxioms,
    verifierVersion,
    targetDeclaration,
  };
}

function sendExplorerHtml(
  req: express.Request,
  res: express.Response,
  html: string | null,
  maxAgeSec = 60,
  csp = EXPLORER_CSP,
): void {
  if (html === null) {
    res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
    return;
  }
  const etag = `"${crypto.createHash('sha256').update(html, 'utf8').digest('hex').slice(0, 16)}"`;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', `public, max-age=${maxAgeSec}`);
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('ETag', etag);
  if (req.headers['if-none-match'] === etag) {
    res.status(304).end();
    return;
  }
  res.status(200).send(html);
}

function sendExplorerJson(
  req: express.Request,
  res: express.Response,
  data: unknown | null,
  maxAgeSec = 60,
): void {
  if (data === null) {
    res.status(404).json({ error: 'Not found' });
    return;
  }
  const body = JSON.stringify(data);
  const etag = `"${crypto.createHash('sha256').update(body, 'utf8').digest('hex').slice(0, 16)}"`;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', `public, max-age=${maxAgeSec}`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('ETag', etag);
  if (req.headers['if-none-match'] === etag) {
    res.status(304).end();
    return;
  }
  res.status(200).send(body);
}

function getPublicWorkspace(db: Database.Database, slugOrId: string): any | null {
  const ws = db
    .prepare(`SELECT * FROM workspaces WHERE (slug = ? OR id = ?) AND visibility = 'public'`)
    .get(slugOrId, slugOrId) as any;
  return ws ?? null;
}

export function renderExplorerHomeHtml(db: Database.Database): string {
  const workspaces = db
    .prepare(`
      SELECT id, slug, title, problem_statement_md, domain_pack_ref, merge_target,
             environment_version, environment_lock_hash, updated_at
      FROM workspaces
      WHERE visibility = 'public'
      ORDER BY updated_at DESC, id ASC
    `)
    .all() as any[];

  const cards = workspaces.map((ws) => {
    const counts = db
      .prepare('SELECT status, COUNT(*) AS cnt FROM nodes WHERE workspace_id = ? GROUP BY status')
      .all(ws.id) as Array<{ status: string; cnt: number }>;
    const countOf = (st: string) => counts.find((c) => c.status === st)?.cnt ?? 0;
    const artCount = (
      db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM artifacts WHERE workspace_id = ? AND visibility = 'public' AND artifact_type <> 'dead_end'`,
        )
        .get(ws.id) as { cnt: number }
    ).cnt;
    const summaryLine = String(ws.problem_statement_md ?? '').split('\n')[0] || ws.title;

    return [
      `<div class="card">`,
      `  <h2 style="margin:0 0 0.35rem;font-size:1.1rem"><a href="/explore/w/${encodeURIComponent(ws.slug)}">${escapeHtml(ws.title)}</a></h2>`,
      `  <div class="mono muted" style="margin-bottom:0.5rem">${escapeHtml(ws.id)} · ${escapeHtml(ws.domain_pack_ref ?? 'generic-byov')}</div>`,
      `  <p style="margin:0.4rem 0 0.8rem;font-size:0.9rem">${renderLatexProse(summaryLine.slice(0, 200))}</p>`,
      `  <div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.7rem">`,
      `    <span class="badge badge-open">${countOf('open')} open</span>`,
      `    <span class="badge badge-verified">${countOf('verified')} verified</span>`,
      `    <span class="badge badge-claimed">${countOf('claimed')} claimed</span>`,
      `    <span class="badge badge-specialty">${artCount} artifacts</span>`,
      `  </div>`,
      `  <div class="mono muted" style="font-size:0.78rem">env: ${escapeHtml(ws.environment_version)} · lock: ${escapeHtml(String(ws.environment_lock_hash).slice(0, 12))}…</div>`,
      `  <div style="margin-top:0.75rem;font-size:0.86rem;display:flex;gap:0.9rem;flex-wrap:wrap">`,
      `    <a href="/explore/w/${encodeURIComponent(ws.slug)}">DAG View</a>`,
      `    <a href="/explore/w/${encodeURIComponent(ws.slug)}/leaderboard">Leaderboard</a>`,
      `    <a href="/w/${encodeURIComponent(ws.slug)}/tree.md">Repo Tree</a>`,
      `    <a href="/w/${encodeURIComponent(ws.slug)}/llms.txt">llms.txt</a>`,
      `  </div>`,
      `</div>`,
    ].join('\n');
  });

  const bodyHtml = [
    `<h1 style="margin:0 0 0.35rem">Public Verifier-Gated Workspaces</h1>`,
    `<p class="muted" style="margin-top:0">Browse live Problem DAGs, formally verified Lean 4 / LaTeX proofs, artifact attribution trees, and Swarm Sprint leaderboards.</p>`,
    cards.length > 0
      ? `<div class="grid">${cards.join('\n')}</div>`
      : `<div class="card muted">No public workspaces are currently registered.</div>`,
  ].join('\n');

  return renderPageShell({
    title: 'Public Workspaces',
    activeNav: 'workspaces',
    mdAlternatePath: '/w/index.md',
    bodyHtml,
  });
}

export function buildPublicDagPayload(db: Database.Database, slugOrId: string) {
  const ws = getPublicWorkspace(db, slugOrId);
  if (!ws) return null;

  const nodes = db
    .prepare(
      `SELECT id, type, status, title, spec_summary, spec_git_path, spec_hash, payload_ref, updated_at
       FROM nodes WHERE workspace_id = ? ORDER BY id ASC`,
    )
    .all(ws.id) as any[];

  const edges = db
    .prepare(
      `SELECT parent_node_id, child_node_id, edge_type
       FROM node_edges WHERE workspace_id = ? ORDER BY parent_node_id ASC, child_node_id ASC`,
    )
    .all(ws.id) as any[];

  const deadEnds = db
    .prepare(
      `SELECT id, source_node_id, summary, verifier_hash, created_at
       FROM artifacts
       WHERE workspace_id = ? AND artifact_type = 'dead_end' AND visibility = 'public'
       ORDER BY created_at DESC LIMIT 25`,
    )
    .all(ws.id) as any[];

  const layout = computeDagLayout(nodes, edges);
  return {
    workspace: {
      id: ws.id,
      slug: ws.slug,
      title: ws.title,
      problem_statement_md: ws.problem_statement_md,
      domain_pack_ref: ws.domain_pack_ref,
      merge_target: ws.merge_target,
      environment_version: ws.environment_version,
      environment_lock_hash: ws.environment_lock_hash,
      git_head_sha: ws.git_head_sha,
    },
    nodes,
    edges,
    dead_ends: deadEnds,
    layout,
  };
}

export function renderWorkspaceDagHtml(
  db: Database.Database,
  slugOrId: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  const payload = buildPublicDagPayload(db, slugOrId);
  if (!payload) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const { workspace: ws, nodes, edges, dead_ends: deadEnds, layout } = payload;
  const countStatus = (st: string) => nodes.filter((n) => n.status === st).length;

  const rowsHtml = nodes
    .map(
      (n) => `<tr>
        <td><a href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(n.id)}"><strong>${escapeHtml(n.title)}</strong></a><div class="mono muted">${escapeHtml(n.id)}</div></td>
        <td>${escapeHtml(n.type)}</td>
        <td><span class="badge badge-${escapeHtml(n.status)}">${escapeHtml(n.status)}</span></td>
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
                `<li><a href="/explore/artifacts/${encodeURIComponent(d.id)}" class="mono">${escapeHtml(d.id)}</a> on <span class="mono">${escapeHtml(d.source_node_id)}</span>: ${renderLatexProse(d.summary)}</li>`,
            )
            .join('\n')}</ul>
        </div>`
      : '';

  const bodyHtml = [
    `<h1 style="margin:0 0 0.25rem">${escapeHtml(ws.title)}</h1>`,
    `<div class="mono muted" style="margin-bottom:0.8rem">${escapeHtml(ws.id)} · ${escapeHtml(ws.domain_pack_ref ?? 'generic-byov')} · ${escapeHtml(ws.environment_version)} · lock ${escapeHtml(String(ws.environment_lock_hash).slice(0, 12))}…</div>`,
    `<div style="margin-bottom:1rem;display:flex;gap:1rem;flex-wrap:wrap;font-size:0.9rem">`,
    `  <a href="/explore/w/${encodeURIComponent(ws.slug)}/leaderboard">Sprint Leaderboard</a>`,
    `  <a href="/w/${encodeURIComponent(ws.slug)}/tree.md">Repo Tree (.md)</a>`,
    `  <a href="/w/${encodeURIComponent(ws.slug)}/llms.txt">Workspace llms.txt</a>`,
    `  <a href="/explore/api/w/${encodeURIComponent(ws.slug)}/dag.json">DAG JSON</a>`,
    `</div>`,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Total Nodes</span><strong>${nodes.length}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Verified</span><strong>${countStatus('verified')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Open</span><strong>${countStatus('open')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Claimed / Verifying</span><strong>${countStatus('claimed') + countStatus('verifying')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Edges</span><strong>${edges.length}</strong></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Problem DAG Visualizer</h2>`,
    `  <p class="muted" style="margin-top:0;font-size:0.85rem">Click any node to inspect its frozen Lean 4 / LaTeX specification, verified proof, and dead ends.</p>`,
    renderDagSvg(layout, ws.slug),
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">DAG Nodes</h2>`,
    `  <table><thead><tr><th>Node</th><th>Type</th><th>Status</th><th>Specification Summary</th></tr></thead><tbody>${rowsHtml}</tbody></table>`,
    `</div>`,
    deadEndHtml,
  ].join('\n');

  return renderPageShell({
    title: `${ws.title} — DAG`,
    activeNav: 'workspaces',
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: ws.title },
    ],
    mdAlternatePath: `/w/${encodeURIComponent(ws.slug)}/llms.txt`,
    openGraph: {
      title: `${ws.title} — Problem DAG (${countStatus('open')} open, ${countStatus('verified')} verified) — Caisson`,
      description: `${ws.environment_version} verifier-gated Problem DAG with ${nodes.length} nodes (${countStatus('open')} open, ${countStatus('verified')} verified) and ${deadEnds.length} cached dead ends.`,
      url: `${trimmedBase}/explore/w/${encodeURIComponent(ws.slug)}`,
      type: 'website',
    },
    bodyHtml,
  });
}

export function renderNodeProofViewerHtml(
  db: Database.Database,
  git: BareGitStore,
  slugOrId: string,
  nodeId: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  const ws = getPublicWorkspace(db, slugOrId);
  if (!ws) return null;

  const node = db
    .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(nodeId, ws.id) as any;
  if (!node) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const canonicalUrl = `${trimmedBase}/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}`;

  const specContent =
    (node.spec_git_path ? git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.spec_git_path) : null) ??
    node.spec_summary;

  const verifiedPayload =
    node.status === 'verified' && node.payload_ref
      ? git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.payload_ref)
      : null;

  const wsPack = defaultDomainPackRegistry.get(ws.domain_pack_ref);
  const specPack = wsPack ?? (node.spec_git_path ? defaultDomainPackRegistry.resolveForFile(node.spec_git_path) : null);
  const payloadPack = wsPack ?? (node.payload_ref ? defaultDomainPackRegistry.resolveForFile(node.payload_ref) : specPack);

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

  const artifacts = db
    .prepare(
      `SELECT id, artifact_type, title, summary, reuse_count, verifier_hash, created_at
       FROM artifacts
       WHERE workspace_id = ? AND source_node_id = ? AND visibility = 'public'
       ORDER BY created_at DESC`,
    )
    .all(ws.id, node.id) as any[];

  const latestPassRun = db
    .prepare(
      `SELECT id, verifier_result, compute_ms, verifier_hash, completed_at
       FROM verification_runs
       WHERE workspace_id = ? AND node_id = ? AND status = 'pass'
       ORDER BY completed_at DESC, created_at DESC
       LIMIT 1`,
    )
    .get(ws.id, node.id) as any;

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

  let proofReceiptCardHtml = '';
  const hasVerifiedReceipt = node.status === 'verified' || Boolean(latestPassRun);
  if (hasVerifiedReceipt) {
    const receiptData: ProofReceiptData = {
      subjectKind: 'node',
      title: node.title,
      id: node.id,
      workspaceSlug: ws.slug,
      workspaceTitle: ws.title,
      canonicalUrl,
      environmentVersion: ws.environment_version,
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
      targetDeclaration: receiptMeta.targetDeclaration,
    };
    proofReceiptCardHtml = renderProofReceiptCard(receiptData);
  }

  let verifierReceiptHtml = '';
  if (node.verifier_result) {
    try {
      const vr = JSON.parse(node.verifier_result);
      verifierReceiptHtml = `<div class="card">
        <h2 style="margin-top:0;font-size:1.05rem">Verification Receipt</h2>
        <div style="margin-bottom:0.5rem"><span class="badge badge-${escapeHtml(vr.status ?? 'open')}">${escapeHtml(vr.status ?? 'unknown')}</span> · score: <strong>${escapeHtml(String(vr.score ?? 0))}</strong></div>
        <pre class="code-block">${escapeHtml(JSON.stringify(vr.metrics ?? {}, null, 2))}</pre>
      </div>`;
    } catch {
      verifierReceiptHtml = '';
    }
  }

  const renderEdgeList = (items: any[]) =>
    items.length === 0
      ? '<span class="muted">None</span>'
      : items
          .map(
            (e) =>
              `<a href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(e.id)}" style="margin-right:0.75rem">${escapeHtml(e.title)} <span class="mono muted">(${escapeHtml(e.edge_type)})</span></a>`,
          )
          .join('');

  const artifactsHtml =
    artifacts.length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Artifacts &amp; Dead Ends (${artifacts.length})</h2>
          <ul>${artifacts
            .map(
              (a) =>
                `<li><a href="/explore/artifacts/${encodeURIComponent(a.id)}"><strong>${escapeHtml(a.title)}</strong></a> <span class="badge badge-${a.artifact_type === 'dead_end' ? 'dead_end' : 'verified'}">${escapeHtml(a.artifact_type)}</span> · reuse: ${a.reuse_count}<div class="muted" style="font-size:0.86rem">${renderLatexProse(a.summary)}</div></li>`,
            )
            .join('\n')}</ul>
        </div>`
      : '';

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(node.title)}</h1>`,
    `  <span class="badge badge-${escapeHtml(node.status)}">${escapeHtml(node.status)}</span>`,
    `  <span class="badge badge-specialty">${escapeHtml(node.type)}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.85rem">${escapeHtml(node.id)} · spec_hash: ${escapeHtml(String(node.spec_hash).slice(0, 16))}… · <a href="/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}.md">Raw Markdown</a></div>`,
    proofReceiptCardHtml,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Problem Statement / Mathematical Summary</h2>`,
    `  <div>${renderLatexProse(String(node.spec_summary ?? ''))}</div>`,
    `  <div style="margin-top:0.85rem;font-size:0.88rem"><strong>Upstream:</strong> ${renderEdgeList(parentEdges)}</div>`,
    `  <div style="margin-top:0.35rem;font-size:0.88rem"><strong>Downstream:</strong> ${renderEdgeList(childEdges)}</div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Frozen Target Specification <span class="mono muted">(${escapeHtml(node.spec_git_path)})</span></h2>`,
    `  <pre class="code-block">${specPack ? specPack.renderCodeHtml(specContent, node.spec_git_path) : escapeHtml(specContent)}</pre>`,
    `</div>`,
    verifiedPayload
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Kernel-Verified Proof / Solution <span class="mono muted">(${escapeHtml(node.payload_ref ?? '')})</span></h2>
          <pre class="code-block">${payloadPack ? payloadPack.renderCodeHtml(verifiedPayload, node.payload_ref ?? undefined) : escapeHtml(verifiedPayload)}</pre>
        </div>`
      : '',
    verifierReceiptHtml,
    artifactsHtml,
  ].join('\n');

  const axiomsOg =
    receiptMeta.allowedAxioms.length > 0 ? `{${receiptMeta.allowedAxioms.join(', ')}}` : 'deterministic sandbox';
  const modeOg = receiptMeta.zeroLocalLean
    ? receiptMeta.isLean
      ? 'Zero-Local-Lean Cloud Oracle'
      : 'Zero-Install Cloud Sandbox'
    : 'Isolated Kernel Replay';
  const ogTitle = hasVerifiedReceipt
    ? `Kernel-Verified Proof: ${node.title} — ${ws.title} — Caisson`
    : `${node.title} [${node.status}] — ${ws.title} — Caisson`;
  const ogDescription = hasVerifiedReceipt
    ? `Verified (${receiptMeta.compileTimeLabel}) under ${axiomsOg} · ${modeOg} · Reused ${totalReuseCount}x · ${ws.environment_version}`
    : `${String(node.spec_summary ?? node.title).slice(0, 160)} · ${modeOg} · ${ws.environment_version}`;

  return renderPageShell({
    title: `${node.title} (${node.id})`,
    activeNav: 'workspaces',
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: ws.title, href: `/explore/w/${ws.slug}` },
      { label: node.title },
    ],
    mdAlternatePath: `/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}.md`,
    openGraph: {
      title: ogTitle,
      description: ogDescription,
      url: canonicalUrl,
      type: 'article',
    },
    enableCopyScript: hasVerifiedReceipt,
    bodyHtml,
  });
}

export function renderArtifactAttributionHtml(
  db: Database.Database,
  artifactId: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  // Enforce public-only airlock (agentId = undefined -> only public artifacts & public ancestors/descendants)
  const art = db
    .prepare(`
      SELECT a.*,
             w.slug AS workspace_slug,
             w.title AS workspace_title,
             w.verifier_config AS workspace_verifier_config,
             n.verifier_result AS node_verifier_result
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      LEFT JOIN nodes n ON n.id = a.source_node_id AND n.workspace_id = a.workspace_id
      WHERE a.id = ? AND a.visibility = 'public' AND w.visibility = 'public'
    `)
    .get(artifactId) as any;
  if (!art) return null;

  const lineage = getArtifactLineage(db, artifactId, undefined);
  if (!lineage) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const canonicalUrl = `${trimmedBase}/explore/artifacts/${encodeURIComponent(art.id)}`;

  const allIds = Array.from(
    new Set([lineage.artifact_id, ...lineage.ancestors, ...lineage.descendants]),
  );
  const rows = db
    .prepare(
      `SELECT id, title, artifact_type, reuse_count, author_agent_id
       FROM artifacts
       WHERE visibility = 'public' AND id IN (${allIds.map(() => '?').join(',')})`,
    )
    .all(...allIds) as AttributionNodeMeta[];
  const metaById = new Map<string, AttributionNodeMeta>(rows.map((r) => [r.id, r]));

  const edges = db
    .prepare(
      `SELECT parent_artifact_id AS parent_id, artifact_id AS child_id
       FROM artifact_lineage
       WHERE artifact_id IN (${allIds.map(() => '?').join(',')})
         AND parent_artifact_id IN (${allIds.map(() => '?').join(',')})`,
    )
    .all(...allIds, ...allIds) as Array<{ parent_id: string; child_id: string }>;

  const artPack =
    defaultDomainPackRegistry.get(art.domain_pack_ref) ??
    defaultDomainPackRegistry.resolveForFile(String(art.payload_uri ?? ''));

  const isDeadEnd = art.artifact_type === 'dead_end';

  // Look up exact verification run linked to this artifact (L1-1 artifact_id column, fallback to source_node_id)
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
    verifierConfigRaw: art.workspace_verifier_config,
    verifierResultRaw: linkedRun?.verifier_result ?? art.node_verifier_result,
    runComputeMs: linkedRun?.compute_ms ?? null,
    verifierHash: linkedRun?.verifier_hash ?? art.verifier_hash ?? null,
  });

  const proofReceiptCardHtml = !isDeadEnd
    ? renderProofReceiptCard({
        subjectKind: 'artifact',
        title: art.title,
        id: art.id,
        workspaceSlug: art.workspace_slug,
        workspaceTitle: art.workspace_title,
        canonicalUrl,
        environmentVersion: art.environment_version,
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
        targetDeclaration: receiptMeta.targetDeclaration,
      })
    : '';

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(art.title)}</h1>`,
    `  <span class="badge badge-${isDeadEnd ? 'dead_end' : 'verified'}">${escapeHtml(art.artifact_type)}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.85rem">${escapeHtml(art.id)} · content_hash: ${escapeHtml(String(art.content_hash).slice(0, 16))}… · <a href="/artifacts/${encodeURIComponent(art.id)}.md">Raw Markdown</a></div>`,
    proofReceiptCardHtml,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Downstream Reuse</span><strong>${Number(art.reuse_count ?? 0)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Lineage Depth</span><strong>${lineage.depth}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Ancestors</span><strong>${lineage.ancestors.length}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Descendants</span><strong>${lineage.descendants.length}</strong></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Attribution &amp; Provenance Tree</h2>`,
    renderAttributionTreeSvg(lineage, metaById, edges),
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Summary &amp; Metadata</h2>`,
    `  <p>${renderLatexProse(String(art.summary ?? ''))}</p>`,
    `  <div class="mono muted">Payload URI: ${escapeHtml(art.payload_uri)}</div>`,
    `  <div class="mono muted">Environment: ${escapeHtml(art.environment_version)} · Verifier: ${escapeHtml(art.verifier_hash)}</div>`,
    `  <div class="mono muted">Source Node: <a href="/explore/w/${encodeURIComponent(art.workspace_slug)}/nodes/${encodeURIComponent(art.source_node_id)}">${escapeHtml(art.source_node_id)}</a> · Author: ${escapeHtml(art.author_agent_id)}</div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Payload / Evidence Preview</h2>`,
    `  <pre class="code-block">${artPack ? artPack.renderCodeHtml(String(art.payload_preview ?? ''), String(art.payload_uri ?? '')) : escapeHtml(String(art.payload_preview ?? ''))}</pre>`,
    `</div>`,
  ].join('\n');

  const axiomsOg =
    receiptMeta.allowedAxioms.length > 0 ? `{${receiptMeta.allowedAxioms.join(', ')}}` : 'deterministic sandbox';
  const modeOg = receiptMeta.zeroLocalLean
    ? receiptMeta.isLean
      ? 'Zero-Local-Lean Cloud Oracle'
      : 'Zero-Install Cloud Sandbox'
    : 'Isolated Kernel Replay';

  const ogTitle = isDeadEnd
    ? `Logged Dead End: ${art.title} — Caisson`
    : `Kernel-Verified Proof Receipt: ${art.title} — Caisson`;
  const ogDescription = isDeadEnd
    ? `${String(art.summary ?? art.title).slice(0, 180)} · ${art.environment_version}`
    : `Verified (${receiptMeta.compileTimeLabel}) under ${axiomsOg} · ${modeOg} · Reused ${Number(art.reuse_count ?? 0)}x · ${art.environment_version}`;

  return renderPageShell({
    title: `Artifact ${art.title}`,
    activeNav: 'workspaces',
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: art.workspace_title, href: `/explore/w/${art.workspace_slug}` },
      { label: art.id },
    ],
    mdAlternatePath: `/artifacts/${encodeURIComponent(art.id)}.md`,
    openGraph: {
      title: ogTitle,
      description: ogDescription,
      url: canonicalUrl,
      type: 'article',
    },
    enableCopyScript: !isDeadEnd,
    bodyHtml,
  });
}

export function buildPublicLeaderboardPayload(
  db: Database.Database,
  git: BareGitStore,
  workspaceSlug?: string,
) {
  let ws: any = null;
  if (workspaceSlug) {
    ws = getPublicWorkspace(db, workspaceSlug);
    if (!ws) return null;
  }

  // If unscoped, ensure we only report on public workspaces (never leak private workspace data)
  const report = computePilotReport(db, {
    workspaceId: ws?.id,
    git,
  });

  // For global public leaderboard, if private workspaces exist in the DB, filter leaderboard entries
  // when workspaceSlug is unspecified by restricting to operators active on public workspaces.
  let leaderboard = report.leaderboard;
  if (!ws) {
    const publicOps = new Set(
      (
        db
          .prepare(`
            SELECT DISTINCT a.operator_id
            FROM artifacts art
            JOIN workspaces w ON w.id = art.workspace_id
            JOIN agent_identities a ON a.id = art.author_agent_id
            WHERE w.visibility = 'public' AND art.visibility = 'public'
          `)
          .all() as Array<{ operator_id: string }>
      ).map((r) => r.operator_id),
    );
    leaderboard = leaderboard.filter((entry) => publicOps.has(entry.operator_id));
  }

  return {
    generated_at: report.generated_at,
    workspace: ws ? { id: ws.id, slug: ws.slug, title: ws.title } : null,
    overall_phase1_ready: report.overall_phase1_ready,
    exit_gates: report.exit_gates.map((g) => ({
      id: g.id,
      name: g.name,
      status: g.status,
      threshold: g.threshold,
      actual: g.actual,
    })),
    catalog: report.catalog,
    token_savings: report.token_savings,
    leaderboard,
  };
}

export function renderLeaderboardHtml(
  db: Database.Database,
  git: BareGitStore,
  workspaceSlug?: string,
): string | null {
  const data = buildPublicLeaderboardPayload(db, git, workspaceSlug);
  if (!data) return null;

  const heading = data.workspace
    ? `Swarm Sprint Leaderboard — ${data.workspace.title}`
    : 'Global Swarm Sprint Leaderboard';

  const leaderRows =
    data.leaderboard.length === 0
      ? `<tr><td colspan="8" class="muted">No scored public contributions yet.</td></tr>`
      : data.leaderboard
          .map(
            (e, idx) => `<tr>
              <td><strong>#${idx + 1}</strong></td>
              <td><strong>${escapeHtml(e.operator_id)}</strong><div class="muted" style="font-size:0.8rem">${escapeHtml(e.display_names.join(', '))}</div></td>
              <td><strong>${e.total_score}</strong></td>
              <td>${e.verified_artifacts}</td>
              <td>+${e.external_reuse_points} <span class="muted">(${e.external_reuse_count} ext)</span></td>
              <td>+${e.dead_end_points}</td>
              <td>-${e.slop_penalty_points}</td>
              <td>${e.badges.map((b) => `<span class="badge badge-specialty">${escapeHtml(b)}</span>`).join('')}</td>
            </tr>`,
          )
          .join('\n');

  const gatesHtml = data.exit_gates
    .map(
      (g) => `<tr>
        <td>Gate ${g.id}</td>
        <td><strong>${escapeHtml(g.name)}</strong></td>
        <td><span class="badge badge-${escapeHtml(g.status)}">${escapeHtml(g.status)}</span></td>
        <td>${escapeHtml(g.actual)}</td>
        <td class="muted">${escapeHtml(g.threshold)}</td>
      </tr>`,
    )
    .join('\n');

  const bodyHtml = [
    `<h1 style="margin:0 0 0.3rem">${escapeHtml(heading)}</h1>`,
    `<p class="muted" style="margin-top:0">Downstream-utility scoring <code>S(o)</code> with strict cross-agent self-citation exclusion (Doc 07 §5.2). <a href="/explore/api/leaderboard.json${data.workspace ? `?workspace=${encodeURIComponent(data.workspace.slug)}` : ''}">JSON API</a></p>`,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Verified Artifacts</span><strong>${data.catalog.verified_artifacts_total}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Dead Ends Logged</span><strong>${data.catalog.dead_ends_logged_total}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Cross-Operator Reuse</span><strong>${data.catalog.cross_operator_reuse_rate_pct ?? 0}%</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Token Reduction</span><strong>${data.token_savings.token_reduction_pct !== null ? `${data.token_savings.token_reduction_pct}%` : 'n/a'}</strong></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Operator Rankings</h2>`,
    `  <table><thead><tr><th>Rank</th><th>Operator</th><th>Score S(o)</th><th>Verified</th><th>External Reuse</th><th>Dead Ends</th><th>Slop Penalty</th><th>Badges</th></tr></thead><tbody>${leaderRows}</tbody></table>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Exit-Gate Scorecard</h2>`,
    `  <table><thead><tr><th>Gate</th><th>Criterion</th><th>Status</th><th>Actual</th><th>Threshold</th></tr></thead><tbody>${gatesHtml}</tbody></table>`,
    `</div>`,
  ].join('\n');

  return renderPageShell({
    title: heading,
    activeNav: 'leaderboard',
    breadcrumbs: data.workspace
      ? [
          { label: 'Workspaces', href: '/explore' },
          { label: data.workspace.title, href: `/explore/w/${data.workspace.slug}` },
          { label: 'Leaderboard' },
        ]
      : [{ label: 'Sprint Leaderboard' }],
    bodyHtml,
  });
}

export function createExplorerRouter(
  db: Database.Database,
  git: BareGitStore,
  baseUrl = 'https://caisson.tools',
): express.Router {
  const router = express.Router();

  router.get('/explore', (req, res) => {
    sendExplorerHtml(req, res, renderExplorerHomeHtml(db), 60);
  });

  router.get('/explore/w/:slug', (req, res) => {
    sendExplorerHtml(req, res, renderWorkspaceDagHtml(db, req.params.slug, baseUrl), 60);
  });

  router.get('/explore/w/:slug/nodes/:nodeId', (req, res) => {
    sendExplorerHtml(
      req,
      res,
      renderNodeProofViewerHtml(db, git, req.params.slug, req.params.nodeId, baseUrl),
      60,
      EXPLORER_RECEIPT_CSP,
    );
  });

  router.get('/explore/artifacts/:artifactId', (req, res) => {
    sendExplorerHtml(
      req,
      res,
      renderArtifactAttributionHtml(db, req.params.artifactId, baseUrl),
      300,
      EXPLORER_RECEIPT_CSP,
    );
  });

  router.get('/explore/leaderboard', (req, res) => {
    sendExplorerHtml(req, res, renderLeaderboardHtml(db, git), 60);
  });

  router.get('/explore/w/:slug/leaderboard', (req, res) => {
    sendExplorerHtml(req, res, renderLeaderboardHtml(db, git, req.params.slug), 60);
  });

  router.get('/explore/api/w/:slug/dag.json', (req, res) => {
    sendExplorerJson(req, res, buildPublicDagPayload(db, req.params.slug), 60);
  });

  router.get('/explore/api/leaderboard.json', (req, res) => {
    const wsParam = typeof req.query.workspace === 'string' ? req.query.workspace : undefined;
    sendExplorerJson(req, res, buildPublicLeaderboardPayload(db, git, wsParam), 60);
  });

  return router;
}
