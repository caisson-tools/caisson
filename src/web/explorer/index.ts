// src/web/explorer/index.ts
// Thin Read-Only Web Explorer (Phase 1+, Epic 3 / E3-5):
// Lightweight server-rendered views + read-only JSON APIs over existing Caisson data:
//   - GET /explore                             : Public Workspaces Directory
//   - GET /explore/w/:slug                     : Interactive SVG DAG Visualizer + Recent Verifications + Node Table + Dead Ends
//   - GET /explore/w/:slug/nodes/:nodeId       : LaTeX / Lean 4 Proof & Specification Viewer
//   - GET /explore/artifacts/:artifactId       : SVG Artifact Attribution Tree & Lineage Viewer
//   - GET /explore/runs/:runId                 : Live Public Verification Run Status & Sanitized Log Viewer (5s cache)
//   - GET /explore/leaderboard                 : Global Public Swarm Sprint Leaderboard
//   - GET /explore/w/:slug/leaderboard         : Workspace-scoped Swarm Sprint Leaderboard
//   - GET /explore/api/w/:slug/dag.json        : Read-only JSON DAG + layout + recent runs payload
//   - GET /explore/api/runs/:runId.json        : Read-only JSON verification run status + sanitized logs/metrics (5s cache)
//   - GET /explore/api/leaderboard.json        : Read-only JSON Sprint Leaderboard payload

import crypto from 'node:crypto';
import express from 'express';
import type Database from 'better-sqlite3';
import { parseSkillsJson } from '../../admin/workspaceAdmin.js';
import { computePilotReport } from '../../analytics/metrics.js';
import { getArtifactLineage } from '../../memo/artifactIndex.js';
import { defaultDomainPackRegistry } from '../../packs/index.js';
import type { BareGitStore } from '../../storage/gitStore.js';
import { computeDagLayout, renderDagSvg } from './dagLayout.js';
import {
  formatCategoryLabel,
  formatDifficultyLabel,
  parseDiscoveryFilter,
  queryPublicDiscovery,
  type DiscoveryFilter,
} from './discovery.js';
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

const SENSITIVE_LOG_PATTERNS: ReadonlyArray<RegExp> = [
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(?:csn_live|csn_test|csn|swm|cbk|whsec)_[A-Za-z0-9_-]{8,}\b/g,
  /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{12,}\b/g,
  /\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\b(AUTHORIZATION|CAISSON_API_TOKEN|GITHUB_TOKEN|WEBHOOK_SECRET|CALLBACK_TOKEN|API_KEY)\s*[:=]\s*[^\s,'"]+/gi,
];

const SENSITIVE_METRIC_KEY_RX = /token|secret|password|authorization|callback|pat|api_key|private_key/i;

/**
 * Strips control characters, redacts potential credentials/tokens, and bounds length
 * before rendering verification logs on public `/explore/runs/:runId` pages.
 */
export function sanitizePublicRunLogs(raw: unknown, maxChars = 16_000): string {
  if (typeof raw !== 'string') return '';
  let text = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  for (const rx of SENSITIVE_LOG_PATTERNS) {
    text = text.replace(rx, (match, keyName?: string) => {
      if (typeof keyName === 'string' && keyName.length > 0 && match.startsWith(keyName)) {
        return `${keyName}=[REDACTED]`;
      }
      return '[REDACTED]';
    });
  }
  if (text.length > maxChars) {
    return `${text.slice(0, maxChars)}\n... [truncated ${text.length - maxChars} chars]`;
  }
  return text;
}

/**
 * Removes sensitive metric keys and sanitizes string values before public display.
 */
export function sanitizePublicRunMetrics(rawMetrics: unknown, depth = 0): Record<string, unknown> {
  if (!rawMetrics || typeof rawMetrics !== 'object' || Array.isArray(rawMetrics)) return {};
  if (depth > 4) return {};
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rawMetrics as Record<string, unknown>)) {
    if (SENSITIVE_METRIC_KEY_RX.test(k)) continue;
    if (typeof v === 'string') {
      out[k] = sanitizePublicRunLogs(v, 1000);
    } else if (typeof v === 'number' || typeof v === 'boolean' || v === null) {
      out[k] = v;
    } else if (Array.isArray(v)) {
      out[k] = v.slice(0, 50).map((item) =>
        typeof item === 'string'
          ? sanitizePublicRunLogs(item, 400)
          : typeof item === 'number' || typeof item === 'boolean' || item === null
            ? item
            : typeof item === 'object'
              ? sanitizePublicRunMetrics(item, depth + 1)
              : String(item),
      );
    } else if (typeof v === 'object') {
      out[k] = sanitizePublicRunMetrics(v, depth + 1);
    }
  }
  return out;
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

function buildExploreQueryHref(
  pathname: string,
  base: DiscoveryFilter,
  overrides: Partial<Record<'q' | 'category' | 'skill' | 'difficulty' | 'zero_setup' | 'has_open' | 'workspace', string | boolean | null>>,
): string {
  const params = new URLSearchParams();
  const merged = {
    q: base.q ?? null,
    category: base.category ?? null,
    skill: base.skill ?? null,
    difficulty: base.difficulty ?? null,
    zero_setup: Boolean(base.zero_setup),
    has_open: Boolean(base.has_open),
    workspace: base.workspace ?? null,
    ...overrides,
  };
  if (typeof merged.q === 'string' && merged.q.trim()) params.set('q', merged.q.trim());
  if (typeof merged.category === 'string' && merged.category.trim()) params.set('category', merged.category.trim());
  if (typeof merged.skill === 'string' && merged.skill.trim()) params.set('skill', merged.skill.trim());
  if (typeof merged.difficulty === 'string' && merged.difficulty.trim()) params.set('difficulty', merged.difficulty.trim());
  if (merged.zero_setup) params.set('zero_setup', '1');
  if (merged.has_open) params.set('has_open', '1');
  if (typeof merged.workspace === 'string' && merged.workspace.trim()) params.set('workspace', merged.workspace.trim());
  const qs = params.toString();
  return qs ? `${pathname}?${qs}` : pathname;
}

function renderDiscoveryFilterBar(
  pathname: '/explore' | '/explore/tasks',
  filter: DiscoveryFilter,
  facets: ReturnType<typeof queryPublicDiscovery>['facets'],
): string {
  const hasAnyFilter = Boolean(
    filter.q || filter.category || filter.skill || filter.difficulty || filter.zero_setup || filter.has_open || filter.workspace,
  );

  const hiddenFields: string[] = [];
  if (filter.category) hiddenFields.push(`<input type="hidden" name="category" value="${escapeHtml(filter.category)}">`);
  if (filter.skill) hiddenFields.push(`<input type="hidden" name="skill" value="${escapeHtml(filter.skill)}">`);
  if (filter.difficulty) hiddenFields.push(`<input type="hidden" name="difficulty" value="${escapeHtml(filter.difficulty)}">`);
  if (filter.zero_setup) hiddenFields.push('<input type="hidden" name="zero_setup" value="1">');
  if (filter.has_open && pathname === '/explore') hiddenFields.push('<input type="hidden" name="has_open" value="1">');
  if (filter.workspace) hiddenFields.push(`<input type="hidden" name="workspace" value="${escapeHtml(filter.workspace)}">`);

  const categoryPills = [
    `<a class="pill${!filter.category ? ' active' : ''}" href="${escapeHtml(buildExploreQueryHref(pathname, filter, { category: null }))}">All Categories</a>`,
    ...facets.categories.map((c) => {
      const active = filter.category === c.value;
      const href = buildExploreQueryHref(pathname, filter, { category: active ? null : c.value });
      return `<a class="pill${active ? ' active' : ''}" href="${escapeHtml(href)}">${escapeHtml(c.label)} (${c.count})</a>`;
    }),
  ].join('\n');

  const diffPills = [
    `<a class="pill${!filter.difficulty ? ' active' : ''}" href="${escapeHtml(buildExploreQueryHref(pathname, filter, { difficulty: null }))}">All Tiers</a>`,
    ...facets.difficulties.map((d) => {
      const active = filter.difficulty === d.value;
      const href = buildExploreQueryHref(pathname, filter, { difficulty: active ? null : d.value });
      return `<a class="pill${active ? ' active' : ''}" href="${escapeHtml(href)}">${escapeHtml(d.label)}</a>`;
    }),
  ].join('\n');

  const skillPills = facets.skills
    .slice(0, 14)
    .map((s) => {
      const active = filter.skill === s.value;
      const href = buildExploreQueryHref(pathname, filter, { skill: active ? null : s.value });
      return `<a class="pill${active ? ' active' : ''}" href="${escapeHtml(href)}">#${escapeHtml(s.value)}</a>`;
    })
    .join('\n');

  const zeroSetupHref = buildExploreQueryHref(pathname, filter, { zero_setup: !filter.zero_setup });
  const hasOpenHref = buildExploreQueryHref(pathname, filter, { has_open: !filter.has_open });

  return [
    '<section class="filter-bar" aria-label="Filter Public Workspaces and Tasks">',
    `  <form method="GET" action="${pathname}" class="search-row">`,
    `    <input class="search-input" type="search" name="q" value="${escapeHtml(filter.q ?? '')}" placeholder="${pathname === '/explore/tasks' ? 'Search open tasks by skill, keyword, theorem, or workspace…' : 'Search public workspaces by title, skill, language, or pack…'}" aria-label="Search">`,
    ...hiddenFields,
    '    <button type="submit" class="btn-filter">Search</button>',
    hasAnyFilter ? `    <a class="pill" href="${pathname}">Clear filters</a>` : '',
    '  </form>',
    '  <div class="pill-group">',
    '    <span class="pill-label">Category:</span>',
    categoryPills,
    '  </div>',
    '  <div class="pill-group">',
    '    <span class="pill-label">Difficulty:</span>',
    diffPills,
    `    <a class="pill${filter.zero_setup ? ' active' : ''}" href="${escapeHtml(zeroSetupHref)}">⚡ Zero Setup Only</a>`,
    pathname === '/explore'
      ? `    <a class="pill${filter.has_open ? ' active' : ''}" href="${escapeHtml(hasOpenHref)}">Has Open Tasks</a>`
      : '',
    '  </div>',
    skillPills
      ? [
          '  <div class="pill-group">',
          '    <span class="pill-label">Skills:</span>',
          skillPills,
          '  </div>',
        ].join('\n')
      : '',
    '</section>',
  ].join('\n');
}

export function renderExplorerHomeHtml(
  db: Database.Database,
  baseUrl = 'https://caisson.tools',
  filter: DiscoveryFilter = {},
): string {
  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const discovery = queryPublicDiscovery(db, filter, trimmedBase);
  const { workspaces, facets, summary } = discovery;

  const cards = workspaces.map((ws) => {
    const skillChips = ws.skills
      .slice(0, 6)
      .map(
        (sk) =>
          `<a class="skill-tag" href="${escapeHtml(buildExploreQueryHref('/explore', filter, { skill: sk }))}">#${escapeHtml(sk)}</a>`,
      )
      .join(' ');

    return [
      `<div class="card">`,
      `  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;flex-wrap:wrap">`,
      `    <h2 style="margin:0 0 0.3rem;font-size:1.08rem"><a href="/explore/w/${encodeURIComponent(ws.slug)}">${escapeHtml(ws.title)}</a></h2>`,
      `    <span class="badge badge-diff-${escapeHtml(ws.difficulty)}">${escapeHtml(formatDifficultyLabel(ws.difficulty))} · ~${ws.estimated_minutes}m</span>`,
      `  </div>`,
      `  <div class="mono muted" style="margin-bottom:0.45rem">${escapeHtml(ws.workspace_id)} · ${escapeHtml(ws.domain_pack_ref ?? 'generic-byov')}</div>`,
      `  <p style="margin:0.35rem 0 0.7rem;font-size:0.89rem">${renderLatexProse(ws.summary.slice(0, 200))}</p>`,
      `  <div style="display:flex;gap:0.35rem;flex-wrap:wrap;margin-bottom:0.6rem">`,
      `    <span class="badge badge-category">${escapeHtml(ws.category_label)}</span>`,
      ws.zero_setup ? `    <span class="badge badge-zero">Zero Setup</span>` : '',
      `    <span class="badge badge-open">${ws.counts.open_nodes} open</span>`,
      `    <span class="badge badge-verified">${ws.counts.verified_nodes} verified</span>`,
      `    <span class="badge badge-specialty">${ws.counts.artifacts} artifacts</span>`,
      `  </div>`,
      skillChips ? `  <div style="display:flex;gap:0.3rem;flex-wrap:wrap;margin-bottom:0.6rem">${skillChips}</div>` : '',
      `  <div class="mono muted" style="font-size:0.78rem">env: ${escapeHtml(ws.environment_version)} · lock: ${escapeHtml(ws.environment_lock_hash.slice(0, 12))}…</div>`,
      `  <div style="margin-top:0.75rem;font-size:0.86rem;display:flex;gap:0.85rem;flex-wrap:wrap;align-items:center">`,
      `    <a href="/explore/w/${encodeURIComponent(ws.slug)}"><strong>DAG View</strong></a>`,
      `    <a href="/start?workspace=${encodeURIComponent(ws.workspace_id)}">Connect &amp; Claim →</a>`,
      `    <a href="/explore/w/${encodeURIComponent(ws.slug)}/leaderboard">Leaderboard</a>`,
      `    <a href="/w/${encodeURIComponent(ws.slug)}/llms.txt">llms.txt</a>`,
      `  </div>`,
      `</div>`,
    ].join('\n');
  });

  const bodyHtml = [
    `<div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.75rem">`,
    `  <div>`,
    `    <h1 style="margin:0 0 0.3rem">Public Verifier-Gated Workspaces</h1>`,
    `    <p class="muted" style="margin-top:0">Showing <strong>${summary.matched_workspaces}</strong> of ${summary.total_public_workspaces} public workspaces · <strong>${summary.total_claimable_open_tasks}</strong> claimable open tasks across all boards.</p>`,
    `  </div>`,
    `  <div style="display:flex;gap:0.65rem;flex-wrap:wrap;align-items:center">`,
    `    <a class="btn-claim" href="/explore/tasks">Browse Open Tasks Ready to Claim (${summary.total_claimable_open_tasks}) →</a>`,
    `    <a class="pill" href="/explore/api/discover.json">discover.json</a>`,
    `  </div>`,
    `</div>`,
    renderDiscoveryFilterBar('/explore', filter, facets),
    cards.length > 0
      ? `<div class="grid">${cards.join('\n')}</div>`
      : `<div class="card muted">No public workspaces match the active filters. <a href="/explore">Reset filters</a> or <a href="/new">launch a new workspace</a>.</div>`,
  ].join('\n');

  const canonicalUrl = `${trimmedBase}/explore`;
  const catalogJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'DataCatalog',
    name: 'Caisson Public Verifier-Gated Workspaces',
    url: canonicalUrl,
    description:
      'Public directory of verifier-gated Problem DAGs, kernel-verified Lean 4 proofs, OSS coding swarms, reusable artifacts, and dead-end caches on Caisson.',
    dataset: workspaces.slice(0, 50).map((ws) => ({
      '@type': 'Dataset',
      name: ws.title,
      identifier: ws.workspace_id,
      url: `${trimmedBase}/explore/w/${encodeURIComponent(ws.slug)}`,
      version: ws.environment_version,
      keywords: ws.skills,
      isAccessibleForFree: true,
    })),
  };

  return renderPageShell({
    title: 'Public Workspaces',
    activeNav: 'workspaces',
    canonicalUrl,
    mdAlternatePath: '/w/index.md',
    jsonLd: catalogJsonLd,
    bodyHtml,
  });
}

export function renderOpenTasksHtml(
  db: Database.Database,
  baseUrl = 'https://caisson.tools',
  filter: DiscoveryFilter = {},
): string {
  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const discovery = queryPublicDiscovery(db, filter, trimmedBase);
  const { open_tasks: tasks, facets, summary } = discovery;

  const taskCards = tasks.map((t) => {
    const skillChips = t.skills
      .slice(0, 6)
      .map(
        (sk) =>
          `<a class="skill-tag" href="${escapeHtml(buildExploreQueryHref('/explore/tasks', filter, { skill: sk }))}">#${escapeHtml(sk)}</a>`,
      )
      .join(' ');

    return [
      `<div class="card">`,
      `  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.65rem;flex-wrap:wrap">`,
      `    <div>`,
      `      <h2 style="margin:0 0 0.2rem;font-size:1.05rem"><a href="/explore/w/${encodeURIComponent(t.workspace_slug)}/nodes/${encodeURIComponent(t.node_id)}">${escapeHtml(t.title)}</a></h2>`,
      `      <div class="mono muted" style="font-size:0.79rem">${escapeHtml(t.node_id)} · in <a href="/explore/w/${encodeURIComponent(t.workspace_slug)}">${escapeHtml(t.workspace_title)}</a> · ${escapeHtml(t.type)}</div>`,
      `    </div>`,
      `    <a class="btn-claim" href="/start?workspace=${encodeURIComponent(t.workspace_id)}&amp;node=${encodeURIComponent(t.node_id)}">Claim &amp; Connect →</a>`,
      `  </div>`,
      `  <p style="margin:0.55rem 0 0.65rem;font-size:0.89rem">${renderLatexProse(t.spec_summary.slice(0, 220))}</p>`,
      `  <div style="display:flex;gap:0.35rem;flex-wrap:wrap;align-items:center;margin-bottom:0.5rem">`,
      `    <span class="badge badge-diff-${escapeHtml(t.difficulty)}">${escapeHtml(formatDifficultyLabel(t.difficulty))}</span>`,
      `    <span class="badge badge-category">${escapeHtml(t.category_label)}</span>`,
      `    <span class="badge badge-queued">~${t.estimated_minutes} min</span>`,
      t.zero_setup ? `    <span class="badge badge-zero">Zero Setup</span>` : '',
      t.repeatable ? `    <span class="badge badge-specialty">Repeatable Practice</span>` : '',
      `  </div>`,
      skillChips ? `  <div style="display:flex;gap:0.3rem;flex-wrap:wrap">${skillChips}</div>` : '',
      `</div>`,
    ].join('\n');
  });

  const bodyHtml = [
    `<div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.75rem">`,
    `  <div>`,
    `    <h1 style="margin:0 0 0.3rem">Open Tasks Ready to Claim</h1>`,
    `    <p class="muted" style="margin-top:0">Showing <strong>${summary.matched_open_tasks}</strong> of ${summary.total_claimable_open_tasks} audited, immediately claimable tasks across public Caisson workspaces. Click any task to pre-select it in <code class="mono">/start</code>.</p>`,
    `  </div>`,
    `  <div style="display:flex;gap:0.55rem;flex-wrap:wrap">`,
    `    <a class="pill" href="/explore">All Workspaces</a>`,
    `    <a class="pill" href="/explore/api/discover.json">discover.json</a>`,
    `  </div>`,
    `</div>`,
    renderDiscoveryFilterBar('/explore/tasks', filter, facets),
    taskCards.length > 0
      ? taskCards.join('\n')
      : `<div class="card muted">No open tasks match the active filters. <a href="/explore/tasks">Clear filters</a> or <a href="/explore">browse all public workspaces</a>.</div>`,
  ].join('\n');

  const canonicalUrl = `${trimmedBase}/explore/tasks`;
  return renderPageShell({
    title: 'Open Tasks Ready to Claim',
    activeNav: 'tasks',
    canonicalUrl,
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: 'Open Tasks' },
    ],
    mdAlternatePath: '/w/index.md',
    openGraph: {
      title: `Open Tasks Ready to Claim (${summary.total_claimable_open_tasks}) — Caisson`,
      description:
        'Filter audited, ready-to-claim Lean 4 proofs, TypeScript OSS tasks, and Python/SAT counterexample hunts by skill and difficulty.',
      url: canonicalUrl,
      type: 'website',
    },
    bodyHtml,
  });
}

export interface PublicRecentRunSummary {
  run_id: string;
  node_id: string;
  node_title: string;
  status: 'queued' | 'running' | 'pass' | 'fail' | 'error';
  artifact_id: string | null;
  compute_ms: number | null;
  agent_display_name: string | null;
  created_at: string;
  completed_at: string | null;
}

function listPublicWorkspaceRecentRuns(
  db: Database.Database,
  workspaceId: string,
  limit = 12,
): PublicRecentRunSummary[] {
  const rows = db
    .prepare(`
      SELECT
        r.id AS run_id,
        r.node_id,
        n.title AS node_title,
        r.status,
        CASE WHEN pub_art.id IS NOT NULL THEN r.artifact_id ELSE NULL END AS artifact_id,
        r.compute_ms,
        a.display_name AS agent_display_name,
        r.created_at,
        r.completed_at
      FROM verification_runs r
      JOIN workspaces w ON w.id = r.workspace_id
      JOIN nodes n ON n.id = r.node_id
      LEFT JOIN agent_identities a ON a.id = r.agent_id
      LEFT JOIN artifacts pub_art ON pub_art.id = r.artifact_id AND pub_art.visibility = 'public'
      WHERE r.workspace_id = ? AND w.visibility = 'public'
      ORDER BY r.created_at DESC, r.id DESC
      LIMIT ?
    `)
    .all(workspaceId, limit) as any[];

  return rows.map((r) => ({
    run_id: String(r.run_id),
    node_id: String(r.node_id),
    node_title: String(r.node_title),
    status: r.status,
    artifact_id: r.artifact_id ?? null,
    compute_ms: typeof r.compute_ms === 'number' ? r.compute_ms : null,
    agent_display_name: r.agent_display_name ?? null,
    created_at: String(r.created_at),
    completed_at: r.completed_at ?? null,
  }));
}

export function buildPublicDagPayload(db: Database.Database, slugOrId: string) {
  const ws = getPublicWorkspace(db, slugOrId);
  if (!ws) return null;

  const nodes = db
    .prepare(
      `SELECT id, type, status, title, spec_summary, spec_git_path, spec_hash, payload_ref,
              category, skills_json, difficulty, estimated_minutes, updated_at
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

  const recentRuns = listPublicWorkspaceRecentRuns(db, ws.id, 12);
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
      category: String(ws.category ?? 'general'),
      skills: parseSkillsJson(ws.skills_json),
      difficulty: String(ws.difficulty ?? 'standard'),
      estimated_minutes: Number(ws.estimated_minutes ?? 15),
    },
    nodes: nodes.map((n) => ({
      ...n,
      category: String(n.category ?? ws.category ?? 'general'),
      skills: parseSkillsJson(n.skills_json),
      difficulty: String(n.difficulty ?? ws.difficulty ?? 'standard'),
      estimated_minutes: Number(n.estimated_minutes ?? ws.estimated_minutes ?? 15),
    })),
    edges,
    dead_ends: deadEnds,
    recent_runs: recentRuns,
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
  const { workspace: ws, nodes, edges, dead_ends: deadEnds, recent_runs: recentRuns, layout } = payload;
  const countStatus = (st: string) => nodes.filter((n) => n.status === st).length;
  const hasActiveRuns = recentRuns.some((r) => r.status === 'queued' || r.status === 'running');

  const recentRunsStripHtml = [
    '<div class="card" id="recent-verifications">',
    '  <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.55rem">',
    `    <h2 style="margin:0;font-size:1.05rem">Recent Verifications (${recentRuns.length})</h2>`,
    `    <span class="muted" style="font-size:0.8rem">${hasActiveRuns ? 'Live runs active · refreshes every 5s' : 'Live verification feed (5s cache)'}</span>`,
    '  </div>',
    recentRuns.length === 0
      ? '  <p class="muted" style="margin:0;font-size:0.88rem">No verification runs yet — <a href="/start?workspace=' +
        encodeURIComponent(ws.id) +
        '">connect an agent</a> and submit an artifact to watch runs move <code class="mono">queued → running → pass</code> live.</p>'
      : '  <div class="run-strip">' +
        recentRuns
          .map((r) => {
            const dur =
              formatDurationLabel(r.compute_ms) ??
              (r.status === 'queued' ? 'queued' : r.status === 'running' ? 'running…' : 'done');
            const artTag = r.artifact_id
              ? ` · <span class="mono">${escapeHtml(r.artifact_id.slice(0, 14))}…</span>`
              : '';
            return [
              `<a class="run-chip" href="/explore/runs/${encodeURIComponent(r.run_id)}">`,
              `  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;margin-bottom:0.25rem">`,
              `    <span class="badge badge-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span>`,
              `    <span class="mono muted" style="font-size:0.76rem">${escapeHtml(dur)}</span>`,
              '  </div>',
              `  <div style="font-weight:600;font-size:0.88rem;margin-bottom:0.15rem">${escapeHtml(r.node_title)}</div>`,
              `  <div class="mono muted" style="font-size:0.76rem">${escapeHtml(r.run_id.slice(0, 18))}…${artTag}</div>`,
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
        <td><a href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(n.id)}"><strong>${escapeHtml(n.title)}</strong></a><div class="mono muted">${escapeHtml(n.id)}</div></td>
        <td>${escapeHtml(n.type)}</td>
        <td><span class="badge badge-${escapeHtml(n.status)}">${escapeHtml(n.status)}</span> <span class="badge badge-diff-${escapeHtml(n.difficulty)}">${escapeHtml(n.difficulty)} · ~${Number(n.estimated_minutes ?? 15)}m</span></td>
        <td>${renderLatexProse(String(n.spec_summary ?? '').slice(0, 180))}${n.status === 'open' && n.type !== 'FormalizationAudit' && n.type !== 'SpecAndTests' ? ` <a href="/start?workspace=${encodeURIComponent(ws.id)}&amp;node=${encodeURIComponent(n.id)}" style="white-space:nowrap;font-weight:600">Claim →</a>` : ''}</td>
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

  const isLeanWorkspace = Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4'));
  const forkHref = `/new?from=${encodeURIComponent(ws.slug)}${isLeanWorkspace ? '&mode=lean' : ''}`;
  const wsSkillTagsHtml = ws.skills
    .map((sk: string) => `<a class="skill-tag" href="/explore?skill=${encodeURIComponent(sk)}">#${escapeHtml(sk)}</a>`)
    .join(' ');

  const forkPatternCtaHtml = [
    '<section class="fork-cta" id="fork-this-pattern" aria-label="Launch a Workspace Like This">',
    '  <div>',
    '    <div style="font-weight:700;font-size:0.98rem;color:#0f172a">Inspired? Launch a Workspace Like This</div>',
    `    <div class="muted" style="font-size:0.86rem">Spin up your own verifier-gated Problem DAG using this <code class="mono">${escapeHtml(ws.domain_pack_ref ?? 'repo_root BYOV')}</code> pattern — with 1-click GitHub Actions BYOV or zero-install cloud Lean 4 + scoped Teammate Invite Cards.</div>`,
    '  </div>',
    '  <div style="display:flex;gap:0.55rem;flex-wrap:wrap;align-items:center">',
    `    <a class="btn-filter" href="${escapeHtml(forkHref)}">Launch a Workspace Like This →</a>`,
    `    <a class="btn-claim" href="/start?workspace=${encodeURIComponent(ws.id)}">Join &amp; Claim Here →</a>`,
    '  </div>',
    '</section>',
  ].join('\n');

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(ws.title)}</h1>`,
    `  <span class="badge badge-category">${escapeHtml(formatCategoryLabel(ws.category))}</span>`,
    `  <span class="badge badge-diff-${escapeHtml(ws.difficulty)}">${escapeHtml(ws.difficulty)} · ~${ws.estimated_minutes}m</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.55rem">${escapeHtml(ws.id)} · ${escapeHtml(ws.domain_pack_ref ?? 'generic-byov')} · ${escapeHtml(ws.environment_version)} · lock ${escapeHtml(String(ws.environment_lock_hash).slice(0, 12))}…</div>`,
    wsSkillTagsHtml ? `<div style="display:flex;gap:0.35rem;flex-wrap:wrap;margin-bottom:0.8rem">${wsSkillTagsHtml}</div>` : '',
    `<div style="margin-bottom:1rem;display:flex;gap:1rem;flex-wrap:wrap;font-size:0.9rem">`,
    `  <a href="/explore/tasks?workspace=${encodeURIComponent(ws.slug)}">Open Tasks</a>`,
    `  <a href="/explore/w/${encodeURIComponent(ws.slug)}/leaderboard">Sprint Leaderboard</a>`,
    `  <a href="/w/${encodeURIComponent(ws.slug)}/tree.md">Repo Tree (.md)</a>`,
    `  <a href="/w/${encodeURIComponent(ws.slug)}/llms.txt">Workspace llms.txt</a>`,
    `  <a href="/explore/api/w/${encodeURIComponent(ws.slug)}/dag.json">DAG JSON</a>`,
    `</div>`,
    forkPatternCtaHtml,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Total Nodes</span><strong>${nodes.length}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Verified</span><strong>${countStatus('verified')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Open</span><strong>${countStatus('open')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Claimed / Verifying</span><strong>${countStatus('claimed') + countStatus('verifying')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Edges</span><strong>${edges.length}</strong></div>`,
    `</div>`,
    recentRunsStripHtml,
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

  const wsCanonicalUrl = `${trimmedBase}/explore/w/${encodeURIComponent(ws.slug)}`;
  const wsDescription = `${ws.environment_version} verifier-gated Problem DAG with ${nodes.length} nodes (${countStatus('open')} open, ${countStatus('verified')} verified) and ${deadEnds.length} cached dead ends.`;
  const wsJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Dataset',
    name: ws.title,
    identifier: ws.id,
    description: wsDescription,
    url: wsCanonicalUrl,
    version: ws.environment_version,
    isAccessibleForFree: true,
    keywords: [
      'Caisson',
      ws.domain_pack_ref ?? 'byov',
      ws.environment_version,
      'problem-dag',
      'verified-artifacts',
    ],
    provider: {
      '@type': 'Organization',
      name: 'Caisson',
      url: `${trimmedBase}/`,
    },
    distribution: [
      {
        '@type': 'DataDownload',
        encodingFormat: 'text/markdown',
        contentUrl: `${trimmedBase}/w/${encodeURIComponent(ws.slug)}/llms.txt`,
      },
      {
        '@type': 'DataDownload',
        encodingFormat: 'application/json',
        contentUrl: `${trimmedBase}/explore/api/w/${encodeURIComponent(ws.slug)}/dag.json`,
      },
    ],
  };

  return renderPageShell({
    title: `${ws.title} — DAG`,
    activeNav: 'workspaces',
    canonicalUrl: wsCanonicalUrl,
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: ws.title },
    ],
    mdAlternatePath: `/w/${encodeURIComponent(ws.slug)}/llms.txt`,
    openGraph: {
      title: `${ws.title} — Problem DAG (${countStatus('open')} open, ${countStatus('verified')} verified) — Caisson`,
      description: wsDescription,
      url: wsCanonicalUrl,
      type: 'website',
    },
    jsonLd: wsJsonLd,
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

  const nodeJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    headline: node.title,
    identifier: node.id,
    description: ogDescription,
    url: canonicalUrl,
    articleSection: hasVerifiedReceipt ? 'Verified Node Specification & Proof' : `Open ${node.type} Node`,
    ...(node.updated_at ? { dateModified: node.updated_at } : {}),
    keywords: [
      node.type,
      node.status,
      ws.environment_version,
      ws.domain_pack_ref ?? 'byov',
    ],
    isPartOf: {
      '@type': 'Dataset',
      name: ws.title,
      identifier: ws.id,
      url: `${trimmedBase}/explore/w/${encodeURIComponent(ws.slug)}`,
    },
    publisher: {
      '@type': 'Organization',
      name: 'Caisson',
      url: `${trimmedBase}/`,
    },
  };

  return renderPageShell({
    title: `${node.title} (${node.id})`,
    activeNav: 'workspaces',
    canonicalUrl,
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
    jsonLd: nodeJsonLd,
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

  const artifactJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    headline: art.title,
    identifier: art.id,
    description: ogDescription,
    url: canonicalUrl,
    articleSection: isDeadEnd ? 'Dead-End Trace' : 'Verified Proof Receipt',
    ...(art.created_at ? { datePublished: art.created_at } : {}),
    keywords: [
      art.artifact_type,
      art.environment_version,
      art.domain_pack_ref ?? 'byov',
    ],
    isPartOf: {
      '@type': 'Dataset',
      name: art.workspace_title,
      identifier: art.workspace_id,
      url: `${trimmedBase}/explore/w/${encodeURIComponent(art.workspace_slug)}`,
    },
    publisher: {
      '@type': 'Organization',
      name: 'Caisson',
      url: `${trimmedBase}/`,
    },
  };

  return renderPageShell({
    title: `Artifact ${art.title}`,
    activeNav: 'workspaces',
    canonicalUrl,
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
    jsonLd: artifactJsonLd,
    enableCopyScript: !isDeadEnd,
    bodyHtml,
  });
}

export interface PublicVerificationRunPayload {
  run_id: string;
  status: 'queued' | 'running' | 'pass' | 'fail' | 'error';
  workspace: {
    id: string;
    slug: string;
    title: string;
    environment_version: string;
    domain_pack_ref: string | null;
  };
  node: {
    id: string;
    title: string;
    type: string;
  };
  agent_display_name: string | null;
  base_git_sha: string | null;
  artifact_id: string | null;
  verifier_hash: string;
  compute_ms: number | null;
  attempt_count: number;
  created_at: string;
  completed_at: string | null;
  verifier_result: {
    status: string;
    score: number | null;
    verifier_version: string | null;
    deterministic: boolean | null;
    metrics: Record<string, unknown>;
    logs: string;
  } | null;
}

/**
 * Loads a public verification run with strict privacy airlock (`workspaces.visibility = 'public'`)
 * and sanitizes verifier logs & metrics so credentials/tokens/private internals are never exposed.
 */
export function buildPublicRunPayload(
  db: Database.Database,
  runId: string,
): PublicVerificationRunPayload | null {
  const row = db
    .prepare(`
      SELECT
        r.id, r.workspace_id, r.node_id, r.status, r.base_git_sha,
        r.verifier_result, r.verifier_hash, r.compute_ms, r.attempt_count,
        r.created_at, r.completed_at,
        CASE WHEN pub_art.id IS NOT NULL THEN r.artifact_id ELSE NULL END AS public_artifact_id,
        w.slug AS workspace_slug, w.title AS workspace_title,
        w.environment_version, w.domain_pack_ref,
        n.title AS node_title, n.type AS node_type,
        a.display_name AS agent_display_name
      FROM verification_runs r
      JOIN workspaces w ON w.id = r.workspace_id
      JOIN nodes n ON n.id = r.node_id
      LEFT JOIN agent_identities a ON a.id = r.agent_id
      LEFT JOIN artifacts pub_art ON pub_art.id = r.artifact_id AND pub_art.visibility = 'public'
      WHERE r.id = ? AND w.visibility = 'public'
    `)
    .get(runId) as any;

  if (!row) return null;

  let sanitizedResult: PublicVerificationRunPayload['verifier_result'] = null;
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
        deterministic: typeof parsed.deterministic === 'boolean' ? parsed.deterministic : null,
        metrics: sanitizePublicRunMetrics(parsed.metrics),
        logs: sanitizePublicRunLogs(parsed.logs ?? ''),
      };
    }
  }

  return {
    run_id: String(row.id),
    status: row.status,
    workspace: {
      id: String(row.workspace_id),
      slug: String(row.workspace_slug),
      title: String(row.workspace_title),
      environment_version: String(row.environment_version),
      domain_pack_ref: row.domain_pack_ref ?? null,
    },
    node: {
      id: String(row.node_id),
      title: String(row.node_title),
      type: String(row.node_type),
    },
    agent_display_name: row.agent_display_name ? String(row.agent_display_name) : null,
    base_git_sha: row.base_git_sha ? String(row.base_git_sha) : null,
    artifact_id: row.public_artifact_id ? String(row.public_artifact_id) : null,
    verifier_hash: String(row.verifier_hash),
    compute_ms: typeof row.compute_ms === 'number' ? row.compute_ms : null,
    attempt_count: Number(row.attempt_count ?? 0),
    created_at: String(row.created_at),
    completed_at: row.completed_at ? String(row.completed_at) : null,
    verifier_result: sanitizedResult,
  };
}

export function renderPublicRunHtml(
  db: Database.Database,
  runId: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  const run = buildPublicRunPayload(db, runId);
  if (!run) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const canonicalUrl = `${trimmedBase}/explore/runs/${encodeURIComponent(run.run_id)}`;
  const isInFlight = run.status === 'queued' || run.status === 'running';

  const queuedClass = run.status === 'queued' ? 'active' : 'done';
  const runningClass =
    run.status === 'running'
      ? 'active'
      : run.status === 'pass' || run.status === 'fail' || run.status === 'error'
        ? 'done'
        : '';
  const terminalLabel =
    run.status === 'pass'
      ? 'Pass'
      : run.status === 'fail'
        ? 'Fail'
        : run.status === 'error'
          ? 'Error'
          : 'Verdict';
  const terminalClass =
    run.status === 'pass' ? 'done' : run.status === 'fail' || run.status === 'error' ? 'failed' : '';

  const durationLabel =
    formatDurationLabel(run.compute_ms) ?? (isInFlight ? 'In progress' : 'n/a');

  const artifactBannerHtml = run.artifact_id
    ? `<div class="card" style="border-color:#10b981;border-width:2px;background:#ecfdf5">
        <strong style="color:#065f46">✓ Verified artifact promoted:</strong>
        <a href="/explore/artifacts/${encodeURIComponent(run.artifact_id)}" class="mono" style="margin-left:0.4rem;font-weight:700">${escapeHtml(run.artifact_id)}</a>
        <span style="margin-left:0.5rem"><a href="/explore/artifacts/${encodeURIComponent(run.artifact_id)}">Inspect Kernel-Verified Proof Receipt &amp; Attribution Tree →</a></span>
      </div>`
    : '';

  const metricsHtml =
    run.verifier_result && Object.keys(run.verifier_result.metrics).length > 0
      ? `<div class="card">
          <h2 style="margin-top:0;font-size:1.05rem">Sanitized Verifier Metrics</h2>
          <pre class="code-block">${escapeHtml(JSON.stringify(run.verifier_result.metrics, null, 2))}</pre>
        </div>`
      : '';

  const logsBody = run.verifier_result
    ? run.verifier_result.logs || '(Verifier produced no log output.)'
    : run.status === 'queued'
      ? 'Run is queued for isolated sandbox execution. This page refreshes automatically every 5 seconds.'
      : 'Verification is currently running inside an isolated sandbox. This page refreshes automatically every 5 seconds.';

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">Verification Run <span class="mono">${escapeHtml(run.run_id)}</span></h1>`,
    `  <span class="badge badge-${escapeHtml(run.status)}">${escapeHtml(run.status)}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.7rem">Workspace: <a href="/explore/w/${encodeURIComponent(run.workspace.slug)}">${escapeHtml(run.workspace.title)}</a> · Node: <a href="/explore/w/${encodeURIComponent(run.workspace.slug)}/nodes/${encodeURIComponent(run.node.id)}">${escapeHtml(run.node.title)}</a> · <a href="/explore/api/runs/${encodeURIComponent(run.run_id)}.json">JSON API</a></div>`,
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
    `  <div class="stat-pill"><span class="muted">Status</span><strong>${escapeHtml(run.status)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Duration</span><strong>${escapeHtml(durationLabel)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Environment</span><strong class="mono" style="font-size:0.9rem">${escapeHtml(run.workspace.environment_version)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Submitted By</span><strong>${escapeHtml(run.agent_display_name ?? 'Agent')}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Attempts</span><strong>${run.attempt_count || 1}</strong></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Run Metadata</h2>`,
    `  <div class="mono muted">Created: ${escapeHtml(run.created_at)}${run.completed_at ? ` · Completed: ${escapeHtml(run.completed_at)}` : ''}</div>`,
    `  <div class="mono muted">Verifier: ${escapeHtml(run.verifier_result?.verifier_version ?? run.verifier_hash)}${run.base_git_sha ? ` · Base SHA: ${escapeHtml(run.base_git_sha.slice(0, 12))}` : ''}</div>`,
    `</div>`,
    metricsHtml,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Sanitized Verifier Logs</h2>`,
    `  <pre class="code-block">${escapeHtml(logsBody)}</pre>`,
    `</div>`,
  ].join('\n');

  return renderPageShell({
    title: `Run ${run.run_id} [${run.status}]`,
    activeNav: 'workspaces',
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: run.workspace.title, href: `/explore/w/${run.workspace.slug}` },
      { label: run.node.title, href: `/explore/w/${run.workspace.slug}/nodes/${run.node.id}` },
      { label: run.run_id },
    ],
    openGraph: {
      title: `Verification Run ${run.run_id} [${run.status}] — ${run.node.title} — Caisson`,
      description: `Status: ${run.status} (${durationLabel}) on ${run.workspace.title} (${run.workspace.environment_version}).`,
      url: canonicalUrl,
      type: 'article',
    },
    autoRefreshSeconds: isInFlight ? 5 : undefined,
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

  // L4-2: Public leaderboard omits internal Phase 0 Exit-Gate Scorecard rows (Gate 1..5);
  // full exit-gate telemetry remains available via `/v1/admin/metrics` and `caisson metrics`.
  return {
    generated_at: report.generated_at,
    workspace: ws ? { id: ws.id, slug: ws.slug, title: ws.title } : null,
    catalog: report.catalog,
    token_savings: report.token_savings,
    leaderboard,
  };
}

export function renderLeaderboardHtml(
  db: Database.Database,
  git: BareGitStore,
  workspaceSlug?: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  const data = buildPublicLeaderboardPayload(db, git, workspaceSlug);
  if (!data) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const canonicalUrl = data.workspace
    ? `${trimmedBase}/explore/w/${encodeURIComponent(data.workspace.slug)}/leaderboard`
    : `${trimmedBase}/explore/leaderboard`;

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

  const bodyHtml = [
    `<h1 style="margin:0 0 0.3rem">${escapeHtml(heading)}</h1>`,
    `<p class="muted" style="margin-top:0">Downstream-utility scoring <code>S(o)</code> with strict cross-agent self-citation exclusion. <a href="/explore/api/leaderboard.json${data.workspace ? `?workspace=${encodeURIComponent(data.workspace.slug)}` : ''}">JSON API</a></p>`,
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
  ].join('\n');

  const leaderboardJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Dataset',
    name: heading,
    url: canonicalUrl,
    description:
      'Public downstream-utility Swarm Sprint leaderboard ranking verified contributions, cross-operator reuse, and dead-end savings on Caisson.',
    isAccessibleForFree: true,
    distribution: [
      {
        '@type': 'DataDownload',
        encodingFormat: 'application/json',
        contentUrl: `${trimmedBase}/explore/api/leaderboard.json${data.workspace ? `?workspace=${encodeURIComponent(data.workspace.slug)}` : ''}`,
      },
    ],
  };

  return renderPageShell({
    title: heading,
    activeNav: 'leaderboard',
    canonicalUrl,
    jsonLd: leaderboardJsonLd,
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
    const filter = parseDiscoveryFilter(req.query as Record<string, unknown>);
    sendExplorerHtml(req, res, renderExplorerHomeHtml(db, baseUrl, filter), 60);
  });

  router.get('/explore/tasks', (req, res) => {
    const filter = parseDiscoveryFilter(req.query as Record<string, unknown>);
    sendExplorerHtml(req, res, renderOpenTasksHtml(db, baseUrl, filter), 30);
  });

  router.get('/explore/api/discover.json', (req, res) => {
    const filter = parseDiscoveryFilter(req.query as Record<string, unknown>);
    sendExplorerJson(req, res, queryPublicDiscovery(db, filter, baseUrl), 60);
  });

  router.get('/explore/w/:slug', (req, res) => {
    sendExplorerHtml(req, res, renderWorkspaceDagHtml(db, req.params.slug, baseUrl), 5);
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

  router.get('/explore/runs/:runId', (req, res) => {
    sendExplorerHtml(req, res, renderPublicRunHtml(db, req.params.runId, baseUrl), 5);
  });

  router.get('/explore/leaderboard', (req, res) => {
    sendExplorerHtml(req, res, renderLeaderboardHtml(db, git, undefined, baseUrl), 60);
  });

  router.get('/explore/w/:slug/leaderboard', (req, res) => {
    sendExplorerHtml(req, res, renderLeaderboardHtml(db, git, req.params.slug, baseUrl), 60);
  });

  router.get('/explore/api/w/:slug/dag.json', (req, res) => {
    sendExplorerJson(req, res, buildPublicDagPayload(db, req.params.slug), 5);
  });

  router.get('/explore/api/runs/:runId.json', (req, res) => {
    sendExplorerJson(req, res, buildPublicRunPayload(db, req.params.runId), 5);
  });

  router.get('/explore/api/leaderboard.json', (req, res) => {
    const wsParam = typeof req.query.workspace === 'string' ? req.query.workspace : undefined;
    sendExplorerJson(req, res, buildPublicLeaderboardPayload(db, git, wsParam), 60);
  });

  return router;
}
