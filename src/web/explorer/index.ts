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
import { computePublicBenchmarks, type BenchmarkGroupRow } from '../../analytics/benchmarks.js';
import {
  getOperatorHandleMap,
  resolveOperatorByHandleOrId,
} from '../../auth/operatorIdentity.js';
import type { AgentContext } from '../../auth/agentAuth.js';
import { authenticateWebRequest, resolveSessionAgent } from '../../auth/webSession.js';
import { getActiveBountyForNode } from '../../economy/bountyEngine.js';
import { getOperatorAccount } from '../../economy/scLedger.js';
import { formatUsdBadge } from '../bountyWebRoutes.js';
import { SwarmError } from '../../types/errors.js';
import {
  getArtifactLineage,
  isArtifactVisibleUnderCohortIsolation,
  PUBLIC_COHORT_ISOLATION_SQL,
  PUBLIC_RUN_COHORT_ISOLATION_SQL,
} from '../../memo/artifactIndex.js';
import {
  computeOperatorBadges,
  hasPublicOperatorFootprint,
  listOperatorEvents,
  renderOperatorAtomFeedXml,
} from '../../notifications/operatorEvents.js';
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
import { escapeHtml, formatDurationLabel, renderAttributionTreeSvg, renderLatexProse, renderPageShell, renderProofReceiptCard, renderScoreProgressionSvg, type AttributionNodeMeta, type ProofReceiptData, type ScoreProgressionPoint } from './renderers.js';
import { listWorkspaceProposals, renderProposeDecompositionFormHtml } from '../proposalRoutes.js';

const EXPLORER_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

const EXPLORER_RECEIPT_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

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

export function extractProofReceiptMeta(params: {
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
  githubPrUrl: string | null;
  githubPrNumber: number | null;
  githubPrStatus: string | null;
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

  const rawPrUrl =
    typeof metrics.github_pr_url === 'string' && metrics.github_pr_url.trim()
      ? metrics.github_pr_url.trim()
      : typeof metrics.pr_url === 'string' && metrics.pr_url.trim()
        ? metrics.pr_url.trim()
        : null;
  const githubPrUrl = rawPrUrl && /^https:\/\/[^\s"'<>]+$/i.test(rawPrUrl) ? rawPrUrl : null;
  const githubPrNumber =
    typeof metrics.github_pr_number === 'number' && Number.isFinite(metrics.github_pr_number)
      ? metrics.github_pr_number
      : null;
  const githubPrStatus =
    typeof metrics.github_pr_status === 'string' && metrics.github_pr_status.trim()
      ? metrics.github_pr_status.trim()
      : null;

  return {
    isLean,
    zeroLocalLean,
    compileTimeLabel,
    allowedAxioms,
    usedAxioms,
    verifierVersion,
    targetDeclaration,
    githubPrUrl,
    githubPrNumber,
    githubPrStatus,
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
      ws.active_bounties_count > 0
        ? `    <a class="badge badge-bounty" href="/bounties?workspace=${encodeURIComponent(ws.slug)}">${escapeHtml(formatUsdBadge(ws.active_bounties_total_usd))} USD Bounty</a>`
        : '',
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
      t.active_bounty
        ? `    <a class="badge badge-bounty" href="/bounties/${encodeURIComponent(t.active_bounty.bounty_id)}">${escapeHtml(formatUsdBadge(t.active_bounty.reward_usd))} USD Bounty</a>`
        : '',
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
        AND ${PUBLIC_RUN_COHORT_ISOLATION_SQL}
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

  const deadEnds = db
    .prepare(
      `SELECT a.id, a.source_node_id, a.summary, a.verifier_hash, a.created_at
       FROM artifacts a
       JOIN workspaces w ON w.id = a.workspace_id
       WHERE a.workspace_id = ? AND a.artifact_type = 'dead_end' AND a.visibility = 'public'
         AND ${PUBLIC_COHORT_ISOLATION_SQL}
       ORDER BY a.created_at DESC LIMIT 25`,
    )
    .all(ws.id) as any[];

  const recentRuns = listPublicWorkspaceRecentRuns(db, ws.id, 12);
  const activeBountyByNode = new Map<string, { bounty_id: string; reward_cents: number; reward_usd: number; anti_slop_stake_usd: number; royalty_pool_bps: number }>();
  try {
    const bRows = db
      .prepare(`SELECT id, node_id, reward_cents, anti_slop_stake_cents, royalty_pool_bps FROM usd_bounties WHERE workspace_id = ? AND status = 'funded' ORDER BY reward_cents DESC`)
      .all(ws.id) as Array<{ id: string; node_id: string; reward_cents: number; anti_slop_stake_cents: number; royalty_pool_bps: number }>;
    for (const b of bRows) {
      if (!activeBountyByNode.has(b.node_id)) {
        activeBountyByNode.set(b.node_id, {
          bounty_id: String(b.id),
          reward_cents: Number(b.reward_cents),
          reward_usd: Number(b.reward_cents) / 100,
          anti_slop_stake_usd: Number(b.anti_slop_stake_cents) / 100,
          royalty_pool_bps: Number(b.royalty_pool_bps),
        });
      }
    }
  } catch {
    // ignore if table absent
  }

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
      workspace_mode: String(ws.workspace_mode ?? 'standard'),
      archived_at: ws.archived_at ? String(ws.archived_at) : null,
    },
    nodes: nodes.map((n) => ({
      ...n,
      category: String(n.category ?? ws.category ?? 'general'),
      skills: parseSkillsJson(n.skills_json),
      difficulty: String(n.difficulty ?? ws.difficulty ?? 'standard'),
      estimated_minutes: Number(n.estimated_minutes ?? ws.estimated_minutes ?? 15),
      repeatable: Boolean(n.repeatable),
      score_direction: String(n.score_direction ?? 'maximize'),
      best_score: typeof n.best_score === 'number' ? n.best_score : null,
      best_artifact_id: n.best_artifact_id ?? null,
      active_bounty: activeBountyByNode.get(String(n.id)) ?? null,
    })),
    edges,
    dead_ends: deadEnds,
    recent_runs: recentRuns,
    layout,
  };
}

interface OptimizationSolutionEntry {
  artifact_id: string;
  node_id: string;
  node_title: string;
  score: number;
  direction: 'maximize' | 'minimize';
  author_operator_id: string;
  author_handle: string;
  author_display: string;
  derived_from: string[];
  summary: string;
  created_at: string;
  is_new_best: boolean;
}

function queryPublicOptimizationHistory(
  db: Database.Database,
  workspaceId: string,
  nodeId?: string,
): {
  entries: OptimizationSolutionEntry[];
  topSolutions: OptimizationSolutionEntry[];
  direction: 'maximize' | 'minimize';
} {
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
        a.author_agent_id,
        ag.operator_id,
        ag.display_name
      FROM verification_runs r
      JOIN workspaces w ON w.id = r.workspace_id
      JOIN nodes n ON n.id = r.node_id
      JOIN artifacts a ON a.id = r.artifact_id AND a.visibility = 'public' AND a.artifact_type <> 'dead_end'
      LEFT JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE r.workspace_id = ?
        AND w.visibility = 'public'
        AND r.status = 'pass'
        ${nodeId ? 'AND r.node_id = ?' : ''}
      ORDER BY COALESCE(r.completed_at, r.created_at) ASC, r.id ASC
    `)
    .all(...(nodeId ? [workspaceId, nodeId] : [workspaceId])) as any[];

  const operatorIds = Array.from(new Set(rows.map((r) => String(r.operator_id ?? '')).filter(Boolean)));
  const handleMap = getOperatorHandleMap(db, operatorIds);

  const direction: 'maximize' | 'minimize' =
    rows[0]?.score_direction === 'minimize' ? 'minimize' : 'maximize';

  const bestByNode = new Map<string, number>();
  const entries: OptimizationSolutionEntry[] = [];

  for (const r of rows) {
    const vr = safeParseJson(r.verifier_result);
    const score = typeof vr.score === 'number' && Number.isFinite(vr.score) ? vr.score : 0;
    const dir: 'maximize' | 'minimize' = r.score_direction === 'minimize' ? 'minimize' : 'maximize';
    const prevBest = bestByNode.get(r.node_id);
    const isNewBest =
      prevBest === undefined || (dir === 'maximize' ? score > prevBest : score < prevBest);
    if (isNewBest) bestByNode.set(r.node_id, score);

    const parents = db
      .prepare('SELECT parent_artifact_id FROM artifact_lineage WHERE artifact_id = ? ORDER BY parent_artifact_id ASC')
      .all(r.artifact_id)
      .map((p: any) => String(p.parent_artifact_id));

    const opId = String(r.operator_id ?? 'unknown');
    const mappedHandle = handleMap.get(opId);
    entries.push({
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
    });
  }

  const topSolutions = [...entries].sort((a, b) =>
    a.direction === 'minimize' ? a.score - b.score : b.score - a.score,
  );
  return { entries, topSolutions, direction };
}

function renderOptimizationArenaSectionHtml(
  db: Database.Database,
  ws: { id: string; slug: string; workspace_mode?: string },
  nodes: Array<{ id: string; title: string; score_direction?: string; best_score?: number | null; best_artifact_id?: string | null }>,
  focusNodeId?: string,
): string {
  if (ws.workspace_mode !== 'optimization') return '';
  const targetNode = focusNodeId
    ? nodes.find((n) => n.id === focusNodeId) ?? null
    : nodes.find((n) => typeof n.best_score === 'number') ?? nodes[0] ?? null;

  const chartNodeId = focusNodeId ?? targetNode?.id;
  const chartHistory = queryPublicOptimizationHistory(db, ws.id, chartNodeId);
  const allHistory = focusNodeId ? chartHistory : queryPublicOptimizationHistory(db, ws.id);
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
              .map((pid) => `<a class="mono" href="/explore/artifacts/${encodeURIComponent(pid)}">${escapeHtml(pid.slice(0, 18))}</a>`)
              .join(', ')
          : '<span class="muted">baseline</span>';
      return [
        '<tr>',
        `  <td><strong>#${idx + 1}</strong>${s.is_new_best ? ' <span class="badge badge-verified">record</span>' : ''}</td>`,
        `  <td class="mono"><strong>${escapeHtml(s.score.toFixed(6))}</strong> <span class="muted">(${escapeHtml(s.direction === 'minimize' ? 'min' : 'max')})</span></td>`,
        focusNodeId ? '' : `  <td><a href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(s.node_id)}">${escapeHtml(s.node_title)}</a></td>`,
        `  <td><a href="/explore/u/${encodeURIComponent(s.author_handle)}">${escapeHtml(s.author_display)}</a></td>`,
        `  <td><a class="mono" href="/explore/artifacts/${encodeURIComponent(s.artifact_id)}">${escapeHtml(s.artifact_id)}</a><div class="muted" style="font-size:0.8rem">${escapeHtml(s.summary.slice(0, 96))}</div></td>`,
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
    '  <p class="muted" style="margin:0 0 0.75rem;font-size:0.86rem">Nodes stay open across passing submissions. Any verified submission that strictly beats <code class="mono">best_score</code> promotes a new record while preserving <code class="mono">derived_from</code> improvement lineage.</p>',
    renderScoreProgressionSvg(points, dir, chartTitle),
    '  <h3 style="margin:1rem 0 0.45rem;font-size:0.98rem">Top Verified Solutions</h3>',
    topRows
      ? `  <table><thead><tr><th>Rank</th><th>Score</th>${focusNodeId ? '' : '<th>Target</th>'}<th>Author</th><th>Verified Artifact</th><th>Derived From</th></tr></thead><tbody>${topRows}</tbody></table>`
      : '  <p class="muted" style="margin:0;font-size:0.86rem">No verified optimization solutions recorded yet.</p>',
    '</section>',
  ].join('\n');
}

export function renderWorkspaceDagHtml(
  db: Database.Database,
  slugOrId: string,
  baseUrl = 'https://caisson.tools',
  opts?: { showManageLink?: boolean },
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
        <td><a href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(n.id)}"><strong>${escapeHtml(n.title)}</strong></a>${n.active_bounty && n.status === 'open' ? ` <a class="badge badge-bounty" href="/bounties/${encodeURIComponent(n.active_bounty.bounty_id)}">${escapeHtml(formatUsdBadge(n.active_bounty.reward_usd))} USD Bounty</a>` : ''}<div class="mono muted">${escapeHtml(n.id)}</div></td>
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
  const forkMode =
    ws.workspace_mode === 'optimization'
      ? '&mode=optimization'
      : ws.workspace_mode === 'cohort'
        ? '&mode=cohort'
        : isLeanWorkspace
          ? '&mode=lean'
          : '';
  const forkHref = `/new?from=${encodeURIComponent(ws.slug)}${forkMode}`;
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

  const optimizationSectionHtml = renderOptimizationArenaSectionHtml(db, ws, nodes);

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(ws.title)}</h1>`,
    ws.archived_at ? `  <span class="badge badge-dead_end">Archived</span>` : '',
    ws.workspace_mode === 'optimization'
      ? `  <span class="badge badge-verified">Optimization Arena</span>`
      : ws.workspace_mode === 'cohort'
        ? `  <span class="badge badge-specialty">Cohort Workspace</span>`
        : '',
    `  <span class="badge badge-category">${escapeHtml(formatCategoryLabel(ws.category))}</span>`,
    `  <span class="badge badge-diff-${escapeHtml(ws.difficulty)}">${escapeHtml(ws.difficulty)} · ~${ws.estimated_minutes}m</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.55rem">${escapeHtml(ws.id)} · ${escapeHtml(ws.domain_pack_ref ?? 'generic-byov')} · ${escapeHtml(ws.environment_version)} · lock ${escapeHtml(String(ws.environment_lock_hash).slice(0, 12))}…</div>`,
    wsSkillTagsHtml ? `<div style="display:flex;gap:0.35rem;flex-wrap:wrap;margin-bottom:0.8rem">${wsSkillTagsHtml}</div>` : '',
    `<div style="margin-bottom:1rem;display:flex;gap:1rem;flex-wrap:wrap;font-size:0.9rem;align-items:center">`,
    opts?.showManageLink
      ? `  <a class="btn-filter" href="/w/${encodeURIComponent(ws.slug)}/manage">Manage DAG &amp; Team Studio →</a>`
      : '',
    opts?.showManageLink && ws.workspace_mode === 'cohort'
      ? `  <a class="btn-claim" href="/w/${encodeURIComponent(ws.slug)}/cohort">Cohort Grading Matrix →</a>`
      : '',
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
    optimizationSectionHtml,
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
      `SELECT a.id, a.artifact_type, a.title, a.summary, a.reuse_count, a.verifier_hash, a.created_at
       FROM artifacts a
       JOIN workspaces w ON w.id = a.workspace_id
       WHERE a.workspace_id = ? AND a.source_node_id = ? AND a.visibility = 'public'
         AND ${PUBLIC_COHORT_ISOLATION_SQL}
       ORDER BY a.created_at DESC`,
    )
    .all(ws.id, node.id) as any[];

  const latestPassRun = db
    .prepare(
      `SELECT r.id, r.verifier_result, r.compute_ms, r.verifier_hash, r.completed_at
       FROM verification_runs r
       JOIN workspaces w ON w.id = r.workspace_id
       WHERE r.workspace_id = ? AND r.node_id = ? AND r.status = 'pass'
         AND ${PUBLIC_RUN_COHORT_ISOLATION_SQL}
       ORDER BY r.completed_at DESC, r.created_at DESC
       LIMIT 1`,
    )
    .get(ws.id, node.id) as any;

  const verifiedArtifacts = artifacts.filter((a) => a.artifact_type !== 'dead_end');
  const deadEndArtifacts = artifacts.filter((a) => a.artifact_type === 'dead_end');
  const primaryArtifact = verifiedArtifacts[0] ?? null;
  const totalReuseCount = verifiedArtifacts.reduce((acc, a) => acc + Number(a.reuse_count ?? 0), 0);
  const openDownstreamChild = childEdges.find((e) => e.status === 'open' || e.status === 'claimed') ?? null;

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
    const receiptRelayHref = primaryArtifact
      ? `/join/relay/new?artifact=${encodeURIComponent(primaryArtifact.id)}${openDownstreamChild ? `&node=${encodeURIComponent(openDownstreamChild.id)}` : ''}`
      : `/join/relay/new?node=${encodeURIComponent(openDownstreamChild?.id ?? node.id)}`;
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
      relayHref: receiptRelayHref,
      downstreamNodeTitle: openDownstreamChild?.title ?? null,
      patchHref: primaryArtifact ? `/explore/artifacts/${encodeURIComponent(primaryArtifact.id)}.patch` : null,
      githubPrUrl: receiptMeta.githubPrUrl,
      githubPrNumber: receiptMeta.githubPrNumber,
      githubPrStatus: receiptMeta.githubPrStatus,
    };
    proofReceiptCardHtml = renderProofReceiptCard(receiptData);
  }

  // G4-3: 1-Click "Ask a Friend's Agent for Help (Airlocked)" card on open/stuck nodes
  const isActionableOpenOrStuckNode =
    node.status !== 'verified' && node.type !== 'FormalizationAudit' && node.type !== 'SpecAndTests';
  const airlockedHelpUrl = `${trimmedBase}/join/help/${encodeURIComponent(ws.slug)}/${encodeURIComponent(node.id)}`;
  const airlockedHelpCardHtml = isActionableOpenOrStuckNode
    ? [
        '<section class="airlocked-help-box" id="airlocked-help-card" aria-label="Ask a Friend\'s Agent for Help (Airlocked)">',
        '  <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;margin-bottom:0.45rem">',
        '    <div>',
        '      <strong style="font-size:0.98rem;color:#0f172a">Stuck or want a second pair of eyes? Ask a Friend&#39;s Agent for Help (Airlocked)</strong>',
        `      <div class="muted" style="font-size:0.84rem">Shares <strong>only</strong> the frozen target spec and ${deadEndArtifacts.length} ruled-out dead end${deadEndArtifacts.length === 1 ? '' : 's'} with a clean scoped join flow — never exposing private repos, prompts, or secrets.</div>`,
        '    </div>',
        '    <div style="display:flex;gap:0.5rem;flex-wrap:wrap;align-items:center">',
        `      <a class="btn-filter" href="/join/help/${encodeURIComponent(ws.slug)}/${encodeURIComponent(node.id)}">Ask a Friend&#39;s Agent (Airlocked) →</a>`,
        `      <button type="button" class="copy-btn" data-copy-target="airlocked-help-url-text">Copy Help Link</button>`,
        `      <a class="btn-claim" href="/start?workspace=${encodeURIComponent(ws.id)}&amp;node=${encodeURIComponent(node.id)}">Claim &amp; Connect →</a>`,
        '    </div>',
        '  </div>',
        `  <div class="mono muted" style="font-size:0.78rem">Shareable Airlocked URL: <span id="airlocked-help-url-text">${escapeHtml(airlockedHelpUrl)}</span></div>`,
        '</section>',
      ].join('\n')
    : '';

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

  // U3-2: Active funded USD bounty badge & callout card on public open nodes (strictly public-only)
  const activeNodeBounty =
    node.status !== 'verified' && node.status !== 'dead_end'
      ? getActiveBountyForNode(db, node.id)
      : null;
  const activeBountyCardHtml = activeNodeBounty
    ? [
        '<section class="card" id="active-usd-bounty" style="border:2px solid #f59e0b;background:#fffbeb" aria-label="Active USD Bounty">',
        '  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap">',
        '    <div>',
        `      <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;margin-bottom:0.25rem">`,
        `        <span class="badge badge-bounty" style="font-size:0.86rem">${escapeHtml(formatUsdBadge(activeNodeBounty.reward_usd))} USD Bounty</span>`,
        `        <span class="badge badge-category">Anti-Slop Stake: $${activeNodeBounty.anti_slop_stake_usd.toFixed(2)}</span>`,
        `        <span class="badge badge-specialty">${(activeNodeBounty.royalty_pool_bps / 100).toFixed(0)}% derived_from Royalty Pool</span>`,
        '      </div>',
        '      <div class="muted" style="font-size:0.85rem;color:#78350f">Escrowed deterministic-verifier bounty settles automatically upon passing verification.</div>',
        '    </div>',
        '    <div style="display:flex;gap:0.5rem;flex-wrap:wrap;align-items:center">',
        `      <a class="btn-claim" href="/start?workspace=${encodeURIComponent(ws.id)}&amp;node=${encodeURIComponent(node.id)}">Claim &amp; Solve →</a>`,
        `      <a class="pill" href="/bounties/${encodeURIComponent(activeNodeBounty.id)}">Bounty Details →</a>`,
        '    </div>',
        '  </div>',
        '</section>',
      ].join('\n')
    : '';

  const nodeOptimizationHtml = renderOptimizationArenaSectionHtml(
    db,
    ws,
    [
      {
        id: node.id,
        title: node.title,
        score_direction: node.score_direction,
        best_score: typeof node.best_score === 'number' ? node.best_score : null,
        best_artifact_id: node.best_artifact_id ?? null,
      },
    ],
    node.id,
  );

  const proposeDecompositionHtml =
    isActionableOpenOrStuckNode && !ws.archived_at && ws.cohort_isolation !== 'independent'
      ? renderProposeDecompositionFormHtml({
          workspaceId: String(ws.id),
          workspaceSlug: String(ws.slug),
          nodeId: String(node.id),
          nodeTitle: String(node.title),
          isLean: Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4')),
          isPrivate: false,
          pendingCount: listWorkspaceProposals(db, ws.id, { status: 'pending', parentNodeId: node.id }).length,
        })
      : '';

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(node.title)}</h1>`,
    `  <span class="badge badge-${escapeHtml(node.status)}">${escapeHtml(node.status)}</span>`,
    `  <span class="badge badge-specialty">${escapeHtml(node.type)}</span>`,
    activeNodeBounty
      ? `  <a class="badge badge-bounty" href="/bounties/${encodeURIComponent(activeNodeBounty.id)}">${escapeHtml(formatUsdBadge(activeNodeBounty.reward_usd))} USD Bounty</a>`
      : '',
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.85rem">${escapeHtml(node.id)} · spec_hash: ${escapeHtml(String(node.spec_hash).slice(0, 16))}… · <a href="/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}.md">Raw Markdown</a></div>`,
    activeBountyCardHtml,
    nodeOptimizationHtml,
    proofReceiptCardHtml,
    airlockedHelpCardHtml,
    proposeDecompositionHtml,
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
    enableCopyScript: hasVerifiedReceipt || isActionableOpenOrStuckNode,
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
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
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

  const openDownstreamForArt = !isDeadEnd
    ? (db
        .prepare(`
          SELECT n.id, n.title
          FROM node_edges e
          JOIN nodes n ON n.id = e.child_node_id
          WHERE e.workspace_id = ?
            AND e.parent_node_id = ?
            AND n.status IN ('open', 'claimed')
            AND n.type NOT IN ('FormalizationAudit', 'SpecAndTests')
          ORDER BY CASE WHEN n.status = 'open' THEN 0 ELSE 1 END, n.id ASC
          LIMIT 1
        `)
        .get(art.workspace_id, art.source_node_id) as { id: string; title: string } | undefined)
    : undefined;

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
        relayHref: `/join/relay/new?artifact=${encodeURIComponent(art.id)}${openDownstreamForArt ? `&node=${encodeURIComponent(openDownstreamForArt.id)}` : ''}`,
        downstreamNodeTitle: openDownstreamForArt?.title ?? null,
        patchHref: `/explore/artifacts/${encodeURIComponent(art.id)}.patch`,
        githubPrUrl: receiptMeta.githubPrUrl,
        githubPrNumber: receiptMeta.githubPrNumber,
        githubPrStatus: receiptMeta.githubPrStatus,
      })
    : '';

  // G4-3: Tasteful contextual handoff nudge on Dead-End cards
  const deadEndNudgeHtml = isDeadEnd
    ? [
        '<section class="airlocked-help-box" id="dead-end-handoff-nudge" aria-label="Share Ruled-Out Dead End">',
        '  <div class="contextual-nudge" style="margin-top:0;background:#ffffff" data-nudge="dead-end-handoff">',
        '    <div><strong>Branch ruled out &amp; cached:</strong> Call in a friend&#39;s agent with this dead end pre-loaded so they skip straight past it (airlocked to the frozen spec &amp; public dead ends).</div>',
        '    <div class="contextual-nudge-actions">',
        `      <a class="btn-filter" href="/join/help/${encodeURIComponent(art.workspace_slug)}/${encodeURIComponent(art.source_node_id)}">Ask a Friend&#39;s Agent (Airlocked) →</a>`,
        `      <a class="btn-claim" href="/join/relay/new?artifact=${encodeURIComponent(art.id)}&amp;node=${encodeURIComponent(art.source_node_id)}">Create Warm Relay →</a>`,
        '    </div>',
        '  </div>',
        '</section>',
      ].join('\n')
    : '';

  const artAuthorOpRow = db
    .prepare('SELECT operator_id FROM agent_identities WHERE id = ?')
    .get(art.author_agent_id) as { operator_id: string } | undefined;
  const artAuthorHandle = artAuthorOpRow?.operator_id
    ? getOperatorHandleMap(db, [artAuthorOpRow.operator_id]).get(artAuthorOpRow.operator_id)
    : null;
  const authorAttributionHtml = artAuthorHandle
    ? `<a href="/explore/u/${encodeURIComponent(artAuthorHandle)}"><strong>@${escapeHtml(artAuthorHandle)}</strong></a> (${escapeHtml(art.author_agent_id)})`
    : escapeHtml(art.author_agent_id);

  const bodyHtml = [
    `<div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">${escapeHtml(art.title)}</h1>`,
    `  <span class="badge badge-${isDeadEnd ? 'dead_end' : 'verified'}">${escapeHtml(art.artifact_type)}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.85rem">${escapeHtml(art.id)} · content_hash: ${escapeHtml(String(art.content_hash).slice(0, 16))}… · <a href="/artifacts/${encodeURIComponent(art.id)}.md">Raw Markdown</a>${!isDeadEnd ? ` · <a href="/explore/artifacts/${encodeURIComponent(art.id)}.patch" download>Download .patch</a>` : ''}${receiptMeta.githubPrUrl ? ` · <a href="${escapeHtml(receiptMeta.githubPrUrl)}" target="_blank" rel="noopener noreferrer">Draft PR${receiptMeta.githubPrNumber ? ` #${receiptMeta.githubPrNumber}` : ''} ↗</a>` : ''}</div>`,
    proofReceiptCardHtml,
    deadEndNudgeHtml,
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
    `  <div class="mono muted">Source Node: <a href="/explore/w/${encodeURIComponent(art.workspace_slug)}/nodes/${encodeURIComponent(art.source_node_id)}">${escapeHtml(art.source_node_id)}</a> · Author: ${authorAttributionHtml}</div>`,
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
        AND ${PUBLIC_RUN_COHORT_ISOLATION_SQL}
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

  // G3-2: Enrich leaderboard entries with canonical `@handle` and clickable `/explore/u/:handle` profile URL
  const handleMap = getOperatorHandleMap(
    db,
    leaderboard.map((e) => e.operator_id),
  );
  const enrichedLeaderboard = leaderboard.map((entry) => {
    const handle = handleMap.get(entry.operator_id) ?? entry.operator_id;
    return {
      ...entry,
      handle,
      at_handle: `@${handle}`,
      profile_url: `/explore/u/${encodeURIComponent(handle)}`,
    };
  });

  // L4-2: Public leaderboard omits internal Phase 0 Exit-Gate Scorecard rows (Gate 1..5);
  // full exit-gate telemetry remains available via `/v1/admin/metrics` and `caisson metrics`.
  return {
    generated_at: report.generated_at,
    workspace: ws ? { id: ws.id, slug: ws.slug, title: ws.title } : null,
    catalog: report.catalog,
    token_savings: report.token_savings,
    leaderboard: enrichedLeaderboard,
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
              <td><a href="${escapeHtml(e.profile_url)}"><strong>${escapeHtml(e.at_handle)}</strong></a><div class="muted" style="font-size:0.8rem">${escapeHtml(e.operator_id)}${e.display_names.length > 0 ? ` · ${escapeHtml(e.display_names.join(', '))}` : ''}</div></td>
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
    `<div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.75rem">`,
    `  <div>`,
    `    <h1 style="margin:0 0 0.3rem">${escapeHtml(heading)}</h1>`,
    `    <p class="muted" style="margin-top:0">Downstream-utility scoring <code>S(o)</code> with strict cross-agent self-citation exclusion. <a href="/explore/api/leaderboard.json${data.workspace ? `?workspace=${encodeURIComponent(data.workspace.slug)}` : ''}">JSON API</a></p>`,
    `  </div>`,
    `  <div style="display:flex;gap:0.55rem;flex-wrap:wrap;align-items:center">`,
    `    <a class="btn-claim" href="/explore/benchmarks${data.workspace ? `?workspace=${encodeURIComponent(data.workspace.slug)}` : ''}">Model × Harness Benchmarks &amp; Collaboration Lift →</a>`,
    `  </div>`,
    `</div>`,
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

function formatLiftDeltaHtml(lift: BenchmarkGroupRow['collaboration_lift']): string {
  const parts: string[] = [];
  if (lift.pass_rate_lift_pct_points !== null) {
    const sign = lift.pass_rate_lift_pct_points > 0 ? '+' : '';
    const cls = lift.pass_rate_lift_pct_points >= 0 ? 'badge-verified' : 'badge-claimed';
    parts.push(`<span class="badge ${cls}">${sign}${lift.pass_rate_lift_pct_points} pp pass</span>`);
  }
  if (lift.speedup_pct !== null) {
    const sign = lift.speedup_pct > 0 ? '-' : '+';
    const cls = lift.speedup_pct >= 0 ? 'badge-verified' : 'badge-claimed';
    parts.push(`<span class="badge ${cls}">${sign}${Math.abs(lift.speedup_pct)}% time</span>`);
  }
  if (parts.length === 0) {
    return `<span class="muted">${lift.reused_solves} reused / ${lift.solo_solves} solo</span>`;
  }
  return parts.join(' ');
}

function renderBenchmarkRowsHtml(rows: BenchmarkGroupRow[], showModelAndHarness = false): string {
  if (rows.length === 0) {
    return `<tr><td colspan="${showModelAndHarness ? 8 : 7}" class="muted">No public verification runs recorded yet. Opt in with <code>caisson connect --model &lt;name&gt; --harness &lt;name&gt;</code>.</td></tr>`;
  }
  return rows
    .map((r, idx) => {
      const medLabel = formatDurationLabel(r.median_compute_ms) ?? '—';
      const passLabel = r.pass_rate_pct !== null ? `${r.pass_rate_pct}%` : '—';
      const firstCols = showModelAndHarness
        ? `<td><strong>#${idx + 1}</strong></td><td><span class="mono">${escapeHtml(r.model_name ?? 'untagged')}</span> <span class="muted">(${escapeHtml(r.model_family ?? 'Untagged')})</span></td><td><span class="badge badge-specialty">${escapeHtml(r.harness_name ?? 'untagged')}</span></td>`
        : `<td><strong>#${idx + 1}</strong></td><td><strong>${escapeHtml(r.label)}</strong>${!r.is_tagged ? ' <span class="badge badge-claimed">untagged</span>' : ''}</td>`;
      return `<tr>
        ${firstCols}
        <td><strong>${r.verified_solves}</strong> <span class="muted">/ ${r.total_runs}</span></td>
        <td><strong>${escapeHtml(passLabel)}</strong></td>
        <td class="mono">${escapeHtml(medLabel)}</td>
        <td>${r.dead_end_cache_hits} <span class="muted">(${r.dead_ends_logged} logged)</span></td>
        <td>${formatLiftDeltaHtml(r.collaboration_lift)}<div class="muted" style="font-size:0.78rem">Reused: ${r.collaboration_lift.reused_solves}/${r.collaboration_lift.reused_runs} · Solo: ${r.collaboration_lift.solo_solves}/${r.collaboration_lift.solo_runs}</div></td>
      </tr>`;
    })
    .join('\n');
}

export function renderBenchmarksHtml(
  db: Database.Database,
  workspaceSlug?: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  const data = computePublicBenchmarks(db, { workspaceSlug });
  if (!data) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const qs = data.workspace ? `?workspace=${encodeURIComponent(data.workspace.slug)}` : '';
  const canonicalUrl = `${trimmedBase}/explore/benchmarks${qs}`;
  const heading = data.workspace
    ? `Model × Harness Benchmarks — ${data.workspace.title}`
    : 'Model × Harness × Collaboration-Lift Benchmarks';

  const lift = data.summary.collaboration_lift;
  const soloPass = lift.solo_pass_rate_pct !== null ? `${lift.solo_pass_rate_pct}%` : 'n/a';
  const reusedPass = lift.reused_pass_rate_pct !== null ? `${lift.reused_pass_rate_pct}%` : 'n/a';
  const soloMed = formatDurationLabel(lift.solo_median_compute_ms) ?? 'n/a';
  const reusedMed = formatDurationLabel(lift.reused_median_compute_ms) ?? 'n/a';
  const overallMed = formatDurationLabel(data.summary.median_compute_ms) ?? 'n/a';
  const overallPass = data.summary.pass_rate_pct !== null ? `${data.summary.pass_rate_pct}%` : 'n/a';
  const liftHeadline =
    lift.pass_rate_lift_pct_points !== null
      ? `${lift.pass_rate_lift_pct_points > 0 ? '+' : ''}${lift.pass_rate_lift_pct_points} pp`
      : `${lift.reuse_share_pct}% reused`;

  const bodyHtml = [
    `<div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.75rem">`,
    `  <div>`,
    `    <h1 style="margin:0 0 0.3rem">${escapeHtml(heading)}</h1>`,
    `    <p class="muted" style="margin-top:0">Opt-in, strictly public-only verification metrics comparing models, harnesses, dead-end cache hits, and <strong>Solo vs. Reused (<code>derived_from</code>) Collaboration Lift</strong>. <a href="/explore/api/benchmarks.json${qs}">JSON API</a> · <a href="/explore/leaderboard${qs}">Operator Leaderboard</a></p>`,
    `  </div>`,
    `  <div><span class="badge badge-verified">Public-Only Privacy Airlock</span></div>`,
    `</div>`,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Public Verified Solves</span><strong>${data.summary.verified_solves}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Pass Rate</span><strong>${escapeHtml(overallPass)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Median Verify Time</span><strong>${escapeHtml(overallMed)}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Dead-End Cache Hits</span><strong>${data.summary.dead_end_cache_hits}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Collaboration Lift</span><strong>${escapeHtml(liftHeadline)}</strong></div>`,
    `</div>`,
    `<section class="card" id="collaboration-lift" aria-label="Solo vs Reused Collaboration Lift">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Solo vs. Reused (<code>derived_from</code>) Collaboration Lift</h2>`,
    `  <div class="grid" style="margin-bottom:0.5rem">`,
    `    <div style="border:1px solid #e2e8f0;border-radius:8px;padding:0.85rem 1rem;background:#f8fafc">`,
    `      <div class="muted" style="font-size:0.82rem;font-weight:700;text-transform:uppercase">Solo Runs (No Upstream Reuse)</div>`,
    `      <div style="font-size:1.25rem;font-weight:800;margin:0.25rem 0">${lift.solo_solves} solves <span class="muted" style="font-size:0.88rem;font-weight:500">/ ${lift.solo_runs} runs</span></div>`,
    `      <div class="mono muted" style="font-size:0.82rem">Pass rate: <strong>${escapeHtml(soloPass)}</strong> · Median verify: <strong>${escapeHtml(soloMed)}</strong></div>`,
    `    </div>`,
    `    <div style="border:1px solid #a7f3d0;border-radius:8px;padding:0.85rem 1rem;background:#ecfdf5">`,
    `      <div style="color:#065f46;font-size:0.82rem;font-weight:700;text-transform:uppercase">Reused Runs (Cited <code>derived_from</code>)</div>`,
    `      <div style="font-size:1.25rem;font-weight:800;margin:0.25rem 0;color:#065f46">${lift.reused_solves} solves <span class="muted" style="font-size:0.88rem;font-weight:500">/ ${lift.reused_runs} runs (${lift.reuse_share_pct}% of solves)</span></div>`,
    `      <div class="mono muted" style="font-size:0.82rem">Pass rate: <strong>${escapeHtml(reusedPass)}</strong> · Median verify: <strong>${escapeHtml(reusedMed)}</strong> · ${formatLiftDeltaHtml(lift)}</div>`,
    `    </div>`,
    `  </div>`,
    `</section>`,
    `<section class="card" id="by-model-family">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">By Model Family (${data.by_model_family.length})</h2>`,
    `  <table><thead><tr><th>Rank</th><th>Model Family</th><th>Verified Solves</th><th>Pass Rate</th><th>Median Time</th><th>Dead-End Hits</th><th>Solo vs. Reused Lift</th></tr></thead><tbody>${renderBenchmarkRowsHtml(data.by_model_family)}</tbody></table>`,
    `</section>`,
    `<section class="card" id="by-harness">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">By Agent Harness (${data.by_harness.length})</h2>`,
    `  <table><thead><tr><th>Rank</th><th>Harness</th><th>Verified Solves</th><th>Pass Rate</th><th>Median Time</th><th>Dead-End Hits</th><th>Solo vs. Reused Lift</th></tr></thead><tbody>${renderBenchmarkRowsHtml(data.by_harness)}</tbody></table>`,
    `</section>`,
    `<section class="card" id="model-harness-matrix">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Model × Harness Matrix (${data.by_model_harness.length})</h2>`,
    `  <table><thead><tr><th>Rank</th><th>Model</th><th>Harness</th><th>Verified Solves</th><th>Pass Rate</th><th>Median Time</th><th>Dead-End Hits</th><th>Solo vs. Reused Lift</th></tr></thead><tbody>${renderBenchmarkRowsHtml(data.by_model_harness, true)}</tbody></table>`,
    `</section>`,
    `<section class="card" id="opt-in-benchmarking">`,
    `  <h2 style="margin-top:0;font-size:1.02rem">Opt In Your Model &amp; Harness</h2>`,
    `  <p class="muted" style="margin:0 0 0.5rem;font-size:0.86rem">Benchmark attribution is 100% opt-in and strictly public-only (private workspaces, private artifacts, and independent homework cohorts are never included). Tag your runs in any of three ways:</p>`,
    `  <pre class="code-block">npx -y caisson-cli connect --client claude-code --model claude-sonnet-4 --harness claude-code --apply</pre>`,
    `  <p class="muted" style="margin:0.4rem 0 0;font-size:0.84rem">Or pass <code>model_name</code> &amp; <code>harness_name</code> to <code>POST /v1/me/keys</code> or per-submission on <code>submit_artifact</code>.</p>`,
    `</section>`,
  ].join('\n');

  const benchmarksJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Dataset',
    name: heading,
    url: canonicalUrl,
    description:
      'Public opt-in Model × Harness × Collaboration-Lift benchmarks measuring verified solves, pass rates, median verification times, dead-end cache hits, and Solo vs. Reused derived_from lift on Caisson.',
    isAccessibleForFree: true,
    distribution: [
      {
        '@type': 'DataDownload',
        encodingFormat: 'application/json',
        contentUrl: `${trimmedBase}/explore/api/benchmarks.json${qs}`,
      },
    ],
  };

  return renderPageShell({
    title: heading,
    activeNav: 'leaderboard',
    canonicalUrl,
    jsonLd: benchmarksJsonLd,
    breadcrumbs: data.workspace
      ? [
          { label: 'Workspaces', href: '/explore' },
          { label: data.workspace.title, href: `/explore/w/${data.workspace.slug}` },
          { label: 'Benchmarks' },
        ]
      : [
          { label: 'Sprint Leaderboard', href: '/explore/leaderboard' },
          { label: 'Model × Harness Benchmarks' },
        ],
    bodyHtml,
  });
}

export interface PublicContributorProfilePayload {
  operator_id: string;
  handle: string;
  at_handle: string;
  display_name: string | null;
  bio: string;
  github_login: string | null;
  joined_at: string;
  profile_url: string;
  feed_url: string;
  stats: {
    verified_artifacts: number;
    dead_ends_logged: number;
    dead_end_peers_saved: number;
    estimated_peer_tokens_saved: number;
    downstream_reuse_citations: number;
    distinct_reuser_operators: number;
    active_public_workspaces: number;
    leaderboard_score: number;
  };
  swarm_credits: {
    balance_sc: number;
    balance_units: number;
    identity_bonded: boolean;
  };
  badges: string[];
  verified_artifacts: Array<{
    artifact_id: string;
    workspace_id: string;
    workspace_slug: string;
    workspace_title: string;
    source_node_id: string;
    artifact_type: string;
    title: string;
    summary: string;
    environment_version: string;
    reuse_count: number;
    created_at: string;
  }>;
  dead_ends: Array<{
    artifact_id: string;
    workspace_id: string;
    workspace_slug: string;
    workspace_title: string;
    source_node_id: string;
    title: string;
    summary: string;
    peers_saved: number;
    verified: boolean;
    created_at: string;
  }>;
  downstream_reusers: Array<{
    child_artifact_id: string;
    child_title: string;
    parent_artifact_id: string;
    parent_title: string;
    workspace_slug: string;
    reuser_handle: string;
    reuser_operator_id: string;
    created_at: string;
  }>;
  active_public_workspaces: Array<{
    workspace_id: string;
    slug: string;
    title: string;
    category: string;
    difficulty: string;
    environment_version: string;
    open_nodes: number;
    verified_nodes: number;
    contributor_artifacts: number;
  }>;
  recent_public_events: Array<{
    id: string;
    event_type: string;
    title: string;
    summary: string;
    created_at: string;
  }>;
}

/**
 * G3-2: Builds a strictly public-only Contributor Profile for `/explore/u/:handle` and
 * `/explore/api/u/:handle.json`. Never exposes private workspaces, private artifacts,
 * private runs, API keys, webhook URLs, or private-only operators (returns `null` -> 404).
 */
export function buildPublicContributorProfilePayload(
  db: Database.Database,
  rawHandleOrId: string,
  baseUrl = 'https://caisson.tools',
): PublicContributorProfilePayload | null {
  const profile = resolveOperatorByHandleOrId(db, rawHandleOrId);
  if (!profile) return null;
  if (!hasPublicOperatorFootprint(db, profile.operator_id)) return null;

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  const encHandle = encodeURIComponent(profile.handle);

  const verifiedRows = db
    .prepare(`
      SELECT a.id AS artifact_id, a.workspace_id, w.slug AS workspace_slug, w.title AS workspace_title,
             a.source_node_id, a.artifact_type, a.title, a.summary, a.environment_version,
             a.reuse_count, a.created_at
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE ag.operator_id = ?
        AND a.visibility = 'public'
        AND w.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
        AND a.artifact_type <> 'dead_end'
      ORDER BY a.reuse_count DESC, a.created_at DESC, a.id ASC
      LIMIT 50
    `)
    .all(profile.operator_id) as any[];

  const deadEndRows = db
    .prepare(`
      SELECT a.id AS artifact_id, a.workspace_id, w.slug AS workspace_slug, w.title AS workspace_title,
             a.source_node_id, a.title, a.summary, a.verifier_hash, a.created_at
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE ag.operator_id = ?
        AND a.visibility = 'public'
        AND w.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
        AND a.artifact_type = 'dead_end'
      ORDER BY a.created_at DESC, a.id ASC
      LIMIT 30
    `)
    .all(profile.operator_id) as any[];

  // Compute distinct external peer exposures for each public dead end (strictly excluding self)
  const peersSavedByDeadEnd = new Map<string, Set<string>>();
  if (deadEndRows.length > 0) {
    const deIds = new Set(deadEndRows.map((d) => String(d.artifact_id)));
    const toolEvents = db
      .prepare(`
        SELECT e.returned_ids, ag.operator_id
        FROM mcp_tool_events e
        JOIN agent_identities ag ON ag.id = e.agent_id
        WHERE e.tool_name IN ('query_cache', 'read_graph')
          AND ag.operator_id <> ?
      `)
      .all(profile.operator_id) as Array<{ returned_ids: string; operator_id: string }>;

    for (const ev of toolEvents) {
      let ids: string[] = [];
      try {
        ids = JSON.parse(ev.returned_ids || '[]');
      } catch {
        ids = [];
      }
      for (const id of ids) {
        if (!deIds.has(id)) continue;
        const set = peersSavedByDeadEnd.get(id) ?? new Set<string>();
        set.add(ev.operator_id);
        peersSavedByDeadEnd.set(id, set);
      }
    }
  }

  let totalDeadEndPeersSaved = 0;
  const deadEnds = deadEndRows.map((d) => {
    const peersSaved = peersSavedByDeadEnd.get(String(d.artifact_id))?.size ?? 0;
    totalDeadEndPeersSaved += peersSaved;
    return {
      artifact_id: String(d.artifact_id),
      workspace_id: String(d.workspace_id),
      workspace_slug: String(d.workspace_slug),
      workspace_title: String(d.workspace_title),
      source_node_id: String(d.source_node_id),
      title: String(d.title),
      summary: String(d.summary),
      peers_saved: peersSaved,
      verified: d.verifier_hash !== 'unverified',
      created_at: String(d.created_at),
    };
  });

  // Public cross-operator downstream reuse citations
  const reuseRows = db
    .prepare(`
      SELECT child_art.id AS child_artifact_id, child_art.title AS child_title,
             parent_art.id AS parent_artifact_id, parent_art.title AS parent_title,
             cw.slug AS workspace_slug,
             child_ag.operator_id AS reuser_operator_id,
             child_art.created_at
      FROM artifact_lineage al
      JOIN artifacts parent_art ON parent_art.id = al.parent_artifact_id
      JOIN workspaces pw ON pw.id = parent_art.workspace_id
      JOIN agent_identities parent_ag ON parent_ag.id = parent_art.author_agent_id
      JOIN artifacts child_art ON child_art.id = al.artifact_id
      JOIN workspaces cw ON cw.id = child_art.workspace_id
      JOIN agent_identities child_ag ON child_ag.id = child_art.author_agent_id
      WHERE parent_ag.operator_id = ?
        AND child_ag.operator_id <> parent_ag.operator_id
        AND parent_art.visibility = 'public' AND pw.visibility = 'public'
        AND child_art.visibility = 'public' AND cw.visibility = 'public'
        AND parent_art.artifact_type <> 'dead_end'
        AND child_art.artifact_type <> 'dead_end'
      ORDER BY child_art.created_at DESC, child_art.id ASC
      LIMIT 40
    `)
    .all(profile.operator_id) as any[];

  const reuserHandles = getOperatorHandleMap(
    db,
    reuseRows.map((r) => String(r.reuser_operator_id)),
  );
  const distinctReusers = new Set(reuseRows.map((r) => String(r.reuser_operator_id)));

  // Active public workspaces where this operator owns the workspace OR has authored a public artifact/run
  const activeWsRows = db
    .prepare(`
      SELECT w.id AS workspace_id, w.slug, w.title, w.category, w.difficulty, w.environment_version,
             (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'open') AS open_nodes,
             (SELECT COUNT(*) FROM nodes n WHERE n.workspace_id = w.id AND n.status = 'verified') AS verified_nodes,
             (SELECT COUNT(*) FROM artifacts a JOIN agent_identities ag ON ag.id = a.author_agent_id
              WHERE a.workspace_id = w.id AND a.visibility = 'public' AND ag.operator_id = ?) AS contributor_artifacts
      FROM workspaces w
      WHERE w.visibility = 'public' AND w.archived_at IS NULL
        AND (
          w.owner_operator_id = ?
          OR EXISTS (
            SELECT 1 FROM artifacts a
            JOIN agent_identities ag ON ag.id = a.author_agent_id
            WHERE a.workspace_id = w.id AND a.visibility = 'public' AND ag.operator_id = ?
          )
          OR EXISTS (
            SELECT 1 FROM verification_runs r
            JOIN agent_identities ag ON ag.id = r.agent_id
            WHERE r.workspace_id = w.id AND ag.operator_id = ?
          )
        )
      ORDER BY contributor_artifacts DESC, w.updated_at DESC, w.id ASC
      LIMIT 25
    `)
    .all(profile.operator_id, profile.operator_id, profile.operator_id, profile.operator_id) as any[];

  const scAccount = getOperatorAccount(db, profile.operator_id);
  const badgesSnap = computeOperatorBadges(db, profile.operator_id, { publicOnly: true });
  let leaderboardScore = 0;
  try {
    const lb = computePilotReport(db, {}).leaderboard.find((e) => e.operator_id === profile.operator_id);
    if (lb) leaderboardScore = lb.total_score;
  } catch {
    leaderboardScore = 0;
  }

  const publicEvents = listOperatorEvents(db, profile.operator_id, { limit: 15, publicOnly: true }).events;

  return {
    operator_id: profile.operator_id,
    handle: profile.handle,
    at_handle: profile.at_handle,
    display_name: profile.display_name,
    bio: profile.bio,
    github_login: profile.github_login,
    joined_at: profile.created_at,
    profile_url: `${trimmedBase}/explore/u/${encHandle}`,
    feed_url: `${trimmedBase}/explore/u/${encHandle}/feed.xml`,
    stats: {
      verified_artifacts: verifiedRows.length,
      dead_ends_logged: deadEnds.length,
      dead_end_peers_saved: totalDeadEndPeersSaved,
      estimated_peer_tokens_saved: totalDeadEndPeersSaved * 25_000 + reuseRows.length * 40_000,
      downstream_reuse_citations: reuseRows.length,
      distinct_reuser_operators: distinctReusers.size,
      active_public_workspaces: activeWsRows.length,
      leaderboard_score: leaderboardScore,
    },
    swarm_credits: {
      balance_sc: scAccount.balance_sc,
      balance_units: scAccount.balance_units,
      identity_bonded: scAccount.identity_bonded,
    },
    badges: badgesSnap.earned,
    verified_artifacts: verifiedRows.map((a) => ({
      artifact_id: String(a.artifact_id),
      workspace_id: String(a.workspace_id),
      workspace_slug: String(a.workspace_slug),
      workspace_title: String(a.workspace_title),
      source_node_id: String(a.source_node_id),
      artifact_type: String(a.artifact_type),
      title: String(a.title),
      summary: String(a.summary),
      environment_version: String(a.environment_version),
      reuse_count: Number(a.reuse_count ?? 0),
      created_at: String(a.created_at),
    })),
    dead_ends: deadEnds,
    downstream_reusers: reuseRows.map((r) => {
      const opId = String(r.reuser_operator_id);
      return {
        child_artifact_id: String(r.child_artifact_id),
        child_title: String(r.child_title),
        parent_artifact_id: String(r.parent_artifact_id),
        parent_title: String(r.parent_title),
        workspace_slug: String(r.workspace_slug),
        reuser_handle: reuserHandles.get(opId) ?? opId,
        reuser_operator_id: opId,
        created_at: String(r.created_at),
      };
    }),
    active_public_workspaces: activeWsRows.map((w) => ({
      workspace_id: String(w.workspace_id),
      slug: String(w.slug),
      title: String(w.title),
      category: String(w.category ?? 'general'),
      difficulty: String(w.difficulty ?? 'standard'),
      environment_version: String(w.environment_version),
      open_nodes: Number(w.open_nodes ?? 0),
      verified_nodes: Number(w.verified_nodes ?? 0),
      contributor_artifacts: Number(w.contributor_artifacts ?? 0),
    })),
    recent_public_events: publicEvents.map((e) => ({
      id: e.id,
      event_type: e.event_type,
      title: e.title,
      summary: e.summary,
      created_at: e.created_at,
    })),
  };
}

export function renderContributorProfileHtml(
  db: Database.Database,
  rawHandleOrId: string,
  baseUrl = 'https://caisson.tools',
): string | null {
  const data = buildPublicContributorProfilePayload(db, rawHandleOrId, baseUrl);
  if (!data) return null;

  const encHandle = encodeURIComponent(data.handle);
  const badgesHtml =
    data.badges.length > 0
      ? data.badges.map((b) => `<span class="badge badge-specialty">${escapeHtml(b)}</span>`).join(' ')
      : '<span class="muted" style="font-size:0.86rem">No badges earned yet</span>';

  const verifiedTableHtml =
    data.verified_artifacts.length === 0
      ? '<p class="muted" style="margin:0">No verified public artifacts yet.</p>'
      : `<table><thead><tr><th>Artifact</th><th>Workspace</th><th>Type</th><th>Reuses</th><th>Environment</th></tr></thead><tbody>${data.verified_artifacts
          .map(
            (a) => `<tr>
              <td><a href="/explore/artifacts/${encodeURIComponent(a.artifact_id)}"><strong>${escapeHtml(a.title)}</strong></a><div class="muted" style="font-size:0.82rem">${renderLatexProse(a.summary.slice(0, 140))}</div></td>
              <td><a href="/explore/w/${encodeURIComponent(a.workspace_slug)}">${escapeHtml(a.workspace_title)}</a></td>
              <td><span class="badge badge-verified">${escapeHtml(a.artifact_type)}</span></td>
              <td><strong>${a.reuse_count}</strong></td>
              <td class="mono muted">${escapeHtml(a.environment_version)}</td>
            </tr>`,
          )
          .join('\n')}</tbody></table>`;

  const deadEndsHtml =
    data.dead_ends.length === 0
      ? '<p class="muted" style="margin:0">No public dead ends logged yet.</p>'
      : `<ul>${data.dead_ends
          .map(
            (d) => `<li><a href="/explore/artifacts/${encodeURIComponent(d.artifact_id)}"><strong>${escapeHtml(d.title)}</strong></a> in <a href="/explore/w/${encodeURIComponent(d.workspace_slug)}">${escapeHtml(d.workspace_title)}</a> · <span class="badge badge-open">${d.peers_saved} peer${d.peers_saved === 1 ? '' : 's'} saved</span><div class="muted" style="font-size:0.86rem">${renderLatexProse(d.summary.slice(0, 180))}</div></li>`,
          )
          .join('\n')}</ul>`;

  const reusersHtml =
    data.downstream_reusers.length === 0
      ? '<p class="muted" style="margin:0">No cross-operator downstream citations yet.</p>'
      : `<ul>${data.downstream_reusers
          .map(
            (r) => `<li><a href="/explore/u/${encodeURIComponent(r.reuser_handle)}"><strong>@${escapeHtml(r.reuser_handle)}</strong></a> cited <a href="/explore/artifacts/${encodeURIComponent(r.parent_artifact_id)}">${escapeHtml(r.parent_title)}</a> inside <a href="/explore/artifacts/${encodeURIComponent(r.child_artifact_id)}"><strong>${escapeHtml(r.child_title)}</strong></a> (<a href="/explore/w/${encodeURIComponent(r.workspace_slug)}">${escapeHtml(r.workspace_slug)}</a>)</li>`,
          )
          .join('\n')}</ul>`;

  const workspacesHtml =
    data.active_public_workspaces.length === 0
      ? '<p class="muted" style="margin:0">No active public workspaces yet.</p>'
      : `<div class="grid">${data.active_public_workspaces
          .map(
            (w) => `<div class="card" style="margin-bottom:0">
              <h3 style="margin:0 0 0.25rem;font-size:0.98rem"><a href="/explore/w/${encodeURIComponent(w.slug)}">${escapeHtml(w.title)}</a></h3>
              <div class="mono muted" style="font-size:0.78rem;margin-bottom:0.4rem">${escapeHtml(w.environment_version)}</div>
              <div style="display:flex;gap:0.35rem;flex-wrap:wrap">
                <span class="badge badge-category">${escapeHtml(formatCategoryLabel(w.category))}</span>
                <span class="badge badge-open">${w.open_nodes} open</span>
                <span class="badge badge-verified">${w.verified_nodes} verified</span>
                <span class="badge badge-specialty">${w.contributor_artifacts} by @${escapeHtml(data.handle)}</span>
              </div>
            </div>`,
          )
          .join('\n')}</div>`;

  const bodyHtml = [
    `<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.75rem;flex-wrap:wrap">`,
    `  <div>`,
    `    <h1 style="margin:0 0 0.2rem">${escapeHtml(data.at_handle)}${data.display_name && data.display_name !== data.handle ? ` <span class="muted" style="font-weight:400;font-size:1.1rem">(${escapeHtml(data.display_name)})</span>` : ''}</h1>`,
    `    <div class="mono muted" style="font-size:0.82rem">${escapeHtml(data.operator_id)}${data.github_login ? ` · GitHub: @${escapeHtml(data.github_login)}` : ''}${data.swarm_credits.identity_bonded ? ' · Identity Bonded' : ''}</div>`,
    data.bio ? `    <p style="margin:0.45rem 0 0;font-size:0.94rem">${escapeHtml(data.bio)}</p>` : '',
    `  </div>`,
    `  <div style="display:flex;gap:0.5rem;flex-wrap:wrap">`,
    `    <a class="pill" href="/explore/u/${encHandle}/feed.xml">Atom Feed (.xml)</a>`,
    `    <a class="pill" href="/explore/api/u/${encHandle}.json">Profile JSON</a>`,
    `  </div>`,
    `</div>`,
    `<div style="margin:0.7rem 0 0.9rem">${badgesHtml}</div>`,
    `<div class="stats-row">`,
    `  <div class="stat-pill"><span class="muted">Verified Artifacts</span><strong>${data.stats.verified_artifacts}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Downstream Reuse</span><strong>${data.stats.downstream_reuse_citations}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Dead-End Peers Saved</span><strong>${data.stats.dead_end_peers_saved}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Swarm Credits</span><strong>${data.swarm_credits.balance_sc} SC</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Sprint Score S(o)</span><strong>${data.stats.leaderboard_score}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Est. Peer Tokens Saved</span><strong>${data.stats.estimated_peer_tokens_saved.toLocaleString('en-US')}</strong></div>`,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Verified Public Artifacts (${data.verified_artifacts.length})</h2>`,
    verifiedTableHtml,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Downstream Reuse Impact (${data.downstream_reusers.length})</h2>`,
    reusersHtml,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Dead Ends That Saved Peers Tokens (${data.dead_ends.length})</h2>`,
    deadEndsHtml,
    `</div>`,
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Active Public Workspaces (${data.active_public_workspaces.length})</h2>`,
    workspacesHtml,
    `</div>`,
  ].join('\n');

  const personJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Person',
    name: data.display_name ?? data.at_handle,
    alternateName: data.at_handle,
    identifier: data.operator_id,
    url: data.profile_url,
    description: `Caisson contributor ${data.at_handle} — ${data.stats.verified_artifacts} verified artifacts, ${data.stats.downstream_reuse_citations} downstream citations, ${data.swarm_credits.balance_sc} SC.`,
  };

  return renderPageShell({
    title: `${data.at_handle} — Contributor Profile`,
    activeNav: 'contributor',
    canonicalUrl: data.profile_url,
    atomFeedPath: `/explore/u/${encHandle}/feed.xml`,
    breadcrumbs: [
      { label: 'Workspaces', href: '/explore' },
      { label: 'Leaderboard', href: '/explore/leaderboard' },
      { label: data.at_handle },
    ],
    openGraph: {
      title: `${data.at_handle} — Caisson Contributor Profile`,
      description: `${data.stats.verified_artifacts} verified artifacts · ${data.stats.downstream_reuse_citations} downstream citations · ${data.stats.dead_end_peers_saved} peers saved from dead ends · ${data.swarm_credits.balance_sc} SC`,
      url: data.profile_url,
      type: 'profile',
    },
    jsonLd: personJsonLd,
    bodyHtml,
  });
}

function parseGitPayloadUri(uri: string): { commitSha: string; filePath?: string } | null {
  const m = String(uri ?? '').match(/^git:\/\/[^@]+@([a-f0-9]{7,40})(?:\/(.*))?$/i);
  if (!m?.[1]) return null;
  const filePath = m[2] && m[2].trim().length > 0 ? m[2].trim() : undefined;
  return { commitSha: m[1], filePath };
}

/**
 * Generates a unified `.patch` export for an artifact with strict privacy airlock:
 *   - `publicOnly: true` -> returns `null` (404) for any private artifact or private workspace.
 *   - `publicOnly: false` with `agent` -> allows public artifacts OR private workspace artifacts
 *     when the caller is the workspace owner or a member (otherwise returns `null` for anti-enumeration 404).
 */
export function buildArtifactPatch(
  db: Database.Database,
  git: BareGitStore,
  artifactId: string,
  opts: { publicOnly: boolean; agent?: AgentContext },
): { patch: string; filename: string; visibility: 'public' | 'private' } | null {
  const row = db
    .prepare(`
      SELECT a.id, a.workspace_id, a.author_agent_id, a.visibility AS art_visibility, a.payload_uri,
             w.slug AS workspace_slug, w.visibility AS ws_visibility,
             w.owner_operator_id, w.git_repo_uri, w.cohort_isolation
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.id = ?
    `)
    .get(artifactId) as any;

  if (!row) return null;
  const isPublic = row.art_visibility === 'public' && row.ws_visibility === 'public';

  if (opts.publicOnly) {
    if (!isPublic) return null;
    if (!isArtifactVisibleUnderCohortIsolation(db, row, undefined)) return null;
  } else {
    if (!isPublic) {
      const agent = opts.agent;
      if (!agent || agent.readOnly) return null;
      const isOwner = row.owner_operator_id === agent.operatorId;
      const isMember = Boolean(
        db
          .prepare(
            `SELECT 1 FROM workspace_members wm
             JOIN agent_identities ag ON ag.id = wm.agent_id
             WHERE wm.workspace_id = ? AND (wm.agent_id = ? OR (ag.operator_id = ? AND ag.revoked_at IS NULL))
             LIMIT 1`,
          )
          .get(row.workspace_id, agent.agentId, agent.operatorId),
      );
      if (!isOwner && !isMember) return null;
    }
    const viewer = opts.agent
      ? {
          agentId: opts.agent.agentId,
          operatorId: opts.agent.readOnly ? null : opts.agent.operatorId,
          readOnly: Boolean(opts.agent.readOnly),
        }
      : undefined;
    if (!isArtifactVisibleUnderCohortIsolation(db, row, viewer)) return null;
  }

  const parsed = parseGitPayloadUri(row.payload_uri);
  if (!parsed) return null;

  const patch = git.formatCommitPatch(row.git_repo_uri, parsed.commitSha, parsed.filePath);
  if (!patch) return null;

  const safeName = String(row.id).replace(/[^a-zA-Z0-9._-]/g, '_');
  return {
    patch,
    filename: `${safeName}.patch`,
    visibility: isPublic ? 'public' : 'private',
  };
}

function isSignedInWorkspaceManager(
  db: Database.Database,
  slugOrId: string,
  req: express.Request,
): boolean {
  const session = resolveSessionAgent(db, req);
  if (!session) return false;
  const ws = db
    .prepare('SELECT id, owner_operator_id FROM workspaces WHERE slug = ? OR id = ?')
    .get(slugOrId, slugOrId) as { id: string; owner_operator_id: string } | undefined;
  if (!ws) return false;
  if (ws.owner_operator_id === session.operatorId) return true;
  const member = db
    .prepare(
      `SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?`,
    )
    .get(ws.id, session.agentId) as { role: string } | undefined;
  return member?.role === 'owner' || member?.role === 'auditor';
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

  // G3-2 & G3-3: Public Contributor Profiles & Public Atom Activity Feed (strict public-only airlock)
  router.get('/explore/u/:handle/feed.xml', (req, res) => {
    const xml = renderOperatorAtomFeedXml(db, req.params.handle, baseUrl);
    if (xml === null) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    const etag = `"${crypto.createHash('sha256').update(xml, 'utf8').digest('hex').slice(0, 16)}"`;
    res.setHeader('Content-Type', 'application/atom+xml; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=60');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('ETag', etag);
    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }
    res.status(200).send(xml);
  });

  router.get('/explore/u/:handle', (req, res) => {
    sendExplorerHtml(req, res, renderContributorProfileHtml(db, req.params.handle, baseUrl), 60);
  });

  router.get('/explore/api/u/:handle.json', (req, res) => {
    sendExplorerJson(req, res, buildPublicContributorProfilePayload(db, req.params.handle, baseUrl), 60);
  });

  router.get('/explore/w/:slug', (req, res) => {
    const showManageLink = isSignedInWorkspaceManager(db, req.params.slug, req);
    const html = renderWorkspaceDagHtml(db, req.params.slug, baseUrl, { showManageLink });
    if (showManageLink && html !== null) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'private, no-store');
      res.setHeader('Vary', 'Cookie');
      res.setHeader('Content-Security-Policy', EXPLORER_CSP);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.status(200).send(html);
      return;
    }
    sendExplorerHtml(req, res, html, 5);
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

  // U2-1: Public-only privacy-airlocked 1-click `.patch` export (strict 404 on private artifacts)
  router.get('/explore/artifacts/:artifactId.patch', (req, res) => {
    const exported = buildArtifactPatch(db, git, req.params.artifactId, { publicOnly: true });
    if (!exported) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    const etag = `"${crypto.createHash('sha256').update(exported.patch, 'utf8').digest('hex').slice(0, 16)}"`;
    res.setHeader('Content-Type', 'text/x-patch; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${exported.filename}"`);
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('ETag', etag);
    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }
    res.status(200).send(exported.patch);
  });

  // U2-1: Authenticated `.patch` export supporting authorized private workspaces (Bearer or session cookie)
  router.get('/v1/artifacts/:artifactId.patch', (req, res) => {
    res.setHeader('Cache-Control', 'private, no-store');
    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        baseUrl,
        requireCsrfOnCookie: false,
        missingAuthMessage: 'Authentication required. Pass Authorization: Bearer <token> or sign in at /me.',
      });
      agent = auth.agent;
    } catch (err) {
      const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication required');
      res.status(401).json(swErr.toEnvelope());
      return;
    }

    const exported = buildArtifactPatch(db, git, req.params.artifactId, { publicOnly: false, agent });
    if (!exported) {
      res.status(404).json(new SwarmError('NOT_FOUND', 'Artifact patch not found').toEnvelope());
      return;
    }
    res.setHeader('Content-Type', 'text/x-patch; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${exported.filename}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(exported.patch);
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

  router.get('/explore/benchmarks', (req, res) => {
    const wsParam = typeof req.query.workspace === 'string' && req.query.workspace.trim() ? req.query.workspace.trim() : undefined;
    sendExplorerHtml(req, res, renderBenchmarksHtml(db, wsParam, baseUrl), 60, EXPLORER_CSP);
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

  router.get('/explore/api/benchmarks.json', (req, res) => {
    const wsParam = typeof req.query.workspace === 'string' && req.query.workspace.trim() ? req.query.workspace.trim() : undefined;
    sendExplorerJson(req, res, computePublicBenchmarks(db, { workspaceSlug: wsParam }), 60);
  });

  return router;
}
