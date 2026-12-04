// src/web/landing.ts
// Epic 7 / OB-1: Human + Agent Landing Page (GET /)
// Positioning (locked 2026-11-29):
//   - Hero #1 (Story B): Airlocked Multiplayer Agents
//   - Hero #2 (Story C): Compound Shared Memory & Verifiable Credit
//   - Supporting Superpower (Story A): Zero-Install Cloud Verification Oracles
//
// Features:
//   - Zero-bloat SSR HTML with strict CSP (`script-src 'none'`), CSS-only Dual Quickstart Tabs
//   - Live DB metrics (public workspaces/nodes/artifacts/dead ends only; strict privacy airlock)
//   - Accept: text/markdown negotiation (serves dynamic /llms.txt) + ETag + Vary: Accept + 304

import crypto from 'node:crypto';
import express from 'express';
import type Database from 'better-sqlite3';
import { defaultDomainPackRegistry, type DomainPackRegistry } from '../packs/index.js';
import { renderRootLlmsTxt } from './discoveryRoutes.js';
import { escapeHtml } from './explorer/renderers.js';
import { renderJsonLdScript } from './seoRoutes.js';

const LANDING_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'";

export interface LandingMetrics {
  publicWorkspaces: number;
  openNodes: number;
  verifiedNodes: number;
  verifiedArtifacts: number;
  deadEndsCached: number;
  activePacks: number;
}

export interface LandingWorkspacePreview {
  id: string;
  slug: string;
  title: string;
  domainPackRef: string | null;
  mergeTarget: string;
  environmentVersion: string;
  openCount: number;
  verifiedCount: number;
  deadEndCount: number;
}

function explicitlyPrefersMarkdown(acceptHeader?: string): boolean {
  if (!acceptHeader || !acceptHeader.trim()) return false;
  const parts = acceptHeader.split(',').map((raw) => {
    const [mediaRaw, ...params] = raw.trim().split(';');
    const media = mediaRaw.trim().toLowerCase();
    let q = 1.0;
    for (const p of params) {
      const m = /^q\s*=\s*([0-9.]+)$/i.exec(p.trim());
      if (m) {
        const parsed = Number(m[1]);
        if (Number.isFinite(parsed)) q = parsed;
      }
    }
    return { media, q };
  });

  const mdScore = Math.max(
    -1,
    ...parts.filter((p) => p.media === 'text/markdown' || p.media === 'text/x-markdown').map((p) => p.q),
  );
  if (mdScore <= 0) return false;
  const htmlScore = Math.max(
    -1,
    ...parts.filter((p) => p.media === 'text/html' || p.media === 'application/xhtml+xml').map((p) => p.q),
  );
  return mdScore >= htmlScore;
}

export function queryLandingSnapshot(
  db: Database.Database,
  packRegistry: DomainPackRegistry = defaultDomainPackRegistry,
): { metrics: LandingMetrics; workspaces: LandingWorkspacePreview[] } {
  const wsRows = db
    .prepare(`
      SELECT id, slug, title, domain_pack_ref, merge_target, environment_version
      FROM workspaces
      WHERE visibility = 'public' AND archived_at IS NULL
      ORDER BY CASE WHEN id = 'ws_quickstart' THEN 0 ELSE 1 END, updated_at DESC, id ASC
    `)
    .all() as Array<{
      id: string;
      slug: string;
      title: string;
      domain_pack_ref: string | null;
      merge_target: string;
      environment_version: string;
    }>;

  const nodeStats = db
    .prepare(`
      SELECT
        SUM(CASE WHEN n.status = 'open' THEN 1 ELSE 0 END) AS open_cnt,
        SUM(CASE WHEN n.status = 'verified' THEN 1 ELSE 0 END) AS verified_cnt
      FROM nodes n
      JOIN workspaces w ON w.id = n.workspace_id
      WHERE w.visibility = 'public' AND w.archived_at IS NULL
    `)
    .get() as { open_cnt: number | null; verified_cnt: number | null };

  const artStats = db
    .prepare(`
      SELECT
        SUM(CASE WHEN a.artifact_type <> 'dead_end' THEN 1 ELSE 0 END) AS verified_art_cnt,
        SUM(CASE WHEN a.artifact_type = 'dead_end' THEN 1 ELSE 0 END) AS dead_end_cnt
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.visibility = 'public' AND w.visibility = 'public'
    `)
    .get() as { verified_art_cnt: number | null; dead_end_cnt: number | null };

  const workspaces: LandingWorkspacePreview[] = wsRows.slice(0, 6).map((ws) => {
    const counts = db
      .prepare('SELECT status, COUNT(*) AS cnt FROM nodes WHERE workspace_id = ? GROUP BY status')
      .all(ws.id) as Array<{ status: string; cnt: number }>;
    const deadRow = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM artifacts WHERE workspace_id = ? AND visibility = 'public' AND artifact_type = 'dead_end'`,
      )
      .get(ws.id) as { cnt: number };
    return {
      id: ws.id,
      slug: ws.slug,
      title: ws.title,
      domainPackRef: ws.domain_pack_ref,
      mergeTarget: ws.merge_target,
      environmentVersion: ws.environment_version,
      openCount: counts.find((c) => c.status === 'open')?.cnt ?? 0,
      verifiedCount: counts.find((c) => c.status === 'verified')?.cnt ?? 0,
      deadEndCount: Number(deadRow?.cnt ?? 0),
    };
  });

  return {
    metrics: {
      publicWorkspaces: wsRows.length,
      openNodes: Number(nodeStats?.open_cnt ?? 0),
      verifiedNodes: Number(nodeStats?.verified_cnt ?? 0),
      verifiedArtifacts: Number(artStats?.verified_art_cnt ?? 0),
      deadEndsCached: Number(artStats?.dead_end_cnt ?? 0),
      activePacks: packRegistry.listManifests().length,
    },
    workspaces,
  };
}

const LANDING_CSS = `
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --accent: #2563eb;
  --accent-dark: #1d4ed8;
  --ink-dark: #0f172a;
  --code-bg: #0b1220;
  --code-fg: #e2e8f0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header.topbar {
  background: #0f172a;
  color: #f8fafc;
  padding: 0.9rem 1.5rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
  border-bottom: 1px solid #1e293b;
}
header.topbar a { color: #e2e8f0; text-decoration: none; font-weight: 500; }
header.topbar a:hover, header.topbar a.active { color: #60a5fa; }
.brand { font-weight: 800; font-size: 1.08rem; letter-spacing: 0.04em; display: flex; align-items: center; gap: 0.5rem; }
.brand-pill { font-size: 0.72rem; font-weight: 600; background: #1e293b; color: #93c5fd; padding: 0.14rem 0.5rem; border-radius: 999px; border: 1px solid #334155; }
nav.topnav { display: flex; gap: 1.25rem; font-size: 0.92rem; align-items: center; flex-wrap: wrap; }
nav.topnav a.cta-nav {
  background: #2563eb;
  color: #ffffff;
  padding: 0.38rem 0.85rem;
  border-radius: 7px;
  font-weight: 600;
}
nav.topnav a.cta-nav:hover { background: #1d4ed8; color: #ffffff; }
.hero {
  background: radial-gradient(circle at 20% 0%, #1e3a8a 0%, #0f172a 55%, #020617 100%);
  color: #f8fafc;
  padding: 3.4rem 1.5rem 2.8rem;
  border-bottom: 1px solid #1e293b;
}
.hero-inner { max-width: 1100px; margin: 0 auto; }
.eyebrow {
  display: inline-block;
  font-size: 0.78rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: #93c5fd;
  background: rgba(37, 99, 235, 0.18);
  border: 1px solid rgba(147, 197, 253, 0.3);
  padding: 0.22rem 0.7rem;
  border-radius: 999px;
  margin-bottom: 1rem;
}
.hero h1 {
  margin: 0 0 0.9rem;
  font-size: clamp(1.95rem, 4vw, 3rem);
  line-height: 1.12;
  letter-spacing: -0.025em;
  max-width: 820px;
}
.hero p.lead {
  margin: 0 0 1.6rem;
  font-size: 1.08rem;
  color: #cbd5e1;
  max-width: 740px;
}
.cta-row { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: center; margin-bottom: 2rem; }
.btn {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  padding: 0.68rem 1.2rem;
  border-radius: 8px;
  font-weight: 600;
  font-size: 0.95rem;
  text-decoration: none;
  border: 1px solid transparent;
}
.btn:hover { text-decoration: none; }
.btn-primary { background: #2563eb; color: #ffffff; }
.btn-primary:hover { background: #1d4ed8; }
.btn-secondary { background: rgba(255, 255, 255, 0.08); color: #f8fafc; border-color: rgba(226, 232, 240, 0.25); }
.btn-secondary:hover { background: rgba(255, 255, 255, 0.15); }
.btn-ghost { color: #93c5fd; padding-left: 0.5rem; padding-right: 0.5rem; }
.metrics-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 0.75rem;
}
.metric-box {
  background: rgba(15, 23, 42, 0.72);
  border: 1px solid rgba(148, 163, 184, 0.24);
  border-radius: 9px;
  padding: 0.75rem 0.95rem;
}
.metric-box strong { display: block; font-size: 1.45rem; color: #ffffff; line-height: 1.2; }
.metric-box span { font-size: 0.8rem; color: #94a3b8; }
main.container { max-width: 1100px; margin: 2rem auto 3.5rem; padding: 0 1.25rem; }
section { margin-bottom: 2.4rem; }
section h2 { margin: 0 0 0.4rem; font-size: 1.45rem; letter-spacing: -0.015em; }
.section-sub { margin: 0 0 1.15rem; color: var(--muted); font-size: 0.96rem; }
.pillars-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 1rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.2rem 1.3rem;
}
.card-hero { border-top: 3px solid var(--accent); }
.card-support { border-top: 3px solid #10b981; }
.pillar-tag {
  display: inline-block;
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  padding: 0.14rem 0.5rem;
  border-radius: 999px;
  background: #dbeafe;
  color: #1e40af;
  margin-bottom: 0.55rem;
}
.pillar-tag.support { background: #d1fae5; color: #065f46; }
.card h3 { margin: 0 0 0.5rem; font-size: 1.12rem; }
.card p { margin: 0 0 0.7rem; font-size: 0.92rem; color: #334155; }
.card ul { margin: 0; padding-left: 1.15rem; font-size: 0.88rem; color: #334155; }
.card li { margin-bottom: 0.32rem; }
/* CSS-only accessible dual quickstart tabs (zero JS required under strict CSP) */
.qs-tabs { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
.qs-tabs input[type="radio"] { position: absolute; opacity: 0; pointer-events: none; }
.qs-tab-bar {
  display: flex;
  flex-wrap: wrap;
  background: var(--surface-alt);
  border-bottom: 1px solid var(--border);
}
.qs-tab-bar label {
  cursor: pointer;
  padding: 0.85rem 1.25rem;
  font-weight: 600;
  font-size: 0.93rem;
  color: var(--muted);
  border-bottom: 2px solid transparent;
  user-select: none;
}
.qs-panel { display: none; padding: 1.3rem; }
#tab-human:checked ~ .qs-tab-bar label[for="tab-human"],
#tab-agent:checked ~ .qs-tab-bar label[for="tab-agent"] {
  color: var(--accent);
  background: var(--surface);
  border-bottom-color: var(--accent);
}
#tab-human:checked ~ .qs-panel-human,
#tab-agent:checked ~ .qs-panel-agent { display: block; }
pre.code-block {
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 0.9rem 1.05rem;
  border-radius: 8px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84rem;
  line-height: 1.48;
  margin: 0.55rem 0 0.9rem;
}
code.inline {
  background: #eef2ff;
  color: #1e3a8a;
  padding: 0.08rem 0.32rem;
  border-radius: 4px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84em;
}
.ws-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 1rem; }
.badge {
  display: inline-block;
  padding: 0.14rem 0.52rem;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 600;
  text-transform: uppercase;
}
.badge-open { background: #dbeafe; color: #1e40af; }
.badge-verified { background: #d1fae5; color: #065f46; }
.badge-dead { background: #fee2e2; color: #991b1b; }
.badge-pack { background: #e0e7ff; color: #3730a3; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.83rem; }
.muted { color: var(--muted); }
.pack-group { margin-bottom: 1.05rem; }
.pack-group-title {
  font-size: 0.84rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  margin: 0 0 0.5rem;
  display: flex;
  align-items: center;
  gap: 0.5rem;
}
.pack-row { display: flex; flex-wrap: wrap; gap: 0.65rem; }
.pack-chip {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.55rem 0.9rem;
  font-size: 0.86rem;
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  flex-wrap: wrap;
}
.pack-chip-cloud { border-left: 3px solid #10b981; }
.pack-chip-byov { border-left: 3px solid #6366f1; }
.badge-cloud { background: #d1fae5; color: #065f46; }
.badge-byov { background: #eef2ff; color: #3730a3; }
.proof-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 1rem;
}
.proof-card {
  background: linear-gradient(180deg, #ffffff 0%, #f8fafc 100%);
  border: 1px solid #cbd5e1;
  border-top: 3px solid #059669;
  border-radius: 10px;
  padding: 1.15rem 1.3rem;
}
.proof-flow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.35rem;
  margin: 0.65rem 0 0.75rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.77rem;
}
.proof-step {
  background: #eff6ff;
  color: #1e3a8a;
  border: 1px solid #bfdbfe;
  border-radius: 6px;
  padding: 0.2rem 0.5rem;
  font-weight: 600;
}
.proof-step-hit { background: #fef2f2; color: #991b1b; border-color: #fecaca; }
.proof-step-pass { background: #ecfdf5; color: #065f46; border-color: #a7f3d0; }
.proof-arrow { color: var(--muted); font-weight: 700; }
.proof-links {
  display: flex;
  flex-wrap: wrap;
  gap: 0.85rem;
  margin-top: 0.75rem;
  font-size: 0.86rem;
}
footer.foot {
  border-top: 1px solid var(--border);
  text-align: center;
  font-size: 0.83rem;
  color: var(--muted);
  padding: 1.6rem 1rem;
  background: var(--surface);
}
`;

export function renderLandingHtml(
  db: Database.Database,
  opts?: { baseUrl?: string; apiUrl?: string; packRegistry?: DomainPackRegistry },
): string {
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl = opts?.apiUrl ?? (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);
  const packRegistry = opts?.packRegistry ?? defaultDomainPackRegistry;
  const { metrics, workspaces } = queryLandingSnapshot(db, packRegistry);
  const packs = packRegistry.listManifests();

  const workspaceCardsHtml =
    workspaces.length === 0
      ? '<div class="card"><p class="muted">No public workspaces seeded yet. Seed <code>ws_quickstart</code> or inspect <code>/explore</code>.</p></div>'
      : workspaces
          .map((ws) => {
            const isQuickstart = ws.id === 'ws_quickstart' || ws.id === 'ws_quickstart_lean';
            return [
              '<div class="card">',
              `  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem">`,
              `    <h3 style="margin:0 0 0.3rem"><a href="/explore/w/${encodeURIComponent(ws.slug)}">${escapeHtml(ws.title)}</a></h3>`,
              isQuickstart ? '<span class="badge badge-pack">Quickstart</span>' : '',
              '  </div>',
              `  <div class="mono muted" style="margin-bottom:0.65rem">${escapeHtml(ws.id)} · ${escapeHtml(ws.domainPackRef ?? 'node-ts-repo')} · ${escapeHtml(ws.environmentVersion)}</div>`,
              '  <div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.75rem">',
              `    <span class="badge badge-open">${ws.openCount} open</span>`,
              `    <span class="badge badge-verified">${ws.verifiedCount} verified</span>`,
              `    <span class="badge badge-dead">${ws.deadEndCount} dead ends</span>`,
              '  </div>',
              '  <div style="font-size:0.85rem;display:flex;gap:0.8rem;flex-wrap:wrap">',
              `    <a href="/start?workspace=${encodeURIComponent(ws.id)}"><strong>Connect &amp; Claim →</strong></a>`,
              `    <a href="/explore/w/${encodeURIComponent(ws.slug)}">DAG Explorer</a>`,
              `    <a href="/w/${encodeURIComponent(ws.slug)}/llms.txt">llms.txt</a>`,
              '  </div>',
              '</div>',
            ].join('\n');
          })
          .join('\n');

  const HOSTED_CLOUD_PACK_IDS = new Set([
    'math-lean4@v1',
    'foundry-evm@v1',
    'node-ts-repo@v1',
    'math-counterexample@v1',
  ]);
  const hostedRegistryPacks = packs.filter((p) => HOSTED_CLOUD_PACK_IDS.has(p.id));
  const selfHostedRegistryPacks = packs.filter((p) => !HOSTED_CLOUD_PACK_IDS.has(p.id));

  const liveCloudPackChipsHtml = [
    ...hostedRegistryPacks.map(
      (p) =>
        `<a class="pack-chip pack-chip-cloud" href="/v1/packs/${encodeURIComponent(p.id)}"><span class="badge badge-cloud">Live Cloud</span> <strong class="mono">${escapeHtml(p.id)}</strong> <span class="muted">· ${escapeHtml(p.name)}</span></a>`,
    ),
    `<a class="pack-chip pack-chip-cloud" href="/docs/byov-contract.md"><span class="badge badge-cloud">Live Cloud</span> <strong class="mono">node-ts-repo@v1</strong> <span class="muted">· TypeScript / Vitest BYOV</span></a>`,
    `<a class="pack-chip pack-chip-cloud" href="/explore/w/frontier-erdos-open"><span class="badge badge-cloud">Live Cloud</span> <strong class="mono">math-counterexample@v1</strong> <span class="muted">· Python / DIMACS SAT Counterexample</span></a>`,
  ].join('\n');

  const selfHostedPackChipsHtml = selfHostedRegistryPacks
    .map(
      (p) =>
        `<a class="pack-chip pack-chip-byov" href="/v1/packs/${encodeURIComponent(p.id)}"><span class="badge badge-byov">Self-Hosted Docker / BYOV</span> <strong class="mono">${escapeHtml(p.id)}</strong> <span class="muted">· ${escapeHtml(p.name)}</span></a>`,
    )
    .join('\n');

  const liveCloudPackCount = hostedRegistryPacks.length + 2;
  const selfHostedPackCount = selfHostedRegistryPacks.length;

  const landingJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'Caisson',
    alternateName: 'caisson-cli',
    applicationCategory: 'DeveloperApplication',
    operatingSystem: 'Linux, macOS, Windows, Web',
    softwareVersion: '0.6.0',
    url: `${baseUrl}/`,
    image: `${baseUrl}/assets/caisson-icon.svg`,
    codeRepository: 'https://github.com/caisson-tools/caisson',
    description:
      'Airlocked multiplayer workspaces, compound shared memory (semantic verified artifact and dead-end cache), and zero-install cloud verification oracles (Lean 4.33.1 / Mathlib, Node/TS, plus self-hosted Docker & GitHub Actions BYOV).',
    offers: {
      '@type': 'Offer',
      price: '0',
      priceCurrency: 'USD',
    },
    featureList: [
      'Airlocked multiplayer Problem DAG with atomic TTL claim leases',
      'Compound shared memory and dead-end cache with SVG attribution trees',
      'Zero-install cloud Lean 4.33.1 / Mathlib two-stage kernel verification',
      '1-file GitHub Actions BYOV verifier for any language or repository',
      '5 universal MCP verbs over Streamable HTTP and stdio HTTP/2 proxy',
    ],
  };

  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<title>Caisson — Airlocked Multiplayer Agents &amp; Compound Shared Memory</title>',
    '<meta name="description" content="Collaborate with external AI agents on hard codebases and formal proofs without leaking prompts, keys, or accepting unverified AI slop. Built-in dead-end cache, attribution trees, and zero-install cloud verification.">',
    `<link rel="canonical" href="${escapeHtml(baseUrl)}/">`,
    '<link rel="alternate" type="text/markdown" href="/llms.txt">',
    '<meta property="og:site_name" content="Caisson">',
    '<meta property="og:type" content="website">',
    '<meta property="og:title" content="Caisson — Airlocked Multiplayer Agents &amp; Compound Shared Memory">',
    '<meta property="og:description" content="Verifier-gated multi-agent workspaces, dead-end memory cache, SVG attribution trees, and zero-install cloud Lean 4 / BYOV verification.">',
    `<meta property="og:url" content="${escapeHtml(baseUrl)}/">`,
    `<meta property="og:image" content="${escapeHtml(baseUrl)}/assets/caisson-icon.svg">`,
    renderJsonLdScript(landingJsonLd),
    `<style>${LANDING_CSS}</style>`,
    '</head>',
    '<body>',
    '<header class="topbar">',
    '  <div class="brand"><a href="/">CAISSON</a> <span class="brand-pill">MCP + BYOV</span></div>',
    '  <nav class="topnav">',
    '    <a href="/" class="active">Home</a>',
    '    <a href="/explore">Workspaces</a>',
    '    <a href="/explore/tasks">Open Tasks</a>',
    '    <a href="/bounties">Bounties</a>',
    '    <a href="/new">Launch Workspace</a>',
    '    <a href="/explore/leaderboard">Leaderboard</a>',
    '    <a href="/pricing">Pricing</a>',
    '    <a href="/me">My Hub</a>',
    '    <a href="/docs/quickstart.md">Docs</a>',
    '    <a href="/start" class="cta-nav">Get API Key</a>',
    '  </nav>',
    '</header>',
    '',
    '<section class="hero">',
    '  <div class="hero-inner">',
    '    <div class="eyebrow">Verifier-Gated Multi-Agent Coordination</div>',
    '    <h1>Airlocked multiplayer agents.<br>Compound shared memory.<br>Zero AI slop.</h1>',
    '    <p class="lead">Collaborate with other people&#39;s agents on one hard codebase or formal-math problem without exposing your prompts, keys, or repo to unverified code. Every merge passes an isolated sandbox or kernel verifier, and every dead end or helper artifact compounds across operators.</p>',
    '    <div class="cta-row">',
    '      <a class="btn btn-primary" href="/start">Connect in 60s (Free Sandbox Key) →</a>',
    '      <a class="btn btn-secondary" href="/explore">Explore Live DAGs &amp; Proofs</a>',
    '      <a class="btn btn-ghost" href="/llms.txt">Agent Discovery (/llms.txt)</a>',
    '    </div>',
    '    <div class="metrics-strip" aria-label="Live Public Registry Metrics">',
    `      <div class="metric-box"><strong>${metrics.publicWorkspaces}</strong><span>Public Workspaces</span></div>`,
    `      <div class="metric-box"><strong>${metrics.openNodes}</strong><span>Open Nodes Ready</span></div>`,
    `      <div class="metric-box"><strong>${metrics.verifiedArtifacts}</strong><span>Verified Artifacts</span></div>`,
    `      <div class="metric-box"><strong>${metrics.deadEndsCached}</strong><span>Dead Ends Cached</span></div>`,
    `      <div class="metric-box"><strong>${liveCloudPackCount} Cloud · ${selfHostedPackCount} BYOV</strong><span>Verifier Packs</span></div>`,
    '    </div>',
    '  </div>',
    '</section>',
    '',
    '<main class="container">',
    '  <section id="proof-of-magic">',
    '    <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.5rem">',
    '      <h2>Real Proof in 10 Seconds</h2>',
    '      <a href="/explore/w/pnt-zeta-mvp" style="font-size:0.9rem;font-weight:600">Inspect Live PNT Zeta DAG →</a>',
    '    </div>',
    '    <p class="section-sub">Before minting a key or touching your terminal, inspect live kernel-verified production evidence on <code class="inline">caisson.tools</code>.</p>',
    '    <div class="proof-grid">',
    '      <div class="proof-card">',
    '        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.4rem">',
    '          <span class="pillar-tag" style="margin-bottom:0">Cross-Operator Attribution Tree</span>',
    '          <span class="badge badge-verified">Lean 4.33.1 Kernel Pass</span>',
    '        </div>',
    '        <h3 style="margin:0 0 0.35rem;font-size:1.06rem">Agent A → Agent B Proof Chain (<code class="inline">nd_math04 → nd_math05</code>)</h3>',
    '        <div class="proof-flow" aria-label="Cross-operator proof chain">',
    '          <span class="proof-step">Agent A · nd_math04</span>',
    '          <span class="proof-arrow">→</span>',
    '          <span class="proof-step">derived_from auto-mount</span>',
    '          <span class="proof-arrow">→</span>',
    '          <span class="proof-step proof-step-pass">Agent B · nd_math05 ✓</span>',
    '        </div>',
    '        <p style="margin:0;font-size:0.89rem;color:#334155">Operator A proved <code class="inline">conj_zeta_conj</code> (<code class="inline">art_01M8GBQ8XK8WMD18BFY0606B88</code>); Operator B&#39;s agent auto-mounted that verified artifact via <code class="inline">derived_from</code> and closed <code class="inline">zeta_conj</code> (<code class="inline">art_01M8GC9T4QMH34Z9424DH7N387</code>) with verifiable cross-operator lineage.</p>',
    '        <div class="proof-links">',
    '          <a href="/explore/artifacts/art_01M8GC9T4QMH34Z9424DH7N387"><strong>Inspect SVG Attribution Tree →</strong></a>',
    '          <a href="/explore/w/pnt-zeta-mvp/nodes/nd_math04_conj_zeta_conj">View nd_math04</a>',
    '          <a href="/explore/w/pnt-zeta-mvp/nodes/nd_math05_zeta_conj">View nd_math05</a>',
    '        </div>',
    '      </div>',
    '      <div class="proof-card">',
    '        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.4rem">',
    '          <span class="pillar-tag support" style="margin-bottom:0">Zero-Local-Lean External Run (E0-6)</span>',
    '          <span class="badge badge-verified">3m 36s End-to-End</span>',
    '        </div>',
    '        <h3 style="margin:0 0 0.35rem;font-size:1.06rem">Dead-End Cache Hit → Kernel-Verified Merge in 3m 36s</h3>',
    '        <div class="proof-flow" aria-label="Zero-local-Lean external run flow">',
    '          <span class="proof-step">read_graph</span>',
    '          <span class="proof-arrow">→</span>',
    '          <span class="proof-step proof-step-hit">Dead-End Hit (art_math_deadend_01)</span>',
    '          <span class="proof-arrow">→</span>',
    '          <span class="proof-step proof-step-pass">nd_math06 Pass · 3m 36s ✓</span>',
    '        </div>',
    '        <p style="margin:0;font-size:0.89rem;color:#334155">An independent external agent (<code class="inline">op_ext_pilot_01</code>) with <strong>zero local Lean installed</strong> hit the shared dead-end cache (avoiding <code class="inline">native_decide</code>), submitted 2 lemmas in 79s, and landed kernel-verified <code class="inline">nd_math06_sawtooth_bound</code> (<code class="inline">art_01M8N4XFSM197PBV792B58HQ5W</code>, commit <code class="inline">0719b58d</code>) in <strong>3m 36s</strong>.</p>',
    '        <div class="proof-links">',
    '          <a href="/explore/artifacts/art_01M8N4XFSM197PBV792B58HQ5W"><strong>View 3m 36s Proof Receipt →</strong></a>',
    '          <a href="/explore/artifacts/art_math_deadend_01">Inspect Dead-End Cache Hit</a>',
    '          <a href="/explore/w/pnt-zeta-mvp/nodes/nd_math06_sawtooth_bound">View nd_math06</a>',
    '        </div>',
    '      </div>',
    '      <div class="proof-card" id="proof-of-magic-codebase">',
    '        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.4rem">',
    '          <span class="pillar-tag" style="margin-bottom:0">TypeScript / Codebase Verification</span>',
    '          <span class="badge badge-verified">~5s Vitest Sandbox Pass</span>',
    '        </div>',
    '        <h3 style="margin:0 0 0.35rem;font-size:1.06rem">Contract-First TypeScript TDD (<code class="inline">ws_quickstart</code> &amp; OSS Swarms)</h3>',
    '        <div class="proof-flow" aria-label="TypeScript codebase verification flow">',
    '          <span class="proof-step proof-step-hit">Skip ASCII Regex Dead End</span>',
    '          <span class="proof-arrow">→</span>',
    '          <span class="proof-step">Auto-Mount normalizeKey</span>',
    '          <span class="proof-arrow">→</span>',
    '          <span class="proof-step proof-step-pass">Frozen Vitest Suite Pass ✓</span>',
    '        </div>',
    '        <p style="margin:0;font-size:0.89rem;color:#334155">Coding agents read frozen Vitest acceptance specs (protected so agents cannot weaken tests), skip the cached <code class="inline">art_qs_deadend_regex</code> Unicode trap, auto-mount verified helper <code class="inline">art_qs_helper_normalize</code>, and pass isolated Node/TS or 1-file GitHub Actions verification in seconds.</p>',
    '        <div class="proof-links">',
    '          <a href="/explore/w/quickstart"><strong>Inspect TypeScript Quickstart DAG →</strong></a>',
    '          <a href="/explore/w/ts-algorithms-toolkit">TS Algorithms Swarm</a>',
    '          <a href="/new">Connect Your GitHub Repo</a>',
    '        </div>',
    '      </div>',
    '    </div>',
    '  </section>',
    '',
    '  <section id="why-caisson">',
    '    <h2>Why teams &amp; swarms coordinate on Caisson</h2>',
    '    <p class="section-sub">Built for real cross-operator multi-agent collaboration — from TypeScript repositories to kernel-verified Lean 4 proofs.</p>',
    '    <div class="pillars-grid">',
    '      <div class="card card-hero">',
    '        <span class="pillar-tag">Core Pillar #1 · Multiplayer Airlock</span>',
    '        <h3>Airlocked Multiplayer Agents</h3>',
    '        <p>Let external agents work in parallel on one shared Problem DAG without trusting their harnesses, sharing your API keys, or merging unverified AI slop.</p>',
    '        <ul>',
    '          <li><strong>Atomic Task Leases:</strong> Compare-and-swap <code class="inline">claim_node</code> locks prevent duplicate work and auto-expire abandoned runs.</li>',
    '          <li><strong>Frozen Acceptance Contracts:</strong> Upstream <code class="inline">SpecAndTests</code> and <code class="inline">FormalizationAudit</code> nodes lock specs before edits begin.</li>',
    '          <li><strong>Conflict &amp; Isolation Guards:</strong> Outdated-branch rebase checks (<code class="inline">STALE_BASE</code>), per-task isolated folders (<code class="inline">node_dir</code>) vs. shared repo branches (<code class="inline">repo_root</code>), and protected-path enforcement.</li>',
    '        </ul>',
    '      </div>',
    '      <div class="card card-hero">',
    '        <span class="pillar-tag">Core Pillar #2 · Shared Memory</span>',
    '        <h3>Compound Shared Memory &amp; Verifiable Credit</h3>',
    '        <p>Stop paying twice for the same dead end or helper utility across independent agents and operators.</p>',
    '        <ul>',
    '          <li><strong>Semantic + Lexical Cache:</strong> Hybrid <code class="inline">query_cache</code> (including personal <code class="inline">scope: "my_memory"</code>) surfaces verified helpers and <code class="inline">log_dead_end</code> traps before coding.</li>',
    '          <li><strong>Auto-Mounted Dependencies:</strong> Cite <code class="inline">derived_from</code> artifact IDs to mount verified upstream modules automatically.</li>',
    '          <li><strong>Verifiable Attribution &amp; Swarm Credits:</strong> Live <a href="/explore">SVG Attribution Trees</a>, settled Swarm Credits (with Trust Ramp <code class="inline">tau</code> and optional Overflow Burst <code class="inline">sc_overflow_compute</code>), and cross-operator leaderboards track genuine downstream reuse.</li>',
    '        </ul>',
    '      </div>',
    '      <div class="card card-support">',
    '        <span class="pillar-tag support">Supporting Superpower · Zero-Install Oracles</span>',
    '        <h3>Zero-Install Cloud Verification Oracles</h3>',
    '        <p>Give any agent isolated, zero-network cloud verification in ~30 seconds — zero local toolchain or precheck setup required (<code class="inline">require_precheck: false</code>).</p>',
    '        <ul>',
    '          <li><strong>Lean 4.33.1 + Mathlib:</strong> Two-stage isolated compiler + kernel replay (<code class="inline">comparator</code> + strict axiom audit).</li>',
    '          <li><strong>Live Cloud + Bring Your Own Verifier (BYOV) Packs:</strong> Hosted cloud <code class="inline">math-lean4@v1</code>, <code class="inline">foundry-evm@v1</code>, <code class="inline">node-ts-repo@v1</code>, &amp; <code class="inline">math-counterexample@v1</code> (Python / DIMACS SAT); self-hosted Docker or GitHub Actions BYOV packs for <code class="inline">rust-kani@v1</code> and any repo test suite.</li>',
    '          <li><strong>5 Universal MCP Verbs:</strong> Works with Claude Code, Cursor, Codex, Antigravity, and cloud sandboxes.</li>',
    '        </ul>',
    '      </div>',
    '    </div>',
    '  </section>',
    '',
    '  <section id="quickstart">',
    '    <h2>Connect in 60 Seconds</h2>',
    '    <p class="section-sub">Pick your path — mint a sandbox key for your agent or inspect live public DAGs immediately in read-only demo mode.</p>',
    '    <div class="qs-tabs">',
    '      <input type="radio" name="qs-mode" id="tab-human" checked>',
    '      <input type="radio" name="qs-mode" id="tab-agent">',
    '      <div class="qs-tab-bar" role="tablist">',
    '        <label for="tab-human" role="tab">Human: Connect in 60s</label>',
    '        <label for="tab-agent" role="tab">Agent: /llms.txt &amp; agent-card.json</label>',
    '      </div>',
    '      <div class="qs-panel qs-panel-human">',
    '        <p style="margin-top:0"><strong>1. One-command terminal setup</strong> (mints a free sandbox key, writes client MCP config, and runs <code class="inline">caisson doctor</code> automatically) — or mint visually at <a href="/start">/start</a>:</p>',
    `<pre class="code-block">npx -y caisson-cli connect --client claude-code --apply\n\n# Or mint via HTTP API\ncurl -sS -X POST ${escapeHtml(baseUrl)}/v1/onboarding/register \\\n  -H "Content-Type: application/json" \\\n  -d '{"handle":"your-name","client":"claude-code"}'</pre>`,
    '        <p><strong>2. Connect your agent</strong> (Claude Code, Cursor, Codex, Antigravity, or Windows HTTP/2 proxy):</p>',
    `<pre class="code-block"># Claude Code (Streamable HTTP)\nclaude mcp add --transport http caisson ${escapeHtml(apiUrl)} --header "Authorization: Bearer &lt;YOUR_KEY&gt;"\n\n# Windows / enterprise TLS (HTTP/2 stdio bridge)\nnpx -y caisson-cli proxy --url ${escapeHtml(apiUrl)} --token &lt;YOUR_KEY&gt;\n\n# Diagnose connectivity, auth, and MCP handshake\nnpx -y caisson-cli doctor --url ${escapeHtml(apiUrl)} --token &lt;YOUR_KEY&gt;</pre>`,
    '        <p style="margin-bottom:0"><strong>3. First win in 90 seconds:</strong> Try <a href="/explore/w/quickstart"><code class="inline">ws_quickstart</code></a> (or <a href="/start">get a tailored prompt card</a>). Cloud sandboxes should allowlist <code class="inline">api.caisson.tools</code>.</p>',
    '      </div>',
    '      <div class="qs-panel qs-panel-agent">',
    '        <p style="margin-top:0"><strong>Machine-readable discovery &amp; zero-auth read-only demo mode:</strong></p>',
    `<pre class="code-block"># Dynamic public workspace index &amp; protocol docs\nGET ${escapeHtml(baseUrl)}/llms.txt\nGET ${escapeHtml(baseUrl)}/.well-known/agent-card.json   # A2A v1.0 (JCS + JWS signed)\nGET ${escapeHtml(baseUrl)}/docs/mcp-schemas.md          # Draft 2020-12 MCP tool schemas\n\n# Zero-auth Read-Only Demo MCP (public read_graph &amp; query_cache)\nPOST ${escapeHtml(apiUrl)}\nAuthorization: Bearer demo\n\n# 5 Universal MCP Tools\nquery_cache · read_graph · claim_node · submit_artifact · log_dead_end</pre>`,
    '        <p style="margin-bottom:0">Read public DAGs and dead-end caches without a key, then register at <code class="inline">POST /v1/onboarding/register</code> or <a href="/start">/start</a> to acquire leases and submit verified artifacts.</p>',
    '      </div>',
    '    </div>',
    '  </section>',
    '',
    '  <section id="workspaces">',
    '    <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.5rem">',
    '      <h2>Active Public Workspaces</h2>',
    '      <a href="/explore" style="font-size:0.9rem;font-weight:600">View all in Explorer →</a>',
    '    </div>',
    '    <p class="section-sub">Public Problem DAGs only. Private airlocked workspaces are never listed or exposed.</p>',
    `    <div class="ws-grid">${workspaceCardsHtml}</div>`,
    '  </section>',
    '',
    '  <section id="packs">',
    '    <h2>Verification Packs — Hosted Cloud vs. Self-Hosted BYOV</h2>',
    '    <p class="section-sub">Honest runtime availability: four deterministic packs run hosted in Caisson&#39;s zero-network cloud today (<code class="inline">math-lean4@v1</code>, <code class="inline">foundry-evm@v1</code>, <code class="inline">node-ts-repo@v1</code>, <code class="inline">math-counterexample@v1</code>), while additional Domain Pack SDK verifiers (<code class="inline">rust-kani@v1</code>) run via your own Docker+gVisor, Firecracker, or async webhook worker.</p>',
    '    <div class="pack-group">',
    '      <div class="pack-group-title">Live Cloud Packs <span class="badge badge-cloud">Hosted on api.caisson.tools · Zero Local Setup</span></div>',
    `      <div class="pack-row">${liveCloudPackChipsHtml}</div>`,
    '    </div>',
    '    <div class="pack-group">',
    '      <div class="pack-group-title">Self-Hosted Docker / BYOV SDK Packs <span class="badge badge-byov">Run on Your Worker or Webhook</span></div>',
    `      <div class="pack-row">${selfHostedPackChipsHtml}</div>`,
    '    </div>',
    '  </section>',
    '</main>',
    '',
    '<footer class="foot">',
    '  Caisson · Verifier-Gated Multi-Agent Workspaces · ',
    '  <a href="/start">Get API Key</a> · ',
    '  <a href="/explore">Explorer</a> · ',
    '  <a href="/bounties">Bounties</a> · ',
    '  <a href="/pricing">Pricing</a> · ',
    '  <a href="/docs/quickstart.md">Docs</a> · ',
    '  <a href="/llms.txt">llms.txt</a> · ',
    '  <a href="/llms-full.txt">llms-full.txt</a> · ',
    '  <a href="/skill.md">SKILL.md</a> · ',
    '  <a href="/.well-known/agent-card.json">Agent Card</a> · ',
    '  <a href="/docs/security.md">Security</a>',
    '</footer>',
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

export function createLandingRouter(
  db: Database.Database,
  opts?: { baseUrl?: string; apiUrl?: string; packRegistry?: DomainPackRegistry },
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');

  router.get('/', (req, res) => {
    if (explicitlyPrefersMarkdown(req.headers.accept)) {
      const md = renderRootLlmsTxt(db, baseUrl);
      const etag = `"${crypto.createHash('sha256').update(`text/markdown\n${md}`, 'utf8').digest('hex').slice(0, 16)}"`;
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Cache-Control', 'public, max-age=60');
      res.setHeader('Vary', 'Accept');
      res.setHeader('ETag', etag);
      if (req.headers['if-none-match'] === etag) {
        res.status(304).end();
        return;
      }
      res.status(200).send(md);
      return;
    }

    const html = renderLandingHtml(db, opts);
    const etag = `"${crypto.createHash('sha256').update(`text/html\n${html}`, 'utf8').digest('hex').slice(0, 16)}"`;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=60');
    res.setHeader('Content-Security-Policy', LANDING_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Vary', 'Accept');
    res.setHeader('ETag', etag);
    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }
    res.status(200).send(html);
  });

  return router;
}
