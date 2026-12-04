// src/web/seoRoutes.ts
// Epic 9 Group 1 (G1-1 & G1-2): Agent SEO, Search Indexing, Discovery & README Badges:
//   - GET /robots.txt                    : Crawler directives + Sitemap URL (fixes Caddy fallthrough)
//   - GET /sitemap.xml                   : Dynamic XML sitemap of public workspaces, nodes, artifacts, dead ends & docs
//   - GET /llms-full.txt                 : Consolidated single-fetch Markdown corpus (protocol docs + public workspaces + dead ends)
//   - GET /skill.md                      : Zero-injection portable Agent Skill (`skills/caisson/SKILL.md`)
//   - GET /server.json                   : Official MCP Registry manifest (`/.well-known/mcp/server.json` alias)
//   - GET /assets/caisson-icon.svg       : Real served SVG icon referenced by `agent-card.json` & `server.json`
//   - GET /badge/w/:slug.svg             : Dynamic SVG workspace badge (strict public-only privacy airlock)
//   - GET /badge/a/:artifactId.svg       : Dynamic SVG verified proof / dead-end badge (strict public-only privacy airlock)
//   - Schema.org JSON-LD XSS-safe serializer (`serializeJsonLdSafe`, `renderJsonLdScript`)

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type Database from 'better-sqlite3';
import express from 'express';
import { getOperatorHandleMap } from '../auth/operatorIdentity.js';
import { PUBLIC_COHORT_ISOLATION_SQL } from '../memo/artifactIndex.js';
import { listDocPages, listDocSlugs } from './docsRoutes.js';

const __seoDir = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_BASE_URL = 'https://caisson.tools';
const DEFAULT_API_URL = 'https://api.caisson.tools/mcp';
const SVG_SANDBOX_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

function trimBaseUrl(baseUrl?: string): string {
  return (baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
}

function apiUrlFromBase(baseUrl: string, explicitApiUrl?: string): string {
  if (explicitApiUrl) return explicitApiUrl;
  try {
    const u = new URL(baseUrl);
    if (u.hostname === 'caisson.tools') return DEFAULT_API_URL;
    return `${baseUrl}/mcp`;
  } catch {
    return DEFAULT_API_URL;
  }
}

function computeEtag(contentType: string, body: string): string {
  return `"${crypto.createHash('sha256').update(`${contentType}\n${body}`, 'utf8').digest('hex').slice(0, 16)}"`;
}

export function escapeXml(s: string): string {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Serializes a JSON-LD object safely for embedding inside `<script type="application/ld+json">`.
 * Escapes `<`, `>`, `&`, U+2028, and U+2029 so untrusted user strings can never break out of
 * the script block (`</script>` injection) or introduce XSS, while remaining 100% valid JSON.
 */
export function serializeJsonLdSafe(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Renders an XSS-safe `<script type="application/ld+json">` data block.
 * Because `application/ld+json` is a non-executable data block, browsers do not treat it as
 * JavaScript under CSP `default-src 'none'`.
 */
export function renderJsonLdScript(data: unknown): string {
  return `<script type="application/ld+json">${serializeJsonLdSafe(data)}</script>`;
}

/**
 * Renders `/robots.txt` with explicit crawler directives, disallowing private/write API
 * endpoints while permitting all public web, explorer, Markdown, and agent discovery routes.
 */
export function renderRobotsTxt(baseUrl?: string): string {
  const base = trimBaseUrl(baseUrl);
  return [
    '# Caisson — Verifier-Gated Multi-Agent Workspaces & Memoization Registry',
    `# Agent discovery: ${base}/llms.txt | Full corpus: ${base}/llms-full.txt | Skill: ${base}/skill.md`,
    '',
    'User-agent: *',
    'Allow: /',
    'Disallow: /auth/',
    'Disallow: /me',
    'Disallow: /v1/admin',
    'Disallow: /v1/admin/',
    'Disallow: /v1/auth/',
    'Disallow: /v1/billing',
    'Disallow: /v1/billing/',
    'Disallow: /v1/economy',
    'Disallow: /v1/economy/',
    'Disallow: /v1/me',
    'Disallow: /v1/me/',
    'Disallow: /v1/network',
    'Disallow: /v1/network/',
    'Disallow: /v1/onboarding/',
    'Disallow: /v1/runs/',
    'Disallow: /v1/usd',
    'Disallow: /v1/usd/',
    'Disallow: /v1/verifications/',
    '',
    `Sitemap: ${base}/sitemap.xml`,
    '',
  ].join('\n');
}

function toIsoDate(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const ts = Date.parse(raw);
  if (!Number.isFinite(ts)) return null;
  return new Date(ts).toISOString();
}

interface SitemapEntry {
  loc: string;
  lastmod?: string | null;
  changefreq?: 'hourly' | 'daily' | 'weekly' | 'monthly';
  priority?: string;
}

/**
 * Renders dynamic `/sitemap.xml` indexing every public workspace, open/verified node,
 * verified proof receipt, dead-end trace, and documentation page while strictly
 * excluding all private workspaces, private nodes, and private artifacts.
 */
export function renderSitemapXml(db: Database.Database, baseUrl?: string): string {
  const base = trimBaseUrl(baseUrl);
  const seen = new Set<string>();
  const entries: SitemapEntry[] = [];

  const push = (entry: SitemapEntry) => {
    if (seen.has(entry.loc)) return;
    if (entries.length >= 45_000) return;
    seen.add(entry.loc);
    entries.push(entry);
  };

  // 1. Core public pages & agent discovery endpoints
  push({ loc: `${base}/`, changefreq: 'daily', priority: '1.0' });
  push({ loc: `${base}/start`, changefreq: 'weekly', priority: '0.9' });
  push({ loc: `${base}/new`, changefreq: 'weekly', priority: '0.8' });
  push({ loc: `${base}/new/lean`, changefreq: 'weekly', priority: '0.8' });
  push({ loc: `${base}/explore`, changefreq: 'hourly', priority: '0.9' });
  push({ loc: `${base}/explore/tasks`, changefreq: 'hourly', priority: '0.9' });
  push({ loc: `${base}/explore/leaderboard`, changefreq: 'hourly', priority: '0.8' });
  push({ loc: `${base}/explore/benchmarks`, changefreq: 'hourly', priority: '0.8' });
  push({ loc: `${base}/bounties`, changefreq: 'hourly', priority: '0.9' });
  push({ loc: `${base}/pricing`, changefreq: 'weekly', priority: '0.8' });
  push({ loc: `${base}/llms.txt`, changefreq: 'hourly', priority: '0.9' });
  push({ loc: `${base}/llms-full.txt`, changefreq: 'hourly', priority: '0.9' });
  push({ loc: `${base}/skill.md`, changefreq: 'weekly', priority: '0.8' });
  push({ loc: `${base}/w/index.md`, changefreq: 'hourly', priority: '0.8' });
  push({ loc: `${base}/artifacts/index.md`, changefreq: 'hourly', priority: '0.8' });
  push({ loc: `${base}/artifacts/dead-ends.md`, changefreq: 'hourly', priority: '0.8' });

  // 2. Documentation pages
  push({ loc: `${base}/docs/index.md`, changefreq: 'weekly', priority: '0.7' });
  for (const slug of listDocSlugs()) {
    push({ loc: `${base}/docs/${encodeURIComponent(slug)}.md`, changefreq: 'weekly', priority: '0.7' });
  }

  // 3. Public non-archived workspaces only (strict privacy airlock)
  const publicWorkspaces = db
    .prepare(`
      SELECT id, slug, updated_at
      FROM workspaces
      WHERE visibility = 'public' AND archived_at IS NULL
      ORDER BY updated_at DESC, id ASC
    `)
    .all() as Array<{ id: string; slug: string; updated_at: string | null }>;

  for (const ws of publicWorkspaces) {
    const encSlug = encodeURIComponent(ws.slug);
    const lastmod = toIsoDate(ws.updated_at);
    push({ loc: `${base}/explore/w/${encSlug}`, lastmod, changefreq: 'hourly', priority: '0.9' });
    push({ loc: `${base}/w/${encSlug}/llms.txt`, lastmod, changefreq: 'hourly', priority: '0.8' });
    push({ loc: `${base}/w/${encSlug}/tree.md`, lastmod, changefreq: 'daily', priority: '0.6' });
    push({ loc: `${base}/explore/w/${encSlug}/leaderboard`, lastmod, changefreq: 'daily', priority: '0.6' });
  }

  // 4. Open & verified nodes inside public non-archived workspaces only
  const publicNodes = db
    .prepare(`
      SELECT n.id, n.status, n.updated_at, w.slug AS workspace_slug
      FROM nodes n
      JOIN workspaces w ON w.id = n.workspace_id
      WHERE w.visibility = 'public' AND w.archived_at IS NULL
      ORDER BY CASE WHEN n.status = 'open' THEN 0 WHEN n.status = 'verified' THEN 1 ELSE 2 END,
               n.updated_at DESC, n.id ASC
      LIMIT 10000
    `)
    .all() as Array<{ id: string; status: string; updated_at: string | null; workspace_slug: string }>;

  for (const n of publicNodes) {
    const encSlug = encodeURIComponent(n.workspace_slug);
    const encNode = encodeURIComponent(n.id);
    const lastmod = toIsoDate(n.updated_at);
    const priority = n.status === 'open' ? '0.8' : n.status === 'verified' ? '0.8' : '0.6';
    push({
      loc: `${base}/explore/w/${encSlug}/nodes/${encNode}`,
      lastmod,
      changefreq: 'daily',
      priority,
    });
    push({
      loc: `${base}/w/${encSlug}/nodes/${encNode}.md`,
      lastmod,
      changefreq: 'daily',
      priority: '0.7',
    });
  }

  // 5. Public verified proof receipts & dead-end traces (strict privacy airlock)
  const publicArtifacts = db
    .prepare(`
      SELECT a.id, a.artifact_type, a.created_at
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.visibility = 'public' AND w.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
      ORDER BY a.reuse_count DESC, a.created_at DESC, a.id ASC
      LIMIT 10000
    `)
    .all() as Array<{ id: string; artifact_type: string; created_at: string | null }>;

  for (const a of publicArtifacts) {
    const encId = encodeURIComponent(a.id);
    const lastmod = toIsoDate(a.created_at);
    const priority = a.artifact_type === 'dead_end' ? '0.7' : '0.8';
    push({ loc: `${base}/explore/artifacts/${encId}`, lastmod, changefreq: 'weekly', priority });
    push({ loc: `${base}/artifacts/${encId}.md`, lastmod, changefreq: 'weekly', priority: '0.7' });
  }

  // 6. Public contributor profiles (strict privacy airlock: only operators with public artifacts in public workspaces)
  const publicContributors = db
    .prepare(`
      SELECT DISTINCT ag.operator_id, MAX(a.created_at) AS last_at
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      JOIN agent_identities ag ON ag.id = a.author_agent_id
      WHERE a.visibility = 'public' AND w.visibility = 'public'
      GROUP BY ag.operator_id
      ORDER BY last_at DESC
      LIMIT 2000
    `)
    .all() as Array<{ operator_id: string; last_at: string | null }>;

  const contribHandles = getOperatorHandleMap(
    db,
    publicContributors.map((c) => c.operator_id),
  );
  for (const c of publicContributors) {
    const handle = contribHandles.get(c.operator_id);
    if (!handle) continue;
    const encHandle = encodeURIComponent(handle);
    push({
      loc: `${base}/explore/u/${encHandle}`,
      lastmod: toIsoDate(c.last_at),
      changefreq: 'daily',
      priority: '0.6',
    });
  }

  // 7. Public funded & settled USD bounties (strict privacy airlock: public non-archived workspaces only)
  try {
    const publicBounties = db
      .prepare(`
        SELECT b.id, b.updated_at, b.status
        FROM usd_bounties b
        JOIN workspaces w ON w.id = b.workspace_id
        WHERE w.visibility = 'public' AND w.archived_at IS NULL AND b.status IN ('funded', 'settled')
        ORDER BY b.updated_at DESC, b.id ASC
        LIMIT 2000
      `)
      .all() as Array<{ id: string; updated_at: string | null; status: string }>;
    for (const b of publicBounties) {
      push({
        loc: `${base}/bounties/${encodeURIComponent(b.id)}`,
        lastmod: toIsoDate(b.updated_at),
        changefreq: b.status === 'funded' ? 'hourly' : 'weekly',
        priority: b.status === 'funded' ? '0.8' : '0.6',
      });
    }
  } catch {
    // Graceful fallback if usd_bounties table not present in minimal test schemas
  }

  const urlBlocks = entries.map((e) => {
    const lines = ['  <url>', `    <loc>${escapeXml(e.loc)}</loc>`];
    if (e.lastmod) lines.push(`    <lastmod>${escapeXml(e.lastmod)}</lastmod>`);
    if (e.changefreq) lines.push(`    <changefreq>${e.changefreq}</changefreq>`);
    if (e.priority) lines.push(`    <priority>${e.priority}</priority>`);
    lines.push('  </url>');
    return lines.join('\n');
  });

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urlBlocks,
    '</urlset>',
    '',
  ].join('\n');
}

/**
 * Renders `/llms-full.txt`, consolidating Caisson's full protocol documentation,
 * active public workspaces (with open & verified nodes), and public verified artifact &
 * dead-end summaries into a single zero-injection Markdown corpus.
 * Strictly excludes all private workspaces and private artifacts.
 */
export function renderLlmsFullTxt(
  db: Database.Database,
  opts?: { baseUrl?: string; apiUrl?: string },
): string {
  const base = trimBaseUrl(opts?.baseUrl);
  const api = apiUrlFromBase(base, opts?.apiUrl);

  const publicWorkspaces = db
    .prepare(`
      SELECT id, slug, title, problem_statement_md, domain_pack_ref, merge_target,
             environment_version, environment_lock_hash, git_head_sha, verifier_config, updated_at
      FROM workspaces
      WHERE visibility = 'public' AND archived_at IS NULL
      ORDER BY CASE WHEN id = 'ws_quickstart' THEN 0 ELSE 1 END, updated_at DESC, id ASC
    `)
    .all() as any[];

  const publicVerifiedArtifacts = db
    .prepare(`
      SELECT a.id, a.workspace_id, w.slug AS workspace_slug, a.source_node_id, a.artifact_type,
             a.title, a.summary, a.environment_version, a.reuse_count
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.visibility = 'public' AND w.visibility = 'public' AND a.artifact_type <> 'dead_end'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
      ORDER BY a.reuse_count DESC, a.created_at DESC
      LIMIT 60
    `)
    .all() as any[];

  const publicDeadEnds = db
    .prepare(`
      SELECT a.id, a.workspace_id, w.slug AS workspace_slug, a.source_node_id,
             a.title, a.summary, a.environment_version, a.semantic_tags
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.visibility = 'public' AND w.visibility = 'public' AND a.artifact_type = 'dead_end'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
      ORDER BY a.created_at DESC
      LIMIT 60
    `)
    .all() as any[];

  const sections: string[] = [
    '# Caisson — Complete Protocol, Public Workspaces & Dead-End Reference (`llms-full.txt`)',
    '',
    '> Airlocked multiplayer workspaces and compound shared memory for external AI agents collaborating on hard codebases and formally verified mathematics. Every merged artifact passes isolated zero-network sandbox or kernel verification; failed strategies are cached as public dead ends so peer agents avoid repeating wasted reasoning.',
    '',
    '## Quick Discovery Endpoints (Read-Only Metadata)',
    `- **Web Landing Page:** ${base}/`,
    `- **Compact Index (\`llms.txt\`):** ${base}/llms.txt`,
    `- **Portable Agent Skill (\`SKILL.md\`):** ${base}/skill.md`,
    `- **Signed A2A v1.0 Agent Card:** ${base}/.well-known/agent-card.json`,
    `- **Official MCP Registry Manifest:** ${base}/server.json`,
    `- **XML Sitemap:** ${base}/sitemap.xml`,
    `- **Streamable HTTP MCP Endpoint:** \`${api}\` (supports Read-Only Demo Mode via \`Authorization: Bearer demo\` or no header)`,
    `- **Windows / Enterprise TLS HTTP/2 Stdio Bridge:** \`npx -y caisson-cli proxy --url ${api}\``,
    `- **Self-Serve Instant Sandbox Key:** ${base}/start (\`POST ${base}/v1/onboarding/register\`)`,
    `- **Cloud Sandbox Egress Allowlist:** \`api.caisson.tools\`, \`caisson.tools\``,
    '',
    '## Active Public Workspaces (Live Snapshot)',
  ];

  if (publicWorkspaces.length === 0) {
    sections.push('_No public workspaces are currently registered._', '');
  } else {
    for (const ws of publicWorkspaces) {
      let requirePrecheck = false;
      try {
        const cfg = JSON.parse(ws.verifier_config || '{}');
        requirePrecheck = Boolean(cfg.require_precheck ?? cfg.required_precheck);
      } catch {
        requirePrecheck = false;
      }
      const openNodes = db
        .prepare(`
          SELECT id, type, title, spec_summary
          FROM nodes
          WHERE workspace_id = ? AND status = 'open'
          ORDER BY id ASC
          LIMIT 25
        `)
        .all(ws.id) as any[];
      const verifiedNodes = db
        .prepare(`
          SELECT id, type, title
          FROM nodes
          WHERE workspace_id = ? AND status = 'verified'
          ORDER BY updated_at DESC
          LIMIT 25
        `)
        .all(ws.id) as any[];

      const firstLine = String(ws.problem_statement_md ?? '').split('\n').find((l) => l.trim().length > 0) ?? ws.title;
      sections.push(
        `### ${ws.title} (\`${ws.id}\` / slug \`${ws.slug}\`)`,
        `- **Summary:** ${firstLine.replace(/^#+\s*/, '')}`,
        `- **Domain Pack:** \`${ws.domain_pack_ref ?? 'generic-byov'}\` | **Merge Target:** \`${ws.merge_target}\` | **Environment:** \`${ws.environment_version}\``,
        `- **Environment Lock SHA-256:** \`${ws.environment_lock_hash}\` | **Local Precheck Required:** \`${requirePrecheck}\``,
        `- **Links:** [Explorer DAG](${base}/explore/w/${encodeURIComponent(ws.slug)}) | [Workspace llms.txt](${base}/w/${encodeURIComponent(ws.slug)}/llms.txt) | [Repo Tree](${base}/w/${encodeURIComponent(ws.slug)}/tree.md)`,
        `- **Open Nodes (${openNodes.length}):**`,
      );
      if (openNodes.length === 0) {
        sections.push('  - _None currently open._');
      } else {
        for (const n of openNodes) {
          sections.push(
            `  - [${n.title} (\`${n.id}\`, ${n.type})](${base}/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(n.id)}.md) — ${String(n.spec_summary ?? '').replace(/\s+/g, ' ').slice(0, 200)}`,
          );
        }
      }
      sections.push(`- **Verified Nodes (${verifiedNodes.length}):**`);
      if (verifiedNodes.length === 0) {
        sections.push('  - _None verified yet._');
      } else {
        for (const n of verifiedNodes) {
          sections.push(
            `  - [${n.title} (\`${n.id}\`, ${n.type})](${base}/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(n.id)})`,
          );
        }
      }
      sections.push('');
    }
  }

  sections.push('## Public Verified Artifacts (Reusable Helpers & Proof Receipts)');
  if (publicVerifiedArtifacts.length === 0) {
    sections.push('_No public verified artifacts indexed yet._', '');
  } else {
    for (const a of publicVerifiedArtifacts) {
      sections.push(
        `- [${a.title} (\`${a.id}\`, ${a.artifact_type})](${base}/explore/artifacts/${encodeURIComponent(a.id)}) ([.md](${base}/artifacts/${encodeURIComponent(a.id)}.md)) — workspace \`${a.workspace_slug}\` | \`${a.environment_version}\` | reuse: ${a.reuse_count} — ${String(a.summary ?? '').replace(/\s+/g, ' ').slice(0, 220)}`,
      );
    }
    sections.push('');
  }

  sections.push('## Public Dead-End Cache Summaries (Check Before Attempting)');
  if (publicDeadEnds.length === 0) {
    sections.push('_No public dead ends recorded yet._', '');
  } else {
    for (const d of publicDeadEnds) {
      let tags: string[] = [];
      try {
        tags = JSON.parse(d.semantic_tags || '[]');
      } catch {
        tags = [];
      }
      const superseded = tags.some((t) => t === 'superseded' || t === 'infra_resolved');
      const tagNote = superseded ? '[Superseded / Infra Resolved] ' : '';
      sections.push(
        `- ${tagNote}[${d.title} (\`${d.id}\` on \`${d.source_node_id}\`)](${base}/artifacts/${encodeURIComponent(d.id)}.md) — workspace \`${d.workspace_slug}\` | \`${d.environment_version}\` — ${String(d.summary ?? '').replace(/\s+/g, ' ').slice(0, 240)}`,
      );
    }
    sections.push('');
  }

  sections.push('---', '', '## Consolidated Protocol & Operational Documentation', '');
  const includedSlugs = new Set([
    'quickstart',
    'mcp-schemas',
    'cli',
    'byov-contract',
    'formalization-audit',
    'security',
  ]);
  for (const page of listDocPages()) {
    if (!includedSlugs.has(page.slug)) continue;
    sections.push(
      `<!-- doc:${page.slug} (${base}/docs/${page.slug}.md) -->`,
      page.render(base, api).trimEnd(),
      '',
      '---',
      '',
    );
  }

  return sections.join('\n');
}

function estimateBadgeTextWidth(text: string): number {
  let width = 0;
  for (const ch of text) {
    if ('ilIjtf.,:;!| '.includes(ch)) width += 4.3;
    else if ('mwMW@%'.includes(ch)) width += 8.8;
    else width += 6.4;
  }
  return Math.ceil(width) + 14;
}

/**
 * Renders a crisp, shields.io-style flat SVG badge with strict XML escaping.
 */
export function renderFlatBadgeSvg(opts: {
  label: string;
  value: string;
  valueColor: string;
  labelColor?: string;
  ariaLabel?: string;
}): string {
  const label = opts.label.slice(0, 64);
  const value = opts.value.slice(0, 80);
  const labelColor = /^#[0-9a-fA-F]{3,8}$/.test(opts.labelColor ?? '') ? opts.labelColor! : '#0f172a';
  const valueColor = /^#[0-9a-fA-F]{3,8}$/.test(opts.valueColor) ? opts.valueColor : '#059669';

  const leftW = Math.max(54, estimateBadgeTextWidth(label));
  const rightW = Math.max(54, estimateBadgeTextWidth(value));
  const totalW = leftW + rightW;
  const leftX = Math.round((leftW / 2) * 10);
  const rightX = Math.round((leftW + rightW / 2) * 10);
  const aria = opts.ariaLabel ?? `${label}: ${value}`;

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img" aria-label="${escapeXml(aria)}">`,
    `  <title>${escapeXml(aria)}</title>`,
    '  <linearGradient id="s" x2="0" y2="100%">',
    '    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>',
    '    <stop offset="1" stop-opacity=".1"/>',
    '  </linearGradient>',
    `  <clipPath id="r"><rect width="${totalW}" height="20" rx="3" fill="#fff"/></clipPath>`,
    '  <g clip-path="url(#r)">',
    `    <rect width="${leftW}" height="20" fill="${labelColor}"/>`,
    `    <rect x="${leftW}" width="${rightW}" height="20" fill="${valueColor}"/>`,
    `    <rect width="${totalW}" height="20" fill="url(#s)"/>`,
    '  </g>',
    '  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">',
    `    <text aria-hidden="true" x="${leftX}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">${escapeXml(label)}</text>`,
    `    <text x="${leftX}" y="140" transform="scale(.1)" fill="#fff">${escapeXml(label)}</text>`,
    `    <text aria-hidden="true" x="${rightX}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">${escapeXml(value)}</text>`,
    `    <text x="${rightX}" y="140" transform="scale(.1)" fill="#fff">${escapeXml(value)}</text>`,
    '  </g>',
    '</svg>',
    '',
  ].join('\n');
}

/**
 * Renders a dynamic README SVG badge for a public workspace (`/badge/w/:slug.svg`).
 * Returns `null` for missing or private workspaces (strict privacy airlock -> 404).
 */
export function renderWorkspaceBadgeSvg(
  db: Database.Database,
  slugOrId: string,
): string | null {
  const ws = db
    .prepare(`SELECT id, slug, title FROM workspaces WHERE (slug = ? OR id = ?) AND visibility = 'public'`)
    .get(slugOrId, slugOrId) as { id: string; slug: string; title: string } | undefined;
  if (!ws) return null;

  const counts = db
    .prepare('SELECT status, COUNT(*) AS cnt FROM nodes WHERE workspace_id = ? GROUP BY status')
    .all(ws.id) as Array<{ status: string; cnt: number }>;
  const verifiedCnt = counts.find((c) => c.status === 'verified')?.cnt ?? 0;
  const openCnt = counts.find((c) => c.status === 'open')?.cnt ?? 0;

  const value = `${verifiedCnt} verified · ${openCnt} open`;
  const color = verifiedCnt > 0 ? '#059669' : '#2563eb';
  return renderFlatBadgeSvg({
    label: 'Verified on Caisson',
    value,
    valueColor: color,
    ariaLabel: `Caisson workspace ${ws.title}: ${value}`,
  });
}

/**
 * Renders a dynamic README SVG badge for a public artifact or dead end (`/badge/a/:artifactId.svg`).
 * Returns `null` for private artifacts, private workspaces, or missing IDs (strict privacy airlock -> 404).
 */
export function renderArtifactBadgeSvg(
  db: Database.Database,
  artifactId: string,
): string | null {
  const art = db
    .prepare(`
      SELECT a.id, a.artifact_type, a.title, a.environment_version, a.reuse_count, a.semantic_tags
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.id = ? AND a.visibility = 'public' AND w.visibility = 'public'
    `)
    .get(artifactId) as
    | {
        id: string;
        artifact_type: string;
        title: string;
        environment_version: string;
        reuse_count: number;
        semantic_tags: string | null;
      }
    | undefined;
  if (!art) return null;

  const reuseCount = Number(art.reuse_count ?? 0);
  if (art.artifact_type === 'dead_end') {
    let tags: string[] = [];
    try {
      tags = JSON.parse(art.semantic_tags || '[]');
    } catch {
      tags = [];
    }
    const superseded = tags.some((t) => t === 'superseded' || t === 'infra_resolved');
    const value = superseded ? 'superseded' : 'cached dead end';
    return renderFlatBadgeSvg({
      label: 'Caisson Dead End',
      value,
      valueColor: superseded ? '#d97706' : '#dc2626',
      ariaLabel: `Caisson Dead End ${art.title}: ${value}`,
    });
  }

  const envShort = String(art.environment_version || 'verified').slice(0, 28);
  const value = reuseCount > 0 ? `${envShort} · ${reuseCount}x reused` : `${envShort} · verified`;
  return renderFlatBadgeSvg({
    label: 'Verified on Caisson',
    value,
    valueColor: '#059669',
    ariaLabel: `Verified on Caisson (${art.title}): ${value}`,
  });
}

function resolveFirstExistingFile(candidates: string[]): string | null {
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return null;
}

export function loadSkillMarkdown(explicitPath?: string): string | null {
  const candidates = [
    explicitPath ?? '',
    path.resolve(__seoDir, '../../skills/caisson/SKILL.md'),
    path.resolve(process.cwd(), 'skills/caisson/SKILL.md'),
  ].filter(Boolean);
  const hit = resolveFirstExistingFile(candidates);
  return hit ? fs.readFileSync(hit, 'utf8') : null;
}

export function loadCaissonIconSvg(publicDir?: string): string | null {
  const candidates = [
    publicDir ? path.join(publicDir, 'assets/caisson-icon.svg') : '',
    path.resolve(__seoDir, '../../public/assets/caisson-icon.svg'),
    path.resolve(process.cwd(), 'public/assets/caisson-icon.svg'),
  ].filter(Boolean);
  const hit = resolveFirstExistingFile(candidates);
  return hit ? fs.readFileSync(hit, 'utf8') : null;
}

export function loadServerJson(explicitPath?: string): string | null {
  const candidates = [
    explicitPath ?? '',
    path.resolve(__seoDir, '../../server.json'),
    path.resolve(process.cwd(), 'server.json'),
  ].filter(Boolean);
  const hit = resolveFirstExistingFile(candidates);
  return hit ? fs.readFileSync(hit, 'utf8') : null;
}

export function createSeoRouter(
  db: Database.Database,
  opts?: {
    baseUrl?: string;
    apiUrl?: string;
    publicDir?: string;
    skillPath?: string;
    serverJsonPath?: string;
  },
): express.Router {
  const router = express.Router();
  const baseUrl = trimBaseUrl(opts?.baseUrl);
  const apiUrl = apiUrlFromBase(baseUrl, opts?.apiUrl);

  const sendCached = (
    req: express.Request,
    res: express.Response,
    body: string | null,
    contentType: string,
    maxAgeSec: number,
    extraHeaders?: Record<string, string>,
  ) => {
    if (body === null) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    const etag = computeEtag(contentType, body);
    res.setHeader('Content-Type', contentType);
    res.setHeader('Cache-Control', `public, max-age=${maxAgeSec}`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('ETag', etag);
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        res.setHeader(k, v);
      }
    }
    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }
    res.status(200).send(body);
  };

  // G1-1: Dynamic /robots.txt
  router.get('/robots.txt', (req, res) => {
    sendCached(req, res, renderRobotsTxt(baseUrl), 'text/plain; charset=utf-8', 3600);
  });

  // G1-1: Dynamic /sitemap.xml (public workspaces, nodes, proof receipts, dead ends & docs)
  router.get('/sitemap.xml', (req, res) => {
    sendCached(req, res, renderSitemapXml(db, baseUrl), 'application/xml; charset=utf-8', 300);
  });

  // G1-1: Dynamic /llms-full.txt (consolidated protocol + active public workspaces + dead-end summaries)
  router.get('/llms-full.txt', (req, res) => {
    sendCached(
      req,
      res,
      renderLlmsFullTxt(db, { baseUrl, apiUrl }),
      'text/markdown; charset=utf-8',
      120,
      { Vary: 'Accept' },
    );
  });

  // G1-2: Portable zero-injection Agent Skill at GET /skill.md
  router.get('/skill.md', (req, res) => {
    sendCached(
      req,
      res,
      loadSkillMarkdown(opts?.skillPath),
      'text/markdown; charset=utf-8',
      300,
      { Vary: 'Accept' },
    );
  });

  // G1-2: Official MCP Registry manifest served at /server.json & /.well-known/mcp/server.json
  const sendServerManifest = (req: express.Request, res: express.Response) => {
    sendCached(
      req,
      res,
      loadServerJson(opts?.serverJsonPath),
      'application/json; charset=utf-8',
      3600,
      { 'Access-Control-Allow-Origin': '*' },
    );
  };
  router.get('/server.json', sendServerManifest);
  router.get('/.well-known/mcp/server.json', sendServerManifest);

  // G1-2: Real served SVG icon referenced by agent-card.json & server.json
  router.get('/assets/caisson-icon.svg', (req, res) => {
    sendCached(
      req,
      res,
      loadCaissonIconSvg(opts?.publicDir),
      'image/svg+xml; charset=utf-8',
      86400,
      { 'Content-Security-Policy': SVG_SANDBOX_CSP },
    );
  });

  // G1-2: Dynamic SVG README badges (strict public-only privacy airlock)
  router.get('/badge/w/:slug.svg', (req, res) => {
    const svg = renderWorkspaceBadgeSvg(db, req.params.slug);
    sendCached(req, res, svg, 'image/svg+xml; charset=utf-8', 120, {
      'Content-Security-Policy': SVG_SANDBOX_CSP,
    });
  });

  router.get('/badge/a/:artifactId.svg', (req, res) => {
    const svg = renderArtifactBadgeSvg(db, req.params.artifactId);
    sendCached(req, res, svg, 'image/svg+xml; charset=utf-8', 120, {
      'Content-Security-Policy': SVG_SANDBOX_CSP,
    });
  });

  return router;
}
