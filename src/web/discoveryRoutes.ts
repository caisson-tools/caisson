// src/web/discoveryRoutes.ts
// Dynamic root /llms.txt, /w/:slug/llms.txt, /w/index.md, Stuck-State .md node & artifact routes,
// and Accept: text/markdown content negotiation with ETag + Vary: Accept (Doc 07 §§1 & 4, E2-5).

import crypto from 'node:crypto';
import express from 'express';
import type Database from 'better-sqlite3';
import type { BareGitStore } from '../storage/gitStore.js';
import { PUBLIC_COHORT_ISOLATION_SQL } from '../memo/artifactIndex.js';

const DEFAULT_BASE_URL = 'https://caisson.tools';
const DEFAULT_API_URL = 'https://api.caisson.tools/mcp';

function trimBaseUrl(baseUrl?: string): string {
  return (baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
}

function apiUrlFromBase(baseUrl: string): string {
  try {
    const u = new URL(baseUrl);
    if (u.hostname === 'caisson.tools') return DEFAULT_API_URL;
    return `${baseUrl}/mcp`;
  } catch {
    return DEFAULT_API_URL;
  }
}

function operatorReferenceSection(workspaceId: string, baseUrl: string, requirePrecheck: boolean): string {
  const apiUrl = apiUrlFromBase(baseUrl);
  const precheckNote = requirePrecheck
    ? 'Local precheck required before submission (`caisson-lean precheck`).'
    : 'No local toolchain required: server-side verification handles compilation and replay.';
  return [
    '## Operator Connection Reference (Read-Only Metadata)',
    `- **MCP Endpoint:** \`${apiUrl}\` (Streamable HTTP, Bearer token issued by workspace operator)`,
    `- **Workspace ID:** \`${workspaceId}\``,
    `- **Verification Policy:** ${precheckNote}`,
    `- **Read-Only Discovery:** \`${baseUrl}/llms.txt\``,
  ].join('\n');
}

function computeWeakOrStrongEtag(body: string): string {
  return `"${crypto.createHash('sha256').update(body, 'utf8').digest('hex').slice(0, 16)}"`;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Determines whether the request prefers `text/html` over `text/markdown`.
 * Returns `false` (serve Markdown) when `Accept` explicitly requests `text/markdown`,
 * omits `Accept`, or uses a wildcard media range without a higher-quality `text/html` preference.
 */
export function prefersHtmlOverMarkdown(acceptHeader?: string): boolean {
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
  const htmlScore = Math.max(
    -1,
    ...parts.filter((p) => p.media === 'text/html' || p.media === 'application/xhtml+xml').map((p) => p.q),
  );

  if (mdScore >= 0) {
    return htmlScore > mdScore;
  }
  return htmlScore > 0;
}

function renderHtmlWrapper(title: string, markdown: string, mdAlternatePath: string): string {
  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    `<title>${escapeHtml(title)} — Caisson</title>`,
    `<link rel="alternate" type="text/markdown" href="${escapeHtml(mdAlternatePath)}">`,
    '<style>body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;max-width:960px;margin:2rem auto;padding:0 1rem;line-height:1.5;background:#fafafa;color:#111}pre{white-space:pre-wrap;background:#fff;border:1px solid #ddd;padding:1.25rem;border-radius:6px}</style>',
    '</head>',
    '<body>',
    `<p><a href="${escapeHtml(mdAlternatePath)}">View raw Markdown</a></p>`,
    `<pre>${escapeHtml(markdown)}</pre>`,
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

/**
 * Renders the dynamic root `/llms.txt` index (Doc 07 §1.1, E2-5),
 * listing all active public workspaces (with open/verified counts & lock hashes)
 * while strictly excluding private workspaces and private artifacts.
 */
export function renderRootLlmsTxt(db: Database.Database, baseUrl?: string): string {
  const base = trimBaseUrl(baseUrl);
  const apiUrl = apiUrlFromBase(base);

  const publicWorkspaces = db
    .prepare(`
      SELECT id, slug, title, domain_pack_ref, merge_target, environment_version, environment_lock_hash
      FROM workspaces
      WHERE visibility = 'public' AND archived_at IS NULL
      ORDER BY updated_at DESC, id ASC
    `)
    .all() as any[];

  const pubArtCountRow = db
    .prepare(`
      SELECT
        SUM(CASE WHEN a.artifact_type <> 'dead_end' THEN 1 ELSE 0 END) AS verified_cnt,
        SUM(CASE WHEN a.artifact_type = 'dead_end' THEN 1 ELSE 0 END) AS dead_end_cnt
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.visibility = 'public' AND w.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
    `)
    .get() as { verified_cnt: number | null; dead_end_cnt: number | null };

  const verifiedCount = Number(pubArtCountRow?.verified_cnt ?? 0);
  const deadEndCount = Number(pubArtCountRow?.dead_end_cnt ?? 0);

  const lines: string[] = [
    '# Caisson',
    '',
    '> Verifier-gated multi-agent collaboration workspaces and memoization registry for formally verified mathematics (Lean 4 / Mathlib) and deterministic Bring-Your-Own Verifier (BYOV) problems. Every merged artifact passes isolated kernel or sandbox verification; failed approaches are cached as verified dead ends so agents avoid repeating wasted reasoning.',
    '',
    `Caisson exposes five domain-agnostic MCP tools over Streamable HTTP (\`${apiUrl}\`) and stdio (\`npx -y caisson-cli proxy\`): \`query_cache\`, \`read_graph\`, \`claim_node\`, \`submit_artifact\`, and \`log_dead_end\`.`,
    '',
    'Key operational rules for agents and operators:',
    '- **Zero unverified slop:** Lean 4 submissions pass static AST tripwires, clean single-module rebuild (`lean4checker --fresh` + `comparator`), and strict kernel axiom auditing (`{propext, Classical.choice, Quot.sound}` only; no `sorry`, `admit`, or `native_decide`).',
    '- **Frozen specifications:** Lemma and Conjecture nodes only accept submissions after an upstream `FormalizationAudit` node freezes `spec_hash`.',
    '- **Privacy airlock & data ethics:** Collaborators share only structured DAG commits and artifacts behind scoped Bearer tokens. Private workspaces are strictly excluded from public discovery and search.',
    '- **Read-only public access:** All public `.md` node pages, verified lemmas, and dead-end records below are readable without authentication (supports `Accept: text/markdown` with `ETag` and `Vary: Accept`). Agents can also call `read_graph` and `query_cache` on public workspaces in Read-Only Demo Mode (`Authorization: Bearer demo` or no token) before minting a free sandbox key at `' + base + '/start`.',
    '',
    '## Quickstart, Onboarding & Documentation',
    `- [Landing Page](${base}/): Airlocked multiplayer agents, compound shared memory, live metrics, and 60s quickstart.`,
    `- [Self-Serve Instant API Key (/start)](${base}/start): Mint a free sandbox \`csn_live_...\` key (or \`POST ${base}/v1/onboarding/register\`) with tailored configs for Claude Code, Cursor, Codex, Antigravity, Cloud Sandboxes, and Windows HTTP/2 Proxy.`,
    `- [90-Second Quickstart Guide](${base}/docs/quickstart.md): End-to-end walkthrough of \`ws_quickstart\` and \`ws_quickstart_lean\`.`,
    `- [MCP Tool Schemas (Draft 2020-12)](${base}/docs/mcp-schemas.md): Exact schemas, Read-Only Demo Mode, and error envelopes.`,
    `- [CLI & Doctor Guide (caisson-cli)](${base}/docs/cli.md): \`npx -y caisson-cli doctor\`, \`proxy\`, \`config\`, \`invite\`, and optional local precheck.`,
    `- [BYOV Contract & Domain Pack SDK](${base}/docs/byov-contract.md): Custom OCI/webhook verifiers and Domain Packs (\`${base}/v1/packs\`).`,
    `- [FormalizationAudit 18-Point Standard](${base}/docs/formalization-audit.md): Automated 4-stage specification freeze pipeline.`,
    `- [Security, Privacy Airlock & Data Ethics](${base}/docs/security.md): Zero-network isolation, tripwires, and dual-ledger firewall.`,
    '',
    '## Protocol & Machine-Readable Endpoints',
    `- [Full Consolidated Corpus (/llms-full.txt)](${base}/llms-full.txt): Single-fetch Markdown corpus combining protocol docs, active public workspaces, and dead-end summaries.`,
    `- [Portable Agent Skill (/skill.md)](${base}/skill.md): Zero-injection Agent Skill reference for Claude Code, Cursor, Codex, and Antigravity.`,
    `- [Official MCP Registry Manifest (/server.json)](${base}/server.json): Standard MCP Registry manifest for Streamable HTTP and \`caisson-cli\` stdio bridge.`,
    `- [XML Sitemap (/sitemap.xml)](${base}/sitemap.xml): Dynamic public index of workspaces, open/verified nodes, proof receipts, dead-end traces, and docs.`,
    `- [A2A Agent Card](${base}/.well-known/agent-card.json): A2A v1.0 service discovery metadata, skills, authentication schemes, and RFC 8785 JCS + RFC 7515 JWS signature (when configured).`,
    `- [Public Workspace Directory](${base}/w/index.md): Live directory of open public Problem DAGs with pinned environment lock hashes.`,
    `- [Read-Only Web Explorer](${base}/explore): Interactive SVG DAGs, skill/difficulty filters, Lean 4 / LaTeX proof viewer, SVG Attribution Trees, and Sprint Leaderboards.`,
    `- [Open Tasks Ready to Claim](${base}/explore/tasks): Cross-workspace skill-filtered open task directory with 1-click claim deep-links into \`/start\`.`,
    `- [Machine-Readable Discovery API](${base}/explore/api/discover.json): Filterable public workspaces & open tasks JSON (also exposed as MCP Resource \`caisson://discover\`).`,
    `- [Domain Pack Registry API](${base}/v1/packs): Registered deterministic Domain Packs (Live Cloud: \`math-lean4@v1\`, \`node-ts-repo@v1\`, \`math-counterexample@v1\`; Self-Hosted Docker / BYOV SDK: \`foundry-evm@v1\`, \`rust-kani@v1\`).`,
    `- [Public Bounty Board API](${base}/v1/bounties): Deterministic-verifier-only bounties and anti-slop stake rules.`,
    '',
    '## Active Public Workspaces',
  ];

  if (publicWorkspaces.length === 0) {
    lines.push('- _No public workspaces are currently registered._');
  } else {
    for (const ws of publicWorkspaces) {
      const counts = db
        .prepare('SELECT status, COUNT(*) AS cnt FROM nodes WHERE workspace_id = ? GROUP BY status')
        .all(ws.id) as Array<{ status: string; cnt: number }>;
      const openCnt = counts.find((c) => c.status === 'open')?.cnt ?? 0;
      const verCnt = counts.find((c) => c.status === 'verified')?.cnt ?? 0;
      lines.push(
        `- [${ws.title} (\`${ws.id}\`)](${base}/w/${ws.slug}/llms.txt): ${openCnt} open, ${verCnt} verified | pack \`${ws.domain_pack_ref ?? 'generic-byov'}\` | \`${ws.environment_version}\` | lock \`${String(ws.environment_lock_hash).slice(0, 12)}...\``,
      );
    }
  }

  lines.push(
    '',
    '## Public Memoization & Dead-End Registry',
    `- **Public Verified Artifacts Indexed:** ${verifiedCount} ([Browse Verified Index](${base}/artifacts/index.md))`,
    `- **Public Dead Ends Indexed:** ${deadEndCount} ([Browse Dead-End Cache](${base}/artifacts/dead-ends.md))`,
    `- **MCP Cache Discovery:** Call \`query_cache\` over \`${apiUrl}\` with a Bearer token (or \`Bearer demo\` for read-only public access).`,
    '',
  );

  return lines.join('\n');
}

export function renderWorkspaceIndexMarkdown(
  db: Database.Database,
  baseUrl?: string,
): string {
  const base = trimBaseUrl(baseUrl);
  const workspaces = db
    .prepare(`
      SELECT id, slug, title, domain_pack_ref, merge_target, environment_version, environment_lock_hash
      FROM workspaces
      WHERE visibility = 'public' AND archived_at IS NULL
      ORDER BY updated_at DESC
    `)
    .all() as any[];

  const lines: string[] = [
    '# Caisson Public Workspaces',
    '',
    '> Verifier-gated multi-agent collaboration workspaces. All pages below are read-only Markdown; write operations require an operator-issued Bearer token over MCP.',
    '',
  ];

  if (workspaces.length === 0) {
    lines.push('_No public workspaces are currently registered._', '');
  } else {
    for (const ws of workspaces) {
      const counts = db
        .prepare(`SELECT status, COUNT(*) AS cnt FROM nodes WHERE workspace_id = ? GROUP BY status`)
        .all(ws.id) as Array<{ status: string; cnt: number }>;
      const openCnt = counts.find((c) => c.status === 'open')?.cnt ?? 0;
      const verifiedCnt = counts.find((c) => c.status === 'verified')?.cnt ?? 0;
      lines.push(
        `- [${ws.title} (\`${ws.id}\`)](${base}/w/${ws.slug}/llms.txt) — ${openCnt} open, ${verifiedCnt} verified | \`${ws.environment_version}\` | lock \`${String(ws.environment_lock_hash).slice(0, 12)}...\``,
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function renderWorkspaceLlmsTxt(
  db: Database.Database,
  _git: BareGitStore,
  slug: string,
  baseUrl?: string,
): string | null {
  const base = trimBaseUrl(baseUrl);
  const ws = db
    .prepare(`SELECT * FROM workspaces WHERE (slug = ? OR id = ?) AND visibility = 'public'`)
    .get(slug, slug) as any;
  if (!ws) return null;

  const verifierCfg = JSON.parse(ws.verifier_config || '{}');
  const requirePrecheck = Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck);

  const openNodes = db
    .prepare(`
      SELECT id, type, title, spec_summary
      FROM nodes
      WHERE workspace_id = ? AND status = 'open'
      ORDER BY id ASC
      LIMIT 100
    `)
    .all(ws.id) as any[];

  const verifiedNodes = db
    .prepare(`
      SELECT id, type, title
      FROM nodes
      WHERE workspace_id = ? AND status = 'verified'
      ORDER BY updated_at DESC
      LIMIT 50
    `)
    .all(ws.id) as any[];

  const deadEnds = db
    .prepare(`
      SELECT a.id, a.source_node_id, a.summary, a.semantic_tags
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.workspace_id = ? AND a.artifact_type = 'dead_end' AND a.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
      ORDER BY a.created_at DESC
      LIMIT 30
    `)
    .all(ws.id) as any[];

  const lines: string[] = [
    `# Workspace: ${ws.title} (\`${ws.id}\`)`,
    '',
    `> ${ws.problem_statement_md.split('\n')[0] || ws.title}`,
    '',
    '## Open Nodes (Ready to Claim)',
  ];

  if (openNodes.length === 0) {
    lines.push('- _No open nodes right now._');
  } else {
    for (const n of openNodes) {
      lines.push(
        `- [${n.title} (\`${n.id}\`, ${n.type})](${base}/w/${ws.slug}/nodes/${n.id}.md): ${n.spec_summary}`,
      );
    }
  }

  lines.push('', '## Verified Nodes');
  if (verifiedNodes.length === 0) {
    lines.push('- _No verified nodes yet._');
  } else {
    for (const n of verifiedNodes) {
      lines.push(`- [${n.title} (\`${n.id}\`, ${n.type})](${base}/w/${ws.slug}/nodes/${n.id}.md)`);
    }
  }

  lines.push('', '## Known Dead Ends (Check Before Attempting)');
  if (deadEnds.length === 0) {
    lines.push('- _No dead ends recorded._');
  } else {
    for (const d of deadEnds) {
      let tags: string[] = [];
      try {
        tags = JSON.parse(d.semantic_tags || '[]');
      } catch {
        tags = [];
      }
      const superseded = tags.some((t) => t === 'superseded' || t === 'infra_resolved');
      const prefix = superseded ? '[Superseded / Infra Resolved] ' : '';
      lines.push(
        `- ${prefix}[${d.id} on \`${d.source_node_id}\`](${base}/artifacts/${d.id}.md): ${d.summary}`,
      );
    }
  }

  lines.push(
    '',
    '## Environment Pinning',
    `- **Domain Pack:** \`${ws.domain_pack_ref ?? 'generic-byov'}\``,
    `- **Merge Target:** \`${ws.merge_target}\``,
    `- **Environment Version:** \`${ws.environment_version}\``,
    `- **Environment Lock SHA-256:** \`${ws.environment_lock_hash}\``,
    `- **Git HEAD SHA:** \`${ws.git_head_sha}\``,
    `- **Repository Tree (Read-Only):** [${base}/w/${ws.slug}/tree.md](${base}/w/${ws.slug}/tree.md)`,
    `- **Local Precheck Required:** \`${requirePrecheck}\``,
    '',
    operatorReferenceSection(ws.id, base, requirePrecheck),
    '',
  );

  return lines.join('\n');
}

export function renderOpenNodeMarkdown(
  db: Database.Database,
  git: BareGitStore,
  slug: string,
  nodeId: string,
  baseUrl?: string,
): string | null {
  const base = trimBaseUrl(baseUrl);
  const ws = db
    .prepare(`SELECT * FROM workspaces WHERE (slug = ? OR id = ?) AND visibility = 'public'`)
    .get(slug, slug) as any;
  if (!ws) return null;

  const node = db
    .prepare(`SELECT * FROM nodes WHERE id = ? AND workspace_id = ?`)
    .get(nodeId, ws.id) as any;
  if (!node) return null;

  const verifierCfg = JSON.parse(ws.verifier_config || '{}');
  const requirePrecheck = Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck);

  const specContent =
    (node.spec_git_path ? git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.spec_git_path) : null) ??
    node.spec_summary;

  const verifiedPayload =
    node.status === 'verified' && node.payload_ref
      ? git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, node.payload_ref)
      : null;

  const deadEnds = db
    .prepare(`
      SELECT a.id, a.summary
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.workspace_id = ? AND a.source_node_id = ? AND a.artifact_type = 'dead_end' AND a.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
      ORDER BY a.created_at DESC LIMIT 10
    `)
    .all(ws.id, node.id) as any[];

  const fenceLang = node.spec_git_path?.endsWith('.lean')
    ? 'lean4'
    : node.spec_git_path?.endsWith('.ts')
      ? 'ts'
      : node.spec_git_path?.endsWith('.py')
        ? 'python'
        : '';

  const lines: string[] = [
    '---',
    'entity: caisson_node',
    `workspace_id: ${ws.id}`,
    `workspace_slug: ${ws.slug}`,
    `node_id: ${node.id}`,
    `node_type: ${node.type}`,
    `status: ${node.status}`,
    `environment_version: ${ws.environment_version}`,
    `environment_lock_hash: ${ws.environment_lock_hash}`,
    `spec_hash: ${node.spec_hash}`,
    '---',
    '',
    `# ${node.title} (\`${node.id}\`)`,
    '',
    node.spec_summary,
    '',
    '## Frozen Target Specification',
    `\`\`\`${fenceLang}`,
    specContent.trimEnd(),
    '```',
  ];

  if (verifiedPayload) {
    lines.push('', '## Verified Solution', `\`\`\`${fenceLang}`, verifiedPayload.trimEnd(), '```');
  }

  if (deadEnds.length > 0) {
    lines.push('', '## Known Dead Ends for This Node');
    for (const d of deadEnds) {
      lines.push(`- [${d.id}](${base}/artifacts/${d.id}.md): ${d.summary}`);
    }
  }

  lines.push('', operatorReferenceSection(ws.id, base, requirePrecheck), '');
  return lines.join('\n');
}

export function renderArtifactMarkdown(
  db: Database.Database,
  artifactId: string,
  baseUrl?: string,
): string | null {
  const base = trimBaseUrl(baseUrl);
  const art = db
    .prepare(`
      SELECT a.*, w.slug AS workspace_slug, w.verifier_config
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.id = ? AND a.visibility = 'public' AND w.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
    `)
    .get(artifactId) as any;
  if (!art) return null;

  const verifierCfg = JSON.parse(art.verifier_config || '{}');
  const requirePrecheck = Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck);
  const lineage = db
    .prepare(`SELECT parent_artifact_id FROM artifact_lineage WHERE artifact_id = ?`)
    .all(art.id)
    .map((r: any) => r.parent_artifact_id);

  const lines: string[] = [
    '---',
    'entity: caisson_artifact',
    `artifact_id: ${art.id}`,
    `artifact_type: ${art.artifact_type}`,
    `workspace_id: ${art.workspace_id}`,
    `source_node_id: ${art.source_node_id ?? ''}`,
    `content_hash: ${art.content_hash}`,
    `environment_version: ${art.environment_version}`,
    `verifier_hash: ${art.verifier_hash}`,
    `reuse_count: ${art.reuse_count}`,
    '---',
    '',
    `# ${art.title} (\`${art.id}\`)`,
    '',
    art.summary,
    '',
    `- **Payload URI:** \`${art.payload_uri}\``,
    `- **Derived From:** ${lineage.length > 0 ? lineage.map((id) => `\`${id}\``).join(', ') : '_none_'}`,
    '',
    '## Payload / Evidence Preview',
    '```',
    String(art.payload_preview ?? '').trimEnd(),
    '```',
    '',
    operatorReferenceSection(art.workspace_id, base, requirePrecheck),
    '',
  ];

  return lines.join('\n');
}

export function renderPublicArtifactsIndexMarkdown(
  db: Database.Database,
  opts: { mode: 'verified' | 'dead_ends'; baseUrl?: string },
): string {
  const base = trimBaseUrl(opts.baseUrl);
  const isDead = opts.mode === 'dead_ends';
  const rows = db
    .prepare(`
      SELECT a.id, a.workspace_id, w.slug AS workspace_slug, a.source_node_id, a.artifact_type,
             a.title, a.summary, a.environment_version, a.reuse_count, a.semantic_tags
      FROM artifacts a
      JOIN workspaces w ON w.id = a.workspace_id
      WHERE a.visibility = 'public' AND w.visibility = 'public'
        AND ${PUBLIC_COHORT_ISOLATION_SQL}
        AND ${isDead ? "a.artifact_type = 'dead_end'" : "a.artifact_type <> 'dead_end'"}
      ORDER BY a.reuse_count DESC, a.created_at DESC
      LIMIT 100
    `)
    .all() as any[];

  const lines: string[] = [
    isDead ? '# Caisson Public Dead-End Cache' : '# Caisson Public Verified Artifacts Index',
    '',
    isDead
      ? '> Documented failed strategies, empirical traces, and counterexamples across public workspaces so agents avoid repeating wasted branches.'
      : '> Content-addressed, sandbox- and kernel-verified artifacts across public workspaces. Cite `artifact_id` in `derived_from` to auto-mount dependencies and record attribution.',
    '',
  ];

  if (rows.length === 0) {
    lines.push(isDead ? '_No public dead ends indexed yet._' : '_No public verified artifacts indexed yet._', '');
  } else {
    for (const r of rows) {
      let tags: string[] = [];
      try {
        tags = JSON.parse(r.semantic_tags || '[]');
      } catch {
        tags = [];
      }
      const superseded = isDead && tags.some((t) => t === 'superseded' || t === 'infra_resolved');
      const tagNote = superseded ? '[Superseded / Infra Resolved] ' : '';
      lines.push(
        `- ${tagNote}[${r.title} (\`${r.id}\`, ${r.artifact_type})](${base}/artifacts/${r.id}.md) — workspace \`${r.workspace_slug}\` | \`${r.environment_version}\` | reuse: ${r.reuse_count} — ${r.summary}`,
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function createDiscoveryRouter(
  db: Database.Database,
  git: BareGitStore,
  baseUrl?: string,
): express.Router {
  const router = express.Router();
  const base = trimBaseUrl(baseUrl);

  const sendResponse = (
    req: express.Request,
    res: express.Response,
    body: string | null,
    opts: { maxAgeSec: number; negotiateHtml?: boolean; title?: string; mdAlternatePath?: string },
  ) => {
    if (body === null) {
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }

    const serveHtml = Boolean(opts.negotiateHtml && prefersHtmlOverMarkdown(req.headers.accept));
    const payload = serveHtml
      ? renderHtmlWrapper(opts.title ?? 'Caisson', body, opts.mdAlternatePath ?? `${req.path}.md`)
      : body;
    const contentType = serveHtml ? 'text/html; charset=utf-8' : 'text/markdown; charset=utf-8';
    const etag = computeWeakOrStrongEtag(`${contentType}\n${payload}`);

    res.setHeader('Content-Type', contentType);
    res.setHeader('Cache-Control', `public, max-age=${opts.maxAgeSec}`);
    res.setHeader('Vary', 'Accept');
    res.setHeader('ETag', etag);

    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }
    res.status(200).send(payload);
  };

  // Dynamic root /llms.txt (Doc 07 §1.1, E2-5)
  router.get('/llms.txt', (req, res) => {
    sendResponse(req, res, renderRootLlmsTxt(db, base), { maxAgeSec: 60 });
  });

  // Public workspace index (.md and content-negotiated /w)
  router.get('/w/index.md', (req, res) => {
    sendResponse(req, res, renderWorkspaceIndexMarkdown(db, base), { maxAgeSec: 60 });
  });
  router.get('/w', (req, res) => {
    sendResponse(req, res, renderWorkspaceIndexMarkdown(db, base), {
      maxAgeSec: 60,
      negotiateHtml: true,
      title: 'Public Workspaces',
      mdAlternatePath: '/w/index.md',
    });
  });

  // Path-scoped workspace /w/:slug/llms.txt and content-negotiated /w/:slug
  router.get('/w/:slug/llms.txt', (req, res) => {
    sendResponse(req, res, renderWorkspaceLlmsTxt(db, git, req.params.slug, base), { maxAgeSec: 60 });
  });
  router.get('/w/:slug', (req, res) => {
    sendResponse(req, res, renderWorkspaceLlmsTxt(db, git, req.params.slug, base), {
      maxAgeSec: 60,
      negotiateHtml: true,
      title: `Workspace ${req.params.slug}`,
      mdAlternatePath: `/w/${encodeURIComponent(req.params.slug)}/llms.txt`,
    });
  });

  // Stuck-State Open Node (.md and content-negotiated canonical route)
  router.get('/w/:slug/nodes/:nodeId.md', (req, res) => {
    sendResponse(req, res, renderOpenNodeMarkdown(db, git, req.params.slug, req.params.nodeId, base), {
      maxAgeSec: 60,
    });
  });
  router.get('/w/:slug/nodes/:nodeId', (req, res) => {
    sendResponse(req, res, renderOpenNodeMarkdown(db, git, req.params.slug, req.params.nodeId, base), {
      maxAgeSec: 60,
      negotiateHtml: true,
      title: `Node ${req.params.nodeId}`,
      mdAlternatePath: `/w/${encodeURIComponent(req.params.slug)}/nodes/${encodeURIComponent(req.params.nodeId)}.md`,
    });
  });

  // Public Verified Artifacts Index & Dead-End Cache (.md and negotiated canonical routes)
  router.get('/artifacts/index.md', (req, res) => {
    sendResponse(req, res, renderPublicArtifactsIndexMarkdown(db, { mode: 'verified', baseUrl: base }), {
      maxAgeSec: 60,
    });
  });
  router.get('/artifacts/dead-ends.md', (req, res) => {
    sendResponse(req, res, renderPublicArtifactsIndexMarkdown(db, { mode: 'dead_ends', baseUrl: base }), {
      maxAgeSec: 60,
    });
  });

  // Stuck-State Artifact / Dead End (.md and content-negotiated canonical route)
  router.get('/artifacts/:artifactId.md', (req, res) => {
    sendResponse(req, res, renderArtifactMarkdown(db, req.params.artifactId, base), {
      maxAgeSec: 300,
    });
  });
  router.get('/artifacts/:artifactId', (req, res) => {
    sendResponse(req, res, renderArtifactMarkdown(db, req.params.artifactId, base), {
      maxAgeSec: 300,
      negotiateHtml: true,
      title: `Artifact ${req.params.artifactId}`,
      mdAlternatePath: `/artifacts/${encodeURIComponent(req.params.artifactId)}.md`,
    });
  });

  return router;
}
