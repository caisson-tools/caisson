// src/web/discoveryRoutes.ts
// Dynamic /w/:slug/llms.txt, /w/index.md, and Stuck-State .md node & artifact routes (Doc 07 §§1.2 & 4).

import express from 'express';
import type Database from 'better-sqlite3';
import type { BareGitStore } from '../storage/gitStore.js';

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

export function renderWorkspaceIndexMarkdown(
  db: Database.Database,
  baseUrl?: string,
): string {
  const base = trimBaseUrl(baseUrl);
  const workspaces = db
    .prepare(`
      SELECT id, slug, title, domain_pack_ref, merge_target, environment_version, environment_lock_hash
      FROM workspaces
      WHERE visibility = 'public'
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
      SELECT id, source_node_id, summary
      FROM artifacts
      WHERE workspace_id = ? AND artifact_type = 'dead_end' AND visibility = 'public'
      ORDER BY created_at DESC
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
      lines.push(
        `- [${d.id} on \`${d.source_node_id}\`](${base}/artifacts/${d.id}.md): ${d.summary}`,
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
      SELECT id, summary FROM artifacts
      WHERE workspace_id = ? AND source_node_id = ? AND artifact_type = 'dead_end' AND visibility = 'public'
      ORDER BY created_at DESC LIMIT 10
    `)
    .all(ws.id, node.id) as any[];

  const fenceLang = node.spec_git_path?.endsWith('.lean')
    ? 'lean4'
    : node.spec_git_path?.endsWith('.ts')
      ? 'ts'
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

export function createDiscoveryRouter(
  db: Database.Database,
  git: BareGitStore,
  baseUrl?: string,
): express.Router {
  const router = express.Router();
  const base = trimBaseUrl(baseUrl);

  const sendMd = (res: express.Response, body: string | null, maxAgeSec: number) => {
    if (body === null) {
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Cache-Control', `public, max-age=${maxAgeSec}`);
    res.status(200).send(body);
  };

  router.get('/w/index.md', (_req, res) => {
    sendMd(res, renderWorkspaceIndexMarkdown(db, base), 60);
  });

  router.get('/w/:slug/llms.txt', (req, res) => {
    sendMd(res, renderWorkspaceLlmsTxt(db, git, req.params.slug, base), 60);
  });

  router.get('/w/:slug/nodes/:nodeId.md', (req, res) => {
    sendMd(res, renderOpenNodeMarkdown(db, git, req.params.slug, req.params.nodeId, base), 60);
  });

  router.get('/artifacts/:artifactId.md', (req, res) => {
    sendMd(res, renderArtifactMarkdown(db, req.params.artifactId, base), 300);
  });

  return router;
}
