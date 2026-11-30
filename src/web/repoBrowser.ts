// src/web/repoBrowser.ts
// Read-only public repository tree & file browser for zero-clone contributors (Epic 1 / E1-4).
// Routes:
//   - GET /w/:slug/tree.md
//   - GET /w/:slug/files/*filePath

import crypto from 'node:crypto';
import express from 'express';
import type Database from 'better-sqlite3';
import { assertSafeRelPath, type BareGitStore } from '../storage/gitStore.js';

const DEFAULT_BASE_URL = 'https://caisson.tools';

function trimBaseUrl(baseUrl?: string): string {
  return (baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
}

function getPublicWorkspace(db: Database.Database, slug: string): any | null {
  const ws = db
    .prepare(`SELECT * FROM workspaces WHERE (slug = ? OR id = ?) AND visibility = 'public'`)
    .get(slug, slug) as any;
  return ws ?? null;
}

function sanitizeBrowserRelPath(rawRelPath: string): string | null {
  if (!rawRelPath || rawRelPath.includes('\0') || rawRelPath.includes('\\')) {
    return null;
  }
  if (rawRelPath.startsWith('/') || /(?:^|\/)\.\.(?:\/|$)/.test(rawRelPath)) {
    return null;
  }
  if (/%2e/i.test(rawRelPath) || /%5c/i.test(rawRelPath)) {
    return null;
  }
  try {
    return assertSafeRelPath(rawRelPath);
  } catch {
    return null;
  }
}

/**
 * Renders a Markdown directory listing of all tracked files at `HEAD` (`git_head_sha`)
 * for a public workspace. Returns `null` for unknown or private workspaces.
 */
export function renderRepoTreeMarkdown(
  db: Database.Database,
  git: BareGitStore,
  slug: string,
  baseUrl?: string,
): string | null {
  const ws = getPublicWorkspace(db, slug);
  if (!ws) return null;

  const base = trimBaseUrl(baseUrl);
  const files = git.listFilesAtCommit(ws.git_repo_uri, ws.git_head_sha);

  const lines: string[] = [
    '---',
    'entity: caisson_repo_tree',
    `workspace_id: ${ws.id}`,
    `workspace_slug: ${ws.slug}`,
    `merge_target: ${ws.merge_target}`,
    `git_head_sha: ${ws.git_head_sha}`,
    `environment_version: ${ws.environment_version}`,
    `file_count: ${files.length}`,
    '---',
    '',
    `# Repository Tree: ${ws.title} (\`${ws.slug}\`)`,
    '',
    `- **Workspace ID:** \`${ws.id}\``,
    `- **Git HEAD SHA:** \`${ws.git_head_sha}\``,
    `- **Workspace Overview:** [${base}/w/${ws.slug}/llms.txt](${base}/w/${ws.slug}/llms.txt)`,
    '',
    '## Tracked Files at HEAD',
  ];

  if (files.length === 0) {
    lines.push('- _No tracked files found at HEAD._');
  } else {
    for (const filePath of files) {
      lines.push(`- [\`${filePath}\`](${base}/w/${ws.slug}/files/${filePath})`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

/**
 * Safely reads a single file from `HEAD` (`git_head_sha`) of a public workspace.
 * Blocks path traversal, unknown files, and private workspaces by returning `null`.
 */
export function renderRepoFileContent(
  db: Database.Database,
  git: BareGitStore,
  slug: string,
  relPath: string,
): string | null {
  const ws = getPublicWorkspace(db, slug);
  if (!ws) return null;

  const cleanPath = sanitizeBrowserRelPath(relPath);
  if (!cleanPath) return null;

  return git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, cleanPath);
}

/**
 * Express Router exposing read-only public repo browsing endpoints:
 *   - `GET /w/:slug/tree.md`
 *   - `GET /w/:slug/files/*filePath`
 */
export function createRepoBrowserRouter(
  db: Database.Database,
  git: BareGitStore,
  baseUrl?: string,
): express.Router {
  const router = express.Router();
  const base = trimBaseUrl(baseUrl);

  const sendBody = (
    res: express.Response,
    body: string | null,
    contentType: string,
    maxAgeSec: number,
  ) => {
    if (body === null) {
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    const etag = '"' + crypto.createHash('sha256').update(body).digest('hex').slice(0, 16) + '"';
    res.setHeader('Content-Type', contentType);
    res.setHeader('Cache-Control', `public, max-age=${maxAgeSec}`);
    res.setHeader('ETag', etag);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(body);
  };

  router.get('/w/:slug/tree.md', (req, res) => {
    sendBody(
      res,
      renderRepoTreeMarkdown(db, git, req.params.slug, base),
      'text/markdown; charset=utf-8',
      60,
    );
  });

  router.get('/w/:slug/files/*filePath', (req, res) => {
    // Reject raw URL-encoded traversal attempts before Express path normalization
    if (/(?:%2e%2e|\.\.|%5c)/i.test(req.originalUrl)) {
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    const rawParam = (req.params as Record<string, string | string[]>).filePath;
    const relPath = Array.isArray(rawParam) ? rawParam.join('/') : String(rawParam ?? '');
    const content = renderRepoFileContent(db, git, req.params.slug, relPath);
    const contentType = relPath.endsWith('.md')
      ? 'text/markdown; charset=utf-8'
      : 'text/plain; charset=utf-8';
    sendBody(res, content, contentType, 60);
  });

  return router;
}
