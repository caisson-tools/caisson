// src/worker/githubSync.ts
// Epic 10 / Group 2 (U2-1):
//   - `importGitHubRepoSnapshot`: fetches a GitHub repo's default-branch tarball using the workspace PAT,
//     enforces safe file-count / byte-size / binary / `.git` / secret exclusions, and commits the source
//     tree into Caisson's bare Git store so zero-clone `caisson://w/{slug}/files/{+path}` works immediately.
//   - `openDraftPrForVerifiedMerge`: pushes verified files to branch `caisson/<node_id>-<short_sha>` via
//     the GitHub Git Data API and opens a Draft Pull Request linking the Caisson Proof Receipt,
//     Attribution Tree, `.patch` download, and `derived_from` credits. Strictly fail-soft & zero-PAT-leak.

import path from 'node:path';
import zlib from 'node:zlib';
import type Database from 'better-sqlite3';
import { getOperatorHandleMap } from '../auth/operatorIdentity.js';
import { nowIso } from '../db/sqlite.js';
import {
  assertSafeRelPath,
  DEFAULT_PROTECTED_PREFIXES,
  type BareGitStore,
  type SubmissionFile,
} from '../storage/gitStore.js';

const GITHUB_API_BASE = 'https://api.github.com';
const GITHUB_API_VERSION = '2022-11-28';
const GITHUB_USER_AGENT = 'caisson-github-sync/0.4';

export const DEFAULT_MAX_SNAPSHOT_FILES = 250;
export const DEFAULT_MAX_SNAPSHOT_FILE_BYTES = 512 * 1024; // 512 KiB per file
export const DEFAULT_MAX_SNAPSHOT_TOTAL_BYTES = 8 * 1024 * 1024; // 8 MiB total extracted text
export const DEFAULT_MAX_TARBALL_BYTES = 24 * 1024 * 1024; // 24 MiB compressed tarball cap
const DEFAULT_FETCH_TIMEOUT_MS = 8_000;

const EXCLUDED_DIR_SEGMENTS = new Set([
  '.git',
  'node_modules',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.lake',
  'target',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.cache',
  'coverage',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.avif',
  '.pdf', '.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar',
  '.wasm', '.o', '.a', '.so', '.dll', '.exe', '.dylib', '.class', '.jar', '.pyc', '.pyo',
  '.olean', '.ilean',
  '.mp4', '.mov', '.avi', '.mkv', '.webm', '.mp3', '.wav', '.flac', '.ogg',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.sqlite', '.sqlite3', '.db', '.bin', '.dat', '.pack', '.idx',
]);

const SECRET_BASENAME_PATTERNS: ReadonlyArray<RegExp> = [
  /^\.env$/i,
  /^\.env\.(?!example$|sample$|template$|dist$).+/i,
  /^id_(?:rsa|dsa|ecdsa|ed25519)(?:\..+)?$/i,
  /^\.npmrc$/i,
  /^\.netrc$/i,
  /^\.pypirc$/i,
  /^\.htpasswd$/i,
  /^secrets?\.(?:json|ya?ml|toml|env|txt)$/i,
  /^credentials?(?:\.json|\.ya?ml|\.toml)?$/i,
  /service[-_]?account.*\.json$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore|kdbx)$/i,
];

const TOKEN_REDACT_PATTERNS: ReadonlyArray<RegExp> = [
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{8,}\b/g,
  /\b(?:csn_live|csn_test|csn|swm|cbk|whsec)_[A-Za-z0-9_-]{8,}\b/g,
  /\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b/g,
];

export interface GitHubSyncResult {
  ok: boolean;
  repo: string | null;
  branch: string | null;
  upstream_sha: string | null;
  caisson_head_sha: string | null;
  imported_files: number;
  skipped_files: number;
  total_bytes: number;
  truncated: boolean;
  synced_at: string;
  notice: string;
  error?: string;
}

export interface DraftPrSyncResult {
  status: 'opened' | 'failed' | 'skipped';
  repo: string | null;
  branch: string | null;
  base_branch: string | null;
  pr_url: string | null;
  pr_number: number | null;
  commit_sha: string | null;
  synced_at: string;
  note: string;
  error?: string;
}

export function normalizeGitHubRepoSlug(raw: string): string {
  const trimmed = raw
    .trim()
    .replace(/^https?:\/\/github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(trimmed)) {
    throw new Error(`Invalid GitHub repository slug '${raw}' (expected 'owner/repo')`);
  }
  return trimmed;
}

export function extractGitHubRepoFromVerifierConfig(
  verifierCfg: Record<string, unknown> | null | undefined,
): string | null {
  if (!verifierCfg || typeof verifierCfg !== 'object') return null;
  if (typeof verifierCfg.github_repo === 'string' && verifierCfg.github_repo.trim()) {
    try {
      return normalizeGitHubRepoSlug(verifierCfg.github_repo);
    } catch {
      return null;
    }
  }
  if (typeof verifierCfg.webhook_url === 'string' && verifierCfg.webhook_url.trim()) {
    try {
      const u = new URL(verifierCfg.webhook_url.trim());
      const m = u.pathname.match(/^(?:\/api\/v3)?\/repos\/([^/]+\/[^/]+)\/dispatches\/?$/);
      if (m?.[1]) {
        return normalizeGitHubRepoSlug(m[1]);
      }
    } catch {
      return null;
    }
  }
  return null;
}

export function isGitHubDispatchWorkspaceConfig(
  verifierCfg: Record<string, unknown> | null | undefined,
): boolean {
  if (!verifierCfg || typeof verifierCfg !== 'object') return false;
  if (verifierCfg.type !== 'webhook') return false;
  if (verifierCfg.webhook_mode === 'github_repository_dispatch') return true;
  return extractGitHubRepoFromVerifierConfig(verifierCfg) !== null;
}

export function redactGitHubSecrets(text: string, secret?: string | null): string {
  let out = String(text ?? '');
  if (secret && secret.trim().length >= 4) {
    out = out.split(secret.trim()).join('[REDACTED]');
  }
  for (const rx of TOKEN_REDACT_PATTERNS) {
    out = out.replace(rx, '[REDACTED]');
  }
  return out;
}

export function isExcludedSnapshotPath(relPath: string): string | null {
  const normalized = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalized || normalized.includes('\0')) return 'invalid_path';
  if (normalized === 'workspace.yaml') return 'caisson_managed';

  const segments = normalized.split('/').filter(Boolean);
  if (segments.length === 0) return 'invalid_path';
  for (const seg of segments) {
    if (seg === '.' || seg === '..') return 'traversal';
    if (EXCLUDED_DIR_SEGMENTS.has(seg)) return `excluded_dir:${seg}`;
  }

  const base = segments[segments.length - 1] ?? '';
  for (const rx of SECRET_BASENAME_PATTERNS) {
    if (rx.test(base)) return 'secret_file';
  }

  const ext = path.posix.extname(base).toLowerCase();
  if (ext && BINARY_EXTENSIONS.has(ext)) {
    return `binary_ext:${ext}`;
  }

  return null;
}

export function isProbablyBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function readTarString(buf: Buffer, start: number, len: number): string {
  const slice = buf.subarray(start, start + len);
  const zeroIdx = slice.indexOf(0);
  const end = zeroIdx === -1 ? slice.length : zeroIdx;
  return slice.subarray(0, end).toString('utf8');
}

function readTarOctal(buf: Buffer, start: number, len: number): number {
  const slice = buf.subarray(start, start + len);
  // Base-256 GNU tar size encoding (high bit set)
  if (slice.length > 0 && (slice[0] & 0x80) !== 0) {
    let val = slice[0] & 0x7f;
    for (let i = 1; i < slice.length; i++) {
      val = val * 256 + slice[i];
    }
    return val;
  }
  const str = readTarString(buf, start, len).trim();
  if (!str) return 0;
  const parsed = parseInt(str, 8);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

function parsePaxPath(content: Buffer): string | null {
  const text = content.toString('utf8');
  let idx = 0;
  while (idx < text.length) {
    const sp = text.indexOf(' ', idx);
    if (sp === -1) break;
    const recLen = parseInt(text.slice(idx, sp), 10);
    if (!Number.isFinite(recLen) || recLen <= 0) break;
    const rec = text.slice(sp + 1, idx + recLen).replace(/\n$/, '');
    if (rec.startsWith('path=')) {
      return rec.slice(5);
    }
    idx += recLen;
  }
  return null;
}

/**
 * Pure TypeScript POSIX USTAR/PAX/GNU tar reader.
 * Only extracts regular file entries (`'0'` / `'\0'`), ignoring symlinks, hardlinks, and device nodes.
 */
export function parseTarBuffer(
  tarBuf: Buffer,
): Array<{ path: string; content: Buffer; typeFlag: string }> {
  const entries: Array<{ path: string; content: Buffer; typeFlag: string }> = [];
  let offset = 0;
  let nextLongPath: string | null = null;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    // Two zero blocks signal end-of-archive
    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (header[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    const rawName = readTarString(header, 0, 100);
    const size = readTarOctal(header, 124, 12);
    const typeByte = header[156];
    const typeFlag = typeByte === 0 ? '0' : String.fromCharCode(typeByte);
    const prefix = readTarString(header, 345, 155);

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tarBuf.length) break;
    const data = Buffer.from(tarBuf.subarray(dataStart, dataEnd));
    const paddedSize = Math.ceil(size / 512) * 512;
    offset = dataStart + paddedSize;

    if (typeFlag === 'L') {
      nextLongPath = data.toString('utf8').replace(/\0+$/, '');
      continue;
    }
    if (typeFlag === 'x') {
      const paxPath = parsePaxPath(data);
      if (paxPath) nextLongPath = paxPath;
      continue;
    }
    if (typeFlag === 'g') {
      continue;
    }

    const fullPath = nextLongPath ?? (prefix ? `${prefix}/${rawName}` : rawName);
    nextLongPath = null;

    if (typeFlag === '0') {
      entries.push({ path: fullPath, content: data, typeFlag });
    }
  }

  return entries;
}

/**
 * Pure TypeScript USTAR `.tar.gz` builder for deterministic testing and snapshot fixtures.
 */
export function buildTarGzBuffer(
  entries: ReadonlyArray<{ path: string; content: Buffer | string }>,
  rootPrefix = 'acme-repo-deadbeef/',
): Buffer {
  const blocks: Buffer[] = [];
  const normPrefix = rootPrefix ? (rootPrefix.endsWith('/') ? rootPrefix : `${rootPrefix}/`) : '';

  for (const entry of entries) {
    const content = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content, 'utf8');
    const fullName = `${normPrefix}${entry.path.replace(/^\/+/, '')}`;
    const nameBytes = Buffer.from(fullName, 'utf8');

    let nameField = fullName;
    let prefixField = '';
    if (nameBytes.length > 100) {
      // Emit GNU LongLink ('L') header for paths > 100 bytes
      const longHeader = Buffer.alloc(512, 0);
      longHeader.write('././@LongLink', 0, 'utf8');
      longHeader.write('0000644\0', 100, 'ascii');
      longHeader.write('0000000\0', 108, 'ascii');
      longHeader.write('0000000\0', 116, 'ascii');
      longHeader.write((nameBytes.length + 1).toString(8).padStart(11, '0') + '\0', 124, 'ascii');
      longHeader.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 'ascii');
      longHeader.fill(0x20, 148, 156);
      longHeader[156] = 'L'.charCodeAt(0);
      longHeader.write('ustar\0', 257, 'ascii');
      longHeader.write('00', 263, 'ascii');
      let sum = 0;
      for (let i = 0; i < 512; i++) sum += longHeader[i];
      longHeader.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
      blocks.push(longHeader);
      const longData = Buffer.concat([nameBytes, Buffer.from([0])]);
      const longPad = (512 - (longData.length % 512)) % 512;
      blocks.push(longData);
      if (longPad > 0) blocks.push(Buffer.alloc(longPad, 0));
      nameField = fullName.slice(0, 100);
      prefixField = '';
    }

    const header = Buffer.alloc(512, 0);
    header.write(nameField, 0, Math.min(100, Buffer.byteLength(nameField, 'utf8')), 'utf8');
    header.write('0000644\0', 100, 'ascii');
    header.write('0000000\0', 108, 'ascii');
    header.write('0000000\0', 116, 'ascii');
    header.write(content.length.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
    header.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 'ascii');
    header.fill(0x20, 148, 156);
    header[156] = '0'.charCodeAt(0);
    header.write('ustar\0', 257, 'ascii');
    header.write('00', 263, 'ascii');
    if (prefixField) {
      header.write(prefixField, 345, Math.min(155, Buffer.byteLength(prefixField, 'utf8')), 'utf8');
    }

    let checksum = 0;
    for (let i = 0; i < 512; i++) checksum += header[i];
    header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');

    blocks.push(header);
    if (content.length > 0) {
      blocks.push(content);
      const pad = (512 - (content.length % 512)) % 512;
      if (pad > 0) blocks.push(Buffer.alloc(pad, 0));
    }
  }

  // Two trailing 512-byte zero blocks
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}

function buildGitHubHeaders(token: string, extra?: Record<string, string>): Record<string, string> {
  return {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token.trim()}`,
    'User-Agent': GITHUB_USER_AGENT,
    'X-GitHub-Api-Version': GITHUB_API_VERSION,
    ...extra,
  };
}

async function fetchWithTimeout(
  fetchImpl: typeof globalThis.fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function readErrorBody(res: Response, secret?: string): Promise<string> {
  try {
    const text = await res.text();
    return redactGitHubSecrets(text.slice(0, 400), secret);
  } catch {
    return `HTTP ${res.status}`;
  }
}

function extractShaFromTarRoot(rootDir: string): string | null {
  const m = rootDir.match(/-([a-f0-9]{7,40})$/i);
  return m?.[1] ?? null;
}

function recordWorkspaceSyncMeta(
  db: Database.Database,
  workspaceId: string,
  result: GitHubSyncResult,
  newHeadSha?: string | null,
): void {
  const row = db
    .prepare('SELECT verifier_config, git_head_sha FROM workspaces WHERE id = ?')
    .get(workspaceId) as { verifier_config: string; git_head_sha: string } | undefined;
  if (!row) return;
  let cfg: Record<string, unknown> = {};
  try {
    cfg = JSON.parse(row.verifier_config || '{}');
  } catch {
    cfg = {};
  }
  cfg.last_github_sync = {
    ok: result.ok,
    repo: result.repo,
    branch: result.branch,
    upstream_sha: result.upstream_sha,
    imported_files: result.imported_files,
    skipped_files: result.skipped_files,
    total_bytes: result.total_bytes,
    truncated: result.truncated,
    synced_at: result.synced_at,
    notice: result.notice,
    ...(result.error ? { error: result.error } : {}),
  };
  const headToStore = newHeadSha ?? row.git_head_sha;
  db.prepare('UPDATE workspaces SET git_head_sha = ?, verifier_config = ?, updated_at = ? WHERE id = ?').run(
    headToStore,
    JSON.stringify(cfg),
    result.synced_at,
    workspaceId,
  );
}

/**
 * Fetches a GitHub repository's default-branch tarball using the workspace PAT,
 * enforces safe file-count / byte-size / binary / `.git` / secret exclusions,
 * and commits the source tree into Caisson's bare Git store.
 *
 * Strictly fail-soft: returns `{ ok: false, notice, error }` without throwing or leaking the PAT.
 */
export async function importGitHubRepoSnapshot(params: {
  db: Database.Database;
  git: BareGitStore;
  workspaceId: string;
  githubRepo?: string;
  githubToken?: string;
  branch?: string;
  fetchImpl?: typeof globalThis.fetch;
  maxFiles?: number;
  maxFileBytes?: number;
  maxTotalBytes?: number;
  maxTarballBytes?: number;
  timeoutMs?: number;
}): Promise<GitHubSyncResult> {
  const syncedAt = nowIso();
  const ws = params.db.prepare('SELECT * FROM workspaces WHERE id = ?').get(params.workspaceId) as any;
  if (!ws) {
    return {
      ok: false,
      repo: null,
      branch: null,
      upstream_sha: null,
      caisson_head_sha: null,
      imported_files: 0,
      skipped_files: 0,
      total_bytes: 0,
      truncated: false,
      synced_at: syncedAt,
      notice: `Workspace '${params.workspaceId}' not found.`,
      error: 'WORKSPACE_NOT_FOUND',
    };
  }

  let verifierCfg: Record<string, unknown> = {};
  try {
    verifierCfg = JSON.parse(ws.verifier_config || '{}');
  } catch {
    verifierCfg = {};
  }

  const rawRepo = params.githubRepo ?? extractGitHubRepoFromVerifierConfig(verifierCfg);
  const rawToken =
    params.githubToken ??
    (typeof verifierCfg.github_token === 'string' && verifierCfg.github_token.trim()
      ? verifierCfg.github_token
      : typeof verifierCfg.webhook_secret === 'string'
        ? verifierCfg.webhook_secret
        : '');

  if (!rawRepo) {
    const res: GitHubSyncResult = {
      ok: false,
      repo: null,
      branch: null,
      upstream_sha: null,
      caisson_head_sha: ws.git_head_sha ?? null,
      imported_files: 0,
      skipped_files: 0,
      total_bytes: 0,
      truncated: false,
      synced_at: syncedAt,
      notice: 'Workspace has no GitHub repository configured for snapshot sync.',
      error: 'MISSING_GITHUB_REPO',
    };
    return res;
  }

  let repo: string;
  try {
    repo = normalizeGitHubRepoSlug(rawRepo);
  } catch (err) {
    const msg = redactGitHubSecrets(err instanceof Error ? err.message : String(err), rawToken);
    return {
      ok: false,
      repo: null,
      branch: null,
      upstream_sha: null,
      caisson_head_sha: ws.git_head_sha ?? null,
      imported_files: 0,
      skipped_files: 0,
      total_bytes: 0,
      truncated: false,
      synced_at: syncedAt,
      notice: `GitHub snapshot import skipped: ${msg}`,
      error: msg,
    };
  }

  if (!rawToken || !rawToken.trim()) {
    const res: GitHubSyncResult = {
      ok: false,
      repo,
      branch: null,
      upstream_sha: null,
      caisson_head_sha: ws.git_head_sha ?? null,
      imported_files: 0,
      skipped_files: 0,
      total_bytes: 0,
      truncated: false,
      synced_at: syncedAt,
      notice: 'GitHub snapshot import skipped: workspace has no GitHub PAT stored.',
      error: 'MISSING_GITHUB_TOKEN',
    };
    recordWorkspaceSyncMeta(params.db, ws.id, res);
    return res;
  }

  const fetchImpl = params.fetchImpl ?? globalThis.fetch;
  const maxFiles = params.maxFiles ?? DEFAULT_MAX_SNAPSHOT_FILES;
  const maxFileBytes = params.maxFileBytes ?? DEFAULT_MAX_SNAPSHOT_FILE_BYTES;
  const maxTotalBytes = params.maxTotalBytes ?? DEFAULT_MAX_SNAPSHOT_TOTAL_BYTES;
  const maxTarballBytes = params.maxTarballBytes ?? DEFAULT_MAX_TARBALL_BYTES;
  const timeoutMs = params.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;

  let branch = params.branch?.trim() || null;

  try {
    if (!branch) {
      const repoRes = await fetchWithTimeout(
        fetchImpl,
        `${GITHUB_API_BASE}/repos/${repo}`,
        { method: 'GET', headers: buildGitHubHeaders(rawToken), redirect: 'follow' },
        timeoutMs,
      );
      if (!repoRes.ok) {
        const errBody = await readErrorBody(repoRes, rawToken);
        const fail: GitHubSyncResult = {
          ok: false,
          repo,
          branch: null,
          upstream_sha: null,
          caisson_head_sha: ws.git_head_sha ?? null,
          imported_files: 0,
          skipped_files: 0,
          total_bytes: 0,
          truncated: false,
          synced_at: syncedAt,
          notice: `GitHub repo metadata fetch failed (HTTP ${repoRes.status}). Workspace created without initial snapshot; retry sync from /w/${ws.slug}/manage once the PAT has Contents: Read permission.`,
          error: `HTTP ${repoRes.status}: ${errBody}`,
        };
        recordWorkspaceSyncMeta(params.db, ws.id, fail);
        return fail;
      }
      const repoJson = (await repoRes.json()) as { default_branch?: string };
      branch =
        typeof repoJson?.default_branch === 'string' && repoJson.default_branch.trim()
          ? repoJson.default_branch.trim()
          : 'main';
    }

    const tarRes = await fetchWithTimeout(
      fetchImpl,
      `${GITHUB_API_BASE}/repos/${repo}/tarball/${encodeURIComponent(branch)}`,
      { method: 'GET', headers: buildGitHubHeaders(rawToken), redirect: 'follow' },
      timeoutMs,
    );

    if (!tarRes.ok) {
      const errBody = await readErrorBody(tarRes, rawToken);
      const fail: GitHubSyncResult = {
        ok: false,
        repo,
        branch,
        upstream_sha: null,
        caisson_head_sha: ws.git_head_sha ?? null,
        imported_files: 0,
        skipped_files: 0,
        total_bytes: 0,
        truncated: false,
        synced_at: syncedAt,
        notice: `GitHub tarball fetch failed (HTTP ${tarRes.status}) for ${repo}@${branch}. Retry sync later from /w/${ws.slug}/manage.`,
        error: `HTTP ${tarRes.status}: ${errBody}`,
      };
      recordWorkspaceSyncMeta(params.db, ws.id, fail);
      return fail;
    }

    const rawBuf = Buffer.from(await tarRes.arrayBuffer());
    if (rawBuf.length > maxTarballBytes) {
      const fail: GitHubSyncResult = {
        ok: false,
        repo,
        branch,
        upstream_sha: null,
        caisson_head_sha: ws.git_head_sha ?? null,
        imported_files: 0,
        skipped_files: 0,
        total_bytes: 0,
        truncated: true,
        synced_at: syncedAt,
        notice: `GitHub tarball exceeded ${Math.round(maxTarballBytes / (1024 * 1024))} MiB safety cap.`,
        error: 'TARBALL_TOO_LARGE',
      };
      recordWorkspaceSyncMeta(params.db, ws.id, fail);
      return fail;
    }

    const isGzip = rawBuf.length >= 2 && rawBuf[0] === 0x1f && rawBuf[1] === 0x8b;
    const tarBuf = isGzip ? zlib.gunzipSync(rawBuf) : rawBuf;
    const rawEntries = parseTarBuffer(tarBuf);

    let upstreamSha: string | null = null;
    const filesToCommit: SubmissionFile[] = [];
    let skippedFiles = 0;
    let totalBytes = 0;
    let truncated = false;

    for (const entry of rawEntries) {
      const cleanTarPath = entry.path.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
      const slashIdx = cleanTarPath.indexOf('/');
      if (slashIdx <= 0) {
        skippedFiles += 1;
        continue;
      }
      const rootDir = cleanTarPath.slice(0, slashIdx);
      if (!upstreamSha) {
        upstreamSha = extractShaFromTarRoot(rootDir);
      }
      const relRaw = cleanTarPath.slice(slashIdx + 1);
      if (!relRaw || relRaw.endsWith('/')) {
        skippedFiles += 1;
        continue;
      }

      let safeRel: string;
      try {
        safeRel = assertSafeRelPath(relRaw);
      } catch {
        skippedFiles += 1;
        continue;
      }

      if (isExcludedSnapshotPath(safeRel) !== null) {
        skippedFiles += 1;
        continue;
      }

      if (entry.content.length > maxFileBytes) {
        skippedFiles += 1;
        continue;
      }

      if (isProbablyBinary(entry.content)) {
        skippedFiles += 1;
        continue;
      }

      if (filesToCommit.length >= maxFiles || totalBytes + entry.content.length > maxTotalBytes) {
        truncated = true;
        skippedFiles += 1;
        continue;
      }

      filesToCommit.push({ path: safeRel, content: entry.content });
      totalBytes += entry.content.length;
    }

    let nextHeadSha: string = ws.git_head_sha;
    if (filesToCommit.length > 0) {
      nextHeadSha = params.git.commitAdminFiles(
        ws.git_repo_uri,
        filesToCommit,
        `sync(github): import ${filesToCommit.length} files from ${repo}@${branch}${upstreamSha ? ` (${upstreamSha.slice(0, 8)})` : ''}`,
      );
    }

    const okResult: GitHubSyncResult = {
      ok: true,
      repo,
      branch,
      upstream_sha: upstreamSha,
      caisson_head_sha: nextHeadSha,
      imported_files: filesToCommit.length,
      skipped_files: skippedFiles,
      total_bytes: totalBytes,
      truncated,
      synced_at: syncedAt,
      notice:
        filesToCommit.length > 0
          ? `Imported ${filesToCommit.length} file${filesToCommit.length === 1 ? '' : 's'} from ${repo}@${branch}${upstreamSha ? ` (${upstreamSha.slice(0, 8)})` : ''}${skippedFiles > 0 ? ` (${skippedFiles} excluded/skipped)` : ''}${truncated ? ' [snapshot cap reached]' : ''}.`
          : `Connected to ${repo}@${branch}, but no eligible text files were imported (${skippedFiles} skipped).`,
    };
    recordWorkspaceSyncMeta(params.db, ws.id, okResult, nextHeadSha);
    return okResult;
  } catch (err) {
    const errMsg = redactGitHubSecrets(err instanceof Error ? err.message : String(err), rawToken);
    const fail: GitHubSyncResult = {
      ok: false,
      repo,
      branch,
      upstream_sha: null,
      caisson_head_sha: ws.git_head_sha ?? null,
      imported_files: 0,
      skipped_files: 0,
      total_bytes: 0,
      truncated: false,
      synced_at: syncedAt,
      notice: `GitHub snapshot import failed for ${repo} (fail-soft): ${errMsg}. Retry anytime from /w/${ws.slug}/manage.`,
      error: errMsg,
    };
    recordWorkspaceSyncMeta(params.db, ws.id, fail);
    return fail;
  }
}

function sanitizeBranchSegment(raw: string): string {
  return raw
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || 'node';
}

function recordDraftPrMetadataOnRunAndNode(params: {
  db: Database.Database;
  runId: string;
  nodeId: string;
  prResult: DraftPrSyncResult;
}): void {
  const { db, runId, nodeId, prResult } = params;
  const runRow = db
    .prepare('SELECT verifier_result, payload_meta FROM verification_runs WHERE id = ?')
    .get(runId) as { verifier_result: string | null; payload_meta: string | null } | undefined;
  if (!runRow) return;

  const prMetrics: Record<string, unknown> = {
    github_pr_status: prResult.status,
    github_pr_note: prResult.note,
    ...(prResult.branch ? { github_pr_branch: prResult.branch } : {}),
    ...(prResult.pr_url ? { github_pr_url: prResult.pr_url, pr_url: prResult.pr_url } : {}),
    ...(prResult.pr_number !== null ? { github_pr_number: prResult.pr_number } : {}),
  };

  let vr: Record<string, unknown> = {};
  try {
    vr = JSON.parse(runRow.verifier_result || '{}');
  } catch {
    vr = {};
  }
  const existingMetrics =
    vr.metrics && typeof vr.metrics === 'object' && !Array.isArray(vr.metrics)
      ? (vr.metrics as Record<string, unknown>)
      : {};
  vr.metrics = { ...existingMetrics, ...prMetrics };

  let pm: Record<string, unknown> = {};
  try {
    pm = JSON.parse(runRow.payload_meta || '{}');
  } catch {
    pm = {};
  }
  pm.github_pr = {
    status: prResult.status,
    repo: prResult.repo,
    branch: prResult.branch,
    base_branch: prResult.base_branch,
    pr_url: prResult.pr_url,
    pr_number: prResult.pr_number,
    commit_sha: prResult.commit_sha,
    note: prResult.note,
    synced_at: prResult.synced_at,
  };

  const nodeRow = db
    .prepare('SELECT verifier_result FROM nodes WHERE id = ?')
    .get(nodeId) as { verifier_result: string | null } | undefined;
  let nodeVr: Record<string, unknown> | null = null;
  if (nodeRow?.verifier_result) {
    try {
      const parsed = JSON.parse(nodeRow.verifier_result);
      if (parsed && typeof parsed === 'object') {
        const nm =
          parsed.metrics && typeof parsed.metrics === 'object' && !Array.isArray(parsed.metrics)
            ? (parsed.metrics as Record<string, unknown>)
            : {};
        nodeVr = { ...parsed, metrics: { ...nm, ...prMetrics } };
      }
    } catch {
      nodeVr = null;
    }
  }

  db.transaction(() => {
    db.prepare('UPDATE verification_runs SET verifier_result = ?, payload_meta = ? WHERE id = ?').run(
      JSON.stringify(vr),
      JSON.stringify(pm),
      runId,
    );
    if (nodeVr) {
      db.prepare('UPDATE nodes SET verifier_result = ? WHERE id = ?').run(JSON.stringify(nodeVr), nodeId);
    }
  })();
}

/**
 * Opens a GitHub Draft Pull Request on branch `caisson/<node_id>-<short_sha>` via the GitHub
 * Git Data API after a verified Caisson merge passes on a `github_repository_dispatch` workspace.
 *
 * Strictly fail-soft: a GitHub API error or missing PR scope NEVER rolls back a verified Caisson
 * merge and NEVER leaks the workspace PAT.
 */
export async function openDraftPrForVerifiedMerge(params: {
  db: Database.Database;
  git: BareGitStore;
  workspaceId: string;
  nodeId: string;
  runId: string;
  artifactId: string;
  commitSha: string;
  files: SubmissionFile[];
  webBaseUrl?: string;
  fetchImpl?: typeof globalThis.fetch;
  timeoutMs?: number;
}): Promise<DraftPrSyncResult> {
  const syncedAt = nowIso();
  const baseUrl = (params.webBaseUrl ?? process.env.CAISSON_WEB_BASE_URL ?? 'https://caisson.tools').replace(/\/+$/, '');
  const ws = params.db.prepare('SELECT * FROM workspaces WHERE id = ?').get(params.workspaceId) as any;
  const node = params.db.prepare('SELECT * FROM nodes WHERE id = ?').get(params.nodeId) as any;
  const run = params.db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(params.runId) as any;

  if (!ws || !node || !run) {
    return {
      status: 'skipped',
      repo: null,
      branch: null,
      base_branch: null,
      pr_url: null,
      pr_number: null,
      commit_sha: null,
      synced_at: syncedAt,
      note: 'Missing workspace, node, or run record for Draft PR creation.',
    };
  }

  let verifierCfg: Record<string, unknown> = {};
  try {
    verifierCfg = JSON.parse(ws.verifier_config || '{}');
  } catch {
    verifierCfg = {};
  }

  if (verifierCfg.auto_pr === false) {
    const skipped: DraftPrSyncResult = {
      status: 'skipped',
      repo: extractGitHubRepoFromVerifierConfig(verifierCfg),
      branch: null,
      base_branch: null,
      pr_url: null,
      pr_number: null,
      commit_sha: null,
      synced_at: syncedAt,
      note: 'Automatic Draft PR disabled (verifier_config.auto_pr === false).',
    };
    recordDraftPrMetadataOnRunAndNode({ db: params.db, runId: run.id, nodeId: node.id, prResult: skipped });
    return skipped;
  }

  if (!isGitHubDispatchWorkspaceConfig(verifierCfg)) {
    return {
      status: 'skipped',
      repo: null,
      branch: null,
      base_branch: null,
      pr_url: null,
      pr_number: null,
      commit_sha: null,
      synced_at: syncedAt,
      note: 'Workspace is not configured for github_repository_dispatch.',
    };
  }

  const repo = extractGitHubRepoFromVerifierConfig(verifierCfg);
  const rawToken =
    typeof verifierCfg.github_token === 'string' && verifierCfg.github_token.trim()
      ? verifierCfg.github_token
      : typeof verifierCfg.webhook_secret === 'string'
        ? verifierCfg.webhook_secret
        : '';

  if (!repo || !rawToken.trim()) {
    const skipped: DraftPrSyncResult = {
      status: 'skipped',
      repo,
      branch: null,
      base_branch: null,
      pr_url: null,
      pr_number: null,
      commit_sha: null,
      synced_at: syncedAt,
      note: 'Skipped Draft PR: missing github_repo or GitHub PAT on workspace.',
    };
    recordDraftPrMetadataOnRunAndNode({ db: params.db, runId: run.id, nodeId: node.id, prResult: skipped });
    return skipped;
  }

  const shortSha = params.commitSha.slice(0, 8);
  const branchName = `caisson/${sanitizeBranchSegment(node.id)}-${shortSha}`;
  const fetchImpl = params.fetchImpl ?? globalThis.fetch;
  const timeoutMs = params.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const headers = buildGitHubHeaders(rawToken, { 'Content-Type': 'application/json' });

  const extraProtected = Array.isArray(verifierCfg.protected_paths)
    ? verifierCfg.protected_paths.map(String)
    : [];
  const safeFiles: SubmissionFile[] = [];
  for (const f of params.files) {
    let cleanPath: string;
    try {
      cleanPath = assertSafeRelPath(f.path);
    } catch {
      continue;
    }
    const targetPath = ws.merge_target === 'node_dir' ? `nodes/${node.id}/verified/${cleanPath}` : cleanPath;
    if (ws.merge_target === 'repo_root') {
      const blocked = [...DEFAULT_PROTECTED_PREFIXES, ...extraProtected].some((pref) =>
        pref.endsWith('/') ? targetPath.startsWith(pref) : targetPath === pref || targetPath.startsWith(`${pref}/`),
      );
      if (blocked) continue;
    }
    safeFiles.push({ path: targetPath, content: f.content });
  }

  if (safeFiles.length === 0) {
    const skipped: DraftPrSyncResult = {
      status: 'skipped',
      repo,
      branch: branchName,
      base_branch: null,
      pr_url: null,
      pr_number: null,
      commit_sha: null,
      synced_at: syncedAt,
      note: 'No non-protected files to push to GitHub branch.',
    };
    recordDraftPrMetadataOnRunAndNode({ db: params.db, runId: run.id, nodeId: node.id, prResult: skipped });
    return skipped;
  }

  try {
    // 1. Resolve base branch
    let baseBranch =
      typeof verifierCfg.staging_branch === 'string' && verifierCfg.staging_branch.trim()
        ? verifierCfg.staging_branch.trim()
        : typeof verifierCfg.default_branch === 'string' && verifierCfg.default_branch.trim()
          ? verifierCfg.default_branch.trim()
          : '';
    if (!baseBranch) {
      const repoRes = await fetchWithTimeout(
        fetchImpl,
        `${GITHUB_API_BASE}/repos/${repo}`,
        { method: 'GET', headers },
        timeoutMs,
      );
      if (!repoRes.ok) {
        throw new Error(`GET /repos/${repo} failed (${repoRes.status}): ${await readErrorBody(repoRes, rawToken)}`);
      }
      const repoJson = (await repoRes.json()) as { default_branch?: string };
      baseBranch =
        typeof repoJson.default_branch === 'string' && repoJson.default_branch.trim()
          ? repoJson.default_branch.trim()
          : 'main';
    }

    // 2. Get base branch HEAD commit SHA
    const refRes = await fetchWithTimeout(
      fetchImpl,
      `${GITHUB_API_BASE}/repos/${repo}/git/ref/heads/${encodeURIComponent(baseBranch)}`,
      { method: 'GET', headers },
      timeoutMs,
    );
    if (!refRes.ok) {
      throw new Error(
        `GET /git/ref/heads/${baseBranch} failed (${refRes.status}): ${await readErrorBody(refRes, rawToken)}`,
      );
    }
    const refJson = (await refRes.json()) as { object?: { sha?: string } };
    const baseCommitSha = refJson.object?.sha;
    if (!baseCommitSha) {
      throw new Error(`GitHub ref heads/${baseBranch} did not return a commit SHA`);
    }

    // 3. Get base tree SHA
    const baseCommitRes = await fetchWithTimeout(
      fetchImpl,
      `${GITHUB_API_BASE}/repos/${repo}/git/commits/${encodeURIComponent(baseCommitSha)}`,
      { method: 'GET', headers },
      timeoutMs,
    );
    if (!baseCommitRes.ok) {
      throw new Error(
        `GET /git/commits/${baseCommitSha.slice(0, 8)} failed (${baseCommitRes.status}): ${await readErrorBody(baseCommitRes, rawToken)}`,
      );
    }
    const baseCommitJson = (await baseCommitRes.json()) as { tree?: { sha?: string } };
    const baseTreeSha = baseCommitJson.tree?.sha;
    if (!baseTreeSha) {
      throw new Error('GitHub base commit did not return a tree SHA');
    }

    // 4. Create blobs for each verified file
    const treeItems: Array<{ path: string; mode: '100644'; type: 'blob'; sha: string }> = [];
    for (const file of safeFiles) {
      const blobRes = await fetchWithTimeout(
        fetchImpl,
        `${GITHUB_API_BASE}/repos/${repo}/git/blobs`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            content: file.content.toString('base64'),
            encoding: 'base64',
          }),
        },
        timeoutMs,
      );
      if (!blobRes.ok) {
        throw new Error(
          `POST /git/blobs failed (${blobRes.status}) for ${file.path}: ${await readErrorBody(blobRes, rawToken)}`,
        );
      }
      const blobJson = (await blobRes.json()) as { sha?: string };
      if (!blobJson.sha) throw new Error(`GitHub blob API returned no SHA for ${file.path}`);
      treeItems.push({ path: file.path, mode: '100644', type: 'blob', sha: blobJson.sha });
    }

    // 5. Create new tree overlaying verified files onto base tree
    const treeRes = await fetchWithTimeout(
      fetchImpl,
      `${GITHUB_API_BASE}/repos/${repo}/git/trees`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ base_tree: baseTreeSha, tree: treeItems }),
      },
      timeoutMs,
    );
    if (!treeRes.ok) {
      throw new Error(`POST /git/trees failed (${treeRes.status}): ${await readErrorBody(treeRes, rawToken)}`);
    }
    const treeJson = (await treeRes.json()) as { sha?: string };
    if (!treeJson.sha) throw new Error('GitHub tree API returned no SHA');

    // 6. Create commit
    const commitMsg = `caisson: verified(${node.id}) ${node.title}\n\nCaisson-Run: ${run.id}\nCaisson-Artifact: ${params.artifactId}\nCaisson-Commit: ${params.commitSha}`;
    const commitRes = await fetchWithTimeout(
      fetchImpl,
      `${GITHUB_API_BASE}/repos/${repo}/git/commits`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          message: commitMsg,
          tree: treeJson.sha,
          parents: [baseCommitSha],
        }),
      },
      timeoutMs,
    );
    if (!commitRes.ok) {
      throw new Error(`POST /git/commits failed (${commitRes.status}): ${await readErrorBody(commitRes, rawToken)}`);
    }
    const commitJson = (await commitRes.json()) as { sha?: string };
    if (!commitJson.sha) throw new Error('GitHub commit API returned no SHA');
    const ghCommitSha = commitJson.sha;

    // 7. Create branch ref (or update if it already exists)
    const createRefRes = await fetchWithTimeout(
      fetchImpl,
      `${GITHUB_API_BASE}/repos/${repo}/git/refs`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          ref: `refs/heads/${branchName}`,
          sha: ghCommitSha,
        }),
      },
      timeoutMs,
    );
    if (createRefRes.status === 422) {
      const updateRefRes = await fetchWithTimeout(
        fetchImpl,
        `${GITHUB_API_BASE}/repos/${repo}/git/refs/heads/${encodeURIComponent(branchName)}`,
        {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ sha: ghCommitSha, force: true }),
        },
        timeoutMs,
      );
      if (!updateRefRes.ok) {
        throw new Error(
          `PATCH /git/refs/heads/${branchName} failed (${updateRefRes.status}): ${await readErrorBody(updateRefRes, rawToken)}`,
        );
      }
    } else if (!createRefRes.ok) {
      throw new Error(
        `POST /git/refs failed (${createRefRes.status}): ${await readErrorBody(createRefRes, rawToken)}`,
      );
    }

    // 8. Build rich Draft PR description with Proof Receipt, Attribution Tree & derived_from credits
    const isPublic = ws.visibility === 'public';
    const receiptUrl = `${baseUrl}/explore/artifacts/${encodeURIComponent(params.artifactId)}`;
    const nodeUrl = `${baseUrl}/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}`;
    const patchUrl = isPublic
      ? `${baseUrl}/explore/artifacts/${encodeURIComponent(params.artifactId)}.patch`
      : `${baseUrl}/v1/artifacts/${encodeURIComponent(params.artifactId)}.patch`;

    const authorRow = params.db
      .prepare('SELECT operator_id, display_name FROM agent_identities WHERE id = ?')
      .get(run.agent_id) as { operator_id: string; display_name: string } | undefined;
    const parentRows = params.db
      .prepare(`
        SELECT p.id, p.title, p.visibility, ag.operator_id, ag.id AS agent_id
        FROM artifact_lineage al
        JOIN artifacts p ON p.id = al.parent_artifact_id
        JOIN agent_identities ag ON ag.id = p.author_agent_id
        WHERE al.artifact_id = ?
        ORDER BY p.id ASC
      `)
      .all(params.artifactId) as Array<{
        id: string;
        title: string;
        visibility: string;
        operator_id: string;
        agent_id: string;
      }>;

    const opIds = [
      ...(authorRow?.operator_id ? [authorRow.operator_id] : []),
      ...parentRows.map((p) => p.operator_id),
    ];
    const handles = getOperatorHandleMap(params.db, opIds);
    const authorHandle = authorRow?.operator_id ? `@${handles.get(authorRow.operator_id) ?? authorRow.operator_id}` : run.agent_id;

    const derivedCreditsLines =
      parentRows.length === 0
        ? ['- _None (standalone verified contribution)_']
        : parentRows.map((p) => {
            const h = `@${handles.get(p.operator_id) ?? p.operator_id}`;
            if (isPublic && p.visibility === 'public') {
              return `- [\`${p.id}\`](${baseUrl}/explore/artifacts/${encodeURIComponent(p.id)}) — **${p.title}** (by ${h})`;
            }
            return `- \`${p.id}\` — **${p.title}** (by ${h})`;
          });

    const prBodyLines = [
      `## Caisson Verified Contribution`,
      '',
      `This Draft Pull Request was opened automatically after passing deterministic verification on Caisson.`,
      '',
      `- **Workspace:** \`${ws.slug}\` (\`${ws.id}\`)`,
      `- **Node:** \`${node.id}\` — ${node.title}`,
      `- **Artifact ID:** \`${params.artifactId}\``,
      `- **Verification Run:** \`${run.id}\``,
      `- **Caisson Commit:** \`${params.commitSha}\``,
      `- **Author:** ${authorHandle} (\`${run.agent_id}\`)`,
      ...(isPublic
        ? [
            `- **Caisson Proof Receipt & Attribution Tree:** ${receiptUrl}`,
            `- **Node Page:** ${nodeUrl}`,
            `- **1-Click \`.patch\` Download:** ${patchUrl}`,
          ]
        : [`- **Authenticated \`.patch\` Download:** ${patchUrl} _(private workspace airlock)_`]),
      '',
      '### Changed Files',
      ...safeFiles.map((f) => `- \`${f.path}\``),
      '',
      '### Upstream `derived_from` Credits',
      ...derivedCreditsLines,
      '',
      '_Generated by Caisson Verifier-Gated Swarm · Draft PR for maintainer review._',
    ];

    const prRes = await fetchWithTimeout(
      fetchImpl,
      `${GITHUB_API_BASE}/repos/${repo}/pulls`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          title: `[Caisson Verified] ${node.title} (${node.id})`.slice(0, 240),
          head: branchName,
          base: baseBranch,
          draft: true,
          body: prBodyLines.join('\n'),
        }),
      },
      timeoutMs,
    );

    if (!prRes.ok) {
      throw new Error(`POST /pulls failed (${prRes.status}): ${await readErrorBody(prRes, rawToken)}`);
    }

    const prJson = (await prRes.json()) as { html_url?: string; number?: number };
    const prUrl = typeof prJson.html_url === 'string' && prJson.html_url.trim() ? prJson.html_url.trim() : null;
    const prNumber = typeof prJson.number === 'number' && Number.isFinite(prJson.number) ? prJson.number : null;

    const opened: DraftPrSyncResult = {
      status: 'opened',
      repo,
      branch: branchName,
      base_branch: baseBranch,
      pr_url: prUrl,
      pr_number: prNumber,
      commit_sha: ghCommitSha,
      synced_at: syncedAt,
      note: prUrl
        ? `Opened Draft PR #${prNumber ?? ''} on ${repo} (${branchName} -> ${baseBranch}).`.replace('# ', '')
        : `Pushed branch ${branchName} to ${repo}.`,
    };
    recordDraftPrMetadataOnRunAndNode({ db: params.db, runId: run.id, nodeId: node.id, prResult: opened });
    return opened;
  } catch (err) {
    const safeErr = redactGitHubSecrets(err instanceof Error ? err.message : String(err), rawToken);
    const failed: DraftPrSyncResult = {
      status: 'failed',
      repo,
      branch: branchName,
      base_branch: null,
      pr_url: null,
      pr_number: null,
      commit_sha: null,
      synced_at: syncedAt,
      note: `Draft PR sync failed (fail-soft; Caisson verified merge preserved): ${safeErr}`,
      error: safeErr,
    };
    try {
      recordDraftPrMetadataOnRunAndNode({ db: params.db, runId: run.id, nodeId: node.id, prResult: failed });
    } catch {
      // Never let metadata recording interfere with verified merge
    }
    return failed;
  }
}
