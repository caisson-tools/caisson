// [PROTECTED PATH] HMAC-SHA256 BYOV webhook dispatcher + native GitHub repository_dispatch adapter with DNS SSRF protection.
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { VerifierResultSchema, type VerifierResult } from '../types/schemas.js';

const MAX_RESPONSE_BYTES = 128 * 1024;
const GITHUB_API_VERSION = '2022-11-28';
const DEFAULT_GITHUB_EVENT_TYPE = 'caisson_verify';

export type WebhookDispatchMode = 'generic' | 'github_repository_dispatch';

export interface GitHubDispatchClientPayload {
  run_id: string;
  workspace_id: string;
  node_id: string;
  merge_target: string;
  base_git_sha: string | null;
  bundle_url: string;
  callback_url: string;
  callback_token: string;
  protected_paths: string[];
  /** Nested metadata keeps client_payload strictly within GitHub's 10-top-level-property limit. */
  meta: {
    node_type?: string;
    submission_sha256?: string;
    target_spec_sha256?: string;
    test_command?: string;
  };
}

export interface GitHubDispatchBody {
  event_type: string;
  client_payload: GitHubDispatchClientPayload;
}

function isBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) return true; // 10.0.0.0/8
    if (parts[0] === 127) return true; // loopback
    if (parts[0] === 169 && parts[1] === 254) return true; // link-local / cloud metadata
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true; // 172.16.0.0/12
    if (parts[0] === 192 && parts[1] === 168) return true; // 192.168.0.0/16
    if (parts[0] === 0) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === '::1' ||
      lower.startsWith('fe80:') ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('::ffff:127.')
    );
  }
  return true;
}

export async function assertSafeWebhookUrl(rawUrl: string, allowInsecure = false): Promise<URL> {
  const url = new URL(rawUrl);
  if (!allowInsecure && url.protocol !== 'https:') {
    throw new Error('BYOV webhook URL must use HTTPS');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error(`Unsupported webhook protocol: ${url.protocol}`);
  }
  if (!allowInsecure) {
    const records = await dns.lookup(url.hostname, { all: true });
    if (records.length === 0 || records.some((r) => isBlockedIp(r.address))) {
      throw new Error(`Webhook hostname ${url.hostname} resolved to a blocked private/link-local IP`);
    }
  }
  return url;
}

/**
 * Returns true if the URL targets GitHub's `POST /repos/{owner}/{repo}/dispatches` endpoint
 * (including GitHub Enterprise `/api/v3/repos/{owner}/{repo}/dispatches`).
 */
export function isGitHubDispatchUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    const isGitHubHost = u.hostname === 'api.github.com' || u.pathname.startsWith('/api/v3/repos/');
    return isGitHubHost && /^(\/api\/v3)?\/repos\/[^/]+\/[^/]+\/dispatches\/?$/.test(u.pathname);
  } catch {
    return false;
  }
}

/**
 * Resolves a GitHub `owner/repo` slug into its canonical `repository_dispatch` API URL.
 */
export function buildGitHubDispatchUrl(repoSlug: string): string {
  const trimmed = repoSlug.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/^\/+|\/+$/g, '');
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(trimmed)) {
    throw new Error(`Invalid GitHub repository slug '${repoSlug}' (expected 'owner/repo')`);
  }
  return `https://api.github.com/repos/${trimmed}/dispatches`;
}

/**
 * Formats a Caisson BYOV payload into GitHub's `repository_dispatch` request body.
 * Strictly obeys GitHub's 10-top-level-property cap on `client_payload` while carrying
 * `run_id`, `bundle_url` (`?format=tar.gz`), `callback_url`, `callback_token`, and `protected_paths`.
 */
export function formatGitHubDispatchBody(params: {
  runId: string;
  payload: Record<string, unknown>;
  eventType?: string;
  protectedPaths?: string[];
}): GitHubDispatchBody {
  const p = params.payload;
  const rawBundle =
    typeof p.bundle_url === 'string' && p.bundle_url.length > 0
      ? p.bundle_url
      : typeof p.submission_bundle_url === 'string' && p.submission_bundle_url.length > 0
        ? p.submission_bundle_url.includes('format=tar.gz')
          ? p.submission_bundle_url
          : `${p.submission_bundle_url}${p.submission_bundle_url.includes('?') ? '&' : '?'}format=tar.gz`
        : '';

  const protectedPaths = Array.isArray(params.protectedPaths)
    ? params.protectedPaths.map(String)
    : Array.isArray(p.protected_paths)
      ? (p.protected_paths as unknown[]).map(String)
      : [];

  const meta: GitHubDispatchClientPayload['meta'] = {};
  if (typeof p.node_type === 'string') meta.node_type = p.node_type;
  if (typeof p.submission_sha256 === 'string') meta.submission_sha256 = p.submission_sha256;
  if (typeof p.target_spec_sha256 === 'string') meta.target_spec_sha256 = p.target_spec_sha256;
  if (typeof p.test_command === 'string' && p.test_command.trim().length > 0) {
    meta.test_command = p.test_command.trim();
  }

  return {
    event_type: (params.eventType ?? DEFAULT_GITHUB_EVENT_TYPE).trim() || DEFAULT_GITHUB_EVENT_TYPE,
    client_payload: {
      run_id: String(p.run_id ?? params.runId),
      workspace_id: String(p.workspace_id ?? ''),
      node_id: String(p.node_id ?? ''),
      merge_target: String(p.merge_target ?? 'repo_root'),
      base_git_sha: typeof p.base_git_sha === 'string' ? p.base_git_sha : null,
      bundle_url: rawBundle,
      callback_url: String(p.callback_url ?? ''),
      callback_token: String(p.callback_token ?? ''),
      protected_paths: protectedPaths,
      meta,
    },
  };
}

export async function dispatchByovWebhook(params: {
  webhookUrl: string;
  webhookSecret: string;
  payload: Record<string, unknown>;
  runId: string;
  allowInsecure?: boolean;
  mode?: WebhookDispatchMode;
  eventType?: string;
  protectedPaths?: string[];
}): Promise<{ mode: 'sync'; result: VerifierResult } | { mode: 'async' }> {
  const url = await assertSafeWebhookUrl(params.webhookUrl, params.allowInsecure);
  const effectiveMode: WebhookDispatchMode =
    params.mode ?? (isGitHubDispatchUrl(params.webhookUrl) ? 'github_repository_dispatch' : 'generic');

  let rawBody: string;
  let headers: Record<string, string>;

  if (effectiveMode === 'github_repository_dispatch') {
    if (!params.webhookSecret || params.webhookSecret.trim().length === 0) {
      return {
        mode: 'sync',
        result: {
          status: 'error',
          deterministic: false,
          score: 0,
          metrics: { webhook_mode: effectiveMode, webhook_error: true },
          logs: 'GitHub repository_dispatch verifier requires a GitHub token (github_token or webhook_secret) with Contents: Read & Write permission.',
        },
      };
    }

    const dispatchBody = formatGitHubDispatchBody({
      runId: params.runId,
      payload: params.payload,
      eventType: params.eventType,
      protectedPaths: params.protectedPaths,
    });
    rawBody = JSON.stringify(dispatchBody);
    headers = {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${params.webhookSecret.trim()}`,
      'Content-Type': 'application/json',
      'User-Agent': 'caisson-verifier/0.2',
      'X-GitHub-Api-Version': GITHUB_API_VERSION,
      'X-Caisson-Delivery-Id': params.runId,
    };
  } else {
    rawBody = JSON.stringify(params.payload);
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const sig = crypto
      .createHmac('sha256', params.webhookSecret)
      .update(`${timestamp}.${rawBody}`)
      .digest('hex');

    headers = {
      'Content-Type': 'application/json',
      'X-Caisson-Delivery-Id': params.runId,
      'X-Caisson-Timestamp': timestamp,
      'X-Caisson-Signature-256': `sha256=${sig}`,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  try {
    const res = await fetch(url, {
      method: 'POST',
      redirect: 'error', // Disallow HTTP redirects per 04 §3.3
      signal: controller.signal,
      headers,
      body: rawBody,
    });

    if (res.status === 202 || (effectiveMode === 'github_repository_dispatch' && res.status === 204)) {
      return { mode: 'async' };
    }

    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_RESPONSE_BYTES) {
      return {
        mode: 'sync',
        result: {
          status: 'error',
          score: 0,
          deterministic: false,
          metrics: { http_status: res.status, webhook_mode: effectiveMode },
          logs: 'Webhook response exceeded 128 KB cap',
        },
      };
    }

    if (res.status !== 200) {
      return {
        mode: 'sync',
        result: {
          status: 'error',
          deterministic: false,
          score: 0,
          metrics: { http_status: res.status, webhook_mode: effectiveMode },
          logs: `Webhook returned HTTP ${res.status}: ${buf.toString('utf8').slice(0, 2000)}`,
        },
      };
    }

    const parsed = VerifierResultSchema.parse(JSON.parse(buf.toString('utf8')));
    return { mode: 'sync', result: parsed };
  } catch (err) {
    return {
      mode: 'sync',
      result: {
        status: 'error',
        deterministic: false,
        score: 0,
        metrics: { webhook_error: true, webhook_mode: effectiveMode },
        logs: `Webhook dispatch failed: ${err instanceof Error ? err.message : String(err)}`,
      },
    };
  } finally {
    clearTimeout(timer);
  }
}
