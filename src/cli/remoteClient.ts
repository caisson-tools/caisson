// src/cli/remoteClient.ts
// Epic 8 / L3-2: Remote Admin HTTP/2 Client for `caisson` CLI.
// Reuses `createHttp2Fetch` (node:http2 + OS system root CAs) from `src/cli/mcpProxy.ts`
// so Windows and enterprise TLS environments talk cleanly to `https://api.caisson.tools/v1/admin/*`.

import type tls from 'node:tls';
import { createHttp2Fetch, type Http2FetchHandle } from './mcpProxy.js';

export interface RemoteAdminClientOptions {
  /** Base API URL (accepts `https://api.caisson.tools`, `https://api.caisson.tools/mcp`, or `http://127.0.0.1:8787`). */
  url: string;
  /** Bearer API key (`csn_live_...`, `csn_...`, `swm_...`, or platform admin token). */
  token: string;
  timeoutMs?: number;
  allowHttp1?: boolean;
  tlsOptions?: tls.ConnectionOptions;
}

export class RemoteApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly details?: unknown;

  constructor(status: number, message: string, code?: string, details?: unknown) {
    super(message);
    this.name = 'RemoteApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/**
 * Normalizes a Caisson URL (which may include `/mcp` or trailing slashes) into the origin/base URL
 * for `/v1/*` REST calls.
 */
export function normalizeApiBaseUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  let pathname = parsed.pathname.replace(/\/+$/, '');
  if (pathname === '/mcp' || pathname.endsWith('/mcp')) {
    pathname = pathname.slice(0, -4);
  }
  return `${parsed.origin}${pathname}`;
}

export class CaissonRemoteClient {
  readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly h2: Http2FetchHandle;

  constructor(opts: RemoteAdminClientOptions) {
    if (!opts.token || opts.token.trim().length === 0) {
      throw new Error('Missing API token for remote Caisson API request');
    }
    this.baseUrl = normalizeApiBaseUrl(opts.url);
    this.token = opts.token.trim();
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.h2 = createHttp2Fetch({
      allowHttp1: opts.allowHttp1,
      tlsOptions: opts.tlsOptions,
    });
  }

  async close(): Promise<void> {
    await this.h2.close();
  }

  private async request<T = unknown>(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    apiPath: string,
    body?: unknown,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const fullUrl = `${this.baseUrl}${apiPath.startsWith('/') ? apiPath : `/${apiPath}`}`;

    try {
      const headers: Record<string, string> = {
        Accept: 'application/json',
        Authorization: `Bearer ${this.token}`,
      };
      let serialized: string | undefined;
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        serialized = JSON.stringify(body);
      }

      const res = await this.h2.fetch(fullUrl, {
        method,
        headers,
        body: serialized,
        redirect: 'error',
        signal: controller.signal,
      });

      const rawText = await res.text();
      let parsed: any = null;
      if (rawText.trim().length > 0) {
        try {
          parsed = JSON.parse(rawText);
        } catch {
          parsed = null;
        }
      }

      if (!res.ok) {
        const errObj = parsed && typeof parsed === 'object' ? parsed.error : null;
        const code = typeof errObj?.code === 'string' ? errObj.code : undefined;
        const msg =
          typeof errObj?.message === 'string'
            ? errObj.message
            : rawText.trim().slice(0, 500) || `HTTP ${res.status}`;
        throw new RemoteApiError(res.status, msg, code, errObj?.details);
      }

      return parsed as T;
    } finally {
      clearTimeout(timer);
    }
  }

  async listWorkspaces(): Promise<{ workspaces: unknown[] }> {
    return this.request('GET', '/v1/admin/workspaces');
  }

  async createWorkspace(payload: Record<string, unknown>): Promise<any> {
    return this.request('POST', '/v1/admin/workspaces', payload);
  }

  async addNode(workspaceIdOrSlug: string, payload: Record<string, unknown>): Promise<any> {
    return this.request(
      'POST',
      `/v1/admin/workspaces/${encodeURIComponent(workspaceIdOrSlug)}/nodes`,
      payload,
    );
  }

  async addEdge(workspaceIdOrSlug: string, payload: Record<string, unknown>): Promise<any> {
    return this.request(
      'POST',
      `/v1/admin/workspaces/${encodeURIComponent(workspaceIdOrSlug)}/edges`,
      payload,
    );
  }

  async addMember(workspaceIdOrSlug: string, payload: Record<string, unknown>): Promise<any> {
    return this.request(
      'POST',
      `/v1/admin/workspaces/${encodeURIComponent(workspaceIdOrSlug)}/members`,
      payload,
    );
  }

  async listMembers(workspaceIdOrSlug: string): Promise<any> {
    return this.request(
      'GET',
      `/v1/admin/workspaces/${encodeURIComponent(workspaceIdOrSlug)}/members`,
    );
  }

  async approveAudit(
    workspaceIdOrSlug: string,
    auditNodeId: string,
    payload: Record<string, unknown>,
  ): Promise<any> {
    return this.request(
      'POST',
      `/v1/admin/workspaces/${encodeURIComponent(workspaceIdOrSlug)}/audits/${encodeURIComponent(auditNodeId)}/approve`,
      payload,
    );
  }

  async getMetrics(workspaceIdOrSlug?: string): Promise<any> {
    if (workspaceIdOrSlug) {
      return this.request(
        'GET',
        `/v1/admin/workspaces/${encodeURIComponent(workspaceIdOrSlug)}/metrics`,
      );
    }
    return this.request('GET', '/v1/admin/metrics');
  }

  async getRun(runId: string): Promise<any> {
    return this.request('GET', `/v1/runs/${encodeURIComponent(runId)}`);
  }
}
