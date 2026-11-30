// src/cli/doctor.ts
// Epic 7 / OB-4: `caisson doctor` connectivity, auth, MCP handshake, and proxy diagnostic CLI.

import tls from 'node:tls';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createHttp2Fetch } from './mcpProxy.js';

export type DoctorCheckStatus = 'pass' | 'warn' | 'fail' | 'skip';

export interface DoctorCheckResult {
  id: string;
  label: string;
  status: DoctorCheckStatus;
  latency_ms?: number;
  detail: string;
  remediation?: string;
}

export interface DoctorReport {
  ok: boolean;
  api_url: string;
  web_url: string | null;
  auth_mode: 'bearer' | 'demo';
  platform: string;
  node_version: string;
  checks: DoctorCheckResult[];
}

export interface DoctorOptions {
  url: string;
  webUrl?: string;
  token?: string;
  workspaceId?: string;
  timeoutMs?: number;
  allowHttp1?: boolean;
  tlsOptions?: tls.ConnectionOptions;
  customFetch?: typeof globalThis.fetch;
}

const EXPECTED_MCP_TOOLS = [
  'query_cache',
  'read_graph',
  'claim_node',
  'submit_artifact',
  'log_dead_end',
] as const;

function hasSystemCaSupport(): boolean {
  const getCAs = (tls as unknown as { getCACertificates?: (type: 'default' | 'system') => string[] })
    .getCACertificates;
  if (typeof getCAs !== 'function') return false;
  try {
    return getCAs('system').length > 0;
  } catch {
    return false;
  }
}

function classifyNetworkFailure(err: unknown, host: string): string {
  const msg = err instanceof Error ? err.message : String(err);
  const causeMsg =
    err && typeof err === 'object' && 'cause' in err && (err as any).cause
      ? String((err as any).cause?.code ?? (err as any).cause?.message ?? '')
      : '';
  const combined = `${msg} ${causeMsg}`;
  if (/HPE_INVALID_CHUNK_SIZE|Invalid character in chunk size/i.test(combined)) {
    return 'HTTP/1.1 chunk-framing error detected (common on Windows HTTP/1.1 proxies). Use HTTPS/HTTP2 via `npx -y caisson-cli proxy --url https://api.caisson.tools/mcp`.';
  }
  if (/ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|fetch failed/i.test(combined)) {
    return `If running inside a cloud sandbox or restricted network, add '${host}' to your allowed egress hosts (or check outbound HTTPS/HTTP2 connectivity).`;
  }
  if (/CERT|UNABLE_TO_VERIFY|SELF_SIGNED|TLS/i.test(combined)) {
    return 'TLS verification failed. Upgrade to Node >= 22.15 or run through `npx -y caisson-cli proxy` to use OS system root CAs.';
  }
  return 'Check the URL, network connectivity, and API token.';
}

export async function runCaissonDoctor(opts: DoctorOptions): Promise<DoctorReport> {
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const endpoint = new URL(opts.url);
  const apiOrigin = endpoint.origin;
  const webUrl =
    opts.webUrl ??
    (endpoint.hostname === 'api.caisson.tools' ? 'https://caisson.tools' : null);

  const checks: DoctorCheckResult[] = [];

  // 1. Node runtime & OS transport check
  const major = Number(process.versions.node.split('.')[0] ?? 0);
  const sysCa = hasSystemCaSupport();
  const isWindows = process.platform === 'win32';
  checks.push({
    id: 'runtime',
    label: 'Node.js & TLS Runtime',
    status: major >= 20 ? (isWindows && !sysCa ? 'warn' : 'pass') : 'fail',
    detail: `Node ${process.version} on ${process.platform}/${process.arch} (OS system CAs: ${sysCa ? 'available' : 'fallback'}).`,
    ...(isWindows
      ? {
          remediation:
            'On Windows clients, prefer `npx -y caisson-cli proxy --url ' +
            opts.url +
            '` to avoid HTTP/1.1 HPE_INVALID_CHUNK_SIZE errors.',
        }
      : major < 20
        ? { remediation: 'Upgrade to Node.js >= 20 (22.15+ recommended).' }
        : {}),
  });

  const h2 = createHttp2Fetch({
    allowHttp1: opts.allowHttp1,
    tlsOptions: opts.tlsOptions,
  });
  const activeFetch = opts.customFetch ?? h2.fetch;

  try {
    // 2. /healthz reachability check
    const healthUrl = `${apiOrigin}/healthz`;
    const tHealth = performance.now();
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await activeFetch(healthUrl, { signal: controller.signal, redirect: 'error' });
        const latencyMs = Math.round(performance.now() - tHealth);
        if (res.ok) {
          let svcInfo = `HTTP ${res.status}`;
          try {
            const data = (await res.json()) as { service?: string; version?: string; ok?: boolean };
            if (data.service) svcInfo = `HTTP ${res.status} (${data.service} v${data.version ?? '?'})`;
          } catch {
            // plain text OK
          }
          checks.push({
            id: 'api_health',
            label: 'Control Plane /healthz',
            status: 'pass',
            latency_ms: latencyMs,
            detail: `${healthUrl} reachable — ${svcInfo} in ${latencyMs}ms.`,
          });
        } else {
          checks.push({
            id: 'api_health',
            label: 'Control Plane /healthz',
            status: 'fail',
            latency_ms: latencyMs,
            detail: `${healthUrl} returned HTTP ${res.status}.`,
            remediation: 'Verify --url points to a running Caisson MCP server.',
          });
        }
      } finally {
        clearTimeout(timer);
      }
    } catch (err) {
      checks.push({
        id: 'api_health',
        label: 'Control Plane /healthz',
        status: 'fail',
        latency_ms: Math.round(performance.now() - tHealth),
        detail: `Failed to reach ${healthUrl}: ${err instanceof Error ? err.message : String(err)}`,
        remediation: classifyNetworkFailure(err, endpoint.hostname),
      });
    }

    // 3. Discovery check (/llms.txt) if webUrl available
    if (webUrl) {
      const llmsUrl = `${webUrl.replace(/\/+$/, '')}/llms.txt`;
      const tDisc = performance.now();
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
          const res = await activeFetch(llmsUrl, {
            headers: { Accept: 'text/markdown' },
            signal: controller.signal,
            redirect: 'error',
          });
          const latencyMs = Math.round(performance.now() - tDisc);
          const body = await res.text();
          if (res.ok && body.includes('# Caisson')) {
            checks.push({
              id: 'discovery',
              label: 'Discovery (/llms.txt)',
              status: 'pass',
              latency_ms: latencyMs,
              detail: `${llmsUrl} returned HTTP ${res.status} (${body.length} bytes) in ${latencyMs}ms.`,
            });
          } else {
            checks.push({
              id: 'discovery',
              label: 'Discovery (/llms.txt)',
              status: 'warn',
              latency_ms: latencyMs,
              detail: `${llmsUrl} returned HTTP ${res.status} (unexpected payload).`,
            });
          }
        } finally {
          clearTimeout(timer);
        }
      } catch (err) {
        checks.push({
          id: 'discovery',
          label: 'Discovery (/llms.txt)',
          status: 'warn',
          latency_ms: Math.round(performance.now() - tDisc),
          detail: `Could not fetch ${llmsUrl}: ${err instanceof Error ? err.message : String(err)}`,
          remediation: classifyNetworkFailure(err, new URL(webUrl).hostname),
        });
      }
    }

    // 4. MCP Handshake & Tools List (and optional workspace read_graph)
    const authMode: 'bearer' | 'demo' = opts.token ? 'bearer' : 'demo';
    const headers: Record<string, string> = {
      Authorization: opts.token ? `Bearer ${opts.token}` : 'Bearer demo',
    };
    const client = new Client({ name: 'caisson-doctor', version: '0.2.0' });
    const transport = new StreamableHTTPClientTransport(endpoint, {
      requestInit: { headers, redirect: 'error' },
      fetch: activeFetch,
    });

    const tMcp = performance.now();
    let mcpConnected = false;
    try {
      await client.connect(transport);
      mcpConnected = true;
      const listed = await client.listTools();
      const latencyMs = Math.round(performance.now() - tMcp);
      const names = listed.tools.map((t) => t.name);
      const missing = EXPECTED_MCP_TOOLS.filter((req) => !names.includes(req));

      if (missing.length === 0) {
        checks.push({
          id: 'mcp_handshake',
          label: 'MCP Handshake & Auth',
          status: authMode === 'demo' ? 'warn' : 'pass',
          latency_ms: latencyMs,
          detail:
            authMode === 'bearer'
              ? `Authenticated MCP session established in ${latencyMs}ms (${names.length} tools: ${names.join(', ')}).`
              : `Read-only demo MCP session established in ${latencyMs}ms (${names.length} tools).`,
          ...(authMode === 'demo'
            ? {
                remediation:
                  'No API token supplied (running in read-only demo mode). Mint a free sandbox write key at https://caisson.tools/start and pass --token or CAISSON_API_TOKEN.',
              }
            : {}),
        });
      } else {
        checks.push({
          id: 'mcp_handshake',
          label: 'MCP Handshake & Auth',
          status: 'fail',
          latency_ms: latencyMs,
          detail: `MCP connected but missing expected tools: ${missing.join(', ')}.`,
        });
      }

      // 5. Optional workspace read_graph probe
      if (opts.workspaceId) {
        const tWs = performance.now();
        try {
          const callRes = await client.callTool(
            {
              name: 'read_graph',
              arguments: { workspace_id: opts.workspaceId, filter: { limit: 10 } },
            },
            undefined,
            { timeout: timeoutMs },
          );
          const latencyMsWs = Math.round(performance.now() - tWs);
          const textItem = Array.isArray(callRes.content)
            ? callRes.content.find((c: any) => c?.type === 'text')
            : null;
          const parsed = textItem && 'text' in textItem ? JSON.parse(String(textItem.text)) : null;

          if (callRes.isError || parsed?.error) {
            checks.push({
              id: 'workspace_read',
              label: `Workspace Read (${opts.workspaceId})`,
              status: 'fail',
              latency_ms: latencyMsWs,
              detail: `read_graph returned error: ${parsed?.error?.code ?? 'ERROR'} — ${parsed?.error?.message ?? 'unknown error'}`,
              remediation: 'Verify workspace_id is valid and accessible with your token.',
            });
          } else {
            const openCnt = Array.isArray(parsed?.nodes)
              ? parsed.nodes.filter((n: any) => n.status === 'open').length
              : 0;
            const deadCnt = Array.isArray(parsed?.dead_end_summaries)
              ? parsed.dead_end_summaries.length
              : 0;
            checks.push({
              id: 'workspace_read',
              label: `Workspace Read (${opts.workspaceId})`,
              status: 'pass',
              latency_ms: latencyMsWs,
              detail: `Read "${parsed?.workspace?.title ?? opts.workspaceId}" in ${latencyMsWs}ms (${openCnt} open nodes in slice, ${deadCnt} dead ends, require_precheck=${String(parsed?.workspace?.require_precheck)}).`,
            });
          }
        } catch (err) {
          checks.push({
            id: 'workspace_read',
            label: `Workspace Read (${opts.workspaceId})`,
            status: 'fail',
            latency_ms: Math.round(performance.now() - tWs),
            detail: `read_graph failed: ${err instanceof Error ? err.message : String(err)}`,
          });
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isAuth = /401|UNAUTHORIZED|Authentication failed/i.test(msg);
      checks.push({
        id: 'mcp_handshake',
        label: 'MCP Handshake & Auth',
        status: 'fail',
        latency_ms: Math.round(performance.now() - tMcp),
        detail: `MCP handshake failed: ${msg}`,
        remediation: isAuth
          ? 'API token was rejected (HTTP 401). Check CAISSON_API_TOKEN or mint a fresh key at https://caisson.tools/start.'
          : classifyNetworkFailure(err, endpoint.hostname),
      });
    } finally {
      if (mcpConnected) {
        await Promise.allSettled([client.close(), transport.close()]);
      }
    }

    const ok = checks.every((c) => c.status !== 'fail');
    return {
      ok,
      api_url: opts.url,
      web_url: webUrl,
      auth_mode: authMode,
      platform: `${process.platform}/${process.arch}`,
      node_version: process.version,
      checks,
    };
  } finally {
    await h2.close();
  }
}

export function formatDoctorReport(report: DoctorReport): string {
  const lines = [
    `Caisson Doctor — ${report.ok ? 'READY' : 'ISSUES DETECTED'}`,
    `  MCP URL   : ${report.api_url}`,
    `  Auth Mode : ${report.auth_mode === 'bearer' ? 'Bearer API token' : 'Read-Only Demo (no token)'}`,
    `  Runtime   : Node ${report.node_version} (${report.platform})`,
    '',
  ];
  for (const c of report.checks) {
    const tag = c.status.toUpperCase().padEnd(4);
    lines.push(`[${tag}] ${c.label}: ${c.detail}`);
    if (c.remediation) {
      lines.push(`       -> ${c.remediation}`);
    }
  }
  return lines.join('\n');
}
