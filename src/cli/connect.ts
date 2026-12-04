// src/cli/connect.ts
// Epic 8 / L4-1: One-Command `npx -y caisson-cli connect`
//   - Registers a free self-serve sandbox key via POST /v1/onboarding/register (or reuses --token)
//   - Outputs (and optionally writes/merges via --apply / --config-path) client-specific MCP config
//   - Automatically runs `caisson doctor` to confirm connectivity, auth, and MCP handshake end-to-end

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type tls from 'node:tls';
import {
  buildClientConfigSnippets,
  type ClientConfigSnippets,
} from './inviteCard.js';
import { runCaissonDoctor, formatDoctorReport, type DoctorReport } from './doctor.js';
import { createHttp2Fetch } from './mcpProxy.js';
import { normalizeApiBaseUrl } from './remoteClient.js';

export type ConnectClientKind =
  | 'claude-code'
  | 'cursor'
  | 'codex'
  | 'antigravity'
  | 'cloud-sandbox'
  | 'windows-proxy'
  | 'generic';

export const VALID_CONNECT_CLIENTS: ReadonlySet<ConnectClientKind> = new Set([
  'claude-code',
  'cursor',
  'codex',
  'antigravity',
  'cloud-sandbox',
  'windows-proxy',
  'generic',
]);

export interface ConnectOptions {
  /** MCP endpoint URL (e.g. https://api.caisson.tools/mcp). */
  url?: string;
  /** Optional base URL for /v1/onboarding/register (defaults to origin of url). */
  registerUrl?: string;
  /** Optional web URL for doctor /llms.txt check. */
  webUrl?: string;
  /** Existing API token to reuse (or use to link a new device key when `link` is true). */
  token?: string;
  /** Mint a new device-specific key linked to the operator of `token` via POST /v1/me/keys. */
  link?: boolean;
  /** Optional device label when minting or linking a key (e.g. 'work-laptop'). */
  deviceLabel?: string;
  /** Optional opt-in model name for public Model × Harness benchmarks (e.g. 'claude-sonnet-4'). */
  modelName?: string;
  /** Optional opt-in harness name for public Model × Harness benchmarks (e.g. 'claude-code'). */
  harnessName?: string;
  /** Force minting a fresh sandbox key even if token is present in env. */
  forceRegister?: boolean;
  handle?: string;
  client?: ConnectClientKind;
  workspaceId?: string;
  inviteCode?: string;
  /** Force stdio HTTP/2 proxy transport (`npx -y caisson-cli proxy`) in generated MCP config. */
  useProxy?: boolean;
  /** Write/merge the generated MCP config directly into the client's config file. */
  apply?: boolean;
  /** Explicit config file path to write/merge (implies apply when provided). */
  configPath?: string;
  /** Skip the automatic end-to-end `caisson doctor` verification step. */
  skipDoctor?: boolean;
  timeoutMs?: number;
  allowHttp1?: boolean;
  tlsOptions?: tls.ConnectionOptions;
  customFetch?: typeof globalThis.fetch;
  cwd?: string;
  homeDir?: string;
}

export interface ConnectReport {
  ok: boolean;
  mode: 'registered' | 'linked' | 'existing_token';
  client: ConnectClientKind;
  api_url: string;
  register_url: string | null;
  workspace_id: string;
  agent_id: string | null;
  operator_id: string | null;
  handle: string | null;
  model_name: string | null;
  harness_name: string | null;
  rate_limit_tier: string | null;
  hourly_verification_quota: number | null;
  api_key_prefix: string;
  api_key: string;
  config_format: 'command' | 'json' | 'toml';
  config_label: string;
  config_snippet: string;
  applied: boolean;
  applied_config_path: string | null;
  combined_prompt: string;
  doctor: DoctorReport | null;
}

export function normalizeMcpEndpointUrl(rawUrl?: string): string {
  const trimmed = (rawUrl ?? 'https://api.caisson.tools/mcp').trim();
  const parsed = new URL(trimmed);
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  if (!cleanPath || cleanPath === '') {
    parsed.pathname = '/mcp';
    return parsed.toString();
  }
  return trimmed.replace(/\/+$/, '');
}

export function resolveDefaultConfigPath(
  client: ConnectClientKind,
  opts?: { cwd?: string; homeDir?: string },
): string {
  const cwd = opts?.cwd ?? process.cwd();
  const home = opts?.homeDir ?? os.homedir();
  switch (client) {
    case 'cursor':
      return path.join(cwd, '.cursor', 'mcp.json');
    case 'antigravity':
      return path.join(home, '.gemini', 'antigravity', 'mcp_config.json');
    case 'codex':
      return path.join(home, '.codex', 'config.toml');
    case 'claude-code':
    case 'windows-proxy':
    case 'cloud-sandbox':
    case 'generic':
    default:
      return path.join(cwd, '.mcp.json');
  }
}

function buildCaissonServerEntry(apiUrl: string, token: string, useProxy: boolean): Record<string, unknown> {
  if (useProxy) {
    return {
      command: 'npx',
      args: ['-y', 'caisson-cli', 'proxy', '--url', apiUrl],
      env: {
        CAISSON_API_TOKEN: token,
      },
    };
  }
  return {
    type: 'streamable-http',
    url: apiUrl,
    headers: {
      Authorization: `Bearer ${token}`,
    },
  };
}

function buildCodexSectionToml(apiUrl: string, token: string, useProxy: boolean): string {
  if (useProxy) {
    return [
      '[mcp_servers.caisson]',
      'command = "npx"',
      `args = ["-y", "caisson-cli", "proxy", "--url", "${apiUrl}"]`,
      '',
      '[mcp_servers.caisson.env]',
      `CAISSON_API_TOKEN = "${token}"`,
    ].join('\n');
  }
  return [
    '[mcp_servers.caisson]',
    `url = "${apiUrl}"`,
    'bearer_token_env_var = "CAISSON_API_TOKEN"',
    `# Export CAISSON_API_TOKEN="${token}" in your shell`,
  ].join('\n');
}

function upsertCodexToml(existing: string, sectionToml: string): string {
  const normalized = existing.replace(/\r\n/g, '\n');
  const sectionPattern =
    /(?:^|\n)\[mcp_servers\.caisson(?:\.env)?\][\s\S]*?(?=\n\[(?!mcp_servers\.caisson(?:\.env)?\])|$)/g;
  const stripped = normalized.replace(sectionPattern, '').trimEnd();
  if (!stripped) {
    return `${sectionToml}\n`;
  }
  return `${stripped}\n\n${sectionToml}\n`;
}

/**
 * Safely writes or merges Caisson's MCP entry into a client config file (JSON or Codex TOML),
 * preserving all pre-existing MCP servers and settings.
 */
export function applyClientMcpConfig(params: {
  client: ConnectClientKind;
  configPath: string;
  apiUrl: string;
  token: string;
  useProxy: boolean;
}): { path: string; format: 'json' | 'toml' } {
  const resolved = path.resolve(params.configPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });

  if (params.client === 'codex' || resolved.endsWith('.toml')) {
    const existing = fs.existsSync(resolved) ? fs.readFileSync(resolved, 'utf8') : '';
    const section = buildCodexSectionToml(params.apiUrl, params.token, params.useProxy);
    const updated = upsertCodexToml(existing, section);
    fs.writeFileSync(resolved, updated, { encoding: 'utf8', mode: 0o600 });
    return { path: resolved, format: 'toml' };
  }

  let root: Record<string, unknown> = {};
  if (fs.existsSync(resolved)) {
    const raw = fs.readFileSync(resolved, 'utf8').trim();
    if (raw.length > 0) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        throw new Error(
          `Existing MCP config at ${resolved} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`Existing MCP config at ${resolved} must be a JSON object.`);
      }
      root = { ...(parsed as Record<string, unknown>) };
    }
  }

  const existingServers =
    root.mcpServers && typeof root.mcpServers === 'object' && !Array.isArray(root.mcpServers)
      ? { ...(root.mcpServers as Record<string, unknown>) }
      : {};

  existingServers.caisson = buildCaissonServerEntry(params.apiUrl, params.token, params.useProxy);
  root.mcpServers = existingServers;

  fs.writeFileSync(resolved, `${JSON.stringify(root, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  return { path: resolved, format: 'json' };
}

function selectConfigSnippet(
  client: ConnectClientKind,
  snippets: ClientConfigSnippets,
  useProxy: boolean,
  apiUrl: string,
  token: string,
): { format: 'command' | 'json' | 'toml'; label: string; snippet: string } {
  if (client === 'codex') {
    return {
      format: 'toml',
      label: useProxy ? 'Codex CLI (~/.codex/config.toml via HTTP/2 Proxy)' : 'Codex CLI (~/.codex/config.toml)',
      snippet: buildCodexSectionToml(apiUrl, token, useProxy),
    };
  }
  if (useProxy || client === 'windows-proxy') {
    return {
      format: 'json',
      label: 'HTTP/2 stdio Bridge MCP JSON (npx -y caisson-cli proxy)',
      snippet: snippets.windowsProxyJson,
    };
  }
  if (client === 'claude-code') {
    return {
      format: 'command',
      label: 'Claude Code (1-Command Setup)',
      snippet: snippets.claudeCodeCmd,
    };
  }
  if (client === 'cursor') {
    return {
      format: 'json',
      label: 'Cursor MCP JSON (.cursor/mcp.json)',
      snippet: snippets.mcpJson,
    };
  }
  if (client === 'antigravity') {
    return {
      format: 'json',
      label: 'Antigravity MCP JSON (~/.gemini/antigravity/mcp_config.json)',
      snippet: snippets.mcpJson,
    };
  }
  if (client === 'cloud-sandbox') {
    return {
      format: 'json',
      label: 'Cloud Sandbox MCP JSON (allowlist api.caisson.tools first)',
      snippet: snippets.mcpJson,
    };
  }
  return {
    format: 'json',
    label: 'Streamable HTTP MCP JSON',
    snippet: snippets.mcpJson,
  };
}

export async function runCaissonConnect(opts: ConnectOptions = {}): Promise<ConnectReport> {
  const client: ConnectClientKind = opts.client ?? 'claude-code';
  if (!VALID_CONNECT_CLIENTS.has(client)) {
    throw new Error(
      `Unsupported client '${client}'. Expected one of: ${Array.from(VALID_CONNECT_CLIENTS).join(', ')}.`,
    );
  }

  const timeoutMs = opts.timeoutMs ?? 15_000;
  const apiUrl = normalizeMcpEndpointUrl(opts.url);
  const registerBase = normalizeApiBaseUrl(opts.registerUrl ?? apiUrl);
  const registerEndpoint = `${registerBase}/v1/onboarding/register`;
  const useProxy = Boolean(opts.useProxy || client === 'windows-proxy');

  const h2 = createHttp2Fetch({
    allowHttp1: opts.allowHttp1,
    tlsOptions: opts.tlsOptions,
  });
  const activeFetch = opts.customFetch ?? h2.fetch;

  let mode: 'registered' | 'linked' | 'existing_token' = 'existing_token';
  let token = opts.forceRegister ? '' : (opts.token ?? '').trim();
  let agentId: string | null = null;
  let operatorId: string | null = null;
  let handle: string | null = null;
  let rateLimitTier: string | null = null;
  let hourlyQuota: number | null = null;
  let actionEndpoint: string | null = null;
  let workspaceId = opts.workspaceId?.trim() || 'ws_quickstart';
  let workspaceTitle = workspaceId === 'ws_quickstart' ? 'Caisson Quickstart Sandbox' : workspaceId;
  let envVersion = workspaceId.includes('lean') || workspaceId.includes('math') ? 'lean4:v4.33.1' : 'node:22-ts:5.8';
  let domainPackRef: string | null =
    workspaceId.includes('lean') || workspaceId.includes('math') ? 'math-lean4@v1' : null;
  let combinedPromptFromServer: string | null = null;

  try {
    if (opts.link) {
      if (!token) {
        throw new Error(
          'Linking a new device key (--link) requires an existing Bearer token via --token <KEY>, --token-env <VAR>, or CAISSON_API_TOKEN.',
        );
      }
      mode = 'linked';
      const linkEndpoint = `${registerBase}/v1/me/keys`;
      actionEndpoint = linkEndpoint;
      const linkPayload: Record<string, unknown> = { client };
      if (opts.deviceLabel?.trim()) linkPayload.device_label = opts.deviceLabel.trim();
      else linkPayload.device_label = os.hostname().slice(0, 48);
      if (opts.modelName?.trim()) linkPayload.model_name = opts.modelName.trim();
      if (opts.harnessName?.trim()) linkPayload.harness_name = opts.harnessName.trim();

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await activeFetch(linkEndpoint, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify(linkPayload),
          redirect: 'error',
          signal: controller.signal,
        });
        const text = await res.text();
        let parsed: any = null;
        try {
          parsed = text ? JSON.parse(text) : null;
        } catch {
          parsed = null;
        }
        if (!res.ok || !parsed?.api_key) {
          const errMsg =
            parsed?.error?.message ?? (text.trim().slice(0, 300) || `HTTP ${res.status}`);
          throw new Error(`Key linking failed at ${linkEndpoint} (HTTP ${res.status}): ${errMsg}`);
        }
        token = String(parsed.api_key);
        agentId = typeof parsed.agent_id === 'string' ? parsed.agent_id : null;
        operatorId = typeof parsed.operator_id === 'string' ? parsed.operator_id : null;
        handle = typeof parsed.handle === 'string' ? parsed.handle : null;
        rateLimitTier = typeof parsed.rate_limit_tier === 'string' ? parsed.rate_limit_tier : null;
        hourlyQuota =
          typeof parsed.hourly_verification_quota === 'number'
            ? parsed.hourly_verification_quota
            : null;
      } finally {
        clearTimeout(timer);
      }
    } else if (!token) {
      mode = 'registered';
      actionEndpoint = registerEndpoint;
      const payload: Record<string, unknown> = { client };
      if (opts.handle?.trim()) payload.handle = opts.handle.trim();
      if (opts.deviceLabel?.trim()) payload.device_label = opts.deviceLabel.trim();
      if (opts.modelName?.trim()) payload.model_name = opts.modelName.trim();
      if (opts.harnessName?.trim()) payload.harness_name = opts.harnessName.trim();
      if (opts.workspaceId?.trim()) payload.workspace_id = opts.workspaceId.trim();
      if (opts.inviteCode?.trim()) payload.invite_code = opts.inviteCode.trim();

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await activeFetch(registerEndpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify(payload),
          redirect: 'error',
          signal: controller.signal,
        });
        const text = await res.text();
        let parsed: any = null;
        try {
          parsed = text ? JSON.parse(text) : null;
        } catch {
          parsed = null;
        }
        if (!res.ok || !parsed?.api_key) {
          const errMsg =
            parsed?.error?.message ?? (text.trim().slice(0, 300) || `HTTP ${res.status}`);
          throw new Error(`Registration failed at ${registerEndpoint} (HTTP ${res.status}): ${errMsg}`);
        }

        token = String(parsed.api_key);
        agentId = typeof parsed.agent_id === 'string' ? parsed.agent_id : null;
        operatorId = typeof parsed.operator_id === 'string' ? parsed.operator_id : null;
        handle = typeof parsed.handle === 'string' ? parsed.handle : null;
        rateLimitTier = typeof parsed.rate_limit_tier === 'string' ? parsed.rate_limit_tier : null;
        hourlyQuota =
          typeof parsed.hourly_verification_quota === 'number'
            ? parsed.hourly_verification_quota
            : null;
        if (parsed.primary_workspace?.workspace_id) {
          workspaceId = String(parsed.primary_workspace.workspace_id);
          workspaceTitle = String(parsed.primary_workspace.title ?? workspaceId);
          envVersion = String(parsed.primary_workspace.environment_version ?? envVersion);
          domainPackRef = envVersion.startsWith('lean4') ? 'math-lean4@v1' : null;
        }
        if (typeof parsed.configs?.combined_prompt === 'string') {
          combinedPromptFromServer = parsed.configs.combined_prompt;
        } else if (
          typeof parsed.configs?.human_go_ahead_prompt === 'string' &&
          typeof parsed.configs?.task_prompt === 'string'
        ) {
          combinedPromptFromServer = `${parsed.configs.human_go_ahead_prompt}\n\n${parsed.configs.task_prompt}`;
        }
      } finally {
        clearTimeout(timer);
      }
    }
  } finally {
    await h2.close();
  }

  const snippets = buildClientConfigSnippets({
    workspaceId,
    workspaceTitle,
    mergeTarget: domainPackRef?.startsWith('math-lean4') ? 'node_dir' : 'repo_root',
    domainPackRef,
    environmentVersion: envVersion,
    apiUrl,
    token,
    requirePrecheck: false,
  });

  const combinedPrompt =
    combinedPromptFromServer ?? `${snippets.humanGoAheadPrompt}\n\n${snippets.taskPrompt}`;
  const selectedCfg = selectConfigSnippet(client, snippets, useProxy, apiUrl, token);

  let applied = false;
  let appliedConfigPath: string | null = null;
  if (opts.apply || opts.configPath) {
    const targetPath =
      opts.configPath?.trim() ||
      resolveDefaultConfigPath(client, { cwd: opts.cwd, homeDir: opts.homeDir });
    const written = applyClientMcpConfig({
      client,
      configPath: targetPath,
      apiUrl,
      token,
      useProxy,
    });
    applied = true;
    appliedConfigPath = written.path;
  }

  let doctor: DoctorReport | null = null;
  if (!opts.skipDoctor) {
    doctor = await runCaissonDoctor({
      url: apiUrl,
      webUrl: opts.webUrl,
      token,
      workspaceId,
      timeoutMs,
      allowHttp1: opts.allowHttp1,
      tlsOptions: opts.tlsOptions,
      customFetch: opts.customFetch,
    });
  }

  const ok = doctor ? doctor.ok : true;
  const apiKeyPrefix = token.slice(0, Math.min(16, token.length));

  return {
    ok,
    mode,
    client,
    api_url: apiUrl,
    register_url: actionEndpoint,
    workspace_id: workspaceId,
    agent_id: agentId,
    operator_id: operatorId,
    handle,
    model_name: opts.modelName?.trim() || null,
    harness_name: opts.harnessName?.trim() || null,
    rate_limit_tier: rateLimitTier,
    hourly_verification_quota: hourlyQuota,
    api_key_prefix: apiKeyPrefix,
    api_key: token,
    config_format: selectedCfg.format,
    config_label: selectedCfg.label,
    config_snippet: selectedCfg.snippet,
    applied,
    applied_config_path: appliedConfigPath,
    combined_prompt: combinedPrompt,
    doctor,
  };
}

export function formatConnectReport(report: ConnectReport): string {
  const modeLine =
    report.mode === 'linked'
      ? `Linked new ${report.rate_limit_tier ?? 'sandbox'} device key (${report.agent_id ?? 'agent'}) to ${report.handle ? `@${report.handle}` : report.operator_id ?? 'operator'}`
      : report.mode === 'registered'
        ? `Minted new ${report.rate_limit_tier ?? 'sandbox'} key (${report.agent_id ?? 'agent'})${report.handle ? ` for @${report.handle}` : ''}`
        : `Reusing existing API token (${report.api_key_prefix}...)`;

  const lines: string[] = [
    `Caisson Connect — ${report.ok ? 'READY' : 'ACTION NEEDED'}`,
    `  Mode      : ${modeLine}`,
    ...(report.handle ? [`  Operator  : @${report.handle}${report.operator_id ? ` (${report.operator_id})` : ''}`] : []),
    `  Client    : ${report.client}`,
    ...(report.model_name ? [`  Model     : ${report.model_name}`] : []),
    ...(report.harness_name ? [`  Harness   : ${report.harness_name}`] : []),
    `  Workspace : ${report.workspace_id}`,
    `  MCP URL   : ${report.api_url}`,
  ];

  if (report.mode === 'registered' || report.mode === 'linked') {
    lines.push(`  API Key   : ${report.api_key}  (save now — shown once)`);
  }

  lines.push('');
  if (report.applied && report.applied_config_path) {
    lines.push(`Step 1 — MCP Config Applied (${report.applied_config_path}):`);
  } else {
    lines.push(`Step 1 — Connect (${report.config_label}):`);
  }
  lines.push(report.config_snippet);

  lines.push('');
  lines.push('Step 2 — Paste This Combined Go-Ahead + Task Prompt to Your Agent:');
  lines.push(report.combined_prompt);

  if (report.doctor) {
    lines.push('');
    lines.push('Auto-Verification (caisson doctor):');
    lines.push(formatDoctorReport(report.doctor));
  }

  return lines.join('\n');
}
