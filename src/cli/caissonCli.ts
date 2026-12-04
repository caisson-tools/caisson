#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type tls from 'node:tls';
import { pathToFileURL } from 'node:url';
import {
  addEdge,
  addMember,
  addNode,
  approveAudit,
  createWorkspace,
  listMembers,
  listWorkspaces,
} from '../admin/workspaceAdmin.js';
import { computePilotReport, formatPilotReportMarkdown } from '../analytics/metrics.js';
import { runStageAFileCheck } from '../audit/stageA.js';
import { openDatabase } from '../db/sqlite.js';
import { BareGitStore } from '../storage/gitStore.js';
import { buildGitHubDispatchUrl } from '../worker/webhook.js';
import {
  formatConnectReport,
  runCaissonConnect,
  VALID_CONNECT_CLIENTS,
  type ConnectClientKind,
} from './connect.js';
import { formatDoctorReport, runCaissonDoctor } from './doctor.js';
import { formatWorkspaceInviteCard } from './inviteCard.js';
import { createHttp2Fetch, resolveProxyToken, startMcpStdioProxy } from './mcpProxy.js';
import { CaissonRemoteClient, normalizeApiBaseUrl } from './remoteClient.js';

const sha256File = (p: string): string =>
  crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

export interface CliIo {
  stdout: (msg: string) => void;
  stderr: (msg: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (msg) => console.log(msg),
  stderr: (msg) => console.error(msg),
};

function makeFlagGetter(argv: string[]) {
  return (name: string): string | undefined => {
    const idx = argv.indexOf(name);
    return idx >= 0 && idx + 1 < argv.length ? argv[idx + 1] : undefined;
  };
}

function getAllFlags(argv: string[], name: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < argv.length - 1; i++) {
    if (argv[i] === name) out.push(argv[i + 1]);
  }
  return out;
}

function openLocalStores(argv: string[]) {
  const flag = makeFlagGetter(argv);
  const dbPath = path.resolve(flag('--db') ?? process.env.DB_PATH ?? './data/caisson.db');
  const gitRoot = path.resolve(flag('--git-root') ?? process.env.GIT_ROOT ?? './data/repos');
  const migrationsDir = path.resolve(
    flag('--migrations') ?? process.env.MIGRATIONS_DIR ?? './migrations',
  );
  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  return { db, git, close: () => db.close() };
}

export interface RunCliAsyncOptions {
  tlsOptions?: tls.ConnectionOptions;
  env?: NodeJS.ProcessEnv;
  customFetch?: typeof globalThis.fetch;
  cwd?: string;
  homeDir?: string;
}

export interface DiscoveredLocalToken {
  token: string;
  source: string;
}

function extractTokenFromMcpJson(raw: string): string | null {
  try {
    const parsed = JSON.parse(raw) as Record<string, any>;
    const caisson = parsed?.mcpServers?.caisson;
    if (!caisson || typeof caisson !== 'object') return null;
    const authHeader = caisson.headers?.Authorization ?? caisson.headers?.authorization;
    if (typeof authHeader === 'string' && authHeader.trim().startsWith('Bearer ')) {
      const tok = authHeader.trim().slice(7).trim();
      if (tok && tok !== '<YOUR_AGENT_API_KEY>' && tok !== '<YOUR_CAISSON_API_KEY>') return tok;
    }
    const envTok = caisson.env?.CAISSON_API_TOKEN ?? caisson.env?.CAISSON_PILOT_TOKEN;
    if (typeof envTok === 'string' && envTok.trim() && !envTok.includes('<YOUR_')) {
      return envTok.trim();
    }
  } catch {
    // ignore malformed config
  }
  return null;
}

function extractTokenFromCodexToml(raw: string): string | null {
  const sectionMatch = /\[mcp_servers\.caisson\.env\]([\s\S]*?)(?:\n\[|$)/.exec(
    raw.replace(/\r\n/g, '\n'),
  );
  if (!sectionMatch?.[1]) return null;
  const tokMatch = /CAISSON_API_TOKEN\s*=\s*["']([^"']+)["']/.exec(sectionMatch[1]);
  const tok = tokMatch?.[1]?.trim();
  if (tok && !tok.includes('<YOUR_')) return tok;
  return null;
}

/**
 * Discovers the user's configured Caisson API token from CLI flags, environment variables,
 * or local MCP client configuration files (`.mcp.json`, `.cursor/mcp.json`, Antigravity, Codex, Claude).
 */
export function discoverLocalApiToken(opts: {
  token?: string;
  tokenEnv?: string;
  configPath?: string;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  homeDir?: string;
}): DiscoveredLocalToken | null {
  const direct = resolveProxyToken({ token: opts.token, tokenEnv: opts.tokenEnv, env: opts.env });
  if (direct) {
    return {
      token: direct,
      source: opts.token ? '--token' : opts.tokenEnv ? `env:${opts.tokenEnv}` : 'env:CAISSON_API_TOKEN',
    };
  }

  const cwd = opts.cwd ?? process.cwd();
  const home = opts.homeDir ?? os.homedir();
  const candidates: string[] = opts.configPath
    ? [path.resolve(opts.configPath)]
    : [
        path.join(cwd, '.mcp.json'),
        path.join(cwd, '.cursor', 'mcp.json'),
        path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
        path.join(home, '.codex', 'config.toml'),
        path.join(home, '.claude.json'),
      ];

  for (const filePath of candidates) {
    if (!fs.existsSync(filePath)) continue;
    try {
      const raw = fs.readFileSync(filePath, 'utf8');
      const tok = filePath.endsWith('.toml')
        ? extractTokenFromCodexToml(raw)
        : extractTokenFromMcpJson(raw);
      if (tok) {
        return { token: tok, source: filePath };
      }
    } catch {
      // ignore unreadable files
    }
  }
  return null;
}

export interface CaissonLoginReport {
  ok: boolean;
  login_url: string;
  expires_at: string;
  ttl_seconds: number;
  operator_id: string;
  agent_id: string;
  handle: string;
  at_handle: string;
  token_source: string;
}

export async function runCaissonLogin(opts: {
  url?: string;
  token?: string;
  tokenEnv?: string;
  configPath?: string;
  timeoutMs?: number;
  allowHttp1?: boolean;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  homeDir?: string;
  tlsOptions?: tls.ConnectionOptions;
  customFetch?: typeof globalThis.fetch;
}): Promise<CaissonLoginReport> {
  const found = discoverLocalApiToken({
    token: opts.token,
    tokenEnv: opts.tokenEnv,
    configPath: opts.configPath,
    env: opts.env,
    cwd: opts.cwd,
    homeDir: opts.homeDir,
  });
  if (!found) {
    throw new Error(
      'No Caisson API token found in --token, CAISSON_API_TOKEN, or local MCP client configs (.mcp.json, .cursor/mcp.json, ~/.gemini/antigravity/mcp_config.json, ~/.codex/config.toml). Pass --token <KEY> or run `npx -y caisson-cli connect`.',
    );
  }

  const baseUrl = normalizeApiBaseUrl(
    opts.url ?? opts.env?.CAISSON_API_URL ?? process.env.CAISSON_API_URL ?? 'https://api.caisson.tools',
  );
  const endpoint = `${baseUrl}/v1/me/web-login-token`;
  const timeoutMs = opts.timeoutMs ?? 15_000;

  const h2 = opts.customFetch
    ? null
    : createHttp2Fetch({ allowHttp1: opts.allowHttp1, tlsOptions: opts.tlsOptions });
  const fetchFn = opts.customFetch ?? h2!.fetch;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${found.token}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: '{}',
      signal: controller.signal,
    });
    const text = await res.text();
    let body: any = {};
    try {
      body = text ? JSON.parse(text) : {};
    } catch {
      body = { raw: text };
    }
    if (!res.ok) {
      const msg = body?.error?.message ?? body?.message ?? `HTTP ${res.status}`;
      throw new Error(`POST ${endpoint} failed (${res.status}): ${msg}`);
    }
    return {
      ok: true,
      login_url: String(body.login_url),
      expires_at: String(body.expires_at),
      ttl_seconds: Number(body.ttl_seconds ?? 60),
      operator_id: String(body.operator_id),
      agent_id: String(body.agent_id),
      handle: String(body.handle),
      at_handle: String(body.at_handle),
      token_source: found.source,
    };
  } finally {
    clearTimeout(timer);
    if (h2) await h2.close();
  }
}

export function formatLoginReport(report: CaissonLoginReport): string {
  return [
    `Caisson 1-Click Browser Sign-In (${report.at_handle})`,
    `  Token source : ${report.token_source}`,
    `  Expires in   : ${report.ttl_seconds}s (${report.expires_at})`,
    '',
    'Open this single-use link in your browser to sign in to /me:',
    `  ${report.login_url}`,
    '',
    '(Your raw API key is never placed in the URL; this link expires after 1 use or 60s.)',
  ].join('\n');
}

/**
 * Resolves whether an admin command (`workspace`, `node`, `edge`, `member`, `audit approve`, `metrics`)
 * should run against a remote Caisson HTTP/2 API or local SQLite (`--db`).
 * Explicit `--db` forces local SQLite unless `--url` or `--remote` is also explicitly passed.
 */
export function resolveRemoteAdminUrl(
  args: string[],
  env: NodeJS.ProcessEnv = process.env,
): string | null {
  const flag = makeFlagGetter(args);
  const explicitUrl = flag('--url');
  if (explicitUrl && explicitUrl.trim().length > 0) {
    return explicitUrl.trim();
  }
  if (args.includes('--remote')) {
    return env.CAISSON_API_URL?.trim() || 'https://api.caisson.tools';
  }
  if (args.includes('--db')) {
    return null;
  }
  const envUrl = env.CAISSON_API_URL?.trim();
  return envUrl && envUrl.length > 0 ? envUrl : null;
}

function buildWorkspaceCreatePayload(
  args: string[],
  opts: { isRemote: boolean },
): { ok: true; payload: Record<string, unknown> } | { ok: false; error: string } {
  const flag = makeFlagGetter(args);
  const slug = flag('--slug');
  const title = flag('--title');
  const owner = flag('--owner');
  if (!slug || !title || (!opts.isRemote && !owner)) {
    return {
      ok: false,
      error:
        'Usage: caisson workspace create --slug <slug> --title <title> [--owner <op_id>] [--url <API_URL> --token <KEY> | --db <PATH>] [--id <ws_...>] [--visibility public|private] [--merge-target node_dir|repo_root] [--domain-pack math-lean4@v1] [--env <version>] [--lock-hash <sha256>] [--problem <md> | --problem-file <path>] [--verifier-type oci_container|webhook|peer_review|owner_signoff] [--verifier-image <img>] [--webhook-url <url>] [--webhook-secret <secret>] [--webhook-mode generic|github_repository_dispatch] [--github-repo <owner/repo>] [--github-token <pat>] [--test-command <cmd>] [--protected-path <path>] [--require-precheck] [--provision-owner]',
    };
  }

  const problemFile = flag('--problem-file');
  const problemMd = problemFile
    ? fs.readFileSync(path.resolve(problemFile), 'utf8')
    : flag('--problem') ?? `# ${title}\n`;
  const githubRepo = flag('--github-repo');
  const webhookUrlFlag = flag('--webhook-url');
  const mergeTarget =
    flag('--merge-target') === 'repo_root' || (githubRepo && !flag('--merge-target'))
      ? 'repo_root'
      : 'node_dir';
  const visibility = flag('--visibility') === 'private' ? 'private' : 'public';
  const verifierType = (
    flag('--verifier-type') ?? (githubRepo || webhookUrlFlag ? 'webhook' : 'oci_container')
  ) as 'oci_container' | 'webhook' | 'peer_review' | 'owner_signoff';
  const toolchainFile = flag('--lean-toolchain');
  const manifestFile = flag('--lake-manifest');
  const protectedPaths = getAllFlags(args, '--protected-path');

  const verifierConfig: Record<string, unknown> = {
    type: verifierType,
    require_precheck: args.includes('--require-precheck'),
  };
  if (flag('--verifier-image')) verifierConfig.image = flag('--verifier-image');
  if (webhookUrlFlag) {
    verifierConfig.webhook_url = webhookUrlFlag;
  } else if (githubRepo) {
    verifierConfig.webhook_url = buildGitHubDispatchUrl(githubRepo);
  }
  if (githubRepo) {
    verifierConfig.github_repo = githubRepo;
    verifierConfig.webhook_mode = flag('--webhook-mode') ?? 'github_repository_dispatch';
  } else if (flag('--webhook-mode')) {
    verifierConfig.webhook_mode = flag('--webhook-mode');
  }
  const webhookSecret = flag('--github-token') ?? flag('--webhook-secret');
  if (webhookSecret) verifierConfig.webhook_secret = webhookSecret;
  if (flag('--test-command')) verifierConfig.test_command = flag('--test-command');
  if (protectedPaths.length > 0) verifierConfig.protected_paths = protectedPaths;

  const payload: Record<string, unknown> = {
    ...(flag('--id') ? { id: flag('--id') } : {}),
    slug,
    ...(owner ? { owner_operator_id: owner } : {}),
    title,
    problem_statement_md: problemMd,
    visibility,
    domain_pack_ref: flag('--domain-pack') ?? null,
    merge_target: mergeTarget,
    verifier_config: verifierConfig,
    environment_version:
      flag('--env') ?? (mergeTarget === 'repo_root' ? 'node:22-ts:5.8' : 'lean4:v4.33.1'),
    ...(flag('--lock-hash') ? { environment_lock_hash: flag('--lock-hash') } : {}),
    ...(toolchainFile ? { lean_toolchain: fs.readFileSync(path.resolve(toolchainFile), 'utf8') } : {}),
    ...(manifestFile ? { lake_manifest: fs.readFileSync(path.resolve(manifestFile), 'utf8') } : {}),
    ...(args.includes('--provision-owner')
      ? {
          provision_owner_agent: {
            display_name: flag('--owner-name') ?? `Owner (${owner ?? slug})`,
            rate_limit_tier: 'trusted',
            model_metadata: {},
          },
        }
      : {}),
  };

  return { ok: true, payload };
}

async function runRemoteAdminCommand(
  args: string[],
  remoteUrl: string,
  io: CliIo,
  extra?: RunCliAsyncOptions,
): Promise<number> {
  const cmd = args[0];
  const sub = args[1];
  const flag = makeFlagGetter(args);
  const env = extra?.env ?? process.env;
  const token = resolveProxyToken({ token: flag('--token'), tokenEnv: flag('--token-env'), env });

  if (!token) {
    io.stderr(
      'Missing API token for remote admin command. Pass --token <KEY>, --token-env <VAR>, or set CAISSON_API_TOKEN.',
    );
    return 2;
  }

  const timeoutRaw = flag('--timeout');
  const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 30_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
    io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
    return 2;
  }

  const client = new CaissonRemoteClient({
    url: remoteUrl,
    token,
    timeoutMs,
    allowHttp1: args.includes('--allow-http1'),
    tlsOptions: extra?.tlsOptions,
  });

  try {
    if (cmd === 'workspace') {
      if (sub === 'create') {
        const built = buildWorkspaceCreatePayload(args, { isRemote: true });
        if (!built.ok) {
          io.stderr(built.error);
          return 2;
        }
        const res = await client.createWorkspace(built.payload);
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      if (sub === 'list') {
        const res = await client.listWorkspaces();
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      io.stderr('Usage: caisson workspace <create|list> ...');
      return 2;
    }

    if (cmd === 'node' && sub === 'add') {
      const workspace = flag('--workspace');
      const title = flag('--title');
      if (!workspace || !title) {
        io.stderr(
          'Usage: caisson node add --workspace <ws_id_or_slug> --title <title> [--url <API_URL> --token <KEY>] [--id <nd_...>] [--type Lemma|Subtask|Conjecture|FormalizationAudit] [--spec-summary <text>] [--spec-file <local_path>] [--spec-path <git_path>] [--parents <nd1,nd2>] [--edge-type depends_on|blocks|audits|refutes] [--with-audit-pair] [--audit-node-id <nd_...>]',
        );
        return 2;
      }
      const specFile = flag('--spec-file');
      const specContent = specFile ? fs.readFileSync(path.resolve(specFile), 'utf8') : undefined;
      const edgeType = (flag('--edge-type') ?? 'depends_on') as 'depends_on' | 'blocks' | 'audits' | 'refutes';
      const parentsRaw = flag('--parents');
      const parents = parentsRaw
        ? parentsRaw
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
            .map((parent_node_id) => ({ parent_node_id, edge_type: edgeType }))
        : [];
      const created = await client.addNode(workspace, {
        ...(flag('--id') ? { node_id: flag('--id') } : {}),
        type: flag('--type') ?? 'Subtask',
        title,
        spec_summary: flag('--spec-summary') ?? title,
        ...(flag('--spec-path') ? { spec_git_path: flag('--spec-path') } : {}),
        ...(specContent !== undefined ? { spec_content: specContent } : {}),
        parents,
        create_audit_pair: args.includes('--with-audit-pair'),
        ...(flag('--audit-node-id') ? { audit_node_id: flag('--audit-node-id') } : {}),
      });
      io.stdout(JSON.stringify(created, null, 2));
      return 0;
    }

    if (cmd === 'edge' && sub === 'add') {
      const workspace = flag('--workspace');
      const parentId = flag('--parent');
      const childId = flag('--child');
      if (!workspace || !parentId || !childId) {
        io.stderr(
          'Usage: caisson edge add --workspace <ws> --parent <nd_...> --child <nd_...> [--edge-type depends_on] [--url <API_URL> --token <KEY>]',
        );
        return 2;
      }
      const created = await client.addEdge(workspace, {
        parent_node_id: parentId,
        child_node_id: childId,
        edge_type: (flag('--edge-type') ?? 'depends_on') as 'depends_on' | 'blocks' | 'audits' | 'refutes',
      });
      io.stdout(JSON.stringify(created, null, 2));
      return 0;
    }

    if (cmd === 'member') {
      if (sub === 'add') {
        const workspace = flag('--workspace');
        const operatorId = flag('--operator');
        const agentId = flag('--agent-id');
        if (!workspace || (!operatorId && !agentId)) {
          io.stderr(
            'Usage: caisson member add --workspace <ws_id_or_slug> (--operator <op_id> | --agent-id <agt_...>) [--name <label>] [--role contributor|auditor|owner|reader] [--api-url <url>] [--card] [--url <API_URL> --token <KEY>]',
          );
          return 2;
        }
        const added = await client.addMember(workspace, {
          ...(operatorId ? { operator_id: operatorId } : {}),
          ...(agentId ? { agent_id: agentId } : {}),
          ...(flag('--name') ? { display_name: flag('--name') } : {}),
          role: (flag('--role') ?? 'contributor') as 'owner' | 'auditor' | 'contributor' | 'reader',
          api_url: flag('--api-url') ?? `${client.baseUrl}/mcp`,
        });
        if (args.includes('--card') && added.invite_card_md) {
          io.stdout(added.invite_card_md);
        } else {
          io.stdout(JSON.stringify(added, null, 2));
        }
        return 0;
      }
      if (sub === 'list') {
        const workspace = flag('--workspace');
        if (!workspace) {
          io.stderr('Usage: caisson member list --workspace <ws_id_or_slug> [--url <API_URL> --token <KEY>]');
          return 2;
        }
        const res = await client.listMembers(workspace);
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }
      io.stderr('Usage: caisson member <add|list> ...');
      return 2;
    }

    if (cmd === 'audit' && sub === 'approve') {
      const workspace = flag('--workspace');
      const auditNodeId = flag('--audit-node');
      if (!workspace || !auditNodeId) {
        io.stderr(
          'Usage: caisson audit approve --workspace <ws_id_or_slug> --audit-node <nd_audit...> [--operator <op_id>] [--receipt <audit_receipt.json>] [--olean-hash <sha256>] [--caveat <text>] [--url <API_URL> --token <KEY>]',
        );
        return 2;
      }
      const receiptFile = flag('--receipt');
      const receipt = receiptFile
        ? JSON.parse(fs.readFileSync(path.resolve(receiptFile), 'utf8'))
        : undefined;
      const caveats = getAllFlags(args, '--caveat');
      const res = await client.approveAudit(workspace, auditNodeId, {
        ...(flag('--operator') ? { operator_id: flag('--operator') } : {}),
        ...(receipt !== undefined ? { receipt } : {}),
        ...(caveats.length > 0 ? { scope_caveats: caveats } : {}),
        ...(flag('--olean-hash') ? { target_olean_sha256: flag('--olean-hash') } : {}),
        require_olean_hash: args.includes('--require-olean-hash'),
      });
      io.stdout(JSON.stringify(res, null, 2));
      return 0;
    }

    if (cmd === 'metrics') {
      const report = await client.getMetrics(flag('--workspace'));
      if (args.includes('--json')) {
        io.stdout(JSON.stringify(report, null, 2));
      } else {
        io.stdout(formatPilotReportMarkdown(report));
      }
      return 0;
    }

    io.stderr(`Remote mode is not supported for command '${cmd ?? ''}'.`);
    return 2;
  } catch (err) {
    io.stderr(`[caisson ${cmd ?? ''}] Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  } finally {
    await client.close();
  }
}

function isRemoteEligibleAdminCommand(args: string[]): boolean {
  const cmd = args[0];
  const sub = args[1];
  if (cmd === 'workspace' || cmd === 'member' || cmd === 'metrics') return true;
  if (cmd === 'node' && sub === 'add') return true;
  if (cmd === 'edge' && sub === 'add') return true;
  if (cmd === 'audit' && sub === 'approve') return true;
  return false;
}

/**
 * Programmatic CLI dispatcher supporting all Caisson commands (E0-4, E2-1, E2-2, E2-3).
 * Returns an exit code (0 on success) or `null` when starting a long-running proxy process.
 */
export function runCli(args: string[], io: CliIo = DEFAULT_IO): number | null {
  const cmd = args[0];
  const sub = args[1];
  const flag = makeFlagGetter(args);

  if (cmd === 'config') {
    const url = flag('--url') ?? 'https://api.caisson.tools/mcp';
    const token = flag('--token') ?? '<YOUR_AGENT_API_KEY>';
    const useProxy = args.includes('--proxy') || flag('--transport') === 'stdio-proxy';
    if (useProxy) {
      io.stdout(
        JSON.stringify(
          {
            mcpServers: {
              caisson: {
                command: 'npx',
                args: ['-y', 'caisson-cli', 'proxy', '--url', url],
                env: { CAISSON_API_TOKEN: token },
              },
            },
          },
          null,
          2,
        ),
      );
    } else {
      io.stdout(
        JSON.stringify(
          {
            mcpServers: {
              caisson: {
                type: 'streamable-http',
                url,
                headers: { Authorization: `Bearer ${token}` },
              },
            },
          },
          null,
          2,
        ),
      );
    }
    return 0;
  }

  if (cmd === 'connect') {
    const url = flag('--url') ?? process.env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp';
    const registerUrl = flag('--register-url');
    const webUrl = flag('--web-url');
    const forceRegister = args.includes('--new') || args.includes('--register');
    const linkKey = args.includes('--link');
    const token = forceRegister
      ? undefined
      : resolveProxyToken({ token: flag('--token'), tokenEnv: flag('--token-env') });
    if (linkKey && !token) {
      io.stderr(
        'Missing existing API token for --link. Pass --token <EXISTING_KEY>, --token-env <VAR>, or set CAISSON_API_TOKEN.',
      );
      return 2;
    }
    const clientRaw = flag('--client') ?? 'claude-code';
    if (!VALID_CONNECT_CLIENTS.has(clientRaw as ConnectClientKind)) {
      io.stderr(
        `Invalid --client '${clientRaw}'. Expected one of: ${Array.from(VALID_CONNECT_CLIENTS).join(', ')}.`,
      );
      return 2;
    }
    const timeoutRaw = flag('--timeout');
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 15_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
      io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
      return 2;
    }
    const asJson = args.includes('--json');

    runCaissonConnect({
      url,
      registerUrl,
      webUrl,
      token,
      link: linkKey,
      deviceLabel: flag('--device'),
      forceRegister,
      handle: flag('--handle'),
      client: clientRaw as ConnectClientKind,
      workspaceId: flag('--workspace'),
      inviteCode: flag('--invite-code'),
      useProxy: args.includes('--proxy'),
      apply: args.includes('--apply'),
      configPath: flag('--config-path'),
      skipDoctor: args.includes('--skip-doctor'),
      timeoutMs,
      allowHttp1: args.includes('--allow-http1'),
    })
      .then((report) => {
        io.stdout(asJson ? JSON.stringify(report, null, 2) : formatConnectReport(report));
        process.exit(report.ok ? 0 : 1);
      })
      .catch((err) => {
        io.stderr(`[caisson connect] Error: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      });
    return null;
  }

  if (cmd === 'login' || cmd === 'web') {
    const url = flag('--web-url') ?? flag('--url') ?? process.env.CAISSON_API_URL ?? 'https://api.caisson.tools';
    const timeoutRaw = flag('--timeout');
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 15_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
      io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
      return 2;
    }
    const asJson = args.includes('--json');

    runCaissonLogin({
      url,
      token: flag('--token'),
      tokenEnv: flag('--token-env'),
      configPath: flag('--config-path'),
      timeoutMs,
      allowHttp1: args.includes('--allow-http1'),
    })
      .then((report) => {
        io.stdout(asJson ? JSON.stringify(report, null, 2) : formatLoginReport(report));
        process.exit(0);
      })
      .catch((err) => {
        io.stderr(`[caisson login] Error: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      });
    return null;
  }

  if (cmd === 'doctor') {
    const url = flag('--url') ?? process.env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp';
    const webUrl = flag('--web-url');
    const token = resolveProxyToken({ token: flag('--token'), tokenEnv: flag('--token-env') });
    const workspaceId = flag('--workspace');
    const timeoutRaw = flag('--timeout');
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 15_000;
    const allowHttp1 = args.includes('--allow-http1');
    const asJson = args.includes('--json');

    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
      io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
      return 2;
    }

    runCaissonDoctor({ url, webUrl, token, workspaceId, timeoutMs, allowHttp1 })
      .then((report) => {
        io.stdout(asJson ? JSON.stringify(report, null, 2) : formatDoctorReport(report));
        process.exit(report.ok ? 0 : 1);
      })
      .catch((err) => {
        io.stderr(`[caisson doctor] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      });
    return null;
  }

  if (cmd === 'proxy') {
    const url = flag('--url') ?? process.env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp';
    const token = resolveProxyToken({ token: flag('--token'), tokenEnv: flag('--token-env') });
    const timeoutRaw = flag('--timeout');
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 240_000;
    const allowHttp1 = args.includes('--allow-http1');

    if (!token) {
      io.stderr(
        'Missing API token. Pass --token <KEY>, --token-env <VAR>, or set CAISSON_API_TOKEN / CAISSON_PILOT_TOKEN.',
      );
      return 2;
    }
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
      io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
      return 2;
    }

    startMcpStdioProxy({ url, token, timeoutMs, allowHttp1 }).catch((err) => {
      io.stderr(`[caisson proxy] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
    return null;
  }

  if (cmd === 'invite') {
    const workspaceId = flag('--workspace');
    if (!workspaceId) {
      io.stderr(
        'Usage: caisson invite --workspace <ws_id> [--title <name>] [--token <csn_...>] [--api-url <url>] [--merge-target node_dir|repo_root] [--domain-pack math-lean4@v1] [--env <version>] [--no-precheck]',
      );
      return 2;
    }
    const mergeTarget = flag('--merge-target') === 'repo_root' ? 'repo_root' : 'node_dir';
    const domainPackRef = flag('--domain-pack') ?? (mergeTarget === 'node_dir' ? 'math-lean4@v1' : null);
    const noPrecheck = args.includes('--no-precheck');
    io.stdout(
      formatWorkspaceInviteCard({
        workspaceId,
        workspaceTitle: flag('--title') ?? workspaceId,
        mergeTarget,
        domainPackRef,
        environmentVersion: flag('--env') ?? (mergeTarget === 'node_dir' ? 'lean4:v4.33.1' : 'node:22-ts:5.8'),
        apiUrl: flag('--api-url') ?? 'https://api.caisson.tools/mcp',
        token: flag('--token') ?? '<SCOPED_TOKEN>',
        requirePrecheck: noPrecheck ? false : undefined,
      }),
    );
    return 0;
  }

  if (cmd === 'precheck' || (cmd === 'lean' && sub === 'precheck')) {
    const projectDir = path.resolve(flag('--project') ?? '.');
    const fileRel = flag('--file');
    const moduleName = flag('--module');
    const telemetryPath = flag('--telemetry');
    const outPath = flag('--out') ?? 'precheck_proof.json';

    if (!fileRel) {
      io.stderr(
        'Usage: caisson-lean precheck --file <Proofs/Lemma.lean> [--project .] [--module Proofs.Lemma] [--telemetry telemetry.json]',
      );
      return 2;
    }

    const toolchainPath = path.join(projectDir, 'lean-toolchain');
    const manifestPath = path.join(projectDir, 'lake-manifest.json');
    const fullFile = path.join(projectDir, fileRel);

    for (const reqFile of [toolchainPath, manifestPath, fullFile]) {
      if (!fs.existsSync(reqFile)) {
        io.stderr(`Missing required file: ${reqFile}`);
        return 1;
      }
    }

    const lockHash = crypto
      .createHash('sha256')
      .update(fs.readFileSync(toolchainPath, 'utf8').trim())
      .update('\n')
      .update(fs.readFileSync(manifestPath))
      .digest('hex');

    const t0 = Date.now();
    const buildArgs = moduleName ? ['build', moduleName] : ['env', 'lean', fullFile];
    const proc = spawnSync('lake', buildArgs, { cwd: projectDir, encoding: 'utf8' });
    const durationMs = Date.now() - t0;

    if (proc.status !== 0) {
      io.stderr(`[caisson-lean] Local compilation failed (${durationMs}ms):\n${proc.stdout}\n${proc.stderr}`);
      return 1;
    }

    const src = fs.readFileSync(fullFile, 'utf8');
    if (/\b(sorry|admit|native_decide)\b/.test(src)) {
      io.stderr('[caisson-lean] Rejected locally: sorry / admit / native_decide detected.');
      return 1;
    }

    const proof: Record<string, unknown> = {
      tool_version: 'caisson-lean@0.1.0',
      environment_lock_hash: lockHash,
      file_hashes: { [fileRel.replace(/\\/g, '/')]: sha256File(fullFile) },
      local_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
      local_duration_ms: durationMs,
    };

    if (telemetryPath && fs.existsSync(telemetryPath)) {
      proof.client_telemetry = JSON.parse(fs.readFileSync(telemetryPath, 'utf8'));
    }

    fs.writeFileSync(outPath, JSON.stringify(proof, null, 2));
    io.stdout(`[caisson-lean] Precheck passed in ${durationMs}ms -> wrote ${outPath}`);
    return 0;
  }

  // -------------------------------------------------------------------------
  // E2-1 & L3-2: Workspace Management (`caisson workspace create | list`)
  // -------------------------------------------------------------------------
  if (isRemoteEligibleAdminCommand(args)) {
    const remoteUrl = resolveRemoteAdminUrl(args);
    if (remoteUrl) {
      runRemoteAdminCommand(args, remoteUrl, io)
        .then((code) => process.exit(code))
        .catch((err) => {
          io.stderr(`[caisson] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
          process.exit(1);
        });
      return null;
    }
  }

  if (cmd === 'workspace') {
    const stores = openLocalStores(args);
    try {
      if (sub === 'create') {
        const built = buildWorkspaceCreatePayload(args, { isRemote: false });
        if (!built.ok) {
          io.stderr(built.error);
          return 2;
        }
        const res = createWorkspace(stores.db, stores.git, built.payload as any);
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      }

      if (sub === 'list') {
        const list = listWorkspaces(stores.db);
        io.stdout(JSON.stringify({ workspaces: list }, null, 2));
        return 0;
      }

      io.stderr('Usage: caisson workspace <create|list> ...');
      return 2;
    } catch (err) {
      io.stderr(`[caisson workspace] Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    } finally {
      stores.close();
    }
  }

  // -------------------------------------------------------------------------
  // E2-1: DAG Node & Edge Management (`caisson node add`, `caisson edge add`)
  // -------------------------------------------------------------------------
  if (cmd === 'node' && sub === 'add') {
    const workspace = flag('--workspace');
    const title = flag('--title');
    if (!workspace || !title) {
      io.stderr(
        'Usage: caisson node add --workspace <ws_id_or_slug> --title <title> [--id <nd_...>] [--type Lemma|Subtask|Conjecture|FormalizationAudit] [--spec-summary <text>] [--spec-file <local_path>] [--spec-path <git_path>] [--parents <nd1,nd2>] [--edge-type depends_on|blocks|audits|refutes] [--with-audit-pair] [--audit-node-id <nd_...>]',
      );
      return 2;
    }
    const stores = openLocalStores(args);
    try {
      const specFile = flag('--spec-file');
      const specContent = specFile ? fs.readFileSync(path.resolve(specFile), 'utf8') : undefined;
      const edgeType = (flag('--edge-type') ?? 'depends_on') as 'depends_on' | 'blocks' | 'audits' | 'refutes';
      const parentsRaw = flag('--parents');
      const parents = parentsRaw
        ? parentsRaw
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
            .map((parent_node_id) => ({ parent_node_id, edge_type: edgeType }))
        : [];

      const created = addNode(stores.db, stores.git, {
        workspace_id: workspace,
        node_id: flag('--id'),
        type: flag('--type') ?? 'Subtask',
        title,
        spec_summary: flag('--spec-summary') ?? title,
        spec_git_path: flag('--spec-path'),
        spec_content: specContent,
        parents,
        create_audit_pair: args.includes('--with-audit-pair'),
        audit_node_id: flag('--audit-node-id'),
      });
      io.stdout(JSON.stringify(created, null, 2));
      return 0;
    } catch (err) {
      io.stderr(`[caisson node add] Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    } finally {
      stores.close();
    }
  }

  if (cmd === 'edge' && sub === 'add') {
    const workspace = flag('--workspace');
    const parentId = flag('--parent');
    const childId = flag('--child');
    if (!workspace || !parentId || !childId) {
      io.stderr('Usage: caisson edge add --workspace <ws> --parent <nd_...> --child <nd_...> [--edge-type depends_on]');
      return 2;
    }
    const stores = openLocalStores(args);
    try {
      const created = addEdge(stores.db, {
        workspace_id: workspace,
        parent_node_id: parentId,
        child_node_id: childId,
        edge_type: (flag('--edge-type') ?? 'depends_on') as 'depends_on' | 'blocks' | 'audits' | 'refutes',
      });
      io.stdout(JSON.stringify(created, null, 2));
      return 0;
    } catch (err) {
      io.stderr(`[caisson edge add] Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    } finally {
      stores.close();
    }
  }

  // -------------------------------------------------------------------------
  // E2-1: Member Management (`caisson member add | list`)
  // -------------------------------------------------------------------------
  if (cmd === 'member') {
    const stores = openLocalStores(args);
    try {
      if (sub === 'add') {
        const workspace = flag('--workspace');
        const operatorId = flag('--operator');
        const agentId = flag('--agent-id');
        if (!workspace || (!operatorId && !agentId)) {
          io.stderr(
            'Usage: caisson member add --workspace <ws_id_or_slug> (--operator <op_id> | --agent-id <agt_...>) [--name <label>] [--role contributor|auditor|owner|reader] [--api-url <url>] [--card]',
          );
          return 2;
        }
        const added = addMember(stores.db, {
          workspace_id: workspace,
          operator_id: operatorId,
          agent_id: agentId,
          display_name: flag('--name'),
          role: (flag('--role') ?? 'contributor') as 'owner' | 'auditor' | 'contributor' | 'reader',
          api_url: flag('--api-url'),
        });
        if (args.includes('--card') && added.invite_card_md) {
          io.stdout(added.invite_card_md);
        } else {
          io.stdout(JSON.stringify(added, null, 2));
        }
        return 0;
      }

      if (sub === 'list') {
        const workspace = flag('--workspace');
        if (!workspace) {
          io.stderr('Usage: caisson member list --workspace <ws_id_or_slug>');
          return 2;
        }
        io.stdout(JSON.stringify(listMembers(stores.db, workspace), null, 2));
        return 0;
      }

      io.stderr('Usage: caisson member <add|list> ...');
      return 2;
    } catch (err) {
      io.stderr(`[caisson member] Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    } finally {
      stores.close();
    }
  }

  // -------------------------------------------------------------------------
  // E2-1 & E2-2: FormalizationAudit (`caisson audit approve | check`)
  // -------------------------------------------------------------------------
  if (cmd === 'audit') {
    if (sub === 'check') {
      const target = flag('--target');
      if (!target) {
        io.stderr('Usage: caisson audit check --target <file.lean> [--allow-custom-defs] [--run-lean] [--env-dir <dir>]');
        return 2;
      }
      const res = runStageAFileCheck(path.resolve(target), {
        allowCustomDefinitions: args.includes('--allow-custom-defs'),
        runLean: args.includes('--run-lean'),
        envDir: flag('--env-dir'),
      });
      io.stdout(JSON.stringify(res, null, 2));
      return res.ok ? 0 : 1;
    }

    if (sub === 'approve') {
      const workspace = flag('--workspace');
      const auditNodeId = flag('--audit-node');
      if (!workspace || !auditNodeId) {
        io.stderr(
          'Usage: caisson audit approve --workspace <ws_id_or_slug> --audit-node <nd_audit...> [--operator <op_id>] [--receipt <audit_receipt.json>] [--olean-hash <sha256>] [--caveat <text>]',
        );
        return 2;
      }
      const stores = openLocalStores(args);
      try {
        const receiptFile = flag('--receipt');
        const receipt = receiptFile
          ? JSON.parse(fs.readFileSync(path.resolve(receiptFile), 'utf8'))
          : undefined;
        const caveats = getAllFlags(args, '--caveat');
        const res = approveAudit(stores.db, stores.git, {
          workspace_id: workspace,
          audit_node_id: auditNodeId,
          operator_id: flag('--operator'),
          receipt,
          scope_caveats: caveats.length > 0 ? caveats : undefined,
          target_olean_sha256: flag('--olean-hash'),
          require_olean_hash: args.includes('--require-olean-hash'),
        });
        io.stdout(JSON.stringify(res, null, 2));
        return 0;
      } catch (err) {
        io.stderr(`[caisson audit approve] Error: ${err instanceof Error ? err.message : String(err)}`);
        return 1;
      } finally {
        stores.close();
      }
    }

    io.stderr('Usage: caisson audit <approve|check> ...');
    return 2;
  }

  // -------------------------------------------------------------------------
  // E2-3: Pilot Exit-Gate & Leaderboard Metrics (`caisson metrics`)
  // -------------------------------------------------------------------------
  if (cmd === 'metrics') {
    const stores = openLocalStores(args);
    try {
      const rateRaw = flag('--rate');
      const excludeRaw = flag('--exclude-operators');
      const report = computePilotReport(stores.db, {
        workspaceId: flag('--workspace'),
        baselineWorkspaceId: flag('--baseline-workspace'),
        computeUsdPerSecond: rateRaw ? Number(rateRaw) : undefined,
        excludeOperatorIds: excludeRaw
          ? excludeRaw.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined,
        git: stores.git,
      });
      if (args.includes('--json')) {
        io.stdout(JSON.stringify(report, null, 2));
      } else {
        io.stdout(formatPilotReportMarkdown(report));
      }
      return 0;
    } catch (err) {
      io.stderr(`[caisson metrics] Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    } finally {
      stores.close();
    }
  }

  io.stderr(
    [
      'Commands:',
      '  caisson connect [--client claude-code|cursor|antigravity|codex|windows-proxy|generic] [--handle <name>] [--model <name>] [--harness <name>] [--workspace <ws_id>] [--token <KEY> [--link [--device <label>]] | --new] [--url <URL>] [--apply] [--config-path <path>] [--proxy] [--skip-doctor] [--json]',
      '  caisson login (alias: web) [--url <URL>] [--token <KEY> | --token-env <VAR> | --config-path <path>] [--allow-http1] [--json]',
      '  caisson doctor [--url <URL>] [--token <KEY> | --token-env <VAR>] [--workspace <ws_id>] [--web-url <URL>] [--allow-http1] [--json]',
      '  caisson config --url <URL> --token <KEY> [--proxy]',
      '  caisson proxy --url <URL> [--token <KEY> | --token-env <VAR>] [--timeout <ms>] [--allow-http1]',
      '  caisson invite --workspace <ws_id> [--title <name>] [--token <KEY>] [--no-precheck]',
      '  caisson-lean precheck --file <path> [--project .] [--module <Mod>] [--telemetry <file>]',
      '  caisson workspace create --slug <slug> --title <title> [--owner <op_id>] [--url <API_URL> --token <KEY> | --db <PATH>] [--github-repo <owner/repo> --github-token <PAT>] [...]',
      '  caisson workspace list [--url <API_URL> --token <KEY> | --db <PATH>]',
      '  caisson node add --workspace <ws> --title <title> [--type Lemma] [--spec-file <path>] [--with-audit-pair] [--url <API_URL> --token <KEY>]',
      '  caisson edge add --workspace <ws> --parent <nd_...> --child <nd_...> [--url <API_URL> --token <KEY>]',
      '  caisson member add --workspace <ws> --operator <op_id> [--role contributor|auditor|owner|reader] [--card] [--url <API_URL> --token <KEY>]',
      '  caisson member list --workspace <ws> [--url <API_URL> --token <KEY>]',
      '  caisson audit check --target <file.lean> [--allow-custom-defs]',
      '  caisson audit approve --workspace <ws> --audit-node <nd_...> [--operator <op_id>] [--receipt <file>] [--url <API_URL> --token <KEY>]',
      '  caisson metrics [--workspace <ws>] [--baseline-workspace <ws>] [--json] [--url <API_URL> --token <KEY>]',
    ].join('\n'),
  );
  return 2;
}

/**
 * Async wrapper for CLI commands (`caisson doctor` and remote `--url` / `--remote` / `CAISSON_API_URL`
 * admin commands) that return a Promise exit code without forcing `process.exit` (ideal for tests and programmatic callers).
 */
export async function runCliAsync(
  args: string[],
  io: CliIo = DEFAULT_IO,
  extra?: RunCliAsyncOptions,
): Promise<number | null> {
  if (args[0] === 'connect') {
    const flag = makeFlagGetter(args);
    const env = extra?.env ?? process.env;
    const url = flag('--url') ?? env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp';
    const registerUrl = flag('--register-url');
    const webUrl = flag('--web-url');
    const forceRegister = args.includes('--new') || args.includes('--register');
    const linkKey = args.includes('--link');
    const token = forceRegister
      ? undefined
      : resolveProxyToken({ token: flag('--token'), tokenEnv: flag('--token-env'), env });
    if (linkKey && !token) {
      io.stderr(
        'Missing existing API token for --link. Pass --token <EXISTING_KEY>, --token-env <VAR>, or set CAISSON_API_TOKEN.',
      );
      return 2;
    }
    const clientRaw = flag('--client') ?? 'claude-code';
    if (!VALID_CONNECT_CLIENTS.has(clientRaw as ConnectClientKind)) {
      io.stderr(
        `Invalid --client '${clientRaw}'. Expected one of: ${Array.from(VALID_CONNECT_CLIENTS).join(', ')}.`,
      );
      return 2;
    }
    const timeoutRaw = flag('--timeout');
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 15_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
      io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
      return 2;
    }
    const asJson = args.includes('--json');

    try {
      const report = await runCaissonConnect({
        url,
        registerUrl,
        webUrl,
        token,
        link: linkKey,
        deviceLabel: flag('--device'),
        modelName: flag('--model'),
        harnessName: flag('--harness'),
        forceRegister,
        handle: flag('--handle'),
        client: clientRaw as ConnectClientKind,
        workspaceId: flag('--workspace'),
        inviteCode: flag('--invite-code'),
        useProxy: args.includes('--proxy'),
        apply: args.includes('--apply'),
        configPath: flag('--config-path'),
        skipDoctor: args.includes('--skip-doctor'),
        timeoutMs,
        allowHttp1: args.includes('--allow-http1'),
        tlsOptions: extra?.tlsOptions,
        customFetch: extra?.customFetch,
        cwd: extra?.cwd,
        homeDir: extra?.homeDir,
      });
      io.stdout(asJson ? JSON.stringify(report, null, 2) : formatConnectReport(report));
      return report.ok ? 0 : 1;
    } catch (err) {
      io.stderr(`[caisson connect] Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (args[0] === 'login' || args[0] === 'web') {
    const flag = makeFlagGetter(args);
    const env = extra?.env ?? process.env;
    const url = flag('--web-url') ?? flag('--url') ?? env.CAISSON_API_URL ?? 'https://api.caisson.tools';
    const timeoutRaw = flag('--timeout');
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 15_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
      io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
      return 2;
    }
    const asJson = args.includes('--json');

    try {
      const report = await runCaissonLogin({
        url,
        token: flag('--token'),
        tokenEnv: flag('--token-env'),
        configPath: flag('--config-path'),
        timeoutMs,
        allowHttp1: args.includes('--allow-http1'),
        env,
        cwd: extra?.cwd,
        homeDir: extra?.homeDir,
        tlsOptions: extra?.tlsOptions,
        customFetch: extra?.customFetch,
      });
      io.stdout(asJson ? JSON.stringify(report, null, 2) : formatLoginReport(report));
      return 0;
    } catch (err) {
      io.stderr(`[caisson login] Error: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (args[0] === 'doctor') {
    const flag = makeFlagGetter(args);
    const env = extra?.env ?? process.env;
    const url = flag('--url') ?? env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp';
    const webUrl = flag('--web-url');
    const token = resolveProxyToken({ token: flag('--token'), tokenEnv: flag('--token-env'), env });
    const workspaceId = flag('--workspace');
    const timeoutRaw = flag('--timeout');
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 15_000;
    const allowHttp1 = args.includes('--allow-http1');
    const asJson = args.includes('--json');

    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
      io.stderr('Invalid --timeout value (expected milliseconds >= 1000).');
      return 2;
    }

    const report = await runCaissonDoctor({
      url,
      webUrl,
      token,
      workspaceId,
      timeoutMs,
      allowHttp1,
      tlsOptions: extra?.tlsOptions,
    });
    io.stdout(asJson ? JSON.stringify(report, null, 2) : formatDoctorReport(report));
    return report.ok ? 0 : 1;
  }

  if (isRemoteEligibleAdminCommand(args)) {
    const remoteUrl = resolveRemoteAdminUrl(args, extra?.env ?? process.env);
    if (remoteUrl) {
      return await runRemoteAdminCommand(args, remoteUrl, io, extra);
    }
  }

  return runCli(args, io);
}

function isMainEntrypoint(): boolean {
  if (!process.argv[1]) return false;
  const resolved = path.resolve(process.argv[1]);
  if (import.meta.url === pathToFileURL(resolved).href) return true;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(resolved)).href;
  } catch {
    return false;
  }
}

if (isMainEntrypoint()) {
  runCliAsync(process.argv.slice(2))
    .then((code) => {
      if (code !== null) {
        process.exit(code);
      }
    })
    .catch((err) => {
      console.error(`[caisson] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
}
