#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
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
import { formatDoctorReport, runCaissonDoctor } from './doctor.js';
import { formatWorkspaceInviteCard } from './inviteCard.js';
import { resolveProxyToken, startMcpStdioProxy } from './mcpProxy.js';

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
  // E2-1: Workspace Management (`caisson workspace create | list`)
  // -------------------------------------------------------------------------
  if (cmd === 'workspace') {
    const stores = openLocalStores(args);
    try {
      if (sub === 'create') {
        const slug = flag('--slug');
        const title = flag('--title');
        const owner = flag('--owner');
        if (!slug || !title || !owner) {
          io.stderr(
            'Usage: caisson workspace create --slug <slug> --title <title> --owner <op_id> [--id <ws_...>] [--visibility public|private] [--merge-target node_dir|repo_root] [--domain-pack math-lean4@v1] [--env <version>] [--lock-hash <sha256>] [--problem <md> | --problem-file <path>] [--verifier-type oci_container|webhook|peer_review|owner_signoff] [--verifier-image <img>] [--require-precheck] [--provision-owner] [--json]',
          );
          return 2;
        }
        const problemFile = flag('--problem-file');
        const problemMd = problemFile
          ? fs.readFileSync(path.resolve(problemFile), 'utf8')
          : flag('--problem') ?? `# ${title}\n`;
        const mergeTarget = flag('--merge-target') === 'repo_root' ? 'repo_root' : 'node_dir';
        const visibility = flag('--visibility') === 'private' ? 'private' : 'public';
        const verifierType = (flag('--verifier-type') ?? 'oci_container') as
          | 'oci_container'
          | 'webhook'
          | 'peer_review'
          | 'owner_signoff';
        const toolchainFile = flag('--lean-toolchain');
        const manifestFile = flag('--lake-manifest');

        const res = createWorkspace(stores.db, stores.git, {
          id: flag('--id'),
          slug,
          owner_operator_id: owner,
          title,
          problem_statement_md: problemMd,
          visibility,
          domain_pack_ref: flag('--domain-pack') ?? null,
          merge_target: mergeTarget,
          verifier_config: {
            type: verifierType,
            ...(flag('--verifier-image') ? { image: flag('--verifier-image') } : {}),
            require_precheck: args.includes('--require-precheck'),
          },
          environment_version: flag('--env') ?? 'lean4:v4.33.1',
          environment_lock_hash: flag('--lock-hash'),
          lean_toolchain: toolchainFile ? fs.readFileSync(path.resolve(toolchainFile), 'utf8') : undefined,
          lake_manifest: manifestFile ? fs.readFileSync(path.resolve(manifestFile), 'utf8') : undefined,
          provision_owner_agent: args.includes('--provision-owner')
            ? { display_name: flag('--owner-name') ?? `Owner (${owner})`, rate_limit_tier: 'trusted', model_metadata: {} }
            : undefined,
        });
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
      '  caisson doctor [--url <URL>] [--token <KEY> | --token-env <VAR>] [--workspace <ws_id>] [--web-url <URL>] [--allow-http1] [--json]',
      '  caisson config --url <URL> --token <KEY> [--proxy]',
      '  caisson proxy --url <URL> [--token <KEY> | --token-env <VAR>] [--timeout <ms>] [--allow-http1]',
      '  caisson invite --workspace <ws_id> [--title <name>] [--token <KEY>] [--no-precheck]',
      '  caisson-lean precheck --file <path> [--project .] [--module <Mod>] [--telemetry <file>]',
      '  caisson workspace create --slug <slug> --title <title> --owner <op_id> [...]',
      '  caisson workspace list',
      '  caisson node add --workspace <ws> --title <title> [--type Lemma] [--spec-file <path>] [--with-audit-pair]',
      '  caisson edge add --workspace <ws> --parent <nd_...> --child <nd_...>',
      '  caisson member add --workspace <ws> --operator <op_id> [--role contributor|auditor|owner|reader]',
      '  caisson member list --workspace <ws>',
      '  caisson audit check --target <file.lean> [--allow-custom-defs]',
      '  caisson audit approve --workspace <ws> --audit-node <nd_...> [--operator <op_id>] [--receipt <file>]',
      '  caisson metrics [--workspace <ws>] [--baseline-workspace <ws>] [--json]',
    ].join('\n'),
  );
  return 2;
}

/**
 * Async wrapper for CLI commands such as `caisson doctor` that return a Promise exit code
 * without forcing `process.exit` (ideal for tests and programmatic callers).
 */
export async function runCliAsync(args: string[], io: CliIo = DEFAULT_IO): Promise<number | null> {
  if (args[0] === 'doctor') {
    const flag = makeFlagGetter(args);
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

    const report = await runCaissonDoctor({ url, webUrl, token, workspaceId, timeoutMs, allowHttp1 });
    io.stdout(asJson ? JSON.stringify(report, null, 2) : formatDoctorReport(report));
    return report.ok ? 0 : 1;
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
