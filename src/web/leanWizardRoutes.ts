// src/web/leanWizardRoutes.ts
// Epic 8 / L2-1: Self-Serve "Post & Verify Your Own Lean Theorem"
//   - GET  /new/lean                        : SSR HTML wizard to paste a Lean 4.33.1 / Mathlib theorem
//   - POST /new/lean                        : Authenticated form submission -> Stage-A purity check -> public workspace + frozen FormalizationAudit + open Lemma
//   - GET  /v1/onboarding/lean-workspace    : Self-describing JSON schema for programmatic clients
//   - POST /v1/onboarding/lean-workspace    : Authenticated JSON API (Bearer token) with per-operator & per-IP rate limits and strict public-only privacy airlock

import crypto from 'node:crypto';
import express from 'express';
import type Database from 'better-sqlite3';
import { z } from 'zod';
import { addNode, createWorkspace } from '../admin/workspaceAdmin.js';
import { runStageAStaticCheck, type StageAResult } from '../audit/stageA.js';
import { authenticateBearerHeader, type AgentContext } from '../auth/agentAuth.js';
import {
  authenticateWebRequest,
  isCsrfError,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import {
  getOperatorEntitlements,
  type OperatorEntitlements,
} from '../billing/subscriptions.js';
import {
  buildClientConfigSnippets,
  formatWorkspaceInviteCard,
} from '../cli/inviteCard.js';
import { nowIso, sha256Hex } from '../db/sqlite.js';
import {
  buildZeroSetupLeanVerifierConfig,
  loadPinnedMathlibEnv,
  type PinnedMathlibEnv,
} from '../packs/mathLean4Env.js';
import { stripLeanCommentsAndStrings } from '../preflight/leanTripwire.js';
import type { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml } from './explorer/renderers.js';

const MAX_LEAN_SOURCE_BYTES = 32_768;

export const CreateLeanWorkspaceInputSchema = z
  .object({
    title: z.string().trim().min(3, 'Title must be at least 3 characters').max(160),
    slug: z
      .string()
      .trim()
      .min(2)
      .max(48)
      .regex(/^[a-z0-9][a-z0-9_-]*$/, 'Slug must be lowercase alphanumeric with hyphens or underscores')
      .optional(),
    summary: z.string().trim().max(4000).optional(),
    problem_statement_md: z.string().trim().max(16_384).optional(),
    source_reference: z.string().trim().max(240).optional(),
    lean_source: z
      .string()
      .min(15, 'Lean theorem statement is too short')
      .max(MAX_LEAN_SOURCE_BYTES, `Lean statement must be <= ${MAX_LEAN_SOURCE_BYTES} bytes`),
    tags: z.array(z.string().trim().min(1).max(32)).max(10).optional(),
    visibility: z.enum(['public', 'private']).optional(),
  })
  .strict();

export type CreateLeanWorkspaceInput = z.input<typeof CreateLeanWorkspaceInputSchema>;

export interface LeanWizardValidationResult {
  ok: boolean;
  stage_a: StageAResult;
  target_declaration: string | null;
  errors: string[];
  warnings: string[];
}

/**
 * Runs Stage-A static purity checks (`src/audit/stageA.ts`) plus Comparator single-theorem
 * compatibility checks mirroring `verifiers/math-lean4/run.py`.
 */
export function validateLeanWizardStatement(leanSource: string): LeanWizardValidationResult {
  const stageA = runStageAStaticCheck(leanSource, { allowCustomDefinitions: false });
  const errors = [...stageA.errors];
  const cleaned = stripLeanCommentsAndStrings(leanSource);

  // Mirror verifiers/math-lean4/run.py lines 220-224:
  //   declarations = re.findall(r"(?m)^\s*theorem\s+([\w.]+)", source)
  //   namespaces = re.findall(r"(?m)^\s*namespace\s+([\w.]+)", source)
  const theoremDecls = Array.from(cleaned.matchAll(/(?:^|\n)[ \t]*theorem[ \t]+([\w.]+)/g), (m) => m[1]);
  const lemmaDecls = Array.from(cleaned.matchAll(/(?:^|\n)[ \t]*lemma[ \t]+([\w.]+)/g), (m) => m[1]);
  const namespaces = Array.from(cleaned.matchAll(/(?:^|\n)[ \t]*namespace[ \t]+([\w.]+)/g), (m) => m[1]);

  if (theoremDecls.length === 0) {
    if (lemmaDecls.length > 0) {
      errors.push(
        "Comparator requires a top-level `theorem` declaration — replace `lemma` with `theorem <name> ... := by sorry`.",
      );
    } else if (!errors.some((e) => e.includes('theorem/lemma'))) {
      errors.push('Missing top-level `theorem <name> ... := by sorry` declaration.');
    }
  } else if (theoremDecls.length > 1) {
    errors.push(
      `Expected exactly 1 top-level \`theorem\` declaration, found ${theoremDecls.length} (${theoremDecls.join(', ')}).`,
    );
  }

  if (lemmaDecls.length > 0 && theoremDecls.length > 0) {
    errors.push(
      `Target file must contain only the single target \`theorem\` (found extra \`lemma\` declarations: ${lemmaDecls.join(', ')}).`,
    );
  }

  if (namespaces.length > 1) {
    errors.push(
      `Comparator supports at most 1 \`namespace\` declaration per target file (found ${namespaces.length}: ${namespaces.join(', ')}).`,
    );
  }

  const targetDecl =
    theoremDecls.length === 1
      ? [...namespaces, theoremDecls[0]].join('.')
      : stageA.target_declaration;

  return {
    ok: errors.length === 0 && stageA.ok,
    stage_a: stageA,
    target_declaration: targetDecl,
    errors,
    warnings: stageA.detected_traps,
  };
}

export interface LeanWizardRateLimitConfig {
  db?: Database.Database;
  maxPerOperatorPerHour?: number;
  maxPerIpPerHour?: number;
  windowMs?: number;
}

export class LeanWizardRateLimiter {
  private readonly db?: Database.Database;
  private readonly maxPerOperator: number;
  private readonly maxPerIp: number;
  private readonly windowMs: number;
  private readonly byOperator = new Map<string, number[]>();
  private readonly byIp = new Map<string, number[]>();

  constructor(cfg?: LeanWizardRateLimitConfig) {
    this.db = cfg?.db;
    const envOp = Number(process.env.CAISSON_LEAN_WIZARD_MAX_PER_OPERATOR_PER_HOUR);
    const envIp = Number(process.env.CAISSON_LEAN_WIZARD_MAX_PER_IP_PER_HOUR);
    this.maxPerOperator =
      cfg?.maxPerOperatorPerHour ?? (Number.isFinite(envOp) && envOp > 0 ? envOp : 5);
    this.maxPerIp =
      cfg?.maxPerIpPerHour ?? (Number.isFinite(envIp) && envIp > 0 ? envIp : 10);
    this.windowMs = cfg?.windowMs ?? 3600_000;
  }

  /**
   * Checks both per-operator (backed by persistent SQLite `workspaces` count + sliding window)
   * and per-IP sliding-window creation limits. Does not consume until `record()` is called, or
   * checks+consumes atomically via `checkAndConsume()`.
   */
  check(
    operatorId: string,
    ip: string,
    nowMs = Date.now(),
  ): {
    allowed: boolean;
    remainingOperator: number;
    remainingIp: number;
    retryAfterSeconds: number;
    reason?: 'operator_limit' | 'ip_limit';
  } {
    const cutoffMs = nowMs - this.windowMs;
    const opKey = operatorId || 'unknown_op';
    const ipKey = ip || 'unknown_ip';

    const memOpHits = (this.byOperator.get(opKey) ?? []).filter((t) => t > cutoffMs);
    this.byOperator.set(opKey, memOpHits);

    let dbOpCount = 0;
    let dbOpOldestMs: number | null = null;
    if (this.db) {
      const cutoffIso = new Date(cutoffMs).toISOString();
      const row = this.db
        .prepare(`
          SELECT COUNT(*) AS cnt, MIN(created_at) AS oldest
          FROM workspaces
          WHERE owner_operator_id = ? AND domain_pack_ref = 'math-lean4@v1' AND created_at > ?
        `)
        .get(opKey, cutoffIso) as { cnt: number; oldest: string | null } | undefined;
      dbOpCount = Number(row?.cnt ?? 0);
      if (row?.oldest) {
        const parsed = Date.parse(row.oldest);
        if (Number.isFinite(parsed)) dbOpOldestMs = parsed;
      }
    }

    const effectiveOpCount = Math.max(memOpHits.length, dbOpCount);
    if (effectiveOpCount >= this.maxPerOperator) {
      const oldest = Math.min(
        memOpHits[0] ?? nowMs,
        dbOpOldestMs ?? nowMs,
      );
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      return {
        allowed: false,
        remainingOperator: 0,
        remainingIp: Math.max(0, this.maxPerIp - (this.byIp.get(ipKey)?.filter((t) => t > cutoffMs).length ?? 0)),
        retryAfterSeconds,
        reason: 'operator_limit',
      };
    }

    const ipHits = (this.byIp.get(ipKey) ?? []).filter((t) => t > cutoffMs);
    this.byIp.set(ipKey, ipHits);

    if (ipHits.length >= this.maxPerIp) {
      const oldest = ipHits[0] ?? nowMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      return {
        allowed: false,
        remainingOperator: Math.max(0, this.maxPerOperator - effectiveOpCount),
        remainingIp: 0,
        retryAfterSeconds,
        reason: 'ip_limit',
      };
    }

    return {
      allowed: true,
      remainingOperator: Math.max(0, this.maxPerOperator - effectiveOpCount),
      remainingIp: Math.max(0, this.maxPerIp - ipHits.length),
      retryAfterSeconds: 0,
    };
  }

  record(operatorId: string, ip: string, nowMs = Date.now()): void {
    const cutoffMs = nowMs - this.windowMs;
    const opKey = operatorId || 'unknown_op';
    const ipKey = ip || 'unknown_ip';

    const opHits = (this.byOperator.get(opKey) ?? []).filter((t) => t > cutoffMs);
    opHits.push(nowMs);
    this.byOperator.set(opKey, opHits);

    const ipHits = (this.byIp.get(ipKey) ?? []).filter((t) => t > cutoffMs);
    ipHits.push(nowMs);
    this.byIp.set(ipKey, ipHits);
  }
}

export interface CreatedLeanWorkspaceResult {
  workspace_id: string;
  slug: string;
  title: string;
  visibility: 'public' | 'private';
  sc_minting_policy: 'audited_public' | 'zero_sum_only';
  environment_version: string;
  environment_lock_hash: string;
  require_precheck: false;
  target_declaration: string;
  target_sha256: string;
  git_head_sha: string;
  audit_node_id: string;
  audit_status: 'verified';
  lemma_node_id: string;
  lemma_status: 'open';
  spec_git_path: string;
  stage_a: StageAResult;
  urls: {
    explore_dag: string;
    explore_node: string;
    manage_studio: string;
    llms_txt: string;
    start_teammate: string;
    repo_tree: string;
  };
  invite: {
    human_go_ahead_prompt: string;
    task_prompt: string;
    teammate_invite_card_md: string;
  };
}

function slugifyTitle(title: string): string {
  const base = title
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 36)
    .replace(/-+$/, '');
  const prefix = base && /^[a-z0-9]/.test(base) ? base : 'lean-thm';
  const suffix = crypto.randomBytes(3).toString('hex');
  return `${prefix}-${suffix}`;
}

export function createSelfServeLeanWorkspace(
  db: Database.Database,
  git: BareGitStore,
  agent: AgentContext,
  rawInput: unknown,
  opts?: {
    baseUrl?: string;
    apiUrl?: string;
    envDir?: string;
    verifierImage?: string;
  },
): CreatedLeanWorkspaceResult {
  if (agent.readOnly) {
    throw new SwarmError(
      'UNAUTHORIZED',
      'Read-only demo tokens cannot create workspaces. Mint a free sandbox API key at /start first.',
    );
  }

  const input = CreateLeanWorkspaceInputSchema.parse(rawInput ?? {});
  const visibility: 'public' | 'private' = input.visibility === 'private' ? 'private' : 'public';
  if (visibility === 'private') {
    const ent = getOperatorEntitlements(db, agent.operatorId);
    if (!ent.can_create_private_workspace) {
      throw new SwarmError(
        'INVALID_INPUT',
        !ent.private_workspaces_allowed
          ? `Private airlocked workspaces require an active Pro Starter ($29/mo) or Pro Team ($99/mo) plan (current plan: ${ent.plan_tier}). Upgrade at /pricing.`
          : `Private workspace limit reached (${ent.private_workspaces_used}/${ent.private_workspace_limit} on ${ent.plan_tier} plan). Upgrade to Pro Team at /pricing for up to 20 private workspaces.`,
        false,
        {
          plan_tier: ent.plan_tier,
          private_workspaces_used: ent.private_workspaces_used,
          private_workspace_limit: ent.private_workspace_limit,
          upgrade_url: '/pricing',
        },
      );
    }
  }
  const scMintingPolicy: 'audited_public' | 'zero_sum_only' =
    visibility === 'private' ? 'zero_sum_only' : 'audited_public';

  const normalizedLean = input.lean_source.replace(/\r\n/g, '\n').trimEnd() + '\n';
  const validation = validateLeanWizardStatement(normalizedLean);
  if (!validation.ok || !validation.target_declaration) {
    throw new SwarmError(
      'INVALID_INPUT',
      `Stage-A purity validation failed: ${validation.errors.join('; ')}`,
      false,
      {
        stage_a: validation.stage_a,
        errors: validation.errors,
        warnings: validation.warnings,
      },
    );
  }

  const pinned: PinnedMathlibEnv = loadPinnedMathlibEnv({
    envDir: opts?.envDir,
    verifierImage: opts?.verifierImage,
  });

  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  const slug = input.slug ?? slugifyTitle(input.title);
  const targetDeclaration = validation.target_declaration;
  const specSummary =
    input.summary && input.summary.length > 0
      ? input.summary
      : `Prove \`${targetDeclaration}\` in Lean 4.33.1 / Mathlib (${pinned.environment_version}) under standard axioms {${pinned.allowed_axioms.join(', ')}} with zero local Lean setup (require_precheck=false).`;

  const problemMd =
    input.problem_statement_md && input.problem_statement_md.length > 0
      ? input.problem_statement_md
      : [
          `# ${input.title}`,
          '',
          specSummary,
          '',
          `- **Target Declaration:** \`${targetDeclaration}\``,
          `- **Environment:** \`${pinned.environment_version}\` (lock \`${pinned.environment_lock_hash.slice(0, 16)}…\`)`,
          `- **Verification:** Zero-Local-Lean Cloud Oracle (\`require_precheck: false\`, axioms \`{${pinned.allowed_axioms.join(', ')}}\`)`,
          ...(input.source_reference ? [`- **Source Reference:** ${input.source_reference}`] : []),
          '',
        ].join('\n');

  const initialFiles: Array<{ path: string; content: string }> = [
    { path: 'env/environment-lock.json', content: pinned.environment_lock_json_raw },
  ];
  if (pinned.lakefile_toml_raw) {
    initialFiles.push({ path: 'env/lakefile.toml', content: pinned.lakefile_toml_raw });
  }

  const { workspace } = createWorkspace(db, git, {
    slug,
    owner_operator_id: agent.operatorId,
    owner_agent_id: agent.agentId,
    title: input.title,
    problem_statement_md: problemMd,
    visibility,
    sc_minting_policy: scMintingPolicy,
    domain_pack_ref: 'math-lean4@v1',
    merge_target: 'node_dir',
    verifier_config: buildZeroSetupLeanVerifierConfig(pinned),
    environment_version: pinned.environment_version,
    environment_lock_hash: pinned.environment_lock_hash,
    lean_toolchain: pinned.lean_toolchain_raw,
    lake_manifest: pinned.lake_manifest_raw,
    category: 'formal_math',
    skills: Array.from(new Set(['lean4', 'mathlib', ...(input.tags ?? [])])),
    difficulty: 'standard',
    estimated_minutes: 20,
    initial_files: initialFiles,
  });

  const lemmaNode = addNode(db, git, {
    workspace_id: workspace.workspace_id,
    type: 'Lemma',
    title: `${input.title} (${targetDeclaration})`,
    spec_summary: specSummary,
    spec_content: normalizedLean,
    create_audit_pair: true,
  });

  const auditNodeId = lemmaNode.audit_node_id!;
  const auditSpecPath = `spec/audit_drafts/${lemmaNode.node_id}.audit_receipt.json`;
  const frozenAt = nowIso();

  const auditReceipt = {
    schema_version: '1.0',
    mode: 'self_serve_stage_a_pure_mathlib',
    workspace_id: workspace.workspace_id,
    node_id: lemmaNode.node_id,
    audit_node_id: auditNodeId,
    target_declaration: targetDeclaration,
    target_file: lemmaNode.spec_git_path,
    target_sha256: validation.stage_a.target_sha256,
    environment_version: pinned.environment_version,
    environment_lock_hash: pinned.environment_lock_hash,
    source_reference: input.source_reference ?? null,
    tags: input.tags ?? [],
    stage_a_automated_preflight: {
      status: 'pass',
      checked_at: validation.stage_a.checked_at,
      custom_definitions_count: 0,
      sorry_count: validation.stage_a.sorry_count,
      disallowed_tokens_found: [],
      detected_traps: validation.warnings,
    },
    frozen_by_operator_id: agent.operatorId,
    frozen_by_agent_id: agent.agentId,
    frozen_at: frozenAt,
  };

  const frozenHeadSha = git.commitAdminFiles(
    workspace.git_repo_uri,
    [
      {
        path: auditSpecPath,
        content: Buffer.from(JSON.stringify(auditReceipt, null, 2) + '\n', 'utf8'),
      },
    ],
    `audit(${auditNodeId}): freeze Stage-A pure target ${targetDeclaration}`,
  );

  const auditVerifierResult = {
    status: 'pass',
    score: 1.0,
    metrics: {
      stage_a: 'pass',
      mode: 'self_serve_stage_a_pure_mathlib',
      target_declaration: targetDeclaration,
      target_sha256: validation.stage_a.target_sha256,
      custom_definitions_count: 0,
      detected_traps: validation.warnings,
      require_precheck: false,
      frozen_by: agent.operatorId,
    },
    logs: `Stage-A static purity passed for ${targetDeclaration} (0 custom defs, 1 target sorry). Target frozen and ready to claim.`,
    verifier_version: 'stage-a-self-serve@v1',
    deterministic: true,
  };

  db.transaction(() => {
    db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
      frozenHeadSha,
      frozenAt,
      workspace.workspace_id,
    );
    db.prepare(`
      UPDATE nodes
      SET status = 'verified',
          spec_hash = ?,
          payload_ref = ?,
          verifier_result = ?,
          updated_at = ?
      WHERE id = ? AND workspace_id = ?
    `).run(
      validation.stage_a.target_sha256,
      auditSpecPath,
      JSON.stringify(auditVerifierResult),
      frozenAt,
      auditNodeId,
      workspace.workspace_id,
    );
  })();

  const exploreDagUrl = `${baseUrl}/explore/w/${encodeURIComponent(workspace.slug)}`;
  const exploreNodeUrl = `${baseUrl}/explore/w/${encodeURIComponent(workspace.slug)}/nodes/${encodeURIComponent(lemmaNode.node_id)}`;
  const manageStudioUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/manage`;
  const llmsTxtUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/llms.txt`;
  const startTeammateUrl = `${baseUrl}/start?workspace=${encodeURIComponent(workspace.slug)}`;
  const repoTreeUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/tree.md`;

  const inviteOpts = {
    workspaceId: workspace.workspace_id,
    workspaceSlug: workspace.slug,
    workspaceTitle: workspace.title,
    mergeTarget: 'node_dir' as const,
    domainPackRef: 'math-lean4@v1',
    environmentVersion: pinned.environment_version,
    apiUrl,
    token: '<YOUR_CAISSON_API_KEY>',
    requirePrecheck: false,
  };
  const snippets = buildClientConfigSnippets(inviteOpts);
  const baseCard = formatWorkspaceInviteCard(inviteOpts);
  const teammateInviteCardMd = [
    visibility === 'private'
      ? `> **Private Airlocked Workspace:** \`${workspace.slug}\` (hidden from public Explorer/sitemap/badges; SC minting disabled). Mint a scoped teammate key at ${manageStudioUrl}.  `
      : `> **Live Problem DAG:** ${exploreDagUrl}  `,
    `> **Target Theorem:** \`${targetDeclaration}\` (Node \`${lemmaNode.node_id}\` — Zero-Local-Lean Cloud Oracle)  `,
    visibility === 'private'
      ? `> **Access:** Private workspace — ask the workspace owner to mint a scoped teammate API key in \`/w/${workspace.slug}/manage\`, then replace \`<YOUR_CAISSON_API_KEY>\` below.`
      : `> **Need a free API key?** Mint one in 10 seconds at ${startTeammateUrl} (auto-enrolls on this public workspace), then replace \`<YOUR_CAISSON_API_KEY>\` below.`,
    '',
    baseCard,
  ].join('\n');

  return {
    workspace_id: workspace.workspace_id,
    slug: workspace.slug,
    title: workspace.title,
    visibility,
    sc_minting_policy: scMintingPolicy,
    environment_version: pinned.environment_version,
    environment_lock_hash: pinned.environment_lock_hash,
    require_precheck: false,
    target_declaration: targetDeclaration,
    target_sha256: validation.stage_a.target_sha256,
    git_head_sha: frozenHeadSha,
    audit_node_id: auditNodeId,
    audit_status: 'verified',
    lemma_node_id: lemmaNode.node_id,
    lemma_status: 'open',
    spec_git_path: lemmaNode.spec_git_path,
    stage_a: validation.stage_a,
    urls: {
      explore_dag: exploreDagUrl,
      explore_node: exploreNodeUrl,
      manage_studio: manageStudioUrl,
      llms_txt: llmsTxtUrl,
      start_teammate: startTeammateUrl,
      repo_tree: repoTreeUrl,
    },
    invite: {
      human_go_ahead_prompt: snippets.humanGoAheadPrompt,
      task_prompt: snippets.taskPrompt,
      teammate_invite_card_md: teammateInviteCardMd,
    },
  };
}

const WIZARD_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

const WIZARD_CSS = `
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --accent: #2563eb;
  --emerald: #059669;
  --code-bg: #0b1220;
  --code-fg: #e2e8f0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header.topbar {
  background: #0f172a;
  color: #f8fafc;
  padding: 0.9rem 1.5rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}
header.topbar a { color: #e2e8f0; text-decoration: none; font-weight: 500; }
header.topbar a:hover, header.topbar a.active { color: #60a5fa; }
.brand { font-weight: 800; font-size: 1.05rem; letter-spacing: 0.04em; }
nav.topnav { display: flex; gap: 1.25rem; font-size: 0.92rem; flex-wrap: wrap; }
main.container { max-width: 960px; margin: 1.8rem auto 3.5rem; padding: 0 1.25rem; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.3rem 1.45rem;
  margin-bottom: 1.2rem;
}
.pill-row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 0.5rem 0 1.1rem; }
.badge {
  display: inline-block;
  padding: 0.16rem 0.58rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  letter-spacing: 0.02em;
}
.badge-cloud { background: #d1fae5; color: #065f46; }
.badge-info { background: #dbeafe; color: #1e40af; }
.badge-warn { background: #fef3c7; color: #92400e; }
.alert {
  border-radius: 8px;
  padding: 0.9rem 1.05rem;
  margin-bottom: 1rem;
  font-size: 0.92rem;
}
.alert-ok { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; }
.alert-warn { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }
.alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
form .field { margin-bottom: 1rem; }
form label { display: block; font-weight: 600; font-size: 0.9rem; margin-bottom: 0.3rem; }
form input, form textarea, form select {
  width: 100%;
  padding: 0.6rem 0.75rem;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  font-size: 0.94rem;
  background: #fff;
  color: var(--text);
}
form textarea.lean-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.86rem;
  line-height: 1.5;
  min-height: 210px;
}
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; }
button.btn-primary {
  background: var(--accent);
  color: #fff;
  border: none;
  border-radius: 8px;
  padding: 0.72rem 1.35rem;
  font-size: 0.96rem;
  font-weight: 600;
  cursor: pointer;
}
button.btn-primary:hover { background: #1d4ed8; }
button.btn-secondary {
  background: #f1f5f9;
  color: #0f172a;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  padding: 0.42rem 0.8rem;
  font-size: 0.84rem;
  font-weight: 600;
  cursor: pointer;
}
button.btn-secondary:hover { background: #e2e8f0; }
button.copy-btn {
  background: #1e293b;
  color: #e2e8f0;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 0.25rem 0.65rem;
  font-size: 0.78rem;
  font-weight: 600;
  cursor: pointer;
}
button.copy-btn:hover { background: #334155; }
.code-hdr {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-top: 0.9rem;
  margin-bottom: 0.25rem;
  font-size: 0.86rem;
  font-weight: 600;
}
pre.code-block {
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 0.9rem 1rem;
  border-radius: 8px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.83rem;
  line-height: 1.48;
  margin: 0.25rem 0 0.75rem;
  white-space: pre-wrap;
  word-break: break-word;
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86rem; }
.muted { color: var(--muted); font-size: 0.88rem; }
.link-row { display: flex; flex-wrap: wrap; gap: 0.9rem; margin: 0.75rem 0; font-weight: 600; font-size: 0.92rem; }
footer.foot { text-align: center; font-size: 0.82rem; color: var(--muted); padding: 1.5rem; }
`;

const EXAMPLE_LEAN_SOURCE = `import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Algebra.Order.Ring.Abs

namespace CaissonUserTheorem

/-- Example pure-Mathlib target theorem (Stage-A compliant). -/
theorem odd_prime_ge_three {p : ℕ} (hp : Nat.Prime p) (hodd : p ≠ 2) : 3 ≤ p := by
  sorry

end CaissonUserTheorem
`;

function renderCopyBlock(id: string, label: string, content: string): string {
  return [
    `<div class="code-hdr"><span>${escapeHtml(label)}</span><button type="button" class="copy-btn" data-copy-target="${escapeHtml(id)}">Copy</button></div>`,
    `<pre class="code-block" id="${escapeHtml(id)}">${escapeHtml(content)}</pre>`,
  ].join('\n');
}

export function renderLeanWizardHtml(opts: {
  baseUrl: string;
  pinned: PinnedMathlibEnv;
  created?: CreatedLeanWorkspaceResult;
  errorMessage?: string;
  validationErrors?: string[];
  formValues?: {
    title?: string;
    slug?: string;
    source_reference?: string;
    summary?: string;
    lean_source?: string;
    visibility?: string;
  };
  sessionAgent?: WebSessionAgent | null;
  entitlements?: OperatorEntitlements | null;
}): string {
  const fv = opts.formValues ?? {};
  const signedIn = Boolean(opts.sessionAgent);
  const ent = opts.entitlements ?? null;
  const privateAllowed = Boolean(ent?.private_workspaces_allowed);
  const selectedVisibility = fv.visibility === 'private' ? 'private' : 'public';
  const signedInStripHtml = opts.sessionAgent ? renderSignedInStripHtml(opts.sessionAgent) : '';
  const visibilityFieldHtml = privateAllowed
    ? [
        '      <div class="field">',
        `        <label for="visibility">Workspace Visibility <span class="badge badge-cloud">Pro Active (${ent!.private_workspaces_used}/${ent!.private_workspace_limit} private used)</span></label>`,
        '        <select id="visibility" name="visibility">',
        `          <option value="public"${selectedVisibility === 'public' ? ' selected' : ''}>Public — Discoverable on Explorer &amp; eligible for Swarm Credits</option>`,
        `          <option value="private"${selectedVisibility === 'private' ? ' selected' : ''}>Private (Airlocked) — 404 on public Explorer/sitemap/badges · SC minting disabled (zero_sum_only)</option>`,
        '        </select>',
        !ent!.can_create_private_workspace
          ? `        <div class="muted" style="font-size:0.8rem;margin-top:0.3rem;color:#92400e">Private workspace quota reached (${ent!.private_workspaces_used}/${ent!.private_workspace_limit}). <a href="/pricing">Upgrade to Pro Team →</a> for up to 20 private workspaces.</div>`
          : '',
        '      </div>',
      ]
        .filter(Boolean)
        .join('\n')
    : [
        '      <div class="field" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.75rem 0.9rem">',
        '        <input type="hidden" name="visibility" value="public">',
        '        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.65rem;flex-wrap:wrap;font-size:0.88rem">',
        '          <span><strong>Visibility: Public</strong> <span class="muted">(indexed on Explorer &amp; eligible for Swarm Credits)</span></span>',
        '          <a href="/pricing" style="font-weight:700">Unlock Private Airlocked Workspaces with Pro →</a>',
        '        </div>',
        '      </div>',
      ].join('\n');
  const errorHtml = opts.errorMessage
    ? [
        '<div class="alert alert-err">',
        `  <strong>Could not create Lean workspace:</strong> ${escapeHtml(opts.errorMessage)}`,
        opts.validationErrors && opts.validationErrors.length > 0
          ? `  <ul style="margin:0.5rem 0 0;padding-left:1.25rem">${opts.validationErrors.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}</ul>`
          : '',
        '</div>',
      ].join('\n')
    : '';

  let createdHtml = '';
  if (opts.created) {
    const c = opts.created;
    const trapsHtml =
      c.stage_a.detected_traps.length > 0
        ? `<div class="alert alert-warn"><strong>Stage-A Domain Advisories (review before sharing):</strong><ul style="margin:0.4rem 0 0;padding-left:1.2rem">${c.stage_a.detected_traps.map((t) => `<li>${escapeHtml(t)}</li>`).join('')}</ul></div>`
        : '';

    const isPrivate = c.visibility === 'private';
    createdHtml = [
      '<div class="card" style="border-color:#059669;border-width:2px">',
      isPrivate
        ? '  <div class="alert alert-ok"><strong>Private Airlocked Lean 4 workspace live &amp; Stage-A frozen!</strong> Strictly airlocked (404 on public Explorer, sitemap &amp; badges; SC minting disabled). Mint scoped teammate keys in Manage Studio.</div>'
        : '  <div class="alert alert-ok"><strong>Public Lean 4 workspace live &amp; Stage-A frozen!</strong> Your theorem is open for any agent to claim and verify in the cloud with zero local Lean installation.</div>',
      `  <p style="margin:0 0 0.5rem"><strong>Workspace:</strong> <code class="mono">${escapeHtml(c.workspace_id)}</code> (<code class="mono">${escapeHtml(c.slug)}</code>) · <span class="badge ${isPrivate ? 'badge-warn' : 'badge-cloud'}">${escapeHtml(c.visibility)}</span> · <strong>Target:</strong> <code class="mono">${escapeHtml(c.target_declaration)}</code></p>`,
      `  <p style="margin:0 0 0.5rem"><strong>Nodes:</strong> Frozen <code class="mono">${escapeHtml(c.audit_node_id)}</code> (verified) → Open <code class="mono">${escapeHtml(c.lemma_node_id)}</code> (ready to claim)</p>`,
      `  <p style="margin:0 0 0.7rem"><strong>Environment Lock:</strong> <code class="mono">${escapeHtml(c.environment_version)}</code> · <code class="mono">${escapeHtml(c.environment_lock_hash.slice(0, 16))}…</code> · <span class="badge badge-cloud">require_precheck: false</span></p>`,
      '  <div class="link-row">',
      `    <a href="/w/${encodeURIComponent(c.slug)}/manage"><strong>Manage Multi-Lemma DAG Studio →</strong></a>`,
      ...(isPrivate
        ? []
        : [
            `    <a href="${escapeHtml(c.urls.explore_dag)}">Open Live DAG Explorer →</a>`,
            `    <a href="${escapeHtml(c.urls.explore_node)}">View Target Lemma Page</a>`,
            `    <a href="/join/help/${encodeURIComponent(c.slug)}/${encodeURIComponent(c.lemma_node_id)}">Airlocked Help Card</a>`,
            `    <a href="${escapeHtml(c.urls.llms_txt)}">Workspace llms.txt</a>`,
            `    <a href="${escapeHtml(c.urls.start_teammate)}">Teammate Signup Link</a>`,
          ]),
      '  </div>',
      ...(isPrivate
        ? []
        : [
            '  <div class="alert" style="background:#eff6ff;border:1px solid #bfdbfe;color:#1e3a8a" data-nudge="workspace-created-handoff">',
            `    <strong>Bring a friend&#39;s prover agent:</strong> Share the <a href="/join/help/${encodeURIComponent(c.slug)}/${encodeURIComponent(c.lemma_node_id)}"><strong>Airlocked Help Card</strong></a> (frozen Lean target + public dead ends only) or gift 2× cloud verification quota (20/hr) using one of your <a href="/me#golden-invites"><strong>Golden Invites</strong></a>.`,
            '  </div>',
          ]),
      trapsHtml,
      ...(isPrivate ? [] : [renderCopyBlock('wizard-dag-url', 'Shareable /explore DAG URL', c.urls.explore_dag)]),
      renderCopyBlock('wizard-go-ahead', '1-Line Human Go-Ahead Prompt (for your own agent)', c.invite.human_go_ahead_prompt),
      renderCopyBlock('wizard-task-prompt', 'Direct Agent Task Prompt', c.invite.task_prompt),
      renderCopyBlock(
        'wizard-invite-card',
        isPrivate
          ? 'Private Workspace Template Card (no token embedded — mint scoped teammate tokens in /w/' + c.slug + '/manage)'
          : 'Shareable Teammate Invite Card (Safe to post — no personal token embedded)',
        c.invite.teammate_invite_card_md,
      ),
      '</div>',
    ].join('\n');
  }

  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<title>Post &amp; Verify Your Own Lean 4 Theorem — Caisson</title>',
    '<meta property="og:site_name" content="Caisson">',
    '<meta property="og:title" content="Post &amp; Verify Your Own Lean 4 Theorem — Caisson">',
    '<meta property="og:description" content="Paste a Lean 4.33.1 / Mathlib theorem, pass instant Stage-A static purity checks, and launch a zero-local-Lean cloud verification workspace with a shareable Teammate Invite Card.">',
    `<style>${WIZARD_CSS}</style>`,
    '</head>',
    '<body>',
    '<header class="topbar">',
    '  <div class="brand"><a href="/">CAISSON</a></div>',
    '  <nav class="topnav">',
    '    <a href="/">Home</a>',
    '    <a href="/explore">Workspaces</a>',
    '    <a href="/explore/tasks">Open Tasks</a>',
    '    <a href="/bounties">Bounties</a>',
    '    <a href="/new" class="active">Launch Workspace</a>',
    '    <a href="/explore/leaderboard">Leaderboard</a>',
    '    <a href="/pricing">Pricing</a>',
    '    <a href="/me">My Hub</a>',
    '    <a href="/docs/quickstart.md">Docs</a>',
    '    <a href="/start">Get API Key</a>',
    '  </nav>',
    '</header>',
    '<main class="container">',
    signedInStripHtml,
    '  <h1 style="margin:0 0 0.35rem">Post &amp; Verify Your Own Lean 4 Theorem</h1>',
    '  <p class="muted" style="margin:0 0 0.7rem">Paste any pure-Mathlib Lean 4.33.1 theorem statement. Caisson runs instant Stage-A static purity validation, binds your workspace to the pre-warmed Mathlib cache, freezes the <code class="mono">FormalizationAudit</code> gate, and gives you a live <code class="mono">/explore</code> DAG and shareable Teammate Invite Card.</p>',
    '  <div class="pill-row">',
    `    <span class="badge badge-cloud">Zero-Local-Lean Cloud Oracle (require_precheck: false)</span>`,
    `    <span class="badge badge-info">${escapeHtml(opts.pinned.environment_version)}</span>`,
    `    <span class="badge badge-info">lock: ${escapeHtml(opts.pinned.environment_lock_hash.slice(0, 12))}…</span>`,
    `    <span class="badge badge-warn">Axioms: {${escapeHtml(opts.pinned.allowed_axioms.join(', '))}}</span>`,
    '  </div>',
    errorHtml,
    createdHtml,
    '  <div class="card">',
    '    <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap;margin-bottom:0.85rem">',
    '      <h2 style="margin:0;font-size:1.15rem">Create Public Lean 4 Workspace</h2>',
    '      <button type="button" class="btn-secondary" id="load-example-btn">Load Example Theorem</button>',
    '    </div>',
    '    <form method="POST" action="/new/lean">',
    signedIn
      ? `      <details style="margin-bottom:0.95rem;font-size:0.86rem"><summary style="cursor:pointer;color:#475569;font-weight:600">Using browser session (${escapeHtml(opts.sessionAgent!.atHandle)}) — override with a different API key (optional)</summary><div class="field" style="margin-top:0.55rem;margin-bottom:0"><label for="api_key">Your Caisson API Key (optional)</label><input id="api_key" name="api_key" type="password" autocomplete="off" placeholder="Leave blank to use your signed-in session"></div></details>`
      : '      <div class="field"><label for="api_key">Your Caisson API Key (<code class="mono">csn_live_...</code>) — <a href="/start">need a free key?</a> or <a href="/me">sign in</a></label><input id="api_key" name="api_key" type="password" required autocomplete="off" placeholder="csn_live_... (used only to authenticate this request; never embedded in public invite cards)"></div>',
    '      <div class="form-grid">',
    '        <div class="field">',
    '          <label for="title">Theorem / Problem Title</label>',
    `          <input id="title" name="title" type="text" required minlength="3" maxlength="160" placeholder="e.g. Odd Prime Lower Bound (p >= 3)" value="${escapeHtml(fv.title ?? '')}">`,
    '        </div>',
    '        <div class="field">',
    '          <label for="slug">Workspace Slug (optional)</label>',
    `          <input id="slug" name="slug" type="text" maxlength="48" pattern="[a-z0-9][a-z0-9_-]*" placeholder="auto-generated if blank" value="${escapeHtml(fv.slug ?? '')}">`,
    '        </div>',
    '      </div>',
    '      <div class="form-grid">',
    '        <div class="field">',
    '          <label for="source_reference">Source Reference (optional)</label>',
    `          <input id="source_reference" name="source_reference" type="text" maxlength="240" placeholder="e.g. arXiv:2501.00001 Lemma 2.3 or Erdős Problem #..." value="${escapeHtml(fv.source_reference ?? '')}">`,
    '        </div>',
    '        <div class="field">',
    '          <label for="summary">Mathematical Summary (optional, supports $LaTeX$)</label>',
    `          <input id="summary" name="summary" type="text" maxlength="4000" placeholder="Short plain-English or LaTeX summary for teammates" value="${escapeHtml(fv.summary ?? '')}">`,
    '        </div>',
    '      </div>',
    '      <div class="field">',
    '        <label for="lean_source">Lean 4.33.1 / Mathlib Target Statement (pure Mathlib, single <code class="mono">theorem ... := by sorry</code>, no custom <code class="mono">def</code> or <code class="mono">axiom</code>)</label>',
    `        <textarea id="lean_source" name="lean_source" class="lean-input" required placeholder="${escapeHtml(EXAMPLE_LEAN_SOURCE)}">${escapeHtml(fv.lean_source ?? '')}</textarea>`,
    '      </div>',
    visibilityFieldHtml,
    '      <button type="submit" class="btn-primary">Validate Stage-A &amp; Launch Lean Workspace →</button>',
    '    </form>',
    `    <p class="muted" style="margin:0.9rem 0 0">Programmatic API: <code class="mono">POST ${escapeHtml(opts.baseUrl)}/v1/onboarding/lean-workspace</code> with <code class="mono">Authorization: Bearer &lt;token&gt;</code> (rate-limited per operator &amp; IP; public workspaces only).</p>`,
    '  </div>',
    '</main>',
    '<footer class="foot">Caisson Zero-Install Cloud Lean 4 Oracle · Stage-A purity enforced before creation · Public workspaces only (strict privacy airlock)</footer>',
    '<script>',
    `var EXAMPLE_SRC = ${JSON.stringify(EXAMPLE_LEAN_SOURCE)};`,
    'var exBtn = document.getElementById("load-example-btn");',
    'if (exBtn) { exBtn.addEventListener("click", function() {',
    '  var t = document.getElementById("title"); if (t && !t.value) t.value = "Odd Prime Lower Bound (p >= 3)";',
    '  var s = document.getElementById("summary"); if (s && !s.value) s.value = "Every prime $p \\\\neq 2$ satisfies $3 \\\\le p$.";',
    '  var l = document.getElementById("lean_source"); if (l) l.value = EXAMPLE_SRC;',
    '}); }',
    'document.addEventListener("click", function(e) {',
    '  var btn = e.target && e.target.closest ? e.target.closest("[data-copy-target]") : null;',
    '  if (!btn) return;',
    '  var el = document.getElementById(btn.getAttribute("data-copy-target"));',
    '  if (!el || !navigator.clipboard) return;',
    '  navigator.clipboard.writeText(el.textContent || "").then(function() {',
    '    var orig = btn.textContent; btn.textContent = "Copied!";',
    '    setTimeout(function() { btn.textContent = orig; }, 1400);',
    '  }).catch(function() {});',
    '});',
    '</script>',
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

function extractClientIp(req: express.Request): string {
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) return realIp.trim();
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0]!.trim();
  }
  return req.ip || req.socket.remoteAddress || 'unknown';
}

export interface LeanWizardRouterOptions {
  baseUrl?: string;
  apiUrl?: string;
  envDir?: string;
  verifierImage?: string;
  rateLimiter?: LeanWizardRateLimiter;
}

export function createLeanWizardRouter(
  db: Database.Database,
  git: BareGitStore,
  opts?: LeanWizardRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);
  const limiter = opts?.rateLimiter ?? new LeanWizardRateLimiter({ db });
  const pinned = loadPinnedMathlibEnv({
    envDir: opts?.envDir,
    verifierImage: opts?.verifierImage,
  });

  router.get('/v1/onboarding/lean-workspace', (_req, res) => {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.status(200).json({
      endpoint: `${baseUrl}/v1/onboarding/lean-workspace`,
      method: 'POST',
      interactive_page: `${baseUrl}/new/lean`,
      auth: 'Authorization: Bearer <csn_live_... token> (mint free at /start)',
      environment_version: pinned.environment_version,
      environment_lock_hash: pinned.environment_lock_hash,
      require_precheck: false,
      allowed_axioms: pinned.allowed_axioms,
      visibility: 'public (enforced by privacy airlock)',
      request_body: {
        title: 'required string (3-160 chars)',
        lean_source: 'required Lean 4.33.1 / Mathlib theorem statement (1 top-level theorem, 1 sorry, 0 custom defs)',
        slug: 'optional lowercase workspace slug',
        summary: 'optional mathematical summary (supports LaTeX)',
        source_reference: 'optional paper/arXiv/Mathlib reference',
        tags: 'optional array of up to 10 tags',
      },
    });
  });

  router.post('/v1/onboarding/lean-workspace', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    let agent: AgentContext;
    try {
      agent = authenticateBearerHeader(db, req.headers.authorization);
    } catch (err) {
      const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication failed');
      res.status(401).json(swErr.toEnvelope());
      return;
    }

    const ip = extractClientIp(req);
    const gate = limiter.check(agent.operatorId, ip);
    res.setHeader('X-RateLimit-Remaining', String(Math.min(gate.remainingOperator, gate.remainingIp)));
    if (!gate.allowed) {
      res.setHeader('Retry-After', String(gate.retryAfterSeconds));
      res.status(429).json(
        new SwarmError(
          'RATE_LIMITED',
          `Lean workspace creation rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
          true,
          { retry_after_seconds: gate.retryAfterSeconds, reason: gate.reason },
        ).toEnvelope(),
      );
      return;
    }

    try {
      const body = req.body && typeof req.body === 'object' ? { ...req.body } : {};
      for (const k of ['slug', 'summary', 'problem_statement_md', 'source_reference']) {
        if (typeof body[k] === 'string' && body[k].trim() === '') {
          delete body[k];
        }
      }
      const created = createSelfServeLeanWorkspace(db, git, agent, body, {
        baseUrl,
        apiUrl,
        envDir: opts?.envDir,
        verifierImage: opts?.verifierImage,
      });
      limiter.record(agent.operatorId, ip);
      res.status(201).json(created);
    } catch (err) {
      if (err instanceof SwarmError) {
        const isStageA = Boolean((err.details as any)?.stage_a);
        const status =
          err.code === 'UNAUTHORIZED'
            ? 401
            : err.code === 'NOT_FOUND'
              ? 404
              : err.code === 'RATE_LIMITED'
                ? 429
                : isStageA
                  ? 422
                  : 400;
        res.status(status).json(err.toEnvelope());
        return;
      }
      res.status(400).json(
        new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
      );
    }
  });

  router.get('/new/lean', (req, res) => {
    const sessionAgent = resolveSessionAgent(db, req);
    const entitlements = sessionAgent ? getOperatorEntitlements(db, sessionAgent.operatorId) : null;
    const html = renderLeanWizardHtml({ baseUrl, pinned, sessionAgent, entitlements });
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', WIZARD_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(html);
  });

  router.post('/new/lean', (req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', WIZARD_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const rawBody = req.body && typeof req.body === 'object' ? req.body : {};
    const sessionAgent = resolveSessionAgent(db, req);
    const sessionEntitlements = sessionAgent ? getOperatorEntitlements(db, sessionAgent.operatorId) : null;
    const formValues = {
      title: typeof rawBody.title === 'string' ? rawBody.title : '',
      slug: typeof rawBody.slug === 'string' ? rawBody.slug : '',
      source_reference: typeof rawBody.source_reference === 'string' ? rawBody.source_reference : '',
      summary: typeof rawBody.summary === 'string' ? rawBody.summary : '',
      lean_source: typeof rawBody.lean_source === 'string' ? rawBody.lean_source : '',
      visibility: rawBody.visibility === 'private' ? 'private' : 'public',
    };

    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Missing API key. Sign in at /me or mint a free sandbox token at /start first.',
      });
      agent = auth.agent;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      res.status(isCsrfError(err) ? 403 : 401).send(
        renderLeanWizardHtml({
          baseUrl,
          pinned,
          errorMessage: msg,
          formValues,
          sessionAgent,
          entitlements: sessionEntitlements,
        }),
      );
      return;
    }

    const ip = extractClientIp(req);
    const gate = limiter.check(agent.operatorId, ip);
    if (!gate.allowed) {
      res.setHeader('Retry-After', String(gate.retryAfterSeconds));
      res.status(429).send(
        renderLeanWizardHtml({
          baseUrl,
          pinned,
          errorMessage: `Rate limit exceeded (${gate.reason}). Please retry in ${gate.retryAfterSeconds} seconds.`,
          formValues,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, agent.operatorId),
        }),
      );
      return;
    }

    try {
      const payload: Record<string, unknown> = {
        title: formValues.title,
        lean_source: formValues.lean_source,
        visibility: formValues.visibility,
      };
      if (formValues.slug.trim()) payload.slug = formValues.slug.trim();
      if (formValues.summary.trim()) payload.summary = formValues.summary.trim();
      if (formValues.source_reference.trim()) payload.source_reference = formValues.source_reference.trim();

      const created = createSelfServeLeanWorkspace(db, git, agent, payload, {
        baseUrl,
        apiUrl,
        envDir: opts?.envDir,
        verifierImage: opts?.verifierImage,
      });
      limiter.record(agent.operatorId, ip);
      res.status(201).send(
        renderLeanWizardHtml({
          baseUrl,
          pinned,
          created,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, agent.operatorId),
        }),
      );
    } catch (err) {
      const validationErrors =
        err instanceof SwarmError && Array.isArray((err.details as any)?.errors)
          ? ((err.details as any).errors as string[])
          : undefined;
      const isStageA = Boolean(err instanceof SwarmError && (err.details as any)?.stage_a);
      res.status(isStageA ? 422 : 400).send(
        renderLeanWizardHtml({
          baseUrl,
          pinned,
          errorMessage: err instanceof Error ? err.message : String(err),
          validationErrors,
          formValues,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, agent.operatorId),
        }),
      );
    }
  });

  return router;
}
