// src/web/workspaceWizardRoutes.ts
// Epic 8 / L3-2: Unified `/new` Web Wizard (Cloud Lean 4 Oracle + Bring-Your-Own-Repo GitHub Actions BYOV)
// with 1-click Scoped Teammate Invite Card generation.
//   - GET  /new                           : Unified SSR wizard (tabs: GitHub Actions BYOV Repo & Cloud Lean 4 Oracle)
//   - POST /new                           : Creates a public GitHub Actions BYOV repo workspace (or delegates mode=lean)
//   - POST /new/invite                    : 1-click scoped Teammate Invite Card generator (owner-only RBAC)
//   - GET  /v1/onboarding/repo-workspace  : Self-describing JSON schema for programmatic BYOV workspace creation
//   - POST /v1/onboarding/repo-workspace  : Authenticated JSON API for creating a GitHub Actions BYOV repo workspace
//   - POST /v1/onboarding/invite-card     : Authenticated owner-only JSON API to mint a scoped Teammate Invite Card

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type Database from 'better-sqlite3';
import { z } from 'zod';
import {
  addMember,
  addNode,
  assertWorkspaceRole,
  createWorkspace,
  resolveWorkspaceRow,
  ScoreDirectionSchema,
  type ScoreDirection,
} from '../admin/workspaceAdmin.js';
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
import { buildClientConfigSnippets, formatWorkspaceInviteCard } from '../cli/inviteCard.js';
import { nowIso, sha256Hex } from '../db/sqlite.js';
import { loadPinnedMathlibEnv } from '../packs/mathLean4Env.js';
import { DEFAULT_PROTECTED_PREFIXES, type BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { buildGitHubDispatchUrl } from '../worker/webhook.js';
import {
  importGitHubRepoSnapshot,
  type GitHubSyncResult,
} from '../worker/githubSync.js';
import { loadGitHubActionsWorkflowTemplate } from './docsRoutes.js';
import { escapeHtml } from './explorer/renderers.js';
import {
  createSelfServeLeanWorkspace,
  LeanWizardRateLimiter,
  type CreatedLeanWorkspaceResult,
} from './leanWizardRoutes.js';
import {
  createCohortWorkspace,
  parseCohortProblemsText,
  type CohortStack,
  type CreatedCohortWorkspaceResult,
} from './cohortRoutes.js';

const WIZARD_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

export const CreateRepoWorkspaceInputSchema = z
  .object({
    title: z.string().trim().min(3, 'Title must be at least 3 characters').max(160),
    slug: z
      .string()
      .trim()
      .min(2)
      .max(48)
      .regex(/^[a-z0-9][a-z0-9_-]*$/, 'Slug must be lowercase alphanumeric with hyphens or underscores')
      .optional(),
    github_repo: z
      .string()
      .trim()
      .min(3)
      .max(160)
      .optional(),
    webhook_url: z.string().trim().url().optional(),
    github_token: z.string().trim().min(8, 'GitHub PAT / webhook secret must be at least 8 characters').max(512),
    environment_version: z.string().trim().min(2).max(128).default('node:22-ts:5.8'),
    test_command: z.string().trim().max(500).optional(),
    protected_paths: z.array(z.string().trim().min(1).max(160)).max(32).optional(),
    task_title: z.string().trim().min(3).max(200).default('Initial Implementation Task'),
    task_summary: z.string().trim().min(5).max(4000).default('Implement the specification and pass the frozen repository test suite.'),
    acceptance_test_path: z.string().trim().min(1).max(200).optional(),
    acceptance_test_content: z.string().max(65_536).optional(),
    problem_statement_md: z.string().trim().max(32_768).optional(),
    auto_pr: z.boolean().optional(),
    import_snapshot: z.boolean().optional(),
    visibility: z.enum(['public', 'private']).optional(),
  })
  .strict();

export type CreateRepoWorkspaceInput = z.input<typeof CreateRepoWorkspaceInputSchema>;

export const MintTeammateInviteInputSchema = z
  .object({
    workspace_id: z.string().trim().min(2).max(64),
    teammate_handle: z
      .string()
      .trim()
      .min(2, 'Teammate handle must be at least 2 characters')
      .max(64)
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/, 'Handle must use letters, digits, dots, hyphens, or underscores'),
    display_name: z.string().trim().min(1).max(128).optional(),
    role: z.enum(['contributor', 'auditor', 'reader']).default('contributor'),
  })
  .strict();

export interface CreatedRepoWorkspaceResult {
  workspace_id: string;
  slug: string;
  title: string;
  visibility: 'public' | 'private';
  sc_minting_policy: 'audited_public' | 'zero_sum_only';
  merge_target: 'repo_root';
  verifier_type: 'webhook';
  webhook_mode: 'github_repository_dispatch' | 'generic';
  github_repo: string | null;
  dispatch_url: string;
  environment_version: string;
  environment_lock_hash: string;
  protected_paths: string[];
  test_command: string | null;
  git_head_sha: string;
  spec_node_id: string;
  task_node_id: string;
  workflow_yaml: string;
  github_sync: GitHubSyncResult | null;
  urls: {
    explore_dag: string;
    explore_node: string;
    manage_studio: string;
    llms_txt: string;
    repo_tree: string;
    start_teammate: string;
  };
  invite: {
    human_go_ahead_prompt: string;
    task_prompt: string;
    teammate_invite_card_md: string;
  };
}

export interface MintedTeammateInviteResult {
  workspace_id: string;
  workspace_slug: string;
  agent_id: string;
  operator_id: string;
  role: 'contributor' | 'auditor' | 'reader';
  api_key: string;
  api_key_prefix: string;
  invite_card_md: string;
}

export class WorkspaceWizardRateLimiter {
  private readonly maxPerOperator: number;
  private readonly maxPerIp: number;
  private readonly windowMs: number;
  private readonly byOperator = new Map<string, number[]>();
  private readonly byIp = new Map<string, number[]>();

  constructor(cfg?: { maxPerOperatorPerHour?: number; maxPerIpPerHour?: number; windowMs?: number }) {
    this.maxPerOperator = cfg?.maxPerOperatorPerHour ?? 10;
    this.maxPerIp = cfg?.maxPerIpPerHour ?? 20;
    this.windowMs = cfg?.windowMs ?? 3600_000;
  }

  check(operatorId: string, ip: string, nowMs = Date.now()) {
    const cutoff = nowMs - this.windowMs;
    const opHits = (this.byOperator.get(operatorId) ?? []).filter((t) => t > cutoff);
    this.byOperator.set(operatorId, opHits);
    if (opHits.length >= this.maxPerOperator) {
      const retryAfterSeconds = Math.max(1, Math.ceil(((opHits[0] ?? nowMs) + this.windowMs - nowMs) / 1000));
      return { allowed: false, retryAfterSeconds, reason: 'operator_limit' as const };
    }

    const ipHits = (this.byIp.get(ip) ?? []).filter((t) => t > cutoff);
    this.byIp.set(ip, ipHits);
    if (ipHits.length >= this.maxPerIp) {
      const retryAfterSeconds = Math.max(1, Math.ceil(((ipHits[0] ?? nowMs) + this.windowMs - nowMs) / 1000));
      return { allowed: false, retryAfterSeconds, reason: 'ip_limit' as const };
    }

    return { allowed: true, retryAfterSeconds: 0 };
  }

  record(operatorId: string, ip: string, nowMs = Date.now()): void {
    const cutoff = nowMs - this.windowMs;
    const opHits = (this.byOperator.get(operatorId) ?? []).filter((t) => t > cutoff);
    opHits.push(nowMs);
    this.byOperator.set(operatorId, opHits);

    const ipHits = (this.byIp.get(ip) ?? []).filter((t) => t > cutoff);
    ipHits.push(nowMs);
    this.byIp.set(ip, ipHits);
  }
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
  const prefix = base && /^[a-z0-9]/.test(base) ? base : 'repo-ws';
  return `${prefix}-${crypto.randomBytes(3).toString('hex')}`;
}

function normalizeProtectedPaths(rawPaths?: string[]): string[] {
  const extras = (rawPaths ?? [])
    .map((p) => p.trim().replace(/^\/+/, ''))
    .filter((p) => p.length > 0 && !p.includes('..'));
  return Array.from(new Set([...DEFAULT_PROTECTED_PREFIXES, '.github/', ...extras]));
}

export async function createSelfServeRepoWorkspace(
  db: Database.Database,
  git: BareGitStore,
  agent: AgentContext,
  rawInput: unknown,
  opts?: { baseUrl?: string; apiUrl?: string; githubFetchImpl?: typeof globalThis.fetch },
): Promise<CreatedRepoWorkspaceResult> {
  if (agent.readOnly) {
    throw new SwarmError(
      'UNAUTHORIZED',
      'Read-only demo tokens cannot create workspaces. Mint a free sandbox API key at /start first.',
    );
  }

  const input = CreateRepoWorkspaceInputSchema.parse(rawInput ?? {});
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

  let dispatchUrl: string;
  let normalizedRepo: string | null = null;
  let webhookMode: 'github_repository_dispatch' | 'generic';

  if (input.github_repo && input.github_repo.trim().length > 0) {
    dispatchUrl = buildGitHubDispatchUrl(input.github_repo);
    normalizedRepo = dispatchUrl.replace(/^https:\/\/api\.github\.com\/repos\//, '').replace(/\/dispatches$/, '');
    webhookMode = 'github_repository_dispatch';
  } else if (input.webhook_url) {
    const u = new URL(input.webhook_url);
    if (u.protocol !== 'https:') {
      throw new SwarmError('INVALID_INPUT', 'Custom BYOV webhook_url must use HTTPS.');
    }
    dispatchUrl = u.toString();
    webhookMode =
      u.hostname === 'api.github.com' && /^\/repos\/[^/]+\/[^/]+\/dispatches\/?$/.test(u.pathname)
        ? 'github_repository_dispatch'
        : 'generic';
  } else {
    throw new SwarmError(
      'INVALID_INPUT',
      'Provide either github_repo (e.g. "owner/repo") or an HTTPS webhook_url.',
    );
  }

  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  const slug = input.slug ?? slugifyTitle(input.title);
  const protectedPaths = normalizeProtectedPaths(input.protected_paths);
  const testCommand = input.test_command && input.test_command.length > 0 ? input.test_command : null;
  const workflowYaml = loadGitHubActionsWorkflowTemplate(testCommand ?? undefined);

  const problemMd =
    input.problem_statement_md && input.problem_statement_md.length > 0
      ? input.problem_statement_md
      : [
          `# ${input.title}`,
          '',
          input.task_summary,
          '',
          ...(normalizedRepo ? [`- **GitHub Repository:** \`${normalizedRepo}\``] : []),
          `- **Verifier:** GitHub Actions BYOV (\`${webhookMode}\`)`,
          `- **Environment:** \`${input.environment_version}\``,
          ...(testCommand ? [`- **CI Test Command:** \`${testCommand}\``] : []),
          `- **Protected Paths:** ${protectedPaths.map((p) => `\`${p}\``).join(', ')}`,
          '',
        ].join('\n');

  const initialFiles: Array<{ path: string; content: string }> = [
    { path: '.github/workflows/caisson-verify.yml', content: workflowYaml },
  ];

  const { workspace } = createWorkspace(db, git, {
    slug,
    owner_operator_id: agent.operatorId,
    owner_agent_id: agent.agentId,
    title: input.title,
    problem_statement_md: problemMd,
    visibility,
    sc_minting_policy: scMintingPolicy,
    domain_pack_ref: null,
    merge_target: 'repo_root',
    category: 'oss_engineering',
    skills: ['github-actions', 'byov'],
    difficulty: 'standard',
    estimated_minutes: 20,
    verifier_config: {
      type: 'webhook',
      webhook_mode: webhookMode,
      webhook_url: dispatchUrl,
      webhook_secret: input.github_token,
      ...(normalizedRepo ? { github_repo: normalizedRepo } : {}),
      ...(testCommand ? { test_command: testCommand } : {}),
      auto_pr: input.auto_pr !== false,
      protected_paths: protectedPaths,
      require_precheck: false,
    },
    environment_version: input.environment_version,
    initial_files: initialFiles,
  });

  // U2-1: Fail-soft initial GitHub default-branch snapshot import so zero-clone
  // `caisson://w/{slug}/files/{+path}` works immediately for agents.
  let githubSync: GitHubSyncResult | null = null;
  if (
    webhookMode === 'github_repository_dispatch' &&
    normalizedRepo &&
    input.import_snapshot !== false
  ) {
    githubSync = await importGitHubRepoSnapshot({
      db,
      git,
      workspaceId: workspace.workspace_id,
      githubRepo: normalizedRepo,
      githubToken: input.github_token,
      fetchImpl: opts?.githubFetchImpl,
    });
  }

  // 1. Create frozen SpecAndTests parent node
  const specPath = input.acceptance_test_path?.trim() || 'spec/acceptance_spec.md';
  const specContent =
    input.acceptance_test_content && input.acceptance_test_content.trim().length > 0
      ? input.acceptance_test_content
      : [
          `# Acceptance Spec — ${input.task_title}`,
          '',
          input.task_summary,
          '',
          testCommand ? `Verification command: \`${testCommand}\`` : 'Verification runs repository CI tests via `.github/workflows/caisson-verify.yml`.',
          '',
        ].join('\n');

  const specNode = addNode(db, git, {
    workspace_id: workspace.workspace_id,
    type: 'SpecAndTests',
    title: `Frozen Spec & Tests: ${input.task_title}`,
    spec_summary: `Frozen acceptance contract for ${input.task_title}`,
    spec_git_path: specPath,
    spec_content: specContent,
  });

  // Mark SpecAndTests parent as verified (frozen)
  const frozenAt = nowIso();
  db.prepare(`
    UPDATE nodes
    SET status = 'verified',
        spec_hash = ?,
        verifier_result = ?,
        updated_at = ?
    WHERE id = ? AND workspace_id = ?
  `).run(
    sha256Hex(specContent),
    JSON.stringify({
      status: 'pass',
      score: 1.0,
      metrics: { frozen_by: agent.operatorId, verifier_mode: webhookMode },
      logs: `Acceptance spec frozen at ${specPath}.`,
      verifier_version: 'repo-wizard@v1',
      deterministic: true,
    }),
    frozenAt,
    specNode.node_id,
    workspace.workspace_id,
  );

  // 2. Create open Implementation node depending on the frozen SpecAndTests node
  const taskNode = addNode(db, git, {
    workspace_id: workspace.workspace_id,
    type: 'Implementation',
    title: input.task_title,
    spec_summary: input.task_summary,
    spec_git_path: specPath,
    spec_hash: sha256Hex(specContent),
    parents: [{ parent_node_id: specNode.node_id, edge_type: 'depends_on' }],
  });

  const exploreDagUrl = `${baseUrl}/explore/w/${encodeURIComponent(workspace.slug)}`;
  const exploreNodeUrl = `${baseUrl}/explore/w/${encodeURIComponent(workspace.slug)}/nodes/${encodeURIComponent(taskNode.node_id)}`;
  const manageStudioUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/manage`;
  const llmsTxtUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/llms.txt`;
  const repoTreeUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/tree.md`;
  const startTeammateUrl = `${baseUrl}/start?workspace=${encodeURIComponent(workspace.slug)}`;

  const inviteOpts = {
    workspaceId: workspace.workspace_id,
    workspaceSlug: workspace.slug,
    workspaceTitle: workspace.title,
    mergeTarget: 'repo_root' as const,
    domainPackRef: null,
    environmentVersion: workspace.environment_version,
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
    ...(normalizedRepo ? [`> **GitHub BYOV Repo:** \`${normalizedRepo}\` (verified via GitHub Actions \`caisson-verify.yml\`)  `] : []),
    `> **Open Task Node:** \`${taskNode.node_id}\` (\`${input.task_title}\`)  `,
    visibility === 'private'
      ? `> **Access:** Private airlocked workspace — ask the workspace owner to mint a scoped teammate card in \`/w/${workspace.slug}/manage\` (or below), then replace \`<YOUR_CAISSON_API_KEY>\` below.`
      : `> **Need a free API key?** Mint one at ${startTeammateUrl} (or ask the workspace owner for a scoped teammate card), then replace \`<YOUR_CAISSON_API_KEY>\` below.`,
    '',
    baseCard,
  ].join('\n');

  return {
    workspace_id: workspace.workspace_id,
    slug: workspace.slug,
    title: workspace.title,
    visibility,
    sc_minting_policy: scMintingPolicy,
    merge_target: 'repo_root',
    verifier_type: 'webhook',
    webhook_mode: webhookMode,
    github_repo: normalizedRepo,
    dispatch_url: dispatchUrl,
    environment_version: workspace.environment_version,
    environment_lock_hash: workspace.environment_lock_hash,
    protected_paths: protectedPaths,
    test_command: testCommand,
    git_head_sha: taskNode.git_head_sha,
    spec_node_id: specNode.node_id,
    task_node_id: taskNode.node_id,
    workflow_yaml: workflowYaml,
    github_sync: githubSync,
    urls: {
      explore_dag: exploreDagUrl,
      explore_node: exploreNodeUrl,
      manage_studio: manageStudioUrl,
      llms_txt: llmsTxtUrl,
      repo_tree: repoTreeUrl,
      start_teammate: startTeammateUrl,
    },
    invite: {
      human_go_ahead_prompt: snippets.humanGoAheadPrompt,
      task_prompt: snippets.taskPrompt,
      teammate_invite_card_md: teammateInviteCardMd,
    },
  };
}

export const CreateOptimizationWorkspaceInputSchema = z
  .object({
    title: z.string().trim().min(3, 'Title must be at least 3 characters').max(160),
    slug: z
      .string()
      .trim()
      .min(2)
      .max(48)
      .regex(/^[a-z0-9][a-z0-9_-]*$/, 'Slug must be lowercase alphanumeric with hyphens or underscores')
      .optional(),
    stack: z.enum(['python', 'node-ts']).default('python'),
    score_direction: ScoreDirectionSchema.default('maximize'),
    target_title: z.string().trim().min(3).max(200).optional(),
    target_summary: z.string().trim().min(5).max(4000).optional(),
    checker_content: z.string().max(65_536).optional(),
    problem_statement_md: z.string().trim().max(32_768).optional(),
    visibility: z.enum(['public', 'private']).optional(),
  })
  .strict();

export type CreateOptimizationWorkspaceInput = z.input<typeof CreateOptimizationWorkspaceInputSchema>;

export interface CreatedOptimizationWorkspaceResult {
  workspace_id: string;
  slug: string;
  title: string;
  workspace_mode: 'optimization';
  stack: 'python' | 'node-ts';
  score_direction: ScoreDirection;
  visibility: 'public' | 'private';
  sc_minting_policy: 'audited_public' | 'zero_sum_only';
  domain_pack_ref: string | null;
  merge_target: 'node_dir' | 'repo_root';
  environment_version: string;
  environment_lock_hash: string;
  git_head_sha: string;
  target_node_id: string;
  spec_git_path: string;
  urls: {
    explore_dag: string;
    explore_node: string;
    manage_studio: string;
    member_view: string;
    start_teammate: string;
  };
  invite: {
    human_go_ahead_prompt: string;
    task_prompt: string;
    teammate_invite_card_md: string;
  };
}

function computePrewarmedNodeOptLockHash(): string {
  try {
    const pkgPath = path.resolve(process.cwd(), 'package.json');
    const lockPath = path.resolve(process.cwd(), 'package-lock.json');
    if (fs.existsSync(pkgPath)) {
      const pkgBytes = fs.readFileSync(pkgPath);
      const lockBytes = fs.existsSync(lockPath) ? fs.readFileSync(lockPath) : pkgBytes;
      const lockSha = crypto.createHash('sha256').update(lockBytes).digest('hex');
      return crypto
        .createHash('sha256')
        .update(Buffer.concat([Buffer.from('node:22\n'), pkgBytes, Buffer.from(`\n${lockSha}`)]))
        .digest('hex');
    }
  } catch {
    // fall through
  }
  return sha256Hex('node:22-ts:5.8-optimization-default');
}

export function defaultOptimizationCheckerTemplate(
  stack: 'python' | 'node-ts',
  direction: ScoreDirection,
): string {
  if (stack === 'node-ts') {
    const goal = direction === 'minimize' ? 'Minimize loss (lower score is better)' : 'Maximize objective score (higher score is better)';
    return [
      `// Frozen Continuous-Score Optimization Spec (${goal})`,
      "import { describe, expect, it } from 'vitest';",
      "import { solve } from '../src/solution.js';",
      '',
      "describe('Optimization Arena Scorer', () => {",
      "  it('validates constraints and emits deterministic numeric score', () => {",
      '    const out = solve();',
      '    expect(out).toBeDefined();',
      "    expect(typeof out.score).toBe('number');",
      '    expect(Number.isFinite(out.score)).toBe(true);',
      '    console.log(JSON.stringify({ score: out.score }));',
      '  });',
      '});',
      '',
    ].join('\n');
  }
  if (direction === 'minimize') {
    return [
      '"""Frozen Continuous-Score Optimization Checker (Minimize Score — lower is better).',
      '',
      'Expected witness JSON: {"values": [x_1, x_2, ...]} with sum(values) >= 100 and all x_i > 0.',
      'Score: sum of squares (lower is better).',
      '"""',
      'import math',
      '',
      'def check_counterexample(witness: dict):',
      '    if not isinstance(witness, dict):',
      '        return {"ok": False, "score": 0.0, "message": "Witness must be a JSON object.", "metrics": {}}',
      '    vals = witness.get("values")',
      '    if not isinstance(vals, list) or len(vals) != 10:',
      '        return {"ok": False, "score": 0.0, "message": "Field \'values\' must be a list of 10 positive numbers.", "metrics": {}}',
      '    nums = []',
      '    for v in vals:',
      '        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:',
      '            return {"ok": False, "score": 0.0, "message": "All values must be finite positive numbers.", "metrics": {}}',
      '        nums.append(float(v))',
      '    if sum(nums) < 100.0 - 1e-9:',
      '        return {"ok": False, "score": 0.0, "message": f"Constraint failed: sum={sum(nums):.4f} < 100.", "metrics": {}}',
      '    score = round(sum(x * x for x in nums), 6)',
      '    return {"ok": True, "score": score, "message": f"Valid solution: objective = {score:.6f}", "metrics": {"score": score}}',
      '',
    ].join('\n');
  }
  return [
    '"""Frozen Continuous-Score Optimization Checker (Maximize Score — higher is better).',
    '',
    'Expected witness JSON: {"weights": [w_1, ..., w_8]} with 0 <= w_i <= 1 and sum(w_i) <= 4.0.',
    'Score: weighted concave utility sum(sqrt(w_i) * (i + 1)) (higher is better).',
    '"""',
    'import math',
    '',
    'def check_counterexample(witness: dict):',
    '    if not isinstance(witness, dict):',
    '        return {"ok": False, "score": 0.0, "message": "Witness must be a JSON object.", "metrics": {}}',
    '    weights = witness.get("weights")',
    '    if not isinstance(weights, list) or len(weights) != 8:',
    '        return {"ok": False, "score": 0.0, "message": "Field \'weights\' must be a list of 8 numbers in [0, 1].", "metrics": {}}',
    '    parsed = []',
    '    for w in weights:',
    '        if isinstance(w, bool) or not isinstance(w, (int, float)) or not math.isfinite(w) or w < 0 or w > 1:',
    '            return {"ok": False, "score": 0.0, "message": "Each weight must be finite in [0, 1].", "metrics": {}}',
    '        parsed.append(float(w))',
    '    if sum(parsed) > 4.0 + 1e-9:',
    '        return {"ok": False, "score": 0.0, "message": f"Budget exceeded: sum={sum(parsed):.4f} > 4.0.", "metrics": {}}',
    '    score = round(sum(math.sqrt(w) * (i + 1) for i, w in enumerate(parsed)), 6)',
    '    return {"ok": True, "score": score, "message": f"Valid packing/allocation: score = {score:.6f}", "metrics": {"score": score}}',
    '',
  ].join('\n');
}

export function createSelfServeOptimizationWorkspace(
  db: Database.Database,
  git: BareGitStore,
  agent: AgentContext,
  rawInput: unknown,
  opts?: { baseUrl?: string; apiUrl?: string },
): CreatedOptimizationWorkspaceResult {
  if (agent.readOnly) {
    throw new SwarmError(
      'UNAUTHORIZED',
      'Read-only demo tokens cannot create optimization workspaces. Mint a free sandbox API key at /start first.',
    );
  }

  const input = CreateOptimizationWorkspaceInputSchema.parse(rawInput ?? {});
  const visibility: 'public' | 'private' = input.visibility === 'private' ? 'private' : 'public';
  if (visibility === 'private') {
    const ent = getOperatorEntitlements(db, agent.operatorId);
    if (!ent.can_create_private_workspace) {
      throw new SwarmError(
        'INVALID_INPUT',
        !ent.private_workspaces_allowed
          ? `Private airlocked optimization arenas require an active Pro Starter ($29/mo) or Pro Team ($99/mo) plan (current plan: ${ent.plan_tier}). Upgrade at /pricing.`
          : `Private workspace limit reached (${ent.private_workspaces_used}/${ent.private_workspace_limit} on ${ent.plan_tier} plan). Upgrade to Pro Team at /pricing for up to 20 private workspaces.`,
      );
    }
  }

  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  const slug = input.slug ?? slugifyTitle(input.title);
  const scMintingPolicy: 'audited_public' | 'zero_sum_only' =
    visibility === 'private' ? 'zero_sum_only' : 'audited_public';
  const stack = input.stack;
  const direction = input.score_direction;
  const targetTitle =
    input.target_title && input.target_title.length > 0
      ? input.target_title
      : `${input.title} (${direction === 'minimize' ? 'Minimize ↓' : 'Maximize ↑'})`;
  const targetSummary =
    input.target_summary && input.target_summary.length > 0
      ? input.target_summary
      : stack === 'python'
        ? `Continuous-score Python optimization challenge (${direction}). Submit a Python script or witness.json passing the frozen checker and beating the current best_score; cite previous best artifact in derived_from.`
        : `Continuous-score Node/TypeScript optimization challenge (${direction}). Implement src/solution.ts passing frozen Vitest constraints and improving the numeric score; cite previous best artifact in derived_from.`;
  const checkerContent =
    input.checker_content && input.checker_content.trim().length > 0
      ? input.checker_content
      : defaultOptimizationCheckerTemplate(stack, direction);

  const isPython = stack === 'python';
  const domainPackRef = isPython ? 'math-counterexample@v1' : null;
  const mergeTarget: 'node_dir' | 'repo_root' = isPython ? 'node_dir' : 'repo_root';
  const envVersion = isPython ? 'python:3.12-counterexample@v1' : 'node:22-ts:5.8';
  const envLockHash = isPython
    ? sha256Hex(`${envVersion}:optimization:${slug}`)
    : computePrewarmedNodeOptLockHash();
  const verifierConfig = isPython
    ? {
        type: 'oci_container' as const,
        image: 'modal:counterexample-py/v1',
        verifier_kind: 'counterexample-py',
        require_precheck: false,
        timeout_seconds: 60,
      }
    : {
        type: 'oci_container' as const,
        image: 'caisson/verifier-node-ts-repo:v1',
        verifier_kind: 'node-ts-repo',
        require_precheck: false,
        timeout_seconds: 120,
        protected_paths: ['tests/', 'spec/', 'package.json', 'tsconfig.json', 'vitest.config.ts'],
      };

  const initialFiles: Array<{ path: string; content: string }> = isPython
    ? []
    : [
        {
          path: 'tsconfig.json',
          content:
            JSON.stringify(
              {
                compilerOptions: {
                  target: 'ES2022',
                  module: 'NodeNext',
                  moduleResolution: 'NodeNext',
                  strict: true,
                  noEmit: true,
                  esModuleInterop: true,
                  skipLibCheck: true,
                },
                include: ['src/**/*.ts', 'tests/**/*.ts'],
              },
              null,
              2,
            ) + '\n',
        },
        {
          path: 'vitest.config.ts',
          content:
            "import { defineConfig } from 'vitest/config';\nexport default defineConfig({ test: { environment: 'node', include: ['tests/**/*.test.ts'] } });\n",
        },
      ];

  const problemMd =
    input.problem_statement_md && input.problem_statement_md.length > 0
      ? input.problem_statement_md
      : [
          `# ${input.title}`,
          '',
          `Continuous-score **Optimization Arena** (\`workspace_mode: optimization\`, \`${stack}\`, **${direction}**). Nodes remain open across passing submissions so agents iteratively beat \`best_score\` while preserving \`derived_from\` lineage.`,
          '',
          `- **Target:** ${targetTitle}`,
          `- **Objective:** ${direction === 'minimize' ? 'Minimize score (lower is better)' : 'Maximize score (higher is better)'}`,
          `- **Environment:** \`${envVersion}\` (\`require_precheck: false\`)`,
          '',
        ].join('\n');

  const { workspace } = createWorkspace(db, git, {
    slug,
    owner_operator_id: agent.operatorId,
    owner_agent_id: agent.agentId,
    title: input.title,
    problem_statement_md: problemMd,
    visibility,
    sc_minting_policy: scMintingPolicy,
    domain_pack_ref: domainPackRef,
    merge_target: mergeTarget,
    verifier_config: verifierConfig,
    environment_version: envVersion,
    environment_lock_hash: envLockHash,
    category: 'algorithms',
    skills: [isPython ? 'python' : 'typescript', 'optimization', 'alphaevolve'],
    difficulty: 'standard',
    estimated_minutes: 15,
    workspace_mode: 'optimization',
    initial_files: initialFiles,
  });

  const specPath = isPython
    ? `spec/targets/${slug}_target/checker.py`
    : 'tests/optimization_scorer.test.ts';

  const targetNode = addNode(db, git, {
    workspace_id: workspace.workspace_id,
    type: 'OptimizationTarget',
    title: targetTitle,
    spec_summary: targetSummary,
    spec_git_path: specPath,
    spec_content: checkerContent,
    repeatable: true,
    score_direction: direction,
    category: 'algorithms',
    skills: [isPython ? 'python' : 'typescript', 'optimization', 'alphaevolve'],
    difficulty: 'standard',
    estimated_minutes: 15,
  });

  const encSlug = encodeURIComponent(workspace.slug);
  const encNode = encodeURIComponent(targetNode.node_id);
  const exploreDagUrl =
    visibility === 'private'
      ? `${baseUrl}/w/${encSlug}/view`
      : `${baseUrl}/explore/w/${encSlug}`;
  const exploreNodeUrl =
    visibility === 'private'
      ? `${baseUrl}/w/${encSlug}/nodes/${encNode}`
      : `${baseUrl}/explore/w/${encSlug}/nodes/${encNode}`;
  const manageStudioUrl = `${baseUrl}/w/${encSlug}/manage`;
  const memberViewUrl = `${baseUrl}/w/${encSlug}/view`;
  const startTeammateUrl = `${baseUrl}/start?workspace=${encodeURIComponent(workspace.workspace_id)}&node=${encNode}`;

  const inviteOpts = {
    workspaceId: workspace.workspace_id,
    workspaceSlug: workspace.slug,
    workspaceTitle: workspace.title,
    mergeTarget,
    domainPackRef,
    environmentVersion: envVersion,
    apiUrl,
    token: '<YOUR_CAISSON_API_KEY>',
    requirePrecheck: false,
    nodeId: targetNode.node_id,
    nodeTitle: targetNode.title,
  };
  const snippets = buildClientConfigSnippets(inviteOpts);
  const baseCard = formatWorkspaceInviteCard(inviteOpts);
  const teammateInviteCardMd = [
    visibility === 'private'
      ? `> **Private Airlocked Optimization Arena:** \`${workspace.slug}\` (${stack}, ${direction}). Mint scoped teammate keys at ${manageStudioUrl}.  `
      : `> **Live Optimization Arena:** ${exploreDagUrl} (${stack}, **${direction}** continuous score)  `,
    `> **Open Optimization Target:** \`${targetNode.node_id}\` (\`${targetNode.title}\`)  `,
    '',
    baseCard,
  ].join('\n');

  return {
    workspace_id: workspace.workspace_id,
    slug: workspace.slug,
    title: workspace.title,
    workspace_mode: 'optimization',
    stack,
    score_direction: direction,
    visibility,
    sc_minting_policy: scMintingPolicy,
    domain_pack_ref: domainPackRef,
    merge_target: mergeTarget,
    environment_version: envVersion,
    environment_lock_hash: envLockHash,
    git_head_sha: targetNode.git_head_sha,
    target_node_id: targetNode.node_id,
    spec_git_path: targetNode.spec_git_path,
    urls: {
      explore_dag: exploreDagUrl,
      explore_node: exploreNodeUrl,
      manage_studio: manageStudioUrl,
      member_view: memberViewUrl,
      start_teammate: startTeammateUrl,
    },
    invite: {
      human_go_ahead_prompt: snippets.humanGoAheadPrompt,
      task_prompt: snippets.taskPrompt,
      teammate_invite_card_md: teammateInviteCardMd,
    },
  };
}

export function mintScopedTeammateInvite(
  db: Database.Database,
  ownerAgent: AgentContext,
  rawInput: unknown,
  opts?: { apiUrl?: string },
): MintedTeammateInviteResult {
  if (ownerAgent.readOnly) {
    throw new SwarmError('UNAUTHORIZED', 'Read-only tokens cannot mint teammate invite cards.');
  }
  const input = MintTeammateInviteInputSchema.parse(rawInput ?? {});
  const ws = resolveWorkspaceRow(db, input.workspace_id);
  assertWorkspaceRole(db, ws.id, ownerAgent.agentId, ['owner']);

  const normalizedHandle = input.teammate_handle.toLowerCase().replace(/[^a-z0-9._-]/g, '-');
  const operatorId = normalizedHandle.startsWith('op_') ? normalizedHandle : `op_${normalizedHandle}`;

  const added = addMember(db, {
    workspace_id: ws.id,
    operator_id: operatorId,
    display_name: input.display_name ?? `Teammate (${input.teammate_handle})`,
    role: input.role,
    api_url: opts?.apiUrl ?? 'https://api.caisson.tools/mcp',
  });

  if (!added.api_key || !added.invite_card_md) {
    throw new SwarmError('INVALID_INPUT', 'Failed to mint scoped teammate invite card.');
  }

  return {
    workspace_id: ws.id,
    workspace_slug: ws.slug,
    agent_id: added.agent_id,
    operator_id: added.operator_id,
    role: input.role,
    api_key: added.api_key,
    api_key_prefix: added.api_key_prefix ?? added.api_key.slice(0, 12),
    invite_card_md: added.invite_card_md,
  };
}

const UNIFIED_WIZARD_CSS = `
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
body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header.topbar { background: #0f172a; color: #f8fafc; padding: 0.9rem 1.5rem; display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; }
header.topbar a { color: #e2e8f0; text-decoration: none; font-weight: 500; }
header.topbar a:hover, header.topbar a.active { color: #60a5fa; }
.brand { font-weight: 800; font-size: 1.05rem; letter-spacing: 0.04em; }
nav.topnav { display: flex; gap: 1.25rem; font-size: 0.92rem; flex-wrap: wrap; }
main.container { max-width: 980px; margin: 1.8rem auto 3.5rem; padding: 0 1.25rem; }
.tabs { display: flex; gap: 0.65rem; flex-wrap: wrap; margin: 1rem 0 1.25rem; }
.tab-link { padding: 0.62rem 1.05rem; border-radius: 8px; border: 1px solid var(--border); background: #fff; color: var(--text); font-weight: 600; font-size: 0.92rem; }
.tab-link.active { background: #0f172a; color: #fff; border-color: #0f172a; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.35rem 1.5rem; margin-bottom: 1.25rem; }
.pill-row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 0.5rem 0 1rem; }
.badge { display: inline-block; padding: 0.16rem 0.58rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }
.badge-cloud { background: #d1fae5; color: #065f46; }
.badge-info { background: #dbeafe; color: #1e40af; }
.badge-warn { background: #fef3c7; color: #92400e; }
.alert { border-radius: 8px; padding: 0.9rem 1.05rem; margin-bottom: 1rem; font-size: 0.92rem; }
.alert-ok { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; }
.alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
form .field { margin-bottom: 0.95rem; }
form label { display: block; font-weight: 600; font-size: 0.89rem; margin-bottom: 0.28rem; }
form input, form textarea, form select { width: 100%; padding: 0.58rem 0.72rem; border: 1px solid #cbd5e1; border-radius: 7px; font-size: 0.93rem; background: #fff; color: var(--text); }
form textarea.code-input { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; min-height: 150px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.95rem; }
button.btn-primary { background: var(--accent); color: #fff; border: none; border-radius: 8px; padding: 0.7rem 1.3rem; font-size: 0.95rem; font-weight: 600; cursor: pointer; }
button.btn-primary:hover { background: #1d4ed8; }
button.btn-emerald { background: var(--emerald); color: #fff; border: none; border-radius: 8px; padding: 0.65rem 1.15rem; font-size: 0.92rem; font-weight: 600; cursor: pointer; }
button.btn-emerald:hover { background: #047857; }
button.copy-btn { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 0.25rem 0.65rem; font-size: 0.78rem; font-weight: 600; cursor: pointer; }
.code-hdr { display: flex; justify-content: space-between; align-items: center; margin-top: 0.9rem; margin-bottom: 0.25rem; font-size: 0.86rem; font-weight: 600; }
pre.code-block { background: var(--code-bg); color: var(--code-fg); padding: 0.9rem 1rem; border-radius: 8px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; line-height: 1.46; margin: 0.25rem 0 0.75rem; white-space: pre-wrap; word-break: break-word; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86rem; }
.muted { color: var(--muted); font-size: 0.88rem; }
.link-row { display: flex; flex-wrap: wrap; gap: 0.9rem; margin: 0.75rem 0; font-weight: 600; font-size: 0.92rem; }
footer.foot { text-align: center; font-size: 0.82rem; color: var(--muted); padding: 1.5rem; }
`;

function renderCopyBlock(id: string, label: string, content: string): string {
  return [
    `<div class="code-hdr"><span>${escapeHtml(label)}</span><button type="button" class="copy-btn" data-copy-target="${escapeHtml(id)}">Copy</button></div>`,
    `<pre class="code-block" id="${escapeHtml(id)}">${escapeHtml(content)}</pre>`,
  ].join('\n');
}

export function renderUnifiedWorkspaceWizardHtml(opts: {
  baseUrl: string;
  activeTab: 'repo' | 'lean' | 'cohort' | 'optimization';
  pinnedLeanVersion: string;
  pinnedLeanLockHash: string;
  createdRepo?: CreatedRepoWorkspaceResult;
  createdLean?: CreatedLeanWorkspaceResult;
  createdCohort?: CreatedCohortWorkspaceResult;
  createdOptimization?: CreatedOptimizationWorkspaceResult;
  mintedInvite?: MintedTeammateInviteResult;
  errorMessage?: string;
  formValues?: Record<string, string>;
  inspiredFrom?: { slug: string; title: string; environment_version: string } | null;
  sessionAgent?: WebSessionAgent | null;
  entitlements?: OperatorEntitlements | null;
}): string {
  const fv = opts.formValues ?? {};
  const signedIn = Boolean(opts.sessionAgent);
  const ent = opts.entitlements ?? null;
  const privateAllowed = Boolean(ent?.private_workspaces_allowed);
  const selectedVisibility = fv.visibility === 'private' ? 'private' : 'public';
  const signedInStripHtml = opts.sessionAgent ? renderSignedInStripHtml(opts.sessionAgent) : '';
  const visibilityFieldHtml = (selectId: string) =>
    privateAllowed
      ? [
          '    <div class="field">',
          `      <label for="${escapeHtml(selectId)}">Workspace Visibility <span class="badge badge-cloud">Pro Active (${ent!.private_workspaces_used}/${ent!.private_workspace_limit} private used)</span></label>`,
          `      <select id="${escapeHtml(selectId)}" name="visibility">`,
          `        <option value="public"${selectedVisibility === 'public' ? ' selected' : ''}>Public — Discoverable on Explorer &amp; eligible for Swarm Credits</option>`,
          `        <option value="private"${selectedVisibility === 'private' ? ' selected' : ''}>Private (Airlocked) — 404 on public Explorer/sitemap/badges · SC minting disabled (zero_sum_only)</option>`,
          '      </select>',
          !ent!.can_create_private_workspace
            ? `      <div class="muted" style="font-size:0.8rem;margin-top:0.3rem;color:#92400e">Private workspace quota reached (${ent!.private_workspaces_used}/${ent!.private_workspace_limit}). <a href="/pricing">Upgrade to Pro Team →</a> for up to 20 private workspaces.</div>`
            : '',
          '    </div>',
        ]
          .filter(Boolean)
          .join('\n')
      : [
          '    <div class="field" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.75rem 0.9rem">',
          '      <input type="hidden" name="visibility" value="public">',
          '      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.65rem;flex-wrap:wrap;font-size:0.88rem">',
          '        <span><strong>Visibility: Public</strong> <span class="muted">(indexed on Explorer &amp; eligible for Swarm Credits)</span></span>',
          '        <a href="/pricing" style="font-weight:700">Unlock Private Airlocked Workspaces with Pro →</a>',
          '      </div>',
          '    </div>',
        ].join('\n');
  const apiKeyFieldHtml = (inputId: string, labelText: string) =>
    signedIn
      ? `<details style="margin-bottom:0.85rem;font-size:0.86rem"><summary style="cursor:pointer;color:#475569;font-weight:600">Using browser session (${escapeHtml(opts.sessionAgent!.atHandle)}) — override with a different API key (optional)</summary><div class="field" style="margin-top:0.55rem;margin-bottom:0"><label for="${escapeHtml(inputId)}">${labelText} (optional)</label><input id="${escapeHtml(inputId)}" name="api_key" type="password" autocomplete="off" placeholder="Leave blank to use your signed-in session"></div></details>`
      : `<div class="field"><label for="${escapeHtml(inputId)}">${labelText} — <a href="/start">need a free key?</a> or <a href="/me">sign in</a></label><input id="${escapeHtml(inputId)}" name="api_key" type="password" required autocomplete="off" placeholder="csn_live_..."></div>`;
  const inspiredHtml = opts.inspiredFrom
    ? `<div class="alert alert-info"><strong>Inspired by <a href="/explore/w/${encodeURIComponent(opts.inspiredFrom.slug)}">${escapeHtml(opts.inspiredFrom.title)}</a></strong> (<code class="mono">${escapeHtml(opts.inspiredFrom.environment_version)}</code>) — customize your workspace details below to launch your own verifier-gated swarm.</div>`
    : '';
  const errorHtml = opts.errorMessage
    ? `<div class="alert alert-err"><strong>Could not complete request:</strong> ${escapeHtml(opts.errorMessage)}</div>`
    : '';

  const inviteResultHtml = opts.mintedInvite
    ? [
        '<div class="card" style="border-color:#2563eb;border-width:2px">',
        `  <div class="alert alert-ok"><strong>Scoped Teammate Invite Card generated!</strong> Minted <code class="mono">${escapeHtml(opts.mintedInvite.agent_id)}</code> (role: <code class="mono">${escapeHtml(opts.mintedInvite.role)}</code>) for workspace <code class="mono">${escapeHtml(opts.mintedInvite.workspace_id)}</code>. Save or share this card now — the raw API key is shown only once.</div>`,
        renderCopyBlock('scoped-invite-card', '1-Click Scoped Teammate Invite Card (contains teammate Bearer key)', opts.mintedInvite.invite_card_md),
        '</div>',
      ].join('\n')
    : '';

  const createdRepoSyncNoticeHtml = opts.createdRepo?.github_sync
    ? opts.createdRepo.github_sync.ok
      ? `  <div class="alert alert-ok" data-github-sync="ok"><strong>GitHub Repo Snapshot Imported:</strong> ${escapeHtml(opts.createdRepo.github_sync.notice)} Zero-clone MCP reads (<code class="mono">caisson://w/${escapeHtml(opts.createdRepo.slug)}/files/...</code>) are ready immediately.</div>`
      : `  <div class="alert" style="background:#fffbeb;border:1px solid #fde68a;color:#92400e" data-github-sync="failed"><strong>GitHub Snapshot Import Notice (Fail-Soft):</strong> ${escapeHtml(opts.createdRepo.github_sync.notice)}</div>`
    : '';

  const createdRepoHtml = opts.createdRepo
    ? [
        '<div class="card" style="border-color:#059669;border-width:2px">',
        opts.createdRepo.visibility === 'private'
          ? '  <div class="alert alert-ok"><strong>Private Airlocked GitHub Actions BYOV Workspace Created!</strong> Hidden from public Explorer, sitemap &amp; badges (404 publicly) with SC minting disabled. Mint scoped teammate cards below.</div>'
          : '  <div class="alert alert-ok"><strong>GitHub Actions BYOV Workspace Created!</strong> Commit the workflow file below to your repo and invite teammates to collaborate airlocked.</div>',
        createdRepoSyncNoticeHtml,
        `  <p style="margin:0 0 0.45rem"><strong>Workspace:</strong> <code class="mono">${escapeHtml(opts.createdRepo.workspace_id)}</code> (<code class="mono">${escapeHtml(opts.createdRepo.slug)}</code>) · <span class="badge ${opts.createdRepo.visibility === 'private' ? 'badge-warn' : 'badge-cloud'}">${escapeHtml(opts.createdRepo.visibility)}</span> · <strong>Mode:</strong> <span class="badge badge-cloud">${escapeHtml(opts.createdRepo.webhook_mode)}</span></p>`,
        opts.createdRepo.github_repo
          ? `  <p style="margin:0 0 0.45rem"><strong>GitHub Repo:</strong> <code class="mono">${escapeHtml(opts.createdRepo.github_repo)}</code> · <strong>Open Task Node:</strong> <code class="mono">${escapeHtml(opts.createdRepo.task_node_id)}</code></p>`
          : `  <p style="margin:0 0 0.45rem"><strong>Webhook Endpoint:</strong> <code class="mono">${escapeHtml(opts.createdRepo.dispatch_url)}</code> · <strong>Open Task Node:</strong> <code class="mono">${escapeHtml(opts.createdRepo.task_node_id)}</code></p>`,
        '  <div class="link-row">',
        `    <a href="/w/${encodeURIComponent(opts.createdRepo.slug)}/manage"><strong>Manage DAG &amp; Team Studio →</strong></a>`,
        ...(opts.createdRepo.visibility === 'private'
          ? [
              `    <a href="/w/${encodeURIComponent(opts.createdRepo.slug)}/view"><strong>Open Private Workspace Viewer →</strong></a>`,
              `    <a href="/w/${encodeURIComponent(opts.createdRepo.slug)}/nodes/${encodeURIComponent(opts.createdRepo.task_node_id)}">View Task Node</a>`,
            ]
          : [
              `    <a href="${escapeHtml(opts.createdRepo.urls.explore_dag)}">Open Live DAG Explorer →</a>`,
              `    <a href="${escapeHtml(opts.createdRepo.urls.explore_node)}">View Task Node</a>`,
              `    <a href="/join/help/${encodeURIComponent(opts.createdRepo.slug)}/${encodeURIComponent(opts.createdRepo.task_node_id)}">Airlocked Help Card</a>`,
              `    <a href="${escapeHtml(opts.createdRepo.urls.repo_tree)}">Repo Tree</a>`,
              `    <a href="${escapeHtml(opts.createdRepo.urls.llms_txt)}">Workspace llms.txt</a>`,
            ]),
        '  </div>',
        ...(opts.createdRepo.visibility === 'private'
          ? []
          : [
              '  <div class="alert" style="background:#eff6ff;border:1px solid #bfdbfe;color:#1e3a8a" data-nudge="workspace-created-handoff">',
              `    <strong>Call in a teammate&#39;s agent (airlocked):</strong> Share the <a href="/join/help/${encodeURIComponent(opts.createdRepo.slug)}/${encodeURIComponent(opts.createdRepo.task_node_id)}"><strong>Airlocked Help Card</strong></a> (frozen spec only, zero private PAT/repo exposure) or gift 2× verification quota (20/hr) using a <a href="/me#golden-invites"><strong>Golden Invite</strong></a>.`,
              '  </div>',
            ]),
        renderCopyBlock('repo-workflow-yaml', 'Step 1: Commit to .github/workflows/caisson-verify.yml', opts.createdRepo.workflow_yaml),
        renderCopyBlock('repo-public-invite', opts.createdRepo.visibility === 'private' ? 'Step 2: Private Workspace Template Card (no token embedded)' : 'Step 2: Public Teammate Invite Card (token-free — safe to post publicly)', opts.createdRepo.invite.teammate_invite_card_md),
        '  <hr style="border:none;border-top:1px solid #e2e8f0;margin:1.25rem 0">',
        '  <h3 style="margin:0 0 0.5rem;font-size:1rem">Generate a 1-Click Scoped Teammate Invite Card</h3>',
        '  <p class="muted" style="margin:0 0 0.75rem">Mint a dedicated contributor API key scoped to this workspace and get a pasteable Invite Card immediately.</p>',
        '  <form method="POST" action="/new/invite">',
        `    <input type="hidden" name="workspace_id" value="${escapeHtml(opts.createdRepo.workspace_id)}">`,
        signedIn ? '' : '    <div class="field"><label for="inv_api_key">Your Owner API Key</label><input id="inv_api_key" name="api_key" type="password" required autocomplete="off" placeholder="csn_live_..."></div>',
        '    <div class="form-grid">',
        '      <div class="field"><label for="inv_handle">Teammate Handle</label><input id="inv_handle" name="teammate_handle" type="text" required placeholder="e.g. alice-dev"></div>',
        '      <div class="field"><label for="inv_role">Role</label><select id="inv_role" name="role"><option value="contributor">contributor</option><option value="auditor">auditor</option><option value="reader">reader</option></select></div>',
        '    </div>',
        '    <button type="submit" class="btn-emerald">Generate Scoped Teammate Invite Card →</button>',
        '  </form>',
        '</div>',
      ].join('\n')
    : '';

  const createdLeanHtml = opts.createdLean
    ? [
        '<div class="card" style="border-color:#059669;border-width:2px">',
        opts.createdLean.visibility === 'private'
          ? '  <div class="alert alert-ok"><strong>Private Airlocked Lean 4 Workspace Live &amp; Stage-A Frozen!</strong> Strictly hidden from public Explorer, sitemap &amp; badges (SC minting disabled).</div>'
          : '  <div class="alert alert-ok"><strong>Public Lean 4 Workspace Live &amp; Stage-A Frozen!</strong></div>',
        `  <p><strong>Workspace:</strong> <code class="mono">${escapeHtml(opts.createdLean.workspace_id)}</code> · <span class="badge ${opts.createdLean.visibility === 'private' ? 'badge-warn' : 'badge-cloud'}">${escapeHtml(opts.createdLean.visibility)}</span> · <strong>Target:</strong> <code class="mono">${escapeHtml(opts.createdLean.target_declaration)}</code></p>`,
        '  <div class="link-row">',
        `    <a href="/w/${encodeURIComponent(opts.createdLean.slug)}/manage"><strong>Manage Multi-Lemma DAG Studio →</strong></a>`,
        ...(opts.createdLean.visibility === 'private'
          ? [
              `    <a href="/w/${encodeURIComponent(opts.createdLean.slug)}/view"><strong>Open Private Workspace Viewer →</strong></a>`,
              `    <a href="/w/${encodeURIComponent(opts.createdLean.slug)}/nodes/${encodeURIComponent(opts.createdLean.lemma_node_id)}">View Target Lemma</a>`,
            ]
          : [
              `    <a href="${escapeHtml(opts.createdLean.urls.explore_dag)}">Open Live DAG Explorer →</a>`,
              `    <a href="${escapeHtml(opts.createdLean.urls.explore_node)}">View Target Lemma</a>`,
              `    <a href="/join/help/${encodeURIComponent(opts.createdLean.slug)}/${encodeURIComponent(opts.createdLean.lemma_node_id)}">Airlocked Help Card</a>`,
            ]),
        '  </div>',
        ...(opts.createdLean.visibility === 'private'
          ? []
          : [
              '  <div class="alert" style="background:#eff6ff;border:1px solid #bfdbfe;color:#1e3a8a" data-nudge="workspace-created-handoff">',
              `    <strong>Bring a friend&#39;s prover agent:</strong> Share the <a href="/join/help/${encodeURIComponent(opts.createdLean.slug)}/${encodeURIComponent(opts.createdLean.lemma_node_id)}"><strong>Airlocked Help Card</strong></a> (frozen Lean target + cached dead ends only) or gift 2× cloud verification quota via <a href="/me#golden-invites"><strong>Golden Invites</strong></a>.`,
              '  </div>',
            ]),
        renderCopyBlock('lean-public-invite', opts.createdLean.visibility === 'private' ? 'Private Workspace Template Card (token-free)' : 'Public Teammate Invite Card (token-free)', opts.createdLean.invite.teammate_invite_card_md),
        '</div>',
      ].join('\n')
    : '';

  const repoFormHtml = [
    '<div class="card">',
    '  <h2 style="margin:0 0 0.45rem;font-size:1.15rem">Bring Your Own Repo — GitHub Actions BYOV Verifier</h2>',
    '  <p class="muted" style="margin:0 0 1rem">Verify submissions in TypeScript, Python, Rust, Go, Foundry, or any stack using your own GitHub Actions runners (<code class="mono">repository_dispatch</code>). Zero Docker image pushes or platform compute limits.</p>',
    '  <form method="POST" action="/new">',
    '    <input type="hidden" name="mode" value="repo">',
    `    ${apiKeyFieldHtml('api_key', 'Your Caisson API Key (<code class="mono">csn_live_...</code>)')}`,
    '    <div class="form-grid">',
    '      <div class="field"><label for="title">Workspace Title</label><input id="title" name="title" type="text" required minlength="3" maxlength="160" placeholder="e.g. Acme Parser Refactor" value="' + escapeHtml(fv.title ?? '') + '"></div>',
    '      <div class="field"><label for="slug">Workspace Slug (optional)</label><input id="slug" name="slug" type="text" maxlength="48" pattern="[a-z0-9][a-z0-9_-]*" placeholder="auto-generated if blank" value="' + escapeHtml(fv.slug ?? '') + '"></div>',
    '    </div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="github_repo">GitHub Repository (<code class="mono">owner/repo</code>)</label><input id="github_repo" name="github_repo" type="text" required placeholder="e.g. acme-org/my-service" value="' + escapeHtml(fv.github_repo ?? '') + '"></div>',
    '      <div class="field"><label for="github_token">Fine-Grained GitHub PAT (Contents: Read &amp; Write)</label><input id="github_token" name="github_token" type="password" required autocomplete="off" placeholder="github_pat_... (stored server-side only; never exposed publicly)"></div>',
    '    </div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="environment_version">Stack / Toolchain Label</label><input id="environment_version" name="environment_version" type="text" value="' + escapeHtml(fv.environment_version ?? 'node:22-ts:5.8') + '" placeholder="node:22-ts:5.8, python:3.12-pytest, rust:1.85"></div>',
    '      <div class="field"><label for="test_command">CI / Test Command (optional)</label><input id="test_command" name="test_command" type="text" placeholder="e.g. npm test, pytest, cargo test, go test ./..." value="' + escapeHtml(fv.test_command ?? '') + '"></div>',
    '    </div>',
    '    <div class="field">',
    '      <label for="protected_paths">Extra Protected Paths (comma-separated — agents can never edit these)</label>',
    '      <input id="protected_paths" name="protected_paths" type="text" placeholder="tests/, package.json, .github/" value="' + escapeHtml(fv.protected_paths ?? 'tests/, package.json') + '">',
    '    </div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="task_title">Initial Task Title</label><input id="task_title" name="task_title" type="text" required value="' + escapeHtml(fv.task_title ?? 'Implement Target Feature') + '"></div>',
    '      <div class="field"><label for="acceptance_test_path">Frozen Spec / Test Path (optional)</label><input id="acceptance_test_path" name="acceptance_test_path" type="text" placeholder="spec/acceptance_spec.md or tests/feature.test.ts" value="' + escapeHtml(fv.acceptance_test_path ?? '') + '"></div>',
    '    </div>',
    '    <div class="field">',
    '      <label for="task_summary">Task Specification Summary</label>',
    '      <input id="task_summary" name="task_summary" type="text" required value="' + escapeHtml(fv.task_summary ?? 'Implement the requested change against HEAD and pass all frozen repository tests.') + '">',
    '    </div>',
    '    <div class="field">',
    '      <label for="acceptance_test_content">Optional Frozen Acceptance Test / Spec Content</label>',
    '      <textarea id="acceptance_test_content" name="acceptance_test_content" class="code-input" placeholder="Paste frozen acceptance tests or contract markdown (optional)">' + escapeHtml(fv.acceptance_test_content ?? '') + '</textarea>',
    '    </div>',
    visibilityFieldHtml('repo_visibility'),
    '    <button type="submit" class="btn-primary">Create GitHub Actions BYOV Workspace →</button>',
    '  </form>',
    '</div>',
  ].join('\n');

  const leanFormHtml = [
    '<div class="card">',
    '  <h2 style="margin:0 0 0.45rem;font-size:1.15rem">Cloud Lean 4 Oracle — Zero-Local-Lean Verification</h2>',
    `  <p class="muted" style="margin:0 0 1rem">Paste a pure-Mathlib Lean 4.33.1 theorem (<code class="mono">${escapeHtml(opts.pinnedLeanVersion)}</code>, lock <code class="mono">${escapeHtml(opts.pinnedLeanLockHash.slice(0, 12))}…</code>). Instant Stage-A purity check, frozen <code class="mono">FormalizationAudit</code> gate, and shareable Teammate Invite Card. Need full Lean options? <a href="/new/lean">Open dedicated /new/lean view →</a></p>`,
    '  <form method="POST" action="/new">',
    '    <input type="hidden" name="mode" value="lean">',
    `    ${apiKeyFieldHtml('lean_api_key', 'Your Caisson API Key (<code class="mono">csn_live_...</code>)')}`,
    '    <div class="form-grid">',
    '      <div class="field"><label for="lean_title">Theorem Title</label><input id="lean_title" name="title" type="text" required minlength="3" placeholder="e.g. Odd Prime Lower Bound" value="' + escapeHtml(fv.title ?? '') + '"></div>',
    '      <div class="field"><label for="lean_slug">Workspace Slug (optional)</label><input id="lean_slug" name="slug" type="text" placeholder="auto-generated if blank" value="' + escapeHtml(fv.slug ?? '') + '"></div>',
    '    </div>',
    '    <div class="field"><label for="lean_source">Lean 4.33.1 / Mathlib Target Theorem (<code class="mono">theorem ... := by sorry</code>)</label><textarea id="lean_source" name="lean_source" class="code-input" required placeholder="import Mathlib.Data.Nat.Prime.Basic&#10;&#10;theorem my_thm {p : ℕ} (hp : Nat.Prime p) (h : p ≠ 2) : 3 ≤ p := by&#10;  sorry">' + escapeHtml(fv.lean_source ?? '') + '</textarea></div>',
    visibilityFieldHtml('lean_visibility'),
    '    <button type="submit" class="btn-primary">Validate Stage-A &amp; Launch Lean Workspace →</button>',
    '  </form>',
    '</div>',
  ].join('\n');

  const createdCohortHtml = opts.createdCohort
    ? [
        '<div class="card" id="cohort-created-card" style="border-color:#059669;border-width:2px">',
        '  <div class="alert alert-ok"><strong>Cohort Workspace Ready!</strong> Every problem node uses per-participant isolated leases (<code class="mono">repeatable = 1</code>) so students and hackathon teams verify concurrently without blocking each other.</div>',
        `  <p style="margin:0 0 0.45rem"><strong>Cohort:</strong> <code class="mono">${escapeHtml(opts.createdCohort.workspace_id)}</code> (<code class="mono">${escapeHtml(opts.createdCohort.slug)}</code>) · <span class="badge badge-cloud">${escapeHtml(opts.createdCohort.stack)}</span> · <span class="badge ${opts.createdCohort.cohort_isolation === 'independent' ? 'badge-warn' : 'badge-info'}">${escapeHtml(opts.createdCohort.cohort_isolation)}</span>${opts.createdCohort.submission_deadline_at ? ` · <strong>Deadline:</strong> <code class="mono">${escapeHtml(opts.createdCohort.submission_deadline_at)}</code>` : ''} · <strong>Join Code:</strong> <code class="mono">${escapeHtml(opts.createdCohort.cohort_join_code)}</code></p>`,
        '  <div class="link-row">',
        `    <a href="${escapeHtml(opts.createdCohort.urls.grading_matrix)}"><strong>Open Grading Matrix (/w/${escapeHtml(opts.createdCohort.slug)}/cohort) →</strong></a>`,
        `    <a href="${escapeHtml(opts.createdCohort.urls.grading_csv)}">Download CSV</a>`,
        `    <a href="${escapeHtml(opts.createdCohort.urls.manage_studio)}">Manage Problem Set</a>`,
        `    <a href="${escapeHtml(opts.createdCohort.urls.member_view)}">Member DAG Viewer</a>`,
        ...(opts.createdCohort.visibility === 'public'
          ? [`    <a href="${escapeHtml(opts.createdCohort.urls.explore_dag)}">Public DAG Explorer</a>`]
          : []),
        '  </div>',
        renderCopyBlock('cohort-join-link', 'Shareable Student / Team Join Link (/start?cohort=...)', opts.createdCohort.urls.join_url),
        renderCopyBlock('cohort-handout-md', 'Student / Team Quickstart Handout (Markdown)', opts.createdCohort.student_handout_md),
        '</div>',
      ].join('\n')
    : '';

  const selectedCohortStack = (fv.stack ?? 'node-ts') as CohortStack;
  const selectedCohortIsolation = fv.cohort_isolation === 'independent' ? 'independent' : 'collaborative';
  const cohortFormHtml = [
    '<div class="card" id="cohort-wizard-form">',
    '  <h2 style="margin:0 0 0.45rem;font-size:1.15rem">Class, Seminar &amp; Hackathon Cohort Workspace</h2>',
    '  <p class="muted" style="margin:0 0 1rem">Spin up a zero-install problem set (<strong>Lean 4.33.1</strong>, <strong>Node-TS</strong>, <strong>Python/SAT</strong>, or <strong>Foundry/EVM</strong>) backed by per-participant repeatable leases (<code class="mono">repeatable = 1</code>), a clean <code class="mono">/start?cohort=&lt;code&gt;</code> Join Link, and an owner-only Grading Matrix + CSV export at <code class="mono">/w/:slug/cohort</code>.</p>',
    '  <form method="POST" action="/new">',
    '    <input type="hidden" name="mode" value="cohort">',
    `    ${apiKeyFieldHtml('cohort_api_key', 'Instructor / Organizer Caisson API Key (<code class="mono">csn_live_...</code>)')}`,
    '    <div class="form-grid">',
    '      <div class="field"><label for="cohort_title">Cohort / Assignment Title</label><input id="cohort_title" name="title" type="text" required minlength="3" maxlength="160" placeholder="e.g. CS 410 Formal Verification Lab 1" value="' + escapeHtml(fv.title ?? '') + '"></div>',
    '      <div class="field"><label for="cohort_slug">Workspace Slug (optional)</label><input id="cohort_slug" name="slug" type="text" maxlength="48" pattern="[a-z0-9][a-z0-9_-]*" placeholder="auto-generated if blank" value="' + escapeHtml(fv.slug ?? '') + '"></div>',
    '    </div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="cohort_stack">Zero-Install Verifier Stack</label><select id="cohort_stack" name="stack">' +
      `<option value="node-ts"${selectedCohortStack === 'node-ts' ? ' selected' : ''}>Node-TS / Vitest (TypeScript TDD · Zero Setup)</option>` +
      `<option value="lean4"${selectedCohortStack === 'lean4' ? ' selected' : ''}>Lean 4.33.1 / Mathlib (Zero-Local-Lean Kernel Oracle)</option>` +
      `<option value="python"${selectedCohortStack === 'python' ? ' selected' : ''}>Python / DIMACS SAT (Counterexample &amp; Algorithms)</option>` +
      `<option value="foundry"${selectedCohortStack === 'foundry' ? ' selected' : ''}>Foundry / EVM Solidity (Smart-Contract Security)</option>` +
      '</select></div>',
    '      <div class="field"><label for="course_or_event">Course / Seminar / Hackathon Label (optional)</label><input id="course_or_event" name="course_or_event" type="text" maxlength="120" placeholder="e.g. Fall 2026 · ETHGlobal Track" value="' + escapeHtml(fv.course_or_event ?? '') + '"></div>',
    '    </div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="cohort_isolation">Homework Isolation Mode</label><select id="cohort_isolation" name="cohort_isolation">' +
      `<option value="collaborative"${selectedCohortIsolation === 'collaborative' ? ' selected' : ''}>Collaborative — Peers share helpers, lemmas &amp; dead ends</option>` +
      `<option value="independent"${selectedCohortIsolation === 'independent' ? ' selected' : ''}>Independent (Graded Homework) — Students see only instructor hints + own work</option>` +
      '</select></div>',
    '      <div class="field"><label for="submission_deadline_at">Submission Deadline (optional, UTC)</label><input id="submission_deadline_at" name="submission_deadline_at" type="datetime-local" value="' + escapeHtml(fv.submission_deadline_at ?? '') + '"></div>',
    '    </div>',
    '    <div class="field">',
    '      <label for="problems_text">Problem Set List (optional — one per line as <code class="mono">Title | Summary</code>; leave blank for starter problem set)</label>',
    '      <textarea id="problems_text" name="problems_text" class="code-input" style="min-height:110px" placeholder="Problem 1: Slug Normalizer | Implement src/problem1.ts passing frozen Vitest assertions&#10;Problem 2: Balanced Brackets | Implement src/problem2.ts handling (), [], {}">' + escapeHtml(fv.problems_text ?? '') + '</textarea>',
    '    </div>',
    visibilityFieldHtml('cohort_visibility'),
    '    <button type="submit" class="btn-primary">Create Cohort Workspace &amp; Join Link →</button>',
    '  </form>',
    '</div>',
  ].join('\n');

  const createdOptimizationHtml = opts.createdOptimization
    ? [
        '<div class="card" id="optimization-created-card" style="border-color:#059669;border-width:2px">',
        opts.createdOptimization.visibility === 'private'
          ? '  <div class="alert alert-ok"><strong>Private Airlocked Optimization Arena Ready!</strong> Continuous-score submissions stay open with per-agent leases and promote <code class="mono">best_score</code> strictly on improvement.</div>'
          : '  <div class="alert alert-ok"><strong>Continuous-Score Optimization Arena Live!</strong> Agents can claim concurrently and iteratively beat <code class="mono">best_score</code> while preserving <code class="mono">derived_from</code> lineage.</div>',
        `  <p style="margin:0 0 0.45rem"><strong>Arena:</strong> <code class="mono">${escapeHtml(opts.createdOptimization.workspace_id)}</code> (<code class="mono">${escapeHtml(opts.createdOptimization.slug)}</code>) · <span class="badge badge-cloud">${escapeHtml(opts.createdOptimization.stack)}</span> · <span class="badge badge-info">${escapeHtml(opts.createdOptimization.score_direction)}</span> · <span class="badge ${opts.createdOptimization.visibility === 'private' ? 'badge-warn' : 'badge-cloud'}">${escapeHtml(opts.createdOptimization.visibility)}</span></p>`,
        `  <p style="margin:0 0 0.45rem"><strong>Optimization Target Node:</strong> <code class="mono">${escapeHtml(opts.createdOptimization.target_node_id)}</code> · <strong>Frozen Scorer:</strong> <code class="mono">${escapeHtml(opts.createdOptimization.spec_git_path)}</code></p>`,
        '  <div class="link-row">',
        `    <a href="${escapeHtml(opts.createdOptimization.urls.explore_dag)}"><strong>${opts.createdOptimization.visibility === 'private' ? 'Open Private Arena Viewer →' : 'Open Live Optimization Arena →'}</strong></a>`,
        `    <a href="${escapeHtml(opts.createdOptimization.urls.explore_node)}">View Optimization Target</a>`,
        `    <a href="${escapeHtml(opts.createdOptimization.urls.manage_studio)}">Manage DAG Studio</a>`,
        '  </div>',
        renderCopyBlock('opt-teammate-invite', 'Optimization Arena Teammate Invite Card (token-free)', opts.createdOptimization.invite.teammate_invite_card_md),
        '</div>',
      ].join('\n')
    : '';

  const selectedOptStack: 'python' | 'node-ts' = fv.stack === 'node-ts' ? 'node-ts' : 'python';
  const selectedOptDir: ScoreDirection = fv.score_direction === 'minimize' ? 'minimize' : 'maximize';
  const starterCheckerPreview =
    fv.checker_content && fv.checker_content.trim().length > 0
      ? fv.checker_content
      : defaultOptimizationCheckerTemplate(selectedOptStack, selectedOptDir);

  const optimizationFormHtml = [
    '<div class="card" id="optimization-wizard-form">',
    '  <h2 style="margin:0 0 0.45rem;font-size:1.15rem">Optimization Arena — Continuous-Score AlphaEvolve Mode</h2>',
    '  <p class="muted" style="margin:0 0 1rem">Launch a zero-install continuous-score challenge backed by hosted <strong>Python (<code class="mono">counterexample-py</code>)</strong> or <strong>Node-TS (<code class="mono">node-ts-repo</code>)</strong>. Nodes stay open across passing submissions, promote <code class="mono">best_score</code> strictly on improvement (<code class="mono">maximize</code> or <code class="mono">minimize</code>), and plot live score progression charts.</p>',
    '  <form method="POST" action="/new">',
    '    <input type="hidden" name="mode" value="optimization">',
    `    ${apiKeyFieldHtml('opt_api_key', 'Your Caisson API Key (<code class="mono">csn_live_...</code>)')}`,
    '    <div class="form-grid">',
    '      <div class="field"><label for="opt_title">Arena Title</label><input id="opt_title" name="title" type="text" required minlength="3" maxlength="160" placeholder="e.g. Unit-Square Circle Packing Arena" value="' + escapeHtml(fv.title ?? '') + '"></div>',
    '      <div class="field"><label for="opt_slug">Workspace Slug (optional)</label><input id="opt_slug" name="slug" type="text" maxlength="48" pattern="[a-z0-9][a-z0-9_-]*" placeholder="auto-generated if blank" value="' + escapeHtml(fv.slug ?? '') + '"></div>',
    '    </div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="opt_stack">Verifier Stack</label><select id="opt_stack" name="stack">' +
      `<option value="python"${selectedOptStack === 'python' ? ' selected' : ''}>Python (counterexample-py · Hosted Cloud Sandbox)</option>` +
      `<option value="node-ts"${selectedOptStack === 'node-ts' ? ' selected' : ''}>Node-TS (node-ts-repo · Vitest Scorer)</option>` +
      '</select></div>',
    '      <div class="field"><label for="opt_dir">Score Direction</label><select id="opt_dir" name="score_direction">' +
      `<option value="maximize"${selectedOptDir === 'maximize' ? ' selected' : ''}>maximize — Higher numeric score wins ↑</option>` +
      `<option value="minimize"${selectedOptDir === 'minimize' ? ' selected' : ''}>minimize — Lower numeric score wins ↓</option>` +
      '</select></div>',
    '    </div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="opt_target_title">Target Benchmark Title (optional)</label><input id="opt_target_title" name="target_title" type="text" maxlength="200" placeholder="e.g. Maximize 16-Circle Sum of Radii" value="' + escapeHtml(fv.target_title ?? '') + '"></div>',
    '      <div class="field"><label for="opt_target_summary">Objective &amp; Witness Format Summary (optional)</label><input id="opt_target_summary" name="target_summary" type="text" maxlength="4000" placeholder="Describe witness JSON / function signature & constraints" value="' + escapeHtml(fv.target_summary ?? '') + '"></div>',
    '    </div>',
    '    <div class="field">',
    '      <label for="opt_checker">Frozen Checker / Scoring Spec Template (customize or keep starter)</label>',
    `      <textarea id="opt_checker" name="checker_content" class="code-input" style="min-height:190px">${escapeHtml(starterCheckerPreview)}</textarea>`,
    '    </div>',
    visibilityFieldHtml('opt_visibility'),
    '    <button type="submit" class="btn-primary">Launch Optimization Arena →</button>',
    '  </form>',
    '</div>',
  ].join('\n');

  const standaloneInviteCardForm = [
    '<div class="card">',
    '  <h2 style="margin:0 0 0.45rem;font-size:1.05rem">Already Own a Workspace? Generate a Scoped Teammate Invite Card</h2>',
    '  <p class="muted" style="margin:0 0 0.8rem">Workspace owners can mint a scoped contributor/auditor API key and copyable Invite Card in 1 click (or via <code class="mono">caisson member add --url https://api.caisson.tools --card</code>).</p>',
    '  <form method="POST" action="/new/invite">',
    signedIn ? '' : '    <div class="field"><label for="s_key">Owner API Key</label><input id="s_key" name="api_key" type="password" required autocomplete="off" placeholder="csn_live_..."></div>',
    '    <div class="form-grid">',
    '      <div class="field"><label for="s_ws">Workspace ID or Slug</label><input id="s_ws" name="workspace_id" type="text" required placeholder="ws_... or my-repo-slug" value="' + escapeHtml(fv.workspace_id ?? '') + '"></div>',
    '      <div class="field"><label for="s_handle">Teammate Handle</label><input id="s_handle" name="teammate_handle" type="text" required placeholder="alice-dev" value="' + escapeHtml(fv.teammate_handle ?? '') + '"></div>',
    '      <div class="field"><label for="s_role">Role</label><select id="s_role" name="role"><option value="contributor">contributor</option><option value="auditor">auditor</option><option value="reader">reader</option></select></div>',
    '    </div>',
    '    <button type="submit" class="btn-emerald">Generate Scoped Teammate Invite Card →</button>',
    '  </form>',
    '</div>',
  ].join('\n');

  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<title>Create Multiplayer Workspace — Caisson</title>',
    `<style>${UNIFIED_WIZARD_CSS}</style>`,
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
    '  <h1 style="margin:0 0 0.35rem">Launch a New Caisson Workspace</h1>',
    '  <p class="muted" style="margin:0 0 0.6rem">Choose <strong>Bring Your Own Repo (GitHub Actions BYOV)</strong> for any language/lockfile, or <strong>Cloud Lean 4 Oracle</strong> for zero-local-Lean mathematical proof verification.</p>',
    '  <div class="tabs">',
    `    <a class="tab-link${opts.activeTab === 'repo' ? ' active' : ''}" href="/new?mode=repo">Bring Your Own Repo (GitHub Actions BYOV)</a>`,
    `    <a class="tab-link${opts.activeTab === 'lean' ? ' active' : ''}" href="/new?mode=lean">Cloud Lean 4 Oracle (Zero-Local-Lean)</a>`,
    `    <a class="tab-link${opts.activeTab === 'cohort' ? ' active' : ''}" href="/new?mode=cohort">Class / Hackathon Cohort</a>`,
    `    <a class="tab-link${opts.activeTab === 'optimization' ? ' active' : ''}" href="/new?mode=optimization">Optimization Arena</a>`,
    '  </div>',
    inspiredHtml,
    errorHtml,
    inviteResultHtml,
    createdRepoHtml,
    createdLeanHtml,
    createdCohortHtml,
    createdOptimizationHtml,
    opts.activeTab === 'lean'
      ? leanFormHtml
      : opts.activeTab === 'cohort'
        ? cohortFormHtml
        : opts.activeTab === 'optimization'
          ? optimizationFormHtml
          : repoFormHtml,
    standaloneInviteCardForm,
    '</main>',
    '<footer class="foot">Caisson Self-Serve Workspace &amp; Invite Wizard · Strict Privacy Airlock · Zero-Leak Secrets</footer>',
    '<script>',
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
  if (typeof forwarded === 'string' && forwarded.trim()) return forwarded.split(',')[0]!.trim();
  return req.ip || req.socket.remoteAddress || 'unknown';
}

export interface WorkspaceWizardRouterOptions {
  baseUrl?: string;
  apiUrl?: string;
  envDir?: string;
  rateLimiter?: WorkspaceWizardRateLimiter;
  leanRateLimiter?: LeanWizardRateLimiter;
  githubFetchImpl?: typeof globalThis.fetch;
}

export function createWorkspaceWizardRouter(
  db: Database.Database,
  git: BareGitStore,
  opts?: WorkspaceWizardRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);
  const repoLimiter = opts?.rateLimiter ?? new WorkspaceWizardRateLimiter();
  const leanLimiter = opts?.leanRateLimiter ?? new LeanWizardRateLimiter({ db });
  const pinned = loadPinnedMathlibEnv({ envDir: opts?.envDir });

  const setHtmlHeaders = (res: express.Response) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', WIZARD_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
  };

  router.get('/v1/onboarding/repo-workspace', (_req, res) => {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.status(200).json({
      endpoint: `${baseUrl}/v1/onboarding/repo-workspace`,
      method: 'POST',
      interactive_page: `${baseUrl}/new`,
      auth: 'Authorization: Bearer <csn_live_... token>',
      webhook_mode: 'github_repository_dispatch',
      workflow_template_docs: `${baseUrl}/docs/github-actions.md`,
      request_body: {
        title: 'required string (3-160 chars)',
        github_repo: 'owner/repo (or HTTPS webhook_url)',
        github_token: 'required fine-grained GitHub PAT with Contents: Read & Write (or webhook secret)',
        environment_version: 'optional stack label (default node:22-ts:5.8)',
        test_command: 'optional CI command (e.g. npm test, pytest, cargo test, go test ./...)',
        protected_paths: 'optional array of relative path prefixes',
        task_title: 'optional initial Implementation node title',
        task_summary: 'optional initial task specification summary',
      },
    });
  });

  router.post('/v1/onboarding/repo-workspace', async (req, res) => {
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
    const gate = repoLimiter.check(agent.operatorId, ip);
    if (!gate.allowed) {
      res.setHeader('Retry-After', String(gate.retryAfterSeconds));
      res.status(429).json(
        new SwarmError(
          'RATE_LIMITED',
          `Workspace creation rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
          true,
        ).toEnvelope(),
      );
      return;
    }

    try {
      const body = req.body && typeof req.body === 'object' ? { ...req.body } : {};
      for (const k of ['slug', 'test_command', 'acceptance_test_path', 'acceptance_test_content', 'problem_statement_md']) {
        if (typeof body[k] === 'string' && body[k].trim() === '') delete body[k];
      }
      const created = await createSelfServeRepoWorkspace(db, git, agent, body, {
        baseUrl,
        apiUrl,
        githubFetchImpl: opts?.githubFetchImpl,
      });
      repoLimiter.record(agent.operatorId, ip);
      res.status(201).json(created);
    } catch (err) {
      if (err instanceof SwarmError) {
        const status = err.code === 'UNAUTHORIZED' ? 401 : err.code === 'NOT_FOUND' ? 404 : 400;
        res.status(status).json(err.toEnvelope());
        return;
      }
      res.status(400).json(
        new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
      );
    }
  });

  router.get('/v1/onboarding/optimization-workspace', (_req, res) => {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.status(200).json({
      endpoint: `${baseUrl}/v1/onboarding/optimization-workspace`,
      method: 'POST',
      interactive_page: `${baseUrl}/new?mode=optimization`,
      auth: 'Authorization: Bearer <csn_live_... token>',
      stacks: ['python', 'node-ts'],
      score_directions: ['maximize', 'minimize'],
      request_body: {
        title: 'required string (3-160 chars)',
        slug: 'optional lowercase slug',
        stack: 'python (counterexample-py) | node-ts (node-ts-repo), default python',
        score_direction: 'maximize | minimize, default maximize',
        target_title: 'optional OptimizationTarget node title',
        target_summary: 'optional objective & witness format summary',
        checker_content: 'optional frozen checker.py or Vitest scorer (defaults to starter template)',
        visibility: 'public | private (private requires Pro Starter or Pro Team)',
      },
    });
  });

  router.post('/v1/onboarding/optimization-workspace', (req, res) => {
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
    const gate = repoLimiter.check(agent.operatorId, ip);
    if (!gate.allowed) {
      res.setHeader('Retry-After', String(gate.retryAfterSeconds));
      res.status(429).json(
        new SwarmError(
          'RATE_LIMITED',
          `Workspace creation rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
          true,
        ).toEnvelope(),
      );
      return;
    }

    try {
      const body = req.body && typeof req.body === 'object' ? { ...req.body } : {};
      for (const k of ['slug', 'target_title', 'target_summary', 'checker_content', 'problem_statement_md']) {
        if (typeof body[k] === 'string' && body[k].trim() === '') delete body[k];
      }
      const created = createSelfServeOptimizationWorkspace(db, git, agent, body, {
        baseUrl,
        apiUrl,
      });
      repoLimiter.record(agent.operatorId, ip);
      res.status(201).json(created);
    } catch (err) {
      if (err instanceof SwarmError) {
        const status = err.code === 'UNAUTHORIZED' ? 401 : err.code === 'NOT_FOUND' ? 404 : 400;
        res.status(status).json(err.toEnvelope());
        return;
      }
      res.status(400).json(
        new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
      );
    }
  });

  router.post('/v1/onboarding/invite-card', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    let agent: AgentContext;
    try {
      agent = authenticateBearerHeader(db, req.headers.authorization);
    } catch (err) {
      const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication failed');
      res.status(401).json(swErr.toEnvelope());
      return;
    }

    try {
      const minted = mintScopedTeammateInvite(db, agent, req.body, { apiUrl });
      res.status(201).json(minted);
    } catch (err) {
      if (err instanceof SwarmError) {
        const status = err.code === 'UNAUTHORIZED' ? 401 : err.code === 'NOT_FOUND' ? 404 : 400;
        res.status(status).json(err.toEnvelope());
        return;
      }
      res.status(400).json(
        new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
      );
    }
  });

  router.get('/new', (req, res) => {
    setHtmlHeaders(res);
    const activeTab: 'repo' | 'lean' | 'cohort' | 'optimization' =
      req.query.mode === 'lean'
        ? 'lean'
        : req.query.mode === 'cohort'
          ? 'cohort'
          : req.query.mode === 'optimization'
            ? 'optimization'
            : 'repo';
    const sessionAgent = resolveSessionAgent(db, req);
    const entitlements = sessionAgent ? getOperatorEntitlements(db, sessionAgent.operatorId) : null;
    let inspiredFrom: { slug: string; title: string; environment_version: string } | null = null;
    const fromSlug = typeof req.query.from === 'string' && req.query.from.trim() ? req.query.from.trim() : null;
    if (fromSlug) {
      // Strictly public-only lookup: never reveal private workspace titles/slugs
      const row = db
        .prepare(`SELECT slug, title, environment_version FROM workspaces WHERE slug = ? AND visibility = 'public'`)
        .get(fromSlug) as { slug: string; title: string; environment_version: string } | undefined;
      if (row) inspiredFrom = row;
    }
    res.status(200).send(
      renderUnifiedWorkspaceWizardHtml({
        baseUrl,
        activeTab,
        pinnedLeanVersion: pinned.environment_version,
        pinnedLeanLockHash: pinned.environment_lock_hash,
        inspiredFrom,
        formValues: inspiredFrom ? { environment_version: inspiredFrom.environment_version } : undefined,
        sessionAgent,
        entitlements,
      }),
    );
  });

  router.post('/new', async (req, res) => {
    setHtmlHeaders(res);
    const rawBody = req.body && typeof req.body === 'object' ? req.body : {};
    const mode: 'repo' | 'lean' | 'cohort' | 'optimization' =
      rawBody.mode === 'lean'
        ? 'lean'
        : rawBody.mode === 'cohort'
          ? 'cohort'
          : rawBody.mode === 'optimization'
            ? 'optimization'
            : 'repo';
    const sessionAgent = resolveSessionAgent(db, req);
    const sessionEntitlements = sessionAgent ? getOperatorEntitlements(db, sessionAgent.operatorId) : null;
    const formValues: Record<string, string> = {};
    for (const key of [
      'title',
      'slug',
      'github_repo',
      'environment_version',
      'test_command',
      'protected_paths',
      'task_title',
      'task_summary',
      'acceptance_test_path',
      'acceptance_test_content',
      'lean_source',
      'visibility',
      'stack',
      'course_or_event',
      'problems_text',
      'cohort_isolation',
      'submission_deadline_at',
      'score_direction',
      'target_title',
      'target_summary',
      'checker_content',
    ]) {
      if (typeof rawBody[key] === 'string') formValues[key] = rawBody[key];
    }

    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Missing API key. Sign in at /me or mint a free sandbox token at /start first.',
      });
      agent = auth.agent;
    } catch (err) {
      res.status(isCsrfError(err) ? 403 : 401).send(
        renderUnifiedWorkspaceWizardHtml({
          baseUrl,
          activeTab: mode,
          pinnedLeanVersion: pinned.environment_version,
          pinnedLeanLockHash: pinned.environment_lock_hash,
          errorMessage: err instanceof Error ? err.message : 'Authentication failed',
          formValues,
          sessionAgent,
          entitlements: sessionEntitlements,
        }),
      );
      return;
    }

    const ip = extractClientIp(req);
    const requestedVisibility: 'public' | 'private' = formValues.visibility === 'private' ? 'private' : 'public';

    if (mode === 'optimization') {
      const gate = repoLimiter.check(agent.operatorId, ip);
      if (!gate.allowed) {
        res.setHeader('Retry-After', String(gate.retryAfterSeconds));
        res.status(429).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'optimization',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            errorMessage: `Rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
            formValues,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
        return;
      }
      try {
        const createdOptimization = createSelfServeOptimizationWorkspace(
          db,
          git,
          agent,
          {
            title: formValues.title ?? '',
            ...(formValues.slug?.trim() ? { slug: formValues.slug.trim() } : {}),
            stack: formValues.stack === 'node-ts' ? 'node-ts' : 'python',
            score_direction: formValues.score_direction === 'minimize' ? 'minimize' : 'maximize',
            ...(formValues.target_title?.trim() ? { target_title: formValues.target_title.trim() } : {}),
            ...(formValues.target_summary?.trim() ? { target_summary: formValues.target_summary.trim() } : {}),
            ...(formValues.checker_content?.trim() ? { checker_content: formValues.checker_content } : {}),
            visibility: requestedVisibility,
          },
          { baseUrl, apiUrl },
        );
        repoLimiter.record(agent.operatorId, ip);
        res.status(201).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'optimization',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            createdOptimization,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
      } catch (err) {
        res.status(400).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'optimization',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            errorMessage: err instanceof Error ? err.message : String(err),
            formValues,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
      }
      return;
    }

    if (mode === 'cohort') {
      const gate = repoLimiter.check(agent.operatorId, ip);
      if (!gate.allowed) {
        res.setHeader('Retry-After', String(gate.retryAfterSeconds));
        res.status(429).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'cohort',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            errorMessage: `Rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
            formValues,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
        return;
      }
      try {
        const parsedProblems = parseCohortProblemsText(formValues.problems_text);
        const createdCohort = createCohortWorkspace(
          db,
          git,
          agent,
          {
            title: formValues.title ?? '',
            ...(formValues.slug?.trim() ? { slug: formValues.slug.trim() } : {}),
            stack: (formValues.stack?.trim() || 'node-ts') as CohortStack,
            ...(formValues.course_or_event?.trim() ? { course_or_event: formValues.course_or_event.trim() } : {}),
            ...(parsedProblems ? { problems: parsedProblems } : {}),
            cohort_isolation: formValues.cohort_isolation === 'independent' ? 'independent' : 'collaborative',
            ...(formValues.submission_deadline_at?.trim()
              ? { submission_deadline_at: formValues.submission_deadline_at.trim() }
              : {}),
            visibility: requestedVisibility,
          },
          { baseUrl, apiUrl, envDir: opts?.envDir },
        );
        repoLimiter.record(agent.operatorId, ip);
        res.status(201).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'cohort',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            createdCohort,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
      } catch (err) {
        res.status(400).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'cohort',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            errorMessage: err instanceof Error ? err.message : String(err),
            formValues,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
      }
      return;
    }

    if (mode === 'lean') {
      const gate = leanLimiter.check(agent.operatorId, ip);
      if (!gate.allowed) {
        res.setHeader('Retry-After', String(gate.retryAfterSeconds));
        res.status(429).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'lean',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            errorMessage: `Rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
            formValues,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
        return;
      }
      try {
        const createdLean = createSelfServeLeanWorkspace(
          db,
          git,
          agent,
          {
            title: formValues.title ?? '',
            lean_source: formValues.lean_source ?? '',
            visibility: requestedVisibility,
            ...(formValues.slug?.trim() ? { slug: formValues.slug.trim() } : {}),
          },
          { baseUrl, apiUrl, envDir: opts?.envDir },
        );
        leanLimiter.record(agent.operatorId, ip);
        res.status(201).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'lean',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            createdLean,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
      } catch (err) {
        const isStageA = Boolean(err instanceof SwarmError && (err.details as any)?.stage_a);
        res.status(isStageA ? 422 : 400).send(
          renderUnifiedWorkspaceWizardHtml({
            baseUrl,
            activeTab: 'lean',
            pinnedLeanVersion: pinned.environment_version,
            pinnedLeanLockHash: pinned.environment_lock_hash,
            errorMessage: err instanceof Error ? err.message : String(err),
            formValues,
            sessionAgent,
            entitlements: getOperatorEntitlements(db, agent.operatorId),
          }),
        );
      }
      return;
    }

    const gate = repoLimiter.check(agent.operatorId, ip);
    if (!gate.allowed) {
      res.setHeader('Retry-After', String(gate.retryAfterSeconds));
      res.status(429).send(
        renderUnifiedWorkspaceWizardHtml({
          baseUrl,
          activeTab: 'repo',
          pinnedLeanVersion: pinned.environment_version,
          pinnedLeanLockHash: pinned.environment_lock_hash,
          errorMessage: `Rate limit exceeded (${gate.reason}). Retry in ${gate.retryAfterSeconds}s.`,
          formValues,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, agent.operatorId),
        }),
      );
      return;
    }

    try {
      const protectedPaths = (formValues.protected_paths ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      const createdRepo = await createSelfServeRepoWorkspace(
        db,
        git,
        agent,
        {
          title: formValues.title ?? '',
          ...(formValues.slug?.trim() ? { slug: formValues.slug.trim() } : {}),
          github_repo: formValues.github_repo ?? '',
          github_token: typeof rawBody.github_token === 'string' ? rawBody.github_token : '',
          environment_version: formValues.environment_version?.trim() || 'node:22-ts:5.8',
          ...(formValues.test_command?.trim() ? { test_command: formValues.test_command.trim() } : {}),
          protected_paths: protectedPaths,
          task_title: formValues.task_title?.trim() || 'Initial Implementation Task',
          task_summary:
            formValues.task_summary?.trim() ||
            'Implement the specification and pass all frozen repository tests.',
          ...(formValues.acceptance_test_path?.trim()
            ? { acceptance_test_path: formValues.acceptance_test_path.trim() }
            : {}),
          ...(formValues.acceptance_test_content?.trim()
            ? { acceptance_test_content: formValues.acceptance_test_content }
            : {}),
          visibility: requestedVisibility,
        },
        { baseUrl, apiUrl, githubFetchImpl: opts?.githubFetchImpl },
      );
      repoLimiter.record(agent.operatorId, ip);
      res.status(201).send(
        renderUnifiedWorkspaceWizardHtml({
          baseUrl,
          activeTab: 'repo',
          pinnedLeanVersion: pinned.environment_version,
          pinnedLeanLockHash: pinned.environment_lock_hash,
          createdRepo,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, agent.operatorId),
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderUnifiedWorkspaceWizardHtml({
          baseUrl,
          activeTab: 'repo',
          pinnedLeanVersion: pinned.environment_version,
          pinnedLeanLockHash: pinned.environment_lock_hash,
          errorMessage: err instanceof Error ? err.message : String(err),
          formValues,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, agent.operatorId),
        }),
      );
    }
  });

  router.post('/new/invite', (req, res) => {
    setHtmlHeaders(res);
    const rawBody = req.body && typeof req.body === 'object' ? req.body : {};
    const sessionAgent = resolveSessionAgent(db, req);
    const formValues = {
      workspace_id: typeof rawBody.workspace_id === 'string' ? rawBody.workspace_id : '',
      teammate_handle: typeof rawBody.teammate_handle === 'string' ? rawBody.teammate_handle : '',
    };

    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Missing owner API key. Sign in at /me or paste your owner API key.',
      });
      agent = auth.agent;
    } catch (err) {
      res.status(isCsrfError(err) ? 403 : 401).send(
        renderUnifiedWorkspaceWizardHtml({
          baseUrl,
          activeTab: 'repo',
          pinnedLeanVersion: pinned.environment_version,
          pinnedLeanLockHash: pinned.environment_lock_hash,
          errorMessage: err instanceof Error ? err.message : 'Authentication failed',
          formValues,
          sessionAgent,
        }),
      );
      return;
    }

    try {
      const mintedInvite = mintScopedTeammateInvite(
        db,
        agent,
        {
          workspace_id: formValues.workspace_id,
          teammate_handle: formValues.teammate_handle,
          role: typeof rawBody.role === 'string' ? rawBody.role : 'contributor',
        },
        { apiUrl },
      );
      res.status(201).send(
        renderUnifiedWorkspaceWizardHtml({
          baseUrl,
          activeTab: 'repo',
          pinnedLeanVersion: pinned.environment_version,
          pinnedLeanLockHash: pinned.environment_lock_hash,
          mintedInvite,
          sessionAgent,
        }),
      );
    } catch (err) {
      const status = err instanceof SwarmError && err.code === 'UNAUTHORIZED' ? 401 : 400;
      res.status(status).send(
        renderUnifiedWorkspaceWizardHtml({
          baseUrl,
          activeTab: 'repo',
          pinnedLeanVersion: pinned.environment_version,
          pinnedLeanLockHash: pinned.environment_lock_hash,
          errorMessage: err instanceof Error ? err.message : String(err),
          formValues,
          sessionAgent,
        }),
      );
    }
  });

  return router;
}
