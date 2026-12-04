// src/web/cohortRoutes.ts
// Epic 10 / Group 4 (U4-3): University Course, Seminar & Hackathon "Cohort Workspace" Mode
//   - Zero-install Lean 4, Node-TS, Python/SAT, or Foundry problem sets backed by repeatable=1 per-participant leases
//   - Clean Cohort Join link (`/start?cohort=<code>`) auto-enrolling participants and pre-filling quickstart prompts
//   - Owner-only Cohort Progress & Grading Matrix (`GET /w/:slug/cohort`) + CSV export (`GET /w/:slug/cohort.csv`)
//   - Strict owner RBAC + anti-enumeration 404 airlock on private/unknown cohorts

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type Database from 'better-sqlite3';
import express from 'express';
import { z } from 'zod';
import {
  addNode,
  CohortIsolationSchema,
  createWorkspace,
  normalizeSubmissionDeadlineIso,
  type CohortIsolation,
} from '../admin/workspaceAdmin.js';
import { runStageAStaticCheck } from '../audit/stageA.js';
import { authenticateBearerHeader, type AgentContext } from '../auth/agentAuth.js';
import { getOperatorHandleMap } from '../auth/operatorIdentity.js';
import {
  authenticateWebRequest,
  isCsrfError,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import { getOperatorEntitlements } from '../billing/subscriptions.js';
import { nowIso, sha256Hex } from '../db/sqlite.js';
import { loadPinnedMathlibEnv } from '../packs/mathLean4Env.js';
import type { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml } from './explorer/renderers.js';
import { resolveEffectiveWorkspaceRole } from './workspaceManageRoutes.js';

const COHORT_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

export const CohortStackSchema = z.enum(['lean4', 'node-ts', 'python', 'foundry']);
export type CohortStack = z.infer<typeof CohortStackSchema>;

export const CohortProblemInputSchema = z.object({
  title: z.string().trim().min(2).max(200),
  spec_summary: z.string().trim().min(3).max(2000).optional(),
  spec_content: z.string().max(65_536).optional(),
});

export const CreateCohortWorkspaceInputSchema = z
  .object({
    title: z.string().trim().min(3, 'Cohort title must be at least 3 characters').max(160),
    slug: z
      .string()
      .trim()
      .min(2)
      .max(48)
      .regex(/^[a-z0-9][a-z0-9_-]*$/, 'Slug must be lowercase alphanumeric with hyphens or underscores')
      .optional(),
    stack: CohortStackSchema.default('node-ts'),
    course_or_event: z.string().trim().max(120).optional(),
    problem_statement_md: z.string().trim().max(32_768).optional(),
    problems: z.array(CohortProblemInputSchema).min(1).max(12).optional(),
    visibility: z.enum(['public', 'private']).optional(),
    cohort_isolation: CohortIsolationSchema.default('collaborative'),
    submission_deadline_at: z.string().trim().max(64).nullable().optional(),
  })
  .strict();

export type CreateCohortWorkspaceInput = z.input<typeof CreateCohortWorkspaceInputSchema>;

export interface CreatedCohortWorkspaceResult {
  workspace_id: string;
  slug: string;
  title: string;
  stack: CohortStack;
  workspace_mode: 'cohort';
  visibility: 'public' | 'private';
  cohort_join_code: string;
  cohort_isolation: CohortIsolation;
  submission_deadline_at: string | null;
  course_or_event: string | null;
  environment_version: string;
  environment_lock_hash: string;
  problem_nodes: Array<{
    node_id: string;
    title: string;
    type: string;
    repeatable: true;
    spec_git_path: string;
  }>;
  urls: {
    join_url: string;
    grading_matrix: string;
    grading_csv: string;
    manage_studio: string;
    member_view: string;
    explore_dag: string;
  };
  student_handout_md: string;
}

export interface CohortLookupResult {
  workspace_id: string;
  slug: string;
  title: string;
  visibility: 'public' | 'private';
  cohort_join_code: string;
  cohort_isolation: CohortIsolation;
  submission_deadline_at: string | null;
  domain_pack_ref: string | null;
  merge_target: 'node_dir' | 'repo_root';
  environment_version: string;
  verifier_config: string;
  problem_nodes: Array<{ node_id: string; title: string; type: string }>;
}

export interface CohortNodeCell {
  node_id: string;
  node_title: string;
  status: 'verified' | 'attempted' | 'not_started';
  verified_artifact_id: string | null;
  latest_receipt_summary: string | null;
  attempts: number;
  verified_at: string | null;
}

export interface CohortParticipantRow {
  operator_id: string;
  handle: string;
  at_handle: string;
  display_name: string;
  verified_nodes_completed: number;
  total_problem_nodes: number;
  completion_pct: number;
  attempt_count: number;
  reuse_citations: number;
  downstream_reuses: number;
  latest_verification_receipts: Array<{
    node_id: string;
    artifact_id: string;
    summary: string;
    completed_at: string;
  }>;
  nodes: CohortNodeCell[];
}

export interface CohortGradingMatrix {
  workspace_id: string;
  slug: string;
  title: string;
  visibility: 'public' | 'private';
  workspace_mode: string;
  cohort_join_code: string | null;
  cohort_isolation: CohortIsolation;
  submission_deadline_at: string | null;
  join_url: string | null;
  domain_pack_ref: string | null;
  environment_version: string;
  generated_at: string;
  problem_nodes: Array<{
    node_id: string;
    title: string;
    type: string;
    repeatable: boolean;
  }>;
  participants: CohortParticipantRow[];
  summary: {
    total_participants: number;
    total_problem_nodes: number;
    participants_with_any_pass: number;
    participants_completed_all: number;
    total_verification_runs: number;
  };
}

function slugifyCohort(title: string): string {
  const base = title
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 34)
    .replace(/-+$/, '');
  const prefix = base && /^[a-z0-9]/.test(base) ? base : 'cohort';
  return `${prefix}-${crypto.randomBytes(3).toString('hex')}`;
}

function computePrewarmedNodeLockHash(): string {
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
  return sha256Hex('node:22-ts:5.8-cohort-default');
}

function defaultProblemsForStack(stack: CohortStack): Array<{
  title: string;
  spec_summary: string;
  spec_content: string;
}> {
  if (stack === 'lean4') {
    return [
      {
        title: 'Problem 1: Even Plus Even Is Even',
        spec_summary: 'Prove that the sum of two even natural numbers is even using pure Mathlib.',
        spec_content: [
          'import Mathlib.Data.Nat.Basic',
          '',
          'theorem cohort_even_add {a b : ℕ} (ha : Even a) (hb : Even b) : Even (a + b) := by',
          '  sorry',
          '',
        ].join('\n'),
      },
      {
        title: 'Problem 2: Square Monotonicity on Nat',
        spec_summary: 'Prove that if a <= b then a * a <= b * b in Nat.',
        spec_content: [
          'import Mathlib.Data.Nat.Basic',
          '',
          'theorem cohort_sq_mono {a b : ℕ} (h : a ≤ b) : a * a ≤ b * b := by',
          '  sorry',
          '',
        ].join('\n'),
      },
    ];
  }
  if (stack === 'python') {
    return [
      {
        title: 'Problem 1: Pythagorean Triple Witness',
        spec_summary: 'Submit a Python script or JSON witness {"a": int, "b": int, "c": int} with 10 < a < b < c and a^2 + b^2 = c^2.',
        spec_content: [
          'def check_counterexample(w):',
          '    a, b, c = w.get("a"), w.get("b"), w.get("c")',
          '    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (a, b, c)):',
          '        return False, "a, b, c must be integers", {}',
          '    ok = (10 < a < b < c) and (a * a + b * b == c * c)',
          '    return ok, ("Verified triple" if ok else "Condition failed"), {"c": c}',
          '',
        ].join('\n'),
      },
      {
        title: 'Problem 2: 3-SAT Assignment Witness',
        spec_summary: 'Submit a JSON witness {"assignment": [1, ...]} satisfying the frozen 4-clause CNF.',
        spec_content: 'p cnf 3 4\n1 2 0\n-1 3 0\n-2 -3 0\n1 3 0\n',
      },
    ];
  }
  if (stack === 'foundry') {
    return [
      {
        title: 'Problem 1: Cohort Vault Reentrancy PoC',
        spec_summary: 'Write a Foundry test proving reentrancy drain on CohortVault without banned cheatcodes.',
        spec_content: [
          '// SPDX-License-Identifier: MIT',
          'pragma solidity 0.8.28;',
          'import "forge-std/Test.sol";',
          'contract CohortVaultSpec is Test {',
          '    function test_sanity() public pure { assertEq(uint256(2 + 2), 4); }',
          '}',
          '',
        ].join('\n'),
      },
    ];
  }
  // node-ts default
  return [
    {
      title: 'Problem 1: Deterministic Slug Normalizer',
      spec_summary: 'Implement src/problem1.ts exporting normalizeSlug(input: string): string passing the frozen Vitest spec.',
      spec_content: [
        "import { describe, expect, it } from 'vitest';",
        "import { normalizeSlug } from '../src/problem1.js';",
        '',
        "describe('Cohort Problem 1: normalizeSlug', () => {",
        "  it('normalizes whitespace, punctuation, and case', () => {",
        "    expect(normalizeSlug('  Hello, World!  ')).toBe('hello-world');",
        "    expect(normalizeSlug('CS_410 :: Lab #1')).toBe('cs-410-lab-1');",
        '  });',
        '});',
        '',
      ].join('\n'),
    },
    {
      title: 'Problem 2: Balanced Brackets Checker',
      spec_summary: 'Implement src/problem2.ts exporting isBalanced(s: string): boolean passing the frozen Vitest spec.',
      spec_content: [
        "import { describe, expect, it } from 'vitest';",
        "import { isBalanced } from '../src/problem2.js';",
        '',
        "describe('Cohort Problem 2: isBalanced', () => {",
        "  it('validates nested (), [], {} brackets accurately', () => {",
        "    expect(isBalanced('({[]})')).toBe(true);",
        "    expect(isBalanced('([)]')).toBe(false);",
        "    expect(isBalanced('(()')).toBe(false);",
        '  });',
        '});',
        '',
      ].join('\n'),
    },
  ];
}

/**
 * Parses multiline text from the `/new?mode=cohort` form into structured cohort problem definitions.
 * Format: one problem per line (`Title | Summary`), or blank for stack defaults.
 */
export function parseCohortProblemsText(
  rawText: string | undefined,
): Array<{ title: string; spec_summary?: string }> | undefined {
  if (!rawText || !rawText.trim()) return undefined;
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 12);
  if (lines.length === 0) return undefined;
  return lines.map((line, idx) => {
    const parts = line.split('|').map((p) => p.trim());
    const title = parts[0] && parts[0].length >= 2 ? parts[0] : `Problem ${idx + 1}`;
    const summary = parts.slice(1).join(' | ').trim();
    return summary.length >= 3 ? { title, spec_summary: summary } : { title };
  });
}

export function createCohortWorkspace(
  db: Database.Database,
  git: BareGitStore,
  agent: AgentContext,
  rawInput: unknown,
  opts?: { baseUrl?: string; apiUrl?: string; envDir?: string },
): CreatedCohortWorkspaceResult {
  if (agent.readOnly) {
    throw new SwarmError(
      'UNAUTHORIZED',
      'Read-only demo tokens cannot create cohort workspaces. Mint a free sandbox key at /start first.',
    );
  }

  const input = CreateCohortWorkspaceInputSchema.parse(rawInput ?? {});
  const visibility: 'public' | 'private' = input.visibility === 'private' ? 'private' : 'public';
  if (visibility === 'private') {
    const ent = getOperatorEntitlements(db, agent.operatorId);
    if (!ent.can_create_private_workspace) {
      throw new SwarmError(
        'INVALID_INPUT',
        !ent.private_workspaces_allowed
          ? `Private airlocked cohort workspaces require an active Pro Starter ($29/mo) or Pro Team ($99/mo) plan (current plan: ${ent.plan_tier}). Upgrade at /pricing.`
          : `Private workspace limit reached (${ent.private_workspaces_used}/${ent.private_workspace_limit} on ${ent.plan_tier} plan).`,
      );
    }
  }

  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const slug = input.slug ?? slugifyCohort(input.title);
  const joinCode = `coh_${crypto.randomBytes(5).toString('hex')}`;
  const cohortIsolation: CohortIsolation = input.cohort_isolation ?? 'collaborative';
  const submissionDeadlineAt = normalizeSubmissionDeadlineIso(input.submission_deadline_at);
  const defaults = defaultProblemsForStack(input.stack);
  const problemSpecs = (input.problems ?? defaults).map((p, idx) => {
    const fallback = defaults[idx % defaults.length]!;
    return {
      title: p.title,
      spec_summary: p.spec_summary ?? fallback.spec_summary,
      spec_content: p.spec_content ?? fallback.spec_content,
    };
  });

  let domainPackRef: string | null;
  let mergeTarget: 'node_dir' | 'repo_root';
  let envVersion: string;
  let envLockHash: string;
  let verifierConfig: Record<string, unknown>;
  let skills: string[];
  const initialFiles: Array<{ path: string; content: string }> = [];

  if (input.stack === 'lean4') {
    const pinned = loadPinnedMathlibEnv({ envDir: opts?.envDir });
    domainPackRef = 'math-lean4@v1';
    mergeTarget = 'node_dir';
    envVersion = pinned.environment_version;
    envLockHash = pinned.environment_lock_hash;
    verifierConfig = {
      type: 'oci_container',
      image: 'modal:math-lean4/v1',
      verifier_kind: 'math-lean4',
      require_precheck: false,
      timeout_seconds: 240,
      allowed_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
    };
    skills = ['lean4', 'mathlib', 'cohort', 'education'];
    initialFiles.push(
      { path: 'env/lean-toolchain', content: pinned.lean_toolchain },
      { path: 'env/lake-manifest.json', content: pinned.lake_manifest_raw },
    );
  } else if (input.stack === 'python') {
    domainPackRef = 'math-counterexample@v1';
    mergeTarget = 'node_dir';
    envVersion = 'python:3.12-counterexample@v1';
    envLockHash = sha256Hex(`${envVersion}:cohort:${slug}`);
    verifierConfig = {
      type: 'oci_container',
      image: 'modal:counterexample-py/v1',
      verifier_kind: 'counterexample-py',
      require_precheck: false,
      timeout_seconds: 60,
    };
    skills = ['python', 'sat', 'cohort', 'education'];
  } else if (input.stack === 'foundry') {
    domainPackRef = 'foundry-evm@v1';
    mergeTarget = 'repo_root';
    envVersion = 'foundry:v1.0.0@solc:0.8.28';
    const foundryToml =
      '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\nsolc = "0.8.28"\noffline = true\nremappings = ["forge-std/=lib/forge-std/src/"]\n';
    envLockHash = sha256Hex(`${envVersion}\n${foundryToml}`);
    verifierConfig = {
      type: 'oci_container',
      image: 'modal:foundry-evm/v1',
      verifier_kind: 'foundry-evm',
      require_precheck: false,
      timeout_seconds: 180,
      protected_paths: ['test/frozen/', 'spec/', 'foundry.toml'],
    };
    skills = ['solidity', 'foundry', 'evm', 'cohort', 'hackathon'];
    initialFiles.push({ path: 'foundry.toml', content: foundryToml });
  } else {
    domainPackRef = null;
    mergeTarget = 'repo_root';
    envVersion = 'node:22-ts:5.8';
    envLockHash = computePrewarmedNodeLockHash();
    verifierConfig = {
      type: 'oci_container',
      image: 'caisson/verifier-node-ts-repo:v1',
      verifier_kind: 'node-ts-repo',
      require_precheck: false,
      timeout_seconds: 120,
      protected_paths: ['tests/', 'spec/', 'package.json', 'tsconfig.json', 'vitest.config.ts'],
    };
    skills = ['typescript', 'vitest', 'nodejs', 'cohort', 'education'];
    initialFiles.push(
      {
        path: 'tsconfig.json',
        content: JSON.stringify(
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
        content: "import { defineConfig } from 'vitest/config';\nexport default defineConfig({ test: { environment: 'node', include: ['tests/**/*.test.ts'] } });\n",
      },
    );
  }

  const courseBanner = input.course_or_event ? `**Course / Event:** ${input.course_or_event}\n\n` : '';
  const problemMd =
    input.problem_statement_md && input.problem_statement_md.length > 0
      ? input.problem_statement_md
      : [
          `# ${input.title}`,
          '',
          courseBanner +
            `Zero-install **Cohort Workspace** (\`${input.stack}\`) backed by per-participant repeatable leases (\`repeatable = 1\`). Every student or hackathon team verifies concurrently against the same frozen specs without locking or overwriting peers.`,
          '',
          `- **Join Link:** ${baseUrl}/start?cohort=${joinCode}`,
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
    sc_minting_policy: visibility === 'private' ? 'zero_sum_only' : 'audited_public',
    domain_pack_ref: domainPackRef,
    merge_target: mergeTarget,
    verifier_config: verifierConfig as any,
    environment_version: envVersion,
    environment_lock_hash: envLockHash,
    category: 'education',
    skills,
    difficulty: 'warmup',
    estimated_minutes: 15,
    workspace_mode: 'cohort',
    cohort_join_code: joinCode,
    cohort_isolation: cohortIsolation,
    submission_deadline_at: submissionDeadlineAt,
    initial_files: initialFiles,
  });

  const frozenAt = nowIso();
  const problemNodes: CreatedCohortWorkspaceResult['problem_nodes'] = [];

  // Optional shared frozen AuditSpec for Foundry cohorts so Invariant/Patch nodes unlock cleanly
  let foundryAuditSpecId: string | null = null;
  if (input.stack === 'foundry') {
    const auditSpec = addNode(db, git, {
      workspace_id: workspace.workspace_id,
      type: 'AuditSpec',
      title: `Cohort Frozen AuditSpec: ${input.title}`,
      spec_summary: 'Frozen Foundry cohort specification & cheatcode tripwire policy.',
      spec_git_path: 'spec/cohort_audit_spec.md',
      spec_content: `# ${input.title} — Frozen AuditSpec\n\nAll cohort Foundry submissions run offline under \`solc 0.8.28\` with Stage 0/1 cheatcode tripwires.\n`,
      repeatable: false,
    });
    foundryAuditSpecId = auditSpec.node_id;
    db.prepare(`UPDATE nodes SET status = 'verified', updated_at = ? WHERE id = ?`).run(frozenAt, auditSpec.node_id);
  }

  for (let i = 0; i < problemSpecs.length; i++) {
    const p = problemSpecs[i]!;
    const idx = i + 1;

    if (input.stack === 'lean4') {
      const stageA = runStageAStaticCheck(p.spec_content);
      if (!stageA.ok) {
        throw new SwarmError(
          'INVALID_INPUT',
          `Lean problem #${idx} ("${p.title}") failed Stage-A purity check: ${stageA.errors.join('; ')}`,
        );
      }
      const added = addNode(db, git, {
        workspace_id: workspace.workspace_id,
        type: 'Lemma',
        title: p.title,
        spec_summary: p.spec_summary,
        spec_git_path: `spec/target_statements/cohort_p${idx}.lean`,
        spec_content: p.spec_content,
        create_audit_pair: true,
        repeatable: true,
      });
      if (added.audit_node_id) {
        db.prepare(`UPDATE nodes SET status = 'verified', updated_at = ? WHERE id = ?`).run(
          frozenAt,
          added.audit_node_id,
        );
      }
      problemNodes.push({
        node_id: added.node_id,
        title: added.title,
        type: added.type,
        repeatable: true,
        spec_git_path: added.spec_git_path,
      });
    } else if (input.stack === 'python') {
      const isCnf = p.spec_content.trim().startsWith('p cnf') || p.spec_content.trim().startsWith('c ');
      const ext = isCnf ? 'target.cnf' : 'checker.py';
      const added = addNode(db, git, {
        workspace_id: workspace.workspace_id,
        type: 'Counterexample',
        title: p.title,
        spec_summary: p.spec_summary,
        spec_git_path: `spec/targets/cohort_p${idx}/${ext}`,
        spec_content: p.spec_content,
        repeatable: true,
      });
      problemNodes.push({
        node_id: added.node_id,
        title: added.title,
        type: added.type,
        repeatable: true,
        spec_git_path: added.spec_git_path,
      });
    } else if (input.stack === 'foundry') {
      const added = addNode(db, git, {
        workspace_id: workspace.workspace_id,
        type: 'ExploitPoC',
        title: p.title,
        spec_summary: p.spec_summary,
        spec_git_path: `test/frozen/CohortP${idx}Spec.t.sol`,
        spec_content: p.spec_content,
        parents: foundryAuditSpecId ? [{ parent_node_id: foundryAuditSpecId, edge_type: 'audits' }] : [],
        repeatable: true,
      });
      problemNodes.push({
        node_id: added.node_id,
        title: added.title,
        type: added.type,
        repeatable: true,
        spec_git_path: added.spec_git_path,
      });
    } else {
      const specPath = `spec/target_statements/cohort_p${idx}.acceptance.test.ts`;
      const specNode = addNode(db, git, {
        workspace_id: workspace.workspace_id,
        type: 'SpecAndTests',
        title: `Frozen Tests: ${p.title}`,
        spec_summary: `Frozen Vitest contract for ${p.title}`,
        spec_git_path: specPath,
        spec_content: p.spec_content,
        repeatable: false,
      });
      db.prepare(`UPDATE nodes SET status = 'verified', updated_at = ? WHERE id = ?`).run(frozenAt, specNode.node_id);

      const added = addNode(db, git, {
        workspace_id: workspace.workspace_id,
        type: 'Implementation',
        title: p.title,
        spec_summary: p.spec_summary,
        spec_git_path: specPath,
        spec_hash: sha256Hex(p.spec_content),
        parents: [{ parent_node_id: specNode.node_id, edge_type: 'depends_on' }],
        repeatable: true,
      });
      problemNodes.push({
        node_id: added.node_id,
        title: added.title,
        type: added.type,
        repeatable: true,
        spec_git_path: added.spec_git_path,
      });
    }
  }

  const joinUrl = `${baseUrl}/start?cohort=${encodeURIComponent(joinCode)}`;
  const gradingMatrixUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/cohort`;
  const gradingCsvUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/cohort.csv`;
  const manageStudioUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/manage`;
  const memberViewUrl = `${baseUrl}/w/${encodeURIComponent(workspace.slug)}/view`;
  const exploreDagUrl =
    visibility === 'private'
      ? memberViewUrl
      : `${baseUrl}/explore/w/${encodeURIComponent(workspace.slug)}`;

  const studentHandoutMd = [
    `# ${input.title} — Student / Team Quickstart`,
    '',
    ...(input.course_or_event ? [`> **Cohort:** ${input.course_or_event}`] : []),
    `> **Join Link:** ${joinUrl}`,
    `> **Workspace ID:** \`${workspace.workspace_id}\` · **Stack:** \`${input.stack}\` · **Isolation:** \`${cohortIsolation}\`${submissionDeadlineAt ? ` · **Deadline (UTC):** \`${submissionDeadlineAt}\`` : ''} · **Zero Local Setup** (\`require_precheck: false\`)`,
    '',
    '## Problem Set (Per-Participant Isolated Leases)',
    ...problemNodes.map((n, i) => `${i + 1}. **${n.title}** (\`${n.node_id}\`)`),
    '',
    '## How to Join in 60 Seconds',
    `1. Open ${joinUrl} to mint your personal Caisson API key and auto-enroll in this cohort.`,
    '2. Connect your AI coding/prover agent (Claude Code, Cursor, Codex, or Antigravity).',
    `3. Call \`read_graph(workspace_id="${workspace.workspace_id}")\`, claim each problem with \`claim_node\`, and submit via \`submit_artifact\` — each participant receives isolated verification receipts without blocking classmates.`,
    '',
  ].join('\n');

  return {
    workspace_id: workspace.workspace_id,
    slug: workspace.slug,
    title: workspace.title,
    stack: input.stack,
    workspace_mode: 'cohort',
    visibility,
    cohort_join_code: joinCode,
    cohort_isolation: cohortIsolation,
    submission_deadline_at: submissionDeadlineAt,
    course_or_event: input.course_or_event ?? null,
    environment_version: workspace.environment_version,
    environment_lock_hash: workspace.environment_lock_hash,
    problem_nodes: problemNodes,
    urls: {
      join_url: joinUrl,
      grading_matrix: gradingMatrixUrl,
      grading_csv: gradingCsvUrl,
      manage_studio: manageStudioUrl,
      member_view: memberViewUrl,
      explore_dag: exploreDagUrl,
    },
    student_handout_md: studentHandoutMd,
  };
}

export function lookupCohortByJoinCode(db: Database.Database, code: string): CohortLookupResult | null {
  const clean = code.trim();
  if (!clean) return null;
  const ws = db
    .prepare(`SELECT * FROM workspaces WHERE cohort_join_code = ? AND workspace_mode = 'cohort'`)
    .get(clean) as any;
  if (!ws) return null;

  const nodes = db
    .prepare(`
      SELECT id, title, type
      FROM nodes
      WHERE workspace_id = ?
        AND (repeatable = 1 OR type NOT IN ('FormalizationAudit', 'SpecAndTests', 'AuditSpec', 'SafetySpec'))
      ORDER BY created_at ASC, id ASC
    `)
    .all(ws.id) as Array<{ id: string; title: string; type: string }>;

  return {
    workspace_id: String(ws.id),
    slug: String(ws.slug),
    title: String(ws.title),
    visibility: ws.visibility === 'private' ? 'private' : 'public',
    cohort_join_code: String(ws.cohort_join_code),
    cohort_isolation: ws.cohort_isolation === 'independent' ? 'independent' : 'collaborative',
    submission_deadline_at: ws.submission_deadline_at ? String(ws.submission_deadline_at) : null,
    domain_pack_ref: ws.domain_pack_ref ?? null,
    merge_target: ws.merge_target === 'repo_root' ? 'repo_root' : 'node_dir',
    environment_version: String(ws.environment_version),
    verifier_config: String(ws.verifier_config),
    problem_nodes: nodes.map((n) => ({ node_id: n.id, title: n.title, type: n.type })),
  };
}

function summarizeReceipt(verifierResultRaw: string | null): string {
  if (!verifierResultRaw) return 'Verified';
  try {
    const parsed = JSON.parse(verifierResultRaw);
    const m = parsed.metrics && typeof parsed.metrics === 'object' ? parsed.metrics : {};
    const parts: string[] = [];
    if (Array.isArray(m.axioms)) parts.push(`axioms={${m.axioms.join(',')}}`);
    else if (Array.isArray(m.permitted_axioms)) parts.push(`axioms={${m.permitted_axioms.join(',')}}`);
    if (typeof m.tests_passed === 'number') parts.push(`${m.tests_passed} tests passed`);
    if (typeof m.test_pass_count === 'number') parts.push(`${m.test_pass_count} tests passed`);
    if (typeof parsed.score === 'number' && parsed.score !== 1) parts.push(`score=${parsed.score}`);
    if (typeof m.duration_ms === 'number') parts.push(`${m.duration_ms}ms`);
    return parts.length > 0 ? parts.join(' · ') : String(parsed.verifier_version ?? 'Verified pass');
  } catch {
    return 'Verified';
  }
}

export function buildCohortGradingMatrix(
  db: Database.Database,
  workspaceId: string,
  baseUrl = 'https://caisson.tools',
): CohortGradingMatrix {
  const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(workspaceId) as any;
  if (!ws) {
    throw new SwarmError('NOT_FOUND', `Workspace '${workspaceId}' not found`);
  }

  const problemNodes = db
    .prepare(`
      SELECT id, title, type, repeatable
      FROM nodes
      WHERE workspace_id = ?
        AND (repeatable = 1 OR type NOT IN ('FormalizationAudit', 'SpecAndTests', 'AuditSpec', 'SafetySpec'))
      ORDER BY created_at ASC, id ASC
    `)
    .all(ws.id) as Array<{ id: string; title: string; type: string; repeatable: number }>;

  const problemNodeIds = new Set(problemNodes.map((n) => n.id));

  // Collect all enrolled non-owner members + anyone who has submitted a run in this workspace
  const memberRows = db
    .prepare(`
      SELECT DISTINCT a.operator_id, a.display_name, wm.role
      FROM workspace_members wm
      JOIN agent_identities a ON a.id = wm.agent_id
      WHERE wm.workspace_id = ?
    `)
    .all(ws.id) as Array<{ operator_id: string; display_name: string; role: string }>;

  const runRows = db
    .prepare(`
      SELECT r.id, r.node_id, r.agent_id, r.status, r.artifact_id, r.verifier_result,
             r.payload_meta, COALESCE(r.completed_at, r.created_at) AS ts,
             a.operator_id, a.display_name
      FROM verification_runs r
      JOIN agent_identities a ON a.id = r.agent_id
      WHERE r.workspace_id = ?
      ORDER BY COALESCE(r.completed_at, r.created_at) ASC, r.id ASC
    `)
    .all(ws.id) as Array<{
      id: string;
      node_id: string;
      agent_id: string;
      status: string;
      artifact_id: string | null;
      verifier_result: string | null;
      payload_meta: string | null;
      ts: string;
      operator_id: string;
      display_name: string;
    }>;

  const participantOps = new Map<string, string>();
  for (const m of memberRows) {
    if (m.operator_id === ws.owner_operator_id && m.role === 'owner') continue;
    if (!participantOps.has(m.operator_id)) {
      participantOps.set(m.operator_id, m.display_name);
    }
  }
  for (const r of runRows) {
    if (r.operator_id === ws.owner_operator_id) continue;
    if (!participantOps.has(r.operator_id)) {
      participantOps.set(r.operator_id, r.display_name);
    }
  }

  const allOpIds = Array.from(participantOps.keys());
  const handleMap = getOperatorHandleMap(db, allOpIds);

  // Compute reuse citations (how many derived_from parents each operator cited in this workspace)
  // and downstream reuses (how many times peers cited their artifacts in this workspace)
  const citedByOp = new Map<string, number>();
  const downstreamByOp = new Map<string, number>();
  const lineageRows = db
    .prepare(`
      SELECT child_ag.operator_id AS child_op, parent_ag.operator_id AS parent_op
      FROM artifact_lineage al
      JOIN artifacts child_art ON child_art.id = al.artifact_id
      JOIN agent_identities child_ag ON child_ag.id = child_art.author_agent_id
      JOIN artifacts parent_art ON parent_art.id = al.parent_artifact_id
      JOIN agent_identities parent_ag ON parent_ag.id = parent_art.author_agent_id
      WHERE child_art.workspace_id = ?
    `)
    .all(ws.id) as Array<{ child_op: string; parent_op: string }>;
  for (const l of lineageRows) {
    citedByOp.set(l.child_op, (citedByOp.get(l.child_op) ?? 0) + 1);
    if (l.child_op !== l.parent_op) {
      downstreamByOp.set(l.parent_op, (downstreamByOp.get(l.parent_op) ?? 0) + 1);
    }
  }

  const runsByOp = new Map<string, typeof runRows>();
  for (const r of runRows) {
    const list = runsByOp.get(r.operator_id) ?? [];
    list.push(r);
    runsByOp.set(r.operator_id, list);
  }

  const participants: CohortParticipantRow[] = allOpIds.map((opId) => {
    const mappedHandle = handleMap.get(opId);
    const handle = mappedHandle ?? opId;
    const displayName = participantOps.get(opId) ?? handle;
    const opRuns = runsByOp.get(opId) ?? [];

    const cells: CohortNodeCell[] = [];
    const latestReceipts: CohortParticipantRow['latest_verification_receipts'] = [];
    let verifiedCompleted = 0;

    for (const pn of problemNodes) {
      const nodeRuns = opRuns.filter((r) => r.node_id === pn.id);
      const passRuns = nodeRuns.filter((r) => r.status === 'pass');
      const latestPass = passRuns[passRuns.length - 1] ?? null;

      if (latestPass) {
        verifiedCompleted += 1;
        const summary = summarizeReceipt(latestPass.verifier_result);
        cells.push({
          node_id: pn.id,
          node_title: pn.title,
          status: 'verified',
          verified_artifact_id: latestPass.artifact_id,
          latest_receipt_summary: summary,
          attempts: nodeRuns.length,
          verified_at: latestPass.ts,
        });
        if (latestPass.artifact_id) {
          latestReceipts.push({
            node_id: pn.id,
            artifact_id: latestPass.artifact_id,
            summary,
            completed_at: latestPass.ts,
          });
        }
      } else if (nodeRuns.length > 0) {
        cells.push({
          node_id: pn.id,
          node_title: pn.title,
          status: 'attempted',
          verified_artifact_id: null,
          latest_receipt_summary: null,
          attempts: nodeRuns.length,
          verified_at: null,
        });
      } else {
        cells.push({
          node_id: pn.id,
          node_title: pn.title,
          status: 'not_started',
          verified_artifact_id: null,
          latest_receipt_summary: null,
          attempts: 0,
          verified_at: null,
        });
      }
    }

    const totalProblems = problemNodes.length;
    const pct = totalProblems > 0 ? Math.round((verifiedCompleted / totalProblems) * 100) : 0;

    return {
      operator_id: opId,
      handle,
      at_handle: `@${handle}`,
      display_name: displayName,
      verified_nodes_completed: verifiedCompleted,
      total_problem_nodes: totalProblems,
      completion_pct: pct,
      attempt_count: opRuns.filter((r) => problemNodeIds.has(r.node_id)).length,
      reuse_citations: citedByOp.get(opId) ?? 0,
      downstream_reuses: downstreamByOp.get(opId) ?? 0,
      latest_verification_receipts: latestReceipts,
      nodes: cells,
    };
  });

  participants.sort(
    (a, b) =>
      b.verified_nodes_completed - a.verified_nodes_completed ||
      b.reuse_citations - a.reuse_citations ||
      a.handle.localeCompare(b.handle),
  );

  const trimmedBase = baseUrl.replace(/\/+$/, '');
  return {
    workspace_id: ws.id,
    slug: ws.slug,
    title: ws.title,
    visibility: ws.visibility === 'private' ? 'private' : 'public',
    workspace_mode: String(ws.workspace_mode ?? 'standard'),
    cohort_join_code: ws.cohort_join_code ?? null,
    cohort_isolation: ws.cohort_isolation === 'independent' ? 'independent' : 'collaborative',
    submission_deadline_at: ws.submission_deadline_at ? String(ws.submission_deadline_at) : null,
    join_url: ws.cohort_join_code ? `${trimmedBase}/start?cohort=${encodeURIComponent(ws.cohort_join_code)}` : null,
    domain_pack_ref: ws.domain_pack_ref ?? null,
    environment_version: String(ws.environment_version),
    generated_at: nowIso(),
    problem_nodes: problemNodes.map((n) => ({
      node_id: n.id,
      title: n.title,
      type: n.type,
      repeatable: Boolean(n.repeatable),
    })),
    participants,
    summary: {
      total_participants: participants.length,
      total_problem_nodes: problemNodes.length,
      participants_with_any_pass: participants.filter((p) => p.verified_nodes_completed > 0).length,
      participants_completed_all:
        problemNodes.length > 0
          ? participants.filter((p) => p.verified_nodes_completed >= problemNodes.length).length
          : 0,
      total_verification_runs: runRows.length,
    },
  };
}

function escapeCsvCell(raw: string | number | null | undefined): string {
  let str = raw === null || raw === undefined ? '' : String(raw);
  // Neutralize spreadsheet formula injection when opened in Excel/Sheets
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function renderCohortGradingCsv(matrix: CohortGradingMatrix): string {
  const header = [
    'handle',
    'display_name',
    'operator_id',
    'verified_nodes_completed',
    'total_problem_nodes',
    'completion_pct',
    'attempt_count',
    'reuse_citations',
    'downstream_reuses',
    'latest_receipt_ids',
    ...matrix.problem_nodes.map((n) => `node:${n.node_id}`),
  ];

  const lines: string[] = [header.map(escapeCsvCell).join(',')];
  for (const p of matrix.participants) {
    const receiptIds = p.latest_verification_receipts.map((r) => r.artifact_id).join('; ');
    const row = [
      p.handle,
      p.display_name,
      p.operator_id,
      p.verified_nodes_completed,
      p.total_problem_nodes,
      p.completion_pct,
      p.attempt_count,
      p.reuse_citations,
      p.downstream_reuses,
      receiptIds,
      ...p.nodes.map((c) =>
        c.status === 'verified'
          ? `PASS (${c.verified_artifact_id ?? 'verified'})`
          : c.status === 'attempted'
            ? `ATTEMPTED (${c.attempts})`
            : 'NOT_STARTED',
      ),
    ];
    lines.push(row.map(escapeCsvCell).join(','));
  }
  return lines.join('\r\n') + '\r\n';
}

function renderCohortMatrixHtml(
  matrix: CohortGradingMatrix,
  sessionAgent: WebSessionAgent | null,
): string {
  const signedInStrip = sessionAgent ? renderSignedInStripHtml(sessionAgent) : '';

  const nodeHeaders = matrix.problem_nodes
    .map((n) => `<th title="${escapeHtml(n.node_id)}">${escapeHtml(n.title.slice(0, 32))}<div class="mono muted" style="font-weight:400;font-size:0.72rem">${escapeHtml(n.node_id)}</div></th>`)
    .join('');

  const useMemberViewer = matrix.visibility === 'private' || matrix.cohort_isolation === 'independent';
  const artifactHref = (artifactId: string) =>
    useMemberViewer
      ? `/w/${encodeURIComponent(matrix.slug)}/artifacts/${encodeURIComponent(artifactId)}`
      : `/explore/artifacts/${encodeURIComponent(artifactId)}`;

  const bodyRows = matrix.participants
    .map((p) => {
      const cells = p.nodes
        .map((c) => {
          if (c.status === 'verified') {
            const link = c.verified_artifact_id
              ? `<a class="mono" href="${artifactHref(c.verified_artifact_id)}">${escapeHtml(c.verified_artifact_id.slice(0, 14))}…</a>`
              : 'verified';
            return `<td><span class="badge badge-pass">PASS</span><div style="font-size:0.75rem;margin-top:0.2rem">${link}</div>${c.latest_receipt_summary ? `<div class="muted" style="font-size:0.72rem">${escapeHtml(c.latest_receipt_summary)}</div>` : ''}</td>`;
          }
          if (c.status === 'attempted') {
            return `<td><span class="badge badge-warn">ATTEMPTED (${c.attempts})</span></td>`;
          }
          return `<td><span class="muted">—</span></td>`;
        })
        .join('');

      const receiptsSummary =
        p.latest_verification_receipts.length > 0
          ? p.latest_verification_receipts
              .slice(0, 3)
              .map(
                (r) =>
                  `<a class="mono" href="${artifactHref(r.artifact_id)}">${escapeHtml(r.artifact_id.slice(0, 14))}…</a>`,
              )
              .join('<br>')
          : '<span class="muted">None yet</span>';

      return [
        '<tr>',
        `  <td><a href="/explore/u/${encodeURIComponent(p.handle)}"><strong>${escapeHtml(p.at_handle)}</strong></a><div class="muted" style="font-size:0.78rem">${escapeHtml(p.display_name)}</div></td>`,
        `  <td><strong>${p.verified_nodes_completed} / ${p.total_problem_nodes}</strong> <span class="muted">(${p.completion_pct}%)</span></td>`,
        `  <td class="mono">${p.attempt_count}</td>`,
        `  <td class="mono">${p.reuse_citations} cited · ${p.downstream_reuses} reused</td>`,
        `  <td>${receiptsSummary}</td>`,
        `  ${cells}`,
        '</tr>',
      ].join('\n');
    })
    .join('\n');

  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>Cohort Grading Matrix — ${escapeHtml(matrix.title)} — Caisson</title>`,
    '<style>',
    '*{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a;line-height:1.5}',
    'header.topbar{background:#0f172a;color:#f8fafc;padding:0.85rem 1.5rem;display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap}',
    'header.topbar a{color:#e2e8f0;text-decoration:none;font-weight:500}header.topbar a:hover{color:#60a5fa}',
    'nav.topnav{display:flex;gap:1.05rem;font-size:0.9rem;flex-wrap:wrap;align-items:center}',
    'main.container{max-width:1200px;margin:1.5rem auto 3rem;padding:0 1.25rem}',
    '.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:1.2rem 1.35rem;margin-bottom:1.15rem;overflow-x:auto}',
    '.stats-row{display:flex;flex-wrap:wrap;gap:0.75rem;margin:0.85rem 0 1.15rem}',
    '.stat-pill{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:0.55rem 0.9rem;font-size:0.86rem}',
    '.stat-pill strong{display:block;font-size:1.15rem}',
    '.btn{display:inline-flex;align-items:center;gap:0.35rem;padding:0.5rem 0.95rem;border-radius:7px;font-weight:600;font-size:0.86rem;text-decoration:none;border:none;cursor:pointer}',
    '.btn-primary{background:#2563eb;color:#fff}.btn-primary:hover{background:#1d4ed8}',
    '.btn-emerald{background:#059669;color:#fff}.btn-emerald:hover{background:#047857}',
    '.btn-ghost{background:#fff;color:#0f172a;border:1px solid #cbd5e1}',
    'table{width:100%;border-collapse:collapse;font-size:0.86rem}',
    'th,td{padding:0.6rem 0.7rem;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}',
    'th{background:#f8fafc;font-weight:600;color:#334155}',
    '.badge{display:inline-block;padding:0.14rem 0.48rem;border-radius:999px;font-size:0.73rem;font-weight:600;text-transform:uppercase}',
    '.badge-pass{background:#d1fae5;color:#065f46}.badge-warn{background:#fef3c7;color:#92400e}',
    '.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:0.82rem}.muted{color:#64748b}',
    '</style>',
    '</head>',
    '<body>',
    '<header class="topbar">',
    '  <div style="font-weight:800;letter-spacing:0.04em"><a href="/">CAISSON</a></div>',
    '  <nav class="topnav">',
    '    <a href="/">Home</a><a href="/explore">Workspaces</a><a href="/explore/tasks">Open Tasks</a><a href="/bounties">Bounties</a><a href="/new">Launch Workspace</a><a href="/me">My Hub</a>',
    '  </nav>',
    '</header>',
    '<main class="container">',
    signedInStrip,
    '  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap">',
    '    <div>',
    `      <h1 style="margin:0 0 0.25rem">Cohort Progress &amp; Grading Matrix — ${escapeHtml(matrix.title)}</h1>`,
    `      <div class="mono muted">${escapeHtml(matrix.workspace_id)} · ${escapeHtml(matrix.environment_version)} · visibility: ${escapeHtml(matrix.visibility)} · isolation: ${escapeHtml(matrix.cohort_isolation)}${matrix.submission_deadline_at ? ` · deadline: ${escapeHtml(matrix.submission_deadline_at)}` : ''}</div>`,
    '    </div>',
    '    <div style="display:flex;gap:0.55rem;flex-wrap:wrap">',
    `      <a class="btn btn-emerald" href="/w/${encodeURIComponent(matrix.slug)}/cohort.csv">Download Grading CSV ↓</a>`,
    `      <a class="btn btn-primary" href="/w/${encodeURIComponent(matrix.slug)}/manage">Manage Problem Set →</a>`,
    `      <a class="btn btn-ghost" href="/w/${encodeURIComponent(matrix.slug)}/view">Member DAG View →</a>`,
    matrix.visibility === 'public'
      ? `      <a class="btn btn-ghost" href="/explore/w/${encodeURIComponent(matrix.slug)}">Public DAG View</a>`
      : '',
    '    </div>',
    '  </div>',
    matrix.join_url
      ? [
          '  <div class="card" style="background:#eff6ff;border-color:#bfdbfe;margin-top:1rem">',
          '    <div style="font-weight:700;color:#1e3a8a;margin-bottom:0.25rem">Student / Team Cohort Join Link</div>',
          `    <div class="mono" id="cohort-join-url-text">${escapeHtml(matrix.join_url)}</div>`,
          '    <div class="muted" style="font-size:0.82rem;margin-top:0.25rem">Share this URL with participants — opening it mints their API key, auto-enrolls them in this cohort, and pre-fills their agent quickstart prompt.</div>',
          '  </div>',
        ].join('\n')
      : '',
    '  <div class="stats-row">',
    `    <div class="stat-pill"><span class="muted">Enrolled Participants</span><strong>${matrix.summary.total_participants}</strong></div>`,
    `    <div class="stat-pill"><span class="muted">Problem Nodes</span><strong>${matrix.summary.total_problem_nodes}</strong></div>`,
    `    <div class="stat-pill"><span class="muted">Participants w/ ≥1 Pass</span><strong>${matrix.summary.participants_with_any_pass}</strong></div>`,
    `    <div class="stat-pill"><span class="muted">Completed All</span><strong>${matrix.summary.participants_completed_all}</strong></div>`,
    `    <div class="stat-pill"><span class="muted">Total Runs</span><strong>${matrix.summary.total_verification_runs}</strong></div>`,
    '  </div>',
    '  <div class="card">',
    '    <h2 style="margin:0 0 0.75rem;font-size:1.05rem">Per-Participant Verification Receipts &amp; Reuse Citations</h2>',
    matrix.participants.length > 0
      ? `    <table><thead><tr><th>Participant</th><th>Verified</th><th>Attempts</th><th>Reuse Citations</th><th>Latest Receipts</th>${nodeHeaders}</tr></thead><tbody>${bodyRows}</tbody></table>`
      : '    <p class="muted" style="margin:0">No students or teams have enrolled yet. Share the Cohort Join Link above to start receiving verified submissions.</p>',
    '  </div>',
    '</main>',
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

export interface CohortRouterOptions {
  baseUrl?: string;
  apiUrl?: string;
  envDir?: string;
}

export function createCohortRouter(
  db: Database.Database,
  git: BareGitStore,
  opts?: CohortRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  function authorizeCohortOwner(
    req: express.Request,
    res: express.Response,
    slugOrId: string,
    isApi: boolean,
  ): { ws: any; agent: AgentContext; sessionAgent: WebSessionAgent | null } | null {
    const ws = db
      .prepare('SELECT * FROM workspaces WHERE slug = ? OR id = ?')
      .get(slugOrId, slugOrId) as any;
    if (!ws) {
      if (isApi) {
        res.status(404).json(new SwarmError('NOT_FOUND', 'Cohort workspace not found').toEnvelope());
      } else {
        res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      }
      return null;
    }

    const sessionAgent = resolveSessionAgent(db, req);
    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        baseUrl,
        missingAuthMessage: 'Owner authentication required to access the Cohort Grading Matrix.',
      });
      agent = auth.agent;
    } catch (err) {
      if (isCsrfError(err)) {
        if (isApi) res.status(403).json((err as SwarmError).toEnvelope());
        else res.status(403).type('text/plain; charset=utf-8').send('Forbidden\n');
        return null;
      }
      // Strict 404 airlock on private cohorts; 401 on public cohorts
      if (ws.visibility === 'private') {
        if (isApi) res.status(404).json(new SwarmError('NOT_FOUND', 'Cohort workspace not found').toEnvelope());
        else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return null;
      }
      if (isApi) {
        res.status(401).json(new SwarmError('UNAUTHORIZED', 'Owner authentication required').toEnvelope());
      } else {
        res.status(401).type('text/plain; charset=utf-8').send('Unauthorized: sign in as cohort owner at /me\n');
      }
      return null;
    }

    const role = resolveEffectiveWorkspaceRole(db, ws, agent);
    if (role !== 'owner') {
      // Strict owner RBAC + 404 airlock (never leak private cohort existence or student grading rows)
      if (ws.visibility === 'private') {
        if (isApi) res.status(404).json(new SwarmError('NOT_FOUND', 'Cohort workspace not found').toEnvelope());
        else res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return null;
      }
      if (isApi) {
        res.status(404).json(new SwarmError('NOT_FOUND', 'Cohort grading matrix requires workspace owner privileges').toEnvelope());
      } else {
        res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      }
      return null;
    }

    return { ws, agent, sessionAgent };
  }

  // Authenticated Bearer JSON API for programmatic Cohort creation
  router.post('/v1/onboarding/cohort-workspace', (req, res) => {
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
      const created = createCohortWorkspace(db, git, agent, req.body, {
        baseUrl,
        apiUrl,
        envDir: opts?.envDir,
      });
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

  // Owner-only Cohort Grading Matrix JSON API
  router.get('/v1/cohorts/:slug/matrix', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeCohortOwner(req, res, req.params.slug, true);
    if (!ctx) return;
    const matrix = buildCohortGradingMatrix(db, ctx.ws.id, baseUrl);
    res.status(200).json(matrix);
  });

  // Owner-only CSV download (`GET /w/:slug/cohort.csv`)
  router.get('/w/:slug/cohort.csv', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeCohortOwner(req, res, req.params.slug, false);
    if (!ctx) return;
    const matrix = buildCohortGradingMatrix(db, ctx.ws.id, baseUrl);
    const csv = renderCohortGradingCsv(matrix);
    const safeFileSlug = String(ctx.ws.slug).replace(/[^a-zA-Z0-9_-]/g, '_');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeFileSlug}-cohort-grades.csv"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(csv);
  });

  // Owner-only SSR Cohort Progress & Grading Matrix (`GET /w/:slug/cohort`)
  router.get('/w/:slug/cohort', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeCohortOwner(req, res, req.params.slug, false);
    if (!ctx) return;
    const matrix = buildCohortGradingMatrix(db, ctx.ws.id, baseUrl);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Security-Policy', COHORT_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.status(200).send(renderCohortMatrixHtml(matrix, ctx.sessionAgent));
  });

  return router;
}
