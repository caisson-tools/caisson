// src/web/workspaceManageRoutes.ts
// Epic 10 / Group 2 (U2-1 & U2-2) + Epic 11 / Group 2 (H2-1):
//   - GET  /w/:slug/manage                                : Owner/auditor SSR Multi-Node DAG & Workspace Studio
//   - POST /w/:slug/manage/nodes                          : Add task node + depends_on edges
//   - POST /w/:slug/manage/nodes/:nodeId/edit             : Edit unverified node (title, summary, spec, difficulty, est mins)
//   - POST /w/:slug/manage/nodes/:nodeId/deprecate        : Explicitly deprecate a node (preserves verified artifacts/lineage)
//   - POST /w/:slug/manage/nodes/:nodeId/delete           : Delete unverified typo'd node with zero artifacts/bounties
//   - POST /w/:slug/manage/nodes/:nodeId/release-lease    : Force-release a claimed/stuck node lease
//   - POST /w/:slug/manage/edges                          : Add acyclic DAG edge
//   - POST /w/:slug/manage/edges/remove                   : Remove a DAG edge cleanly
//   - POST /w/:slug/manage/settings                       : Update workspace settings (write-only PAT rotation, never echoed)
//   - POST /w/:slug/manage/archive                        : Archive or unarchive workspace (`workspaces.archived_at`)
//   - POST /w/:slug/manage/lean-lemma                     : Add Lean 4 lemma to math-lean4@v1 workspace
//   - POST /w/:slug/manage/audits/:auditNodeId/approve    : Approve & freeze an open FormalizationAudit draft
//   - POST /w/:slug/manage/sync-github                    : 1-click "Sync Repo HEAD from GitHub"
//   - POST /w/:slug/manage/invite                         : Mint scoped Teammate Invite Card
//   - POST /w/:slug/manage/members/role                   : Update workspace member role (owner-only)
//   - POST /v1/workspaces/:id/sync-github                 : Owner-only JSON API to resync GitHub HEAD on demand

import type Database from 'better-sqlite3';
import express from 'express';
import {
  addEdge,
  addMember,
  addNode,
  approveAudit,
  CohortIsolationSchema,
  deleteNode,
  deprecateNode,
  DifficultyTierSchema,
  forceReleaseNodeLease,
  listMembers,
  removeEdge,
  setWorkspaceArchived,
  updateNode,
  updateWorkspaceSettings,
  type CohortIsolation,
  type DifficultyTier,
} from '../admin/workspaceAdmin.js';
import { runStageAStaticCheck, type StageAResult } from '../audit/stageA.js';
import type { AgentContext } from '../auth/agentAuth.js';
import {
  authenticateWebRequest,
  isCsrfError,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import { nowIso, sha256Hex } from '../db/sqlite.js';
import { stripLeanCommentsAndStrings } from '../preflight/leanTripwire.js';
import type { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import {
  extractGitHubRepoFromVerifierConfig,
  importGitHubRepoSnapshot,
  isGitHubDispatchWorkspaceConfig,
} from '../worker/githubSync.js';
import { sanitizePublicRunLogs } from './explorer/index.js';
import { escapeHtml } from './explorer/renderers.js';
import { renderStudioProposalsSectionHtml } from './proposalRoutes.js';
import {
  mintScopedTeammateInvite,
  type MintedTeammateInviteResult,
} from './workspaceWizardRoutes.js';

const MANAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

const ALLOWED_STUDIO_NODE_TYPES = [
  'Implementation',
  'Lemma',
  'Counterexample',
  'SpecAndTests',
  'FormalizationAudit',
] as const;

type StudioNodeType = (typeof ALLOWED_STUDIO_NODE_TYPES)[number];
type WorkspaceRole = 'owner' | 'auditor' | 'contributor' | 'reader' | null;

const ROLE_RANK: Record<Exclude<WorkspaceRole, null>, number> = {
  owner: 0,
  auditor: 1,
  contributor: 2,
  reader: 3,
};

export interface WorkspaceManageRouterOptions {
  baseUrl?: string;
  apiUrl?: string;
  githubFetchImpl?: typeof globalThis.fetch;
}

function findWorkspaceBySlugOrId(db: Database.Database, slugOrId: string): any | null {
  const row = db
    .prepare('SELECT * FROM workspaces WHERE slug = ? OR id = ?')
    .get(slugOrId, slugOrId) as any;
  return row ?? null;
}

/**
 * Resolves the caller's highest role in a workspace (supporting workspace `owner_operator_id`
 * across linked devices as well as explicit `workspace_members` rows). Read-only demo tokens
 * never receive management privileges.
 */
export function resolveEffectiveWorkspaceRole(
  db: Database.Database,
  ws: { id: string; owner_operator_id: string },
  agent: AgentContext,
): WorkspaceRole {
  if (agent.readOnly) return null;
  if (ws.owner_operator_id === agent.operatorId) return 'owner';

  const rows = db
    .prepare(
      `SELECT wm.role
       FROM workspace_members wm
       JOIN agent_identities ag ON ag.id = wm.agent_id
       WHERE wm.workspace_id = ?
         AND (wm.agent_id = ? OR (ag.operator_id = ? AND ag.revoked_at IS NULL))`,
    )
    .all(ws.id, agent.agentId, agent.operatorId) as Array<{ role: Exclude<WorkspaceRole, null> }>;

  if (rows.length === 0) return null;
  rows.sort((a, b) => (ROLE_RANK[a.role] ?? 99) - (ROLE_RANK[b.role] ?? 99));
  return rows[0]?.role ?? null;
}

function parseStringListField(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return Array.from(
      new Set(
        raw
          .flatMap((v) => String(v ?? '').split(','))
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    );
  }
  if (typeof raw === 'string' && raw.trim()) {
    return Array.from(
      new Set(
        raw
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    );
  }
  return [];
}

function safeParseJson(raw: unknown): Record<string, any> {
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Validates a Lean 4 target lemma for multi-lemma workspace authoring.
 * When `allowCustomDefinitions` is false, enforces pure-Mathlib Stage-A rules (auto-freezable).
 * When `allowCustomDefinitions` is true, permits custom `def`/`structure`/`inductive` and creates
 * a pending `FormalizationAudit` draft requiring Stage C human sign-off.
 */
export function validateStudioLeanLemma(
  leanSource: string,
  allowCustomDefinitions: boolean,
): {
  ok: boolean;
  stage_a: StageAResult;
  target_declaration: string | null;
  errors: string[];
  warnings: string[];
} {
  const stageA = runStageAStaticCheck(leanSource, { allowCustomDefinitions });
  const errors = [...stageA.errors];
  const cleaned = stripLeanCommentsAndStrings(leanSource);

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

const STUDIO_CSS = `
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
main.container { max-width: 1080px; margin: 1.6rem auto 3.5rem; padding: 0 1.25rem; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem 1.4rem; margin-bottom: 1.2rem; }
.badge { display: inline-block; padding: 0.16rem 0.56rem; border-radius: 999px; font-size: 0.74rem; font-weight: 700; text-transform: uppercase; }
.badge-verified, .badge-owner { background: #d1fae5; color: #065f46; }
.badge-open, .badge-auditor { background: #dbeafe; color: #1e40af; }
.badge-claimed, .badge-private { background: #fef3c7; color: #92400e; }
.badge-public { background: #e0f2fe; color: #075985; }
.badge-muted { background: #f1f5f9; color: #334155; }
.alert { border-radius: 8px; padding: 0.85rem 1rem; margin-bottom: 1rem; font-size: 0.91rem; }
.alert-ok { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; }
.alert-warn { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }
.alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
form .field { margin-bottom: 0.85rem; }
form label { display: block; font-weight: 600; font-size: 0.87rem; margin-bottom: 0.25rem; }
form input[type="text"], form input[type="number"], form input[type="password"], form textarea, form select {
  width: 100%; padding: 0.54rem 0.7rem; border: 1px solid #cbd5e1; border-radius: 7px; font-size: 0.91rem; background: #fff; color: var(--text);
}
form textarea.code-input { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.83rem; min-height: 150px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.85rem; }
.check-grid { display: flex; flex-wrap: wrap; gap: 0.65rem; padding: 0.55rem 0.7rem; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 7px; }
.check-item { display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.84rem; font-weight: 500; cursor: pointer; }
button.btn-primary { background: var(--accent); color: #fff; border: none; border-radius: 8px; padding: 0.62rem 1.15rem; font-size: 0.9rem; font-weight: 600; cursor: pointer; }
button.btn-primary:hover { background: #1d4ed8; }
button.btn-emerald { background: var(--emerald); color: #fff; border: none; border-radius: 8px; padding: 0.62rem 1.15rem; font-size: 0.9rem; font-weight: 600; cursor: pointer; }
button.btn-emerald:hover { background: #047857; }
button.btn-sm { background: #f1f5f9; color: #0f172a; border: 1px solid #cbd5e1; border-radius: 6px; padding: 0.25rem 0.6rem; font-size: 0.78rem; font-weight: 600; cursor: pointer; }
button.btn-sm:hover { background: #e2e8f0; }
button.btn-danger-sm { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; border-radius: 6px; padding: 0.25rem 0.6rem; font-size: 0.78rem; font-weight: 600; cursor: pointer; }
button.btn-danger-sm:hover { background: #fee2e2; }
button.btn-warn-sm { background: #fffbeb; color: #92400e; border: 1px solid #fde68a; border-radius: 6px; padding: 0.25rem 0.6rem; font-size: 0.78rem; font-weight: 600; cursor: pointer; }
button.btn-warn-sm:hover { background: #fef3c7; }
.badge-archived, .badge-dead_end, .badge-fail { background: #fee2e2; color: #991b1b; }
.badge-pass { background: #d1fae5; color: #065f46; }
.badge-running, .badge-queued { background: #e0f2fe; color: #075985; }
.action-row { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; margin-top: 0.35rem; }
details.inline-edit { margin-top: 0.45rem; }
details.inline-edit summary { cursor: pointer; font-size: 0.8rem; font-weight: 600; color: var(--accent); }
details.inline-edit .edit-box { margin-top: 0.45rem; padding: 0.75rem; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; }
button.copy-btn { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 0.24rem 0.6rem; font-size: 0.78rem; font-weight: 600; cursor: pointer; }
.code-hdr { display: flex; justify-content: space-between; align-items: center; margin-top: 0.7rem; margin-bottom: 0.25rem; font-size: 0.85rem; font-weight: 600; }
pre.code-block { background: var(--code-bg); color: var(--code-fg); padding: 0.85rem 1rem; border-radius: 8px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; line-height: 1.46; margin: 0.25rem 0 0.75rem; white-space: pre-wrap; word-break: break-word; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; padding: 0.52rem 0.6rem; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-size: 0.76rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.03em; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.83rem; }
.muted { color: var(--muted); font-size: 0.87rem; }
.link-row { display: flex; flex-wrap: wrap; gap: 0.9rem; margin: 0.5rem 0 1rem; font-size: 0.89rem; font-weight: 600; }
footer.foot { text-align: center; font-size: 0.82rem; color: var(--muted); padding: 1.5rem; }
`;

function renderStudioShell(title: string, bodyHtml: string): string {
  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>${escapeHtml(title)} — Caisson Studio</title>`,
    `<style>${STUDIO_CSS}</style>`,
    '</head>',
    '<body>',
    '<header class="topbar">',
    '  <div class="brand"><a href="/">CAISSON</a></div>',
    '  <nav class="topnav">',
    '    <a href="/">Home</a>',
    '    <a href="/explore">Workspaces</a>',
    '    <a href="/explore/tasks">Open Tasks</a>',
    '    <a href="/bounties">Bounties</a>',
    '    <a href="/new">Launch Workspace</a>',
    '    <a href="/explore/leaderboard">Leaderboard</a>',
    '    <a href="/pricing">Pricing</a>',
    '    <a href="/me">My Hub</a>',
    '    <a href="/docs/quickstart.md">Docs</a>',
    '    <a href="/start">Get API Key</a>',
    '  </nav>',
    '</header>',
    '<main class="container">',
    bodyHtml,
    '</main>',
    '<footer class="foot">Caisson Workspace &amp; Multi-Node DAG Management Studio · Strict Owner/Auditor RBAC · CSRF Protected</footer>',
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

function renderManageSignInPrompt(slug: string, title: string, message?: string): string {
  const errHtml = message
    ? `<div class="alert alert-err"><strong>Access required:</strong> ${escapeHtml(message)}</div>`
    : '';
  return renderStudioShell(
    `Manage ${title}`,
    [
      `<h1 style="margin:0 0 0.35rem">Workspace Management Studio · <code class="mono">${escapeHtml(slug)}</code></h1>`,
      errHtml,
      '<div class="card">',
      '  <p style="margin:0 0 0.85rem">Sign in to your owner or auditor account at <a href="/me"><strong>My Hub (/me)</strong></a> (or send <code class="mono">Authorization: Bearer &lt;OWNER_TOKEN&gt;</code>) to manage DAG nodes, edges, GitHub sync, and team members for this workspace.</p>',
      '  <div class="link-row">',
      '    <a href="/me">Sign in at /me →</a>',
      `    <a href="/explore/w/${encodeURIComponent(slug)}">Back to Public DAG Explorer</a>`,
      '  </div>',
      '</div>',
    ].join('\n'),
  );
}

function formatDatetimeLocalValue(iso: string | null | undefined): string {
  if (!iso || typeof iso !== 'string') return '';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return '';
  return new Date(ms).toISOString().slice(0, 16);
}

function renderWorkspaceManageStudioHtml(opts: {
  db: Database.Database;
  git: BareGitStore;
  ws: any;
  role: 'owner' | 'auditor';
  sessionAgent: WebSessionAgent | null;
  notice?: string;
  warningNotice?: string;
  errorMessage?: string;
  validationErrors?: string[];
  mintedInvite?: MintedTeammateInviteResult;
}): string {
  const { db, git, ws, role, sessionAgent } = opts;
  const isOwner = role === 'owner';
  const isLeanWorkspace = Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4'));
  const verifierCfg = safeParseJson(ws.verifier_config);
  const githubRepo = extractGitHubRepoFromVerifierConfig(verifierCfg);
  const isGitHubRepoWs = Boolean(githubRepo || isGitHubDispatchWorkspaceConfig(verifierCfg));
  const hasWebhookSecret = Boolean(
    typeof verifierCfg.webhook_secret === 'string' && verifierCfg.webhook_secret.trim().length > 0,
  );
  const lastSync = verifierCfg.last_github_sync && typeof verifierCfg.last_github_sync === 'object'
    ? verifierCfg.last_github_sync
    : null;

  const nodes = db
    .prepare(
      `SELECT id, type, status, title, spec_summary, spec_git_path, difficulty, estimated_minutes,
              claim_agent_id, claim_expires_at, claim_intent_summary, verifier_result, updated_at
       FROM nodes WHERE workspace_id = ? ORDER BY created_at ASC, id ASC`,
    )
    .all(ws.id) as any[];

  const practiceLeasesByNode = new Map<string, Array<{ agent_id: string; expires_at: string }>>();
  try {
    const pRows = db
      .prepare(
        `SELECT pl.node_id, pl.agent_id, pl.expires_at
         FROM node_practice_leases pl
         JOIN nodes n ON n.id = pl.node_id
         WHERE n.workspace_id = ?
         ORDER BY pl.expires_at DESC`,
      )
      .all(ws.id) as Array<{ node_id: string; agent_id: string; expires_at: string }>;
    for (const r of pRows) {
      const arr = practiceLeasesByNode.get(r.node_id) ?? [];
      arr.push({ agent_id: r.agent_id, expires_at: r.expires_at });
      practiceLeasesByNode.set(r.node_id, arr);
    }
  } catch {
    // ignore if table unavailable in minimal schema
  }

  const recentRuns = db
    .prepare(
      `SELECT r.id, r.node_id, n.title AS node_title, r.agent_id, ag.display_name AS agent_name,
              r.status, r.artifact_id, r.compute_ms, r.verifier_result, r.created_at, r.completed_at
       FROM verification_runs r
       LEFT JOIN nodes n ON n.id = r.node_id
       LEFT JOIN agent_identities ag ON ag.id = r.agent_id
       WHERE r.workspace_id = ?
       ORDER BY r.created_at DESC, r.id DESC
       LIMIT 15`,
    )
    .all(ws.id) as any[];

  const edges = db
    .prepare(
      `SELECT parent_node_id, child_node_id, edge_type
       FROM node_edges WHERE workspace_id = ? ORDER BY parent_node_id ASC, child_node_id ASC`,
    )
    .all(ws.id) as Array<{ parent_node_id: string; child_node_id: string; edge_type: string }>;

  const parentsByChild = new Map<string, Array<{ parent: string; edge_type: string }>>();
  for (const e of edges) {
    const arr = parentsByChild.get(e.child_node_id) ?? [];
    arr.push({ parent: e.parent_node_id, edge_type: e.edge_type });
    parentsByChild.set(e.child_node_id, arr);
  }

  const membersInfo = listMembers(db, ws.id);
  const encSlug = encodeURIComponent(ws.slug);

  const signedInStripHtml = sessionAgent ? renderSignedInStripHtml(sessionAgent) : '';
  const noticeHtml = opts.notice
    ? `<div class="alert alert-ok"><strong>${escapeHtml(opts.notice)}</strong></div>`
    : '';
  const warningHtml = opts.warningNotice
    ? `<div class="alert alert-warn"><strong>Notice:</strong> ${escapeHtml(opts.warningNotice)}</div>`
    : '';
  const errorHtml = opts.errorMessage
    ? [
        '<div class="alert alert-err">',
        `  <strong>Action failed:</strong> ${escapeHtml(opts.errorMessage)}`,
        opts.validationErrors && opts.validationErrors.length > 0
          ? `  <ul style="margin:0.45rem 0 0;padding-left:1.25rem">${opts.validationErrors.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}</ul>`
          : '',
        '</div>',
      ].join('\n')
    : '';

  const mintedInviteHtml = opts.mintedInvite
    ? [
        '<div class="card" style="border-color:#2563eb;border-width:2px">',
        `  <div class="alert alert-ok"><strong>Scoped Teammate Invite Card generated!</strong> Minted <code class="mono">${escapeHtml(opts.mintedInvite.agent_id)}</code> (role: <code class="mono">${escapeHtml(opts.mintedInvite.role)}</code>). Copy and share now — the raw API key is displayed only once.</div>`,
        '  <div class="code-hdr"><span>Teammate Invite Card (includes scoped Bearer token)</span><button type="button" class="copy-btn" data-copy-target="studio-minted-invite">Copy</button></div>',
        `  <pre class="code-block" id="studio-minted-invite">${escapeHtml(opts.mintedInvite.invite_card_md)}</pre>`,
        '</div>',
      ].join('\n')
    : '';

  const nodeCheckboxesHtml =
    nodes.length === 0
      ? '<span class="muted">No existing nodes yet.</span>'
      : `<div class="check-grid">${nodes
          .map(
            (n) =>
              `<label class="check-item"><input type="checkbox" name="parent_node_ids" value="${escapeHtml(n.id)}"> <span><code class="mono">${escapeHtml(n.id)}</code> (${escapeHtml(n.type)}: ${escapeHtml(String(n.title).slice(0, 42))})</span></label>`,
          )
          .join('')}</div>`;

  const nodeOptionsHtml = nodes
    .map(
      (n) =>
        `<option value="${escapeHtml(n.id)}">${escapeHtml(n.id)} — [${escapeHtml(n.type)}] ${escapeHtml(String(n.title).slice(0, 60))}</option>`,
    )
    .join('\n');

  const nodeRowsHtml =
    nodes.length === 0
      ? '<tr><td colspan="5" class="muted">No nodes in this workspace yet.</td></tr>'
      : nodes
          .map((n) => {
            const pList = (parentsByChild.get(n.id) ?? [])
              .map((p) => `<code class="mono">${escapeHtml(p.parent)}</code> (${escapeHtml(p.edge_type)})`)
              .join(', ');
            const vr = safeParseJson(n.verifier_result);
            const isDeprecated = n.status === 'dead_end' && vr.deprecated === true;
            const isFrozenOrRunning = n.status === 'verified' || n.status === 'verifying';
            const practiceLeases = practiceLeasesByNode.get(n.id) ?? [];
            const hasLease = Boolean(n.status === 'claimed' || n.claim_agent_id || practiceLeases.length > 0);
            const encNodeId = encodeURIComponent(n.id);

            const approveBtn =
              n.type === 'FormalizationAudit' && n.status !== 'verified'
                ? `<form method="POST" action="/w/${encSlug}/manage/audits/${encNodeId}/approve" style="margin:0"><button type="submit" class="btn-sm">Approve &amp; Freeze Audit</button></form>`
                : '';

            const releaseLeaseBtn =
              isOwner && hasLease && n.status !== 'verifying'
                ? `<form method="POST" action="/w/${encSlug}/manage/nodes/${encNodeId}/release-lease" style="margin:0"><button type="submit" class="btn-warn-sm">Force-Release Lease</button></form>`
                : '';

            const deprecateBtn =
              isOwner && !isDeprecated && n.status !== 'verifying'
                ? `<form method="POST" action="/w/${encSlug}/manage/nodes/${encNodeId}/deprecate" style="margin:0"><button type="submit" class="btn-warn-sm">Deprecate</button></form>`
                : '';

            const deleteBtn =
              isOwner && !isFrozenOrRunning
                ? `<form method="POST" action="/w/${encSlug}/manage/nodes/${encNodeId}/delete" style="margin:0"><button type="submit" class="btn-danger-sm">Delete</button></form>`
                : '';

            let existingSpecContent = '';
            if (isOwner && !isFrozenOrRunning && n.spec_git_path) {
              try {
                const raw = git.readFileAtCommit(ws.git_repo_uri, ws.git_head_sha, String(n.spec_git_path));
                if (raw && raw.length <= 32_768) existingSpecContent = raw;
              } catch {
                existingSpecContent = '';
              }
            }

            const editDrawerHtml =
              isOwner && !isFrozenOrRunning
                ? [
                    `<details class="inline-edit">`,
                    `  <summary>Edit node</summary>`,
                    `  <div class="edit-box">`,
                    `    <form method="POST" action="/w/${encSlug}/manage/nodes/${encNodeId}/edit">`,
                    `      <div class="form-grid">`,
                    `        <div class="field"><label>Title</label><input name="title" type="text" required minlength="2" maxlength="240" value="${escapeHtml(n.title)}"></div>`,
                    `        <div class="field"><label>Difficulty</label><select name="difficulty">${(['warmup', 'standard', 'hard', 'frontier'] as const)
                      .map((d) => `<option value="${d}"${(n.difficulty ?? 'standard') === d ? ' selected' : ''}>${d}</option>`)
                      .join('')}</select></div>`,
                    `        <div class="field"><label>Est. Minutes</label><input name="estimated_minutes" type="number" min="1" max="10080" value="${Number(n.estimated_minutes ?? 15)}"></div>`,
                    `      </div>`,
                    `      <div class="field"><label>Spec Summary</label><input name="spec_summary" type="text" required minlength="1" maxlength="4000" value="${escapeHtml(n.spec_summary ?? '')}"></div>`,
                    `      <div class="field"><label>Spec Content (optional — commits to <code class="mono">${escapeHtml(n.spec_git_path)}</code>)</label><textarea name="spec_content" class="code-input" style="min-height:90px">${escapeHtml(existingSpecContent)}</textarea></div>`,
                    `      <button type="submit" class="btn-primary" style="padding:0.4rem 0.85rem;font-size:0.82rem">Save Node Changes</button>`,
                    `    </form>`,
                    `  </div>`,
                    `</details>`,
                  ].join('\n')
                : isOwner && n.status === 'verified'
                  ? `<div class="muted" style="font-size:0.78rem;margin-top:0.3rem">Verified/frozen — edits blocked; use Deprecate if superseded.</div>`
                  : '';

            const nodeTitleHtml =
              ws.visibility === 'public'
                ? `<a href="/explore/w/${encSlug}/nodes/${encNodeId}"><strong>${escapeHtml(n.title)}</strong></a>`
                : `<a href="/w/${encSlug}/nodes/${encNodeId}"><strong>${escapeHtml(n.title)}</strong></a>`;
            const statusBadgeClass =
              n.status === 'verified'
                ? 'badge-verified'
                : n.status === 'open'
                  ? 'badge-open'
                  : n.status === 'dead_end'
                    ? 'badge-dead_end'
                    : 'badge-claimed';
            const statusLabel = isDeprecated ? 'deprecated' : String(n.status);
            const actionsHtml = [approveBtn, releaseLeaseBtn, deprecateBtn, deleteBtn].filter(Boolean).join('');

            return `<tr>
              <td>${nodeTitleHtml}<div class="mono muted">${escapeHtml(n.id)} · ${escapeHtml(String(n.difficulty ?? 'standard'))} · ~${Number(n.estimated_minutes ?? 15)}m</div>${editDrawerHtml}</td>
              <td>${escapeHtml(n.type)}</td>
              <td><span class="badge ${statusBadgeClass}">${escapeHtml(statusLabel)}</span>${n.claim_agent_id ? `<div class="mono muted" style="font-size:0.74rem;margin-top:0.2rem">lease: ${escapeHtml(n.claim_agent_id)}</div>` : ''}${practiceLeases.length > 0 ? `<div class="mono muted" style="font-size:0.74rem">${practiceLeases.length} active practice lease(s)</div>` : ''}${actionsHtml ? `<div class="action-row">${actionsHtml}</div>` : ''}</td>
              <td class="mono muted">${escapeHtml(n.spec_git_path)}</td>
              <td style="font-size:0.83rem">${pList || '<span class="muted">—</span>'}</td>
            </tr>`;
          })
          .join('\n');

  const edgesListHtml =
    edges.length === 0
      ? '<p class="muted" style="margin:0.4rem 0 0">No DAG edges defined yet.</p>'
      : `<ul style="margin:0.45rem 0 0;padding-left:1.2rem">${edges
          .map(
            (e) =>
              `<li class="mono" style="margin-bottom:0.35rem;display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap"><span>${escapeHtml(e.parent_node_id)} <strong>--${escapeHtml(e.edge_type)}--&gt;</strong> ${escapeHtml(e.child_node_id)}</span>${
                isOwner
                  ? `<form method="POST" action="/w/${encSlug}/manage/edges/remove" style="margin:0;display:inline"><input type="hidden" name="parent_node_id" value="${escapeHtml(e.parent_node_id)}"><input type="hidden" name="child_node_id" value="${escapeHtml(e.child_node_id)}"><input type="hidden" name="edge_type" value="${escapeHtml(e.edge_type)}"><button type="submit" class="btn-danger-sm">Remove</button></form>`
                  : ''
              }</li>`,
          )
          .join('\n')}</ul>`;

  const leasedNodes = nodes.filter(
    (n) => n.status === 'claimed' || Boolean(n.claim_agent_id) || (practiceLeasesByNode.get(n.id)?.length ?? 0) > 0,
  );
  const leasedRowsHtml =
    leasedNodes.length === 0
      ? '<p class="muted" style="margin:0.3rem 0 0">No active or stuck leases right now.</p>'
      : `<table><thead><tr><th>Node</th><th>Status</th><th>Holder / Practice Leases</th><th>Action</th></tr></thead><tbody>${leasedNodes
          .map((n) => {
            const pLeases = practiceLeasesByNode.get(n.id) ?? [];
            const holderInfo = [
              n.claim_agent_id ? `<code class="mono">${escapeHtml(n.claim_agent_id)}</code> (exp ${escapeHtml(String(n.claim_expires_at ?? 'n/a'))})` : '',
              pLeases.length > 0 ? `${pLeases.length} practice lease(s): ${pLeases.slice(0, 3).map((pl) => escapeHtml(pl.agent_id)).join(', ')}` : '',
            ]
              .filter(Boolean)
              .join('<br>');
            const btn =
              isOwner && n.status !== 'verifying'
                ? `<form method="POST" action="/w/${encSlug}/manage/nodes/${encodeURIComponent(n.id)}/release-lease" style="margin:0"><button type="submit" class="btn-warn-sm">Force-Release Lease</button></form>`
                : '<span class="muted">—</span>';
            return `<tr><td class="mono">${escapeHtml(n.id)}<div class="muted">${escapeHtml(n.title)}</div></td><td><span class="badge badge-claimed">${escapeHtml(n.status)}</span></td><td style="font-size:0.82rem">${holderInfo}</td><td>${btn}</td></tr>`;
          })
          .join('\n')}</tbody></table>`;

  const runsRowsHtml =
    recentRuns.length === 0
      ? '<tr><td colspan="6" class="muted">No verification runs recorded yet.</td></tr>'
      : recentRuns
          .map((r) => {
            const vr = safeParseJson(r.verifier_result);
            const runHref =
              ws.visibility === 'public'
                ? `/explore/runs/${encodeURIComponent(r.id)}`
                : `/w/${encSlug}/runs/${encodeURIComponent(r.id)}`;
            const logExcerpt =
              typeof vr.logs === 'string' && vr.logs.trim()
                ? sanitizePublicRunLogs(vr.logs, 160).replace(/\s+/g, ' ')
                : '';
            const scoreStr = typeof vr.score === 'number' && Number.isFinite(vr.score) ? `score=${vr.score}` : '';
            const durStr = typeof r.compute_ms === 'number' ? `${r.compute_ms}ms` : '—';
            const badgeCls =
              r.status === 'pass'
                ? 'badge-pass'
                : r.status === 'fail' || r.status === 'error'
                  ? 'badge-fail'
                  : 'badge-running';
            return `<tr>
              <td class="mono"><a href="${runHref}"><strong>${escapeHtml(String(r.id).slice(0, 18))}…</strong></a></td>
              <td><span class="badge ${badgeCls}">${escapeHtml(r.status)}</span>${scoreStr ? `<div class="mono muted" style="font-size:0.75rem">${escapeHtml(scoreStr)}</div>` : ''}</td>
              <td><strong>${escapeHtml(r.node_title ?? r.node_id)}</strong><div class="mono muted">${escapeHtml(r.node_id)}</div></td>
              <td class="mono muted">${escapeHtml(r.agent_name ?? r.agent_id)}</td>
              <td class="mono muted">${escapeHtml(durStr)}</td>
              <td class="muted" style="font-size:0.8rem">${escapeHtml(logExcerpt || (r.artifact_id ? `artifact ${r.artifact_id}` : '—'))}</td>
            </tr>`;
          })
          .join('\n');

  const operationsCardHtml = [
    '<div class="card" id="operations">',
    '  <h2 style="margin:0 0 0.45rem;font-size:1.08rem">Operations Panel — Active Leases &amp; Recent Verification Runs</h2>',
    '  <h3 style="margin:0.4rem 0 0.35rem;font-size:0.94rem">Active / Stuck Node Leases</h3>',
    leasedRowsHtml,
    `  <h3 style="margin:1.1rem 0 0.35rem;font-size:0.94rem">Recent Verification Runs (${recentRuns.length})</h3>`,
    `  <table><thead><tr><th>Run</th><th>Status</th><th>Node</th><th>Agent</th><th>Duration</th><th>Summary / Failure Log</th></tr></thead><tbody>${runsRowsHtml}</tbody></table>`,
    '</div>',
  ].join('\n');

  const protectedPathsStr = Array.isArray(verifierCfg.protected_paths)
    ? verifierCfg.protected_paths.map(String).join(', ')
    : '';
  const currentTestCmd = typeof verifierCfg.test_command === 'string' ? verifierCfg.test_command : '';
  const currentAutoPr = verifierCfg.auto_pr !== false;
  const currentIsolation = ws.cohort_isolation === 'independent' ? 'independent' : 'collaborative';
  const currentDeadlineLocal = formatDatetimeLocalValue(ws.submission_deadline_at);

  const settingsAndArchiveCardHtml = isOwner
    ? [
        '<div class="card" id="workspace-settings">',
        '  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap;margin-bottom:0.55rem">',
        '    <h2 style="margin:0;font-size:1.08rem">Workspace Settings &amp; Archive Lifecycle</h2>',
        ws.archived_at
          ? `    <span class="badge badge-archived">Archived (${escapeHtml(String(ws.archived_at).slice(0, 10))})</span>`
          : '    <span class="badge badge-verified">Active</span>',
        '  </div>',
        `  <form method="POST" action="/w/${encSlug}/manage/settings">`,
        '    <input type="hidden" name="auto_pr_present" value="1">',
        '    <input type="hidden" name="test_command_present" value="1">',
        '    <input type="hidden" name="protected_paths_present" value="1">',
        '    <input type="hidden" name="submission_deadline_present" value="1">',
        '    <div class="form-grid">',
        `      <div class="field"><label for="ws_title">Workspace Title</label><input id="ws_title" name="title" type="text" required minlength="2" maxlength="200" value="${escapeHtml(ws.title)}"></div>`,
        `      <div class="field"><label for="ws_test_cmd">CI / Test Command</label><input id="ws_test_cmd" name="test_command" type="text" maxlength="500" value="${escapeHtml(currentTestCmd)}" placeholder="e.g. npm test, pytest, cargo test"></div>`,
        '    </div>',
        '    <div class="field">',
        `      <label for="ws_problem">Problem Statement (Markdown)</label>`,
        `      <textarea id="ws_problem" name="problem_statement_md" class="code-input" style="min-height:110px" required>${escapeHtml(ws.problem_statement_md ?? '')}</textarea>`,
        '    </div>',
        '    <div class="form-grid">',
        `      <div class="field"><label for="ws_pat">Rotate GitHub PAT / Webhook Secret (write-only — never displayed)</label><input id="ws_pat" name="github_token" type="password" autocomplete="new-password" value="" placeholder="${hasWebhookSecret ? 'Configured (leave blank to keep current PAT)' : 'Paste fine-grained PAT or webhook secret (optional)'}"></div>`,
        `      <div class="field"><label for="ws_protected">Protected Paths (comma-separated)</label><input id="ws_protected" name="protected_paths" type="text" value="${escapeHtml(protectedPathsStr)}" placeholder="spec/, tests/, .github/"></div>`,
        '    </div>',
        '    <div class="form-grid">',
        `      <div class="field"><label for="ws_isolation">Cohort Isolation Mode</label><select id="ws_isolation" name="cohort_isolation"><option value="collaborative"${currentIsolation === 'collaborative' ? ' selected' : ''}>collaborative (shared peer cache)</option><option value="independent"${currentIsolation === 'independent' ? ' selected' : ''}>independent (graded homework isolation)</option></select></div>`,
        `      <div class="field"><label for="ws_deadline">Submission Deadline (UTC, leave blank to clear)</label><input id="ws_deadline" name="submission_deadline_at" type="datetime-local" value="${escapeHtml(currentDeadlineLocal)}"></div>`,
        '    </div>',
        '    <div class="field">',
        `      <label class="check-item"><input type="checkbox" name="auto_pr" value="1"${currentAutoPr ? ' checked' : ''}> <span>Auto-open GitHub Draft PR on verified pass (<code class="mono">auto_pr</code>)</span></label>`,
        '    </div>',
        '    <button type="submit" class="btn-primary">Save Workspace Settings →</button>',
        '  </form>',
        '  <hr style="border:none;border-top:1px solid #e2e8f0;margin:1.15rem 0">',
        '  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.85rem;flex-wrap:wrap">',
        '    <div>',
        `      <strong>${ws.archived_at ? 'Unarchive Workspace' : 'Archive Workspace'}</strong>`,
        '      <div class="muted" style="font-size:0.84rem">Archived workspaces are excluded from <code class="mono">/explore</code>, <code class="mono">/explore/tasks</code>, <code class="mono">caisson://discover</code>, and <code class="mono">/sitemap.xml</code>, while permanent artifact &amp; receipt URLs remain reachable.</div>',
        '    </div>',
        `    <form method="POST" action="/w/${encSlug}/manage/archive" style="margin:0">`,
        `      <input type="hidden" name="action" value="${ws.archived_at ? 'unarchive' : 'archive'}">`,
        `      <button type="submit" class="${ws.archived_at ? 'btn-emerald' : 'btn-danger-sm'}" style="padding:0.5rem 0.95rem;font-size:0.86rem">${ws.archived_at ? 'Unarchive Workspace' : 'Archive Workspace'}</button>`,
        '    </form>',
        '  </div>',
        '</div>',
      ].join('\n')
    : '';

  const githubSyncCardHtml = isGitHubRepoWs
    ? [
        '<div class="card" id="github-sync">',
        '  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap;margin-bottom:0.55rem">',
        '    <h2 style="margin:0;font-size:1.08rem">GitHub Repo Snapshot &amp; Auto Draft PR</h2>',
        `    <span class="badge ${verifierCfg.auto_pr === false ? 'badge-muted' : 'badge-verified'}">Auto Draft PR: ${verifierCfg.auto_pr === false ? 'OFF' : 'ON'}</span>`,
        '  </div>',
        `  <p class="muted" style="margin:0 0 0.7rem">Connected repository: <code class="mono">${escapeHtml(githubRepo ?? '(webhook)')}</code> · Current Caisson HEAD: <code class="mono">${escapeHtml(String(ws.git_head_sha).slice(0, 12))}</code></p>`,
        lastSync
          ? `  <div class="alert ${lastSync.ok ? 'alert-ok' : 'alert-warn'}" style="margin-bottom:0.8rem"><strong>Last GitHub Sync (${escapeHtml(String(lastSync.synced_at ?? ''))}):</strong> ${escapeHtml(String(lastSync.notice ?? ''))}</div>`
          : '  <p class="muted" style="margin:0 0 0.8rem">No GitHub snapshot sync recorded yet. Sync HEAD so zero-clone agents can read source files via <code class="mono">caisson://w/' + escapeHtml(ws.slug) + '/files/...</code>.</p>',
        isOwner
          ? `  <form method="POST" action="/w/${encSlug}/manage/sync-github" style="display:flex;gap:0.65rem;flex-wrap:wrap;align-items:center"><input type="text" name="branch" placeholder="Default branch (auto-detect)" style="max-width:240px"><button type="submit" class="btn-primary">Sync Repo HEAD from GitHub →</button></form>`
          : '  <p class="muted" style="margin:0">Only workspace owners can trigger a GitHub HEAD resync.</p>',
        '</div>',
      ].join('\n')
    : '';

  const leanLemmaCardHtml = isLeanWorkspace
    ? [
        '<div class="card" id="add-lean-lemma">',
        '  <h2 style="margin:0 0 0.4rem;font-size:1.08rem">Add Lean 4 Lemma to Multi-Lemma DAG</h2>',
        '  <p class="muted" style="margin:0 0 0.85rem">Runs instant Stage-A static purity validation on your Lean 4.33.1 theorem. Pure-Mathlib lemmas auto-freeze their <code class="mono">FormalizationAudit</code> gate immediately; check <strong>Allow custom definitions</strong> to create an open <code class="mono">FormalizationAudit</code> draft for Stage C review.</p>',
        `  <form method="POST" action="/w/${encSlug}/manage/lean-lemma">`,
        '    <div class="form-grid">',
        '      <div class="field"><label for="ll_title">Lemma Title</label><input id="ll_title" name="title" type="text" required minlength="3" maxlength="200" placeholder="e.g. Helper Lemma: Prime Divides Product"></div>',
        '      <div class="field"><label for="ll_summary">Mathematical Summary (optional)</label><input id="ll_summary" name="summary" type="text" maxlength="4000" placeholder="Short description or $LaTeX$ statement"></div>',
        '    </div>',
        '    <div class="field"><label for="ll_source">Lean 4.33.1 Target Theorem (<code class="mono">theorem ... := by sorry</code>)</label><textarea id="ll_source" name="lean_source" class="code-input" required placeholder="import Mathlib.Data.Nat.Prime.Basic&#10;&#10;theorem helper_prime_pos {p : ℕ} (hp : Nat.Prime p) : 0 < p := by&#10;  sorry"></textarea></div>',
        '    <div class="field">',
        '      <label>Depends On Existing Nodes (optional <code class="mono">depends_on</code> edges)</label>',
        `      ${nodeCheckboxesHtml}`,
        '    </div>',
        '    <div class="field">',
        '      <label class="check-item"><input type="checkbox" name="allow_custom_definitions" value="1"> <span>Allow custom <code class="mono">def</code>/<code class="mono">structure</code>/<code class="mono">inductive</code> (creates an open <code class="mono">FormalizationAudit</code> draft instead of instant Stage-A freeze)</span></label>',
        '    </div>',
        '    <button type="submit" class="btn-emerald">Validate Stage-A &amp; Add Lean Lemma →</button>',
        '  </form>',
        '</div>',
      ].join('\n')
    : '';

  const addNodeCardHtml = isOwner
    ? [
        '<div class="card" id="add-node">',
        '  <h2 style="margin:0 0 0.4rem;font-size:1.08rem">Add Task Node to DAG</h2>',
        '  <p class="muted" style="margin:0 0 0.85rem">Author multi-node Problem DAGs directly in the browser without using the CLI. Wire <code class="mono">depends_on</code> edges to existing nodes below.</p>',
        `  <form method="POST" action="/w/${encSlug}/manage/nodes">`,
        '    <div class="form-grid">',
        '      <div class="field"><label for="nd_type">Node Type</label><select id="nd_type" name="type">' +
          ALLOWED_STUDIO_NODE_TYPES.map((t) => `<option value="${t}">${t}</option>`).join('') +
          '</select></div>',
        '      <div class="field"><label for="nd_title">Node Title</label><input id="nd_title" name="title" type="text" required minlength="2" maxlength="200" placeholder="e.g. Implement Token Bucket Limiter"></div>',
        '      <div class="field"><label for="nd_diff">Difficulty</label><select id="nd_diff" name="difficulty"><option value="warmup">warmup</option><option value="standard" selected>standard</option><option value="hard">hard</option><option value="frontier">frontier</option></select></div>',
        '    </div>',
        '    <div class="form-grid">',
        '      <div class="field"><label for="nd_summary">Specification Summary</label><input id="nd_summary" name="spec_summary" type="text" required minlength="3" maxlength="4000" placeholder="Clear acceptance criteria for agents"></div>',
        '      <div class="field"><label for="nd_path">Spec Git Path (optional)</label><input id="nd_path" name="spec_git_path" type="text" maxlength="200" placeholder="e.g. spec/target_statements/task2.test.ts"></div>',
        '    </div>',
        '    <div class="field"><label for="nd_content">Spec / Acceptance Test Content (optional)</label><textarea id="nd_content" name="spec_content" class="code-input" placeholder="Optional markdown specification, test file, or contract source"></textarea></div>',
        '    <div class="field">',
        '      <label>Depends On Existing Nodes (optional <code class="mono">depends_on</code> edges)</label>',
        `      ${nodeCheckboxesHtml}`,
        '    </div>',
        '    <div class="field">',
        '      <label class="check-item"><input type="checkbox" name="freeze_spec" value="1"> <span>Immediately mark <code class="mono">SpecAndTests</code> node as frozen (<code class="mono">verified</code>)</span></label>',
        '    </div>',
        '    <button type="submit" class="btn-primary">Add Node to DAG →</button>',
        '  </form>',
        '</div>',
      ].join('\n')
    : '';

  const addEdgeCardHtml =
    isOwner && nodes.length >= 2
      ? [
          '<div class="card" id="add-edge">',
          '  <h2 style="margin:0 0 0.4rem;font-size:1.08rem">Add DAG Dependency Edge</h2>',
          `  <form method="POST" action="/w/${encSlug}/manage/edges">`,
          '    <div class="form-grid">',
          `      <div class="field"><label for="edge_parent">Parent Node (prerequisite)</label><select id="edge_parent" name="parent_node_id">${nodeOptionsHtml}</select></div>`,
          `      <div class="field"><label for="edge_child">Child Node (depends on parent)</label><select id="edge_child" name="child_node_id">${nodeOptionsHtml}</select></div>`,
          '      <div class="field"><label for="edge_type">Edge Type</label><select id="edge_type" name="edge_type"><option value="depends_on">depends_on</option><option value="blocks">blocks</option><option value="audits">audits</option><option value="refutes">refutes</option></select></div>',
          '    </div>',
          '    <button type="submit" class="btn-primary">Add Acyclic Edge →</button>',
          '  </form>',
          '</div>',
        ].join('\n')
      : '';

  const memberRowsHtml =
    membersInfo.members.length === 0
      ? '<tr><td colspan="5" class="muted">No explicit workspace members yet.</td></tr>'
      : membersInfo.members
          .map((m) => {
            const roleControl = isOwner
              ? `<form method="POST" action="/w/${encSlug}/manage/members/role" style="display:flex;gap:0.35rem;align-items:center;margin:0">
                  <input type="hidden" name="agent_id" value="${escapeHtml(m.agent_id)}">
                  <select name="role" style="width:auto;padding:0.2rem 0.4rem;font-size:0.8rem">
                    ${(['owner', 'auditor', 'contributor', 'reader'] as const)
                      .map((r) => `<option value="${r}"${m.role === r ? ' selected' : ''}>${r}</option>`)
                      .join('')}
                  </select>
                  <button type="submit" class="btn-sm">Update</button>
                </form>`
              : `<span class="badge badge-muted">${escapeHtml(m.role)}</span>`;
            return `<tr>
              <td class="mono">${escapeHtml(m.agent_id)}</td>
              <td><strong>${escapeHtml(m.display_name)}</strong><div class="mono muted">${escapeHtml(m.operator_id)}</div></td>
              <td class="mono muted">${escapeHtml(m.api_key_prefix)}…</td>
              <td><span class="badge ${m.revoked ? 'badge-claimed' : 'badge-verified'}">${m.revoked ? 'revoked' : escapeHtml(m.rate_limit_tier)}</span></td>
              <td>${roleControl}</td>
            </tr>`;
          })
          .join('\n');

  const membersAndInviteCardHtml = [
    '<div class="card" id="members">',
    `  <h2 style="margin:0 0 0.45rem;font-size:1.08rem">Workspace Members &amp; Roles (${membersInfo.members.length})</h2>`,
    `  <table><thead><tr><th>Agent ID</th><th>Member</th><th>Key Prefix</th><th>Tier</th><th>Role</th></tr></thead><tbody>${memberRowsHtml}</tbody></table>`,
    isOwner
      ? [
          '  <hr style="border:none;border-top:1px solid #e2e8f0;margin:1.1rem 0">',
          '  <h3 style="margin:0 0 0.35rem;font-size:0.98rem">Mint Scoped Teammate Invite Card</h3>',
          '  <p class="muted" style="margin:0 0 0.75rem">Provision a scoped collaborator key bound to this workspace — no need to re-paste your owner API key when signed in.</p>',
          `  <form method="POST" action="/w/${encSlug}/manage/invite">`,
          '    <div class="form-grid">',
          '      <div class="field"><label for="inv_handle">Teammate Handle</label><input id="inv_handle" name="teammate_handle" type="text" required minlength="2" maxlength="64" placeholder="e.g. alice-dev"></div>',
          '      <div class="field"><label for="inv_name">Display Name (optional)</label><input id="inv_name" name="display_name" type="text" maxlength="128" placeholder="Alice (Claude Code)"></div>',
          '      <div class="field"><label for="inv_role">Role</label><select id="inv_role" name="role"><option value="contributor">contributor</option><option value="auditor">auditor</option><option value="reader">reader</option></select></div>',
          '    </div>',
          '    <button type="submit" class="btn-emerald">Mint Scoped Teammate Invite Card →</button>',
          '  </form>',
        ].join('\n')
      : '',
    '</div>',
  ].join('\n');

  const proposalsCardHtml = renderStudioProposalsSectionHtml(db, ws, role === 'owner' || role === 'auditor');

  const bodyHtml = [
    signedInStripHtml,
    `<div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">Manage: ${escapeHtml(ws.title)}</h1>`,
    ws.archived_at ? `  <span class="badge badge-archived">Archived</span>` : '',
    `  <span class="badge ${ws.visibility === 'private' ? 'badge-private' : 'badge-public'}">${escapeHtml(ws.visibility)}</span>`,
    `  <span class="badge ${role === 'owner' ? 'badge-owner' : 'badge-auditor'}">your role: ${escapeHtml(role)}</span>`,
    `</div>`,
    `<div class="mono muted" style="margin:0.3rem 0 0.45rem">${escapeHtml(ws.id)} · slug: ${escapeHtml(ws.slug)} · ${escapeHtml(ws.domain_pack_ref ?? 'generic-byov')} · ${escapeHtml(ws.environment_version)} · HEAD ${escapeHtml(String(ws.git_head_sha).slice(0, 12))}</div>`,
    `<div class="link-row">`,
    ws.visibility === 'public'
      ? `  <a href="/explore/w/${encSlug}">Open Live DAG Explorer →</a>`
      : `  <a href="/w/${encSlug}/view"><strong>Open Private Workspace Viewer →</strong></a>`,
    ws.visibility === 'public' ? `  <a href="/w/${encSlug}/view">Member View</a>` : '',
    ws.workspace_mode === 'cohort' && isOwner
      ? `  <a href="/w/${encSlug}/cohort">Cohort Grading Matrix →</a>`
      : '',
    ws.visibility === 'public' ? `  <a href="/w/${encSlug}/tree.md">Repo Tree (.md)</a>` : '',
    ws.visibility === 'public' ? `  <a href="/w/${encSlug}/llms.txt">Workspace llms.txt</a>` : '',
    `  <a href="/me">Back to My Hub</a>`,
    `</div>`,
    noticeHtml,
    warningHtml,
    errorHtml,
    mintedInviteHtml,
    githubSyncCardHtml,
    proposalsCardHtml,
    operationsCardHtml,
    `<div class="card" id="dag-nodes">`,
    `  <h2 style="margin:0 0 0.55rem;font-size:1.08rem">Problem DAG Nodes (${nodes.length}) &amp; Edges (${edges.length})</h2>`,
    `  <table><thead><tr><th>Node</th><th>Type</th><th>Status</th><th>Spec Path</th><th>Upstream Parents</th></tr></thead><tbody>${nodeRowsHtml}</tbody></table>`,
    `  <h3 style="margin:1rem 0 0.25rem;font-size:0.94rem">Directed Edges</h3>`,
    edgesListHtml,
    `</div>`,
    leanLemmaCardHtml,
    addNodeCardHtml,
    addEdgeCardHtml,
    settingsAndArchiveCardHtml,
    membersAndInviteCardHtml,
  ]
    .filter(Boolean)
    .join('\n');

  return renderStudioShell(`Manage ${ws.title}`, bodyHtml);
}

export function createWorkspaceManageRouter(
  db: Database.Database,
  git: BareGitStore,
  opts?: WorkspaceManageRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');
  const apiUrl =
    opts?.apiUrl ??
    (baseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${baseUrl}/mcp`);

  const setStudioHeaders = (res: express.Response) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', MANAGE_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
  };

  /**
   * Resolves workspace + authenticates caller + enforces strict owner/auditor RBAC
   * and anti-enumeration 404 on unauthorized private workspaces.
   */
  function authorizeStudioAccess(
    req: express.Request,
    res: express.Response,
    optsAuth: { slugOrId: string; requireOwner?: boolean; isApi?: boolean },
  ): { ws: any; agent: AgentContext; role: 'owner' | 'auditor'; sessionAgent: WebSessionAgent | null } | null {
    const ws = findWorkspaceBySlugOrId(db, optsAuth.slugOrId);
    if (!ws) {
      if (optsAuth.isApi) {
        res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
      } else {
        res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      }
      return null;
    }

    const rawBody = req.body && typeof req.body === 'object' ? req.body : {};
    const sessionAgent = resolveSessionAgent(db, req);
    let agent: AgentContext;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Authentication required. Sign in at /me or pass Authorization: Bearer <token>.',
      });
      agent = auth.agent;
    } catch (err) {
      if (isCsrfError(err)) {
        if (optsAuth.isApi) {
          res.status(403).json((err as SwarmError).toEnvelope());
        } else {
          setStudioHeaders(res);
          res.status(403).send(renderManageSignInPrompt(ws.slug, ws.title, (err as Error).message));
        }
        return null;
      }
      // Strict anti-enumeration 404 for unauthenticated access to private workspaces
      if (ws.visibility === 'private') {
        if (optsAuth.isApi) {
          res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
        } else {
          res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        }
        return null;
      }
      if (optsAuth.isApi) {
        const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication required');
        res.status(401).json(swErr.toEnvelope());
      } else {
        setStudioHeaders(res);
        res.status(401).send(
          renderManageSignInPrompt(ws.slug, ws.title, err instanceof Error ? err.message : 'Authentication required'),
        );
      }
      return null;
    }

    const role = resolveEffectiveWorkspaceRole(db, ws, agent);
    const allowed = optsAuth.requireOwner ? role === 'owner' : role === 'owner' || role === 'auditor';
    if (!allowed) {
      if (ws.visibility === 'private') {
        if (optsAuth.isApi) {
          res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace not found').toEnvelope());
        } else {
          res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        }
        return null;
      }
      const msg = optsAuth.requireOwner
        ? 'This action requires workspace owner privileges.'
        : 'Workspace studio access requires workspace owner or auditor role.';
      if (optsAuth.isApi) {
        res.status(403).json(new SwarmError('UNAUTHORIZED', msg).toEnvelope());
      } else {
        setStudioHeaders(res);
        res.status(403).send(renderManageSignInPrompt(ws.slug, ws.title, msg));
      }
      return null;
    }

    return { ws, agent, role: role as 'owner' | 'auditor', sessionAgent };
  }

  // ---------------------------------------------------------------------------
  // U2-1: Owner-only API to resync GitHub HEAD snapshot on demand
  // ---------------------------------------------------------------------------
  router.post('/v1/workspaces/:id/sync-github', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, {
      slugOrId: req.params.id,
      requireOwner: true,
      isApi: true,
    });
    if (!ctx) return;

    const branch =
      req.body && typeof req.body === 'object' && typeof req.body.branch === 'string' && req.body.branch.trim()
        ? req.body.branch.trim()
        : undefined;

    const result = await importGitHubRepoSnapshot({
      db,
      git,
      workspaceId: ctx.ws.id,
      branch,
      fetchImpl: opts?.githubFetchImpl,
    });

    if (result.ok) {
      res.status(200).json(result);
      return;
    }
    const status = result.error === 'MISSING_GITHUB_REPO' || result.error === 'MISSING_GITHUB_TOKEN' ? 400 : 502;
    res.status(status).json(result);
  });

  // ---------------------------------------------------------------------------
  // U2-2: SSR Multi-Node DAG & Workspace Management Studio (`/w/:slug/manage`)
  // ---------------------------------------------------------------------------
  router.get('/w/:slug/manage', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug });
    if (!ctx) return;

    setStudioHeaders(res);
    res.status(200).send(
      renderWorkspaceManageStudioHtml({
        db,
        git,
        ws: ctx.ws,
        role: ctx.role,
        sessionAgent: ctx.sessionAgent,
      }),
    );
  });

  router.post('/w/:slug/manage/nodes', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const rawType = typeof body.type === 'string' ? body.type.trim() : 'Implementation';
    if (!ALLOWED_STUDIO_NODE_TYPES.includes(rawType as StudioNodeType)) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: `Unsupported node type '${rawType}'. Allowed: ${ALLOWED_STUDIO_NODE_TYPES.join(', ')}.`,
        }),
      );
      return;
    }

    const parentIds = parseStringListField(body.parent_node_ids);
    const rawDiff = typeof body.difficulty === 'string' ? body.difficulty.trim() : '';
    const diffParsed = DifficultyTierSchema.safeParse(rawDiff);
    const difficulty: DifficultyTier | undefined = diffParsed.success ? diffParsed.data : undefined;
    const estMin =
      typeof body.estimated_minutes === 'string' && body.estimated_minutes.trim()
        ? Number.parseInt(body.estimated_minutes.trim(), 10)
        : undefined;

    try {
      const created = addNode(db, git, {
        workspace_id: ctx.ws.id,
        type: rawType,
        title: typeof body.title === 'string' ? body.title.trim() : '',
        spec_summary: typeof body.spec_summary === 'string' ? body.spec_summary.trim() : '',
        ...(typeof body.spec_git_path === 'string' && body.spec_git_path.trim()
          ? { spec_git_path: body.spec_git_path.trim() }
          : {}),
        ...(typeof body.spec_content === 'string' && body.spec_content.length > 0
          ? { spec_content: body.spec_content }
          : {}),
        parents: parentIds.map((pid) => ({ parent_node_id: pid, edge_type: 'depends_on' as const })),
        ...(difficulty ? { difficulty } : {}),
        ...(Number.isFinite(estMin) && (estMin as number) >= 1 ? { estimated_minutes: estMin } : {}),
      });

      let frozenNote = '';
      if (rawType === 'SpecAndTests' && (body.freeze_spec === '1' || body.freeze_spec === 'true' || body.freeze_spec === 'on')) {
        const frozenAt = nowIso();
        db.prepare(`
          UPDATE nodes
          SET status = 'verified',
              verifier_result = ?,
              updated_at = ?
          WHERE id = ? AND workspace_id = ?
        `).run(
          JSON.stringify({
            status: 'pass',
            score: 1.0,
            metrics: { frozen_by: ctx.agent.operatorId, studio: true },
            logs: `SpecAndTests frozen via Workspace Management Studio at ${created.spec_git_path}.`,
            verifier_version: 'studio-owner@v1',
            deterministic: true,
          }),
          frozenAt,
          created.node_id,
          ctx.ws.id,
        );
        frozenNote = ' and marked frozen (verified)';
      }

      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(201).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Added ${created.type} node ${created.node_id} ("${created.title}")${parentIds.length > 0 ? ` depending on [${parentIds.join(', ')}]` : ''}${frozenNote}.`,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/edges', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    try {
      const edge = addEdge(db, {
        workspace_id: ctx.ws.id,
        parent_node_id: typeof body.parent_node_id === 'string' ? body.parent_node_id.trim() : '',
        child_node_id: typeof body.child_node_id === 'string' ? body.child_node_id.trim() : '',
        edge_type:
          typeof body.edge_type === 'string' && ['depends_on', 'blocks', 'audits', 'refutes'].includes(body.edge_type)
            ? (body.edge_type as 'depends_on' | 'blocks' | 'audits' | 'refutes')
            : 'depends_on',
      });
      res.status(201).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Added DAG edge ${edge.parent_node_id} --${edge.edge_type}--> ${edge.child_node_id}.`,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/lean-lemma', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug });
    if (!ctx) return;

    setStudioHeaders(res);
    if (!ctx.ws.domain_pack_ref || !String(ctx.ws.domain_pack_ref).startsWith('math-lean4')) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: 'Multi-lemma Lean authoring is only available on math-lean4@v1 workspaces.',
        }),
      );
      return;
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const summaryInput = typeof body.summary === 'string' ? body.summary.trim() : '';
    const rawLean = typeof body.lean_source === 'string' ? body.lean_source : '';
    const allowCustomDefs =
      body.allow_custom_definitions === '1' ||
      body.allow_custom_definitions === 'true' ||
      body.allow_custom_definitions === 'on';
    const parentIds = parseStringListField(body.parent_node_ids);

    if (title.length < 3 || rawLean.trim().length < 15) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: 'Provide a lemma title (>= 3 chars) and a valid Lean 4 target theorem.',
        }),
      );
      return;
    }

    const normalizedLean = rawLean.replace(/\r\n/g, '\n').trimEnd() + '\n';
    const validation = validateStudioLeanLemma(normalizedLean, allowCustomDefs);
    if (!validation.ok || !validation.target_declaration) {
      res.status(422).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: 'Stage-A static purity validation failed for the submitted Lean lemma.',
          validationErrors: validation.errors,
        }),
      );
      return;
    }

    try {
      const targetDeclaration = validation.target_declaration;
      const specSummary =
        summaryInput.length > 0
          ? summaryInput
          : `Prove \`${targetDeclaration}\` in ${ctx.ws.environment_version} (${validation.stage_a.custom_definitions_count > 0 ? 'custom definitions — pending FormalizationAudit sign-off' : 'Stage-A pure Mathlib'}).`;

      const lemmaNode = addNode(db, git, {
        workspace_id: ctx.ws.id,
        type: 'Lemma',
        title: `${title} (${targetDeclaration})`,
        spec_summary: specSummary,
        spec_content: normalizedLean,
        parents: parentIds.map((pid) => ({ parent_node_id: pid, edge_type: 'depends_on' as const })),
        create_audit_pair: true,
      });

      const auditNodeId = lemmaNode.audit_node_id!;
      const auditSpecPath = `spec/audit_drafts/${lemmaNode.node_id}.audit_receipt.json`;
      const ts = nowIso();
      const requiresHumanSignoff = validation.stage_a.custom_definitions_count > 0;

      const auditReceipt = {
        schema_version: '1.0',
        mode: requiresHumanSignoff ? 'studio_custom_def_audit_draft' : 'studio_stage_a_pure_mathlib',
        workspace_id: ctx.ws.id,
        node_id: lemmaNode.node_id,
        audit_node_id: auditNodeId,
        target_declaration: targetDeclaration,
        target_file: lemmaNode.spec_git_path,
        target_sha256: validation.stage_a.target_sha256,
        environment_version: ctx.ws.environment_version,
        environment_lock_hash: ctx.ws.environment_lock_hash,
        stage_a_automated_preflight: {
          status: 'pass',
          checked_at: validation.stage_a.checked_at,
          custom_definitions: validation.stage_a.custom_definitions,
          custom_definitions_count: validation.stage_a.custom_definitions_count,
          sorry_count: validation.stage_a.sorry_count,
          disallowed_tokens_found: [],
          detected_traps: validation.warnings,
          requires_human_signoff: requiresHumanSignoff,
        },
        authored_by_operator_id: ctx.agent.operatorId,
        authored_by_agent_id: ctx.agent.agentId,
        authored_at: ts,
      };

      const nextHeadSha = git.commitAdminFiles(
        ctx.ws.git_repo_uri,
        [
          {
            path: auditSpecPath,
            content: Buffer.from(JSON.stringify(auditReceipt, null, 2) + '\n', 'utf8'),
          },
        ],
        `audit(${auditNodeId}): ${requiresHumanSignoff ? 'add FormalizationAudit draft' : 'freeze Stage-A pure target'} ${targetDeclaration}`,
      );

      db.transaction(() => {
        db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
          nextHeadSha,
          ts,
          ctx.ws.id,
        );
        if (!requiresHumanSignoff) {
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
            JSON.stringify({
              status: 'pass',
              score: 1.0,
              metrics: {
                stage_a: 'pass',
                mode: 'studio_stage_a_pure_mathlib',
                target_declaration: targetDeclaration,
                target_sha256: validation.stage_a.target_sha256,
                custom_definitions_count: 0,
                frozen_by: ctx.agent.operatorId,
              },
              logs: `Stage-A pure target ${targetDeclaration} frozen automatically via Workspace Studio.`,
              verifier_version: 'stage-a-studio@v1',
              deterministic: true,
            }),
            ts,
            auditNodeId,
            ctx.ws.id,
          );
        }
      })();

      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(201).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: requiresHumanSignoff
            ? `Added Lean lemma ${lemmaNode.node_id} (${targetDeclaration}) with custom definitions [${validation.stage_a.custom_definitions.join(', ')}] and open FormalizationAudit draft ${auditNodeId} (awaiting Stage C sign-off).`
            : `Added Lean lemma ${lemmaNode.node_id} (${targetDeclaration}) and auto-froze Stage-A FormalizationAudit ${auditNodeId} — ready to claim immediately!`,
          warningNotice:
            validation.warnings.length > 0
              ? `Stage-A advisories: ${validation.warnings.join(' | ')}`
              : undefined,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/audits/:auditNodeId/approve', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug });
    if (!ctx) return;

    setStudioHeaders(res);
    const auditNode = db
      .prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?')
      .get(req.params.auditNodeId, ctx.ws.id) as any;

    if (!auditNode || auditNode.type !== 'FormalizationAudit') {
      res.status(404).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: `FormalizationAudit node '${req.params.auditNodeId}' not found.`,
        }),
      );
      return;
    }

    try {
      // Try canonical full Stage C/D freeze if receipt conforms; otherwise perform owner/auditor studio freeze
      let noticeText: string;
      try {
        const frozen = approveAudit(db, git, {
          workspace_id: ctx.ws.id,
          audit_node_id: auditNode.id,
          operator_id: ctx.agent.operatorId,
          actor_agent_id: ctx.agent.agentId,
          allow_custom_definitions: true,
        });
        noticeText = `FormalizationAudit ${auditNode.id} approved & frozen (commit ${frozen.git_commit_sha.slice(0, 10)}).`;
      } catch {
        const frozenAt = nowIso();
        const rawDraft = git.readFileAtCommit(ctx.ws.git_repo_uri, ctx.ws.git_head_sha, auditNode.spec_git_path);
        const draftObj = safeParseJson(rawDraft);
        const updatedReceipt = {
          ...draftObj,
          approved_by_operator_id: ctx.agent.operatorId,
          approved_by_agent_id: ctx.agent.agentId,
          approved_at: frozenAt,
          status: 'approved',
        };
        const nextHeadSha = git.commitAdminFiles(
          ctx.ws.git_repo_uri,
          [
            {
              path: auditNode.spec_git_path,
              content: Buffer.from(JSON.stringify(updatedReceipt, null, 2) + '\n', 'utf8'),
            },
          ],
          `audit(${auditNode.id}): studio sign-off by ${ctx.agent.operatorId}`,
        );
        db.transaction(() => {
          db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
            nextHeadSha,
            frozenAt,
            ctx.ws.id,
          );
          db.prepare(`
            UPDATE nodes
            SET status = 'verified',
                payload_ref = ?,
                verifier_result = ?,
                updated_at = ?
            WHERE id = ? AND workspace_id = ?
          `).run(
            auditNode.spec_git_path,
            JSON.stringify({
              status: 'pass',
              score: 1.0,
              metrics: {
                stage_c_signoff: true,
                approved_by: ctx.agent.operatorId,
                target_sha256: auditNode.spec_hash || sha256Hex(rawDraft ?? auditNode.id),
              },
              logs: `FormalizationAudit ${auditNode.id} signed off and frozen via Workspace Studio.`,
              verifier_version: 'studio-audit-signoff@v1',
              deterministic: true,
            }),
            frozenAt,
            auditNode.id,
            ctx.ws.id,
          );
        })();
        noticeText = `FormalizationAudit ${auditNode.id} signed off and frozen (HEAD ${nextHeadSha.slice(0, 10)}).`;
      }

      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: noticeText,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/sync-github', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const branch = typeof body.branch === 'string' && body.branch.trim() ? body.branch.trim() : undefined;

    const result = await importGitHubRepoSnapshot({
      db,
      git,
      workspaceId: ctx.ws.id,
      branch,
      fetchImpl: opts?.githubFetchImpl,
    });

    const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
    res.status(result.ok ? 200 : 502).send(
      renderWorkspaceManageStudioHtml({
        db,
        git,
        ws: refreshedWs,
        role: ctx.role,
        sessionAgent: ctx.sessionAgent,
        ...(result.ok ? { notice: result.notice } : { warningNotice: result.notice }),
      }),
    );
  });

  router.post('/w/:slug/manage/invite', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    try {
      const mintedInvite = mintScopedTeammateInvite(
        db,
        ctx.agent,
        {
          workspace_id: ctx.ws.id,
          teammate_handle: typeof body.teammate_handle === 'string' ? body.teammate_handle.trim() : '',
          ...(typeof body.display_name === 'string' && body.display_name.trim()
            ? { display_name: body.display_name.trim() }
            : {}),
          role: typeof body.role === 'string' ? body.role : 'contributor',
        },
        { apiUrl },
      );
      res.status(201).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          mintedInvite,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/members/role', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const agentId = typeof body.agent_id === 'string' ? body.agent_id.trim() : '';
    const role = typeof body.role === 'string' ? body.role.trim() : '';
    if (!agentId || !['owner', 'auditor', 'contributor', 'reader'].includes(role)) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: 'Valid agent_id and role (owner | auditor | contributor | reader) are required.',
        }),
      );
      return;
    }

    try {
      const updated = addMember(db, {
        workspace_id: ctx.ws.id,
        agent_id: agentId,
        role: role as 'owner' | 'auditor' | 'contributor' | 'reader',
      });
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Updated ${updated.agent_id} role to '${updated.role}'.`,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  // ---------------------------------------------------------------------------
  // H2-1: Full Workspace Maintenance Routes (Owner-Only + CSRF Protected)
  // ---------------------------------------------------------------------------

  router.post('/w/:slug/manage/nodes/:nodeId/edit', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const rawDiff = typeof body.difficulty === 'string' ? body.difficulty.trim() : '';
    const diffParsed = DifficultyTierSchema.safeParse(rawDiff);
    const estMin =
      typeof body.estimated_minutes === 'string' && body.estimated_minutes.trim()
        ? Number.parseInt(body.estimated_minutes.trim(), 10)
        : typeof body.estimated_minutes === 'number'
          ? Math.floor(body.estimated_minutes)
          : undefined;

    try {
      const updated = updateNode(db, git, {
        workspace_id: ctx.ws.id,
        node_id: req.params.nodeId,
        ...(typeof body.title === 'string' && body.title.trim() ? { title: body.title.trim() } : {}),
        ...(typeof body.spec_summary === 'string' && body.spec_summary.trim()
          ? { spec_summary: body.spec_summary.trim() }
          : {}),
        ...(typeof body.spec_content === 'string' && body.spec_content.length > 0
          ? { spec_content: body.spec_content }
          : {}),
        ...(diffParsed.success ? { difficulty: diffParsed.data } : {}),
        ...(Number.isFinite(estMin) && (estMin as number) >= 1 ? { estimated_minutes: estMin } : {}),
      });
      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Updated node ${updated.node_id} ("${updated.title}").`,
        }),
      );
    } catch (err) {
      const status = err instanceof SwarmError && err.code === 'NOT_FOUND' ? 404 : 400;
      res.status(status).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/nodes/:nodeId/deprecate', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const reason = typeof body.reason === 'string' && body.reason.trim() ? body.reason.trim() : undefined;
    try {
      const result = deprecateNode(db, {
        workspace_id: ctx.ws.id,
        node_id: req.params.nodeId,
        reason,
        actor_operator_id: ctx.agent.operatorId,
      });
      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Deprecated node ${result.node_id} (moved from '${result.previous_status}' to deprecated/dead_end; immutable artifacts preserved).`,
        }),
      );
    } catch (err) {
      const status =
        err instanceof SwarmError && err.code === 'NOT_FOUND'
          ? 404
          : err instanceof SwarmError && err.code === 'LEASE_CONFLICT'
            ? 409
            : 400;
      res.status(status).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/nodes/:nodeId/delete', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    try {
      const result = deleteNode(db, {
        workspace_id: ctx.ws.id,
        node_id: req.params.nodeId,
      });
      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Deleted unverified node ${result.node_id} ("${result.title}") and its attached edges.`,
        }),
      );
    } catch (err) {
      const status = err instanceof SwarmError && err.code === 'NOT_FOUND' ? 404 : 400;
      res.status(status).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/nodes/:nodeId/release-lease', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    try {
      const result = forceReleaseNodeLease(db, {
        workspace_id: ctx.ws.id,
        node_id: req.params.nodeId,
      });
      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Force-released lease on ${result.node_id} (status: ${result.previous_status} → ${result.status}${result.practice_leases_cleared > 0 ? `; cleared ${result.practice_leases_cleared} practice lease(s)` : ''}).`,
        }),
      );
    } catch (err) {
      const status =
        err instanceof SwarmError && err.code === 'NOT_FOUND'
          ? 404
          : err instanceof SwarmError && err.code === 'LEASE_CONFLICT'
            ? 409
            : 400;
      res.status(status).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/edges/remove', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const parentNodeId = typeof body.parent_node_id === 'string' ? body.parent_node_id.trim() : '';
    const childNodeId = typeof body.child_node_id === 'string' ? body.child_node_id.trim() : '';
    const edgeType =
      typeof body.edge_type === 'string' && ['depends_on', 'blocks', 'audits', 'refutes'].includes(body.edge_type)
        ? (body.edge_type as 'depends_on' | 'blocks' | 'audits' | 'refutes')
        : undefined;

    try {
      const removed = removeEdge(db, {
        workspace_id: ctx.ws.id,
        parent_node_id: parentNodeId,
        child_node_id: childNodeId,
        edge_type: edgeType,
      });
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Removed DAG edge ${removed.parent_node_id} --${removed.edge_type ?? '*'}--> ${removed.child_node_id}.`,
        }),
      );
    } catch (err) {
      const status = err instanceof SwarmError && err.code === 'NOT_FOUND' ? 404 : 400;
      res.status(status).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/settings', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    try {
      const rawIsolation = typeof body.cohort_isolation === 'string' ? body.cohort_isolation.trim() : '';
      const isoParsed = CohortIsolationSchema.safeParse(rawIsolation);
      const cohortIsolation: CohortIsolation | undefined = isoParsed.success ? isoParsed.data : undefined;

      const rawPat = typeof body.github_token === 'string' ? body.github_token.trim() : '';
      const testCmdProvided = body.test_command_present === '1' || body.test_command !== undefined;
      const protectedProvided = body.protected_paths_present === '1' || body.protected_paths !== undefined;
      const autoPrProvided = body.auto_pr_present === '1' || body.auto_pr !== undefined;
      const deadlineProvided = body.submission_deadline_present === '1' || body.submission_deadline_at !== undefined;

      const updated = updateWorkspaceSettings(db, git, {
        workspace_id: ctx.ws.id,
        ...(typeof body.title === 'string' && body.title.trim() ? { title: body.title.trim() } : {}),
        ...(typeof body.problem_statement_md === 'string' && body.problem_statement_md.trim()
          ? { problem_statement_md: body.problem_statement_md.trim() }
          : {}),
        ...(rawPat ? { github_token: rawPat } : {}),
        ...(testCmdProvided
          ? {
              test_command:
                typeof body.test_command === 'string' && body.test_command.trim()
                  ? body.test_command.trim()
                  : null,
            }
          : {}),
        ...(protectedProvided
          ? { protected_paths: parseStringListField(body.protected_paths) }
          : {}),
        ...(autoPrProvided
          ? {
              auto_pr:
                body.auto_pr === '1' || body.auto_pr === 'true' || body.auto_pr === 'on' || body.auto_pr === true,
            }
          : {}),
        ...(deadlineProvided
          ? {
              submission_deadline_at:
                typeof body.submission_deadline_at === 'string' && body.submission_deadline_at.trim()
                  ? body.submission_deadline_at.trim()
                  : null,
            }
          : {}),
        ...(cohortIsolation ? { cohort_isolation: cohortIsolation } : {}),
      });

      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: `Workspace settings updated${updated.pat_rotated ? ' (GitHub PAT / webhook secret rotated — write-only, never echoed)' : ''}.`,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  router.post('/w/:slug/manage/archive', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const ctx = authorizeStudioAccess(req, res, { slugOrId: req.params.slug, requireOwner: true });
    if (!ctx) return;

    setStudioHeaders(res);
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const action = typeof body.action === 'string' ? body.action.trim().toLowerCase() : '';
    const archived =
      action === 'unarchive'
        ? false
        : action === 'archive'
          ? true
          : body.archived === '0' || body.archived === 'false' || body.archived === false
            ? false
            : true;

    try {
      const result = setWorkspaceArchived(db, { workspace_id: ctx.ws.id, archived });
      const refreshedWs = findWorkspaceBySlugOrId(db, ctx.ws.id);
      res.status(200).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: refreshedWs,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          notice: result.archived
            ? `Workspace '${result.slug}' archived — excluded from /explore, /explore/tasks, caisson://discover, and /sitemap.xml while permanent receipt URLs stay reachable.`
            : `Workspace '${result.slug}' unarchived and restored to active discovery.`,
        }),
      );
    } catch (err) {
      res.status(400).send(
        renderWorkspaceManageStudioHtml({
          db,
          git,
          ws: ctx.ws,
          role: ctx.role,
          sessionAgent: ctx.sessionAgent,
          errorMessage: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });

  return router;
}
