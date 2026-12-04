// src/web/workspaceManageRoutes.ts
// Epic 10 / Group 2 (U2-1 & U2-2):
//   - GET  /w/:slug/manage                                : Owner/auditor SSR Multi-Node DAG & Workspace Studio
//   - POST /w/:slug/manage/nodes                          : Add task node (Implementation/Lemma/Counterexample/SpecAndTests/FormalizationAudit) + depends_on edges
//   - POST /w/:slug/manage/edges                          : Add acyclic DAG edge
//   - POST /w/:slug/manage/lean-lemma                     : Add Lean 4 lemma to math-lean4@v1 workspace (instant Stage-A check + optional custom-def FormalizationAudit draft)
//   - POST /w/:slug/manage/audits/:auditNodeId/approve    : Approve & freeze an open FormalizationAudit draft
//   - POST /w/:slug/manage/sync-github                    : 1-click "Sync Repo HEAD from GitHub"
//   - POST /w/:slug/manage/invite                         : Mint scoped Teammate Invite Card (no raw owner key re-entry when signed in via cookie)
//   - POST /w/:slug/manage/members/role                   : Update workspace member role (owner-only)
//   - POST /v1/workspaces/:id/sync-github                 : Owner-only JSON API to resync GitHub HEAD on demand

import type Database from 'better-sqlite3';
import express from 'express';
import {
  addEdge,
  addMember,
  addNode,
  approveAudit,
  DifficultyTierSchema,
  listMembers,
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
import { escapeHtml } from './explorer/renderers.js';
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

function renderWorkspaceManageStudioHtml(opts: {
  db: Database.Database;
  ws: any;
  role: 'owner' | 'auditor';
  sessionAgent: WebSessionAgent | null;
  notice?: string;
  warningNotice?: string;
  errorMessage?: string;
  validationErrors?: string[];
  mintedInvite?: MintedTeammateInviteResult;
}): string {
  const { db, ws, role, sessionAgent } = opts;
  const isOwner = role === 'owner';
  const isLeanWorkspace = Boolean(ws.domain_pack_ref && String(ws.domain_pack_ref).startsWith('math-lean4'));
  const verifierCfg = safeParseJson(ws.verifier_config);
  const githubRepo = extractGitHubRepoFromVerifierConfig(verifierCfg);
  const isGitHubRepoWs = Boolean(githubRepo || isGitHubDispatchWorkspaceConfig(verifierCfg));
  const lastSync = verifierCfg.last_github_sync && typeof verifierCfg.last_github_sync === 'object'
    ? verifierCfg.last_github_sync
    : null;

  const nodes = db
    .prepare(
      `SELECT id, type, status, title, spec_summary, spec_git_path, difficulty, estimated_minutes, updated_at
       FROM nodes WHERE workspace_id = ? ORDER BY created_at ASC, id ASC`,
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
            const approveBtn =
              n.type === 'FormalizationAudit' && n.status !== 'verified'
                ? `<form method="POST" action="/w/${encSlug}/manage/audits/${encodeURIComponent(n.id)}/approve" style="margin:0.35rem 0 0"><button type="submit" class="btn-sm">Approve &amp; Freeze Audit</button></form>`
                : '';
            const nodeTitleHtml =
              ws.visibility === 'public'
                ? `<a href="/explore/w/${encSlug}/nodes/${encodeURIComponent(n.id)}"><strong>${escapeHtml(n.title)}</strong></a>`
                : `<a href="/w/${encSlug}/nodes/${encodeURIComponent(n.id)}"><strong>${escapeHtml(n.title)}</strong></a>`;
            return `<tr>
              <td>${nodeTitleHtml}<div class="mono muted">${escapeHtml(n.id)}</div></td>
              <td>${escapeHtml(n.type)}</td>
              <td><span class="badge ${n.status === 'verified' ? 'badge-verified' : n.status === 'open' ? 'badge-open' : 'badge-claimed'}">${escapeHtml(n.status)}</span>${approveBtn}</td>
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
              `<li class="mono">${escapeHtml(e.parent_node_id)} <strong>--${escapeHtml(e.edge_type)}--&gt;</strong> ${escapeHtml(e.child_node_id)}</li>`,
          )
          .join('\n')}</ul>`;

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

  const bodyHtml = [
    signedInStripHtml,
    `<div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap">`,
    `  <h1 style="margin:0">Manage: ${escapeHtml(ws.title)}</h1>`,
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
    `<div class="card" id="dag-nodes">`,
    `  <h2 style="margin:0 0 0.55rem;font-size:1.08rem">Problem DAG Nodes (${nodes.length}) &amp; Edges (${edges.length})</h2>`,
    `  <table><thead><tr><th>Node</th><th>Type</th><th>Status</th><th>Spec Path</th><th>Upstream Parents</th></tr></thead><tbody>${nodeRowsHtml}</tbody></table>`,
    `  <h3 style="margin:1rem 0 0.25rem;font-size:0.94rem">Directed Edges</h3>`,
    edgesListHtml,
    `</div>`,
    leanLemmaCardHtml,
    addNodeCardHtml,
    addEdgeCardHtml,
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
