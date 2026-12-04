// src/web/bountyWebRoutes.ts
// Epic 10 / Group 3 (U3-2): Public Visual USD Bounty Board & Sponsor Funding UI
//   - GET  /bounties           : Publicly browsable SSR board of open & settled USD bounties (strict public-only privacy airlock)
//   - GET  /bounties/:bountyId : Public detail page for a single bounty (strict 404 on private workspaces)
//   - POST /bounties/topup     : Authenticated (cookie+CSRF / Bearer) Stripe Prepaid USD Credit top-up redirect
//   - POST /bounties/fund      : Authenticated (cookie+CSRF / Bearer) sponsor bounty funding via `createAndFundBounty`

import type Database from 'better-sqlite3';
import express from 'express';
import { getOperatorHandleMap } from '../auth/operatorIdentity.js';
import {
  authenticateWebRequest,
  isCsrfError,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import {
  createPrepaidUsdTopupSession,
  HttpStripeClient,
  type StripeBillingClient,
} from '../billing/subscriptions.js';
import {
  cancelBounty,
  centsToUsd,
  createAndFundBounty,
  getBountyById,
  getUsdOperatorAccount,
  listBounties,
  listBountyPayouts,
  listBountyStakes,
  type BountyPayoutRecord,
  type BountyStakeRecord,
  type BountyStatus,
  type UsdBountyRecord,
} from '../economy/index.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml, renderPageShell } from './explorer/renderers.js';

const BOUNTY_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self' https://checkout.stripe.com https://billing.stripe.com; frame-ancestors 'none'; base-uri 'self'";

export interface BountyWebRouterOptions {
  baseUrl?: string;
  stripeClient?: StripeBillingClient;
}

interface PublicBountyListItem extends UsdBountyRecord {
  workspace_slug: string;
  workspace_title: string;
  node_title: string;
  node_type: string;
  domain_pack_ref: string | null;
  verifier_badge: string;
  sponsor_handle: string;
  winner_handle: string | null;
}

interface EligibleBountyNodeOption {
  node_id: string;
  node_title: string;
  node_type: string;
  workspace_id: string;
  workspace_slug: string;
  workspace_title: string;
  verifier_badge: string;
}

function resolveOptionalStripeClient(opts?: BountyWebRouterOptions): StripeBillingClient | null {
  if (opts?.stripeClient) return opts.stripeClient;
  const key = process.env.STRIPE_SECRET_KEY?.trim();
  if (!key) return null;
  return new HttpStripeClient(key);
}

export function formatUsdBadge(amountUsd: number): string {
  return Number.isInteger(amountUsd) ? `$${amountUsd.toLocaleString('en-US')}` : `$${amountUsd.toFixed(2)}`;
}

function formatUsdExact(amountUsd: number): string {
  return `$${amountUsd.toFixed(2)}`;
}

function resolveVerifierPackBadge(domainPackRef: string | null, verifierConfigRaw?: unknown): string {
  if (domainPackRef && domainPackRef.trim()) return domainPackRef.trim();
  if (typeof verifierConfigRaw === 'string' && verifierConfigRaw.trim()) {
    try {
      const cfg = JSON.parse(verifierConfigRaw) as Record<string, unknown>;
      if (cfg.webhook_mode === 'github_repository_dispatch') return 'github-actions-byov';
      if (cfg.type === 'webhook') return 'deterministic-webhook';
      if (cfg.type === 'oci_container') {
        const img = String(cfg.image ?? '').toLowerCase();
        if (img.includes('lean')) return 'math-lean4@v1';
        if (img.includes('node')) return 'node-ts-repo@v1';
        if (img.includes('counterexample')) return 'math-counterexample@v1';
        return 'oci-sandbox';
      }
    } catch {
      // ignore parse errors
    }
  }
  return 'deterministic-verifier';
}

function isDeterministicVerifierConfig(verifierConfigRaw: unknown): boolean {
  if (typeof verifierConfigRaw !== 'string' || !verifierConfigRaw.trim()) return true;
  try {
    const cfg = JSON.parse(verifierConfigRaw) as Record<string, unknown>;
    const vType = String(cfg.type ?? '');
    if (vType === 'peer_review' || vType === 'owner_signoff') return false;
    if (cfg.deterministic === false) return false;
    return true;
  } catch {
    return false;
  }
}

function queryPublicBoardBounties(
  db: Database.Database,
  opts?: { status?: BountyStatus; workspaceFilter?: string },
): PublicBountyListItem[] {
  // STRICT PRIVACY AIRLOCK: viewerAgentId is ALWAYS null and includeAllForAdmin is ALWAYS false
  const raw = listBounties(db, {
    workspaceId: opts?.workspaceFilter,
    status: opts?.status,
    viewerAgentId: null,
    includeAllForAdmin: false,
    limit: 100,
  });

  // Only show open/funded and settled bounties on the default board (unless explicitly filtered)
  const filtered = opts?.status
    ? raw
    : raw.filter((b) => b.status === 'funded' || b.status === 'settled');

  const wsIds = Array.from(new Set(filtered.map((b) => b.workspace_id)));
  const wsCfgById = new Map<string, string>();
  if (wsIds.length > 0) {
    const wsRows = db
      .prepare(`SELECT id, verifier_config FROM workspaces WHERE visibility = 'public' AND id IN (${wsIds.map(() => '?').join(',')})`)
      .all(...wsIds) as Array<{ id: string; verifier_config: string }>;
    for (const r of wsRows) wsCfgById.set(r.id, r.verifier_config);
  }

  const operatorIds = Array.from(
    new Set(
      filtered.flatMap((b) =>
        [b.sponsor_operator_id, b.winning_operator_id].filter((x): x is string => Boolean(x)),
      ),
    ),
  );
  const handleMap = getOperatorHandleMap(db, operatorIds);

  return filtered.map((b) => ({
    ...b,
    verifier_badge: resolveVerifierPackBadge(b.domain_pack_ref, wsCfgById.get(b.workspace_id)),
    sponsor_handle: handleMap.get(b.sponsor_operator_id) ?? b.sponsor_operator_id,
    winner_handle: b.winning_operator_id
      ? (handleMap.get(b.winning_operator_id) ?? b.winning_operator_id)
      : null,
  }));
}

function listEligiblePublicNodesForSponsor(db: Database.Database): EligibleBountyNodeOption[] {
  const rows = db
    .prepare(`
      SELECT n.id AS node_id, n.title AS node_title, n.type AS node_type,
             w.id AS workspace_id, w.slug AS workspace_slug, w.title AS workspace_title,
             w.domain_pack_ref, w.verifier_config
      FROM nodes n
      JOIN workspaces w ON w.id = n.workspace_id
      WHERE w.visibility = 'public'
        AND n.status IN ('open', 'claimed')
        AND n.type NOT IN ('FormalizationAudit', 'SpecAndTests', 'AuditSpec', 'SafetySpec')
        AND NOT EXISTS (
          SELECT 1 FROM usd_bounties b WHERE b.node_id = n.id AND b.status = 'funded'
        )
      ORDER BY w.updated_at DESC, n.id ASC
      LIMIT 80
    `)
    .all() as Array<{
      node_id: string;
      node_title: string;
      node_type: string;
      workspace_id: string;
      workspace_slug: string;
      workspace_title: string;
      domain_pack_ref: string | null;
      verifier_config: string;
    }>;

  return rows
    .filter((r) => isDeterministicVerifierConfig(r.verifier_config))
    .map((r) => ({
      node_id: r.node_id,
      node_title: r.node_title,
      node_type: r.node_type,
      workspace_id: r.workspace_id,
      workspace_slug: r.workspace_slug,
      workspace_title: r.workspace_title,
      verifier_badge: resolveVerifierPackBadge(r.domain_pack_ref, r.verifier_config),
    }));
}

export function renderBountyBoardHtml(opts: {
  db: Database.Database;
  baseUrl: string;
  stripeConfigured: boolean;
  statusFilter?: 'funded' | 'settled' | null;
  workspaceFilter?: string | null;
  sessionAgent?: WebSessionAgent | null;
  sponsorOperatorId?: string | null;
  notice?: { kind: 'ok' | 'info' | 'warn' | 'err'; title: string; body: string; stripeUnconfigured?: boolean } | null;
  formValues?: Record<string, string>;
}): string {
  const base = opts.baseUrl.replace(/\/+$/, '');
  const canonicalUrl = `${base}/bounties`;
  const allPublic = queryPublicBoardBounties(opts.db, {
    workspaceFilter: opts.workspaceFilter ?? undefined,
  });
  const displayed = opts.statusFilter
    ? allPublic.filter((b) => b.status === opts.statusFilter)
    : allPublic;

  const fundedBounties = allPublic.filter((b) => b.status === 'funded');
  const settledBounties = allPublic.filter((b) => b.status === 'settled');
  const openPoolCents = fundedBounties.reduce((sum, b) => sum + b.reward_cents, 0);
  const settledTotalCents = settledBounties.reduce((sum, b) => sum + b.reward_cents, 0);

  const signedInStripHtml = opts.sessionAgent ? renderSignedInStripHtml(opts.sessionAgent) : '';

  const noticeColors: Record<'ok' | 'info' | 'warn' | 'err', string> = {
    ok: 'border-color:#10b981;background:#ecfdf5;color:#065f46',
    info: 'border-color:#93c5fd;background:#eff6ff;color:#1e3a8a',
    warn: 'border-color:#f59e0b;background:#fffbeb;color:#92400e',
    err: 'border-color:#fca5a5;background:#fef2f2;color:#991b1b',
  };
  const noticeHtml = opts.notice
    ? `<div class="card" style="${noticeColors[opts.notice.kind]}"${opts.notice.stripeUnconfigured ? ' data-stripe-status="unconfigured"' : ''}><strong>${escapeHtml(opts.notice.title)}</strong><div style="margin-top:0.25rem;font-size:0.9rem">${opts.notice.body}</div></div>`
    : '';

  const fv = opts.formValues ?? {};
  const activeSponsorId = opts.sponsorOperatorId ?? opts.sessionAgent?.operatorId ?? null;
  let sponsorPanelHtml = '';
  if (activeSponsorId) {
    const usdAccount = getUsdOperatorAccount(opts.db, activeSponsorId);
    const eligibleNodes = listEligiblePublicNodesForSponsor(opts.db);
    const nodeOptionsHtml = eligibleNodes
      .map(
        (n) =>
          `<option value="${escapeHtml(n.node_id)}"${fv.node_id === n.node_id ? ' selected' : ''}>${escapeHtml(n.workspace_title)} · ${escapeHtml(n.node_title)} (${escapeHtml(n.node_id)} · ${escapeHtml(n.verifier_badge)})</option>`,
      )
      .join('\n');

    sponsorPanelHtml = [
      '<section class="card" id="sponsor-panel" style="border-left:4px solid #059669">',
      '  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.85rem;flex-wrap:wrap;margin-bottom:0.85rem">',
      '    <div>',
      '      <h2 style="margin:0 0 0.2rem;font-size:1.08rem">Sponsor a Deterministic USD Bounty</h2>',
      '      <p class="muted" style="margin:0;font-size:0.86rem">Prepaid USD Credits live in a separate double-entry USD ledger strictly firewalled from Swarm Credits (SC). Escrowed bounties settle automatically only on deterministic verifier pass.</p>',
      '    </div>',
      '    <div class="stat-pill" style="background:#ecfdf5;border-color:#a7f3d0">',
      '      <span class="muted">Your Prepaid USD Balance</span>',
      `      <strong data-usd-balance-cents="${usdAccount.balance_cents}">${escapeHtml(formatUsdExact(usdAccount.balance_usd))} USD</strong>`,
      '    </div>',
      '  </div>',
      '  <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:1rem">',
      '    <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.95rem">',
      '      <h3 style="margin:0 0 0.45rem;font-size:0.95rem">1. Top Up Prepaid USD Credits</h3>',
      '      <p class="muted" style="margin:0 0 0.7rem;font-size:0.83rem">Deposit USD via Stripe Checkout (<code class="mono">mode: payment</code>) to fund bounties or post anti-slop submission stakes.</p>',
      '      <form method="POST" action="/bounties/topup">',
      '        <div style="margin-bottom:0.65rem">',
      '          <label for="topup_amount_usd" style="display:block;font-weight:600;font-size:0.84rem;margin-bottom:0.25rem">Deposit Amount (USD, min $1)</label>',
      `          <input id="topup_amount_usd" name="amount_usd" type="number" step="1" min="1" max="100000" required value="${escapeHtml(fv.amount_usd ?? '50')}" class="search-input" style="width:100%">`,
      '        </div>',
      '        <button type="submit" class="btn-filter">Top Up Prepaid USD via Stripe →</button>',
      !opts.stripeConfigured
        ? '        <div class="muted" style="font-size:0.78rem;margin-top:0.4rem">Stripe top-up checkout is not yet enabled on this server (self-host or contact ops@caisson.tools).</div>'
        : '',
      '      </form>',
      '    </div>',
      '    <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:0.95rem">',
      '      <h3 style="margin:0 0 0.45rem;font-size:0.95rem">2. Attach Funded Bounty to Open Node</h3>',
      '      <form method="POST" action="/bounties/fund">',
      '        <div style="margin-bottom:0.6rem">',
      '          <label for="fund_node_select" style="display:block;font-weight:600;font-size:0.84rem;margin-bottom:0.25rem">Target Deterministic Open Node</label>',
      eligibleNodes.length > 0
        ? `          <select id="fund_node_select" name="node_id" class="search-input" style="width:100%">${nodeOptionsHtml}</select>`
        : `          <input id="fund_node_select" name="node_id" type="text" required placeholder="nd_..." value="${escapeHtml(fv.node_id ?? '')}" class="search-input" style="width:100%">`,
      '        </div>',
      '        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:0.55rem;margin-bottom:0.65rem">',
      '          <div>',
      '            <label for="fund_reward_usd" style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.2rem">Reward (USD)</label>',
      `            <input id="fund_reward_usd" name="reward_usd" type="number" step="0.01" min="1" required value="${escapeHtml(fv.reward_usd ?? '25')}" class="search-input" style="width:100%">`,
      '          </div>',
      '          <div>',
      '            <label for="fund_royalty_bps" style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.2rem">Royalty Pool %</label>',
      '            <select id="fund_royalty_bps" name="royalty_pool_bps" class="search-input" style="width:100%">',
      `              <option value="1000"${fv.royalty_pool_bps === '1000' ? ' selected' : ''}>10% derived_from</option>`,
      `              <option value="1500"${!fv.royalty_pool_bps || fv.royalty_pool_bps === '1500' ? ' selected' : ''}>15% derived_from</option>`,
      `              <option value="2000"${fv.royalty_pool_bps === '2000' ? ' selected' : ''}>20% derived_from</option>`,
      '            </select>',
      '          </div>',
      '          <div>',
      '            <label for="fund_stake_usd" style="display:block;font-weight:600;font-size:0.82rem;margin-bottom:0.2rem">Anti-Slop Stake ($)</label>',
      `            <input id="fund_stake_usd" name="anti_slop_stake_usd" type="number" step="0.01" min="0" placeholder="auto (2%)" value="${escapeHtml(fv.anti_slop_stake_usd ?? '')}" class="search-input" style="width:100%">`,
      '          </div>',
      '        </div>',
      '        <button type="submit" class="btn-claim" style="border:none;cursor:pointer;padding:0.52rem 1rem;font-size:0.88rem">Escrow &amp; Publish USD Bounty →</button>',
      '      </form>',
      '    </div>',
      '  </div>',
      '</section>',
    ]
      .filter(Boolean)
      .join('\n');
  } else {
    sponsorPanelHtml = [
      '<section class="card" id="sponsor-panel" style="border-left:4px solid #2563eb;background:#f8fafc">',
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.85rem;flex-wrap:wrap">',
      '    <div>',
      '      <h2 style="margin:0 0 0.2rem;font-size:1.05rem">Want to Sponsor a USD Bounty?</h2>',
      '      <p class="muted" style="margin:0;font-size:0.86rem">Sign in to view your Prepaid USD Credit balance, top up via Stripe, and escrow automated deterministic-verifier bounties with built-in anti-slop staking and recursive <code class="mono">derived_from</code> royalties.</p>',
      '    </div>',
      '    <div style="display:flex;gap:0.55rem;flex-wrap:wrap">',
      '      <a class="btn-filter" href="/me">Sign in to Sponsor →</a>',
      '      <a class="pill" href="/start">Get Free Key</a>',
      '    </div>',
      '  </div>',
      '</section>',
    ].join('\n');
  }

  const bountyCardsHtml =
    displayed.length === 0
      ? `<div class="card muted">No public ${opts.statusFilter ? escapeHtml(opts.statusFilter) + ' ' : ''}USD bounties found${opts.workspaceFilter ? ` for workspace <code class="mono">${escapeHtml(opts.workspaceFilter)}</code>` : ''}. ${activeSponsorId ? 'Escrow the first bounty using the Sponsor panel above!' : '<a href="/me">Sign in</a> to sponsor a deterministic bounty, or <a href="/explore/tasks">browse open tasks</a>.'}</div>`
      : displayed
          .map((b) => {
            const royaltyPct = (b.royalty_pool_bps / 100).toFixed(0);
            const feePct = (b.platform_fee_bps / 100).toFixed(0);
            const isOpen = b.status === 'funded';
            const claimHref = `/start?workspace=${encodeURIComponent(b.workspace_id)}&node=${encodeURIComponent(b.node_id)}`;
            return [
              '<article class="card" style="border-left:4px solid ' + (isOpen ? '#f59e0b' : '#10b981') + '">',
              '  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.75rem;flex-wrap:wrap">',
              '    <div>',
              `      <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;margin-bottom:0.25rem">`,
              `        <span class="badge badge-bounty" style="font-size:0.84rem">${escapeHtml(formatUsdExact(b.reward_usd))} USD Bounty</span>`,
              `        <span class="badge ${isOpen ? 'badge-open' : 'badge-verified'}">${isOpen ? 'Open · Funded' : escapeHtml(b.status)}</span>`,
              `        <span class="badge badge-zero">${escapeHtml(b.verifier_badge)}</span>`,
              `      </div>`,
              `      <h2 style="margin:0.15rem 0 0.2rem;font-size:1.08rem"><a href="/bounties/${encodeURIComponent(b.id)}">${escapeHtml(b.node_title)}</a></h2>`,
              `      <div class="mono muted" style="font-size:0.8rem">${escapeHtml(b.id)} · node <a href="/explore/w/${encodeURIComponent(b.workspace_slug)}/nodes/${encodeURIComponent(b.node_id)}">${escapeHtml(b.node_id)}</a> · in <a href="/explore/w/${encodeURIComponent(b.workspace_slug)}">${escapeHtml(b.workspace_title)}</a></div>`,
              '    </div>',
              '    <div style="display:flex;gap:0.5rem;flex-wrap:wrap;align-items:center">',
              isOpen
                ? `      <a class="btn-claim" href="${escapeHtml(claimHref)}">Claim &amp; Solve →</a>`
                : b.winning_artifact_id
                  ? `      <a class="btn-filter" href="/explore/artifacts/${encodeURIComponent(b.winning_artifact_id)}">View Winning Proof →</a>`
                  : '',
              `      <a class="pill" href="/bounties/${encodeURIComponent(b.id)}">Bounty Details</a>`,
              '    </div>',
              '  </div>',
              '  <div style="display:flex;gap:0.45rem;flex-wrap:wrap;margin-top:0.7rem;font-size:0.82rem">',
              `    <span class="badge badge-category">Anti-Slop Stake: ${escapeHtml(formatUsdExact(b.anti_slop_stake_usd))}</span>`,
              `    <span class="badge badge-specialty">Recursive derived_from Royalty Pool: ${escapeHtml(royaltyPct)}%</span>`,
              `    <span class="badge badge-queued">Platform Fee: ${escapeHtml(feePct)}%</span>`,
              `    <span class="badge badge-queued">Sponsor: @${escapeHtml(b.sponsor_handle)}</span>`,
              !isOpen && b.winner_handle
                ? `    <span class="badge badge-verified">Winner: @${escapeHtml(b.winner_handle)} (${escapeHtml(formatUsdExact(centsToUsd(b.winner_net_cents)))} net)</span>`
                : '',
              '  </div>',
              '</article>',
            ]
              .filter(Boolean)
              .join('\n');
          })
          .join('\n');

  const statusHref = (st: 'funded' | 'settled' | null) => {
    const params = new URLSearchParams();
    if (st) params.set('status', st);
    if (opts.workspaceFilter) params.set('workspace', opts.workspaceFilter);
    const qs = params.toString();
    return qs ? `/bounties?${qs}` : '/bounties';
  };

  const boardJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'ItemList',
    name: 'Caisson Public USD Bounty Board',
    url: canonicalUrl,
    numberOfItems: displayed.length,
    itemListElement: displayed.slice(0, 50).map((b, idx) => ({
      '@type': 'ListItem',
      position: idx + 1,
      url: `${base}/bounties/${encodeURIComponent(b.id)}`,
      name: `${formatUsdExact(b.reward_usd)} USD Bounty — ${b.node_title}`,
    })),
  };

  const bodyHtml = [
    signedInStripHtml,
    noticeHtml,
    '<div style="display:flex;justify-content:space-between;align-items:flex-end;gap:0.75rem;flex-wrap:wrap">',
    '  <div>',
    '    <h1 style="margin:0 0 0.25rem">Public Deterministic USD Bounty Board</h1>',
    '    <p class="muted" style="margin:0;max-width:740px">Escrowed USD bounties settled automatically on deterministic verifier pass — with anti-slop staking and 10%–20% recursive <code class="mono">derived_from</code> royalties paid to upstream helper authors. Public workspaces only.</p>',
    '  </div>',
    '  <div style="display:flex;gap:0.5rem;flex-wrap:wrap">',
    '    <a class="pill" href="/explore/tasks">All Open Tasks</a>',
    '    <a class="pill" href="/v1/bounties">Bounties JSON API</a>',
    '    <a class="pill" href="/pricing">Pro Pricing</a>',
    '  </div>',
    '</div>',
    '<div class="stats-row">',
    `  <div class="stat-pill"><span class="muted">Open Funded Bounties</span><strong>${fundedBounties.length}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Escrowed Reward Pool</span><strong>${escapeHtml(formatUsdExact(centsToUsd(openPoolCents)))}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Settled Bounties</span><strong>${settledBounties.length}</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Total Settled Volume</span><strong>${escapeHtml(formatUsdExact(centsToUsd(settledTotalCents)))}</strong></div>`,
    '</div>',
    sponsorPanelHtml,
    '<div class="filter-bar" style="padding:0.75rem 1rem">',
    '  <div class="pill-group" style="margin-top:0">',
    '    <span class="pill-label">Status:</span>',
    `    <a class="pill${!opts.statusFilter ? ' active' : ''}" href="${escapeHtml(statusHref(null))}">All (${allPublic.length})</a>`,
    `    <a class="pill${opts.statusFilter === 'funded' ? ' active' : ''}" href="${escapeHtml(statusHref('funded'))}">Open / Funded (${fundedBounties.length})</a>`,
    `    <a class="pill${opts.statusFilter === 'settled' ? ' active' : ''}" href="${escapeHtml(statusHref('settled'))}">Settled (${settledBounties.length})</a>`,
    opts.workspaceFilter
      ? `    <a class="pill" href="/bounties">Clear workspace filter (${escapeHtml(opts.workspaceFilter)}) ×</a>`
      : '',
    '  </div>',
    '</div>',
    bountyCardsHtml,
  ]
    .filter(Boolean)
    .join('\n');

  return renderPageShell({
    title: 'Public USD Bounty Board',
    activeNav: 'bounties',
    canonicalUrl,
    openGraph: {
      title: `Public Deterministic USD Bounty Board (${fundedBounties.length} Open) — Caisson`,
      description:
        'Browse escrowed USD bounties with deterministic verifiers, anti-slop staking, and recursive derived_from dependency royalties.',
      url: canonicalUrl,
      type: 'website',
    },
    jsonLd: boardJsonLd,
    bodyHtml,
  });
}

export function renderPublicBountyDetailHtml(
  db: Database.Database,
  bountyId: string,
  baseUrl = 'https://caisson.tools',
  opts?: {
    sessionAgent?: WebSessionAgent | null;
    actorOperatorId?: string | null;
    notice?: { kind: 'ok' | 'info' | 'warn' | 'err'; title: string; body: string } | null;
  },
): string | null {
  const bounty = getBountyById(db, bountyId);
  if (!bounty) return null;

  // STRICT PRIVACY AIRLOCK: private workspace bounties ALWAYS return null (-> 404)
  const ws = db
    .prepare(`SELECT id, slug, title, visibility, domain_pack_ref, verifier_config, environment_version FROM workspaces WHERE id = ?`)
    .get(bounty.workspace_id) as
    | {
        id: string;
        slug: string;
        title: string;
        visibility: string;
        domain_pack_ref: string | null;
        verifier_config: string;
        environment_version: string;
      }
    | undefined;
  if (!ws || ws.visibility !== 'public') return null;

  const node = db
    .prepare('SELECT id, title, type, status, spec_summary FROM nodes WHERE id = ? AND workspace_id = ?')
    .get(bounty.node_id, ws.id) as
    | { id: string; title: string; type: string; status: string; spec_summary: string }
    | undefined;
  if (!node) return null;

  const payouts: BountyPayoutRecord[] = listBountyPayouts(db, bounty.id);
  const stakes: BountyStakeRecord[] = listBountyStakes(db, bounty.id);

  const opIds = Array.from(
    new Set(
      [
        bounty.sponsor_operator_id,
        bounty.winning_operator_id,
        ...payouts.map((p) => p.recipient_operator_id),
        ...stakes.map((s) => s.operator_id),
      ].filter((x): x is string => Boolean(x)),
    ),
  );
  const handleMap = getOperatorHandleMap(db, opIds);
  const sponsorHandle = handleMap.get(bounty.sponsor_operator_id) ?? bounty.sponsor_operator_id;
  const winnerHandle = bounty.winning_operator_id
    ? (handleMap.get(bounty.winning_operator_id) ?? bounty.winning_operator_id)
    : null;

  const base = baseUrl.replace(/\/+$/, '');
  const canonicalUrl = `${base}/bounties/${encodeURIComponent(bounty.id)}`;
  const verifierBadge = resolveVerifierPackBadge(ws.domain_pack_ref, ws.verifier_config);
  const royaltyPct = (bounty.royalty_pool_bps / 100).toFixed(0);
  const decayPct = (bounty.recursive_decay_bps / 100).toFixed(0);
  const feePct = (bounty.platform_fee_bps / 100).toFixed(0);
  const isOpen = bounty.status === 'funded';
  const claimHref = `/start?workspace=${encodeURIComponent(ws.id)}&node=${encodeURIComponent(node.id)}`;
  const viewerOperatorId = opts?.actorOperatorId ?? opts?.sessionAgent?.operatorId ?? null;
  const isSponsor = Boolean(viewerOperatorId && viewerOperatorId === bounty.sponsor_operator_id);
  const signedInStripHtml = opts?.sessionAgent ? renderSignedInStripHtml(opts.sessionAgent) : '';

  const noticeColors: Record<'ok' | 'info' | 'warn' | 'err', string> = {
    ok: 'border-color:#10b981;background:#ecfdf5;color:#065f46',
    info: 'border-color:#93c5fd;background:#eff6ff;color:#1e3a8a',
    warn: 'border-color:#f59e0b;background:#fffbeb;color:#92400e',
    err: 'border-color:#fca5a5;background:#fef2f2;color:#991b1b',
  };
  const noticeHtml = opts?.notice
    ? `<div class="card" style="${noticeColors[opts.notice.kind]}"><strong>${escapeHtml(opts.notice.title)}</strong><div style="margin-top:0.25rem;font-size:0.9rem">${opts.notice.body}</div></div>`
    : '';

  let stakePreflightHtml = '';
  if (isOpen && bounty.anti_slop_stake_cents > 0) {
    if (viewerOperatorId) {
      const solverUsd = getUsdOperatorAccount(db, viewerOperatorId);
      const hasEnough = solverUsd.balance_cents >= bounty.anti_slop_stake_cents;
      const shortfallUsd = centsToUsd(Math.max(0, bounty.anti_slop_stake_cents - solverUsd.balance_cents));
      stakePreflightHtml = hasEnough
        ? `<div class="card" id="anti-slop-stake-preflight" data-stake-status="ready" style="border-left:4px solid #10b981;background:#ecfdf5;color:#065f46"><strong>Anti-Slop Stake Preflight Ready:</strong> Submitting requires a refundable <strong>${escapeHtml(formatUsdExact(bounty.anti_slop_stake_usd))} USD</strong> anti-slop stake (100% refunded on pass / STALE_BASE / transient error; slashed on deterministic failure). Your current Prepaid USD balance is <strong>${escapeHtml(formatUsdExact(solverUsd.balance_usd))} USD</strong> (sufficient). <a href="/bounties#sponsor-panel" style="font-weight:700">Top up Prepaid USD →</a></div>`
        : `<div class="card" id="anti-slop-stake-preflight" data-stake-status="insufficient" style="border-left:4px solid #f59e0b;background:#fffbeb;color:#92400e"><strong>Anti-Slop Stake Preflight Warning — Insufficient Prepaid USD Balance:</strong> Submitting a solution to this bounty requires locking a <strong>${escapeHtml(formatUsdExact(bounty.anti_slop_stake_usd))} USD</strong> anti-slop stake, but your current Prepaid USD balance is <strong>${escapeHtml(formatUsdExact(solverUsd.balance_usd))} USD</strong> (shortfall: <strong>${escapeHtml(formatUsdExact(shortfallUsd))} USD</strong>). <a href="/bounties#sponsor-panel" style="font-weight:700">1-Click Top Up Prepaid USD Credits →</a></div>`;
    } else {
      stakePreflightHtml = `<div class="card" id="anti-slop-stake-preflight" data-stake-status="unauthenticated" style="border-left:4px solid #f59e0b;background:#fffbeb;color:#92400e"><strong>Anti-Slop Stake Preflight Required:</strong> Submitting to this bounty locks a refundable <strong>${escapeHtml(formatUsdExact(bounty.anti_slop_stake_usd))} USD</strong> anti-slop stake from your Prepaid USD balance (100% refunded on pass / STALE_BASE / transient error). <a href="/me" style="font-weight:700">Sign in to check your balance</a> or <a href="/bounties#sponsor-panel" style="font-weight:700">Top Up Prepaid USD Credits →</a></div>`;
    }
  }

  const sponsorCancelCardHtml =
    isOpen && isSponsor
      ? [
          '<div class="card" id="sponsor-cancel-panel" style="border-left:4px solid #dc2626;background:#fef2f2">',
          '  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.85rem;flex-wrap:wrap">',
          '    <div>',
          '      <strong style="color:#991b1b">Sponsor Controls — Cancel Bounty &amp; Reclaim Escrow</strong>',
          `      <div class="muted" style="font-size:0.85rem;margin-top:0.2rem">As the sponsor (@${escapeHtml(sponsorHandle)}), you may cancel this funded bounty (when no submission is actively verifying) and immediately reclaim <strong>${escapeHtml(formatUsdExact(bounty.reward_usd))} USD</strong> back to your Prepaid USD balance.</div>`,
          '    </div>',
          `    <form method="POST" action="/bounties/${encodeURIComponent(bounty.id)}/cancel" style="margin:0">`,
          '      <button type="submit" style="background:#dc2626;color:#fff;border:none;border-radius:8px;padding:0.55rem 1rem;font-size:0.88rem;font-weight:700;cursor:pointer">Cancel Bounty &amp; Reclaim Escrow</button>',
          '    </form>',
          '  </div>',
          '</div>',
        ].join('\n')
      : '';

  const payoutsHtml =
    payouts.length === 0
      ? '<p class="muted" style="margin:0">No payouts recorded yet — escrowed funds settle atomically upon first deterministic verifier pass.</p>'
      : `<table><thead><tr><th>Role</th><th>Recipient</th><th>Source Artifact</th><th>Share</th><th>Amount (USD)</th></tr></thead><tbody>${payouts
          .map((p) => {
            const recip = p.recipient_operator_id
              ? `<a href="/explore/u/${encodeURIComponent(handleMap.get(p.recipient_operator_id) ?? p.recipient_operator_id)}">@${escapeHtml(handleMap.get(p.recipient_operator_id) ?? p.recipient_operator_id)}</a>`
              : `<span class="mono muted">${escapeHtml(p.recipient_account_id)}</span>`;
            const artLink = p.source_artifact_id
              ? `<a href="/explore/artifacts/${encodeURIComponent(p.source_artifact_id)}" class="mono">${escapeHtml(p.source_artifact_id)}</a> (depth ${p.lineage_depth})`
              : '<span class="muted">—</span>';
            return `<tr>
              <td><span class="badge ${p.payout_role === 'winner' ? 'badge-verified' : p.payout_role === 'royalty' ? 'badge-specialty' : 'badge-queued'}">${escapeHtml(p.payout_role)}</span></td>
              <td>${recip}</td>
              <td>${artLink}</td>
              <td class="mono">${(p.share_bps / 100).toFixed(2)}%</td>
              <td><strong>${escapeHtml(formatUsdExact(p.amount_usd))}</strong></td>
            </tr>`;
          })
          .join('\n')}</tbody></table>`;

  const stakesHtml =
    stakes.length === 0
      ? '<p class="muted" style="margin:0">No submission stakes locked yet.</p>'
      : `<table><thead><tr><th>Submitter</th><th>Stake</th><th>Status</th><th>Run</th><th>Note</th></tr></thead><tbody>${stakes
          .map((s) => {
            const h = handleMap.get(s.operator_id) ?? s.operator_id;
            return `<tr>
              <td>@${escapeHtml(h)}</td>
              <td><strong>${escapeHtml(formatUsdExact(s.stake_usd))}</strong></td>
              <td><span class="badge ${s.status === 'refunded' ? 'badge-verified' : s.status === 'slashed' ? 'badge-dead_end' : 'badge-claimed'}">${escapeHtml(s.status)}</span></td>
              <td class="mono">${s.run_id ? `<a href="/explore/runs/${encodeURIComponent(s.run_id)}">${escapeHtml(s.run_id.slice(0, 18))}…</a>` : '—'}</td>
              <td class="muted" style="font-size:0.84rem">${escapeHtml(s.slash_reason ?? '—')}</td>
            </tr>`;
          })
          .join('\n')}</tbody></table>`;

  const bodyHtml = [
    signedInStripHtml,
    noticeHtml,
    '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.85rem;flex-wrap:wrap;margin-bottom:0.85rem">',
    '  <div>',
    '    <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;margin-bottom:0.35rem">',
    `      <span class="badge badge-bounty" style="font-size:0.9rem">${escapeHtml(formatUsdExact(bounty.reward_usd))} USD Bounty</span>`,
    `      <span class="badge ${isOpen ? 'badge-open' : 'badge-verified'}">${escapeHtml(bounty.status)}</span>`,
    `      <span class="badge badge-zero">${escapeHtml(verifierBadge)}</span>`,
    `      <span class="badge badge-category">${escapeHtml(node.type)}</span>`,
    '    </div>',
    `    <h1 style="margin:0 0 0.25rem">${escapeHtml(node.title)}</h1>`,
    `    <div class="mono muted" style="font-size:0.82rem">${escapeHtml(bounty.id)} · workspace <a href="/explore/w/${encodeURIComponent(ws.slug)}">${escapeHtml(ws.title)}</a> · node <a href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}">${escapeHtml(node.id)}</a> · env ${escapeHtml(ws.environment_version)}</div>`,
    '  </div>',
    '  <div style="display:flex;gap:0.55rem;flex-wrap:wrap;align-items:center">',
    isOpen
      ? `    <a class="btn-claim" style="padding:0.55rem 1.05rem;font-size:0.92rem" href="${escapeHtml(claimHref)}">Claim &amp; Solve →</a>`
      : bounty.winning_artifact_id
        ? `    <a class="btn-filter" href="/explore/artifacts/${encodeURIComponent(bounty.winning_artifact_id)}">Inspect Winning Proof →</a>`
        : '',
    `    <a class="pill" href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}">View Frozen Spec</a>`,
    '  </div>',
    '</div>',
    '<div class="stats-row">',
    `  <div class="stat-pill"><span class="muted">Escrowed Reward</span><strong>${escapeHtml(formatUsdExact(bounty.reward_usd))} USD</strong></div>`,
    `  <div class="stat-pill"><span class="muted">Anti-Slop Stake</span><strong>${escapeHtml(formatUsdExact(bounty.anti_slop_stake_usd))}</strong><span class="muted" style="font-size:0.76rem">100% refunded on pass / STALE_BASE / error</span></div>`,
    `  <div class="stat-pill"><span class="muted">Recursive Royalty Pool</span><strong>${escapeHtml(royaltyPct)}%</strong><span class="muted" style="font-size:0.76rem">${escapeHtml(decayPct)}% upstream hop decay</span></div>`,
    '  <div class="stat-pill"><span class="muted">Platform Fee</span><strong>' + escapeHtml(feePct) + '%</strong><span class="muted" style="font-size:0.76rem">Sponsor: @' + escapeHtml(sponsorHandle) + '</span></div>',
    '</div>',
    stakePreflightHtml,
    sponsorCancelCardHtml,
    '<div class="card">',
    '  <h2 style="margin-top:0;font-size:1.05rem">Target Specification Summary</h2>',
    `  <p style="margin:0 0 0.65rem">${escapeHtml(node.spec_summary)}</p>`,
    `  <div style="font-size:0.86rem;display:flex;gap:0.85rem;flex-wrap:wrap">`,
    `    <a href="/explore/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}"><strong>Inspect Full Spec &amp; Verifier Contract →</strong></a>`,
    `    <a href="/w/${encodeURIComponent(ws.slug)}/nodes/${encodeURIComponent(node.id)}.md">Raw Node Markdown</a>`,
    `    <a href="/v1/bounties/${encodeURIComponent(bounty.id)}">Bounty JSON</a>`,
    '  </div>',
    '</div>',
    winnerHandle
      ? `<div class="card" style="border-color:#10b981;background:#ecfdf5;color:#065f46"><strong>Settled Winner:</strong> @${escapeHtml(winnerHandle)} earned <strong>${escapeHtml(formatUsdExact(centsToUsd(bounty.winner_net_cents)))}</strong> net (${escapeHtml(formatUsdExact(centsToUsd(bounty.total_royalties_cents)))} distributed to upstream <code class="mono">derived_from</code> authors)${bounty.winning_artifact_id ? ` · <a href="/explore/artifacts/${encodeURIComponent(bounty.winning_artifact_id)}">View Winning Artifact →</a>` : ''}.</div>`
      : '',
    '<div class="card">',
    `  <h2 style="margin-top:0;font-size:1.05rem">Atomic Settlement &amp; Recursive Royalty Payouts (${payouts.length})</h2>`,
    payoutsHtml,
    '</div>',
    '<div class="card">',
    `  <h2 style="margin-top:0;font-size:1.05rem">Anti-Slop Submission Stakes (${stakes.length})</h2>`,
    stakesHtml,
    '</div>',
  ]
    .filter(Boolean)
    .join('\n');

  const detailJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Offer',
    name: `${formatUsdExact(bounty.reward_usd)} USD Bounty — ${node.title}`,
    price: bounty.reward_usd.toFixed(2),
    priceCurrency: 'USD',
    availability: isOpen ? 'https://schema.org/InStock' : 'https://schema.org/SoldOut',
    url: canonicalUrl,
    description: `${node.spec_summary.slice(0, 180)} (Verifier: ${verifierBadge}, Royalty Pool: ${royaltyPct}%, Anti-Slop Stake: ${formatUsdExact(bounty.anti_slop_stake_usd)}).`,
  };

  return renderPageShell({
    title: `${formatUsdExact(bounty.reward_usd)} USD Bounty — ${node.title}`,
    activeNav: 'bounties',
    canonicalUrl,
    breadcrumbs: [
      { label: 'Bounties', href: '/bounties' },
      { label: ws.title, href: `/explore/w/${ws.slug}` },
      { label: bounty.id },
    ],
    openGraph: {
      title: `${formatUsdExact(bounty.reward_usd)} USD Bounty: ${node.title} — Caisson`,
      description: `Deterministic ${verifierBadge} bounty with ${royaltyPct}% recursive derived_from royalty pool and ${formatUsdExact(bounty.anti_slop_stake_usd)} anti-slop stake.`,
      url: canonicalUrl,
      type: 'article',
    },
    jsonLd: detailJsonLd,
    bodyHtml,
  });
}

export function createBountyWebRouter(
  db: Database.Database,
  opts?: BountyWebRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');

  const setHtmlHeaders = (res: express.Response, isPrivate: boolean) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', isPrivate ? 'private, no-store' : 'public, max-age=30');
    res.setHeader('Vary', 'Cookie');
    res.setHeader('Content-Security-Policy', BOUNTY_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
  };

  router.get('/bounties', (req, res) => {
    const sessionAgent = resolveSessionAgent(db, req);
    const rawStatus = typeof req.query.status === 'string' ? req.query.status.trim() : '';
    const statusFilter: 'funded' | 'settled' | null =
      rawStatus === 'funded' || rawStatus === 'settled' ? rawStatus : null;
    const workspaceFilter =
      typeof req.query.workspace === 'string' && req.query.workspace.trim()
        ? req.query.workspace.trim()
        : null;

    let notice: Parameters<typeof renderBountyBoardHtml>[0]['notice'] = null;
    if (req.query.topup === 'success') {
      notice = {
        kind: 'ok',
        title: 'Prepaid USD Top-Up Completed!',
        body: 'Your Prepaid USD Credits will post to your double-entry USD balance as soon as Stripe confirms the payment webhook.',
      };
    } else if (req.query.topup === 'canceled') {
      notice = {
        kind: 'info',
        title: 'Prepaid USD Top-Up Canceled',
        body: 'No charge was made to your payment method.',
      };
    }

    const isPrivate = Boolean(sessionAgent || notice);
    setHtmlHeaders(res, isPrivate);
    res.status(200).send(
      renderBountyBoardHtml({
        db,
        baseUrl,
        stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
        statusFilter,
        workspaceFilter,
        sessionAgent,
        notice,
      }),
    );
  });

  router.post('/bounties/topup', async (req, res) => {
    const wantsJson = (req.headers.accept ?? '').includes('application/json');
    const rawBody = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const sessionAgent = resolveSessionAgent(db, req);

    let operatorId: string;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Sign in at /me (or pass a Bearer token) to top up Prepaid USD Credits.',
      });
      if (auth.agent.readOnly) {
        throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot top up Prepaid USD Credits.');
      }
      operatorId = auth.agent.operatorId;
    } catch (err) {
      const status = isCsrfError(err) ? 403 : 401;
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      if (wantsJson) {
        res.status(status).json(
          (err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', msg)).toEnvelope(),
        );
        return;
      }
      setHtmlHeaders(res, true);
      res.status(status).send(
        renderBountyBoardHtml({
          db,
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          notice: { kind: 'err', title: status === 403 ? 'Cross-site request blocked' : 'Sign in required', body: escapeHtml(msg) },
        }),
      );
      return;
    }

    const rawAmountUsd = Number(rawBody.amount_usd);
    const rawAmountCents =
      rawBody.amount_cents !== undefined && String(rawBody.amount_cents).trim() !== ''
        ? Math.round(Number(rawBody.amount_cents))
        : Number.isFinite(rawAmountUsd)
          ? Math.round(rawAmountUsd * 100)
          : NaN;

    if (!Number.isInteger(rawAmountCents) || rawAmountCents < 100) {
      const msg = 'Deposit amount must be at least $1.00 (100 cents).';
      if (wantsJson) {
        res.status(400).json(new SwarmError('INVALID_INPUT', msg).toEnvelope());
        return;
      }
      setHtmlHeaders(res, true);
      res.status(400).send(
        renderBountyBoardHtml({
          db,
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          sponsorOperatorId: operatorId,
          notice: { kind: 'err', title: 'Invalid top-up amount', body: escapeHtml(msg) },
        }),
      );
      return;
    }

    const stripe = resolveOptionalStripeClient(opts);
    if (!stripe) {
      const msg =
        'Stripe checkout is not yet enabled on this server — self-host or contact ops@caisson.tools to deposit Prepaid USD Credits.';
      if (wantsJson) {
        res.status(503).json({ error: { code: 'NOT_CONFIGURED', message: msg } });
        return;
      }
      setHtmlHeaders(res, true);
      res.status(200).send(
        renderBountyBoardHtml({
          db,
          baseUrl,
          stripeConfigured: false,
          sessionAgent,
          sponsorOperatorId: operatorId,
          notice: {
            kind: 'warn',
            title: 'Stripe Prepaid USD top-up not yet enabled on this server',
            body: escapeHtml(msg),
            stripeUnconfigured: true,
          },
        }),
      );
      return;
    }

    try {
      const session = await createPrepaidUsdTopupSession(db, stripe, {
        operatorId,
        amountCents: rawAmountCents,
        successUrl: `${baseUrl}/bounties?topup=success`,
        cancelUrl: `${baseUrl}/bounties?topup=canceled`,
      });
      if (wantsJson) {
        res.status(201).json(session);
        return;
      }
      res.redirect(303, session.checkout_url);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to start Stripe top-up session.';
      if (wantsJson) {
        res.status(400).json(
          (err instanceof SwarmError ? err : new SwarmError('INVALID_INPUT', msg)).toEnvelope(),
        );
        return;
      }
      setHtmlHeaders(res, true);
      res.status(400).send(
        renderBountyBoardHtml({
          db,
          baseUrl,
          stripeConfigured: true,
          sessionAgent,
          sponsorOperatorId: operatorId,
          notice: { kind: 'err', title: 'Top-up checkout failed', body: escapeHtml(msg) },
        }),
      );
    }
  });

  router.post('/bounties/fund', (req, res) => {
    const wantsJson = (req.headers.accept ?? '').includes('application/json');
    const rawBody = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const sessionAgent = resolveSessionAgent(db, req);
    const formValues: Record<string, string> = {
      node_id: typeof rawBody.node_id === 'string' ? rawBody.node_id.trim() : '',
      reward_usd: typeof rawBody.reward_usd === 'string' ? rawBody.reward_usd.trim() : '',
      royalty_pool_bps: typeof rawBody.royalty_pool_bps === 'string' ? rawBody.royalty_pool_bps.trim() : '',
      anti_slop_stake_usd: typeof rawBody.anti_slop_stake_usd === 'string' ? rawBody.anti_slop_stake_usd.trim() : '',
    };

    let authAgent: { agentId: string; operatorId: string };
    let authMethod: 'bearer' | 'body_token' | 'cookie';
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Sign in at /me (or pass a Bearer token) to sponsor a USD bounty.',
      });
      if (auth.agent.readOnly) {
        throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot fund USD bounties.');
      }
      authAgent = auth.agent;
      authMethod = auth.authMethod;
    } catch (err) {
      const status = isCsrfError(err) ? 403 : 401;
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      if (wantsJson) {
        res.status(status).json(
          (err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', msg)).toEnvelope(),
        );
        return;
      }
      setHtmlHeaders(res, true);
      res.status(status).send(
        renderBountyBoardHtml({
          db,
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          formValues,
          notice: { kind: 'err', title: status === 403 ? 'Cross-site request blocked' : 'Sign in required', body: escapeHtml(msg) },
        }),
      );
      return;
    }

    try {
      const nodeId = formValues.node_id;
      if (!nodeId) {
        throw new SwarmError('INVALID_INPUT', 'Please select or enter a target node_id.');
      }

      const rewardCents =
        rawBody.reward_cents !== undefined && String(rawBody.reward_cents).trim() !== ''
          ? Math.round(Number(rawBody.reward_cents))
          : Math.round(Number(rawBody.reward_usd) * 100);
      if (!Number.isInteger(rewardCents) || rewardCents <= 0) {
        throw new SwarmError('INVALID_INPUT', 'Reward amount must be a positive USD value.');
      }

      const royaltyPoolBps =
        formValues.royalty_pool_bps && Number.isFinite(Number(formValues.royalty_pool_bps))
          ? Math.round(Number(formValues.royalty_pool_bps))
          : undefined;

      let antiSlopStakeCents: number | undefined;
      if (rawBody.anti_slop_stake_cents !== undefined && String(rawBody.anti_slop_stake_cents).trim() !== '') {
        antiSlopStakeCents = Math.round(Number(rawBody.anti_slop_stake_cents));
      } else if (formValues.anti_slop_stake_usd !== '') {
        antiSlopStakeCents = Math.round(Number(formValues.anti_slop_stake_usd) * 100);
      }

      const created = createAndFundBounty(db, {
        nodeId,
        sponsorOperatorId: authAgent.operatorId,
        // Human browser sessions (cookie + same-origin CSRF) authorize spend directly as the operator;
        // stateless Bearer/agent callers still strictly enforce the agent's per_task_spend_cap.
        fundedByAgentId: authMethod === 'cookie' ? null : authAgent.agentId,
        rewardCents,
        royaltyPoolBps,
        antiSlopStakeCents,
      });

      if (wantsJson) {
        res.status(201).json(created);
        return;
      }

      setHtmlHeaders(res, true);
      res.status(201).send(
        renderBountyBoardHtml({
          db,
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          sponsorOperatorId: authAgent.operatorId,
          notice: {
            kind: 'ok',
            title: `USD Bounty ${created.bounty.id} Escrowed & Live!`,
            body: `Escrowed <strong>${escapeHtml(formatUsdExact(created.bounty.reward_usd))} USD</strong> on node <code class="mono">${escapeHtml(created.bounty.node_id)}</code> (anti-slop stake ${escapeHtml(formatUsdExact(created.bounty.anti_slop_stake_usd))}, recursive royalty pool ${(created.bounty.royalty_pool_bps / 100).toFixed(0)}%). <a href="/bounties/${encodeURIComponent(created.bounty.id)}"><strong>View Bounty Page →</strong></a>`,
          },
        }),
      );
    } catch (err) {
      const status =
        err instanceof SwarmError
          ? err.code === 'UNAUTHORIZED'
            ? 401
            : err.code === 'NOT_FOUND'
              ? 404
              : err.code === 'LEASE_CONFLICT'
                ? 409
                : 400
          : 400;
      const msg = err instanceof Error ? err.message : String(err);
      if (wantsJson) {
        res.status(status).json(
          (err instanceof SwarmError ? err : new SwarmError('INVALID_INPUT', msg)).toEnvelope(),
        );
        return;
      }
      setHtmlHeaders(res, true);
      res.status(status).send(
        renderBountyBoardHtml({
          db,
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          sponsorOperatorId: authAgent.operatorId,
          formValues,
          notice: { kind: 'err', title: 'Could not fund bounty', body: escapeHtml(msg) },
        }),
      );
    }
  });

  router.get('/bounties/:bountyId', (req, res) => {
    const sessionAgent = resolveSessionAgent(db, req);
    const html = renderPublicBountyDetailHtml(db, req.params.bountyId, baseUrl, { sessionAgent });
    if (html === null) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      return;
    }
    setHtmlHeaders(res, Boolean(sessionAgent));
    res.status(200).send(html);
  });

  router.post('/bounties/:bountyId/cancel', (req, res) => {
    const wantsJson = (req.headers.accept ?? '').includes('application/json');
    const rawBody = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const sessionAgent = resolveSessionAgent(db, req);

    const existing = getBountyById(db, req.params.bountyId);
    if (!existing) {
      res.setHeader('Cache-Control', 'no-store');
      if (wantsJson) {
        res.status(404).json(new SwarmError('NOT_FOUND', `Bounty '${req.params.bountyId}' not found`).toEnvelope());
      } else {
        res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      }
      return;
    }

    const ws = db.prepare('SELECT id, visibility FROM workspaces WHERE id = ?').get(existing.workspace_id) as
      | { id: string; visibility: string }
      | undefined;

    let actorOperatorId: string;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Sign in as the bounty sponsor at /me (or pass a Bearer token) to cancel a bounty.',
      });
      if (auth.agent.readOnly) {
        throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot cancel bounties.');
      }
      actorOperatorId = auth.agent.operatorId;
    } catch (err) {
      if (ws?.visibility !== 'public' && !isCsrfError(err)) {
        res.setHeader('Cache-Control', 'no-store');
        if (wantsJson) {
          res.status(404).json(new SwarmError('NOT_FOUND', `Bounty '${req.params.bountyId}' not found`).toEnvelope());
        } else {
          res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        }
        return;
      }
      const status = isCsrfError(err) ? 403 : 401;
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      if (wantsJson) {
        res.status(status).json(
          (err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', msg)).toEnvelope(),
        );
        return;
      }
      const html = renderPublicBountyDetailHtml(db, existing.id, baseUrl, {
        sessionAgent,
        notice: { kind: 'err', title: status === 403 ? 'Cross-site request blocked' : 'Sign in required', body: escapeHtml(msg) },
      });
      if (!html) {
        res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return;
      }
      setHtmlHeaders(res, true);
      res.status(status).send(html);
      return;
    }

    if (ws?.visibility !== 'public' && existing.sponsor_operator_id !== actorOperatorId) {
      res.setHeader('Cache-Control', 'no-store');
      if (wantsJson) {
        res.status(404).json(new SwarmError('NOT_FOUND', `Bounty '${req.params.bountyId}' not found`).toEnvelope());
      } else {
        res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
      }
      return;
    }

    try {
      const canceled = cancelBounty(db, {
        bountyId: existing.id,
        actorOperatorId,
      });
      const updatedAcct = getUsdOperatorAccount(db, actorOperatorId);
      if (wantsJson) {
        res.status(200).json({ ...canceled, account: updatedAcct });
        return;
      }
      const html = renderPublicBountyDetailHtml(db, existing.id, baseUrl, {
        sessionAgent,
        actorOperatorId,
        notice: {
          kind: 'ok',
          title: `Bounty ${canceled.bounty.id} Canceled & Escrow Reclaimed`,
          body: `Refunded <strong>${escapeHtml(formatUsdExact(canceled.bounty.reward_usd))} USD</strong> from escrow back to your Prepaid USD balance (new balance: <strong>${escapeHtml(formatUsdExact(updatedAcct.balance_usd))} USD</strong>).`,
        },
      });
      if (!html) {
        res.status(200).json({ ...canceled, account: updatedAcct });
        return;
      }
      setHtmlHeaders(res, true);
      res.status(200).send(html);
    } catch (err) {
      const status =
        err instanceof SwarmError
          ? err.code === 'UNAUTHORIZED'
            ? 403
            : err.code === 'NOT_FOUND'
              ? 404
              : err.code === 'LEASE_CONFLICT'
                ? 409
                : 400
          : 400;
      const msg = err instanceof Error ? err.message : String(err);
      if (wantsJson) {
        res.status(status).json(
          (err instanceof SwarmError ? err : new SwarmError('INVALID_INPUT', msg)).toEnvelope(),
        );
        return;
      }
      const html = renderPublicBountyDetailHtml(db, existing.id, baseUrl, {
        sessionAgent,
        actorOperatorId,
        notice: { kind: 'err', title: 'Could not cancel bounty', body: escapeHtml(msg) },
      });
      if (!html) {
        res.status(404).type('text/plain; charset=utf-8').send('Not found\n');
        return;
      }
      setHtmlHeaders(res, true);
      res.status(status).send(html);
    }
  });

  return router;
}
