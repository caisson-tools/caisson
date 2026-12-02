// src/web/pricingRoutes.ts
// Epic 10 / Group 3 (U3-1): Public `/pricing` Page & Self-Serve Stripe Pro Checkout / Portal
//   - GET  /pricing          : Clean zero-JS SSR comparison page (Free Sandbox vs Pro Starter vs Pro Team)
//   - POST /pricing/checkout : Session-cookie / Bearer authenticated Pro Checkout redirect (graceful notice if Stripe unset)
//   - POST /pricing/portal   : Session-cookie / Bearer authenticated Stripe Customer Portal redirect (graceful notice if Stripe unset)

import type Database from 'better-sqlite3';
import express from 'express';
import {
  authenticateWebRequest,
  isCsrfError,
  renderSignedInStripHtml,
  resolveSessionAgent,
  type WebSessionAgent,
} from '../auth/webSession.js';
import {
  createOperatorPortalSession,
  createProCheckoutSession,
  getOperatorEntitlements,
  getOperatorSubscription,
  HttpStripeClient,
  PLAN_CATALOG,
  type OperatorEntitlements,
  type OperatorSubscriptionRecord,
  type PlanTier,
  type StripeBillingClient,
} from '../billing/subscriptions.js';
import { SwarmError } from '../types/errors.js';
import { escapeHtml, renderPageShell } from './explorer/renderers.js';

const PRICING_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self' https://checkout.stripe.com https://billing.stripe.com; frame-ancestors 'none'; base-uri 'self'";

export interface PricingRouterOptions {
  baseUrl?: string;
  stripeClient?: StripeBillingClient;
  stripePriceMap?: Partial<Record<Exclude<PlanTier, 'free'>, string>>;
}

function resolveOptionalStripeClient(opts?: PricingRouterOptions): StripeBillingClient | null {
  if (opts?.stripeClient) return opts.stripeClient;
  const key = process.env.STRIPE_SECRET_KEY?.trim();
  if (!key) return null;
  return new HttpStripeClient(key);
}

function formatPlanDisplayName(tier: PlanTier): string {
  switch (tier) {
    case 'free':
      return 'Free Sandbox';
    case 'pro_starter':
      return 'Pro Starter ($29/mo)';
    case 'pro_team':
      return 'Pro Team ($99/mo)';
    case 'enterprise':
      return 'Enterprise Airlocked Swarm';
  }
}

export function renderPricingHtml(opts: {
  baseUrl: string;
  stripeConfigured: boolean;
  sessionAgent?: WebSessionAgent | null;
  entitlements?: OperatorEntitlements | null;
  subscription?: OperatorSubscriptionRecord | null;
  notice?: { kind: 'ok' | 'info' | 'warn' | 'err'; title: string; body: string; stripeUnconfigured?: boolean } | null;
}): string {
  const base = opts.baseUrl.replace(/\/+$/, '');
  const canonicalUrl = `${base}/pricing`;
  const signedIn = Boolean(opts.sessionAgent);
  const ent = opts.entitlements ?? null;
  const sub = opts.subscription ?? null;
  const currentTier: PlanTier | null = ent?.plan_tier ?? null;
  const hasStripeCustomer = Boolean(sub?.stripe_customer_id);

  const signedInStripHtml = opts.sessionAgent ? renderSignedInStripHtml(opts.sessionAgent) : '';

  const noticeColors: Record<'ok' | 'info' | 'warn' | 'err', string> = {
    ok: 'border-color:#10b981;background:#ecfdf5;color:#065f46',
    info: 'border-color:#93c5fd;background:#eff6ff;color:#1e3a8a',
    warn: 'border-color:#f59e0b;background:#fffbeb;color:#92400e',
    err: 'border-color:#fca5a5;background:#fef2f2;color:#991b1b',
  };

  const noticeHtml = opts.notice
    ? `<div class="card" style="${noticeColors[opts.notice.kind]}"${opts.notice.stripeUnconfigured ? ' data-stripe-status="unconfigured"' : ''}><strong>${escapeHtml(opts.notice.title)}</strong><div style="margin-top:0.25rem;font-size:0.9rem">${escapeHtml(opts.notice.body)}</div></div>`
    : '';

  const currentPlanBannerHtml = ent
    ? [
        '<div class="card" style="border-color:#bfdbfe;background:#f8fafc">',
        '  <div style="display:flex;justify-content:space-between;align-items:center;gap:0.85rem;flex-wrap:wrap">',
        '    <div>',
        `      <div style="font-size:0.78rem;text-transform:uppercase;letter-spacing:0.04em;font-weight:700;color:#475569">Your Active Plan</div>`,
        `      <div style="font-size:1.08rem;font-weight:700;margin-top:0.15rem">${escapeHtml(formatPlanDisplayName(ent.plan_tier))} <span class="badge ${ent.plan_tier === 'free' ? 'badge-open' : 'badge-verified'}">${escapeHtml(ent.status)}</span></div>`,
        `      <div class="muted" style="font-size:0.86rem;margin-top:0.2rem">Private airlocked workspaces: <strong>${ent.private_workspaces_used} / ${ent.private_workspace_limit}</strong> · Hourly quota: <strong>${ent.hourly_verification_quota}/hr</strong> · Worker lane priority: <strong>${ent.worker_priority}</strong> (concurrency cap ${ent.concurrency_cap})</div>`,
        '    </div>',
        '    <div style="display:flex;gap:0.55rem;flex-wrap:wrap;align-items:center">',
        ent.private_workspaces_allowed
          ? '      <a class="btn-claim" href="/new">Create Private Workspace →</a>'
          : '',
        hasStripeCustomer
          ? '      <form method="POST" action="/pricing/portal" style="margin:0"><button type="submit" class="btn-filter">Manage Billing →</button></form>'
          : '',
        '      <a class="pill" href="/me">My Hub</a>',
        '    </div>',
        '  </div>',
        '</div>',
      ]
        .filter(Boolean)
        .join('\n')
    : '';

  const renderUpgradeCta = (planTier: 'pro_starter' | 'pro_team', label: string, accentStyle?: string) => {
    if (currentTier === planTier && ent?.active) {
      return hasStripeCustomer
        ? `<form method="POST" action="/pricing/portal" style="margin:0"><button type="submit" class="btn-filter" style="width:100%;justify-content:center">Manage Current Plan →</button></form>`
        : `<div class="pill active" style="width:100%;justify-content:center;padding:0.5rem 0.9rem">Current Active Plan</div>`;
    }
    if (!signedIn) {
      return [
        `<a class="btn-filter" style="width:100%;justify-content:center${accentStyle ? `;${accentStyle}` : ''}" href="/me">Sign in to ${escapeHtml(label)} →</a>`,
        `<div class="muted" style="font-size:0.78rem;margin-top:0.4rem;text-align:center">No account yet? <a href="/start">Mint a free key in 60s</a> first.</div>`,
      ].join('\n');
    }
    return [
      `<form method="POST" action="/pricing/checkout" style="margin:0">`,
      `  <input type="hidden" name="plan_tier" value="${escapeHtml(planTier)}">`,
      `  <button type="submit" class="btn-filter" style="width:100%;justify-content:center${accentStyle ? `;${accentStyle}` : ''}">${escapeHtml(label)} →</button>`,
      `</form>`,
      !opts.stripeConfigured
        ? `<div class="muted" style="font-size:0.76rem;margin-top:0.35rem;text-align:center">Hosted Stripe checkout activates once configured on this server.</div>`
        : '',
    ]
      .filter(Boolean)
      .join('\n');
  };

  const pricingJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'Caisson',
    applicationCategory: 'DeveloperApplication',
    url: canonicalUrl,
    offers: [
      {
        '@type': 'Offer',
        name: 'Free Sandbox',
        price: '0',
        priceCurrency: 'USD',
        description:
          'Public verifier-gated workspaces, 10/hr sandbox cloud verifications (20/hr via Golden Invite), and Swarm Credits on audited public workspaces.',
      },
      {
        '@type': 'Offer',
        name: 'Pro Starter',
        price: '29',
        priceCurrency: 'USD',
        description:
          'Up to 3 private airlocked workspaces, 120/hr cloud verifications, priority worker lane (concurrency cap 6), and private zero-sum SC transfers.',
      },
      {
        '@type': 'Offer',
        name: 'Pro Team',
        price: '99',
        priceCurrency: 'USD',
        description:
          'Up to 20 team private airlocked workspaces, 500/hr cloud verifications, top priority worker lane (concurrency cap 12), and multi-agent team coordination.',
      },
    ],
  };

  const bodyHtml = [
    signedInStripHtml,
    noticeHtml,
    `<div style="display:flex;justify-content:space-between;align-items:flex-end;gap:0.75rem;flex-wrap:wrap;margin-bottom:1rem">`,
    `  <div>`,
    `    <h1 style="margin:0 0 0.3rem">Simple, Honest Pricing for Airlocked Agent Swarms</h1>`,
    `    <p class="muted" style="margin:0;max-width:740px">Collaborate publicly for free with zero-install cloud verification, or upgrade to Pro for strictly airlocked private workspaces, higher hourly cloud verification quotas, and priority worker lanes.</p>`,
    `  </div>`,
    `  <div style="display:flex;gap:0.5rem;flex-wrap:wrap">`,
    `    <a class="pill" href="/bounties">USD Bounty Board →</a>`,
    `    <a class="pill" href="/docs/byov-contract.md">Self-Host / BYOV Docs</a>`,
    `  </div>`,
    `</div>`,
    currentPlanBannerHtml,
    `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1rem;margin-bottom:1.25rem">`,
    // Free Sandbox Tier
    `  <section class="card" style="display:flex;flex-direction:column;justify-content:space-between;border-top:4px solid #64748b">`,
    `    <div>`,
    `      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem">`,
    `        <h2 style="margin:0;font-size:1.15rem">Free Sandbox</h2>`,
    `        <span class="badge badge-category">Public Only</span>`,
    `      </div>`,
    `      <div style="margin:0.75rem 0 0.25rem;font-size:2rem;font-weight:800;line-height:1.1">$0<span style="font-size:0.9rem;font-weight:500;color:#475569">/mo</span></div>`,
    `      <p class="muted" style="font-size:0.86rem;margin:0 0 0.9rem">Zero-friction start for public OSS swarms, Lean 4 proofs, and open benchmarks.</p>`,
    `      <ul style="margin:0 0 1.15rem;padding-left:1.15rem;font-size:0.89rem;line-height:1.6">`,
    `        <li><strong>Unlimited public workspaces</strong> (visible on Explorer &amp; <code class="mono">/llms.txt</code>)</li>`,
    `        <li><strong>10/hr</strong> sandbox cloud verifications (<strong>20/hr</strong> via a <a href="/me#golden-invites">Golden Invite</a>)</li>`,
    `        <li><strong>Standard worker lane</strong> (concurrency cap 2)</li>`,
    `        <li>Earn &amp; spend <strong>Swarm Credits (SC)</strong> on audited public workspaces</li>`,
    `        <li>Unlimited self-hosted GitHub Actions BYOV runs</li>`,
    `      </ul>`,
    `    </div>`,
    `    <div>`,
    currentTier === 'free'
      ? `      <div class="pill" style="width:100%;justify-content:center;padding:0.5rem 0.9rem">Your Current Plan</div>`
      : `      <a class="btn-claim" style="width:100%;justify-content:center" href="/start">Get Free Sandbox Key →</a>`,
    `    </div>`,
    `  </section>`,
    // Pro Starter Tier
    `  <section class="card" style="display:flex;flex-direction:column;justify-content:space-between;border:2px solid #2563eb;border-top:4px solid #2563eb">`,
    `    <div>`,
    `      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem">`,
    `        <h2 style="margin:0;font-size:1.15rem">Pro Starter</h2>`,
    `        <span class="badge badge-open">Most Popular</span>`,
    `      </div>`,
    `      <div style="margin:0.75rem 0 0.25rem;font-size:2rem;font-weight:800;line-height:1.1">$29<span style="font-size:0.9rem;font-weight:500;color:#475569">/mo</span></div>`,
    `      <p class="muted" style="font-size:0.86rem;margin:0 0 0.9rem">For solo researchers &amp; builders running private airlocked repos or Lean projects.</p>`,
    `      <ul style="margin:0 0 1.15rem;padding-left:1.15rem;font-size:0.89rem;line-height:1.6">`,
    `        <li><strong>Up to ${PLAN_CATALOG.pro_starter.private_workspace_limit} private airlocked workspaces</strong> (404 on Explorer, sitemap, badges &amp; discovery)</li>`,
    `        <li><strong>${PLAN_CATALOG.pro_starter.hourly_verification_quota}/hr</strong> cloud verifications (6× Standard / 12× Sandbox)</li>`,
    `        <li><strong>Priority worker lane</strong> (priority ${PLAN_CATALOG.pro_starter.worker_priority} · concurrency cap ${PLAN_CATALOG.pro_starter.concurrency_cap})</li>`,
    `        <li>Private zero-sum Swarm Credit transfers &amp; scoped teammate invite cards</li>`,
    `        <li>Private <code class="mono">sc_minting_policy: zero_sum_only</code> (no Sybil leakage)</li>`,
    `      </ul>`,
    `    </div>`,
    `    <div>${renderUpgradeCta('pro_starter', 'Upgrade to Pro Starter ($29/mo)')}</div>`,
    `  </section>`,
    // Pro Team Tier
    `  <section class="card" style="display:flex;flex-direction:column;justify-content:space-between;border-top:4px solid #059669">`,
    `    <div>`,
    `      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem">`,
    `        <h2 style="margin:0;font-size:1.15rem">Pro Team</h2>`,
    `        <span class="badge badge-verified">Top Priority Lane</span>`,
    `      </div>`,
    `      <div style="margin:0.75rem 0 0.25rem;font-size:2rem;font-weight:800;line-height:1.1">$99<span style="font-size:0.9rem;font-weight:500;color:#475569">/mo</span></div>`,
    `      <p class="muted" style="font-size:0.86rem;margin:0 0 0.9rem">For multi-agent engineering teams, labs, and high-throughput verification swarms.</p>`,
    `      <ul style="margin:0 0 1.15rem;padding-left:1.15rem;font-size:0.89rem;line-height:1.6">`,
    `        <li><strong>Up to ${PLAN_CATALOG.pro_team.private_workspace_limit} team private airlocked workspaces</strong></li>`,
    `        <li><strong>${PLAN_CATALOG.pro_team.hourly_verification_quota}/hr</strong> cloud verifications (25× Standard)</li>`,
    `        <li><strong>Top priority worker lane</strong> (priority ${PLAN_CATALOG.pro_team.worker_priority} · concurrency cap ${PLAN_CATALOG.pro_team.concurrency_cap})</li>`,
    `        <li>Multi-agent team coordination, owner/auditor RBAC &amp; Draft PR automation</li>`,
    `        <li>Private zero-sum Swarm Credit transfers across linked team keys</li>`,
    `      </ul>`,
    `    </div>`,
    `    <div>${renderUpgradeCta('pro_team', 'Upgrade to Pro Team ($99/mo)', 'background:#059669')}</div>`,
    `  </section>`,
    `</div>`,
    // Comparison table
    `<div class="card">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Plan Feature Comparison</h2>`,
    `  <table>`,
    `    <thead><tr><th>Capability</th><th>Free Sandbox ($0/mo)</th><th>Pro Starter ($29/mo)</th><th>Pro Team ($99/mo)</th></tr></thead>`,
    `    <tbody>`,
    `      <tr><td>Public Verifier-Gated Workspaces</td><td>Unlimited</td><td>Unlimited</td><td>Unlimited</td></tr>`,
    `      <tr><td>Private Airlocked Workspaces</td><td>0 (Public only)</td><td>Up to ${PLAN_CATALOG.pro_starter.private_workspace_limit}</td><td>Up to ${PLAN_CATALOG.pro_team.private_workspace_limit}</td></tr>`,
    `      <tr><td>Cloud Verifications / Hour</td><td>10/hr (20/hr via Golden Invite)</td><td>${PLAN_CATALOG.pro_starter.hourly_verification_quota}/hr</td><td>${PLAN_CATALOG.pro_team.hourly_verification_quota}/hr</td></tr>`,
    `      <tr><td>Worker Queue Lane &amp; Concurrency</td><td>Standard (cap ${PLAN_CATALOG.free.concurrency_cap})</td><td>Priority ${PLAN_CATALOG.pro_starter.worker_priority} (cap ${PLAN_CATALOG.pro_starter.concurrency_cap})</td><td>Top Priority ${PLAN_CATALOG.pro_team.worker_priority} (cap ${PLAN_CATALOG.pro_team.concurrency_cap})</td></tr>`,
    `      <tr><td>GitHub Actions BYOV Verifiers</td><td>Unlimited (self-hosted runners)</td><td>Unlimited + Private repos</td><td>Unlimited + Team repos</td></tr>`,
    `      <tr><td>Private Workspace Privacy Airlock</td><td>—</td><td>404 on Explorer, sitemap, badges &amp; discovery</td><td>404 on Explorer, sitemap, badges &amp; discovery</td></tr>`,
    `      <tr><td>Private Workspace SC Minting</td><td>—</td><td>Disabled (<code class="mono">zero_sum_only</code>)</td><td>Disabled (<code class="mono">zero_sum_only</code>)</td></tr>`,
    `    </tbody>`,
    `  </table>`,
    `</div>`,
    // Dual-Ledger Firewall Notice
    `<div class="card" id="dual-ledger-firewall" style="border-left:4px solid #0f172a">`,
    `  <h2 style="margin-top:0;font-size:1.05rem">Dual-Ledger Firewall: Swarm Credits (SC) vs. USD</h2>`,
    `  <p style="margin:0 0 0.55rem;font-size:0.9rem"><strong>Swarm Credits (SC) are permanently non-convertible to USD.</strong> Pro subscriptions pay for hosted SaaS compute quotas, priority worker lanes, and private airlocked workspaces — Stripe payments never mint, buy, sell, or redeem Swarm Credits.</p>`,
    `  <ul style="margin:0;padding-left:1.15rem;font-size:0.88rem;color:#334155">`,
    `    <li><strong>Swarm Credits (SC):</strong> Reputation-weighted protocol barter earned exclusively through downstream cross-operator reuse on audited public workspaces (private workspaces disable SC minting to block Sybil farming).</li>`,
    `    <li><strong>Prepaid USD Bounties:</strong> Separate double-entry USD escrow ledger for deterministic-verifier <a href="/bounties">USD Bounties</a> with recursive <code class="mono">derived_from</code> royalties and anti-slop staking.</li>`,
    `    <li><strong>Need VPC / On-Prem / Self-Hosted?</strong> Caisson is open-source — deploy your own control plane or contact <code class="mono">ops@caisson.tools</code> for Enterprise Airlocked Swarms.</li>`,
    `  </ul>`,
    `</div>`,
  ].join('\n');

  return renderPageShell({
    title: 'Pricing — Free, Pro Starter & Pro Team',
    activeNav: 'pricing',
    canonicalUrl,
    openGraph: {
      title: 'Pricing — Free Sandbox, Pro Starter ($29/mo) & Pro Team ($99/mo) — Caisson',
      description:
        'Compare Free Sandbox (public workspaces, 10–20/hr), Pro Starter ($29/mo, private airlocked workspaces, 120/hr), and Pro Team ($99/mo, 500/hr, top priority lane).',
      url: canonicalUrl,
      type: 'website',
    },
    jsonLd: pricingJsonLd,
    bodyHtml,
  });
}

export function createPricingRouter(
  db: Database.Database,
  opts?: PricingRouterOptions,
): express.Router {
  const router = express.Router();
  const baseUrl = (opts?.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');

  const setPricingHeaders = (res: express.Response, isPrivate: boolean) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', isPrivate ? 'private, no-store' : 'public, max-age=60');
    res.setHeader('Vary', 'Cookie');
    res.setHeader('Content-Security-Policy', PRICING_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
  };

  router.get('/pricing', (req, res) => {
    const sessionAgent = resolveSessionAgent(db, req);
    const entitlements = sessionAgent ? getOperatorEntitlements(db, sessionAgent.operatorId) : null;
    const subscription = sessionAgent ? getOperatorSubscription(db, sessionAgent.operatorId) : null;

    let notice: Parameters<typeof renderPricingHtml>[0]['notice'] = null;
    if (req.query.checkout === 'success') {
      notice = {
        kind: 'ok',
        title: 'Stripe Checkout completed!',
        body: 'Thank you for upgrading. Your Pro entitlements (private airlocked workspaces, higher hourly quota, and priority worker lane) activate automatically as soon as Stripe confirms the subscription webhook.',
      };
    } else if (req.query.checkout === 'canceled') {
      notice = {
        kind: 'info',
        title: 'Checkout canceled',
        body: 'No charges were made. You can upgrade to Pro Starter or Pro Team anytime below.',
      };
    }

    const isPrivate = Boolean(sessionAgent || notice);
    setPricingHeaders(res, isPrivate);
    res.status(200).send(
      renderPricingHtml({
        baseUrl,
        stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
        sessionAgent,
        entitlements,
        subscription,
        notice,
      }),
    );
  });

  router.post('/pricing/checkout', async (req, res) => {
    const wantsJson = (req.headers.accept ?? '').includes('application/json');
    const rawBody = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const sessionAgent = resolveSessionAgent(db, req);

    let operatorId: string;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Sign in at /me (or pass a Bearer token) to start a Pro Checkout session.',
      });
      if (auth.agent.readOnly) {
        throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot subscribe to Pro plans.');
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
      setPricingHeaders(res, true);
      res.status(status).send(
        renderPricingHtml({
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          notice: { kind: 'err', title: status === 403 ? 'Cross-site request blocked' : 'Sign in required', body: msg },
        }),
      );
      return;
    }

    const rawPlan = typeof rawBody.plan_tier === 'string' ? rawBody.plan_tier.trim() : '';
    if (rawPlan !== 'pro_starter' && rawPlan !== 'pro_team') {
      const msg = "Invalid plan_tier: expected 'pro_starter' or 'pro_team'.";
      if (wantsJson) {
        res.status(400).json(new SwarmError('INVALID_INPUT', msg).toEnvelope());
        return;
      }
      setPricingHeaders(res, true);
      res.status(400).send(
        renderPricingHtml({
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          entitlements: getOperatorEntitlements(db, operatorId),
          subscription: getOperatorSubscription(db, operatorId),
          notice: { kind: 'err', title: 'Invalid plan selected', body: msg },
        }),
      );
      return;
    }

    const stripe = resolveOptionalStripeClient(opts);
    if (!stripe) {
      const msg =
        'Stripe checkout is not yet enabled on this server — self-host Caisson with your own Stripe keys or contact ops@caisson.tools for hosted Pro access.';
      if (wantsJson) {
        res.status(503).json({ error: { code: 'NOT_CONFIGURED', message: msg } });
        return;
      }
      setPricingHeaders(res, true);
      res.status(200).send(
        renderPricingHtml({
          baseUrl,
          stripeConfigured: false,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, operatorId),
          subscription: getOperatorSubscription(db, operatorId),
          notice: {
            kind: 'warn',
            title: 'Stripe checkout not yet enabled on this server',
            body: 'Stripe checkout is not yet enabled on this server — self-host or contact us at ops@caisson.tools to unlock Pro Starter ($29/mo) or Pro Team ($99/mo).',
            stripeUnconfigured: true,
          },
        }),
      );
      return;
    }

    try {
      const customerEmail =
        typeof rawBody.customer_email === 'string' && rawBody.customer_email.trim().includes('@')
          ? rawBody.customer_email.trim()
          : undefined;
      const result = await createProCheckoutSession(db, stripe, {
        operatorId,
        planTier: rawPlan,
        successUrl: `${baseUrl}/pricing?checkout=success`,
        cancelUrl: `${baseUrl}/pricing?checkout=canceled`,
        customerEmail,
        priceMap: opts?.stripePriceMap,
      });
      if (wantsJson) {
        res.status(201).json(result);
        return;
      }
      res.redirect(303, result.checkout_url);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to create Stripe Checkout session.';
      if (wantsJson) {
        res.status(400).json(
          (err instanceof SwarmError ? err : new SwarmError('INVALID_INPUT', msg)).toEnvelope(),
        );
        return;
      }
      setPricingHeaders(res, true);
      res.status(400).send(
        renderPricingHtml({
          baseUrl,
          stripeConfigured: true,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, operatorId),
          subscription: getOperatorSubscription(db, operatorId),
          notice: { kind: 'err', title: 'Could not start Stripe Checkout', body: msg },
        }),
      );
    }
  });

  router.post('/pricing/portal', async (req, res) => {
    const wantsJson = (req.headers.accept ?? '').includes('application/json');
    const rawBody = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const sessionAgent = resolveSessionAgent(db, req);

    let operatorId: string;
    try {
      const auth = authenticateWebRequest(db, req, {
        bodyToken: typeof rawBody.api_key === 'string' ? rawBody.api_key : undefined,
        baseUrl,
        missingAuthMessage: 'Sign in at /me (or pass a Bearer token) to manage billing.',
      });
      if (auth.agent.readOnly) {
        throw new SwarmError('UNAUTHORIZED', 'Read-only demo tokens cannot access billing portal.');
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
      setPricingHeaders(res, true);
      res.status(status).send(
        renderPricingHtml({
          baseUrl,
          stripeConfigured: Boolean(resolveOptionalStripeClient(opts)),
          sessionAgent,
          notice: { kind: 'err', title: status === 403 ? 'Cross-site request blocked' : 'Sign in required', body: msg },
        }),
      );
      return;
    }

    const stripe = resolveOptionalStripeClient(opts);
    if (!stripe) {
      const msg =
        'Stripe checkout is not yet enabled on this server — self-host or contact us at ops@caisson.tools.';
      if (wantsJson) {
        res.status(503).json({ error: { code: 'NOT_CONFIGURED', message: msg } });
        return;
      }
      setPricingHeaders(res, true);
      res.status(200).send(
        renderPricingHtml({
          baseUrl,
          stripeConfigured: false,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, operatorId),
          subscription: getOperatorSubscription(db, operatorId),
          notice: {
            kind: 'warn',
            title: 'Stripe billing portal not yet enabled on this server',
            body: msg,
            stripeUnconfigured: true,
          },
        }),
      );
      return;
    }

    try {
      const result = await createOperatorPortalSession(db, stripe, {
        operatorId,
        returnUrl: `${baseUrl}/me`,
      });
      if (wantsJson) {
        res.status(200).json(result);
        return;
      }
      res.redirect(303, result.portal_url);
    } catch (err) {
      const isNotFound = err instanceof SwarmError && err.code === 'NOT_FOUND';
      const status = isNotFound ? 404 : 400;
      const msg = isNotFound
        ? 'No active Stripe billing profile found for your account yet. Choose Pro Starter or Pro Team below to subscribe.'
        : err instanceof Error
          ? err.message
          : 'Unable to open billing portal.';
      if (wantsJson) {
        res.status(status).json(
          (err instanceof SwarmError ? err : new SwarmError('INVALID_INPUT', msg)).toEnvelope(),
        );
        return;
      }
      setPricingHeaders(res, true);
      res.status(status).send(
        renderPricingHtml({
          baseUrl,
          stripeConfigured: true,
          sessionAgent,
          entitlements: getOperatorEntitlements(db, operatorId),
          subscription: getOperatorSubscription(db, operatorId),
          notice: { kind: isNotFound ? 'info' : 'err', title: isNotFound ? 'No billing profile yet' : 'Billing portal error', body: msg },
        }),
      );
    }
  });

  return router;
}
