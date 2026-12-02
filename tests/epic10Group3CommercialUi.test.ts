// tests/epic10Group3CommercialUi.test.ts
// Automated test suite for Epic 10, Group 3 (U3-1 through U3-3):
//   - U3-1: Public `/pricing` SSR page (strict zero-JS CSP, SC non-convertibility notice),
//           `POST /pricing/checkout` & `POST /pricing/portal` (mocked Stripe redirects + graceful unconfigured Stripe UX + CSRF),
//           Pro Private Workspace toggle on `/new` & `/new/lean` (Free user blocked with upgrade CTA,
//           Pro user creates private airlocked workspaces with `sc_minting_policy = 'zero_sum_only'` + strict 404 privacy airlock),
//           and `/me` current plan tier + Upgrade/Manage Billing actions.
//   - U3-2: Public Visual Bounty Board (`/bounties` & `/bounties/:bountyId`), strict 404 privacy airlock on private bounties,
//           authenticated Sponsor UI (`POST /bounties/topup` & `POST /bounties/fund` with CSRF),
//           and Explorer `$USD Bounty` badges on `/explore`, `/explore/tasks`, `/explore/w/:slug`, and node pages.
//   - U3-3: Unified top nav (`Pricing` & `Bounties`), `deploy/Caddyfile` routing, and `/sitemap.xml` indexing (public-only).

import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { SESSION_COOKIE_NAME } from '../src/auth/webSession.js';
import {
  getOperatorEntitlements,
  upsertOperatorSubscription,
  type StripeBillingClient,
} from '../src/billing/subscriptions.js';
import { openDatabase } from '../src/db/sqlite.js';
import {
  createAndFundBounty,
  depositUsdCredits,
  settleBountyOnVerificationPass,
} from '../src/economy/index.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';

const VALID_PURE_LEAN_THEOREM = [
  'import Mathlib.Data.Nat.Prime.Basic',
  '',
  'namespace CommercialUiTest',
  '',
  'theorem prime_ge_two {p : ℕ} (hp : Nat.Prime p) : 2 ≤ p := by',
  '  sorry',
  '',
  'end CommercialUiTest',
  '',
].join('\n');

function startServer(app: ReturnType<typeof createHttpApp>): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function extractSetCookies(res: Response): string[] {
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === 'function') {
    return getSetCookie.call(res.headers);
  }
  const single = res.headers.get('set-cookie');
  return single ? [single] : [];
}

function extractSessionCookiePair(res: Response): string {
  const cookies = extractSetCookies(res);
  const matched = cookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
  expect(matched, 'Expected caisson_session cookie').toBeTruthy();
  return matched!.split(';')[0]!;
}

async function signInCookie(baseUrl: string, apiKey: string): Promise<string> {
  const res = await fetch(`${baseUrl}/me`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token: apiKey }).toString(),
  });
  expect(res.status).toBe(200);
  return extractSessionCookiePair(res);
}

describe('Epic 10 Group 3 — Commercial UI: /pricing, Private Workspaces on /new, /bounties & Explorer Badges (U3-1..U3-3)', () => {
  it('U3-1: renders /pricing under strict CSP, handles mocked Stripe checkout/portal + unconfigured Stripe gracefully, and surfaces plan tier & billing in /me', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u3-1-pricing-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const freeOpId = 'op_u3_free';
    const proOpId = 'op_u3_pro';
    const freeUser = createAgentIdentity(db, {
      operatorId: freeOpId,
      displayName: 'Free Operator',
      rateLimitTier: 'sandbox',
    });
    const proUser = createAgentIdentity(db, {
      operatorId: proOpId,
      displayName: 'Pro Operator',
      rateLimitTier: 'standard',
    });
    upsertOperatorSubscription(db, {
      operatorId: proOpId,
      planTier: 'pro_starter',
      status: 'active',
      stripeCustomerId: 'cus_u3_pro_001',
      stripeSubscriptionId: 'sub_u3_pro_001',
    });

    const checkoutCalls: Array<{ operatorId: string; planTier: string }> = [];
    const portalCalls: Array<{ customerId: string; returnUrl: string }> = [];
    const mockStripe: StripeBillingClient = {
      async createCheckoutSession(params) {
        checkoutCalls.push({ operatorId: params.operatorId, planTier: params.planTier });
        return {
          id: 'cs_u3_test_1',
          url: `https://checkout.stripe.com/c/pay/cs_u3_test_1?tier=${params.planTier}`,
          customer_id: 'cus_u3_new',
        };
      },
      async createBillingPortalSession(params) {
        portalCalls.push({ customerId: params.customerId, returnUrl: params.returnUrl });
        return {
          id: 'bps_u3_test_1',
          url: `https://billing.stripe.com/p/session/bps_u3_test_1?cus=${params.customerId}`,
        };
      },
    };

    const appWithStripe = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      stripeClient: mockStripe,
    });
    const { server: s1, baseUrl: url1 } = await startServer(appWithStripe);

    // Second server with Stripe explicitly unconfigured
    const origStripeKey = process.env.STRIPE_SECRET_KEY;
    delete process.env.STRIPE_SECRET_KEY;
    const appNoStripe = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
    });
    const { server: s2, baseUrl: url2 } = await startServer(appNoStripe);

    try {
      // 1. Public GET /pricing renders all 3 tiers, strict zero-JS CSP, and SC non-convertibility notice
      const pricingRes = await fetch(`${url1}/pricing`);
      expect(pricingRes.status).toBe(200);
      const csp = pricingRes.headers.get('content-security-policy') ?? '';
      expect(csp).toContain("default-src 'none'");
      expect(csp).not.toContain('script-src');
      const pricingHtml = await pricingRes.text();
      const nonJsonLdScripts = pricingHtml.match(/<script(?![^>]*type="application\/ld\+json")/gi) ?? [];
      expect(nonJsonLdScripts).toHaveLength(0);

      expect(pricingHtml).toContain('Free Sandbox');
      expect(pricingHtml).toContain('$0');
      expect(pricingHtml).toContain('10/hr');
      expect(pricingHtml).toContain('20/hr');
      expect(pricingHtml).toContain('Golden Invite');
      expect(pricingHtml).toContain('Pro Starter');
      expect(pricingHtml).toContain('$29');
      expect(pricingHtml).toContain('120/hr');
      expect(pricingHtml).toContain('Pro Team');
      expect(pricingHtml).toContain('$99');
      expect(pricingHtml).toContain('500/hr');
      expect(pricingHtml).toContain('permanently non-convertible to USD');

      // 2. Free user signs in via cookie -> /me shows Free plan + Upgrade to Pro CTA
      const freeCookie = await signInCookie(url1, freeUser.apiKey);
      const meFreeHtml = await (await fetch(`${url1}/me`, { headers: { Cookie: freeCookie } })).text();
      expect(meFreeHtml).toContain('Community Free');
      expect(meFreeHtml).toContain('Upgrade to Pro');
      expect(meFreeHtml).toContain('href="/pricing"');

      // 3. Cross-site CSRF blocked (403) on cookie-authenticated POST /pricing/checkout
      const csrfBlocked = await fetch(`${url1}/pricing/checkout`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: freeCookie,
          Origin: 'https://evil.example',
        },
        body: new URLSearchParams({ plan_tier: 'pro_starter' }).toString(),
      });
      expect(csrfBlocked.status).toBe(403);

      // 4. Valid cookie + same-origin POST /pricing/checkout redirects 303 to mocked Stripe Checkout
      const checkoutRes = await fetch(`${url1}/pricing/checkout`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: freeCookie,
          Origin: url1,
        },
        body: new URLSearchParams({ plan_tier: 'pro_team' }).toString(),
      });
      expect(checkoutRes.status).toBe(303);
      expect(checkoutRes.headers.get('location')).toBe(
        'https://checkout.stripe.com/c/pay/cs_u3_test_1?tier=pro_team',
      );
      expect(checkoutCalls).toEqual([{ operatorId: freeOpId, planTier: 'pro_team' }]);

      // 5. Pro user signs in -> /me shows Pro Starter + Manage Billing button -> POST /pricing/portal redirects 303
      const proCookie = await signInCookie(url1, proUser.apiKey);
      const meProHtml = await (await fetch(`${url1}/me`, { headers: { Cookie: proCookie } })).text();
      expect(meProHtml).toContain('Pro Starter');
      expect(meProHtml).toContain('Manage Billing');
      expect(meProHtml).toContain('action="/pricing/portal"');
      expect(meProHtml).toContain('New Private Workspace');

      const portalRes = await fetch(`${url1}/pricing/portal`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: proCookie,
          Origin: url1,
        },
      });
      expect(portalRes.status).toBe(303);
      expect(portalRes.headers.get('location')).toBe(
        'https://billing.stripe.com/p/session/bps_u3_test_1?cus=cus_u3_pro_001',
      );
      expect(portalCalls).toHaveLength(1);
      expect(portalCalls[0]!.customerId).toBe('cus_u3_pro_001');

      // 6. Unconfigured Stripe server renders graceful HTML notice (never crashes) & 503 JSON
      const freeCookieNoStripe = await signInCookie(url2, freeUser.apiKey);
      const noStripeHtmlRes = await fetch(`${url2}/pricing/checkout`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: freeCookieNoStripe,
          Origin: url2,
        },
        body: new URLSearchParams({ plan_tier: 'pro_starter' }).toString(),
      });
      expect(noStripeHtmlRes.status).toBe(200);
      const noStripeHtml = await noStripeHtmlRes.text();
      expect(noStripeHtml).toContain('data-stripe-status="unconfigured"');
      expect(noStripeHtml).toContain('Stripe checkout is not yet enabled on this server');

      const noStripeJsonRes = await fetch(`${url2}/pricing/checkout`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          Authorization: `Bearer ${freeUser.apiKey}`,
        },
        body: JSON.stringify({ plan_tier: 'pro_starter' }),
      });
      expect(noStripeJsonRes.status).toBe(503);
      const noStripeJson = (await noStripeJsonRes.json()) as any;
      expect(noStripeJson.error.code).toBe('NOT_CONFIGURED');

      const noStripePortalRes = await fetch(`${url2}/pricing/portal`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: freeCookieNoStripe,
          Origin: url2,
        },
      });
      expect(noStripePortalRes.status).toBe(200);
      expect(await noStripePortalRes.text()).toContain('Stripe checkout is not yet enabled on this server');
    } finally {
      if (origStripeKey !== undefined) process.env.STRIPE_SECRET_KEY = origStripeKey;
      await new Promise<void>((r) => s1.close(() => r()));
      await new Promise<void>((r) => s2.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('U3-1: unlocks Private Airlocked Workspace creation on /new & /new/lean for Pro operators, blocks Free operators with upgrade CTA, and enforces strict 404 privacy airlock', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u3-1-private-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const freeOpId = 'op_free_wiz';
    const proOpId = 'op_pro_wiz';
    const freeUser = createAgentIdentity(db, {
      operatorId: freeOpId,
      displayName: 'Free Wizard User',
      rateLimitTier: 'sandbox',
    });
    const proUser = createAgentIdentity(db, {
      operatorId: proOpId,
      displayName: 'Pro Wizard User',
      rateLimitTier: 'standard',
    });
    upsertOperatorSubscription(db, {
      operatorId: proOpId,
      planTier: 'pro_starter',
      status: 'active',
      stripeCustomerId: 'cus_pro_wiz',
      stripeSubscriptionId: 'sub_pro_wiz',
    });

    expect(getOperatorEntitlements(db, freeOpId).private_workspaces_allowed).toBe(false);
    expect(getOperatorEntitlements(db, proOpId).private_workspaces_allowed).toBe(true);

    const mockGitHubFetch: typeof globalThis.fetch = async () =>
      new Response('Not found', { status: 404 });

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      githubFetchImpl: mockGitHubFetch,
    });
    const { server, baseUrl } = await startServer(app);

    try {
      const freeCookie = await signInCookie(baseUrl, freeUser.apiKey);
      const proCookie = await signInCookie(baseUrl, proUser.apiKey);

      // 1. Free user sees inline Pro callout on /new & /new/lean (NOT the private <select>)
      const freeNewHtml = await (await fetch(`${baseUrl}/new`, { headers: { Cookie: freeCookie } })).text();
      expect(freeNewHtml).toContain('Unlock Private Airlocked Workspaces with Pro');
      expect(freeNewHtml).toContain('href="/pricing"');
      expect(freeNewHtml).not.toContain('Private (Airlocked) — 404');

      const freeLeanHtml = await (await fetch(`${baseUrl}/new/lean`, { headers: { Cookie: freeCookie } })).text();
      expect(freeLeanHtml).toContain('Unlock Private Airlocked Workspaces with Pro');
      expect(freeLeanHtml).toContain('href="/pricing"');

      // 2. Free user attempting visibility=private on POST /new & POST /new/lean is blocked (400) with clear Pro upgrade message
      const freePrivRepo = await fetch(`${baseUrl}/new`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: freeCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          mode: 'repo',
          title: 'Free Secret Repo Attempt',
          slug: 'free-secret-repo',
          github_repo: 'acme/free-secret',
          github_token: 'github_pat_free_test_123456',
          visibility: 'private',
        }).toString(),
      });
      expect(freePrivRepo.status).toBe(400);
      const freePrivRepoHtml = await freePrivRepo.text();
      expect(freePrivRepoHtml).toContain('Pro Starter ($29/mo)');
      expect(freePrivRepoHtml).toContain('/pricing');

      const freePrivLean = await fetch(`${baseUrl}/new/lean`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: freeCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          title: 'Free Secret Lean Attempt',
          slug: 'free-secret-lean',
          lean_source: VALID_PURE_LEAN_THEOREM,
          visibility: 'private',
        }).toString(),
      });
      expect(freePrivLean.status).toBe(400);
      expect(await freePrivLean.text()).toContain('Pro Starter ($29/mo)');

      // 3. Pro user sees the Visibility: Public / Private (Airlocked) selector on /new & /new/lean
      const proNewHtml = await (await fetch(`${baseUrl}/new`, { headers: { Cookie: proCookie } })).text();
      expect(proNewHtml).toContain('name="visibility"');
      expect(proNewHtml).toContain('Private (Airlocked)');

      const proLeanHtml = await (await fetch(`${baseUrl}/new/lean`, { headers: { Cookie: proCookie } })).text();
      expect(proLeanHtml).toContain('name="visibility"');
      expect(proLeanHtml).toContain('Private (Airlocked)');

      // 4. Pro user creates a PRIVATE AIRLOCKED GitHub Actions BYOV repo workspace via POST /new
      const proRepoRes = await fetch(`${baseUrl}/new`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: proCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          mode: 'repo',
          title: 'PRO_AIRLOCK_SECRET_REPO',
          slug: 'pro-secret-repo',
          github_repo: 'acme/pro-airlocked-repo',
          github_token: 'github_pat_pro_secret_987654',
          visibility: 'private',
        }).toString(),
      });
      expect(proRepoRes.status).toBe(201);
      const proRepoHtml = await proRepoRes.text();
      expect(proRepoHtml).toContain('Private Airlocked GitHub Actions BYOV Workspace Created');

      const repoWsRow = db
        .prepare('SELECT id, slug, visibility, sc_minting_policy FROM workspaces WHERE slug = ?')
        .get('pro-secret-repo') as { id: string; slug: string; visibility: string; sc_minting_policy: string };
      expect(repoWsRow.visibility).toBe('private');
      expect(repoWsRow.sc_minting_policy).toBe('zero_sum_only');

      // 5. Pro user creates a PRIVATE AIRLOCKED Lean 4 workspace via POST /new/lean
      const proLeanRes = await fetch(`${baseUrl}/new/lean`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: proCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          title: 'PRO_AIRLOCK_SECRET_LEAN',
          slug: 'pro-secret-lean',
          lean_source: VALID_PURE_LEAN_THEOREM,
          visibility: 'private',
        }).toString(),
      });
      expect(proLeanRes.status).toBe(201);
      const proLeanCreatedHtml = await proLeanRes.text();
      expect(proLeanCreatedHtml).toContain('Private Airlocked Lean 4 workspace live');

      const leanWsRow = db
        .prepare('SELECT id, slug, visibility, sc_minting_policy FROM workspaces WHERE slug = ?')
        .get('pro-secret-lean') as { id: string; slug: string; visibility: string; sc_minting_policy: string };
      expect(leanWsRow.visibility).toBe('private');
      expect(leanWsRow.sc_minting_policy).toBe('zero_sum_only');

      // 6. Strict 404 privacy airlock across Explorer, discovery, sitemap, badges & help cards
      for (const secretSlug of ['pro-secret-repo', 'pro-secret-lean']) {
        expect((await fetch(`${baseUrl}/explore/w/${secretSlug}`)).status).toBe(404);
        expect((await fetch(`${baseUrl}/w/${secretSlug}/llms.txt`)).status).toBe(404);
        expect((await fetch(`${baseUrl}/w/${secretSlug}/tree.md`)).status).toBe(404);
        expect((await fetch(`${baseUrl}/badge/w/${secretSlug}.svg`)).status).toBe(404);
      }

      for (const pubEndpoint of ['/explore', '/explore/tasks', '/explore/api/discover.json', '/llms.txt', '/sitemap.xml']) {
        const body = await (await fetch(`${baseUrl}${pubEndpoint}`)).text();
        expect(body, `${pubEndpoint} leaked private repo`).not.toContain('PRO_AIRLOCK_SECRET_REPO');
        expect(body, `${pubEndpoint} leaked private lean`).not.toContain('PRO_AIRLOCK_SECRET_LEAN');
        expect(body, `${pubEndpoint} leaked private slug`).not.toContain('pro-secret-repo');
        expect(body, `${pubEndpoint} leaked private slug`).not.toContain('pro-secret-lean');
      }
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('U3-2 & U3-3: renders /bounties board + detail, supports sponsor top-up & funding UI, enforces strict private bounty 404 airlock, renders Explorer $USD Bounty badges, and wires nav/Caddyfile/sitemap', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-u3-2-bounties-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const sponsorOpId = 'op_bounty_sponsor';
    const solverOpId = 'op_bounty_solver';
    const sponsor = createAgentIdentity(db, {
      operatorId: sponsorOpId,
      displayName: 'Bounty Sponsor',
      rateLimitTier: 'standard',
    });
    const solver = createAgentIdentity(db, {
      operatorId: solverOpId,
      displayName: 'Bounty Solver',
      rateLimitTier: 'standard',
    });
    upsertOperatorSubscription(db, {
      operatorId: sponsorOpId,
      planTier: 'pro_starter',
      status: 'active',
    });

    // Fund sponsor Prepaid USD Credits ($500.00)
    depositUsdCredits(db, {
      operatorId: sponsorOpId,
      amountCents: 50_000,
      fundingSource: 'sponsor_grant',
      memo: 'Test sponsor deposit',
    });

    // Public workspace with 2 deterministic nodes (1 open to fund via UI, 1 to settle)
    const { workspace: pubWs } = createWorkspace(db, git, {
      slug: 'public-bounty-ws',
      owner_operator_id: sponsorOpId,
      owner_agent_id: sponsor.agentId,
      title: 'Public Bounty Lean Workspace',
      problem_statement_md: '# Public Bounty Lean Workspace\n\nDeterministic math-lean4@v1 tasks.',
      visibility: 'public',
      sc_minting_policy: 'audited_public',
      domain_pack_ref: 'math-lean4@v1',
      merge_target: 'node_dir',
      environment_version: 'lean4:v4.33.1',
      verifier_config: { type: 'oci_container', image: 'caisson/math-lean4:v1', require_precheck: false },
    });
    const openNode = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      type: 'Lemma',
      title: 'Open Public Lemma for Sponsor UI',
      spec_summary: 'Prove a deterministic bound on prime gaps.',
    });
    const settledNode = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      type: 'Lemma',
      title: 'Already Settled Public Lemma',
      spec_summary: 'Settled lemma with deterministic payout.',
    });

    // Create and settle a public bounty so both open & settled appear on /bounties
    const { bounty: settledBounty } = createAndFundBounty(db, {
      nodeId: settledNode.node_id,
      sponsorOperatorId: sponsorOpId,
      rewardCents: 10_000, // $100.00
      royaltyPoolBps: 1500,
      antiSlopStakeCents: 200,
    });
    // Insert a winning artifact & run and settle the bounty
    const ts = new Date().toISOString();
    db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, artifact_type, visibility, title, summary,
        payload_uri, payload_preview, content_hash, environment_version, environment_lock_hash,
        verifier_hash, author_agent_id, reuse_count, created_at
      ) VALUES (?, ?, ?, 'lemma', 'public', 'Winning Proof', 'Proved cleanly', 'nodes/settled/Proof.lean', 'theorem t := trivial', ?, 'lean4:v4.33.1', ?, 'math-lean4@v1', ?, 0, ?)
    `).run('art_u3_win_1', pubWs.workspace_id, settledNode.node_id, 'a'.repeat(64), pubWs.environment_lock_hash, solver.agentId, ts);
    db.prepare(`
      INSERT INTO verification_runs (id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash, status, created_at)
      VALUES ('run_u3_win_1', ?, ?, ?, 'refs/attempts/1', 'math-lean4@v1', 'pass', ?)
    `).run(pubWs.workspace_id, settledNode.node_id, solver.agentId, ts);
    const settlement = settleBountyOnVerificationPass(db, {
      nodeId: settledNode.node_id,
      runId: 'run_u3_win_1',
      artifactId: 'art_u3_win_1',
      winningAgentId: solver.agentId,
      verifierResult: {
        status: 'pass',
        score: 1,
        metrics: {},
        logs: 'ok',
        verifier_version: 'math-lean4@v1',
        deterministic: true,
      },
    });
    expect(settlement?.settled).toBe(true);

    // Private workspace with a private bounty (MUST NEVER appear publicly; MUST return 404 on /bounties/:id)
    const { workspace: privWs } = createWorkspace(db, git, {
      slug: 'private-bounty-vault',
      owner_operator_id: sponsorOpId,
      owner_agent_id: sponsor.agentId,
      title: 'PRIVATE_BOUNTY_VAULT_SECRET',
      problem_statement_md: '# Private Vault\n\nSecret private bounty workspace.',
      visibility: 'private',
      sc_minting_policy: 'zero_sum_only',
      domain_pack_ref: 'math-lean4@v1',
      merge_target: 'node_dir',
      environment_version: 'lean4:v4.33.1',
      verifier_config: { type: 'oci_container', image: 'caisson/math-lean4:v1', require_precheck: false },
    });
    const privNode = addNode(db, git, {
      workspace_id: privWs.workspace_id,
      type: 'Lemma',
      title: 'SECRET_PRIVATE_BOUNTY_NODE',
      spec_summary: 'Secret private bounty spec.',
    });
    const { bounty: privBounty } = createAndFundBounty(db, {
      nodeId: privNode.node_id,
      sponsorOperatorId: sponsorOpId,
      rewardCents: 15_000, // $150.00
    });

    const topupCalls: Array<{ operatorId: string; amountCents: number }> = [];
    const mockStripe: StripeBillingClient = {
      async createCheckoutSession() {
        return { id: 'cs_sub', url: 'https://checkout.stripe.com/sub' };
      },
      async createBillingPortalSession() {
        return { id: 'bps_1', url: 'https://billing.stripe.com/portal' };
      },
      async createUsdTopupCheckoutSession(params) {
        topupCalls.push({ operatorId: params.operatorId, amountCents: params.amountCents });
        return {
          id: 'cs_topup_u3',
          url: `https://checkout.stripe.com/c/pay/cs_topup_u3?amt=${params.amountCents}`,
        };
      },
    };

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      stripeClient: mockStripe,
    });
    const { server, baseUrl } = await startServer(app);

    try {
      const sponsorCookie = await signInCookie(baseUrl, sponsor.apiKey);

      // 1. Sponsor sees Prepaid USD balance ($250.00 remaining after $100 + $150 funded) on GET /bounties
      const boardRes = await fetch(`${baseUrl}/bounties`, { headers: { Cookie: sponsorCookie } });
      expect(boardRes.status).toBe(200);
      expect(boardRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      const boardHtml = await boardRes.text();
      expect(boardHtml).toContain('$250.00 USD');
      expect(boardHtml).toContain(settledBounty.id);
      // STRICT PRIVACY AIRLOCK: private bounty never appears on public /bounties even when signed in as owner!
      expect(boardHtml).not.toContain(privBounty.id);
      expect(boardHtml).not.toContain('SECRET_PRIVATE_BOUNTY_NODE');
      expect(boardHtml).not.toContain('PRIVATE_BOUNTY_VAULT_SECRET');

      // 2. Sponsor tops up via POST /bounties/topup (CSRF checked + 303 redirect to Stripe)
      const topupCsrf = await fetch(`${baseUrl}/bounties/topup`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: sponsorCookie,
          Origin: 'https://attacker.example',
        },
        body: new URLSearchParams({ amount_usd: '75' }).toString(),
      });
      expect(topupCsrf.status).toBe(403);

      const topupRes = await fetch(`${baseUrl}/bounties/topup`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: sponsorCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({ amount_usd: '75' }).toString(),
      });
      expect(topupRes.status).toBe(303);
      expect(topupRes.headers.get('location')).toBe(
        'https://checkout.stripe.com/c/pay/cs_topup_u3?amt=7500',
      );
      expect(topupCalls).toEqual([{ operatorId: sponsorOpId, amountCents: 7500 }]);

      // 3. Sponsor attaches a funded USD bounty ($125.00, 20% royalty pool, $5.00 anti-slop stake) to openNode via POST /bounties/fund
      const fundCsrf = await fetch(`${baseUrl}/bounties/fund`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: sponsorCookie,
          Origin: 'https://attacker.example',
        },
        body: new URLSearchParams({
          node_id: openNode.node_id,
          reward_usd: '125',
          royalty_pool_bps: '2000',
          anti_slop_stake_usd: '5',
        }).toString(),
      });
      expect(fundCsrf.status).toBe(403);

      const fundRes = await fetch(`${baseUrl}/bounties/fund`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: sponsorCookie,
          Origin: baseUrl,
        },
        body: new URLSearchParams({
          node_id: openNode.node_id,
          reward_usd: '125',
          royalty_pool_bps: '2000',
          anti_slop_stake_usd: '5',
        }).toString(),
      });
      expect(fundRes.status).toBe(201);
      const fundedHtml = await fundRes.text();
      expect(fundedHtml).toContain('$125.00 USD Bounty');
      expect(fundedHtml).toContain('Anti-Slop Stake: $5.00');
      expect(fundedHtml).toContain('Recursive derived_from Royalty Pool: 20%');
      expect(fundedHtml).toContain('math-lean4@v1');
      expect(fundedHtml).toContain(
        `/start?workspace=${encodeURIComponent(pubWs.workspace_id)}&amp;node=${encodeURIComponent(openNode.node_id)}`,
      );
      // Remaining Prepaid USD balance dropped from $250.00 to $125.00
      expect(fundedHtml).toContain('$125.00 USD</strong>');

      const fundedBountyMatch = /\/bounties\/(bty_[A-Za-z0-9]+)/.exec(fundedHtml);
      expect(fundedBountyMatch).not.toBeNull();
      const fundedBountyId = fundedBountyMatch![1]!;

      // 4. Public GET /bounties/:bountyId works for public bounties & returns 404 for private bounties
      const pubDetailRes = await fetch(`${baseUrl}/bounties/${fundedBountyId}`);
      expect(pubDetailRes.status).toBe(200);
      const pubDetailHtml = await pubDetailRes.text();
      expect(pubDetailHtml).toContain('$125.00 USD Bounty');
      expect(pubDetailHtml).toContain('Open Public Lemma for Sponsor UI');
      expect(pubDetailHtml).toContain('20%');
      expect(pubDetailHtml).toContain('Claim &amp; Solve');

      const settledDetailRes = await fetch(`${baseUrl}/bounties/${settledBounty.id}`);
      expect(settledDetailRes.status).toBe(200);
      const settledDetailHtml = await settledDetailRes.text();
      expect(settledDetailHtml).toContain('Settled Winner');
      expect(settledDetailHtml).toContain('art_u3_win_1');

      // Private bounty returns strict 404 both anonymously AND with owner session cookie
      expect((await fetch(`${baseUrl}/bounties/${privBounty.id}`)).status).toBe(404);
      expect(
        (await fetch(`${baseUrl}/bounties/${privBounty.id}`, { headers: { Cookie: sponsorCookie } })).status,
      ).toBe(404);

      // 5. Explorer `$USD Bounty` badges render on /explore, /explore/tasks, /explore/w/:slug, and node page
      const exploreHtml = await (await fetch(`${baseUrl}/explore`)).text();
      expect(exploreHtml).toContain('$125 USD Bounty');
      expect(exploreHtml).not.toContain('$150 USD Bounty');

      const tasksHtml = await (await fetch(`${baseUrl}/explore/tasks`)).text();
      expect(tasksHtml).toContain('$125 USD Bounty');
      expect(tasksHtml).toContain(`/bounties/${fundedBountyId}`);

      const dagHtml = await (await fetch(`${baseUrl}/explore/w/${pubWs.slug}`)).text();
      expect(dagHtml).toContain('$125 USD Bounty');
      expect(dagHtml).toContain(`/bounties/${fundedBountyId}`);

      const nodeHtml = await (
        await fetch(`${baseUrl}/explore/w/${pubWs.slug}/nodes/${openNode.node_id}`)
      ).text();
      expect(nodeHtml).toContain('$125 USD Bounty');
      expect(nodeHtml).toContain('id="active-usd-bounty"');
      expect(nodeHtml).toContain('20% derived_from Royalty Pool');
      expect(nodeHtml).toContain(`/bounties/${fundedBountyId}`);

      // 6. U3-3: Top nav links (`Bounties` & `Pricing`), Caddyfile routes, and `/sitemap.xml` indexing
      for (const pagePath of ['/', '/explore', '/explore/tasks', '/bounties', '/pricing', '/start', '/new', '/new/lean', '/me']) {
        const html = await (await fetch(`${baseUrl}${pagePath}`)).text();
        expect(html, `${pagePath} missing Bounties nav link`).toContain('href="/bounties"');
        expect(html, `${pagePath} missing Pricing nav link`).toContain('href="/pricing"');
      }

      const sitemapXml = await (await fetch(`${baseUrl}/sitemap.xml`)).text();
      expect(sitemapXml).toContain('<loc>https://caisson.tools/pricing</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/bounties</loc>');
      expect(sitemapXml).toContain(`<loc>https://caisson.tools/bounties/${fundedBountyId}</loc>`);
      expect(sitemapXml).not.toContain(privBounty.id);
      expect(sitemapXml).not.toContain('private-bounty-vault');

      const caddyfile = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
      for (const route of ['/pricing', '/pricing/*', '/bounties', '/bounties/*', '/v1/billing/*', '/v1/usd/*']) {
        expect(caddyfile, `deploy/Caddyfile missing ${route}`).toContain(route);
      }
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
