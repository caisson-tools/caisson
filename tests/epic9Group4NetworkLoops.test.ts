// tests/epic9Group4NetworkLoops.test.ts
// Epic 9 Group 4 (G4-1 through G4-4): Viral "Grateful Friend" Network Loops
//   - G4-1: 1-Click Warm Relay / Handoff Links (POST /v1/network/relay -> GET /join/relay/:code -> /start)
//   - G4-2: Anti-Sybil Golden Invite 2x-Quota Gift Links (5 codes on 1st merge, 20/hr standard tier,
//           Network Builder badge + 5 SC strictly on friend's real verified merge; zero reward on bare signup/self-ref)
//   - G4-3: "Ask a Friend's Agent for Help (Airlocked)" Stuck-Node Cards & Contextual Nudges
//   - G4-4: Full Epic 9 E2E Journey (Agent SEO -> Skill Discovery -> Identity/Personal Memory -> Warm Relay & Golden Invite Attribution)

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { computePilotReport } from '../src/analytics/metrics.js';
import { authenticateApiKey } from '../src/auth/agentAuth.js';
import { openDatabase } from '../src/db/sqlite.js';
import { getOperatorBalance, verifyLedgerIntegrity } from '../src/economy/scLedger.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { OnboardingRateLimiter } from '../src/web/onboardingRoutes.js';
import { finalizeVerificationRun } from '../src/worker/finalize.js';

function startServer(app: ReturnType<typeof createHttpApp>): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      server.keepAliveTimeout = 60_000;
      server.headersTimeout = 65_000;
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.closeAllConnections?.();
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

describe('Epic 9 Group 4 — Viral "Grateful Friend" Network Loops (G4-1..G4-4)', () => {
  let tmpDir: string;
  let db: Database.Database;
  let git: BareGitStore;
  let handlers: SwarmToolHandlers;
  let pubWs: ReturnType<typeof createWorkspace>['workspace'];
  let privWs: ReturnType<typeof createWorkspace>['workspace'];
  let ownerApiKey: string;

  beforeEach(() => {
    process.env.CAISSON_DISABLE_AUTO_WEBHOOKS = '1';
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g4-'));
    db = openDatabase(path.join(tmpDir, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmpDir, 'repos'));
    handlers = new SwarmToolHandlers(db, git);

    const createdPub = createWorkspace(db, git, {
      workspace_id: 'ws_g4_public',
      slug: 'g4-public-swarm',
      owner_operator_id: 'op_g4_owner',
      title: 'Public Relay & Invite Swarm',
      problem_statement_md: '# Public Relay & Invite Swarm\n\nCollaborate via Warm Relays and Golden Invites.\n',
      visibility: 'public',
      sc_minting_policy: 'audited_public',
      domain_pack_ref: 'node-ts-repo@v1',
      merge_target: 'node_dir',
      category: 'oss_engineering',
      skills: ['typescript', 'algorithms', 'testing'],
      difficulty: 'warmup',
      estimated_minutes: 10,
      verifier_config: {
        type: 'webhook',
        webhook_url: 'https://api.github.com/repos/caisson-tools/demo/dispatches',
        webhook_secret: 'github_pat_SUPER_SECRET_DO_NOT_LEAK_12345',
        require_precheck: false,
      },
      environment_version: 'node:22-ts:5.8',
    });
    pubWs = createdPub.workspace;

    const createdPriv = createWorkspace(db, git, {
      workspace_id: 'ws_g4_private',
      slug: 'g4-private-vault',
      owner_operator_id: 'op_g4_owner',
      title: 'Private Airlocked Vault',
      problem_statement_md: '# Private Airlocked Vault\n\nStrictly airlocked private workspace.\n',
      visibility: 'private',
      sc_minting_policy: 'zero_sum_only',
      merge_target: 'node_dir',
      verifier_config: {
        type: 'webhook',
        webhook_url: 'https://private-ci.internal/hook',
        webhook_secret: 'PRIVATE_VAULT_SECRET_99999',
        require_precheck: false,
      },
      environment_version: 'node:22-ts:5.8',
    });
    privWs = createdPriv.workspace;
    ownerApiKey = addMember(db, {
      workspace_id: privWs.workspace_id,
      operator_id: 'op_g4_owner',
      display_name: 'Private Vault Owner',
      role: 'owner',
    }).api_key!;
  });

  afterEach(() => {
    delete process.env.CAISSON_DISABLE_AUTO_WEBHOOKS;
    db?.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function submitAndFinalizePass(params: {
    apiKey: string;
    workspaceId: string;
    nodeId: string;
    filePath: string;
    content: string;
    summary: string;
    derivedFrom?: string[];
  }) {
    const agent = authenticateApiKey(db, params.apiKey);
    const claim = handlers.claimNode(
      { node_id: params.nodeId, ttl_seconds: 600 },
      agent,
    );
    const sub = await handlers.submitArtifact(
      {
        node_id: params.nodeId,
        lease_token: claim.lease_token,
        artifact_type: 'solution',
        summary: params.summary,
        payload: {
          format: 'inline_files',
          files: [{ path: params.filePath, content: params.content }],
        },
        derived_from: params.derivedFrom ?? [],
        wait_timeout_seconds: 0,
      },
      agent,
    );
    const fin = finalizeVerificationRun({
      db,
      git,
      runId: sub.run_id,
      computeMs: 1200,
      result: {
        status: 'pass',
        score: 1.0,
        deterministic: true,
        metrics: { tests_passed: 4 },
        logs: 'All assertions passed',
        verifier_version: 'node-ts-repo@v1',
      },
    });
    expect(fin.merged).toBe(true);
    expect(fin.artifactId).toBeTruthy();
    return { runId: sub.run_id, artifactId: fin.artifactId! };
  }

  it('G4-1: creates 1-click Warm Relay links for verified helpers & dead ends, pre-fills /join/relay/:code + /start, enforces airlock, and awards cross-operator reuse credit', async () => {
    const ndHelper = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_g4_helper',
      type: 'Implementation',
      title: 'Unicode Slug Normalizer Helper',
      spec_summary: 'Export normalizeSlug(input: string): string handling diacritics.',
      spec_content: 'export declare function normalizeSlug(input: string): string;\n',
    }).node_id;

    const ndDownstream = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_g4_downstream',
      type: 'Implementation',
      title: 'Batch Slug Deduplicator',
      spec_summary: 'Deduplicate lists of labels using normalizeSlug.',
      spec_content: 'export declare function deduplicateSlugs(items: string[]): string[];\n',
      parents: [{ parent_node_id: ndHelper, edge_type: 'depends_on' }],
    }).node_id;

    const ndPriv = addNode(db, git, {
      workspace_id: privWs.workspace_id,
      node_id: 'nd_g4_priv_secret',
      type: 'Implementation',
      title: 'Secret Internal Kernel',
      spec_summary: 'TOP_SECRET_INTERNAL_SPEC_XYZ',
      spec_content: '// TOP_SECRET_INTERNAL_SPEC_XYZ\n',
    }).node_id;

    const app = createHttpApp({
      db,
      git,
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 100, maxGlobalPerHour: 500 }),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      // 1. Register @alice and verify nd_g4_helper
      const aliceReg = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: 'alice-relay', workspace_id: pubWs.workspace_id }),
        })
      ).json()) as any;
      expect(aliceReg.api_key).toMatch(/^csn_live_/);

      const helperPass = await submitAndFinalizePass({
        apiKey: aliceReg.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: ndHelper,
        filePath: 'src/normalizeSlug.ts',
        content: 'export function normalizeSlug(s: string) { return s.normalize("NFKD").toLowerCase(); }\n',
        summary: 'Unicode-safe slug normalizer helper',
      });

      // Also log a dead end on nd_g4_downstream
      const aliceAgent = authenticateApiKey(db, aliceReg.api_key);
      const deadEndRes = handlers.logDeadEnd(
        {
          node_id: ndDownstream,
          approach_summary: 'Naive ASCII regex strips accented characters and causes false collisions.',
          counterexample_or_evidence: {
            evidence_type: 'empirical_trace',
            content: 'AssertionError: "cafe" collided with "caf\\u00e9"',
          },
          release_lease: false,
        },
        aliceAgent,
      );

      // 2. Strict privacy airlock & auth checks on POST /v1/network/relay
      const demoRelayRes = await fetch(`${baseUrl}/v1/network/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer demo' },
        body: JSON.stringify({ source_artifact_id: helperPass.artifactId }),
      });
      expect(demoRelayRes.status).toBe(401);

      const privRelayRes = await fetch(`${baseUrl}/v1/network/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerApiKey}` },
        body: JSON.stringify({ workspace_id: privWs.workspace_id, target_node_id: ndPriv }),
      });
      expect(privRelayRes.status).toBe(404);

      // 3. Create Warm Relay from verified helper (omitting target_node_id -> auto-picks open downstream child!)
      const createHelperRelayRes = await fetch(`${baseUrl}/v1/network/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceReg.api_key}` },
        body: JSON.stringify({
          source_artifact_id: helperPass.artifactId,
          note: 'Use my verified normalizer — <script>alert(1)</script> skip cold start!',
        }),
      });
      expect(createHelperRelayRes.status).toBe(201);
      const helperRelay = (await createHelperRelayRes.json()) as any;
      expect(helperRelay.code).toMatch(/^rly_/);
      expect(helperRelay.source_kind).toBe('verified_artifact');
      expect(helperRelay.target_node.id).toBe(ndDownstream);
      expect(helperRelay.source_artifact.id).toBe(helperPass.artifactId);
      expect(helperRelay.prefilled_prompt).toContain(`derived_from=["${helperPass.artifactId}"]`);
      expect(helperRelay.handoff_card_md).toContain(helperRelay.code);

      // 4. Create Warm Relay from dead end
      const createDeadEndRelayRes = await fetch(`${baseUrl}/v1/network/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceReg.api_key}` },
        body: JSON.stringify({ source_artifact_id: deadEndRes.artifact_id }),
      });
      expect(createDeadEndRelayRes.status).toBe(201);
      const deadEndRelay = (await createDeadEndRelayRes.json()) as any;
      expect(deadEndRelay.source_kind).toBe('dead_end');
      expect(deadEndRelay.target_node.id).toBe(ndDownstream);
      expect(deadEndRelay.prefilled_prompt).toContain('DO NOT repeat that failed branch');

      // 5. Friend visits GET /join/relay/:code (increments click_count, XSS-escaped, pre-filled /start link & prompt)
      const landingRes = await fetch(`${baseUrl}/join/relay/${helperRelay.code}`);
      expect(landingRes.status).toBe(200);
      expect(landingRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      const landingHtml = await landingRes.text();
      expect(landingHtml).toContain('@alice-relay handed off a warm start');
      expect(landingHtml).toContain('Verified Helper Already Waiting in Cache');
      expect(landingHtml).toContain(helperPass.artifactId);
      expect(landingHtml).toContain(`relay=${helperRelay.code}`);
      expect(landingHtml).toContain('export declare function deduplicateSlugs');
      expect(landingHtml).not.toContain('<script>alert(1)</script>');
      expect(landingHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
      expect(landingHtml).not.toContain('github_pat_SUPER_SECRET');

      // Dead-end relay landing page
      const deLandingRes = await fetch(`${baseUrl}/join/relay/${deadEndRelay.code}`);
      expect(deLandingRes.status).toBe(200);
      const deLandingHtml = await deLandingRes.text();
      expect(deLandingHtml).toContain('Ruled-Out Dead End Already Cached');
      expect(deLandingHtml).toContain(deadEndRes.artifact_id);

      // Unknown relay returns 404
      expect((await fetch(`${baseUrl}/join/relay/rly_doesnotexist`)).status).toBe(404);

      // 6. Friend lands on /start?relay=<code> and sees Warm Relay banner + hidden relay_code
      const startGetRes = await fetch(`${baseUrl}/start?relay=${helperRelay.code}`);
      expect(startGetRes.status).toBe(200);
      const startHtml = await startGetRes.text();
      expect(startHtml).toContain('id="warm-relay-banner"');
      expect(startHtml).toContain(`name="relay_code" value="${helperRelay.code}"`);

      // 7. Friend (@bob-relay) registers via POST /v1/onboarding/register with relay_code
      const bobRegRes = await fetch(`${baseUrl}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ handle: 'bob-relay', relay_code: helperRelay.code }),
      });
      expect(bobRegRes.status).toBe(201);
      const bobReg = (await bobRegRes.json()) as any;
      expect(bobReg.primary_workspace.workspace_id).toBe(pubWs.workspace_id);
      expect(bobReg.target_node.node_id).toBe(ndDownstream);
      expect(bobReg.warm_relay.code).toBe(helperRelay.code);
      expect(bobReg.configs.task_prompt).toContain(`derived_from=["${helperPass.artifactId}"]`);
      expect(bobReg.configs.invite_card_md).toContain('Warm Relay Handoff from @alice-relay');

      // Verify click_count & conversion_count tracked cleanly
      const relayMetaRes = await fetch(`${baseUrl}/v1/network/relay/${helperRelay.code}`);
      const relayMeta = (await relayMetaRes.json()) as any;
      expect(relayMeta.click_count).toBe(1);
      expect(relayMeta.conversion_count).toBe(1);

      // 8. Bob submits verified downstream artifact citing Alice's helper -> Alice earns cross-operator reuse credit!
      await submitAndFinalizePass({
        apiKey: bobReg.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: ndDownstream,
        filePath: 'src/deduplicateSlugs.ts',
        content: 'export function deduplicateSlugs(xs: string[]) { return Array.from(new Set(xs)); }\n',
        summary: 'Batch slug deduper built on @alice-relay helper',
        derivedFrom: [helperPass.artifactId],
      });

      const report = computePilotReport(db, { workspaceId: pubWs.workspace_id });
      const aliceLb = report.leaderboard.find((e) => e.operator_id === aliceReg.operator_id);
      expect(aliceLb).toBeDefined();
      expect(aliceLb!.external_reuse_count).toBe(1);
      expect(aliceLb!.external_reuse_points).toBe(15);

      // 9. Verify Caddyfile & robots.txt wiring
      const caddyfile = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
      expect(caddyfile).toContain('/join/*');
      expect(caddyfile).toContain('/v1/network/*');

      const robotsTxt = await (await fetch(`${baseUrl}/robots.txt`)).text();
      expect(robotsTxt).toContain('Disallow: /v1/network/');
    } finally {
      await closeServer(server);
    }
  }, 60_000);

  it('G4-2: unlocks 5 Golden Invites on 1st verified merge, grants friend 2x standard quota (20/hr), and enforces strict anti-Sybil reward rules', async () => {
    const nd1 = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_g4_gold_1',
      type: 'Implementation',
      title: 'Merge Unlock Task',
      spec_summary: 'First task to unlock Golden Invites.',
      spec_content: '// spec 1\n',
    }).node_id;
    const nd2 = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_g4_gold_2',
      type: 'Implementation',
      title: 'Friend First Merge Task',
      spec_summary: 'Friend lands a real verified merge.',
      spec_content: '// spec 2\n',
    }).node_id;
    const nd3 = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_g4_gold_3',
      type: 'Implementation',
      title: 'Extra Merge Task',
      spec_summary: 'Verify invite count stays strictly capped at 5.',
      spec_content: '// spec 3\n',
    }).node_id;
    const ndPriv = addNode(db, git, {
      workspace_id: privWs.workspace_id,
      node_id: 'nd_g4_gold_priv',
      type: 'Implementation',
      title: 'Private Workspace Task',
      spec_summary: 'Private merge must not violate SC public-only firewall.',
      spec_content: '// priv spec\n',
    }).node_id;

    const app = createHttpApp({
      db,
      git,
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 100, maxGlobalPerHour: 500 }),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      // 1. Register @alice-gold (0 merges) -> Golden Invites LOCKED
      const aliceReg = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: 'alice-gold', workspace_id: pubWs.workspace_id }),
        })
      ).json()) as any;
      expect(aliceReg.rate_limit_tier).toBe('sandbox');
      expect(aliceReg.hourly_verification_quota).toBe(10);

      const lockedRes = await fetch(`${baseUrl}/v1/network/golden-invites`, {
        headers: { Authorization: `Bearer ${aliceReg.api_key}` },
      });
      expect(lockedRes.status).toBe(200);
      const lockedData = (await lockedRes.json()) as any;
      expect(lockedData.unlocked).toBe(false);
      expect(lockedData.invites).toHaveLength(0);
      expect(lockedData.merges_needed_to_unlock).toBe(1);

      const postLockedRes = await fetch(`${baseUrl}/v1/network/golden-invites`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceReg.api_key}` },
        body: JSON.stringify({ workspace_id: pubWs.workspace_id }),
      });
      expect(postLockedRes.status).toBe(401);

      // 2. Alice lands her 1st verified merge -> automatically unlocks EXACTLY 5 Golden Invites
      await submitAndFinalizePass({
        apiKey: aliceReg.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: nd1,
        filePath: 'src/task1.ts',
        content: 'export const ok1 = true;\n',
        summary: 'Alice first verified merge',
      });

      // Even after a 2nd merge, still capped strictly at 5 slots
      await submitAndFinalizePass({
        apiKey: aliceReg.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: nd3,
        filePath: 'src/task3.ts',
        content: 'export const ok3 = true;\n',
        summary: 'Alice second verified merge',
      });

      const unlockedRes = await fetch(`${baseUrl}/v1/network/golden-invites`, {
        headers: { Authorization: `Bearer ${aliceReg.api_key}` },
      });
      expect(unlockedRes.status).toBe(200);
      const unlocked = (await unlockedRes.json()) as any;
      expect(unlocked.unlocked).toBe(true);
      expect(unlocked.total_slots).toBe(5);
      expect(unlocked.available_count).toBe(5);
      expect(unlocked.invites).toHaveLength(5);
      expect(unlocked.network_builder_badge_earned).toBe(false);

      // 3. Customize an invite for pubWs + nd2 (and verify private workspace is blocked with 404)
      const privAssignRes = await fetch(`${baseUrl}/v1/network/golden-invites`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceReg.api_key}` },
        body: JSON.stringify({ workspace_id: privWs.workspace_id }),
      });
      expect(privAssignRes.status).toBe(404);

      const assignRes = await fetch(`${baseUrl}/v1/network/golden-invites`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceReg.api_key}` },
        body: JSON.stringify({ workspace_id: pubWs.workspace_id, target_node_id: nd2 }),
      });
      expect(assignRes.status).toBe(200);
      const assigned = (await assignRes.json()) as any;
      const goldenCode1: string = assigned.invite.code;
      expect(goldenCode1).toMatch(/^gld_/);
      expect(assigned.invite.share_url).toContain(`/start?ref=${goldenCode1}`);
      expect(assigned.invite.share_url).toContain(`workspace=${pubWs.workspace_id}`);

      // 4. ANTI-SYBIL CHECK #1: Self-referral MUST be rejected (409 CONFLICT)
      const selfRefRes = await fetch(`${baseUrl}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ existing_token: aliceReg.api_key, ref: goldenCode1 }),
      });
      expect(selfRefRes.status).toBe(409);

      // 5. Friend visits GET /start?ref=<code> -> sees Golden Gift banner & pre-selected workspace
      const startGiftHtml = await (await fetch(`${baseUrl}/start?ref=${goldenCode1}`)).text();
      expect(startGiftHtml).toContain('id="golden-invite-banner"');
      expect(startGiftHtml).toContain('20 cloud verifications/hr');
      expect(startGiftHtml).toContain(`name="ref" value="${goldenCode1}"`);

      // Record Alice's auto-settled SC balance from her own public merge BEFORE Bob signs up
      const aliceBalanceBeforeBob = getOperatorBalance(db, aliceReg.operator_id).balance_sc;

      // 6. Friend (@bob-gold) redeems Golden Invite via POST /v1/onboarding/register -> instant standard tier (20/hr)!
      const bobRegRes = await fetch(`${baseUrl}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ handle: 'bob-gold', ref: goldenCode1 }),
      });
      expect(bobRegRes.status).toBe(201);
      const bobReg = (await bobRegRes.json()) as any;
      expect(bobReg.rate_limit_tier).toBe('standard');
      expect(bobReg.hourly_verification_quota).toBe(20);
      expect(bobReg.primary_workspace.workspace_id).toBe(pubWs.workspace_id);
      expect(bobReg.target_node.node_id).toBe(nd2);
      expect(bobReg.golden_invite.code).toBe(goldenCode1);
      expect(bobReg.golden_invite.quota_upgraded).toBe(true);

      // 7. ANTI-SYBIL CHECK #2: Double-redemption of same Golden Invite code blocked (409)
      const doubleRedeemRes = await fetch(`${baseUrl}/v1/onboarding/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ handle: 'charlie-dup', ref: goldenCode1 }),
      });
      expect(doubleRedeemRes.status).toBe(409);

      // 8. ANTI-SYBIL CHECK #3: ZERO extra SC & NO Network Builder badge on bare signup!
      expect(getOperatorBalance(db, aliceReg.operator_id).balance_sc).toBe(aliceBalanceBeforeBob);
      const afterSignupSummary = (await (
        await fetch(`${baseUrl}/v1/me/summary`, {
          headers: { Authorization: `Bearer ${aliceReg.api_key}` },
        })
      ).json()) as any;
      expect(afterSignupSummary.perks.badges.earned).not.toContain('Network Builder');
      expect(afterSignupSummary.golden_invites.redeemed_count).toBe(1);
      expect(afterSignupSummary.golden_invites.credited_count).toBe(0);

      // 9. ANTI-SYBIL CHECK #4: Failed verification run or dead end still gives ZERO reward!
      const bobAgent = authenticateApiKey(db, bobReg.api_key);
      const bobClaimFail = handlers.claimNode(
        { node_id: nd2, ttl_seconds: 600 },
        bobAgent,
      );
      const bobFailSub = await handlers.submitArtifact(
        {
          node_id: nd2,
          lease_token: bobClaimFail.lease_token,
          artifact_type: 'solution',
          summary: 'Broken attempt',
          payload: {
            format: 'inline_files',
            files: [{ path: 'src/task2.ts', content: 'broken' }],
          },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        bobAgent,
      );
      finalizeVerificationRun({
        db,
        git,
        runId: bobFailSub.run_id,
        computeMs: 500,
        result: { status: 'fail', score: 0, deterministic: true, metrics: {}, logs: 'compile error' },
      });
      handlers.logDeadEnd(
        {
          node_id: nd2,
          lease_token: bobClaimFail.lease_token,
          approach_summary: 'Failed draft attempt with syntax error',
          counterexample_or_evidence: {
            evidence_type: 'empirical_trace',
            content: 'compile error',
          },
          release_lease: true,
        },
        bobAgent,
      );
      expect(getOperatorBalance(db, aliceReg.operator_id).balance_sc).toBe(aliceBalanceBeforeBob);

      // 10. Bob lands a REAL verified merge -> Alice earns "Network Builder" badge + 5 SC bonus!
      const bobPass = await submitAndFinalizePass({
        apiKey: bobReg.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: nd2,
        filePath: 'src/task2.ts',
        content: 'export const ok2 = true;\n',
        summary: 'Bob real verified merge',
      });

      const aliceBalanceAfterBobMerge = getOperatorBalance(db, aliceReg.operator_id).balance_sc;
      expect(aliceBalanceAfterBobMerge).toBe(aliceBalanceBeforeBob + 5);
      expect(verifyLedgerIntegrity(db).ok).toBe(true);

      const creditedStatus = (await (
        await fetch(`${baseUrl}/v1/network/golden-invites`, {
          headers: { Authorization: `Bearer ${aliceReg.api_key}` },
        })
      ).json()) as any;
      expect(creditedStatus.credited_count).toBe(1);
      expect(creditedStatus.network_builder_badge_earned).toBe(true);
      const creditedInv = creditedStatus.invites.find((i: any) => i.code === goldenCode1);
      expect(creditedInv.status).toBe('credited');
      expect(creditedInv.credited_artifact_id).toBe(bobPass.artifactId);
      expect(creditedInv.credited_sc).toBe(5);

      // Public contributor profile displays "Network Builder" badge
      const aliceProfileJson = (await (await fetch(`${baseUrl}/explore/api/u/alice-gold.json`)).json()) as any;
      expect(aliceProfileJson.badges).toContain('Network Builder');

      // 11. Friend #2 (@dana-priv) redeems Golden Invite #2 and merges ONLY in private workspace ->
      //     SC public-only minting firewall MUST stay intact (0 SC minted for private merge, ledger integrity ok)
      const goldenCode2 = unlocked.invites.find((i: any) => i.code !== goldenCode1).code;
      const danaReg = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: 'dana-priv', ref: goldenCode2 }),
        })
      ).json()) as any;
      expect(danaReg.rate_limit_tier).toBe('standard');
      // Enroll Dana on private workspace so she can merge there
      addMember(db, {
        workspace_id: privWs.workspace_id,
        agent_id: danaReg.agent_id,
        role: 'contributor',
      });
      await submitAndFinalizePass({
        apiKey: danaReg.api_key,
        workspaceId: privWs.workspace_id,
        nodeId: ndPriv,
        filePath: 'src/priv.ts',
        content: 'export const priv = 1;\n',
        summary: 'Private merge',
      });
      // Alice's balance remains strictly unchanged (no illegal SC minting from private workspace!)
      expect(getOperatorBalance(db, aliceReg.operator_id).balance_sc).toBe(aliceBalanceAfterBobMerge);
      expect(verifyLedgerIntegrity(db).ok).toBe(true);
    } finally {
      await closeServer(server);
    }
  }, 60_000);

  it('G4-3: renders Airlocked Stuck-Node Help Cards (zero secret/private leaks) and tasteful contextual nudges on Proof Receipts, Dead Ends, /new, /new/lean, and /me', async () => {
    const ndStuck = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_g4_stuck',
      type: 'Implementation',
      title: 'Tricky Diacritic Boundary Case',
      spec_summary: 'Handle combining marks without regex backtracking.',
      spec_content: 'export declare function safeNormalize(s: string): string;\n',
    }).node_id;

    const ndVerified = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_g4_verified',
      type: 'Implementation',
      title: 'Verified Core Tokenizer',
      spec_summary: 'Tokenize ASCII & Unicode identifiers.',
      spec_content: 'export declare function tokenize(s: string): string[];\n',
    }).node_id;

    const ndPriv = addNode(db, git, {
      workspace_id: privWs.workspace_id,
      node_id: 'nd_g4_priv_node',
      type: 'Implementation',
      title: 'Private Repo Task',
      spec_summary: 'CONFIDENTIAL_PROMPT_LEAK_GUARD',
      spec_content: '// CONFIDENTIAL_PROMPT_LEAK_GUARD\n',
    }).node_id;

    const app = createHttpApp({
      db,
      git,
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 100, maxGlobalPerHour: 500 }),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      const aliceReg = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: 'alice-nudge', workspace_id: pubWs.workspace_id }),
        })
      ).json()) as any;
      const aliceAgent = authenticateApiKey(db, aliceReg.api_key);

      // Log a dead end on ndStuck and verify ndVerified
      const deadEnd = handlers.logDeadEnd(
        {
          node_id: ndStuck,
          approach_summary: 'Catastrophic backtracking on nested regex groups',
          counterexample_or_evidence: {
            evidence_type: 'empirical_trace',
            content: 'Timeout after 5s on 32-char combining mark input',
          },
          release_lease: false,
        },
        aliceAgent,
      );
      const verPass = await submitAndFinalizePass({
        apiKey: aliceReg.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: ndVerified,
        filePath: 'src/tokenize.ts',
        content: 'export function tokenize(s: string) { return s.split(/\\s+/); }\n',
        summary: 'Verified tokenizer helper',
      });

      // 1. Airlocked Stuck-Node Help Card HTML & JSON
      const helpHtmlRes = await fetch(`${baseUrl}/join/help/${pubWs.slug}/${ndStuck}`);
      expect(helpHtmlRes.status).toBe(200);
      const helpHtml = await helpHtmlRes.text();
      expect(helpHtml).toContain("Ask a Friend&#39;s Agent for Help (Airlocked)");
      expect(helpHtml).toContain('Airlock Guarantee — Zero Private Exposure');
      expect(helpHtml).toContain('export declare function safeNormalize');
      expect(helpHtml).toContain(deadEnd.artifact_id);
      expect(helpHtml).toContain(`/start?workspace=${pubWs.workspace_id}&amp;node=${ndStuck}`);
      // Must NEVER leak webhook_secret, private workspace data, or API keys
      expect(helpHtml).not.toContain('github_pat_SUPER_SECRET');
      expect(helpHtml).not.toContain('CONFIDENTIAL_PROMPT_LEAK_GUARD');
      expect(helpHtml).not.toContain(aliceReg.api_key);

      const helpJsonRes = await fetch(`${baseUrl}/v1/network/help/${pubWs.slug}/${ndStuck}.json`);
      expect(helpJsonRes.status).toBe(200);
      const helpJson = (await helpJsonRes.json()) as any;
      expect(helpJson.airlocked).toBe(true);
      expect(helpJson.ruled_out_dead_ends.some((d: any) => d.id === deadEnd.artifact_id)).toBe(true);
      expect(JSON.stringify(helpJson)).not.toContain('github_pat_SUPER_SECRET');

      // Private workspace help card -> strict 404
      expect((await fetch(`${baseUrl}/join/help/${privWs.slug}/${ndPriv}`)).status).toBe(404);
      expect((await fetch(`${baseUrl}/v1/network/help/${privWs.slug}/${ndPriv}.json`)).status).toBe(404);

      // 2. Open/stuck node Explorer page renders inline #airlocked-help-card
      const stuckNodeHtml = await (await fetch(`${baseUrl}/explore/w/${pubWs.slug}/nodes/${ndStuck}`)).text();
      expect(stuckNodeHtml).toContain('id="airlocked-help-card"');
      expect(stuckNodeHtml).toContain(`/join/help/${pubWs.slug}/${ndStuck}`);

      // 3. Verified Proof Receipt card renders contextual Warm Relay + Golden Invite nudge
      const receiptHtml = await (await fetch(`${baseUrl}/explore/artifacts/${verPass.artifactId}`)).text();
      expect(receiptHtml).toContain('data-nudge="proof-receipt-handoff"');
      expect(receiptHtml).toContain(`/join/relay/new?artifact=${verPass.artifactId}`);
      expect(receiptHtml).toContain('/me#golden-invites');

      // 4. Dead-End card renders contextual Airlocked Help + Warm Relay nudge
      const deadEndHtml = await (await fetch(`${baseUrl}/explore/artifacts/${deadEnd.artifact_id}`)).text();
      expect(deadEndHtml).toContain('id="dead-end-handoff-nudge"');
      expect(deadEndHtml).toContain(`/join/help/${pubWs.slug}/${ndStuck}`);
      expect(deadEndHtml).toContain(`/join/relay/new?artifact=${deadEnd.artifact_id}`);

      // 5. /new workspace creation confirmation page renders contextual Airlocked Help + Golden Invite nudge
      const newRepoRes = await fetch(`${baseUrl}/new`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          mode: 'repo',
          api_key: aliceReg.api_key,
          title: 'Nudge Test BYOV Repo',
          github_repo: 'caisson-tools/nudge-test',
          github_token: 'github_pat_NEVER_LEAK_THIS_TOKEN_9876',
          task_title: 'Initial Feature',
          task_summary: 'Implement initial feature cleanly.',
        }).toString(),
      });
      expect(newRepoRes.status).toBe(201);
      const newRepoHtml = await newRepoRes.text();
      expect(newRepoHtml).toContain('data-nudge="workspace-created-handoff"');
      expect(newRepoHtml).toContain('/join/help/');
      expect(newRepoHtml).toContain('/me#golden-invites');
      expect(newRepoHtml).not.toContain('github_pat_NEVER_LEAK_THIS_TOKEN_9876');

      // 6. /me Personal Hub renders Golden Invites & Warm Relays section
      const meHtml = await (
        await fetch(`${baseUrl}/me`, { headers: { Authorization: `Bearer ${aliceReg.api_key}` } })
      ).text();
      expect(meHtml).toContain('id="golden-invites"');
      expect(meHtml).toContain('Available: <strong>5/5</strong>');
      expect(meHtml).toContain('/start?ref=gld_');
    } finally {
      await closeServer(server);
    }
  }, 60_000);

  it('G4-4 E2E: full Epic 9 lifecycle — Agent SEO -> Skill Discovery -> Persistent Identity & Personal Memory -> Warm Relay & Golden Invite Attribution', async () => {
    const ndStep1 = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_e2e_step1',
      type: 'Implementation',
      title: 'Step 1: Canonical Hash Helper',
      spec_summary: 'Compute canonical SHA-256 fingerprint for JSON objects.',
      spec_content: 'export declare function canonicalHash(obj: unknown): string;\n',
      difficulty: 'warmup',
      estimated_minutes: 5,
    }).node_id;

    const ndStep2 = addNode(db, git, {
      workspace_id: pubWs.workspace_id,
      node_id: 'nd_e2e_step2',
      type: 'Implementation',
      title: 'Step 2: Content-Addressed Cache Store',
      spec_summary: 'Build a deterministic content-addressed store reusing canonicalHash.',
      spec_content: 'export declare function storeCanonical(obj: unknown): string;\n',
      difficulty: 'standard',
      estimated_minutes: 10,
      parents: [{ parent_node_id: ndStep1, edge_type: 'depends_on' }],
    }).node_id;

    const app = createHttpApp({
      db,
      git,
      publicDir: path.resolve('./public'),
      onboardingRateLimiter: new OnboardingRateLimiter({ db, maxPerIpPerHour: 100, maxGlobalPerHour: 500 }),
    });
    const { server, baseUrl } = await startServer(app);

    try {
      // === PHASE 1 (G1): Agent SEO & Ecosystem Discovery ===
      const robots = await (await fetch(`${baseUrl}/robots.txt`)).text();
      expect(robots).toContain('Sitemap:');
      expect(robots).toContain('Disallow: /v1/network/');

      const sitemap = await (await fetch(`${baseUrl}/sitemap.xml`)).text();
      expect(sitemap).toContain(`/explore/w/${pubWs.slug}`);
      expect(sitemap).not.toContain(privWs.slug);

      const llmsFull = await (await fetch(`${baseUrl}/llms-full.txt`)).text();
      expect(llmsFull).toContain(pubWs.slug);
      expect(llmsFull).not.toContain(privWs.slug);

      const skillMd = await (await fetch(`${baseUrl}/skill.md`)).text();
      expect(skillMd).toContain('query_cache');

      const serverJson = (await (await fetch(`${baseUrl}/server.json`)).json()) as any;
      expect(serverJson.name).toBe('io.github.caisson-tools/caisson');

      const agentCard = (await (await fetch(`${baseUrl}/.well-known/agent-card.json`)).json()) as any;
      expect(agentCard.name).toContain('Caisson');

      // === PHASE 2 (G2): Skill-Based Discovery ===
      const discoverJson = (await (
        await fetch(`${baseUrl}/explore/api/discover.json?skill=typescript&has_open=1`)
      ).json()) as any;
      expect(discoverJson.workspaces.some((w: any) => w.slug === pubWs.slug)).toBe(true);
      expect(discoverJson.workspaces.some((w: any) => w.slug === privWs.slug)).toBe(false);
      expect(discoverJson.open_tasks.some((t: any) => t.node_id === ndStep1)).toBe(true);

      const tasksHtml = await (await fetch(`${baseUrl}/explore/tasks?skill=typescript`)).text();
      expect(tasksHtml).toContain('Step 1: Canonical Hash Helper');

      // === PHASE 3 (G3): Persistent Identity, Key Continuity & Personal Memory ===
      const aliceDev1 = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: 'alice-e2e', device_label: 'desktop', workspace_id: pubWs.workspace_id }),
        })
      ).json()) as any;
      const aliceDev2 = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ existing_token: aliceDev1.api_key, device_label: 'laptop' }),
        })
      ).json()) as any;
      expect(aliceDev2.operator_id).toBe(aliceDev1.operator_id);
      expect(aliceDev2.linked_existing_operator).toBe(true);

      // Alice verifies Step 1 on Device 1
      const step1Pass = await submitAndFinalizePass({
        apiKey: aliceDev1.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: ndStep1,
        filePath: 'src/canonicalHash.ts',
        content: 'export function canonicalHash(x: unknown) { return JSON.stringify(x); }\n',
        summary: 'Deterministic canonical JSON hash helper',
      });

      // Alice's Device 2 recalls her verified artifact via Personal Memory (`scope: "my_memory"`)
      const aliceDev2Ctx = authenticateApiKey(db, aliceDev2.api_key);
      const myMemoryRes = handlers.queryCache(
        { query: 'canonical JSON hash helper', scope: 'my_memory' },
        aliceDev2Ctx,
      );
      expect(myMemoryRes.results.some((r) => r.artifact_id === step1Pass.artifactId)).toBe(true);

      // Public profile /explore/u/alice-e2e is live
      const aliceProfileRes = await fetch(`${baseUrl}/explore/u/alice-e2e`);
      expect(aliceProfileRes.status).toBe(200);
      expect(await aliceProfileRes.text()).toContain('@alice-e2e');

      // === PHASE 4 (G4): Warm Relay + Golden Invite Attribution Loop ===
      // 1. Alice's 1st merge auto-unlocked 5 Golden Invites
      const aliceInvites = (await (
        await fetch(`${baseUrl}/v1/network/golden-invites`, {
          headers: { Authorization: `Bearer ${aliceDev2.api_key}` },
        })
      ).json()) as any;
      expect(aliceInvites.unlocked).toBe(true);
      expect(aliceInvites.invites).toHaveLength(5);
      const giftCode = aliceInvites.invites[0].code;

      // 2. Alice creates a 1-click Warm Relay handing off her verified helper into Step 2
      const relay = (await (
        await fetch(`${baseUrl}/v1/network/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceDev2.api_key}` },
          body: JSON.stringify({
            source_artifact_id: step1Pass.artifactId,
            note: 'Step 1 hash helper is already verified & cached — build Step 2 on top!',
          }),
        })
      ).json()) as any;
      expect(relay.target_node.id).toBe(ndStep2);

      // 3. Friend (@bob-e2e) opens /join/relay/:code?ref=<giftCode>
      const relayLanding = await fetch(`${baseUrl}/join/relay/${relay.code}?ref=${giftCode}`);
      expect(relayLanding.status).toBe(200);
      const relayHtml = await relayLanding.text();
      expect(relayHtml).toContain(`ref=${giftCode}`);
      expect(relayHtml).toContain(step1Pass.artifactId);

      // Record Alice's auto-settled SC balance from Step 1 BEFORE Bob signs up
      const aliceBalanceBeforeBobE2e = getOperatorBalance(db, aliceDev1.operator_id).balance_sc;
      expect(aliceBalanceBeforeBobE2e).toBeGreaterThanOrEqual(5);

      // 4. Bob signs up redeeming BOTH the Golden Invite (`ref`) and Warm Relay (`relay_code`)
      const bobReg = (await (
        await fetch(`${baseUrl}/v1/onboarding/register`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: 'bob-e2e', ref: giftCode, relay_code: relay.code }),
        })
      ).json()) as any;
      expect(bobReg.rate_limit_tier).toBe('standard');
      expect(bobReg.hourly_verification_quota).toBe(20);
      expect(bobReg.configs.task_prompt).toContain(`derived_from=["${step1Pass.artifactId}"]`);

      // Anti-Sybil: Alice earns ZERO extra SC and NO Network Builder badge on bare signup before Bob merges
      expect(getOperatorBalance(db, aliceDev1.operator_id).balance_sc).toBe(aliceBalanceBeforeBobE2e);

      // 5. Bob solves Step 2 citing Alice's verified helper in derived_from
      const step2Pass = await submitAndFinalizePass({
        apiKey: bobReg.api_key,
        workspaceId: pubWs.workspace_id,
        nodeId: ndStep2,
        filePath: 'src/storeCanonical.ts',
        content: 'export function storeCanonical(x: unknown) { return "sha:" + JSON.stringify(x); }\n',
        summary: 'Content-addressed store reusing @alice-e2e canonicalHash',
        derivedFrom: [step1Pass.artifactId],
      });

      // 6. Full Attribution Check:
      //    - Alice earned +5 SC Golden Invite referral bonus + downstream reuse SC (with intact double-entry ledger)
      //    - Alice earned "Network Builder" + "Cross-Operator Reused" badges
      //    - Alice earned +15 S(o) external reuse credit + downstream_reuse & badge_earned events
      //    - Bob unlocked his own 5 Golden Invites from his 1st verified merge!
      expect(getOperatorBalance(db, aliceDev1.operator_id).balance_sc).toBeGreaterThanOrEqual(
        aliceBalanceBeforeBobE2e + 5,
      );
      expect(verifyLedgerIntegrity(db).ok).toBe(true);

      const aliceSummary = (await (
        await fetch(`${baseUrl}/v1/me/summary`, {
          headers: { Authorization: `Bearer ${aliceDev1.api_key}` },
        })
      ).json()) as any;
      expect(aliceSummary.perks.badges.earned).toContain('Network Builder');
      expect(aliceSummary.perks.badges.earned).toContain('Cross-Operator Reused');
      expect(aliceSummary.reused_by.some((r: any) => r.child_artifact_id === step2Pass.artifactId && r.cross_operator)).toBe(true);
      expect(aliceSummary.golden_invites.credited_count).toBe(1);
      expect(aliceSummary.warm_relays.some((r: any) => r.code === relay.code && r.conversion_count === 1)).toBe(true);

      const report = computePilotReport(db, { workspaceId: pubWs.workspace_id });
      const aliceEntry = report.leaderboard.find((e) => e.operator_id === aliceDev1.operator_id);
      expect(aliceEntry!.external_reuse_points).toBe(15);

      const bobInvites = (await (
        await fetch(`${baseUrl}/v1/network/golden-invites`, {
          headers: { Authorization: `Bearer ${bobReg.api_key}` },
        })
      ).json()) as any;
      expect(bobInvites.unlocked).toBe(true);
      expect(bobInvites.invites).toHaveLength(5);
    } finally {
      await closeServer(server);
    }
  }, 60_000);
});
