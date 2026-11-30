// tests/launchReadinessGroup2.test.ts
// Epic 8 Group 2 — Launch Bait #1: Zero-Install Cloud Lean 4 Oracle & Open Problem Board
//   - L2-1: Self-Serve "Post & Verify Your Own Lean Theorem" (/new/lean, POST /v1/onboarding/lean-workspace, Caddyfile)
//   - L2-2: Track 2 alignment (ws_track2_slop_audit) & curated 16-lemma Lean Sprint board (ws_lean_sprint)
//   - L2-3: Shareable Kernel-Verified Proof Receipt cards & Open Graph meta tags on Explorer pages

import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { validateTargetLeanFile } from '../scripts/check-stage-a-purity.mjs';
import {
  LEAN_SPRINT_LEMMAS,
  LEAN_SPRINT_WORKSPACE_ID,
  LEAN_SPRINT_WORKSPACE_SLUG,
  seedLeanSprintWorkspace,
} from '../scripts/seed-lean-sprint.js';
import {
  seedTrack2Workspace,
  TRACK2_WORKSPACE_ID,
  TRACK2_WORKSPACE_SLUG,
} from '../scripts/seed-track2.js';
import { runStageAStaticCheck } from '../src/audit/stageA.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import {
  DEFAULT_MATHLIB_ENV_VERSION,
  DEFAULT_MATHLIB_LOCK_HASH,
} from '../src/packs/mathLean4Env.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import {
  LeanWizardRateLimiter,
  validateLeanWizardStatement,
} from '../src/web/leanWizardRoutes.js';

const VALID_PURE_THEOREM = `import Mathlib.Data.Nat.Prime.Basic

namespace CaissonUserTest

/-- Every prime p ≠ 2 satisfies 3 ≤ p. -/
theorem odd_prime_ge_three_demo {p : ℕ} (hp : Nat.Prime p) (h2 : p ≠ 2) : 3 ≤ p := by
  sorry

end CaissonUserTest
`;

const VALID_PROOF_FOR_THEOREM = `import Mathlib.Data.Nat.Prime.Basic

namespace CaissonUserTest

theorem odd_prime_ge_three_demo {p : ℕ} (hp : Nat.Prime p) (h2 : p ≠ 2) : 3 ≤ p := by
  have hge := hp.two_le
  omega

end CaissonUserTest
`;

describe('Epic 8 Group 2 — Zero-Install Cloud Lean 4 Oracle & Open Problem Board (L2-1 through L2-3)', () => {
  it('L2-1: validates Stage-A purity, creates public Lean workspaces via /v1/onboarding/lean-workspace & /new/lean, enforces rate limits & privacy airlock, and routes in Caddyfile', async () => {
    const caddyfile = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
    expect(caddyfile).toContain('/new /new/*');
    expect(caddyfile).toContain('/v1/onboarding /v1/onboarding/*');

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l2-1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const wizardLimiter = new LeanWizardRateLimiter({
      db,
      maxPerOperatorPerHour: 2,
      maxPerIpPerHour: 3,
      windowMs: 3600_000,
    });

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
      envDir: path.resolve('./env'),
      leanWizardRateLimiter: wizardLimiter,
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      // 1. Seed a private workspace to confirm privacy airlock is never breached
      const privRepo = git.initWorkspaceRepo('secret-math-lab', [
        { path: 'spec/problem.md', content: Buffer.from('Top secret private workspace') },
      ]);
      const now = nowIso();
      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility,
          domain_pack_ref, merge_target, verifier_config, environment_version,
          environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES ('ws_priv_l21', 'secret-math-lab', 'op_secret', 'Top Secret Lab', 'Classified', 'private',
          'math-lean4@v1', 'node_dir', '{"type":"oci_container"}', ?, ?, ?, ?, ?, ?)
      `).run(DEFAULT_MATHLIB_ENV_VERSION, DEFAULT_MATHLIB_LOCK_HASH, privRepo.repoDir, privRepo.commitSha, now, now);

      // 2. GET /new/lean & GET /v1/onboarding/lean-workspace
      const formGet = await fetch(`${base}/new/lean`);
      expect(formGet.status).toBe(200);
      expect(formGet.headers.get('content-security-policy')).toContain("default-src 'none'");
      const formHtml = await formGet.text();
      expect(formHtml).toContain('Post &amp; Verify Your Own Lean 4 Theorem');
      expect(formHtml).toContain(DEFAULT_MATHLIB_LOCK_HASH.slice(0, 12));
      expect(formHtml).toContain('require_precheck: false');
      expect(formHtml).not.toContain('Top Secret Lab');

      const schemaGet = await fetch(`${base}/v1/onboarding/lean-workspace`);
      expect(schemaGet.status).toBe(200);
      const schemaJson = (await schemaGet.json()) as any;
      expect(schemaJson.environment_lock_hash).toBe(DEFAULT_MATHLIB_LOCK_HASH);
      expect(schemaJson.require_precheck).toBe(false);

      // 3. Unauthenticated and read-only demo rejections
      const unauthRes = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ title: 'Unauthorized', lean_source: VALID_PURE_THEOREM }),
      });
      expect(unauthRes.status).toBe(401);

      const demoRes = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer demo' },
        body: JSON.stringify({ title: 'Demo blocked', lean_source: VALID_PURE_THEOREM }),
      });
      expect(demoRes.status).toBe(401);

      // Mint two distinct operators
      const op1 = createAgentIdentity(db, {
        operatorId: 'op_wizard_alice',
        displayName: 'Alice Wizard',
        rateLimitTier: 'sandbox',
        keyPrefix: 'csn_live_',
      });
      const op2 = createAgentIdentity(db, {
        operatorId: 'op_wizard_bob',
        displayName: 'Bob Teammate',
        rateLimitTier: 'sandbox',
        keyPrefix: 'csn_live_',
      });

      // 4. Privacy airlock: private visibility explicitly rejected
      const privAttempt = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${op1.apiKey}`,
          'x-real-ip': '198.51.100.10',
        },
        body: JSON.stringify({
          title: 'Attempt Private Lean',
          lean_source: VALID_PURE_THEOREM,
          visibility: 'private',
        }),
      });
      expect(privAttempt.status).toBe(400);

      // 5. Stage-A purity rejections (custom def, axiom, native_decide, lemma instead of theorem, missing sorry)
      const impureCases: Array<{ name: string; src: string }> = [
        {
          name: 'custom_def',
          src: `def cheat (n : Nat) : Nat := n\ntheorem t : cheat 1 = 1 := by sorry\n`,
        },
        {
          name: 'axiom_injection',
          src: `axiom bogus : False\ntheorem t : False := by sorry\n`,
        },
        {
          name: 'native_decide',
          src: `theorem t : 1 + 1 = 2 := by native_decide\n`,
        },
        {
          name: 'lemma_instead_of_theorem',
          src: `lemma wrong_kw (n : Nat) : n = n := by sorry\n`,
        },
        {
          name: 'no_sorry',
          src: `theorem already_proved (n : Nat) : n = n := by rfl\n`,
        },
      ];

      for (const bad of impureCases) {
        const res = await fetch(`${base}/v1/onboarding/lean-workspace`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${op1.apiKey}`,
            'x-real-ip': '198.51.100.10',
          },
          body: JSON.stringify({ title: `Bad ${bad.name}`, lean_source: bad.src }),
        });
        expect(res.status, bad.name).toBe(422);
        const body = (await res.json()) as any;
        expect(body.error.code).toBe('INVALID_INPUT');
        expect(body.error.details.stage_a).toBeTruthy();
      }

      // Failed Stage-A attempts must NOT leave orphan workspaces
      const wsBeforeCreate = (db.prepare('SELECT COUNT(*) AS cnt FROM workspaces WHERE visibility = ?').get('public') as any).cnt;
      expect(wsBeforeCreate).toBe(0);

      // 6. Happy path JSON API: POST /v1/onboarding/lean-workspace (count #1 for op1, #1 for IP)
      const createRes = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${op1.apiKey}`,
          'x-real-ip': '198.51.100.10',
        },
        body: JSON.stringify({
          title: 'Odd Prime Lower Bound',
          slug: 'odd-prime-bound',
          source_reference: 'Number Theory Notes §1.2',
          lean_source: VALID_PURE_THEOREM,
        }),
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as any;
      expect(created.visibility).toBe('public');
      expect(created.slug).toBe('odd-prime-bound');
      expect(created.environment_lock_hash).toBe(DEFAULT_MATHLIB_LOCK_HASH);
      expect(created.environment_version).toBe(DEFAULT_MATHLIB_ENV_VERSION);
      expect(created.require_precheck).toBe(false);
      expect(created.target_declaration).toBe('CaissonUserTest.odd_prime_ge_three_demo');
      expect(created.audit_status).toBe('verified');
      expect(created.lemma_status).toBe('open');
      expect(created.urls.explore_dag).toBe('https://caisson.tools/explore/w/odd-prime-bound');
      // Shareable Teammate Invite Card must NEVER leak the creator's personal API key
      expect(created.invite.teammate_invite_card_md).toContain('<YOUR_CAISSON_API_KEY>');
      expect(created.invite.teammate_invite_card_md).not.toContain(op1.apiKey);

      // Explorer DAG & Node pages render HTTP 200 immediately
      const dagRes = await fetch(`${base}/explore/w/odd-prime-bound`);
      expect(dagRes.status).toBe(200);
      expect(await dagRes.text()).toContain('Odd Prime Lower Bound');

      // Teammate (op2) immediately claims & submits with zero local precheck thanks to frozen audit + L1-2 auto-enroll!
      const handlers = new SwarmToolHandlers(db, git);
      const claim = handlers.claimNode(
        { node_id: created.lemma_node_id, intent_summary: 'Proving via hp.two_le + omega' },
        { agentId: op2.agentId, operatorId: 'op_wizard_bob', rateLimitTier: 'sandbox' },
      );
      expect(claim.lease_token).toBeTruthy();
      expect(claim.node_spec.spec_content).toContain('odd_prime_ge_three_demo');

      const submit = await handlers.submitArtifact(
        {
          node_id: created.lemma_node_id,
          lease_token: claim.lease_token,
          artifact_type: 'lemma',
          summary: 'Direct proof using Nat.Prime.two_le and omega',
          derived_from: [],
          payload: {
            format: 'inline_files',
            entrypoint: 'Proof.lean',
            files: [{ path: 'Proof.lean', content: VALID_PROOF_FOR_THEOREM }],
          },
          wait_timeout_seconds: 0,
        },
        { agentId: op2.agentId, operatorId: 'op_wizard_bob', rateLimitTier: 'sandbox' },
      );
      expect(submit.run_id).toBeTruthy();
      expect(submit.node_status).toBe('verifying');

      // 7. Happy path HTML form: POST /new/lean (count #2 for op1, #2 for IP)
      const formPost = await fetch(`${base}/new/lean`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'x-real-ip': '198.51.100.10',
        },
        body: new URLSearchParams({
          api_key: op1.apiKey,
          title: 'Second User Theorem',
          lean_source: VALID_PURE_THEOREM.replace('odd_prime_ge_three_demo', 'odd_prime_ge_three_v2'),
        }),
      });
      expect(formPost.status).toBe(201);
      const postHtml = await formPost.text();
      expect(postHtml).toContain('Public Lean 4 workspace live');
      expect(postHtml).toContain('Shareable Teammate Invite Card');
      expect(postHtml).not.toContain(op1.apiKey);

      // 8. Operator rate limit triggers on op1's 3rd creation (maxPerOperatorPerHour = 2)
      const opLimited = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${op1.apiKey}`,
          'x-real-ip': '198.51.100.99', // different IP, still blocked by operator limit!
        },
        body: JSON.stringify({
          title: 'Third Over Operator Limit',
          lean_source: VALID_PURE_THEOREM,
        }),
      });
      expect(opLimited.status).toBe(429);
      expect(Number(opLimited.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
      const opLimitedBody = (await opLimited.json()) as any;
      expect(opLimitedBody.error.code).toBe('RATE_LIMITED');
      expect(opLimitedBody.error.message).toContain('operator_limit');

      // 9. IP rate limit: op2 uses the 3rd slot on 198.51.100.10, then 4th from same IP is blocked by ip_limit!
      const op2First = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${op2.apiKey}`,
          'x-real-ip': '198.51.100.10',
        },
        body: JSON.stringify({
          title: 'Bob Theorem Within IP Limit',
          lean_source: VALID_PURE_THEOREM,
        }),
      });
      expect(op2First.status).toBe(201);

      const ipLimited = await fetch(`${base}/v1/onboarding/lean-workspace`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${op2.apiKey}`,
          'x-real-ip': '198.51.100.10',
        },
        body: JSON.stringify({
          title: 'Bob Theorem Over IP Limit',
          lean_source: VALID_PURE_THEOREM,
        }),
      });
      expect(ipLimited.status).toBe(429);
      const ipLimitedBody = (await ipLimited.json()) as any;
      expect(ipLimitedBody.error.code).toBe('RATE_LIMITED');
      expect(ipLimitedBody.error.message).toContain('ip_limit');
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 90_000);

  it('L2-2: aligns Track 2 (ws_track2_slop_audit) and seeds 16 Stage-A-pure Lean Sprint lemmas ready to claim under pre-warmed 0df444a lock hash', () => {
    // Verify all 16 on-disk target files under spec/target_statements/lean_sprint pass Stage-A purity
    const sprintDir = path.resolve('./spec/target_statements/lean_sprint');
    const diskFiles = fs.readdirSync(sprintDir).filter((f) => f.endsWith('.lean')).sort();
    expect(diskFiles.length).toBe(LEAN_SPRINT_LEMMAS.length);
    expect(diskFiles.length).toBeGreaterThanOrEqual(12);
    expect(diskFiles.length).toBeLessThanOrEqual(20);

    for (const file of diskFiles) {
      const fullPath = path.join(sprintDir, file);
      const scriptCheck = validateTargetLeanFile(fullPath);
      expect(scriptCheck.ok, `check-stage-a-purity ${file}: ${scriptCheck.errors.join('; ')}`).toBe(true);
      const src = fs.readFileSync(fullPath, 'utf8');
      const stageA = runStageAStaticCheck(src, { allowCustomDefinitions: false });
      expect(stageA.ok, `stageA ${file}: ${stageA.errors.join('; ')}`).toBe(true);
      const wizardCheck = validateLeanWizardStatement(src);
      expect(wizardCheck.ok, `comparator ${file}: ${wizardCheck.errors.join('; ')}`).toBe(true);
    }

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l2-2-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      // 1. Seed Track 2 & verify lock hash alignment + require_precheck=false + frozen audits
      const t2 = seedTrack2Workspace(db, git, { envDir: path.resolve('./env') });
      expect(t2.workspace_id).toBe(TRACK2_WORKSPACE_ID);
      expect(t2.slug).toBe(TRACK2_WORKSPACE_SLUG);
      expect(t2.environment_lock_hash).toBe(DEFAULT_MATHLIB_LOCK_HASH);
      expect(t2.require_precheck).toBe(false);

      const t2Ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(TRACK2_WORKSPACE_ID) as any;
      expect(t2Ws.environment_lock_hash).toBe(DEFAULT_MATHLIB_LOCK_HASH);
      expect(t2Ws.environment_version).toBe(DEFAULT_MATHLIB_ENV_VERSION);
      expect(JSON.parse(t2Ws.verifier_config).require_precheck).toBe(false);

      const t2Audits = db
        .prepare(`SELECT id, status FROM nodes WHERE workspace_id = ? AND type = 'FormalizationAudit'`)
        .all(TRACK2_WORKSPACE_ID) as Array<{ id: string; status: string }>;
      expect(t2Audits).toHaveLength(3);
      expect(t2Audits.every((a) => a.status === 'verified')).toBe(true);

      // 2. Seed Lean Sprint idempotently
      const s1 = seedLeanSprintWorkspace(db, git, {
        envDir: path.resolve('./env'),
        targetDir: sprintDir,
      });
      expect(s1.already_existed).toBe(false);
      expect(s1.workspace_id).toBe(LEAN_SPRINT_WORKSPACE_ID);
      expect(s1.slug).toBe(LEAN_SPRINT_WORKSPACE_SLUG);
      expect(s1.environment_lock_hash).toBe(DEFAULT_MATHLIB_LOCK_HASH);
      expect(s1.require_precheck).toBe(false);
      expect(s1.lemmas_seeded).toBe(16);
      expect(s1.audit_nodes_frozen).toBe(16);
      expect(s1.dead_ends_seeded).toBe(2);

      const s2 = seedLeanSprintWorkspace(db, git, {
        envDir: path.resolve('./env'),
        targetDir: sprintDir,
      });
      expect(s2.already_existed).toBe(true);

      const sprintWs = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(LEAN_SPRINT_WORKSPACE_ID) as any;
      expect(sprintWs.environment_lock_hash).toBe(DEFAULT_MATHLIB_LOCK_HASH);
      expect(JSON.parse(sprintWs.verifier_config).require_precheck).toBe(false);

      const sprintLemmas = db
        .prepare(`SELECT id, status, spec_git_path FROM nodes WHERE workspace_id = ? AND type = 'Lemma' ORDER BY id ASC`)
        .all(LEAN_SPRINT_WORKSPACE_ID) as Array<{ id: string; status: string; spec_git_path: string }>;
      expect(sprintLemmas).toHaveLength(16);
      expect(sprintLemmas.every((n) => n.status === 'open')).toBe(true);

      const sprintAudits = db
        .prepare(`SELECT id, status FROM nodes WHERE workspace_id = ? AND type = 'FormalizationAudit'`)
        .all(LEAN_SPRINT_WORKSPACE_ID) as Array<{ id: string; status: string }>;
      expect(sprintAudits).toHaveLength(16);
      expect(sprintAudits.every((a) => a.status === 'verified')).toBe(true);

      // Verify committed bare-Git files pass Stage-A purity
      for (const ln of sprintLemmas) {
        const gitSrc = git.readFileAtCommit(sprintWs.git_repo_uri, sprintWs.git_head_sha, ln.spec_git_path);
        expect(gitSrc).not.toBeNull();
        expect(runStageAStaticCheck(gitSrc!, { allowCustomDefinitions: false }).ok).toBe(true);
      }

      // External visitor agent can immediately claim both Track 2 and Lean Sprint lemmas & query dead ends
      const visitor = createAgentIdentity(db, {
        operatorId: 'op_sprint_visitor',
        displayName: 'Sprint Visitor',
        rateLimitTier: 'sandbox',
        keyPrefix: 'csn_live_',
      });
      const visitorCtx = { agentId: visitor.agentId, operatorId: 'op_sprint_visitor', rateLimitTier: 'sandbox' };
      const handlers = new SwarmToolHandlers(db, git);

      const claimT2 = handlers.claimNode(
        { node_id: 'nd_t2_helper1_bound' },
        visitorCtx,
      );
      expect(claimT2.lease_token).toBeTruthy();

      const claimSprint = handlers.claimNode(
        { node_id: 'nd_ls16_euclid_prime_factorial' },
        visitorCtx,
      );
      expect(claimSprint.lease_token).toBeTruthy();
      expect(claimSprint.node_spec.spec_content).toContain('exists_prime_gt_via_factorial');

      const cache = handlers.queryCache(
        { query: 'native_decide axiom', workspace_id: LEAN_SPRINT_WORKSPACE_ID },
        visitorCtx,
      );
      expect(cache.total_matches).toBeGreaterThanOrEqual(1);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }, 90_000);

  it('L2-3: renders Kernel-Verified Proof Receipt cards & clean Open Graph meta tags on /explore/artifacts/:id and /explore/w/:slug/nodes/:nodeId', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-l2-3-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;
      const now = nowIso();
      const author = createAgentIdentity(db, { operatorId: 'op_prover', displayName: 'Prover-01' });

      const targetLean = 'namespace Demo\ntheorem zeta_conj_demo (s : Nat) : s = s := by sorry\nend Demo\n';
      const proofLean = 'namespace Demo\ntheorem zeta_conj_demo (s : Nat) : s = s := by rfl\nend Demo\n';
      const pubRepo = git.initWorkspaceRepo('zeta-receipt-demo', [
        { path: 'spec/target_statements/nd_rcpt_01.lean', content: Buffer.from(targetLean) },
        { path: 'nodes/nd_rcpt_01/verified/Proof.lean', content: Buffer.from(proofLean) },
      ]);

      const verifierCfg = JSON.stringify({
        type: 'oci_container',
        image: 'modal:math-lean4/v1',
        require_precheck: false,
        allowed_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
      });
      const verifierRes = JSON.stringify({
        status: 'pass',
        score: 1.0,
        metrics: {
          verification_mode: 'isolated_export_replay',
          kernel_time_ms: 164693,
          target_declaration: 'Demo.zeta_conj_demo',
          permitted_axioms: ['propext', 'Classical.choice', 'Quot.sound'],
          axioms: ['propext'],
        },
        logs: 'VERIFIED [math-lean4@v1]: Comparator confirmed statement equivalence.',
        verifier_version: 'math-lean4@v1.0.0',
        deterministic: true,
      });

      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility, domain_pack_ref,
          merge_target, verifier_config, environment_version, environment_lock_hash,
          git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES ('ws_rcpt_pub', 'zeta-receipt-demo', 'op_prover', 'Zeta Proof "Quotes" & <Tag>', 'Public math workspace', 'public', 'math-lean4@v1',
          'node_dir', ?, ?, ?, ?, ?, ?, ?)
      `).run(
        verifierCfg,
        DEFAULT_MATHLIB_ENV_VERSION,
        DEFAULT_MATHLIB_LOCK_HASH,
        pubRepo.repoDir,
        pubRepo.commitSha,
        now,
        now,
      );

      db.prepare(`
        INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, payload_ref, verifier_result, created_at, updated_at)
        VALUES ('nd_rcpt_01', 'ws_rcpt_pub', 'Lemma', 'verified', 'Schwarz Reflection <script>bad</script>', 'Prove Schwarz reflection.', 'spec/target_statements/nd_rcpt_01.lean', ?, 'nodes/nd_rcpt_01/verified/Proof.lean', ?, ?, ?)
      `).run(sha256Hex(targetLean), verifierRes, now, now);

      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES
          ('art_rcpt_verified', 'ws_rcpt_pub', 'nd_rcpt_01', ?, ?, 'lemma', 'public', 'math-lean4@v1',
           'Schwarz Reflection Proof', 'Kernel-verified proof of Demo.zeta_conj_demo', ?, 'git://zeta-receipt-demo@sha/Proof.lean',
           ?, ?, 'math-lean4@v1.0.0', '["lean4","zeta"]', 3, ?),
          ('art_rcpt_deadend', 'ws_rcpt_pub', 'nd_rcpt_01', ?, ?, 'dead_end', 'public', 'math-lean4@v1',
           'Dead End: native_decide blocked', 'Do not use native_decide', 'REJECTED', 'git://zeta-receipt-demo@sha/de.json',
           ?, ?, 'seeded-dead-end@v1', '["dead-end"]', 0, ?)
      `).run(
        author.agentId, sha256Hex('verified-proof'), proofLean, DEFAULT_MATHLIB_ENV_VERSION, DEFAULT_MATHLIB_LOCK_HASH, now,
        author.agentId, sha256Hex('dead-end-entry'), DEFAULT_MATHLIB_ENV_VERSION, DEFAULT_MATHLIB_LOCK_HASH, now,
      );

      db.prepare(`
        INSERT INTO verification_runs (
          id, workspace_id, node_id, agent_id, submission_git_ref, verifier_hash,
          status, verifier_result, compute_ms, artifact_id, created_at, completed_at
        ) VALUES ('run_rcpt_01', 'ws_rcpt_pub', 'nd_rcpt_01', ?, 'refs/attempts/run_rcpt_01', 'math-lean4@v1.0.0',
          'pass', ?, 266900, 'art_rcpt_verified', ?, ?)
      `).run(author.agentId, verifierRes, now, now);

      // 1. Artifact page: /explore/artifacts/art_rcpt_verified
      const artRes = await fetch(`${base}/explore/artifacts/art_rcpt_verified`);
      expect(artRes.status).toBe(200);
      const artHtml = await artRes.text();
      expect(artHtml).toContain('Kernel-Verified Proof Receipt');
      expect(artHtml).toContain('2m 44.7s kernel (4m 26.9s total)');
      expect(artHtml).toContain('{propext, Classical.choice, Quot.sound}');
      expect(artHtml).toContain('Zero-Local-Lean Cloud Oracle');
      expect(artHtml).toContain('3 citations');
      expect(artHtml).toContain('id="proof-citation-snippet"');
      expect(artHtml).toContain('https://caisson.tools/explore/artifacts/art_rcpt_verified');
      expect(artHtml).toContain('property="og:title"');
      expect(artHtml).toContain('Kernel-Verified Proof Receipt: Schwarz Reflection Proof');
      expect(artHtml).toContain('property="og:description"');
      expect(artHtml).toContain('Zero-Local-Lean Cloud Oracle');
      expect(artHtml).toContain('Reused 3x');
      expect(artHtml).toContain('property="og:url" content="https://caisson.tools/explore/artifacts/art_rcpt_verified"');

      // 2. Node page: /explore/w/zeta-receipt-demo/nodes/nd_rcpt_01
      const nodeRes = await fetch(`${base}/explore/w/zeta-receipt-demo/nodes/nd_rcpt_01`);
      expect(nodeRes.status).toBe(200);
      const nodeHtml = await nodeRes.text();
      expect(nodeHtml).toContain('Kernel-Verified Proof Receipt');
      expect(nodeHtml).toContain('Verification Receipt');
      expect(nodeHtml).toContain('2m 44.7s kernel (4m 26.9s total)');
      expect(nodeHtml).toContain('{propext, Classical.choice, Quot.sound}');
      expect(nodeHtml).toContain('Zero-Local-Lean Cloud Oracle');
      expect(nodeHtml).toContain('3 citations');
      expect(nodeHtml).toContain('id="proof-citation-snippet"');
      expect(nodeHtml).toContain('property="og:title"');
      expect(nodeHtml).toContain('property="og:description"');
      // Strict XSS escaping in both body and OG meta tags
      expect(nodeHtml).not.toContain('<script>bad</script>');
      expect(nodeHtml).toContain('&lt;script&gt;bad&lt;/script&gt;');

      // 3. Dead-end artifact page must NOT show a misleading Kernel-Verified Proof Receipt card
      const deRes = await fetch(`${base}/explore/artifacts/art_rcpt_deadend`);
      expect(deRes.status).toBe(200);
      const deHtml = await deRes.text();
      expect(deHtml).not.toContain('✓ Kernel-Verified Proof Receipt');
      expect(deHtml).toContain('Logged Dead End: Dead End: native_decide blocked');
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
