// tests/workspaceAdminCli.test.ts
// Covers E2-1: Workspace & DAG Management CLI, Admin Service, and HTTP Admin API
// (`workspace create`, `node add`, `edge add`, `member add`, `audit approve`, `metrics`).

import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  addEdge,
  addMember,
  addNode,
  approveAudit,
  createWorkspace,
  listMembers,
  listWorkspaces,
} from '../src/admin/workspaceAdmin.js';
import { runCli } from '../src/cli/caissonCli.js';
import { openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';

const SAMPLE_TARGET_LEAN = `import Mathlib.Analysis.SpecialFunctions.Pow.Complex

namespace PartnerTrack

theorem partner_lemma (x s : ℂ) : 1 / x ^ s = x ^ (-s) := by
  sorry

end PartnerTrack
`;

function makeValidReceipt(nodeId: string, auditNodeId: string, targetFile: string, targetSrc: string, lockHash: string) {
  return {
    audit_version: 'formalization-audit@v1' as const,
    status: 'pending_human_stage_c' as const,
    node_id: nodeId,
    audit_node_id: auditNodeId,
    target_declaration: 'PartnerTrack.partner_lemma',
    target_file: targetFile,
    target_sha256: sha256Hex(targetSrc),
    target_olean_sha256: sha256Hex('fake-olean'),
    source_reference: 'Partner Blueprint #1',
    environment_lock_hash: lockHash,
    checklist_results: {
      A_mechanical_integrity: 'pass',
      B_junk_values_and_domains: 'pass',
      C_hypotheses_and_non_vacuity: 'pass',
      D_definitions_and_sanity_examples: 'pass_pure_mathlib',
      E_blind_back_translation: 'pass',
    },
    non_vacuity_witness_decl: 'PartnerTrack.Audit.non_vacuous',
    sanity_example_decls: [],
    blind_auditors: [
      { agent_id: 'agt_cl', model_family: 'claude', verdict: 'faithful' as const, notes: 'Verified.' },
      { agent_id: 'agt_gp', model_family: 'gpt', verdict: 'faithful' as const, notes: 'Verified.' },
    ],
    human_signoff: {
      required: true,
      operator_id: null,
      signed_at: null,
      scope_caveats: [],
    },
  };
}

describe('E2-1: Workspace & DAG Management Admin Service + HTTP Admin API', () => {
  it('creates workspaces, builds acyclic DAGs, provisions members, and freezes audits via service layer', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-admin-svc-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const created = createWorkspace(db, git, {
        slug: 'partner-ws-1',
        owner_operator_id: 'op_partner_a',
        title: 'Partner Math Workspace',
        problem_statement_md: '# Partner Math Problem',
        visibility: 'public',
        domain_pack_ref: 'math-lean4@v1',
        merge_target: 'node_dir',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'lean4:v4.33.1',
        provision_owner_agent: { display_name: 'Partner A Owner', rate_limit_tier: 'trusted', model_metadata: {} },
      });

      expect(created.workspace.slug).toBe('partner-ws-1');
      expect(created.owner_agent?.api_key).toMatch(/^csn_[a-f0-9]{48}$/);

      // Duplicate slug rejected cleanly
      expect(() =>
        createWorkspace(db, git, {
          slug: 'partner-ws-1',
          owner_operator_id: 'op_partner_a',
          title: 'Duplicate',
          problem_statement_md: '# Dup',
          environment_version: 'lean4:v4.33.1',
        }),
      ).toThrow(/already exists/);

      // Add root Lemma + paired FormalizationAudit
      const n1 = addNode(db, git, {
        workspace_id: created.workspace.slug,
        node_id: 'nd_p01_base',
        type: 'Lemma',
        title: 'Base Lemma',
        spec_summary: 'Base power lemma',
        spec_content: SAMPLE_TARGET_LEAN,
        create_audit_pair: true,
        audit_node_id: 'nd_p01_audit',
      });
      expect(n1.audit_node_id).toBe('nd_p01_audit');

      // Add child node depending on n1
      const n2 = addNode(db, git, {
        workspace_id: created.workspace.workspace_id,
        node_id: 'nd_p02_child',
        type: 'Lemma',
        title: 'Child Lemma',
        spec_summary: 'Depends on Base Lemma',
        spec_content: SAMPLE_TARGET_LEAN,
        parents: [{ parent_node_id: 'nd_p01_base', edge_type: 'depends_on' }],
      });
      expect(n2.parents.length).toBe(1);

      // Cycle detection blocks n2 -> n1 edge
      expect(() =>
        addEdge(db, {
          workspace_id: created.workspace.workspace_id,
          parent_node_id: 'nd_p02_child',
          child_node_id: 'nd_p01_base',
          edge_type: 'depends_on',
        }),
      ).toThrow(/cycle/i);

      // Provision auditor and contributor members
      const auditor = addMember(db, {
        workspace_id: created.workspace.workspace_id,
        operator_id: 'op_auditor_1',
        display_name: 'Dr. Auditor',
        role: 'auditor',
      });
      const contributor = addMember(db, {
        workspace_id: created.workspace.workspace_id,
        operator_id: 'op_contrib_1',
        display_name: 'Contrib Bot',
        role: 'contributor',
      });
      expect(auditor.invite_card_md).toContain(created.workspace.workspace_id);
      expect(listMembers(db, created.workspace.slug).members.length).toBe(3);

      // Contributor CANNOT approve audit
      const receipt = makeValidReceipt(
        'nd_p01_base',
        'nd_p01_audit',
        n1.spec_git_path,
        SAMPLE_TARGET_LEAN,
        created.workspace.environment_lock_hash,
      );
      expect(() =>
        approveAudit(db, git, {
          workspace_id: created.workspace.workspace_id,
          audit_node_id: 'nd_p01_audit',
          actor_agent_id: contributor.agent_id,
          receipt,
        }),
      ).toThrow(/requires workspace role/);

      // Auditor CAN approve & freeze audit
      const frozen = approveAudit(db, git, {
        workspace_id: created.workspace.workspace_id,
        audit_node_id: 'nd_p01_audit',
        actor_agent_id: auditor.agent_id,
        receipt,
      });
      expect(frozen.receipt.status).toBe('verified');
      expect(frozen.receipt.human_signoff.operator_id).toBe('op_auditor_1');

      const wsSummary = listWorkspaces(db);
      expect(wsSummary.length).toBe(1);
      expect(wsSummary[0].counts.verified_nodes).toBe(1);
      expect(wsSummary[0].counts.total_nodes).toBe(3);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('exposes /v1/admin/* HTTP API with strict RBAC (super-admin, owner, auditor, contributor)', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-admin-http-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const adminToken = 'csn_admin_secret_test_token_12345';
    const app = createHttpApp({ db, git, adminToken });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      // Unauthenticated request rejected with 401
      const unauth = await fetch(`${base}/v1/admin/workspaces`);
      expect(unauth.status).toBe(401);

      // Super-admin creates workspace + owner agent
      const createRes = await fetch(`${base}/v1/admin/workspaces`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          slug: 'http-partner-ws',
          owner_operator_id: 'op_http_owner',
          title: 'HTTP Partner Workspace',
          problem_statement_md: '# HTTP Self-Service',
          domain_pack_ref: 'math-lean4@v1',
          environment_version: 'lean4:v4.33.1',
          provision_owner_agent: { display_name: 'HTTP Owner', rate_limit_tier: 'trusted', model_metadata: {} },
        }),
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as any;
      const ownerKey = created.owner_agent.api_key as string;
      const wsId = created.workspace.workspace_id as string;

      // Owner adds a node with paired FormalizationAudit
      const nodeRes = await fetch(`${base}/v1/admin/workspaces/${wsId}/nodes`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${ownerKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          node_id: 'nd_http_01',
          type: 'Lemma',
          title: 'HTTP Lemma 1',
          spec_summary: 'Reciprocal power',
          spec_content: SAMPLE_TARGET_LEAN,
          create_audit_pair: true,
          audit_node_id: 'nd_http_audit_01',
        }),
      });
      expect(nodeRes.status).toBe(201);
      const nodeBody = (await nodeRes.json()) as any;

      // Owner adds a contributor member
      const memRes = await fetch(`${base}/v1/admin/workspaces/${wsId}/members`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${ownerKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ operator_id: 'op_http_contrib', display_name: 'Contrib', role: 'contributor' }),
      });
      expect(memRes.status).toBe(201);
      const contrib = (await memRes.json()) as any;

      // Contributor CANNOT add nodes or approve audits (401)
      const forbiddenNode = await fetch(`${base}/v1/admin/workspaces/${wsId}/nodes`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${contrib.api_key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: 'Unauthorized Node', spec_summary: 'No' }),
      });
      expect(forbiddenNode.status).toBe(401);

      // Owner CAN approve audit
      const receipt = makeValidReceipt(
        'nd_http_01',
        'nd_http_audit_01',
        nodeBody.spec_git_path,
        SAMPLE_TARGET_LEAN,
        created.workspace.environment_lock_hash,
      );
      const approveRes = await fetch(`${base}/v1/admin/workspaces/${wsId}/audits/nd_http_audit_01/approve`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${ownerKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ receipt }),
      });
      expect(approveRes.status).toBe(200);
      const approveBody = (await approveRes.json()) as any;
      expect(approveBody.receipt.status).toBe('verified');

      // Partner (authenticated contributor) can spin up their own 2nd workspace!
      const secondWsRes = await fetch(`${base}/v1/admin/workspaces`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${contrib.api_key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          slug: 'partner-second-ws',
          title: 'Partner 2nd Workspace',
          problem_statement_md: '# Organic 2nd Workspace',
          environment_version: 'lean4:v4.33.1',
        }),
      });
      expect(secondWsRes.status).toBe(201);
      const secondWs = (await secondWsRes.json()) as any;
      expect(secondWs.workspace.owner_operator_id).toBe('op_http_contrib');

      // Super-admin fetches global metrics; owner fetches workspace metrics; contributor blocked from metrics
      const globalMetricsRes = await fetch(`${base}/v1/admin/metrics`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      expect(globalMetricsRes.status).toBe(200);
      const globalMetrics = (await globalMetricsRes.json()) as any;
      expect(globalMetrics.exit_gates.length).toBe(5);

      const wsMetricsRes = await fetch(`${base}/v1/admin/workspaces/${wsId}/metrics`, {
        headers: { Authorization: `Bearer ${ownerKey}` },
      });
      expect(wsMetricsRes.status).toBe(200);

      const forbiddenMetrics = await fetch(`${base}/v1/admin/workspaces/${wsId}/metrics`, {
        headers: { Authorization: `Bearer ${contrib.api_key}` },
      });
      expect(forbiddenMetrics.status).toBe(401);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('executes full CLI workflow: workspace create -> node add -> member add -> audit check/approve -> metrics', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-cli-e2-'));
    const dbPath = path.join(tmp, 'cli.db');
    const gitRoot = path.join(tmp, 'repos');
    const specFile = path.join(tmp, 'target.lean');
    const receiptFile = path.join(tmp, 'receipt.json');
    fs.writeFileSync(specFile, SAMPLE_TARGET_LEAN);

    const run = (args: string[]) => {
      const out: string[] = [];
      const err: string[] = [];
      const code = runCli([...args, '--db', dbPath, '--git-root', gitRoot], {
        stdout: (m) => out.push(m),
        stderr: (m) => err.push(m),
      });
      return { code, stdout: out.join('\n'), stderr: err.join('\n') };
    };

    try {
      const wsRes = run([
        'workspace',
        'create',
        '--slug',
        'cli-ws',
        '--title',
        'CLI Workspace',
        '--owner',
        'op_cli_owner',
        '--domain-pack',
        'math-lean4@v1',
        '--env',
        'lean4:v4.33.1',
      ]);
      expect(wsRes.code, wsRes.stderr).toBe(0);
      const wsJson = JSON.parse(wsRes.stdout);
      expect(wsJson.workspace.slug).toBe('cli-ws');

      const nodeRes = run([
        'node',
        'add',
        '--workspace',
        'cli-ws',
        '--id',
        'nd_cli_01',
        '--type',
        'Lemma',
        '--title',
        'CLI Lemma 1',
        '--spec-file',
        specFile,
        '--with-audit-pair',
        '--audit-node-id',
        'nd_cli_audit_01',
      ]);
      expect(nodeRes.code, nodeRes.stderr).toBe(0);
      const nodeJson = JSON.parse(nodeRes.stdout);
      expect(nodeJson.audit_node_id).toBe('nd_cli_audit_01');

      const memRes = run([
        'member',
        'add',
        '--workspace',
        'cli-ws',
        '--operator',
        'op_cli_peer',
        '--role',
        'contributor',
        '--card',
      ]);
      expect(memRes.code, memRes.stderr).toBe(0);
      expect(memRes.stdout).toContain('CLI Workspace');

      const checkRes = run(['audit', 'check', '--target', specFile]);
      expect(checkRes.code, checkRes.stderr).toBe(0);
      expect(JSON.parse(checkRes.stdout).ok).toBe(true);

      fs.writeFileSync(
        receiptFile,
        JSON.stringify(
          makeValidReceipt(
            'nd_cli_01',
            'nd_cli_audit_01',
            nodeJson.spec_git_path,
            SAMPLE_TARGET_LEAN,
            wsJson.workspace.environment_lock_hash,
          ),
        ),
      );
      const approveRes = run([
        'audit',
        'approve',
        '--workspace',
        'cli-ws',
        '--audit-node',
        'nd_cli_audit_01',
        '--operator',
        'op_cli_auditor',
        '--receipt',
        receiptFile,
      ]);
      expect(approveRes.code, approveRes.stderr).toBe(0);
      expect(JSON.parse(approveRes.stdout).receipt.status).toBe('verified');

      const metricsRes = run(['metrics', '--workspace', 'cli-ws', '--json']);
      expect(metricsRes.code, metricsRes.stderr).toBe(0);
      const metricsJson = JSON.parse(metricsRes.stdout);
      expect(metricsJson.exit_gates.length).toBe(5);
      expect(metricsJson.catalog.formalization_audits_total).toBe(1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
