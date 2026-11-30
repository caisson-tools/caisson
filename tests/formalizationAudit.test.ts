// tests/formalizationAudit.test.ts
// Covers E2-2: Automated FormalizationAudit Pipeline (Stages A–D),
// 18-point audit_receipt.json validation, strict blind prompting, and Stage D cryptographic freeze.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { addMember, addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import {
  buildAuditReceiptFromStages,
  buildBlindAuditPrompt,
  freezeFormalizationAudit,
  runFormalizationAuditPipeline,
  runStageAFileCheck,
  runStageAStaticCheck,
  runStageBBlindAudit,
  validateAuditReceiptForFreeze,
  type BlindAuditorProvider,
} from '../src/audit/index.js';
import { openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';

const CLEAN_LEAN_TARGET = `import Mathlib.Analysis.SpecialFunctions.Pow.Complex

namespace DemoAudit

/-- Author comment: should NEVER leak into Stage B blind prompt! -/
theorem demo_cpow_inv (x s : ℂ) : 1 / x ^ s = x ^ (-s) := by
  -- inline comment about upstream paper citation
  sorry

end DemoAudit
`;

const CUSTOM_DEF_TARGET = `import Mathlib.Data.Nat.Basic

namespace DemoCustom

def myPred (n : ℕ) : Prop := n > 0

theorem my_pred_succ (n : ℕ) : myPred (n + 1) := by
  sorry

end DemoCustom
`;

function makeTwoProviders(verdicts: ['faithful' | 'disputed' | 'defective', 'faithful' | 'disputed' | 'defective']): BlindAuditorProvider[] {
  return [
    {
      agentId: 'agt_auditor_claude',
      modelFamily: 'claude',
      evaluate: async (prompt) => ({
        verdict: verdicts[0],
        back_translation: `For all x, s in C, 1 / x^s = x^(-s) (${prompt.node_id})`,
        notes: verdicts[0] === 'faithful' ? 'Verified total-function conventions at x = 0.' : 'Found vacuity or domain defect.',
        defects_found: verdicts[0] === 'defective' ? ['Hypothesis vacuous at boundary'] : [],
      }),
    },
    {
      agentId: 'agt_auditor_gpt',
      modelFamily: 'gpt',
      evaluate: async (prompt) => ({
        verdict: verdicts[1],
        back_translation: `Unconditional complex power reciprocal identity (${prompt.node_id})`,
        notes: verdicts[1] === 'faithful' ? 'Checked 0^0=1 and 1/0=0 edge cases.' : 'Disputed domain boundary.',
        defects_found: verdicts[1] === 'defective' ? ['Truncated subtraction underflow'] : [],
      }),
    },
  ];
}

describe('E2-2: Stage A Automated Spec Preflight', () => {
  it('passes clean pure-Mathlib target and extracts declaration, SHA-256, and domain traps', () => {
    const res = runStageAStaticCheck(CLEAN_LEAN_TARGET, { allowCustomDefinitions: false });
    expect(res.ok).toBe(true);
    expect(res.target_declaration).toBe('DemoAudit.demo_cpow_inv');
    expect(res.custom_definitions_count).toBe(0);
    expect(res.sorry_count).toBe(1);
    expect(res.sorry_locations).toEqual(['target_theorem_body_only']);
    expect(res.requires_human_signoff).toBe(false);
    expect(res.detected_traps.some((t) => t.startsWith('total_function_junk_values'))).toBe(true);
  });

  it('rejects disallowed tokens, sorry inside a custom definition, and multiple sorries', () => {
    const withAxiom = CLEAN_LEAN_TARGET.replace('namespace DemoAudit', 'axiom cheat : False\nnamespace DemoAudit');
    const r1 = runStageAStaticCheck(withAxiom);
    expect(r1.ok).toBe(false);
    expect(r1.disallowed_tokens_found).toContain('axiom');

    const withSorryInDef = `
namespace Bad
def badDef (n : ℕ) : ℕ := sorry
theorem badThm : True := by
  sorry
end Bad
`;
    const r2 = runStageAStaticCheck(withSorryInDef, { allowCustomDefinitions: true });
    expect(r2.ok).toBe(false);
    expect(r2.errors.some((e) => e.includes('Expected exactly 1 target sorry'))).toBe(true);
    expect(r2.errors.some((e) => e.includes('before target theorem'))).toBe(true);

    const customStrict = runStageAStaticCheck(CUSTOM_DEF_TARGET, { allowCustomDefinitions: false });
    expect(customStrict.ok).toBe(false);
    expect(customStrict.custom_definitions).toEqual(['myPred']);

    const customAllowed = runStageAStaticCheck(CUSTOM_DEF_TARGET, { allowCustomDefinitions: true });
    expect(customAllowed.ok).toBe(true);
    expect(customAllowed.requires_human_signoff).toBe(true);
  });

  it('supports injectable Lean elaboration and computes target_olean_sha256', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-stage-a-test-'));
    try {
      const envDir = path.join(tmp, 'env');
      fs.mkdirSync(envDir, { recursive: true });
      fs.writeFileSync(path.join(envDir, 'lean-toolchain'), 'leanprover/lean4:v4.33.1\n');
      const targetFile = path.join(tmp, 'nd_demo.lean');
      const witnessFile = path.join(tmp, 'nd_demo_witness.lean');
      fs.writeFileSync(targetFile, CLEAN_LEAN_TARGET);
      fs.writeFileSync(witnessFile, 'theorem w : True := trivial\n');

      const fakeOleanBytes = Buffer.from('FAKE_OLEAN_BINARY_PAYLOAD');
      const res = runStageAFileCheck(targetFile, {
        envDir,
        witnessPath: witnessFile,
        runLean: true,
        execCommand: (_cmd, args) => {
          if (args.includes('--version')) {
            return { status: 0, stdout: 'Lean (version 4.33.1, commit abc)\n', stderr: '' };
          }
          const outIdx = args.indexOf('-o');
          if (outIdx >= 0 && args[outIdx + 1]) {
            fs.writeFileSync(args[outIdx + 1], fakeOleanBytes);
          }
          return { status: 0, stdout: '', stderr: '' };
        },
      });

      expect(res.ok).toBe(true);
      expect(res.lean_elaboration?.ok).toBe(true);
      expect(res.target_olean_sha256).toBe(sha256Hex(fakeOleanBytes));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('E2-2: Stage B Blind Prompting & 18-Point Receipt Schema Validation', () => {
  it('strips all comments from Stage B blind prompts and enforces >= 2 distinct model families', async () => {
    const prompt = buildBlindAuditPrompt({
      nodeId: 'nd_demo01',
      targetLeanSource: CLEAN_LEAN_TARGET,
      environmentVersion: 'lean4:v4.33.1',
    });

    expect(prompt.stripped_lean_code).not.toContain('Author comment');
    expect(prompt.stripped_lean_code).not.toContain('upstream paper citation');
    expect(prompt.stripped_lean_code).toContain('theorem demo_cpow_inv');

    // Duplicate model family must NOT pass Stage B
    const singleFamilyProviders: BlindAuditorProvider[] = [
      { agentId: 'agt_c1', modelFamily: 'claude', evaluate: async () => ({ verdict: 'faithful', notes: 'ok' }) },
      { agentId: 'agt_c2', modelFamily: 'Claude', evaluate: async () => ({ verdict: 'faithful', notes: 'ok' }) },
    ];
    const dupRes = await runStageBBlindAudit({
      promptInput: { nodeId: 'nd_demo01', targetLeanSource: CLEAN_LEAN_TARGET, environmentVersion: 'lean4:v4.33.1' },
      providers: singleFamilyProviders,
    });
    expect(dupRes.status).toBe('disputed');
    expect(dupRes.errors.some((e) => e.includes('>= 2 distinct model families'))).toBe(true);

    // Dual distinct model families passing unanimously
    const dualRes = await runStageBBlindAudit({
      promptInput: { nodeId: 'nd_demo01', targetLeanSource: CLEAN_LEAN_TARGET, environmentVersion: 'lean4:v4.33.1' },
      providers: makeTwoProviders(['faithful', 'faithful']),
    });
    expect(dualRes.status).toBe('pass');
    expect(dualRes.distinct_model_families).toEqual(['claude', 'gpt']);
  });

  it('validates all 10 Track 1 Math MVP draft audit receipts against the 18-point schema', () => {
    const draftDir = path.resolve('./spec/audit_drafts');
    const files = fs.readdirSync(draftDir).filter((f) => f.endsWith('.audit_receipt.json')).sort();
    expect(files.length).toBe(10);

    for (const file of files) {
      const receipt = JSON.parse(fs.readFileSync(path.join(draftDir, file), 'utf8'));
      const check = validateAuditReceiptForFreeze(receipt, {
        require18PointDetail: true,
        allowPendingItem18: true,
      });
      // Pure-Mathlib helper lemmas with human_signoff.required = false validate cleanly;
      // receipts with human_signoff.required = true fail until operator_id & signed_at are filled.
      if (receipt.human_signoff.required) {
        expect(check.ok).toBe(false);
        expect(check.requiresHumanSignoff).toBe(true);
        const signed = {
          ...receipt,
          human_signoff: { ...receipt.human_signoff, operator_id: 'op_matt', signed_at: '2026-11-28T00:00:00Z' },
        };
        const signedCheck = validateAuditReceiptForFreeze(signed, {
          require18PointDetail: true,
          allowPendingItem18: true,
        });
        expect(signedCheck.ok, `${file}: ${signedCheck.errors.join('; ')}`).toBe(true);
      } else {
        expect(check.ok, `${file}: ${check.errors.join('; ')}`).toBe(true);
      }
    }
  });
});

describe('E2-2: End-to-End FormalizationAudit Pipeline (Stages A–D) & Target Freeze', () => {
  it('runs Stages A–D, holds Conjecture/custom-def nodes for Stage C human sign-off, and unblocks submit_artifact on freeze', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-audit-pipe-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    try {
      const lockHash = sha256Hex('leanprover/lean4:v4.33.1\n{}');
      const { workspace } = createWorkspace(db, git, {
        slug: 'audit-demo',
        owner_operator_id: 'op_owner',
        title: 'Audit Pipeline Demo',
        problem_statement_md: '# Demo',
        visibility: 'public',
        domain_pack_ref: 'math-lean4@v1',
        merge_target: 'node_dir',
        verifier_config: { type: 'oci_container', require_precheck: false },
        environment_version: 'lean4:v4.33.1',
        environment_lock_hash: lockHash,
      });

      const contributor = addMember(db, {
        workspace_id: workspace.workspace_id,
        operator_id: 'op_contrib',
        role: 'contributor',
      });

      // 1. Pure-Mathlib Lemma with paired FormalizationAudit
      const lemmaNode = addNode(db, git, {
        workspace_id: workspace.workspace_id,
        node_id: 'nd_lemma_pure_01',
        type: 'Lemma',
        title: 'Pure Mathlib Reciprocal Power',
        spec_summary: '1 / x^s = x^(-s)',
        spec_content: CLEAN_LEAN_TARGET,
        create_audit_pair: true,
        audit_node_id: 'nd_audit_pure_01',
      });

      // Before audit freeze, submit_artifact on the Lemma MUST be blocked
      const handlers = new SwarmToolHandlers(db, git);
      await expect(
        handlers.submitArtifact(
          {
            node_id: lemmaNode.node_id,
            payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem demo_cpow_inv : True := trivial\n' }] },
            derived_from: [],
            wait_timeout_seconds: 0,
          },
          { agentId: contributor.agent_id, operatorId: 'op_contrib', rateLimitTier: 'standard' },
        ),
      ).rejects.toThrow(/FormalizationAudit/);

      // Run full pipeline on pure-Mathlib Lemma -> auto-freezes via Stage A+B agreement
      const pureRes = await runFormalizationAuditPipeline({
        db,
        git,
        workspaceIdOrSlug: workspace.workspace_id,
        auditNodeId: 'nd_audit_pure_01',
        providers: makeTwoProviders(['faithful', 'faithful']),
        targetOleanSha256: sha256Hex('olean-pure-01'),
        autoFreeze: true,
      });
      expect(pureRes.final_audit_status).toBe('verified');
      expect(pureRes.frozen).not.toBeNull();
      expect(pureRes.frozen!.receipt.checklist_18_point_detail?.['18_immutable_audit_receipt']).toBe('pass');

      // Audit receipt must be committed in bare Git at nodes/nd_audit_pure_01/verified/audit_receipt.json
      const head = git.getHeadSha(workspace.git_repo_uri);
      const committedReceipt = git.readFileAtCommit(
        workspace.git_repo_uri,
        head,
        'nodes/nd_audit_pure_01/verified/audit_receipt.json',
      );
      expect(committedReceipt).not.toBeNull();
      expect(JSON.parse(committedReceipt!).status).toBe('verified');

      // After Stage D freeze, submit_artifact on the Lemma is now UNBLOCKED and enqueues cleanly!
      const submitted = await handlers.submitArtifact(
        {
          node_id: lemmaNode.node_id,
          payload: { format: 'inline_files', files: [{ path: 'Proof.lean', content: 'theorem demo_cpow_inv : True := trivial\n' }] },
          derived_from: [],
          wait_timeout_seconds: 0,
        },
        { agentId: contributor.agent_id, operatorId: 'op_contrib', rateLimitTier: 'standard' },
      );
      expect(submitted.node_status).toBe('verifying');

      // 2. Custom-definition node MUST hold for mandatory Stage C human sign-off
      addNode(db, git, {
        workspace_id: workspace.workspace_id,
        node_id: 'nd_custom_def_02',
        type: 'Conjecture',
        title: 'Custom Def Conjecture',
        spec_summary: 'Custom def conjecture',
        spec_content: CUSTOM_DEF_TARGET,
        create_audit_pair: true,
        audit_node_id: 'nd_audit_custom_02',
      });

      const heldRes = await runFormalizationAuditPipeline({
        db,
        git,
        workspaceIdOrSlug: workspace.workspace_id,
        auditNodeId: 'nd_audit_custom_02',
        providers: makeTwoProviders(['faithful', 'faithful']),
        sanityExampleDecls: ['DemoCustom.pos_ex', 'DemoCustom.neg_ex'],
        autoFreeze: true,
      });
      expect(heldRes.final_audit_status).toBe('pending_human_stage_c');
      expect(heldRes.frozen).toBeNull();

      // Now sign off Stage C with a human operator -> Stage D freezes!
      const frozenCustom = freezeFormalizationAudit({
        db,
        git,
        workspaceIdOrSlug: workspace.workspace_id,
        auditNodeId: 'nd_audit_custom_02',
        receipt: heldRes.receipt!,
        operatorId: 'op_human_auditor',
        scopeCaveats: ['Scoped to positive integers'],
      });
      expect(frozenCustom.receipt.human_signoff.operator_id).toBe('op_human_auditor');
      expect(frozenCustom.receipt.human_signoff.scope_caveats).toEqual(['Scoped to positive integers']);

      // 3. Stage B defect detection marks FormalizationAudit as 'disputed' and records defects_caught
      addNode(db, git, {
        workspace_id: workspace.workspace_id,
        node_id: 'nd_defective_03',
        type: 'Lemma',
        title: 'Defective Lemma',
        spec_summary: 'Has subtle domain defect',
        spec_content: CLEAN_LEAN_TARGET,
        create_audit_pair: true,
        audit_node_id: 'nd_audit_defective_03',
      });

      const defectRes = await runFormalizationAuditPipeline({
        db,
        git,
        workspaceIdOrSlug: workspace.workspace_id,
        auditNodeId: 'nd_audit_defective_03',
        providers: makeTwoProviders(['defective', 'faithful']),
        autoFreeze: true,
      });
      expect(defectRes.final_audit_status).toBe('failed');
      const auditRow = db.prepare('SELECT status, verifier_result FROM nodes WHERE id = ?').get('nd_audit_defective_03') as any;
      expect(auditRow.status).toBe('disputed');
      expect(JSON.parse(auditRow.verifier_result).metrics.defects_caught).toBeGreaterThanOrEqual(1);

      // Verify helper buildAuditReceiptFromStages enforces sanity examples when custom defs exist
      const badCustomReceipt = buildAuditReceiptFromStages({
        nodeId: 'nd_custom_def_02',
        auditNodeId: 'nd_audit_custom_02',
        targetFile: 'spec/target_statements/nd_custom_def_02.lean',
        sourceReference: 'test',
        environmentLockHash: lockHash,
        stageA: heldRes.stage_a,
        stageB: heldRes.stage_b!,
        targetNodeType: 'Conjecture',
        nonVacuityWitnessDecl: 'DemoCustom.non_vacuous',
        sanityExampleDecls: [], // missing!
        humanSignoff: { required: true, operator_id: 'op_human', signed_at: '2026-11-28T00:00:00Z' },
      });
      const badCheck = validateAuditReceiptForFreeze(badCustomReceipt, { customDefinitionsCount: 1 });
      expect(badCheck.ok).toBe(false);
      expect(badCheck.errors.some((e) => e.includes('sanity_example_decls'))).toBe(true);
    } finally {
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
