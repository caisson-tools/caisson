#!/usr/bin/env tsx
/**
 * scripts/run-formalization-audit.ts
 * Automated FormalizationAudit Pipeline Runner (Stages A–D, E2-2).
 *
 * Modes:
 *   1. Stage A static (and optional live Lean) check on a target .lean file or directory:
 *      tsx scripts/run-formalization-audit.ts --stage-a-only --target spec/target_statements/nd_math01_one_div_cpow.lean
 *
 *   2. Emit strictly blind Stage B back-translation prompts for an open audit node:
 *      tsx scripts/run-formalization-audit.ts --workspace ws_math_mvp --audit-node nd_audit01_one_div_cpow --emit-prompt
 *
 *   3. Run full Stages A -> B -> C -> D pipeline against SQLite + Bare Git using recorded blind receipts:
 *      tsx scripts/run-formalization-audit.ts --workspace ws_math_mvp --audit-node nd_audit01_one_div_cpow \
 *        --verdicts blind_verdicts.json --operator op_auditor_01 --freeze
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  buildBlindAuditPrompt,
  runFormalizationAuditPipeline,
  runStageAFileCheck,
  type BlindAuditorVerdict,
} from '../src/audit/index.js';
import { openDatabase } from '../src/db/sqlite.js';
import { BareGitStore } from '../src/storage/gitStore.js';

function flag(argv: string[], name: string): string | undefined {
  const idx = argv.indexOf(name);
  return idx >= 0 ? argv[idx + 1] : undefined;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const jsonMode = argv.includes('--json');

  // Mode 1: Standalone Stage A preflight check on local Lean target(s)
  if (argv.includes('--stage-a-only')) {
    const targetArg = flag(argv, '--target') ?? 'spec/target_statements';
    const targetPath = path.resolve(targetArg);
    const runLean = argv.includes('--run-lean');
    const allowCustom = argv.includes('--allow-custom-defs');
    const envDir = flag(argv, '--env-dir');

    const files = fs.statSync(targetPath).isDirectory()
      ? fs
          .readdirSync(targetPath)
          .filter((f) => f.endsWith('.lean'))
          .sort()
          .map((f) => path.join(targetPath, f))
      : [targetPath];

    const results = files.map((file) => ({
      file: path.relative(process.cwd(), file).replace(/\\/g, '/'),
      result: runStageAFileCheck(file, {
        allowCustomDefinitions: allowCustom,
        runLean,
        envDir,
      }),
    }));

    if (jsonMode) {
      console.log(JSON.stringify({ results }, null, 2));
    } else {
      for (const { file, result } of results) {
        console.log(
          `[${result.ok ? 'PASS' : 'FAIL'}] ${file} decl=${result.target_declaration ?? 'none'} custom_defs=${result.custom_definitions_count} sha256=${result.target_sha256.slice(0, 12)}...${result.ok ? '' : ' :: ' + result.errors.join('; ')}`,
        );
      }
    }
    const failed = results.filter((r) => !r.result.ok).length;
    process.exit(failed > 0 ? 1 : 0);
  }

  const workspace = flag(argv, '--workspace');
  const auditNodeId = flag(argv, '--audit-node');
  if (!workspace || !auditNodeId) {
    console.error(
      [
        'Usage:',
        '  tsx scripts/run-formalization-audit.ts --stage-a-only --target <file-or-dir> [--run-lean] [--allow-custom-defs] [--json]',
        '  tsx scripts/run-formalization-audit.ts --workspace <ws_id_or_slug> --audit-node <nd_audit...> --emit-prompt [--json]',
        '  tsx scripts/run-formalization-audit.ts --workspace <ws_id_or_slug> --audit-node <nd_audit...> --verdicts <file.json> [--operator <op_id>] [--freeze] [--olean-hash <sha256>] [--json]',
      ].join('\n'),
    );
    process.exit(2);
  }

  const dbPath = flag(argv, '--db') ?? process.env.DB_PATH ?? './data/caisson.db';
  const gitRoot = flag(argv, '--git-root') ?? process.env.GIT_ROOT ?? './data/repos';
  const migrationsDir = flag(argv, '--migrations') ?? process.env.MIGRATIONS_DIR ?? './migrations';

  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);

  try {
    const ws = db.prepare('SELECT * FROM workspaces WHERE id = ? OR slug = ?').get(workspace, workspace) as any;
    if (!ws) {
      console.error(`Workspace '${workspace}' not found.`);
      process.exit(1);
    }

    // Mode 2: Emit strictly blinded Stage B prompt for offline / multi-model review
    if (argv.includes('--emit-prompt')) {
      const edge = db
        .prepare(`SELECT child_node_id FROM node_edges WHERE workspace_id = ? AND parent_node_id = ? AND edge_type = 'audits'`)
        .get(ws.id, auditNodeId) as { child_node_id: string } | undefined;
      if (!edge) {
        console.error(`No target node linked via 'audits' edge from '${auditNodeId}'.`);
        process.exit(1);
      }
      const targetNode = db.prepare('SELECT * FROM nodes WHERE id = ?').get(edge.child_node_id) as any;
      const head = git.getHeadSha(ws.git_repo_uri);
      const src = git.readFileAtCommit(ws.git_repo_uri, head, targetNode.spec_git_path);
      if (src === null) {
        console.error(`Target file '${targetNode.spec_git_path}' not found in Git HEAD.`);
        process.exit(1);
      }
      const prompt = buildBlindAuditPrompt({
        nodeId: targetNode.id,
        targetLeanSource: src,
        environmentVersion: ws.environment_version,
      });
      if (jsonMode) {
        console.log(JSON.stringify(prompt, null, 2));
      } else {
        console.log(`=== SYSTEM PROMPT ===\n${prompt.system_prompt}\n\n=== USER PROMPT ===\n${prompt.user_prompt}`);
      }
      process.exit(0);
    }

    // Mode 3: Full pipeline run with recorded verdicts (or draft receipt blind_auditors)
    const verdictsPath = flag(argv, '--verdicts');
    let recordedVerdicts: BlindAuditorVerdict[] | undefined;
    let sourceRef: string | undefined;
    let witnessDecl: string | undefined;

    if (verdictsPath) {
      const parsed = JSON.parse(fs.readFileSync(path.resolve(verdictsPath), 'utf8'));
      if (Array.isArray(parsed)) {
        recordedVerdicts = parsed;
      } else if (Array.isArray(parsed?.blind_auditors)) {
        recordedVerdicts = parsed.blind_auditors;
        sourceRef = parsed.source_reference;
        witnessDecl = parsed.non_vacuity_witness_decl;
      }
    } else {
      const auditNode = db.prepare('SELECT * FROM nodes WHERE id = ? AND workspace_id = ?').get(auditNodeId, ws.id) as any;
      const head = git.getHeadSha(ws.git_repo_uri);
      const draftRaw = auditNode ? git.readFileAtCommit(ws.git_repo_uri, head, auditNode.spec_git_path) : null;
      if (draftRaw) {
        const draft = JSON.parse(draftRaw);
        recordedVerdicts = draft.blind_auditors;
        sourceRef = draft.source_reference;
        witnessDecl = draft.non_vacuity_witness_decl;
      }
    }

    const res = await runFormalizationAuditPipeline({
      db,
      git,
      workspaceIdOrSlug: ws.id,
      auditNodeId,
      sourceReference: flag(argv, '--source-ref') ?? sourceRef,
      nonVacuityWitnessDecl: flag(argv, '--witness-decl') ?? witnessDecl,
      recordedVerdicts,
      operatorId: flag(argv, '--operator'),
      targetOleanSha256: flag(argv, '--olean-hash') ?? null,
      autoFreeze: argv.includes('--freeze'),
      requireOleanHash: argv.includes('--require-olean-hash'),
      allowCustomDefinitions: !argv.includes('--disallow-custom-defs'),
    });

    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        `[audit-pipeline] ${res.audit_node_id} -> ${res.target_node_id}: status=${res.final_audit_status} stageA=${res.stage_a.ok ? 'pass' : 'fail'} stageB=${res.stage_b?.status ?? 'skipped'}${res.frozen ? ` frozen_sha=${res.frozen.spec_hash.slice(0, 12)}...` : ''}`,
      );
    }

    process.exit(res.final_audit_status === 'failed' || res.final_audit_status === 'disputed' ? 1 : 0);
  } finally {
    db.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`[audit-pipeline] Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
