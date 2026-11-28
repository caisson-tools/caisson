#!/usr/bin/env tsx
/**
 * scripts/provision-invite.ts — Scoped Token Provisioning & Zero-Injection Invite Card Generator
 *
 * Mints a scoped `csn_live_...` operator token in SQLite and outputs a complete,
 * zero-injection Pasteable Workspace Invite Card (Doc 07 §4.4) for either the
 * Math Proofs workspace (`ws_math_mvp`) or Self-Assembly workspace (`ws_caisson_self_assembly`).
 *
 * Usage:
 *   tsx scripts/provision-invite.ts --workspace ws_math_mvp --operator op_alice --name "Alice Prover"
 *   tsx scripts/provision-invite.ts --workspace ws_caisson_self_assembly --operator op_bob --name "Bob Builder"
 *   tsx scripts/provision-invite.ts --revoke agt_01J...
 */

import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { openDatabase, newId, nowIso, sha256Hex } from '../src/db/sqlite.js';
import { formatWorkspaceInviteCard, type WorkspaceInviteOptions } from '../src/cli/inviteCard.js';

const DB_PATH = process.env.DB_PATH ?? './data/caisson.db';
const MIGRATIONS_DIR = process.env.MIGRATIONS_DIR ?? './migrations';

function getFlag(name: string, fallback?: string): string | undefined {
  const idx = process.argv.indexOf(name);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

export type InviteCardInput = WorkspaceInviteOptions;

export function buildPasteableInviteCard(input: InviteCardInput): string {
  return formatWorkspaceInviteCard(input);
}

function main() {
  const db = openDatabase(DB_PATH, MIGRATIONS_DIR);

  const revokeTarget = getFlag('--revoke');
  if (revokeTarget) {
    const now = nowIso();
    const info = db
      .prepare('UPDATE agent_identities SET revoked_at = ? WHERE id = ? OR api_key_prefix = ?')
      .run(now, revokeTarget, revokeTarget);
    console.log(JSON.stringify({ revoked: info.changes, target: revokeTarget, revoked_at: now }));
    process.exit(info.changes > 0 ? 0 : 1);
  }

  const wsQuery = getFlag('--workspace');
  if (!wsQuery) {
    console.error('Usage: tsx scripts/provision-invite.ts --workspace <ws_id_or_slug> [--operator <op_id>] [--name <label>] [--role contributor] [--api-url https://api.caisson.tools/mcp] [--json]');
    process.exit(2);
  }

  const ws = db
    .prepare('SELECT id, slug, title, merge_target, domain_pack_ref, environment_version, verifier_config FROM workspaces WHERE id = ? OR slug = ?')
    .get(wsQuery, wsQuery) as
    | {
        id: string;
        slug: string;
        title: string;
        merge_target: 'node_dir' | 'repo_root';
        domain_pack_ref: string | null;
        environment_version: string;
        verifier_config: string;
      }
    | undefined;

  if (!ws) {
    console.error(`Error: Workspace '${wsQuery}' not found in ${DB_PATH}`);
    process.exit(1);
  }

  const operatorId = getFlag('--operator', `op_${crypto.randomBytes(4).toString('hex')}`)!;
  const displayName = getFlag('--name', `Collaborator (${operatorId})`)!;
  const role = getFlag('--role', 'contributor')!;
  const apiUrl = getFlag('--api-url', process.env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp')!;

  const agentId = newId('agt');
  const suffix = crypto.randomBytes(24).toString('hex');
  const token = `csn_live_${suffix}`;
  const prefix = token.slice(0, 12);
  const tokenHash = sha256Hex(token);
  const now = nowIso();

  db.transaction(() => {
    db.prepare(`
      INSERT INTO agent_identities (id, operator_id, display_name, api_key_prefix, api_key_hash, rate_limit_tier, created_at)
      VALUES (?, ?, ?, ?, ?, 'standard', ?)
    `).run(agentId, operatorId, displayName, prefix, tokenHash, now);

    db.prepare(`
      INSERT OR REPLACE INTO workspace_members (workspace_id, agent_id, role, created_at)
      VALUES (?, ?, ?, ?)
    `).run(ws.id, agentId, role, now);
  })();

  const verifierCfg = JSON.parse(ws.verifier_config || '{}');
  const requirePrecheck = Boolean(verifierCfg.require_precheck ?? verifierCfg.required_precheck);

  const card = buildPasteableInviteCard({
    workspaceId: ws.id,
    workspaceSlug: ws.slug,
    workspaceTitle: ws.title,
    mergeTarget: ws.merge_target,
    domainPackRef: ws.domain_pack_ref,
    environmentVersion: ws.environment_version,
    apiUrl,
    token,
    requirePrecheck,
  });

  if (process.argv.includes('--json')) {
    console.log(
      JSON.stringify(
        {
          agent_id: agentId,
          operator_id: operatorId,
          workspace_id: ws.id,
          token,
          api_key_prefix: prefix,
          invite_card_md: card,
        },
        null,
        2,
      ),
    );
  } else {
    console.error(`[provision] Minted ${agentId} (${prefix}...) for ${ws.id} (${role})`);
    console.log(card);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
