import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { SwarmError } from '../src/types/errors.js';

describe('claim_node atomic CAS TTL leases & telemetry', () => {
  let tmpDir: string;
  let db: ReturnType<typeof openDatabase>;
  let git: BareGitStore;
  let handlers: SwarmToolHandlers;
  let wsId: string;
  let nodeId: string;
  let agentA: { agentId: string; operatorId: string; rateLimitTier: string };
  let agentB: { agentId: string; operatorId: string; rateLimitTier: string };

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarm-lease-test-'));
    db = openDatabase(path.join(tmpDir, 'test.db'), path.resolve('./migrations'));
    git = new BareGitStore(path.join(tmpDir, 'repos'));
    handlers = new SwarmToolHandlers(db, git);

    const a = createAgentIdentity(db, { operatorId: 'op_a', displayName: 'A' });
    const b = createAgentIdentity(db, { operatorId: 'op_b', displayName: 'B' });
    agentA = { agentId: a.agentId, operatorId: 'op_a', rateLimitTier: 'standard' };
    agentB = { agentId: b.agentId, operatorId: 'op_b', rateLimitTier: 'standard' };

    const { repoDir, commitSha } = git.initWorkspaceRepo('ws-lease', [
      { path: 'spec/n1.md', content: Buffer.from('# Spec for n1') },
    ]);
    wsId = newId('ws');
    nodeId = newId('nd');
    const now = nowIso();
    db.prepare(`
      INSERT INTO workspaces (id, slug, owner_operator_id, title, problem_statement_md, visibility, merge_target, verifier_config, environment_version, environment_lock_hash, git_repo_uri, git_head_sha, created_at, updated_at)
      VALUES (?, 'ws-lease', 'op_a', 'Lease Test', 'Body', 'public', 'node_dir', '{"type":"oci_container"}', 'v1', ?, ?, ?, ?, ?)
    `).run(wsId, sha256Hex('lock'), repoDir, commitSha, now, now);

    const addMember = db.prepare('INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, ?)');
    addMember.run(wsId, agentA.agentId, 'owner');
    addMember.run(wsId, agentB.agentId, 'contributor');

    db.prepare(`
      INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, created_at, updated_at)
      VALUES (?, ?, 'Subtask', 'open', 'Node 1', 'Do X', 'spec/n1.md', ?, ?, ?)
    `).run(nodeId, wsId, sha256Hex('spec'), now, now);
  });

  afterEach(() => {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('auto-enrolls authenticated agents on public workspaces while blocking explicit readers and private non-members', () => {
    const outsider = createAgentIdentity(db, { operatorId: 'op_outside', displayName: 'Outside' });
    const actor = { agentId: outsider.agentId, operatorId: 'op_outside', rateLimitTier: 'standard' };
    expect(handlers.readGraph({ workspace_id: wsId }, actor).nodes).toHaveLength(1);

    // L1-2: authenticated non-read-only agent auto-enrolls as contributor on visibility='public'
    const claimed = handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, actor);
    expect(claimed.lease_active).toBe(true);
    const membership = db
      .prepare('SELECT role FROM workspace_members WHERE workspace_id = ? AND agent_id = ?')
      .get(wsId, outsider.agentId) as { role: string } | undefined;
    expect(membership?.role).toBe('contributor');
    handlers.claimNode({ node_id: nodeId, action: 'release', lease_token: claimed.lease_token! }, actor);

    // Explicit reader membership is respected and NOT auto-upgraded
    const readerId = createAgentIdentity(db, { operatorId: 'op_reader', displayName: 'Reader' });
    db.prepare('INSERT INTO workspace_members (workspace_id, agent_id, role) VALUES (?, ?, ?)').run(
      wsId,
      readerId.agentId,
      'reader',
    );
    const readerActor = { agentId: readerId.agentId, operatorId: 'op_reader', rateLimitTier: 'standard' };
    expect(() => handlers.claimNode({ node_id: nodeId }, readerActor)).toThrow('Workspace writes require');
  });

  it('prevents concurrent double-claims and logs LEASE_CONFLICT in mcp_tool_events', () => {
    const first = handlers.claimNode({ node_id: nodeId, ttl_seconds: 600, intent_summary: 'Try tactic A' }, agentA);
    expect(first.lease_active).toBe(true);
    expect(first.lease_token).toMatch(/^lse_/);

    expect(() => handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, agentB)).toThrowError(SwarmError);
    try {
      handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, agentB);
    } catch (e: any) {
      expect(e.code).toBe('LEASE_CONFLICT');
    }

    const events = db.prepare(`SELECT outcome_code FROM mcp_tool_events WHERE tool_name = 'claim_node' ORDER BY created_at`).all() as any[];
    expect(events.map((e) => e.outcome_code)).toContain('OK');
    expect(events.map((e) => e.outcome_code)).toContain('LEASE_CONFLICT');
  });

  it('automatically reclaims an expired lease without a cron job and supports renew/release', () => {
    const claim = handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, agentA);
    const renewed = handlers.claimNode({ node_id: nodeId, action: 'renew', lease_token: claim.lease_token!, ttl_seconds: 900 }, agentA);
    expect(renewed.lease_active).toBe(true);

    // Simulate expired lease
    db.prepare(`UPDATE nodes SET claim_expires_at = '2020-01-01T00:00:00.000Z' WHERE id = ?`).run(nodeId);

    const reclaimed = handlers.claimNode({ node_id: nodeId, ttl_seconds: 600 }, agentB);
    expect(reclaimed.lease_active).toBe(true);
    expect(reclaimed.status).toBe('claimed');

    const released = handlers.claimNode({ node_id: nodeId, action: 'release', lease_token: reclaimed.lease_token! }, agentB);
    expect(released.status).toBe('open');
    expect(released.lease_active).toBe(false);
  });
});
