// src/admin/adminRoutes.ts
// HTTP Admin API for Workspace & DAG Management (E2-1) and Pilot Metrics (E2-3).

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import express from 'express';
import { ZodError } from 'zod';
import { authenticateBearerHeader, type AgentContext } from '../auth/agentAuth.js';
import { assertCanCreatePrivateWorkspace } from '../billing/subscriptions.js';
import { sha256Hex } from '../db/sqlite.js';
import type { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import {
  addEdge,
  addMember,
  addNode,
  approveAudit,
  assertWorkspaceRole,
  createWorkspace,
  listMembers,
  listWorkspaces,
  resolveWorkspaceRow,
} from './workspaceAdmin.js';

export interface AdminRouterOptions {
  db: Database.Database;
  git: BareGitStore;
  adminToken?: string;
  computeMetrics?: (workspaceId?: string) => unknown;
}

type AdminActor =
  | { kind: 'super_admin' }
  | { kind: 'agent'; agent: AgentContext };

function isAdminTokenMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(sha256Hex(provided), 'hex');
  const b = Buffer.from(sha256Hex(expected), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function authenticateAdminOrAgent(
  db: Database.Database,
  authHeader: string | undefined,
  adminToken: string | undefined,
): AdminActor {
  if (!authHeader?.startsWith('Bearer ')) {
    throw new SwarmError('UNAUTHORIZED', 'Missing Bearer token');
  }
  const raw = authHeader.slice(7).trim();
  if (adminToken && isAdminTokenMatch(raw, adminToken)) {
    return { kind: 'super_admin' };
  }
  const agent = authenticateBearerHeader(db, authHeader);
  return { kind: 'agent', agent };
}

function sendError(res: express.Response, err: unknown): void {
  if (err instanceof SwarmError) {
    const status =
      err.code === 'UNAUTHORIZED'
        ? 401
        : err.code === 'NOT_FOUND'
          ? 404
          : err.code === 'LEASE_CONFLICT' || err.code === 'STALE_BASE'
            ? 409
            : 400;
    res.status(status).json(err.toEnvelope());
    return;
  }
  if (err instanceof ZodError) {
    res.status(400).json(
      new SwarmError(
        'INVALID_INPUT',
        err.issues.map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; '),
      ).toEnvelope(),
    );
    return;
  }
  res.status(400).json(
    new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
  );
}

export function createAdminRouter(opts: AdminRouterOptions): express.Router {
  const router = express.Router();
  const { db, git, adminToken } = opts;

  // List workspaces (super-admin sees all; scoped agent sees workspaces they belong to)
  router.get('/v1/admin/workspaces', (req, res) => {
    try {
      const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
      const workspaces =
        actor.kind === 'super_admin'
          ? listWorkspaces(db)
          : listWorkspaces(db, { agentId: actor.agent.agentId });
      res.status(200).json({ workspaces });
    } catch (err) {
      sendError(res, err);
    }
  });

  // Create a new workspace (super-admin OR any authenticated operator spinning up a partner workspace)
  // Private airlocked workspaces require an active Pro Starter ($29/mo) or Pro Team ($99/mo) subscription (E4-4).
  router.post('/v1/admin/workspaces', (req, res) => {
    try {
      const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
      const body = req.body ?? {};
      if (actor.kind === 'agent' && body.visibility === 'private') {
        assertCanCreatePrivateWorkspace(db, actor.agent.operatorId);
      }
      const input =
        actor.kind === 'agent'
          ? {
              ...body,
              owner_operator_id: actor.agent.operatorId,
              owner_agent_id: body.owner_agent_id ?? actor.agent.agentId,
            }
          : body;
      const created = createWorkspace(db, git, input);
      res.status(201).json(created);
    } catch (err) {
      sendError(res, err);
    }
  });

  // Add a node to a workspace (requires super-admin or workspace owner)
  router.post('/v1/admin/workspaces/:workspaceId/nodes', (req, res) => {
    try {
      const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
      const ws = resolveWorkspaceRow(db, req.params.workspaceId);
      if (actor.kind === 'agent') {
        assertWorkspaceRole(db, ws.id, actor.agent.agentId, ['owner']);
      }
      const created = addNode(db, git, { ...(req.body ?? {}), workspace_id: ws.id });
      res.status(201).json(created);
    } catch (err) {
      sendError(res, err);
    }
  });

  // Add a DAG edge (requires super-admin or workspace owner)
  router.post('/v1/admin/workspaces/:workspaceId/edges', (req, res) => {
    try {
      const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
      const ws = resolveWorkspaceRow(db, req.params.workspaceId);
      if (actor.kind === 'agent') {
        assertWorkspaceRole(db, ws.id, actor.agent.agentId, ['owner']);
      }
      const created = addEdge(db, { ...(req.body ?? {}), workspace_id: ws.id });
      res.status(201).json(created);
    } catch (err) {
      sendError(res, err);
    }
  });

  // List workspace members (requires super-admin, owner, or auditor)
  router.get('/v1/admin/workspaces/:workspaceId/members', (req, res) => {
    try {
      const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
      const ws = resolveWorkspaceRow(db, req.params.workspaceId);
      if (actor.kind === 'agent') {
        assertWorkspaceRole(db, ws.id, actor.agent.agentId, ['owner', 'auditor']);
      }
      res.status(200).json(listMembers(db, ws.id));
    } catch (err) {
      sendError(res, err);
    }
  });

  // Add/provision a workspace member (requires super-admin or workspace owner)
  router.post('/v1/admin/workspaces/:workspaceId/members', (req, res) => {
    try {
      const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
      const ws = resolveWorkspaceRow(db, req.params.workspaceId);
      if (actor.kind === 'agent') {
        assertWorkspaceRole(db, ws.id, actor.agent.agentId, ['owner']);
      }
      const added = addMember(db, { ...(req.body ?? {}), workspace_id: ws.id });
      res.status(201).json(added);
    } catch (err) {
      sendError(res, err);
    }
  });

  // Approve & freeze a FormalizationAudit node (requires super-admin, owner, or auditor)
  router.post('/v1/admin/workspaces/:workspaceId/audits/:auditNodeId/approve', (req, res) => {
    try {
      const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
      const ws = resolveWorkspaceRow(db, req.params.workspaceId);
      if (actor.kind === 'agent') {
        assertWorkspaceRole(db, ws.id, actor.agent.agentId, ['owner', 'auditor']);
      }
      const result = approveAudit(db, git, {
        ...(req.body ?? {}),
        workspace_id: ws.id,
        audit_node_id: req.params.auditNodeId,
        actor_agent_id: actor.kind === 'agent' ? actor.agent.agentId : undefined,
      });
      res.status(200).json(result);
    } catch (err) {
      sendError(res, err);
    }
  });

  if (opts.computeMetrics) {
    // Global Pilot Exit-Gate & Leaderboard metrics (super-admin only)
    router.get('/v1/admin/metrics', (req, res) => {
      try {
        const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
        if (actor.kind !== 'super_admin') {
          throw new SwarmError('UNAUTHORIZED', 'Global pilot metrics require platform admin token');
        }
        res.status(200).json(opts.computeMetrics!());
      } catch (err) {
        sendError(res, err);
      }
    });

    // Workspace-scoped metrics (super-admin, owner, or auditor)
    router.get('/v1/admin/workspaces/:workspaceId/metrics', (req, res) => {
      try {
        const actor = authenticateAdminOrAgent(db, req.headers.authorization, adminToken);
        const ws = resolveWorkspaceRow(db, req.params.workspaceId);
        if (actor.kind === 'agent') {
          assertWorkspaceRole(db, ws.id, actor.agent.agentId, ['owner', 'auditor']);
        }
        res.status(200).json(opts.computeMetrics!(ws.id));
      } catch (err) {
        sendError(res, err);
      }
    });
  }

  return router;
}
