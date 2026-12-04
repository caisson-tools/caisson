import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import express from 'express';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { createAdminRouter } from '../admin/adminRoutes.js';
import { computePilotReport } from '../analytics/metrics.js';
import {
  assertWorkspaceAccess,
  authenticateBearerHeader,
  authenticateBearerOrDemoHeader,
} from '../auth/agentAuth.js';
import {
  publicJwkFromPrivateKey,
  signAgentCard,
  type AgentCardSigningAlg,
} from '../auth/agentCardSigner.js';
import {
  createBillingAndEconomyRouter,
  createBountyAndUsdRouter,
  type PlanTier,
  type StripeBillingClient,
} from '../billing/index.js';
import { loadConfig } from '../config.js';
import { nowIso, openDatabase, sha256Hex } from '../db/sqlite.js';
import { resolveDependencyBundle } from '../memo/dependencyBundle.js';
import { defaultDomainPackRegistry, type DomainPackRegistry } from '../packs/index.js';
import { ContentAddressedBlobStore } from '../storage/blobStore.js';
import { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { VerifierResultSchema } from '../types/schemas.js';
import { createDiscoveryRouter } from '../web/discoveryRoutes.js';
import { createDocsRouter } from '../web/docsRoutes.js';
import { createExplorerRouter } from '../web/explorer/index.js';
import { createLandingRouter } from '../web/landing.js';
import {
  createLeanWizardRouter,
  type LeanWizardRateLimiter,
} from '../web/leanWizardRoutes.js';
import {
  createWorkspaceWizardRouter,
  type WorkspaceWizardRateLimiter,
} from '../web/workspaceWizardRoutes.js';
import { createWorkspaceManageRouter } from '../web/workspaceManageRoutes.js';
import { createProposalRouter } from '../web/proposalRoutes.js';
import { createPrivateViewerRouter } from '../web/privateViewerRoutes.js';
import { createCohortRouter } from '../web/cohortRoutes.js';
import {
  createOnboardingRouter,
  type OnboardingRateLimiter,
} from '../web/onboardingRoutes.js';
import { createMeRouter } from '../web/meRoutes.js';
import { createNetworkRouter } from '../web/networkRoutes.js';
import { createPricingRouter } from '../web/pricingRoutes.js';
import { createBountyWebRouter } from '../web/bountyWebRoutes.js';
import { createRepoBrowserRouter } from '../web/repoBrowser.js';
import { createSeoRouter } from '../web/seoRoutes.js';
import { finalizeVerificationRun } from '../worker/finalize.js';
import { prepareOciInputDir } from '../worker/prepareInput.js';
import { SwarmToolHandlers } from './handlers.js';
import { createScopedMcpServer } from './serverFactory.js';

export interface HttpAppDeps {
  db: Database.Database;
  git: BareGitStore;
  blobs?: ContentAddressedBlobStore;
  publicDir?: string;
  webBaseUrl?: string;
  apiUrl?: string;
  adminToken?: string;
  agentCardPrivateKeyPem?: string;
  agentCardKid?: string;
  agentCardAlg?: AgentCardSigningAlg;
  stripeClient?: StripeBillingClient;
  stripeWebhookSecret?: string;
  stripePriceMap?: Partial<Record<Exclude<PlanTier, 'free'>, string>>;
  packRegistry?: DomainPackRegistry;
  onboardingRateLimiter?: OnboardingRateLimiter;
  onboardingInviteCodes?: string[];
  leanWizardRateLimiter?: LeanWizardRateLimiter;
  workspaceWizardRateLimiter?: WorkspaceWizardRateLimiter;
  envDir?: string;
  allowInsecureOperatorWebhook?: boolean;
  githubFetchImpl?: typeof globalThis.fetch;
}

function verifyRunCallbackToken(run: any, token: string): boolean {
  if (!run?.callback_token_hash) return false;
  if (run.callback_expires_at && run.callback_expires_at < nowIso()) return false;
  const expected = Buffer.from(run.callback_token_hash, 'hex');
  const provided = Buffer.from(sha256Hex(token), 'hex');
  return expected.length === provided.length && crypto.timingSafeEqual(expected, provided);
}

export async function handleMcpWebRequest(
  db: Database.Database,
  handlers: SwarmToolHandlers,
  request: Request,
  parsedBody?: unknown,
  signal?: AbortSignal,
): Promise<Response> {
  try {
    const agent = authenticateBearerOrDemoHeader(db, request.headers.get('authorization') ?? undefined);
    const server = createScopedMcpServer(handlers, agent, { signal: signal ?? request.signal });
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    try {
      await server.connect(transport);
      return await transport.handleRequest(request, parsedBody !== undefined ? { parsedBody } : undefined);
    } finally {
      await Promise.allSettled([transport.close(), server.close()]);
    }
  } catch (err) {
    const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication failed');
    return new Response(JSON.stringify(swErr.toEnvelope()), {
      status: swErr.code === 'UNAUTHORIZED' ? 401 : 400,
      headers: { 'content-type': 'application/json' },
    });
  }
}

export function createHttpApp(deps: HttpAppDeps): express.Express {
  const { db, git, blobs } = deps;
  const packRegistry = deps.packRegistry ?? defaultDomainPackRegistry;
  const handlers = new SwarmToolHandlers(db, git, blobs, packRegistry);
  const publicDir = path.resolve(deps.publicDir ?? process.env.PUBLIC_DIR ?? './public');
  const webBaseUrl = deps.webBaseUrl ?? process.env.CAISSON_WEB_BASE_URL ?? 'https://caisson.tools';

  const app = express();
  app.use(
    express.json({
      limit: '4mb',
      verify: (req, _res, buf) => {
        (req as any).rawBody = buf;
      },
    }),
  );
  app.use(express.urlencoded({ extended: false }));

  app.get('/healthz', (_req, res) => {
    res.json({ ok: true, service: 'caisson', version: '0.6.0' });
  });

  // Public Domain Pack SDK Discovery API (E5-3)
  app.get('/v1/packs', (_req, res) => {
    const packs = packRegistry.listManifests();
    res.status(200).json({ sdk_version: '1.0', count: packs.length, packs });
  });

  app.get('/v1/packs/:packId', (req, res) => {
    const pack = packRegistry.get(req.params.packId);
    if (!pack) {
      res.status(404).json(new SwarmError('NOT_FOUND', `Domain Pack '${req.params.packId}' not found`).toEnvelope());
      return;
    }
    res.status(200).json({
      manifest: pack.manifest,
      workspace_template: pack.buildWorkspaceTemplate(),
    });
  });

  // Streamable HTTP MCP Endpoint (scoped per authenticated agent)
  app.post('/mcp', async (req, res) => {
    const abortCtrl = new AbortController();
    const onClose = () => {
      if (!res.writableEnded) abortCtrl.abort();
    };
    res.on('close', onClose);
    try {
      if (process.env.MCP_JSON_RESPONSES !== '0') {
        const headers = new Headers();
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
        }
        const request = new Request(new URL(req.originalUrl, 'http://localhost'), {
          method: req.method,
          headers,
        });
        const response = await handleMcpWebRequest(db, handlers, request, req.body, abortCtrl.signal);
        const bytes = Buffer.from(await response.arrayBuffer());
        response.headers.forEach((value, key) => {
          const lower = key.toLowerCase();
          if (lower === 'transfer-encoding' || lower === 'content-length' || lower === 'connection') {
            return;
          }
          res.setHeader(key, value);
        });
        res.status(response.status).setHeader('Content-Length', bytes.length);
        res.end(bytes);
      } else {
        const agent = authenticateBearerOrDemoHeader(db, req.headers.authorization);
        const server = createScopedMcpServer(handlers, agent, { signal: abortCtrl.signal });
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        res.on('close', () => {
          transport.close();
          server.close();
        });
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
      }
    } catch (err) {
      const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication failed');
      res.status(swErr.code === 'UNAUTHORIZED' ? 401 : 400).json(swErr.toEnvelope());
    } finally {
      res.off('close', onClose);
    }
  });

  // Authenticated Lightweight Verification Run Polling Endpoint (Epic 8 / L3-3 + Epic 11 / H3-1 `?wait=0..30` long-poll)
  app.get('/v1/runs/:runId', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const abortCtrl = new AbortController();
    const onClose = () => {
      if (!res.writableEnded) abortCtrl.abort();
    };
    res.on('close', onClose);
    try {
      const agent = authenticateBearerHeader(db, req.headers.authorization);
      const rawWait = req.query.wait ?? req.query.wait_seconds;
      let waitSeconds = 0;
      if (rawWait !== undefined && rawWait !== '') {
        const parsed = Number(Array.isArray(rawWait) ? rawWait[0] : rawWait);
        if (!Number.isFinite(parsed) || parsed < 0 || parsed > 30) {
          throw new SwarmError('INVALID_INPUT', 'Query parameter wait must be a number between 0 and 30 seconds');
        }
        waitSeconds = Math.floor(parsed);
      }
      const run = await handlers.waitForVerificationRun(req.params.runId, agent, {
        waitSeconds,
        signal: abortCtrl.signal,
      });
      if (!res.writableEnded) {
        res.status(200).json(run);
      }
    } catch (err) {
      if (res.writableEnded) return;
      if (err instanceof SwarmError) {
        const status = err.code === 'UNAUTHORIZED' ? 401 : err.code === 'NOT_FOUND' ? 404 : 400;
        res.status(status).json(err.toEnvelope());
        return;
      }
      res.status(400).json(
        new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
      );
    } finally {
      res.off('close', onClose);
    }
  });

  // Scoped BYOV Webhook Submission Bundle Endpoint (referenced by loop.ts: submission_bundle_url)
  app.get('/v1/runs/:runId/bundle', (req, res) => {
    try {
      const auth = req.headers.authorization;
      if (!auth?.startsWith('Bearer ')) {
        res.status(401).json(new SwarmError('UNAUTHORIZED', 'Missing Bearer token').toEnvelope());
        return;
      }
      const token = auth.slice(7).trim();
      const run = db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(req.params.runId) as any;
      if (!run) {
        res.status(404).json(new SwarmError('NOT_FOUND', `Verification run ${req.params.runId} not found`).toEnvelope());
        return;
      }

      // Authorize either via the run-scoped BYOV callback token OR an authorized workspace agent token
      let authorized = verifyRunCallbackToken(run, token);
      if (!authorized) {
        try {
          const agent = authenticateBearerHeader(db, auth);
          assertWorkspaceAccess(db, run.workspace_id, agent, false);
          authorized = true;
        } catch {
          authorized = false;
        }
      }
      if (!authorized) {
        res.status(401).json(new SwarmError('UNAUTHORIZED', 'Invalid or expired run bundle token').toEnvelope());
        return;
      }

      const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(run.workspace_id) as any;
      const node = db.prepare('SELECT * FROM nodes WHERE id = ?').get(run.node_id) as any;
      if (!ws || !node) {
        res.status(404).json(new SwarmError('NOT_FOUND', 'Workspace or node not found for run').toEnvelope());
        return;
      }

      const verifierCfg = JSON.parse(ws.verifier_config || '{}');
      const payloadMeta = JSON.parse(run.payload_meta || '{}');
      const baseSha = run.base_git_sha ?? ws.git_head_sha;
      const wantsTarGz =
        req.query.format === 'tar.gz' ||
        (req.headers.accept ?? '').includes('application/gzip');

      res.setHeader('Cache-Control', 'no-store');

      if (wantsTarGz) {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `caisson-bundle-${run.id}-`));
        try {
          const prepared = prepareOciInputDir({
            db,
            git,
            inputDir: tmpDir,
            ws,
            node,
            run,
            verifierCfg,
            payloadMeta,
            baseSha,
          });
          if (!prepared.ok) {
            res.status(422).json(new SwarmError('INVALID_INPUT', prepared.errorResult.logs).toEnvelope());
            return;
          }
          const tarBuf = execFileSync('tar', ['-czf', '-', '.'], {
            cwd: tmpDir,
            maxBuffer: 32 * 1024 * 1024,
          });
          res.setHeader('Content-Type', 'application/gzip');
          res.setHeader('Content-Disposition', `attachment; filename="${run.id}.tar.gz"`);
          res.status(200).send(tarBuf);
          return;
        } finally {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        }
      }

      const files = git.readAttemptFiles(ws.git_repo_uri, run.submission_git_ref);
      const submissionSha256 = sha256Hex(files.map((f) => `${f.path}:${sha256Hex(f.content)}`).join('|'));
      const targetSha = ws.merge_target === 'node_dir' ? ws.git_head_sha : baseSha;
      const targetContent = git.readFileAtCommit(ws.git_repo_uri, targetSha, node.spec_git_path);

      const derivedFrom: string[] = Array.isArray(payloadMeta.derived_from)
        ? payloadMeta.derived_from.map(String)
        : [];
      let dependencies: Array<{
        artifact_id: string;
        content_hash: string;
        payload_path: string;
        content: string;
        environment_lock_hash: string;
      }> = [];
      if (derivedFrom.length > 0) {
        const resolved = resolveDependencyBundle(db, git, {
          artifactIds: derivedFrom,
          environmentLockHash: ws.environment_lock_hash,
          agentId: run.agent_id,
        });
        if (!resolved.ok) {
          res.status(422).json(
            new SwarmError(
              'INVALID_INPUT',
              `Dependency resolution failed (${resolved.reason}) for ${resolved.artifactId}`,
            ).toEnvelope(),
          );
          return;
        }
        dependencies = resolved.artifacts;
      }

      res.status(200).json({
        run_id: run.id,
        workspace_id: ws.id,
        node_id: node.id,
        node_type: node.type,
        merge_target: ws.merge_target,
        base_git_sha: baseSha,
        environment_version: ws.environment_version,
        environment_lock_hash: ws.environment_lock_hash,
        submission_sha256: submissionSha256,
        target_spec: {
          path: node.spec_git_path,
          sha256: node.spec_hash,
          content: targetContent,
        },
        files: files.map((f) => ({
          path: f.path,
          encoding: 'base64' as const,
          sha256: sha256Hex(f.content),
          size_bytes: f.content.length,
          content: f.content.toString('base64'),
        })),
        dependencies,
        precheck_proof: run.precheck_proof ? JSON.parse(run.precheck_proof) : null,
      });
    } catch (err) {
      res.status(400).json(
        new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
      );
    }
  });

  // Async BYOV Webhook Callback Endpoint (04 §3.3, U2-1 Auto Draft PR on verified pass)
  app.post('/v1/verifications/:runId/callback', async (req, res) => {
    try {
      const auth = req.headers.authorization;
      if (!auth?.startsWith('Bearer ')) {
        res.status(401).json(new SwarmError('UNAUTHORIZED', 'Missing callback token').toEnvelope());
        return;
      }
      const token = auth.slice(7).trim();
      const run = db.prepare('SELECT * FROM verification_runs WHERE id = ?').get(req.params.runId) as any;
      if (!run || !run.callback_token_hash) {
        res.status(404).json(new SwarmError('NOT_FOUND', 'Pending verification callback not found').toEnvelope());
        return;
      }
      if (run.callback_expires_at && run.callback_expires_at < nowIso()) {
        res.status(401).json(new SwarmError('UNAUTHORIZED', 'Callback token expired').toEnvelope());
        return;
      }
      if (!verifyRunCallbackToken(run, token)) {
        res.status(401).json(new SwarmError('UNAUTHORIZED', 'Invalid callback token').toEnvelope());
        return;
      }

      const result = VerifierResultSchema.parse(req.body);
      const computeMs = Math.max(0, Date.now() - Date.parse(run.created_at));
      const { prSyncPromise, ...outcome } = finalizeVerificationRun({
        db,
        git,
        runId: run.id,
        result,
        computeMs,
        webBaseUrl,
        githubFetchImpl: deps.githubFetchImpl,
      });
      const githubPr = prSyncPromise ? await prSyncPromise : null;
      res.status(200).json({
        run_id: run.id,
        ...outcome,
        ...(githubPr ? { github_pr: githubPr } : {}),
      });
    } catch (err) {
      res.status(400).json(
        new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
      );
    }
  });

  // Signed A2A v1.0 Agent Card + legacy alias + JWKS (Doc 07 §2, E2-5)
  const agentCardKeyPem =
    deps.agentCardPrivateKeyPem ?? process.env.CAISSON_AGENT_CARD_PRIVATE_KEY_PEM;
  const agentCardKid = deps.agentCardKid ?? process.env.CAISSON_AGENT_CARD_KID;

  function sendAgentCard(req: express.Request, res: express.Response): void {
    const full = path.join(publicDir, '.well-known/agent-card.json');
    if (!fs.existsSync(full)) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    const rawCard = JSON.parse(fs.readFileSync(full, 'utf8')) as Record<string, unknown>;
    const cardPayload = agentCardKeyPem
      ? signAgentCard(rawCard, {
          privateKeyPem: agentCardKeyPem,
          kid: agentCardKid,
          alg: deps.agentCardAlg,
        })
      : rawCard;

    const body = JSON.stringify(cardPayload, null, 2) + '\n';
    const etag = '"' + crypto.createHash('sha256').update(body).digest('hex').slice(0, 16) + '"';
    res.setHeader('Content-Type', 'application/a2a+json; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.setHeader('ETag', etag);
    if (req.headers['if-none-match'] === etag) {
      res.status(304).end();
      return;
    }
    res.status(200).send(body);
  }

  app.get('/.well-known/agent-card.json', sendAgentCard);
  app.get('/.well-known/agent.json', sendAgentCard);

  app.get('/.well-known/jwks.json', (_req, res) => {
    const keys = agentCardKeyPem
      ? [publicJwkFromPrivateKey(agentCardKeyPem, agentCardKid).publicJwk]
      : [];
    const body = JSON.stringify({ keys }, null, 2) + '\n';
    const etag = '"' + crypto.createHash('sha256').update(body).digest('hex').slice(0, 16) + '"';
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.setHeader('ETag', etag);
    res.status(200).send(body);
  });

  const apiUrl =
    deps.apiUrl ??
    process.env.CAISSON_API_URL ??
    (webBaseUrl.includes('caisson.tools') ? 'https://api.caisson.tools/mcp' : `${webBaseUrl.replace(/\/+$/, '')}/mcp`);

  // Epic 7 & 8: Landing Page (GET /), Self-Serve Onboarding (/start + /v1/onboarding/register),
  // Self-Serve Lean Theorem Wizard (/new/lean + /v1/onboarding/lean-workspace), and Live /docs/*.md
  app.use(createLandingRouter(db, { baseUrl: webBaseUrl, apiUrl, packRegistry }));
  app.use(
    createOnboardingRouter(db, {
      baseUrl: webBaseUrl,
      apiUrl,
      rateLimiter: deps.onboardingRateLimiter,
      allowedInviteCodes: deps.onboardingInviteCodes,
    }),
  );
  app.use(
    createLeanWizardRouter(db, git, {
      baseUrl: webBaseUrl,
      apiUrl,
      envDir: deps.envDir,
      rateLimiter: deps.leanWizardRateLimiter,
    }),
  );
  app.use(
    createWorkspaceWizardRouter(db, git, {
      baseUrl: webBaseUrl,
      apiUrl,
      envDir: deps.envDir,
      rateLimiter: deps.workspaceWizardRateLimiter,
      leanRateLimiter: deps.leanWizardRateLimiter,
      githubFetchImpl: deps.githubFetchImpl,
    }),
  );
  // Epic 10 Group 2 (U2-1 & U2-2): Web Multi-Node DAG & Workspace Management Studio (`/w/:slug/manage`)
  // and owner-only on-demand GitHub HEAD resync (`POST /v1/workspaces/:id/sync-github`)
  app.use(
    createWorkspaceManageRouter(db, git, {
      baseUrl: webBaseUrl,
      apiUrl,
      githubFetchImpl: deps.githubFetchImpl,
    }),
  );
  // Epic 11 Group 3 (H3-2): Bottom-Up Contributor Decomposition Proposals (`node_proposals` + Studio 1-Click Approval)
  app.use(createProposalRouter(db, git, { baseUrl: webBaseUrl }));
  // Epic 10 Group 4 (U4-3): Cohort Workspace Mode (`/w/:slug/cohort`, `/w/:slug/cohort.csv`, `/v1/cohorts/:slug/matrix`)
  app.use(
    createCohortRouter(db, git, {
      baseUrl: webBaseUrl,
      apiUrl,
      envDir: deps.envDir,
    }),
  );
  app.use(createDocsRouter({ baseUrl: webBaseUrl, apiUrl }));
  // Epic 9 Group 3 (G3-1..G3-3): Personal Hub (/me), Key Continuity (/v1/me/keys), Summary (/v1/me/summary),
  // Async Operator Events (/v1/me/events), and optional GitHub OAuth hook (/v1/auth/github*)
  app.use(
    createMeRouter(db, {
      baseUrl: webBaseUrl,
      allowInsecureWebhook: deps.allowInsecureOperatorWebhook,
      githubFetchImpl: deps.githubFetchImpl,
    }),
  );
  // Epic 9 Group 4 (G4-1..G4-3): Warm Relay Links (/join/relay/:code, /v1/network/relay),
  // Anti-Sybil Golden Invites (/v1/network/golden-invites), and Airlocked Stuck-Node Help Cards (/join/help/:slug/:nodeId)
  app.use(createNetworkRouter(db, git, { baseUrl: webBaseUrl, apiUrl }));

  // Epic 10 Group 3 (U3-1 & U3-2): Public /pricing + Stripe Checkout/Portal & Public Visual /bounties Board + Sponsor UI
  app.use(
    createPricingRouter(db, {
      baseUrl: webBaseUrl,
      stripeClient: deps.stripeClient,
      stripePriceMap: deps.stripePriceMap,
    }),
  );
  app.use(
    createBountyWebRouter(db, {
      baseUrl: webBaseUrl,
      stripeClient: deps.stripeClient,
    }),
  );

  // Epic 11 Group 1 (H1-1): Authenticated Member-Only Private Workspace Viewer (`/w/:slug/view`, `/nodes`, `/artifacts`, `/runs`)
  // Mounted before `createDiscoveryRouter` so private workspace `/w/:slug/nodes/:nodeId` renders for members while public `.md` & unauthenticated discovery fall through cleanly.
  app.use(createPrivateViewerRouter(db, git, { baseUrl: webBaseUrl }));
  // Dynamic root /llms.txt, public workspace discovery, Stuck-State .md, content negotiation, Repo Browser, SEO/Badge routes, and Thin Read-Only Web Explorer (E3-5, L2-3, G1-1, G1-2)
  app.use(createSeoRouter(db, { baseUrl: webBaseUrl, apiUrl, publicDir }));
  app.use(createDiscoveryRouter(db, git, webBaseUrl));
  app.use(createRepoBrowserRouter(db, git, webBaseUrl));
  app.use(createExplorerRouter(db, git, webBaseUrl));

  // Admin API for Workspace & DAG Management (E2-1) and Pilot Metrics (E2-3)
  app.use(
    createAdminRouter({
      db,
      git,
      adminToken: deps.adminToken ?? process.env.CAISSON_ADMIN_TOKEN,
      computeMetrics: (workspaceId) => computePilotReport(db, { workspaceId, git }),
    }),
  );

  // Pro Tier Billing (E4-4) & Swarm Credit Economy API (E4-1/E4-2/E4-3)
  app.use(
    createBillingAndEconomyRouter({
      db,
      adminToken: deps.adminToken ?? process.env.CAISSON_ADMIN_TOKEN,
      stripeClient: deps.stripeClient,
      stripeWebhookSecret: deps.stripeWebhookSecret,
      stripePriceMap: deps.stripePriceMap,
    }),
  );

  // Prepaid USD Credit Ledger (E5-1) & Automated USD Bounty Board API (E5-2)
  app.use(
    createBountyAndUsdRouter({
      db,
      adminToken: deps.adminToken ?? process.env.CAISSON_ADMIN_TOKEN,
      stripeClient: deps.stripeClient,
    }),
  );

  return app;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  const cfg = loadConfig();
  const db = openDatabase(cfg.dbPath, cfg.migrationsDir);
  const git = new BareGitStore(cfg.gitRoot);
  const blobs = new ContentAddressedBlobStore(cfg.blobRoot);
  const app = createHttpApp({ db, git, blobs });
  app.listen(cfg.port, () => {
    console.log(`[caisson-mcp] Streamable HTTP listening on :${cfg.port}/mcp`);
  });
}
