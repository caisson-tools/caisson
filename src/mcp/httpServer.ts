import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express from 'express';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { authenticateBearerHeader } from '../auth/agentAuth.js';
import { loadConfig } from '../config.js';
import { nowIso, openDatabase, sha256Hex } from '../db/sqlite.js';
import { ContentAddressedBlobStore } from '../storage/blobStore.js';
import { BareGitStore } from '../storage/gitStore.js';
import { SwarmError } from '../types/errors.js';
import { VerifierResultSchema } from '../types/schemas.js';
import { finalizeVerificationRun } from '../worker/finalize.js';
import { createDiscoveryRouter } from '../web/discoveryRoutes.js';
import { SwarmToolHandlers } from './handlers.js';
import { createScopedMcpServer } from './serverFactory.js';

const cfg = loadConfig();
const db = openDatabase(cfg.dbPath, cfg.migrationsDir);
const git = new BareGitStore(cfg.gitRoot);
const blobs = new ContentAddressedBlobStore(cfg.blobRoot);
const handlers = new SwarmToolHandlers(db, git, blobs);

const app = express();
app.use(express.json({ limit: '4mb' }));

app.get('/healthz', (_req, res) => {
  res.json({ ok: true, service: 'caisson', version: '0.1.0' });
});

// Streamable HTTP MCP Endpoint (scoped per authenticated agent)
app.post('/mcp', async (req, res) => {
  try {
    const agent = authenticateBearerHeader(db, req.headers.authorization);
    const server = createScopedMcpServer(handlers, agent);
    const transport = process.env.MCP_JSON_RESPONSES === '1'
      ? new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true })
      : new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => {
      transport.close();
      server.close();
    });
    await server.connect(transport);
    if (transport instanceof WebStandardStreamableHTTPServerTransport) {
      const headers = new Headers();
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
      }
      const request = new Request(new URL(req.originalUrl, 'http://localhost'), { method: req.method, headers });
      const response = await transport.handleRequest(request, { parsedBody: req.body });
      const bytes = Buffer.from(await response.arrayBuffer());
      response.headers.forEach((value, key) => res.setHeader(key, value));
      res.status(response.status).setHeader('Content-Length', bytes.length);
      res.end(bytes);
    } else {
      await transport.handleRequest(req, res, req.body);
    }
  } catch (err) {
    const swErr = err instanceof SwarmError ? err : new SwarmError('UNAUTHORIZED', 'Authentication failed');
    res.status(swErr.code === 'UNAUTHORIZED' ? 401 : 400).json(swErr.toEnvelope());
  }
});

// Async BYOV Webhook Callback Endpoint (04 §3.3)
app.post('/v1/verifications/:runId/callback', (req, res) => {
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
    const expected = Buffer.from(run.callback_token_hash, 'hex');
    const provided = Buffer.from(sha256Hex(token), 'hex');
    if (expected.length !== provided.length || !crypto.timingSafeEqual(expected, provided)) {
      res.status(401).json(new SwarmError('UNAUTHORIZED', 'Invalid callback token').toEnvelope());
      return;
    }

    const result = VerifierResultSchema.parse(req.body);
    const computeMs = Math.max(0, Date.now() - Date.parse(run.created_at));
    const outcome = finalizeVerificationRun({ db, git, runId: run.id, result, computeMs });
    res.status(200).json({ run_id: run.id, ...outcome });
  } catch (err) {
    res.status(400).json(
      new SwarmError('INVALID_INPUT', err instanceof Error ? err.message : String(err)).toEnvelope(),
    );
  }
});


// Static Agentic Discovery endpoints (Doc 07 — llms.txt & A2A v1.0 Agent Card + legacy alias)
const PUBLIC_DIR = path.resolve(process.env.PUBLIC_DIR ?? './public');

function sendPublicFile(res: express.Response, relPath: string, contentType: string, maxAgeSec: number): void {
  const full = path.join(PUBLIC_DIR, relPath);
  if (!fs.existsSync(full)) {
    res.status(404).json({ error: 'Not found' });
    return;
  }
  const body = fs.readFileSync(full, 'utf8');
  const etag = '"' + crypto.createHash('sha256').update(body).digest('hex').slice(0, 16) + '"';
  res.setHeader('Content-Type', contentType);
  res.setHeader('Cache-Control', `public, max-age=${maxAgeSec}`);
  res.setHeader('ETag', etag);
  res.status(200).send(body);
}

app.get('/llms.txt', (_req, res) => {
  sendPublicFile(res, 'llms.txt', 'text/markdown; charset=utf-8', 300);
});

app.get('/.well-known/agent-card.json', (_req, res) => {
  sendPublicFile(res, '.well-known/agent-card.json', 'application/a2a+json; charset=utf-8', 3600);
});

app.get('/.well-known/agent.json', (_req, res) => {
  sendPublicFile(res, '.well-known/agent-card.json', 'application/a2a+json; charset=utf-8', 3600);
});

// Dynamic public workspace discovery & Stuck-State .md routes (Doc 07 §§1.2 & 4)
app.use(createDiscoveryRouter(db, git, process.env.CAISSON_WEB_BASE_URL ?? 'https://caisson.tools'));

app.listen(cfg.port, () => {
  console.log(`[caisson-mcp] Streamable HTTP listening on :${cfg.port}/mcp`);
});
