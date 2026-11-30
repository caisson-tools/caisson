// tests/mcpProxy.test.ts
// Covers E0-4: HTTP/2 stdio MCP bridge (`caisson proxy`) bundled in `caisson-cli`.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http2 from 'node:http2';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { createHttp2Fetch, resolveProxyToken } from '../src/cli/mcpProxy.js';
import { openDatabase } from '../src/db/sqlite.js';
import { SwarmToolHandlers } from '../src/mcp/handlers.js';
import { handleMcpWebRequest } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';

function tryGenerateSelfSignedCert(dir: string): { key: Buffer; cert: Buffer } | null {
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  const opensslCandidates =
    process.platform === 'win32'
      ? ['C:\\Program Files\\Git\\usr\\bin\\openssl.exe', 'openssl']
      : ['openssl'];

  for (const bin of opensslCandidates) {
    const proc = spawnSync(
      bin,
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-subj',
        '/CN=127.0.0.1',
      ],
      { encoding: 'utf8' },
    );
    if (proc.status === 0 && fs.existsSync(keyPath) && fs.existsSync(certPath)) {
      return { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) };
    }
  }
  return null;
}

describe('E0-4: @caisson/cli HTTP/2 MCP Proxy', () => {
  it('resolves proxy tokens in strict precedence order', () => {
    expect(
      resolveProxyToken({
        token: 'explicit_tok',
        tokenEnv: 'MY_TOK',
        env: { MY_TOK: 'env_tok', CAISSON_API_TOKEN: 'api_tok', CAISSON_PILOT_TOKEN: 'pilot_tok' },
      }),
    ).toBe('explicit_tok');

    expect(
      resolveProxyToken({
        tokenEnv: 'MY_TOK',
        env: { MY_TOK: 'env_tok', CAISSON_API_TOKEN: 'api_tok' },
      }),
    ).toBe('env_tok');

    expect(
      resolveProxyToken({
        env: { CAISSON_API_TOKEN: 'api_tok', CAISSON_PILOT_TOKEN: 'pilot_tok' },
      }),
    ).toBe('api_tok');

    expect(resolveProxyToken({ env: { CAISSON_PILOT_TOKEN: 'pilot_tok' } })).toBe('pilot_tok');
    expect(resolveProxyToken({ env: {} })).toBeUndefined();
  });

  it('connects an MCP Client over real HTTPS/HTTP2 to /mcp via createHttp2Fetch and lists all 5 tools', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-proxy-mcp-'));
    const certPair = tryGenerateSelfSignedCert(tmp);
    if (!certPair) {
      fs.rmSync(tmp, { recursive: true, force: true });
      return;
    }

    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const handlers = new SwarmToolHandlers(db, git);
    const agent = createAgentIdentity(db, { operatorId: 'op_proxy', displayName: 'ProxyAgent' });

    const h2Server = http2.createSecureServer({ key: certPair.key, cert: certPair.cert });
    h2Server.on('stream', (stream, headers) => {
      const chunks: Buffer[] = [];
      stream.on('data', (c: Buffer) => chunks.push(c));
      stream.on('end', async () => {
        const method = String(headers[':method'] ?? 'POST');
        const reqPath = String(headers[':path'] ?? '/mcp');
        const reqHeaders = new Headers();
        for (const [k, v] of Object.entries(headers)) {
          if (k.startsWith(':') || v === undefined) continue;
          reqHeaders.set(k, Array.isArray(v) ? v.join(', ') : String(v));
        }
        const rawBody = Buffer.concat(chunks);
        const parsedBody = rawBody.length > 0 ? JSON.parse(rawBody.toString('utf8')) : undefined;
        const req = new Request(`https://127.0.0.1${reqPath}`, { method, headers: reqHeaders });
        const resp = await handleMcpWebRequest(db, handlers, req, parsedBody);
        const outBytes = Buffer.from(await resp.arrayBuffer());
        const respHeaders: http2.OutgoingHttpHeaders = { ':status': resp.status };
        resp.headers.forEach((val, key) => {
          const lower = key.toLowerCase();
          if (lower !== 'transfer-encoding' && lower !== 'connection' && lower !== 'keep-alive' && lower !== 'upgrade') {
            respHeaders[lower] = val;
          }
        });
        if (!stream.closed && !stream.destroyed) {
          stream.respond(respHeaders);
          stream.end(outBytes);
        }
      });
    });

    await new Promise<void>((resolve) => h2Server.listen(0, '127.0.0.1', () => resolve()));
    const { port } = h2Server.address() as AddressInfo;
    const h2 = createHttp2Fetch({ tlsOptions: { rejectUnauthorized: false } });

    try {
      const client = new Client({ name: 'test-proxy-client', version: '1.0.0' });
      const transport = new StreamableHTTPClientTransport(new URL(`https://127.0.0.1:${port}/mcp`), {
        requestInit: {
          headers: { Authorization: `Bearer ${agent.apiKey}` },
          redirect: 'error',
        },
        fetch: h2.fetch,
      });

      await client.connect(transport);
      const { tools } = await client.listTools();
      expect(tools.map((t) => t.name)).toEqual([
        'query_cache',
        'read_graph',
        'claim_node',
        'submit_artifact',
        'log_dead_end',
      ]);

      // Also verify an authenticated tool call round-trip over HTTP/2
      const callRes = await client.callTool({ name: 'query_cache', arguments: { query: 'riemann zeta' } });
      expect(callRes.isError).toBeFalsy();
      const textContent = (callRes.content as Array<{ type: string; text: string }>)[0].text;
      expect(JSON.parse(textContent)).toMatchObject({ results: [], total_matches: 0, next_cursor: null });

      await client.close();
    } finally {
      await h2.close();
      await new Promise<void>((res) => h2Server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('speaks real HTTPS/HTTP2 over node:http2 and blocks 3xx redirects when redirect=error', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-h2-tls-'));
    const certPair = tryGenerateSelfSignedCert(tmp);
    if (!certPair) {
      fs.rmSync(tmp, { recursive: true, force: true });
      return;
    }

    const h2Server = http2.createSecureServer({ key: certPair.key, cert: certPair.cert });
    h2Server.on('stream', (stream, headers) => {
      const reqPath = String(headers[':path'] ?? '/');
      if (reqPath === '/redirect') {
        stream.respond({ ':status': 302, location: 'https://evil.example/steal' });
        stream.end();
        return;
      }
      const chunks: Buffer[] = [];
      stream.on('data', (c: Buffer) => chunks.push(c));
      stream.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        stream.respond({ ':status': 200, 'content-type': 'application/json' });
        stream.end(
          JSON.stringify({
            protocol: 'h2',
            auth: headers['authorization'],
            echo: body,
          }),
        );
      });
    });

    await new Promise<void>((resolve) => h2Server.listen(0, '127.0.0.1', () => resolve()));
    const { port } = h2Server.address() as AddressInfo;
    const h2 = createHttp2Fetch({ tlsOptions: { rejectUnauthorized: false } });

    try {
      const res = await h2.fetch(`https://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer test_secret_token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ ping: true }),
        redirect: 'error',
      });
      expect(res.status).toBe(200);
      const data = (await res.json()) as any;
      expect(data.protocol).toBe('h2');
      expect(data.auth).toBe('Bearer test_secret_token');
      expect(JSON.parse(data.echo)).toEqual({ ping: true });

      // Redirects must fail closed to prevent credential leaks
      await expect(
        h2.fetch(`https://127.0.0.1:${port}/redirect`, {
          headers: { Authorization: 'Bearer test_secret_token' },
          redirect: 'error',
        }),
      ).rejects.toThrow(/redirect/i);
    } finally {
      await h2.close();
      await new Promise<void>((res) => h2Server.close(() => res()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
