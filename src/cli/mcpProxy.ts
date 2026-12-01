// src/cli/mcpProxy.ts
// HTTP/2 stdio MCP bridge bundled into caisson-cli (`caisson proxy`).
// Eliminates Windows HTTP/1.1 `HPE_INVALID_CHUNK_SIZE` failures against Streamable HTTP
// endpoints (e.g. Caddy/Cloudflare HTTPS fronts) using Node's built-in `node:http2`.

import http2 from 'node:http2';
import tls from 'node:tls';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListResourcesRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

export interface McpProxyOptions {
  url: string;
  token?: string;
  timeoutMs?: number;
  allowHttp1?: boolean;
  tlsOptions?: tls.ConnectionOptions;
  clientName?: string;
  clientVersion?: string;
}

export interface Http2FetchHandle {
  fetch: typeof globalThis.fetch;
  close: () => Promise<void>;
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'host',
]);

async function readBodyBuffer(body: BodyInit | null | undefined): Promise<Buffer | null> {
  if (body == null) return null;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) {
    return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  }
  if (body instanceof URLSearchParams) {
    return Buffer.from(body.toString(), 'utf8');
  }
  if (body instanceof Blob) {
    return Buffer.from(await body.arrayBuffer());
  }
  if (typeof (body as ReadableStream<Uint8Array>).getReader === 'function') {
    const reader = (body as ReadableStream<Uint8Array>).getReader();
    const chunks: Uint8Array[] = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) chunks.push(value);
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c)));
  }
  return Buffer.from(String(body), 'utf8');
}

let cachedSystemCa: string[] | undefined;

function getDefaultWithSystemCa(): string[] | undefined {
  if (cachedSystemCa !== undefined) return cachedSystemCa;
  const getCAs = (tls as unknown as { getCACertificates?: (type: 'default' | 'system') => string[] }).getCACertificates;
  if (typeof getCAs !== 'function') return undefined;
  try {
    cachedSystemCa = Array.from(new Set([...getCAs('default'), ...getCAs('system')]));
    return cachedSystemCa;
  } catch {
    return undefined;
  }
}

/**
 * Creates a Fetch-compatible function backed by persistent `node:http2` sessions for `https://` URLs.
 * Enforces `redirect: 'error'` behavior on 3xx responses so Bearer tokens are never forwarded across origins.
 * Automatically merges OS system root CAs (Node 22.15+ `tls.getCACertificates('system')`) so Windows/enterprise
 * TLS stores work without extra CLI flags. Falls back to `globalThis.fetch` for plain `http://` URLs or `allowHttp1`.
 */
export function createHttp2Fetch(opts?: {
  allowHttp1?: boolean;
  tlsOptions?: tls.ConnectionOptions;
}): Http2FetchHandle {
  const sessions = new Map<string, http2.ClientHttp2Session>();
  const defaultCa = opts?.tlsOptions?.ca ? undefined : getDefaultWithSystemCa();

  const getSession = (origin: string): http2.ClientHttp2Session => {
    const existing = sessions.get(origin);
    if (existing && !existing.closed && !existing.destroyed) {
      return existing;
    }
    const session = http2.connect(origin, {
      ...(defaultCa ? { ca: defaultCa } : {}),
      ...(opts?.tlsOptions ?? {}),
      ALPNProtocols: ['h2'],
    });
    const evict = () => {
      if (sessions.get(origin) === session) {
        sessions.delete(origin);
      }
    };
    session.on('close', evict);
    session.on('goaway', evict);
    session.on('error', evict);
    sessions.set(origin, session);
    return session;
  };

  const h2Fetch: typeof globalThis.fetch = async (input, init) => {
    const reqUrl =
      typeof input === 'string'
        ? new URL(input)
        : input instanceof URL
          ? input
          : new URL(input.url);

    // Use standard fetch for plaintext http:// or explicit HTTP/1.1 mode
    if (opts?.allowHttp1 || reqUrl.protocol === 'http:') {
      return globalThis.fetch(input, init);
    }
    if (reqUrl.protocol !== 'https:') {
      throw new Error(`Unsupported MCP upstream protocol: ${reqUrl.protocol}`);
    }

    const reqObj = input instanceof Request ? input : null;
    const method = (init?.method ?? reqObj?.method ?? 'GET').toUpperCase();
    const signal = init?.signal ?? reqObj?.signal;
    const redirectMode = init?.redirect ?? reqObj?.redirect ?? 'error';

    const mergedHeaders = new Headers(reqObj?.headers);
    if (init?.headers) {
      new Headers(init.headers).forEach((val, key) => mergedHeaders.set(key, val));
    }

    const bodyBuf =
      init?.body !== undefined
        ? await readBodyBuffer(init.body)
        : reqObj && reqObj.body
          ? Buffer.from(await reqObj.arrayBuffer())
          : null;

    const h2Headers: http2.OutgoingHttpHeaders = {
      ':method': method,
      ':path': `${reqUrl.pathname}${reqUrl.search}`,
      ':scheme': 'https',
      ':authority': reqUrl.host,
    };
    mergedHeaders.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (!HOP_BY_HOP_HEADERS.has(lower) && !lower.startsWith(':')) {
        h2Headers[lower] = value;
      }
    });
    if (bodyBuf && bodyBuf.length > 0 && !h2Headers['content-length']) {
      h2Headers['content-length'] = String(bodyBuf.length);
    }

    const session = getSession(reqUrl.origin);

    return await new Promise<Response>((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason ?? new Error('Request aborted'));
        return;
      }

      const stream = session.request(h2Headers, {
        endStream: !bodyBuf || bodyBuf.length === 0,
      });

      let settled = false;
      const fail = (err: unknown) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };

      const onAbort = () => {
        try {
          stream.close(http2.constants.NGHTTP2_CANCEL);
        } catch {
          // ignore close race
        }
        fail(signal?.reason ?? new Error('Request aborted'));
      };
      signal?.addEventListener('abort', onAbort, { once: true });

      stream.on('error', (err) => {
        signal?.removeEventListener('abort', onAbort);
        fail(err);
      });

      stream.on('response', (respHeaders) => {
        if (settled) return;
        const status = Number(respHeaders[':status'] ?? 500);
        if (status >= 300 && status < 400 && redirectMode === 'error') {
          signal?.removeEventListener('abort', onAbort);
          stream.close(http2.constants.NGHTTP2_CANCEL);
          fail(new Error(`Unexpected HTTP redirect (${status}) blocked by redirect='error'`));
          return;
        }

        const outHeaders = new Headers();
        for (const [k, v] of Object.entries(respHeaders)) {
          if (k.startsWith(':') || v === undefined) continue;
          if (Array.isArray(v)) {
            for (const item of v) outHeaders.append(k, item);
          } else {
            outHeaders.set(k, String(v));
          }
        }

        const readable = new ReadableStream<Uint8Array>({
          start(controller) {
            stream.on('data', (chunk: Buffer) => {
              controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
            });
            stream.on('end', () => {
              signal?.removeEventListener('abort', onAbort);
              try {
                controller.close();
              } catch {
                // already closed
              }
            });
            stream.on('error', (err) => {
              signal?.removeEventListener('abort', onAbort);
              try {
                controller.error(err);
              } catch {
                // already closed
              }
            });
          },
          cancel() {
            signal?.removeEventListener('abort', onAbort);
            try {
              stream.close(http2.constants.NGHTTP2_CANCEL);
            } catch {
              // ignore
            }
          },
        });

        settled = true;
        const nullBody = status === 204 || status === 205 || status === 304;
        resolve(new Response(nullBody ? null : readable, { status, headers: outHeaders }));
      });

      if (bodyBuf && bodyBuf.length > 0) {
        stream.end(bodyBuf);
      }
    });
  };

  const close = async () => {
    const closing = Array.from(sessions.values()).map(
      (s) =>
        new Promise<void>((res) => {
          if (s.closed || s.destroyed) {
            res();
            return;
          }
          s.close(() => res());
        }),
    );
    sessions.clear();
    await Promise.all(closing);
  };

  return { fetch: h2Fetch, close };
}

export function resolveProxyToken(args: {
  token?: string;
  tokenEnv?: string;
  env?: NodeJS.ProcessEnv;
}): string | undefined {
  const env = args.env ?? process.env;
  if (args.token && args.token.trim().length > 0) return args.token.trim();
  if (args.tokenEnv && env[args.tokenEnv]?.trim()) return env[args.tokenEnv]!.trim();
  return env.CAISSON_API_TOKEN?.trim() || env.CAISSON_PILOT_TOKEN?.trim() || undefined;
}

/**
 * Starts the stdio-to-Streamable-HTTP(H2) MCP proxy server.
 * Connects an upstream MCP Client over HTTP/2 and exposes `tools/list` + `tools/call` on stdio.
 */
export async function startMcpStdioProxy(opts: McpProxyOptions): Promise<{
  close: () => Promise<void>;
}> {
  const endpoint = new URL(opts.url);
  const timeoutMs = opts.timeoutMs ?? 240_000;
  const h2 = createHttp2Fetch({
    allowHttp1: opts.allowHttp1,
    tlsOptions: opts.tlsOptions,
  });

  const headers: Record<string, string> = {};
  if (opts.token) {
    headers.Authorization = `Bearer ${opts.token}`;
  }

  const upstream = new Client({
    name: opts.clientName ?? 'caisson-cli-proxy',
    version: opts.clientVersion ?? '0.1.0',
  });

  const upstreamTransport = new StreamableHTTPClientTransport(endpoint, {
    requestInit: { headers, redirect: 'error' },
    fetch: h2.fetch,
  });

  await upstream.connect(upstreamTransport);

  const server = new Server(
    { name: 'caisson', version: '0.2.0' },
    { capabilities: { tools: {}, resources: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, (request) =>
    upstream.listTools(request.params),
  );
  server.setRequestHandler(CallToolRequestSchema, (request) =>
    upstream.callTool(request.params, undefined, { timeout: timeoutMs }),
  );
  server.setRequestHandler(ListResourcesRequestSchema, (request) =>
    upstream.listResources(request.params),
  );
  server.setRequestHandler(ListResourceTemplatesRequestSchema, (request) =>
    upstream.listResourceTemplates(request.params),
  );
  server.setRequestHandler(ReadResourceRequestSchema, (request) =>
    upstream.readResource(request.params),
  );

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    await Promise.allSettled([server.close(), upstream.close(), h2.close()]);
  };

  server.onclose = () => {
    void close();
  };

  await server.connect(new StdioServerTransport());
  return { close };
}
