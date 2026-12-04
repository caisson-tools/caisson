// src/auth/webSession.ts
// Epic 10 / Group 1 (U1-1): Signed HttpOnly Browser Session Cookie & Same-Origin CSRF Guard
//
// Issues an HMAC-SHA256 signed `caisson_session` cookie (`HttpOnly; SameSite=Lax`, plus `Secure`
// over HTTPS / `X-Forwarded-Proto: https`) storing `{ operator_id, agent_id, iat, exp }`.
// Enables seamless browser authentication on `/me`, `/new`, `/new/lean`, `/new/invite`, and
// `/join/relay/new` while preserving full Bearer-token / explicit-key auth for stateless & API clients.

import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type express from 'express';
import { newId, nowIso, sha256Hex } from '../db/sqlite.js';
import { SwarmError } from '../types/errors.js';
import { authenticateApiKey, authenticateBearerHeader, type AgentContext } from './agentAuth.js';
import { ensureOperatorProfile } from './operatorIdentity.js';

export const SESSION_COOKIE_NAME = 'caisson_session';
export const DEFAULT_SESSION_TTL_SECONDS = 60 * 60 * 24 * 14; // 14 days
export const DEFAULT_WEB_LOGIN_TOKEN_TTL_SECONDS = 60; // 60 seconds single-use
const DEV_FALLBACK_SESSION_SECRET = 'caisson-dev-session-secret-fallback-change-in-prod-v1';

export interface WebSessionPayload {
  operator_id: string;
  agent_id: string;
  iat: number;
  exp: number;
}

export interface WebSessionAgent extends AgentContext {
  handle: string;
  atHandle: string;
  displayName: string;
}

export interface WebAuthResult {
  agent: AgentContext;
  authMethod: 'bearer' | 'body_token' | 'cookie';
  sessionAgent?: WebSessionAgent;
}

export function getSessionSecret(override?: string): string {
  if (override && override.trim().length > 0) return override.trim();
  const envSecret = process.env.CAISSON_SESSION_SECRET?.trim();
  if (envSecret && envSecret.length > 0) return envSecret;
  return DEV_FALLBACK_SESSION_SECRET;
}

function hmacSign(data: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(data, 'utf8').digest('base64url');
}

export function signWebSession(
  params: {
    operator_id: string;
    agent_id: string;
    ttlSeconds?: number;
    nowSeconds?: number;
  },
  secret?: string,
): string {
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = Math.max(60, Math.floor(params.ttlSeconds ?? DEFAULT_SESSION_TTL_SECONDS));
  const payload: WebSessionPayload = {
    operator_id: params.operator_id,
    agent_id: params.agent_id,
    iat: now,
    exp: now + ttl,
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = hmacSign(encodedPayload, getSessionSecret(secret));
  return `${encodedPayload}.${sig}`;
}

export function verifyWebSession(
  rawToken: string | undefined | null,
  opts?: { secret?: string; nowSeconds?: number },
): WebSessionPayload | null {
  if (!rawToken || typeof rawToken !== 'string') return null;
  const parts = rawToken.trim().split('.');
  if (parts.length !== 2) return null;
  const [encodedPayload, providedSig] = parts;
  if (!encodedPayload || !providedSig) return null;

  const expectedSig = hmacSign(encodedPayload, getSessionSecret(opts?.secret));
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }

  if (!parsed || typeof parsed !== 'object') return null;
  const p = parsed as Partial<WebSessionPayload>;
  if (
    typeof p.operator_id !== 'string' ||
    !p.operator_id.trim() ||
    typeof p.agent_id !== 'string' ||
    !p.agent_id.trim() ||
    typeof p.iat !== 'number' ||
    !Number.isFinite(p.iat) ||
    typeof p.exp !== 'number' ||
    !Number.isFinite(p.exp)
  ) {
    return null;
  }

  const now = opts?.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (p.exp <= now) return null;
  if (p.iat > now + 60) return null;

  return {
    operator_id: p.operator_id,
    agent_id: p.agent_id,
    iat: p.iat,
    exp: p.exp,
  };
}

export function parseCookies(cookieHeader?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return out;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

export function isHttpsRequest(req: express.Request): boolean {
  if (req.secure) return true;
  const xfp = req.headers['x-forwarded-proto'];
  if (typeof xfp === 'string') {
    const first = xfp.split(',')[0]?.trim().toLowerCase();
    if (first === 'https') return true;
  }
  if (Array.isArray(xfp) && xfp.some((v) => v.toLowerCase().includes('https'))) {
    return true;
  }
  return false;
}

export function buildSessionCookieHeader(
  value: string,
  opts: { maxAgeSeconds: number; secure: boolean; clear?: boolean },
): string {
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(opts.maxAgeSeconds))}`,
  ];
  if (opts.clear) {
    attrs.push('Expires=Thu, 01 Jan 1970 00:00:00 GMT');
  }
  if (opts.secure) {
    attrs.push('Secure');
  }
  return attrs.join('; ');
}

export function setSessionCookie(
  res: express.Response,
  req: express.Request,
  params: { operatorId: string; agentId: string; ttlSeconds?: number; secret?: string },
): string {
  const ttl = Math.max(60, Math.floor(params.ttlSeconds ?? DEFAULT_SESSION_TTL_SECONDS));
  const token = signWebSession(
    { operator_id: params.operatorId, agent_id: params.agentId, ttlSeconds: ttl },
    params.secret,
  );
  const header = buildSessionCookieHeader(token, {
    maxAgeSeconds: ttl,
    secure: isHttpsRequest(req),
  });
  res.append('Set-Cookie', header);
  return token;
}

export function clearSessionCookie(res: express.Response, req: express.Request): void {
  const header = buildSessionCookieHeader('', {
    maxAgeSeconds: 0,
    secure: isHttpsRequest(req),
    clear: true,
  });
  res.append('Set-Cookie', header);
}

/**
 * Resolves a verified `caisson_session` cookie against the active (non-revoked) `agent_identities` row.
 * Returns `null` if the cookie is absent, tampered, expired, or its backing agent key was revoked.
 */
export function resolveSessionAgent(
  db: Database.Database,
  req: express.Request,
  opts?: { secret?: string },
): WebSessionAgent | null {
  const cookies = parseCookies(req.headers.cookie);
  const raw = cookies[SESSION_COOKIE_NAME];
  if (!raw) return null;

  const payload = verifyWebSession(raw, { secret: opts?.secret });
  if (!payload) return null;

  const row = db
    .prepare(
      'SELECT id, operator_id, display_name, rate_limit_tier, revoked_at FROM agent_identities WHERE id = ? AND operator_id = ?',
    )
    .get(payload.agent_id, payload.operator_id) as
    | {
        id: string;
        operator_id: string;
        display_name: string;
        rate_limit_tier: string;
        revoked_at: string | null;
      }
    | undefined;

  if (!row || row.revoked_at) return null;

  const profile = ensureOperatorProfile(db, row.operator_id);
  return {
    agentId: row.id,
    operatorId: row.operator_id,
    rateLimitTier: row.rate_limit_tier,
    handle: profile.handle,
    atHandle: profile.at_handle,
    displayName: profile.display_name ?? row.display_name,
  };
}

function normalizeHost(raw: string): string {
  return raw.trim().toLowerCase();
}

function isLocalHost(host: string): boolean {
  const hostname = host.split(':')[0] ?? '';
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
}

/**
 * Verifies same-origin `Origin` or `Referer` headers for cookie-authenticated HTML POST routes.
 * Rejects missing both headers, `Origin: null`, cross-origin hosts, and HTTPS downgrade origins.
 */
export function verifySameOriginCsrf(
  req: express.Request,
  baseUrl?: string,
): { ok: boolean; reason?: string } {
  const secFetchSite =
    typeof req.headers['sec-fetch-site'] === 'string'
      ? req.headers['sec-fetch-site'].trim().toLowerCase()
      : '';
  if (secFetchSite === 'cross-site') {
    return { ok: false, reason: 'Cross-site request blocked (Sec-Fetch-Site: cross-site).' };
  }

  const expectedHosts = new Set<string>();
  const xfh = req.headers['x-forwarded-host'];
  if (typeof xfh === 'string' && xfh.trim()) {
    const first = xfh.split(',')[0]?.trim();
    if (first) expectedHosts.add(normalizeHost(first));
  }
  if (typeof req.headers.host === 'string' && req.headers.host.trim()) {
    expectedHosts.add(normalizeHost(req.headers.host));
  }
  if (baseUrl) {
    try {
      expectedHosts.add(normalizeHost(new URL(baseUrl).host));
    } catch {
      // ignore invalid baseUrl
    }
  }

  const httpsReq = isHttpsRequest(req);

  const checkUrlHeader = (raw: string, headerName: 'Origin' | 'Referer'): { ok: boolean; reason?: string } => {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.toLowerCase() === 'null') {
      return { ok: false, reason: `Untrusted ${headerName} header ('${trimmed || 'empty'}').` };
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { ok: false, reason: `Malformed ${headerName} header.` };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reason: `Unsupported ${headerName} protocol '${parsed.protocol}'.` };
    }
    const host = normalizeHost(parsed.host);
    if (!expectedHosts.has(host)) {
      return { ok: false, reason: `Cross-origin ${headerName} '${host}' does not match allowed host.` };
    }
    if (httpsReq && parsed.protocol !== 'https:' && !isLocalHost(host)) {
      return { ok: false, reason: `Insecure ${headerName} protocol on HTTPS request.` };
    }
    return { ok: true };
  };

  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (originHeader) {
    return checkUrlHeader(originHeader, 'Origin');
  }

  const refererHeader = typeof req.headers.referer === 'string' ? req.headers.referer.trim() : '';
  if (refererHeader) {
    return checkUrlHeader(refererHeader, 'Referer');
  }

  return {
    ok: false,
    reason: 'Missing Origin and Referer headers on cookie-authenticated POST request.',
  };
}

/**
 * Authenticates an HTML web request in priority order:
 *   1. `Authorization: Bearer <token>` header (stateless client / API)
 *   2. Explicit form body token (`bodyToken`, e.g. `api_key` or `token`)
 *   3. Signed `caisson_session` cookie (enforcing same-origin CSRF on state-changing HTTP methods)
 */
export function authenticateWebRequest(
  db: Database.Database,
  req: express.Request,
  opts?: {
    bodyToken?: string;
    baseUrl?: string;
    secret?: string;
    requireCsrfOnCookie?: boolean;
    missingAuthMessage?: string;
  },
): WebAuthResult {
  if (req.headers.authorization?.startsWith('Bearer ')) {
    const agent = authenticateBearerHeader(db, req.headers.authorization);
    return { agent, authMethod: 'bearer' };
  }

  const trimmedBodyToken = typeof opts?.bodyToken === 'string' ? opts.bodyToken.trim() : '';
  if (trimmedBodyToken) {
    const agent = authenticateApiKey(db, trimmedBodyToken);
    return { agent, authMethod: 'body_token' };
  }

  const sessionAgent = resolveSessionAgent(db, req, { secret: opts?.secret });
  if (sessionAgent) {
    const method = req.method.toUpperCase();
    const isMutating = method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
    if (isMutating && opts?.requireCsrfOnCookie !== false) {
      const csrf = verifySameOriginCsrf(req, opts?.baseUrl);
      if (!csrf.ok) {
        throw new SwarmError(
          'UNAUTHORIZED',
          `Cross-site request blocked: ${csrf.reason ?? 'CSRF verification failed.'}`,
          false,
          { csrf: true },
        );
      }
    }
    return {
      agent: {
        agentId: sessionAgent.agentId,
        operatorId: sessionAgent.operatorId,
        rateLimitTier: sessionAgent.rateLimitTier,
      },
      authMethod: 'cookie',
      sessionAgent,
    };
  }

  throw new SwarmError(
    'UNAUTHORIZED',
    opts?.missingAuthMessage ?? 'Authentication required. Sign in at /me or mint a free sandbox key at /start.',
  );
}

export function isCsrfError(err: unknown): boolean {
  return err instanceof SwarmError && Boolean((err.details as Record<string, unknown> | undefined)?.csrf);
}

export interface MintedWebLoginTokenResult {
  token_id: string;
  token: string;
  login_url: string;
  expires_at: string;
  ttl_seconds: number;
  operator_id: string;
  agent_id: string;
}

/**
 * Mints a short-lived (default 60s), single-use, SHA-256-hashed web login token stored in
 * `web_login_tokens` so `caisson login` can open a 1-click authenticated `/me` browser session
 * without ever placing raw API keys in URLs.
 */
export function mintWebLoginToken(
  db: Database.Database,
  params: {
    operatorId: string;
    agentId: string;
    baseUrl?: string;
    ttlSeconds?: number;
    nowMs?: number;
  },
): MintedWebLoginTokenResult {
  const nowMs = params.nowMs ?? Date.now();
  const ttlSeconds = Math.max(10, Math.min(300, Math.floor(params.ttlSeconds ?? DEFAULT_WEB_LOGIN_TOKEN_TTL_SECONDS)));
  const createdAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlSeconds * 1000).toISOString();
  const pruneBefore = new Date(nowMs - 86_400_000).toISOString();

  const tokenId = newId('wlt');
  const rawToken = `wlt_${crypto.randomBytes(24).toString('base64url')}`;
  const tokenHash = sha256Hex(rawToken);
  const trimmedBase = (params.baseUrl ?? 'https://caisson.tools').replace(/\/+$/, '');

  db.transaction(() => {
    db.prepare(`DELETE FROM web_login_tokens WHERE expires_at < ?`).run(pruneBefore);
    db.prepare(`
      INSERT INTO web_login_tokens (id, operator_id, agent_id, token_hash, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(tokenId, params.operatorId, params.agentId, tokenHash, expiresAt, createdAt);
  })();

  return {
    token_id: tokenId,
    token: rawToken,
    login_url: `${trimmedBase}/auth/token-login?t=${encodeURIComponent(rawToken)}`,
    expires_at: expiresAt,
    ttl_seconds: ttlSeconds,
    operator_id: params.operatorId,
    agent_id: params.agentId,
  };
}

/**
 * Verifies and atomically consumes a single-use `web_login_tokens` token.
 * Returns `{ operatorId, agentId }` on first valid redemption, or `null` if unknown,
 * expired, already consumed, or if the backing agent key has been revoked.
 */
export function consumeWebLoginToken(
  db: Database.Database,
  rawToken: string | undefined | null,
  opts?: { nowIsoOverride?: string },
): { operatorId: string; agentId: string } | null {
  if (!rawToken || typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (!trimmed || trimmed.length < 16 || trimmed.length > 256) return null;

  const tokenHash = sha256Hex(trimmed);
  const now = opts?.nowIsoOverride ?? nowIso();

  return db.transaction(() => {
    const row = db
      .prepare(
        `SELECT id, operator_id, agent_id, expires_at, used_at
         FROM web_login_tokens
         WHERE token_hash = ?`,
      )
      .get(tokenHash) as
      | {
          id: string;
          operator_id: string;
          agent_id: string;
          expires_at: string;
          used_at: string | null;
        }
      | undefined;

    if (!row || row.used_at !== null || row.expires_at <= now) {
      return null;
    }

    const updated = db
      .prepare(
        `UPDATE web_login_tokens
         SET used_at = ?
         WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
      )
      .run(now, row.id, now);
    if (updated.changes !== 1) {
      return null;
    }

    const ag = db
      .prepare('SELECT id, operator_id, revoked_at FROM agent_identities WHERE id = ? AND operator_id = ?')
      .get(row.agent_id, row.operator_id) as
      | { id: string; operator_id: string; revoked_at: string | null }
      | undefined;
    if (!ag || ag.revoked_at) {
      return null;
    }

    return { operatorId: ag.operator_id, agentId: ag.id };
  })();
}

function escapeAttr(s: string): string {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Renders a compact, zero-JS signed-in status strip ("Signed in as @handle · Sign out")
 * for authenticated browser pages under strict `default-src 'none'` CSP.
 */
export function renderSignedInStripHtml(session: Pick<WebSessionAgent, 'handle' | 'atHandle'>): string {
  return [
    '<div class="session-strip" style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;padding:0.55rem 0.9rem;margin-bottom:1rem;font-size:0.88rem;color:#1e3a8a">',
    `  <span>Signed in as <strong><a href="/explore/u/${encodeURIComponent(session.handle)}" style="color:#1d4ed8">${escapeAttr(session.atHandle)}</a></strong> · No need to paste your API key on web forms.</span>`,
    '  <span style="display:inline-flex;align-items:center;gap:0.65rem;flex-wrap:wrap">',
    '    <a href="/me" style="font-weight:600;color:#1d4ed8">My Hub</a>',
    '    <form method="POST" action="/logout" style="display:inline;margin:0">',
    '      <button type="submit" style="background:transparent;border:1px solid #93c5fd;color:#1e3a8a;border-radius:6px;padding:0.2rem 0.6rem;font-size:0.8rem;font-weight:600;cursor:pointer">Sign out</button>',
    '    </form>',
    '  </span>',
    '</div>',
  ].join('\n');
}
