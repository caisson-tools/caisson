// [PROTECTED PATH] HMAC-SHA256 BYOV webhook dispatcher with DNS SSRF protection.
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { VerifierResultSchema, type VerifierResult } from '../types/schemas.js';

const MAX_RESPONSE_BYTES = 128 * 1024;

function isBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) return true; // 10.0.0.0/8
    if (parts[0] === 127) return true; // loopback
    if (parts[0] === 169 && parts[1] === 254) return true; // link-local / cloud metadata
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true; // 172.16.0.0/12
    if (parts[0] === 192 && parts[1] === 168) return true; // 192.168.0.0/16
    if (parts[0] === 0) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('::ffff:127.');
  }
  return true;
}

export async function assertSafeWebhookUrl(rawUrl: string, allowInsecure = false): Promise<URL> {
  const url = new URL(rawUrl);
  if (!allowInsecure && url.protocol !== 'https:') {
    throw new Error('BYOV webhook URL must use HTTPS');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error(`Unsupported webhook protocol: ${url.protocol}`);
  }
  if (!allowInsecure) {
    const records = await dns.lookup(url.hostname, { all: true });
    if (records.length === 0 || records.some((r) => isBlockedIp(r.address))) {
      throw new Error(`Webhook hostname ${url.hostname} resolved to a blocked private/link-local IP`);
    }
  }
  return url;
}

export async function dispatchByovWebhook(params: {
  webhookUrl: string;
  webhookSecret: string;
  payload: Record<string, unknown>;
  runId: string;
  allowInsecure?: boolean;
}): Promise<{ mode: 'sync'; result: VerifierResult } | { mode: 'async' }> {
  const url = await assertSafeWebhookUrl(params.webhookUrl, params.allowInsecure);
  const rawBody = JSON.stringify(params.payload);
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const sig = crypto
    .createHmac('sha256', params.webhookSecret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);

  try {
    const res = await fetch(url, {
      method: 'POST',
      redirect: 'error', // Disallow HTTP redirects per 04 §3.3
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        'X-Caisson-Delivery-Id': params.runId,
        'X-Caisson-Timestamp': timestamp,
        'X-Caisson-Signature-256': `sha256=${sig}`,
      },
      body: rawBody,
    });

    if (res.status === 202) {
      return { mode: 'async' };
    }

    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_RESPONSE_BYTES) {
      return {
        mode: 'sync',
        result: { status: 'error', score: 0, deterministic: false, metrics: { http_status: res.status }, logs: 'Webhook response exceeded 128 KB cap' },
      };
    }

    if (res.status !== 200) {
      return {
        mode: 'sync',
        result: {
          status: 'error',
          deterministic: false,
          score: 0,
          metrics: { http_status: res.status },
          logs: `Webhook returned HTTP ${res.status}: ${buf.toString('utf8').slice(0, 2000)}`,
        },
      };
    }

    const parsed = VerifierResultSchema.parse(JSON.parse(buf.toString('utf8')));
    return { mode: 'sync', result: parsed };
  } catch (err) {
    return {
      mode: 'sync',
      result: {
        status: 'error',
        deterministic: false,
        score: 0,
        metrics: { webhook_error: true },
        logs: `Webhook dispatch failed: ${err instanceof Error ? err.message : String(err)}`,
      },
    };
  } finally {
    clearTimeout(timer);
  }
}
