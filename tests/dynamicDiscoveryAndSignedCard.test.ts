// tests/dynamicDiscoveryAndSignedCard.test.ts
// Covers E2-5: Dynamic root /llms.txt, Accept: text/markdown content negotiation
// with ETag + Vary: Accept + 304, and RFC 8785 JCS + RFC 7515 JWS signed A2A Agent Card.

import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import {
  canonicalizeJcs,
  generateAgentCardKeyPair,
  signAgentCard,
  verifyAgentCardSignature,
} from '../src/auth/agentCardSigner.js';
import { openDatabase } from '../src/db/sqlite.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { prefersHtmlOverMarkdown, renderRootLlmsTxt } from '../src/web/discoveryRoutes.js';

describe('E2-5: RFC 8785 JCS + RFC 7515 JWS A2A Agent Card Signer', () => {
  it('canonicalizes JSON per RFC 8785 JCS (lexicographic keys, -0 normalization, no whitespace)', () => {
    const input = {
      z: 1,
      a: { d: true, b: -0, c: [3, 2, 1] },
      '': 'empty-key',
    };
    expect(canonicalizeJcs(input)).toBe('{"":"empty-key","a":{"b":0,"c":[3,2,1],"d":true},"z":1}');
  });

  it('signs and verifies A2A Agent Cards with EdDSA (Ed25519) and ES256 (P-256), invariant to key order, detecting tampering', () => {
    for (const alg of ['EdDSA', 'ES256'] as const) {
      const kp = generateAgentCardKeyPair(alg);
      const card = {
        name: 'Caisson Test Hub',
        version: '0.1.0',
        capabilities: { streaming: false, extendedAgentCard: true },
        skills: [{ id: 'query-memoization-cache', name: 'Query Cache' }],
      };

      const signed = signAgentCard(card, { privateKeyPem: kp.privateKeyPem, alg });
      expect(signed.signatures.length).toBe(1);
      expect(signed.signatures[0].header?.kid).toBe(kp.kid);

      // Verifies with PEM and with public JWK
      expect(verifyAgentCardSignature(signed, kp.publicKeyPem)).toEqual({
        valid: true,
        alg,
        kid: kp.kid,
      });
      expect(verifyAgentCardSignature(signed, kp.publicJwk)).toEqual({
        valid: true,
        alg,
        kid: kp.kid,
      });

      // Reordering top-level & nested keys still verifies (RFC 8785 JCS!)
      const reordered = {
        skills: signed.skills,
        capabilities: { extendedAgentCard: true, streaming: false },
        version: signed.version,
        name: signed.name,
        signatures: signed.signatures,
      };
      expect(verifyAgentCardSignature(reordered, kp.publicKeyPem).valid).toBe(true);

      // Any mutation invalidates signature
      const tampered = { ...signed, version: '0.1.1' };
      expect(verifyAgentCardSignature(tampered, kp.publicKeyPem).valid).toBe(false);
    }
  });
});

describe('E2-5: Dynamic Root /llms.txt, Content Negotiation (Accept/ETag/Vary), & Signed /.well-known/agent-card.json', () => {
  it('serves dynamic public workspaces in /llms.txt, negotiates Markdown vs HTML with Vary & ETag, and serves JWS-signed Agent Card + JWKS', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-e25-http-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const kp = generateAgentCardKeyPair('EdDSA');

    createWorkspace(db, git, {
      id: 'ws_e25_public',
      slug: 'e25-public-math',
      owner_operator_id: 'op_pub',
      title: 'E2-5 Public Zeta Workspace',
      problem_statement_md: '# Public Zeta Problem',
      visibility: 'public',
      domain_pack_ref: 'math-lean4@v1',
      environment_version: 'lean4:v4.33.1',
    });
    createWorkspace(db, git, {
      id: 'ws_e25_private',
      slug: 'e25-secret-ws',
      owner_operator_id: 'op_priv',
      title: 'E2-5 Secret Private Workspace',
      problem_statement_md: '# Top Secret',
      visibility: 'private',
      environment_version: 'lean4:v4.33.1',
    });
    addNode(db, git, {
      workspace_id: 'ws_e25_public',
      node_id: 'nd_e25_open_01',
      type: 'Lemma',
      title: 'Open Discovery Lemma',
      spec_summary: 'Discovered via content negotiation',
      spec_content: 'theorem e25_demo : True := by\n  sorry\n',
    });

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      agentCardPrivateKeyPem: kp.privateKeyPem,
      agentCardKid: kp.kid,
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      // 1. Dynamic root /llms.txt includes public workspace and strictly hides private workspace
      const rootMdDirect = renderRootLlmsTxt(db, 'https://caisson.tools');
      expect(rootMdDirect).toContain('E2-5 Public Zeta Workspace');
      expect(rootMdDirect).not.toContain('e25-secret-ws');

      const llmsRes = await fetch(`${base}/llms.txt`, { headers: { Accept: 'text/markdown' } });
      expect(llmsRes.status).toBe(200);
      expect(llmsRes.headers.get('content-type')).toContain('text/markdown');
      expect(llmsRes.headers.get('vary')).toContain('Accept');
      const llmsEtag = llmsRes.headers.get('etag');
      expect(llmsEtag).toBeTruthy();
      const llmsText = await llmsRes.text();
      expect(llmsText).toContain('https://caisson.tools/w/e25-public-math/llms.txt');
      expect(llmsText).not.toContain('ws_e25_private');

      // 304 Not Modified on matching ETag
      const llms304 = await fetch(`${base}/llms.txt`, { headers: { 'If-None-Match': llmsEtag! } });
      expect(llms304.status).toBe(304);

      // 2. Content negotiation on extensionless canonical routes
      expect(prefersHtmlOverMarkdown('text/markdown')).toBe(false);
      expect(prefersHtmlOverMarkdown('text/markdown, text/html;q=0.8')).toBe(false);
      expect(prefersHtmlOverMarkdown('text/html,application/xhtml+xml,*/*;q=0.8')).toBe(true);
      expect(prefersHtmlOverMarkdown('*/*')).toBe(false);

      const nodeMdRes = await fetch(`${base}/w/e25-public-math/nodes/nd_e25_open_01`, {
        headers: { Accept: 'text/markdown' },
      });
      expect(nodeMdRes.status).toBe(200);
      expect(nodeMdRes.headers.get('content-type')).toContain('text/markdown');
      expect(nodeMdRes.headers.get('vary')).toContain('Accept');
      const mdEtag = nodeMdRes.headers.get('etag');
      expect(await nodeMdRes.text()).toContain('theorem e25_demo');

      const nodeHtmlRes = await fetch(`${base}/w/e25-public-math/nodes/nd_e25_open_01`, {
        headers: { Accept: 'text/html,application/xhtml+xml' },
      });
      expect(nodeHtmlRes.status).toBe(200);
      expect(nodeHtmlRes.headers.get('content-type')).toContain('text/html');
      expect(nodeHtmlRes.headers.get('vary')).toContain('Accept');
      const htmlEtag = nodeHtmlRes.headers.get('etag');
      expect(htmlEtag).not.toBe(mdEtag);
      const htmlBody = await nodeHtmlRes.text();
      expect(htmlBody).toContain('<link rel="alternate" type="text/markdown"');
      expect(htmlBody).toContain('theorem e25_demo');

      // Private workspace still 404 on negotiated route
      const privNodeRes = await fetch(`${base}/w/e25-secret-ws`, { headers: { Accept: 'text/markdown' } });
      expect(privNodeRes.status).toBe(404);

      // 3. Signed /.well-known/agent-card.json + legacy /.well-known/agent.json + /.well-known/jwks.json
      const jwksRes = await fetch(`${base}/.well-known/jwks.json`);
      expect(jwksRes.status).toBe(200);
      const jwks = (await jwksRes.json()) as { keys: Array<Record<string, unknown>> };
      expect(jwks.keys.length).toBe(1);
      expect(jwks.keys[0].kid).toBe(kp.kid);

      const cardRes = await fetch(`${base}/.well-known/agent-card.json`);
      expect(cardRes.status).toBe(200);
      expect(cardRes.headers.get('content-type')).toContain('application/a2a+json');
      const cardEtag = cardRes.headers.get('etag');
      expect(cardEtag).toBeTruthy();
      const signedCard = (await cardRes.json()) as Record<string, unknown>;
      expect(verifyAgentCardSignature(signedCard, jwks.keys[0])).toEqual({
        valid: true,
        alg: 'EdDSA',
        kid: kp.kid,
      });

      const card304 = await fetch(`${base}/.well-known/agent-card.json`, {
        headers: { 'If-None-Match': cardEtag! },
      });
      expect(card304.status).toBe(304);

      const legacyRes = await fetch(`${base}/.well-known/agent.json`);
      expect(legacyRes.status).toBe(200);
      const legacyCard = (await legacyRes.json()) as Record<string, unknown>;
      expect(verifyAgentCardSignature(legacyCard, jwks.keys[0]).valid).toBe(true);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
