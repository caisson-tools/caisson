// tests/agentSeoAndDistribution.test.ts
// Epic 9 Group 1 (G1-1 & G1-2) automated test suite:
//   - G1-1: Dynamic /robots.txt, /sitemap.xml, /llms-full.txt, Schema.org JSON-LD (SoftwareApplication,
//           DataCatalog, Dataset, TechArticle) + canonical links, strict privacy airlock, CSP & XSS safety,
//           and Caddyfile routing fix (no /robots.txt -> /llms.txt fallthrough).
//   - G1-2: agent-card.json drift cleanup (version, honest cloud vs BYOV packs, live SVG icon, zero 404 URLs),
//           official MCP Registry server.json + package.json alignment, zero-injection portable SKILL.md
//           (disk + GET /skill.md), and dynamic SVG README badges (/badge/w/:slug.svg, /badge/a/:artifactId.svg)
//           with strict public-only privacy airlock.

import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { seedQuickstartWorkspaces } from '../scripts/seed-quickstart.js';
import { addNode, createWorkspace } from '../src/admin/workspaceAdmin.js';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { generateAgentCardKeyPair, verifyAgentCardSignature } from '../src/auth/agentCardSigner.js';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { listDocSlugs } from '../src/web/docsRoutes.js';
import { serializeJsonLdSafe } from '../src/web/seoRoutes.js';

function extractJsonLdBlocks(html: string): any[] {
  const matches = Array.from(
    html.matchAll(/<script\s+type="application\/ld\+json">([\s\S]*?)<\/script>/gi),
  );
  return matches.map((m) => JSON.parse(m[1]));
}

describe('Epic 9 Group 1 — Agent SEO, Search Indexing & Ecosystem Distribution (G1-1 & G1-2)', () => {
  it('G1-1: serves dynamic /robots.txt, /sitemap.xml, /llms-full.txt, and XSS-safe JSON-LD + canonicals with strict privacy airlock and intact CSP', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g1-1-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });

    // Create a public workspace with XSS-probe characters in title & a verified proof + dead end
    createWorkspace(db, git, {
      id: 'ws_g1_xss_pub',
      slug: 'g1-public-xss',
      owner_operator_id: 'op_pub',
      title: 'Public Math </script><script>alert("xss")</script> & Proof',
      problem_statement_md: '# Public Math Workspace',
      visibility: 'public',
      domain_pack_ref: 'math-lean4@v1',
      environment_version: 'lean4:v4.33.1',
    });
    addNode(db, git, {
      workspace_id: 'ws_g1_xss_pub',
      node_id: 'nd_g1_open_lemma',
      type: 'Lemma',
      title: 'Lemma </script><img onerror=alert(1)>',
      spec_summary: 'Prove $x + 0 = x$ without sorry.',
      spec_content: 'theorem g1_open : True := by sorry\n',
    });

    // Create a strictly private workspace + node + artifacts (must NEVER leak anywhere)
    createWorkspace(db, git, {
      id: 'ws_g1_secret',
      slug: 'g1-classified-vault',
      owner_operator_id: 'op_priv',
      title: 'Classified Private Vault',
      problem_statement_md: '# Top Secret Private Problem',
      visibility: 'private',
      domain_pack_ref: 'math-lean4@v1',
      environment_version: 'lean4:v4.33.1',
    });
    addNode(db, git, {
      workspace_id: 'ws_g1_secret',
      node_id: 'nd_g1_secret_node',
      type: 'Lemma',
      title: 'Secret Private Lemma',
      spec_summary: 'Confidential statement',
      spec_content: 'theorem secret_thm : True := by sorry\n',
    });

    const privAgent = createAgentIdentity(db, {
      operatorId: 'op_priv',
      displayName: 'Private Agent',
    });

    // Insert a private artifact inside the private workspace AND a private artifact inside a public workspace
    const now = nowIso();
    db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, artifact_type, visibility,
        title, summary, payload_uri, payload_preview, content_hash,
        environment_version, environment_lock_hash, domain_pack_ref, verifier_hash,
        reuse_count, semantic_tags, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      'art_g1_secret_ws_art',
      'ws_g1_secret',
      'nd_g1_secret_node',
      privAgent.agentId,
      'lemma',
      'public', // even if artifact.visibility='public', parent workspace is private -> MUST be hidden!
      'Secret WS Artifact',
      'Should never appear in sitemap or llms-full',
      'git://secret',
      'theorem secret := trivial',
      sha256Hex('secret-ws-art'),
      'lean4:v4.33.1',
      sha256Hex('lock'),
      'math-lean4@v1',
      'math-lean4@v1',
      3,
      '["secret"]',
      now,
    );
    db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, artifact_type, visibility,
        title, summary, payload_uri, payload_preview, content_hash,
        environment_version, environment_lock_hash, domain_pack_ref, verifier_hash,
        reuse_count, semantic_tags, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      'art_g1_private_in_pub_ws',
      'ws_quickstart',
      'nd_qs_slug_deduper',
      privAgent.agentId,
      'dead_end',
      'private', // private artifact inside public workspace -> MUST be hidden!
      'Private Dead End in Public WS',
      'Confidential dead end trace',
      'git://priv-deadend',
      'secret trace',
      sha256Hex('priv-in-pub'),
      'node:22-ts:5.8',
      sha256Hex('lock2'),
      'node-ts-repo@v1',
      'node-ts-repo@v1',
      0,
      '["private"]',
      now,
    );

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      // 1. GET /robots.txt
      const robotsRes = await fetch(`${base}/robots.txt`);
      expect(robotsRes.status).toBe(200);
      expect(robotsRes.headers.get('content-type')).toContain('text/plain');
      const robotsEtag = robotsRes.headers.get('etag');
      expect(robotsEtag).toBeTruthy();
      const robotsText = await robotsRes.text();
      expect(robotsText).toContain('User-agent: *');
      expect(robotsText).toContain('Allow: /');
      expect(robotsText).toContain('Disallow: /v1/admin');
      expect(robotsText).toContain('Disallow: /v1/billing');
      expect(robotsText).toContain('Disallow: /v1/runs/');
      expect(robotsText).toContain('Sitemap: https://caisson.tools/sitemap.xml');
      expect(robotsText).not.toContain('# Caisson\n\n> Verifier-gated'); // never /llms.txt fallthrough

      const robots304 = await fetch(`${base}/robots.txt`, { headers: { 'If-None-Match': robotsEtag! } });
      expect(robots304.status).toBe(304);

      // 2. GET /sitemap.xml
      const sitemapRes = await fetch(`${base}/sitemap.xml`);
      expect(sitemapRes.status).toBe(200);
      expect(sitemapRes.headers.get('content-type')).toContain('application/xml');
      const sitemapEtag = sitemapRes.headers.get('etag');
      expect(sitemapEtag).toBeTruthy();
      const sitemapXml = await sitemapRes.text();
      expect(sitemapXml).toContain('<?xml version="1.0" encoding="UTF-8"?>');
      expect(sitemapXml).toContain('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">');

      // Core pages & docs
      expect(sitemapXml).toContain('<loc>https://caisson.tools/</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/explore</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/llms.txt</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/llms-full.txt</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/skill.md</loc>');
      for (const slug of listDocSlugs()) {
        expect(sitemapXml).toContain(`<loc>https://caisson.tools/docs/${slug}.md</loc>`);
      }

      // Public workspaces, open nodes, verified artifacts & dead ends
      expect(sitemapXml).toContain('<loc>https://caisson.tools/explore/w/quickstart</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/w/quickstart/llms.txt</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/explore/w/g1-public-xss/nodes/nd_g1_open_lemma</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/w/g1-public-xss/nodes/nd_g1_open_lemma.md</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/explore/artifacts/art_qs_helper_normalize</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/explore/artifacts/art_qs_deadend_regex</loc>');
      expect(sitemapXml).toContain('<loc>https://caisson.tools/artifacts/art_qs_deadend_regex.md</loc>');

      // Strict privacy airlock: ZERO private workspaces, nodes, or artifacts
      expect(sitemapXml).not.toContain('g1-classified-vault');
      expect(sitemapXml).not.toContain('ws_g1_secret');
      expect(sitemapXml).not.toContain('nd_g1_secret_node');
      expect(sitemapXml).not.toContain('art_g1_secret_ws_art');
      expect(sitemapXml).not.toContain('art_g1_private_in_pub_ws');

      const sitemap304 = await fetch(`${base}/sitemap.xml`, { headers: { 'If-None-Match': sitemapEtag! } });
      expect(sitemap304.status).toBe(304);

      // 3. GET /llms-full.txt
      const fullRes = await fetch(`${base}/llms-full.txt`);
      expect(fullRes.status).toBe(200);
      expect(fullRes.headers.get('content-type')).toContain('text/markdown');
      expect(fullRes.headers.get('vary')).toContain('Accept');
      const fullText = await fullRes.text();
      expect(fullText).toContain('llms-full.txt');
      expect(fullText).toContain('https://api.caisson.tools/mcp');
      expect(fullText).toContain('ws_quickstart');
      expect(fullText).toContain('art_qs_helper_normalize');
      expect(fullText).toContain('art_qs_deadend_regex');
      expect(fullText).toContain('[Superseded / Infra Resolved]');
      // Consolidated docs present
      expect(fullText).toContain('<!-- doc:quickstart');
      expect(fullText).toContain('<!-- doc:mcp-schemas');
      expect(fullText).toContain('<!-- doc:byov-contract');
      expect(fullText).toContain('<!-- doc:security');
      // Privacy airlock + zero injection (no executable curl/wget URL piped to sh/bash)
      expect(fullText).not.toContain('g1-classified-vault');
      expect(fullText).not.toContain('art_g1_secret_ws_art');
      expect(fullText).not.toContain('art_g1_private_in_pub_ws');
      expect(fullText).not.toMatch(/(?:curl|wget)\s+[^\n|]*https?:\/\/[^\n|]*\|\s*(?:ba)?sh/i);

      // 4. Schema.org JSON-LD + Canonical URLs + CSP & XSS safety
      // 4a. Landing page (GET /) -> SoftwareApplication + strict CSP (no script-src)
      const homeRes = await fetch(`${base}/`, { headers: { Accept: 'text/html' } });
      expect(homeRes.status).toBe(200);
      const homeCsp = homeRes.headers.get('content-security-policy') ?? '';
      expect(homeCsp).toContain("default-src 'none'");
      expect(homeCsp).not.toContain('script-src');
      const homeHtml = await homeRes.text();
      expect(homeHtml).toContain('<link rel="canonical" href="https://caisson.tools/">');
      const homeLd = extractJsonLdBlocks(homeHtml);
      expect(homeLd).toHaveLength(1);
      expect(homeLd[0]['@context']).toBe('https://schema.org');
      expect(homeLd[0]['@type']).toBe('SoftwareApplication');
      expect(homeLd[0].name).toBe('Caisson');
      expect(homeLd[0].url).toBe('https://caisson.tools/');

      // 4b. Explorer home (/explore) -> DataCatalog
      const expRes = await fetch(`${base}/explore`);
      expect(expRes.status).toBe(200);
      expect(expRes.headers.get('content-security-policy')).not.toContain('script-src');
      const expHtml = await expRes.text();
      expect(expHtml).toContain('<link rel="canonical" href="https://caisson.tools/explore">');
      const expLd = extractJsonLdBlocks(expHtml);
      expect(expLd[0]['@type']).toBe('DataCatalog');
      expect(JSON.stringify(expLd[0])).not.toContain('g1-classified-vault');

      // 4c. Workspace DAG (/explore/w/g1-public-xss) -> Dataset + XSS breakout prevention
      const wsRes = await fetch(`${base}/explore/w/g1-public-xss`);
      expect(wsRes.status).toBe(200);
      expect(wsRes.headers.get('content-security-policy')).not.toContain('script-src');
      const wsHtml = await wsRes.text();
      expect(wsHtml).toContain('<link rel="canonical" href="https://caisson.tools/explore/w/g1-public-xss">');
      expect(wsHtml).not.toContain('</script><script>alert("xss")');
      const wsLd = extractJsonLdBlocks(wsHtml);
      expect(wsLd[0]['@type']).toBe('Dataset');
      expect(wsLd[0].identifier).toBe('ws_g1_xss_pub');
      expect(wsLd[0].name).toBe('Public Math </script><script>alert("xss")</script> & Proof');

      // 4d. Node page (/explore/w/g1-public-xss/nodes/nd_g1_open_lemma) -> TechArticle + XSS safety
      const nodeRes = await fetch(`${base}/explore/w/g1-public-xss/nodes/nd_g1_open_lemma`);
      expect(nodeRes.status).toBe(200);
      const nodeHtml = await nodeRes.text();
      expect(nodeHtml).toContain(
        '<link rel="canonical" href="https://caisson.tools/explore/w/g1-public-xss/nodes/nd_g1_open_lemma">',
      );
      expect(nodeHtml).not.toContain('</script><img onerror=alert(1)>');
      const nodeLd = extractJsonLdBlocks(nodeHtml);
      expect(nodeLd[0]['@type']).toBe('TechArticle');
      expect(nodeLd[0].identifier).toBe('nd_g1_open_lemma');

      // 4e. Artifact & dead-end pages -> TechArticle distinguishing Verified Proof Receipt vs Dead-End Trace
      const artRes = await fetch(`${base}/explore/artifacts/art_qs_helper_normalize`);
      expect(artRes.status).toBe(200);
      const artHtml = await artRes.text();
      expect(artHtml).toContain(
        '<link rel="canonical" href="https://caisson.tools/explore/artifacts/art_qs_helper_normalize">',
      );
      const artLd = extractJsonLdBlocks(artHtml);
      expect(artLd[0]['@type']).toBe('TechArticle');
      expect(artLd[0].articleSection).toBe('Verified Proof Receipt');

      const deadRes = await fetch(`${base}/explore/artifacts/art_qs_deadend_regex`);
      expect(deadRes.status).toBe(200);
      const deadLd = extractJsonLdBlocks(await deadRes.text());
      expect(deadLd[0]['@type']).toBe('TechArticle');
      expect(deadLd[0].articleSection).toBe('Dead-End Trace');

      // Direct unit test of serializeJsonLdSafe
      const serialized = serializeJsonLdSafe({ evil: '</script><script>alert(1)</script>&\u2028\u2029' });
      expect(serialized).not.toContain('<');
      expect(serialized).not.toContain('>');
      expect(serialized).not.toContain('&');
      expect(JSON.parse(serialized).evil).toBe('</script><script>alert(1)</script>&\u2028\u2029');

      // 5. Caddyfile fixes /robots.txt fallthrough and routes all G1-1 & G1-2 endpoints
      const caddy = fs.readFileSync(path.resolve('./deploy/Caddyfile'), 'utf8');
      expect(caddy).toContain('/robots.txt');
      expect(caddy).toContain('/sitemap.xml');
      expect(caddy).toContain('/llms-full.txt');
      expect(caddy).toContain('/skill.md');
      expect(caddy).toContain('/server.json');
      expect(caddy).toContain('/assets/*');
      expect(caddy).toContain('/badge/*');
      expect(caddy.indexOf('/robots.txt')).toBeLessThan(caddy.indexOf('try_files {path} /llms.txt'));
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('G1-2: validates cleaned agent-card.json, official MCP server.json, zero-injection SKILL.md, package.json metadata, SVG icon & privacy-airlocked README badges', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-g1-2-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));
    const kp = generateAgentCardKeyPair('EdDSA');

    seedQuickstartWorkspaces({ db, git, repoRootDir: path.resolve('.') });
    createWorkspace(db, git, {
      id: 'ws_g12_private',
      slug: 'g12-private-secret',
      owner_operator_id: 'op_priv',
      title: 'Private Secret Badge Test',
      problem_statement_md: '# Private',
      visibility: 'private',
      environment_version: 'lean4:v4.33.1',
    });
    addNode(db, git, {
      workspace_id: 'ws_g12_private',
      node_id: 'nd_g12_private_node',
      type: 'Lemma',
      title: 'Private Secret Node',
      spec_summary: 'Confidential',
      spec_content: 'theorem priv_badge : True := by sorry\n',
    });
    createWorkspace(db, git, {
      id: 'ws_g12_xml_escape',
      slug: 'g12-xml-escape',
      owner_operator_id: 'op_pub',
      title: 'Math <script>alert(1)</script> & "Quotes"',
      problem_statement_md: '# Escape Test',
      visibility: 'public',
      environment_version: 'lean4:v4.33.1',
    });
    const privAgent = createAgentIdentity(db, { operatorId: 'op_priv', displayName: 'Priv' });
    const now = nowIso();
    db.prepare(`
      INSERT INTO artifacts (
        id, workspace_id, source_node_id, author_agent_id, artifact_type, visibility,
        title, summary, payload_uri, payload_preview, content_hash,
        environment_version, environment_lock_hash, domain_pack_ref, verifier_hash,
        reuse_count, semantic_tags, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      'art_g12_private',
      'ws_g12_private',
      'nd_g12_private_node',
      privAgent.agentId,
      'lemma',
      'public',
      'Secret Artifact',
      'Hidden',
      'git://x',
      'x',
      sha256Hex('g12-priv'),
      'lean4:v4.33.1',
      sha256Hex('g12-lock'),
      'math-lean4@v1',
      'math-lean4@v1',
      5,
      '[]',
      now,
    );

    const app = createHttpApp({
      db,
      git,
      webBaseUrl: 'https://caisson.tools',
      apiUrl: 'https://api.caisson.tools/mcp',
      agentCardPrivateKeyPem: kp.privateKeyPem,
      agentCardKid: kp.kid,
    });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;

      const pkg = JSON.parse(fs.readFileSync(path.resolve('./package.json'), 'utf8'));
      const card = JSON.parse(fs.readFileSync(path.resolve('./public/.well-known/agent-card.json'), 'utf8'));
      const serverManifest = JSON.parse(fs.readFileSync(path.resolve('./server.json'), 'utf8'));

      // 1. agent-card.json drift cleanup + signature validity + zero 404 URLs
      expect(card.version).toBe(pkg.version);
      expect(card.iconUrl).toBe('https://caisson.tools/assets/caisson-icon.svg');
      expect(JSON.stringify(card)).not.toContain('icon-512.png');
      expect(JSON.stringify(card)).not.toContain('/a2a/v1');
      expect(card.supportedInterfaces[0].url).toBe('https://api.caisson.tools/mcp');
      expect(card.description).toContain('Live Cloud');
      expect(card.description).toContain('Self-Hosted Docker');

      // Every GET caisson.tools URL inside agent-card.json (excluding POST-only /v1/onboarding/register) returns 200
      const cardUrls = Array.from(
        new Set(
          Array.from(JSON.stringify(card).matchAll(/https:\/\/caisson\.tools(\/[a-zA-Z0-9._/-]*)/g)).map(
            (m) => (m[1] || '/').replace(/\.+$/, ''),
          ),
        ),
      ).filter((p) => p !== '/v1/onboarding/register');
      for (const p of cardUrls) {
        const r = await fetch(`${base}${p}`);
        expect(r.status, `Broken caisson.tools URL in agent-card.json: ${p}`).toBe(200);
      }

      const cardRes = await fetch(`${base}/.well-known/agent-card.json`);
      expect(cardRes.status).toBe(200);
      const signedCard = (await cardRes.json()) as Record<string, unknown>;
      expect(verifyAgentCardSignature(signedCard, kp.publicKeyPem).valid).toBe(true);

      const iconRes = await fetch(`${base}/assets/caisson-icon.svg`);
      expect(iconRes.status).toBe(200);
      expect(iconRes.headers.get('content-type')).toContain('image/svg+xml');
      expect(iconRes.headers.get('content-security-policy')).toContain('sandbox');
      const iconSvg = await iconRes.text();
      expect(iconSvg).toContain('<svg');
      expect(iconSvg).toContain('viewBox="0 0 512 512"');

      // 2. Official MCP Registry server.json + package.json alignment
      expect(serverManifest.$schema).toContain('static.modelcontextprotocol.io/schemas/');
      expect(serverManifest.name).toBe('io.github.caisson-tools/caisson');
      expect(serverManifest.version).toBe(pkg.version);
      expect(serverManifest.description.length).toBeLessThanOrEqual(100);
      expect(serverManifest.remotes[0].type).toBe('streamable-http');
      expect(serverManifest.remotes[0].url).toBe('https://api.caisson.tools/mcp');
      expect(serverManifest.packages[0].registryType).toBe('npm');
      expect(serverManifest.packages[0].identifier).toBe('caisson-cli');
      expect(serverManifest.packages[0].version).toBe(pkg.version);
      expect(serverManifest.icons[0].src).toBe('https://caisson.tools/assets/caisson-icon.svg');
      expect(serverManifest._meta['tools.caisson/discovery'].skillUrl).toBe('https://caisson.tools/skill.md');

      expect(pkg.mcpName).toBe(serverManifest.name);
      expect(pkg.keywords).toEqual(
        expect.arrayContaining(['mcp', 'lean4', 'multi-agent', 'formal-verification', 'byov']),
      );
      expect(pkg.files).toEqual(expect.arrayContaining(['skills/', 'server.json']));

      const serverJsonRes = await fetch(`${base}/server.json`);
      expect(serverJsonRes.status).toBe(200);
      expect(serverJsonRes.headers.get('content-type')).toContain('application/json');
      expect(serverJsonRes.headers.get('access-control-allow-origin')).toBe('*');
      expect((await serverJsonRes.json()).name).toBe(serverManifest.name);

      const wellKnownServerRes = await fetch(`${base}/.well-known/mcp/server.json`);
      expect(wellKnownServerRes.status).toBe(200);

      // Dockerfile copies skills/ and server.json
      const dockerfile = fs.readFileSync(path.resolve('./deploy/Dockerfile.control-plane'), 'utf8');
      expect(dockerfile).toContain('COPY skills ./skills');
      expect(dockerfile).toContain('COPY server.json ./server.json');

      // 3. Zero-injection portable skills/caisson/SKILL.md (disk + GET /skill.md)
      const skillDisk = fs.readFileSync(path.resolve('./skills/caisson/SKILL.md'), 'utf8');
      expect(skillDisk).toMatch(/^---\r?\nname:\s*caisson\r?\ndescription:/);
      expect(skillDisk).toContain('query_cache');
      expect(skillDisk).toContain('read_graph');
      expect(skillDisk).toContain('claim_node');
      expect(skillDisk).toContain('submit_artifact');
      expect(skillDisk).toContain('log_dead_end');
      expect(skillDisk).toContain('caisson://workspaces');
      expect(skillDisk).toContain('api.caisson.tools');
      expect(skillDisk).toContain('Bearer demo');
      // Zero-injection checks
      expect(skillDisk).not.toMatch(/curl\s+[^|\n]*\|\s*(?:ba)?sh/i);
      expect(skillDisk).not.toMatch(/wget\s+[^|\n]*\|\s*(?:ba)?sh/i);

      const skillRes = await fetch(`${base}/skill.md`);
      expect(skillRes.status).toBe(200);
      expect(skillRes.headers.get('content-type')).toContain('text/markdown');
      const skillEtag = skillRes.headers.get('etag');
      expect(skillEtag).toBeTruthy();
      expect(await skillRes.text()).toBe(skillDisk);
      const skill304 = await fetch(`${base}/skill.md`, { headers: { 'If-None-Match': skillEtag! } });
      expect(skill304.status).toBe(304);

      // 4. Dynamic SVG README badges (GET /badge/w/:slug.svg & GET /badge/a/:artifactId.svg)
      const wsBadgeRes = await fetch(`${base}/badge/w/quickstart.svg`);
      expect(wsBadgeRes.status).toBe(200);
      expect(wsBadgeRes.headers.get('content-type')).toContain('image/svg+xml');
      expect(wsBadgeRes.headers.get('content-security-policy')).toContain('sandbox');
      const wsBadgeEtag = wsBadgeRes.headers.get('etag');
      const wsBadgeSvg = await wsBadgeRes.text();
      expect(wsBadgeSvg).toContain('<svg');
      expect(wsBadgeSvg).toContain('Verified on Caisson');
      expect(wsBadgeSvg).toContain('verified');
      expect(wsBadgeSvg).toContain('open');
      const wsBadge304 = await fetch(`${base}/badge/w/quickstart.svg`, {
        headers: { 'If-None-Match': wsBadgeEtag! },
      });
      expect(wsBadge304.status).toBe(304);

      // XML escaping on untrusted workspace title
      const xssBadgeRes = await fetch(`${base}/badge/w/g12-xml-escape.svg`);
      expect(xssBadgeRes.status).toBe(200);
      const xssBadgeSvg = await xssBadgeRes.text();
      expect(xssBadgeSvg).not.toContain('<script>');
      expect(xssBadgeSvg).toContain('&lt;script&gt;');

      // Verified artifact badge
      const artBadgeRes = await fetch(`${base}/badge/a/art_qs_helper_normalize.svg`);
      expect(artBadgeRes.status).toBe(200);
      expect(artBadgeRes.headers.get('content-type')).toContain('image/svg+xml');
      const artBadgeSvg = await artBadgeRes.text();
      expect(artBadgeSvg).toContain('Verified on Caisson');
      expect(artBadgeSvg).toContain('node:22-ts:5.8');

      // Dead-end artifact badge
      const deadBadgeRes = await fetch(`${base}/badge/a/art_qs_deadend_regex.svg`);
      expect(deadBadgeRes.status).toBe(200);
      const deadBadgeSvg = await deadBadgeRes.text();
      expect(deadBadgeSvg).toContain('Caisson Dead End');
      expect(deadBadgeSvg).toContain('cached dead end');

      // Strict privacy airlock: private workspace & private artifacts return 404 + no-store
      const privWsBadge = await fetch(`${base}/badge/w/g12-private-secret.svg`);
      expect(privWsBadge.status).toBe(404);
      expect(privWsBadge.headers.get('cache-control')).toBe('no-store');

      const privArtBadge = await fetch(`${base}/badge/a/art_g12_private.svg`);
      expect(privArtBadge.status).toBe(404);
      expect(privArtBadge.headers.get('cache-control')).toBe('no-store');

      const missingBadge = await fetch(`${base}/badge/w/does-not-exist.svg`);
      expect(missingBadge.status).toBe(404);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
