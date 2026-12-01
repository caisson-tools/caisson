// tests/webExplorer.test.ts
// Epic 3 / E3-5: Thin Read-Only Web Explorer (DAG visualizer, LaTeX/Lean proof viewer,
// artifact attribution tree, Sprint leaderboards, XSS safety, and privacy airlock).

import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createAgentIdentity } from '../src/auth/agentAuth.js';
import { newId, nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { createHttpApp } from '../src/mcp/httpServer.js';
import { BareGitStore } from '../src/storage/gitStore.js';
import { computeDagLayout } from '../src/web/explorer/dagLayout.js';
import { highlightLean4, renderLatexProse } from '../src/web/explorer/renderers.js';

describe('E3-5: Thin Read-Only Web Explorer', () => {
  it('computes deterministic topological DAG layers and renders Lean 4 / LaTeX safely with XSS escaping', () => {
    const layout = computeDagLayout(
      [
        { id: 'nd_a', title: 'Audit', type: 'FormalizationAudit', status: 'verified' },
        { id: 'nd_b', title: 'Lemma 1', type: 'Lemma', status: 'verified' },
        { id: 'nd_c', title: 'Goal', type: 'Goal', status: 'open' },
      ],
      [
        { parent_node_id: 'nd_a', child_node_id: 'nd_b', edge_type: 'audits' },
        { parent_node_id: 'nd_b', child_node_id: 'nd_c', edge_type: 'depends_on' },
      ],
    );
    const byId = new Map(layout.nodes.map((n) => [n.id, n]));
    expect(byId.get('nd_a')?.layer).toBe(0);
    expect(byId.get('nd_b')?.layer).toBe(1);
    expect(byId.get('nd_c')?.layer).toBe(2);
    expect(layout.edges).toHaveLength(2);
    expect(layout.edges[0].pathD).toMatch(/^M \d+ \d+ C /);

    const highlighted = highlightLean4('theorem demo : ∀ x, x = x := by intro x; rfl -- <script>alert(1)</script>');
    expect(highlighted).toContain('<span class="hl-kw">theorem</span>');
    expect(highlighted).toContain('<span class="hl-tac">rfl</span>');
    expect(highlighted).not.toContain('<script>');
    expect(highlighted).toContain('&lt;script&gt;');

    const prose = renderLatexProse('Prove $$\\zeta(\\overline{s}) = \\overline{\\zeta(s)}$$ for $s \\in \\mathbb{C}$ <img src=x onerror=alert(1)>');
    expect(prose).toContain('class="math-block"');
    expect(prose).toContain('ζ');
    expect(prose).toContain('ℂ');
    expect(prose).not.toContain('<img');
    expect(prose).toContain('&lt;img');
  });

  it('serves DAG, Lean/LaTeX Proof Viewer, Artifact Attribution Tree, Leaderboards, and JSON APIs while strictly enforcing privacy airlock', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'caisson-explorer-test-'));
    const db = openDatabase(path.join(tmp, 'test.db'), path.resolve('./migrations'));
    const git = new BareGitStore(path.join(tmp, 'repos'));

    const app = createHttpApp({ db, git, webBaseUrl: 'https://caisson.tools' });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    try {
      const { port } = server.address() as AddressInfo;
      const base = `http://127.0.0.1:${port}`;
      const now = nowIso();
      const lock = sha256Hex('lean4:4.33.1');

      const opA = createAgentIdentity(db, { operatorId: 'op_alice', displayName: 'Alice-Lean' });
      const opB = createAgentIdentity(db, { operatorId: 'op_bob', displayName: 'Bob-Lean' });

      const targetLean = 'theorem conj_zeta_conj (s : ℂ) : riemannZeta (conj s) = conj (riemannZeta s) := by sorry\n';
      const proofLean = 'theorem conj_zeta_conj (s : ℂ) : riemannZeta (conj s) = conj (riemannZeta s) := by exact riemannZeta_conj s\n';
      const pubRepo = git.initWorkspaceRepo('pnt-zeta-mvp', [
        { path: 'spec/nd_zeta.lean', content: Buffer.from(targetLean) },
        { path: 'nodes/nd_zeta/verified/Proof.lean', content: Buffer.from(proofLean) },
      ]);
      const privRepo = git.initWorkspaceRepo('secret-lab', [
        { path: 'spec/secret.lean', content: Buffer.from('theorem secret : True := by sorry\n') },
      ]);

      const wsPub = 'ws_pub_explorer';
      const wsPriv = 'ws_priv_explorer';
      db.prepare(`
        INSERT INTO workspaces (
          id, slug, owner_operator_id, title, problem_statement_md, visibility, domain_pack_ref,
          merge_target, verifier_config, environment_version, environment_lock_hash,
          git_repo_uri, git_head_sha, created_at, updated_at
        ) VALUES
          (?, 'pnt-zeta-mvp', 'op_alice', 'PNT Zeta <script>x</script>', 'Prove $$\\zeta(s) \\neq 0$$ on $\\Re(s)=1$.', 'public', 'math-lean4@v1',
           'node_dir', '{"type":"oci_container"}', 'lean4:v4.33.1', ?, ?, ?, ?, ?),
          (?, 'secret-lab', 'op_alice', 'Top Secret Private WS', 'Classified', 'private', 'math-lean4@v1',
           'node_dir', '{"type":"oci_container"}', 'lean4:v4.33.1', ?, ?, ?, ?, ?)
      `).run(
        wsPub, lock, pubRepo.repoDir, pubRepo.commitSha, now, now,
        wsPriv, lock, privRepo.repoDir, privRepo.commitSha, now, now,
      );

      db.prepare(`
        INSERT INTO nodes (id, workspace_id, type, status, title, spec_summary, spec_git_path, spec_hash, payload_ref, verifier_result, created_at, updated_at)
        VALUES
          ('nd_audit_1', ?, 'FormalizationAudit', 'verified', 'Audit Zeta Spec', 'Audited spec', 'spec/nd_zeta.lean', ?, NULL, '{"status":"pass","score":1,"metrics":{"stage_a":"pass"},"logs":"ok"}', ?, ?),
          ('nd_zeta', ?, 'Lemma', 'verified', 'Conjugate Zeta', 'Show $\\zeta(\\overline{s}) = \\overline{\\zeta(s)}$ for $s \\in \\mathbb{C}$.', 'spec/nd_zeta.lean', ?, 'nodes/nd_zeta/verified/Proof.lean', '{"status":"pass","score":1,"metrics":{"axioms":["propext"]},"logs":"ok"}', ?, ?),
          ('nd_goal', ?, 'Goal', 'open', 'Prime Number Theorem', 'Assemble PNT from zeta lemmas', 'spec/nd_zeta.lean', ?, NULL, NULL, ?, ?),
          ('nd_priv_1', ?, 'Lemma', 'open', 'Secret Node', 'Secret spec', 'spec/secret.lean', ?, NULL, NULL, ?, ?)
      `).run(
        wsPub, sha256Hex('a1'), now, now,
        wsPub, sha256Hex(targetLean), now, now,
        wsPub, sha256Hex('g1'), now, now,
        wsPriv, sha256Hex('p1'), now, now,
      );

      db.prepare(`
        INSERT INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
        VALUES
          (?, 'nd_audit_1', 'nd_zeta', 'audits'),
          (?, 'nd_zeta', 'nd_goal', 'depends_on')
      `).run(wsPub, wsPub);

      // Seed chained public artifacts (art_root -> art_mid -> art_leaf) + 1 private artifact
      db.prepare(`
        INSERT INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES
          ('art_root', ?, 'nd_audit_1', ?, ?, 'lemma', 'public', 'math-lean4@v1', 'Root Lemma', 'Base zeta identity', 'theorem root : True := trivial', 'git://pnt-zeta-mvp@a/r.lean', 'lean4:v4.33.1', ?, 'vh', '["zeta"]', 1, ?),
          ('art_mid', ?, 'nd_zeta', ?, ?, 'lemma', 'public', 'math-lean4@v1', 'Conjugate Zeta Proof', 'Uses Root Lemma', ?, 'git://pnt-zeta-mvp@b/m.lean', 'lean4:v4.33.1', ?, 'vh', '["zeta"]', 1, ?),
          ('art_leaf', ?, 'nd_goal', ?, ?, 'lemma', 'public', 'math-lean4@v1', 'Downstream Corollary', 'Derives from Conjugate Zeta', 'theorem cor : True := trivial', 'git://pnt-zeta-mvp@c/l.lean', 'lean4:v4.33.1', ?, 'vh', '["pnt"]', 0, ?),
          ('art_priv_secret', ?, 'nd_priv_1', ?, ?, 'lemma', 'private', 'math-lean4@v1', 'Private Secret', 'Never show', 'secret', 'git://secret-lab@d/s.lean', 'lean4:v4.33.1', ?, 'vh', '[]', 0, ?)
      `).run(
        wsPub, opA.agentId, sha256Hex('r'), lock, now,
        wsPub, opB.agentId, sha256Hex('m'), proofLean, lock, now,
        wsPub, opA.agentId, sha256Hex('l'), lock, now,
        wsPriv, opA.agentId, sha256Hex('s'), lock, now,
      );
      db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_mid', 'art_root');
      db.prepare('INSERT INTO artifact_lineage (artifact_id, parent_artifact_id) VALUES (?, ?)').run('art_leaf', 'art_mid');

      // 1. Explorer Home (/explore)
      const homeRes = await fetch(`${base}/explore`);
      expect(homeRes.status).toBe(200);
      expect(homeRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      const etag = homeRes.headers.get('etag');
      expect(etag).toBeTruthy();
      const homeHtml = await homeRes.text();
      expect(homeHtml).toContain('PNT Zeta &lt;script&gt;x&lt;/script&gt;');
      expect(homeHtml).not.toContain('Top Secret Private WS');

      // Conditional 304 Not Modified via ETag
      const notMod = await fetch(`${base}/explore`, { headers: { 'If-None-Match': etag! } });
      expect(notMod.status).toBe(304);

      // 2. Workspace DAG Visualizer (/explore/w/pnt-zeta-mvp)
      const dagRes = await fetch(`${base}/explore/w/pnt-zeta-mvp`);
      expect(dagRes.status).toBe(200);
      const dagHtml = await dagRes.text();
      expect(dagHtml).toContain('<svg ');
      expect(dagHtml).toContain('Conjugate Zeta');
      expect(dagHtml).toContain('/explore/w/pnt-zeta-mvp/nodes/nd_zeta');
      expect(dagHtml).not.toContain('<script>x</script>');

      // Private workspace returns 404
      expect((await fetch(`${base}/explore/w/secret-lab`)).status).toBe(404);
      expect((await fetch(`${base}/explore/api/w/secret-lab/dag.json`)).status).toBe(404);

      // 3. LaTeX / Lean 4 Proof Viewer (/explore/w/pnt-zeta-mvp/nodes/nd_zeta)
      const nodeRes = await fetch(`${base}/explore/w/pnt-zeta-mvp/nodes/nd_zeta`);
      expect(nodeRes.status).toBe(200);
      const nodeHtml = await nodeRes.text();
      expect(nodeHtml).toContain('<span class="hl-kw">theorem</span>');
      expect(nodeHtml).toContain('riemannZeta_conj');
      expect(nodeHtml).toContain('class="math-inline"');
      expect(nodeHtml).toContain('ζ');
      expect(nodeHtml).toContain('Verification Receipt');

      // 4. Artifact Attribution Tree (/explore/artifacts/art_mid)
      const artRes = await fetch(`${base}/explore/artifacts/art_mid`);
      expect(artRes.status).toBe(200);
      const artHtml = await artRes.text();
      expect(artHtml).toContain('Artifact Attribution Tree');
      expect(artHtml).toContain('art_root');
      expect(artHtml).toContain('art_mid');
      expect(artHtml).toContain('art_leaf');

      // Private artifact returns 404
      expect((await fetch(`${base}/explore/artifacts/art_priv_secret`)).status).toBe(404);

      // 5. Sprint Leaderboard (/explore/leaderboard & workspace-scoped & JSON)
      const lbRes = await fetch(`${base}/explore/w/pnt-zeta-mvp/leaderboard`);
      expect(lbRes.status).toBe(200);
      const lbHtml = await lbRes.text();
      expect(lbHtml).toContain('op_alice');
      expect(lbHtml).toContain('op_bob');
      // L4-2: Internal Phase 0 Exit-Gate Scorecard rows are removed from public /explore/leaderboard
      expect(lbHtml).not.toContain('Exit-Gate Scorecard');

      const lbJsonRes = await fetch(`${base}/explore/api/leaderboard.json?workspace=pnt-zeta-mvp`);
      expect(lbJsonRes.status).toBe(200);
      const lbJson = (await lbJsonRes.json()) as any;
      expect(lbJson.leaderboard.length).toBeGreaterThanOrEqual(2);
      expect(lbJson.exit_gates).toBeUndefined();

      // Private workspace leaderboard returns 404
      expect((await fetch(`${base}/explore/w/secret-lab/leaderboard`)).status).toBe(404);

      // 6. Public DAG JSON API
      const dagJsonRes = await fetch(`${base}/explore/api/w/pnt-zeta-mvp/dag.json`);
      expect(dagJsonRes.status).toBe(200);
      const dagJson = (await dagJsonRes.json()) as any;
      expect(dagJson.nodes).toHaveLength(3);
      expect(dagJson.edges).toHaveLength(2);
      expect(dagJson.layout.nodes).toHaveLength(3);
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
