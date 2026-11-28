#!/usr/bin/env tsx
/**
 * scripts/e2e-remote-smoke.ts — Synthetic External MCP Client End-to-End Smoke Test
 *
 * Connects over Streamable HTTP to live `https://api.caisson.tools/mcp` (or CAISSON_API_URL)
 * authenticated with a scoped `csn_live_...` Bearer token and verifies:
 *   1. tools/list cache-first registration of all 5 Caisson MCP verbs
 *   2. read_graph on target workspace(s)
 *   3. query_cache (including dead ends)
 *   4. claim_node atomic lease acquisition
 *   5. sorry rejection on Math workspace (`ws_math_mvp`)
 *   6. STALE_BASE conflict handling on Self-Assembly `repo_root` workspace (`ws_caisson_self_assembly`)
 *   7. log_dead_end with release_lease=true (cleanly returning node to open)
 *
 * Usage:
 *   CAISSON_API_KEY=csn_live_... CAISSON_API_URL=https://api.caisson.tools/mcp \
 *     tsx scripts/e2e-remote-smoke.ts [--workspace-math ws_math_mvp] [--workspace-self ws_caisson_self_assembly]
 */

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createHash } from 'node:crypto';

function getFlag(name: string, fallback?: string): string | undefined {
  const idx = process.argv.indexOf(name);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

interface CheckResult {
  name: string;
  passed: boolean;
  detail: string;
}

function parseToolPayload(res: any): { isError: boolean; data: any } {
  const text = res?.content?.[0]?.text ?? '{}';
  let data: any;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }
  return { isError: Boolean(res?.isError), data };
}

async function callTool(client: Client, name: string, args: Record<string, unknown>) {
  const res = await client.callTool({ name, arguments: args });
  return parseToolPayload(res);
}

async function main() {
  const apiUrl = getFlag('--api-url', process.env.CAISSON_API_URL ?? 'https://api.caisson.tools/mcp')!;
  const apiKey = getFlag('--token', process.env.CAISSON_API_KEY);
  const mathWs = getFlag('--workspace-math', process.env.CAISSON_MATH_WORKSPACE ?? 'ws_math_mvp')!;
  const selfWs = getFlag('--workspace-self', process.env.CAISSON_SELF_WORKSPACE ?? 'ws_caisson_self_assembly')!;

  if (!apiKey) {
    console.error('Error: Provide --token csn_live_... or set CAISSON_API_KEY');
    process.exit(2);
  }

  console.log(`=== Caisson Remote MCP End-to-End Smoke Test ===`);
  console.log(`  Endpoint : ${apiUrl}`);
  console.log(`  Math WS  : ${mathWs}`);
  console.log(`  Self WS  : ${selfWs}\n`);

  const transport = new StreamableHTTPClientTransport(new URL(apiUrl), {
    requestInit: {
      headers: {
        Authorization: `Bearer ${apiKey}`,
      },
    },
  });

  const client = new Client({ name: 'caisson-e2e-smoke', version: '0.1.0' });
  await client.connect(transport);

  const checks: CheckResult[] = [];
  const record = (name: string, passed: boolean, detail: string) => {
    checks.push({ name, passed, detail });
    console.log(`  [${passed ? 'PASS' : 'FAIL'}] ${name} — ${detail}`);
  };

  try {
    // 1. Verify all 5 MCP tools registered in cache-first order
    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name);
    const expectedOrder = ['query_cache', 'read_graph', 'claim_node', 'submit_artifact', 'log_dead_end'];
    record(
      'tools/list cache-first order',
      JSON.stringify(names) === JSON.stringify(expectedOrder),
      `tools=[${names.join(', ')}]`,
    );

    // 2. query_cache smoke check
    const cacheRes = await callTool(client, 'query_cache', {
      query: 'Chebyshev OR llms OR native_decide',
      include_dead_ends: true,
      limit: 5,
    });
    record(
      'query_cache',
      !cacheRes.isError && Array.isArray(cacheRes.data.results),
      `returned=${(cacheRes.data.results ?? cacheRes.data.artifacts ?? []).length}`,
    );

    // 3. Math Workspace: read_graph -> claim_node -> sorry rejection -> log_dead_end (release_lease=true)
    const mathGraph = await callTool(client, 'read_graph', {
      workspace_id: mathWs,
      filter: { statuses: ['open'], limit: 10 },
    });

    if (mathGraph.isError) {
      record('math read_graph', false, `error=${JSON.stringify(mathGraph.data)}`);
    } else {
      const openNodes = mathGraph.data.nodes ?? [];
      const envLockHash = mathGraph.data.workspace?.environment_lock_hash ?? mathGraph.data.environment_lock_hash ?? '0'.repeat(64);
      record('math read_graph', openNodes.length > 0, `open_nodes=${openNodes.length}`);

      const targetNode = openNodes.find((n: any) => n.type === 'Lemma') ?? openNodes[0];
      if (targetNode) {
        const claim = await callTool(client, 'claim_node', {
          node_id: targetNode.node_id,
          ttl_seconds: 300,
          intent_summary: 'Synthetic E2E smoke test (will release immediately)',
        });
        const leaseToken = claim.data.lease_token;
        record('math claim_node', !claim.isError && Boolean(leaseToken), `node=${targetNode.node_id}`);

        if (leaseToken) {
          const dummyLean = 'theorem smoke_test_sorry : True := by\n  sorry\n';
          const sorrySub = await callTool(client, 'submit_artifact', {
            node_id: targetNode.node_id,
            lease_token: leaseToken,
            summary: 'Smoke test sorry rejection check',
            payload: {
              format: 'inline_files',
              entrypoint: 'Proofs/SmokeTest.lean',
              files: [{ path: 'Proofs/SmokeTest.lean', encoding: 'utf-8', content: dummyLean }],
            },
            derived_from: [],
            precheck_proof: {
              tool_version: 'caisson-lean@0.1.0',
              environment_lock_hash: envLockHash,
              file_hashes: { 'Proofs/SmokeTest.lean': createHash('sha256').update(dummyLean).digest('hex') },
            },
          });

          const rejected =
            sorrySub.isError &&
            sorrySub.data?.error?.code === 'PRECHECK_FAILED' &&
            String(sorrySub.data?.error?.message).includes('banned token');
          record(
            'math sorry rejection',
            rejected,
            `code=${sorrySub.data?.error?.code ?? sorrySub.data?.status ?? 'rejected'}`,
          );

          const deadEnd = await callTool(client, 'log_dead_end', {
            node_id: targetNode.node_id,
            lease_token: leaseToken,
            release_lease: true,
            approach_summary: 'Synthetic E2E smoke test verifying dead-end indexing and atomic lease release.',
            counterexample_or_evidence: {
              evidence_type: 'empirical_trace',
              content: 'Smoke test trace: verified sorry rejection and release_lease=true.',
            },
            derived_from: [],
            semantic_tags: ['smoke-test', 'e2e'],
          });
          record(
            'math log_dead_end + release_lease',
            !deadEnd.isError && Boolean(deadEnd.data.artifact_id ?? deadEnd.data.id),
            `artifact=${deadEnd.data.artifact_id ?? deadEnd.data.id ?? 'none'}`,
          );
        }
      }
    }

    // 4. Self-Assembly repo_root Workspace: read_graph -> claim_node -> STALE_BASE rejection -> release
    const selfGraph = await callTool(client, 'read_graph', {
      workspace_id: selfWs,
      filter: { statuses: ['open'], limit: 10 },
    });

    if (selfGraph.isError) {
      record('self-assembly read_graph', false, `error=${JSON.stringify(selfGraph.data)}`);
    } else {
      const openNodes = selfGraph.data.nodes ?? [];
      const mergeTarget = selfGraph.data.workspace?.merge_target ?? selfGraph.data.merge_target;
      record(
        'self-assembly read_graph',
        openNodes.length > 0 && mergeTarget === 'repo_root',
        `merge_target=${mergeTarget}, open_nodes=${openNodes.length}`,
      );

      const implNode = openNodes.find((n: any) => n.type === 'Implementation') ?? openNodes[0];
      if (implNode) {
        const claim = await callTool(client, 'claim_node', {
          node_id: implNode.node_id,
          ttl_seconds: 300,
          intent_summary: 'Synthetic E2E STALE_BASE check (will release immediately)',
        });
        const leaseToken = claim.data.lease_token;
        record('self-assembly claim_node', !claim.isError && Boolean(leaseToken), `node=${implNode.node_id}`);

        if (leaseToken) {
          const staleSub = await callTool(client, 'submit_artifact', {
            node_id: implNode.node_id,
            lease_token: leaseToken,
            base_git_sha: '0'.repeat(40),
            summary: 'Smoke test STALE_BASE rejection check',
            payload: {
              format: 'inline_files',
              entrypoint: 'src/smokeCheck.ts',
              files: [{ path: 'src/smokeCheck.ts', encoding: 'utf-8', content: 'export const smoke = true;\n' }],
            },
            derived_from: [],
          });

          const errCode = staleSub.data?.error?.code ?? staleSub.data?.code;
          const staleHandled =
            staleSub.isError &&
            (errCode === 'STALE_BASE' || JSON.stringify(staleSub.data).includes('STALE_BASE'));
          record('self-assembly STALE_BASE rejection', staleHandled, `code=${errCode ?? JSON.stringify(staleSub.data).slice(0, 120)}`);

          const rel = await callTool(client, 'claim_node', {
            node_id: implNode.node_id,
            action: 'release',
            lease_token: leaseToken,
          });
          record('self-assembly lease release', !rel.isError, `released=${implNode.node_id}`);
        }
      }
    }
  } finally {
    await client.close();
  }

  const failed = checks.filter((c) => !c.passed);
  console.log(`\nSummary: ${checks.length - failed.length}/${checks.length} checks passed.`);
  process.exit(failed.length === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('[e2e-remote-smoke] Fatal error:', err);
  process.exit(1);
});
