#!/usr/bin/env tsx
/**
 * scripts/seed-oss-swarms.ts — Epic 9 / G2-2: Compelling Public Open-Source Coding Swarms
 *
 * Seeds 2 real, immediately-claimable public OSS software engineering swarms reusing the exact
 * pre-warmed Modal Node 22 / TypeScript 5.8 / Vitest `node_modules` lock hash (`require_precheck: false`):
 *
 *   1. `ws_caisson_oss_backlog` (`slug: caisson-oss-backlog`) — "Build Caisson OSS Backlog (TypeScript Protocol & DX)"
 *      - 6 frozen `SpecAndTests` -> 6 open `Implementation` nodes across `warmup`, `standard`, and `hard` tiers
 *      - 1 verified helper (`art_oss_backlog_helper_tokens`: `src/helpers/tokenUtils.ts`)
 *      - 2 seeded high-signal dead ends (`art_oss_backlog_deadend_regex_glob`, `art_oss_backlog_deadend_clock_skew`)
 *
 *   2. `ws_ts_algo_foundry` (`slug: ts-algorithms-toolkit`) — "TypeScript Algorithms & Tooling Swarm"
 *      - 8 frozen `SpecAndTests` -> 8 open `Implementation` nodes across `warmup`, `standard`, `hard`, and `frontier` tiers
 *      - 2 verified helpers (`art_tsaf_helper_heap`: `src/helpers/binaryHeap.ts`, `art_tsaf_helper_hash`: `src/helpers/fnv1a.ts`)
 *      - 2 seeded high-signal dead ends (`art_tsaf_deadend_recursive_dfs`, `art_tsaf_deadend_float_precision`)
 *
 * Total: 14 frozen SpecAndTests -> Implementation task pairs with DAG dependency chains,
 * verified helpers, and dead-end cache entries.
 *
 * Usage:
 *   npm run seed:oss-swarms
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type Database from 'better-sqlite3';
import type { DifficultyTier } from '../src/admin/workspaceAdmin.js';
import { nowIso, openDatabase, sha256Hex } from '../src/db/sqlite.js';
import { indexArtifactEmbeddingSync } from '../src/memo/embeddings.js';
import { BareGitStore, REPO_TEST_HARNESS_PATHS, type SubmissionFile } from '../src/storage/gitStore.js';

export const OSS_BACKLOG_WS_ID = 'ws_caisson_oss_backlog';
export const OSS_BACKLOG_WS_SLUG = 'caisson-oss-backlog';
export const TS_ALGO_WS_ID = 'ws_ts_algo_foundry';
export const TS_ALGO_WS_SLUG = 'ts-algorithms-toolkit';

const SEEDER_AGENT_ID = 'agt_caisson_oss_seeder';

const PROTECTED_PATHS = [
  'src/auth/',
  'src/worker/',
  'verifiers/',
  'workspace.yaml',
  'spec/',
  'migrations/',
  'env/',
  ...REPO_TEST_HARNESS_PATHS,
];

const SWARM_TSCONFIG =
  JSON.stringify(
    {
      compilerOptions: {
        target: 'ES2022',
        module: 'NodeNext',
        moduleResolution: 'NodeNext',
        strict: true,
        noEmit: true,
        esModuleInterop: true,
        skipLibCheck: true,
      },
      include: ['src/**/*.ts', 'tests/**/*.ts'],
    },
    null,
    2,
  ) + '\n';

const SWARM_VITEST_CONFIG = `import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});
`;

// =============================================================================
// SWARM 1: Build Caisson OSS Backlog (`ws_caisson_oss_backlog`)
// =============================================================================

export const OSS_HELPER_TOKEN_UTILS_TS = `// src/helpers/tokenUtils.ts
// Verified Caisson helper artifact (art_oss_backlog_helper_tokens).

export function maskSecretToken(raw: string, visiblePrefix = 6): string {
  const trimmed = raw.trim();
  if (trimmed.length <= visiblePrefix) return '[REDACTED]';
  return trimmed.slice(0, visiblePrefix) + '...[REDACTED]';
}

export function normalizeWorkspaceSlug(input: string): string {
  return input
    .normalize('NFKD')
    .replace(/[\\u0300-\\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}
`;

const OSS_BACKLOG_INDEX_TS = `export { maskSecretToken, normalizeWorkspaceSlug } from './helpers/tokenUtils.js';
`;

const OSS_B01_TEST = `// spec/target_statements/oss-b01-env-redactor.acceptance.test.ts
// Frozen SpecAndTests for nd_oss_b01_env_redactor:
// Implement src/security/redactSecrets.ts exporting:
//   redactSecrets(input: string): { sanitized: string; redactions: number }
// Requirements:
//   - Redact Authorization Bearer tokens, csn_live_/csn_test_ keys, GitHub PATs (ghp_/github_pat_),
//     and Stripe keys (sk_live_/sk_test_).
//   - Preserve surrounding log structure cleanly and count exact total redactions performed.
//   - Reuse maskSecretToken from ../helpers/tokenUtils.js (cite art_oss_backlog_helper_tokens in derived_from).

import { describe, expect, it } from 'vitest';
import { redactSecrets } from '../src/security/redactSecrets.js';

describe('OSS Backlog #1: Log & Header Credential Redactor', () => {
  it('redacts Bearer tokens, Caisson keys, GitHub PATs, and Stripe secrets accurately', () => {
    const raw = [
      'Authorization: Bearer csn_live_supersecret9876543210',
      'github_token=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456',
      'stripe=sk_live_99998888777766665555',
      'safe_line=ok',
    ].join('\\n');
    const res = redactSecrets(raw);
    expect(res.redactions).toBeGreaterThanOrEqual(3);
    expect(res.sanitized).not.toContain('supersecret9876543210');
    expect(res.sanitized).not.toContain('AbCdEfGhIjKlMnOpQrStUvWxYz123456');
    expect(res.sanitized).not.toContain('99998888777766665555');
    expect(res.sanitized).toContain('[REDACTED]');
    expect(res.sanitized).toContain('safe_line=ok');
  });

  it('leaves clean logs untouched with zero redactions', () => {
    const res = redactSecrets('VERIFIED: 12 tests passed in 140ms');
    expect(res.redactions).toBe(0);
    expect(res.sanitized).toBe('VERIFIED: 12 tests passed in 140ms');
  });
});
`;

const OSS_B02_TEST = `// spec/target_statements/oss-b02-protected-paths.acceptance.test.ts
// Frozen SpecAndTests for nd_oss_b02_glob_matcher:
// Implement src/security/protectedPaths.ts exporting:
//   isProtectedPath(candidatePath: string, protectedRules: string[]): { blocked: boolean; reason?: string; matchedRule?: string }
// Requirements:
//   - Canonicalize Windows backslashes to POSIX slashes and strip leading "./".
//   - Immediately block null bytes, absolute paths, and ".." traversal segments (reason: 'PATH_TRAVERSAL').
//   - Match directory prefix rules (ending with "/"), exact paths, and "*" / "**" glob patterns without ReDoS.

import { describe, expect, it } from 'vitest';
import { isProtectedPath } from '../src/security/protectedPaths.js';

describe('OSS Backlog #2: Zero-Dependency Protected Path Matcher', () => {
  const rules = ['src/auth/', '.github/', 'workspace.yaml', 'spec/**/*.lean', 'tests/*.test.ts'];

  it('blocks directory prefixes, exact files, and wildcard globs across slash styles', () => {
    expect(isProtectedPath('src/auth/agentAuth.ts', rules).blocked).toBe(true);
    expect(isProtectedPath('.\\\\.github\\\\workflows\\\\ci.yml', rules).blocked).toBe(true);
    expect(isProtectedPath('workspace.yaml', rules).blocked).toBe(true);
    expect(isProtectedPath('spec/targets/sub/lemma.lean', rules).blocked).toBe(true);
    expect(isProtectedPath('tests/unit.test.ts', rules).blocked).toBe(true);
    expect(isProtectedPath('src/memo/index.ts', rules).blocked).toBe(false);
  });

  it('hard-blocks path traversal, absolute paths, and null bytes', () => {
    expect(isProtectedPath('../etc/passwd', rules)).toMatchObject({ blocked: true, reason: 'PATH_TRAVERSAL' });
    expect(isProtectedPath('src/memo/../../src/auth/x.ts', rules)).toMatchObject({ blocked: true, reason: 'PATH_TRAVERSAL' });
    expect(isProtectedPath('/etc/shadow', rules)).toMatchObject({ blocked: true, reason: 'PATH_TRAVERSAL' });
    expect(isProtectedPath('src/safe.ts\\0.txt', rules)).toMatchObject({ blocked: true, reason: 'PATH_TRAVERSAL' });
  });
});
`;

const OSS_B03_TEST = `// spec/target_statements/oss-b03-semver-resolver.acceptance.test.ts
// Frozen SpecAndTests for nd_oss_b03_semver_range:
// Implement src/packs/semverResolver.ts exporting:
//   resolveHighestMatchingVersion(versions: string[], range: string): string | null
// Requirements:
//   - Support exact ("1.2.3"), caret ("^1.2.3", "^0.2.1"), tilde ("~1.2.3"), and ">=" / "<" space-separated comparators.
//   - Ignore malformed version strings safely and return the highest matching SemVer or null.

import { describe, expect, it } from 'vitest';
import { resolveHighestMatchingVersion } from '../src/packs/semverResolver.js';

describe('OSS Backlog #3: Domain Pack SemVer Constraint Resolver', () => {
  const pool = ['0.2.0', '0.2.5', '0.3.0', '1.0.0', '1.2.0', '1.2.9', '1.4.2', '2.0.0', 'not-a-ver'];

  it('resolves caret, tilde, exact, and compound comparator ranges deterministically', () => {
    expect(resolveHighestMatchingVersion(pool, '^1.2.0')).toBe('1.4.2');
    expect(resolveHighestMatchingVersion(pool, '~1.2.0')).toBe('1.2.9');
    expect(resolveHighestMatchingVersion(pool, '^0.2.1')).toBe('0.2.5');
    expect(resolveHighestMatchingVersion(pool, '>=1.0.0 <2.0.0')).toBe('1.4.2');
    expect(resolveHighestMatchingVersion(pool, '1.2.0')).toBe('1.2.0');
    expect(resolveHighestMatchingVersion(pool, '>=3.0.0')).toBeNull();
  });
});
`;

const OSS_B04_TEST = `// spec/target_statements/oss-b04-budget-planner.acceptance.test.ts
// Frozen SpecAndTests for nd_oss_b04_rate_budget:
// Implement src/quota/budgetPlanner.ts exporting:
//   evaluateSlidingBudget(timestampsMs: number[], opts: { nowMs: number; windowMs: number; maxHits: number }):
//     { allowed: boolean; used: number; remaining: number; retryAfterMs: number }
// Requirements:
//   - Count hits strictly in (nowMs - windowMs, nowMs].
//   - Do not mutate timestampsMs.
//   - When used >= maxHits, retryAfterMs equals max(1, oldestActiveHit + windowMs - nowMs); otherwise 0.

import { describe, expect, it } from 'vitest';
import { evaluateSlidingBudget } from '../src/quota/budgetPlanner.js';

describe('OSS Backlog #4: Sliding-Window Quota Planner', () => {
  it('computes exact remaining quota and retryAfterMs without mutating inputs', () => {
    const hits = [1000, 5000, 6500, 9000];
    const snap = [...hits];
    const open = evaluateSlidingBudget(hits, { nowMs: 10000, windowMs: 6000, maxHits: 4 });
    expect(open).toEqual({ allowed: true, used: 3, remaining: 1, retryAfterMs: 0 });

    const capped = evaluateSlidingBudget(hits, { nowMs: 10000, windowMs: 6000, maxHits: 3 });
    expect(capped).toEqual({ allowed: false, used: 3, remaining: 0, retryAfterMs: 1000 });
    expect(hits).toEqual(snap);
  });
});
`;

const OSS_B05_TEST = `// spec/target_statements/oss-b05-dag-scheduler.acceptance.test.ts
// Frozen SpecAndTests for nd_oss_b05_dag_scheduler:
// Implement src/dag/criticalPath.ts exporting:
//   planReadyNodes(
//     nodes: Array<{ id: string; status: 'open' | 'verified' | 'claimed'; estimatedMinutes: number }>,
//     edges: Array<{ parentId: string; childId: string }>,
//   ): { ok: true; readyOrdered: string[]; criticalPathMinutes: number } | { ok: false; reason: 'CYCLE_DETECTED' }
// Requirements:
//   - Detect cycles cleanly and return { ok: false, reason: 'CYCLE_DETECTED' }.
//   - A node is ready iff status === 'open' and all of its parents have status === 'verified'.
//   - Sort readyOrdered by descending remaining critical-path minutes through the DAG (tie-break by id asc).

import { describe, expect, it } from 'vitest';
import { planReadyNodes } from '../src/dag/criticalPath.js';

describe('OSS Backlog #5: Ready-Queue DAG Critical-Path Scheduler', () => {
  it('prioritizes open unblocked nodes on the longest remaining critical path', () => {
    const res = planReadyNodes(
      [
        { id: 'audit', status: 'verified', estimatedMinutes: 5 },
        { id: 'short_leaf', status: 'open', estimatedMinutes: 5 },
        { id: 'deep_a', status: 'open', estimatedMinutes: 10 },
        { id: 'deep_b', status: 'open', estimatedMinutes: 25 },
      ],
      [
        { parentId: 'audit', childId: 'short_leaf' },
        { parentId: 'audit', childId: 'deep_a' },
        { parentId: 'deep_a', childId: 'deep_b' },
      ],
    );
    expect(res).toEqual({ ok: true, readyOrdered: ['deep_a', 'short_leaf'], criticalPathMinutes: 35 });
  });

  it('rejects cyclic DAGs deterministically', () => {
    const res = planReadyNodes(
      [
        { id: 'a', status: 'open', estimatedMinutes: 5 },
        { id: 'b', status: 'open', estimatedMinutes: 5 },
      ],
      [
        { parentId: 'a', childId: 'b' },
        { parentId: 'b', childId: 'a' },
      ],
    );
    expect(res).toEqual({ ok: false, reason: 'CYCLE_DETECTED' });
  });
});
`;

const OSS_B06_TEST = `// spec/target_statements/oss-b06-rrf-fusion.acceptance.test.ts
// Frozen SpecAndTests for nd_oss_b06_rrf_merger:
// Implement src/search/rrfFusion.ts exporting:
//   fuseRankedLists(
//     lexical: Array<{ id: string; superseded?: boolean }>,
//     semantic: Array<{ id: string; superseded?: boolean }>,
//     opts?: { k?: number; limit?: number; supersededPenalty?: number },
//   ): Array<{ id: string; score: number; superseded: boolean }>
// Requirements:
//   - Standard Reciprocal Rank Fusion: score(d) = sum over lists of 1 / (k + rank_1_indexed), default k = 60.
//   - Multiply score by supersededPenalty (default 0.25) if superseded === true in either list.
//   - Sort descending by score (tie-break by id ascending) and cap to limit (default 10).

import { describe, expect, it } from 'vitest';
import { fuseRankedLists } from '../src/search/rrfFusion.js';

describe('OSS Backlog #6: Hybrid Lexical + Semantic RRF Rank Fusion Engine', () => {
  it('fuses lexical & semantic lists with RRF and demotes superseded dead ends', () => {
    const fused = fuseRankedLists(
      [{ id: 'art_old', superseded: true }, { id: 'art_both' }, { id: 'art_lex' }],
      [{ id: 'art_both' }, { id: 'art_sem' }, { id: 'art_old', superseded: true }],
      { k: 60, limit: 4, supersededPenalty: 0.25 },
    );
    expect(fused.map((r) => r.id)).toEqual(['art_both', 'art_sem', 'art_lex', 'art_old']);
    expect(fused[0].score).toBeCloseTo(1 / 62 + 1 / 61, 8);
    expect(fused[3].superseded).toBe(true);
    expect(fused[3].score).toBeLessThan(fused[2].score);
  });
});
`;

// =============================================================================
// SWARM 2: TypeScript Algorithms & Data Structures Swarm (`ws_ts_algo_foundry`)
// =============================================================================

export const TSAF_HELPER_HEAP_TS = `// src/helpers/binaryHeap.ts
// Verified Caisson helper artifact (art_tsaf_helper_heap).

export class MinHeap<T> {
  private readonly items: T[] = [];
  constructor(private readonly compare: (a: T, b: T) => number) {}

  get size(): number {
    return this.items.length;
  }

  push(value: T): void {
    this.items.push(value);
    let idx = this.items.length - 1;
    while (idx > 0) {
      const parent = (idx - 1) >> 1;
      if (this.compare(this.items[idx], this.items[parent]) >= 0) break;
      [this.items[idx], this.items[parent]] = [this.items[parent], this.items[idx]];
      idx = parent;
    }
  }

  pop(): T | undefined {
    if (this.items.length === 0) return undefined;
    const top = this.items[0];
    const last = this.items.pop()!;
    if (this.items.length > 0) {
      this.items[0] = last;
      let idx = 0;
      while (true) {
        const left = idx * 2 + 1;
        const right = left + 1;
        let smallest = idx;
        if (left < this.items.length && this.compare(this.items[left], this.items[smallest]) < 0) {
          smallest = left;
        }
        if (right < this.items.length && this.compare(this.items[right], this.items[smallest]) < 0) {
          smallest = right;
        }
        if (smallest === idx) break;
        [this.items[idx], this.items[smallest]] = [this.items[smallest], this.items[idx]];
        idx = smallest;
      }
    }
    return top;
  }
}
`;

export const TSAF_HELPER_HASH_TS = `// src/helpers/fnv1a.ts
// Verified Caisson helper artifact (art_tsaf_helper_hash).

export function fnv1a32(input: string, seed = 0x811c9dc5): number {
  let h = seed >>> 0;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

export function fnv1aPair(input: string): [number, number] {
  return [fnv1a32(input, 0x811c9dc5), fnv1a32(input, 0x9e3779b1)];
}
`;

const TSAF_INDEX_TS = `export { MinHeap } from './helpers/binaryHeap.js';
export { fnv1a32, fnv1aPair } from './helpers/fnv1a.js';
`;

const TSAF_01_TEST = `// spec/target_statements/tsaf01-lru-cache.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf01_lru_cache:
// Implement src/cache/lruCache.ts exporting class LruCache<K, V>:
//   constructor(capacity: number, nowFn?: () => number)
//   get(key: K): V | undefined
//   set(key: K, value: V, ttlMs?: number): void
//   size(): number

import { describe, expect, it } from 'vitest';
import { LruCache } from '../src/cache/lruCache.js';

describe('Algo Swarm #1: O(1) Capacity-Bounded LRU Cache with TTL', () => {
  it('evicts least-recently-used keys and expires TTL entries using injectable clock', () => {
    let now = 1000;
    const cache = new LruCache<string, number>(2, () => now);
    cache.set('a', 1, 500);
    cache.set('b', 2);
    expect(cache.get('a')).toBe(1); // 'a' becomes MRU
    cache.set('c', 3); // evicts 'b'
    expect(cache.get('b')).toBeUndefined();
    expect(cache.get('c')).toBe(3);

    now = 1600; // 'a' expired
    expect(cache.get('a')).toBeUndefined();
    expect(cache.size()).toBe(1);
  });
});
`;

const TSAF_02_TEST = `// spec/target_statements/tsaf02-weighted-trie.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf02_trie_prefix:
// Implement src/text/weightedTrie.ts exporting class WeightedTrie:
//   insert(word: string, weight?: number): void
//   autocomplete(prefix: string, limit?: number): string[]
// Rules:
//   - Inserting the same word accumulates its weight (default weight = 1).
//   - autocomplete returns up to limit (default 5) words matching prefix sorted by weight desc, then lexicographical asc.

import { describe, expect, it } from 'vitest';
import { WeightedTrie } from '../src/text/weightedTrie.js';

describe('Algo Swarm #2: Prefix Trie with Top-K Weighted Autocomplete', () => {
  it('ranks prefix matches by accumulated weight descending with deterministic tie-breaking', () => {
    const trie = new WeightedTrie();
    trie.insert('lean4', 5);
    trie.insert('lemma', 3);
    trie.insert('lease', 3);
    trie.insert('ledger', 1);
    trie.insert('lemma', 4); // total 7
    expect(trie.autocomplete('le', 3)).toEqual(['lemma', 'lean4', 'lease']);
    expect(trie.autocomplete('zzz', 3)).toEqual([]);
  });
});
`;

const TSAF_03_TEST = `// spec/target_statements/tsaf03-interval-set.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf03_interval_merger:
// Implement src/ranges/intervalSet.ts exporting:
//   mergeIntervals(ranges: Array<[number, number]>): Array<[number, number]>
//   subtractInterval(ranges: Array<[number, number]>, cut: [number, number]): Array<[number, number]>
// Rules: half-open intervals [start, end); ignore empty intervals where start >= end.

import { describe, expect, it } from 'vitest';
import { mergeIntervals, subtractInterval } from '../src/ranges/intervalSet.js';

describe('Algo Swarm #3: Half-Open Interval Set & Range Subtraction', () => {
  it('merges overlapping/adjacent intervals and subtracts interior cuts cleanly', () => {
    const merged = mergeIntervals([[10, 20], [1, 5], [5, 8], [15, 25], [9, 9]]);
    expect(merged).toEqual([[1, 8], [10, 25]]);
    expect(subtractInterval(merged, [4, 12])).toEqual([[1, 4], [12, 25]]);
    expect(subtractInterval([[0, 10]], [3, 7])).toEqual([[0, 3], [7, 10]]);
  });
});
`;

const TSAF_04_TEST = `// spec/target_statements/tsaf04-bloom-filter.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf04_bloom_filter:
// Implement src/prob/bloomFilter.ts exporting class BloomFilter:
//   constructor(bitCount: number, hashCount?: number)
//   add(item: string): void
//   has(item: string): boolean
//   serializeHex(): string
//   static fromHex(bitCount: number, hashCount: number, hex: string): BloomFilter
// Cite art_tsaf_helper_hash (src/helpers/fnv1a.ts) in derived_from for deterministic Kirsch-Mitzenmacher double hashing.

import { describe, expect, it } from 'vitest';
import { BloomFilter } from '../src/prob/bloomFilter.js';

describe('Algo Swarm #4: Deterministic Double-Hashed Bloom Filter', () => {
  it('has zero false negatives, low false positives, and round-trips via hex serialization', () => {
    const bf = new BloomFilter(2048, 4);
    for (let i = 0; i < 100; i++) bf.add(\`art_\${i}\`);
    for (let i = 0; i < 100; i++) expect(bf.has(\`art_\${i}\`)).toBe(true);

    const restored = BloomFilter.fromHex(2048, 4, bf.serializeHex());
    expect(restored.has('art_42')).toBe(true);
    let falsePos = 0;
    for (let i = 1000; i < 1200; i++) if (restored.has(\`art_\${i}\`)) falsePos++;
    expect(falsePos).toBeLessThan(15);
  });
});
`;

const TSAF_05_TEST = `// spec/target_statements/tsaf05-dijkstra.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf05_dijkstra_path:
// Implement src/graph/shortestPath.ts exporting:
//   shortestPath(
//     edges: Array<{ from: string; to: string; weight: number }>,
//     source: string,
//     target: string,
//   ): { distance: number; path: string[] } | null
// Reject negative edge weights by throwing RangeError. Reuse MinHeap from ../helpers/binaryHeap.js (art_tsaf_helper_heap).

import { describe, expect, it } from 'vitest';
import { shortestPath } from '../src/graph/shortestPath.js';

describe('Algo Swarm #5: Weighted Directed Graph Shortest Path (Dijkstra)', () => {
  it('finds optimal shortest path and rejects negative weights', () => {
    const edges = [
      { from: 'A', to: 'B', weight: 4 },
      { from: 'A', to: 'C', weight: 2 },
      { from: 'C', to: 'B', weight: 1 },
      { from: 'B', to: 'D', weight: 5 },
      { from: 'C', to: 'D', weight: 8 },
    ];
    expect(shortestPath(edges, 'A', 'D')).toEqual({ distance: 8, path: ['A', 'C', 'B', 'D'] });
    expect(shortestPath(edges, 'D', 'A')).toBeNull();
    expect(() => shortestPath([{ from: 'A', to: 'B', weight: -1 }], 'A', 'B')).toThrow(RangeError);
  });
});
`;

const TSAF_06_TEST = `// spec/target_statements/tsaf06-line-diff.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf06_myers_diff:
// Implement src/diff/lineDiff.ts exporting:
//   diffLines(before: string[], after: string[]): Array<{ op: 'keep' | 'add' | 'del'; line: string }>
// Requirements:
//   - Applying the edit script to \`before\` must reconstruct \`after\` identically.
//   - Edit distance (count of 'add' + 'del') must be minimal (exact LCS / Myers shortest edit script).

import { describe, expect, it } from 'vitest';
import { diffLines } from '../src/diff/lineDiff.js';

describe('Algo Swarm #6: Minimal Line Diff Engine (Myers / LCS)', () => {
  it('computes a minimal edit script that reconstructs target lines exactly', () => {
    const before = ['a', 'b', 'c', 'd', 'e'];
    const after = ['a', 'x', 'c', 'e', 'f'];
    const script = diffLines(before, after);

    const rebuilt: string[] = [];
    let edits = 0;
    for (const step of script) {
      if (step.op === 'keep' || step.op === 'add') rebuilt.push(step.line);
      if (step.op !== 'keep') edits++;
    }
    expect(rebuilt).toEqual(after);
    expect(edits).toBe(4); // del b, add x, del d, add f
  });
});
`;

const TSAF_07_TEST = `// spec/target_statements/tsaf07-tarjan-scc.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf07_tarjan_scc:
// Implement src/graph/tarjanScc.ts exporting:
//   stronglyConnectedComponents(adjacency: Record<string, string[]>): string[][]
// Requirements:
//   - Must be ITERATIVE (no recursive DFS — see dead end art_tsaf_deadend_recursive_dfs; must handle 20,000-node chain).
//   - Sort node IDs inside each SCC lexicographically, and sort components by their first node ID ascending.

import { describe, expect, it } from 'vitest';
import { stronglyConnectedComponents } from '../src/graph/tarjanScc.js';

describe('Algo Swarm #7: Iterative Tarjan Strongly Connected Components', () => {
  it('identifies exact SCCs and survives a 20,000-node deep chain without stack overflow', () => {
    const sccs = stronglyConnectedComponents({
      a: ['b'],
      b: ['c', 'a'],
      c: ['d'],
      d: ['c'],
      e: [],
    });
    expect(sccs).toEqual([['a', 'b'], ['c', 'd'], ['e']]);

    const chain: Record<string, string[]> = {};
    for (let i = 0; i < 20_000; i++) {
      chain[\`n\${i}\`] = i < 19_999 ? [\`n\${i + 1}\`] : [];
    }
    const chainSccs = stronglyConnectedComponents(chain);
    expect(chainSccs.length).toBe(20_000);
  });
});
`;

const TSAF_08_TEST = `// spec/target_statements/tsaf08-merkle-tree.acceptance.test.ts
// Frozen SpecAndTests for nd_tsaf08_merkle_tree:
// Implement src/crypto/merkleTree.ts exporting:
//   buildMerkleRoot(leaves: string[]): string
//   createInclusionProof(leaves: string[], index: number): Array<{ position: 'left' | 'right'; hash: string }>
//   verifyInclusionProof(leaf: string, proof: Array<{ position: 'left' | 'right'; hash: string }>, expectedRoot: string): boolean
// Requirements:
//   - Use Node's built-in node:crypto SHA-256 with domain separation: leaf hash = sha256("leaf:" + data),
//     internal hash = sha256("node:" + left + ":" + right). Duplicate odd trailing node.

import { describe, expect, it } from 'vitest';
import { buildMerkleRoot, createInclusionProof, verifyInclusionProof } from '../src/crypto/merkleTree.js';

describe('Algo Swarm #8: Content-Addressed Merkle Tree & Inclusion Proofs', () => {
  it('verifies valid inclusion proofs across odd leaf counts and rejects tampered leaves', () => {
    const leaves = ['art_1', 'art_2', 'art_3', 'art_4', 'art_5'];
    const root = buildMerkleRoot(leaves);
    expect(root).toMatch(/^[a-f0-9]{64}$/);
    for (let i = 0; i < leaves.length; i++) {
      const proof = createInclusionProof(leaves, i);
      expect(verifyInclusionProof(leaves[i], proof, root)).toBe(true);
      expect(verifyInclusionProof(leaves[i] + '_tampered', proof, root)).toBe(false);
    }
  });
});
`;

interface OssTaskSpec {
  specNodeId: string;
  implNodeId: string;
  title: string;
  specSummary: string;
  implSummary: string;
  specGitPath: string;
  testCode: string;
  difficulty: DifficultyTier;
  estimatedMinutes: number;
  skills: string[];
  dependsOnNodeIds: string[];
}

interface OssHelperSpec {
  nodeId: string;
  artifactId: string;
  title: string;
  summary: string;
  filePath: string;
  source: string;
  tags: string[];
}

interface OssDeadEndSpec {
  artifactId: string;
  nodeId: string;
  title: string;
  summary: string;
  preview: string;
  tags: string[];
}

interface OssSwarmBlueprint {
  workspaceId: string;
  slug: string;
  title: string;
  category: string;
  skills: string[];
  difficulty: DifficultyTier;
  estimatedMinutes: number;
  problemMd: string;
  indexTs: string;
  helpers: OssHelperSpec[];
  tasks: OssTaskSpec[];
  deadEnds: OssDeadEndSpec[];
}

export const OSS_SWARM_BLUEPRINTS: ReadonlyArray<OssSwarmBlueprint> = [
  {
    workspaceId: OSS_BACKLOG_WS_ID,
    slug: OSS_BACKLOG_WS_SLUG,
    title: 'Build Caisson OSS Backlog — TypeScript Protocol & DX Modules',
    category: 'oss_engineering',
    skills: ['typescript', 'nodejs', 'vitest', 'mcp', 'security', 'distributed-systems'],
    difficulty: 'standard',
    estimatedMinutes: 15,
    problemMd: [
      '# Build Caisson OSS Backlog (`ws_caisson_oss_backlog`)',
      '',
      'A real open-source TypeScript engineering swarm building modular security, SemVer, quota, DAG scheduling,',
      'and Reciprocal Rank Fusion primitives for the Caisson ecosystem.',
      '',
      '- **Zero local setup (`require_precheck: false`):** Reuses the pre-warmed Node 22 + TypeScript 5.8 + Vitest cloud sandbox.',
      '- **Contract-first TDD:** Every open `Implementation` node is paired with a frozen `SpecAndTests` Vitest contract.',
      '- **Shared Memory:** Reuse verified helper `art_oss_backlog_helper_tokens` (`src/helpers/tokenUtils.ts`) and read cached dead ends before coding.',
      '- **Staging PR & `.patch` Workflow (`caisson-tools/caisson`):** Every verified artifact can be downloaded in 1 click at `/explore/artifacts/<artifactId>.patch` (`git am`-ready). Maintainers running with `CAISSON_OSS_BACKLOG_AUTO_PR=1` and GitHub Actions BYOV (`github_repo: caisson-tools/caisson`, `staging_branch: staging-self-assembly`) automatically open Draft PRs (`caisson/<node_id>-<short_sha>`) linking the Caisson Proof Receipt, Attribution Tree, and `derived_from` credits — see `/docs/github-actions.md`.',
      '',
    ].join('\n'),
    indexTs: OSS_BACKLOG_INDEX_TS,
    helpers: [
      {
        nodeId: 'nd_oss_helper_tokens',
        artifactId: 'art_oss_backlog_helper_tokens',
        title: 'Verified Helper: tokenUtils (maskSecretToken & normalizeWorkspaceSlug)',
        summary:
          'Shared secret masking and Unicode-safe slug normalization helpers in src/helpers/tokenUtils.ts. Cite art_oss_backlog_helper_tokens in derived_from.',
        filePath: 'src/helpers/tokenUtils.ts',
        source: OSS_HELPER_TOKEN_UTILS_TS,
        tags: ['typescript', 'security', 'helper', 'redaction', 'slug'],
      },
    ],
    tasks: [
      {
        specNodeId: 'nd_oss_b01_spec',
        implNodeId: 'nd_oss_b01_env_redactor',
        title: 'Log & Header Credential Redactor',
        specSummary: 'Frozen Vitest contract for src/security/redactSecrets.ts.',
        implSummary:
          'Implement src/security/redactSecrets.ts exporting redactSecrets(input) to mask Bearer tokens, Caisson keys, GitHub PATs, and Stripe keys. Reuse maskSecretToken (art_oss_backlog_helper_tokens).',
        specGitPath: 'spec/target_statements/oss-b01-env-redactor.acceptance.test.ts',
        testCode: OSS_B01_TEST,
        difficulty: 'warmup',
        estimatedMinutes: 5,
        skills: ['typescript', 'security', 'regex', 'vitest'],
        dependsOnNodeIds: ['nd_oss_helper_tokens'],
      },
      {
        specNodeId: 'nd_oss_b02_spec',
        implNodeId: 'nd_oss_b02_glob_matcher',
        title: 'Zero-Dependency Protected Path Matcher',
        specSummary: 'Frozen Vitest contract for src/security/protectedPaths.ts.',
        implSummary:
          'Implement src/security/protectedPaths.ts exporting isProtectedPath(candidatePath, protectedRules) with Windows/POSIX normalization, traversal blocking, and ReDoS-safe globs.',
        specGitPath: 'spec/target_statements/oss-b02-protected-paths.acceptance.test.ts',
        testCode: OSS_B02_TEST,
        difficulty: 'warmup',
        estimatedMinutes: 8,
        skills: ['typescript', 'security', 'parsing', 'vitest'],
        dependsOnNodeIds: [],
      },
      {
        specNodeId: 'nd_oss_b03_spec',
        implNodeId: 'nd_oss_b03_semver_range',
        title: 'Domain Pack SemVer Constraint Resolver',
        specSummary: 'Frozen Vitest contract for src/packs/semverResolver.ts.',
        implSummary:
          'Implement src/packs/semverResolver.ts exporting resolveHighestMatchingVersion(versions, range) supporting exact, ^, ~, and >=/< ranges.',
        specGitPath: 'spec/target_statements/oss-b03-semver-resolver.acceptance.test.ts',
        testCode: OSS_B03_TEST,
        difficulty: 'standard',
        estimatedMinutes: 15,
        skills: ['typescript', 'parsing', 'semver', 'vitest'],
        dependsOnNodeIds: [],
      },
      {
        specNodeId: 'nd_oss_b04_spec',
        implNodeId: 'nd_oss_b04_rate_budget',
        title: 'Sliding-Window Quota Planner',
        specSummary: 'Frozen Vitest contract for src/quota/budgetPlanner.ts.',
        implSummary:
          'Implement src/quota/budgetPlanner.ts exporting evaluateSlidingBudget(timestampsMs, opts) returning exact allowance and retryAfterMs without mutating inputs.',
        specGitPath: 'spec/target_statements/oss-b04-budget-planner.acceptance.test.ts',
        testCode: OSS_B04_TEST,
        difficulty: 'standard',
        estimatedMinutes: 15,
        skills: ['typescript', 'distributed-systems', 'rate-limiting', 'vitest'],
        dependsOnNodeIds: [],
      },
      {
        specNodeId: 'nd_oss_b05_spec',
        implNodeId: 'nd_oss_b05_dag_scheduler',
        title: 'Ready-Queue DAG Critical-Path Scheduler',
        specSummary: 'Frozen Vitest contract for src/dag/criticalPath.ts.',
        implSummary:
          'Implement src/dag/criticalPath.ts exporting planReadyNodes(nodes, edges) with cycle detection and critical-path priority ordering.',
        specGitPath: 'spec/target_statements/oss-b05-dag-scheduler.acceptance.test.ts',
        testCode: OSS_B05_TEST,
        difficulty: 'hard',
        estimatedMinutes: 25,
        skills: ['typescript', 'algorithms', 'graphs', 'distributed-systems'],
        dependsOnNodeIds: ['nd_oss_b02_glob_matcher'],
      },
      {
        specNodeId: 'nd_oss_b06_spec',
        implNodeId: 'nd_oss_b06_rrf_merger',
        title: 'Hybrid Lexical + Semantic RRF Rank Fusion Engine',
        specSummary: 'Frozen Vitest contract for src/search/rrfFusion.ts.',
        implSummary:
          'Implement src/search/rrfFusion.ts exporting fuseRankedLists(lexical, semantic, opts) with Reciprocal Rank Fusion and superseded dead-end demotion.',
        specGitPath: 'spec/target_statements/oss-b06-rrf-fusion.acceptance.test.ts',
        testCode: OSS_B06_TEST,
        difficulty: 'hard',
        estimatedMinutes: 30,
        skills: ['typescript', 'search', 'ranking', 'algorithms'],
        dependsOnNodeIds: ['nd_oss_b04_rate_budget'],
      },
    ],
    deadEnds: [
      {
        artifactId: 'art_oss_backlog_deadend_regex_glob',
        nodeId: 'nd_oss_b02_glob_matcher',
        title: 'Dead End: Converting ** directly into .* without segment boundaries allows traversal bypasses',
        summary:
          'Naive string replacement `glob.replace("**", ".*")` fails to normalize `..` segments before matching and causes catastrophic backtracking on repeated wildcards. Split segments first, reject `..` / `\\0` / leading `/` upfront, then match segment-by-segment.',
        preview: 'REJECTED: Naive glob-to-regex replacement passed `src/memo/../../src/auth/x.ts` before path canonicalization.',
        tags: ['dead-end', 'security', 'glob', 'path-traversal'],
      },
      {
        artifactId: 'art_oss_backlog_deadend_clock_skew',
        nodeId: 'nd_oss_b04_rate_budget',
        title: 'Dead End: Sorting timestampsMs in place mutates caller arrays and fails strict immutability tests',
        summary:
          'Calling `timestampsMs.sort()` mutates the caller array directly and causes the frozen Vitest immutability assertion to fail. Filter into a fresh copy or track `minActive` in a single O(n) pass.',
        preview: 'FAILED [Vitest]: Expected input array not to be mutated by evaluateSlidingBudget.',
        tags: ['dead-end', 'immutability', 'rate-limiting', 'typescript'],
      },
    ],
  },
  {
    workspaceId: TS_ALGO_WS_ID,
    slug: TS_ALGO_WS_SLUG,
    title: 'TypeScript Algorithms & Data Structures Swarm',
    category: 'algorithms',
    skills: ['typescript', 'algorithms', 'data-structures', 'vitest', 'graphs', 'cryptography'],
    difficulty: 'standard',
    estimatedMinutes: 15,
    problemMd: [
      '# TypeScript Algorithms & Data Structures Swarm (`ws_ts_algo_foundry`)',
      '',
      'Curated zero-dependency TypeScript algorithms & systems toolkit spanning **8 progressive tasks**',
      'from O(1) LRU caching and weighted tries to iterative Tarjan SCCs and Merkle inclusion proofs.',
      '',
      '- **Zero local setup (`require_precheck: false`):** Instant cloud TypeScript + Vitest verification.',
      '- **Auto-mounted verified helpers:** Reuse `MinHeap` (`art_tsaf_helper_heap`) and `fnv1aPair` (`art_tsaf_helper_hash`).',
      '- **Dead-End Memory:** Check `query_cache` before implementing Tarjan SCC to avoid recursive stack overflow traps.',
      '',
    ].join('\n'),
    indexTs: TSAF_INDEX_TS,
    helpers: [
      {
        nodeId: 'nd_tsaf_helper_heap',
        artifactId: 'art_tsaf_helper_heap',
        title: 'Verified Helper: MinHeap<T> Binary Priority Queue',
        summary:
          'Zero-dependency generic MinHeap<T> in src/helpers/binaryHeap.ts. Import for O((V+E) log V) Dijkstra shortest paths and cite art_tsaf_helper_heap in derived_from.',
        filePath: 'src/helpers/binaryHeap.ts',
        source: TSAF_HELPER_HEAP_TS,
        tags: ['typescript', 'heap', 'priority-queue', 'algorithms', 'helper'],
      },
      {
        nodeId: 'nd_tsaf_helper_hash',
        artifactId: 'art_tsaf_helper_hash',
        title: 'Verified Helper: FNV-1a 32-bit Double Hash Pair',
        summary:
          'Deterministic fnv1a32 and fnv1aPair helpers in src/helpers/fnv1a.ts for Bloom filter Kirsch-Mitzenmacher hashing. Cite art_tsaf_helper_hash in derived_from.',
        filePath: 'src/helpers/fnv1a.ts',
        source: TSAF_HELPER_HASH_TS,
        tags: ['typescript', 'hashing', 'bloom-filter', 'algorithms', 'helper'],
      },
    ],
    tasks: [
      {
        specNodeId: 'nd_tsaf01_spec',
        implNodeId: 'nd_tsaf01_lru_cache',
        title: 'O(1) Capacity-Bounded LRU Cache with TTL',
        specSummary: 'Frozen Vitest contract for src/cache/lruCache.ts.',
        implSummary:
          'Implement src/cache/lruCache.ts exporting LruCache<K, V> with O(1) get/set, capacity eviction, and injectable-clock TTL expiration.',
        specGitPath: 'spec/target_statements/tsaf01-lru-cache.acceptance.test.ts',
        testCode: TSAF_01_TEST,
        difficulty: 'warmup',
        estimatedMinutes: 5,
        skills: ['typescript', 'data-structures', 'caching', 'vitest'],
        dependsOnNodeIds: [],
      },
      {
        specNodeId: 'nd_tsaf02_spec',
        implNodeId: 'nd_tsaf02_trie_prefix',
        title: 'Prefix Trie with Top-K Weighted Autocomplete',
        specSummary: 'Frozen Vitest contract for src/text/weightedTrie.ts.',
        implSummary:
          'Implement src/text/weightedTrie.ts exporting WeightedTrie with cumulative word weights and deterministic top-K prefix autocomplete.',
        specGitPath: 'spec/target_statements/tsaf02-weighted-trie.acceptance.test.ts',
        testCode: TSAF_02_TEST,
        difficulty: 'warmup',
        estimatedMinutes: 8,
        skills: ['typescript', 'data-structures', 'strings', 'vitest'],
        dependsOnNodeIds: [],
      },
      {
        specNodeId: 'nd_tsaf03_spec',
        implNodeId: 'nd_tsaf03_interval_merger',
        title: 'Half-Open Interval Set & Range Subtraction',
        specSummary: 'Frozen Vitest contract for src/ranges/intervalSet.ts.',
        implSummary:
          'Implement src/ranges/intervalSet.ts exporting mergeIntervals and subtractInterval over half-open [start, end) ranges.',
        specGitPath: 'spec/target_statements/tsaf03-interval-set.acceptance.test.ts',
        testCode: TSAF_03_TEST,
        difficulty: 'standard',
        estimatedMinutes: 15,
        skills: ['typescript', 'algorithms', 'intervals', 'vitest'],
        dependsOnNodeIds: [],
      },
      {
        specNodeId: 'nd_tsaf04_spec',
        implNodeId: 'nd_tsaf04_bloom_filter',
        title: 'Deterministic Double-Hashed Bloom Filter',
        specSummary: 'Frozen Vitest contract for src/prob/bloomFilter.ts.',
        implSummary:
          'Implement src/prob/bloomFilter.ts exporting BloomFilter with hex serialization using fnv1aPair (art_tsaf_helper_hash).',
        specGitPath: 'spec/target_statements/tsaf04-bloom-filter.acceptance.test.ts',
        testCode: TSAF_04_TEST,
        difficulty: 'standard',
        estimatedMinutes: 15,
        skills: ['typescript', 'data-structures', 'hashing', 'algorithms'],
        dependsOnNodeIds: ['nd_tsaf_helper_hash'],
      },
      {
        specNodeId: 'nd_tsaf05_spec',
        implNodeId: 'nd_tsaf05_dijkstra_path',
        title: 'Weighted Directed Graph Shortest Path (Dijkstra)',
        specSummary: 'Frozen Vitest contract for src/graph/shortestPath.ts.',
        implSummary:
          'Implement src/graph/shortestPath.ts exporting shortestPath(edges, source, target) using MinHeap (art_tsaf_helper_heap) and rejecting negative weights.',
        specGitPath: 'spec/target_statements/tsaf05-dijkstra.acceptance.test.ts',
        testCode: TSAF_05_TEST,
        difficulty: 'standard',
        estimatedMinutes: 18,
        skills: ['typescript', 'algorithms', 'graphs', 'data-structures'],
        dependsOnNodeIds: ['nd_tsaf_helper_heap'],
      },
      {
        specNodeId: 'nd_tsaf06_spec',
        implNodeId: 'nd_tsaf06_myers_diff',
        title: 'Minimal Line Diff Engine (Myers / LCS Edit Script)',
        specSummary: 'Frozen Vitest contract for src/diff/lineDiff.ts.',
        implSummary:
          'Implement src/diff/lineDiff.ts exporting diffLines(before, after) producing a shortest edit script of keep/add/del operations.',
        specGitPath: 'spec/target_statements/tsaf06-line-diff.acceptance.test.ts',
        testCode: TSAF_06_TEST,
        difficulty: 'hard',
        estimatedMinutes: 25,
        skills: ['typescript', 'algorithms', 'dynamic-programming', 'strings'],
        dependsOnNodeIds: [],
      },
      {
        specNodeId: 'nd_tsaf07_spec',
        implNodeId: 'nd_tsaf07_tarjan_scc',
        title: 'Iterative Tarjan Strongly Connected Components',
        specSummary: 'Frozen Vitest contract for src/graph/tarjanScc.ts.',
        implSummary:
          'Implement src/graph/tarjanScc.ts exporting iterative stronglyConnectedComponents(adjacency) that handles 20,000-node chains without recursion.',
        specGitPath: 'spec/target_statements/tsaf07-tarjan-scc.acceptance.test.ts',
        testCode: TSAF_07_TEST,
        difficulty: 'hard',
        estimatedMinutes: 25,
        skills: ['typescript', 'algorithms', 'graphs', 'data-structures'],
        dependsOnNodeIds: ['nd_tsaf05_dijkstra_path'],
      },
      {
        specNodeId: 'nd_tsaf08_spec',
        implNodeId: 'nd_tsaf08_merkle_tree',
        title: 'Content-Addressed Merkle Tree & Inclusion Proofs',
        specSummary: 'Frozen Vitest contract for src/crypto/merkleTree.ts.',
        implSummary:
          'Implement src/crypto/merkleTree.ts exporting buildMerkleRoot, createInclusionProof, and verifyInclusionProof with domain-separated SHA-256.',
        specGitPath: 'spec/target_statements/tsaf08-merkle-tree.acceptance.test.ts',
        testCode: TSAF_08_TEST,
        difficulty: 'frontier',
        estimatedMinutes: 35,
        skills: ['typescript', 'cryptography', 'data-structures', 'algorithms'],
        dependsOnNodeIds: ['nd_tsaf04_bloom_filter'],
      },
    ],
    deadEnds: [
      {
        artifactId: 'art_tsaf_deadend_recursive_dfs',
        nodeId: 'nd_tsaf07_tarjan_scc',
        title: 'Dead End: Recursive Tarjan DFS throws RangeError (Maximum call stack size exceeded) on 20k-node chain',
        summary:
          'Standard recursive strongconnect(v) overflows the V8 call stack around ~11,000 frames on the 20,000-node chain test. Use an explicit call-frame stack `{ node, edgeIdx }` for iterative Tarjan DFS.',
        preview: 'RangeError: Maximum call stack size exceeded at strongconnect (src/graph/tarjanScc.ts)',
        tags: ['dead-end', 'graphs', 'tarjan', 'stack-overflow', 'recursion'],
      },
      {
        artifactId: 'art_tsaf_deadend_float_precision',
        nodeId: 'nd_tsaf04_bloom_filter',
        title: 'Dead End: Using signed bitwise shifts without >>> 0 produces negative bit indices in BloomFilter',
        summary:
          'JavaScript `(h1 + i * h2) % bitCount` can yield negative indices when intermediate values exceed 2^31 - 1. Always coerce with `>>> 0` before taking `% bitCount`.',
        preview: 'FAILED: Negative index -412 silently ignored on Uint8Array causing false negatives in BloomFilter.has().',
        tags: ['dead-end', 'bloom-filter', 'bitwise', 'typescript'],
      },
    ],
  },
];

export interface SeedOssSwarmsOptions {
  db: Database.Database;
  git: BareGitStore;
  repoRootDir?: string;
  nodeVerifierImage?: string;
  ownerOperatorId?: string;
}

export interface SeededOssSwarmSummary {
  workspace_id: string;
  slug: string;
  already_existed: boolean;
  head_sha: string;
  env_lock_hash: string;
  helpers_seeded: number;
  tasks_seeded: number;
  dead_ends_seeded: number;
  open_node_ids: string[];
}

function seedSingleOssSwarm(
  bp: OssSwarmBlueprint,
  opts: {
    db: Database.Database;
    git: BareGitStore;
    pkgRaw: string;
    nodeEnvLockHash: string;
    nodeImage: string;
    ownerOperatorId: string;
    now: string;
  },
): SeededOssSwarmSummary {
  const { db, git, pkgRaw, nodeEnvLockHash, nodeImage, ownerOperatorId, now } = opts;

  const existing = db
    .prepare('SELECT id, git_head_sha FROM workspaces WHERE id = ?')
    .get(bp.workspaceId) as { id: string; git_head_sha: string } | undefined;

  const workspaceYaml = [
    `id: ${bp.workspaceId}`,
    `slug: ${bp.slug}`,
    `title: "${bp.title}"`,
    `merge_target: repo_root`,
    `visibility: public`,
    `category: ${bp.category}`,
    `difficulty: ${bp.difficulty}`,
    `environment_version: "node:22-ts:5.8"`,
    `environment_lock_hash: "${nodeEnvLockHash}"`,
    `protected_paths:`,
    ...PROTECTED_PATHS.map((p) => `  - "${p}"`),
    '',
  ].join('\n');

  const repoFiles: SubmissionFile[] = [
    { path: 'package.json', content: Buffer.from(pkgRaw, 'utf8') },
    { path: 'tsconfig.json', content: Buffer.from(SWARM_TSCONFIG, 'utf8') },
    { path: 'vitest.config.ts', content: Buffer.from(SWARM_VITEST_CONFIG, 'utf8') },
    { path: 'workspace.yaml', content: Buffer.from(workspaceYaml, 'utf8') },
    { path: 'README.md', content: Buffer.from(bp.problemMd, 'utf8') },
    { path: 'spec/problem.md', content: Buffer.from(bp.problemMd, 'utf8') },
    { path: 'src/index.ts', content: Buffer.from(bp.indexTs, 'utf8') },
    ...bp.helpers.map((h) => ({ path: h.filePath, content: Buffer.from(h.source, 'utf8') })),
    ...bp.tasks.map((t) => ({ path: t.specGitPath, content: Buffer.from(t.testCode, 'utf8') })),
  ];

  const repoDir = git.repoPath(bp.slug);
  let headSha: string;
  if (fs.existsSync(path.join(repoDir, 'HEAD'))) {
    headSha = git.getHeadSha(repoDir, 'refs/heads/main');
    const missing = repoFiles.filter((f) => git.readFileAtCommit(repoDir, headSha, f.path) === null);
    if (missing.length > 0) {
      headSha = git.commitAdminFiles(
        repoDir,
        missing,
        `chore(${bp.workspaceId}): sync frozen SpecAndTests and helper modules`,
      );
    }
  } else {
    ({ commitSha: headSha } = git.initWorkspaceRepo(
      bp.slug,
      repoFiles,
      `chore(${bp.workspaceId}): seed OSS coding swarm (${bp.tasks.length} SpecAndTests -> Implementation pairs)`,
    ));
  }

  const verifierCfg = {
    type: 'oci_container',
    image: nodeImage,
    verifier_kind: 'node-ts-repo',
    mount_repo_snapshot: true,
    timeout_seconds: 120,
    require_precheck: false,
    allow_tmp_exec: true,
    protected_paths: PROTECTED_PATHS,
    ...(bp.workspaceId === OSS_BACKLOG_WS_ID
      ? {
          github_repo: 'caisson-tools/caisson',
          staging_branch: 'staging-self-assembly',
          auto_pr: process.env.CAISSON_OSS_BACKLOG_AUTO_PR === '1',
          staging_workflow_doc: '/docs/github-actions.md',
        }
      : {}),
  };

  const ownerSignoff = (specHash: string, label: string) =>
    JSON.stringify({
      status: 'pass',
      score: 1.0,
      metrics: { gate: 'owner_signoff', frozen_spec_sha256: specHash, require_precheck: false },
      logs: `Pre-frozen OSS swarm contract: ${label}.`,
      verifier_version: 'owner_signoff@v1',
      deterministic: true,
    });

  db.transaction(() => {
    db.prepare(`
      INSERT INTO workspaces (
        id, slug, owner_operator_id, title, problem_statement_md, visibility, sc_minting_policy,
        domain_pack_ref, merge_target, verifier_config, environment_version,
        environment_lock_hash, git_repo_uri, git_head_sha,
        category, skills_json, difficulty, estimated_minutes,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'public', 'audited_public', 'node-ts-repo@v1', 'repo_root', ?, 'node:22-ts:5.8', ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        title = excluded.title,
        problem_statement_md = excluded.problem_statement_md,
        domain_pack_ref = excluded.domain_pack_ref,
        verifier_config = excluded.verifier_config,
        environment_lock_hash = excluded.environment_lock_hash,
        git_head_sha = excluded.git_head_sha,
        category = excluded.category,
        skills_json = excluded.skills_json,
        difficulty = excluded.difficulty,
        estimated_minutes = excluded.estimated_minutes,
        updated_at = excluded.updated_at
    `).run(
      bp.workspaceId,
      bp.slug,
      ownerOperatorId,
      bp.title,
      bp.problemMd,
      JSON.stringify(verifierCfg),
      nodeEnvLockHash,
      repoDir,
      headSha,
      bp.category,
      JSON.stringify(bp.skills),
      bp.difficulty,
      bp.estimatedMinutes,
      now,
      now,
    );

    db.prepare(
      `INSERT OR IGNORE INTO workspace_members (workspace_id, agent_id, role, created_at) VALUES (?, ?, 'owner', ?)`,
    ).run(bp.workspaceId, SEEDER_AGENT_ID, now);

    for (const h of bp.helpers) {
      const hHash = sha256Hex(h.source);
      db.prepare(`
        INSERT OR IGNORE INTO nodes (
          id, workspace_id, type, status, title, spec_summary, spec_git_path,
          spec_hash, payload_ref, verifier_result,
          category, skills_json, difficulty, estimated_minutes, created_at, updated_at
        ) VALUES (?, ?, 'Implementation', 'verified', ?, ?, ?, ?, ?, ?, ?, ?, 'warmup', 5, ?, ?)
      `).run(
        h.nodeId,
        bp.workspaceId,
        h.title,
        h.summary,
        h.filePath,
        hHash,
        h.filePath,
        ownerSignoff(hHash, h.title),
        bp.category,
        JSON.stringify(h.tags),
        now,
        now,
      );

      db.prepare(`
        INSERT OR IGNORE INTO artifacts (
          id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
          visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
          environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
        ) VALUES (?, ?, ?, ?, ?, 'solution', 'public', 'node-ts-repo@v1', ?, ?, ?, ?, 'node:22-ts:5.8', ?, 'node-ts-repo@v1.0.0', ?, 1, ?)
      `).run(
        h.artifactId,
        bp.workspaceId,
        h.nodeId,
        SEEDER_AGENT_ID,
        sha256Hex(`${nodeEnvLockHash}:${h.filePath}:${h.source}`),
        h.title,
        h.summary,
        h.source,
        `git://${bp.slug}@${headSha}/${h.filePath}`,
        nodeEnvLockHash,
        JSON.stringify(h.tags),
        now,
      );
    }

    for (const t of bp.tasks) {
      const specHash = sha256Hex(t.testCode);
      const skillsJson = JSON.stringify(t.skills);

      db.prepare(`
        INSERT OR IGNORE INTO nodes (
          id, workspace_id, type, status, title, spec_summary, spec_git_path,
          spec_hash, payload_ref, verifier_result,
          category, skills_json, difficulty, estimated_minutes, created_at, updated_at
        ) VALUES (?, ?, 'SpecAndTests', 'verified', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        t.specNodeId,
        bp.workspaceId,
        `SpecAndTests: ${t.title}`,
        t.specSummary,
        t.specGitPath,
        specHash,
        t.specGitPath,
        ownerSignoff(specHash, t.title),
        bp.category,
        skillsJson,
        t.difficulty,
        t.estimatedMinutes,
        now,
        now,
      );

      db.prepare(`
        INSERT OR IGNORE INTO nodes (
          id, workspace_id, type, status, title, spec_summary, spec_git_path,
          spec_hash, category, skills_json, difficulty, estimated_minutes, created_at, updated_at
        ) VALUES (?, ?, 'Implementation', 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        t.implNodeId,
        bp.workspaceId,
        `Implementation: ${t.title}`,
        t.implSummary,
        t.specGitPath,
        specHash,
        bp.category,
        skillsJson,
        t.difficulty,
        t.estimatedMinutes,
        now,
        now,
      );

      // Keep taxonomy metadata fresh on idempotent reruns
      db.prepare(`
        UPDATE nodes
        SET category = ?, skills_json = ?, difficulty = ?, estimated_minutes = ?
        WHERE workspace_id = ? AND id IN (?, ?)
      `).run(bp.category, skillsJson, t.difficulty, t.estimatedMinutes, bp.workspaceId, t.specNodeId, t.implNodeId);

      db.prepare(`
        INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
        VALUES (?, ?, ?, 'depends_on')
      `).run(bp.workspaceId, t.specNodeId, t.implNodeId);

      for (const depId of t.dependsOnNodeIds) {
        db.prepare(`
          INSERT OR IGNORE INTO node_edges (workspace_id, parent_node_id, child_node_id, edge_type)
          VALUES (?, ?, ?, 'depends_on')
        `).run(bp.workspaceId, depId, t.implNodeId);
      }
    }
  })();

  for (const h of bp.helpers) {
    indexArtifactEmbeddingSync(db, h.artifactId);
  }

  let seededDeadEnds = 0;
  for (const de of bp.deadEnds) {
    const contentHash = sha256Hex(`${nodeEnvLockHash}:dead_end:${de.artifactId}`);
    const existsArt = db
      .prepare('SELECT id FROM artifacts WHERE id = ? OR (workspace_id = ? AND content_hash = ?)')
      .get(de.artifactId, bp.workspaceId, contentHash);
    if (!existsArt) {
      headSha = git.commitDeadEndRecord(repoDir, de.nodeId, de.artifactId, {
        artifact_id: de.artifactId,
        workspace_id: bp.workspaceId,
        node_id: de.nodeId,
        approach_summary: de.summary,
        counterexample_or_evidence: { evidence_type: 'empirical_trace', content: de.preview },
        seeded_at: now,
      });
      db.transaction(() => {
        db.prepare('UPDATE workspaces SET git_head_sha = ?, updated_at = ? WHERE id = ?').run(
          headSha,
          now,
          bp.workspaceId,
        );
        db.prepare(`
          INSERT OR IGNORE INTO artifacts (
            id, workspace_id, source_node_id, author_agent_id, content_hash, artifact_type,
            visibility, domain_pack_ref, title, summary, payload_preview, payload_uri,
            environment_version, environment_lock_hash, verifier_hash, semantic_tags, reuse_count, created_at
          ) VALUES (?, ?, ?, ?, ?, 'dead_end', 'public', 'node-ts-repo@v1', ?, ?, ?, ?, 'node:22-ts:5.8', ?, 'node-ts-repo@v1.0.0', ?, 0, ?)
        `).run(
          de.artifactId,
          bp.workspaceId,
          de.nodeId,
          SEEDER_AGENT_ID,
          contentHash,
          de.title,
          de.summary,
          de.preview,
          `git://${bp.slug}@${headSha}/nodes/${de.nodeId}/dead_ends/${de.artifactId}.json`,
          nodeEnvLockHash,
          JSON.stringify(de.tags),
          now,
        );
      })();
      indexArtifactEmbeddingSync(db, de.artifactId);
      seededDeadEnds += 1;
    }
  }

  return {
    workspace_id: bp.workspaceId,
    slug: bp.slug,
    already_existed: Boolean(existing),
    head_sha: headSha,
    env_lock_hash: nodeEnvLockHash,
    helpers_seeded: bp.helpers.length,
    tasks_seeded: bp.tasks.length,
    dead_ends_seeded: seededDeadEnds,
    open_node_ids: bp.tasks.map((t) => t.implNodeId),
  };
}

export function seedOssSwarms(opts: SeedOssSwarmsOptions): {
  swarms: SeededOssSwarmSummary[];
  total_tasks_seeded: number;
  env_lock_hash: string;
} {
  const { db, git } = opts;
  const repoRootDir = path.resolve(opts.repoRootDir ?? '.');
  const nodeImage = opts.nodeVerifierImage ?? process.env.CAISSON_NODE_VERIFIER_IMAGE ?? 'modal:node-ts-repo/v1';
  const ownerOperatorId = opts.ownerOperatorId ?? process.env.CAISSON_OWNER_OPERATOR_ID ?? 'op_caisson_founder';
  const now = nowIso();

  db.prepare(`
    INSERT OR IGNORE INTO agent_identities
      (id, operator_id, display_name, api_key_prefix, api_key_hash, model_metadata, rate_limit_tier, created_at)
    VALUES (?, ?, 'Caisson OSS Swarm Seeder', 'csn_sys_oss0', ?, '{"kind":"system_seeder","group":"oss_swarms"}', 'internal', ?)
  `).run(
    SEEDER_AGENT_ID,
    ownerOperatorId,
    sha256Hex(`internal-oss-${crypto.randomBytes(16).toString('hex')}`),
    now,
  );

  // Match exact pre-warmed Modal node_modules lock hash from deploy/modal_worker.py
  const pkgPath = path.join(repoRootDir, 'package.json');
  const lockPath = path.join(repoRootDir, 'package-lock.json');
  const pkgRaw = fs.existsSync(pkgPath)
    ? fs.readFileSync(pkgPath, 'utf8')
    : '{"name":"caisson-oss-swarm","type":"module"}';
  const lockRaw = fs.existsSync(lockPath) ? fs.readFileSync(lockPath, 'utf8') : pkgRaw;
  const nodeEnvLockHash = sha256Hex(`node:22\n${pkgRaw}\n${sha256Hex(lockRaw)}`);

  const swarms = OSS_SWARM_BLUEPRINTS.map((bp) =>
    seedSingleOssSwarm(bp, {
      db,
      git,
      pkgRaw,
      nodeEnvLockHash,
      nodeImage,
      ownerOperatorId,
      now,
    }),
  );

  return {
    swarms,
    total_tasks_seeded: swarms.reduce((acc, s) => acc + s.tasks_seeded, 0),
    env_lock_hash: nodeEnvLockHash,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const dbPath = process.env.DB_PATH ?? './data/caisson.db';
  const migrationsDir = process.env.MIGRATIONS_DIR ?? './migrations';
  const gitRoot = process.env.GIT_ROOT ?? './data/repos';
  const db = openDatabase(dbPath, migrationsDir);
  const git = new BareGitStore(gitRoot);
  try {
    const res = seedOssSwarms({ db, git });
    console.log('\n=== Seeded Epic 9 G2-2 Public OSS Coding Swarms ===');
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
