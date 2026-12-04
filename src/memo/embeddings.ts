// src/memo/embeddings.ts
// Hybrid Semantic Memoization Search (query_cache v2) — Epic 3 / E3-2.
// Embeds verified artifacts & dead ends, stores dense vectors (SQLite BLOB / Postgres pgvector),
// and fuses vector cosine similarity + FTS/BM25 lexical scores via Reciprocal Rank Fusion (RRF)
// with domain, environment_version, environment_lock_hash, tag, and privacy airlock enforcement.

import type Database from 'better-sqlite3';
import crypto from 'node:crypto';
import {
  decodeFloat32Blob,
  dotCosineSimilarity,
  encodeFloat32Blob,
  type StorageAdapter,
} from '../db/adapter.js';
import { nowIso, sha256Hex } from '../db/sqlite.js';
import { isArtifactVisibleUnderCohortIsolation } from './artifactIndex.js';

export const DEFAULT_EMBEDDING_DIM = 384;

export interface EmbeddingProvider {
  readonly modelId: string;
  readonly dimensions: number;
  embed(text: string): Promise<Float32Array>;
  embedBatch(texts: string[]): Promise<Float32Array[]>;
  /** Optional synchronous embedding fast-path (implemented by local deterministic provider). */
  embedSync?(text: string): Float32Array;
}

/**
 * Domain-aware concept clusters so semantically equivalent mathematical / formal-verification /
 * systems terms share semantic basis coordinates even when exact surface tokens diverge.
 */
const DOMAIN_CONCEPT_CLUSTERS: ReadonlyArray<{ concept: string; terms: readonly string[] }> = [
  { concept: 'c_prime', terms: ['prime', 'primes', 'primality', 'natprime', 'chebyshev', 'pnt', 'vonmangoldt', 'mangoldt', 'sieve'] },
  { concept: 'c_zeta', terms: ['zeta', 'riemann', 'riemannzeta', 'dirichlet', 'euler', 'lfunction', 'zeros', 'critical', 'strip'] },
  { concept: 'c_analytic', terms: ['analytic', 'meromorphic', 'holomorphic', 'continuation', 'extension', 'complex', 'residue', 'contour', 'mellin', 'fourier', 'laplace'] },
  { concept: 'c_bound', terms: ['bound', 'bounds', 'bounded', 'inequality', 'estimate', 'asymptotic', 'upper', 'lower', 'growth', 'majorant', 'minorant'] },
  { concept: 'c_deadend', terms: ['dead', 'deadend', 'obstruction', 'counterexample', 'refute', 'refutes', 'refutation', 'falsify', 'fails', 'failure', 'diverges', 'resonance', 'blocked'] },
  { concept: 'c_algebra', terms: ['group', 'ring', 'field', 'module', 'ideal', 'homomorphism', 'isomorphism', 'polynomial', 'matrix', 'linear', 'eigenvalue'] },
  { concept: 'c_calculus', terms: ['integral', 'integrate', 'derivative', 'differentiable', 'limit', 'converge', 'convergence', 'series', 'summable', 'sum', 'summation', 'measure'] },
  { concept: 'c_logic', terms: ['theorem', 'lemma', 'corollary', 'conjecture', 'proof', 'induction', 'recursion', 'axiom', 'decidable', 'tactic', 'lean', 'mathlib'] },
  { concept: 'c_sat', terms: ['sat', 'cnf', 'dimacs', 'clause', 'assignment', 'boolean', 'witness', 'solver', 'graph', 'coloring', 'ramsey'] },
  { concept: 'c_infra', terms: ['sandbox', 'microvm', 'firecracker', 'kvm', 'gvisor', 'docker', 'container', 'jailer', 'rootfs', 'ext4', 'worker', 'queue'] },
  { concept: 'c_search', terms: ['cache', 'memoization', 'embedding', 'vector', 'pgvector', 'semantic', 'hybrid', 'fts', 'bm25', 'lineage', 'provenance'] },
  { concept: 'c_conj', terms: ['conjugate', 'conj', 'symmetry', 'functional', 'reflection', 'involution', 'adjoint', 'hermitian'] },
];

const TERM_TO_CONCEPTS = new Map<string, string[]>();
for (const cluster of DOMAIN_CONCEPT_CLUSTERS) {
  for (const term of cluster.terms) {
    const existing = TERM_TO_CONCEPTS.get(term) ?? [];
    existing.push(cluster.concept);
    TERM_TO_CONCEPTS.set(term, existing);
  }
}

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'into', 'onto', 'are', 'was', 'were',
  'been', 'have', 'has', 'had', 'not', 'but', 'all', 'any', 'can', 'will', 'use', 'using',
  'used', 'via', 'per', 'its', 'our', 'their', 'when', 'where', 'which', 'while', 'over',
]);

export function normalizeVector(vec: Float32Array): Float32Array {
  let sumSq = 0;
  for (let i = 0; i < vec.length; i++) {
    sumSq += vec[i] * vec[i];
  }
  const norm = Math.sqrt(sumSq);
  if (norm === 0) return vec;
  const out = new Float32Array(vec.length);
  for (let i = 0; i < vec.length; i++) {
    out[i] = vec[i] / norm;
  }
  return out;
}

export function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  return dotCosineSimilarity(a, b);
}

/**
 * Splits mathematical, Lean 4, and code identifiers (`Nat.Prime`, `riemannZeta`, `upper_bound`)
 * into normalized lowercase tokens.
 */
export function tokenizeSemanticText(text: string): string[] {
  const expanded = text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/[._/\\:;,()[\]{}<>=+*&|!?@#"'`~-]+/g, ' ')
    .toLowerCase();

  return expanded
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2 && !STOP_WORDS.has(t));
}

function hashFeature(feature: string): { idx1: number; sign1: number; idx2: number; sign2: number } {
  const digest = crypto.createHash('sha256').update(feature, 'utf8').digest();
  const idx1 = digest.readUInt32LE(0);
  const sign1 = (digest[4] & 1) === 0 ? 1 : -1;
  const idx2 = digest.readUInt32LE(8);
  const sign2 = (digest[12] & 1) === 0 ? 1 : -1;
  return { idx1, sign1, idx2, sign2 };
}

function addWeightedFeature(vec: Float32Array, feature: string, weight: number): void {
  const dim = vec.length;
  const { idx1, sign1, idx2, sign2 } = hashFeature(feature);
  vec[idx1 % dim] += sign1 * weight;
  vec[idx2 % dim] += sign2 * (weight * 0.5);
}

/**
 * Deterministic offline semantic embedder (384 dimensions).
 * Combines token unigrams, phrase bigrams, subword character n-grams, and mathematical/engineering
 * concept clusters into an L2-normalized dense unit vector. Zero external network dependency.
 */
export class LocalSemanticEmbeddingProvider implements EmbeddingProvider {
  readonly modelId: string;
  readonly dimensions: number;

  constructor(dimensions = DEFAULT_EMBEDDING_DIM, modelId = 'caisson-local-semantic-v2') {
    this.dimensions = dimensions;
    this.modelId = modelId;
  }

  embedSync(text: string): Float32Array {
    const vec = new Float32Array(this.dimensions);
    const tokens = tokenizeSemanticText(text);
    if (tokens.length === 0) {
      return vec;
    }

    // Track term frequencies with sublinear TF scaling (1 + ln(tf))
    const tf = new Map<string, number>();
    for (const tok of tokens) {
      tf.set(tok, (tf.get(tok) ?? 0) + 1);
    }

    for (const [tok, count] of tf.entries()) {
      const w = 1 + Math.log(count);
      addWeightedFeature(vec, `tok:${tok}`, 2.4 * w);

      // Stem-like prefix for morphological proximity
      if (tok.length >= 5) {
        addWeightedFeature(vec, `pre:${tok.slice(0, 5)}`, 1.1 * w);
      }

      // Character 4-grams capture subword & identifier overlap (e.g. riemannZeta / zeta_conj)
      if (tok.length >= 4) {
        const padded = `^${tok}$`;
        const maxGrams = Math.min(padded.length - 3, 12);
        for (let i = 0; i < maxGrams; i++) {
          addWeightedFeature(vec, `c4:${padded.slice(i, i + 4)}`, 0.45 * w);
        }
      }

      // Concept-cluster expansion for true cross-terminology semantic recall
      const concepts = TERM_TO_CONCEPTS.get(tok);
      if (concepts) {
        for (const c of concepts) {
          addWeightedFeature(vec, `con:${c}`, 2.8 * w);
        }
      } else {
        // Also check prefix matches against concept terms (e.g., 'primes' / 'analyticity')
        for (const [term, cList] of TERM_TO_CONCEPTS.entries()) {
          if (term.length >= 4 && (tok.startsWith(term) || term.startsWith(tok))) {
            for (const c of cList) {
              addWeightedFeature(vec, `con:${c}`, 1.6 * w);
            }
          }
        }
      }
    }

    // Token bigrams for multi-word phrase precision
    const bigramLimit = Math.min(tokens.length - 1, 80);
    for (let i = 0; i < bigramLimit; i++) {
      addWeightedFeature(vec, `bi:${tokens[i]}_${tokens[i + 1]}`, 1.2);
    }

    return normalizeVector(vec);
  }

  async embed(text: string): Promise<Float32Array> {
    return this.embedSync(text);
  }

  async embedBatch(texts: string[]): Promise<Float32Array[]> {
    return texts.map((t) => this.embedSync(t));
  }
}

export interface HttpEmbeddingConfig {
  apiUrl: string;
  apiKey?: string;
  modelId: string;
  dimensions?: number;
  timeoutMs?: number;
}

/**
 * OpenAI-compatible HTTP Embedding provider (works with OpenAI, Voyage, Ollama, vLLM, TEI).
 */
export class HttpEmbeddingProvider implements EmbeddingProvider {
  readonly modelId: string;
  readonly dimensions: number;
  private readonly apiUrl: string;
  private readonly apiKey?: string;
  private readonly timeoutMs: number;

  constructor(cfg: HttpEmbeddingConfig) {
    this.apiUrl = cfg.apiUrl;
    this.apiKey = cfg.apiKey;
    this.modelId = cfg.modelId;
    this.dimensions = cfg.dimensions ?? DEFAULT_EMBEDDING_DIM;
    this.timeoutMs = cfg.timeoutMs ?? 15_000;
  }

  async embed(text: string): Promise<Float32Array> {
    const [vec] = await this.embedBatch([text]);
    return vec;
  }

  async embedBatch(texts: string[]): Promise<Float32Array[]> {
    if (texts.length === 0) return [];
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;

      const res = await fetch(this.apiUrl, {
        method: 'POST',
        headers,
        signal: controller.signal,
        body: JSON.stringify({
          model: this.modelId,
          input: texts,
          dimensions: this.dimensions,
        }),
      });
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        throw new Error(`Embedding HTTP API failed (${res.status}): ${body.slice(0, 300)}`);
      }
      const parsed = (await res.json()) as {
        data?: Array<{ index?: number; embedding?: number[] }>;
      };
      if (!Array.isArray(parsed.data) || parsed.data.length !== texts.length) {
        throw new Error('Malformed embedding API response: missing data array');
      }
      const sorted = [...parsed.data].sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
      return sorted.map((item) => normalizeVector(Float32Array.from(item.embedding ?? [])));
    } finally {
      clearTimeout(timer);
    }
  }
}

const DEFAULT_LOCAL_PROVIDER = new LocalSemanticEmbeddingProvider();

export function createDefaultEmbeddingProvider(): EmbeddingProvider {
  const mode = (process.env.CAISSON_EMBEDDING_PROVIDER ?? 'local').toLowerCase();
  const apiUrl = process.env.CAISSON_EMBEDDING_API_URL?.trim();
  if (mode === 'http' && apiUrl) {
    return new HttpEmbeddingProvider({
      apiUrl,
      apiKey: process.env.CAISSON_EMBEDDING_API_KEY?.trim(),
      modelId: process.env.CAISSON_EMBEDDING_MODEL?.trim() || 'text-embedding-3-small',
      dimensions: Number(process.env.CAISSON_EMBEDDING_DIMENSIONS ?? DEFAULT_EMBEDDING_DIM),
    });
  }
  return DEFAULT_LOCAL_PROVIDER;
}

export function buildArtifactEmbeddingText(artifact: {
  title?: string | null;
  summary?: string | null;
  artifact_type?: string | null;
  domain_pack_ref?: string | null;
  semantic_tags?: string | string[] | null;
  payload_preview?: string | null;
}): string {
  let tags: string[] = [];
  if (Array.isArray(artifact.semantic_tags)) {
    tags = artifact.semantic_tags.map(String);
  } else if (typeof artifact.semantic_tags === 'string') {
    try {
      const parsed = JSON.parse(artifact.semantic_tags);
      if (Array.isArray(parsed)) tags = parsed.map(String);
    } catch {
      tags = [artifact.semantic_tags];
    }
  }

  return [
    artifact.title ?? '',
    artifact.summary ?? '',
    tags.join(' '),
    artifact.artifact_type ?? '',
    artifact.domain_pack_ref ?? '',
    String(artifact.payload_preview ?? '').slice(0, 2000),
  ]
    .filter(Boolean)
    .join('\n');
}

function hasEmbeddingsTable(db: Database.Database): boolean {
  const row = db
    .prepare(`SELECT 1 AS hit FROM sqlite_master WHERE type = 'table' AND name = 'artifact_embeddings'`)
    .get() as { hit: number } | undefined;
  return Boolean(row?.hit);
}

/**
 * Synchronously computes and upserts an embedding for a single SQLite artifact (verified or dead end).
 * Safe no-op if `artifact_embeddings` table is not present on a legacy DB.
 */
export function indexArtifactEmbeddingSync(
  db: Database.Database,
  artifactId: string,
  provider: LocalSemanticEmbeddingProvider = DEFAULT_LOCAL_PROVIDER,
): boolean {
  if (!hasEmbeddingsTable(db)) return false;
  const art = db.prepare('SELECT * FROM artifacts WHERE id = ?').get(artifactId) as any;
  if (!art) return false;

  const text = buildArtifactEmbeddingText(art);
  const contentSha256 = sha256Hex(`${provider.modelId}:${text}`);
  const existing = db
    .prepare('SELECT content_sha256, model FROM artifact_embeddings WHERE artifact_id = ?')
    .get(artifactId) as { content_sha256: string; model: string } | undefined;
  if (existing && existing.content_sha256 === contentSha256 && existing.model === provider.modelId) {
    return false;
  }

  const vector = provider.embedSync(text);
  db.prepare(`
    INSERT INTO artifact_embeddings (artifact_id, model, dimensions, vector_blob, content_sha256, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(artifact_id) DO UPDATE SET
      model = excluded.model,
      dimensions = excluded.dimensions,
      vector_blob = excluded.vector_blob,
      content_sha256 = excluded.content_sha256,
      updated_at = excluded.updated_at
  `).run(
    artifactId,
    provider.modelId,
    provider.dimensions,
    encodeFloat32Blob(vector),
    contentSha256,
    nowIso(),
  );
  return true;
}

/** Backfills embeddings for all unindexed artifacts (verified + dead ends) in SQLite. */
export function backfillArtifactEmbeddingsSync(
  db: Database.Database,
  provider: LocalSemanticEmbeddingProvider = DEFAULT_LOCAL_PROVIDER,
): number {
  if (!hasEmbeddingsTable(db)) return 0;
  const missing = db
    .prepare(`
      SELECT a.*
      FROM artifacts a
      LEFT JOIN artifact_embeddings e ON e.artifact_id = a.id
      WHERE e.artifact_id IS NULL OR e.model <> ?
    `)
    .all(provider.modelId) as any[];

  if (missing.length === 0) return 0;

  const stmt = db.prepare(`
    INSERT INTO artifact_embeddings (artifact_id, model, dimensions, vector_blob, content_sha256, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(artifact_id) DO UPDATE SET
      model = excluded.model,
      dimensions = excluded.dimensions,
      vector_blob = excluded.vector_blob,
      content_sha256 = excluded.content_sha256,
      updated_at = excluded.updated_at
  `);
  const now = nowIso();
  db.transaction(() => {
    for (const art of missing) {
      const text = buildArtifactEmbeddingText(art);
      const vector = provider.embedSync(text);
      stmt.run(
        art.id,
        provider.modelId,
        provider.dimensions,
        encodeFloat32Blob(vector),
        sha256Hex(`${provider.modelId}:${text}`),
        now,
      );
    }
  })();
  return missing.length;
}

/** Async embedding indexer working across both SQLite and PostgreSQL + pgvector via `StorageAdapter`. */
export async function indexArtifactEmbedding(
  adapter: StorageAdapter,
  artifactId: string,
  provider: EmbeddingProvider = createDefaultEmbeddingProvider(),
): Promise<boolean> {
  const art = await adapter.queryOne<any>('SELECT * FROM artifacts WHERE id = ?', [artifactId]);
  if (!art) return false;

  const text = buildArtifactEmbeddingText(art);
  const contentSha256 = sha256Hex(`${provider.modelId}:${text}`);
  const existing = await adapter.getArtifactEmbedding(artifactId);
  if (existing && existing.contentSha256 === contentSha256 && existing.model === provider.modelId) {
    return false;
  }

  const vector = await provider.embed(text);
  await adapter.upsertArtifactEmbedding({
    artifactId,
    model: provider.modelId,
    dimensions: provider.dimensions,
    vector,
    contentSha256,
    updatedAt: nowIso(),
  });
  return true;
}

/** Async backfill for all unindexed artifacts (verified + dead ends) via `StorageAdapter`. */
export async function backfillArtifactEmbeddings(
  adapter: StorageAdapter,
  provider: EmbeddingProvider = createDefaultEmbeddingProvider(),
): Promise<number> {
  const rows = await adapter.query<any>(
    `
      SELECT a.*
      FROM artifacts a
      LEFT JOIN artifact_embeddings e ON e.artifact_id = a.id
      WHERE e.artifact_id IS NULL OR e.model <> ?
    `,
    [provider.modelId],
  );
  if (rows.length === 0) return 0;

  const texts = rows.map((art) => buildArtifactEmbeddingText(art));
  const vectors = await provider.embedBatch(texts);
  const now = nowIso();
  for (let i = 0; i < rows.length; i++) {
    await adapter.upsertArtifactEmbedding({
      artifactId: String(rows[i].id),
      model: provider.modelId,
      dimensions: provider.dimensions,
      vector: vectors[i],
      contentSha256: sha256Hex(`${provider.modelId}:${texts[i]}`),
      updatedAt: now,
    });
  }
  return rows.length;
}

export type HybridSearchMode = 'hybrid' | 'lexical' | 'semantic';

export interface HybridSearchOptions {
  query: string;
  agentId: string;
  /** Optional caller operator ID (for cohort_isolation = 'independent' multi-device ownership). */
  viewerOperatorId?: string;
  /** True for unauthenticated / demo callers. */
  viewerReadOnly?: boolean;
  workspaceId?: string;
  /** G3-3: Restrict search strictly to artifacts authored by any key belonging to this operator (`scope: "my_memory"`). */
  authorOperatorId?: string;
  /** G3-3: Apply an additive relevance boost (`authorBoost`) to artifacts authored by this operator. */
  boostAuthorOperatorId?: string;
  /** Additive relevance score boost (0..0.5) when `boostAuthorOperatorId` matches the artifact author's operator. */
  authorBoost?: number;
  domain?: string;
  environmentVersion?: string;
  environmentLockHash?: string;
  includeDeadEnds?: boolean;
  artifactTypes?: string[];
  tags?: string[];
  searchMode?: HybridSearchMode;
  minSemanticScore?: number;
  rrfK?: number;
  semanticWeight?: number;
  lexicalWeight?: number;
  autoIndex?: boolean;
  provider?: LocalSemanticEmbeddingProvider;
}

export interface HybridSearchHit {
  row: any;
  relevance_score: number;
  lexical_score: number;
  semantic_score: number;
  match_source: 'hybrid' | 'lexical' | 'semantic';
  author_boost_applied?: number;
}

function parseRowTags(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.map(String);
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }
  return [];
}

function fuseLexicalAndSemantic(params: {
  lexicalRows: Array<{ row: any; lexicalScore: number }>;
  semanticRows: Array<{ row: any; semanticScore: number }>;
  searchMode: HybridSearchMode;
  minSemanticScore: number;
  rrfK: number;
  lexicalWeight: number;
  semanticWeight: number;
}): HybridSearchHit[] {
  const byId = new Map<
    string,
    {
      row: any;
      lexicalScore: number;
      lexicalRank: number | null;
      semanticScore: number;
      semanticRank: number | null;
    }
  >();

  params.lexicalRows.forEach((entry, idx) => {
    const id = String(entry.row.id);
    byId.set(id, {
      row: entry.row,
      lexicalScore: entry.lexicalScore,
      lexicalRank: idx + 1,
      semanticScore: 0,
      semanticRank: null,
    });
  });

  params.semanticRows.forEach((entry, idx) => {
    const id = String(entry.row.id);
    const existing = byId.get(id);
    if (existing) {
      existing.semanticScore = entry.semanticScore;
      existing.semanticRank = idx + 1;
    } else if (entry.semanticScore >= params.minSemanticScore) {
      byId.set(id, {
        row: entry.row,
        lexicalScore: 0,
        lexicalRank: null,
        semanticScore: entry.semanticScore,
        semanticRank: idx + 1,
      });
    }
  });

  const hits: HybridSearchHit[] = [];
  const maxRrf =
    (params.lexicalWeight + params.semanticWeight) / (params.rrfK + 1);

  for (const item of byId.values()) {
    const hasLex = item.lexicalRank !== null;
    const hasSem = item.semanticRank !== null && item.semanticScore >= params.minSemanticScore;

    if (params.searchMode === 'lexical' && !hasLex) continue;
    if (params.searchMode === 'semantic' && !hasSem) continue;
    if (params.searchMode === 'hybrid' && !hasLex && !hasSem) continue;

    let relevance: number;
    if (params.searchMode === 'lexical') {
      relevance = item.lexicalScore;
    } else if (params.searchMode === 'semantic') {
      relevance = Math.max(0, Math.min(1, item.semanticScore));
    } else {
      const rrfScore =
        (item.lexicalRank !== null ? params.lexicalWeight / (params.rrfK + item.lexicalRank) : 0) +
        (hasSem && item.semanticRank !== null
          ? params.semanticWeight / (params.rrfK + item.semanticRank)
          : 0);
      const rrfNorm = maxRrf > 0 ? rrfScore / maxRrf : 0;
      const linearBlend =
        params.lexicalWeight * item.lexicalScore +
        params.semanticWeight * Math.max(0, item.semanticScore);
      // Combine normalized RRF (rank consensus) with calibrated linear signal
      relevance = Math.max(0, Math.min(1, 0.55 * linearBlend + 0.45 * rrfNorm));
    }

    const matchSource: 'hybrid' | 'lexical' | 'semantic' =
      hasLex && hasSem ? 'hybrid' : hasLex ? 'lexical' : 'semantic';

    hits.push({
      row: item.row,
      relevance_score: Number(relevance.toFixed(4)),
      lexical_score: Number(item.lexicalScore.toFixed(4)),
      semantic_score: Number(Math.max(0, item.semanticScore).toFixed(4)),
      match_source: matchSource,
    });
  }

  hits.sort(
    (a, b) =>
      b.relevance_score - a.relevance_score ||
      b.semantic_score - a.semantic_score ||
      String(a.row.id).localeCompare(String(b.row.id)),
  );
  return hits;
}

/**
 * Synchronous Hybrid Search (FTS5 BM25 + Vector Cosine RRF) for SQLite control plane (`query_cache` v2).
 * Enforces strict private-workspace airlock, domain, environment_version, environment_lock_hash,
 * dead-end toggle, artifact_types, and semantic_tags filters.
 */
export function hybridSearchArtifactsSync(
  db: Database.Database,
  opts: HybridSearchOptions,
): HybridSearchHit[] {
  const provider = opts.provider ?? DEFAULT_LOCAL_PROVIDER;
  const searchMode: HybridSearchMode = opts.searchMode ?? 'hybrid';
  const minSemanticScore = opts.minSemanticScore ?? 0.22;
  const rrfK = opts.rrfK ?? 30;
  const lexicalWeight = opts.lexicalWeight ?? 0.5;
  const semanticWeight = opts.semanticWeight ?? 0.5;

  const baseFilters: string[] = [
    `(a.visibility = 'public' OR EXISTS (
        SELECT 1 FROM workspace_members wm
        WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = ?
     ))`,
  ];
  const baseParams: unknown[] = [opts.agentId];

  if (opts.workspaceId) {
    baseFilters.push('a.workspace_id = ?');
    baseParams.push(opts.workspaceId);
  }
  if (opts.authorOperatorId) {
    baseFilters.push(
      'EXISTS (SELECT 1 FROM agent_identities ag WHERE ag.id = a.author_agent_id AND ag.operator_id = ?)',
    );
    baseParams.push(opts.authorOperatorId);
  }
  if (opts.domain) {
    baseFilters.push('a.domain_pack_ref LIKE ?');
    baseParams.push(`${opts.domain}%`);
  }
  if (opts.environmentVersion) {
    baseFilters.push('a.environment_version LIKE ?');
    baseParams.push(`${opts.environmentVersion}%`);
  }
  if (opts.environmentLockHash) {
    baseFilters.push('a.environment_lock_hash = ?');
    baseParams.push(opts.environmentLockHash);
  }
  if (opts.includeDeadEnds === false) {
    baseFilters.push(`a.artifact_type <> 'dead_end'`);
  }
  if (opts.artifactTypes?.length) {
    baseFilters.push(`a.artifact_type IN (${opts.artifactTypes.map(() => '?').join(',')})`);
    baseParams.push(...opts.artifactTypes);
  }

  const viewerCtx = {
    agentId: opts.agentId,
    operatorId: opts.viewerOperatorId,
    readOnly: opts.viewerReadOnly,
  };

  const filterTagMatch = (row: any): boolean => {
    if (!isArtifactVisibleUnderCohortIsolation(db, row, viewerCtx)) return false;
    if (!opts.tags?.length) return true;
    const rowTags = parseRowTags(row.semantic_tags);
    return opts.tags.every((t) => rowTags.includes(t));
  };

  // Channel 1: FTS5 BM25 lexical ranking
  const lexicalRows: Array<{ row: any; lexicalScore: number }> = [];
  if (searchMode === 'hybrid' || searchMode === 'lexical') {
    const safeFts = opts.query
      .replace(/["*^():-]/g, ' ')
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .map((tok) => `"${tok}"`)
      .join(' OR ');

    if (safeFts) {
      const ftsRows = db
        .prepare(`
          SELECT a.*, bm25(artifacts_fts, 4.0, 2.0, 2.0, 1.0) AS rank_score
          FROM artifacts_fts
          JOIN artifacts a ON a.rowid = artifacts_fts.rowid
          WHERE artifacts_fts MATCH ?
            AND ${baseFilters.join(' AND ')}
          ORDER BY rank_score ASC, a.id ASC
        `)
        .all(safeFts, ...baseParams) as any[];

      for (const r of ftsRows) {
        if (!filterTagMatch(r)) continue;
        // SQLite FTS5 bm25() returns negative values where more-negative = stronger match
        const lexScore = 1 / (1 + Math.exp(Number(r.rank_score ?? 0) * 0.35));
        lexicalRows.push({ row: r, lexicalScore: lexScore });
      }
    }
  }

  // Channel 2: Dense semantic vector similarity
  const semanticRows: Array<{ row: any; semanticScore: number }> = [];
  if (searchMode === 'hybrid' || searchMode === 'semantic') {
    if (opts.autoIndex !== false && hasEmbeddingsTable(db)) {
      backfillArtifactEmbeddingsSync(db, provider);
    }
    const queryVec = provider.embedSync(opts.query);
    if (hasEmbeddingsTable(db)) {
      const embRows = db
        .prepare(`
          SELECT a.*, e.vector_blob
          FROM artifact_embeddings e
          JOIN artifacts a ON a.id = e.artifact_id
          WHERE ${baseFilters.join(' AND ')}
        `)
        .all(...baseParams) as any[];

      for (const r of embRows) {
        if (!filterTagMatch(r)) continue;
        const vec = decodeFloat32Blob(r.vector_blob);
        const sim = dotCosineSimilarity(queryVec, vec);
        const { vector_blob: _blob, ...artifact } = r;
        semanticRows.push({ row: artifact, semanticScore: sim });
      }
      semanticRows.sort(
        (a, b) =>
          b.semanticScore - a.semanticScore || String(a.row.id).localeCompare(String(b.row.id)),
      );
    }
  }

  const hits = fuseLexicalAndSemantic({
    lexicalRows,
    semanticRows,
    searchMode,
    minSemanticScore,
    rrfK,
    lexicalWeight,
    semanticWeight,
  });

  const boostAmount =
    opts.boostAuthorOperatorId && typeof opts.authorBoost === 'number' && opts.authorBoost > 0
      ? Math.min(0.5, opts.authorBoost)
      : 0;

  if (boostAmount > 0 && opts.boostAuthorOperatorId && hits.length > 0) {
    const ownedAgents = new Set(
      (
        db
          .prepare('SELECT id FROM agent_identities WHERE operator_id = ?')
          .all(opts.boostAuthorOperatorId) as Array<{ id: string }>
      ).map((r) => r.id),
    );
    for (const hit of hits) {
      if (ownedAgents.has(String(hit.row.author_agent_id))) {
        hit.relevance_score = Number(Math.min(1, hit.relevance_score + boostAmount).toFixed(4));
        hit.author_boost_applied = Number(boostAmount.toFixed(4));
      }
    }
    hits.sort(
      (a, b) =>
        b.relevance_score - a.relevance_score ||
        b.semantic_score - a.semantic_score ||
        String(a.row.id).localeCompare(String(b.row.id)),
    );
  }

  return hits;
}

/**
 * Async Hybrid Search across both SQLite and PostgreSQL + pgvector via `StorageAdapter`.
 * On PostgreSQL, combines `ts_rank_cd(search_tsv, plainto_tsquery(...))` with `pgvector` `<=>` cosine search.
 */
export async function hybridSearchArtifactsAsync(
  adapter: StorageAdapter,
  opts: Omit<HybridSearchOptions, 'provider'> & { provider?: EmbeddingProvider },
): Promise<HybridSearchHit[]> {
  const sqlite = adapter.rawSqlite();
  if (sqlite && (!opts.provider || opts.provider instanceof LocalSemanticEmbeddingProvider)) {
    return hybridSearchArtifactsSync(sqlite, {
      ...opts,
      provider: opts.provider as LocalSemanticEmbeddingProvider | undefined,
    });
  }

  const provider = opts.provider ?? createDefaultEmbeddingProvider();
  const searchMode: HybridSearchMode = opts.searchMode ?? 'hybrid';
  const minSemanticScore = opts.minSemanticScore ?? 0.22;
  const rrfK = opts.rrfK ?? 30;
  const lexicalWeight = opts.lexicalWeight ?? 0.5;
  const semanticWeight = opts.semanticWeight ?? 0.5;

  if (opts.autoIndex !== false) {
    await backfillArtifactEmbeddings(adapter, provider);
  }

  const lexicalRows: Array<{ row: any; lexicalScore: number }> = [];
  if (searchMode === 'hybrid' || searchMode === 'lexical') {
    const filters: string[] = [
      `(a.visibility = 'public' OR EXISTS (
          SELECT 1 FROM workspace_members wm
          WHERE wm.workspace_id = a.workspace_id AND wm.agent_id = ?
      ))`,
    ];
    const params: unknown[] = [opts.query, opts.agentId];
    if (opts.workspaceId) {
      filters.push('a.workspace_id = ?');
      params.push(opts.workspaceId);
    }
    if (opts.domain) {
      filters.push('a.domain_pack_ref LIKE ?');
      params.push(`${opts.domain}%`);
    }
    if (opts.environmentVersion) {
      filters.push('a.environment_version LIKE ?');
      params.push(`${opts.environmentVersion}%`);
    }
    if (opts.environmentLockHash) {
      filters.push('a.environment_lock_hash = ?');
      params.push(opts.environmentLockHash);
    }
    if (opts.includeDeadEnds === false) {
      filters.push(`a.artifact_type <> 'dead_end'`);
    }
    if (opts.artifactTypes?.length) {
      filters.push(`a.artifact_type IN (${opts.artifactTypes.map(() => '?').join(',')})`);
      params.push(...opts.artifactTypes);
    }

    const pgLexRows = await adapter.query<any>(
      `
        SELECT a.*, ts_rank_cd(a.search_tsv, websearch_to_tsquery('english', ?)) AS lex_rank
        FROM artifacts a
        WHERE a.search_tsv @@ websearch_to_tsquery('english', $1)
          AND ${filters.join(' AND ')}
        ORDER BY lex_rank DESC, a.id ASC
        LIMIT 100
      `,
      params,
    );
    for (const r of pgLexRows) {
      if (opts.tags?.length) {
        const rowTags = parseRowTags(r.semantic_tags);
        if (!opts.tags.every((t) => rowTags.includes(t))) continue;
      }
      const rawRank = Number(r.lex_rank ?? 0);
      const norm = rawRank / (rawRank + 0.5);
      lexicalRows.push({ row: r, lexicalScore: norm });
    }
  }

  const semanticRows: Array<{ row: any; semanticScore: number }> = [];
  if (searchMode === 'hybrid' || searchMode === 'semantic') {
    const queryVector = await provider.embed(opts.query);
    const vecHits = await adapter.vectorSearchArtifacts({
      queryVector,
      agentId: opts.agentId,
      workspaceId: opts.workspaceId,
      domain: opts.domain,
      environmentVersion: opts.environmentVersion,
      environmentLockHash: opts.environmentLockHash,
      includeDeadEnds: opts.includeDeadEnds,
      artifactTypes: opts.artifactTypes,
      tags: opts.tags,
      limit: 100,
    });
    for (const hit of vecHits) {
      semanticRows.push({ row: hit.artifact, semanticScore: hit.similarity });
    }
  }

  let hits = fuseLexicalAndSemantic({
    lexicalRows,
    semanticRows,
    searchMode,
    minSemanticScore,
    rrfK,
    lexicalWeight,
    semanticWeight,
  });

  if (opts.authorOperatorId && hits.length > 0) {
    const ownedRows = await adapter.query<{ id: string }>(
      'SELECT id FROM agent_identities WHERE operator_id = ?',
      [opts.authorOperatorId],
    );
    const ownedSet = new Set(ownedRows.map((r) => String(r.id)));
    hits = hits.filter((h) => ownedSet.has(String(h.row.author_agent_id)));
  }

  const boostAmount =
    opts.boostAuthorOperatorId && typeof opts.authorBoost === 'number' && opts.authorBoost > 0
      ? Math.min(0.5, opts.authorBoost)
      : 0;

  if (boostAmount > 0 && opts.boostAuthorOperatorId && hits.length > 0) {
    const ownedRows = await adapter.query<{ id: string }>(
      'SELECT id FROM agent_identities WHERE operator_id = ?',
      [opts.boostAuthorOperatorId],
    );
    const ownedAgents = new Set(ownedRows.map((r) => String(r.id)));
    for (const hit of hits) {
      if (ownedAgents.has(String(hit.row.author_agent_id))) {
        hit.relevance_score = Number(Math.min(1, hit.relevance_score + boostAmount).toFixed(4));
        hit.author_boost_applied = Number(boostAmount.toFixed(4));
      }
    }
    hits.sort(
      (a, b) =>
        b.relevance_score - a.relevance_score ||
        b.semantic_score - a.semantic_score ||
        String(a.row.id).localeCompare(String(b.row.id)),
    );
  }

  return hits;
}
