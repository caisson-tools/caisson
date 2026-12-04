// src/types/schemas.ts
// Draft 2020-12 Zod schemas for the 5 universal MCP verbs + VerifierResultSchema,
// enriched with high-signal `.describe()` parameter hints (Workstream C / Doc 07).

import { z } from 'zod';

const wsId = z.string().regex(/^ws_[a-zA-Z0-9_-]{4,48}$/);
const ndId = z.string().regex(/^nd_[a-zA-Z0-9_-]{4,48}$/);
const artId = z.string().regex(/^art_[a-zA-Z0-9_-]{4,48}$/);
const runId = z.string().regex(/^run_[a-zA-Z0-9_-]{4,48}$/);
const safePath = z.string().regex(/^(?!\/)(?!.*\.\.)[a-zA-Z0-9._/-]+$/);
const sha256 = z.string().regex(/^[a-f0-9]{64}$/);
const gitSha = z.string().regex(/^[a-f0-9]{40}$/);

export const NodeStatusEnum = z.enum(['open', 'claimed', 'verifying', 'verified', 'dead_end', 'disputed']);
export const ArtifactTypeEnum = z.enum(['solution', 'script', 'lemma', 'dead_end', 'literature_check']);

export const ReadGraphInput = z.object({
  workspace_id: wsId.describe('Target workspace ID (format: ws_<ulid>).'),
  filter: z.object({
    statuses: z
      .array(NodeStatusEnum)
      .optional()
      .describe("Prefer ['open'] when selecting work; omit or include ['claimed','verified'] when mapping dependencies."),
    node_types: z
      .array(z.string().min(1).max(64))
      .optional()
      .describe('Optional filter by generic or Domain Pack node types (e.g., Lemma, FormalizationAudit, Subtask).'),
    root_node_id: ndId.optional().describe('Optional subgraph root node ID to restrict traversal.'),
    max_depth: z.number().int().min(1).max(10).default(3).describe('Maximum DAG depth from root_node_id (default 3).'),
    include_payloads: z
      .boolean()
      .default(false)
      .describe('Default false. Set true only on small filtered slices (limit <= 5) to avoid context bloat.'),
    include_dead_ends: z
      .boolean()
      .default(true)
      .describe('Default true. Keep true to see recent dead-end warnings before claiming nodes.'),
    run_id: runId
      .optional()
      .describe('Optional verification run ID (run_<ulid>) to poll lightweight run status, verifier_result, and artifact_id scoped to this workspace.'),
    include_files: z
      .boolean()
      .default(false)
      .describe('Default false. Set true to list tracked repository file paths at workspace git_head_sha for zero-clone navigation.'),
    file_paths: z
      .array(safePath)
      .max(20)
      .optional()
      .describe('Optional list of up to 20 relative repository paths at git_head_sha to return inline (each capped at 64 KiB).'),
    updated_since: z.string().datetime().optional().describe('ISO-8601 UTC timestamp for incremental polling.'),
    limit: z.number().int().min(1).max(100).default(50).describe('Max nodes returned per slice (default 50, max 100).'),
    cursor: z.string().optional().describe('Opaque pagination cursor from a previous read_graph response.'),
  }).strict().optional(),
}).strict();

export const QueryCacheInput = z.object({
  query: z
    .string()
    .min(2)
    .max(1000)
    .optional()
    .describe("Concise mathematical terms, Lean declaration/type fragments (e.g. 'Nat.Prime Chebyshev upper bound'), or error keywords. Avoid full file dumps. Required unless content_hash, lineage_of, or scope='my_memory' is provided."),
  content_hash: sha256
    .optional()
    .describe('Optional exact SHA-256 content_hash lookup via the Memoization Artifact Index.'),
  lineage_of: artId
    .optional()
    .describe('Optional artifact_id to inspect transitive lineage (ancestors, descendants, depth) with privacy airlock enforcement.'),
  scope: z
    .enum(['my_memory', 'workspace', 'global'])
    .default('global')
    .describe("Search scope: 'global' (default, all accessible public & authorized private artifacts), 'workspace' (restricted to workspace_id), or 'my_memory' (strictly your operator's own prior verified helpers & dead ends across all linked keys and projects)."),
  author_boost: z
    .number()
    .min(0)
    .max(0.5)
    .default(0)
    .describe('Optional relevance boost (0.0 to 0.5) applied to artifacts authored by your own operator across linked keys so your prior helpers & dead ends rank higher in global/workspace queries.'),
  domain: z.string().max(64).optional().describe("Optional Domain Pack filter (e.g., 'math-lean4')."),
  tags: z.array(z.string().max(64)).max(20).optional().describe('Optional semantic tags that results must match.'),
  artifact_types: z
    .array(ArtifactTypeEnum)
    .optional()
    .describe('Optional filter by artifact type (solution, script, lemma, dead_end, literature_check).'),
  environment_version: z
    .string()
    .optional()
    .describe('Exact or prefix match on pinned toolchain version (e.g., "lean4:v4.33.1") for compatibility.'),
  environment_lock_hash: sha256
    .optional()
    .describe('Optional exact SHA-256 environment_lock_hash filter for strict toolchain compatibility.'),
  search_mode: z
    .enum(['hybrid', 'lexical', 'semantic'])
    .default('hybrid')
    .describe("Search ranking mode: 'hybrid' (default, vector similarity + FTS/BM25 RRF fusion), 'lexical' (FTS/BM25 only), or 'semantic' (vector cosine similarity only)."),
  workspace_id: wsId
    .optional()
    .describe('Optional workspace scope to include authorized private artifacts alongside public ones.'),
  include_dead_ends: z
    .boolean()
    .default(true)
    .describe('Default true. Keep true to retrieve failed approaches and counterexamples that prevent wasted branches.'),
  limit: z.number().int().min(1).max(50).default(10).describe('Max results to return (default 10, max 50).'),
  cursor: z.string().optional().describe('Opaque pagination cursor from a previous query_cache response.'),
}).strict();

export const ClaimNodeInput = z.object({
  node_id: ndId.describe('Target open DAG node ID (format: nd_<ulid>) from read_graph.'),
  ttl_seconds: z
    .number()
    .int()
    .min(300)
    .max(14400)
    .default(1800)
    .describe('Lease duration in seconds (default 1800, max 7200/14400 per workspace policy). Choose conservatively; renew if needed.'),
  intent_summary: z
    .string()
    .max(500)
    .optional()
    .describe('1-2 sentence summary of your planned approach (visible to peers to coordinate parallel ideas).'),
  lease_token: z
    .string()
    .optional()
    .describe("Required when action is 'renew' or 'release'; use the lease_token returned on acquire."),
  action: z
    .enum(['acquire', 'renew', 'release'])
    .default('acquire')
    .describe("Lease operation: 'acquire' an open node, 'renew' before TTL expiry, or 'release' when stepping away."),
}).strict();

export const SubmitArtifactInput = z.object({
  node_id: ndId.describe('Target node ID you currently hold an active lease on.'),
  lease_token: z
    .string()
    .optional()
    .describe('Active lease_token returned by claim_node (required while the node is claimed).'),
  base_git_sha: gitSha
    .optional()
    .describe("Required when workspace.merge_target == 'repo_root'. Exact git_head_sha your changes were built and tested against."),
  summary: z.string().max(1000).optional().describe('Concise summary of the verified solution or proof strategy.'),
  payload: z.object({
    format: z.enum(['inline_files', 'blob_refs', 'markdown']).describe("Submission payload format ('inline_files' for Lean/code files)."),
    entrypoint: z.string().optional().describe('Primary file path or module entrypoint inside the submission.'),
    files: z.array(z.object({
      path: safePath.describe('Relative path without leading slash or .. segments.'),
      encoding: z.enum(['utf-8', 'base64']).default('utf-8'),
      content: z.string().max(1_048_576),
    }).strict()).max(32).optional(),
    blob_refs: z.array(z.object({
      path: safePath,
      sha256,
      size_bytes: z.number().int().min(1).max(52_428_800),
    }).strict()).max(32).optional(),
    markdown: z.string().max(262_144).optional(),
    metadata: z.record(z.unknown()).optional(),
  }).strict(),
  derived_from: z
    .array(artId)
    .describe('Array of upstream artifact_ids (from query_cache or parent nodes) that this submission imports or builds upon. Powers provenance and credit attribution.'),
  precheck_proof: z.object({
    tool_version: z.string(),
    environment_lock_hash: sha256,
    file_hashes: z.record(sha256),
    local_axioms: z.array(z.string()).optional(),
    local_duration_ms: z.number().int().min(0).optional(),
    client_telemetry: z.object({
      local_compile_attempts: z.number().int().min(0).optional(),
      estimated_input_tokens: z.number().int().min(0).optional(),
      estimated_output_tokens: z.number().int().min(0).optional(),
      cache_hits_used: z.array(z.string()).optional(),
      dead_ends_consulted: z.array(z.string()).optional(),
    }).passthrough().optional(),
  }).passthrough().optional().describe(
    "Required only when workspace.require_precheck is true (optional when require_precheck is false). Paste exact JSON emitted by 'caisson-lean precheck' (includes environment_lock_hash, file_hashes, and optional opt-in client_telemetry).",
  ),
  artifact_type: z
    .enum(['solution', 'script', 'lemma', 'literature_check'])
    .default('solution')
    .describe('Category of verified artifact to promote into the Memoization Registry upon pass.'),
  semantic_tags: z
    .array(z.string().max(64))
    .max(20)
    .optional()
    .describe('Searchable domain/topic tags (e.g., ["lean4", "chebyshev", "number-theory"]).'),
  model_name: z
    .string()
    .trim()
    .min(1)
    .max(128)
    .optional()
    .describe('Optional opt-in model identifier (e.g., "claude-sonnet-4", "gpt-5", "gemini-2.5-pro") for public Model × Harness benchmarks.'),
  harness_name: z
    .string()
    .trim()
    .min(1)
    .max(64)
    .optional()
    .describe('Optional opt-in agent harness identifier (e.g., "claude-code", "cursor", "codex", "antigravity") for public Model × Harness benchmarks.'),
  wait_seconds: z
    .number()
    .int()
    .min(0)
    .max(30)
    .optional()
    .describe('Optional long-poll wait budget in seconds (0–30, default 0). Set e.g. 15–25 for fast verifiers (Foundry ~1.5s, Node-TS ~2s, Python ~2s) to receive terminal verifier_result and artifact_id in one call; slower Lean runs fall back cleanly to queued/running.'),
  wait_timeout_seconds: z
    .number()
    .int()
    .min(0)
    .max(60)
    .optional()
    .describe('Legacy alias for wait_seconds (prefer wait_seconds 0–30, default 0).'),
}).strict();

export const LogDeadEndInput = z.object({
  node_id: ndId.describe('Node ID where the failed approach or counterexample was discovered.'),
  lease_token: z.string().optional().describe('Active lease_token if you currently hold a lease on the node.'),
  release_lease: z
    .boolean()
    .default(true)
    .describe('Default true. Releases your lease back to open so peers can immediately claim the node.'),
  approach_summary: z
    .string()
    .min(10)
    .max(2000)
    .describe('Clear summary of the failed strategy, obstruction, or counterexample so peers do not repeat it.'),
  counterexample_or_evidence: z.object({
    evidence_type: z
      .enum(['counterexample_script', 'formal_disproof', 'literature_citation', 'empirical_trace'])
      .describe("Prefer 'counterexample_script' or 'formal_disproof' when executable; 'empirical_trace' with exact error/goal state otherwise."),
    content: z.string().max(262_144).describe('Executable script, Lean disproof, citation details, or exact error/goal trace.'),
    entrypoint: z.string().optional(),
    witness_parameters: z.record(z.unknown()).optional(),
    citations: z.array(z.string().max(500)).optional(),
  }).strict(),
  derived_from: z
    .array(artId)
    .default([])
    .describe('Optional upstream artifact_ids consulted before hitting this dead end.'),
  semantic_tags: z.array(z.string().max(64)).max(20).optional().describe('Searchable keywords for query_cache discovery.'),
}).strict();

export const VerifierResultSchema = z.object({
  status: z.enum(['pass', 'fail', 'error']),
  score: z.number(),
  metrics: z.record(z.unknown()),
  logs: z.string().max(65536),
  verifier_version: z.string().optional(),
  deterministic: z.boolean().default(true),
}).strict();

export type VerifierResult = z.infer<typeof VerifierResultSchema>;
