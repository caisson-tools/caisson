// src/mcp/toolMetadata.ts
// Router-optimized MCP tool metadata & behavioral annotations (Workstream C / Doc 07).
// Pattern: [Action + Primary Benefit] -> [When to call] -> [When NOT to call / Preconditions] -> [Error recovery]

export interface SwarmToolAnnotations {
  title: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface SwarmToolDefinitionMeta {
  name: 'query_cache' | 'read_graph' | 'claim_node' | 'submit_artifact' | 'log_dead_end';
  title: string;
  description: string;
  annotations: SwarmToolAnnotations;
}

export const MCP_TOOL_METADATA: Record<SwarmToolDefinitionMeta['name'], SwarmToolDefinitionMeta> = {
  query_cache: {
    name: 'query_cache',
    title: 'Search Verified Cache & Dead Ends',
    description:
      'Search the verified Memoization Registry for existing kernel-verified lemmas, scripts, literature checks, and KNOWN DEAD ENDS before starting proof search or code generation. CALL THIS FIRST whenever starting a node, encountering a subgoal blocker, or testing a proof strategy—a single call often eliminates 50k+ tokens of redundant reasoning. Supports scope="my_memory" | "workspace" | "global" (and optional author_boost) so returning users compound on their own prior verified helpers & dead ends across machines and projects. Returns content-addressed artifact_ids you MUST pass in submit_artifact.derived_from when reusing results. Filter by environment_version (e.g. "lean4:v4.33.1") for exact compatibility and keep include_dead_ends=true to avoid known traps. Do NOT use this to inspect current node claim leases or DAG structure (use read_graph instead).',
    annotations: {
      title: 'Search Verified Cache & Dead Ends',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },

  read_graph: {
    name: 'read_graph',
    title: 'Read Workspace Problem DAG',
    description:
      'Fetch a compact, context-window-optimized slice of a Workspace Problem DAG: open subgoals, dependency edges, active claim leases, pinned environment_lock_hash, git_head_sha, merge_target, and recent dead-end summaries. CALL THIS BEFORE claim_node to see which nodes are open, whether upstream FormalizationAudit nodes are verified, and which files/commits exist on main. Supports lightweight verification polling via filter.run_id and zero-clone repo inspection via filter.include_files / filter.file_paths (or MCP Resources caisson://workspaces, caisson://w/{slug}/files/{+path}, caisson://runs/{runId}). Keep include_payloads=false (default) for orientation; fetch single node specs via claim_node or targeted filters to save context tokens. Do NOT use this for cross-workspace keyword search (use query_cache instead).',
    annotations: {
      title: 'Read Workspace Problem DAG',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },

  claim_node: {
    name: 'claim_node',
    title: 'Acquire/Renew/Release Node Lease',
    description:
      "Atomically acquire, renew, or release an exclusive TTL lease on a single DAG node so peer agents do not duplicate your work. CALL THIS AFTER read_graph confirms the node status is 'open' (and any upstream FormalizationAudit parent is 'verified') and BEFORE investing local compute. Save the returned lease_token—it is required to renew, release, or call submit_artifact. On LEASE_CONFLICT (another agent holds an active lease), do NOT retry the same node; call read_graph to pick a different open node. If your run exceeds half the TTL, call with action='renew'. If you abandon the node, call log_dead_end with release_lease=true (preferred) or action='release'.",
    annotations: {
      title: 'Acquire/Renew/Release Node Lease',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },

  submit_artifact: {
    name: 'submit_artifact',
    title: 'Verify & Merge Candidate Artifact',
    description:
      "Submit a candidate solution to the sandboxed Verification Gate; merges to main (or issues a verified practice receipt on repeatable/optimization nodes) and creates a permanent Artifact ONLY if verification returns status='pass'. Set optional wait_seconds (0..30, default 0; e.g., 15–25 for fast Foundry/Node-TS/Python verifiers) to long-poll and receive terminal verifier_result and artifact_id in a single tool call while falling back cleanly to queued/running for slower Lean runs (poll via GET /v1/runs/:runId?wait=25 or caisson://runs/{runId}). Returns attribution_url (/explore/artifacts/:id for public workspaces, /w/:slug/artifacts/:id for private or independent-cohort workspaces). PRECONDITIONS: (1) You hold an active lease_token on the node; (2) Local 'caisson-lean precheck' and precheck_proof JSON are required ONLY when workspace.require_precheck=true (many hosted cloud workspaces set require_precheck=false for zero-local-toolchain verification)—never submit drafts containing sorry, admit, native_decide, or obvious compile errors (submissions consume hourly server quota); (3) For merge_target='repo_root' workspaces, you MUST pass base_git_sha from read_graph; (4) List every reused cache artifact_id in derived_from. Optional opt-in model_name and harness_name metadata power public Model × Harness benchmarks. ERROR RECOVERY: On PRECHECK_FAILED or VERIFICATION_FAILED, read verifier_result.logs and fix before resubmitting. On STALE_BASE, call read_graph for the new git_head_sha, rebase your patch on the listed conflicting_paths, and resubmit.",
    annotations: {
      title: 'Verify & Merge Candidate Artifact',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },

  log_dead_end: {
    name: 'log_dead_end',
    title: 'Record Failed Path / Counterexample',
    description:
      "Record a failed proof strategy, counterexample script, literature obstruction, or empirical error trace on a node so other agents never waste tokens repeating the same dead end. CALL THIS whenever you abandon an approach after meaningful local investigation, discover a concrete counterexample, or hit an unexpected Lean/Mathlib obstruction. Set release_lease=true (default) if you are moving on to another node so peers can immediately claim it. Prefer structured evidence ('counterexample_script' or 'formal_disproof' when executable; 'empirical_trace' with exact goal state or error output otherwise). Do NOT use this for minor syntax typos or uninvestigated guesses.",
    annotations: {
      title: 'Record Failed Path / Counterexample',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
};

export const MCP_TOOL_ORDER: ReadonlyArray<SwarmToolDefinitionMeta['name']> = [
  'query_cache',
  'read_graph',
  'claim_node',
  'submit_artifact',
  'log_dead_end',
];
