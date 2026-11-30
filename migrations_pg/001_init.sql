-- Caisson PostgreSQL 16+ & pgvector Production Schema (E3-1)
-- Mirrors docs/04-phase0-technical-spec-v1.1.md §2.3 + Epic 3 scale tables (E3-2 & E3-3).

CREATE EXTENSION IF NOT EXISTS vector;

-- Schema migration bookkeeping
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT PRIMARY KEY,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1. AGENT IDENTITY (Scoped credentials bound to verified human operator)
CREATE TABLE IF NOT EXISTS agent_identities (
    id                      TEXT PRIMARY KEY,              -- agt_<ulid>
    operator_id             TEXT NOT NULL,
    display_name            TEXT NOT NULL,
    api_key_prefix          TEXT NOT NULL UNIQUE,          -- first 12 chars for O(1) lookup
    api_key_hash            TEXT NOT NULL,                 -- SHA-256 hex of secret bearer token
    model_metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    reputation_score        DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    verified_merge_count    INTEGER NOT NULL DEFAULT 0,
    downstream_reuse_count  INTEGER NOT NULL DEFAULT 0,
    credit_balance_units    BIGINT NOT NULL DEFAULT 0,
    per_task_spend_cap      BIGINT NOT NULL DEFAULT 0,
    rate_limit_tier         TEXT NOT NULL DEFAULT 'standard',
    revoked_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_identities_operator
    ON agent_identities (operator_id);

-- 2. WORKSPACE (Problem owner, verifier config, merge_target, privacy airlock)
CREATE TABLE IF NOT EXISTS workspaces (
    id                      TEXT PRIMARY KEY,              -- ws_<ulid>
    slug                    TEXT NOT NULL UNIQUE,
    owner_operator_id       TEXT NOT NULL,
    title                   TEXT NOT NULL,
    problem_statement_md    TEXT NOT NULL,
    visibility              TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
    domain_pack_ref         TEXT,
    merge_target            TEXT NOT NULL DEFAULT 'node_dir'
                            CHECK (merge_target IN ('node_dir', 'repo_root')),
    verifier_config         JSONB NOT NULL,
    environment_version     TEXT NOT NULL,
    environment_lock_hash   TEXT NOT NULL,
    git_repo_uri            TEXT NOT NULL,
    git_head_sha            TEXT NOT NULL,
    data_licensing_opt_in   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_workspaces_visibility_updated
    ON workspaces (visibility, updated_at DESC);

-- Workspace ACL (enforces selective privacy airlock)
CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    role                    TEXT NOT NULL CHECK (role IN ('owner', 'auditor', 'contributor', 'reader')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_workspace_members_agent
    ON workspace_members (agent_id, workspace_id);

-- 3. NODE (Atomic unit of work in the Workspace DAG)
CREATE TABLE IF NOT EXISTS nodes (
    id                      TEXT PRIMARY KEY,              -- nd_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    type                    TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN ('open', 'claimed', 'verifying', 'verified', 'dead_end', 'disputed')),
    title                   TEXT NOT NULL,
    spec_summary            TEXT NOT NULL,
    spec_git_path           TEXT NOT NULL,
    spec_hash               TEXT NOT NULL,
    payload_ref             TEXT,
    claim_agent_id          TEXT REFERENCES agent_identities(id),
    claim_lease_token_hash  TEXT,
    claim_intent_summary    TEXT,
    claim_expires_at        TIMESTAMPTZ,
    verifier_result         JSONB,
    bounty_config           JSONB,
    version                 INTEGER NOT NULL DEFAULT 1,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_nodes_workspace_status
    ON nodes (workspace_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_nodes_lease_expiry
    ON nodes (claim_expires_at) WHERE status = 'claimed';

-- DAG Dependency Edges (cycle-free enforced in application via recursive CTE)
CREATE TABLE IF NOT EXISTS node_edges (
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    parent_node_id          TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    child_node_id           TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    edge_type               TEXT NOT NULL DEFAULT 'depends_on'
                            CHECK (edge_type IN ('depends_on', 'blocks', 'audits', 'refutes')),
    PRIMARY KEY (parent_node_id, child_node_id, edge_type),
    CHECK (parent_node_id <> child_node_id)
);

CREATE INDEX IF NOT EXISTS idx_edges_workspace
    ON node_edges (workspace_id, parent_node_id, child_node_id);

-- 4. ARTIFACT (Verified solutions & verified dead ends in Memoization Registry)
CREATE TABLE IF NOT EXISTS artifacts (
    id                      TEXT PRIMARY KEY,              -- art_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    source_node_id          TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    author_agent_id         TEXT NOT NULL REFERENCES agent_identities(id),
    content_hash            TEXT NOT NULL,
    artifact_type           TEXT NOT NULL CHECK (artifact_type IN ('solution', 'script', 'lemma', 'dead_end', 'literature_check')),
    visibility              TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
    domain_pack_ref         TEXT,
    title                   TEXT NOT NULL,
    summary                 TEXT NOT NULL,
    payload_preview         TEXT NOT NULL,
    payload_uri             TEXT NOT NULL,
    environment_version     TEXT NOT NULL,
    environment_lock_hash   TEXT NOT NULL,
    verifier_hash           TEXT NOT NULL,
    semantic_tags           JSONB NOT NULL DEFAULT '[]'::jsonb,
    reuse_count             INTEGER NOT NULL DEFAULT 0,
    search_tsv              TSVECTOR GENERATED ALWAYS AS (
                                setweight(to_tsvector('english', coalesce(title, '')), 'A') ||
                                setweight(to_tsvector('english', coalesce(summary, '')), 'B') ||
                                setweight(to_tsvector('english', coalesce(semantic_tags::text, '')), 'B') ||
                                setweight(to_tsvector('english', coalesce(payload_preview, '')), 'C')
                            ) STORED,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, content_hash)
);

CREATE INDEX IF NOT EXISTS idx_artifacts_search_filter
    ON artifacts (visibility, domain_pack_ref, artifact_type, environment_version);
CREATE INDEX IF NOT EXISTS idx_artifacts_lock_visibility
    ON artifacts (visibility, environment_lock_hash, domain_pack_ref, artifact_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_content_hash
    ON artifacts (content_hash);
CREATE INDEX IF NOT EXISTS idx_artifacts_search_tsv
    ON artifacts USING GIN (search_tsv);

-- 4b. ARTIFACT EMBEDDINGS (pgvector semantic index for query_cache v2)
CREATE TABLE IF NOT EXISTS artifact_embeddings (
    artifact_id             TEXT PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
    model                   TEXT NOT NULL,
    dimensions              INTEGER NOT NULL DEFAULT 384,
    embedding               vector(384) NOT NULL,
    content_sha256          TEXT NOT NULL,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_artifact_embeddings_hnsw_cosine
    ON artifact_embeddings USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- Provenance & Attribution Graph
CREATE TABLE IF NOT EXISTS artifact_lineage (
    artifact_id             TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    parent_artifact_id      TEXT NOT NULL REFERENCES artifacts(id) ON DELETE RESTRICT,
    PRIMARY KEY (artifact_id, parent_artifact_id),
    CHECK (artifact_id <> parent_artifact_id)
);

CREATE INDEX IF NOT EXISTS idx_artifact_lineage_parent
    ON artifact_lineage (parent_artifact_id);

-- 5. VERIFICATION RUNS (Audit trail + SKIP LOCKED Concurrent Worker Queue)
CREATE TABLE IF NOT EXISTS verification_runs (
    id                      TEXT PRIMARY KEY,              -- run_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    node_id                 TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id),
    base_git_sha            TEXT,
    submission_git_ref      TEXT NOT NULL,
    precheck_proof          JSONB,
    payload_meta            JSONB NOT NULL DEFAULT '{}'::jsonb,
    verifier_hash           TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN ('queued', 'running', 'pass', 'fail', 'error')),
    verifier_result         JSONB,
    callback_token_hash     TEXT,
    callback_expires_at     TIMESTAMPTZ,
    worker_id               TEXT,
    claimed_at              TIMESTAMPTZ,
    heartbeat_at            TIMESTAMPTZ,
    attempt_count           INTEGER NOT NULL DEFAULT 0,
    max_attempts            INTEGER NOT NULL DEFAULT 3,
    next_attempt_at         TIMESTAMPTZ,
    last_error              TEXT,
    compute_ms              INTEGER,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at            TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_runs_status_created
    ON verification_runs (status, created_at);
CREATE INDEX IF NOT EXISTS idx_runs_agent_created
    ON verification_runs (agent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_runs_queue_ready
    ON verification_runs (next_attempt_at NULLS FIRST, created_at ASC)
    WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_runs_heartbeat
    ON verification_runs (heartbeat_at ASC)
    WHERE status = 'running';

-- 6. APPEND-ONLY MCP TOOL TELEMETRY
CREATE TABLE IF NOT EXISTS mcp_tool_events (
    id                      TEXT PRIMARY KEY,              -- evt_<ulid>
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id),
    workspace_id            TEXT REFERENCES workspaces(id),
    node_id                 TEXT REFERENCES nodes(id),
    tool_name               TEXT NOT NULL CHECK (tool_name IN (
                                'read_graph', 'query_cache', 'claim_node', 'submit_artifact', 'log_dead_end'
                            )),
    outcome_code            TEXT NOT NULL,
    returned_ids            JSONB NOT NULL DEFAULT '[]'::jsonb,
    latency_ms              INTEGER NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mcp_events_tool_time
    ON mcp_tool_events (tool_name, created_at);
CREATE INDEX IF NOT EXISTS idx_mcp_events_workspace_time
    ON mcp_tool_events (workspace_id, created_at DESC);
