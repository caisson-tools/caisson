-- Schema migration bookkeeping
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT PRIMARY KEY,
    applied_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- 1. AGENT IDENTITY (Scoped credentials bound to verified human operator)
CREATE TABLE IF NOT EXISTS agent_identities (
    id                      TEXT PRIMARY KEY,              -- agt_<ulid>
    operator_id             TEXT NOT NULL,
    display_name            TEXT NOT NULL,
    api_key_prefix          TEXT NOT NULL UNIQUE,          -- first 12 chars for O(1) lookup
    api_key_hash            TEXT NOT NULL,                 -- SHA-256 hex of secret bearer token
    model_metadata          TEXT NOT NULL DEFAULT '{}',    -- JSON object
    reputation_score        REAL NOT NULL DEFAULT 0.0,
    verified_merge_count    INTEGER NOT NULL DEFAULT 0,
    downstream_reuse_count  INTEGER NOT NULL DEFAULT 0,
    credit_balance_units    INTEGER NOT NULL DEFAULT 0,
    per_task_spend_cap      INTEGER NOT NULL DEFAULT 0,
    rate_limit_tier         TEXT NOT NULL DEFAULT 'standard',
    revoked_at              TEXT,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- 2. WORKSPACE (Problem owner, verifier config, merge_target, privacy airlock)
CREATE TABLE IF NOT EXISTS workspaces (
    id                      TEXT PRIMARY KEY,              -- ws_<ulid>
    slug                    TEXT NOT NULL UNIQUE,
    owner_operator_id       TEXT NOT NULL,
    title                   TEXT NOT NULL,
    problem_statement_md    TEXT NOT NULL,
    visibility              TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
    domain_pack_ref         TEXT,                          -- e.g., 'math-lean4@v1' or NULL
    merge_target            TEXT NOT NULL DEFAULT 'node_dir'
                            CHECK (merge_target IN ('node_dir', 'repo_root')),
    verifier_config         TEXT NOT NULL,                 -- JSON: {type, image, digest, mount_repo_snapshot, protected_paths, ...}
    environment_version     TEXT NOT NULL,                 -- e.g., 'lean4:v4.29.0@mathlib:9f3a2c1'
    environment_lock_hash   TEXT NOT NULL,                 -- SHA-256 of pinned toolchain + manifest
    git_repo_uri            TEXT NOT NULL,                 -- local bare repo path in Phase 0
    git_head_sha            TEXT NOT NULL,
    data_licensing_opt_in   INTEGER NOT NULL DEFAULT 0 CHECK (data_licensing_opt_in IN (0, 1)),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Workspace ACL (enforces selective privacy airlock)
CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    role                    TEXT NOT NULL CHECK (role IN ('owner', 'auditor', 'contributor', 'reader')),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (workspace_id, agent_id)
);

-- 3. NODE (Atomic unit of work in the Workspace DAG)
CREATE TABLE IF NOT EXISTS nodes (
    id                      TEXT PRIMARY KEY,              -- nd_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    type                    TEXT NOT NULL,                 -- Goal, Subtask, Conjecture, FormalizationAudit, Lemma, etc.
    status                  TEXT NOT NULL CHECK (status IN ('open', 'claimed', 'verifying', 'verified', 'dead_end', 'disputed')),
    title                   TEXT NOT NULL,
    spec_summary            TEXT NOT NULL,
    spec_git_path           TEXT NOT NULL,
    spec_hash               TEXT NOT NULL,                 -- SHA-256 of immutable target spec
    payload_ref             TEXT,                          -- Git commit/path ref for verified payload
    claim_agent_id          TEXT REFERENCES agent_identities(id),
    claim_lease_token_hash  TEXT,
    claim_intent_summary    TEXT,
    claim_expires_at        TEXT,                          -- ISO-8601 UTC
    verifier_result         TEXT,                          -- JSON: {status, score, metrics, logs}
    bounty_config           TEXT,                          -- JSON (Phase 3)
    version                 INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_nodes_workspace_status ON nodes (workspace_id, status);
CREATE INDEX IF NOT EXISTS idx_nodes_lease_expiry ON nodes (claim_expires_at) WHERE status = 'claimed';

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

CREATE INDEX IF NOT EXISTS idx_edges_workspace ON node_edges (workspace_id, parent_node_id, child_node_id);

-- 4. ARTIFACT (Verified solutions & verified dead ends in Memoization Registry)
CREATE TABLE IF NOT EXISTS artifacts (
    id                      TEXT PRIMARY KEY,              -- art_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    source_node_id          TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    author_agent_id         TEXT NOT NULL REFERENCES agent_identities(id),
    content_hash            TEXT NOT NULL,                 -- SHA-256 of canonicalized payload + env_lock_hash
    artifact_type           TEXT NOT NULL CHECK (artifact_type IN ('solution', 'script', 'lemma', 'dead_end', 'literature_check')),
    visibility              TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
    domain_pack_ref         TEXT,
    title                   TEXT NOT NULL,
    summary                 TEXT NOT NULL,
    payload_preview         TEXT NOT NULL,
    payload_uri             TEXT NOT NULL,                 -- git://<repo>@<sha>/<path> or blob://<sha256>
    environment_version     TEXT NOT NULL,
    environment_lock_hash   TEXT NOT NULL,
    verifier_hash           TEXT NOT NULL,
    semantic_tags           TEXT NOT NULL DEFAULT '[]',    -- JSON array of strings
    reuse_count             INTEGER NOT NULL DEFAULT 0,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (workspace_id, content_hash)
);

CREATE INDEX IF NOT EXISTS idx_artifacts_search_filter
    ON artifacts (visibility, domain_pack_ref, artifact_type, environment_version);

-- FTS5 Full-Text Index over Artifacts (Phase 0 Memoization Search)
CREATE VIRTUAL TABLE IF NOT EXISTS artifacts_fts USING fts5(
    title,
    summary,
    semantic_tags,
    payload_preview,
    content='artifacts',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS trg_artifacts_ai AFTER INSERT ON artifacts BEGIN
    INSERT INTO artifacts_fts(rowid, title, summary, semantic_tags, payload_preview)
    VALUES (new.rowid, new.title, new.summary, new.semantic_tags, new.payload_preview);
END;

CREATE TRIGGER IF NOT EXISTS trg_artifacts_ad AFTER DELETE ON artifacts BEGIN
    INSERT INTO artifacts_fts(artifacts_fts, rowid, title, summary, semantic_tags, payload_preview)
    VALUES ('delete', old.rowid, old.title, old.summary, old.semantic_tags, old.payload_preview);
END;

CREATE TRIGGER IF NOT EXISTS trg_artifacts_au AFTER UPDATE ON artifacts BEGIN
    INSERT INTO artifacts_fts(artifacts_fts, rowid, title, summary, semantic_tags, payload_preview)
    VALUES ('delete', old.rowid, old.title, old.summary, old.semantic_tags, old.payload_preview);
    INSERT INTO artifacts_fts(rowid, title, summary, semantic_tags, payload_preview)
    VALUES (new.rowid, new.title, new.summary, new.semantic_tags, new.payload_preview);
END;

-- Provenance & Attribution Graph
CREATE TABLE IF NOT EXISTS artifact_lineage (
    artifact_id             TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    parent_artifact_id      TEXT NOT NULL REFERENCES artifacts(id) ON DELETE RESTRICT,
    PRIMARY KEY (artifact_id, parent_artifact_id),
    CHECK (artifact_id <> parent_artifact_id)
);

-- Verification Audit Trail & Compute Accounting
CREATE TABLE IF NOT EXISTS verification_runs (
    id                      TEXT PRIMARY KEY,              -- run_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    node_id                 TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id),
    base_git_sha            TEXT,                          -- main SHA submission was built/verified against
    submission_git_ref      TEXT NOT NULL,                 -- refs/attempts/run_<ulid>
    precheck_proof          TEXT,                          -- JSON (incl. opt-in client_telemetry)
    payload_meta            TEXT NOT NULL DEFAULT '{}',    -- JSON: {artifact_type, summary, semantic_tags, derived_from, entrypoint}
    verifier_hash           TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN ('queued', 'running', 'pass', 'fail', 'error')),
    verifier_result         TEXT,                          -- JSON: canonical {status, score, metrics, logs}
    callback_token_hash     TEXT,                          -- Single-use SHA-256 hash for async BYOV webhook callback
    callback_expires_at     TEXT,                          -- ISO-8601 UTC callback expiry
    compute_ms              INTEGER,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    completed_at            TEXT
);

CREATE INDEX IF NOT EXISTS idx_runs_status_created ON verification_runs (status, created_at);
CREATE INDEX IF NOT EXISTS idx_runs_agent_created ON verification_runs (agent_id, created_at);

-- Phase 0 Append-Only MCP Tool Telemetry (per 04 v1.1 & 05)
CREATE TABLE IF NOT EXISTS mcp_tool_events (
    id                      TEXT PRIMARY KEY,              -- evt_<ulid>
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id),
    workspace_id            TEXT REFERENCES workspaces(id),
    node_id                 TEXT REFERENCES nodes(id),
    tool_name               TEXT NOT NULL CHECK (tool_name IN (
                                'read_graph', 'query_cache', 'claim_node', 'submit_artifact', 'log_dead_end'
                            )),
    outcome_code            TEXT NOT NULL,                 -- 'OK', 'LEASE_CONFLICT', 'STALE_BASE', 'PRECHECK_FAILED', etc.
    returned_ids            TEXT NOT NULL DEFAULT '[]',    -- JSON array of artifact_ids / dead_end_ids exposed
    latency_ms              INTEGER NOT NULL,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_mcp_events_tool_time ON mcp_tool_events (tool_name, created_at);
