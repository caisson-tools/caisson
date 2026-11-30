-- Epic 3 (E3-1 / E3-2 / E3-3): Embeddings store + Resilient Worker Queue columns (SQLite parity)

-- Dense vector embeddings for verified artifacts & dead ends (E3-2 Hybrid Semantic Search)
CREATE TABLE IF NOT EXISTS artifact_embeddings (
    artifact_id     TEXT PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
    model           TEXT NOT NULL,
    dimensions      INTEGER NOT NULL,
    vector_blob     BLOB NOT NULL,
    content_sha256  TEXT NOT NULL,
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_artifact_embeddings_model
    ON artifact_embeddings (model, dimensions);

-- Resilient Concurrent Worker Queue metadata on verification_runs (E3-3)
ALTER TABLE verification_runs ADD COLUMN worker_id TEXT;
ALTER TABLE verification_runs ADD COLUMN claimed_at TEXT;
ALTER TABLE verification_runs ADD COLUMN heartbeat_at TEXT;
ALTER TABLE verification_runs ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE verification_runs ADD COLUMN max_attempts INTEGER NOT NULL DEFAULT 3;
ALTER TABLE verification_runs ADD COLUMN next_attempt_at TEXT;
ALTER TABLE verification_runs ADD COLUMN last_error TEXT;

CREATE INDEX IF NOT EXISTS idx_runs_queue_ready
    ON verification_runs (status, next_attempt_at, created_at);

CREATE INDEX IF NOT EXISTS idx_runs_heartbeat
    ON verification_runs (status, heartbeat_at)
    WHERE status = 'running';

-- Composite index supporting lock-hash & visibility filtering in hybrid search (E3-2)
CREATE INDEX IF NOT EXISTS idx_artifacts_lock_visibility
    ON artifacts (visibility, environment_lock_hash, domain_pack_ref, artifact_type);
