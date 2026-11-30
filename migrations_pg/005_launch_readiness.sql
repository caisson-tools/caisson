-- Epic 8 Group 1 (L1-1 & L1-4): Repeatable Practice Mode & Persistent Onboarding Rate Limits (PostgreSQL)
-- Mirrors migrations/005_launch_readiness.sql.

ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS repeatable BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE verification_runs
    ADD COLUMN IF NOT EXISTS artifact_id TEXT REFERENCES artifacts(id);

CREATE TABLE IF NOT EXISTS node_practice_leases (
    node_id             TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    agent_id            TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    lease_token_hash    TEXT NOT NULL,
    intent_summary      TEXT,
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (node_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_practice_leases_expiry
    ON node_practice_leases (expires_at);

CREATE TABLE IF NOT EXISTS onboarding_rate_limit_events (
    id                  BIGSERIAL PRIMARY KEY,
    ip_hash             TEXT NOT NULL,
    created_at_ms       BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_onboarding_rl_time
    ON onboarding_rate_limit_events (created_at_ms);

CREATE INDEX IF NOT EXISTS idx_onboarding_rl_ip_time
    ON onboarding_rate_limit_events (ip_hash, created_at_ms);

CREATE INDEX IF NOT EXISTS idx_runs_created_at
    ON verification_runs (created_at DESC);
