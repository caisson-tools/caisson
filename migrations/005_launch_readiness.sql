-- Epic 8 Group 1 (L1-1 & L1-4): Repeatable Practice Mode & Persistent Onboarding Rate Limits (SQLite)

-- L1-1: Mark quickstart/practice nodes as repeatable so unlimited concurrent/sequential newcomers
-- can claim, submit, verify, and receive personal receipts + attribution links without locking out peers.
ALTER TABLE nodes ADD COLUMN repeatable INTEGER NOT NULL DEFAULT 0 CHECK (repeatable IN (0, 1));

-- L1-1: Link each passing verification run to the exact verified artifact it minted (supports concurrent practice runs).
ALTER TABLE verification_runs ADD COLUMN artifact_id TEXT REFERENCES artifacts(id);

-- L1-1: Per-agent isolated leases for repeatable practice nodes (prevents 30-min abandoned lease lockouts
-- and concurrent cross-user LEASE_CONFLICT on shared quickstart nodes).
CREATE TABLE IF NOT EXISTS node_practice_leases (
    node_id             TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    agent_id            TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    lease_token_hash    TEXT NOT NULL,
    intent_summary      TEXT,
    expires_at          TEXT NOT NULL,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (node_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_practice_leases_expiry
    ON node_practice_leases (expires_at);

-- L1-4: Persistent sliding-window rate-limit event log for `/v1/onboarding/register` and `/start`
-- so per-IP and global onboarding rate limits survive server restarts and container redeploys.
CREATE TABLE IF NOT EXISTS onboarding_rate_limit_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_hash             TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_onboarding_rl_time
    ON onboarding_rate_limit_events (created_at_ms);

CREATE INDEX IF NOT EXISTS idx_onboarding_rl_ip_time
    ON onboarding_rate_limit_events (ip_hash, created_at_ms);

-- L1-4: Index supporting fast global sliding-window compute circuit breaker counts (hourly & daily).
CREATE INDEX IF NOT EXISTS idx_runs_created_at
    ON verification_runs (created_at);
