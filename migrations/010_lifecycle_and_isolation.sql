-- Epic 11 Group 1 (H1-2 & H1-3): Cohort Isolation, Deadlines, Archival, Account Recovery,
-- USD Payout Requests (H2-2), and Contributor Decomposition Proposals (H3-2) (SQLite)

ALTER TABLE workspaces
    ADD COLUMN cohort_isolation TEXT NOT NULL DEFAULT 'collaborative'
    CHECK (cohort_isolation IN ('collaborative', 'independent'));

ALTER TABLE workspaces
    ADD COLUMN submission_deadline_at TEXT;

ALTER TABLE workspaces
    ADD COLUMN archived_at TEXT;

CREATE INDEX IF NOT EXISTS idx_workspaces_archived
    ON workspaces (archived_at, visibility);

CREATE TABLE IF NOT EXISTS operator_recovery_codes (
    id              TEXT PRIMARY KEY,              -- rcd_<ulid>
    operator_id     TEXT NOT NULL,
    code_hash       TEXT NOT NULL,                 -- sha256(normalized_code)
    code_prefix     TEXT NOT NULL,                 -- first 4 chars for display/debug
    used_at         TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (operator_id, code_hash)
);

CREATE INDEX IF NOT EXISTS idx_operator_recovery_codes_op
    ON operator_recovery_codes (operator_id, used_at);

CREATE TABLE IF NOT EXISTS web_login_tokens (
    id              TEXT PRIMARY KEY,              -- wlt_<ulid>
    operator_id     TEXT NOT NULL,
    agent_id        TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE,          -- sha256(raw_token)
    expires_at      TEXT NOT NULL,
    used_at         TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_web_login_tokens_expires
    ON web_login_tokens (expires_at);

CREATE TABLE IF NOT EXISTS usd_payout_requests (
    id                  TEXT PRIMARY KEY,          -- pay_<ulid>
    operator_id         TEXT NOT NULL,
    amount_cents        INTEGER NOT NULL CHECK (amount_cents > 0),
    payout_method       TEXT NOT NULL,             -- e.g. 'stripe_connect', 'bank_ach', 'paypal', 'other'
    payout_destination  TEXT NOT NULL,             -- destination email/handle/reference
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'processing', 'paid', 'failed')),
    ledger_tx_id        TEXT,
    notes               TEXT,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    processed_at        TEXT
);

CREATE INDEX IF NOT EXISTS idx_usd_payout_requests_op
    ON usd_payout_requests (operator_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_usd_payout_requests_status
    ON usd_payout_requests (status, created_at ASC);

CREATE TABLE IF NOT EXISTS node_proposals (
    id                      TEXT PRIMARY KEY,      -- prp_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    parent_node_id          TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    proposer_agent_id       TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    proposer_operator_id    TEXT NOT NULL,
    title                   TEXT NOT NULL,
    rationale               TEXT NOT NULL DEFAULT '',
    proposed_nodes_json     TEXT NOT NULL,         -- JSON array of proposed helper/sub-task specs
    status                  TEXT NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewer_operator_id    TEXT,
    review_note             TEXT,
    created_node_ids_json   TEXT NOT NULL DEFAULT '[]',
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    reviewed_at             TEXT
);

CREATE INDEX IF NOT EXISTS idx_node_proposals_ws_status
    ON node_proposals (workspace_id, status, created_at DESC);
