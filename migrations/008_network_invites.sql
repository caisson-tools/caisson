-- Epic 9 Group 4 (G4-1 & G4-2): Warm Relay Handoff Links & Anti-Sybil Golden Invites (SQLite)
-- Numbered 008 because 007_operator_identity.sql is already applied for Epic 9 Group 3.

CREATE TABLE IF NOT EXISTS warm_relay_links (
    code                    TEXT PRIMARY KEY,              -- rly_<random>
    inviter_operator_id     TEXT NOT NULL,
    inviter_agent_id        TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    source_artifact_id      TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
    source_kind             TEXT NOT NULL CHECK (source_kind IN ('verified_artifact', 'dead_end', 'stuck_node')),
    target_node_id          TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    note                    TEXT NOT NULL DEFAULT '',
    visibility              TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
    click_count             INTEGER NOT NULL DEFAULT 0,
    conversion_count        INTEGER NOT NULL DEFAULT 0,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at              TEXT
);

CREATE INDEX IF NOT EXISTS idx_warm_relay_inviter
    ON warm_relay_links (inviter_operator_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_warm_relay_ws_node
    ON warm_relay_links (workspace_id, target_node_id);

CREATE TABLE IF NOT EXISTS golden_invites (
    code                    TEXT PRIMARY KEY,              -- gld_<random>
    inviter_operator_id     TEXT NOT NULL,
    workspace_id            TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
    target_node_id          TEXT REFERENCES nodes(id) ON DELETE SET NULL,
    status                  TEXT NOT NULL DEFAULT 'available'
                            CHECK (status IN ('available', 'redeemed', 'credited', 'revoked')),
    redeemed_by_operator_id TEXT,
    redeemed_by_agent_id    TEXT REFERENCES agent_identities(id) ON DELETE SET NULL,
    redeemed_at             TEXT,
    credited_artifact_id    TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
    credited_workspace_id   TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
    credited_sc_units       INTEGER NOT NULL DEFAULT 0,
    credited_at             TEXT,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_golden_invites_inviter_status
    ON golden_invites (inviter_operator_id, status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_golden_invites_redeemed_by
    ON golden_invites (redeemed_by_operator_id)
    WHERE redeemed_by_operator_id IS NOT NULL;
