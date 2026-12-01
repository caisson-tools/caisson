-- Epic 9 Group 4 (G4-1 & G4-2): Warm Relay Handoff Links & Anti-Sybil Golden Invites (PostgreSQL)
-- Mirrors migrations/008_network_invites.sql with full SQLite + PostgreSQL parity.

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
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ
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
    redeemed_at             TIMESTAMPTZ,
    credited_artifact_id    TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
    credited_workspace_id   TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
    credited_sc_units       INTEGER NOT NULL DEFAULT 0,
    credited_at             TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_golden_invites_inviter_status
    ON golden_invites (inviter_operator_id, status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_golden_invites_redeemed_by
    ON golden_invites (redeemed_by_operator_id)
    WHERE redeemed_by_operator_id IS NOT NULL;
