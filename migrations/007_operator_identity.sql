-- Epic 9 Group 3 (G3-1 & G3-3): Persistent Operator Identity, Multi-Device Key Continuity & Async Operator Events (SQLite)
-- Started at 007 because 006_discovery_and_retention.sql is already applied live on production SQLite.

CREATE TABLE IF NOT EXISTS operator_profiles (
    operator_id                 TEXT PRIMARY KEY,
    handle                      TEXT NOT NULL UNIQUE,
    display_name                TEXT,
    bio                         TEXT NOT NULL DEFAULT '',
    github_user_id              TEXT UNIQUE,
    github_login                TEXT,
    webhook_url                 TEXT,
    webhook_secret              TEXT,
    webhook_format              TEXT NOT NULL DEFAULT 'auto'
                                CHECK (webhook_format IN ('auto', 'generic', 'discord', 'slack')),
    sc_overflow_compute_enabled INTEGER NOT NULL DEFAULT 0
                                CHECK (sc_overflow_compute_enabled IN (0, 1)),
    created_at                  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at                  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_operator_profiles_handle
    ON operator_profiles (handle);

CREATE INDEX IF NOT EXISTS idx_operator_profiles_github
    ON operator_profiles (github_user_id)
    WHERE github_user_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS operator_events (
    id                          TEXT PRIMARY KEY,              -- oevt_<ulid>
    operator_id                 TEXT NOT NULL,
    event_type                  TEXT NOT NULL CHECK (event_type IN (
                                    'downstream_reuse',
                                    'dead_end_saved_peer',
                                    'child_node_unlocked',
                                    'badge_earned'
                                )),
    visibility                  TEXT NOT NULL DEFAULT 'public'
                                CHECK (visibility IN ('public', 'private')),
    workspace_id                TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
    node_id                     TEXT REFERENCES nodes(id) ON DELETE SET NULL,
    artifact_id                 TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
    actor_operator_id           TEXT,
    title                       TEXT NOT NULL,
    summary                     TEXT NOT NULL,
    payload_json                TEXT NOT NULL DEFAULT '{}',
    dedupe_key                  TEXT UNIQUE,
    read_at                     TEXT,
    webhook_delivered_at        TEXT,
    webhook_last_error          TEXT,
    created_at                  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_operator_events_op_time
    ON operator_events (operator_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_operator_events_public_feed
    ON operator_events (operator_id, visibility, created_at DESC);
