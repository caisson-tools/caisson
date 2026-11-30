-- Epic 5 (E5-1 / E5-2): Prepaid USD Credit Ledger, Dual-Ledger Firewall,
-- Automated Bounty Escrow, Anti-Slop Staking & Dependency Royalties (SQLite)
-- Reference: docs/08-business-model-unit-economics-branding-spec.md §3 & docs/01 §6
--
-- Dual-Ledger Firewall Invariant:
--   Every table in this migration strictly enforces currency = 'USD'.
--   Swarm Credits (SC) and Prepaid USD Credits are physically separated at the database layer.
--   DB triggers forbid any SC account prefix from entering USD accounts/lines, and forbid
--   any UPDATE/DELETE mutation on immutable USD double-entry journal tables.

-- 1. PREPAID USD ACCOUNTS (Operator balances, bounty/stake escrows, and system contra accounts)
CREATE TABLE IF NOT EXISTS usd_accounts (
    account_id              TEXT PRIMARY KEY,              -- 'usd_op:<op>', 'usd_escrow:<bty>', 'usd_stake:<stk>', 'usd_sys:*'
    account_type            TEXT NOT NULL CHECK (account_type IN (
                                'operator',
                                'bounty_escrow',
                                'stake_escrow',
                                'system_funding',
                                'system_revenue',
                                'system_slash_pool',
                                'system_payout'
                            )),
    operator_id             TEXT UNIQUE,                   -- non-null for operator accounts
    currency                TEXT NOT NULL DEFAULT 'USD' CHECK (currency = 'USD'),
    balance_cents           INTEGER NOT NULL DEFAULT 0,    -- Exact integer cents (1 USD = 100 cents)
    lifetime_funded_cents   INTEGER NOT NULL DEFAULT 0 CHECK (lifetime_funded_cents >= 0),
    lifetime_earned_cents   INTEGER NOT NULL DEFAULT 0 CHECK (lifetime_earned_cents >= 0),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK (account_id LIKE 'usd_%')
);

CREATE INDEX IF NOT EXISTS idx_usd_accounts_type_balance
    ON usd_accounts (account_type, balance_cents DESC);

-- Seed system contra accounts idempotently
INSERT OR IGNORE INTO usd_accounts (account_id, account_type, operator_id, currency, balance_cents)
VALUES
    ('usd_sys:stripe_funding',   'system_funding',    NULL, 'USD', 0),
    ('usd_sys:platform_revenue', 'system_revenue',    NULL, 'USD', 0),
    ('usd_sys:slash_pool',       'system_slash_pool', NULL, 'USD', 0),
    ('usd_sys:payout_clearing',  'system_payout',     NULL, 'USD', 0);

-- 2. IMMUTABLE APPEND-ONLY USD DOUBLE-ENTRY JOURNAL HEADERS
CREATE TABLE IF NOT EXISTS usd_journal_entries (
    id                      TEXT PRIMARY KEY,              -- usj_<ulid>
    idempotency_key         TEXT UNIQUE,
    entry_type              TEXT NOT NULL CHECK (entry_type IN (
                                'stripe_deposit',
                                'sponsor_funding',
                                'bounty_escrow_lock',
                                'bounty_escrow_refund',
                                'bounty_settlement',
                                'stake_lock',
                                'stake_refund',
                                'stake_slash',
                                'payout_withdrawal'
                            )),
    currency                TEXT NOT NULL DEFAULT 'USD' CHECK (currency = 'USD'),
    workspace_id            TEXT REFERENCES workspaces(id) ON DELETE RESTRICT,
    bounty_id               TEXT,
    reference_type          TEXT,
    reference_id            TEXT,
    memo                    TEXT NOT NULL DEFAULT '',
    metadata                TEXT NOT NULL DEFAULT '{}',    -- JSON object
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_usd_journal_type_time
    ON usd_journal_entries (entry_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_usd_journal_bounty
    ON usd_journal_entries (bounty_id, created_at DESC);

-- 3. IMMUTABLE USD DOUBLE-ENTRY LEDGER LINES (Every entry_id MUST sum to delta_cents = 0)
CREATE TABLE IF NOT EXISTS usd_ledger_lines (
    id                      TEXT PRIMARY KEY,              -- usl_<ulid>
    entry_id                TEXT NOT NULL REFERENCES usd_journal_entries(id) ON DELETE RESTRICT,
    account_id              TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    delta_cents             INTEGER NOT NULL CHECK (delta_cents <> 0),
    balance_after_cents     INTEGER NOT NULL,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK (account_id LIKE 'usd_%')
);

CREATE INDEX IF NOT EXISTS idx_usd_lines_entry
    ON usd_ledger_lines (entry_id);

CREATE INDEX IF NOT EXISTS idx_usd_lines_account_time
    ON usd_ledger_lines (account_id, created_at DESC);

-- Immutability Triggers: forbid UPDATE or DELETE on usd_journal_entries and usd_ledger_lines
CREATE TRIGGER IF NOT EXISTS trg_usd_journal_no_update
BEFORE UPDATE ON usd_journal_entries
BEGIN
    SELECT RAISE(ABORT, 'USD_LEDGER_IMMUTABLE: usd_journal_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_usd_journal_no_delete
BEFORE DELETE ON usd_journal_entries
BEGIN
    SELECT RAISE(ABORT, 'USD_LEDGER_IMMUTABLE: usd_journal_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_usd_lines_no_update
BEFORE UPDATE ON usd_ledger_lines
BEGIN
    SELECT RAISE(ABORT, 'USD_LEDGER_IMMUTABLE: usd_ledger_lines is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_usd_lines_no_delete
BEFORE DELETE ON usd_ledger_lines
BEGIN
    SELECT RAISE(ABORT, 'USD_LEDGER_IMMUTABLE: usd_ledger_lines is append-only');
END;

-- Dual-Ledger Firewall Triggers: block any SC conversion or SC account cross-posting at DB level
CREATE TRIGGER IF NOT EXISTS trg_usd_journal_firewall_no_sc
BEFORE INSERT ON usd_journal_entries
WHEN NEW.currency <> 'USD'
   OR lower(COALESCE(NEW.reference_type, '')) LIKE '%swarm_credit%'
   OR lower(COALESCE(NEW.reference_type, '')) LIKE '%sc_convert%'
BEGIN
    SELECT RAISE(ABORT, 'DUAL_LEDGER_FIREWALL: Swarm Credits (SC) cannot convert to or fund USD ledger');
END;

-- 4. PER-TASK AGENT SPEND CAP TRACKER (prevents split-spend bypass of agent_identities.per_task_spend_cap)
CREATE TABLE IF NOT EXISTS usd_agent_task_spend (
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    task_key                TEXT NOT NULL,                 -- e.g., 'node:<node_id>' or 'bounty:<bounty_id>'
    spent_cents             INTEGER NOT NULL DEFAULT 0 CHECK (spent_cents >= 0),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (agent_id, task_key)
);

-- 5. USD BOUNTY ESCROW BOARD (E5-2)
CREATE TABLE IF NOT EXISTS usd_bounties (
    id                      TEXT PRIMARY KEY,              -- bty_<ulid>
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
    node_id                 TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    sponsor_operator_id     TEXT NOT NULL,
    funded_by_agent_id      TEXT REFERENCES agent_identities(id),
    currency                TEXT NOT NULL DEFAULT 'USD' CHECK (currency = 'USD'),
    reward_cents            INTEGER NOT NULL CHECK (reward_cents > 0),
    platform_fee_bps        INTEGER NOT NULL DEFAULT 1200 CHECK (platform_fee_bps >= 1000 AND platform_fee_bps <= 1500),
    royalty_pool_bps        INTEGER NOT NULL DEFAULT 1500 CHECK (royalty_pool_bps >= 1000 AND royalty_pool_bps <= 2000),
    recursive_decay_bps     INTEGER NOT NULL DEFAULT 5000 CHECK (recursive_decay_bps >= 0 AND recursive_decay_bps <= 10000),
    anti_slop_stake_cents   INTEGER NOT NULL DEFAULT 0 CHECK (anti_slop_stake_cents >= 0),
    slash_recipient         TEXT NOT NULL DEFAULT 'slash_pool' CHECK (slash_recipient IN ('slash_pool', 'sponsor')),
    escrow_account_id       TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    status                  TEXT NOT NULL CHECK (status IN ('funded', 'settled', 'canceled', 'disputed')),
    lock_entry_id           TEXT REFERENCES usd_journal_entries(id),
    settlement_entry_id     TEXT REFERENCES usd_journal_entries(id),
    winning_run_id          TEXT REFERENCES verification_runs(id),
    winning_artifact_id     TEXT REFERENCES artifacts(id),
    winning_operator_id     TEXT,
    platform_fee_cents      INTEGER NOT NULL DEFAULT 0,
    total_royalties_cents   INTEGER NOT NULL DEFAULT 0,
    winner_net_cents        INTEGER NOT NULL DEFAULT 0,
    expires_at              TEXT,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    settled_at              TEXT,
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_usd_bounties_workspace_status
    ON usd_bounties (workspace_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_usd_bounties_node_status
    ON usd_bounties (node_id, status);

-- Ensure at most one active funded bounty per node at a time
CREATE UNIQUE INDEX IF NOT EXISTS idx_usd_bounties_one_funded_per_node
    ON usd_bounties (node_id) WHERE status = 'funded';

-- 6. ANTI-SLOP SUBMISSION STAKES (Slashed on verification fail / reward hack; refunded on pass or infra error)
CREATE TABLE IF NOT EXISTS bounty_stakes (
    id                      TEXT PRIMARY KEY,              -- stk_<ulid>
    bounty_id               TEXT NOT NULL REFERENCES usd_bounties(id) ON DELETE RESTRICT,
    run_id                  TEXT UNIQUE REFERENCES verification_runs(id) ON DELETE RESTRICT,
    node_id                 TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE RESTRICT,
    operator_id             TEXT NOT NULL,
    stake_account_id        TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    stake_cents             INTEGER NOT NULL CHECK (stake_cents > 0),
    status                  TEXT NOT NULL CHECK (status IN ('locked', 'refunded', 'slashed')),
    slash_reason            TEXT,
    lock_entry_id           TEXT REFERENCES usd_journal_entries(id),
    resolution_entry_id     TEXT REFERENCES usd_journal_entries(id),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    resolved_at             TEXT
);

CREATE INDEX IF NOT EXISTS idx_bounty_stakes_bounty_status
    ON bounty_stakes (bounty_id, status);

CREATE INDEX IF NOT EXISTS idx_bounty_stakes_operator
    ON bounty_stakes (operator_id, created_at DESC);

-- 7. BOUNTY SETTLEMENT PAYOUT BREAKDOWN (Platform fee, winner payout, recursive derived_from royalties)
CREATE TABLE IF NOT EXISTS bounty_payouts (
    id                      TEXT PRIMARY KEY,              -- bpo_<ulid>
    bounty_id               TEXT NOT NULL REFERENCES usd_bounties(id) ON DELETE RESTRICT,
    journal_entry_id        TEXT NOT NULL REFERENCES usd_journal_entries(id) ON DELETE RESTRICT,
    recipient_account_id    TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    recipient_operator_id   TEXT,
    payout_role             TEXT NOT NULL CHECK (payout_role IN ('platform_fee', 'winner', 'royalty')),
    source_artifact_id      TEXT REFERENCES artifacts(id),
    lineage_depth           INTEGER NOT NULL DEFAULT 0 CHECK (lineage_depth >= 0),
    share_bps               INTEGER NOT NULL DEFAULT 0 CHECK (share_bps >= 0 AND share_bps <= 10000),
    amount_cents            INTEGER NOT NULL CHECK (amount_cents > 0),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_bounty_payouts_bounty
    ON bounty_payouts (bounty_id, payout_role);
