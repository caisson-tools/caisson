-- Epic 5 (E5-1 / E5-2): Prepaid USD Credit Ledger, Dual-Ledger Firewall,
-- Automated Bounty Escrow, Anti-Slop Staking & Dependency Royalties (PostgreSQL)
-- Mirrors migrations/004_usd_bounties.sql with strict currency = 'USD' Dual-Ledger Firewall.

CREATE TABLE IF NOT EXISTS usd_accounts (
    account_id              TEXT PRIMARY KEY,
    account_type            TEXT NOT NULL CHECK (account_type IN (
                                'operator',
                                'bounty_escrow',
                                'stake_escrow',
                                'system_funding',
                                'system_revenue',
                                'system_slash_pool',
                                'system_payout'
                            )),
    operator_id             TEXT UNIQUE,
    currency                TEXT NOT NULL DEFAULT 'USD' CHECK (currency = 'USD'),
    balance_cents           BIGINT NOT NULL DEFAULT 0,
    lifetime_funded_cents   BIGINT NOT NULL DEFAULT 0 CHECK (lifetime_funded_cents >= 0),
    lifetime_earned_cents   BIGINT NOT NULL DEFAULT 0 CHECK (lifetime_earned_cents >= 0),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (account_id LIKE 'usd_%')
);

CREATE INDEX IF NOT EXISTS idx_usd_accounts_type_balance
    ON usd_accounts (account_type, balance_cents DESC);

INSERT INTO usd_accounts (account_id, account_type, operator_id, currency, balance_cents)
VALUES
    ('usd_sys:stripe_funding',   'system_funding',    NULL, 'USD', 0),
    ('usd_sys:platform_revenue', 'system_revenue',    NULL, 'USD', 0),
    ('usd_sys:slash_pool',       'system_slash_pool', NULL, 'USD', 0),
    ('usd_sys:payout_clearing',  'system_payout',     NULL, 'USD', 0)
ON CONFLICT (account_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS usd_journal_entries (
    id                      TEXT PRIMARY KEY,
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
    metadata                JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usd_journal_type_time
    ON usd_journal_entries (entry_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_usd_journal_bounty
    ON usd_journal_entries (bounty_id, created_at DESC);

CREATE TABLE IF NOT EXISTS usd_ledger_lines (
    id                      TEXT PRIMARY KEY,
    entry_id                TEXT NOT NULL REFERENCES usd_journal_entries(id) ON DELETE RESTRICT,
    account_id              TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    delta_cents             BIGINT NOT NULL CHECK (delta_cents <> 0),
    balance_after_cents     BIGINT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (account_id LIKE 'usd_%')
);

CREATE INDEX IF NOT EXISTS idx_usd_lines_entry
    ON usd_ledger_lines (entry_id);

CREATE INDEX IF NOT EXISTS idx_usd_lines_account_time
    ON usd_ledger_lines (account_id, created_at DESC);

CREATE OR REPLACE FUNCTION caisson_usd_ledger_immutable() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'USD_LEDGER_IMMUTABLE: % is append-only', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_usd_journal_no_mutate ON usd_journal_entries;
CREATE TRIGGER trg_usd_journal_no_mutate
    BEFORE UPDATE OR DELETE ON usd_journal_entries
    FOR EACH ROW EXECUTE FUNCTION caisson_usd_ledger_immutable();

DROP TRIGGER IF EXISTS trg_usd_lines_no_mutate ON usd_ledger_lines;
CREATE TRIGGER trg_usd_lines_no_mutate
    BEFORE UPDATE OR DELETE ON usd_ledger_lines
    FOR EACH ROW EXECUTE FUNCTION caisson_usd_ledger_immutable();

CREATE OR REPLACE FUNCTION caisson_usd_firewall_guard() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.currency <> 'USD'
       OR lower(COALESCE(NEW.reference_type, '')) LIKE '%swarm_credit%'
       OR lower(COALESCE(NEW.reference_type, '')) LIKE '%sc_convert%' THEN
        RAISE EXCEPTION 'DUAL_LEDGER_FIREWALL: Swarm Credits (SC) cannot convert to or fund USD ledger';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_usd_journal_firewall_no_sc ON usd_journal_entries;
CREATE TRIGGER trg_usd_journal_firewall_no_sc
    BEFORE INSERT ON usd_journal_entries
    FOR EACH ROW EXECUTE FUNCTION caisson_usd_firewall_guard();

CREATE TABLE IF NOT EXISTS usd_agent_task_spend (
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
    task_key                TEXT NOT NULL,
    spent_cents             BIGINT NOT NULL DEFAULT 0 CHECK (spent_cents >= 0),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (agent_id, task_key)
);

CREATE TABLE IF NOT EXISTS usd_bounties (
    id                      TEXT PRIMARY KEY,
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
    node_id                 TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    sponsor_operator_id     TEXT NOT NULL,
    funded_by_agent_id      TEXT REFERENCES agent_identities(id),
    currency                TEXT NOT NULL DEFAULT 'USD' CHECK (currency = 'USD'),
    reward_cents            BIGINT NOT NULL CHECK (reward_cents > 0),
    platform_fee_bps        INTEGER NOT NULL DEFAULT 1200 CHECK (platform_fee_bps >= 1000 AND platform_fee_bps <= 1500),
    royalty_pool_bps        INTEGER NOT NULL DEFAULT 1500 CHECK (royalty_pool_bps >= 1000 AND royalty_pool_bps <= 2000),
    recursive_decay_bps     INTEGER NOT NULL DEFAULT 5000 CHECK (recursive_decay_bps >= 0 AND recursive_decay_bps <= 10000),
    anti_slop_stake_cents   BIGINT NOT NULL DEFAULT 0 CHECK (anti_slop_stake_cents >= 0),
    slash_recipient         TEXT NOT NULL DEFAULT 'slash_pool' CHECK (slash_recipient IN ('slash_pool', 'sponsor')),
    escrow_account_id       TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    status                  TEXT NOT NULL CHECK (status IN ('funded', 'settled', 'canceled', 'disputed')),
    lock_entry_id           TEXT REFERENCES usd_journal_entries(id),
    settlement_entry_id     TEXT REFERENCES usd_journal_entries(id),
    winning_run_id          TEXT REFERENCES verification_runs(id),
    winning_artifact_id     TEXT REFERENCES artifacts(id),
    winning_operator_id     TEXT,
    platform_fee_cents      BIGINT NOT NULL DEFAULT 0,
    total_royalties_cents   BIGINT NOT NULL DEFAULT 0,
    winner_net_cents        BIGINT NOT NULL DEFAULT 0,
    expires_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    settled_at              TIMESTAMPTZ,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usd_bounties_workspace_status
    ON usd_bounties (workspace_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_usd_bounties_node_status
    ON usd_bounties (node_id, status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_usd_bounties_one_funded_per_node
    ON usd_bounties (node_id) WHERE status = 'funded';

CREATE TABLE IF NOT EXISTS bounty_stakes (
    id                      TEXT PRIMARY KEY,
    bounty_id               TEXT NOT NULL REFERENCES usd_bounties(id) ON DELETE RESTRICT,
    run_id                  TEXT UNIQUE REFERENCES verification_runs(id) ON DELETE RESTRICT,
    node_id                 TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    agent_id                TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE RESTRICT,
    operator_id             TEXT NOT NULL,
    stake_account_id        TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    stake_cents             BIGINT NOT NULL CHECK (stake_cents > 0),
    status                  TEXT NOT NULL CHECK (status IN ('locked', 'refunded', 'slashed')),
    slash_reason            TEXT,
    lock_entry_id           TEXT REFERENCES usd_journal_entries(id),
    resolution_entry_id     TEXT REFERENCES usd_journal_entries(id),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at             TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_bounty_stakes_bounty_status
    ON bounty_stakes (bounty_id, status);

CREATE INDEX IF NOT EXISTS idx_bounty_stakes_operator
    ON bounty_stakes (operator_id, created_at DESC);

CREATE TABLE IF NOT EXISTS bounty_payouts (
    id                      TEXT PRIMARY KEY,
    bounty_id               TEXT NOT NULL REFERENCES usd_bounties(id) ON DELETE RESTRICT,
    journal_entry_id        TEXT NOT NULL REFERENCES usd_journal_entries(id) ON DELETE RESTRICT,
    recipient_account_id    TEXT NOT NULL REFERENCES usd_accounts(account_id) ON DELETE RESTRICT,
    recipient_operator_id   TEXT,
    payout_role             TEXT NOT NULL CHECK (payout_role IN ('platform_fee', 'winner', 'royalty')),
    source_artifact_id      TEXT REFERENCES artifacts(id),
    lineage_depth           INTEGER NOT NULL DEFAULT 0 CHECK (lineage_depth >= 0),
    share_bps               INTEGER NOT NULL DEFAULT 0 CHECK (share_bps >= 0 AND share_bps <= 10000),
    amount_cents            BIGINT NOT NULL CHECK (amount_cents > 0),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bounty_payouts_bounty
    ON bounty_payouts (bounty_id, payout_role);
