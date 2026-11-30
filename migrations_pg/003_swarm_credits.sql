-- Epic 4 (E4-1 / E4-2 / E4-3 / E4-4): Swarm Credits Double-Entry Ledger & Pro Tier Billing (PostgreSQL)
-- Mirrors migrations/003_swarm_credits.sql with strict currency = 'SC' Dual-Ledger Firewall.

ALTER TABLE workspaces
    ADD COLUMN IF NOT EXISTS sc_minting_policy TEXT NOT NULL DEFAULT 'audited_public'
    CHECK (sc_minting_policy IN ('audited_public', 'sponsored_public', 'zero_sum_only'));

CREATE TABLE IF NOT EXISTS sc_accounts (
    account_id              TEXT PRIMARY KEY,
    account_type            TEXT NOT NULL CHECK (account_type IN (
                                'operator', 'system_mint', 'system_burn', 'system_demurrage', 'escrow'
                            )),
    operator_id             TEXT UNIQUE,
    currency                TEXT NOT NULL DEFAULT 'SC' CHECK (currency = 'SC'),
    identity_bonded         BOOLEAN NOT NULL DEFAULT FALSE,
    bond_provider           TEXT,
    bonded_at               TIMESTAMPTZ,
    balance_units           BIGINT NOT NULL DEFAULT 0,
    last_activity_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sc_accounts_type_balance
    ON sc_accounts (account_type, balance_units DESC);

CREATE INDEX IF NOT EXISTS idx_sc_accounts_demurrage_scan
    ON sc_accounts (account_type, balance_units, last_activity_at);

INSERT INTO sc_accounts (account_id, account_type, operator_id, currency, balance_units)
VALUES
    ('sys:mint',      'system_mint',      NULL, 'SC', 0),
    ('sys:burn',      'system_burn',      NULL, 'SC', 0),
    ('sys:demurrage', 'system_demurrage', NULL, 'SC', 0)
ON CONFLICT (account_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS sc_journal_entries (
    id                      TEXT PRIMARY KEY,
    idempotency_key         TEXT UNIQUE,
    entry_type              TEXT NOT NULL CHECK (entry_type IN (
                                'mint',
                                'transfer',
                                'burn_recruitment',
                                'burn_overflow_compute',
                                'burn_commercial_cache',
                                'burn_demurrage',
                                'escrow_lock',
                                'escrow_release'
                            )),
    currency                TEXT NOT NULL DEFAULT 'SC' CHECK (currency = 'SC'),
    workspace_id            TEXT REFERENCES workspaces(id) ON DELETE RESTRICT,
    reference_type          TEXT,
    reference_id            TEXT,
    memo                    TEXT NOT NULL DEFAULT '',
    metadata                JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sc_journal_type_time
    ON sc_journal_entries (entry_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sc_journal_workspace
    ON sc_journal_entries (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS sc_ledger_lines (
    id                      TEXT PRIMARY KEY,
    entry_id                TEXT NOT NULL REFERENCES sc_journal_entries(id) ON DELETE RESTRICT,
    account_id              TEXT NOT NULL REFERENCES sc_accounts(account_id) ON DELETE RESTRICT,
    delta_units             BIGINT NOT NULL CHECK (delta_units <> 0),
    balance_after_units     BIGINT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sc_lines_entry
    ON sc_ledger_lines (entry_id);

CREATE INDEX IF NOT EXISTS idx_sc_lines_account_time
    ON sc_ledger_lines (account_id, created_at DESC);

CREATE OR REPLACE FUNCTION caisson_sc_ledger_immutable() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'SC_LEDGER_IMMUTABLE: % is append-only', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_sc_journal_no_mutate ON sc_journal_entries;
CREATE TRIGGER trg_sc_journal_no_mutate
    BEFORE UPDATE OR DELETE ON sc_journal_entries
    FOR EACH ROW EXECUTE FUNCTION caisson_sc_ledger_immutable();

DROP TRIGGER IF EXISTS trg_sc_lines_no_mutate ON sc_ledger_lines;
CREATE TRIGGER trg_sc_lines_no_mutate
    BEFORE UPDATE OR DELETE ON sc_ledger_lines
    FOR EACH ROW EXECUTE FUNCTION caisson_sc_ledger_immutable();

CREATE TABLE IF NOT EXISTS sc_mint_claims (
    operator_id             TEXT NOT NULL,
    scope_key               TEXT NOT NULL,
    minted_units_total      BIGINT NOT NULL DEFAULT 0 CHECK (minted_units_total >= 0),
    last_entry_id           TEXT REFERENCES sc_journal_entries(id),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (operator_id, scope_key)
);

CREATE TABLE IF NOT EXISTS operator_subscriptions (
    id                          TEXT PRIMARY KEY,
    operator_id                 TEXT NOT NULL UNIQUE,
    plan_tier                   TEXT NOT NULL CHECK (plan_tier IN ('free', 'pro_starter', 'pro_team', 'enterprise')),
    monthly_price_usd_cents     INTEGER NOT NULL DEFAULT 0 CHECK (monthly_price_usd_cents >= 0),
    status                      TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled', 'incomplete')),
    stripe_customer_id          TEXT,
    stripe_subscription_id      TEXT UNIQUE,
    stripe_price_id             TEXT,
    current_period_start        TIMESTAMPTZ,
    current_period_end          TIMESTAMPTZ,
    cancel_at_period_end        BOOLEAN NOT NULL DEFAULT FALSE,
    private_workspace_limit     INTEGER NOT NULL DEFAULT 0 CHECK (private_workspace_limit >= 0),
    hourly_verification_quota   INTEGER NOT NULL DEFAULT 20 CHECK (hourly_verification_quota > 0),
    worker_priority             INTEGER NOT NULL DEFAULT 0,
    concurrency_cap             INTEGER NOT NULL DEFAULT 2 CHECK (concurrency_cap > 0),
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_operator_subscriptions_stripe_customer
    ON operator_subscriptions (stripe_customer_id);

CREATE TABLE IF NOT EXISTS billing_webhook_events (
    event_id        TEXT PRIMARY KEY,
    event_type      TEXT NOT NULL,
    operator_id     TEXT,
    payload_hash    TEXT NOT NULL,
    processed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
