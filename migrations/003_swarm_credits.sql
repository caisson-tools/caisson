-- Epic 4 (E4-1 / E4-2 / E4-3 / E4-4): Swarm Credits Double-Entry Ledger & Pro Tier Billing (SQLite)
-- Reference: docs/08-business-model-unit-economics-branding-spec.md §2
--
-- Dual-Ledger Firewall Invariant:
--   Every table in this migration strictly enforces currency = 'SC'.
--   Swarm Credits are permanently non-convertible to USD and physically separated from Phase 3 USD ledgers.

-- Workspace SC minting policy: global SC mints exclusively on audited/sponsored PUBLIC workspaces.
-- Private workspaces are restricted strictly to zero-sum transfers (enforced both here and in scLedger.ts).
ALTER TABLE workspaces ADD COLUMN sc_minting_policy TEXT NOT NULL DEFAULT 'audited_public'
    CHECK (sc_minting_policy IN ('audited_public', 'sponsored_public', 'zero_sum_only'));

-- 1. SWARM CREDIT ACCOUNTS (Operator balances & system contra accounts)
CREATE TABLE IF NOT EXISTS sc_accounts (
    account_id              TEXT PRIMARY KEY,              -- 'op:<operator_id>', 'sys:mint', 'sys:burn', 'sys:demurrage', 'escrow:<id>'
    account_type            TEXT NOT NULL CHECK (account_type IN (
                                'operator', 'system_mint', 'system_burn', 'system_demurrage', 'escrow'
                            )),
    operator_id             TEXT UNIQUE,                   -- non-null for operator accounts
    currency                TEXT NOT NULL DEFAULT 'SC' CHECK (currency = 'SC'),
    identity_bonded         INTEGER NOT NULL DEFAULT 0 CHECK (identity_bonded IN (0, 1)),
    bond_provider           TEXT,                          -- e.g., 'github', 'orcid', 'stripe_card', 'manual'
    bonded_at               TEXT,
    balance_units           INTEGER NOT NULL DEFAULT 0,    -- 1 SC = 10,000 units (0.0001 SC resolution)
    last_activity_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_sc_accounts_type_balance
    ON sc_accounts (account_type, balance_units DESC);

CREATE INDEX IF NOT EXISTS idx_sc_accounts_demurrage_scan
    ON sc_accounts (account_type, balance_units, last_activity_at);

-- Seed system contra accounts idempotently
INSERT OR IGNORE INTO sc_accounts (account_id, account_type, operator_id, currency, balance_units)
VALUES
    ('sys:mint',      'system_mint',      NULL, 'SC', 0),
    ('sys:burn',      'system_burn',      NULL, 'SC', 0),
    ('sys:demurrage', 'system_demurrage', NULL, 'SC', 0);

-- 2. IMMUTABLE APPEND-ONLY DOUBLE-ENTRY JOURNAL HEADERS
CREATE TABLE IF NOT EXISTS sc_journal_entries (
    id                      TEXT PRIMARY KEY,              -- scj_<ulid>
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
    metadata                TEXT NOT NULL DEFAULT '{}',    -- JSON object
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_sc_journal_type_time
    ON sc_journal_entries (entry_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sc_journal_workspace
    ON sc_journal_entries (workspace_id, created_at DESC);

-- 3. IMMUTABLE DOUBLE-ENTRY LEDGER LINES (Every entry_id MUST sum to delta_units = 0)
CREATE TABLE IF NOT EXISTS sc_ledger_lines (
    id                      TEXT PRIMARY KEY,              -- scl_<ulid>
    entry_id                TEXT NOT NULL REFERENCES sc_journal_entries(id) ON DELETE RESTRICT,
    account_id              TEXT NOT NULL REFERENCES sc_accounts(account_id) ON DELETE RESTRICT,
    delta_units             INTEGER NOT NULL CHECK (delta_units <> 0),
    balance_after_units     INTEGER NOT NULL,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_sc_lines_entry
    ON sc_ledger_lines (entry_id);

CREATE INDEX IF NOT EXISTS idx_sc_lines_account_time
    ON sc_ledger_lines (account_id, created_at DESC);

-- Immutability Triggers: forbid UPDATE or DELETE on sc_journal_entries and sc_ledger_lines
CREATE TRIGGER IF NOT EXISTS trg_sc_journal_no_update
BEFORE UPDATE ON sc_journal_entries
BEGIN
    SELECT RAISE(ABORT, 'SC_LEDGER_IMMUTABLE: sc_journal_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_sc_journal_no_delete
BEFORE DELETE ON sc_journal_entries
BEGIN
    SELECT RAISE(ABORT, 'SC_LEDGER_IMMUTABLE: sc_journal_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_sc_lines_no_update
BEFORE UPDATE ON sc_ledger_lines
BEGIN
    SELECT RAISE(ABORT, 'SC_LEDGER_IMMUTABLE: sc_ledger_lines is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_sc_lines_no_delete
BEFORE DELETE ON sc_ledger_lines
BEGIN
    SELECT RAISE(ABORT, 'SC_LEDGER_IMMUTABLE: sc_ledger_lines is append-only');
END;

-- 4. CUMULATIVE MINT SETTLEMENT TRACKER (Prevents double-minting across settlement runs)
CREATE TABLE IF NOT EXISTS sc_mint_claims (
    operator_id             TEXT NOT NULL,
    scope_key               TEXT NOT NULL,                 -- e.g., 'ws:<workspace_id>' or 'global'
    minted_units_total      INTEGER NOT NULL DEFAULT 0 CHECK (minted_units_total >= 0),
    last_entry_id           TEXT REFERENCES sc_journal_entries(id),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (operator_id, scope_key)
);

-- 5. PRO TIER SUBSCRIPTIONS & STRIPE BILLING (E4-4)
CREATE TABLE IF NOT EXISTS operator_subscriptions (
    id                          TEXT PRIMARY KEY,          -- sub_<ulid>
    operator_id                 TEXT NOT NULL UNIQUE,
    plan_tier                   TEXT NOT NULL CHECK (plan_tier IN ('free', 'pro_starter', 'pro_team', 'enterprise')),
    monthly_price_usd_cents     INTEGER NOT NULL DEFAULT 0 CHECK (monthly_price_usd_cents >= 0),
    status                      TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled', 'incomplete')),
    stripe_customer_id          TEXT,
    stripe_subscription_id      TEXT UNIQUE,
    stripe_price_id             TEXT,
    current_period_start        TEXT,
    current_period_end          TEXT,
    cancel_at_period_end        INTEGER NOT NULL DEFAULT 0 CHECK (cancel_at_period_end IN (0, 1)),
    private_workspace_limit     INTEGER NOT NULL DEFAULT 0 CHECK (private_workspace_limit >= 0),
    hourly_verification_quota   INTEGER NOT NULL DEFAULT 20 CHECK (hourly_verification_quota > 0),
    worker_priority             INTEGER NOT NULL DEFAULT 0,
    concurrency_cap             INTEGER NOT NULL DEFAULT 2 CHECK (concurrency_cap > 0),
    created_at                  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at                  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_operator_subscriptions_stripe_customer
    ON operator_subscriptions (stripe_customer_id);

CREATE TABLE IF NOT EXISTS billing_webhook_events (
    event_id        TEXT PRIMARY KEY,
    event_type      TEXT NOT NULL,
    operator_id     TEXT,
    payload_hash    TEXT NOT NULL,
    processed_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
