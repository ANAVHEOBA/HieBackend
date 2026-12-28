-- Saved payout destinations (OPay's "known" cash-out beneficiaries).
-- A row only ever exists after a successful Linq verifybank, so account_name
-- is always the bank-proven name, never client-supplied text.
CREATE TABLE IF NOT EXISTS beneficiaries (
    id             UUID PRIMARY KEY,
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    bank_code      TEXT NOT NULL,
    account_number TEXT NOT NULL,
    account_name   TEXT NOT NULL,
    bank_name      TEXT NOT NULL,
    label          TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at   TIMESTAMPTZ
);

-- One row per (user, destination): a re-save updates the verified name in place.
CREATE UNIQUE INDEX IF NOT EXISTS beneficiaries_unique_idx
    ON beneficiaries (user_id, bank_code, account_number);

-- Recent-first list (OPay's recent cash contacts).
CREATE INDEX IF NOT EXISTS beneficiaries_recent_idx
    ON beneficiaries (user_id, last_used_at DESC NULLS LAST, created_at DESC);
