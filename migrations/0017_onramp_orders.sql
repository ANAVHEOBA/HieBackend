-- NGN -> crypto onramp (OPay's "Add Money" / cash-in), via Linq POST /b2b/onramp.
-- The customer pays amount_ngn to the returned bank account; Linq then delivers
-- the stablecoin to wallet_address and fires order.completed / order.failed.
--
-- linq_order_id is nullable: we reserve the row (idempotency_key) BEFORE calling
-- Linq, because the onramp API has NO idempotency key of its own, so only the
-- reservation owner may call Linq — that is what keeps it exactly-once.
CREATE TABLE IF NOT EXISTS onramp_orders (
    id                UUID PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    linq_order_id     TEXT UNIQUE,
    idempotency_key   TEXT NOT NULL,
    chain             TEXT NOT NULL,          -- xlm | stellar | sui
    coin              TEXT NOT NULL,          -- xlm | usdc (display)
    wallet_address    TEXT NOT NULL,          -- destination the crypto is sent to
    amount_stablecoin TEXT,                   -- asset amount requested (verbatim)
    amount_ngn        TEXT,                   -- what the customer pays (from Linq)
    fee               TEXT,
    rate              TEXT,
    currency          TEXT NOT NULL DEFAULT 'NGN',
    account_number    TEXT,                   -- deposit instructions (from Linq)
    bank_name         TEXT,
    account_name      TEXT,
    status            TEXT NOT NULL,
    tx_hash           TEXT,
    expires_at        TIMESTAMPTZ,
    completed_at      TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS onramp_orders_user_idx
    ON onramp_orders (user_id, created_at DESC);
