-- Crypto -> NGN offramp orders, backed by Linq. This is the money-out leg,
-- modelled on OPay's `cashio` cash-out: a before-checker gate (KYC tier),
-- then a created Order (GatewayCreateInput -> GatewayCreateResult) with an
-- OrderStatus the client polls.
--
-- The user sends a stablecoin (or XLM) to `wallet_address`; Linq pays NGN to
-- the Nigerian bank account on the order. Amounts and the locked rate are the
-- values Linq returns, stored verbatim as text so no precision is lost and no
-- decimal dependency is needed.
CREATE TABLE offramp_orders (
    id                UUID PRIMARY KEY,
    user_id           UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- Linq's order id (their `id`) and the key that makes creation idempotent.
    linq_order_id     TEXT NOT NULL,
    idempotency_key   TEXT NOT NULL,
    -- What and where the payer must send (read back off Linq's response, which
    -- is authoritative for chain/coinType per the docs).
    chain             TEXT NOT NULL,
    coin              TEXT NOT NULL,
    coin_type         TEXT,
    wallet_address    TEXT NOT NULL,
    -- The quote, as Linq returned it.
    amount_ngn        TEXT,
    amount_stablecoin TEXT,
    rate              TEXT,
    currency          TEXT NOT NULL,
    -- NGN payout destination.
    bank_account      TEXT NOT NULL,
    bank_code         TEXT NOT NULL,
    bank_name         TEXT NOT NULL,
    account_name      TEXT NOT NULL,
    manual_deposit    BOOLEAN NOT NULL DEFAULT FALSE,
    refund_address    TEXT,
    -- Linq's raw status string; normalised to OrderState on read.
    status            TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Derived: the docs state a 10-minute deposit window (no field is returned).
    expires_at        TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Resending the same key for a user returns the existing order, never a
-- duplicate (mirrors Linq's own idempotency).
CREATE UNIQUE INDEX offramp_orders_idem_idx ON offramp_orders (user_id, idempotency_key);
CREATE UNIQUE INDEX offramp_orders_linq_idx ON offramp_orders (linq_order_id);
CREATE INDEX offramp_orders_user_idx ON offramp_orders (user_id, created_at DESC);
