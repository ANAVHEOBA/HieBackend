-- Per-transaction passkey step-up (OPay's CashVerifyOpt, done with WebAuthn).
-- Each row binds a passkey challenge to one resolved, verified order intent.
-- The confirm step consumes the row and rebuilds the order from `intent`, so a
-- signed authorization can never be replayed for a different amount or payee.
CREATE TABLE IF NOT EXISTS offramp_authorizations (
    id                   UUID PRIMARY KEY,
    browser_id           UUID NOT NULL,
    user_id              UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    intent               JSONB NOT NULL,
    authentication_state JSONB NOT NULL,
    expires_at           TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS offramp_authorizations_expiry_idx
    ON offramp_authorizations (expires_at);
