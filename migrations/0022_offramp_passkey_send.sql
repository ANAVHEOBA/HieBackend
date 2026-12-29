-- One-passkey payments: the transfer the user is asked to sign, and the hash
-- it is broadcast under.
--   deposit_auth_xdr       - the unsigned authorization entry for this order.
--                            Built server-side, so the client can't swap it.
--   deposit_submitted_hash - written BEFORE broadcasting, so a send whose
--                            result was lost can be looked up, never repeated.
ALTER TABLE offramp_orders
    ADD COLUMN IF NOT EXISTS deposit_auth_xdr       TEXT,
    ADD COLUMN IF NOT EXISTS deposit_submitted_hash TEXT;

CREATE INDEX IF NOT EXISTS offramp_orders_deposit_unresolved
    ON offramp_orders (deposit_claimed_at)
    WHERE deposit_claimed_at IS NOT NULL AND deposit_tx_hash IS NULL;
