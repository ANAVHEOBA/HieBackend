-- Onramp settles USDC to our treasury (Linq pays out to a classic G-account, not
-- a user's C-contract smart wallet). The reconciler then forwards it on-chain to
-- the paying user's own smart wallet. These columns track that forward leg:
--   destination_wallet - the user's C... smart-wallet contract to forward into
--   forward_tx_hash     - Stellar tx hash of the forward (set once, = done)
--   forwarded_at        - claim/in-progress marker, set when a forward is attempted
ALTER TABLE onramp_orders
    ADD COLUMN IF NOT EXISTS destination_wallet TEXT,
    ADD COLUMN IF NOT EXISTS forward_tx_hash     TEXT,
    ADD COLUMN IF NOT EXISTS forwarded_at        TIMESTAMPTZ;

-- The reconciler scans for completed orders still needing a forward.
CREATE INDEX IF NOT EXISTS onramp_orders_forward_pending
    ON onramp_orders (completed_at)
    WHERE forward_tx_hash IS NULL AND forwarded_at IS NULL AND destination_wallet IS NOT NULL;
