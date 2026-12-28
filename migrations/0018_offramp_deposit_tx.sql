-- The hash of the user's on-chain deposit send (smart wallet -> Linq's deposit
-- address). Distinct from tx_hash, which holds Linq's NGN-settlement/payout tx
-- reported by the webhook. Set once, when we successfully broadcast the send.
ALTER TABLE offramp_orders ADD COLUMN IF NOT EXISTS deposit_tx_hash TEXT;

-- Claim stamp, so two concurrent submit-send calls can't both broadcast the
-- user's funds. A submit claims the order (sets this when it is NULL or stale)
-- before it broadcasts; on success it writes deposit_tx_hash, on failure it
-- clears the claim so a retry can proceed. A stale claim (a crash mid-send) is
-- reclaimable after a short window.
ALTER TABLE offramp_orders ADD COLUMN IF NOT EXISTS deposit_claimed_at TIMESTAMPTZ;
