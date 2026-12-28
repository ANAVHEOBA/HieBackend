-- Fields the receipt needs that only arrived via webhooks until now: the
-- on-chain payout hash and the moment the order completed.
ALTER TABLE offramp_orders ADD COLUMN IF NOT EXISTS tx_hash TEXT;
ALTER TABLE offramp_orders ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;
