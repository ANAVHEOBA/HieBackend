-- One derived EVM key works on every CCTP EVM chain, so the deposit
-- address table already covers all of them; deposits just need to say
-- which chain the USDC arrived on.
ALTER TABLE cctp_deposits ADD COLUMN chain TEXT NOT NULL DEFAULT 'base';

DROP INDEX cctp_deposits_active_idx;
CREATE INDEX cctp_deposits_active_idx ON cctp_deposits (deposit_address, chain)
    WHERE status NOT IN ('credited', 'failed');
