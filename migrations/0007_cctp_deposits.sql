-- Ult-style multi-chain deposits. Each user gets their own Base address
-- (key derived server-side from HIE_EVM_DEPOSIT_SEED). A watcher relays
-- arriving USDC to Stellar through Circle CCTP v2: burn on Base with the
-- recipient carried in hookData, attest via Iris, mint_and_forward on the
-- Stellar CctpForwarder.

CREATE TABLE base_deposit_addresses (
    user_id UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    address TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE cctp_deposits (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    deposit_address TEXT NOT NULL,
    amount_units BIGINT NOT NULL,
    -- detected -> burned -> attested -> credited (or failed at any step)
    status TEXT NOT NULL DEFAULT 'detected',
    burn_tx TEXT,
    mint_tx TEXT,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX cctp_deposits_user_idx ON cctp_deposits (user_id, created_at DESC);
-- One in-flight relay per deposit address at a time.
CREATE INDEX cctp_deposits_active_idx ON cctp_deposits (deposit_address)
    WHERE status NOT IN ('credited', 'failed');
