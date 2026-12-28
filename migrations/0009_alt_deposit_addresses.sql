-- Per-user deposit addresses on non-EVM chains (Solana, Sui, Aptos),
-- derived from the same server seed as ed25519 keys. Deposits are
-- detected by the watcher; the burn relay for these chains is manual
-- until their transaction stacks are automated.
CREATE TABLE alt_deposit_addresses (
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    address TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, kind)
);
CREATE UNIQUE INDEX alt_deposit_addresses_addr_idx ON alt_deposit_addresses (kind, address);
