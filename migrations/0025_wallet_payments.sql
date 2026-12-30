-- USDC to a Stellar wallet outside Hie. Same payment as a Hie tag transfer,
-- but there is no Hie account at the other end.
ALTER TABLE hie_transfers ALTER COLUMN recipient_id DROP NOT NULL;

-- Wallet addresses a user has named, so they paste each one only once.
CREATE TABLE saved_addresses (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    address    TEXT NOT NULL,
    label      TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 30),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, address)
);
