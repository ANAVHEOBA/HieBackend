-- Hie tag payments: USDC from one user's smart wallet to another's.
--
-- Both wallet addresses are copied in when the payment is prepared, so what
-- the sender approves is exactly what is sent. The send columns work like the
-- offramp's: `auth_xdr` is the transfer the passkey signs, `claimed_at` stops
-- a second tap, and `submitted_hash` is written BEFORE broadcasting so a lost
-- answer can be looked up and never repeated.
CREATE TABLE hie_transfers (
    id               UUID PRIMARY KEY,
    sender_id        UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    recipient_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    sender_wallet    TEXT NOT NULL,
    recipient_wallet TEXT NOT NULL,
    -- USDC base units (10^7 per USDC).
    amount_units     BIGINT NOT NULL CHECK (amount_units > 0),
    -- Seen by both people.
    note             TEXT CHECK (char_length(note) <= 60),
    -- The sender's own bookkeeping; never shown to the recipient.
    category         TEXT CHECK (char_length(category) <= 40),
    auth_xdr         TEXT NOT NULL,
    claimed_at       TIMESTAMPTZ,
    submitted_hash   TEXT,
    tx_hash          TEXT UNIQUE,
    sent_at          TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (sender_id <> recipient_id)
);

CREATE INDEX hie_transfers_sender ON hie_transfers (sender_id, created_at DESC);
CREATE INDEX hie_transfers_recipient ON hie_transfers (recipient_id, created_at DESC)
    WHERE tx_hash IS NOT NULL;
CREATE INDEX hie_transfers_unresolved ON hie_transfers (claimed_at)
    WHERE claimed_at IS NOT NULL AND tx_hash IS NULL;
