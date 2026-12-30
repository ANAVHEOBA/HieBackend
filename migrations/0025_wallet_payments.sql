-- USDC to a Stellar wallet outside Hie. Same payment as a Hie tag transfer,
-- but there is no Hie account at the other end.
ALTER TABLE hie_transfers ALTER COLUMN recipient_id DROP NOT NULL;

-- Exchanges tell customers apart by a memo, and Stellar refuses a memo on a
-- smart wallet's payment. So a payment with a memo goes in two steps: the user
-- pays Hie's account (`via_wallet`, recorded in `tx_hash` like any payment),
-- and Hie pays the exchange with the memo (`forward_*`).
ALTER TABLE hie_transfers
    ADD COLUMN memo              TEXT CHECK (octet_length(memo) BETWEEN 1 AND 28),
    -- 'muxed' is an M… address, which has the number inside it.
    ADD COLUMN memo_type         TEXT CHECK (memo_type IN ('text', 'id', 'muxed')),
    ADD COLUMN via_wallet        TEXT,
    -- The second step's transaction, written BEFORE it is broadcast. Another is
    -- only made once this one provably can't land.
    ADD COLUMN forward_submitted TEXT,
    ADD COLUMN forward_expires   BIGINT,
    ADD COLUMN forward_tries     INT NOT NULL DEFAULT 0,
    -- The exchange couldn't be paid: the second step returns the money instead.
    ADD COLUMN refunding         BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN forward_hash      TEXT UNIQUE,
    ADD CHECK ((memo IS NULL) = (via_wallet IS NULL)),
    ADD CHECK ((memo IS NULL) = (memo_type IS NULL));

CREATE INDEX hie_transfers_to_forward ON hie_transfers (sent_at)
    WHERE via_wallet IS NOT NULL AND tx_hash IS NOT NULL AND forward_hash IS NULL;

-- Wallet addresses a user has named, so they paste each one only once.
CREATE TABLE saved_addresses (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    address    TEXT NOT NULL,
    -- '' when there is none. An exchange has one address and many memos.
    memo       TEXT NOT NULL DEFAULT '',
    memo_type  TEXT NOT NULL DEFAULT '',
    label      TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 30),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, address, memo)
);
