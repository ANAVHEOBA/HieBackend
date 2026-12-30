-- Earn: money moved between a user's own wallet and Blend, a lending pool on
-- Stellar. The pool holds it in the wallet's own name, and how much there is
-- comes from the network, never from here. These rows are the moves themselves:
-- what the app lists, and what "earned" is measured against.
CREATE TABLE earn_moves (
    id             UUID PRIMARY KEY,
    -- No cascade: these are records of real money.
    owner_id       UUID NOT NULL REFERENCES users (id),
    -- Made by the app, so asking twice makes one move.
    request_id     UUID NOT NULL,
    wallet         TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('deposit', 'withdraw')),
    -- USDC base units (10^7 per USDC). For `everything`, what there was when it
    -- was prepared: a few minutes' interest less than what arrives, at most.
    amount_units   BIGINT NOT NULL CHECK (amount_units > 0),
    everything     BOOLEAN NOT NULL DEFAULT false,
    -- The send columns work like hie_transfers'.
    auth_xdr       TEXT NOT NULL,
    claimed_at     TIMESTAMPTZ,
    submitted_hash TEXT,
    tx_hash        TEXT UNIQUE,
    landed_at      TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_id, request_id),
    CHECK (NOT everything OR kind = 'withdraw')
);

CREATE INDEX earn_moves_mine ON earn_moves (owner_id, created_at DESC);
-- One at a time, so two devices can't both take out "everything".
CREATE UNIQUE INDEX earn_moves_in_flight ON earn_moves (owner_id)
    WHERE claimed_at IS NOT NULL AND tx_hash IS NULL;
