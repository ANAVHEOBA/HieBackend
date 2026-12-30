-- Split links: the owner puts an amount aside for a number of people and shares
-- one link. Everyone who joins gets the same share, until the places run out or
-- the link ends.
--
-- The money stays in the owner's wallet. What they approve is a rule on that
-- wallet: a key that Hie holds may pay out USDC, never more than the total and
-- not after `valid_until`. The network keeps both.
--
-- No ON DELETE CASCADE from users: see family_access.
CREATE TABLE split_links (
    id             UUID PRIMARY KEY,
    owner_id       UUID NOT NULL REFERENCES users (id),
    -- Made by the app, so a request sent twice makes one link.
    request_id     UUID NOT NULL,
    -- What the shared address ends with. Hard to guess: knowing it is enough
    -- to join.
    code           TEXT NOT NULL UNIQUE,
    owner_wallet   TEXT NOT NULL,
    -- USDC base units (10^7 per USDC).
    share_units    BIGINT NOT NULL CHECK (share_units > 0),
    people         INT NOT NULL CHECK (people BETWEEN 2 AND 50),
    -- Seen by everyone with the link.
    reference      TEXT CHECK (char_length(reference) <= 60),
    -- The last ledger in which the wallet lets us pay out.
    valid_until    BIGINT NOT NULL,
    -- 'created' has not been approved; 'activating' has, and is on its way.
    state          TEXT NOT NULL DEFAULT 'created'
                   CHECK (state IN ('created', 'activating', 'active', 'cancelled')),
    -- The rule's number on the owner's wallet, once it is there.
    rule_id        BIGINT,
    -- The send columns work like hie_transfers'.
    auth_xdr       TEXT NOT NULL,
    claimed_at     TIMESTAMPTZ,
    submitted_hash TEXT,
    tx_hash        TEXT UNIQUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    UNIQUE (owner_id, request_id),
    CHECK (state <> 'active' OR rule_id IS NOT NULL)
);

-- A share is an ordinary transfer from the owner's wallet, except that our key
-- approves it. It waits, unclaimed, until its turn: `retry_at` is when to try
-- it again after one that didn't go through.
ALTER TABLE hie_transfers
    ADD COLUMN split_id UUID REFERENCES split_links (id),
    ADD COLUMN retry_at TIMESTAMPTZ;

-- One share each.
CREATE UNIQUE INDEX hie_transfers_split ON hie_transfers (split_id, recipient_id)
    WHERE split_id IS NOT NULL;
CREATE INDEX hie_transfers_split_waiting ON hie_transfers (created_at)
    WHERE split_id IS NOT NULL AND claimed_at IS NULL AND tx_hash IS NULL;
