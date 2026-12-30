-- Family access: the owner lets another Hie user take USDC from their wallet,
-- up to a limit per day, week or month. The network enforces the limit (a rule
-- on the owner's smart wallet); these rows say who it is for and are what the
-- app shows.
--
-- No ON DELETE CASCADE from users: deleting a row here would not take the
-- permission off the wallet.
CREATE TABLE family_access (
    id             UUID PRIMARY KEY,
    owner_id       UUID NOT NULL REFERENCES users (id),
    member_id      UUID NOT NULL REFERENCES users (id),
    -- What the owner calls them. Only the owner sees it.
    member_name    TEXT CHECK (char_length(member_name) BETWEEN 1 AND 20),
    owner_wallet   TEXT NOT NULL,
    -- USDC base units (10^7 per USDC).
    limit_units    BIGINT NOT NULL CHECK (limit_units > 0),
    period_days    INT NOT NULL CHECK (period_days IN (1, 7, 30)),
    -- The member's passkeys that the wallet accepts.
    credential_ids BYTEA[] NOT NULL,
    -- The rule's number on the owner's wallet, once it is there.
    rule_id        BIGINT,
    -- 'draft' has not been approved; 'adding' has, and is on its way.
    state          TEXT NOT NULL DEFAULT 'draft'
                   CHECK (state IN ('draft', 'adding', 'active', 'paused', 'removed')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (owner_id <> member_id),
    CHECK (state NOT IN ('active', 'paused') OR rule_id IS NOT NULL)
);

-- Two rules for one person would be two limits.
CREATE UNIQUE INDEX family_access_live ON family_access (owner_id, member_id)
    WHERE state IN ('adding', 'active', 'paused');
CREATE INDEX family_access_member ON family_access (member_id)
    WHERE state IN ('active', 'paused');

-- Every change the owner approves. The send columns work like hie_transfers'.
CREATE TABLE family_changes (
    id             UUID PRIMARY KEY,
    access_id      UUID NOT NULL REFERENCES family_access (id) ON DELETE CASCADE,
    kind           TEXT NOT NULL
                   CHECK (kind IN ('add', 'limit', 'pause', 'resume', 'passkeys', 'remove')),
    -- The new limit, for 'limit'.
    limit_units    BIGINT CHECK (limit_units > 0),
    -- The passkeys being added, for 'passkeys'.
    credential_ids BYTEA[],
    auth_xdr       TEXT NOT NULL,
    claimed_at     TIMESTAMPTZ,
    submitted_hash TEXT,
    tx_hash        TEXT UNIQUE,
    landed_at      TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((kind = 'limit') = (limit_units IS NOT NULL)),
    CHECK ((kind = 'passkeys') = (credential_ids IS NOT NULL))
);

-- One change at a time per person, except that removing them never has to wait
-- for another change to finish.
CREATE UNIQUE INDEX family_changes_in_flight ON family_changes (access_id)
    WHERE claimed_at IS NOT NULL AND tx_hash IS NULL AND kind <> 'remove';

-- Money a member takes is an ordinary transfer from the owner's wallet to the
-- member's, except that the member approves it.
ALTER TABLE hie_transfers ADD COLUMN family_id UUID REFERENCES family_access (id);
