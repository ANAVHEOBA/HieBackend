CREATE TABLE wallet_setup_challenges (
    id UUID PRIMARY KEY,
    browser_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    authentication_state JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX wallet_setup_challenges_expires_at_idx ON wallet_setup_challenges (expires_at);

CREATE TABLE wallet_setup_sessions (
    token_hash BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    credential_id BYTEA NOT NULL REFERENCES passkeys (credential_id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX wallet_setup_sessions_expires_at_idx ON wallet_setup_sessions (expires_at);

ALTER TABLE passkeys ADD UNIQUE (user_id, credential_id);

CREATE TABLE stellar_wallets (
    user_id UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL,
    contract_address TEXT NOT NULL UNIQUE,
    deployment_hash TEXT NOT NULL UNIQUE,
    verified_ledger BIGINT NOT NULL CHECK (verified_ledger > 0),
    linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (user_id, credential_id) REFERENCES passkeys (user_id, credential_id) ON DELETE CASCADE
);
