ALTER TABLE users ADD COLUMN google_subject TEXT UNIQUE;
ALTER TABLE auth_challenges ADD COLUMN existing_user BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE google_auth_challenges (
    state_hash BYTEA PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash BYTEA NOT NULL CHECK (octet_length(browser_hash) = 32),
    nonce TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX google_auth_challenges_expires_at_idx ON google_auth_challenges (expires_at);

CREATE TABLE auth_sessions (
    token_hash BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX auth_sessions_expires_at_idx ON auth_sessions (expires_at);
