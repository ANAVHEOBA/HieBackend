CREATE TABLE users (
    id UUID PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE passkeys (
    credential_id BYTEA PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX passkeys_user_id_idx ON passkeys (user_id);

-- The user ID is assigned at registration start. Its users row is created at finish.
CREATE TABLE auth_challenges (
    id UUID PRIMARY KEY,
    browser_id UUID NOT NULL,
    user_id UUID NOT NULL UNIQUE,
    registration_state JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX auth_challenges_expires_at_idx ON auth_challenges (expires_at);
