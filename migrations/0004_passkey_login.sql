-- Needed to look a returning user up by something they can actually type.
-- webauthn-rs 0.6.3's start_passkey_registration hardcodes require_resident_key(false),
-- so true usernameless/discoverable passkey login isn't available with the credential
-- type already in use (Passkey, not AttestedResidentKey) -- email + passkey lookup instead.
ALTER TABLE users ADD COLUMN email TEXT UNIQUE;

CREATE TABLE passkey_login_challenges (
    id UUID PRIMARY KEY,
    browser_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    authentication_state JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX passkey_login_challenges_expires_at_idx ON passkey_login_challenges (expires_at);
