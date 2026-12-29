-- Usernameless (discoverable) passkey login: the challenge is issued before we
-- know who is signing in, so unlike passkey_login_challenges there is no
-- user_id — the credential's userHandle identifies the user at finish time.
CREATE TABLE passkey_discoverable_challenges (
    id UUID PRIMARY KEY,
    browser_id UUID NOT NULL,
    authentication_state JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
