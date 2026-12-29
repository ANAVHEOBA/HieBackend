-- Spenda-style 6-digit transaction PIN: the universal payment
-- confirmation that works on any device (the passkey stays the fast
-- path). Argon2id hash only — the PIN itself is never stored.
CREATE TABLE payment_pins (
    user_id UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    pin_hash TEXT NOT NULL,
    failed_attempts SMALLINT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
