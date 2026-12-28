-- OPay-style tiered KYC, backed by Linq for identity verification.
--
-- Tier 0: signed up, no verified identity (the default for every user).
-- Tier 1: a Linq customer exists for the user and their NIN check returned
--         verified = true. This is the "onboarding is KYC" tier — reached
--         once, then used as a gate before money movement (see require_tier).
--
-- The raw NIN is a government identifier and is NEVER stored: it is passed
-- straight to Linq and discarded. Only the Linq customer reference and the
-- verification outcome are kept. `status` is Linq's opaque KYC status string;
-- the authoritative signal is `verified`.
CREATE TABLE kyc_customers (
    user_id           UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    linq_customer_ref TEXT NOT NULL,
    tier              SMALLINT NOT NULL DEFAULT 0,
    verified          BOOLEAN NOT NULL DEFAULT FALSE,
    status            TEXT,
    first_name        TEXT NOT NULL,
    last_name         TEXT NOT NULL,
    email             TEXT NOT NULL,
    phone             TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_at       TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One Linq customer reference maps to exactly one user.
CREATE UNIQUE INDEX kyc_customers_ref_idx ON kyc_customers (linq_customer_ref);
