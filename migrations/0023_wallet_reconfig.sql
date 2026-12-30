-- One-time, funds-safe reconfiguration of a smart wallet's signer rules.
--
-- A second device was added into the Default context rule (id 0). That rule has
-- no policy, so with two signers it became 2-of-2: every payment needed both
-- keys. This flow strips the phone back out of rule 0 (a single 2-of-2 approval)
-- and gives it its own single-signer rule, so each key can authorize alone.
--
-- Progress is tracked per user so the two signatures of the 2-of-2 step — one
-- from each device, each hitting whichever backend serves its origin — land on
-- the same stored transaction via the shared database.
CREATE TABLE wallet_reconfig (
    -- 1 = remove phone from rule 0 (needs both keys); 2 = add the phone's own
    -- rule (needs only the key left on rule 0); 3 = done.
    user_id        UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    step           SMALLINT NOT NULL,
    -- The fixed, server-built authorization both devices sign for the current
    -- step. Null until the step's entry has been built; cleared when it lands.
    auth_entry_xdr TEXT,
    -- base64url(credential_id) -> the WebAuthn assertion collected from that key.
    assertions     JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- The phone's new context-rule id, recorded when step 2 lands.
    phone_rule_id  INT,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Which context rule each passkey authorizes against. The original wallet signer
-- stays on rule 0; a per-device rule is recorded here so a withdrawal names the
-- rule that actually holds the signing key.
ALTER TABLE passkeys ADD COLUMN context_rule_id INT NOT NULL DEFAULT 0;
