use sqlx::{PgPool, types::Json};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PasskeyRegistration};

use super::{REGISTRATION_TTL_SECONDS, WALLET_SESSION_TTL_SECONDS};

pub(super) async fn delete_expired_access(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH registrations AS (DELETE FROM auth_challenges WHERE expires_at <= now()),
              assertions AS (DELETE FROM wallet_setup_challenges WHERE expires_at <= now()),
              login_challenges AS (DELETE FROM passkey_login_challenges WHERE expires_at <= now()),
              google_challenges AS (DELETE FROM google_auth_challenges WHERE expires_at <= now()),
              sessions AS (DELETE FROM auth_sessions WHERE expires_at <= now())
         DELETE FROM wallet_setup_sessions WHERE expires_at <= now()",
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub(super) async fn insert_challenge(
    pool: &PgPool,
    id: Uuid,
    browser_id: Uuid,
    user_id: Uuid,
    existing_user: bool,
    state: &PasskeyRegistration,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth_challenges (id, browser_id, user_id, existing_user, registration_state, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + $6::integer * INTERVAL '1 second')
         ON CONFLICT (user_id) DO UPDATE SET id = EXCLUDED.id, browser_id = EXCLUDED.browser_id,
             existing_user = EXCLUDED.existing_user, registration_state = EXCLUDED.registration_state,
             expires_at = EXCLUDED.expires_at",
    )
    .bind(id)
    .bind(browser_id)
    .bind(user_id)
    .bind(existing_user)
    .bind(Json(state))
    .bind(REGISTRATION_TTL_SECONDS)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
pub(super) struct RegistrationChallenge {
    pub user_id: Option<Uuid>,
    pub registration_state: Option<Json<PasskeyRegistration>>,
}

pub(super) async fn find_challenge(
    pool: &PgPool,
    id: Uuid,
    browser_id: Uuid,
    session_hash: Option<&[u8; 32]>,
) -> Result<RegistrationChallenge, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.user_id, c.registration_state
         FROM (SELECT 1) AS request
         LEFT JOIN auth_sessions s ON s.token_hash = $3 AND s.expires_at > now()
         LEFT JOIN auth_challenges c ON c.id = $1 AND c.browser_id = $2 AND c.expires_at > now()
             AND (CASE WHEN c.existing_user THEN c.user_id END) IS NOT DISTINCT FROM s.user_id",
    )
    .bind(id)
    .bind(browser_id)
    .bind(session_hash.map(<[_; 32]>::as_slice))
    .fetch_one(pool)
    .await
}

pub(super) async fn discard_challenge(
    pool: &PgPool,
    id: Uuid,
    browser_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let deleted = sqlx::query(
        "DELETE FROM auth_challenges
         WHERE id = $1 AND browser_id = $2 AND expires_at > now()",
    )
    .bind(id)
    .bind(browser_id)
    .execute(pool)
    .await?;
    Ok(deleted.rows_affected() == 1)
}

pub(super) async fn complete_registration(
    pool: &PgPool,
    id: Uuid,
    browser_id: Uuid,
    session_hash: Option<&[u8; 32]>,
    passkey: &Passkey,
    wallet_token_hash: &[u8; 32],
) -> Result<Option<Uuid>, sqlx::Error> {
    // The unique challenge per user serializes replacements with consumption of a live challenge.
    sqlx::query_scalar(
        "WITH consumed AS (
             DELETE FROM auth_challenges c
             WHERE c.id = $1 AND c.browser_id = $2 AND c.expires_at > now()
                 AND (CASE WHEN c.existing_user THEN c.user_id END) IS NOT DISTINCT FROM (
                     SELECT s.user_id FROM auth_sessions s WHERE s.token_hash = $7 AND s.expires_at > now()
                 )
                 AND (NOT c.existing_user OR NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = c.user_id))
             RETURNING c.user_id, c.existing_user
         ), created_user AS (
             INSERT INTO users (id) SELECT user_id FROM consumed WHERE NOT existing_user RETURNING id
         ), target_user AS (
             SELECT id FROM created_user UNION ALL SELECT user_id FROM consumed WHERE existing_user
         ), created_passkey AS (
             INSERT INTO passkeys (credential_id, user_id, credential)
             SELECT $3, id, $4 FROM target_user RETURNING credential_id, user_id
         ), wallet_session AS (
             INSERT INTO wallet_setup_sessions (token_hash, credential_id, expires_at)
             SELECT $5, credential_id, now() + $6::integer * INTERVAL '1 second' FROM created_passkey
         )
         SELECT user_id FROM created_passkey",
    )
    .bind(id)
    .bind(browser_id)
    .bind(passkey.cred_id().as_slice())
    .bind(Json(passkey))
    .bind(wallet_token_hash.as_slice())
    .bind(WALLET_SESSION_TTL_SECONDS)
    .bind(session_hash.map(<[_; 32]>::as_slice))
    .fetch_optional(pool)
    .await
}

/// Consume an add-device challenge and attach the new passkey to the user.
/// No user creation and no wallet session here: the account and its smart
/// wallet already exist — this credential only joins the sign-in and
/// payment set (the on-chain wallet signer stays the original passkey).
pub(super) async fn insert_added_passkey(
    pool: &PgPool,
    id: Uuid,
    browser_id: Uuid,
    user_id: Uuid,
    passkey: &Passkey,
) -> Result<bool, sqlx::Error> {
    let added: Option<Uuid> = sqlx::query_scalar(
        "WITH consumed AS (
             DELETE FROM auth_challenges c
             WHERE c.id = $1 AND c.browser_id = $2 AND c.expires_at > now()
                 AND c.existing_user AND c.user_id = $3
             RETURNING c.user_id
         )
         INSERT INTO passkeys (credential_id, user_id, credential)
         SELECT $4, user_id, $5 FROM consumed
         RETURNING user_id",
    )
    .bind(id)
    .bind(browser_id)
    .bind(user_id)
    .bind(passkey.cred_id().as_slice())
    .bind(Json(passkey))
    .fetch_optional(pool)
    .await?;
    Ok(added.is_some())
}
