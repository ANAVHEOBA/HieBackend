//! General-purpose "log in with a passkey" flow: email identifies the account,
//! the passkey replaces a password. Establishes a real `auth_sessions` session,
//! the same one Google sign-in creates. Distinct from `wallet_access`, which
//! re-proves an *already identified* user's passkey to unlock Stellar wallet
//! operations and only ever mints a short-lived wallet-setup token.
//!
//! Two flavours:
//! - Email-identified (`start`/`finish`): the email selects whose passkeys to
//!   allow. Works for every credential, discoverable or not.
//! - Usernameless (`start_discoverable`/`finish_discoverable`): no identifier
//!   at all — the challenge carries an empty allow-list and the credential's
//!   `userHandle` (the user UUID we registered with) says who is signing in.
//!   `start_passkey_registration` doesn't *require* resident keys, but Apple
//!   and Google platform authenticators create discoverable credentials
//!   regardless, so this is the primary path with email as the fallback for
//!   non-discoverable credentials (e.g. some security keys).

use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use sqlx::types::Json as DbJson;
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyAuthentication,
    PublicKeyCredential, RequestChallengeResponse,
};

use super::{REGISTRATION_TTL_SECONDS, controller::AuthState, error::AuthError};

#[derive(Deserialize)]
pub(super) struct LoginStart {
    email: String,
}

#[derive(Serialize)]
pub(super) struct LoginOptions {
    challenge_id: Uuid,
    #[serde(flatten)]
    options: RequestChallengeResponse,
}

#[derive(Deserialize)]
pub(super) struct LoginFinish {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

pub(super) async fn start(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<LoginStart>,
) -> Result<(CookieJar, Json<LoginOptions>), AuthError> {
    state.check_origin(&headers)?;
    let email = input.email.trim();
    if email.is_empty() {
        return Err(AuthError::PasskeyLoginFailed);
    }
    // One generic failure for "no such email" and "no passkeys yet" alike, so this
    // endpoint can't be used to enumerate which addresses have signed up. One
    // round trip instead of two: the email-to-user lookup and the passkey fetch
    // are joined rather than sequential queries.
    let rows = sqlx::query_as::<_, (Uuid, DbJson<Passkey>)>(
        "SELECT p.user_id, p.credential FROM passkeys p
         JOIN users u ON u.id = p.user_id
         WHERE u.email = $1",
    )
    .bind(email)
    .fetch_all(&state.pool)
    .await?;
    let Some((user_id, _)) = rows.first() else {
        return Err(AuthError::PasskeyLoginFailed);
    };
    let user_id = *user_id;
    let passkeys: Vec<_> = rows.into_iter().map(|(_, DbJson(p))| p).collect();

    let (options, challenge) = state
        .service
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(AuthError::ChallengeGeneration)?;
    let browser_id = state.browser_id(&cookies).unwrap_or_else(Uuid::new_v4);
    let challenge_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO passkey_login_challenges (id, browser_id, user_id, authentication_state, expires_at)
         VALUES ($1, $2, $3, $4, now() + $5::integer * INTERVAL '1 second')",
    )
    .bind(challenge_id)
    .bind(browser_id)
    .bind(user_id)
    .bind(DbJson(challenge))
    .bind(REGISTRATION_TTL_SECONDS)
    .execute(&state.pool)
    .await?;

    Ok((
        cookies.add(state.browser_cookie(browser_id)),
        Json(LoginOptions {
            challenge_id,
            options,
        }),
    ))
}

pub(super) async fn finish(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<LoginFinish>,
) -> Result<(StatusCode, CookieJar), AuthError> {
    state.check_origin(&headers)?;
    let browser_id = state
        .browser_id(&cookies)
        .ok_or(AuthError::PasskeyLoginFailed)?;

    let mut tx = state.pool.begin().await?;
    let (user_id, DbJson(challenge)) = sqlx::query_as::<_, (Uuid, DbJson<PasskeyAuthentication>)>(
        "DELETE FROM passkey_login_challenges
         WHERE id = $1 AND browser_id = $2 AND expires_at > now()
         RETURNING user_id, authentication_state",
    )
    .bind(input.challenge_id)
    .bind(browser_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::PasskeyLoginFailed)?;

    let Ok(result) = state
        .service
        .webauthn
        .finish_passkey_authentication(&input.credential, &challenge)
    else {
        tx.commit().await?;
        return Err(AuthError::PasskeyLoginFailed);
    };
    let credential_id = result.cred_id().as_slice();
    let DbJson(mut passkey) = sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT credential FROM passkeys WHERE user_id = $1 AND credential_id = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(credential_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::PasskeyLoginFailed)?;
    if passkey.update_credential(&result) == Some(true) {
        sqlx::query("UPDATE passkeys SET credential = $1 WHERE user_id = $2 AND credential_id = $3")
            .bind(DbJson(passkey))
            .bind(user_id)
            .bind(credential_id)
            .execute(&mut *tx)
            .await?;
    }

    let cookies = state.create_app_session(&mut *tx, cookies, user_id).await?;
    tx.commit().await?;

    Ok((StatusCode::NO_CONTENT, cookies))
}

/// POST /auth/passkeys/login/start-discoverable — usernameless login, the
/// Ult/Privy shape: no body, the challenge goes out with an empty allow-list
/// and the authenticator offers whatever discoverable credential it holds for
/// this RP.
pub(super) async fn start_discoverable(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<(CookieJar, Json<LoginOptions>), AuthError> {
    state.check_origin(&headers)?;
    let (options, challenge) = state
        .service
        .webauthn
        .start_discoverable_authentication()
        .map_err(AuthError::ChallengeGeneration)?;
    let browser_id = state.browser_id(&cookies).unwrap_or_else(Uuid::new_v4);
    let challenge_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO passkey_discoverable_challenges (id, browser_id, authentication_state, expires_at)
         VALUES ($1, $2, $3, now() + $4::integer * INTERVAL '1 second')",
    )
    .bind(challenge_id)
    .bind(browser_id)
    .bind(DbJson(challenge))
    .bind(REGISTRATION_TTL_SECONDS)
    .execute(&state.pool)
    .await?;

    Ok((
        cookies.add(state.browser_cookie(browser_id)),
        Json(LoginOptions {
            challenge_id,
            options,
        }),
    ))
}

/// POST /auth/passkeys/login/finish-discoverable — the credential's userHandle
/// (the user UUID passed to registration) identifies the account; we then
/// verify the assertion against that user's stored credential only.
pub(super) async fn finish_discoverable(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<LoginFinish>,
) -> Result<(StatusCode, CookieJar), AuthError> {
    state.check_origin(&headers)?;
    let browser_id = state
        .browser_id(&cookies)
        .ok_or(AuthError::PasskeyLoginFailed)?;

    let mut tx = state.pool.begin().await?;
    let DbJson(challenge) = sqlx::query_scalar::<_, DbJson<DiscoverableAuthentication>>(
        "DELETE FROM passkey_discoverable_challenges
         WHERE id = $1 AND browser_id = $2 AND expires_at > now()
         RETURNING authentication_state",
    )
    .bind(input.challenge_id)
    .bind(browser_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::PasskeyLoginFailed)?;

    let Ok((user_id, credential_id)) = state
        .service
        .webauthn
        .identify_discoverable_authentication(&input.credential)
    else {
        tx.commit().await?;
        return Err(AuthError::PasskeyLoginFailed);
    };
    let DbJson(mut passkey) = sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT credential FROM passkeys WHERE user_id = $1 AND credential_id = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(credential_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::PasskeyLoginFailed)?;

    let keys = [DiscoverableKey::from(&passkey)];
    #[allow(deprecated)] // _v2 wants a bare Credential, which Passkey doesn't expose
    let Ok(result) = state
        .service
        .webauthn
        .finish_discoverable_authentication(&input.credential, challenge, &keys)
    else {
        tx.commit().await?;
        return Err(AuthError::PasskeyLoginFailed);
    };
    if passkey.update_credential(&result) == Some(true) {
        sqlx::query("UPDATE passkeys SET credential = $1 WHERE user_id = $2 AND credential_id = $3")
            .bind(DbJson(passkey))
            .bind(user_id)
            .bind(credential_id)
            .execute(&mut *tx)
            .await?;
    }

    let cookies = state.create_app_session(&mut *tx, cookies, user_id).await?;
    tx.commit().await?;

    Ok((StatusCode::NO_CONTENT, cookies))
}
