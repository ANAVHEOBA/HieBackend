use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::{Cookie, CookieJar};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as DbJson;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse,
};

use super::{
    REGISTRATION_TTL_SECONDS, WALLET_SESSION_TTL_SECONDS, controller::AuthState, error::AuthError,
    session::token_hash,
};

impl AuthState {
    pub(super) fn wallet_cookie_name(&self) -> &'static str {
        if self.secure_cookie {
            "__Host-hie-wallet-setup"
        } else {
            "hie-wallet-setup"
        }
    }

    pub(super) fn wallet_cookie(&self, token: Uuid) -> Cookie<'static> {
        self.cookie(self.wallet_cookie_name(), token, WALLET_SESSION_TTL_SECONDS)
    }

    pub(super) async fn wallet_identity(
        &self,
        cookies: &CookieJar,
    ) -> Result<(Uuid, Passkey), AuthError> {
        let token = cookies
            .get(self.wallet_cookie_name())
            .and_then(|cookie| Uuid::parse_str(cookie.value()).ok())
            .ok_or(AuthError::WalletAccessRequired)?;
        let (user_id, DbJson(passkey)) = sqlx::query_as::<_, (Uuid, DbJson<Passkey>)>(
            "SELECT p.user_id, p.credential FROM wallet_setup_sessions s
             JOIN passkeys p USING (credential_id)
             JOIN users u ON u.id = p.user_id
             LEFT JOIN auth_sessions a ON a.token_hash = $2 AND a.expires_at > now()
             WHERE s.token_hash = $1 AND s.expires_at > now()
                 AND (a.user_id = u.id OR (a.user_id IS NULL AND u.google_subject IS NULL))",
        )
        .bind(token_hash(token).as_slice())
        .bind(self.session_hash(cookies).as_ref().map(<[_; 32]>::as_slice))
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::WalletAccessRequired)?;
        Ok((user_id, passkey))
    }
}

#[derive(Deserialize)]
pub(super) struct AccessStart {
    user_id: Uuid,
}

#[derive(Serialize)]
pub(super) struct AccessOptions {
    challenge_id: Uuid,
    #[serde(flatten)]
    options: RequestChallengeResponse,
}

#[derive(Deserialize)]
pub(super) struct AccessFinish {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

pub(super) async fn start(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<AccessStart>,
) -> Result<(CookieJar, Json<AccessOptions>), AuthError> {
    state.check_origin(&headers)?;
    let app_user = state.current_user(&cookies).await?;
    let passkeys = sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT p.credential FROM passkeys p JOIN users u ON u.id = p.user_id
         WHERE p.user_id = $1 AND ($2 = u.id OR ($2 IS NULL AND u.google_subject IS NULL))",
    )
    .bind(input.user_id)
    .bind(app_user)
    .fetch_all(&state.pool)
    .await?;
    if passkeys.is_empty() {
        return Err(AuthError::WalletAccessRequired);
    }
    let passkeys: Vec<_> = passkeys
        .into_iter()
        .map(|DbJson(passkey)| passkey)
        .collect();
    let (options, challenge) = state
        .service
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(AuthError::ChallengeGeneration)?;
    let browser_id = state.browser_id(&cookies).unwrap_or_else(Uuid::new_v4);
    let challenge_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO wallet_setup_challenges (id, browser_id, user_id, authentication_state, expires_at)
         VALUES ($1, $2, $3, $4, now() + $5::integer * INTERVAL '1 second')",
    )
    .bind(challenge_id)
    .bind(browser_id)
    .bind(input.user_id)
    .bind(DbJson(challenge))
    .bind(REGISTRATION_TTL_SECONDS)
    .execute(&state.pool)
    .await?;

    Ok((
        cookies.add(state.browser_cookie(browser_id)),
        Json(AccessOptions {
            challenge_id,
            options,
        }),
    ))
}

pub(super) async fn finish(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<AccessFinish>,
) -> Result<(StatusCode, CookieJar), AuthError> {
    state.check_origin(&headers)?;
    let browser_id = state
        .browser_id(&cookies)
        .ok_or(AuthError::WalletAccessRequired)?;
    let app_user = state.current_user(&cookies).await?;
    let mut tx = state.pool.begin().await?;
    let (user_id, DbJson(challenge)) = sqlx::query_as::<_, (Uuid, DbJson<PasskeyAuthentication>)>(
        "DELETE FROM wallet_setup_challenges c USING users u
         WHERE c.id = $1 AND c.browser_id = $2 AND c.expires_at > now() AND u.id = c.user_id
             AND ($3 = u.id OR ($3 IS NULL AND u.google_subject IS NULL))
         RETURNING c.user_id, c.authentication_state",
    )
    .bind(input.challenge_id)
    .bind(browser_id)
    .bind(app_user)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::WalletAccessRequired)?;

    let Ok(result) = state
        .service
        .webauthn
        .finish_passkey_authentication(&input.credential, &challenge)
    else {
        tx.commit().await?;
        return Err(AuthError::CredentialRejected);
    };
    let id = result.cred_id().as_slice();
    let DbJson(mut passkey) = sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT credential FROM passkeys WHERE user_id = $1 AND credential_id = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::WalletAccessRequired)?;
    if passkey.update_credential(&result) == Some(true) {
        sqlx::query(
            "UPDATE passkeys SET credential = $1 WHERE user_id = $2 AND credential_id = $3",
        )
        .bind(DbJson(passkey))
        .bind(user_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }

    let token = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO wallet_setup_sessions (token_hash, credential_id, expires_at)
         VALUES ($1, $2, now() + $3::integer * INTERVAL '1 second')",
    )
    .bind(token_hash(token).as_slice())
    .bind(id)
    .bind(WALLET_SESSION_TTL_SECONDS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::NO_CONTENT,
        cookies.add(state.wallet_cookie(token)),
    ))
}
