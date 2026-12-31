use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use sqlx::PgPool;
use std::sync::Arc;
use time::Duration;
use uuid::Uuid;

use super::{
    REGISTRATION_TTL_SECONDS,
    error::AuthError,
    models::{RegisteredUser, RegistrationFinish, RegistrationOptions},
    service::AuthService,
};

pub(super) struct AuthState {
    pub service: AuthService,
    pub pool: PgPool,
    pub stellar: Option<crate::stellar::Mainnet>,
    pub google: Option<super::GoogleLogin>,
    /// What every passkey belongs to.
    pub rp_id: String,
    /// The addresses the app answers on, the main one first.
    pub allowed_origins: Vec<String>,
    pub secure_cookie: bool,
}

impl AuthState {
    pub(super) fn check_origin(&self, headers: &HeaderMap) -> Result<(), AuthError> {
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok());
        if origin.is_some_and(|origin| self.is_ours(origin)) {
            Ok(())
        } else {
            Err(AuthError::OriginRejected)
        }
    }

    pub(super) fn is_ours(&self, origin: &str) -> bool {
        self.allowed_origins.iter().any(|ours| ours == origin)
    }

    fn cookie_name(&self) -> &'static str {
        if self.secure_cookie {
            "__Host-hie-registration"
        } else {
            "hie-registration"
        }
    }

    pub(super) fn browser_id(&self, cookies: &CookieJar) -> Option<Uuid> {
        cookies
            .get(self.cookie_name())
            .and_then(|cookie| Uuid::parse_str(cookie.value()).ok())
    }

    pub(super) fn browser_cookie(&self, id: Uuid) -> Cookie<'static> {
        self.cookie(self.cookie_name(), id, REGISTRATION_TTL_SECONDS)
    }

    pub(super) fn cookie(&self, name: &'static str, id: Uuid, seconds: i32) -> Cookie<'static> {
        Cookie::build((name, id.to_string()))
            .path("/")
            .http_only(true)
            .secure(self.secure_cookie)
            .same_site(SameSite::Strict)
            .max_age(Duration::seconds(i64::from(seconds)))
            .build()
    }
}

pub(super) async fn start_registration(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<(CookieJar, Json<RegistrationOptions>), AuthError> {
    state.check_origin(&headers)?;
    let browser_id = state.browser_id(&cookies).unwrap_or_else(Uuid::new_v4);
    let user = match state.signed_in_user(&cookies).await? {
        Some(user) if user.has_passkey => return Err(AuthError::PasskeyAlreadyRegistered),
        Some(user) => Some(user.user_id),
        None if state.google.is_some() => return Err(AuthError::AppSessionRequired),
        None => None,
    };
    let registration = state.service.start_registration(browser_id, user).await?;
    Ok((
        cookies.add(state.browser_cookie(browser_id)),
        Json(registration),
    ))
}

/// POST /auth/passkeys/add/start — enroll this device for a signed-in user
/// whose passkey lives elsewhere (OPay's "enable biometrics on this phone").
pub(super) async fn start_add_passkey(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<(CookieJar, Json<RegistrationOptions>), AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let browser_id = state.browser_id(&cookies).unwrap_or_else(Uuid::new_v4);
    let registration = state
        .service
        .start_add_passkey(browser_id, user.user_id)
        .await?;
    Ok((
        cookies.add(state.browser_cookie(browser_id)),
        Json(registration),
    ))
}

pub(super) async fn finish_add_passkey(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<RegistrationFinish>,
) -> Result<StatusCode, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let browser_id = state
        .browser_id(&cookies)
        .ok_or(AuthError::RegistrationUnavailable)?;
    let session_hash = state
        .session_hash(&cookies)
        .ok_or(AuthError::AppSessionRequired)?;
    state
        .service
        .finish_add_passkey(browser_id, &session_hash, user.user_id, input)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn finish_registration(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(registration): Json<RegistrationFinish>,
) -> Result<(StatusCode, CookieJar, Json<RegisteredUser>), AuthError> {
    state.check_origin(&headers)?;
    let browser_id = state
        .browser_id(&cookies)
        .ok_or(AuthError::RegistrationUnavailable)?;
    let session_hash = state.session_hash(&cookies);
    let require_session = state.google.is_some();
    if require_session && session_hash.is_none() {
        return Err(AuthError::AppSessionRequired);
    }
    let (user, token, passkey) = state
        .service
        .finish_registration(
            browser_id,
            session_hash.as_ref(),
            require_session,
            registration,
        )
        .await?;
    // Account creation IS wallet activation: deploy on-chain in the
    // background so registration returns immediately.
    super::wallet::spawn_auto_deploy(state.clone(), user.user_id, passkey);
    Ok((
        StatusCode::CREATED,
        cookies.add(state.wallet_cookie(token)),
        Json(user),
    ))
}
