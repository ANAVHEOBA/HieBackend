use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{controller::AuthState, error::AuthError};

/// A device stays signed in while it is in use; the app's lock screen asks
/// for the passkey or PIN on every visit, and payments ask for it again.
const SESSION_TTL_SECONDS: i32 = 30 * 86_400;
/// Renewing at most daily keeps `/auth/me` from writing on every call.
const SESSION_RENEW_AFTER_SECONDS: i32 = 86_400;

pub(super) fn token_hash(token: Uuid) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

impl AuthState {
    fn session_cookie_name(&self) -> &'static str {
        if self.secure_cookie {
            "__Host-hie-session"
        } else {
            "hie-session"
        }
    }

    pub(super) async fn current_user(
        &self,
        cookies: &CookieJar,
    ) -> Result<Option<Uuid>, AuthError> {
        let Some(token) = cookie_hash(cookies, self.session_cookie_name()) else {
            return Ok(None);
        };
        Ok(sqlx::query_scalar(
            "SELECT user_id FROM auth_sessions WHERE token_hash = $1 AND expires_at > now()",
        )
        .bind(token.as_slice())
        .fetch_optional(&self.pool)
        .await?)
    }

    pub(super) async fn google_session(
        &self,
        cookies: CookieJar,
        subject: &str,
        email: Option<&str>,
        first_name: Option<&str>,
    ) -> Result<CookieJar, AuthError> {
        let user_id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (id, google_subject, email, first_name) VALUES ($1, $2, $3, $4)
             ON CONFLICT (google_subject) DO UPDATE
                 SET google_subject = EXCLUDED.google_subject,
                     email = COALESCE(EXCLUDED.email, users.email),
                     first_name = COALESCE(EXCLUDED.first_name, users.first_name)
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(subject)
        .bind(email)
        .bind(first_name)
        .fetch_one(&self.pool)
        .await?;
        self.create_app_session(&self.pool, cookies, user_id).await
    }

    /// Establishes a general signed-in session for `user_id`, replacing any prior
    /// app session or wallet-setup session held by this browser. Shared by every
    /// login method (Google OIDC, passkey login) so they all converge on the same
    /// `auth_sessions` row/cookie rather than each minting their own notion of "signed in".
    ///
    /// Generic over the executor so a caller already holding a transaction (e.g.
    /// passkey login, which also needs to consume a challenge and bump a credential
    /// counter) can fold session creation into that same transaction instead of
    /// paying for a second round trip and a second implicit commit.
    pub(super) async fn create_app_session<'e, E>(
        &self,
        executor: E,
        cookies: CookieJar,
        user_id: Uuid,
    ) -> Result<CookieJar, AuthError>
    where
        E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    {
        let token = Uuid::new_v4();
        sqlx::query(
            "WITH old_session AS (DELETE FROM auth_sessions WHERE token_hash = $4),
             wallet_session AS (DELETE FROM wallet_setup_sessions WHERE token_hash = $5)
             INSERT INTO auth_sessions (token_hash, user_id, expires_at)
             VALUES ($1, $2, now() + $3::integer * INTERVAL '1 second')",
        )
        .bind(token_hash(token).as_slice())
        .bind(user_id)
        .bind(SESSION_TTL_SECONDS)
        .bind(
            cookie_hash(&cookies, self.session_cookie_name())
                .as_ref()
                .map(<[_; 32]>::as_slice),
        )
        .bind(
            cookie_hash(&cookies, self.wallet_cookie_name())
                .as_ref()
                .map(<[_; 32]>::as_slice),
        )
        .execute(executor)
        .await?;
        let mut session = self.cookie(self.session_cookie_name(), token, SESSION_TTL_SECONDS);
        session.set_same_site(SameSite::Lax);
        Ok(cookies
            .remove(self.session_removal_cookie(self.wallet_cookie_name()))
            .add(session))
    }

    /// Pushes the session's expiry out again if it is more than a day old.
    async fn renew_session(&self, cookies: CookieJar) -> Result<CookieJar, AuthError> {
        let name = self.session_cookie_name();
        let Some(token) = cookies
            .get(name)
            .and_then(|cookie| Uuid::parse_str(cookie.value()).ok())
        else {
            return Ok(cookies);
        };
        let renewed = sqlx::query(
            "UPDATE auth_sessions SET expires_at = now() + $2::integer * INTERVAL '1 second'
             WHERE token_hash = $1 AND expires_at > now()
               AND expires_at < now() + ($2::integer - $3::integer) * INTERVAL '1 second'",
        )
        .bind(token_hash(token).as_slice())
        .bind(SESSION_TTL_SECONDS)
        .bind(SESSION_RENEW_AFTER_SECONDS)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if renewed == 0 {
            return Ok(cookies);
        }
        let mut session = self.cookie(name, token, SESSION_TTL_SECONDS);
        session.set_same_site(SameSite::Lax);
        Ok(cookies.add(session))
    }

    pub(super) fn session_hash(&self, cookies: &CookieJar) -> Option<[u8; 32]> {
        cookie_hash(cookies, self.session_cookie_name())
    }

    pub(super) async fn signed_in_user(
        &self,
        cookies: &CookieJar,
    ) -> Result<Option<SignedInUser>, AuthError> {
        let Some(token) = self.session_hash(cookies) else {
            return Ok(None);
        };
        Ok(sqlx::query_as(
            "SELECT s.user_id, EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = s.user_id) AS has_passkey,
                    u.username, u.first_name, u.email, w.contract_address AS wallet_contract
             FROM auth_sessions s JOIN users u ON u.id = s.user_id
             LEFT JOIN stellar_wallets w ON w.user_id = s.user_id
             WHERE s.token_hash = $1 AND s.expires_at > now()",
        )
        .bind(token.as_slice())
        .fetch_optional(&self.pool)
        .await?)
    }

    fn session_removal_cookie(&self, name: &'static str) -> Cookie<'static> {
        Cookie::build((name, ""))
            .path("/")
            .secure(self.secure_cookie)
            .http_only(true)
            .same_site(SameSite::Lax)
            .build()
    }
}

fn cookie_hash(cookies: &CookieJar, name: &str) -> Option<[u8; 32]> {
    let id = Uuid::parse_str(cookies.get(name)?.value()).ok()?;
    Some(token_hash(id))
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct SignedInUser {
    pub user_id: Uuid,
    pub has_passkey: bool,
    /// Claimed @username, if any — for "Hi, @ab" style greetings.
    pub username: Option<String>,
    /// Google-verified email; the login page remembers it so returning
    /// visits default to passkey sign-in.
    pub email: Option<String>,
    /// Google given name — the OPay-style "Hi, Abraham" greeting.
    pub first_name: Option<String>,
    /// Deployed Stellar contract, once the auto-deploy lands. None while
    /// the background deployment is still in flight (or failed).
    pub wallet_contract: Option<String>,
}

pub(super) async fn me(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<(CookieJar, Json<SignedInUser>), AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    Ok((state.renew_session(cookies).await?, Json(user)))
}

pub(super) async fn sign_out(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<(StatusCode, CookieJar), AuthError> {
    state.check_origin(&headers)?;
    let session = state.session_cookie_name();
    let wallet = state.wallet_cookie_name();
    let google = state.google_cookie_name();
    sqlx::query(
        "WITH app_session AS (DELETE FROM auth_sessions WHERE token_hash = $1),
              google_challenge AS (DELETE FROM google_auth_challenges WHERE browser_hash = $3)
         DELETE FROM wallet_setup_sessions WHERE token_hash = $2",
    )
    .bind(
        cookie_hash(&cookies, session)
            .as_ref()
            .map(<[_; 32]>::as_slice),
    )
    .bind(
        cookie_hash(&cookies, wallet)
            .as_ref()
            .map(<[_; 32]>::as_slice),
    )
    .bind(
        cookie_hash(&cookies, google)
            .as_ref()
            .map(<[_; 32]>::as_slice),
    )
    .execute(&state.pool)
    .await?;
    Ok((
        StatusCode::NO_CONTENT,
        cookies
            .remove(state.session_removal_cookie(session))
            .remove(state.session_removal_cookie(wallet))
            .remove(state.session_removal_cookie(google)),
    ))
}
