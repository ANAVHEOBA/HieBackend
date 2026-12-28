//! Usernames are a human-friendly pointer onto an already-deployed Stellar
//! wallet (set after passkey registration, never before -- there's nothing to
//! point at yet). Permanent once claimed: allowing changes would let someone
//! rename away from a username and have a *different* person later claim it,
//! silently redirecting payments meant for the original owner.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};

use super::{controller::AuthState, error::AuthError};

const MIN_LEN: usize = 3;
const MAX_LEN: usize = 20;
const RESERVED: &[&str] = &[
    "admin", "administrator", "support", "help", "root", "api", "www", "hie", "null",
    "undefined", "system", "moderator", "staff", "official", "security", "billing", "settings",
];

fn validate(username: &str) -> Result<(), AuthError> {
    if !(MIN_LEN..=MAX_LEN).contains(&username.len()) {
        return Err(AuthError::UsernameInvalid);
    }
    let mut chars = username.chars();
    let Some(first) = chars.next() else {
        return Err(AuthError::UsernameInvalid);
    };
    if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(AuthError::UsernameInvalid);
    }
    if RESERVED.contains(&username.to_ascii_lowercase().as_str()) {
        return Err(AuthError::UsernameInvalid);
    }
    Ok(())
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

#[derive(Deserialize)]
pub(super) struct ClaimUsername {
    username: String,
}

pub(super) async fn claim(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<ClaimUsername>,
) -> Result<StatusCode, AuthError> {
    state.check_origin(&headers)?;
    let user_id = state
        .current_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    validate(&input.username)?;

    let outcome = sqlx::query("UPDATE users SET username = $2 WHERE id = $1 AND username IS NULL")
        .bind(user_id)
        .bind(&input.username)
        .execute(&state.pool)
        .await;
    let rows_affected = match outcome {
        Ok(result) => result.rows_affected(),
        Err(error) if is_unique_violation(&error) => return Err(AuthError::UsernameTaken),
        Err(error) => return Err(error.into()),
    };
    if rows_affected == 0 {
        return Err(AuthError::UsernameAlreadySet);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct UsernameLookup {
    username: String,
    contract_address: String,
}

/// Public and unauthenticated by design -- resolving "who does @bob pay go to"
/// has to work for a sender who hasn't signed up yet. Returns the same 404 for
/// "no such username" and "that user has no deployed wallet yet", so this can't
/// be used to distinguish the two.
pub(super) async fn lookup(
    State(state): State<Arc<AuthState>>,
    Path(username): Path<String>,
) -> Result<Json<UsernameLookup>, AuthError> {
    sqlx::query_as(
        "SELECT u.username, w.contract_address FROM users u
         JOIN stellar_wallets w ON w.user_id = u.id
         WHERE lower(u.username) = lower($1)",
    )
    .bind(&username)
    .fetch_optional(&state.pool)
    .await?
    .map(Json)
    .ok_or(AuthError::UsernameNotFound)
}
