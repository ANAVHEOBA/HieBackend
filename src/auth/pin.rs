//! Spenda's transaction PIN, shape for shape: Create -> Confirm at setup,
//! "Enter PIN to confirm" at payment, "Incorrect PIN. Try again." with an
//! attempt counter and a lockout, change-with-current-PIN. Six digits
//! (the Nigerian payment-PIN standard OPay uses), Argon2id at rest, and
//! the plain PIN never stored or logged. The passkey stays the fast path;
//! the PIN is the floor that works on any device.

use std::sync::Arc;

use argon2::Argon2;
use password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use axum::{Json, extract::State, http::{HeaderMap, StatusCode}};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use super::{controller::AuthState, error::AuthError};

const MAX_ATTEMPTS: i16 = 5;
const LOCK_MINUTES: i64 = 15;

fn validate_new_pin(pin: &str) -> Result<(), AuthError> {
    if pin.len() != 6 || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::PinInvalidInput("pin_must_be_6_digits"));
    }
    let digits: Vec<i16> = pin.bytes().map(|b| i16::from(b - b'0')).collect();
    let all_same = digits.windows(2).all(|w| w[0] == w[1]);
    let ascending = digits.windows(2).all(|w| w[1] - w[0] == 1);
    let descending = digits.windows(2).all(|w| w[0] - w[1] == 1);
    if all_same || ascending || descending {
        return Err(AuthError::PinInvalidInput("pin_too_guessable"));
    }
    Ok(())
}

fn hash_pin(pin: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(pin.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|_| AuthError::PinInvalidInput("pin_hash_failed"))
}

#[derive(sqlx::FromRow)]
struct PinRow {
    pin_hash: String,
    failed_attempts: i16,
    locked: bool,
}

/// Check a PIN against the stored hash, with Spenda's attempt counter:
/// wrong answers increment, the fifth locks for 15 minutes, a right
/// answer resets. Called before an authorization is consumed, so a typo
/// never burns the signed intent.
pub(super) async fn verify_payment_pin(
    pool: &PgPool,
    user_id: Uuid,
    pin: &str,
) -> Result<(), AuthError> {
    let row: Option<PinRow> = sqlx::query_as(
        "SELECT pin_hash, failed_attempts, (locked_until IS NOT NULL AND locked_until > now()) AS locked
         FROM payment_pins WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Err(AuthError::PinNotSet);
    };
    if row.locked {
        return Err(AuthError::PinLocked);
    }

    let matches = PasswordHash::new(&row.pin_hash)
        .map(|parsed| {
            Argon2::default()
                .verify_password(pin.as_bytes(), &parsed)
                .is_ok()
        })
        .unwrap_or(false);

    if matches {
        sqlx::query(
            "UPDATE payment_pins SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1",
        )
        .bind(user_id)
        .execute(pool)
        .await?;
        return Ok(());
    }

    let attempts = row.failed_attempts + 1;
    if attempts >= MAX_ATTEMPTS {
        sqlx::query(
            "UPDATE payment_pins
             SET failed_attempts = 0, locked_until = now() + $2::bigint * INTERVAL '1 minute'
             WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(LOCK_MINUTES)
        .execute(pool)
        .await?;
        return Err(AuthError::PinLocked);
    }
    sqlx::query("UPDATE payment_pins SET failed_attempts = $2 WHERE user_id = $1")
        .bind(user_id)
        .bind(attempts)
        .execute(pool)
        .await?;
    Err(AuthError::PinIncorrect(
        u8::try_from(MAX_ATTEMPTS - attempts).unwrap_or(0),
    ))
}

#[derive(Serialize)]
pub(super) struct PinStatus {
    set: bool,
    locked: bool,
}

/// GET /auth/pin — whether the signed-in user has a transaction PIN.
pub(super) async fn status(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<PinStatus>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let row: Option<(bool,)> = sqlx::query_as(
        "SELECT (locked_until IS NOT NULL AND locked_until > now())
         FROM payment_pins WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(Json(PinStatus {
        set: row.is_some(),
        locked: row.is_some_and(|(locked,)| locked),
    }))
}

#[derive(Deserialize)]
pub(super) struct SetPinRequest {
    pin: String,
    current_pin: Option<String>,
}

/// POST /auth/pin — create the PIN, or change it with the current one
/// (Spenda's CreatePin / ChangePin screens, one endpoint).
pub(super) async fn set(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<SetPinRequest>,
) -> Result<Json<PinStatus>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    validate_new_pin(&req.pin)?;

    let exists: Option<(bool,)> = sqlx::query_as("SELECT true FROM payment_pins WHERE user_id = $1")
        .bind(user.user_id)
        .fetch_optional(&state.pool)
        .await?;
    if exists.is_some() {
        // Changing: the current PIN authorizes it, attempts and lockout
        // included, so a stolen session can't quietly swap the PIN.
        let current = req
            .current_pin
            .as_deref()
            .ok_or(AuthError::PinInvalidInput("current_pin_required"))?;
        verify_payment_pin(&state.pool, user.user_id, current).await?;
    }

    let hash = hash_pin(&req.pin)?;
    sqlx::query(
        "INSERT INTO payment_pins (user_id, pin_hash)
         VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET
             pin_hash = EXCLUDED.pin_hash, failed_attempts = 0,
             locked_until = NULL, updated_at = now()",
    )
    .bind(user.user_id)
    .bind(hash)
    .execute(&state.pool)
    .await?;
    Ok(Json(PinStatus {
        set: true,
        locked: false,
    }))
}

#[derive(Deserialize)]
pub(super) struct VerifyPinRequest {
    pin: String,
}

/// POST /auth/pin/verify — the lock screen's "Welcome back" check: prove
/// the person holding this signed-in session knows the PIN. Same attempt
/// counter and lockout as payment.
pub(super) async fn verify(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<VerifyPinRequest>,
) -> Result<StatusCode, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    verify_payment_pin(&state.pool, user.user_id, &req.pin).await?;
    Ok(StatusCode::NO_CONTENT)
}
