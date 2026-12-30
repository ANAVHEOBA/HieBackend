//! USDC to any Stellar wallet: check an address, pay it, remember it.
//!
//! The payment itself is a `hie_transfers` row, approved and sent by the same
//! code as a Hie tag payment. What is new here is making sure the address can
//! receive USDC at all: a mistake can't be reversed.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    controller::AuthState,
    error::AuthError,
    session::SignedInUser,
    transfers::{PreparedTransfer, Recipient, TransferDetails, prepare_to},
};
use crate::stellar::{RecipientCheck, TransferError};

const MAX_LABEL_CHARS: usize = 30;
const MAX_SAVED: i64 = 100;

/// A well-formed Stellar address, or the code for what is wrong with it.
fn read_address(text: &str) -> Result<String, &'static str> {
    let text = text.trim();
    let upper = text.to_ascii_uppercase();
    if crate::stellar::is_address(&upper) {
        return Ok(upper);
    }
    let stellar_shaped = upper.len() == 56 && upper.starts_with(['G', 'C']);
    Err(match text {
        _ if upper.len() == 69 && upper.starts_with('M') => "address_has_memo",
        _ if stellar_shaped => "address_invalid",
        // An Ethereum/Base address, or a Solana or Tron one.
        _ if text.starts_with("0x") || (32..=44).contains(&text.len()) => "address_not_stellar",
        _ => "address_invalid",
    })
}

async fn signed_in(state: &AuthState, cookies: &CookieJar) -> Result<SignedInUser, AuthError> {
    state
        .signed_in_user(cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)
}

/// Who an address belongs to, once it is known to accept USDC.
async fn resolve(
    state: &AuthState,
    user: &SignedInUser,
    text: &str,
) -> Result<(Recipient, Option<String>), AuthError> {
    let address = read_address(text).map_err(AuthError::TransferInvalid)?;
    if user.wallet_contract.as_deref() == Some(address.as_str()) {
        return Err(AuthError::TransferInvalid("address_own"));
    }
    // Another Hie user: paid like a tag, so it shows up in their activity.
    let owner: Option<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT u.id, u.username FROM stellar_wallets w JOIN users u ON u.id = w.user_id
         WHERE w.contract_address = $1",
    )
    .bind(&address)
    .fetch_optional(&state.pool)
    .await?;
    if let Some((id, tag)) = owner {
        return Ok((Recipient { id: Some(id), wallet: address }, tag));
    }
    let check = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Transfer(TransferError::SigningUnavailable))?
        .check_recipient(&address)
        .await
        .map_err(AuthError::Transfer)?;
    match check {
        RecipientCheck::Ready => Ok((Recipient { id: None, wallet: address }, None)),
        RecipientCheck::NotActive => Err(AuthError::TransferInvalid("address_not_active")),
        RecipientCheck::NoUsdc => Err(AuthError::TransferInvalid("address_no_usdc")),
        RecipientCheck::NeedsMemo => Err(AuthError::TransferInvalid("address_has_memo")),
        RecipientCheck::NotAWallet => Err(AuthError::TransferInvalid("address_not_wallet")),
    }
}

#[derive(Serialize)]
pub(super) struct AddressView {
    address: String,
    /// Set when the address is a Hie user's.
    tag: Option<String>,
}

/// GET /crypto/recipients/{address} — can this address be paid, and is it
/// someone on Hie?
pub(super) async fn recipient(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(address): Path<String>,
) -> Result<Json<AddressView>, AuthError> {
    let user = signed_in(&state, &cookies).await?;
    let (recipient, tag) = resolve(&state, &user, &address).await?;
    Ok(Json(AddressView { address: recipient.wallet, tag }))
}

#[derive(Deserialize)]
pub(super) struct IntentRequest {
    address: String,
    #[serde(flatten)]
    details: TransferDetails,
}

/// POST /crypto/intents — the exact payment for the user to approve. The
/// address is checked again, and no money moves here.
pub(super) async fn create_intent(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<IntentRequest>,
) -> Result<Json<PreparedTransfer>, AuthError> {
    state.check_origin(&headers)?;
    let user = signed_in(&state, &cookies).await?;
    let details = input.details.check()?;
    let (to, _) = resolve(&state, &user, &input.address).await?;
    prepare_to(&state, user, to, details).await.map(Json)
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct SavedAddress {
    id: Uuid,
    address: String,
    label: String,
}

/// GET /crypto/saved-addresses — the ones paid most recently first.
pub(super) async fn list_saved(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<SavedAddress>>, AuthError> {
    let user = signed_in(&state, &cookies).await?;
    let saved = sqlx::query_as(
        "SELECT s.id, s.address, s.label FROM saved_addresses s
         WHERE s.user_id = $1
         ORDER BY coalesce((SELECT max(t.sent_at) FROM hie_transfers t
                            WHERE t.sender_id = s.user_id AND t.recipient_wallet = s.address),
                           s.created_at) DESC",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(saved))
}

#[derive(Deserialize)]
pub(super) struct SaveRequest {
    address: String,
    label: String,
}

/// POST /crypto/saved-addresses — name an address. Saving it again renames it.
pub(super) async fn save(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<SaveRequest>,
) -> Result<Json<SavedAddress>, AuthError> {
    state.check_origin(&headers)?;
    let user = signed_in(&state, &cookies).await?;
    let address = read_address(&input.address).map_err(AuthError::TransferInvalid)?;
    let label = input.label.trim();
    if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS {
        return Err(AuthError::TransferInvalid("label_invalid"));
    }
    sqlx::query_as(
        "INSERT INTO saved_addresses (id, user_id, address, label)
         SELECT $1, $2, $3, $4
         WHERE (SELECT count(*) FROM saved_addresses WHERE user_id = $2 AND address <> $3) < $5
         ON CONFLICT (user_id, address) DO UPDATE SET label = EXCLUDED.label
         RETURNING id, address, label",
    )
    .bind(Uuid::new_v4())
    .bind(user.user_id)
    .bind(&address)
    .bind(label)
    .bind(MAX_SAVED)
    .fetch_optional(&state.pool)
    .await?
    .map(Json)
    .ok_or(AuthError::TransferInvalid("too_many_saved"))
}

/// DELETE /crypto/saved-addresses/{id}
pub(super) async fn delete_saved(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AuthError> {
    state.check_origin(&headers)?;
    let user = signed_in(&state, &cookies).await?;
    sqlx::query("DELETE FROM saved_addresses WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
