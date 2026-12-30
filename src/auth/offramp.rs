//! Crypto -> NGN offramp, modelled on OPay's `cashio` cash-out.
//!
//! The lifecycle mirrors OPay's money-out Order:
//!   1. before-checker gate      -> require_tier(verified)      (OpayTransferBeforeChecker)
//!   2. create order (idempotent)-> Linq POST /b2b/offramp      (GatewayCreateInput -> GatewayCreateResult)
//!   3. status the client polls  -> OrderState                  (OrderStatus / TransactionStateStatus)
//!
//! The user sends the stablecoin (or XLM) to the returned `wallet_address`;
//! that on-chain send is the authorization (OPay's `CashVerifyOptDialog`
//! equivalent). Linq then pays NGN to the bank account on the order. We store
//! the order and normalise Linq's status string to `OrderState` on read.
//!
//! The webhook leg (order.processing/completed/failed, X-Linq-Signature) is
//! deliberately not here yet — this is the create + read step.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::types::Json as DbJson;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse, Url,
};

use crate::stellar::{Assertion, TransferError, TransferRequest};

use super::{
    pin,
    REGISTRATION_TTL_SECONDS,
    controller::AuthState,
    error::AuthError,
    linq::{self, KYC_TIER_VERIFIED},
};

// --- Linq wire types -------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinqOfframpRequest<'a> {
    // camelCase would give "amountNgn"; Linq uses "amountNGN".
    #[serde(rename = "amountNGN", skip_serializing_if = "Option::is_none")]
    amount_ngn: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount_stable_coin: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    coin: Option<&'a str>,
    bank_account: &'a str,
    bank_code: &'a str,
    bank_name: &'a str,
    account_name: &'a str,
    currency: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    manual_deposit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refund_address: Option<&'a str>,
    /// Echoed back in webhooks — we send the user id so payouts attribute.
    customer_ref: &'a str,
    idempotency_key: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinqOfframpResponse {
    id: String,
    wallet_address: String,
    #[serde(default)]
    coin_type: Option<String>,
    #[serde(default)]
    coin: Option<String>,
    #[serde(default)]
    chain: Option<String>,
    // serde_json::Number preserves the exact textual amount Linq sent.
    #[serde(default)]
    amount_stable_coin: Option<serde_json::Number>,
    #[serde(default, rename = "amountNGN")]
    amount_ngn: Option<serde_json::Number>,
    #[serde(default)]
    rate: Option<serde_json::Number>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

// --- Our API ---------------------------------------------------------------

/// OPay's OrderStatus / TransactionStateStatus. `status` on the wire stays the
/// raw Linq string; this is the normalised view the client renders on.
#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum OrderState {
    Initiated,
    Processing,
    Completed,
    Failed,
    /// The payout failed and the money was (or is being) sent back.
    Refunded,
    Expired,
    /// A Linq status we don't recognise — surfaced rather than guessed.
    Unknown,
}

impl OrderState {
    fn derive(status: &str, expired: bool) -> Self {
        let status = status.trim().to_ascii_lowercase();
        match status.as_str() {
            "initiated" | "pending" | "created" | "awaiting_deposit" | "awaiting deposit"
            | "awaiting payment" | "awaiting_payment" => {
                if expired {
                    Self::Expired
                } else {
                    Self::Initiated
                }
            }
            "completed" | "success" | "successful" | "paid" | "settled"
            | "settled in treasury" => Self::Completed,
            "failed" | "error" | "cancelled" | "canceled" => Self::Failed,
            "expired" => Self::Expired,
            // A completed fiat refund is terminal and not a success.
            "fiat refunded" | "fiat_refunded" => Self::Failed,
            "confirming" | "paying" | "paying_out" | "fiat received" | "fiat_received"
            | "crypto confirmed" => Self::Processing,
            // onramp emits "processing: in crypto queue", "processing: sending crypto", etc.
            other if other.starts_with("processing") => Self::Processing,
            // Linq's offramp terminal success is "Settled in treasury"; match the
            // whole family so a reworded variant ("settled to treasury", …) still
            // completes instead of freezing the order on Unknown.
            other if other.contains("settled") => Self::Completed,
            // "timeout: no deposit received": the crypto leg never reached Linq, so
            // the order is dead. The timeout / no-deposit family is terminal.
            other if other.starts_with("timeout") || other.contains("no deposit") => {
                Self::Expired
            }
            other if other.contains("refund") || other.contains("revers") => Self::Refunded,
            _ => Self::Unknown,
        }
    }

    /// Final states — a later event never reopens them.
    fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Refunded | Self::Expired
        )
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Initiated => 0,
            Self::Processing => 1,
            Self::Completed | Self::Failed | Self::Refunded | Self::Expired => 2,
            Self::Unknown => 0,
        }
    }
}

/// Whether a provider update should overwrite the stored status. Monotonic:
/// a terminal status is never left, an unrecognised status never applied, a
/// move to terminal always wins, otherwise the rank must strictly increase.
/// This is what keeps an out-of-order "processing" from clobbering an already
/// "completed" order when the webhook and the poll race.
fn should_advance(current: &OrderState, next: &OrderState) -> bool {
    if matches!((current, next), (OrderState::Failed, OrderState::Refunded)) {
        true // a failed payout can still be refunded afterwards
    } else if current.is_terminal() || matches!(next, OrderState::Unknown) {
        false
    } else if next.is_terminal() {
        true
    } else {
        next.rank() > current.rank()
    }
}

#[derive(Deserialize)]
pub(super) struct CreateOrderRequest {
    /// Exactly one of these. amountNGN = exact payout; amountStableCoin = the
    /// amount the payer sends.
    amount_ngn: Option<f64>,
    amount_stablecoin: Option<f64>,
    chain: Option<String>,
    coin: Option<String>,
    /// Destination — exactly one route. `beneficiary_id` pays a saved,
    /// already-verified destination (OPay's "known" cash-out); otherwise
    /// `bank_account` + `bank_code` name a fresh one, verified inline before
    /// use (OPay's "unknown"). The account name is always the bank-verified
    /// one — any client-supplied name is ignored.
    beneficiary_id: Option<Uuid>,
    bank_account: Option<String>,
    bank_code: Option<String>,
    /// Raw-destination path only: save it for reuse afterwards (default true).
    save_beneficiary: Option<bool>,
    manual_deposit: Option<bool>,
    refund_address: Option<String>,
    /// A stable key so a retried submit never creates a second order. One is
    /// generated when absent, but a caller that wants safe retries supplies it.
    idempotency_key: Option<String>,
}

/// A payout destination resolved to a bank-verified name, ready to send.
struct ResolvedDestination {
    bank_code: String,
    account_number: String,
    account_name: String,
    bank_name: String,
    /// Set when it came from a saved beneficiary (so we bump last_used_at).
    beneficiary_id: Option<Uuid>,
    /// Raw path: save this destination as a beneficiary after a successful order.
    save: bool,
}

#[derive(sqlx::FromRow)]
struct BeneficiaryDest {
    bank_code: String,
    account_number: String,
    account_name: String,
    bank_name: String,
}

/// Resolve the order's destination to a bank-verified name: load a saved
/// beneficiary, or verify fresh bank details through Linq. Never trusts a
/// client-supplied account name.
async fn resolve_destination(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    req: &CreateOrderRequest,
) -> Result<ResolvedDestination, AuthError> {
    if let Some(beneficiary_id) = req.beneficiary_id {
        let dest: Option<BeneficiaryDest> = sqlx::query_as(
            "SELECT bank_code, account_number, account_name, bank_name
             FROM beneficiaries WHERE id = $1 AND user_id = $2",
        )
        .bind(beneficiary_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
        let dest = dest.ok_or(AuthError::BeneficiaryNotFound)?;
        // Accounts saved before names came from the bank list have none.
        let bank_name = match dest.bank_name.trim() {
            "" => bank_name_for(&dest.bank_code)
                .await
                .ok_or(AuthError::OfframpInvalidInput("bank_name_unresolved"))?,
            name => name.to_owned(),
        };
        return Ok(ResolvedDestination {
            bank_code: dest.bank_code,
            account_number: dest.account_number,
            account_name: dest.account_name,
            bank_name,
            beneficiary_id: Some(beneficiary_id),
            save: false,
        });
    }

    if req.bank_account.is_none() && req.bank_code.is_none() {
        return Err(AuthError::OfframpInvalidInput("destination_required"));
    }
    let account_number = req.bank_account.as_deref().map(str::trim).unwrap_or("");
    if account_number.len() != 10 || !account_number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::OfframpInvalidInput("bank_account_must_be_10_digits"));
    }
    let bank_code = req.bank_code.as_deref().map(str::trim).unwrap_or("");
    if bank_code.is_empty() {
        return Err(AuthError::OfframpInvalidInput("bank_code_required"));
    }

    let account = resolve_bank_account(bank_code, account_number).await?;
    let bank_name = account.bank_name.unwrap_or_default();
    if bank_name.is_empty() {
        return Err(AuthError::OfframpInvalidInput("bank_name_unresolved"));
    }
    Ok(ResolvedDestination {
        bank_code: bank_code.to_owned(),
        account_number: account_number.to_owned(),
        account_name: account.account_name,
        bank_name,
        beneficiary_id: None,
        save: req.save_beneficiary.unwrap_or(true),
    })
}

#[derive(Serialize, sqlx::FromRow)]
struct OrderRow {
    id: Uuid,
    linq_order_id: String,
    idempotency_key: String,
    status: String,
    chain: String,
    coin: String,
    coin_type: Option<String>,
    wallet_address: String,
    amount_ngn: Option<String>,
    amount_stablecoin: Option<String>,
    rate: Option<String>,
    currency: String,
    bank_account: String,
    bank_code: String,
    bank_name: String,
    account_name: String,
    manual_deposit: bool,
    refund_address: Option<String>,
    tx_hash: Option<String>,
    deposit_tx_hash: Option<String>,
    deposit_claimed: bool,
    created_at_unix: i64,
    expires_at_unix: Option<i64>,
    completed_at_unix: Option<i64>,
    expired: bool,
}

/// Where the user's own USDC is, separate from Linq's payout status.
#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum DepositState {
    /// Still in the wallet.
    Unsent,
    /// Broadcast (or about to be); the network has not confirmed it yet.
    Sending,
    Sent,
}

#[derive(Serialize)]
pub(super) struct OrderView {
    id: Uuid,
    linq_order_id: String,
    /// The key that dedupes this order — the client reuses it to retry safely.
    idempotency_key: String,
    state: OrderState,
    /// Linq's raw status string, kept alongside the normalised `state`.
    status: String,
    chain: String,
    coin: String,
    coin_type: Option<String>,
    wallet_address: String,
    amount_ngn: Option<String>,
    amount_stablecoin: Option<String>,
    rate: Option<String>,
    currency: String,
    bank_account: String,
    bank_code: String,
    bank_name: String,
    account_name: String,
    manual_deposit: bool,
    refund_address: Option<String>,
    tx_hash: Option<String>,
    /// The hash of the user's on-chain deposit send, once confirmed.
    deposit_tx_hash: Option<String>,
    deposit_state: DepositState,
    created_at_unix: i64,
    expires_at_unix: Option<i64>,
    completed_at_unix: Option<i64>,
}

impl From<OrderRow> for OrderView {
    fn from(row: OrderRow) -> Self {
        let deposit_state = if row.deposit_tx_hash.is_some() {
            DepositState::Sent
        } else if row.deposit_claimed {
            DepositState::Sending
        } else {
            DepositState::Unsent
        };
        // Once the money is on its way the deposit window no longer applies,
        // even if Linq has not noticed the deposit yet.
        let sent = deposit_state != DepositState::Unsent;
        let state = match OrderState::derive(&row.status, row.expired && !sent) {
            OrderState::Initiated if sent => OrderState::Processing,
            state => state,
        };
        Self {
            deposit_state,
            id: row.id,
            linq_order_id: row.linq_order_id,
            idempotency_key: row.idempotency_key,
            state,
            status: row.status,
            chain: row.chain,
            coin: row.coin,
            coin_type: row.coin_type,
            wallet_address: row.wallet_address,
            amount_ngn: row.amount_ngn,
            amount_stablecoin: row.amount_stablecoin,
            rate: row.rate,
            currency: row.currency,
            bank_account: row.bank_account,
            bank_code: row.bank_code,
            bank_name: row.bank_name,
            account_name: row.account_name,
            manual_deposit: row.manual_deposit,
            refund_address: row.refund_address,
            tx_hash: row.tx_hash,
            deposit_tx_hash: row.deposit_tx_hash,
            created_at_unix: row.created_at_unix,
            expires_at_unix: row.expires_at_unix,
            completed_at_unix: row.completed_at_unix,
        }
    }
}

// `expired` and the unix timestamps are computed in SQL so we never decode a
// TIMESTAMPTZ into Rust (sqlx has no `time` feature enabled here). Kept as
// `&'static str` literals because sqlx 0.9 refuses a runtime query string.
async fn load_order(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    id: Uuid,
) -> Result<Option<OrderView>, AuthError> {
    let row: Option<OrderRow> = sqlx::query_as(
        "SELECT id, linq_order_id, idempotency_key, status, chain, coin, coin_type, wallet_address,
                amount_ngn, amount_stablecoin, rate, currency,
                bank_account, bank_code, bank_name, account_name, manual_deposit, refund_address,
                tx_hash, deposit_tx_hash, deposit_claimed_at IS NOT NULL AS deposit_claimed,
                EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
                EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at_unix,
                EXTRACT(EPOCH FROM completed_at)::bigint AS completed_at_unix,
                (expires_at IS NOT NULL AND now() > expires_at) AS expired
         FROM offramp_orders WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(OrderView::from))
}

/// The resolved, verified order the user is about to sign. Stored server-side
/// with the passkey challenge so the thing signed is bound 1:1 to this exact
/// payout — the confirm step rebuilds the order from here, never from fresh
/// client input, so a signed authorization can't be replayed for a different
/// amount or destination.
#[derive(Serialize, Deserialize)]
struct AuthorizedIntent {
    amount_ngn: Option<f64>,
    amount_stablecoin: Option<f64>,
    chain: Option<String>,
    coin: Option<String>,
    manual_deposit: bool,
    refund_address: Option<String>,
    idempotency_key: String,
    bank_code: String,
    account_number: String,
    account_name: String,
    bank_name: String,
    beneficiary_id: Option<Uuid>,
    save_beneficiary: bool,
}

/// What the client shows on the confirm screen before the passkey prompt.
#[derive(Serialize)]
pub(super) struct OrderSummary {
    amount_ngn: Option<f64>,
    amount_stablecoin: Option<f64>,
    account_name: String,
    bank_name: String,
    account_number: String,
    bank_code: String,
    idempotency_key: String,
}

#[derive(Serialize)]
pub(super) struct AuthorizeResponse {
    authorization_id: Uuid,
    #[serde(flatten)]
    options: RequestChallengeResponse,
    summary: OrderSummary,
}

#[derive(Deserialize)]
pub(super) struct ConfirmOrderRequest {
    authorization_id: Uuid,
    /// Passkey assertion (the fast path) — or omit it and send `pin`.
    credential: Option<PublicKeyCredential>,
    /// Spenda's floor: the 6-digit transaction PIN, works on any device.
    pin: Option<String>,
}

/// POST /offramp/orders/authorize — step 1 of paying: gate, verify the payee
/// name, then mint a passkey challenge bound to this exact order (OPay's
/// CashVerifyOpt, done with WebAuthn instead of a PIN). The client signs the
/// returned options and submits them to `create`.
pub(super) async fn authorize(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<CreateOrderRequest>,
) -> Result<(CookieJar, Json<AuthorizeResponse>), AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let intent = build_intent(&state, user.user_id, &req).await?;

    // The user must have a passkey to authorize a payment — it is the signature.
    let passkeys: Vec<Passkey> =
        sqlx::query_scalar::<_, DbJson<Passkey>>("SELECT credential FROM passkeys WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_all(&state.pool)
            .await?
            .into_iter()
            .map(|DbJson(passkey)| passkey)
            .collect();
    if passkeys.is_empty() {
        return Err(AuthError::PaymentAuthRequired);
    }

    let (options, challenge) = state
        .service
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(AuthError::ChallengeGeneration)?;

    let summary = OrderSummary {
        amount_ngn: intent.amount_ngn,
        amount_stablecoin: intent.amount_stablecoin,
        account_name: intent.account_name.clone(),
        bank_name: intent.bank_name.clone(),
        account_number: intent.account_number.clone(),
        bank_code: intent.bank_code.clone(),
        idempotency_key: intent.idempotency_key.clone(),
    };

    let browser_id = state.browser_id(&cookies).unwrap_or_else(Uuid::new_v4);
    let authorization_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO offramp_authorizations
             (id, browser_id, user_id, intent, authentication_state, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + $6::integer * INTERVAL '1 second')",
    )
    .bind(authorization_id)
    .bind(browser_id)
    .bind(user.user_id)
    .bind(DbJson(&intent))
    .bind(DbJson(challenge))
    .bind(REGISTRATION_TTL_SECONDS)
    .execute(&state.pool)
    .await?;

    Ok((
        cookies.add(state.browser_cookie(browser_id)),
        Json(AuthorizeResponse {
            authorization_id,
            options,
            summary,
        }),
    ))
}

/// Gate and validate a payout request, and pin it to a bank-verified payee.
async fn build_intent(
    state: &AuthState,
    user_id: Uuid,
    req: &CreateOrderRequest,
) -> Result<AuthorizedIntent, AuthError> {
    // Before-checker: identity must be verified before funds move.
    linq::require_tier(&state.pool, user_id, KYC_TIER_VERIFIED).await?;

    // Validate the payout amount.
    match (req.amount_ngn, req.amount_stablecoin) {
        (Some(_), Some(_)) => return Err(AuthError::OfframpInvalidInput("amount_ambiguous")),
        (None, None) => return Err(AuthError::OfframpInvalidInput("amount_required")),
        (Some(value), None) | (None, Some(value)) if !(value > 0.0 && value.is_finite()) => {
            return Err(AuthError::OfframpInvalidInput("amount_must_be_positive"));
        }
        _ => {}
    }

    // Linq publishes no payout floor, but the Nigerian NIP rail's is ₦100
    // (OPay's own amount band starts there). Reject below it with a clear
    // code now, instead of letting Linq bounce the order after the user has
    // already completed the passkey ceremony. A cold rate cache skips the
    // stablecoin-side check rather than blocking the order on a fetch.
    const MIN_PAYOUT_NGN: f64 = 100.0;
    let approx_ngn = match (req.amount_ngn, req.amount_stablecoin) {
        (Some(ngn), _) => Some(ngn),
        (_, Some(stable)) => rate_cache()
            .read()
            .unwrap()
            .as_ref()
            .map(|cached| stable * cached.rate),
        _ => None,
    };
    if approx_ngn.is_some_and(|ngn| ngn < MIN_PAYOUT_NGN) {
        return Err(AuthError::OfframpInvalidInput("amount_below_minimum"));
    }

    // Resolve + verify the destination now, so the user signs for a concrete,
    // bank-confirmed payee.
    let destination = resolve_destination(&state.pool, user_id, req).await?;

    let intent = AuthorizedIntent {
        amount_ngn: req.amount_ngn,
        amount_stablecoin: req.amount_stablecoin,
        // Default to USDC on Stellar: the user's smart wallet is a Stellar
        // Soroban account, so it can only send the deposit on Stellar.
        chain: Some(
            req.chain
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .unwrap_or("stellar")
                .to_owned(),
        ),
        coin: Some(
            req.coin
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .unwrap_or("usdc")
                .to_owned(),
        ),
        manual_deposit: req.manual_deposit.unwrap_or(false),
        refund_address: req
            .refund_address
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned),
        idempotency_key: req
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        bank_code: destination.bank_code,
        account_number: destination.account_number,
        account_name: destination.account_name,
        bank_name: destination.bank_name,
        beneficiary_id: destination.beneficiary_id,
        save_beneficiary: destination.save,
    };

    Ok(intent)
}

/// POST /offramp/orders — step 2 of paying: verify the passkey assertion that
/// authorizes the order, then create it from the signed intent (never from
/// fresh client input). The authorization is single-use.
pub(super) async fn create(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<ConfirmOrderRequest>,
) -> Result<Json<OrderView>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let browser_id = state
        .browser_id(&cookies)
        .ok_or(AuthError::PaymentAuthInvalid)?;

    // 0. A PIN payment verifies first — wrong digits must not burn the
    //    single-use authorization (Spenda lets you retype, so do we).
    if req.credential.is_none() {
        let pin = req.pin.as_deref().ok_or(AuthError::PaymentAuthInvalid)?;
        pin::verify_payment_pin(&state.pool, user.user_id, pin).await?;
    }

    // 1. Consume the authorization (single-use), bound to this user + browser.
    let mut tx = state.pool.begin().await?;
    let consumed = sqlx::query_as::<_, (DbJson<AuthorizedIntent>, DbJson<PasskeyAuthentication>)>(
        "DELETE FROM offramp_authorizations
         WHERE id = $1 AND user_id = $2 AND browser_id = $3 AND expires_at > now()
         RETURNING intent, authentication_state",
    )
    .bind(req.authorization_id)
    .bind(user.user_id)
    .bind(browser_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::PaymentAuthInvalid)?;
    let (DbJson(intent), DbJson(challenge)) = consumed;

    // 2. Verify the passkey signature when one was sent (the PIN path was
    //    verified above). On failure we still commit the deletion, so a
    //    rejected challenge can't be re-signed.
    if let Some(credential) = &req.credential {
        let Ok(result) = state
            .service
            .webauthn
            .finish_passkey_authentication(credential, &challenge)
        else {
            tx.commit().await?;
            return Err(AuthError::CredentialRejected);
        };
        let credential_id = result.cred_id().as_slice();
        let DbJson(mut passkey) = sqlx::query_scalar::<_, DbJson<Passkey>>(
            "SELECT credential FROM passkeys WHERE user_id = $1 AND credential_id = $2 FOR UPDATE",
        )
        .bind(user.user_id)
        .bind(credential_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::CredentialRejected)?;
        if passkey.update_credential(&result) == Some(true) {
            sqlx::query(
                "UPDATE passkeys SET credential = $1 WHERE user_id = $2 AND credential_id = $3",
            )
            .bind(DbJson(passkey))
            .bind(user.user_id)
            .bind(credential_id)
            .execute(&mut *tx)
            .await?;
        }
    } else {
        // The challenge dies with the consumed authorization.
        let _ = &challenge;
    }
    tx.commit().await?;

    place_order(&state, user.user_id, &intent).await.map(Json)
}

/// Create the order at Linq and store it. Moves no money. Idempotent on the
/// intent's key.
async fn place_order(
    state: &AuthState,
    user_id: Uuid,
    intent: &AuthorizedIntent,
) -> Result<OrderView, AuthError> {
    // 3. Idempotent short-circuit: a prior create for this signed key exists.
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM offramp_orders WHERE user_id = $1 AND idempotency_key = $2",
    )
    .bind(user_id)
    .bind(&intent.idempotency_key)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(existing) = existing {
        if let Some(view) = load_order(&state.pool, user_id, existing).await? {
            return Ok(view);
        }
    }

    // 4. Create the order at Linq from the signed intent.
    let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
    let customer_ref = user_id.to_string();
    let response: LinqOfframpResponse = linq
        .post(
            "/b2b/offramp",
            &LinqOfframpRequest {
                amount_ngn: intent.amount_ngn,
                amount_stable_coin: intent.amount_stablecoin,
                chain: intent.chain.as_deref(),
                coin: intent.coin.as_deref(),
                bank_account: &intent.account_number,
                bank_code: &intent.bank_code,
                bank_name: &intent.bank_name,
                account_name: &intent.account_name,
                currency: "NGN",
                manual_deposit: Some(intent.manual_deposit),
                refund_address: intent.refund_address.as_deref(),
                customer_ref: &customer_ref,
                idempotency_key: &intent.idempotency_key,
            },
        )
        .await?;

    let stored_chain = response
        .chain
        .as_deref()
        .or(intent.chain.as_deref())
        .unwrap_or("stellar")
        .to_owned();
    let stored_coin = response
        .coin
        .as_deref()
        .or(intent.coin.as_deref())
        .unwrap_or("usdc")
        .to_owned();
    let amount_ngn = response
        .amount_ngn
        .map(|n| n.to_string())
        .or_else(|| intent.amount_ngn.map(|v| v.to_string()));
    let amount_stablecoin = response
        .amount_stable_coin
        .map(|n| n.to_string())
        .or_else(|| intent.amount_stablecoin.map(|v| v.to_string()));
    let rate = response.rate.map(|n| n.to_string());
    let currency = response.currency.unwrap_or_else(|| "NGN".to_owned());
    let status = response.status.unwrap_or_else(|| "initiated".to_owned());

    // 10-minute deposit window per Linq's docs (no expiry field is returned).
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO offramp_orders
             (id, user_id, linq_order_id, idempotency_key, chain, coin, coin_type,
              wallet_address, amount_ngn, amount_stablecoin, rate, currency,
              bank_account, bank_code, bank_name, account_name, manual_deposit,
              refund_address, status, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                 $18, $19, now() + interval '10 minutes')
         ON CONFLICT (user_id, idempotency_key) DO UPDATE SET
             status = EXCLUDED.status,
             updated_at = now()
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&response.id)
    .bind(&intent.idempotency_key)
    .bind(&stored_chain)
    .bind(&stored_coin)
    .bind(response.coin_type.as_deref())
    .bind(&response.wallet_address)
    .bind(amount_ngn.as_deref())
    .bind(amount_stablecoin.as_deref())
    .bind(rate.as_deref())
    .bind(&currency)
    .bind(&intent.account_number)
    .bind(&intent.bank_code)
    .bind(&intent.bank_name)
    .bind(&intent.account_name)
    .bind(intent.manual_deposit)
    .bind(intent.refund_address.as_deref())
    .bind(&status)
    .fetch_one(&state.pool)
    .await?;

    // 5. Bookkeeping (best-effort — the order already exists). Bump a reused
    //    beneficiary's recency, or save a fresh destination for next time.
    if let Some(beneficiary_id) = intent.beneficiary_id {
        let _ = sqlx::query(
            "UPDATE beneficiaries SET last_used_at = now() WHERE id = $1 AND user_id = $2",
        )
        .bind(beneficiary_id)
        .bind(user_id)
        .execute(&state.pool)
        .await;
    } else if intent.save_beneficiary {
        let account = BankAccount {
            account_name: intent.account_name.clone(),
            bank_name: Some(intent.bank_name.clone()),
            account_number: intent.account_number.clone(),
            bank_code: intent.bank_code.clone(),
        };
        let _ = upsert_beneficiary(&state.pool, user_id, &account, None, true).await;
    }

    load_order(&state.pool, user_id, id)
        .await?
        .ok_or(AuthError::OfframpOrderNotFound)
}

/// GET /offramp/orders/{id} — the user's order (OPay's transaction detail).
pub(super) async fn get(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<OrderView>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    load_order(&state.pool, user.user_id, id)
        .await?
        .map(Json)
        .ok_or(AuthError::OfframpOrderNotFound)
}

/// GET /offramp/orders — the user's recent orders (OPay's transaction list).
pub(super) async fn list(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<OrderView>>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let rows: Vec<OrderRow> = sqlx::query_as(
        "SELECT id, linq_order_id, idempotency_key, status, chain, coin, coin_type, wallet_address,
                amount_ngn, amount_stablecoin, rate, currency,
                bank_account, bank_code, bank_name, account_name, manual_deposit, refund_address,
                tx_hash, deposit_tx_hash, deposit_claimed_at IS NOT NULL AS deposit_claimed,
                EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
                EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at_unix,
                EXTRACT(EPOCH FROM completed_at)::bigint AS completed_at_unix,
                (expires_at IS NOT NULL AND now() > expires_at) AS expired
         FROM offramp_orders
         -- A payment that was reviewed but never approved isn't history.
         WHERE user_id = $1
           AND (deposit_auth_xdr IS NULL OR deposit_claimed_at IS NOT NULL
                OR deposit_tx_hash IS NOT NULL)
         ORDER BY created_at DESC LIMIT 50",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows.into_iter().map(OrderView::from).collect()))
}

// --- Status advance (shared by webhook + poll) -----------------------------

/// Apply a provider status to the order named by `linq_order_id`, under a row
/// lock so a webhook and a poll can't both read-then-write and lose an update.
/// Returns whether the order was found (so the caller can mark the event
/// applied, or leave it for reconciliation). The advance itself is monotonic.
async fn advance_status(
    pool: &sqlx::PgPool,
    linq_order_id: &str,
    new_status: Option<&str>,
    tx_hash: Option<&str>,
) -> Result<bool, AuthError> {
    let mut tx = pool.begin().await?;
    let current: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, status FROM offramp_orders WHERE linq_order_id = $1 FOR UPDATE",
    )
    .bind(linq_order_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, current_status)) = current else {
        // Unknown order — nothing to lock. Let the tx drop (read-only).
        tx.rollback().await.ok();
        return Ok(false);
    };

    // Decide whether the status moves (monotonic), and whether this is the
    // transition into `completed` that stamps completed_at.
    let mut advanced: Option<&str> = None;
    let mut mark_completed = false;
    if let Some(new_status) = new_status {
        let current_state = OrderState::derive(&current_status, false);
        let next_state = OrderState::derive(new_status, false);
        if should_advance(&current_state, &next_state) {
            advanced = Some(new_status);
            mark_completed = next_state == OrderState::Completed;
        }
    }

    // Skip the write entirely when nothing changes. Otherwise set the status
    // (if it advanced), fill tx_hash once, and stamp completed_at on completion.
    if advanced.is_some() || tx_hash.is_some() {
        sqlx::query(
            "UPDATE offramp_orders SET
                 status = COALESCE($2, status),
                 tx_hash = COALESCE(tx_hash, $3),
                 completed_at = CASE WHEN $4 AND completed_at IS NULL THEN now() ELSE completed_at END,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(id)
        .bind(advanced)
        .bind(tx_hash)
        .bind(mark_completed)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// The onramp twin of `advance_status` (same monotonic rules, onramp_orders).
/// Kept separate because sqlx 0.9 refuses a runtime table name in the query.
async fn advance_onramp_status(
    pool: &sqlx::PgPool,
    linq_order_id: &str,
    new_status: Option<&str>,
    tx_hash: Option<&str>,
) -> Result<bool, AuthError> {
    let mut tx = pool.begin().await?;
    let current: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, status FROM onramp_orders WHERE linq_order_id = $1 FOR UPDATE",
    )
    .bind(linq_order_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, current_status)) = current else {
        tx.rollback().await.ok();
        return Ok(false);
    };

    let mut advanced: Option<&str> = None;
    let mut mark_completed = false;
    if let Some(new_status) = new_status {
        let current_state = OrderState::derive(&current_status, false);
        let next_state = OrderState::derive(new_status, false);
        if should_advance(&current_state, &next_state) {
            advanced = Some(new_status);
            mark_completed = next_state == OrderState::Completed;
        }
    }

    if advanced.is_some() || tx_hash.is_some() {
        sqlx::query(
            "UPDATE onramp_orders SET
                 status = COALESCE($2, status),
                 tx_hash = COALESCE(tx_hash, $3),
                 completed_at = CASE WHEN $4 AND completed_at IS NULL THEN now() ELSE completed_at END,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(id)
        .bind(advanced)
        .bind(tx_hash)
        .bind(mark_completed)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Advance whichever order (offramp or onramp) owns this Linq id. The one
/// webhook stream and reconciler feed both tables; linq ids are unique across
/// them, so we try offramp first and fall back to onramp.
async fn advance_any(
    pool: &sqlx::PgPool,
    linq_order_id: &str,
    new_status: Option<&str>,
    tx_hash: Option<&str>,
) -> Result<bool, AuthError> {
    if advance_status(pool, linq_order_id, new_status, tx_hash).await? {
        return Ok(true);
    }
    advance_onramp_status(pool, linq_order_id, new_status, tx_hash).await
}

// --- Webhook receiver ------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct WebhookEvent {
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    order_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    tx_hash: Option<String>,
    #[serde(default)]
    amount_stable_coin: Option<serde_json::Number>,
    #[serde(default, rename = "amountNGN")]
    amount_ngn: Option<serde_json::Number>,
    #[serde(default)]
    chain: Option<String>,
    #[serde(default)]
    currency: Option<String>,
}

/// POST /webhooks/linq — Linq calls this. No session: authenticated by the
/// X-Linq-Signature HMAC over the RAW body (so we take `Bytes`, never `Json`,
/// because re-serializing would change the bytes the signature covers).
///
/// We persist every signature-valid event before acting on it, dedupe exact
/// re-deliveries, and always return 200 once it is stored — Linq retries
/// nothing, so a stored event is our only guarantee. Only a bad signature
/// (401) or unparseable body (400) is refused.
pub(super) async fn webhook(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, AuthError> {
    let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
    let secret = linq
        .webhook_secret()
        .ok_or(AuthError::LinqWebhookUnconfigured)?;
    let signature = headers
        .get("X-Linq-Signature")
        .and_then(|value| value.to_str().ok())
        .ok_or(AuthError::LinqWebhookSignatureInvalid)?;
    if !verify_signature(secret.as_bytes(), &body, signature) {
        return Err(AuthError::LinqWebhookSignatureInvalid);
    }

    let payload: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| AuthError::LinqWebhookBadPayload)?;
    let event: WebhookEvent = serde_json::from_value(payload.clone()).unwrap_or_default();
    // Status comes from `status`, falling back to the `order.<x>` event name.
    let new_status = event.status.clone().or_else(|| {
        event
            .event
            .as_deref()
            .map(|name| name.trim_start_matches("order.").to_owned())
    });
    let dedupe_key = hex::encode(Sha256::digest(&body));

    // Persist first, idempotently. A repeat delivery hits the unique index and
    // returns no id, so we ack without reprocessing.
    let stored: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO linq_webhook_events
             (id, linq_order_id, event, status, tx_hash, amount_ngn, amount_stablecoin,
              chain, currency, payload, dedupe_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (dedupe_key) DO NOTHING
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(event.order_id.as_deref())
    .bind(event.event.as_deref())
    .bind(new_status.as_deref())
    .bind(event.tx_hash.as_deref())
    .bind(event.amount_ngn.as_ref().map(|n| n.to_string()))
    .bind(event.amount_stable_coin.as_ref().map(|n| n.to_string()))
    .bind(event.chain.as_deref())
    .bind(event.currency.as_deref())
    .bind(sqlx::types::Json(&payload))
    .bind(&dedupe_key)
    .fetch_optional(&state.pool)
    .await?;

    let Some(event_id) = stored else {
        // Duplicate delivery already handled.
        return Ok(StatusCode::OK);
    };

    if let Some(order_id) = event.order_id.as_deref() {
        let found =
            advance_any(&state.pool, order_id, new_status.as_deref(), event.tx_hash.as_deref())
                .await?;
        if found {
            sqlx::query("UPDATE linq_webhook_events SET applied = TRUE WHERE id = $1")
                .bind(event_id)
                .execute(&state.pool)
                .await?;
        }
    }
    Ok(StatusCode::OK)
}

// --- Poll fallback ---------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LinqStatusResponse {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    tx_hash: Option<String>,
}

/// POST /offramp/orders/{id}/refresh — pull the latest status from Linq and
/// apply it (OPay's manual refresh, and the catch-up path when a webhook was
/// never delivered). The status response shape is not fully documented, so we
/// parse it tolerantly and only act on `status`.
pub(super) async fn refresh(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<OrderView>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
    let linq_order_id: String =
        sqlx::query_scalar("SELECT linq_order_id FROM offramp_orders WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user.user_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AuthError::OfframpOrderNotFound)?;

    let status: LinqStatusResponse = linq.get(&format!("/b2b/status?id={linq_order_id}")).await?;
    advance_status(
        &state.pool,
        &linq_order_id,
        status.status.as_deref(),
        status.tx_hash.as_deref(),
    )
    .await?;

    load_order(&state.pool, user.user_id, id)
        .await?
        .map(Json)
        .ok_or(AuthError::OfframpOrderNotFound)
}

// --- HMAC-SHA256 signature -------------------------------------------------

/// Verify `sha256=<hex>` against HMAC-SHA256(secret, body), in constant time.
fn verify_signature(secret: &[u8], body: &[u8], provided: &str) -> bool {
    let expected = hmac_sha256(secret, body);
    let hex = provided.strip_prefix("sha256=").unwrap_or(provided);
    match hex::decode(hex) {
        Ok(bytes) => constant_time_eq(&expected, &bytes),
        Err(_) => false,
    }
}

/// HMAC-SHA256 (RFC 2104) over `sha2::Sha256`, so no extra crypto dependency
/// is pulled in for one signature check.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for index in 0..BLOCK {
        ipad[index] ^= block[index];
        opad[index] ^= block[index];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let mut result = [0u8; 32];
    result.copy_from_slice(&outer.finalize());
    result
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// --- Reconciler ------------------------------------------------------------

/// How often the reconciler sweeps. Webhooks are the fast path; this is the
/// safety net, so a relaxed cadence is fine.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// Background safety net for the two race/queue gaps: it drains webhook events
/// that arrived before their order existed (or failed to apply), and polls
/// Linq for orders still open — so an order never gets stuck because a webhook
/// was missed, reordered, or raced creation. Modelled on `spawn_deposit_watcher`.
pub(super) fn spawn_offramp_reconciler(state: Arc<AuthState>) {
    let Some(linq) = linq::client() else {
        tracing::info!("offramp reconciler disabled (Linq not configured)");
        return;
    };
    tokio::spawn(async move {
        tracing::info!("offramp reconciler running");
        loop {
            reconcile_once(&state.pool, linq, state.stellar.as_ref()).await;
            tokio::time::sleep(RECONCILE_INTERVAL).await;
        }
    });
}

async fn reconcile_once(
    pool: &sqlx::PgPool,
    linq: &linq::Linq,
    stellar: Option<&crate::stellar::Mainnet>,
) {
    // 0. Prune expired payment authorizations and orphaned onramp reservations
    //    (a reservation whose Linq create never completed).
    let _ = sqlx::query("DELETE FROM offramp_authorizations WHERE expires_at < now()")
        .execute(pool)
        .await;
    let _ = sqlx::query(
        "DELETE FROM onramp_orders
         WHERE linq_order_id IS NULL AND created_at < now() - interval '15 minutes'",
    )
    .execute(pool)
    .await;

    // 1. Apply stored events whose order wasn't ready (or didn't apply) before.
    match sqlx::query_as::<_, (Uuid, String, Option<String>, Option<String>)>(
        "SELECT id, linq_order_id, status, tx_hash FROM linq_webhook_events
         WHERE NOT applied AND linq_order_id IS NOT NULL
         ORDER BY received_at ASC LIMIT 100",
    )
    .fetch_all(pool)
    .await
    {
        Ok(events) => {
            for (event_id, order_id, status, tx_hash) in events {
                match advance_any(pool, &order_id, status.as_deref(), tx_hash.as_deref()).await {
                    Ok(true) => {
                        let _ = sqlx::query(
                            "UPDATE linq_webhook_events SET applied = TRUE WHERE id = $1",
                        )
                        .bind(event_id)
                        .execute(pool)
                        .await;
                    }
                    // Order still absent — leave it for a later pass.
                    Ok(false) => {}
                    Err(error) => {
                        if let AuthError::Storage(source) = error {
                            tracing::warn!(error = %source, %order_id, "reconcile: apply event failed");
                        }
                    }
                }
            }
        }
        Err(error) => tracing::warn!(error = %error, "reconcile: loading events failed"),
    }

    // 2. Poll Linq for orders still open, so a missed webhook still resolves.
    //    The terminal-status list is a literal (sqlx 0.9 refuses a runtime query).
    match sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, linq_order_id FROM offramp_orders
         WHERE status NOT IN
             ('completed','failed','expired','success','successful','paid','error','cancelled','canceled')
           AND created_at > now() - interval '24 hours'
         ORDER BY updated_at ASC LIMIT 50",
    )
    .fetch_all(pool)
    .await
    {
        Ok(orders) => {
            for (_, order_id) in orders {
                match linq
                    .get::<LinqStatusResponse>(&format!("/b2b/status?id={order_id}"))
                    .await
                {
                    Ok(status) => {
                        let _ = advance_status(
                            pool,
                            &order_id,
                            status.status.as_deref(),
                            status.tx_hash.as_deref(),
                        )
                        .await;
                    }
                    // Transient upstream issue — next pass retries.
                    Err(_) => {}
                }
            }
        }
        Err(error) => tracing::warn!(error = %error, "reconcile: loading open orders failed"),
    }

    // 3. Same poll fallback for onramp orders. Their status endpoint needs both
    //    customerRef (our user id) and orderId.
    match sqlx::query_as::<_, (Uuid, String)>(
        "SELECT user_id, linq_order_id FROM onramp_orders
         WHERE linq_order_id IS NOT NULL
           AND status NOT IN ('completed','failed','expired','fiat refunded','fiat_refunded')
           AND created_at > now() - interval '24 hours'
         ORDER BY updated_at ASC LIMIT 50",
    )
    .fetch_all(pool)
    .await
    {
        Ok(orders) => {
            for (user_id, order_id) in orders {
                match linq
                    .get::<LinqOnrampStatusResponse>(&format!(
                        "/b2b/onramp/status?customerRef={user_id}&orderId={order_id}"
                    ))
                    .await
                {
                    Ok(status) => {
                        let _ =
                            advance_onramp_status(pool, &order_id, status.status.as_deref(), None)
                                .await;
                    }
                    Err(_) => {}
                }
            }
        }
        Err(error) => tracing::warn!(error = %error, "reconcile: loading open onramp orders failed"),
    }

    if let Some(stellar) = stellar {
        resolve_deposits(pool, stellar).await;
    }

    // 4. Deliver completed onramp orders: forward the USDC Linq settled to our
    //    treasury on to each paying user's own smart wallet. Driven only from
    //    here so the webhook stays fast and there is one serialized forwarder.
    forward_pending_onramps(pool, stellar).await;
}

/// Forward completed onramp orders' USDC from the treasury to each user's smart
/// wallet. Idempotent and crash-conservative: a transfer that may already have
/// broadcast is never blindly retried.
async fn forward_pending_onramps(pool: &sqlx::PgPool, stellar: Option<&crate::stellar::Mainnet>) {
    let Some(stellar) = stellar else {
        return; // No treasury/signer configured — nothing we can forward.
    };
    let rows = match sqlx::query_as::<_, (Uuid, String, String)>(
        "SELECT id, destination_wallet, amount_stablecoin
         FROM onramp_orders
         WHERE completed_at IS NOT NULL
           AND destination_wallet IS NOT NULL
           AND amount_stablecoin IS NOT NULL
           AND forward_tx_hash IS NULL
           AND forwarded_at IS NULL
           AND created_at > now() - interval '7 days'
         ORDER BY completed_at ASC
         LIMIT 20",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(error = %error, "reconcile: loading onramp forwards failed");
            return;
        }
    };
    for (id, destination, amount_str) in rows {
        forward_one_onramp(pool, stellar, id, &destination, &amount_str).await;
    }
}

/// Forward a single completed onramp order. Claims it atomically (so no second
/// pass or instance double-sends), then moves the USDC on-chain and records the
/// hash. Failures that never reached the network release the claim for retry;
/// anything that may have broadcast is left for manual review, never resent.
async fn forward_one_onramp(
    pool: &sqlx::PgPool,
    stellar: &crate::stellar::Mainnet,
    id: Uuid,
    destination: &str,
    amount_str: &str,
) {
    let Some(amount) = crate::stellar::usdc_base_units(amount_str) else {
        tracing::error!(%id, amount = %amount_str, "onramp forward: unparseable amount — skipped");
        return;
    };

    // Claim: set forwarded_at so neither a later pass nor another instance can
    // attempt the same transfer. Exactly one claimant gets rows_affected == 1.
    match sqlx::query(
        "UPDATE onramp_orders SET forwarded_at = now()
         WHERE id = $1 AND completed_at IS NOT NULL
           AND forward_tx_hash IS NULL AND forwarded_at IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await
    {
        Ok(result) if result.rows_affected() == 1 => {}
        Ok(_) => return, // Already claimed, forwarded, or no longer eligible.
        Err(error) => {
            tracing::warn!(error = %error, %id, "onramp forward: claim failed");
            return;
        }
    }

    match stellar.treasury_transfer(destination, amount).await {
        Ok(hash) => {
            let _ = sqlx::query("UPDATE onramp_orders SET forward_tx_hash = $2 WHERE id = $1")
                .bind(id)
                .bind(&hash)
                .execute(pool)
                .await;
            tracing::info!(%id, tx = %hash, %destination, "onramp forward delivered");
        }
        Err(error) if error.is_pre_submission() => {
            // Nothing was broadcast — release the claim so a later pass retries
            // (e.g. treasury not yet funded by Linq, or a transient signer gap).
            let _ = sqlx::query(
                "UPDATE onramp_orders SET forwarded_at = NULL
                 WHERE id = $1 AND forward_tx_hash IS NULL",
            )
            .bind(id)
            .execute(pool)
            .await;
            tracing::warn!(%id, error = ?error, "onramp forward failed pre-submission — will retry");
        }
        Err(error) => {
            // May already have broadcast; a blind retry risks a double-send.
            // Leave it claimed (forwarded_at set, no hash) for manual review.
            tracing::error!(
                %id, error = ?error, %destination, amount = %amount_str,
                "onramp forward uncertain (possibly submitted) — left for manual review, NOT retried"
            );
        }
    }
}

// ===========================================================================
// Reference-data endpoints, optimized the way OPay serves its config/rates:
// cache in memory, refresh in the background, answer requests from RAM. The
// hot path is pure in-process work (a lock read + arithmetic, or a refcounted
// byte clone) — microseconds. A cold miss still has to cross the network to
// Linq, which is millisecond-bound by physics, not by this code.
// ===========================================================================

// --- NGN rate cache + quote ------------------------------------------------

const RATE_REFRESH: Duration = Duration::from_secs(20);

#[derive(Clone)]
struct CachedRate {
    rate: f64,
    currency: String,
    coin: String,
    fetched_at: Instant,
}

fn rate_cache() -> &'static RwLock<Option<CachedRate>> {
    static CACHE: OnceLock<RwLock<Option<CachedRate>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(None))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinqRateResponse {
    #[serde(default)]
    rate: f64,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    coin: Option<String>,
}

async fn fetch_rate(linq: &linq::Linq) -> Option<CachedRate> {
    match linq.get::<LinqRateResponse>("/b2b/rate").await {
        Ok(r) if r.rate > 0.0 && r.rate.is_finite() => Some(CachedRate {
            rate: r.rate,
            currency: r.currency.unwrap_or_else(|| "NGN".to_owned()),
            coin: r.coin.unwrap_or_else(|| "USD".to_owned()),
            fetched_at: Instant::now(),
        }),
        _ => None,
    }
}

/// Keeps the NGN rate warm so `quote` never pays a network round trip.
pub(super) fn spawn_rate_refresher() {
    let Some(linq) = linq::client() else {
        return;
    };
    tokio::spawn(async move {
        loop {
            if let Some(rate) = fetch_rate(linq).await {
                *rate_cache().write().unwrap() = Some(rate);
            }
            tokio::time::sleep(RATE_REFRESH).await;
        }
    });
}

#[derive(Deserialize)]
pub(super) struct QuoteParams {
    amount_ngn: Option<f64>,
    amount_stablecoin: Option<f64>,
}

#[derive(Serialize)]
pub(super) struct Quote {
    rate: f64,
    currency: String,
    coin: String,
    amount_ngn: f64,
    amount_stablecoin: f64,
    /// How stale the rate is. The client can decide if it's fresh enough.
    rate_age_ms: u128,
}

/// GET /offramp/quote — convert between NGN and stablecoin at the current
/// rate. Unauthenticated (the rate is public) and served from the in-memory
/// cache: a lock read plus one multiply/divide. Only a cold cache (first call
/// before the refresher has run) pays a network fetch.
pub(super) async fn quote(Query(params): Query<QuoteParams>) -> Result<Json<Quote>, AuthError> {
    let cached = rate_cache().read().unwrap().clone();
    let cached = match cached {
        Some(cached) => cached,
        None => {
            let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
            let rate = fetch_rate(linq)
                .await
                .ok_or(AuthError::LinqProviderUnavailable)?;
            *rate_cache().write().unwrap() = Some(rate.clone());
            rate
        }
    };

    let (amount_ngn, amount_stablecoin) = match (params.amount_ngn, params.amount_stablecoin) {
        (Some(_), Some(_)) => return Err(AuthError::OfframpInvalidInput("amount_ambiguous")),
        (None, None) => return Err(AuthError::OfframpInvalidInput("amount_required")),
        (Some(ngn), None) if ngn > 0.0 && ngn.is_finite() => (ngn, ngn / cached.rate),
        (None, Some(stable)) if stable > 0.0 && stable.is_finite() => (stable * cached.rate, stable),
        _ => return Err(AuthError::OfframpInvalidInput("amount_must_be_positive")),
    };

    Ok(Json(Quote {
        rate: cached.rate,
        currency: cached.currency,
        coin: cached.coin,
        amount_ngn,
        amount_stablecoin,
        rate_age_ms: cached.fetched_at.elapsed().as_millis(),
    }))
}

// --- Bank account name verification ---------------------------------------

/// A verified account name doesn't change, so results are cached forever (the
/// map is bounded). A repeat lookup is a lock read; only a first lookup for a
/// given (bankCode, accountNumber) crosses to Linq and the bank rails.
fn verify_cache() -> &'static RwLock<HashMap<(String, String), BankAccount>> {
    static CACHE: OnceLock<RwLock<HashMap<(String, String), BankAccount>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(super) struct BankAccount {
    account_name: String,
    #[serde(default)]
    bank_name: Option<String>,
    account_number: String,
    bank_code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyBankLinqRequest<'a> {
    bank_code: &'a str,
    account_number: &'a str,
}

#[derive(Deserialize)]
pub(super) struct VerifyBankRequest {
    bank_code: String,
    account_number: String,
}

/// POST /offramp/verify-bank — confirm the account-holder name before an order
/// (OPay's payee-name check). Authenticated, because it returns someone's name:
/// so it carries a session lookup, and a cold result a Linq call. A cache hit
/// is microseconds of compute; the cold floor is the network, by nature.
pub(super) async fn verify_bank(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<VerifyBankRequest>,
) -> Result<Json<BankAccount>, AuthError> {
    state.check_origin(&headers)?;
    state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;

    let bank_code = req.bank_code.trim();
    let account_number = req.account_number.trim();
    if bank_code.is_empty() {
        return Err(AuthError::OfframpInvalidInput("bank_code_required"));
    }
    if account_number.len() != 10 || !account_number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::OfframpInvalidInput("account_number_must_be_10_digits"));
    }

    Ok(Json(resolve_bank_account(bank_code, account_number).await?))
}

/// The trust anchor for every payout: resolve the authoritative account name
/// from the bank via Linq, cached forever per (bankCode, accountNumber) since a
/// verified name never changes. Both `verify_bank` and order creation route
/// their destination through here, so a stored/order name is never client text.
async fn resolve_bank_account(
    bank_code: &str,
    account_number: &str,
) -> Result<BankAccount, AuthError> {
    let key = (bank_code.to_owned(), account_number.to_owned());
    if let Some(hit) = verify_cache().read().unwrap().get(&key).cloned() {
        return Ok(hit);
    }

    let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
    let mut resolved: BankAccount = linq
        .post(
            "/b2b/verifybank",
            &VerifyBankLinqRequest {
                bank_code,
                account_number,
            },
        )
        .await?;

    // Linq confirms the holder's name but not always the bank's, and then
    // refuses an order without one. The bank list has it.
    if resolved.bank_name.as_deref().unwrap_or("").trim().is_empty() {
        resolved.bank_name = bank_name_for(bank_code).await;
        if resolved.bank_name.is_none() {
            return Ok(resolved); // don't cache the gap
        }
    }

    // Cache the result (bounded so a flood of distinct lookups can't grow it
    // without limit).
    {
        let mut cache = verify_cache().write().unwrap();
        if cache.len() < 50_000 {
            cache.insert(key, resolved.clone());
        }
    }
    Ok(resolved)
}

// --- Nigerian bank list ----------------------------------------------------

const BANKS_REFRESH: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_BANKS_URL: &str = "https://switch.uselinq.xyz/nigerian-banks.json";

fn banks_cache() -> &'static RwLock<Option<Bytes>> {
    static CACHE: OnceLock<RwLock<Option<Bytes>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(None))
}

fn banks_url() -> String {
    std::env::var("LINQ_BANKS_URL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_BANKS_URL.to_owned())
}

async fn fetch_banks() -> Option<Bytes> {
    let response = reqwest::Client::new().get(banks_url()).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.bytes().await.ok()
}

/// Loads the bank list once and refreshes it daily. The list is tiny and
/// changes rarely, so this keeps `banks` answering from RAM.
pub(super) fn spawn_banks_loader() {
    tokio::spawn(async move {
        loop {
            match fetch_banks().await {
                Some(bytes) => {
                    *banks_cache().write().unwrap() = Some(bytes);
                    tokio::time::sleep(BANKS_REFRESH).await;
                }
                // Retry sooner if the first load failed.
                None => tokio::time::sleep(Duration::from_secs(60)).await,
            }
        }
    });
}

/// GET /offramp/banks — the Nigerian bank list (code + name) for populating a
/// bank picker. Unauthenticated, served as the cached JSON bytes verbatim: a
/// refcounted clone and a write to the socket. True microseconds on the server.
pub(super) async fn banks() -> Result<Response, AuthError> {
    let bytes = bank_list().await.ok_or(AuthError::LinqProviderUnavailable)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

async fn bank_list() -> Option<Bytes> {
    if let Some(bytes) = banks_cache().read().unwrap().clone() {
        return Some(bytes);
    }
    // Cold: load once inline.
    let bytes = fetch_banks().await?;
    *banks_cache().write().unwrap() = Some(bytes.clone());
    Some(bytes)
}

/// A bank's name from the list the user picked it from.
async fn bank_name_for(bank_code: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Bank {
        name: String,
        #[serde(alias = "code")]
        bank_code: String,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        Wrapped { data: Vec<Bank> },
        Bare(Vec<Bank>),
    }
    let list = serde_json::from_slice(&bank_list().await?)
        .inspect_err(|error| tracing::warn!(%error, "bank list could not be read"))
        .ok()?;
    let (List::Wrapped { data: banks } | List::Bare(banks)) = list;
    banks
        .into_iter()
        .find(|bank| bank.bank_code == bank_code && !bank.name.trim().is_empty())
        .map(|bank| bank.name)
}

// --- Saved beneficiaries (OPay's "known" cash-out destinations) ------------

#[derive(Deserialize)]
pub(super) struct SaveBeneficiaryRequest {
    bank_code: String,
    account_number: String,
    label: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct BeneficiaryView {
    id: Uuid,
    bank_code: String,
    account_number: String,
    account_name: String,
    bank_name: String,
    label: Option<String>,
    created_at_unix: i64,
    last_used_at_unix: Option<i64>,
}

/// Insert or refresh a saved beneficiary, returning its id. The verified name
/// always wins; `touch_last_used` marks it just-used (recency).
async fn upsert_beneficiary(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    account: &BankAccount,
    label: Option<&str>,
    touch_last_used: bool,
) -> Result<Uuid, AuthError> {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO beneficiaries
             (id, user_id, bank_code, account_number, account_name, bank_name, label, last_used_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8 THEN now() ELSE NULL END)
         ON CONFLICT (user_id, bank_code, account_number) DO UPDATE SET
             account_name = EXCLUDED.account_name,
             bank_name    = EXCLUDED.bank_name,
             label        = COALESCE(EXCLUDED.label, beneficiaries.label),
             last_used_at = CASE WHEN $8 THEN now() ELSE beneficiaries.last_used_at END
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&account.bank_code)
    .bind(&account.account_number)
    .bind(&account.account_name)
    .bind(account.bank_name.as_deref().unwrap_or(""))
    .bind(label)
    .bind(touch_last_used)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

async fn load_beneficiary_view(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    id: Uuid,
) -> Result<Option<BeneficiaryView>, AuthError> {
    let row: Option<BeneficiaryView> = sqlx::query_as(
        "SELECT id, bank_code, account_number, account_name, bank_name, label,
                EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
                EXTRACT(EPOCH FROM last_used_at)::bigint AS last_used_at_unix
         FROM beneficiaries WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// POST /offramp/beneficiaries — verify then save a payout destination.
pub(super) async fn create_beneficiary(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<SaveBeneficiaryRequest>,
) -> Result<Json<BeneficiaryView>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;

    let bank_code = req.bank_code.trim();
    let account_number = req.account_number.trim();
    if bank_code.is_empty() {
        return Err(AuthError::OfframpInvalidInput("bank_code_required"));
    }
    if account_number.len() != 10 || !account_number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::OfframpInvalidInput("account_number_must_be_10_digits"));
    }

    let account = resolve_bank_account(bank_code, account_number).await?;
    let label = req
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty());
    let id = upsert_beneficiary(&state.pool, user.user_id, &account, label, false).await?;
    load_beneficiary_view(&state.pool, user.user_id, id)
        .await?
        .map(Json)
        .ok_or(AuthError::BeneficiaryNotFound)
}

/// GET /offramp/beneficiaries — saved destinations, recent-first.
pub(super) async fn list_beneficiaries(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<BeneficiaryView>>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let mut rows: Vec<BeneficiaryView> = sqlx::query_as(
        "SELECT id, bank_code, account_number, account_name, bank_name, label,
                EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
                EXTRACT(EPOCH FROM last_used_at)::bigint AS last_used_at_unix
         FROM beneficiaries WHERE user_id = $1
         ORDER BY last_used_at DESC NULLS LAST, created_at DESC",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    for row in rows.iter_mut().filter(|row| row.bank_name.trim().is_empty()) {
        if let Some(name) = bank_name_for(&row.bank_code).await {
            row.bank_name = name;
        }
    }
    Ok(Json(rows))
}

/// DELETE /offramp/beneficiaries/{id} — forget a saved destination.
pub(super) async fn delete_beneficiary(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let affected = sqlx::query("DELETE FROM beneficiaries WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user.user_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AuthError::BeneficiaryNotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

// --- Receipt (OPay's shareable transaction receipt) ------------------------

#[derive(Serialize, Clone)]
pub(super) struct ReceiptPayee {
    account_name: String,
    bank_name: String,
    account_number: String,
    bank_code: String,
}

#[derive(Serialize, Clone)]
pub(super) struct ReceiptPayer {
    name: Option<String>,
}

#[derive(Serialize, Clone)]
pub(super) struct Receipt {
    /// The reference a user quotes to prove payment (Linq's order id).
    reference: String,
    state: OrderState,
    status: String,
    chain: String,
    coin: String,
    coin_type: Option<String>,
    amount_ngn: Option<String>,
    amount_stablecoin: Option<String>,
    rate: Option<String>,
    currency: String,
    tx_hash: Option<String>,
    deposit_tx_hash: Option<String>,
    payer: ReceiptPayer,
    payee: ReceiptPayee,
    created_at_unix: i64,
    completed_at_unix: Option<i64>,
}

impl Receipt {
    fn from_order(view: OrderView, payer_name: Option<String>) -> Self {
        Self {
            reference: view.linq_order_id,
            state: view.state,
            status: view.status,
            chain: view.chain,
            coin: view.coin,
            coin_type: view.coin_type,
            amount_ngn: view.amount_ngn,
            amount_stablecoin: view.amount_stablecoin,
            rate: view.rate,
            currency: view.currency,
            tx_hash: view.tx_hash,
            deposit_tx_hash: view.deposit_tx_hash,
            payer: ReceiptPayer { name: payer_name },
            payee: ReceiptPayee {
                account_name: view.account_name,
                bank_name: view.bank_name,
                account_number: view.bank_account,
                bank_code: view.bank_code,
            },
            created_at_unix: view.created_at_unix,
            completed_at_unix: view.completed_at_unix,
        }
    }
}

/// A finished receipt never changes, so it is cached per (user, order): a
/// repeat read is a lock read plus a clone, with no Postgres round trip. The
/// key is user-scoped, so one user's cached receipt can't be served to another.
fn receipt_cache() -> &'static RwLock<HashMap<(Uuid, Uuid), Arc<Receipt>>> {
    static CACHE: OnceLock<RwLock<HashMap<(Uuid, Uuid), Arc<Receipt>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// GET /offramp/orders/{id}/receipt — the shareable receipt for one order.
pub(super) async fn receipt(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<Receipt>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;

    let key = (user.user_id, id);
    if let Some(cached) = receipt_cache().read().unwrap().get(&key).cloned() {
        return Ok(Json((*cached).clone()));
    }

    let view = load_order(&state.pool, user.user_id, id)
        .await?
        .ok_or(AuthError::OfframpOrderNotFound)?;

    // Only cache a genuinely-final receipt. `expired` can be time-derived while
    // the stored status is still "initiated" (a late deposit could yet complete
    // it), and a "completed" event can land before its txHash — so a completed
    // receipt is only frozen once the hash is in.
    let cacheable = match OrderState::derive(&view.status, false) {
        OrderState::Completed => view.tx_hash.is_some(),
        OrderState::Refunded | OrderState::Expired => true,
        _ => false,
    };
    let receipt = Receipt::from_order(view, user.first_name.or(user.username));

    if cacheable {
        let mut cache = receipt_cache().write().unwrap();
        if cache.len() < 50_000 {
            cache.insert(key, Arc::new(receipt.clone()));
        }
    }
    Ok(Json(receipt))
}

// ===========================================================================
// On-chain deposit send: the passkey-controlled smart wallet pays Linq.
//
// The order gives a Stellar deposit address and the user pays it from their
// smart wallet. `prepare_payment` creates the order and the exact transfer to
// sign; one passkey approval (`submit_send`) then moves the money. `tx_hash`
// stays Linq's settlement hash; `deposit_tx_hash` is this transfer's.
// ===========================================================================

/// Unpaid orders a user may open in a deposit window. They cost nothing, but
/// each one is a real order at Linq.
const MAX_UNPAID_ORDERS: i64 = 20;

#[derive(Serialize)]
pub(super) struct PreparedPayment {
    order: OrderView,
    /// Options for `navigator.credentials.get`. The challenge is the transfer.
    #[serde(rename = "publicKey")]
    public_key: serde_json::Value,
}

#[derive(Deserialize)]
pub(super) struct SubmitSendRequest {
    credential: PublicKeyCredential,
}

/// Every passkey on the account. Since a wallet can now hold more than one
/// on-chain signer (see /wallet/signers), any enrolled device can approve a
/// payment — not just the original key. Enforce-mode simulation rejects a
/// passkey that is not actually a signer, so offering all of them is safe.
pub(super) async fn user_passkeys(pool: &sqlx::PgPool, user_id: Uuid) -> Result<Vec<Passkey>, AuthError> {
    let passkeys: Vec<Passkey> = sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT credential FROM passkeys WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|DbJson(passkey)| passkey)
    .collect();
    if passkeys.is_empty() {
        return Err(AuthError::PaymentAuthRequired);
    }
    Ok(passkeys)
}

/// The specific account passkey the browser signed with, found by the
/// assertion's credential id. Used so the server attaches the signer that
/// actually signed, whichever enrolled device it was.
pub(super) async fn user_passkey_by_cred(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    credential_id: &[u8],
) -> Result<Passkey, AuthError> {
    sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT credential FROM passkeys WHERE user_id = $1 AND credential_id = $2",
    )
    .bind(user_id)
    .bind(credential_id)
    .fetch_optional(pool)
    .await?
    .map(|DbJson(passkey)| passkey)
    .ok_or(AuthError::CredentialRejected)
}

async fn wallet_contract(pool: &sqlx::PgPool, user_id: Uuid) -> Result<String, AuthError> {
    sqlx::query_scalar::<_, String>(
        "SELECT contract_address FROM stellar_wallets WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AuthError::WalletNotLinked)
}

/// Shared check: the order is a live, non-manual Stellar order we haven't yet
/// sent. Returns the wallet contract and the amount in base units.
async fn check_sendable(
    state: &AuthState,
    user_id: Uuid,
    order: &OrderView,
) -> Result<(String, i128), AuthError> {
    if !order.chain.eq_ignore_ascii_case("stellar") {
        return Err(AuthError::OfframpSendUnsupportedChain);
    }
    if order.manual_deposit || order.state.is_terminal() {
        return Err(AuthError::OfframpNotSendable);
    }
    let wallet = wallet_contract(&state.pool, user_id).await?;
    let amount = order
        .amount_stablecoin
        .as_deref()
        .and_then(crate::stellar::usdc_base_units)
        .ok_or(AuthError::OfframpInvalidInput("amount_stablecoin"))?;
    Ok((wallet, amount))
}

/// POST /offramp/orders/prepare — create the order and the exact transfer for
/// the user to approve. Runs while they read the review, so Pay opens the
/// passkey at once. No money moves here.
pub(super) async fn prepare_payment(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<CreateOrderRequest>,
) -> Result<Json<PreparedPayment>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let mainnet = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Transfer(TransferError::SigningUnavailable))?;
    let passkeys = user_passkeys(&state.pool, user.user_id).await?;

    let mut intent = build_intent(&state, user.user_id, &req).await?;
    // The smart wallet can only pay in USDC on Stellar.
    intent.chain = Some("stellar".to_owned());
    intent.coin = Some("usdc".to_owned());
    intent.manual_deposit = false;
    // Linq can't pay a contract wallet, so a refund comes back to our treasury.
    intent.refund_address = mainnet.source_account.clone();

    let unpaid: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM offramp_orders
         WHERE user_id = $1 AND deposit_claimed_at IS NULL AND deposit_tx_hash IS NULL
           AND created_at > now() - interval '10 minutes'",
    )
    .bind(user.user_id)
    .fetch_one(&state.pool)
    .await?;
    if unpaid >= MAX_UNPAID_ORDERS {
        return Err(AuthError::LinqRateLimited);
    }

    let order = place_order(&state, user.user_id, &intent).await?;
    let (wallet, amount) = check_sendable(&state, user.user_id, &order).await?;
    // Never ask the user to sign for more than they typed.
    if let Some(asked) = intent.amount_stablecoin {
        if amount > (asked * 1e7).ceil() as i128 {
            tracing::error!(order = %order.id, "Linq asked for more than the requested amount");
            return Err(AuthError::LinqProviderUnavailable);
        }
    }
    let (auth_xdr, challenge) = mainnet
        .prepare_transfer(&TransferRequest {
            wallet_contract: &wallet,
            destination: &order.wallet_address,
            amount,
            rule: crate::stellar::OWNER_RULE,
        })
        .await
        .map_err(AuthError::Transfer)?;
    let stored = sqlx::query(
        "UPDATE offramp_orders SET deposit_auth_xdr = $3, updated_at = now()
         WHERE id = $1 AND user_id = $2 AND deposit_claimed_at IS NULL AND deposit_tx_hash IS NULL",
    )
    .bind(order.id)
    .bind(user.user_id)
    .bind(&auth_xdr)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if stored == 0 {
        return Err(AuthError::OfframpSendInProgress);
    }

    Ok(Json(PreparedPayment {
        order,
        public_key: passkey_request(&state, &passkeys, &challenge),
    }))
}

/// Options for `navigator.credentials.get` that approve `challenge`.
pub(super) fn passkey_request(
    state: &AuthState,
    passkeys: &[Passkey],
    challenge: &[u8; 32],
) -> serde_json::Value {
    let rp_id = Url::parse(&state.allowed_origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned));
    serde_json::json!({
        "challenge": BASE64_URL_SAFE_NO_PAD.encode(challenge),
        "rpId": rp_id,
        "timeout": REGISTRATION_TTL_SECONDS * 1000,
        "userVerification": "required",
        "allowCredentials": passkeys.iter()
            .map(|p| serde_json::json!({ "type": "public-key", "id": BASE64_URL_SAFE_NO_PAD.encode(p.cred_id()) }))
            .collect::<Vec<_>>(),
    })
}

/// Refuse an assertion that isn't for this transfer, by this wallet's passkey,
/// from our own site. The contract checks the signature itself.
pub(super) fn check_assertion(
    credential: &PublicKeyCredential,
    passkey: &Passkey,
    challenge: &[u8; 32],
    origin: &str,
) -> Result<(), AuthError> {
    #[derive(Deserialize)]
    struct ClientData {
        challenge: String,
        origin: String,
    }
    let client: ClientData = serde_json::from_slice(credential.response.client_data_json.as_ref())
        .map_err(|_| AuthError::CredentialRejected)?;
    let raw_id: &[u8] = credential.raw_id.as_ref();
    if raw_id != passkey.cred_id().as_slice() || client.origin != origin {
        return Err(AuthError::CredentialRejected);
    }
    if client.challenge != BASE64_URL_SAFE_NO_PAD.encode(challenge) {
        return Err(AuthError::PaymentAuthInvalid);
    }
    Ok(())
}

/// POST /offramp/orders/{id}/send — the user's one approval: check it, pay the
/// fee, and broadcast. Answers when the transfer is confirmed. If the network
/// goes quiet after broadcasting, the order stays `sending` and the reconciler
/// settles it; it is never sent a second time.
pub(super) async fn submit_send(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
    Json(req): Json<SubmitSendRequest>,
) -> Result<Json<OrderView>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let user_id = user.user_id;
    if state.stellar.is_none() {
        return Err(AuthError::Transfer(TransferError::SigningUnavailable));
    }

    let order = load_order(&state.pool, user_id, id)
        .await?
        .ok_or(AuthError::OfframpOrderNotFound)?;
    if order.deposit_state != DepositState::Unsent {
        return Ok(Json(order)); // already sent, or on its way
    }
    // Linq calls an unpaid order "processing", so its status never says the
    // deposit window has closed. Don't pay into an order it may have dropped.
    if order
        .expires_at_unix
        .is_some_and(|at| at <= time::OffsetDateTime::now_utc().unix_timestamp())
    {
        return Err(AuthError::OfframpNotSendable);
    }
    let (wallet, amount) = check_sendable(&state, user_id, &order).await?;
    let auth_xdr: String = sqlx::query_scalar::<_, Option<String>>(
        "SELECT deposit_auth_xdr FROM offramp_orders WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user_id)
    .fetch_one(&state.pool)
    .await?
    .ok_or(AuthError::PaymentAuthInvalid)?;
    // Whichever enrolled device signed: attach that signer, not a fixed one.
    let passkey =
        user_passkey_by_cred(&state.pool, user_id, req.credential.raw_id.as_ref()).await?;
    let challenge = crate::stellar::transfer_challenge(&auth_xdr).map_err(AuthError::Transfer)?;
    check_assertion(&req.credential, &passkey, &challenge, &state.allowed_origin)?;

    // Claim it, so two taps can't both broadcast.
    let claimed = sqlx::query(
        "UPDATE offramp_orders SET deposit_claimed_at = now(), updated_at = now()
         WHERE id = $1 AND user_id = $2 AND deposit_auth_xdr = $3
           AND deposit_tx_hash IS NULL AND deposit_claimed_at IS NULL",
    )
    .bind(id)
    .bind(user_id)
    .bind(&auth_xdr)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if claimed == 1 {
        // On its own task: closing the app must not cut a payment in half.
        let task = {
            let state = state.clone();
            let destination = order.wallet_address.clone();
            tokio::spawn(async move {
                let request = TransferRequest {
                    wallet_contract: &wallet,
                    destination: &destination,
                    amount,
                    rule: crate::stellar::OWNER_RULE,
                };
                send_claimed(&state, id, &request, &auth_xdr, &passkey, &req.credential).await
            })
        };
        // A panic leaves the claim in place for the reconciler.
        task.await.unwrap_or(Ok(()))?;
    }

    load_order(&state.pool, user_id, id)
        .await?
        .map(Json)
        .ok_or(AuthError::OfframpOrderNotFound)
}

/// Send a claimed order's transfer. `Err` means the money definitely did not
/// move and the claim was released; `Ok` means sent, or unknown and still held.
async fn send_claimed(
    state: &AuthState,
    id: Uuid,
    request: &TransferRequest<'_>,
    auth_xdr: &str,
    passkey: &Passkey,
    credential: &PublicKeyCredential,
) -> Result<(), AuthError> {
    let record_hash = "UPDATE offramp_orders SET deposit_submitted_hash = $2 WHERE id = $1";
    match broadcast_approved(state, id, record_hash, request, auth_xdr, passkey, credential).await {
        Ok(hash) => {
            sqlx::query(
                "UPDATE offramp_orders SET deposit_tx_hash = $2, updated_at = now() WHERE id = $1",
            )
            .bind(id)
            .bind(&hash)
            .execute(&state.pool)
            .await?;
            Ok(())
        }
        Err(SendFailure::Unknown) => {
            tracing::warn!(order = %id, "transfer result unknown; left to the reconciler");
            Ok(())
        }
        Err(SendFailure::NotSent(error)) => {
            release_deposit(&state.pool, id).await?;
            Err(error)
        }
    }
}

pub(super) enum SendFailure {
    /// The funds did not move.
    NotSent(AuthError),
    /// It was broadcast, but we don't know how it ended.
    Unknown,
}

/// Attach the approval, pay the fee and broadcast. `record_hash` stores the
/// transaction hash (`$2`) on row `$1`.
pub(super) async fn broadcast_approved(
    state: &AuthState,
    id: Uuid,
    record_hash: &'static str,
    request: &TransferRequest<'_>,
    auth_xdr: &str,
    passkey: &Passkey,
    credential: &PublicKeyCredential,
) -> Result<String, SendFailure> {
    let not_sent = |error| SendFailure::NotSent(AuthError::Transfer(error));
    let mainnet = state
        .stellar
        .as_ref()
        .ok_or(not_sent(TransferError::SigningUnavailable))?;
    let entry = mainnet
        .authorize_transfer(
            auth_xdr,
            passkey,
            &Assertion {
                authenticator_data: credential.response.authenticator_data.as_ref(),
                client_data_json: credential.response.client_data_json.as_ref(),
                signature_der: credential.response.signature.as_ref(),
            },
            request.rule,
        )
        .map_err(not_sent)?;

    let mut last = TransferError::Rejected;
    for _ in 0..crate::stellar::SUBMIT_ATTEMPTS {
        let _turn = mainnet.turn().await.map_err(not_sent)?;
        let (transaction, hash) = mainnet
            .sponsor_transfer(request, entry.clone())
            .await
            .map_err(not_sent)?;
        // Written before broadcasting, so the result can always be looked up.
        sqlx::query(record_hash)
            .bind(id)
            .bind(&hash)
            .execute(&state.pool)
            .await
            .map_err(|error| SendFailure::NotSent(error.into()))?;
        match mainnet.broadcast(&transaction).await {
            Ok(()) => return Ok(hash),
            // Refused outright. The authorization's nonce is single-use, so
            // trying again can't pay twice.
            Err(error @ TransferError::Rejected) => last = error,
            Err(_) => return Err(SendFailure::Unknown),
        }
    }
    Err(not_sent(last))
}

/// The transfer didn't happen: let the order be paid again.
async fn release_deposit(pool: &sqlx::PgPool, id: Uuid) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE offramp_orders
         SET deposit_claimed_at = NULL, deposit_submitted_hash = NULL, updated_at = now()
         WHERE id = $1 AND deposit_tx_hash IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Settle transfers whose result was lost (network drop, restart mid-send) by
/// asking the network what happened to the hash we stored.
async fn resolve_deposits(pool: &sqlx::PgPool, stellar: &crate::stellar::Mainnet) {
    // `stale`: past the transaction's own 5-minute validity, so a transfer the
    // network has never seen can no longer land.
    let rows = sqlx::query_as::<_, (Uuid, Option<String>, bool)>(
        "SELECT id, deposit_submitted_hash, deposit_claimed_at < now() - interval '10 minutes'
         FROM offramp_orders
         WHERE deposit_claimed_at < now() - interval '90 seconds' AND deposit_tx_hash IS NULL
         ORDER BY deposit_claimed_at LIMIT 50",
    )
    .fetch_all(pool)
    .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(%error, "reconcile: loading unresolved deposits failed");
            return;
        }
    };
    for (id, hash, stale) in rows {
        let outcome = match &hash {
            Some(hash) => match stellar.transfer_outcome(hash).await {
                Ok(outcome) => outcome,
                Err(_) => continue, // can't tell yet — ask again next pass
            },
            None => None,
        };
        match outcome {
            Some(true) => {
                let _ = sqlx::query(
                    "UPDATE offramp_orders SET deposit_tx_hash = $2, updated_at = now()
                     WHERE id = $1 AND deposit_tx_hash IS NULL",
                )
                .bind(id)
                .bind(&hash)
                .execute(pool)
                .await;
            }
            Some(false) => {
                let _ = release_deposit(pool, id).await;
            }
            None if stale => {
                let _ = release_deposit(pool, id).await;
            }
            None => {}
        }
    }
}

// ===========================================================================
// NGN -> crypto onramp (OPay's "Add Money" / cash-in), via Linq /b2b/onramp.
//
// Unlike the offramp, this moves none of the user's funds: it returns a bank
// account for the user to pay into, and Linq delivers crypto to their wallet.
// So there is NO passkey step-up (OPay's deposit has no PIN either) — only the
// KYC gate. The onramp API also has no idempotency key of its own, so we
// reserve the row first and only the reservation owner calls Linq.
// ===========================================================================

// Linq's onramp fee, modelled from observed live orders. Linq's onramp is
// stablecoin-denominated: you request `amountStableCoin` and it bills
// `amountNgn ≈ (stablecoin*(1+PCT) + FIXED_USDC) * rate`. (`amountNGN` is
// offramp-only — the onramp silently ignores it and errors "amount must be
// greater than 0".) The fee is dominated by the fixed USDC component, so it is
// brutal on tiny deposits (~8% of ₦1,000) and ~1% on large ones. We use this to
// back-solve the stablecoin to request from a target naira figure, so the user
// pays ~exactly what they type. These are estimates: every order stores Linq's
// ACTUAL amountNgn, so a fee drift only shifts the paid figure by a naira or two
// until these constants are retuned.
const ONRAMP_FEE_FIXED_USDC: f64 = 0.054;
const ONRAMP_FEE_PCT: f64 = 0.01;
/// Linq FLOORS the naira bill to a whole number, so aiming at the exact target
/// lands a hair under (e.g. ₦999.9998) and floors to target-1. Aim this much
/// high so the bill lands in ~[target+0.48, target+0.52] and floors to target.
const ONRAMP_TARGET_BUFFER_NGN: f64 = 0.5;

/// The USDC amount to request so Linq's naira bill lands on ~`target_ngn`.
/// Inverts `amountNgn = (stablecoin*(1+PCT) + FIXED_USDC) * rate`, rounded to
/// 6dp. Returns 0 (the caller rejects it) when the target is below the fixed
/// fee, which would otherwise ask Linq for a non-positive amount.
fn stablecoin_for_target_ngn(target_ngn: f64, rate: f64) -> f64 {
    // Aim half a naira high so Linq's floor lands on exactly `target_ngn`.
    let target_ngn = target_ngn + ONRAMP_TARGET_BUFFER_NGN;
    let stablecoin = (target_ngn / rate - ONRAMP_FEE_FIXED_USDC) / (1.0 + ONRAMP_FEE_PCT);
    if !(stablecoin > 0.0 && stablecoin.is_finite()) {
        return 0.0;
    }
    (stablecoin * 1_000_000.0).round() / 1_000_000.0
}

/// The naira Linq will bill for a given `stablecoin` request (fee included).
/// The forward of `stablecoin_for_target_ngn`, used to quote stablecoin-first.
fn ngn_billed_for_stablecoin(stablecoin: f64, rate: f64) -> f64 {
    (stablecoin * (1.0 + ONRAMP_FEE_PCT) + ONRAMP_FEE_FIXED_USDC) * rate
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinqOnrampRequest<'a> {
    customer_ref: &'a str,
    amount_stable_coin: f64,
    currency: &'a str,
    wallet_address: &'a str,
    rate: f64,
    coin: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinqOnrampResponse {
    #[serde(default)]
    order_id: Option<String>,
    #[serde(default)]
    account_number: Option<String>,
    #[serde(default)]
    bank_name: Option<String>,
    #[serde(default)]
    account_name: Option<String>,
    // Linq spells this "amountNgn" (lowercase) on the onramp, unlike the offramp.
    #[serde(default)]
    amount_ngn: Option<serde_json::Number>,
    #[serde(default)]
    amount_stable_coin: Option<serde_json::Number>,
    #[serde(default)]
    fee: Option<serde_json::Number>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinqOnrampStatusResponse {
    #[serde(default)]
    status: Option<String>,
}

#[derive(sqlx::FromRow)]
struct OnrampRow {
    id: Uuid,
    linq_order_id: Option<String>,
    idempotency_key: String,
    status: String,
    chain: String,
    coin: String,
    wallet_address: String,
    amount_stablecoin: Option<String>,
    amount_ngn: Option<String>,
    fee: Option<String>,
    rate: Option<String>,
    currency: String,
    account_number: Option<String>,
    bank_name: Option<String>,
    account_name: Option<String>,
    tx_hash: Option<String>,
    created_at_unix: i64,
    expires_at_unix: Option<i64>,
    completed_at_unix: Option<i64>,
    expired: bool,
}

#[derive(Serialize)]
pub(super) struct OnrampView {
    id: Uuid,
    linq_order_id: Option<String>,
    /// The key that dedupes this order — the client reuses it to retry safely.
    idempotency_key: String,
    state: OrderState,
    status: String,
    chain: String,
    coin: String,
    wallet_address: String,
    amount_stablecoin: Option<String>,
    amount_ngn: Option<String>,
    fee: Option<String>,
    rate: Option<String>,
    currency: String,
    /// Where the user pays the NGN (Linq's collection account).
    account_number: Option<String>,
    bank_name: Option<String>,
    account_name: Option<String>,
    tx_hash: Option<String>,
    created_at_unix: i64,
    expires_at_unix: Option<i64>,
    completed_at_unix: Option<i64>,
}

impl From<OnrampRow> for OnrampView {
    fn from(row: OnrampRow) -> Self {
        let state = OrderState::derive(&row.status, row.expired);
        Self {
            id: row.id,
            linq_order_id: row.linq_order_id,
            idempotency_key: row.idempotency_key,
            state,
            status: row.status,
            chain: row.chain,
            coin: row.coin,
            wallet_address: row.wallet_address,
            amount_stablecoin: row.amount_stablecoin,
            amount_ngn: row.amount_ngn,
            fee: row.fee,
            rate: row.rate,
            currency: row.currency,
            account_number: row.account_number,
            bank_name: row.bank_name,
            account_name: row.account_name,
            tx_hash: row.tx_hash,
            created_at_unix: row.created_at_unix,
            expires_at_unix: row.expires_at_unix,
            completed_at_unix: row.completed_at_unix,
        }
    }
}

async fn load_onramp(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    id: Uuid,
) -> Result<Option<OnrampView>, AuthError> {
    let row: Option<OnrampRow> = sqlx::query_as(
        "SELECT id, linq_order_id, idempotency_key, status, chain, coin, wallet_address,
                amount_stablecoin, amount_ngn, fee, rate, currency,
                account_number, bank_name, account_name, tx_hash,
                EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
                EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at_unix,
                EXTRACT(EPOCH FROM completed_at)::bigint AS completed_at_unix,
                (expires_at IS NOT NULL AND now() > expires_at) AS expired
         FROM onramp_orders WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(OnrampView::from))
}

async fn load_onramp_by_key(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    idempotency_key: &str,
) -> Result<Option<OnrampView>, AuthError> {
    let row: Option<OnrampRow> = sqlx::query_as(
        "SELECT id, linq_order_id, idempotency_key, status, chain, coin, wallet_address,
                amount_stablecoin, amount_ngn, fee, rate, currency,
                account_number, bank_name, account_name, tx_hash,
                EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
                EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at_unix,
                EXTRACT(EPOCH FROM completed_at)::bigint AS completed_at_unix,
                (expires_at IS NOT NULL AND now() > expires_at) AS expired
         FROM onramp_orders WHERE user_id = $1 AND idempotency_key = $2",
    )
    .bind(user_id)
    .bind(idempotency_key)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(OnrampView::from))
}

/// Onramp rate (NGN per USD) from GET /onramprate, cached briefly. The response
/// is a bare JSON number. Used to price USDC orders; XLM is priced by the caller.
fn onramp_rate_cache() -> &'static RwLock<Option<(f64, Instant)>> {
    static CACHE: OnceLock<RwLock<Option<(f64, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(None))
}

async fn onramp_rate() -> Result<f64, AuthError> {
    if let Some((rate, at)) = *onramp_rate_cache().read().unwrap() {
        if at.elapsed() < Duration::from_secs(30) {
            return Ok(rate);
        }
    }
    let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
    let rate: f64 = linq.get::<f64>("/onramprate").await?;
    if !(rate > 0.0 && rate.is_finite()) {
        return Err(AuthError::LinqProviderUnavailable);
    }
    *onramp_rate_cache().write().unwrap() = Some((rate, Instant::now()));
    Ok(rate)
}

/// GET /onramp/quote — convert between NGN and USDC at the current *buy*
/// (onramp) rate. The offramp quote uses the sell rate; the deposit screen
/// needs this one. Signed-out callers are fine: the rate is public.
pub(super) async fn quote_onramp(
    Query(params): Query<QuoteParams>,
) -> Result<Json<Quote>, AuthError> {
    let rate = onramp_rate().await?;
    // Fee-aware, and consistent with create_onramp: given a naira figure we show
    // the USDC actually delivered after Linq's fee (back-solved); given a USDC
    // figure we show the fee-inclusive naira Linq will bill. So the deposit
    // screen never promises more USDC than lands, nor a smaller naira total.
    let (amount_ngn, amount_stablecoin) = match (params.amount_ngn, params.amount_stablecoin) {
        (Some(_), Some(_)) => return Err(AuthError::OnrampInvalidInput("amount_ambiguous")),
        (None, None) => return Err(AuthError::OnrampInvalidInput("amount_required")),
        (Some(ngn), None) if ngn > 0.0 && ngn.is_finite() => {
            let net = stablecoin_for_target_ngn(ngn, rate);
            if !(net > 0.0) {
                return Err(AuthError::OnrampInvalidInput("amount_too_small"));
            }
            (ngn, net)
        }
        (None, Some(stable)) if stable > 0.0 && stable.is_finite() => {
            (ngn_billed_for_stablecoin(stable, rate), stable)
        }
        _ => return Err(AuthError::OnrampInvalidInput("amount_must_be_positive")),
    };
    Ok(Json(Quote {
        rate,
        currency: "NGN".to_owned(),
        coin: "usdc".to_owned(),
        amount_ngn,
        amount_stablecoin,
        rate_age_ms: 0,
    }))
}

fn valid_stellar_address(address: &str) -> bool {
    address.len() == 56
        && address.starts_with('G')
        && address.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_sui_address(address: &str) -> bool {
    matches!(address.strip_prefix("0x"),
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(Deserialize)]
pub(super) struct CreateOnrampRequest {
    /// Exactly one of these. `amount_ngn` (recommended): the user pays this
    /// exact naira amount and Linq derives the crypto, absorbing its fee into
    /// the conversion. `amount_stablecoin`: the caller fixes the crypto amount
    /// and Linq derives the (larger, fee-inclusive) naira total.
    #[serde(default)]
    amount_ngn: Option<f64>,
    #[serde(default)]
    amount_stablecoin: Option<f64>,
    /// Which asset to receive: "xlm" (native), "stellar" (USDC on Stellar),
    /// or "sui" (USDC on Sui).
    coin: String,
    /// Destination the crypto is delivered to. Omitted = the treasury
    /// G-account, the same custody model as the CCTP deposit relay.
    wallet_address: Option<String>,
    /// NGN per XLM — required for "xlm" (we can't price XLM); ignored otherwise.
    rate: Option<f64>,
    idempotency_key: Option<String>,
}

/// POST /onramp/orders — create an onramp. Returns the bank account to pay into.
pub(super) async fn create_onramp(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<CreateOnrampRequest>,
) -> Result<Json<OnrampView>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    // Same before-checker gate as the offramp.
    linq::require_tier(&state.pool, user.user_id, KYC_TIER_VERIFIED).await?;

    // Map the coin to Linq's flag object, our stored chain/coin, and the wallet
    // format we expect. Exactly one flag; anything else is unsupported_chain.
    let coin = req.coin.trim().to_ascii_lowercase();
    let (coin_flag, chain, display_coin, is_usdc, is_sui) = match coin.as_str() {
        "xlm" => (serde_json::json!({ "xlm": true }), "xlm", "xlm", false, false),
        "stellar" | "usdc_stellar" => {
            (serde_json::json!({ "stellar": true }), "stellar", "usdc", true, false)
        }
        "sui" | "usdc_sui" => (serde_json::json!({ "sui": true }), "sui", "usdc", true, true),
        _ => return Err(AuthError::OnrampInvalidInput("unsupported_coin")),
    };

    // Exactly one of amount_ngn / amount_stablecoin, and it must be positive.
    let (amount_ngn, amount_stablecoin) = match (req.amount_ngn, req.amount_stablecoin) {
        (Some(_), Some(_)) => return Err(AuthError::OnrampInvalidInput("amount_ambiguous")),
        (None, None) => return Err(AuthError::OnrampInvalidInput("amount_required")),
        (Some(value), None) | (None, Some(value)) if !(value > 0.0 && value.is_finite()) => {
            return Err(AuthError::OnrampInvalidInput("amount_must_be_positive"));
        }
        (ngn, stable) => (ngn, stable),
    };

    let treasury = state
        .stellar
        .as_ref()
        .and_then(|stellar| stellar.source_account.clone());
    let wallet_address = match req.wallet_address.as_deref().map(str::trim) {
        Some(explicit) if !explicit.is_empty() => explicit.to_owned(),
        _ if is_sui => return Err(AuthError::OnrampInvalidInput("invalid_wallet_address")),
        _ => treasury.ok_or(AuthError::OnrampInvalidInput("invalid_wallet_address"))?,
    };
    let wallet_address = wallet_address.as_str();
    let wallet_ok = if is_sui {
        valid_sui_address(wallet_address)
    } else {
        valid_stellar_address(wallet_address)
    };
    if !wallet_ok {
        return Err(AuthError::OnrampInvalidInput("invalid_wallet_address"));
    }

    // Linq settles USDC to our treasury G-account (it can't pay a C-contract
    // smart wallet). For a treasury-settled Stellar order, record the paying
    // user's own smart wallet so the reconciler forwards the USDC to them. We
    // look it up now and refuse the deposit if they have none — never take
    // money we can't deliver. An explicit address or a non-Stellar chain
    // settles directly, so no forward is recorded.
    let destination_wallet: Option<String> = if chain == "stellar"
        && req.wallet_address.as_deref().map(str::trim).unwrap_or("").is_empty()
    {
        Some(wallet_contract(&state.pool, user.user_id).await?)
    } else {
        None
    };

    // Rate: USDC uses the live onramp rate (NGN/USD); XLM must be priced by the
    // caller (NGN/XLM) since we have no XLM oracle.
    let rate = if is_usdc {
        onramp_rate().await?
    } else {
        req.rate
            .filter(|r| *r > 0.0 && r.is_finite())
            .ok_or(AuthError::OnrampInvalidInput("rate_required_for_xlm"))?
    };

    // Onramp is stablecoin-denominated at Linq. When the caller gives a naira
    // target (the deposit screen's "type ₦X, pay ₦X"), back-solve the USDC to
    // request so Linq's bill lands on that figure — the fee comes out of the
    // USDC delivered, not added on top. XLM has no NGN oracle here, so a naira
    // target is USDC-only.
    let requested_stablecoin = match (amount_stablecoin, amount_ngn) {
        (Some(stable), _) => stable,
        (_, Some(ngn)) => {
            if !is_usdc {
                return Err(AuthError::OnrampInvalidInput("amount_ngn_usdc_only"));
            }
            let stable = stablecoin_for_target_ngn(ngn, rate);
            if !(stable > 0.0) {
                return Err(AuthError::OnrampInvalidInput("amount_too_small"));
            }
            stable
        }
        (None, None) => unreachable!("amount validated above"),
    };

    // USDC (Stellar + Sui) is capped at $1000/order per Linq.
    if is_usdc && requested_stablecoin > 1000.0 {
        return Err(AuthError::OnrampInvalidInput("amount_exceeds_cap"));
    }

    let idempotency_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    // Reserve the row. Only the owner of a fresh reservation calls Linq, so a
    // concurrent retry can't double-create (the onramp API has no idempotency).
    let row_id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO onramp_orders
             (id, user_id, idempotency_key, chain, coin, wallet_address, amount_stablecoin, amount_ngn, rate, destination_wallet, currency, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'NGN', 'initiated')
         ON CONFLICT (user_id, idempotency_key) DO NOTHING
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(user.user_id)
    .bind(&idempotency_key)
    .bind(chain)
    .bind(display_coin)
    .bind(wallet_address)
    .bind(requested_stablecoin.to_string())
    .bind(amount_ngn.map(|v| v.to_string()))
    .bind(rate.to_string())
    .bind(destination_wallet.as_deref())
    .fetch_optional(&state.pool)
    .await?;

    let row_id = match row_id {
        Some(id) => id,
        None => {
            // Someone already reserved this key. Return the order if it's filled,
            // otherwise tell the caller it's still being created.
            return match load_onramp_by_key(&state.pool, user.user_id, &idempotency_key).await? {
                Some(view) if view.linq_order_id.is_some() => Ok(Json(view)),
                _ => Err(AuthError::OnrampProcessing),
            };
        }
    };

    // We own the reservation — create it at Linq.
    let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
    let customer_ref = user.user_id.to_string();
    let response: LinqOnrampResponse = match linq
        .post(
            "/b2b/onramp",
            &LinqOnrampRequest {
                customer_ref: &customer_ref,
                amount_stable_coin: requested_stablecoin,
                currency: "NGN",
                wallet_address,
                rate,
                coin: coin_flag,
            },
        )
        .await
    {
        Ok(response) => response,
        Err(error) => {
            // Release the reservation so a retry can try again.
            let _ = sqlx::query(
                "DELETE FROM onramp_orders WHERE id = $1 AND linq_order_id IS NULL",
            )
            .bind(row_id)
            .execute(&state.pool)
            .await;
            return Err(error.into());
        }
    };

    let Some(linq_order_id) = response.order_id else {
        let _ = sqlx::query("DELETE FROM onramp_orders WHERE id = $1 AND linq_order_id IS NULL")
            .bind(row_id)
            .execute(&state.pool)
            .await;
        return Err(AuthError::LinqProviderUnavailable);
    };

    // Fee-model drift monitor: compare what we aimed to bill (the naira target,
    // when the caller gave one) against what Linq actually billed. A persistent
    // gap here means ONRAMP_FEE_FIXED_USDC / ONRAMP_FEE_PCT need retuning.
    if let (Some(target), Some(actual)) = (
        amount_ngn,
        response.amount_ngn.as_ref().and_then(|n| n.as_f64()),
    ) {
        let drift = actual - target;
        if drift.abs() > 5.0 {
            tracing::warn!(
                target_ngn = target,
                actual_ngn = actual,
                drift_ngn = drift,
                requested_stablecoin,
                rate,
                "onramp back-solve drift — retune ONRAMP_FEE_* constants"
            );
        } else {
            tracing::debug!(target_ngn = target, actual_ngn = actual, drift_ngn = drift, "onramp back-solve");
        }
    }

    // Fill the reservation with Linq's deposit instructions, and RETURN the
    // finished row in the same round trip (no follow-up SELECT).
    let row: OnrampRow = sqlx::query_as(
        "UPDATE onramp_orders SET
             linq_order_id = $2,
             amount_ngn = $3,
             amount_stablecoin = COALESCE($4, amount_stablecoin),
             fee = $5,
             account_number = $6,
             bank_name = $7,
             account_name = $8,
             status = $9,
             expires_at = $10::timestamptz,
             updated_at = now()
         WHERE id = $1
         RETURNING id, linq_order_id, idempotency_key, status, chain, coin, wallet_address,
             amount_stablecoin, amount_ngn, fee, rate, currency,
             account_number, bank_name, account_name, tx_hash,
             EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
             EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at_unix,
             EXTRACT(EPOCH FROM completed_at)::bigint AS completed_at_unix,
             (expires_at IS NOT NULL AND now() > expires_at) AS expired",
    )
    .bind(row_id)
    .bind(&linq_order_id)
    .bind(response.amount_ngn.as_ref().map(|n| n.to_string()))
    .bind(response.amount_stable_coin.as_ref().map(|n| n.to_string()))
    .bind(response.fee.as_ref().map(|n| n.to_string()))
    .bind(response.account_number.as_deref())
    .bind(response.bank_name.as_deref())
    .bind(response.account_name.as_deref())
    .bind(response.status.as_deref().unwrap_or("awaiting payment"))
    .bind(response.expires_at.as_deref())
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(OnrampView::from(row)))
}

/// GET /onramp/orders/{id} — one onramp order.
pub(super) async fn get_onramp(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<OnrampView>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    load_onramp(&state.pool, user.user_id, id)
        .await?
        .map(Json)
        .ok_or(AuthError::OnrampOrderNotFound)
}

/// GET /onramp/orders — the user's onramp orders, most recent first.
pub(super) async fn list_onramp(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<OnrampView>>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let rows: Vec<OnrampRow> = sqlx::query_as(
        "SELECT id, linq_order_id, idempotency_key, status, chain, coin, wallet_address,
                amount_stablecoin, amount_ngn, fee, rate, currency,
                account_number, bank_name, account_name, tx_hash,
                EXTRACT(EPOCH FROM created_at)::bigint AS created_at_unix,
                EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at_unix,
                EXTRACT(EPOCH FROM completed_at)::bigint AS completed_at_unix,
                (expires_at IS NOT NULL AND now() > expires_at) AS expired
         FROM onramp_orders WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows.into_iter().map(OnrampView::from).collect()))
}

/// POST /onramp/orders/{id}/refresh — poll Linq for this onramp order's status.
pub(super) async fn refresh_onramp(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<OnrampView>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let linq = linq::client().ok_or(AuthError::LinqUnavailable)?;
    let linq_order_id: Option<String> =
        sqlx::query_scalar("SELECT linq_order_id FROM onramp_orders WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user.user_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AuthError::OnrampOrderNotFound)?;

    if let Some(linq_order_id) = linq_order_id {
        let customer_ref = user.user_id.to_string();
        let status: LinqOnrampStatusResponse = linq
            .get(&format!(
                "/b2b/onramp/status?customerRef={customer_ref}&orderId={linq_order_id}"
            ))
            .await?;
        advance_onramp_status(&state.pool, &linq_order_id, status.status.as_deref(), None).await?;
    }

    load_onramp(&state.pool, user.user_id, id)
        .await?
        .map(Json)
        .ok_or(AuthError::OnrampOrderNotFound)
}

// --- Onramp receipt --------------------------------------------------------

#[derive(Serialize, Clone)]
pub(super) struct OnrampDeposit {
    account_number: Option<String>,
    bank_name: Option<String>,
    account_name: Option<String>,
}

#[derive(Serialize, Clone)]
pub(super) struct OnrampReceipt {
    reference: Option<String>,
    state: OrderState,
    status: String,
    chain: String,
    coin: String,
    wallet_address: String,
    amount_stablecoin: Option<String>,
    amount_ngn: Option<String>,
    fee: Option<String>,
    rate: Option<String>,
    currency: String,
    tx_hash: Option<String>,
    deposit: OnrampDeposit,
    payer: ReceiptPayer,
    created_at_unix: i64,
    completed_at_unix: Option<i64>,
}

fn onramp_receipt_cache() -> &'static RwLock<HashMap<(Uuid, Uuid), Arc<OnrampReceipt>>> {
    static CACHE: OnceLock<RwLock<HashMap<(Uuid, Uuid), Arc<OnrampReceipt>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// GET /onramp/orders/{id}/receipt — shareable receipt for an onramp.
pub(super) async fn receipt_onramp(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<OnrampReceipt>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;

    let key = (user.user_id, id);
    if let Some(cached) = onramp_receipt_cache().read().unwrap().get(&key).cloned() {
        return Ok(Json((*cached).clone()));
    }

    let view = load_onramp(&state.pool, user.user_id, id)
        .await?
        .ok_or(AuthError::OnrampOrderNotFound)?;

    // Freeze only genuinely-final receipts (by stored status). onramp txHash is
    // best-effort, so we don't gate on it.
    let cacheable = matches!(
        OrderState::derive(&view.status, false),
        OrderState::Completed | OrderState::Failed | OrderState::Expired
    );
    let receipt = OnrampReceipt {
        reference: view.linq_order_id,
        state: view.state,
        status: view.status,
        chain: view.chain,
        coin: view.coin,
        wallet_address: view.wallet_address,
        amount_stablecoin: view.amount_stablecoin,
        amount_ngn: view.amount_ngn,
        fee: view.fee,
        rate: view.rate,
        currency: view.currency,
        tx_hash: view.tx_hash,
        deposit: OnrampDeposit {
            account_number: view.account_number,
            bank_name: view.bank_name,
            account_name: view.account_name,
        },
        payer: ReceiptPayer {
            name: user.first_name.or(user.username),
        },
        created_at_unix: view.created_at_unix,
        completed_at_unix: view.completed_at_unix,
    };

    if cacheable {
        let mut cache = onramp_receipt_cache().write().unwrap();
        if cache.len() < 50_000 {
            cache.insert(key, Arc::new(receipt.clone()));
        }
    }
    Ok(Json(receipt))
}

#[cfg(test)]
mod status_tests {
    use super::OrderState;

    /// Regression: Linq's real terminal strings must resolve an order instead of
    /// freezing it on `Unknown` (which `should_advance` refuses), which had left
    /// settled withdrawals stuck showing "processing".
    #[test]
    fn linq_terminal_strings_resolve() {
        assert!(matches!(
            OrderState::derive("Settled in treasury", false),
            OrderState::Completed
        ));
        assert!(matches!(OrderState::derive("settled", false), OrderState::Completed));
        assert!(matches!(
            OrderState::derive("timeout: no deposit received", false),
            OrderState::Expired
        ));
        // In-flight and previously-known strings keep their meaning.
        assert!(matches!(
            OrderState::derive("processing: in order queue", false),
            OrderState::Processing
        ));
        assert!(matches!(OrderState::derive("completed", false), OrderState::Completed));
        assert!(matches!(OrderState::derive("failed", false), OrderState::Failed));
    }
}
