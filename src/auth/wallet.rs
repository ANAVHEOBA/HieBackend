use std::sync::Arc;

use axum::{Json, extract::State, http::HeaderMap};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{controller::AuthState, error::AuthError};
use crate::stellar::{PreparedWallet, VerifiedWallet, WalletError};

#[derive(Deserialize)]
pub(super) struct PrepareRequest {
    source_account: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct ConfirmRequest {
    transaction_hash: String,
}

#[derive(Serialize)]
pub(super) struct WalletStatus {
    wallet: Option<VerifiedWallet>,
}

#[derive(Serialize)]
pub(super) struct WalletBalance {
    /// USDC as a decimal string, e.g. "0.5966331"; "0" with no wallet yet.
    usdc: String,
    contract: Option<String>,
}

/// GET /wallet/balance — the signed-in user's smart-wallet USDC balance, read
/// live from the Stellar ledger. No wallet yet (deploy still in flight) is a
/// plain zero, not an error, so the home screen can always render.
pub(super) async fn balance(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<WalletBalance>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let contract: Option<String> = sqlx::query_scalar(
        "SELECT contract_address FROM stellar_wallets WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(contract) = contract else {
        return Ok(Json(WalletBalance {
            usdc: "0".to_owned(),
            contract: None,
        }));
    };
    let stellar = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Wallet(WalletError::NetworkUnavailable))?;
    let units = stellar
        .usdc_balance_of(&contract)
        .await
        .map_err(|_| AuthError::Wallet(WalletError::NetworkUnavailable))?;
    Ok(Json(WalletBalance {
        usdc: format_usdc(units),
        contract: Some(contract),
    }))
}

/// 7-decimal base units -> decimal string, trailing zeros trimmed.
pub(super) fn format_usdc(units: i128) -> String {
    let whole = units / 10_000_000;
    let frac = (units % 10_000_000).unsigned_abs();
    if frac == 0 {
        whole.to_string()
    } else {
        let digits = format!("{frac:07}");
        format!("{whole}.{}", digits.trim_end_matches('0'))
    }
}

pub(super) async fn status(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<WalletStatus>, AuthError> {
    let (user_id, _) = state.wallet_identity(&cookies).await?;
    Ok(Json(WalletStatus {
        wallet: linked_wallet(&state, user_id).await?,
    }))
}

pub(super) async fn prepare(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<PrepareRequest>,
) -> Result<Json<PreparedWallet>, AuthError> {
    state.check_origin(&headers)?;
    let (user_id, passkey) = state.wallet_identity(&cookies).await?;
    if linked_wallet(&state, user_id).await?.is_some() {
        return Err(AuthError::Wallet(WalletError::AlreadyLinked));
    }
    let stellar = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Wallet(WalletError::NetworkUnavailable))?;
    let source_account = input
        .source_account
        .as_deref()
        .or(stellar.source_account.as_deref())
        .ok_or(AuthError::Wallet(WalletError::InvalidSource))?;
    let prepared = stellar
        .prepare_wallet(&passkey, source_account)
        .await
        .map_err(AuthError::Wallet)?;
    Ok(Json(prepared))
}

pub(super) async fn confirm(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<ConfirmRequest>,
) -> Result<Json<VerifiedWallet>, AuthError> {
    state.check_origin(&headers)?;
    let (user_id, passkey) = state.wallet_identity(&cookies).await?;
    if let Some(existing) = linked_wallet(&state, user_id).await? {
        return resolve_link(existing, &input.transaction_hash).map(Json);
    }
    let stellar = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Wallet(WalletError::NetworkUnavailable))?;
    let verified = stellar
        .verify_wallet(&passkey, &input.transaction_hash)
        .await
        .map_err(AuthError::Wallet)?;
    link_verified(&state, user_id, &passkey, verified)
        .await
        .map(Json)
}

/// Manual sponsored deployment — kept as the retry path for accounts whose
/// automatic deploy (kicked off at registration) failed. Idempotent: an
/// already-linked wallet is returned as-is.
pub(super) async fn deploy(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<Json<VerifiedWallet>, AuthError> {
    state.check_origin(&headers)?;
    let (user_id, passkey) = state.wallet_identity(&cookies).await?;
    sponsored_deploy(&state, user_id, &passkey).await.map(Json)
}

/// Sponsored deployment: the server signs with the fee payer and submits, so
/// the wallet goes on-chain with zero XLM from the user.
async fn sponsored_deploy(
    state: &AuthState,
    user_id: Uuid,
    passkey: &webauthn_rs::prelude::Passkey,
) -> Result<VerifiedWallet, AuthError> {
    if let Some(existing) = linked_wallet(state, user_id).await? {
        return Ok(existing);
    }
    let stellar = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Wallet(WalletError::NetworkUnavailable))?;
    let source = stellar
        .source_account
        .as_deref()
        .ok_or(AuthError::Wallet(WalletError::InvalidSource))?;
    let hash = stellar
        .deploy_wallet(passkey, source)
        .await
        .map_err(AuthError::Wallet)?;
    // The ledger-entry snapshot can lag inclusion by a ledger or two.
    let mut attempts = 0;
    let verified = loop {
        match stellar.verify_wallet(passkey, &hash).await {
            Ok(verified) => break verified,
            Err(WalletError::NotConfirmed) if attempts < 5 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(error) => return Err(AuthError::Wallet(error)),
        }
    };
    link_verified(state, user_id, passkey, verified).await
}

/// Fire-and-forget deploy at account creation: the user never sees an
/// "activate" step — registration returns immediately and the contract
/// lands on-chain in the background, with retries.
pub(super) fn spawn_auto_deploy(
    state: Arc<AuthState>,
    user_id: Uuid,
    passkey: webauthn_rs::prelude::Passkey,
) {
    tokio::spawn(async move {
        for attempt in 1u64..=3 {
            match sponsored_deploy(&state, user_id, &passkey).await {
                Ok(wallet) => {
                    tracing::info!(
                        user = %user_id,
                        contract = %wallet.contract_address,
                        "wallet auto-deployed at registration"
                    );
                    return;
                }
                Err(AuthError::Wallet(error)) => {
                    tracing::warn!(user = %user_id, attempt, error = ?error, "wallet auto-deploy failed");
                }
                Err(_) => {
                    tracing::warn!(user = %user_id, attempt, "wallet auto-deploy failed (storage)");
                }
            }
            if attempt < 3 {
                tokio::time::sleep(std::time::Duration::from_secs(5 * attempt)).await;
            }
        }
    });
}

/// Startup backfill: deploy for any account that has a passkey but no
/// wallet — accounts that predate auto-deploy, and accounts whose
/// deploy failed every retry. The passkey is only configuration here
/// (the fee payer signs), so no user ceremony is needed.
pub(super) fn spawn_backfill(state: Arc<AuthState>) {
    tokio::spawn(async move {
        let pending: Vec<(Uuid, sqlx::types::Json<webauthn_rs::prelude::Passkey>)> =
            match sqlx::query_as(
                "SELECT p.user_id, p.credential FROM passkeys p
                 LEFT JOIN stellar_wallets w ON w.user_id = p.user_id
                 WHERE w.user_id IS NULL",
            )
            .fetch_all(&state.pool)
            .await
            {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::warn!(error = %error, "wallet backfill query failed");
                    return;
                }
            };
        if pending.is_empty() {
            return;
        }
        tracing::info!(count = pending.len(), "backfilling missing wallet deployments");
        for (user_id, credential) in pending {
            match sponsored_deploy(&state, user_id, &credential.0).await {
                Ok(wallet) => tracing::info!(
                    user = %user_id,
                    contract = %wallet.contract_address,
                    "wallet backfilled"
                ),
                Err(AuthError::Wallet(error)) => {
                    tracing::warn!(user = %user_id, error = ?error, "wallet backfill failed");
                }
                Err(_) => {
                    tracing::warn!(user = %user_id, "wallet backfill failed (storage)");
                }
            }
        }
    });
}

async fn link_verified(
    state: &AuthState,
    user_id: Uuid,
    passkey: &webauthn_rs::prelude::Passkey,
    verified: VerifiedWallet,
) -> Result<VerifiedWallet, AuthError> {
    let inserted = sqlx::query_as::<_, VerifiedWallet>(
        "INSERT INTO stellar_wallets (user_id, credential_id, contract_address, deployment_hash, verified_ledger)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING
         RETURNING contract_address, deployment_hash, verified_ledger",
    )
    .bind(user_id)
    .bind(passkey.cred_id().as_slice())
    .bind(&verified.contract_address)
    .bind(&verified.deployment_hash)
    .bind(verified.verified_ledger)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(wallet) = inserted {
        return Ok(wallet);
    }

    let existing = linked_wallet(state, user_id)
        .await?
        .ok_or(AuthError::Wallet(WalletError::AlreadyLinked))?;
    resolve_link(existing, &verified.deployment_hash)
}

fn resolve_link(wallet: VerifiedWallet, hash: &str) -> Result<VerifiedWallet, AuthError> {
    if wallet.deployment_hash.eq_ignore_ascii_case(hash) {
        Ok(wallet)
    } else {
        Err(AuthError::Wallet(WalletError::AlreadyLinked))
    }
}

async fn linked_wallet(
    state: &AuthState,
    user_id: Uuid,
) -> Result<Option<VerifiedWallet>, AuthError> {
    Ok(sqlx::query_as(
        "SELECT contract_address, deployment_hash, verified_ledger FROM stellar_wallets WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await?)
}
