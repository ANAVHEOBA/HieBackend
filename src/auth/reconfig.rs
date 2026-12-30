//! One-time, funds-safe reconfiguration of a smart wallet's signer rules.
//!
//! A second device was added into the Default context rule (id 0). That rule
//! has no policy, so with two signers it turned into 2-of-2 — every payment
//! then needed both keys, and the phone could no longer pay on its own.
//!
//! This flow fixes it so each key has its own single-signer rule and either can
//! authorize alone. It removes the ORIGINAL key from rule 0 and gives it its
//! own rule, leaving the PHONE alone on rule 0 — so the ordinary payment flow,
//! which signs against rule 0, keeps working for the phone with no further
//! change:
//!   step 1 — `remove_signer(0, <original>)`: needs BOTH keys (rule 0 is still
//!            2-of-2). After it, rule 0 holds only the phone.
//!   step 2 — `add_context_rule(Default, [<original>])`: needs only the PHONE
//!            (rule 0 is now 1-of-1, phone only). It gives the original its own
//!            rule.
//!
//! The two keys are bound to different WebAuthn origins, so the two step-1
//! signatures arrive at different backend instances; they meet on the one stored
//! transaction through the shared `wallet_reconfig` row. Every broadcast is
//! enforce-simulated first, so nothing moves on a bad signature.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{Json, extract::State, http::HeaderMap};
use axum_extra::extract::cookie::CookieJar;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as DbJson;
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, Url};

use super::{controller::AuthState, error::AuthError};
use crate::stellar::{Assertion, TransferError};

/// Name of the original key's new single-signer rule (≤ 20 bytes).
const BACKUP_RULE_NAME: &str = "backup";

#[derive(Deserialize)]
pub(super) struct SignRequest {
    credential: PublicKeyCredential,
}

#[derive(Serialize)]
pub(super) struct ReconfigState {
    /// 1 = remove phone from rule 0; 2 = add the phone's own rule; 3 = done.
    step: i16,
    done: bool,
    /// WebAuthn get() options for the current step — the browser signs this
    /// challenge with whichever listed key it holds. Absent once done.
    #[serde(rename = "publicKey", skip_serializing_if = "Option::is_none")]
    public_key: Option<serde_json::Value>,
    /// base64url credential ids still to sign for the current step.
    needed: Vec<String>,
    /// Hash of the transaction the last completed step broadcast, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_hash: Option<String>,
    /// A short human status line.
    message: String,
}

struct ReconfigRow {
    step: i16,
    auth_entry_xdr: Option<String>,
    assertions: HashMap<String, serde_json::Value>,
    #[allow(dead_code)]
    phone_rule_id: Option<i32>,
}

async fn load_row(pool: &sqlx::PgPool, user_id: Uuid) -> Result<Option<ReconfigRow>, AuthError> {
    let row = sqlx::query_as::<_, (i16, Option<String>, DbJson<HashMap<String, serde_json::Value>>, Option<i32>)>(
        "SELECT step, auth_entry_xdr, assertions, phone_rule_id FROM wallet_reconfig WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(step, auth_entry_xdr, DbJson(assertions), phone_rule_id)| ReconfigRow {
        step,
        auth_entry_xdr,
        assertions,
        phone_rule_id,
    }))
}

/// The wallet contract plus its two passkeys: the original on-chain signer
/// (stays on rule 0) and the phone (the account's most recent other passkey).
async fn wallet_keys(
    state: &AuthState,
    user_id: Uuid,
) -> Result<(String, Passkey, Passkey), AuthError> {
    let (contract, signer_cred_id) = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT contract_address, credential_id FROM stellar_wallets WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::WalletNotLinked)?;

    let original = sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT credential FROM passkeys WHERE user_id = $1 AND credential_id = $2",
    )
    .bind(user_id)
    .bind(&signer_cred_id)
    .fetch_optional(&state.pool)
    .await?
    .map(|DbJson(passkey)| passkey)
    .ok_or(AuthError::WalletNotLinked)?;

    let phone = sqlx::query_scalar::<_, DbJson<Passkey>>(
        "SELECT credential FROM passkeys WHERE user_id = $1 AND credential_id <> $2
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(&signer_cred_id)
    .fetch_optional(&state.pool)
    .await?
    .map(|DbJson(passkey)| passkey)
    .ok_or(AuthError::AddSignerNoTarget)?;

    Ok((contract, original, phone))
}

/// The credential ids that must sign the given step, each with its passkey.
fn required_creds<'a>(
    step: i16,
    original: &'a Passkey,
    phone: &'a Passkey,
) -> Vec<(String, &'a Passkey)> {
    let original_b64 = BASE64_URL_SAFE_NO_PAD.encode(original.cred_id());
    let phone_b64 = BASE64_URL_SAFE_NO_PAD.encode(phone.cred_id());
    match step {
        // Rule 0 is still 2-of-2: both keys approve removing the original.
        1 => vec![(original_b64, original), (phone_b64, phone)],
        // Rule 0 is now 1-of-1 (phone only): the phone approves the new rule
        // that re-homes the original key.
        _ => vec![(phone_b64, phone)],
    }
}

fn webauthn_options(
    origin: &str,
    challenge: &[u8; 32],
    required: &[(String, &Passkey)],
) -> serde_json::Value {
    let rp_id = Url::parse(origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned));
    serde_json::json!({
        "challenge": BASE64_URL_SAFE_NO_PAD.encode(challenge),
        "rpId": rp_id,
        "timeout": 120_000,
        "userVerification": "required",
        "allowCredentials": required
            .iter()
            .map(|(id, _)| serde_json::json!({ "type": "public-key", "id": id }))
            .collect::<Vec<_>>(),
    })
}

fn step_message(step: i16, needed: usize) -> String {
    match step {
        1 => format!(
            "Step 1 of 2 — the 2-of-2 approval. {needed} key(s) still to approve (sign in Brave on the computer AND on your phone)."
        ),
        2 => format!(
            "Step 2 of 2 — re-home the original key in its own rule. {needed} key(s) still to approve (sign on your phone)."
        ),
        _ => "Done — each key can now pay on its own.".to_owned(),
    }
}

/// Refuse an assertion that isn't by the expected key, for this challenge, from
/// our own site. The contract verifies the signature itself on-chain.
fn check_reconfig_assertion(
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

/// POST /wallet/reconfig/prepare — report the current step and hand back the
/// challenge the current device should sign. Idempotent: it builds the step's
/// transaction once and returns the same challenge to every caller, so both
/// devices sign the same bytes.
pub(super) async fn prepare(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<Json<ReconfigState>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let stellar = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Transfer(TransferError::SigningUnavailable))?;
    let (contract, original, phone) = wallet_keys(&state, user.user_id).await?;

    // Load or create the progress row (starts at step 1).
    if load_row(&state.pool, user.user_id).await?.is_none() {
        sqlx::query(
            "INSERT INTO wallet_reconfig (user_id, step) VALUES ($1, 1)
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;
    }
    let row = load_row(&state.pool, user.user_id)
        .await?
        .ok_or(AuthError::PaymentAuthInvalid)?;
    let step = row.step;
    if step >= 3 {
        return Ok(Json(ReconfigState {
            step: 3,
            done: true,
            public_key: None,
            needed: vec![],
            tx_hash: None,
            message: step_message(3, 0),
        }));
    }

    // Build the step's transaction once; never clobber a concurrent build.
    if row.auth_entry_xdr.is_none() {
        let (xdr, _challenge) = match step {
            1 => stellar
                .prepare_remove_signer_key(&contract, &original)
                .await
                .map_err(AuthError::Transfer)?,
            _ => stellar
                .prepare_add_key_rule(&contract, &original, BACKUP_RULE_NAME)
                .await
                .map_err(AuthError::Transfer)?,
        };
        sqlx::query(
            "UPDATE wallet_reconfig SET auth_entry_xdr = $1, assertions = '{}'::jsonb, updated_at = now()
             WHERE user_id = $2 AND step = $3 AND auth_entry_xdr IS NULL",
        )
        .bind(&xdr)
        .bind(user.user_id)
        .bind(step)
        .execute(&state.pool)
        .await?;
    }

    let row = load_row(&state.pool, user.user_id)
        .await?
        .ok_or(AuthError::PaymentAuthInvalid)?;
    let entry_xdr = row.auth_entry_xdr.ok_or(AuthError::PaymentAuthInvalid)?;
    let challenge =
        crate::stellar::transfer_challenge(&entry_xdr).map_err(AuthError::Transfer)?;

    let required = required_creds(step, &original, &phone);
    let needed: Vec<String> = required
        .iter()
        .filter(|(id, _)| !row.assertions.contains_key(id))
        .map(|(id, _)| id.clone())
        .collect();

    Ok(Json(ReconfigState {
        step,
        done: false,
        public_key: Some(webauthn_options(&state.allowed_origin, &challenge, &required)),
        message: step_message(step, needed.len()),
        needed,
        tx_hash: None,
    }))
}

/// POST /wallet/reconfig/sign — record one key's approval for the current step.
/// When the step has every approval it needs, attach them to the stored
/// transaction, enforce-simulate, sponsor the fee, broadcast, and advance.
pub(super) async fn sign(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<SignRequest>,
) -> Result<Json<ReconfigState>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let stellar = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Transfer(TransferError::SigningUnavailable))?;
    let (contract, original, phone) = wallet_keys(&state, user.user_id).await?;

    let row = load_row(&state.pool, user.user_id)
        .await?
        .ok_or(AuthError::PaymentAuthInvalid)?;
    let step = row.step;
    if step >= 3 {
        return Ok(Json(ReconfigState {
            step: 3,
            done: true,
            public_key: None,
            needed: vec![],
            tx_hash: None,
            message: step_message(3, 0),
        }));
    }
    let entry_xdr = row.auth_entry_xdr.clone().ok_or(AuthError::PaymentAuthInvalid)?;
    let challenge =
        crate::stellar::transfer_challenge(&entry_xdr).map_err(AuthError::Transfer)?;

    // Identify which of the two keys this assertion is from.
    let required = required_creds(step, &original, &phone);
    let raw_id: &[u8] = req.credential.raw_id.as_ref();
    let matched = required
        .iter()
        .find(|(_, pk)| raw_id == pk.cred_id().as_slice())
        .map(|(id, pk)| (id.clone(), *pk))
        .ok_or(AuthError::CredentialRejected)?;
    check_reconfig_assertion(&req.credential, matched.1, &challenge, &state.allowed_origin)?;

    // Store this approval.
    let mut assertions = row.assertions;
    assertions.insert(
        matched.0,
        serde_json::to_value(&req.credential).map_err(|_| AuthError::CredentialRejected)?,
    );
    sqlx::query(
        "UPDATE wallet_reconfig SET assertions = $1, updated_at = now() WHERE user_id = $2 AND step = $3",
    )
    .bind(DbJson(&assertions))
    .bind(user.user_id)
    .bind(step)
    .execute(&state.pool)
    .await?;

    // Not every required key has signed yet — wait for the rest.
    if !required.iter().all(|(id, _)| assertions.contains_key(id)) {
        let needed: Vec<String> = required
            .iter()
            .filter(|(id, _)| !assertions.contains_key(id))
            .map(|(id, _)| id.clone())
            .collect();
        return Ok(Json(ReconfigState {
            step,
            done: false,
            public_key: Some(webauthn_options(&state.allowed_origin, &challenge, &required)),
            message: step_message(step, needed.len()),
            needed,
            tx_hash: None,
        }));
    }

    // Every approval is in — attach them all to the one stored transaction.
    let owned: Vec<(&Passkey, PublicKeyCredential)> = required
        .iter()
        .map(|(id, pk)| {
            let value = assertions.get(id).ok_or(AuthError::PaymentAuthInvalid)?;
            let cred: PublicKeyCredential =
                serde_json::from_value(value.clone()).map_err(|_| AuthError::CredentialRejected)?;
            Ok::<_, AuthError>((*pk, cred))
        })
        .collect::<Result<_, _>>()?;
    let signers: Vec<(&Passkey, Assertion)> = owned
        .iter()
        .map(|(pk, cred)| {
            (
                *pk,
                Assertion {
                    authenticator_data: cred.response.authenticator_data.as_ref(),
                    client_data_json: cred.response.client_data_json.as_ref(),
                    signature_der: cred.response.signature.as_ref(),
                },
            )
        })
        .collect();
    let entry = stellar
        .authorize_multi(&entry_xdr, &signers)
        .map_err(AuthError::Transfer)?;

    let (transaction, hash) = match step {
        1 => {
            stellar
                .sponsor_remove_signer_key(&contract, &original, entry)
                .await
        }
        _ => {
            stellar
                .sponsor_add_key_rule(&contract, &original, BACKUP_RULE_NAME, entry)
                .await
        }
    }
    .map_err(AuthError::Transfer)?;

    // The point of no return — but only after enforce-simulation passed. If the
    // broadcast itself fails, stay on this step and clear the half-built state
    // so the next prepare rebuilds a fresh transaction to re-approve.
    if let Err(error) = stellar.broadcast(&transaction).await {
        sqlx::query(
            "UPDATE wallet_reconfig SET auth_entry_xdr = NULL, assertions = '{}'::jsonb, updated_at = now()
             WHERE user_id = $1 AND step = $2",
        )
        .bind(user.user_id)
        .bind(step)
        .execute(&state.pool)
        .await
        .ok();
        return Err(AuthError::Transfer(error));
    }

    // Landed. Advance.
    let next_step: i16 = if step == 1 {
        sqlx::query(
            "UPDATE wallet_reconfig SET step = 2, auth_entry_xdr = NULL, assertions = '{}'::jsonb, updated_at = now()
             WHERE user_id = $1",
        )
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;
        2
    } else {
        // The original key's new rule is the latest one created. Record it on
        // the original's passkey so a future withdrawal from that key can name
        // the rule that now holds it. The phone stays on rule 0 (default), which
        // the ordinary payment flow already uses.
        let count = stellar.context_rules_count(&contract).await.unwrap_or(2);
        let backup_rule = i32::try_from(count.saturating_sub(1)).unwrap_or(1);
        sqlx::query("UPDATE passkeys SET context_rule_id = $1 WHERE user_id = $2 AND credential_id = $3")
            .bind(backup_rule)
            .bind(user.user_id)
            .bind(original.cred_id().as_slice())
            .execute(&state.pool)
            .await?;
        sqlx::query(
            "UPDATE wallet_reconfig SET step = 3, auth_entry_xdr = NULL, phone_rule_id = $1, updated_at = now()
             WHERE user_id = $2",
        )
        .bind(backup_rule)
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;
        3
    };

    Ok(Json(ReconfigState {
        step: next_step,
        done: next_step >= 3,
        public_key: None,
        needed: vec![],
        message: if next_step >= 3 {
            step_message(3, 0)
        } else {
            format!("Step 1 landed. Now step 2: approve once on your phone. ({hash})")
        },
        tx_hash: Some(hash),
    }))
}
