//! Hie tag payments: USDC straight from one user's smart wallet to another's.
//! Payments to wallets outside Hie (`crypto`) are stored and sent here too.
//!
//! Same shape as the bank rail (see `offramp::prepare_payment`): `prepare`
//! stores the exact transfer while the sender reads the review, and one passkey
//! approval (`send`) moves the money. There is no payout partner here, so
//! once the network confirms, the recipient has it.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::PublicKeyCredential;

use super::{
    controller::AuthState,
    error::AuthError,
    forward,
    offramp::{
        SendFailure, broadcast_approved, check_assertion, passkey_request, user_passkey_by_cred,
        user_passkeys,
    },
    session::SignedInUser,
    wallet::format_usdc,
};
use crate::stellar::{
    OWNER_RULE, TransferError, TransferRequest, rule_challenge, usdc_base_units,
};

/// One cent. Less than this rounds to nothing on screen.
const MIN_UNITS: i128 = 100_000;
const MAX_NOTE_CHARS: usize = 60;
const MAX_CATEGORY_CHARS: usize = 40;
/// Reviews a user may open in ten minutes.
const MAX_UNSENT: i64 = 40;
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
/// A payment usually lands within one or two ledgers. Past this, answer
/// `sending` and let the app follow it instead of holding the screen.
const ANSWER_WITHIN: Duration = Duration::from_secs(8);

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct Person {
    tag: String,
}

#[derive(sqlx::FromRow)]
pub(super) struct Recipient {
    /// None for a wallet outside Hie.
    pub(super) id: Option<Uuid>,
    pub(super) wallet: String,
    /// For an exchange, with how it is written: 'text', 'id' or 'muxed'.
    pub(super) memo: Option<String>,
    pub(super) memo_type: Option<String>,
}

pub(super) fn clean_tag(tag: &str) -> &str {
    let tag = tag.trim();
    tag.strip_prefix('@').unwrap_or(tag)
}

/// GET /transfers/recipients/{tag} — who a tag belongs to, for the sender to
/// check. Exact tags only: this must not become a way to list users.
pub(super) async fn recipient(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(tag): Path<String>,
) -> Result<Json<Person>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let tag = clean_tag(&tag);
    if is_own_tag(user.username.as_deref(), tag) {
        return Err(AuthError::TransferInvalid("own_tag"));
    }
    sqlx::query_as(
        "SELECT u.username AS tag FROM users u
         JOIN stellar_wallets w ON w.user_id = u.id
         WHERE lower(u.username) = lower($1)",
    )
    .bind(tag)
    .fetch_optional(&state.pool)
    .await?
    .map(Json)
    .ok_or(AuthError::UsernameNotFound)
}

fn is_own_tag(own: Option<&str>, tag: &str) -> bool {
    own.is_some_and(|own| own.eq_ignore_ascii_case(tag))
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct Contact {
    tag: String,
    /// Payments the user has sent them.
    sent_count: i64,
    last_at_unix: i64,
}

/// GET /transfers/people — everyone the user has paid or been paid by, latest
/// first.
pub(super) async fn people(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<Contact>>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let people = sqlx::query_as(
        "SELECT u.username AS tag,
                count(*) FILTER (WHERE t.sender_id = $1) AS sent_count,
                extract(epoch FROM max(t.sent_at))::bigint AS last_at_unix
         FROM hie_transfers t
         JOIN users u ON u.id = CASE WHEN t.sender_id = $1 THEN t.recipient_id ELSE t.sender_id END
         JOIN stellar_wallets w ON w.user_id = u.id
         WHERE (t.sender_id = $1 OR t.recipient_id = $1)
           AND t.tx_hash IS NOT NULL AND u.username IS NOT NULL
         GROUP BY u.id
         ORDER BY max(t.sent_at) DESC
         LIMIT 100",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(people))
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum SendState {
    Unsent,
    Sending,
    Sent,
    /// The exchange couldn't be paid, and the money is back.
    Returned,
}

#[derive(sqlx::FromRow)]
struct TransferRow {
    id: Uuid,
    sent_by_me: bool,
    tag: Option<String>,
    address: Option<String>,
    memo: Option<String>,
    returned: bool,
    family: bool,
    split: bool,
    amount_units: i64,
    note: Option<String>,
    category: Option<String>,
    tx_hash: Option<String>,
    claimed: bool,
    created_at_unix: i64,
}

#[derive(Serialize)]
pub(super) struct TransferView {
    id: Uuid,
    direction: &'static str,
    state: SendState,
    /// The other person, when they are on Hie.
    tag: Option<String>,
    /// The wallet paid, when it is outside Hie.
    address: Option<String>,
    memo: Option<String>,
    amount_usdc: String,
    note: Option<String>,
    category: Option<String>,
    tx_hash: Option<String>,
    /// Taken by a family member rather than sent by the wallet's owner.
    family: bool,
    /// A share of a split link.
    split: bool,
    created_at_unix: i64,
}

impl From<TransferRow> for TransferView {
    fn from(row: TransferRow) -> Self {
        Self {
            id: row.id,
            direction: if row.sent_by_me { "sent" } else { "received" },
            state: match (&row.tx_hash, row.claimed) {
                (Some(_), _) if row.returned => SendState::Returned,
                (Some(_), _) => SendState::Sent,
                (None, true) => SendState::Sending,
                (None, false) => SendState::Unsent,
            },
            tag: row.tag,
            address: row.address,
            memo: row.memo,
            amount_usdc: format_usdc(row.amount_units.into()),
            note: row.note,
            category: row.category,
            tx_hash: row.tx_hash,
            family: row.family,
            split: row.split,
            created_at_unix: row.created_at_unix,
        }
    }
}

/// `$1` is the reader. A recipient sees a payment only once it has landed
/// (unless they are the one taking it), and never the sender's category.
macro_rules! visible_transfers {
    ($rest:literal) => {
        concat!(
            "SELECT t.id, t.sender_id = $1 AS sent_by_me, u.username AS tag,
                    CASE WHEN t.recipient_id IS NULL THEN t.recipient_wallet END AS address,
                    t.amount_units, t.note,
                    CASE WHEN t.sender_id = $1 THEN t.category END AS category,
                    t.memo, t.refunding AS returned, t.family_id IS NOT NULL AS family,
                    t.split_id IS NOT NULL AS split,
                    CASE WHEN t.via_wallet IS NULL THEN t.tx_hash ELSE t.forward_hash END AS tx_hash,
                    t.claimed_at IS NOT NULL AS claimed,
                    extract(epoch FROM coalesce(t.sent_at, t.created_at))::bigint AS created_at_unix
             FROM hie_transfers t
             LEFT JOIN users u ON u.id = CASE WHEN t.sender_id = $1 THEN t.recipient_id ELSE t.sender_id END
             WHERE (t.sender_id = $1 OR (t.recipient_id = $1 AND (t.tx_hash IS NOT NULL OR t.family_id IS NOT NULL OR t.split_id IS NOT NULL))) ",
            $rest
        )
    };
}

pub(super) async fn load(pool: &sqlx::PgPool, user_id: Uuid, id: Uuid) -> Result<TransferView, AuthError> {
    sqlx::query_as::<_, TransferRow>(visible_transfers!("AND t.id = $2"))
        .bind(user_id)
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(TransferView::from)
        .ok_or(AuthError::TransferNotFound)
}

/// GET /transfers — payments sent and received. Reviews the user backed out
/// of are left out: nothing was sent.
pub(super) async fn list(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<TransferView>>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let rows = sqlx::query_as::<_, TransferRow>(visible_transfers!(
        "AND (t.claimed_at IS NOT NULL OR t.tx_hash IS NOT NULL)
         ORDER BY coalesce(t.sent_at, t.created_at) DESC LIMIT 100"
    ))
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows.into_iter().map(TransferView::from).collect()))
}

/// GET /transfers/{id}
pub(super) async fn get(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<TransferView>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    load(&state.pool, user.user_id, id).await.map(Json)
}

#[derive(Deserialize)]
pub(super) struct PrepareRequest {
    tag: String,
    #[serde(flatten)]
    details: TransferDetails,
}

#[derive(Deserialize)]
pub(super) struct TransferDetails {
    /// Decimal USDC, as typed: "12.5".
    amount_usdc: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    category: Option<String>,
}

pub(super) struct CheckedDetails {
    pub(super) units: i128,
    pub(super) stored_units: i64,
    pub(super) note: Option<String>,
    category: Option<String>,
}

#[derive(Serialize)]
pub(super) struct PreparedTransfer {
    pub(super) transfer: TransferView,
    #[serde(rename = "publicKey")]
    pub(super) public_key: serde_json::Value,
}

/// Trimmed text, or None when blank.
fn optional_text(
    value: Option<String>,
    max: usize,
    error: &'static str,
) -> Result<Option<String>, AuthError> {
    let value = value.map(|text| text.trim().to_owned()).filter(|text| !text.is_empty());
    if value.as_ref().is_some_and(|text| text.chars().count() > max) {
        return Err(AuthError::TransferInvalid(error));
    }
    Ok(value)
}

impl TransferDetails {
    /// Refuse what can't be paid before asking the network anything.
    pub(super) fn check(self) -> Result<CheckedDetails, AuthError> {
        let units = usdc_base_units(&self.amount_usdc)
            .filter(|units| *units >= MIN_UNITS)
            .ok_or(AuthError::TransferInvalid("amount_too_small"))?;
        Ok(CheckedDetails {
            units,
            stored_units: i64::try_from(units)
                .map_err(|_| AuthError::TransferInvalid("insufficient_balance"))?,
            note: optional_text(self.note, MAX_NOTE_CHARS, "note_too_long")?,
            category: optional_text(self.category, MAX_CATEGORY_CHARS, "category_too_long")?,
        })
    }
}

/// POST /transfers/prepare — the exact transfer for the user to approve. No
/// money moves here.
pub(super) async fn prepare(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<PrepareRequest>,
) -> Result<Json<PreparedTransfer>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let details = input.details.check()?;
    let tag = clean_tag(&input.tag);
    if is_own_tag(user.username.as_deref(), tag) {
        return Err(AuthError::TransferInvalid("own_tag"));
    }
    let to: Recipient = sqlx::query_as(
        "SELECT u.id, w.contract_address AS wallet, NULL::text AS memo, NULL::text AS memo_type
         FROM users u
         JOIN stellar_wallets w ON w.user_id = u.id
         WHERE lower(u.username) = lower($1)",
    )
    .bind(tag)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::UsernameNotFound)?;
    if to.id == Some(user.user_id) {
        return Err(AuthError::TransferInvalid("own_tag"));
    }
    prepare_to(&state, user, to, details).await.map(Json)
}

/// Store the exact transfer to `to` and the request that approves it.
pub(super) async fn prepare_to(
    state: &AuthState,
    user: SignedInUser,
    to: Recipient,
    details: CheckedDetails,
) -> Result<PreparedTransfer, AuthError> {
    let CheckedDetails { units, stored_units, note, category } = details;
    let wallet = user.wallet_contract.ok_or(AuthError::WalletNotLinked)?;

    let unsent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hie_transfers
         WHERE sender_id = $1 AND family_id IS NULL AND split_id IS NULL AND tx_hash IS NULL AND created_at > now() - interval '10 minutes'",
    )
    .bind(user.user_id)
    .fetch_one(&state.pool)
    .await?;
    if unsent >= MAX_UNSENT {
        return Err(AuthError::TransferRateLimited);
    }

    let mainnet = state
        .stellar
        .as_ref()
        .ok_or(AuthError::Transfer(TransferError::SigningUnavailable))?;
    let passkeys = user_passkeys(&state.pool, user.user_id).await?;
    let balance = mainnet
        .usdc_balance_of(&wallet)
        .await
        .map_err(AuthError::Transfer)?;
    if balance < units {
        return Err(AuthError::TransferInvalid("insufficient_balance"));
    }
    // A smart wallet's payment can't carry a memo, so Hie's account passes it on.
    let via = match &to.memo {
        Some(_) => Some(mainnet.source_account.clone().ok_or(AuthError::Transfer(
            TransferError::SigningUnavailable,
        ))?),
        None => None,
    };
    let (auth_xdr, challenge) = mainnet
        .prepare_transfer(&TransferRequest {
            wallet_contract: &wallet,
            destination: via.as_deref().unwrap_or(&to.wallet),
            amount: units,
            rule: OWNER_RULE,
        })
        .await
        .map_err(AuthError::Transfer)?;

    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO hie_transfers
           (id, sender_id, recipient_id, sender_wallet, recipient_wallet, amount_units,
            note, category, auth_xdr, memo, memo_type, via_wallet)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(user.user_id)
    .bind(to.id)
    .bind(&wallet)
    .bind(&to.wallet)
    .bind(stored_units)
    .bind(&note)
    .bind(&category)
    .bind(&auth_xdr)
    .bind(&to.memo)
    .bind(&to.memo_type)
    .bind(&via)
    .execute(&state.pool)
    .await?;

    Ok(PreparedTransfer {
        transfer: load(&state.pool, user.user_id, id).await?,
        public_key: passkey_request(state, &passkeys, &challenge),
    })
}

#[derive(Deserialize)]
pub(super) struct SendRequest {
    credential: PublicKeyCredential,
}

#[derive(sqlx::FromRow)]
struct Pending {
    sender_wallet: String,
    /// Where the approved transfer goes: Hie's account when there is a memo.
    pays: String,
    amount_units: i64,
    auth_xdr: String,
    /// The wallet rule the approval is for: a family member has their own.
    rule: i64,
    /// A family member's access, if that is what this is.
    access: Option<String>,
    settled: bool,
    expired: bool,
}

/// POST /transfers/{id}/send — the one approval, by the sender or by the family
/// member taking it. Answers when the
/// network confirms. If the network goes quiet after broadcasting, the payment
/// stays `sending` and the reconciler settles it; it is never sent twice.
pub(super) async fn send(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<SendRequest>,
) -> Result<Json<TransferView>, AuthError> {
    state.check_origin(&headers)?;
    let user_id = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?
        .user_id;
    let pending: Pending = sqlx::query_as(
        "SELECT t.sender_wallet, coalesce(t.via_wallet, t.recipient_wallet) AS pays, t.amount_units,
                t.auth_xdr, coalesce(f.rule_id, 0) AS rule, f.state AS access,
                (t.claimed_at IS NOT NULL OR t.tx_hash IS NOT NULL) AS settled,
                t.created_at < now() - interval '10 minutes' AS expired
         FROM hie_transfers t LEFT JOIN family_access f ON f.id = t.family_id
         WHERE t.id = $1 AND t.split_id IS NULL
           AND CASE WHEN t.family_id IS NULL THEN t.sender_id ELSE t.recipient_id END = $2",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::TransferNotFound)?;
    if pending.settled {
        return load(&state.pool, user_id, id).await.map(Json); // sent, or on its way
    }
    if pending.expired {
        return Err(AuthError::PaymentAuthInvalid);
    }
    // The wallet would refuse these too; this says why sooner.
    match pending.access.as_deref() {
        None | Some("active") => {}
        Some("paused") => return Err(AuthError::TransferInvalid("family_paused")),
        Some(_) => return Err(AuthError::Transfer(TransferError::AccessEnded)),
    }
    let rule = u32::try_from(pending.rule).map_err(|_| AuthError::PaymentAuthInvalid)?;
    let passkey =
        user_passkey_by_cred(&state.pool, user_id, input.credential.raw_id.as_ref()).await?;
    let challenge =
        rule_challenge(&pending.auth_xdr, rule).map_err(AuthError::Transfer)?;
    check_assertion(&input.credential, &passkey, &challenge, &state.allowed_origins)?;

    // Claim it, so two taps can't both broadcast.
    let claimed = sqlx::query(
        "UPDATE hie_transfers SET claimed_at = now()
         WHERE id = $1 AND claimed_at IS NULL AND tx_hash IS NULL",
    )
    .bind(id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if claimed == 1 {
        // On its own task: closing the app must not cut a payment in half.
        let task = {
            let state = state.clone();
            tokio::spawn(async move {
                let request = TransferRequest {
                    wallet_contract: &pending.sender_wallet,
                    destination: &pending.pays,
                    amount: pending.amount_units.into(),
                    rule,
                };
                let sent = broadcast_approved(
                    &state,
                    id,
                    "UPDATE hie_transfers SET submitted_hash = $2 WHERE id = $1",
                    &request,
                    &pending.auth_xdr,
                    &passkey,
                    &input.credential,
                )
                .await;
                match sent {
                    Ok(hash) => {
                        mark_sent(&state.pool, id, &hash).await?;
                        if let Some(stellar) = &state.stellar {
                            forward::advance(&state.pool, stellar, id).await?;
                        }
                        Ok(())
                    }
                    Err(SendFailure::Unknown) => {
                        tracing::warn!(transfer = %id, "result unknown; left to the reconciler");
                        Ok(())
                    }
                    Err(SendFailure::NotSent(error)) => {
                        release(&state.pool, id).await?;
                        Err(error)
                    }
                }
            })
        };
        // Running out of time only stops the waiting: the task carries on. A
        // panic leaves the claim in place for the reconciler.
        if let Ok(done) = tokio::time::timeout(ANSWER_WITHIN, task).await {
            done.unwrap_or(Ok(()))?;
        }
    }
    load(&state.pool, user_id, id).await.map(Json)
}

pub(super) async fn mark_sent(pool: &sqlx::PgPool, id: Uuid, hash: &str) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE hie_transfers SET tx_hash = $2, sent_at = now() WHERE id = $1 AND tx_hash IS NULL",
    )
    .bind(id)
    .bind(hash)
    .execute(pool)
    .await?;
    Ok(())
}

/// The transfer didn't happen: let it be tried again.
pub(super) async fn release(pool: &sqlx::PgPool, id: Uuid) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE hie_transfers SET claimed_at = NULL, submitted_hash = NULL
         WHERE id = $1 AND tx_hash IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Settles payments whose answer was lost, and drops old unsent reviews.
pub(super) fn spawn_reconciler(state: Arc<AuthState>) {
    if state.stellar.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            if let Err(AuthError::Storage(error)) = reconcile(&state).await {
                tracing::warn!(%error, "tag payment reconcile failed");
            }
            if let Err(error) = forward_held(&state).await {
                tracing::warn!(%error, "passing on payments with a memo failed");
            }
            tokio::time::sleep(RECONCILE_INTERVAL).await;
        }
    });
}

/// Finishes the second step of payments a restart or a quiet network cut short.
async fn forward_held(state: &AuthState) -> Result<(), sqlx::Error> {
    let Some(stellar) = state.stellar.as_ref() else {
        return Ok(());
    };
    for id in forward::held(&state.pool).await? {
        forward::advance(&state.pool, stellar, id).await?;
    }
    Ok(())
}

async fn reconcile(state: &AuthState) -> Result<(), AuthError> {
    let Some(stellar) = state.stellar.as_ref() else {
        return Ok(());
    };
    sqlx::query(
        "DELETE FROM hie_transfers
         WHERE claimed_at IS NULL AND tx_hash IS NULL AND split_id IS NULL
           AND created_at < now() - interval '1 day'",
    )
    .execute(&state.pool)
    .await?;
    // `stale`: well past the transaction's own validity, so a transfer the
    // network has never seen can no longer land.
    let rows = sqlx::query_as::<_, (Uuid, Option<String>, bool)>(
        "SELECT id, submitted_hash, claimed_at < now() - interval '6 minutes'
         FROM hie_transfers
         WHERE claimed_at < now() - interval '90 seconds' AND tx_hash IS NULL
         ORDER BY claimed_at LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await?;
    for (id, hash, stale) in rows {
        let outcome = match &hash {
            Some(hash) => match stellar.transfer_outcome(hash).await {
                Ok(outcome) => outcome,
                Err(_) => continue, // can't tell yet; ask again next pass
            },
            None => None,
        };
        match (outcome, &hash) {
            (Some(true), Some(hash)) => mark_sent(&state.pool, id, hash).await?,
            (Some(false), _) => release(&state.pool, id).await?,
            (None, _) if stale => release(&state.pool, id).await?,
            _ => {}
        }
    }
    Ok(())
}
