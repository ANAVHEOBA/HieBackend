//! Earn: my USDC lent out through Blend (see `stellar::earn`), and taken back.
//!
//! How much I have there always comes from the network. A move works like a
//! payment: `create` stores exactly what I will approve, one approval sends it,
//! and a reconciler settles any whose answer was lost.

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
use webauthn_rs::prelude::{Passkey, PublicKeyCredential};

use super::{
    controller::AuthState,
    error::AuthError,
    family::{invalid, mainnet, owner_passkeys},
    offramp::{SendFailure, check_assertion, passkey_request},
    split,
    wallet::format_usdc,
};
use crate::stellar::{
    Assertion, EarnMove, OWNER_RULE, SUBMIT_ATTEMPTS, TransferError, transfer_challenge,
    usdc_base_units,
};

/// One dollar. Less would never earn back the network fee Hie pays.
const MIN_DEPOSIT_UNITS: i128 = 10_000_000;
/// Hie pays the network for every deposit. Taking money out is never held back.
const MAX_DEPOSITS_A_DAY: i64 = 10;
const MAX_UNSENT: i64 = 40;
/// The pool rounds each move in its own favour by a unit or two (a unit is a
/// ten-millionth of a dollar). Don't call that a loss.
const ROUNDING_UNITS: i128 = 100;
const ANSWER_WITHIN: Duration = Duration::from_secs(8);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

// --- What the app shows ------------------------------------------------------

#[derive(Serialize)]
pub(super) struct Summary {
    /// "open", or "paused" while the pool takes no new money.
    state: &'static str,
    /// Interest over a year at today's rate, like "0.0463". It moves all the time.
    rate: String,
    value_usdc: String,
    /// Null while a move is on its way: the two sides don't match until it lands.
    earned_usdc: Option<String>,
    /// How much of it can be taken out right now.
    available_usdc: String,
    wallet_usdc: String,
    as_of_unix: i64,
}

/// GET /earn
pub(super) async fn summary(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Summary>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let wallet = user.wallet_contract.ok_or(AuthError::WalletNotLinked)?;
    let stellar = mainnet(&state)?;
    // `moving` covers a server that is a moment behind the one that told us.
    let (seen, (put_in, moving)) = tokio::try_join!(
        async { stellar.savings_of(&wallet).await.map_err(AuthError::Transfer) },
        async {
            sqlx::query_as::<_, (i64, bool)>(
                "SELECT coalesce(sum(CASE kind WHEN 'deposit' THEN amount_units ELSE -amount_units END)
                                 FILTER (WHERE tx_hash IS NOT NULL), 0)::bigint,
                        coalesce(bool_or(claimed_at IS NOT NULL
                                 AND (tx_hash IS NULL OR landed_at > now() - interval '10 seconds')), false)
                 FROM earn_moves WHERE owner_id = $1 AND wallet = $2",
            )
            .bind(user.user_id)
            .bind(&wallet)
            .fetch_one(&state.pool)
            .await
            .map_err(AuthError::from)
        },
    )?;
    Ok(Json(Summary {
        state: if seen.room > 0 { "open" } else { "paused" },
        rate: format_usdc(seen.rate),
        value_usdc: format_usdc(seen.value),
        earned_usdc: (!moving).then(|| format_usdc(earned(seen.value, put_in))),
        available_usdc: format_usdc(seen.value.min(seen.free)),
        wallet_usdc: format_usdc(seen.wallet),
        as_of_unix: time::OffsetDateTime::now_utc().unix_timestamp(),
    }))
}

/// Everything I ever made: what is there now, less what I put in and didn't
/// take out. A real loss shows as one.
fn earned(value: i128, put_in: i64) -> i128 {
    let earned = value - i128::from(put_in);
    if (-ROUNDING_UNITS..0).contains(&earned) { 0 } else { earned }
}

/// `$before` and `$after` around the columns of a `MoveRow`.
macro_rules! move_sql {
    ($before:literal, $after:literal) => {
        concat!(
            $before,
            " id, kind, amount_units, everything, claimed_at IS NOT NULL AS claimed, tx_hash,
              extract(epoch FROM created_at)::bigint AS created_at_unix ",
            $after
        )
    };
}

#[derive(sqlx::FromRow)]
struct MoveRow {
    id: Uuid,
    kind: String,
    amount_units: i64,
    everything: bool,
    claimed: bool,
    tx_hash: Option<String>,
    created_at_unix: i64,
}

#[derive(Serialize)]
pub(super) struct MoveView {
    id: Uuid,
    /// "deposit" or "withdraw".
    kind: String,
    /// "unsent", "sending" or "done".
    state: &'static str,
    amount_usdc: String,
    everything: bool,
    tx_hash: Option<String>,
    created_at_unix: i64,
}

impl From<MoveRow> for MoveView {
    fn from(row: MoveRow) -> Self {
        Self {
            state: match (&row.tx_hash, row.claimed) {
                (Some(_), _) => "done",
                (_, true) => "sending",
                _ => "unsent",
            },
            id: row.id,
            kind: row.kind,
            amount_usdc: format_usdc(row.amount_units.into()),
            everything: row.everything,
            tx_hash: row.tx_hash,
            created_at_unix: row.created_at_unix,
        }
    }
}

async fn load(pool: &sqlx::PgPool, owner: Uuid, id: Uuid) -> Result<MoveView, AuthError> {
    sqlx::query_as::<_, MoveRow>(move_sql!(
        "SELECT",
        "FROM earn_moves WHERE id = $1 AND owner_id = $2"
    ))
    .bind(id)
    .bind(owner)
    .fetch_optional(pool)
    .await?
    .map(MoveView::from)
    .ok_or(AuthError::TransferNotFound)
}

/// GET /earn/moves — the ones I approved, newest first.
pub(super) async fn list(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<MoveView>>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let rows: Vec<MoveRow> = sqlx::query_as(move_sql!(
        "SELECT",
        "FROM earn_moves
         WHERE owner_id = $1 AND claimed_at IS NOT NULL ORDER BY created_at DESC LIMIT 100"
    ))
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows.into_iter().map(MoveView::from).collect()))
}

/// GET /earn/moves/{id} — for following one the network was slow with.
pub(super) async fn get(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<MoveView>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    load(&state.pool, user.user_id, id).await.map(Json)
}

// --- Moving money ------------------------------------------------------------

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Deposit,
    Withdraw,
}

#[derive(Deserialize)]
pub(super) struct CreateRequest {
    request_id: Uuid,
    kind: Kind,
    /// Decimal USDC, as typed. Not needed with `everything`.
    #[serde(default)]
    amount_usdc: String,
    /// Take out all of it, with the interest up to that second.
    #[serde(default)]
    everything: bool,
}

#[derive(Serialize)]
pub(super) struct PreparedMove {
    #[serde(rename = "move")]
    details: MoveView,
    #[serde(rename = "publicKey")]
    public_key: serde_json::Value,
}

/// POST /earn/moves — a move for me to approve. No money moves until I do. The
/// same `request_id` gives back the same move.
pub(super) async fn create(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<CreateRequest>,
) -> Result<Json<PreparedMove>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let owner = user.user_id;
    let everything = input.everything && input.kind == Kind::Withdraw;
    let typed = if everything {
        0
    } else {
        usdc_base_units(&input.amount_usdc)
            .filter(|units| *units > 0)
            .ok_or(invalid("earn_amount_invalid"))?
    };
    if input.kind == Kind::Deposit && typed < MIN_DEPOSIT_UNITS {
        return Err(invalid("earn_deposit_too_small"));
    }
    let wallet = user.wallet_contract.ok_or(AuthError::WalletNotLinked)?;

    let (keys, before, (unsent, deposits), promised) = tokio::try_join!(
        owner_passkeys(&state.pool, owner),
        async {
            sqlx::query_as::<_, (Uuid, String, bool)>(
                "SELECT id, auth_xdr, claimed_at IS NULL AND created_at > now() - interval '9 minutes'
                 FROM earn_moves WHERE owner_id = $1 AND request_id = $2",
            )
            .bind(owner)
            .bind(input.request_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AuthError::from)
        },
        async {
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT count(*) FILTER (WHERE claimed_at IS NULL AND created_at > now() - interval '10 minutes'),
                        count(*) FILTER (WHERE claimed_at IS NOT NULL AND kind = 'deposit')
                 FROM earn_moves WHERE owner_id = $1 AND created_at > now() - interval '1 day'",
            )
            .bind(owner)
            .fetch_one(&state.pool)
            .await
            .map_err(AuthError::from)
        },
        async { split::promised(&state.pool, owner).await.map_err(AuthError::from) },
    )?;
    if let Some((id, auth_xdr, waiting)) = before {
        if !waiting {
            return Err(invalid("earn_already_made"));
        }
        let challenge = transfer_challenge(&auth_xdr).map_err(AuthError::Transfer)?;
        return Ok(Json(PreparedMove {
            details: load(&state.pool, owner, id).await?,
            public_key: passkey_request(&state, &keys, &challenge),
        }));
    }
    if unsent >= MAX_UNSENT || (input.kind == Kind::Deposit && deposits >= MAX_DEPOSITS_A_DAY) {
        return Err(AuthError::TransferRateLimited);
    }

    let stellar = mainnet(&state)?;
    let seen = stellar.savings_of(&wallet).await.map_err(AuthError::Transfer)?;
    let (amount, change) = match input.kind {
        Kind::Deposit => {
            if typed > seen.wallet {
                return Err(invalid("insufficient_balance"));
            }
            if typed > seen.wallet - i128::from(promised) {
                return Err(invalid("earn_money_promised"));
            }
            if typed > seen.room {
                return Err(invalid("earn_paused"));
            }
            (typed, EarnMove::Deposit(typed))
        }
        Kind::Withdraw => {
            let amount = if everything { seen.value } else { typed };
            if amount <= 0 || amount > seen.value {
                return Err(invalid("earn_not_enough"));
            }
            if amount > seen.free {
                return Err(invalid("earn_money_lent_out"));
            }
            (amount, if everything { EarnMove::WithdrawEverything } else { EarnMove::Withdraw(typed) })
        }
    };
    let (auth_xdr, challenge) =
        stellar.prepare_earn(&wallet, change, seen.ledger).map_err(AuthError::Transfer)?;

    let row: MoveRow = sqlx::query_as(move_sql!(
        "INSERT INTO earn_moves (id, owner_id, request_id, wallet, kind, amount_units, everything, auth_xdr)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING",
        ""
    ))
    .bind(Uuid::new_v4())
    .bind(owner)
    .bind(input.request_id)
    .bind(&wallet)
    .bind(if input.kind == Kind::Deposit { "deposit" } else { "withdraw" })
    .bind(i64::try_from(amount).map_err(|_| invalid("earn_amount_invalid"))?)
    .bind(everything)
    .bind(&auth_xdr)
    .fetch_one(&state.pool)
    .await?;
    Ok(Json(PreparedMove {
        details: row.into(),
        public_key: passkey_request(&state, &keys, &challenge),
    }))
}

#[derive(sqlx::FromRow)]
struct Pending {
    wallet: String,
    kind: String,
    amount_units: i64,
    everything: bool,
    auth_xdr: String,
    settled: bool,
    expired: bool,
}

impl Pending {
    /// Rebuilt from what we stored, never from the browser.
    fn change(&self) -> EarnMove {
        match (self.kind.as_str(), self.everything) {
            ("deposit", _) => EarnMove::Deposit(self.amount_units.into()),
            (_, true) => EarnMove::WithdrawEverything,
            _ => EarnMove::Withdraw(self.amount_units.into()),
        }
    }
}

#[derive(Deserialize)]
pub(super) struct ApproveRequest {
    credential: PublicKeyCredential,
}

/// POST /earn/moves/{id}/approve — my one approval. Answers when the network
/// confirms, or `sending` if it is slow.
pub(super) async fn approve(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<ApproveRequest>,
) -> Result<Json<MoveView>, AuthError> {
    state.check_origin(&headers)?;
    let owner = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?
        .user_id;
    let pending: Pending = sqlx::query_as(
        "SELECT wallet, kind, amount_units, everything, auth_xdr,
                (claimed_at IS NOT NULL OR tx_hash IS NOT NULL) AS settled,
                created_at < now() - interval '10 minutes' AS expired
         FROM earn_moves WHERE id = $1 AND owner_id = $2",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::TransferNotFound)?;
    if pending.settled {
        return load(&state.pool, owner, id).await.map(Json); // done, or on its way
    }
    if pending.expired {
        return Err(AuthError::PaymentAuthInvalid);
    }
    let raw_id: &[u8] = input.credential.raw_id.as_ref();
    let passkey = owner_passkeys(&state.pool, owner)
        .await?
        .into_iter()
        .find(|passkey| passkey.cred_id().as_slice() == raw_id)
        .ok_or(AuthError::CredentialRejected)?;
    let challenge = transfer_challenge(&pending.auth_xdr).map_err(AuthError::Transfer)?;
    check_assertion(&input.credential, &passkey, &challenge, &state.allowed_origins)?;

    if claim(&state.pool, id).await? {
        // On its own task: closing the app must not cut a move in half.
        let task = {
            let state = state.clone();
            tokio::spawn(async move {
                match send(&state, id, &pending, &passkey, &input.credential).await {
                    Ok(hash) => Ok(settle(&state.pool, id, &hash).await?),
                    Err(SendFailure::Unknown) => {
                        tracing::warn!(earn_move = %id, "result unknown; left to the reconciler");
                        Ok(())
                    }
                    Err(SendFailure::NotSent(error)) => {
                        release(&state.pool, id).await?;
                        Err(error)
                    }
                }
            })
        };
        if let Ok(done) = tokio::time::timeout(ANSWER_WITHIN, task).await {
            done.unwrap_or(Ok(()))?;
        }
    }
    load(&state.pool, owner, id).await.map(Json)
}

/// Take the move, so two taps can't both send it. False when the other has it.
async fn claim(pool: &sqlx::PgPool, id: Uuid) -> Result<bool, AuthError> {
    sqlx::query(
        "UPDATE earn_moves SET claimed_at = now()
         WHERE id = $1 AND claimed_at IS NULL AND tx_hash IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await
    .map(|done| done.rows_affected() == 1)
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.is_unique_violation() => invalid("earn_busy"),
        _ => error.into(),
    })
}

async fn send(
    state: &AuthState,
    id: Uuid,
    pending: &Pending,
    passkey: &Passkey,
    credential: &PublicKeyCredential,
) -> Result<String, SendFailure> {
    let not_sent = |error| SendFailure::NotSent(AuthError::Transfer(error));
    let stellar = mainnet(state).map_err(SendFailure::NotSent)?;
    let entry = stellar
        .authorize_transfer(
            &pending.auth_xdr,
            passkey,
            &Assertion {
                authenticator_data: credential.response.authenticator_data.as_ref(),
                client_data_json: credential.response.client_data_json.as_ref(),
                signature_der: credential.response.signature.as_ref(),
            },
            OWNER_RULE,
        )
        .map_err(not_sent)?;

    let mut last = TransferError::Rejected;
    for _ in 0..SUBMIT_ATTEMPTS {
        let _turn = stellar.turn().await.map_err(not_sent)?;
        let (transaction, hash) = stellar
            .sponsor_earn(&pending.wallet, pending.change(), entry.clone())
            .await
            .map_err(not_sent)?;
        // Written before broadcasting, so the result can always be looked up.
        sqlx::query("UPDATE earn_moves SET submitted_hash = $2 WHERE id = $1")
            .bind(id)
            .bind(&hash)
            .execute(&state.pool)
            .await
            .map_err(|error| SendFailure::NotSent(error.into()))?;
        match stellar.broadcast(&transaction).await {
            Ok(()) => return Ok(hash),
            // The approval works once, so trying again can't do it twice.
            Err(error @ TransferError::Rejected) => last = error,
            Err(_) => return Err(SendFailure::Unknown),
        }
    }
    Err(not_sent(last))
}

async fn settle(pool: &sqlx::PgPool, id: Uuid, hash: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE earn_moves SET tx_hash = $2, landed_at = now() WHERE id = $1 AND tx_hash IS NULL",
    )
    .bind(id)
    .bind(hash)
    .execute(pool)
    .await?;
    Ok(())
}

/// It didn't happen: let it be tried again.
async fn release(pool: &sqlx::PgPool, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE earn_moves SET claimed_at = NULL, submitted_hash = NULL
         WHERE id = $1 AND tx_hash IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Settles moves whose answer was lost, and drops old unapproved ones.
pub(super) fn spawn_reconciler(state: Arc<AuthState>) {
    if state.stellar.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            if let Err(AuthError::Storage(error)) = reconcile(&state).await {
                tracing::warn!(%error, "earn reconcile failed");
            }
            tokio::time::sleep(RECONCILE_INTERVAL).await;
        }
    });
}

async fn reconcile(state: &AuthState) -> Result<(), AuthError> {
    let stellar = mainnet(state)?;
    sqlx::query(
        "DELETE FROM earn_moves
         WHERE claimed_at IS NULL AND tx_hash IS NULL AND created_at < now() - interval '1 day'",
    )
    .execute(&state.pool)
    .await?;
    // `stale`: well past the transaction's own validity.
    let rows: Vec<(Uuid, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, submitted_hash, claimed_at < now() - interval '6 minutes' FROM earn_moves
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
            (Some(true), Some(hash)) => settle(&state.pool, id, hash).await?,
            (Some(false), _) => release(&state.pool, id).await?,
            (None, _) if stale => release(&state.pool, id).await?,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::{Value, json};
    use sqlx::PgPool;

    use super::super::family::tests::{Device, Person, app, call, person, wallet};
    use super::*;
    use crate::stellar::Mainnet;

    async fn made(pool: &PgPool, owner: &Person, kind: &str, sent: bool) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO earn_moves (id, owner_id, request_id, wallet, kind, amount_units, auth_xdr, claimed_at)
             VALUES ($1, $2, $1, $3, $4, 50000000, 'x', CASE WHEN $5 THEN now() END)",
        )
        .bind(id).bind(owner.id).bind(&owner.wallet).bind(kind).bind(sent)
        .execute(pool).await.unwrap();
        id
    }

    #[test]
    fn earned_is_honest_about_losses_but_not_about_rounding() {
        assert_eq!(earned(105, 100), 5);
        assert_eq!(earned(999_999_999, 1_000_000_000), 0);
        assert_eq!(earned(990_000_000, 1_000_000_000), -10_000_000);
        // All taken out, with 5 of interest: still shows what I made.
        assert_eq!(earned(0, -5), 5);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn bad_requests_are_refused_before_anything_is_signed(pool: PgPool) {
        let app = app(&pool, None);
        let ada = person(&pool, "ada", &wallet(1), &Device::new()).await;
        let ask = |kind: &str, amount: &str| json!({ "request_id": Uuid::new_v4(), "kind": kind, "amount_usdc": amount });
        for (body, code) in [
            (ask("deposit", ""), "earn_amount_invalid"),
            (ask("deposit", "0"), "earn_amount_invalid"),
            (ask("deposit", "-5"), "earn_amount_invalid"),
            (ask("deposit", "abc"), "earn_amount_invalid"),
            (ask("deposit", "0.99"), "earn_deposit_too_small"),
            (ask("withdraw", "0"), "earn_amount_invalid"),
            // "Everything" only means something when taking out.
            (json!({ "request_id": Uuid::new_v4(), "kind": "deposit", "everything": true }), "earn_amount_invalid"),
        ] {
            assert_eq!(call(&app, &ada, "POST", "/earn/moves", body).await.1["error"], code);
        }
        for _ in 0..MAX_DEPOSITS_A_DAY {
            let id = made(&pool, &ada, "deposit", true).await;
            settle(&pool, id, &id.to_string()).await.unwrap();
        }
        assert_eq!(call(&app, &ada, "POST", "/earn/moves", ask("deposit", "5")).await.0, StatusCode::TOO_MANY_REQUESTS);
        // Never stuck inside: this only fails because there is no network here.
        let out = call(&app, &ada, "POST", "/earn/moves", ask("withdraw", "5")).await;
        assert_ne!(out.0, StatusCode::TOO_MANY_REQUESTS, "{out:?}");
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn moves_are_private_and_go_one_at_a_time(pool: PgPool) {
        let app = app(&pool, None);
        let ada = person(&pool, "ada", &wallet(1), &Device::new()).await;
        let eve = person(&pool, "eve", &wallet(2), &Device::new()).await;
        let (first, second) = (made(&pool, &ada, "deposit", false).await, made(&pool, &ada, "withdraw", false).await);
        let hers = made(&pool, &eve, "deposit", false).await;
        assert_eq!(call(&app, &eve, "GET", &format!("/earn/moves/{first}"), Value::Null).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, &ada, "GET", "/earn/moves", Value::Null).await.1, json!([]), "not approved yet");

        assert!(claim(&pool, first).await.ok().unwrap());
        assert!(!claim(&pool, first).await.ok().unwrap(), "a second tap");
        assert!(matches!(claim(&pool, second).await, Err(AuthError::TransferInvalid("earn_busy"))));
        assert!(claim(&pool, hers).await.ok().unwrap(), "other people don't wait for me");
        let view = call(&app, &ada, "GET", &format!("/earn/moves/{first}"), Value::Null).await.1;
        assert_eq!((&view["state"], &view["amount_usdc"]), (&json!("sending"), &json!("5")));

        settle(&pool, first, "hash").await.unwrap();
        release(&pool, first).await.unwrap(); // too late: it landed
        assert!(claim(&pool, second).await.ok().unwrap());
        release(&pool, second).await.unwrap();
        let list = call(&app, &ada, "GET", "/earn/moves", Value::Null).await.1;
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["state"], "done");
    }

    /// The whole feature against Blend's real code on Stellar's test network.
    /// Set up like `family`'s, with a pool in HIE_TEST_EARN_POOL.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    #[ignore = "uses the Stellar test network"]
    async fn the_test_network_takes_savings_in_and_gives_them_back(pool: PgPool) {
        assert_eq!(std::env::var("HIE_TEST_NETWORK").as_deref(), Ok("testnet"));
        let stellar = Mainnet::new("https://soroban-testnet.stellar.org").unwrap();
        let source = stellar.source_account.clone().unwrap();
        let mut key = Device::new();
        let hash = stellar.deploy_wallet(&key.passkey, &source).await.unwrap();
        let home = stellar.verify_wallet(&key.passkey, &hash).await.unwrap().contract_address;
        stellar.treasury_transfer(&home, 100_000_000).await.unwrap(); // 10 USDC
        let ada = person(&pool, "ada", &home, &key).await;
        let app = app(&pool, Some(stellar.clone()));

        let seen = call(&app, &ada, "GET", "/earn", Value::Null).await.1;
        assert_eq!((&seen["state"], &seen["value_usdc"], &seen["wallet_usdc"]), (&json!("open"), &json!("0"), &json!("10")), "{seen}");
        let ask = |kind: &str, amount: &str| json!({ "request_id": Uuid::new_v4(), "kind": kind, "amount_usdc": amount });
        assert_eq!(call(&app, &ada, "POST", "/earn/moves", ask("deposit", "11")).await.1["error"], "insufficient_balance");
        assert_eq!(call(&app, &ada, "POST", "/earn/moves", ask("withdraw", "1")).await.1["error"], "earn_not_enough");

        let everything = json!({ "request_id": Uuid::new_v4(), "kind": "withdraw", "everything": true });
        for (body, saved, left) in [
            (ask("deposit", "6"), 60_000_000, 40_000_000),
            (ask("withdraw", "2"), 40_000_000, 60_000_000),
            (everything, 0, 100_000_000),
        ] {
            let (status, prepared) = call(&app, &ada, "POST", "/earn/moves", body.clone()).await;
            assert_eq!(status, StatusCode::OK, "{prepared}");
            let again = call(&app, &ada, "POST", "/earn/moves", body).await.1;
            assert_eq!(again["publicKey"]["challenge"], prepared["publicKey"]["challenge"]);
            let id = prepared["move"]["id"].as_str().unwrap().to_owned();
            let approval = key.approve(&prepared["publicKey"]);
            let path = format!("/earn/moves/{id}/approve");
            // Two taps at once.
            let (one, two) = tokio::join!(
                call(&app, &ada, "POST", &path, approval.clone()),
                call(&app, &ada, "POST", &path, approval),
            );
            assert_eq!((one.0, two.0), (StatusCode::OK, StatusCode::OK), "{one:?} {two:?}");
            let mut view = one.1;
            for _ in 0..30 {
                if view["state"] == "done" { break; }
                tokio::time::sleep(Duration::from_secs(1)).await;
                view = call(&app, &ada, "GET", &format!("/earn/moves/{id}"), Value::Null).await.1;
            }
            assert_eq!(view["state"], "done", "{view}");
            let seen = stellar.savings_of(&home).await.unwrap();
            assert!((seen.value - saved).abs() <= 5 && (seen.wallet - left).abs() <= 5, "{seen:?}");
        }
    }
}
