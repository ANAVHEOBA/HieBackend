//! Family access: the owner lets another Hie user take USDC from their wallet,
//! up to a limit per day, week or month.
//!
//! The limit lives on the owner's smart wallet (see `stellar::family`), so
//! nothing here can let a member take more: these handlers only prepare what
//! someone approves with their passkey, and show what the network says.
//!
//! The owner's changes work like payments: `prepare_*` stores the exact change,
//! one approval sends it, and a reconciler settles any whose answer was lost.
//! What a member takes IS a payment (`hie_transfers`), approved and followed
//! through `transfers`.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use sqlx::types::Json as DbJson;
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential};

use super::{
    controller::AuthState,
    error::AuthError,
    offramp::{SendFailure, check_assertion, passkey_request},
    transfers::{self, PreparedTransfer, TransferDetails},
    wallet::format_usdc,
};
use crate::stellar::{
    Assertion, FamilyCall, Mainnet, OWNER_RULE, SUBMIT_ATTEMPTS, TransferError, TransferRequest,
    is_wallet_passkey, transfer_challenge, usdc_base_units,
};

/// One dollar.
const MIN_LIMIT_UNITS: i128 = 10_000_000;
/// The contract has no pause, but it takes a limit too small to be any use.
const PAUSED_LIMIT_UNITS: i128 = 1;
const MAX_MEMBERS: i64 = 5;
const MAX_NAME_CHARS: usize = 20;
/// The wallet takes 15 keys in a rule; nobody has this many devices.
const MAX_PASSKEYS: usize = 10;
/// Hie pays the network for every change.
const MAX_CHANGES_A_DAY: i64 = 20;
const MAX_UNSENT: i64 = 40;
const ANSWER_WITHIN: Duration = Duration::from_secs(8);
/// The list is still useful without live amounts, so don't wait long for them.
const FUNDS_WITHIN: Duration = Duration::from_secs(3);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

pub(super) fn invalid(code: &'static str) -> AuthError {
    AuthError::TransferInvalid(code)
}

pub(super) fn mainnet(state: &AuthState) -> Result<&Mainnet, AuthError> {
    state
        .stellar
        .as_ref()
        .ok_or(AuthError::Transfer(TransferError::SigningUnavailable))
}

/// The passkeys that can change the wallet itself.
pub(super) async fn owner_passkeys(pool: &sqlx::PgPool, owner: Uuid) -> Result<Vec<Passkey>, AuthError> {
    let passkeys: Vec<DbJson<Passkey>> = sqlx::query_scalar(
        "SELECT credential FROM passkeys WHERE user_id = $1 AND context_rule_id = 0",
    )
    .bind(owner)
    .fetch_all(pool)
    .await?;
    if passkeys.is_empty() {
        return Err(AuthError::PaymentAuthRequired);
    }
    Ok(passkeys.into_iter().map(|DbJson(passkey)| passkey).collect())
}

/// A member's passkeys that a wallet can check, oldest first, leaving out
/// `known`.
async fn member_passkeys(
    pool: &sqlx::PgPool,
    member: Uuid,
    known: &[Vec<u8>],
) -> Result<Vec<Passkey>, AuthError> {
    let passkeys: Vec<DbJson<Passkey>> = sqlx::query_scalar(
        "SELECT credential FROM passkeys
         WHERE user_id = $1 AND credential_id <> ALL($2)
         ORDER BY created_at, credential_id",
    )
    .bind(member)
    .bind(known)
    .fetch_all(pool)
    .await?;
    Ok(passkeys
        .into_iter()
        .map(|DbJson(passkey)| passkey)
        .filter(is_wallet_passkey)
        .take(MAX_PASSKEYS.saturating_sub(known.len()))
        .collect())
}

fn ids(passkeys: &[Passkey]) -> Vec<Vec<u8>> {
    passkeys.iter().map(|passkey| passkey.cred_id().to_vec()).collect()
}

// --- What the app shows ------------------------------------------------------

#[derive(sqlx::FromRow)]
struct AccessRow {
    id: Uuid,
    mine: bool,
    tag: Option<String>,
    name: Option<String>,
    owner_wallet: String,
    limit_units: i64,
    period_days: i32,
    rule_id: Option<i64>,
    state: String,
    new_passkeys: bool,
}

#[derive(Serialize)]
pub(super) struct AccessView {
    id: Uuid,
    /// The other person.
    tag: Option<String>,
    /// What I call them. Only ever shown to me, so null in `receiving`.
    name: Option<String>,
    /// "adding", "active" or "paused".
    state: String,
    limit_usdc: String,
    period_days: i32,
    /// These three are null while the network can't be reached.
    spent_usdc: Option<String>,
    /// What can be taken now: what is left of the limit, or of the wallet.
    available_usdc: Option<String>,
    /// About when some of the limit comes back.
    more_at_unix: Option<i64>,
    /// The member has a passkey the owner hasn't allowed yet.
    new_passkeys: bool,
}

#[derive(Serialize)]
pub(super) struct Family {
    /// People who can take from my wallet.
    giving: Vec<AccessView>,
    /// Wallets I can take from.
    receiving: Vec<AccessView>,
}

/// GET /family
pub(super) async fn list(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Family>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let rows: Vec<AccessRow> = sqlx::query_as(
        "SELECT a.id, a.owner_id = $1 AS mine, u.username AS tag,
                CASE WHEN a.owner_id = $1 THEN a.member_name END AS name, a.owner_wallet, a.limit_units,
                a.period_days, a.rule_id, a.state,
                EXISTS (SELECT 1 FROM passkeys p
                        WHERE p.user_id = a.member_id AND p.credential_id <> ALL(a.credential_ids))
                  AS new_passkeys
         FROM family_access a
         JOIN users u ON u.id = CASE WHEN a.owner_id = $1 THEN a.member_id ELSE a.owner_id END
         WHERE (a.owner_id = $1 AND a.state IN ('adding', 'active', 'paused'))
            OR (a.member_id = $1 AND a.state IN ('active', 'paused'))
         ORDER BY a.created_at LIMIT 50",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;

    let on_chain: Vec<(&str, u32)> = rows
        .iter()
        .filter_map(|row| Some((row.owner_wallet.as_str(), u32::try_from(row.rule_id?).ok()?)))
        .collect();
    let funds = match &state.stellar {
        Some(stellar) if !on_chain.is_empty() => {
            match tokio::time::timeout(FUNDS_WITHIN, stellar.family_funds(&on_chain)).await {
                Ok(Ok((funds, _))) => funds,
                _ => vec![],
            }
        }
        _ => vec![],
    };
    let mut funds = funds.into_iter();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    let mut family = Family { giving: vec![], receiving: vec![] };
    for row in rows {
        // `funds` is in the order of the rows that have a rule.
        let live = row.rule_id.and_then(|_| funds.next());
        let allowance = live.as_ref().and_then(|live| live.allowance.as_ref());
        let paused = row.state == "paused";
        let limit = match allowance {
            Some(allowance) if !paused => allowance.limit,
            _ => row.limit_units.into(),
        };
        let view = AccessView {
            id: row.id,
            tag: row.tag,
            name: row.name,
            limit_usdc: format_usdc(limit),
            period_days: row.period_days,
            spent_usdc: allowance.map(|allowance| format_usdc(allowance.spent)),
            available_usdc: match (&live, allowance) {
                _ if paused => Some(format_usdc(0)),
                (Some(live), Some(allowance)) => {
                    Some(format_usdc(allowance.remaining().min(live.balance)))
                }
                _ => None,
            },
            more_at_unix: allowance
                .and_then(|allowance| allowance.frees_in)
                .map(|ledgers| now + i64::from(ledgers) * crate::stellar::SECONDS_PER_LEDGER),
            new_passkeys: row.new_passkeys,
            state: row.state,
        };
        if row.mine { &mut family.giving } else { &mut family.receiving }.push(view);
    }
    Ok(Json(family))
}

// --- The owner's changes -----------------------------------------------------

#[derive(Serialize)]
pub(super) struct ChangeView {
    id: Uuid,
    access_id: Uuid,
    kind: String,
    /// "unsent", "sending" or "done".
    state: &'static str,
}

#[derive(Serialize)]
pub(super) struct PreparedChange {
    change: ChangeView,
    #[serde(rename = "publicKey")]
    public_key: serde_json::Value,
}

async fn load_change(
    pool: &sqlx::PgPool,
    owner: Uuid,
    id: Uuid,
) -> Result<ChangeView, AuthError> {
    let (access_id, kind, claimed, done): (Uuid, String, bool, bool) = sqlx::query_as(
        "SELECT c.access_id, c.kind, c.claimed_at IS NOT NULL, c.tx_hash IS NOT NULL
         FROM family_changes c JOIN family_access a ON a.id = c.access_id
         WHERE c.id = $1 AND a.owner_id = $2",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(pool)
    .await?
    .ok_or(AuthError::TransferNotFound)?;
    let state = match (done, claimed) {
        (true, _) => "done",
        (_, true) => "sending",
        _ => "unsent",
    };
    Ok(ChangeView { id, access_id, kind, state })
}

/// GET /family/changes/{id} — for following one the network was slow with.
pub(super) async fn get_change(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<ChangeView>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    load_change(&state.pool, user.user_id, id).await.map(Json)
}

/// Stop runaway spending of Hie's network fees. Stopping someone is never held
/// back by this.
async fn check_rate(pool: &sqlx::PgPool, owner: Uuid) -> Result<(), AuthError> {
    let (unsent, sent): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE c.claimed_at IS NULL AND c.created_at > now() - interval '10 minutes'),
                count(*) FILTER (WHERE c.claimed_at IS NOT NULL)
         FROM family_changes c JOIN family_access a ON a.id = c.access_id
         WHERE a.owner_id = $1 AND c.created_at > now() - interval '1 day'",
    )
    .bind(owner)
    .fetch_one(pool)
    .await?;
    if unsent >= MAX_UNSENT || sent >= MAX_CHANGES_A_DAY {
        return Err(AuthError::TransferRateLimited);
    }
    Ok(())
}

fn limit_units(amount: &str) -> Result<i64, AuthError> {
    usdc_base_units(amount)
        .filter(|units| *units >= MIN_LIMIT_UNITS)
        .and_then(|units| i64::try_from(units).ok())
        .ok_or(invalid("family_limit_invalid"))
}

/// What the owner calls someone, like "Mum". Empty means just their tag.
fn member_name(name: &str) -> Result<Option<String>, AuthError> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(invalid("family_name_invalid"));
    }
    Ok((!name.is_empty()).then_some(name))
}

#[derive(Deserialize)]
pub(super) struct NameRequest {
    name: String,
}

/// POST /family/{id}/name — what I call them. Stays in Hie: it never goes on
/// the network, so it needs no approval.
pub(super) async fn rename(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<NameRequest>,
) -> Result<StatusCode, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let renamed = sqlx::query(
        "UPDATE family_access SET member_name = $3
         WHERE id = $1 AND owner_id = $2 AND state IN ('adding', 'active', 'paused')",
    )
    .bind(id)
    .bind(user.user_id)
    .bind(member_name(&input.name)?)
    .execute(&state.pool)
    .await?;
    if renamed.rows_affected() == 0 {
        return Err(AuthError::TransferNotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct AddRequest {
    tag: String,
    /// Decimal USDC, as typed.
    limit_usdc: String,
    /// 1, 7 or 30.
    period_days: i32,
    #[serde(default)]
    name: String,
}

/// POST /family/prepare — let someone take from my wallet. Nothing changes
/// until I approve it.
pub(super) async fn prepare_add(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<AddRequest>,
) -> Result<Json<PreparedChange>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let limit = limit_units(&input.limit_usdc)?;
    let name = member_name(&input.name)?;
    if ![1, 7, 30].contains(&input.period_days) {
        return Err(invalid("family_period_invalid"));
    }
    let wallet = user.wallet_contract.ok_or(AuthError::WalletNotLinked)?;

    // They need a wallet of their own for the money to go to.
    let (member, already, members): (Uuid, bool, i64) = sqlx::query_as(
        "SELECT u.id,
                EXISTS (SELECT 1 FROM family_access a WHERE a.owner_id = $2 AND a.member_id = u.id
                        AND a.state IN ('adding', 'active', 'paused')),
                (SELECT count(*) FROM family_access a WHERE a.owner_id = $2
                   AND a.state IN ('adding', 'active', 'paused'))
         FROM users u JOIN stellar_wallets w ON w.user_id = u.id
         WHERE lower(u.username) = lower($1)",
    )
    .bind(transfers::clean_tag(&input.tag))
    .bind(user.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::UsernameNotFound)?;
    if member == user.user_id {
        return Err(invalid("own_tag"));
    }
    if already {
        return Err(invalid("family_already_added"));
    }
    if members >= MAX_MEMBERS {
        return Err(invalid("family_full"));
    }

    let stellar = mainnet(&state)?;
    let ((), owner_keys, passkeys) = tokio::try_join!(
        check_rate(&state.pool, user.user_id),
        owner_passkeys(&state.pool, user.user_id),
        member_passkeys(&state.pool, member, &[]),
    )?;
    if passkeys.is_empty() {
        return Err(invalid("family_no_passkey"));
    }
    let call = FamilyCall::Add {
        passkeys: &passkeys,
        limit: limit.into(),
        period_days: input.period_days as u32,
    };
    let (auth_xdr, challenge) =
        stellar.prepare_family_call(&wallet, &call).await.map_err(AuthError::Transfer)?;

    let (access_id, id) = (Uuid::new_v4(), Uuid::new_v4());
    // One statement, so there is never one without the other.
    sqlx::query(
        "WITH access AS (
           INSERT INTO family_access
             (id, owner_id, member_id, owner_wallet, limit_units, period_days, credential_ids,
              member_name)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $10) RETURNING id)
         INSERT INTO family_changes (id, access_id, kind, auth_xdr)
         SELECT $8, id, 'add', $9 FROM access",
    )
    .bind(access_id)
    .bind(user.user_id)
    .bind(member)
    .bind(&wallet)
    .bind(limit)
    .bind(input.period_days)
    .bind(ids(&passkeys))
    .bind(id)
    .bind(&auth_xdr)
    .bind(name)
    .execute(&state.pool)
    .await?;
    Ok(Json(PreparedChange {
        change: ChangeView { id, access_id, kind: "add".into(), state: "unsent" },
        public_key: passkey_request(&state, &owner_keys, &challenge),
    }))
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(super) enum ChangeRequest {
    Limit { limit_usdc: String },
    /// They can take nothing until I resume. What they already took still counts.
    Pause,
    Resume,
    /// Allow passkeys they have made since.
    Passkeys,
    /// For good. Adding them again starts a new limit.
    Remove,
}

#[derive(sqlx::FromRow)]
struct Access {
    member_id: Uuid,
    owner_wallet: String,
    limit_units: i64,
    credential_ids: Vec<Vec<u8>>,
    rule_id: Option<i64>,
    state: String,
}

/// The wallet's number for the rule, while there is one.
fn live_rule(rule_id: Option<i64>, state: &str) -> Result<u32, AuthError> {
    rule_id
        .filter(|_| matches!(state, "active" | "paused"))
        .and_then(|rule| u32::try_from(rule).ok())
        .ok_or(AuthError::Transfer(TransferError::AccessEnded))
}

/// POST /family/{id}/changes — change someone's access. Nothing changes until
/// I approve it.
pub(super) async fn prepare_change(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(access_id): Path<Uuid>,
    Json(input): Json<ChangeRequest>,
) -> Result<Json<PreparedChange>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let access: Access = sqlx::query_as(
        "SELECT member_id, owner_wallet, limit_units, credential_ids, rule_id, state
         FROM family_access WHERE id = $1 AND owner_id = $2 AND state <> 'draft'",
    )
    .bind(access_id)
    .bind(user.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::TransferNotFound)?;
    if access.state == "adding" {
        return Err(invalid("family_busy"));
    }
    let rule = live_rule(access.rule_id, &access.state)?;
    let paused = access.state == "paused";

    let mut new_limit = None;
    let mut new_passkeys = vec![];
    let (kind, call) = match &input {
        ChangeRequest::Limit { limit_usdc } => {
            if paused {
                // It would quietly let them take money again.
                return Err(invalid("family_paused"));
            }
            let limit = limit_units(limit_usdc)?;
            new_limit = Some(limit);
            ("limit", FamilyCall::SetLimit { rule, limit: limit.into() })
        }
        ChangeRequest::Pause if paused => return Err(invalid("family_paused")),
        ChangeRequest::Pause => ("pause", FamilyCall::SetLimit { rule, limit: PAUSED_LIMIT_UNITS }),
        ChangeRequest::Resume if !paused => return Err(invalid("family_not_paused")),
        ChangeRequest::Resume => {
            ("resume", FamilyCall::SetLimit { rule, limit: access.limit_units.into() })
        }
        ChangeRequest::Passkeys => {
            new_passkeys =
                member_passkeys(&state.pool, access.member_id, &access.credential_ids).await?;
            if new_passkeys.is_empty() {
                return Err(invalid("family_no_new_passkey"));
            }
            ("passkeys", FamilyCall::AddPasskeys { rule, passkeys: &new_passkeys })
        }
        ChangeRequest::Remove => ("remove", FamilyCall::Remove { rule }),
    };
    if !matches!(kind, "pause" | "remove") {
        check_rate(&state.pool, user.user_id).await?;
    }
    let stellar = mainnet(&state)?;
    let (owner_keys, (auth_xdr, challenge)) = tokio::try_join!(
        owner_passkeys(&state.pool, user.user_id),
        async {
            stellar
                .prepare_family_call(&access.owner_wallet, &call)
                .await
                .map_err(AuthError::Transfer)
        },
    )?;

    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO family_changes (id, access_id, kind, limit_units, credential_ids, auth_xdr)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(access_id)
    .bind(kind)
    .bind(new_limit)
    .bind((kind == "passkeys").then(|| ids(&new_passkeys)))
    .bind(&auth_xdr)
    .execute(&state.pool)
    .await?;
    Ok(Json(PreparedChange {
        change: ChangeView { id, access_id, kind: kind.into(), state: "unsent" },
        public_key: passkey_request(&state, &owner_keys, &challenge),
    }))
}

#[derive(sqlx::FromRow)]
struct Pending {
    access_id: Uuid,
    kind: String,
    auth_xdr: String,
    owner_wallet: String,
    /// The limit this change sets, or the one to go back to.
    limit_units: i64,
    period_days: i32,
    rule_id: Option<i64>,
    access_state: String,
    credential_ids: Vec<Vec<u8>>,
    settled: bool,
    expired: bool,
}

impl Pending {
    /// Rebuild the change from what we stored, never from the browser.
    fn call<'a>(&self, passkeys: &'a [Passkey]) -> Result<FamilyCall<'a>, AuthError> {
        let limit = self.limit_units.into();
        if self.kind == "add" {
            return Ok(FamilyCall::Add { passkeys, limit, period_days: self.period_days as u32 });
        }
        let rule = live_rule(self.rule_id, &self.access_state)?;
        Ok(match self.kind.as_str() {
            "pause" => FamilyCall::SetLimit { rule, limit: PAUSED_LIMIT_UNITS },
            "passkeys" => FamilyCall::AddPasskeys { rule, passkeys },
            "remove" => FamilyCall::Remove { rule },
            _ => FamilyCall::SetLimit { rule, limit },
        })
    }
}

#[derive(Deserialize)]
pub(super) struct ApproveRequest {
    credential: PublicKeyCredential,
}

/// POST /family/changes/{id}/approve — the owner's one approval. Answers when
/// the network confirms, or `sending` if it is slow.
pub(super) async fn approve(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<ApproveRequest>,
) -> Result<Json<ChangeView>, AuthError> {
    state.check_origin(&headers)?;
    let owner = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?
        .user_id;
    let pending: Pending = sqlx::query_as(
        "SELECT c.access_id, c.kind, c.auth_xdr, a.owner_wallet,
                coalesce(c.limit_units, a.limit_units) AS limit_units, a.period_days, a.rule_id,
                a.state AS access_state, coalesce(c.credential_ids, a.credential_ids) AS credential_ids,
                (c.claimed_at IS NOT NULL OR c.tx_hash IS NOT NULL) AS settled,
                c.created_at < now() - interval '10 minutes' AS expired
         FROM family_changes c JOIN family_access a ON a.id = c.access_id
         WHERE c.id = $1 AND a.owner_id = $2",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::TransferNotFound)?;
    if pending.settled {
        return load_change(&state.pool, owner, id).await.map(Json); // done, or on its way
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

    if claim(&state.pool, id, &pending).await? {
        // On its own task: closing the app must not cut a change in half.
        let task = {
            let state = state.clone();
            tokio::spawn(async move {
                match send_change(&state, id, &pending, &passkey, &input.credential).await {
                    Ok(hash) => settle(&state, id, &pending.kind, &hash).await,
                    Err(SendFailure::Unknown) => {
                        tracing::warn!(change = %id, "result unknown; left to the reconciler");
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
    load_change(&state.pool, owner, id).await.map(Json)
}

/// Take the change, so two taps can't both send it. The unique indexes settle
/// races between two changes, or between adding the same person twice.
async fn claim(pool: &sqlx::PgPool, id: Uuid, pending: &Pending) -> Result<bool, AuthError> {
    let taken = |code: &'static str| {
        move |error: sqlx::Error| match &error {
            sqlx::Error::Database(database) if database.is_unique_violation() => invalid(code),
            _ => error.into(),
        }
    };
    let mut tx = pool.begin().await?;
    let claimed = sqlx::query(
        "UPDATE family_changes SET claimed_at = now()
         WHERE id = $1 AND claimed_at IS NULL AND tx_hash IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(taken("family_busy"))?
    .rows_affected();
    if claimed == 0 {
        return Ok(false); // the other tap has it
    }
    // The access must still be as it was when this was approved.
    let next = if pending.kind == "add" { "adding" } else { &pending.access_state };
    let unchanged =
        sqlx::query("UPDATE family_access SET state = $3 WHERE id = $1 AND state = $2")
            .bind(pending.access_id)
            .bind(&pending.access_state)
            .bind(next)
            .execute(&mut *tx)
            .await
            .map_err(taken("family_already_added"))?
            .rows_affected();
    if unchanged == 0 {
        return Err(AuthError::Transfer(TransferError::AccessEnded));
    }
    tx.commit().await?;
    Ok(true)
}

async fn send_change(
    state: &AuthState,
    id: Uuid,
    pending: &Pending,
    passkey: &Passkey,
    credential: &PublicKeyCredential,
) -> Result<String, SendFailure> {
    let not_sent = |error| SendFailure::NotSent(AuthError::Transfer(error));
    let stellar = mainnet(state).map_err(SendFailure::NotSent)?;
    let passkeys: Vec<DbJson<Passkey>> = sqlx::query_scalar(
        "SELECT credential FROM passkeys WHERE credential_id = ANY($1)
         ORDER BY created_at, credential_id",
    )
    .bind(&pending.credential_ids)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| SendFailure::NotSent(error.into()))?;
    let passkeys: Vec<Passkey> = passkeys.into_iter().map(|DbJson(passkey)| passkey).collect();
    let call = pending.call(&passkeys).map_err(SendFailure::NotSent)?;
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
            .sponsor_family_call(&pending.owner_wallet, &call, entry.clone())
            .await
            .map_err(not_sent)?;
        // Written before broadcasting, so the result can always be looked up.
        sqlx::query("UPDATE family_changes SET submitted_hash = $2 WHERE id = $1")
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

/// The change landed: record what it did. Safe to repeat.
async fn settle(state: &AuthState, id: Uuid, kind: &str, hash: &str) -> Result<(), AuthError> {
    let mut rule = None;
    if kind == "add" {
        // Only the network knows the number it gave the rule. A server can be a
        // moment behind the one that told us it landed.
        let stellar = mainnet(state)?;
        for _ in 0..10 {
            rule = stellar.added_rule(hash).await.map(i64::from);
            if rule.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        if rule.is_none() {
            tracing::warn!(change = %id, "rule number not visible yet; left to the reconciler");
            return Ok(());
        }
    }
    sqlx::query(
        "WITH change AS (
           UPDATE family_changes SET tx_hash = $2, landed_at = now()
           WHERE id = $1 AND tx_hash IS NULL
           RETURNING access_id, kind, limit_units, credential_ids)
         UPDATE family_access a SET
           -- A slower change must not bring back someone removed meanwhile.
           state = CASE WHEN a.state = 'removed' THEN 'removed'
                   ELSE CASE change.kind WHEN 'add' THEN 'active' WHEN 'resume' THEN 'active'
                     WHEN 'pause' THEN 'paused' WHEN 'remove' THEN 'removed' ELSE a.state END END,
           rule_id = coalesce($3, a.rule_id),
           limit_units = coalesce(change.limit_units, a.limit_units),
           credential_ids = a.credential_ids || coalesce(change.credential_ids, '{}')
         FROM change WHERE a.id = change.access_id",
    )
    .bind(id)
    .bind(hash)
    .bind(rule)
    .execute(&state.pool)
    .await?;
    Ok(())
}

/// The change didn't happen: let it be tried again.
async fn release(pool: &sqlx::PgPool, id: Uuid) -> Result<(), AuthError> {
    sqlx::query(
        "WITH change AS (
           UPDATE family_changes SET claimed_at = NULL, submitted_hash = NULL
           WHERE id = $1 AND tx_hash IS NULL RETURNING access_id)
         UPDATE family_access a SET state = 'draft' FROM change
         WHERE a.id = change.access_id AND a.state = 'adding'",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Settles changes whose answer was lost, and drops old unapproved ones.
pub(super) fn spawn_reconciler(state: Arc<AuthState>) {
    if state.stellar.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            if let Err(AuthError::Storage(error)) = reconcile(&state).await {
                tracing::warn!(%error, "family change reconcile failed");
            }
            tokio::time::sleep(RECONCILE_INTERVAL).await;
        }
    });
}

async fn reconcile(state: &AuthState) -> Result<(), AuthError> {
    let stellar = mainnet(state)?;
    sqlx::query(
        "DELETE FROM family_changes
         WHERE claimed_at IS NULL AND tx_hash IS NULL AND created_at < now() - interval '1 day'",
    )
    .execute(&state.pool)
    .await?;
    sqlx::query(
        "DELETE FROM family_access
         WHERE state = 'draft' AND created_at < now() - interval '1 day'",
    )
    .execute(&state.pool)
    .await?;
    // `stale`: well past the transaction's own validity.
    let rows: Vec<(Uuid, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, kind, submitted_hash, claimed_at < now() - interval '6 minutes'
         FROM family_changes
         WHERE claimed_at < now() - interval '90 seconds' AND tx_hash IS NULL
         ORDER BY claimed_at LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await?;
    for (id, kind, hash, stale) in rows {
        let outcome = match &hash {
            Some(hash) => match stellar.transfer_outcome(hash).await {
                Ok(outcome) => outcome,
                Err(_) => continue, // can't tell yet; ask again next pass
            },
            None => None,
        };
        match (outcome, &hash) {
            (Some(true), Some(hash)) => settle(state, id, &kind, hash).await?,
            (Some(false), _) => release(&state.pool, id).await?,
            (None, _) if stale => release(&state.pool, id).await?,
            _ => {}
        }
    }
    Ok(())
}

// --- The member's side -------------------------------------------------------

#[derive(sqlx::FromRow)]
struct Source {
    owner_id: Uuid,
    owner_wallet: String,
    rule_id: Option<i64>,
    state: String,
    member_wallet: Option<String>,
    unsent: i64,
}

/// POST /family/{id}/take — move money from the owner's wallet to mine. The
/// answer is a payment like any other: approve it at /transfers/{id}/send.
pub(super) async fn prepare_take(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(access_id): Path<Uuid>,
    Json(input): Json<TransferDetails>,
) -> Result<Json<PreparedTransfer>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let details = input.check()?;
    let (source, passkeys) = tokio::try_join!(
        sqlx::query_as::<_, Source>(
            "SELECT a.owner_id, a.owner_wallet, a.rule_id, a.state,
                    w.contract_address AS member_wallet,
                    (SELECT count(*) FROM hie_transfers t
                     WHERE t.family_id = a.id AND t.tx_hash IS NULL
                       AND t.created_at > now() - interval '10 minutes') AS unsent
             FROM family_access a
             LEFT JOIN stellar_wallets w ON w.user_id = a.member_id
             WHERE a.id = $1 AND a.member_id = $2 AND a.state IN ('active', 'paused', 'removed')",
        )
        .bind(access_id)
        .bind(user.user_id)
        .fetch_optional(&state.pool),
        // Only the ones the owner allowed: the wallet refuses any other.
        sqlx::query_scalar::<_, DbJson<Passkey>>(
            "SELECT p.credential FROM passkeys p JOIN family_access a ON a.id = $1
             WHERE p.user_id = $2 AND p.credential_id = ANY(a.credential_ids)",
        )
        .bind(access_id)
        .bind(user.user_id)
        .fetch_all(&state.pool),
    )?;
    let source = source.ok_or(AuthError::TransferNotFound)?;
    let rule = live_rule(source.rule_id, &source.state)?;
    if source.state == "paused" {
        return Err(invalid("family_paused"));
    }
    let member_wallet = source.member_wallet.ok_or(AuthError::WalletNotLinked)?;
    if passkeys.is_empty() {
        return Err(invalid("family_passkey_not_allowed"));
    }
    if source.unsent >= MAX_UNSENT {
        return Err(AuthError::TransferRateLimited);
    }

    // The limit, the balance and the latest ledger come in one request.
    let stellar = mainnet(&state)?;
    let (funds, latest) = stellar
        .family_funds(&[(&source.owner_wallet, rule)])
        .await
        .map_err(AuthError::Transfer)?;
    let funds = &funds[0];
    let allowance = funds
        .allowance
        .as_ref()
        .ok_or(AuthError::Transfer(TransferError::AccessEnded))?;
    if details.units > allowance.remaining() {
        return Err(AuthError::Transfer(TransferError::LimitReached));
    }
    if details.units > funds.balance {
        return Err(invalid("family_balance_low"));
    }
    let (auth_xdr, challenge) = stellar
        .prepare_transfer_at(
            &TransferRequest {
                wallet_contract: &source.owner_wallet,
                destination: &member_wallet,
                amount: details.units,
                rule,
            },
            latest,
        )
        .map_err(AuthError::Transfer)?;

    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO hie_transfers
           (id, sender_id, recipient_id, sender_wallet, recipient_wallet, amount_units, note,
            auth_xdr, family_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(source.owner_id)
    .bind(user.user_id)
    .bind(&source.owner_wallet)
    .bind(&member_wallet)
    .bind(details.stored_units)
    .bind(&details.note)
    .bind(&auth_xdr)
    .bind(access_id)
    .execute(&state.pool)
    .await?;
    let passkeys: Vec<Passkey> = passkeys.into_iter().map(|DbJson(passkey)| passkey).collect();
    Ok(Json(PreparedTransfer {
        transfer: transfers::load(&state.pool, user.user_id, id).await?,
        public_key: passkey_request(&state, &passkeys, &challenge),
    }))
}

#[cfg(test)]
pub(super) mod tests {
    use std::time::Instant;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use sqlx::PgPool;
    use tower::ServiceExt;
    use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
    use webauthn_rs::prelude::{Url, WebauthnBuilder};

    use super::*;

    /// With the slash that the software passkey signs, unlike a browser.
    const ORIGIN: &str = "https://hie.example/";

    pub(in crate::auth) struct Device {
        key: SoftPasskey,
        pub(in crate::auth) passkey: Passkey,
    }

    impl Device {
        pub(in crate::auth) fn new() -> Self {
            let origin = Url::parse(ORIGIN).unwrap();
            let webauthn = WebauthnBuilder::new("hie.example", &origin).unwrap().build().unwrap();
            let (options, state) =
                webauthn.start_passkey_registration(Uuid::new_v4(), "t", "t", None).unwrap();
            let mut key = SoftPasskey::new(true);
            let made = key.do_registration(origin, options).unwrap();
            let passkey = webauthn.finish_passkey_registration(&made, &state).unwrap();
            Self { key, passkey }
        }

        /// Face ID on what the server sent.
        pub(in crate::auth) fn approve(&mut self, options: &Value) -> Value {
            let mut options = options.clone();
            // Like a phone: use this device's key if the server allows it.
            let mine = URL.encode(self.passkey.cred_id());
            options["allowCredentials"].as_array_mut().unwrap().retain(|key| key["id"] == *mine);
            assert_eq!(options["allowCredentials"].as_array().unwrap().len(), 1, "not offered this device");
            let options = serde_json::from_value(json!({ "publicKey": options })).unwrap();
            let signed = self.key.do_authentication(Url::parse(ORIGIN).unwrap(), options).unwrap();
            json!({ "credential": signed })
        }
    }

    /// One passkey pays from every address of ours, and from nobody else's.
    #[test]
    fn the_same_passkey_approves_on_each_of_our_addresses() {
        use webauthn_authenticator_rs::AuthenticatorBackend;
        let mut device = Device::new();
        let ours = [ORIGIN.to_owned(), "https://hie-two.example/".to_owned()];
        let challenge = [7; 32];
        let mut from = |origin: &str, challenge: &[u8; 32]| {
            let options = serde_json::from_value(json!({
                "challenge": URL.encode(challenge), "rpId": "hie.example", "userVerification": "required",
                "allowCredentials": [{ "type": "public-key", "id": URL.encode(device.passkey.cred_id()) }],
            }))
            .unwrap();
            let signed = device.key.perform_auth(Url::parse(origin).unwrap(), options, 1000).unwrap();
            check_assertion(&signed, &device.passkey, &[7; 32], &ours)
        };
        assert!(from(&ours[0], &challenge).is_ok());
        assert!(from(&ours[1], &challenge).is_ok());
        assert!(matches!(from("https://evil.example/", &challenge), Err(AuthError::CredentialRejected)));
        assert!(matches!(from("https://hie-two.example.evil.example/", &challenge), Err(AuthError::CredentialRejected)));
        assert!(matches!(from(&ours[1], &[8; 32]), Err(AuthError::PaymentAuthInvalid)));
    }

    use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD as URL};

    pub(in crate::auth) struct Person {
        pub(in crate::auth) id: Uuid,
        cookie: String,
        pub(in crate::auth) wallet: String,
    }

    pub(in crate::auth) async fn person(pool: &PgPool, tag: &str, wallet: &str, device: &Device) -> Person {
        let (id, token) = (Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("INSERT INTO users (id, google_subject, username) VALUES ($1, $2, $3)")
            .bind(id).bind(id.to_string()).bind(tag).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + INTERVAL '1 hour')")
            .bind(Sha256::digest(token.as_bytes()).as_slice()).bind(id).execute(pool).await.unwrap();
        add_device(pool, id, device).await;
        sqlx::query("INSERT INTO stellar_wallets (user_id, credential_id, contract_address, deployment_hash, verified_ledger) VALUES ($1, $2, $3, $4, 1)")
            .bind(id).bind(device.passkey.cred_id().as_slice()).bind(wallet).bind(id.simple().to_string())
            .execute(pool).await.unwrap();
        Person { id, cookie: format!("__Host-hie-session={token}"), wallet: wallet.into() }
    }

    async fn add_device(pool: &PgPool, user: Uuid, device: &Device) {
        sqlx::query("INSERT INTO passkeys (credential_id, user_id, credential) VALUES ($1, $2, $3)")
            .bind(device.passkey.cred_id().as_slice()).bind(user).bind(DbJson(&device.passkey))
            .execute(pool).await.unwrap();
    }

    pub(in crate::auth) async fn call(app: &Router, who: &Person, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let started = Instant::now();
        let request = Request::builder().method(method).uri(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &who.cookie)
            .body(Body::from(body.to_string())).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        println!("{:>6} ms  {method} {} -> {status} {}", started.elapsed().as_millis(),
            path.split('/').filter(|part| part.len() < 30).collect::<Vec<_>>().join("/"),
            answer["error"].as_str().unwrap_or(""));
        (status, answer)
    }

    pub(in crate::auth) fn wallet(seed: u8) -> String {
        stellar_xdr::ContractId(stellar_xdr::Hash([seed; 32])).to_string()
    }

    pub(in crate::auth) fn app(pool: &PgPool, stellar: Option<Mainnet>) -> Router {
        super::super::routes::router(auth(pool, stellar))
    }

    pub(in crate::auth) fn auth(pool: &PgPool, stellar: Option<Mainnet>) -> AuthState {
        let webauthn = WebauthnBuilder::new("hie.example", &Url::parse(ORIGIN).unwrap()).unwrap().build().unwrap();
        AuthState {
            service: super::super::service::AuthService::new(pool.clone(), webauthn),
            pool: pool.clone(),
            stellar,
            google: None,
            rp_id: "hie.example".into(),
            allowed_origins: vec![ORIGIN.into()],
            secure_cookie: true,
        }
    }

    /// Access as it is once the network has it.
    async fn access(pool: &PgPool, owner: &Person, member: &Person, state: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO family_access (id, owner_id, member_id, owner_wallet, limit_units, period_days, credential_ids, rule_id, state)
             VALUES ($1, $2, $3, $4, 500000000, 7,
                     ARRAY(SELECT credential_id FROM passkeys WHERE user_id = $3), 2, $5)",
        )
        .bind(id).bind(owner.id).bind(member.id).bind(&owner.wallet).bind(state)
        .execute(pool).await.unwrap();
        id
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn bad_requests_are_refused_before_anything_is_signed(pool: PgPool) {
        let app = app(&pool, None);
        let (ada, mum) = (Device::new(), Device::new());
        let ada = person(&pool, "ada", &wallet(1), &ada).await;
        let mum = person(&pool, "mum", &wallet(2), &mum).await;
        let add = |tag: &str, limit: &str, days: i32| json!({ "tag": tag, "limit_usdc": limit, "period_days": days });
        for (body, code) in [
            (add("mum", "0", 7), "family_limit_invalid"),
            (add("mum", "0.99", 7), "family_limit_invalid"),
            (add("mum", "-5", 7), "family_limit_invalid"),
            (add("mum", "9999999999999", 7), "family_limit_invalid"),
            (add("mum", "50", 14), "family_period_invalid"),
            (add("@ADA", "50", 7), "own_tag"),
            (add("nobody", "50", 7), "username_not_found"),
        ] {
            assert_eq!(call(&app, &ada, "POST", "/family/prepare", body).await.1["error"], code);
        }
        let id = access(&pool, &ada, &mum, "active").await;
        let (_, again) = call(&app, &ada, "POST", "/family/prepare", add("mum", "50", 7)).await;
        assert_eq!(again["error"], "family_already_added");
        for seed in 10..14 {
            let device = Device::new();
            let other = person(&pool, &format!("kid{seed}"), &wallet(seed), &device).await;
            access(&pool, &ada, &other, "active").await;
        }
        let sixth = Device::new();
        person(&pool, "sixth", &wallet(20), &sixth).await;
        let (_, full) = call(&app, &ada, "POST", "/family/prepare", add("sixth", "50", 7)).await;
        assert_eq!(full["error"], "family_full");

        let changes = format!("/family/{id}/changes");
        for (body, code) in [
            (json!({ "kind": "limit", "limit_usdc": "0" }), "family_limit_invalid"),
            (json!({ "kind": "resume" }), "family_not_paused"),
            (json!({ "kind": "passkeys" }), "family_no_new_passkey"),
        ] {
            assert_eq!(call(&app, &ada, "POST", &changes, body).await.1["error"], code);
        }
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM family_changes").fetch_one(&pool).await.unwrap();
        assert_eq!(left, 0);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn only_the_owner_changes_access_and_only_the_member_uses_it(pool: PgPool) {
        let app = app(&pool, None);
        let keys = [Device::new(), Device::new(), Device::new()];
        let ada = person(&pool, "ada", &wallet(1), &keys[0]).await;
        let mum = person(&pool, "mum", &wallet(2), &keys[1]).await;
        let eve = person(&pool, "eve", &wallet(3), &keys[2]).await;
        let id = access(&pool, &ada, &mum, "active").await;

        let changes = format!("/family/{id}/changes");
        for who in [&mum, &eve] {
            for kind in ["remove", "resume", "pause"] {
                assert_eq!(call(&app, who, "POST", &changes, json!({ "kind": kind })).await.0, StatusCode::NOT_FOUND);
            }
        }
        let take = format!("/family/{id}/take");
        for who in [&ada, &eve] {
            assert_eq!(call(&app, who, "POST", &take, json!({ "amount_usdc": "1" })).await.0, StatusCode::NOT_FOUND);
        }
        let list = async |who: &Person| call(&app, who, "GET", "/family", Value::Null).await.1;
        let (mine, hers, theirs) = (list(&ada).await, list(&mum).await, list(&eve).await);
        assert_eq!((&mine["giving"][0]["tag"], &mine["receiving"]), (&json!("mum"), &json!([])));
        assert_eq!((&hers["receiving"][0]["tag"], &hers["giving"]), (&json!("ada"), &json!([])));
        assert_eq!(theirs, json!({ "giving": [], "receiving": [] }));

        let name = format!("/family/{id}/name");
        assert_eq!(call(&app, &ada, "POST", &name, json!({ "name": "  My   Mum " })).await.0, StatusCode::NO_CONTENT);
        assert_eq!(call(&app, &ada, "POST", &name, json!({ "name": "m".repeat(21) })).await.1["error"], "family_name_invalid");
        for who in [&mum, &eve] {
            assert_eq!(call(&app, who, "POST", &name, json!({ "name": "x" })).await.0, StatusCode::NOT_FOUND);
        }
        assert_eq!(list(&ada).await["giving"][0]["name"], "My Mum");
        assert_eq!(list(&mum).await["receiving"][0]["name"], Value::Null, "what I call someone is private");
        assert_eq!(mine["giving"][0]["available_usdc"], Value::Null, "unknown is not zero");

        let state = async |state: &'static str| {
            sqlx::query("UPDATE family_access SET state = $1").bind(state).execute(&pool).await.unwrap();
        };
        state("paused").await;
        assert_eq!(call(&app, &mum, "POST", &take, json!({ "amount_usdc": "1" })).await.1["error"], "family_paused");
        let raise = json!({ "kind": "limit", "limit_usdc": "90" });
        assert_eq!(call(&app, &ada, "POST", &changes, raise).await.1["error"], "family_paused");
        state("removed").await;
        assert_eq!(call(&app, &mum, "POST", &take, json!({ "amount_usdc": "1" })).await.1["error"], "family_access_ended");
        assert_eq!(list(&mum).await["receiving"], json!([]));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn money_a_member_takes_is_theirs_to_approve_and_shows_to_both(pool: PgPool) {
        let app = app(&pool, None);
        let (ada_key, mut mum_key) = (Device::new(), Device::new());
        let ada = person(&pool, "ada", &wallet(1), &ada_key).await;
        let mum = person(&pool, "mum", &wallet(2), &mum_key).await;
        let access = access(&pool, &ada, &mum, "active").await;
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO hie_transfers (id, sender_id, recipient_id, sender_wallet, recipient_wallet, amount_units, auth_xdr, family_id)
             VALUES ($1, $2, $3, $4, $5, 10000000, 'xdr', $6)",
        )
        .bind(id).bind(ada.id).bind(mum.id).bind(&ada.wallet).bind(&mum.wallet).bind(access)
        .execute(&pool).await.unwrap();
        let (path, send) = (format!("/transfers/{id}"), format!("/transfers/{id}/send"));
        let options = json!({ "challenge": URL.encode([1; 32]), "rpId": "hie.example", "timeout": 1000, "userVerification": "required",
            "allowCredentials": [{ "type": "public-key", "id": URL.encode(mum_key.passkey.cred_id()) }] });
        let approval = mum_key.approve(&options);

        assert_eq!(call(&app, &ada, "POST", &send, approval.clone()).await.0, StatusCode::NOT_FOUND, "not the owner's to approve");
        for (state, code) in [("paused", "family_paused"), ("removed", "family_access_ended")] {
            sqlx::query("UPDATE family_access SET state = $1").bind(state).execute(&pool).await.unwrap();
            assert_eq!(call(&app, &mum, "POST", &send, approval.clone()).await.1["error"], code);
        }
        let (_, view) = call(&app, &mum, "GET", &path, Value::Null).await;
        assert_eq!((&view["state"], &view["family"], &view["direction"]), (&json!("unsent"), &json!(true), &json!("received")));
        sqlx::query("UPDATE hie_transfers SET claimed_at = now(), tx_hash = 'f00d', sent_at = now()").execute(&pool).await.unwrap();
        for (who, direction, tag) in [(&ada, "sent", "mum"), (&mum, "received", "ada")] {
            let (_, list) = call(&app, who, "GET", "/transfers", Value::Null).await;
            assert_eq!((&list[0]["direction"], &list[0]["tag"], &list[0]["family"]), (&json!(direction), &json!(tag), &json!(true)));
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn two_changes_cannot_run_at_once_but_removing_never_waits(pool: PgPool) {
        let (ada_key, mum_key) = (Device::new(), Device::new());
        let ada = person(&pool, "ada", &wallet(1), &ada_key).await;
        let mum = person(&pool, "mum", &wallet(2), &mum_key).await;
        let access_id = access(&pool, &ada, &mum, "active").await;
        let change = async |kind: &'static str| {
            let id = Uuid::new_v4();
            sqlx::query("INSERT INTO family_changes (id, access_id, kind, limit_units, auth_xdr) VALUES ($1, $2, $3, $4, 'xdr')")
                .bind(id).bind(access_id).bind(kind).bind((kind == "limit").then_some(900000000i64))
                .execute(&pool).await.unwrap();
            let pending = Pending {
                access_id, kind: kind.into(), auth_xdr: "xdr".into(), owner_wallet: String::new(), limit_units: 1,
                period_days: 7, rule_id: Some(2), access_state: "active".into(), credential_ids: vec![], settled: false, expired: false,
            };
            (id, pending)
        };
        let (limit, limit_row) = change("limit").await;
        let (pause, pause_row) = change("pause").await;
        let (remove, remove_row) = change("remove").await;
        assert!(claim(&pool, limit, &limit_row).await.ok().unwrap());
        assert!(!claim(&pool, limit, &limit_row).await.ok().unwrap(), "a second tap does nothing");
        assert!(matches!(claim(&pool, pause, &pause_row).await, Err(AuthError::TransferInvalid("family_busy"))));
        assert!(claim(&pool, remove, &remove_row).await.ok().unwrap(), "removing gets through");

        let state = auth(&pool, None);
        settle(&state, remove, "remove", "h1").await.ok().unwrap();
        settle(&state, limit, "limit", "h2").await.ok().unwrap();
        let (now, units): (String, i64) = sqlx::query_as("SELECT state, limit_units FROM family_access").fetch_one(&pool).await.unwrap();
        assert_eq!((now.as_str(), units), ("removed", 900000000), "a slower change doesn't bring them back");
        assert!(claim(&pool, pause, &pause_row).await.is_err(), "nothing left to pause");
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn an_add_that_never_landed_can_be_tried_again(pool: PgPool) {
        let (ada_key, mum_key) = (Device::new(), Device::new());
        let ada = person(&pool, "ada", &wallet(1), &ada_key).await;
        let mum = person(&pool, "mum", &wallet(2), &mum_key).await;
        let access_id = access(&pool, &ada, &mum, "adding").await;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO family_changes (id, access_id, kind, auth_xdr, claimed_at) VALUES ($1, $2, 'add', 'xdr', now())")
            .bind(id).bind(access_id).execute(&pool).await.unwrap();
        release(&pool, id).await.ok().unwrap();
        let state: String = sqlx::query_scalar("SELECT state FROM family_access").fetch_one(&pool).await.unwrap();
        assert_eq!(state, "draft");
    }

    /// The whole feature against the real contracts on Stellar's test network.
    /// Needs HIE_TEST_NETWORK=testnet, HIE_DISABLE_WORKERS, and a test account in
    /// HIE_STELLAR_SOURCE_ACCOUNT / _SECRET that issues a "USDC" asset.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    #[ignore = "uses the Stellar test network"]
    async fn the_test_network_keeps_the_limit(pool: PgPool) {
        assert_eq!(std::env::var("HIE_TEST_NETWORK").as_deref(), Ok("testnet"));
        let stellar = Mainnet::new("https://soroban-testnet.stellar.org").unwrap();
        let source = stellar.source_account.clone().unwrap();
        let (mut ada_key, mut mum_key) = (Device::new(), Device::new());
        let mut wallets = vec![];
        for device in [&ada_key, &mum_key] {
            let hash = stellar.deploy_wallet(&device.passkey, &source).await.unwrap();
            wallets.push(stellar.verify_wallet(&device.passkey, &hash).await.unwrap().contract_address);
        }
        stellar.treasury_transfer(&wallets[0], 100_000_000).await.unwrap(); // 10 USDC
        println!("owner {} member {}", wallets[0], wallets[1]);
        let ada = person(&pool, "ada", &wallets[0], &ada_key).await;
        let mum = person(&pool, "mum", &wallets[1], &mum_key).await;
        let app = app(&pool, Some(stellar.clone()));
        let family = async |who: &Person| call(&app, who, "GET", "/family", Value::Null).await.1;

        macro_rules! change {
            ($path:expr, $body:expr) => {{
                let (status, prepared) = call(&app, &ada, "POST", $path, $body).await;
                assert_eq!(status, StatusCode::OK, "{prepared}");
                let approval = ada_key.approve(&prepared["publicKey"]);
                let path = format!("/family/changes/{}/approve", prepared["change"]["id"].as_str().unwrap());
                let (status, done) = call(&app, &ada, "POST", &path, approval).await;
                assert_eq!((status, &done["state"]), (StatusCode::OK, &json!("done")), "{done}");
            }};
        }
        macro_rules! prepare {
            ($id:expr, $amount:expr) => {{
                let (status, prepared) = call(&app, &mum, "POST", &format!("/family/{}/take", $id), json!({ "amount_usdc": $amount })).await;
                assert_eq!(status, StatusCode::OK, "{prepared}");
                prepared
            }};
        }
        let send = |prepared: &Value| format!("/transfers/{}/send", prepared["transfer"]["id"].as_str().unwrap());

        change!("/family/prepare", json!({ "tag": "mum", "limit_usdc": "5", "period_days": 7 }));
        let list = family(&mum).await;
        let id = list["receiving"][0]["id"].as_str().unwrap().to_owned();
        assert_eq!((&list["receiving"][0]["state"], &list["receiving"][0]["available_usdc"]), (&json!("active"), &json!("5")));

        // She takes 3 of 5.
        let first = prepare!(id, "3");
        let approval = mum_key.approve(&first["publicKey"]);
        let (_, sent) = call(&app, &mum, "POST", &send(&first), approval).await;
        assert_eq!(sent["state"], "sent", "{sent}");
        assert_eq!(stellar.usdc_balance_of(&mum.wallet).await.unwrap(), 30_000_000);

        // Two for the last 2, sent together: the network lets one through.
        let (a, b) = (prepare!(id, "2"), prepare!(id, "2"));
        let (sign_a, sign_b) = (mum_key.approve(&a["publicKey"]), mum_key.approve(&b["publicKey"]));
        let (path_a, path_b) = (send(&a), send(&b));
        let (a, b) = tokio::join!(call(&app, &mum, "POST", &path_a, sign_a), call(&app, &mum, "POST", &path_b, sign_b));
        let landed = [&a.1, &b.1].iter().filter(|answer| answer["state"] == "sent").count();
        let refused = [&a.1, &b.1].iter().filter(|answer| answer["error"] == "family_limit_reached").count();
        assert_eq!((landed, refused), (1, 1), "{a:?} {b:?}");
        let (_, over) = call(&app, &mum, "POST", &format!("/family/{id}/take"), json!({ "amount_usdc": "1" })).await;
        assert_eq!(over["error"], "family_limit_reached");

        // Even if Hie itself asked, the wallet refuses: over the limit, under
        // the owner's rule, and for anything after she is removed.
        let rule: i64 = sqlx::query_scalar("SELECT rule_id FROM family_access WHERE id = $1").bind(id.parse::<Uuid>().unwrap()).fetch_one(&pool).await.unwrap();
        let around_us = async |mum_key: &mut Device, rule: u32| {
            let request = TransferRequest { wallet_contract: &ada.wallet, destination: &mum.wallet, amount: 10_000_000, rule };
            let (xdr, challenge) = stellar.prepare_transfer(&request).await.unwrap();
            let options = json!({ "challenge": URL.encode(challenge), "rpId": "hie.example", "timeout": 1000, "userVerification": "required",
                "allowCredentials": [{ "type": "public-key", "id": URL.encode(mum_key.passkey.cred_id()) }] });
            let signed: PublicKeyCredential = serde_json::from_value(mum_key.approve(&options)["credential"].clone()).unwrap();
            let entry = stellar.authorize_transfer(&xdr, &mum_key.passkey, &Assertion {
                authenticator_data: signed.response.authenticator_data.as_ref(),
                client_data_json: signed.response.client_data_json.as_ref(),
                signature_der: signed.response.signature.as_ref(),
            }, rule).unwrap();
            stellar.sponsor_transfer(&request, entry).await.err().unwrap()
        };
        assert!(matches!(around_us(&mut mum_key, rule as u32).await, TransferError::LimitReached));
        assert!(matches!(around_us(&mut mum_key, OWNER_RULE).await, TransferError::Rejected));

        // A new limit keeps what she already took.
        let changes = format!("/family/{id}/changes");
        change!(&changes, json!({ "kind": "limit", "limit_usdc": "8" }));
        let view = family(&ada).await["giving"][0].clone();
        assert_eq!((&view["limit_usdc"], &view["spent_usdc"], &view["available_usdc"]), (&json!("8"), &json!("5"), &json!("3")), "{view}");

        // Paused: the wallet refuses, and what she took still counts after.
        let waiting = prepare!(id, "1");
        change!(&changes, json!({ "kind": "pause" }));
        assert!(matches!(around_us(&mut mum_key, rule as u32).await, TransferError::LimitReached));
        let approval = mum_key.approve(&waiting["publicKey"]);
        assert_eq!(call(&app, &mum, "POST", &send(&waiting), approval).await.1["error"], "family_paused");
        assert_eq!(family(&ada).await["giving"][0]["limit_usdc"], "8", "not the tiny pause limit");
        change!(&changes, json!({ "kind": "resume" }));
        assert_eq!(family(&ada).await["giving"][0]["available_usdc"], "3");

        // A new phone works only once the owner allows it, on the same limit.
        let mut phone = Device::new();
        add_device(&pool, mum.id, &phone).await;
        assert_eq!(family(&ada).await["giving"][0]["new_passkeys"], true);
        assert_eq!(prepare!(id, "1")["publicKey"]["allowCredentials"].as_array().unwrap().len(), 1);
        change!(&changes, json!({ "kind": "passkeys" }));
        let by_phone = prepare!(id, "1");
        let approval = phone.approve(&by_phone["publicKey"]);
        assert_eq!(call(&app, &mum, "POST", &send(&by_phone), approval).await.1["state"], "sent");
        assert_eq!(family(&mum).await["receiving"][0]["available_usdc"], "2");

        // Removed: gone for good, and adding her again is a new limit.
        change!(&changes, json!({ "kind": "remove" }));
        assert!(matches!(around_us(&mut mum_key, rule as u32).await, TransferError::AccessEnded));
        assert_eq!(family(&mum).await["receiving"], json!([]));
        change!("/family/prepare", json!({ "tag": "@Mum", "limit_usdc": "50", "period_days": 1 }));
        let view = family(&mum).await["receiving"][0].clone();
        assert_eq!((&view["spent_usdc"], &view["available_usdc"]), (&json!("0"), &json!("4")), "only 4 left in the wallet: {view}");
        let (_, low) = call(&app, &mum, "POST", &format!("/family/{}/take", view["id"].as_str().unwrap()), json!({ "amount_usdc": "5" })).await;
        assert_eq!(low["error"], "family_balance_low");
    }
}
