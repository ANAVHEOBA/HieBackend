//! Split links: put an amount aside for a number of people, share one link, and
//! everyone who joins gets the same share.
//!
//! The endpoints and states follow Revolut's payout links (created, active,
//! expired, cancelled, processing, processed), with many people to a link
//! instead of one.
//!
//! The owner approves once. The money stays in their wallet, which lets Hie pay
//! out up to the total until the link ends (see `stellar::split`). A share is a
//! `hie_transfers` row: joining puts it in line, and `pay_waiting` sends them
//! one at a time.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::CookieJar;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential};

use super::{
    controller::AuthState,
    error::AuthError,
    family::{mainnet, owner_passkeys},
    offramp::{SendFailure, check_assertion, passkey_request},
    transfers,
    wallet::format_usdc,
};
use crate::stellar::{
    Assertion, LEDGERS_PER_DAY, OWNER_RULE, SUBMIT_ATTEMPTS, SplitRule, TransferError,
    TransferRequest, transfer_challenge, usdc_base_units,
};

/// One cent: shares are whole cents, so everyone sees exactly what they get.
const CENT: i128 = 100_000;
/// Hie pays the network about a cent for each share.
const MIN_SHARE_UNITS: i128 = 10 * CENT;
const MAX_PEOPLE: i32 = 50;
const MAX_REFERENCE_CHARS: usize = 60;
const MAX_OPEN: i64 = 5;
const MAX_A_DAY: i64 = 20;
/// The wallet keeps the rule this much longer than people can join, so that the
/// last ones to join are still paid. The SQL below says `1 hour` too.
const GRACE_LEDGERS: u32 = LEDGERS_PER_DAY / 24;
const ANSWER_WITHIN: Duration = Duration::from_secs(8);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

fn invalid(code: &'static str) -> AuthError {
    AuthError::TransferInvalid(code)
}

// --- What the app sees -------------------------------------------------------

#[derive(sqlx::FromRow)]
struct LinkRow {
    id: Uuid,
    code: String,
    state: String,
    share_units: i64,
    people: i32,
    reference: Option<String>,
    joined: i64,
    paid: i64,
    expired: bool,
    /// Too late to pay anyone else.
    closed: bool,
    created_at_unix: i64,
    expires_at_unix: i64,
}

/// `$1` is always the owner.
macro_rules! owned_links {
    ($rest:literal) => {
        concat!(
            "SELECT s.id, s.code, s.state, s.share_units, s.people, s.reference,
                    (SELECT count(*) FROM hie_transfers t WHERE t.split_id = s.id) AS joined,
                    (SELECT count(*) FROM hie_transfers t
                     WHERE t.split_id = s.id AND t.tx_hash IS NOT NULL) AS paid,
                    s.expires_at <= now() AS expired,
                    s.expires_at <= now() - interval '1 hour' AS closed,
                    extract(epoch FROM s.created_at)::bigint AS created_at_unix,
                    extract(epoch FROM s.expires_at)::bigint AS expires_at_unix
             FROM split_links s WHERE s.owner_id = $1 ",
            $rest
        )
    };
}

/// Revolut's words for where a link is.
fn state_of(stored: &str, people: i64, joined: i64, paid: i64, expired: bool, closed: bool) -> &'static str {
    match stored {
        "created" => "created",
        "activating" => "activating",
        _ if paid == people => "processed",
        _ if joined == people && !closed => "processing",
        "cancelled" => "cancelled",
        _ if expired => "expired",
        _ => "active",
    }
}

#[derive(Serialize)]
pub(super) struct LinkView {
    id: Uuid,
    code: String,
    state: &'static str,
    /// What it costs if everyone joins.
    total_usdc: String,
    share_usdc: String,
    people: i32,
    joined: i64,
    paid: i64,
    paid_usdc: String,
    reference: Option<String>,
    created_at_unix: i64,
    expires_at_unix: i64,
}

impl From<LinkRow> for LinkView {
    fn from(row: LinkRow) -> Self {
        let share = i128::from(row.share_units);
        Self {
            id: row.id,
            code: row.code,
            state: state_of(
                &row.state,
                row.people.into(),
                row.joined,
                row.paid,
                row.expired,
                row.closed,
            ),
            total_usdc: format_usdc(share * i128::from(row.people)),
            share_usdc: format_usdc(share),
            people: row.people,
            joined: row.joined,
            paid: row.paid,
            paid_usdc: format_usdc(share * i128::from(row.paid)),
            reference: row.reference,
            created_at_unix: row.created_at_unix,
            expires_at_unix: row.expires_at_unix,
        }
    }
}

async fn load(pool: &sqlx::PgPool, owner: Uuid, id: Uuid) -> Result<LinkView, AuthError> {
    sqlx::query_as::<_, LinkRow>(owned_links!("AND s.id = $2"))
        .bind(owner)
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(LinkView::from)
        .ok_or(AuthError::TransferNotFound)
}

/// GET /split-links — my links, latest first. Ones I backed out of are left out.
pub(super) async fn list(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<Vec<LinkView>>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let rows = sqlx::query_as::<_, LinkRow>(owned_links!(
        "AND s.state <> 'created' ORDER BY s.created_at DESC LIMIT 100"
    ))
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows.into_iter().map(LinkView::from).collect()))
}

#[derive(Serialize, sqlx::FromRow)]
struct Joiner {
    tag: Option<String>,
    paid: bool,
    joined_at_unix: i64,
}

#[derive(Serialize)]
pub(super) struct LinkDetails {
    #[serde(flatten)]
    link: LinkView,
    joiners: Vec<Joiner>,
}

/// GET /split-links/{id} — one of my links and who joined.
pub(super) async fn get(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<Json<LinkDetails>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let link = load(&state.pool, user.user_id, id).await?;
    let joiners = sqlx::query_as(
        "SELECT u.username AS tag, t.tx_hash IS NOT NULL AS paid,
                extract(epoch FROM t.created_at)::bigint AS joined_at_unix
         FROM hie_transfers t LEFT JOIN users u ON u.id = t.recipient_id
         WHERE t.split_id = $1 ORDER BY t.created_at DESC",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(LinkDetails { link, joiners }))
}

// --- Making a link -----------------------------------------------------------

#[derive(Deserialize)]
pub(super) struct CreateRequest {
    request_id: Uuid,
    /// Decimal USDC for everyone together, as typed.
    amount_usdc: String,
    people: i32,
    #[serde(default)]
    reference: String,
    /// Like Revolut's: P1D to P7D.
    expiry_period: String,
}

#[derive(Serialize)]
pub(super) struct PreparedLink {
    link: LinkView,
    #[serde(rename = "publicKey")]
    public_key: serde_json::Value,
}

/// Everyone's equal share, in whole cents. What doesn't divide stays with the
/// owner.
fn share_of(total: i128, people: i32) -> Option<i64> {
    let share = total / i128::from(people) / CENT * CENT;
    i64::try_from(share).ok().filter(|_| share >= MIN_SHARE_UNITS)
}

fn days_of(period: &str) -> Option<i32> {
    period
        .strip_prefix('P')?
        .strip_suffix('D')?
        .parse()
        .ok()
        .filter(|days| (1..=7).contains(days))
}

/// What open links may still pay out of the owner's wallet.
pub(super) async fn promised(pool: &sqlx::PgPool, owner: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce(sum(s.share_units * (s.people - (SELECT count(*) FROM hie_transfers t
                                                WHERE t.split_id = s.id AND t.tx_hash IS NOT NULL))), 0)::bigint
         FROM split_links s
         WHERE s.owner_id = $1 AND s.state IN ('activating', 'active') AND s.expires_at > now()",
    )
    .bind(owner)
    .fetch_one(pool)
    .await
}

/// POST /split-links — a link for me to approve. No money moves, and nobody can
/// join until I do. The same `request_id` gives back the same link.
pub(super) async fn create(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(input): Json<CreateRequest>,
) -> Result<Json<PreparedLink>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let owner = user.user_id;
    if !(2..=MAX_PEOPLE).contains(&input.people) {
        return Err(invalid("split_people_invalid"));
    }
    let share = usdc_base_units(&input.amount_usdc)
        .and_then(|total| share_of(total, input.people))
        .ok_or(invalid("split_share_too_small"))?;
    let days = days_of(&input.expiry_period).ok_or(invalid("split_period_invalid"))?;
    let reference = Some(input.reference.trim()).filter(|text| !text.is_empty());
    if reference.is_some_and(|text| text.chars().count() > MAX_REFERENCE_CHARS) {
        return Err(invalid("note_too_long"));
    }
    let wallet = user.wallet_contract.ok_or(AuthError::WalletNotLinked)?;
    let keys = owner_passkeys(&state.pool, owner).await?;

    let before: Option<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT id, auth_xdr, state = 'created' FROM split_links
         WHERE owner_id = $1 AND request_id = $2",
    )
    .bind(owner)
    .bind(input.request_id)
    .fetch_optional(&state.pool)
    .await?;
    if let Some((id, auth_xdr, waiting)) = before {
        if !waiting {
            return Err(invalid("split_already_made"));
        }
        let challenge = transfer_challenge(&auth_xdr).map_err(AuthError::Transfer)?;
        return Ok(Json(PreparedLink {
            link: load(&state.pool, owner, id).await?,
            public_key: passkey_request(&state, &keys, &challenge),
        }));
    }

    let (open, today): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE state IN ('activating', 'active') AND expires_at > now()
                                   AND left_to_pay > 0),
                count(*) FILTER (WHERE claimed_at > now() - interval '1 day')
         FROM (SELECT s.*, s.people - (SELECT count(*) FROM hie_transfers t
                                       WHERE t.split_id = s.id AND t.tx_hash IS NOT NULL) AS left_to_pay
               FROM split_links s WHERE s.owner_id = $1) mine",
    )
    .bind(owner)
    .fetch_one(&state.pool)
    .await?;
    let promised = promised(&state.pool, owner).await?;
    if open >= MAX_OPEN {
        return Err(invalid("split_too_many"));
    }
    if today >= MAX_A_DAY {
        return Err(AuthError::TransferRateLimited);
    }

    let stellar = mainnet(&state)?;
    let total = i128::from(share) * i128::from(input.people);
    let (balance, latest) =
        tokio::try_join!(stellar.usdc_balance_of(&wallet), stellar.latest_ledger())
            .map_err(AuthError::Transfer)?;
    if balance < total {
        return Err(invalid("insufficient_balance"));
    }
    if balance < total + i128::from(promised) {
        return Err(invalid("split_money_promised"));
    }

    let id = Uuid::new_v4();
    let rule = SplitRule {
        link: id,
        total,
        valid_until: latest + days as u32 * LEDGERS_PER_DAY + GRACE_LEDGERS,
    };
    let (auth_xdr, challenge) =
        stellar.prepare_split(&wallet, &rule).await.map_err(AuthError::Transfer)?;
    sqlx::query(
        "INSERT INTO split_links
           (id, owner_id, request_id, code, owner_wallet, share_units, people, reference,
            valid_until, auth_xdr, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now() + make_interval(days => $11))",
    )
    .bind(id)
    .bind(owner)
    .bind(input.request_id)
    .bind(BASE64_URL_SAFE_NO_PAD.encode(&Uuid::new_v4().as_bytes()[..12]))
    .bind(&wallet)
    .bind(share)
    .bind(input.people)
    .bind(reference)
    .bind(i64::from(rule.valid_until))
    .bind(&auth_xdr)
    .bind(days)
    .execute(&state.pool)
    .await?;
    Ok(Json(PreparedLink {
        link: load(&state.pool, owner, id).await?,
        public_key: passkey_request(&state, &keys, &challenge),
    }))
}

#[derive(Deserialize)]
pub(super) struct ApproveRequest {
    credential: PublicKeyCredential,
}

#[derive(sqlx::FromRow)]
struct Pending {
    owner_wallet: String,
    share_units: i64,
    people: i32,
    valid_until: i64,
    auth_xdr: String,
    waiting: bool,
    expired: bool,
}

/// POST /split-links/{id}/approve — my one approval. Answers when the network
/// confirms, or `activating` if it is slow.
pub(super) async fn approve(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
    Json(input): Json<ApproveRequest>,
) -> Result<Json<LinkView>, AuthError> {
    state.check_origin(&headers)?;
    let owner = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?
        .user_id;
    let pending: Pending = sqlx::query_as(
        "SELECT owner_wallet, share_units, people, valid_until, auth_xdr,
                state = 'created' AS waiting,
                created_at < now() - interval '10 minutes' AS expired
         FROM split_links WHERE id = $1 AND owner_id = $2",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AuthError::TransferNotFound)?;
    if !pending.waiting {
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

    // Take it, so two taps can't both send it.
    let claimed = sqlx::query(
        "UPDATE split_links SET state = 'activating', claimed_at = now()
         WHERE id = $1 AND state = 'created'",
    )
    .bind(id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if claimed == 1 {
        // On its own task: closing the app must not cut it in half.
        let task = {
            let state = state.clone();
            tokio::spawn(async move {
                match send_rule(&state, id, &pending, &passkey, &input.credential).await {
                    Ok(hash) => settle(&state, id, &hash).await,
                    Err(SendFailure::Unknown) => {
                        tracing::warn!(link = %id, "result unknown; left to the reconciler");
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

async fn send_rule(
    state: &AuthState,
    id: Uuid,
    pending: &Pending,
    passkey: &Passkey,
    credential: &PublicKeyCredential,
) -> Result<String, SendFailure> {
    let not_sent = |error| SendFailure::NotSent(AuthError::Transfer(error));
    let stellar = mainnet(state).map_err(SendFailure::NotSent)?;
    // Rebuilt from what we stored, never from the browser.
    let rule = SplitRule {
        link: id,
        total: i128::from(pending.share_units) * i128::from(pending.people),
        valid_until: u32::try_from(pending.valid_until)
            .map_err(|_| not_sent(TransferError::InvalidInput))?,
    };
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
            .sponsor_split(&pending.owner_wallet, &rule, entry.clone())
            .await
            .map_err(not_sent)?;
        // Written before broadcasting, so the result can always be looked up.
        sqlx::query("UPDATE split_links SET submitted_hash = $2 WHERE id = $1")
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

/// The rule landed: open the link. Safe to repeat.
async fn settle(state: &AuthState, id: Uuid, hash: &str) -> Result<(), AuthError> {
    // Only the network knows the number it gave the rule. A server can be a
    // moment behind the one that told us it landed.
    let stellar = mainnet(state)?;
    for _ in 0..10 {
        if let Some(rule) = stellar.added_rule(hash).await {
            sqlx::query(
                "UPDATE split_links SET state = 'active', rule_id = $3, tx_hash = $2
                 WHERE id = $1 AND state = 'activating'",
            )
            .bind(id)
            .bind(hash)
            .bind(i64::from(rule))
            .execute(&state.pool)
            .await?;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    tracing::warn!(link = %id, "rule number not visible yet; left to the reconciler");
    Ok(())
}

/// It didn't happen: let it be tried again.
async fn release(pool: &sqlx::PgPool, id: Uuid) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE split_links SET state = 'created', claimed_at = NULL, submitted_hash = NULL
         WHERE id = $1 AND state = 'activating'",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// POST /split-links/{id}/cancel — nobody else can join. Whoever already joined
/// still gets their share. It needs no passkey: it only ever stops money.
pub(super) async fn cancel(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AuthError> {
    state.check_origin(&headers)?;
    let owner = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?
        .user_id;
    let found: Option<String> = sqlx::query_scalar(
        "UPDATE split_links SET state = CASE WHEN state = 'active' THEN 'cancelled' ELSE state END
         WHERE id = $1 AND owner_id = $2 RETURNING state",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(&state.pool)
    .await?;
    match found.as_deref() {
        Some("cancelled") => Ok(StatusCode::NO_CONTENT),
        Some(_) => Err(invalid("split_not_open")),
        None => Err(AuthError::TransferNotFound),
    }
}

// --- Joining -----------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct Shared {
    id: Uuid,
    owner_id: Uuid,
    owner_wallet: String,
    owner_tag: Option<String>,
    state: String,
    share_units: i64,
    people: i32,
    reference: Option<String>,
    joined: i64,
    expired: bool,
    expires_at_unix: i64,
    /// The reader's own share, if they joined.
    transfer_id: Option<Uuid>,
    paid: bool,
}

macro_rules! shared_link {
    ($rest:literal) => {
        concat!(
            "SELECT s.id, s.owner_id, s.owner_wallet, u.username AS owner_tag, s.state,
                    s.share_units, s.people, s.reference,
                    (SELECT count(*) FROM hie_transfers t WHERE t.split_id = s.id) AS joined,
                    s.expires_at <= now() AS expired,
                    extract(epoch FROM s.expires_at)::bigint AS expires_at_unix,
                    mine.id AS transfer_id, mine.tx_hash IS NOT NULL AS paid
             FROM split_links s
             JOIN users u ON u.id = s.owner_id
             LEFT JOIN hie_transfers mine ON mine.split_id = s.id AND mine.recipient_id = $2
             WHERE s.code = $1 AND s.state IN ('active', 'cancelled') ",
            $rest
        )
    };
}

/// A link as anyone holding it sees it: no amounts but their own, and nobody
/// else's name.
#[derive(Serialize)]
pub(super) struct SharedView {
    owner_tag: Option<String>,
    /// `open`, `full`, `expired` or `cancelled`.
    state: &'static str,
    share_usdc: String,
    people: i32,
    joined: i64,
    reference: Option<String>,
    expires_at_unix: i64,
    /// I made it.
    mine: bool,
    /// My share: `sending` or `sent`. None until I join.
    my_share: Option<&'static str>,
    transfer_id: Option<Uuid>,
}

impl Shared {
    fn state(&self) -> &'static str {
        if self.state == "cancelled" {
            "cancelled"
        } else if self.joined >= self.people.into() {
            "full"
        } else if self.expired {
            "expired"
        } else {
            "open"
        }
    }

    fn view(self, reader: Option<Uuid>) -> SharedView {
        SharedView {
            state: self.state(),
            owner_tag: self.owner_tag,
            share_usdc: format_usdc(self.share_units.into()),
            people: self.people,
            joined: self.joined,
            reference: self.reference,
            expires_at_unix: self.expires_at_unix,
            mine: reader == Some(self.owner_id),
            my_share: self.transfer_id.map(|_| if self.paid { "sent" } else { "sending" }),
            transfer_id: self.transfer_id,
        }
    }
}

async fn shared(
    pool: &sqlx::PgPool,
    code: &str,
    reader: Option<Uuid>,
) -> Result<SharedView, AuthError> {
    sqlx::query_as::<_, Shared>(shared_link!(""))
        .bind(code)
        .bind(reader)
        .fetch_optional(pool)
        .await?
        .map(|link| link.view(reader))
        .ok_or(AuthError::TransferNotFound)
}

/// GET /split-links/join/{code} — what a link is, before signing in too.
pub(super) async fn preview(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Path(code): Path<String>,
) -> Result<Json<SharedView>, AuthError> {
    let reader = state.signed_in_user(&cookies).await?.map(|user| user.user_id);
    shared(&state.pool, &code, reader).await.map(Json)
}

/// POST /split-links/join/{code} — take my share. It answers at once with the
/// share in line; asking again never takes a second one.
pub(super) async fn join(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Path(code): Path<String>,
) -> Result<Json<SharedView>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let me = user.user_id;

    let mut tx = state.pool.begin().await?;
    // The lock makes people join one by one, so the last place goes once.
    sqlx::query("SELECT 1 FROM split_links WHERE code = $1 FOR UPDATE")
        .bind(&code)
        .execute(&mut *tx)
        .await?;
    let link: Shared = sqlx::query_as(shared_link!(""))
        .bind(&code)
        .bind(me)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::TransferNotFound)?;
    if link.transfer_id.is_none() {
        if link.owner_id == me {
            return Err(invalid("split_own_link"));
        }
        match link.state() {
            "open" => {}
            "full" => return Err(invalid("split_full")),
            "expired" => return Err(invalid("split_expired")),
            _ => return Err(invalid("split_cancelled")),
        }
        let wallet = user.wallet_contract.ok_or(AuthError::WalletNotLinked)?;
        sqlx::query(
            "INSERT INTO hie_transfers
               (id, sender_id, recipient_id, sender_wallet, recipient_wallet, amount_units, note,
                auth_xdr, split_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, '', $8)",
        )
        .bind(Uuid::new_v4())
        .bind(link.owner_id)
        .bind(me)
        .bind(&link.owner_wallet)
        .bind(&wallet)
        .bind(link.share_units)
        .bind(&link.reference)
        .bind(link.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let worker = state.clone();
    tokio::spawn(async move { pay_waiting(&worker).await });
    shared(&state.pool, &code, Some(me)).await.map(Json)
}

// --- Paying ------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct Share {
    id: Uuid,
    split_id: Uuid,
    sender_wallet: String,
    recipient_wallet: String,
    amount_units: i64,
    rule_id: i64,
}

/// Send every share that is waiting, one at a time. Only one of these runs at
/// once; whoever joins meanwhile is picked up by the one that is running.
async fn pay_waiting(state: &AuthState) {
    static PAYING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _paying = PAYING.lock().await;
    loop {
        match pay_next(state).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                if let AuthError::Storage(error) = error {
                    tracing::warn!(%error, "paying split shares failed");
                }
                return;
            }
        }
    }
}

/// Sends the share that has waited longest. False when none is waiting.
async fn pay_next(state: &AuthState) -> Result<bool, AuthError> {
    let stellar = mainnet(state)?;
    // Claiming it is what stops it being sent twice, by us or by another copy
    // of this server.
    let share: Option<Share> = sqlx::query_as(
        "UPDATE hie_transfers t SET claimed_at = now()
         FROM split_links s
         WHERE s.id = t.split_id AND t.claimed_at IS NULL AND t.tx_hash IS NULL AND t.id = (
           SELECT w.id FROM hie_transfers w JOIN split_links l ON l.id = w.split_id
           WHERE w.claimed_at IS NULL AND w.tx_hash IS NULL AND l.rule_id IS NOT NULL
             AND (w.retry_at IS NULL OR w.retry_at <= now())
             AND l.expires_at > now() - interval '1 hour'
           ORDER BY w.created_at LIMIT 1 FOR UPDATE OF w SKIP LOCKED)
         RETURNING t.id, t.split_id, t.sender_wallet, t.recipient_wallet, t.amount_units, s.rule_id",
    )
    .fetch_optional(&state.pool)
    .await?;
    let Some(share) = share else {
        return Ok(false);
    };
    let request = TransferRequest {
        wallet_contract: &share.sender_wallet,
        destination: &share.recipient_wallet,
        amount: share.amount_units.into(),
        rule: u32::try_from(share.rule_id).map_err(|_| AuthError::PaymentAuthInvalid)?,
    };
    match send_share(state, stellar, &share, &request).await {
        Ok(hash) => transfers::mark_sent(&state.pool, share.id, &hash).await?,
        Err(SendFailure::Unknown) => {
            tracing::warn!(transfer = %share.id, "result unknown; left to the reconciler");
        }
        // Usually the owner spent the money. It is tried again until the link
        // ends, in case they add some.
        Err(SendFailure::NotSent(_)) => {
            sqlx::query("UPDATE hie_transfers SET retry_at = now() + interval '1 minute' WHERE id = $1")
                .bind(share.id)
                .execute(&state.pool)
                .await?;
            transfers::release(&state.pool, share.id).await?;
        }
    }
    Ok(true)
}

async fn send_share(
    state: &AuthState,
    stellar: &crate::stellar::Mainnet,
    share: &Share,
    request: &TransferRequest<'_>,
) -> Result<String, SendFailure> {
    let not_sent = |error| SendFailure::NotSent(AuthError::Transfer(error));
    let _turn = stellar.turn().await.map_err(not_sent)?;
    let entry = stellar.authorize_share(share.split_id, request).await.map_err(not_sent)?;
    let (transaction, hash) = stellar.sponsor_transfer(request, entry).await.map_err(not_sent)?;
    // Written before broadcasting, so the result can always be looked up.
    sqlx::query("UPDATE hie_transfers SET submitted_hash = $2 WHERE id = $1")
        .bind(share.id)
        .bind(&hash)
        .execute(&state.pool)
        .await
        .map_err(|error| SendFailure::NotSent(error.into()))?;
    match stellar.broadcast(&transaction).await {
        Ok(()) => Ok(hash),
        Err(error @ TransferError::Rejected) => Err(not_sent(error)),
        Err(_) => Err(SendFailure::Unknown),
    }
}

/// Settles links whose answer was lost, drops old unapproved ones, and pays
/// shares that a restart or an empty wallet held up. (`transfers` settles
/// shares whose own answer was lost.)
pub(super) fn spawn_reconciler(state: Arc<AuthState>) {
    if state.stellar.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            if let Err(AuthError::Storage(error)) = reconcile(&state).await {
                tracing::warn!(%error, "split link reconcile failed");
            }
            pay_waiting(&state).await;
            tokio::time::sleep(RECONCILE_INTERVAL).await;
        }
    });
}

async fn reconcile(state: &AuthState) -> Result<(), AuthError> {
    let stellar = mainnet(state)?;
    sqlx::query(
        "DELETE FROM split_links WHERE state = 'created' AND created_at < now() - interval '1 day'",
    )
    .execute(&state.pool)
    .await?;
    // `stale`: well past the transaction's own validity.
    let rows: Vec<(Uuid, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, submitted_hash, claimed_at < now() - interval '6 minutes'
         FROM split_links
         WHERE state = 'activating' AND claimed_at < now() - interval '90 seconds'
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
            (Some(true), Some(hash)) => settle(state, id, hash).await?,
            (Some(false), _) => release(&state.pool, id).await?,
            (None, _) if stale => release(&state.pool, id).await?,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::{Router, http::StatusCode};
    use serde_json::{Value, json};
    use sqlx::PgPool;

    use super::super::family::tests::{Device, Person, app, call, person, wallet};
    use super::*;
    use crate::stellar::Mainnet;

    /// A link as it is once the network has its rule.
    async fn link(pool: &PgPool, owner: &Person, people: i32) -> (Uuid, String) {
        let (id, code) = (Uuid::new_v4(), Uuid::new_v4().simple().to_string());
        sqlx::query(
            "INSERT INTO split_links (id, owner_id, request_id, code, owner_wallet, share_units, people,
                                      valid_until, state, rule_id, auth_xdr, expires_at)
             VALUES ($1, $2, $1, $3, $4, 50000000, $5, 1, 'active', 3, 'x', now() + interval '1 day')",
        )
        .bind(id).bind(owner.id).bind(&code).bind(&owner.wallet).bind(people)
        .execute(pool).await.unwrap();
        (id, code)
    }

    async fn join(app: &Router, who: &Person, code: &str) -> (StatusCode, Value) {
        call(app, who, "POST", &format!("/split-links/join/{code}"), Value::Null).await
    }

    #[test]
    fn everyone_gets_the_same_whole_cents_and_never_more_than_the_total() {
        assert_eq!(share_of(500_000_000, 10), Some(50_000_000));
        assert_eq!(share_of(100_000_000, 3), Some(33_300_000), "3.33 each, a cent stays");
        assert_eq!(share_of(1_900_000, 2), None, "under ten cents each");
        assert_eq!(days_of("P7D"), Some(7));
        for bad in ["P0D", "P8D", "7", "P-1D", ""] {
            assert_eq!(days_of(bad), None, "{bad}");
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn bad_requests_are_refused(pool: PgPool) {
        let ada = person(&pool, "ada", &wallet(1), &Device::new()).await;
        let app = app(&pool, None);
        let good = json!({ "request_id": Uuid::new_v4(), "amount_usdc": "50", "people": 10, "expiry_period": "P1D" });
        for (field, value, error) in [
            ("people", json!(1), "split_people_invalid"),
            ("people", json!(51), "split_people_invalid"),
            ("amount_usdc", json!("0.5"), "split_share_too_small"),
            ("amount_usdc", json!("-5"), "split_share_too_small"),
            ("expiry_period", json!("P30D"), "split_period_invalid"),
            ("reference", json!("x".repeat(61)), "note_too_long"),
        ] {
            let mut body = good.clone();
            body[field] = value;
            let (status, answer) = call(&app, &ada, "POST", "/split-links", body).await;
            assert_eq!((status, &answer["error"]), (StatusCode::BAD_REQUEST, &json!(error)));
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_place_goes_once_and_a_person_gets_one(pool: PgPool) {
        let ada = person(&pool, "ada", &wallet(1), &Device::new()).await;
        let mut others = vec![];
        for seed in 2..8 {
            others.push(person(&pool, &format!("person{seed}"), &wallet(seed), &Device::new()).await);
        }
        let app = app(&pool, None);
        let (id, code) = link(&pool, &ada, 3).await;

        assert_eq!(join(&app, &ada, &code).await.1["error"], "split_own_link");
        assert_eq!(join(&app, &ada, "nothing").await.0, StatusCode::NOT_FOUND);
        // The same person, twice at once.
        let (a, b) = tokio::join!(join(&app, &others[0], &code), join(&app, &others[0], &code));
        assert_eq!((a.0, b.0), (StatusCode::OK, StatusCode::OK));
        assert_eq!((&a.1["transfer_id"], &b.1["joined"]), (&b.1["transfer_id"], &json!(1)));
        // Five people for the last two places.
        let (a, b, c, d, e) = tokio::join!(
            join(&app, &others[1], &code), join(&app, &others[2], &code), join(&app, &others[3], &code),
            join(&app, &others[4], &code), join(&app, &others[5], &code),
        );
        let answers = [a, b, c, d, e];
        assert_eq!(answers.iter().filter(|answer| answer.0 == StatusCode::OK).count(), 2);
        assert_eq!(answers.iter().filter(|answer| answer.1["error"] == "split_full").count(), 3);

        let (_, view) = call(&app, &ada, "GET", &format!("/split-links/{id}"), Value::Null).await;
        assert_eq!((&view["state"], &view["joined"], &view["joiners"].as_array().unwrap().len()), (&json!("processing"), &json!(3), &3));
        // A share belongs to the link: its owner can't send it by hand.
        let transfer = answers.iter().find_map(|answer| answer.1["transfer_id"].as_str()).unwrap();
        let mine: Value = call(&app, &others[0], "GET", "/transfers", Value::Null).await.1;
        assert_eq!(mine, json!([]), "nothing has been paid");
        assert_eq!(call(&app, &ada, "GET", &format!("/transfers/{transfer}"), Value::Null).await.1["split"], true);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn only_an_open_link_can_be_joined_and_only_its_owner_sees_or_stops_it(pool: PgPool) {
        let ada = person(&pool, "ada", &wallet(1), &Device::new()).await;
        let bob = person(&pool, "bob", &wallet(2), &Device::new()).await;
        let eve = person(&pool, "eve", &wallet(3), &Device::new()).await;
        let app = app(&pool, None);
        let (id, code) = link(&pool, &ada, 3).await;
        let (page, stop) = (format!("/split-links/{id}"), format!("/split-links/{id}/cancel"));

        assert_eq!(call(&app, &eve, "GET", &page, Value::Null).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, &eve, "POST", &stop, Value::Null).await.0, StatusCode::NOT_FOUND);
        assert_eq!(join(&app, &bob, &code).await.0, StatusCode::OK);
        assert_eq!(call(&app, &ada, "POST", &stop, Value::Null).await.0, StatusCode::NO_CONTENT);
        assert_eq!(join(&app, &eve, &code).await.1["error"], "split_cancelled");
        assert_eq!(join(&app, &bob, &code).await.1["my_share"], "sending", "he joined in time");

        let (late, code) = link(&pool, &ada, 3).await;
        sqlx::query("UPDATE split_links SET expires_at = now() WHERE id = $1").bind(late).execute(&pool).await.unwrap();
        assert_eq!(join(&app, &eve, &code).await.1["error"], "split_expired");

        // Not approved yet: as if it weren't there.
        let (draft, code) = link(&pool, &ada, 3).await;
        sqlx::query("UPDATE split_links SET state = 'created' WHERE id = $1").bind(draft).execute(&pool).await.unwrap();
        assert_eq!(join(&app, &eve, &code).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, &ada, "GET", "/split-links", Value::Null).await.1.as_array().unwrap().len(), 2);
    }

    /// The whole feature against the real contracts on Stellar's test network.
    /// Set up like `family`'s.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    #[ignore = "uses the Stellar test network"]
    async fn the_test_network_pays_everyone_once_and_never_more(pool: PgPool) {
        assert_eq!(std::env::var("HIE_TEST_NETWORK").as_deref(), Ok("testnet"));
        let stellar = Mainnet::new("https://soroban-testnet.stellar.org").unwrap();
        let source = stellar.source_account.clone().unwrap();
        let mut ada_key = Device::new();
        let hash = stellar.deploy_wallet(&ada_key.passkey, &source).await.unwrap();
        let home = stellar.verify_wallet(&ada_key.passkey, &hash).await.unwrap().contract_address;
        stellar.treasury_transfer(&home, 100_000_000).await.unwrap(); // 10 USDC
        let ada = person(&pool, "ada", &home, &ada_key).await;
        let bob = person(&pool, "bob", &wallet(12), &Device::new()).await;
        let cat = person(&pool, "cat", &wallet(13), &Device::new()).await;
        let app = app(&pool, Some(stellar.clone()));

        let body = json!({ "request_id": Uuid::new_v4(), "amount_usdc": "6", "people": 2, "reference": "Lunch", "expiry_period": "P1D" });
        let (status, prepared) = call(&app, &ada, "POST", "/split-links", body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{prepared}");
        let again = call(&app, &ada, "POST", "/split-links", body).await.1;
        assert_eq!((&again["link"]["id"], &again["publicKey"]["challenge"]), (&prepared["link"]["id"], &prepared["publicKey"]["challenge"]));
        let id: Uuid = prepared["link"]["id"].as_str().unwrap().parse().unwrap();
        let code = prepared["link"]["code"].as_str().unwrap().to_owned();
        assert_eq!(join(&app, &bob, &code).await.0, StatusCode::NOT_FOUND, "not approved yet");
        let approval = ada_key.approve(&prepared["publicKey"]);
        let mut view = call(&app, &ada, "POST", &format!("/split-links/{id}/approve"), approval).await.1;
        for _ in 0..30 {
            if view["state"] == "active" { break; }
            tokio::time::sleep(Duration::from_secs(1)).await;
            view = call(&app, &ada, "GET", &format!("/split-links/{id}"), Value::Null).await.1;
        }
        assert_eq!((&view["state"], &view["total_usdc"], &view["share_usdc"]), (&json!("active"), &json!("6"), &json!("3")), "{view}");
        assert_eq!(stellar.usdc_balance_of(&ada.wallet).await.unwrap(), 100_000_000, "nothing has left the wallet");

        // The same money can't be promised twice.
        let twice = json!({ "request_id": Uuid::new_v4(), "amount_usdc": "6", "people": 2, "expiry_period": "P1D" });
        assert_eq!(call(&app, &ada, "POST", "/split-links", twice).await.1["error"], "split_money_promised");

        let before = [stellar.usdc_balance_of(&bob.wallet).await.unwrap(), stellar.usdc_balance_of(&cat.wallet).await.unwrap()];
        let (a, b) = tokio::join!(join(&app, &bob, &code), join(&app, &cat, &code));
        assert_eq!((&a.1["my_share"], &b.1["my_share"]), (&json!("sending"), &json!("sending")), "{a:?} {b:?}");
        for _ in 0..60 {
            view = call(&app, &ada, "GET", &format!("/split-links/{id}"), Value::Null).await.1;
            if view["state"] == "processed" { break; }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!((&view["state"], &view["paid_usdc"]), (&json!("processed"), &json!("6")), "{view}");
        assert_eq!(stellar.usdc_balance_of(&bob.wallet).await.unwrap() - before[0], 30_000_000);
        assert_eq!(stellar.usdc_balance_of(&cat.wallet).await.unwrap() - before[1], 30_000_000);
        assert_eq!(stellar.usdc_balance_of(&ada.wallet).await.unwrap(), 40_000_000);
        assert_eq!(call(&app, &bob, "GET", "/transfers", Value::Null).await.1[0]["split"], true);

        // Even if Hie itself tried, the wallet pays out no more, and nothing
        // under the owner's own rule.
        let rule: i64 = sqlx::query_scalar("SELECT rule_id FROM split_links WHERE id = $1").bind(id).fetch_one(&pool).await.unwrap();
        for rule in [rule as u32, OWNER_RULE] {
            let request = TransferRequest { wallet_contract: &ada.wallet, destination: &bob.wallet, amount: 100_000, rule };
            let entry = stellar.authorize_share(id, &request).await.unwrap();
            let refused = stellar.sponsor_transfer(&request, entry).await.err().unwrap();
            if rule == OWNER_RULE {
                assert!(matches!(refused, TransferError::Rejected));
            } else {
                assert!(matches!(refused, TransferError::LimitReached));
            }
        }
    }
}
