use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use webauthn_rs::prelude::Url;

const ORIGIN: &str = "https://hie.example";

struct User {
    id: Uuid,
    cookie: String,
}

/// A signed-in user with a tag and a wallet.
async fn user(pool: &PgPool, tag: &str, name: &str) -> User {
    let (id, token) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO users (id, google_subject, username, first_name) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(id.to_string())
        .bind(tag)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + INTERVAL '1 hour')",
    )
    .bind(Sha256::digest(token.as_bytes()).as_slice())
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO passkeys (credential_id, user_id, credential) VALUES ($1, $2, '{}'::jsonb)")
        .bind(id.as_bytes().as_slice())
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO stellar_wallets (user_id, credential_id, contract_address, deployment_hash, verified_ledger)
         VALUES ($1, $2, $3, $4, 1)",
    )
    .bind(id)
    .bind(id.as_bytes().as_slice())
    .bind(format!("C{:0<55}", tag.to_uppercase()))
    .bind(id.simple().to_string())
    .execute(pool)
    .await
    .unwrap();
    User { id, cookie: format!("__Host-hie-session={token}") }
}

/// A payment row as `prepare`/`send` would leave it.
async fn payment(pool: &PgPool, from: &User, to: &User, state: &str, age: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO hie_transfers
           (id, sender_id, recipient_id, sender_wallet, recipient_wallet, amount_units, note,
            category, auth_xdr, created_at, claimed_at, tx_hash, sent_at)
         VALUES ($1, $2, $3, 'C1', 'C2', 15000000, 'lunch', 'Food & Dining', 'xdr',
            now() - interval '{age}',
            CASE WHEN $4 <> 'unsent' THEN now() END,
            CASE WHEN $4 = 'sent' THEN $1::text END,
            CASE WHEN $4 = 'sent' THEN now() - interval '{age}' END)"
    )))
    .bind(id)
    .bind(from.id)
    .bind(to.id)
    .bind(state)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn call(app: &Router, who: Option<&User>, request: axum::http::request::Builder, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = request.header(header::ORIGIN, ORIGIN).header(header::CONTENT_TYPE, "application/json");
    if let Some(who) = who {
        request = request.header(header::COOKIE, &who.cookie);
    }
    let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
    let response = app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn get(app: &Router, who: Option<&User>, path: &str) -> (StatusCode, Value) {
    call(app, who, Request::get(path), None).await
}

fn app(pool: &PgPool) -> Router {
    hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap()
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn a_tag_resolves_for_signed_in_users_only_and_never_to_yourself(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    user(&pool, "bola_pay", "Bola").await;

    assert_eq!(get(&app, None, "/transfers/recipients/bola_pay").await.0, StatusCode::UNAUTHORIZED);
    let (status, found) = get(&app, Some(&ada), "/transfers/recipients/@BOLA_pay").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(found, json!({ "tag": "bola_pay" }), "the Google name stays private");
    // Exact only: part of a tag must not list people.
    assert_eq!(get(&app, Some(&ada), "/transfers/recipients/bola").await.0, StatusCode::NOT_FOUND);
    let (status, own) = get(&app, Some(&ada), "/transfers/recipients/ADA").await;
    assert_eq!((status, &own["error"]), (StatusCode::BAD_REQUEST, &json!("own_tag")));
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn each_side_sees_only_what_it_should(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let bola = user(&pool, "bola", "Bola").await;
    let chidi = user(&pool, "chidi", "Chidi").await;
    let sent = payment(&pool, &ada, &bola, "sent", "1 hour").await;
    let sending = payment(&pool, &ada, &bola, "sending", "1 minute").await;
    let unsent = payment(&pool, &ada, &bola, "unsent", "1 minute").await;

    let (_, mine) = get(&app, Some(&ada), "/transfers").await;
    let ids: Vec<_> = mine.as_array().unwrap().iter().map(|t| t["id"].clone()).collect();
    assert_eq!(ids, [json!(sending), json!(sent)], "an abandoned review is not activity");
    assert_eq!(mine[1]["direction"], "sent");
    assert_eq!(mine[1]["amount_usdc"], "1.5");
    assert_eq!(mine[1]["category"], "Food & Dining");

    let (_, theirs) = get(&app, Some(&bola), "/transfers").await;
    assert_eq!(theirs.as_array().unwrap().len(), 1, "only money that arrived");
    assert_eq!(theirs[0]["direction"], "received");
    assert_eq!(theirs[0]["tag"], "ada");
    assert_eq!(theirs[0]["note"], "lunch");
    assert_eq!(theirs[0]["category"], Value::Null, "the category is private to the sender");

    assert_eq!(get(&app, Some(&bola), &format!("/transfers/{sending}")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&app, Some(&ada), &format!("/transfers/{unsent}")).await.1["state"], "unsent");
    assert_eq!(get(&app, Some(&chidi), &format!("/transfers/{sent}")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(&app, Some(&chidi), "/transfers").await.1, json!([]));
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn people_are_ordered_by_the_latest_payment(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let bola = user(&pool, "bola", "Bola").await;
    let chidi = user(&pool, "chidi", "Chidi").await;
    let dayo = user(&pool, "dayo", "Dayo").await;
    payment(&pool, &ada, &bola, "sent", "3 hours").await;
    payment(&pool, &ada, &bola, "sent", "2 hours").await;
    payment(&pool, &chidi, &ada, "sent", "1 hour").await;
    payment(&pool, &ada, &dayo, "unsent", "1 minute").await;

    let (_, people) = get(&app, Some(&ada), "/transfers/people").await;
    let seen: Vec<_> = people.as_array().unwrap().iter()
        .map(|p| (p["tag"].as_str().unwrap(), p["sent_count"].as_i64().unwrap()))
        .collect();
    assert_eq!(seen, [("chidi", 0), ("bola", 2)]);
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn bad_payments_are_refused_before_anything_is_signed(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    user(&pool, "bola", "Bola").await;
    let long = "x".repeat(61);
    for (body, status, code) in [
        (json!({"tag": "bola", "amount_usdc": "0"}), StatusCode::BAD_REQUEST, "amount_too_small"),
        (json!({"tag": "bola", "amount_usdc": "-5"}), StatusCode::BAD_REQUEST, "amount_too_small"),
        (json!({"tag": "bola", "amount_usdc": "0.009"}), StatusCode::BAD_REQUEST, "amount_too_small"),
        (json!({"tag": "bola", "amount_usdc": "1", "note": long}), StatusCode::BAD_REQUEST, "note_too_long"),
        (json!({"tag": "@Ada", "amount_usdc": "1"}), StatusCode::BAD_REQUEST, "own_tag"),
        (json!({"tag": "nobody", "amount_usdc": "1"}), StatusCode::NOT_FOUND, "username_not_found"),
    ] {
        let (got, answer) = call(&app, Some(&ada), Request::post("/transfers/prepare"), Some(body.clone())).await;
        assert_eq!((got, &answer["error"]), (status, &json!(code)), "{body}");
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM hie_transfers").fetch_one(&pool).await.unwrap();
    assert_eq!(rows, 0);
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn only_the_sender_can_approve_and_only_in_time(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let bola = user(&pool, "bola", "Bola").await;
    let credential = json!({ "credential": {
        "id": "AAAA", "rawId": "AAAA", "type": "public-key", "extensions": {},
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA", "signature": "AAAA", "userHandle": null },
    }});
    let approve = |id: Uuid| Request::post(format!("/transfers/{id}/send"));

    let old = payment(&pool, &ada, &bola, "unsent", "11 minutes").await;
    let (status, answer) = call(&app, Some(&ada), approve(old), Some(credential.clone())).await;
    assert_eq!((status, &answer["error"]), (StatusCode::GONE, &json!("payment_authorization_invalid")));

    let fresh = payment(&pool, &ada, &bola, "unsent", "1 minute").await;
    assert_eq!(call(&app, Some(&bola), approve(fresh), Some(credential.clone())).await.0, StatusCode::NOT_FOUND);
    // A passkey that isn't on the account.
    let (status, answer) = call(&app, Some(&ada), approve(fresh), Some(credential.clone())).await;
    assert_eq!((status, &answer["error"]), (StatusCode::BAD_REQUEST, &json!("credential_rejected")));
    assert_eq!(get(&app, Some(&ada), &format!("/transfers/{fresh}")).await.1["state"], "unsent");

    // A second tap on a payment already on its way reports it; it isn't sent again.
    let sending = payment(&pool, &ada, &bola, "sending", "1 minute").await;
    let (status, answer) = call(&app, Some(&ada), approve(sending), Some(credential)).await;
    assert_eq!((status, &answer["state"]), (StatusCode::OK, &json!("sending")));
}
