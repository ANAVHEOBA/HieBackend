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

/// A made-up but valid `C…` address.
fn contract(seed: u8) -> String {
    stellar_xdr::ContractId(stellar_xdr::Hash([seed; 32])).to_string()
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn an_address_is_checked_before_it_can_be_paid(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let bola = user(&pool, "bola", "Bola").await;
    for (who, seed) in [(&ada, 1), (&bola, 2)] {
        sqlx::query("UPDATE stellar_wallets SET contract_address = $2 WHERE user_id = $1")
            .bind(who.id)
            .bind(contract(seed))
            .execute(&pool)
            .await
            .unwrap();
    }
    let path = |address: &str| format!("/crypto/recipients/{address}");
    let theirs = contract(2);

    assert_eq!(get(&app, None, &path(&theirs)).await.0, StatusCode::UNAUTHORIZED);
    let (status, found) = get(&app, Some(&ada), &path(&theirs)).await;
    assert_eq!((status, found), (StatusCode::OK, json!({ "address": theirs, "tag": "bola", "memo_required": false, "muxed_id": null })));

    // One wrong letter.
    let swapped = if theirs.ends_with('A') { 'B' } else { 'A' };
    let typo = format!("{}{swapped}", &theirs[..55]);
    for (address, code) in [
        (typo.as_str(), "address_invalid"),
        ("hello", "address_invalid"),
        ("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "address_not_stellar"),
        ("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "address_not_stellar"),
        (contract(1).as_str(), "address_own"),
    ] {
        let (status, answer) = get(&app, Some(&ada), &path(address)).await;
        assert_eq!((status, &answer["error"]), (StatusCode::BAD_REQUEST, &json!(code)), "{address}");
        let body = json!({ "address": address, "amount_usdc": "1" });
        let (_, answer) = call(&app, Some(&ada), Request::post("/crypto/intents"), Some(body)).await;
        assert_eq!(answer["error"], code, "paying it is refused too: {address}");
    }
    let body = json!({ "address": theirs, "amount_usdc": "0.001" });
    let (_, answer) = call(&app, Some(&ada), Request::post("/crypto/intents"), Some(body)).await;
    assert_eq!(answer["error"], "amount_too_small");
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn a_wallet_payment_shows_its_address_to_the_sender_only(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let bola = user(&pool, "bola", "Bola").await;
    let sent = payment(&pool, &ada, &bola, "sent", "1 hour").await;
    sqlx::query("UPDATE hie_transfers SET recipient_id = NULL, recipient_wallet = 'GOUTSIDE' WHERE id = $1")
        .bind(sent)
        .execute(&pool)
        .await
        .unwrap();

    let (_, mine) = get(&app, Some(&ada), "/transfers").await;
    assert_eq!((&mine[0]["address"], &mine[0]["tag"]), (&json!("GOUTSIDE"), &Value::Null));
    assert_eq!(get(&app, Some(&ada), &format!("/crypto/intents/{sent}")).await.1["state"], "sent");
    assert_eq!(get(&app, Some(&ada), "/transfers/people").await.1, json!([]), "a wallet is not a person");
    assert_eq!(get(&app, Some(&bola), "/transfers").await.1, json!([]));
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn saved_addresses_are_private_and_renamed_not_repeated(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let bola = user(&pool, "bola", "Bola").await;
    let save = |address: String, label: &str| (Request::post("/crypto/saved-addresses"), json!({ "address": address, "label": label }));

    let (request, body) = save(contract(3), "  My LOBSTR ");
    let (status, saved) = call(&app, Some(&ada), request, Some(body)).await;
    assert_eq!((status, &saved["label"]), (StatusCode::OK, &json!("My LOBSTR")));
    let (request, body) = save(contract(3), "Savings");
    call(&app, Some(&ada), request, Some(body)).await;
    for (address, label, code) in [("GNOPE".to_owned(), "x", "address_invalid"), (contract(4), " ", "label_invalid")] {
        let (request, body) = save(address, label);
        assert_eq!(call(&app, Some(&ada), request, Some(body)).await.1["error"], code);
    }

    let (_, list) = get(&app, Some(&ada), "/crypto/saved-addresses").await;
    assert_eq!(list, json!([{ "id": saved["id"], "address": contract(3), "memo": "", "memo_type": "", "label": "Savings" }]));
    assert_eq!(get(&app, Some(&bola), "/crypto/saved-addresses").await.1, json!([]));

    let path = format!("/crypto/saved-addresses/{}", saved["id"].as_str().unwrap());
    call(&app, Some(&bola), Request::delete(&path), None).await;
    assert_eq!(get(&app, Some(&ada), "/crypto/saved-addresses").await.1.as_array().unwrap().len(), 1);
    assert_eq!(call(&app, Some(&ada), Request::delete(&path), None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(get(&app, Some(&ada), "/crypto/saved-addresses").await.1, json!([]));
}

/// A made-up exchange: its `G…` address, and its `M…` address for customer 42.
fn exchange() -> (String, String) {
    use stellar_xdr::{AccountId, MuxedAccountMed25519, PublicKey, Uint256};
    let key = Uint256([9; 32]);
    (
        AccountId(PublicKey::PublicKeyTypeEd25519(key.clone())).to_string(),
        MuxedAccountMed25519 { id: 42, ed25519: key }.to_string(),
    )
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn a_wrong_memo_is_refused_before_anything_is_signed(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let (g, m) = exchange();
    for (address, memo, kind, code) in [
        (g.clone(), "this memo is far too long to fit", "text", "memo_invalid"),
        (g.clone(), "12a", "id", "memo_invalid"),
        (g.clone(), "12", "hash", "memo_invalid"),
        (m, "43", "id", "memo_invalid"),
        (contract(5), "12", "id", "memo_not_supported"),
    ] {
        let body = json!({ "address": address, "amount_usdc": "1", "memo": memo, "memo_type": kind });
        let (_, answer) = call(&app, Some(&ada), Request::post("/crypto/intents"), Some(body)).await;
        assert_eq!(answer["error"], code, "{memo} {kind}");
    }
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn one_exchange_can_be_saved_with_several_memos(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let (g, m) = exchange();
    for body in [
        json!({ "address": g, "memo": "7", "memo_type": "id", "label": "Mine" }),
        json!({ "address": g, "memo": "8", "memo_type": "text", "label": "Friend" }),
        json!({ "address": m, "label": "Kraken" }),
    ] {
        let (status, _) = call(&app, Some(&ada), Request::post("/crypto/saved-addresses"), Some(body)).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (_, list) = get(&app, Some(&ada), "/crypto/saved-addresses").await;
    let mut seen: Vec<_> = list.as_array().unwrap().iter()
        .map(|s| (s["label"].as_str().unwrap(), s["memo"].as_str().unwrap(), s["memo_type"].as_str().unwrap()))
        .collect();
    seen.sort();
    assert_eq!(seen, [("Friend", "8", "text"), ("Kraken", "42", "muxed"), ("Mine", "7", "id")]);
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn a_memo_payment_is_sent_only_when_the_exchange_has_it(pool: PgPool) {
    let app = app(&pool);
    let ada = user(&pool, "ada", "Ada").await;
    let bola = user(&pool, "bola", "Bola").await;
    let id = payment(&pool, &ada, &bola, "sent", "1 minute").await;
    let set = |sql: &'static str| sqlx::query(sql).bind(id).execute(&pool);
    set("UPDATE hie_transfers SET recipient_id = NULL, recipient_wallet = 'GEX', memo = '7',
         memo_type = 'id', via_wallet = 'GHIE', claimed_at = now() WHERE id = $1").await.unwrap();
    let path = format!("/transfers/{id}");

    let (_, view) = get(&app, Some(&ada), &path).await;
    assert_eq!((&view["state"], &view["memo"], &view["tx_hash"]), (&json!("sending"), &json!("7"), &Value::Null));
    set("UPDATE hie_transfers SET forward_hash = 'f00d' WHERE id = $1").await.unwrap();
    let (_, view) = get(&app, Some(&ada), &path).await;
    assert_eq!((&view["state"], &view["tx_hash"]), (&json!("sent"), &json!("f00d")));
    set("UPDATE hie_transfers SET refunding = true WHERE id = $1").await.unwrap();
    assert_eq!(get(&app, Some(&ada), &path).await.1["state"], "returned");
}
