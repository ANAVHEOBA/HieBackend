//! End-to-end test of the Linq-backed KYC + offramp pipeline against a local
//! stub that stands in for Linq. No network, no money, no deploy. It exercises
//! the OPay-shaped flow and the robustness guarantees:
//!
//!   * before-checker gate (create refused until KYC verified)
//!   * KYC: create customer -> submit NIN -> Tier 1
//!   * create offramp order (deposit address returned)
//!   * webhook: signature required, advances the order
//!   * idempotency: a duplicate webhook is a no-op
//!   * monotonic status: a late "processing" never reopens "completed"
//!   * poll fallback: /refresh pulls status from Linq
//!
//! Run with a Postgres reachable via DATABASE_URL (sqlx::test makes an
//! isolated database per test): `DATABASE_URL=... cargo test --test linq_offramp`.

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::Query,
    http::{HeaderMap, Request, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::HashMap;
use tower::ServiceExt;
use uuid::Uuid;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::Url;

const ORIGIN: &str = "https://hie.example";
const API_KEY: &str = "test-api-key";
const WEBHOOK_SECRET: &str = "test-webhook-secret";

// --- Stub Linq -------------------------------------------------------------

fn require_key(headers: &HeaderMap) -> Result<(), StatusCode> {
    match headers.get("X-API-Key").and_then(|v| v.to_str().ok()) {
        Some(key) if key == API_KEY => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn stub_customers(headers: HeaderMap, Json(body): Json<Value>) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    Ok(Json(json!({
        "customerRef": body["customerRef"],
        "verified": false,
        "created": true,
    })))
}

async fn stub_kyc(headers: HeaderMap, Json(body): Json<Value>) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    Ok(Json(json!({
        "customerRef": body["customerRef"],
        "verified": true,
        "status": "verified",
    })))
}

async fn stub_offramp(headers: HeaderMap, Json(body): Json<Value>) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    // The real API refuses an order with a blank bank name.
    if body["bankName"].as_str().unwrap_or("").is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(json!({
        "id": format!("linq_{}", Uuid::new_v4()),
        "walletAddress": "0xDEP0517ADDRE55",
        "coinType": "0x44f8::usdsui::USDSUI",
        "coin": "usdsui",
        "chain": "sui",
        "amountStableCoin": 1.22,
        "amountNGN": 2000.00,
        "rate": 1639.34,
        "currency": "NGN",
        "status": "initiated",
    })))
}

async fn stub_status(headers: HeaderMap, Query(_q): Query<HashMap<String, String>>) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    Ok(Json(json!({ "status": "completed" })))
}

async fn stub_rate(headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    Ok(Json(json!({ "rate": 1655.00, "currency": "NGN", "coin": "USD" })))
}

async fn stub_verifybank(headers: HeaderMap, Json(body): Json<Value>) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    Ok(Json(json!({
        "accountName": "Jane Doe",
        "bankName": (body["bankCode"] == "033").then_some("United Bank for Africa"),
        "accountNumber": body["accountNumber"],
        "bankCode": body["bankCode"],
    })))
}

async fn stub_onramp(headers: HeaderMap, Json(body): Json<Value>) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    Ok(Json(json!({
        "orderId": format!("linq_on_{}", Uuid::new_v4()),
        "customerRef": body["customerRef"],
        "accountNumber": "0123456789",
        "bankName": "Providus Bank",
        "accountName": "Linq Onramp Payment",
        "amountNgn": 1596.08,
        "amountStableCoin": body["amountStableCoin"],
        "fee": 50.00,
        "expiresAt": "2030-01-01T00:00:00Z",
        "status": "awaiting payment",
    })))
}

async fn stub_onramp_status(headers: HeaderMap, Query(_q): Query<HashMap<String, String>>) -> Result<Json<Value>, StatusCode> {
    require_key(&headers)?;
    Ok(Json(json!({ "status": "completed" })))
}

async fn stub_onramprate() -> Json<Value> {
    Json(json!(1600.0))
}

async fn stub_banks() -> Json<Value> {
    Json(json!([
        {"name": "United Bank for Africa", "code": "033"},
        {"name": "Guaranty Trust Bank", "code": "058"}
    ]))
}

/// Bind a stub Linq on an ephemeral port and serve it in the background.
async fn spawn_stub() -> String {
    let stub = Router::new()
        .route("/b2b/customers", post(stub_customers))
        .route("/b2b/customers/kyc", post(stub_kyc))
        .route("/b2b/offramp", post(stub_offramp))
        .route("/b2b/status", get(stub_status))
        .route("/b2b/rate", get(stub_rate))
        .route("/b2b/verifybank", post(stub_verifybank))
        .route("/b2b/onramp", post(stub_onramp))
        .route("/b2b/onramp/status", get(stub_onramp_status))
        .route("/onramprate", get(stub_onramprate))
        .route("/nigerian-banks.json", get(stub_banks));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, stub).await.unwrap();
    });
    format!("http://{addr}")
}

// --- Helpers ---------------------------------------------------------------

async fn json_body(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn signed_in_user(pool: &PgPool) -> String {
    let (id, token) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO users (id, google_subject) VALUES ($1, $2)")
        .bind(id)
        .bind(id.to_string())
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
    format!("__Host-hie-session={token}")
}

fn response_cookie(response: &Response, prefix: &str) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(prefix))
        .map(|v| v.split(';').next().unwrap().to_owned())
        .unwrap()
}

/// Register a passkey for the signed-in user and return (browser cookie,
/// authenticator). The authenticator is kept so it can sign payment challenges.
async fn register_passkey(app: &Router, session: &str) -> (String, SoftPasskey) {
    let mut authenticator = SoftPasskey::new(true);
    let start = app
        .clone()
        .oneshot(
            Request::post("/auth/passkeys/register/start")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::OK);
    let browser = response_cookie(&start, "__Host-hie-registration=");
    let reg = json_body(start).await;
    let options = serde_json::from_value(json!({ "publicKey": reg["publicKey"] })).unwrap();
    let credential = authenticator
        .do_registration(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let finish = post_json(
        app,
        "/auth/passkeys/register/finish",
        &format!("{browser}; {session}"),
        json!({ "registration_id": reg["registration_id"], "credential": credential }),
    )
    .await;
    assert_eq!(finish.status(), StatusCode::CREATED);
    (browser, authenticator)
}

/// Pay: authorize the order (step 1), sign the returned challenge with the
/// passkey, then confirm (step 2). Returns the authorize response unchanged if
/// it wasn't a 200 — so gate/validation failures surface to the caller.
async fn pay(
    app: &Router,
    cookie: &str,
    authenticator: &mut SoftPasskey,
    body: Value,
) -> Response {
    let authorized = post_json(app, "/offramp/orders/authorize", cookie, body).await;
    if authorized.status() != StatusCode::OK {
        return authorized;
    }
    let authorized = json_body(authorized).await;
    let options =
        serde_json::from_value(json!({ "publicKey": authorized["publicKey"] })).unwrap();
    let assertion = authenticator
        .do_authentication(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    post_json(
        app,
        "/offramp/orders",
        cookie,
        json!({ "authorization_id": authorized["authorization_id"], "credential": assertion }),
    )
    .await
}

async fn post_json(app: &Router, path: &str, cookie: &str, body: Value) -> Response {
    app.clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn get_path(app: &Router, path: &str, cookie: &str) -> Response {
    app.clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn delete_path(app: &Router, path: &str, cookie: &str) -> Response {
    app.clone()
        .oneshot(
            Request::delete(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

/// Deliver a webhook with a given signature header value.
async fn post_webhook(app: &Router, raw: &[u8], signature: &str) -> Response {
    app.clone()
        .oneshot(
            Request::post("/webhooks/linq")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-Linq-Signature", signature)
                .body(Body::from(raw.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap()
}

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
    for i in 0..BLOCK {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

fn sign(raw: &[u8]) -> String {
    format!("sha256={}", hex::encode(hmac_sha256(WEBHOOK_SECRET.as_bytes(), raw)))
}

fn order_body() -> Value {
    json!({
        "amount_ngn": 2000.00,
        "bank_account": "1234567890",
        "bank_code": "033",
        "bank_name": "United Bank for Africa",
        "account_name": "John Doe"
    })
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn kyc_gates_offramp_and_webhooks_drive_status(pool: PgPool) {
    // Point the Linq client at the stub BEFORE the app is built — client() is a
    // OnceLock initialised on first use (the reconciler spawns at router build).
    let base_url = spawn_stub().await;
    unsafe {
        std::env::set_var("LINQ_API_KEY", API_KEY);
        std::env::set_var("LINQ_API_WEBHOOK_SECRET", WEBHOOK_SECRET);
        std::env::set_var("LINQ_BASE_URL", &base_url);
        std::env::set_var("LINQ_BANKS_URL", format!("{base_url}/nigerian-banks.json"));
    }

    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let session = signed_in_user(&pool).await;
    // Payments are authorized with a passkey, so the user needs one registered.
    let (browser, mut authenticator) = register_passkey(&app, &session).await;
    let cookie = format!("{browser}; {session}");

    // 1. Before-checker: authorizing an order before KYC is refused at the gate.
    let gated = post_json(&app, "/offramp/orders/authorize", &cookie, order_body()).await;
    assert_eq!(gated.status(), StatusCode::FORBIDDEN, "unverified user is gated");
    assert_eq!(json_body(gated).await["error"], "kyc_upgrade_required");

    // 2. KYC: create customer -> next task is to submit the NIN.
    let created = post_json(
        &app,
        "/kyc/customer",
        &cookie,
        json!({"first_name": "John", "last_name": "Doe", "email": "john@example.com", "phone": "08012345678"}),
    )
    .await;
    assert_eq!(created.status(), StatusCode::OK);
    let created = json_body(created).await;
    assert_eq!(created["verified"], false);
    assert_eq!(created["next_task"], "submit_nin");

    // 3. KYC: submit NIN -> verified, Tier 1, no next task.
    let verified = post_json(&app, "/kyc/verify", &cookie, json!({"nin": "12345678901"})).await;
    assert_eq!(verified.status(), StatusCode::OK);
    let verified = json_body(verified).await;
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["tier"], 1);
    assert_eq!(verified["next_task"], Value::Null);

    // A bad NIN is rejected by our own validation, before Linq.
    let bad_nin = post_json(&app, "/kyc/verify", &cookie, json!({"nin": "123"})).await;
    assert_eq!(bad_nin.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad_nin).await["error"], "kyc_invalid_input");

    // 4. Create the offramp order now that the gate passes — authorized with a
    //    passkey (OPay's step-up, WebAuthn instead of a PIN).
    let order = pay(&app, &cookie, &mut authenticator, order_body()).await;
    assert_eq!(order.status(), StatusCode::OK);
    let order = json_body(order).await;
    assert_eq!(order["state"], "initiated");
    assert_eq!(order["wallet_address"], "0xDEP0517ADDRE55");
    assert_eq!(order["chain"], "sui");
    assert_eq!(order["currency"], "NGN");
    // The stored payee name is the bank-verified one, never client input.
    assert_eq!(order["account_name"], "Jane Doe");
    // The order exposes its idempotency key for safe retries.
    assert!(order["idempotency_key"].as_str().is_some_and(|k| !k.is_empty()));
    let order_id = order["id"].as_str().unwrap().to_owned();
    let linq_order_id = order["linq_order_id"].as_str().unwrap().to_owned();

    // Invalid payout input is refused at authorize, before any passkey prompt.
    let bad = post_json(
        &app,
        "/offramp/orders/authorize",
        &cookie,
        json!({"amount_ngn": 2000, "bank_account": "123", "bank_code": "033"}),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad).await["error"], "offramp_invalid_input");

    // A confirm without a valid authorization is refused.
    let unauthorized = post_json(
        &app,
        "/offramp/orders",
        &cookie,
        json!({"authorization_id": Uuid::new_v4().to_string(), "credential": null}),
    )
    .await;
    assert!(
        unauthorized.status() == StatusCode::GONE
            || unauthorized.status() == StatusCode::UNPROCESSABLE_ENTITY,
        "a bogus confirm is rejected, got {}",
        unauthorized.status()
    );

    // 5. Webhook with a bad signature is refused.
    let completed_event = json!({
        "event": "order.completed",
        "orderId": linq_order_id,
        "status": "completed",
        "chain": "sui",
        "amountNGN": 2000.00,
        "amountStableCoin": 1.22,
        "currency": "NGN",
        "txHash": "0xabc123"
    })
    .to_string();
    let forged = post_webhook(&app, completed_event.as_bytes(), "sha256=deadbeef").await;
    assert_eq!(forged.status(), StatusCode::UNAUTHORIZED, "forged signature refused");

    // A correctly signed webhook advances the order to completed.
    let good = post_webhook(&app, completed_event.as_bytes(), &sign(completed_event.as_bytes())).await;
    assert_eq!(good.status(), StatusCode::OK);
    let detail = json_body(get_path(&app, &format!("/offramp/orders/{order_id}"), &cookie).await).await;
    assert_eq!(detail["state"], "completed");

    // 6. Idempotency: the same delivery again is a no-op, still completed.
    let dup = post_webhook(&app, completed_event.as_bytes(), &sign(completed_event.as_bytes())).await;
    assert_eq!(dup.status(), StatusCode::OK);
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM linq_webhook_events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(events, 1, "duplicate delivery deduped to one stored event");

    // 7. Monotonic: a late "processing" must not reopen a completed order.
    let late = json!({
        "event": "order.processing",
        "orderId": linq_order_id,
        "status": "processing"
    })
    .to_string();
    let late_resp = post_webhook(&app, late.as_bytes(), &sign(late.as_bytes())).await;
    assert_eq!(late_resp.status(), StatusCode::OK);
    let detail = json_body(get_path(&app, &format!("/offramp/orders/{order_id}"), &cookie).await).await;
    assert_eq!(detail["state"], "completed", "terminal status is never reopened");
    assert_eq!(detail["tx_hash"], "0xabc123", "the on-chain hash is stored on the order");

    // Receipt: shareable, carries the on-chain hash + completion time, and is
    // served per-user (and from the terminal-receipt cache on repeat reads).
    let receipt_path = format!("/offramp/orders/{order_id}/receipt");
    let receipt = json_body(get_path(&app, &receipt_path, &cookie).await).await;
    assert_eq!(receipt["state"], "completed");
    assert_eq!(receipt["reference"], linq_order_id);
    assert_eq!(receipt["tx_hash"], "0xabc123");
    assert_eq!(receipt["payee"]["account_name"], "Jane Doe");
    assert_eq!(receipt["payee"]["bank_name"], "United Bank for Africa");
    assert!(receipt["completed_at_unix"].is_number(), "completed_at is stamped");
    // Repeat read (cache hit) returns the same receipt.
    let again = json_body(get_path(&app, &receipt_path, &cookie).await).await;
    assert_eq!(again["tx_hash"], "0xabc123");
    // A different user cannot read it.
    let stranger = signed_in_user(&pool).await;
    assert_eq!(
        get_path(&app, &receipt_path, &stranger).await.status(),
        StatusCode::NOT_FOUND
    );

    // 7b. On-chain deposit send. The order view always carries deposit_tx_hash
    // (null until the smart wallet's send is broadcast). This test app has no
    // Stellar RPC configured, so prepare/submit report the capability as
    // unavailable rather than pretending to move funds.
    assert!(
        detail.get("deposit_tx_hash").is_some() && detail["deposit_tx_hash"].is_null(),
        "order exposes deposit_tx_hash, null before the send"
    );
    assert_eq!(detail["deposit_state"], "unsent");
    let prep = post_json(&app, "/offramp/orders/prepare", &cookie, order_body()).await;
    assert_eq!(prep.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 8. Poll fallback: a second order resolved via /refresh (stub says completed).
    let order2 = json_body(pay(&app, &cookie, &mut authenticator, order_body()).await).await;
    let order2_id = order2["id"].as_str().unwrap().to_owned();
    assert_eq!(order2["state"], "initiated");
    let refreshed = post_json(&app, &format!("/offramp/orders/{order2_id}/refresh"), &cookie, json!({})).await;
    assert_eq!(refreshed.status(), StatusCode::OK);
    assert_eq!(json_body(refreshed).await["state"], "completed");

    // 9. Quote: cached rate, pure arithmetic, no auth needed.
    let quote = get_path(&app, "/offramp/quote?amount_stablecoin=10", "").await;
    assert_eq!(quote.status(), StatusCode::OK);
    let quote = json_body(quote).await;
    assert_eq!(quote["rate"], 1655.0);
    assert!((quote["amount_ngn"].as_f64().unwrap() - 16550.0).abs() < 1e-6);
    assert_eq!(quote["amount_stablecoin"], 10.0);
    // The other direction, and ambiguous input rejected.
    let quote_ngn = json_body(get_path(&app, "/offramp/quote?amount_ngn=16550", "").await).await;
    assert!((quote_ngn["amount_stablecoin"].as_f64().unwrap() - 10.0).abs() < 1e-6);
    assert_eq!(
        get_path(&app, "/offramp/quote?amount_ngn=1&amount_stablecoin=1", "").await.status(),
        StatusCode::BAD_REQUEST
    );

    // 10. Bank list: served from cache as JSON bytes, no auth.
    let banks = get_path(&app, "/offramp/banks", "").await;
    assert_eq!(banks.status(), StatusCode::OK);
    assert_eq!(banks.headers()[header::CONTENT_TYPE], "application/json");
    let banks = json_body(banks).await;
    assert_eq!(banks[0]["code"], "033");

    // 11. Verify bank: authenticated; result cached after the first call.
    let verify = post_json(
        &app,
        "/offramp/verify-bank",
        &cookie,
        json!({"bank_code": "033", "account_number": "1234567890"}),
    )
    .await;
    assert_eq!(verify.status(), StatusCode::OK);
    assert_eq!(json_body(verify).await["accountName"], "Jane Doe");
    // Second call returns the same (served from cache).
    let again = post_json(
        &app,
        "/offramp/verify-bank",
        &cookie,
        json!({"bank_code": "033", "account_number": "1234567890"}),
    )
    .await;
    assert_eq!(json_body(again).await["accountName"], "Jane Doe");
    // Validation: a short account number is refused before any Linq call.
    let bad = post_json(
        &app,
        "/offramp/verify-bank",
        &cookie,
        json!({"bank_code": "033", "account_number": "123"}),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad).await["error"], "offramp_invalid_input");

    // 12. Beneficiaries (OPay's "known" cash-out): verify-then-save, with the
    //     bank-verified name, then pay it by id.
    let saved = post_json(
        &app,
        "/offramp/beneficiaries",
        &cookie,
        json!({"bank_code": "033", "account_number": "1234567890", "label": "Rent"}),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);
    let saved = json_body(saved).await;
    assert_eq!(saved["account_name"], "Jane Doe"); // bank-verified, not client text
    assert_eq!(saved["label"], "Rent");
    let beneficiary_id = saved["id"].as_str().unwrap().to_owned();

    // It appears in the recent-first list. (The earlier raw-path order also
    // auto-saved its destination, so there are two.)
    let list = json_body(get_path(&app, "/offramp/beneficiaries", &cookie).await).await;
    assert!(list.as_array().unwrap().iter().any(|b| b["id"] == beneficiary_id.as_str()));

    // Pay the saved beneficiary by id — no raw bank fields needed, passkey-signed.
    let by_beneficiary = pay(
        &app,
        &cookie,
        &mut authenticator,
        json!({"amount_ngn": 3000.00, "beneficiary_id": beneficiary_id}),
    )
    .await;
    assert_eq!(by_beneficiary.status(), StatusCode::OK);
    let by_beneficiary = json_body(by_beneficiary).await;
    assert_eq!(by_beneficiary["state"], "initiated");
    assert_eq!(by_beneficiary["account_name"], "Jane Doe");

    // The real name enquiry often leaves the bank's name out: it comes from the
    // bank list, for new accounts and for ones saved without it.
    let unnamed = json_body(
        post_json(
            &app,
            "/offramp/beneficiaries",
            &cookie,
            json!({"bank_code": "058", "account_number": "1234567890"}),
        )
        .await,
    )
    .await;
    assert_eq!(unnamed["bank_name"], "Guaranty Trust Bank");
    sqlx::query("UPDATE beneficiaries SET bank_name = '' WHERE bank_code = '058'")
        .execute(&pool)
        .await
        .unwrap();
    let list = json_body(get_path(&app, "/offramp/beneficiaries", &cookie).await).await;
    assert!(list.as_array().unwrap().iter().all(|b| b["bank_name"] != ""));
    let paid = pay(
        &app,
        &cookie,
        &mut authenticator,
        json!({"amount_ngn": 3000.00, "beneficiary_id": unnamed["id"]}),
    )
    .await;
    assert_eq!(paid.status(), StatusCode::OK);
    assert_eq!(json_body(paid).await["bank_name"], "Guaranty Trust Bank");

    // An unknown beneficiary id is a 404 at authorize, not a 500.
    let missing = post_json(
        &app,
        "/offramp/orders/authorize",
        &cookie,
        json!({"amount_ngn": 3000.00, "beneficiary_id": Uuid::new_v4().to_string()}),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(json_body(missing).await["error"], "beneficiary_not_found");

    // Delete it.
    let deleted = delete_path(&app, &format!("/offramp/beneficiaries/{beneficiary_id}"), &cookie).await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let deleted_again = delete_path(&app, &format!("/offramp/beneficiaries/{beneficiary_id}"), &cookie).await;
    assert_eq!(deleted_again.status(), StatusCode::NOT_FOUND);

    // 13. Onramp (NGN -> crypto): no passkey step-up; returns bank instructions.
    let stellar_wallet = format!("G{}", "A".repeat(55));
    let sui_wallet = format!("0x{}", "a".repeat(64));
    let on = post_json(
        &app,
        "/onramp/orders",
        &cookie,
        json!({"amount_stablecoin": 10.0, "coin": "stellar", "wallet_address": stellar_wallet}),
    )
    .await;
    assert_eq!(on.status(), StatusCode::OK);
    let on = json_body(on).await;
    assert_eq!(on["state"], "initiated");
    assert_eq!(on["status"], "awaiting payment");
    assert_eq!(on["account_number"], "0123456789");
    assert_eq!(on["bank_name"], "Providus Bank");
    assert_eq!(on["amount_ngn"], "1596.08");
    assert_eq!(on["coin"], "usdc");
    let on_id = on["id"].as_str().unwrap().to_owned();
    let on_linq = on["linq_order_id"].as_str().unwrap().to_owned();
    // The server generated an idempotency key and hands it back so the client
    // can retry safely; reusing it returns the same order (not a second one).
    let on_key = on["idempotency_key"].as_str().unwrap().to_owned();
    assert!(!on_key.is_empty(), "server generates and returns an idempotency key");
    let retried = json_body(
        post_json(
            &app,
            "/onramp/orders",
            &cookie,
            json!({"amount_stablecoin": 10.0, "coin": "stellar", "wallet_address": stellar_wallet, "idempotency_key": on_key}),
        )
        .await,
    )
    .await;
    assert_eq!(retried["id"], on_id, "reusing the returned key is the same order");

    // Idempotency: same key returns the same order (one Linq create).
    let key = Uuid::new_v4().to_string();
    let first = json_body(post_json(&app, "/onramp/orders", &cookie, json!({"amount_stablecoin": 5.0, "coin": "sui", "wallet_address": sui_wallet, "idempotency_key": key})).await).await;
    let second = json_body(post_json(&app, "/onramp/orders", &cookie, json!({"amount_stablecoin": 5.0, "coin": "sui", "wallet_address": sui_wallet, "idempotency_key": key})).await).await;
    assert_eq!(first["id"], second["id"], "same key is one order");

    // Validation.
    let bad_coin = post_json(&app, "/onramp/orders", &cookie, json!({"amount_stablecoin": 1.0, "coin": "doge", "wallet_address": stellar_wallet})).await;
    assert_eq!(bad_coin.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad_coin).await["error"], "onramp_invalid_input");
    let bad_wallet = post_json(&app, "/onramp/orders", &cookie, json!({"amount_stablecoin": 1.0, "coin": "sui", "wallet_address": "0xdead"})).await;
    assert_eq!(bad_wallet.status(), StatusCode::BAD_REQUEST);
    let over_cap = post_json(&app, "/onramp/orders", &cookie, json!({"amount_stablecoin": 1001.0, "coin": "stellar", "wallet_address": stellar_wallet})).await;
    assert_eq!(over_cap.status(), StatusCode::BAD_REQUEST);
    let xlm_no_rate = post_json(&app, "/onramp/orders", &cookie, json!({"amount_stablecoin": 1.0, "coin": "xlm", "wallet_address": stellar_wallet})).await;
    assert_eq!(xlm_no_rate.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(xlm_no_rate).await["error"], "onramp_invalid_input");

    // The shared webhook receiver advances onramp orders too.
    let on_event = json!({
        "event": "order.completed", "orderId": on_linq, "status": "completed",
        "chain": "stellar", "amountNGN": 1596.08, "amountStableCoin": 10.0,
        "currency": "NGN", "txHash": "0xonramphash"
    })
    .to_string();
    let delivered = post_webhook(&app, on_event.as_bytes(), &sign(on_event.as_bytes())).await;
    assert_eq!(delivered.status(), StatusCode::OK);
    let done = json_body(get_path(&app, &format!("/onramp/orders/{on_id}"), &cookie).await).await;
    assert_eq!(done["state"], "completed");
    assert_eq!(done["tx_hash"], "0xonramphash");

    // Onramp receipt.
    let r = json_body(get_path(&app, &format!("/onramp/orders/{on_id}/receipt"), &cookie).await).await;
    assert_eq!(r["state"], "completed");
    assert_eq!(r["reference"], on_linq);
    assert_eq!(r["deposit"]["bank_name"], "Providus Bank");
    assert_eq!(r["wallet_address"], stellar_wallet);
    assert_eq!(r["tx_hash"], "0xonramphash");
}
