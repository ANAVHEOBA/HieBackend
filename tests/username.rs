use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use webauthn_rs::prelude::Url;

const ORIGIN: &str = "https://hie.example";

async fn json_body(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn signed_in_user(pool: &PgPool) -> (Uuid, String) {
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
    (id, format!("__Host-hie-session={token}"))
}

async fn claim(app: &Router, cookie: &str, username: &str) -> Response {
    app.clone()
        .oneshot(
            Request::post("/auth/username")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"username": username}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn lookup(app: &Router, username: &str) -> Response {
    app.clone()
        .oneshot(
            Request::get(format!("/users/{username}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn claiming_a_username_is_permanent_and_case_insensitively_unique(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let (alice, alice_cookie) = signed_in_user(&pool).await;
    let (_bob, bob_cookie) = signed_in_user(&pool).await;

    assert_eq!(claim(&app, &alice_cookie, "al").await.status(), StatusCode::BAD_REQUEST, "too short");
    assert_eq!(claim(&app, &alice_cookie, "1alice").await.status(), StatusCode::BAD_REQUEST, "must start with a letter");
    assert_eq!(claim(&app, &alice_cookie, "alice!").await.status(), StatusCode::BAD_REQUEST, "no punctuation");
    assert_eq!(claim(&app, &alice_cookie, "admin").await.status(), StatusCode::BAD_REQUEST, "reserved word");

    assert_eq!(claim(&app, &alice_cookie, "alice_pay").await.status(), StatusCode::NO_CONTENT);

    // Case-insensitive collision, even from a different user.
    assert_eq!(
        claim(&app, &bob_cookie, "Alice_Pay").await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        json_body(claim(&app, &bob_cookie, "Alice_Pay").await).await["error"],
        "username_taken"
    );

    // Permanent: can't be changed once set, even to something unclaimed.
    assert_eq!(
        claim(&app, &alice_cookie, "someone_else").await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        json_body(claim(&app, &alice_cookie, "someone_else").await).await["error"],
        "username_already_set"
    );

    let stored: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(alice)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, "alice_pay");
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn public_lookup_resolves_a_username_to_its_wallet_without_auth(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let (alice, alice_cookie) = signed_in_user(&pool).await;
    assert_eq!(claim(&app, &alice_cookie, "alice_pay").await.status(), StatusCode::NO_CONTENT);

    // No wallet deployed yet -- can't be paid, so it's not found.
    assert_eq!(lookup(&app, "alice_pay").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(lookup(&app, "nobody_registered").await.status(), StatusCode::NOT_FOUND);

    sqlx::query(
        "INSERT INTO passkeys (credential_id, user_id, credential) VALUES ($1, $2, '{}'::jsonb)",
    )
    .bind(b"fake-credential-id".as_slice())
    .bind(alice)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO stellar_wallets (user_id, credential_id, contract_address, deployment_hash, verified_ledger)
         VALUES ($1, $2, 'CABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'deadbeef', 1)",
    )
    .bind(alice)
    .bind(b"fake-credential-id".as_slice())
    .execute(&pool)
    .await
    .unwrap();

    let found = lookup(&app, "alice_pay").await;
    assert_eq!(found.status(), StatusCode::OK);
    assert_eq!(
        json_body(found).await,
        json!({
            "username": "alice_pay",
            "contract_address": "CABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        })
    );

    // Case-insensitive on lookup too.
    assert_eq!(lookup(&app, "ALICE_PAY").await.status(), StatusCode::OK);
}
