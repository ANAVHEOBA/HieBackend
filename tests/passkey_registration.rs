use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::Url;

const ORIGIN: &str = "https://hie.example";
const START: &str = "/auth/passkeys/register/start";
const FINISH: &str = "/auth/passkeys/register/finish";

async fn json_body(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn start(app: &Router) -> (String, Value) {
    start_with_passkey(app, &mut SoftPasskey::new(true)).await
}

async fn start_with_passkey(app: &Router, authenticator: &mut SoftPasskey) -> (String, Value) {
    start_with_session(app, authenticator, "").await
}

async fn start_with_session(
    app: &Router,
    authenticator: &mut SoftPasskey,
    session: &str,
) -> (String, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(START)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    let set_cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.starts_with("__Host-hie-registration="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Strict"));

    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let registration = json_body(response).await;
    let options =
        serde_json::from_value(json!({ "publicKey": registration["publicKey"] })).unwrap();
    // The test authenticator simulates successful device user verification.
    let credential = authenticator
        .do_registration(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();

    (
        cookie,
        json!({ "registration_id": registration["registration_id"], "credential": credential }),
    )
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn google_callback_is_bound_to_its_browser_and_consumed_once(pool: PgPool) {
    let origin = Url::parse(ORIGIN).unwrap();
    let google = hie_backend::GoogleLogin::new(
        "fixture.apps.googleusercontent.com".into(),
        "test-secret".into(),
    )
    .unwrap();
    let app = hie_backend::mainnet_app_with_google(
        pool.clone(),
        "hie.example",
        &[origin],
        hie_backend::DEFAULT_MAINNET_RPC_URL,
        Some(google),
    )
    .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::get("/auth/google/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let cookie = response_cookie(&response, "__Host-hie-google-flow=");
    let url = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(url.host_str(), Some("accounts.google.com"));
    assert_eq!(params["scope"], "openid email profile");
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(
        params["redirect_uri"],
        format!("{ORIGIN}/auth/google/callback")
    );
    assert!(!params["nonce"].is_empty());

    let location = format!(
        "/auth/google/callback?state={}&error=access_denied",
        params["state"]
    );
    let declined = |cookie: &str| {
        app.clone().oneshot(
            Request::get(&location)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
    };
    let challenges = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM google_auth_challenges").fetch_one(&pool)
    };
    assert_eq!(
        declined("").await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(challenges().await.unwrap(), 1);
    assert_eq!(
        declined(&cookie).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(challenges().await.unwrap(), 0);
    assert_eq!(
        declined(&cookie).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn google_user_enrolls_one_passkey_and_wallet_access_stays_bound_to_that_account(
    pool: PgPool,
) {
    use sha2::{Digest, Sha256};

    let origin = Url::parse(ORIGIN).unwrap();
    let google = hie_backend::GoogleLogin::new(
        "fixture.apps.googleusercontent.com".into(),
        "test-secret".into(),
    )
    .unwrap();
    let app = hie_backend::mainnet_app_with_google(
        pool.clone(),
        "hie.example",
        &[origin],
        hie_backend::DEFAULT_MAINNET_RPC_URL,
        Some(google),
    )
    .unwrap();
    let (user_id, user_token) = (Uuid::new_v4(), Uuid::new_v4());
    let (other_user, other_token) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, token) in [(user_id, user_token), (other_user, other_token)] {
        sqlx::query("INSERT INTO users (id, google_subject) VALUES ($1, $2)")
            .bind(id)
            .bind(id.to_string())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + INTERVAL '1 hour')")
            .bind(Sha256::digest(token.as_bytes()).as_slice()).bind(id).execute(&pool).await.unwrap();
    }
    let session = format!("__Host-hie-session={user_token}");
    let other_session = format!("__Host-hie-session={other_token}");
    let response = wallet_request(&app, START, "", Value::Null).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (browser, registration) =
        start_with_session(&app, &mut SoftPasskey::new(true), &session).await;
    let wrong_account = format!("{browser}; {other_session}");
    assert_eq!(
        finish(&app, &wrong_account, &registration).await.status(),
        StatusCode::GONE
    );
    let same_account = format!("{browser}; {session}");
    let (first, second) = tokio::join!(
        finish(&app, &same_account, &registration),
        finish(&app, &same_account, &registration),
    );
    let (registered, replay) = if first.status() == StatusCode::CREATED {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(registered.status(), StatusCode::CREATED);
    assert_eq!(replay.status(), StatusCode::GONE);
    let wallet = response_cookie(&registered, "__Host-hie-wallet-setup=");
    assert_eq!(json_body(registered).await["user_id"], user_id.to_string());
    assert_eq!(
        wallet_request(&app, START, &session, Value::Null)
            .await
            .status(),
        StatusCode::CONFLICT
    );

    let get = |route: &str, cookie: &str| {
        app.clone().oneshot(
            Request::get(route)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
    };
    let me = get("/auth/me", &session).await.unwrap();
    assert_eq!(
        json_body(me).await,
        json!({
            "user_id": user_id,
            "has_passkey": true,
            "email": null,
            "first_name": null,
            "username": null,
            "wallet_contract": null
        })
    );
    assert_eq!(
        get("/wallet/stellar", &wallet).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mixed = format!("{other_session}; {wallet}");
    assert_eq!(
        get("/wallet/stellar", &mixed).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let authorized = format!("{session}; {wallet}");
    assert_eq!(
        get("/wallet/stellar", &authorized).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        wallet_request(&app, "/auth/sign-out", &authorized, Value::Null)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        get("/auth/me", &session).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

async fn wallet_request(app: &Router, path: &str, cookie: &str, body: Value) -> Response {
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

fn response_cookie(response: &Response, prefix: &str) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|header| header.to_str().unwrap())
        .find(|cookie| cookie.starts_with(prefix))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn finish(app: &Router, cookie: &str, registration: &Value) -> Response {
    app.clone()
        .oneshot(
            Request::post(FINISH)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(registration.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn concurrent_finish_creates_one_user_and_one_passkey(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let (cookie, registration) = start(&app).await;

    let wrong_cookie = format!("__Host-hie-registration={}", Uuid::new_v4());
    assert_eq!(
        finish(&app, &wrong_cookie, &registration).await.status(),
        StatusCode::GONE,
    );

    let (first, second) = tokio::join!(
        finish(&app, &cookie, &registration),
        finish(&app, &cookie, &registration),
    );
    let (created, replay) = if first.status() == StatusCode::CREATED {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(replay.status(), StatusCode::GONE);

    let user = json_body(created).await;
    let user_id: Uuid = serde_json::from_value(user["user_id"].clone()).unwrap();
    let users = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    let passkey_user = sqlx::query_scalar::<_, Uuid>("SELECT user_id FROM passkeys")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(users, 1);
    assert_eq!(passkey_user, vec![user_id]);
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn expired_challenge_creates_no_account(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let (cookie, registration) = start(&app).await;
    let id: Uuid = serde_json::from_value(registration["registration_id"].clone()).unwrap();
    sqlx::query(
        "UPDATE auth_challenges SET expires_at = now() - INTERVAL '1 second' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        finish(&app, &cookie, &registration).await.status(),
        StatusCode::GONE,
    );
    let users = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn failed_verification_consumes_the_challenge(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let (cookie, registration) = start(&app).await;
    let (_, other_registration) = start(&app).await;
    let mismatched = json!({
        "registration_id": registration["registration_id"],
        "credential": other_registration["credential"],
    });

    assert_eq!(
        finish(&app, &cookie, &mismatched).await.status(),
        StatusCode::BAD_REQUEST,
    );
    assert_eq!(
        finish(&app, &cookie, &registration).await.status(),
        StatusCode::GONE,
    );
    let users = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn failed_passkey_insert_leaves_registration_retryable(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let (cookie, registration) = start(&app).await;
    sqlx::query("ALTER TABLE passkeys ADD CONSTRAINT test_reject_passkeys CHECK (false)")
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        finish(&app, &cookie, &registration).await.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
    );
    let users = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);

    sqlx::query("ALTER TABLE passkeys DROP CONSTRAINT test_reject_passkeys")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        finish(&app, &cookie, &registration).await.status(),
        StatusCode::CREATED,
    );
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn wallet_access_requires_a_live_session_and_can_be_restored_with_the_passkey(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let mut authenticator = SoftPasskey::new(true);
    let (cookie, registration) = start_with_passkey(&app, &mut authenticator).await;
    let registered = finish(&app, &cookie, &registration).await;
    assert_eq!(registered.status(), StatusCode::CREATED);
    let wallet_cookie = response_cookie(&registered, "__Host-hie-wallet-setup=");
    let user = json_body(registered).await;

    let status = |cookie: String| {
        app.clone().oneshot(
            Request::get("/wallet/stellar")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
    };
    assert_eq!(
        status(cookie.clone()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let pending = status(wallet_cookie.clone()).await.unwrap();
    assert_eq!(pending.status(), StatusCode::OK);
    assert_eq!(json_body(pending).await, json!({"wallet": null}));

    sqlx::query("UPDATE wallet_setup_sessions SET expires_at = now() - INTERVAL '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        status(wallet_cookie).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let started = wallet_request(&app, "/auth/passkeys/wallet-access/start", "", user).await;
    assert_eq!(started.status(), StatusCode::OK);
    let browser = response_cookie(&started, "__Host-hie-registration=");
    let challenge = json_body(started).await;
    let options = serde_json::from_value(json!({"publicKey": challenge["publicKey"]})).unwrap();
    let assertion = authenticator
        .do_authentication(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let proof = json!({"challenge_id": challenge["challenge_id"], "credential": assertion});
    let path = "/auth/passkeys/wallet-access/finish";
    assert_eq!(
        wallet_request(&app, path, &cookie, proof.clone())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let authorized = wallet_request(&app, path, &browser, proof.clone()).await;
    assert_eq!(authorized.status(), StatusCode::NO_CONTENT);
    let restored = response_cookie(&authorized, "__Host-hie-wallet-setup=");
    assert_eq!(status(restored).await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        wallet_request(&app, path, &browser, proof).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

async fn login_start(app: &Router, email: &str) -> Response {
    wallet_request(app, "/auth/passkeys/login/start", "", json!({"email": email})).await
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn passkey_login_establishes_a_real_app_session_from_a_fresh_browser(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let mut authenticator = SoftPasskey::new(true);
    let (cookie, registration) = start_with_passkey(&app, &mut authenticator).await;
    let registered = finish(&app, &cookie, &registration).await;
    assert_eq!(registered.status(), StatusCode::CREATED);
    let user_id = json_body(registered).await["user_id"].clone();
    sqlx::query("UPDATE users SET email = 'alice@example.com' WHERE id = $1")
        .bind(serde_json::from_value::<Uuid>(user_id.clone()).unwrap())
        .execute(&pool)
        .await
        .unwrap();

    // A brand-new browser, no registration/wallet cookies at all -- only the
    // email identifies the account, the passkey assertion does the rest.
    let started = login_start(&app, "alice@example.com").await;
    assert_eq!(started.status(), StatusCode::OK);
    let login_browser = response_cookie(&started, "__Host-hie-registration=");
    let challenge = json_body(started).await;
    let options = serde_json::from_value(json!({"publicKey": challenge["publicKey"]})).unwrap();
    let assertion = authenticator
        .do_authentication(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let proof = json!({"challenge_id": challenge["challenge_id"], "credential": assertion});

    let finished = wallet_request(&app, "/auth/passkeys/login/finish", &login_browser, proof).await;
    assert_eq!(finished.status(), StatusCode::NO_CONTENT);
    let session = response_cookie(&finished, "__Host-hie-session=");

    let me = app
        .clone()
        .oneshot(
            Request::get("/auth/me")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        json_body(me).await,
        json!({
            "user_id": user_id,
            "has_passkey": true,
            "email": "alice@example.com",
            "first_name": null,
            "username": null,
            "wallet_contract": null
        })
    );

    let challenges = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM passkey_login_challenges")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(challenges, 0, "the login challenge must be consumed");
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn a_session_in_use_is_renewed_and_an_expired_one_is_not(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let user_id = Uuid::new_v4();
    let token = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id) VALUES ($1)")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO auth_sessions (token_hash, user_id, expires_at)
         VALUES (sha256($1), $2, now() + INTERVAL '1 hour')",
    )
    .bind(token.as_bytes().as_slice())
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    let session = format!("__Host-hie-session={token}");
    let me = || {
        app.clone().oneshot(
            Request::get("/auth/me")
                .header(header::COOKIE, &session)
                .body(Body::empty())
                .unwrap(),
        )
    };

    let first = me().await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(response_cookie(&first, "__Host-hie-session="), session);
    let renewed: bool = sqlx::query_scalar(
        "SELECT expires_at > now() + INTERVAL '29 days' FROM auth_sessions",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(renewed);

    let second = me().await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert!(second.headers().get(header::SET_COOKIE).is_none());

    sqlx::query("UPDATE auth_sessions SET expires_at = now() - INTERVAL '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(me().await.unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn passkey_login_rejects_an_unknown_email_and_a_replayed_assertion(pool: PgPool) {
    let app = hie_backend::app(pool.clone(), "hie.example", &Url::parse(ORIGIN).unwrap()).unwrap();
    let mut authenticator = SoftPasskey::new(true);
    let (cookie, registration) = start_with_passkey(&app, &mut authenticator).await;
    let registered = finish(&app, &cookie, &registration).await;
    assert_eq!(registered.status(), StatusCode::CREATED);
    let user_id: Uuid = serde_json::from_value(json_body(registered).await["user_id"].clone()).unwrap();
    sqlx::query("UPDATE users SET email = 'bob@example.com' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        login_start(&app, "nobody@example.com").await.status(),
        StatusCode::UNAUTHORIZED,
        "must not reveal whether an email exists"
    );

    let started = login_start(&app, "bob@example.com").await;
    let login_browser = response_cookie(&started, "__Host-hie-registration=");
    let challenge = json_body(started).await;
    let options = serde_json::from_value(json!({"publicKey": challenge["publicKey"]})).unwrap();
    let assertion = authenticator
        .do_authentication(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let proof = json!({"challenge_id": challenge["challenge_id"], "credential": assertion});

    let (first, second) = tokio::join!(
        wallet_request(&app, "/auth/passkeys/login/finish", &login_browser, proof.clone()),
        wallet_request(&app, "/auth/passkeys/login/finish", &login_browser, proof),
    );
    let statuses = [first.status(), second.status()];
    assert!(statuses.contains(&StatusCode::NO_CONTENT));
    assert!(statuses.contains(&StatusCode::UNAUTHORIZED));
}

#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
#[ignore = "uses read-only Stellar mainnet RPC"]
async fn mainnet_accepts_unsigned_wallet_deployment_simulation(pool: PgPool) {
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};

    let app = hie_backend::mainnet_app(
        pool,
        "hie.example",
        &Url::parse(ORIGIN).unwrap(),
        hie_backend::DEFAULT_MAINNET_RPC_URL,
    )
    .unwrap();
    let (cookie, registration) = start(&app).await;
    let registered = finish(&app, &cookie, &registration).await;
    let wallet_cookie = response_cookie(&registered, "__Host-hie-wallet-setup=");
    // Public deployment source from the Stellar Smart Account Kit's mainnet manifest.
    let prepared = wallet_request(
        &app,
        "/wallet/stellar/prepare",
        &wallet_cookie,
        json!({"source_account": "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N"}),
    )
    .await;
    let status = prepared.status();
    let prepared = json_body(prepared).await;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    let TransactionEnvelope::Tx(envelope) = TransactionEnvelope::from_xdr_base64(
        prepared["unsigned_transaction_xdr"].as_str().unwrap(),
        Limits::depth(64),
    )
    .unwrap() else {
        panic!("expected a v1 envelope")
    };
    assert!(envelope.signatures.is_empty());
    assert_eq!(envelope.tx.operations.len(), 1);
    assert_eq!(
        envelope.tx.fee,
        prepared["fee_stroops"].as_u64().unwrap() as u32
    );

    let pending = wallet_request(
        &app,
        "/wallet/stellar/confirm",
        &wallet_cookie,
        json!({"transaction_hash": "a1".repeat(32)}),
    )
    .await;
    assert_eq!(pending.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(pending).await["error"],
        "deployment_not_confirmed"
    );
}

/// Two web addresses, one kind of passkey.
#[sqlx::test(migrator = "hie_backend::MIGRATOR")]
async fn a_second_address_signs_in_and_makes_the_same_kind_of_passkey(pool: PgPool) {
    use webauthn_authenticator_rs::AuthenticatorBackend;
    const SECOND: &str = "https://hie-two.example";
    let url = |origin: &str| Url::parse(origin).unwrap();
    let make = |origins: &[Url], google: bool| {
        hie_backend::mainnet_app_with_google(
            pool.clone(),
            "hie.example",
            origins,
            hie_backend::DEFAULT_MAINNET_RPC_URL,
            google.then(|| {
                hie_backend::GoogleLogin::new("fixture.apps.googleusercontent.com".into(), "test-secret".into()).unwrap()
            }),
        )
    };
    // The order must not matter, and passkeys need a home.
    assert!(make(&[url(SECOND), url(ORIGIN)], false).is_ok());
    assert!(make(&[url(SECOND)], false).is_err());
    assert!(make(&[], false).is_err());
    assert!(make(&[url(ORIGIN), url("http://localhost:3005")], false).is_err());

    let app = make(&[url(ORIGIN), url(SECOND)], false).unwrap();
    let begin = |origin: &'static str| {
        app.clone().oneshot(Request::post(START).header(header::ORIGIN, origin).body(Body::empty()).unwrap())
    };
    assert_eq!(begin("https://evil.example").await.unwrap().status(), StatusCode::FORBIDDEN);
    for (signed_on, expected) in [
        (SECOND, StatusCode::CREATED),
        ("https://evil.example", StatusCode::BAD_REQUEST),
    ] {
        let response = begin(SECOND).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response_cookie(&response, "__Host-hie-registration=");
        let started = json_body(response).await;
        assert_eq!(started["publicKey"]["rp"]["id"], "hie.example");
        let options = serde_json::from_value(started["publicKey"].clone()).unwrap();
        let credential = SoftPasskey::new(true).perform_register(url(signed_on), options, 1000).unwrap();
        let body = json!({ "registration_id": started["registration_id"], "credential": credential });
        let response = app
            .clone()
            .oneshot(
                Request::post(FINISH)
                    .header(header::ORIGIN, SECOND)
                    .header(header::COOKIE, cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "signed on {signed_on}");
    }

    // Google brings people back to the address they left from.
    let app = make(&[url(ORIGIN), url(SECOND)], true).unwrap();
    for (query, back) in [
        ("", ORIGIN),
        ("?from=https%3A%2F%2Fhie.example", ORIGIN),
        ("?from=https%3A%2F%2Fhie-two.example", SECOND),
        ("?from=https%3A%2F%2Fevil.example", ORIGIN),
    ] {
        let response = app
            .clone()
            .oneshot(Request::get(format!("/auth/google/start{query}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let url = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(params["redirect_uri"], format!("{back}/auth/google/callback"), "{query}");
        let saved: String =
            sqlx::query_scalar("SELECT origin FROM google_auth_challenges ORDER BY expires_at DESC LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(saved, back);
    }
}
