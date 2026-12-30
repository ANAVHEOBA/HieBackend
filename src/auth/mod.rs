mod controller;
mod crud;
mod crypto;
mod deposits;
mod earn;
mod error;
mod family;
mod forward;
mod google;
mod linq;
mod models;
mod offramp;
mod passkey_login;
mod pin;
mod reconfig;
mod routes;
mod service;
mod session;
mod split;
mod transfers;
mod username;
mod wallet;
mod wallet_access;

pub use google::GoogleLogin;

use anyhow::{Context, ensure};
use axum::Router;
use sqlx::PgPool;
use std::time::Duration;
use tokio::time::{MissedTickBehavior, interval};
use webauthn_rs::prelude::{Url, WebauthnBuilder};

const REGISTRATION_TTL_SECONDS: i32 = 300;
const WALLET_SESSION_TTL_SECONDS: i32 = 900;

pub async fn run_challenge_cleanup(pool: PgPool) {
    let mut ticks = interval(Duration::from_secs(60));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        if let Err(error) = crud::delete_expired_access(&pool).await {
            tracing::warn!(%error, "could not clean up expired auth state");
        }
    }
}

pub(super) fn router(
    pool: PgPool,
    rp_id: &str,
    origin: &Url,
    stellar: Option<crate::stellar::Mainnet>,
    google: Option<GoogleLogin>,
) -> anyhow::Result<Router> {
    let secure = origin.scheme() == "https";
    ensure!(
        secure || (origin.scheme() == "http" && origin.host_str() == Some("localhost")),
        "HIE_WEBAUTHN_ORIGIN must use HTTPS, or HTTP on localhost for development"
    );
    ensure!(
        origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none()
            && origin.username().is_empty()
            && origin.password().is_none(),
        "HIE_WEBAUTHN_ORIGIN must be an origin without a path, query, fragment, or credentials"
    );

    let webauthn = WebauthnBuilder::new(rp_id, origin)
        .context("invalid WebAuthn RP ID or origin")?
        .rp_name("Hie")
        .timeout(Duration::from_secs(REGISTRATION_TTL_SECONDS as u64))
        .build()
        .context("could not initialize WebAuthn")?;

    Ok(routes::router(controller::AuthState {
        service: service::AuthService::new(pool.clone(), webauthn),
        pool,
        stellar,
        google,
        allowed_origin: origin.origin().ascii_serialization(),
        secure_cookie: secure,
    }))
}
