mod auth;
mod stellar;

pub use auth::{GoogleLogin, run_challenge_cleanup};
pub use stellar::{DEFAULT_MAINNET_RPC_URL, stellar_mainnet_routes};

use axum::Router;
use sqlx::PgPool;
use webauthn_rs::prelude::Url;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub fn app(pool: PgPool, rp_id: &str, origin: &Url) -> anyhow::Result<Router> {
    auth::router(pool, rp_id, origin, None, None)
}

pub fn mainnet_app(
    pool: PgPool,
    rp_id: &str,
    origin: &Url,
    rpc_url: &str,
) -> anyhow::Result<Router> {
    mainnet_app_with_google(pool, rp_id, origin, rpc_url, None)
}

pub fn mainnet_app_with_google(
    pool: PgPool,
    rp_id: &str,
    origin: &Url,
    rpc_url: &str,
    google: Option<GoogleLogin>,
) -> anyhow::Result<Router> {
    let mainnet = stellar::Mainnet::new(rpc_url)?;
    let stellar_routes = mainnet.routes();
    Ok(auth::router(pool, rp_id, origin, Some(mainnet), google)?.merge(stellar_routes))
}
