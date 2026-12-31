use anyhow::Context;
use sqlx::postgres::PgPoolOptions;
use std::env;
use tokio::net::TcpListener;
use webauthn_rs::prelude::Url;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    if let Err(error) = dotenvy::dotenv() {
        anyhow::ensure!(error.not_found(), "could not load the backend .env file");
    }

    let database_url = env::var("DATABASE_URL").context("DATABASE_URL is required")?;
    let rp_id = env::var("HIE_WEBAUTHN_RP_ID").context("HIE_WEBAUTHN_RP_ID is required")?;
    // One address, or several with commas between them.
    let origins = env::var("HIE_WEBAUTHN_ORIGIN")
        .context("HIE_WEBAUTHN_ORIGIN is required")?
        .split(',')
        .map(|origin| Url::parse(origin.trim()))
        .collect::<Result<Vec<_>, _>>()
        .context("HIE_WEBAUTHN_ORIGIN is not a valid URL")?;
    // Render (and most PaaS) inject PORT and require binding 0.0.0.0, not
    // loopback. When PORT is present it wins, so a stale HIE_BIND_ADDR in the
    // hosting env can't pin us to 127.0.0.1; locally, with no PORT, an explicit
    // HIE_BIND_ADDR still drives dev.
    let bind_addr = match env::var("PORT") {
        Ok(port) if !port.trim().is_empty() => format!("0.0.0.0:{}", port.trim()),
        // No PORT: use an explicit HIE_BIND_ADDR for local dev, else bind
        // 0.0.0.0:8080 so a container host that doesn't inject PORT is still
        // reachable (never loopback by default).
        _ => env::var("HIE_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into()),
    };
    let stellar_rpc_url = env::var("HIE_STELLAR_RPC_URL")
        .unwrap_or_else(|_| hie_backend::DEFAULT_MAINNET_RPC_URL.into());
    let google = match (
        env::var("GOOGLE_CLIENT_ID"),
        env::var("GOOGLE_CLIENT_SECRET"),
    ) {
        (Ok(id), Ok(secret)) => Some(hie_backend::GoogleLogin::new(id, secret)?),
        (Err(env::VarError::NotPresent), Err(env::VarError::NotPresent)) => None,
        _ => anyhow::bail!(
            "set both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to enable Google sign-in"
        ),
    };

    let pool = PgPoolOptions::new()
        // Neon suspends its compute after a few idle minutes and a cold
        // start costs seconds. Keep warm connections and ping on a timer so
        // no user request ever pays the wake-up or a fresh TLS handshake.
        .min_connections(2)
        .max_connections(8)
        .connect(&database_url)
        .await
        .context("failed to connect to PostgreSQL")?;
    tokio::spawn({
        let pool = pool.clone();
        async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(240)).await;
                if let Err(error) = sqlx::query("SELECT 1").execute(&pool).await {
                    tracing::warn!(%error, "database keepalive ping failed");
                }
            }
        }
    });
    let app = hie_backend::mainnet_app_with_google(
        pool.clone(),
        &rp_id,
        &origins,
        &stellar_rpc_url,
        google,
    )?;
    // Neon's pooled endpoint (pgBouncer, transaction mode) does not hold the
    // session-level advisory lock sqlx's migrator takes to serialise concurrent
    // migrators. A crashed deploy can then leave an orphaned lock on a pooled
    // backend that hangs every later boot at MIGRATOR.run forever. We run a
    // single replica, so disable the lock — migrations still apply in order.
    let mut migrator = sqlx::migrate!();
    migrator.set_locking(false);
    migrator
        .run(&pool)
        .await
        .context("failed to apply PostgreSQL migrations")?;

    let listener = TcpListener::bind(&bind_addr)
        .await
        .context("failed to bind the Hie API")?;
    tracing::info!(address = %listener.local_addr()?, "Hie API listening");
    let cleanup = tokio::spawn(hie_backend::run_challenge_cleanup(pool));
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "could not listen for shutdown signal");
            }
        })
        .await;
    cleanup.abort();
    result.context("Hie API server failed")
}
