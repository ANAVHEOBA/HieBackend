//! Apply pending database migrations and exit. Reads DATABASE_URL from the
//! environment (or .env). Run with: `cargo run --example migrate`.
//!
//! This is the same MIGRATOR the server runs at startup, so it is safe to run
//! repeatedly — already-applied migrations are skipped.

use anyhow::Context;
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if let Err(error) = dotenvy::dotenv() {
        anyhow::ensure!(error.not_found(), "could not load the backend .env file");
    }
    let database_url = std::env::var("DATABASE_URL").context("DATABASE_URL is required")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await
        .context("failed to connect to PostgreSQL")?;
    hie_backend::MIGRATOR
        .run(&pool)
        .await
        .context("failed to apply migrations")?;
    println!("migrations applied (or already up to date)");
    Ok(())
}
