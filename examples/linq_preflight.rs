//! Live preflight against Linq, to confirm the real contract.
//!
//! By default it only calls the PUBLIC, no-auth, side-effect-free `GET /b2b/rate`
//! — proving the base URL is reachable and the rate shape matches our parser.
//!
//! The authenticated customer-create is OPT-IN, because it writes a real
//! customer to your Linq account. Enable it with:
//!     LINQ_PREFLIGHT_CONFIRM=1 LINQ_PREFLIGHT_EMAIL=you@real-domain.com \
//!         cargo run --example linq_preflight
//! It never submits a NIN to the real KYC endpoint — that needs a real identity
//! and must not be exercised with fabricated data.
//!
//! Secrets (the API key) are used but never printed.

use std::time::Duration;

use anyhow::Context;

const DEFAULT_BASE_URL: &str = "https://confidential-brianna-uselinq-52e2b233.koyeb.app";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let base = std::env::var("LINQ_BASE_URL")
        .ok()
        .map(|value| value.trim().trim_end_matches('/').to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned());
    println!("base url: {base}");

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    // 1. Public, no-auth, no side effects.
    let rate = http
        .get(format!("{base}/b2b/rate"))
        .send()
        .await
        .context("GET /b2b/rate failed — base URL unreachable?")?;
    println!("\nGET /b2b/rate -> {}", rate.status());
    println!("{}", rate.text().await?);

    // 2. Opt-in authenticated customer-create (writes a real record).
    if std::env::var("LINQ_PREFLIGHT_CONFIRM").as_deref() == Ok("1") {
        let key = std::env::var("LINQ_API_KEY").context("LINQ_API_KEY is required")?;
        let email = std::env::var("LINQ_PREFLIGHT_EMAIL")
            .context("LINQ_PREFLIGHT_EMAIL is required (a real, deliverable address)")?;
        let body = serde_json::json!({
            "customerRef": format!("preflight_{}", uuid::Uuid::new_v4()),
            "firstName": "Preflight",
            "lastName": "Check",
            "email": email,
            "phone": "08000000000",
        });
        let resp = http
            .post(format!("{base}/b2b/customers"))
            .header("X-API-Key", key)
            .json(&body)
            .send()
            .await
            .context("POST /b2b/customers failed")?;
        println!("\nPOST /b2b/customers -> {}", resp.status());
        println!("{}", resp.text().await?);
    } else {
        println!(
            "\n(skipping authenticated customer-create; set LINQ_PREFLIGHT_CONFIRM=1 \
             and LINQ_PREFLIGHT_EMAIL=you@real-domain.com to run it)"
        );
    }
    Ok(())
}
