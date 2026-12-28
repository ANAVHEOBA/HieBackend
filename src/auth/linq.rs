//! Tiered KYC in the OPay production shape, backed by Linq for identity
//! verification.
//!
//! OPay fuses Tier-1 KYC into onboarding and sequences it server-side
//! (its `Kyc1NextTask`), then runs a "before checker" before any money
//! movement to decide whether the user's tier allows it. We mirror that:
//!
//!   * Tier 0  — signed up, identity not verified (every user starts here).
//!   * Tier 1  — a Linq customer exists and the NIN check returned
//!               verified = true.
//!
//! The client never decides the order of steps: `status` returns a
//! `next_task` the front end renders ("create_customer" -> "submit_nin" ->
//! done), exactly like OPay's server-driven task list. `require_tier` is the
//! before-checker the offramp (and any other money flow) calls before it
//! moves funds.
//!
//! Linq surface used here:
//!   POST /b2b/customers      { customerRef, firstName, lastName, email, phone }
//!   POST /b2b/customers/kyc  { customerRef, nin }
//! Auth is the `X-API-Key` header. The raw NIN is a government identifier and
//! is never stored — it is passed to Linq and discarded.
//!
//! Env: LINQ_API_KEY (required to enable KYC), LINQ_BASE_URL (optional
//! override of the default Linq host).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::{Json, extract::State, http::HeaderMap, http::StatusCode};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sqlx::PgPool;
use uuid::Uuid;

use super::{controller::AuthState, error::AuthError};

/// Linq is mainnet-only and invite-gated; this is the documented host. An
/// operator can point at another deployment with LINQ_BASE_URL.
const DEFAULT_BASE_URL: &str = "https://confidential-brianna-uselinq-52e2b233.koyeb.app";

/// The tier a verified NIN grants. Kept as a named constant so the offramp's
/// `require_tier(.., KYC_TIER_VERIFIED)` reads as intent, not a magic number.
pub(crate) const KYC_TIER_VERIFIED: i16 = 1;

pub(super) struct Linq {
    base_url: String,
    api_key: String,
    /// Keys the HMAC on inbound webhooks. Separate from the API key per the
    /// docs. Absent = we cannot verify signatures, so webhooks are refused.
    webhook_secret: Option<String>,
    http: reqwest::Client,
}

/// Lazily built once from the environment, and shared by every Linq-backed
/// feature (KYC and the offramp). `None` means Linq is not configured (no API
/// key), so callers return `linq_unavailable` rather than panicking — the same
/// posture `deposits::config()` takes.
pub(super) fn client() -> Option<&'static Linq> {
    static LINQ: OnceLock<Option<Linq>> = OnceLock::new();
    LINQ.get_or_init(Linq::from_env).as_ref()
}

impl Linq {
    fn from_env() -> Option<Self> {
        let api_key = std::env::var("LINQ_API_KEY")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())?;
        let base_url = std::env::var("LINQ_BASE_URL")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned());
        let webhook_secret = std::env::var("LINQ_API_WEBHOOK_SECRET")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let http = match reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
        {
            Ok(http) => http,
            Err(error) => {
                tracing::warn!(%error, "could not build the Linq HTTP client; KYC disabled");
                return None;
            }
        };
        Some(Self {
            base_url,
            api_key,
            webhook_secret,
            http,
        })
    }

    pub(super) fn webhook_secret(&self) -> Option<&str> {
        self.webhook_secret.as_deref()
    }

    pub(super) async fn get<R: DeserializeOwned>(&self, path: &str) -> Result<R, LinqError> {
        let response = self
            .http
            .get(format!("{}{path}", self.base_url))
            .header("X-API-Key", &self.api_key)
            .send()
            .await
            .map_err(LinqError::Transport)?;
        let status = response.status();
        if status.is_success() {
            response.json::<R>().await.map_err(LinqError::Decode)
        } else {
            let api = response.json::<ApiError>().await.ok();
            let message = api
                .as_ref()
                .map(|error| error.message.clone())
                .filter(|message| !message.is_empty());
            let code = api.and_then(|error| (!error.code.is_empty()).then_some(error.code));
            Err(LinqError::Api { status, message, code })
        }
    }

    pub(super) async fn post<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, LinqError> {
        let response = self
            .http
            .post(format!("{}{path}", self.base_url))
            .header("X-API-Key", &self.api_key)
            .json(body)
            .send()
            .await
            .map_err(LinqError::Transport)?;
        let status = response.status();
        if status.is_success() {
            response.json::<R>().await.map_err(LinqError::Decode)
        } else {
            // Error bodies are documented as {"message": "..."}; tolerate a
            // body that is not that shape by dropping the message.
            let api = response.json::<ApiError>().await.ok();
            let message = api
                .as_ref()
                .map(|error| error.message.clone())
                .filter(|message| !message.is_empty());
            let code = api.and_then(|error| (!error.code.is_empty()).then_some(error.code));
            Err(LinqError::Api { status, message, code })
        }
    }

    async fn create_customer(&self, req: &CreateCustomer<'_>) -> Result<CustomerResponse, LinqError> {
        self.post("/b2b/customers", req).await
    }

    async fn submit_kyc(&self, req: &SubmitKyc<'_>) -> Result<KycResponse, LinqError> {
        self.post("/b2b/customers/kyc", req).await
    }
}

/// Transport, decode, or non-2xx from Linq. Mapped to `AuthError` so handlers
/// can use `?`. A 400/404 is the caller's data (relayed to the client); 401/403
/// is *our* credential/account problem (logged, hidden as "unavailable").
/// Shared by KYC and the offramp.
pub(super) enum LinqError {
    Transport(reqwest::Error),
    Decode(reqwest::Error),
    Api {
        status: StatusCode,
        message: Option<String>,
        code: Option<String>,
    },
}

impl From<LinqError> for AuthError {
    fn from(error: LinqError) -> Self {
        match error {
            LinqError::Transport(source) => {
                tracing::warn!(error = %source, "Linq request failed");
                AuthError::LinqProviderUnavailable
            }
            LinqError::Decode(source) => {
                tracing::error!(error = %source, "Linq response could not be decoded");
                AuthError::LinqProviderUnavailable
            }
            LinqError::Api { status, message, code } => match status.as_u16() {
                400 | 404 | 422 => AuthError::LinqRejected(message),
                // Conflict: a duplicate (e.g. email/phone already registered).
                // Linq's raw message names the other customerRef, so we return
                // a clean message keyed off the machine-readable `code` instead.
                409 => {
                    let friendly = match code.as_deref() {
                        Some("email_already_in_use") => "That email is already registered.",
                        Some("phone_already_in_use") => "That phone number is already registered.",
                        _ => "That information is already registered.",
                    };
                    AuthError::LinqRejected(Some(friendly.to_owned()))
                }
                401 | 403 => {
                    tracing::error!(%status, ?message, "Linq rejected our API key or account");
                    AuthError::LinqProviderUnavailable
                }
                429 => AuthError::LinqRateLimited,
                _ => {
                    tracing::warn!(%status, ?message, ?code, "Linq upstream error");
                    AuthError::LinqProviderUnavailable
                }
            },
        }
    }
}

// --- Linq wire types -------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateCustomer<'a> {
    customer_ref: &'a str,
    first_name: &'a str,
    last_name: &'a str,
    email: &'a str,
    phone: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomerResponse {
    customer_ref: String,
    #[serde(default)]
    verified: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SubmitKyc<'a> {
    customer_ref: &'a str,
    nin: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KycResponse {
    #[serde(default)]
    verified: bool,
    /// Linq's KYC status string. Treated as opaque — `verified` is the
    /// authoritative signal, so an unrecognised status never blocks us.
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct ApiError {
    #[serde(default)]
    message: String,
    /// Machine-readable error code, e.g. "email_already_in_use".
    #[serde(default)]
    code: String,
}

// --- Our API ---------------------------------------------------------------

#[derive(Serialize)]
pub(super) struct KycStatus {
    tier: i16,
    verified: bool,
    status: Option<String>,
    /// Server-driven next step, the `Kyc1NextTask` analogue:
    /// "create_customer" -> "submit_nin" -> null (Tier 1 complete).
    next_task: Option<&'static str>,
}

#[derive(Deserialize)]
pub(super) struct ProfileRequest {
    last_name: String,
    phone: String,
    /// Optional overrides; default to what we already hold on the user.
    first_name: Option<String>,
    email: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct VerifyRequest {
    nin: String,
}

async fn load_state(pool: &PgPool, user_id: Uuid) -> Result<KycStatus, AuthError> {
    let row: Option<(i16, bool, Option<String>)> =
        sqlx::query_as("SELECT tier, verified, status FROM kyc_customers WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
    Ok(match row {
        None => KycStatus {
            tier: 0,
            verified: false,
            status: None,
            next_task: Some("create_customer"),
        },
        Some((tier, verified, status)) => KycStatus {
            tier,
            verified,
            status,
            next_task: (!verified).then_some("submit_nin"),
        },
    })
}

/// Tier only ever rises. GREATEST keeps a later unrelated write from
/// demoting a verified user.
async fn promote(pool: &PgPool, user_id: Uuid) -> Result<(), AuthError> {
    sqlx::query(
        "UPDATE kyc_customers SET tier = GREATEST(tier, $2), updated_at = now() WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(KYC_TIER_VERIFIED)
    .execute(pool)
    .await?;
    Ok(())
}

/// GET /kyc — current tier and the next task the client should render.
pub(super) async fn status(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<KycStatus>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    Ok(Json(load_state(&state.pool, user.user_id).await?))
}

/// POST /kyc/customer — create (or re-sync) the user's Linq customer. The
/// customer reference is the user's id, so the call is idempotent: Linq
/// returns the existing customer and we never create a duplicate.
pub(super) async fn create_customer(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<ProfileRequest>,
) -> Result<Json<KycStatus>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let linq = client().ok_or(AuthError::LinqUnavailable)?;

    let first_name = req
        .first_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or(user.first_name.as_deref())
        .ok_or(AuthError::KycInvalidInput("first_name_required"))?;
    let last_name = req.last_name.trim();
    if last_name.is_empty() {
        return Err(AuthError::KycInvalidInput("last_name_required"));
    }
    // Linq requires a real email; prefer an explicit one, else the user's.
    let email = req
        .email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or(user.email.as_deref())
        .ok_or(AuthError::KycInvalidInput("email_required"))?;
    let phone = req.phone.trim();
    if phone.is_empty() {
        return Err(AuthError::KycInvalidInput("phone_required"));
    }

    let customer_ref = user.user_id.to_string();
    let response = linq
        .create_customer(&CreateCustomer {
            customer_ref: &customer_ref,
            first_name,
            last_name,
            email,
            phone,
        })
        .await?;

    // Upsert. `verified` only ever OR-s upward so a re-create can never
    // downgrade a user Linq already verified.
    sqlx::query(
        "INSERT INTO kyc_customers
             (user_id, linq_customer_ref, verified, first_name, last_name, email, phone)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (user_id) DO UPDATE SET
             linq_customer_ref = EXCLUDED.linq_customer_ref,
             first_name = EXCLUDED.first_name,
             last_name  = EXCLUDED.last_name,
             email      = EXCLUDED.email,
             phone      = EXCLUDED.phone,
             verified   = kyc_customers.verified OR EXCLUDED.verified,
             updated_at = now()",
    )
    .bind(user.user_id)
    .bind(&response.customer_ref)
    .bind(response.verified)
    .bind(first_name)
    .bind(last_name)
    .bind(email)
    .bind(phone)
    .execute(&state.pool)
    .await?;

    if response.verified {
        promote(&state.pool, user.user_id).await?;
    }
    Ok(Json(load_state(&state.pool, user.user_id).await?))
}

/// POST /kyc/verify — submit the user's NIN for the Tier-1 identity check.
/// Enforces the server-driven order: the customer must exist first.
pub(super) async fn verify(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    cookies: CookieJar,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<KycStatus>, AuthError> {
    state.check_origin(&headers)?;
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let linq = client().ok_or(AuthError::LinqUnavailable)?;

    let customer_ref: String =
        sqlx::query_scalar("SELECT linq_customer_ref FROM kyc_customers WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AuthError::KycProfileRequired)?;

    let nin = req.nin.trim();
    if nin.len() != 11 || !nin.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AuthError::KycInvalidInput("nin_must_be_11_digits"));
    }

    let response = linq
        .submit_kyc(&SubmitKyc {
            customer_ref: &customer_ref,
            nin,
        })
        .await?;

    sqlx::query(
        "UPDATE kyc_customers SET
             verified = $2,
             status = $3,
             verified_at = CASE WHEN $2 AND verified_at IS NULL THEN now() ELSE verified_at END,
             updated_at = now()
         WHERE user_id = $1",
    )
    .bind(user.user_id)
    .bind(response.verified)
    .bind(response.status.as_deref())
    .execute(&state.pool)
    .await?;

    if response.verified {
        promote(&state.pool, user.user_id).await?;
    }
    Ok(Json(load_state(&state.pool, user.user_id).await?))
}

/// The OPay-style "before checker": every money flow calls this before it
/// moves funds, and is turned away with `kyc_upgrade_required` when the user
/// sits below `min_tier`. Wired by the offramp; kept here next to the tiers
/// it guards.
pub(crate) async fn require_tier(
    pool: &PgPool,
    user_id: Uuid,
    min_tier: i16,
) -> Result<(), AuthError> {
    let tier: i16 =
        sqlx::query_scalar("SELECT tier FROM kyc_customers WHERE user_id = $1 AND verified")
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .unwrap_or(0);
    if tier >= min_tier {
        Ok(())
    } else {
        Err(AuthError::KycUpgradeRequired {
            current: tier,
            required: min_tier,
        })
    }
}
