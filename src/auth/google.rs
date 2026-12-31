use std::{
    borrow::Cow,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use axum::{
    extract::{Query, State},
    response::Redirect,
};
use axum_extra::extract::cookie::{CookieJar, SameSite};
use openidconnect::{
    AuthType, AuthUrl, AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret,
    CsrfToken, EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    SignatureVerificationError, TokenResponse,
    core::{
        CoreAuthenticationFlow, CoreClient, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
        CoreProviderMetadata,
    },
    reqwest,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use uuid::Uuid;

use super::{
    REGISTRATION_TTL_SECONDS, controller::AuthState, error::AuthError, session::token_hash,
};

const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const CALLBACK_PATH: &str = "/auth/google/callback";
const DISCOVERY_TTL: Duration = Duration::from_secs(900);

pub struct GoogleLogin {
    client_id: ClientId,
    secret: ClientSecret,
    authorization_client: CoreClient<EndpointSet>,
    http: reqwest::Client,
    discovery: Mutex<Option<(Instant, CoreProviderMetadata)>>,
}

impl GoogleLogin {
    pub fn new(client_id: String, secret: String) -> anyhow::Result<Self> {
        ensure!(
            client_id.ends_with(".apps.googleusercontent.com")
                && !client_id.contains(char::is_whitespace),
            "invalid GOOGLE_CLIENT_ID"
        );
        ensure!(
            !secret.trim().is_empty() && !secret.contains(char::is_whitespace),
            "invalid GOOGLE_CLIENT_SECRET"
        );
        let client_id = ClientId::new(client_id);
        let authorization_client = CoreClient::new(
            client_id.clone(),
            IssuerUrl::new(GOOGLE_ISSUER.into()).expect("static Google issuer"),
            CoreJsonWebKeySet::default(),
        )
        .set_auth_uri(AuthUrl::new(AUTHORIZE_URL.into()).expect("static Google authorization URL"));
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .context("could not configure Google's OpenID Connect HTTP client")?;
        Ok(Self {
            client_id,
            secret: ClientSecret::new(secret),
            authorization_client,
            http,
            discovery: Mutex::new(None),
        })
    }

    async fn provider(
        &self,
        refresh_if: Option<Instant>,
    ) -> Result<(Instant, CoreProviderMetadata), AuthError> {
        let mut cache = self.discovery.lock().await;
        if let Some((fetched_at, metadata)) = &*cache
            && fetched_at.elapsed() < DISCOVERY_TTL
            && refresh_if != Some(*fetched_at)
        {
            return Ok((*fetched_at, metadata.clone()));
        }

        let metadata = CoreProviderMetadata::discover_async(
            IssuerUrl::new(GOOGLE_ISSUER.into()).expect("static Google issuer"),
            &self.http,
        )
        .await
        .map_err(|_| {
            tracing::warn!("Google OpenID Connect discovery request failed");
            AuthError::GoogleUnavailable
        })?;
        let fetched_at = Instant::now();
        *cache = Some((fetched_at, metadata.clone()));
        Ok((fetched_at, metadata))
    }

    async fn subject(
        &self,
        code: String,
        proof: GoogleChallenge,
        redirect_uri: RedirectUrl,
    ) -> Result<(String, Option<String>, Option<String>), AuthError> {
        let (fetched_at, metadata) = self.provider(None).await?;
        let client = CoreClient::from_provider_metadata(
            metadata,
            self.client_id.clone(),
            Some(self.secret.clone()),
        )
        .set_auth_type(AuthType::RequestBody)
        .set_redirect_uri(redirect_uri);
        let tokens = client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|_| AuthError::GoogleUnavailable)?
            .set_pkce_verifier(PkceCodeVerifier::new(proof.pkce_verifier))
            .request_async(&self.http)
            .await
            .map_err(|error| match error {
                openidconnect::RequestTokenError::ServerResponse(_) => {
                    AuthError::GoogleSignInRejected
                }
                _ => AuthError::GoogleUnavailable,
            })?;
        let id_token = tokens.id_token().ok_or(AuthError::GoogleSignInRejected)?;
        let nonce = Nonce::new(proof.nonce);
        let verifier = client
            .id_token_verifier()
            .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
        let claims = match id_token.claims(&verifier, &nonce) {
            Err(ClaimsVerificationError::SignatureVerification(
                SignatureVerificationError::NoMatchingKey,
            )) => {
                let (_, metadata) = self.provider(Some(fetched_at)).await?;
                let refreshed = CoreClient::from_provider_metadata(
                    metadata,
                    self.client_id.clone(),
                    Some(self.secret.clone()),
                );
                id_token.claims(
                    &refreshed
                        .id_token_verifier()
                        .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]),
                    &nonce,
                )
            }
            claims => claims,
        }
        .map_err(|_| AuthError::GoogleSignInRejected)?;
        let subject = claims.subject().as_str();
        if subject.is_empty() || subject.len() > 255 {
            return Err(AuthError::GoogleSignInRejected);
        }
        // Only trust the email if Google itself says it's verified.
        let email = claims
            .email()
            .filter(|_| claims.email_verified() == Some(true))
            .map(|email| email.as_str().to_owned());
        // Display-only greeting name ("Hi, Abraham"); trimmed and capped,
        // never used for identity.
        let first_name = claims
            .given_name()
            .and_then(|name| name.get(None))
            .map(|name| name.as_str().trim())
            .filter(|name| !name.is_empty())
            .map(|name| name.chars().take(60).collect::<String>());
        Ok((subject.to_owned(), email, first_name))
    }
}

#[derive(sqlx::FromRow)]
struct GoogleChallenge {
    nonce: String,
    pkce_verifier: String,
    /// Where sign-in started. Null in rows from before there were several.
    origin: Option<String>,
}

/// Where Google sends people back to on `origin`.
fn redirect_uri(origin: &str) -> Result<RedirectUrl, AuthError> {
    RedirectUrl::new(format!("{origin}{CALLBACK_PATH}")).map_err(|_| AuthError::GoogleUnavailable)
}

#[derive(Deserialize)]
pub(super) struct GoogleStart {
    /// The address the person is on. Cookies stay on that address, so Google
    /// must send them back to it and not to another of ours.
    from: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct GoogleCallback {
    state: String,
    code: Option<String>,
}

impl AuthState {
    pub(super) fn google_cookie_name(&self) -> &'static str {
        if self.secure_cookie {
            "__Host-hie-google-flow"
        } else {
            "hie-google-flow"
        }
    }
}

pub(super) async fn start(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Query(query): Query<GoogleStart>,
) -> Result<(CookieJar, Redirect), AuthError> {
    let google = state
        .google
        .as_ref()
        .ok_or(AuthError::GoogleSignInDisabled)?;
    // Never send anyone to an address that isn't ours.
    let origin = query
        .from
        .filter(|from| state.is_ours(from))
        .or_else(|| state.allowed_origins.first().cloned())
        .ok_or(AuthError::GoogleUnavailable)?;
    let (pkce, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, csrf, nonce) = google
        .authorization_client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_redirect_uri(Cow::Owned(redirect_uri(&origin)?))
        .add_scope(openidconnect::Scope::new("email".to_owned()))
        .add_scope(openidconnect::Scope::new("profile".to_owned()))
        .set_pkce_challenge(pkce)
        // Always ask which Google account, never reuse the last one silently.
        .add_prompt(openidconnect::core::CoreAuthPrompt::SelectAccount)
        .url();
    let browser = Uuid::new_v4();
    let state_hash = Sha256::digest(csrf.secret().as_bytes());
    sqlx::query(
        "INSERT INTO google_auth_challenges (state_hash, browser_hash, nonce, pkce_verifier, expires_at, origin)
         VALUES ($1, $2, $3, $4, now() + $5::integer * INTERVAL '1 second', $6)",
    )
    .bind(state_hash.as_slice()).bind(token_hash(browser).as_slice()).bind(nonce.secret()).bind(verifier.secret())
    .bind(REGISTRATION_TTL_SECONDS).bind(&origin).execute(&state.pool).await?;
    let mut cookie = state.cookie(
        state.google_cookie_name(),
        browser,
        REGISTRATION_TTL_SECONDS,
    );
    cookie.set_same_site(SameSite::Lax);
    Ok((cookies.add(cookie), Redirect::temporary(url.as_str())))
}

pub(super) async fn callback(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
    Query(query): Query<GoogleCallback>,
) -> Result<(CookieJar, Redirect), AuthError> {
    let google = state
        .google
        .as_ref()
        .ok_or(AuthError::GoogleSignInDisabled)?;
    let browser = cookies
        .get(state.google_cookie_name())
        .and_then(|cookie| Uuid::parse_str(cookie.value()).ok())
        .ok_or(AuthError::GoogleSignInRejected)?;
    let state_hash = Sha256::digest(query.state.as_bytes());
    let proof = sqlx::query_as::<_, GoogleChallenge>(
        "DELETE FROM google_auth_challenges WHERE state_hash = $1 AND browser_hash = $2 AND expires_at > now()
         RETURNING nonce, pkce_verifier, origin",
    )
    .bind(state_hash.as_slice()).bind(token_hash(browser).as_slice()).fetch_optional(&state.pool).await?
    .ok_or(AuthError::GoogleSignInRejected)?;
    let origin = proof.origin.as_deref().or(state.allowed_origins.first().map(String::as_str));
    let redirect_uri = redirect_uri(origin.ok_or(AuthError::GoogleSignInRejected)?)?;
    let code = query.code.ok_or(AuthError::GoogleSignInRejected)?;
    let (subject, email, first_name) = google.subject(code, proof, redirect_uri).await?;
    let cookie = state.cookie(
        state.google_cookie_name(),
        browser,
        REGISTRATION_TTL_SECONDS,
    );
    let cookies = state
        .google_session(
            cookies.remove(cookie),
            &subject,
            email.as_deref(),
            first_name.as_deref(),
        )
        .await?;
    Ok((cookies, Redirect::to("/login")))
}
