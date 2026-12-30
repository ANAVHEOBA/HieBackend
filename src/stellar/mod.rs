mod cctp;
mod deployment;
mod passkey;
mod send;
mod signer;
mod wallet;

pub(crate) use cctp::FORWARDER;
pub(crate) use passkey::Assertion;
pub(crate) use send::{
    Fate, PaymentMemo, RecipientCheck, SUBMIT_ATTEMPTS, is_address, split_muxed, TransferError, TransferRequest, transfer_challenge, usdc_base_units,
};
pub(crate) use wallet::{PreparedWallet, VerifiedWallet, WalletError, is_wallet_passkey};

use std::{sync::Arc, time::Duration};

use anyhow::{Context, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use stellar_rpc_client::Client;
use stellar_xdr::AccountId;
use webauthn_rs::prelude::Url;

use deployment::{ACCOUNT_WASM_HASH, Deployment, WEBAUTHN_VERIFIER_ADDRESS};

pub const DEFAULT_MAINNET_RPC_URL: &str = "https://mainnet.sorobanrpc.com";
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
const RPC_TIMEOUT: Duration = Duration::from_secs(8);
/// Public servers that also carry and watch our payments. Each sees a new
/// ledger at a slightly different moment, so the first to answer wins.
const MIRROR_RPC_URLS: [&str; 2] = [
    "https://soroban-rpc.mainnet.stellar.gateway.fm",
    "https://rpc.lightsail.network",
];

#[derive(Clone)]
pub(crate) struct Mainnet {
    rpc: Client,
    mirrors: Vec<Client>,
    deployment: Deployment,
    pub(crate) source_account: Option<String>,
    fee_payer: Option<Arc<signer::FeePayer>>,
    /// See `Mainnet::turn`.
    turn: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MainnetConnection {
    network_passphrase: &'static str,
    account_wasm_hash: &'static str,
    webauthn_verifier_address: &'static str,
    protocol_version: u32,
    latest_ledger: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum ConnectionError {
    RpcUnavailable,
    NetworkMismatch,
    DeploymentUnverified,
}

#[derive(Serialize)]
struct ErrorBody {
    error: ConnectionError,
}

impl IntoResponse for ConnectionError {
    fn into_response(self) -> Response {
        tracing::warn!(reason = ?self, "Stellar mainnet connection check failed");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, "no-store")],
            Json(ErrorBody { error: self }),
        )
            .into_response()
    }
}

pub fn stellar_mainnet_routes(rpc_url: &str) -> anyhow::Result<Router> {
    Ok(Mainnet::new(rpc_url)?.routes())
}

impl Mainnet {
    pub(crate) fn new(rpc_url: &str) -> anyhow::Result<Self> {
        let url = Url::parse(rpc_url).context("invalid HIE_STELLAR_RPC_URL")?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "HIE_STELLAR_RPC_URL must be an HTTPS endpoint without URL credentials or a fragment"
        );
        let source_account = match std::env::var("HIE_STELLAR_SOURCE_ACCOUNT") {
            Ok(value) if value.trim().is_empty() => None,
            Ok(value) => {
                let source = value.trim();
                ensure!(
                    source.starts_with('G')
                        && source.len() == 56
                        && source.parse::<AccountId>().is_ok(),
                    "HIE_STELLAR_SOURCE_ACCOUNT must be a public Stellar G address"
                );
                Some(source.to_owned())
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => return Err(error).context("invalid HIE_STELLAR_SOURCE_ACCOUNT"),
        };
        let fee_payer = match &source_account {
            Some(source) => {
                signer::FeePayer::from_env(source, MAINNET_PASSPHRASE)?.map(Arc::new)
            }
            None => None,
        };
        Ok(Self {
            rpc: Client::new(url.as_str()).context("could not configure Stellar RPC client")?,
            mirrors: MIRROR_RPC_URLS
                .iter()
                .map(|url| Client::new(url).context("could not configure Stellar mirror"))
                .collect::<anyhow::Result<_>>()?,
            deployment: Deployment::mainnet()?,
            source_account,
            fee_payer,
            turn: Arc::default(),
        })
    }

    pub(crate) fn routes(&self) -> Router {
        Router::new()
            .route("/stellar/mainnet", get(mainnet_connection))
            .with_state(Arc::new(self.clone()))
    }
}

async fn mainnet_connection(
    State(mainnet): State<Arc<Mainnet>>,
) -> Result<Response, ConnectionError> {
    let (network, ledger) = tokio::time::timeout(RPC_TIMEOUT, async {
        tokio::try_join!(
            mainnet.rpc.get_network(),
            mainnet
                .rpc
                .get_full_ledger_entries(mainnet.deployment.keys())
        )
    })
    .await
    .map_err(|_| ConnectionError::RpcUnavailable)?
    .map_err(|_| ConnectionError::RpcUnavailable)?;
    if network.passphrase != MAINNET_PASSPHRASE {
        return Err(ConnectionError::NetworkMismatch);
    }
    mainnet.deployment.verify(&ledger).map_err(|error| {
        tracing::warn!(%error, "could not verify the pinned Stellar deployment");
        ConnectionError::DeploymentUnverified
    })?;

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(MainnetConnection {
            network_passphrase: MAINNET_PASSPHRASE,
            account_wasm_hash: ACCOUNT_WASM_HASH,
            webauthn_verifier_address: WEBAUTHN_VERIFIER_ADDRESS,
            protocol_version: network.protocol_version,
            latest_ledger: ledger.latest_ledger,
        }),
    )
        .into_response())
}
