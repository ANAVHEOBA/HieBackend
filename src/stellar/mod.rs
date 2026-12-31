mod cctp;
mod deployment;
mod earn;
mod family;
mod ml_dsa;
mod passkey;
mod send;
mod signer;
mod split;
mod wallet;

pub(crate) use cctp::FORWARDER;
pub(crate) use earn::EarnMove;
pub(crate) use family::{FamilyCall, LEDGERS_PER_DAY, SECONDS_PER_LEDGER};
pub(crate) use passkey::Assertion;
pub(crate) use send::{
    Fate, OWNER_RULE, PaymentMemo, RecipientCheck, SUBMIT_ATTEMPTS, is_address, rule_challenge, split_muxed, TransferError, TransferRequest, transfer_challenge, usdc_base_units,
};
pub(crate) use split::SplitRule;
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

use deployment::{ACCOUNT_WASM_HASH, Deployment};

pub const DEFAULT_MAINNET_RPC_URL: &str = "https://mainnet.sorobanrpc.com";

/// Everything that differs between Stellar's networks.
struct Network {
    passphrase: &'static str,
    usdc_issuer: &'static str,
    webauthn_verifier: &'static str,
    /// OpenZeppelin's spending-limit policy, v0.8.0 like the wallets. One
    /// shared contract; each wallet's limits are kept apart inside it.
    spending_limit: &'static str,
    /// The Blend lending pool that Earn puts savings in.
    earn_pool: &'static str,
    mirrors: &'static [&'static str],
}

const MAINNET: Network = Network {
    passphrase: "Public Global Stellar Network ; September 2015",
    // Circle's.
    usdc_issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
    webauthn_verifier: "CB7HENHJ7NF34I5FFXQK7D5I3WWQRGB5O5XO77D3NXMT7LM7LOKRQ5YR",
    spending_limit: "CDB2CVES2QMAL73US4EEAM43B4V3MBEP4K6I2UM7XZ25O4GGQE5CY3UG",
    // "Fixed v2.1", made by Blend's own v2.1 factory.
    earn_pool: "CBAKAZUEJBAFA2DCGBRS2WKJT3FNIMJBHTFL76AY7XMAVEINQNNIQWAO",
    mirrors: &MIRROR_RPC_URLS,
};

#[cfg(not(test))]
fn network() -> &'static Network {
    &MAINNET
}

/// Test builds can run against the test network, where money is play money.
/// The real program has no such switch.
#[cfg(test)]
fn network() -> &'static Network {
    static NETWORK: std::sync::OnceLock<Network> = std::sync::OnceLock::new();
    NETWORK.get_or_init(|| match std::env::var("HIE_TEST_NETWORK").as_deref() {
        Ok("testnet") => Network {
            passphrase: "Test SDF Network ; September 2015",
            // The test's own account issues its play USDC.
            usdc_issuer: std::env::var("HIE_STELLAR_SOURCE_ACCOUNT").unwrap().leak(),
            webauthn_verifier: "CC7EKIHQP3TN4CARQDND6CEOY2UXLWWC2X5GHTD5NLAT7BG5GPZIOM3F",
            spending_limit: "CC3CEYQAP6NPNFIYSWL5MVZRCPJZGWX4XO7WDEJOUVGO2FZX5OONYPA5",
            // Same code as the real one, set up for the test's own USDC.
            earn_pool: std::env::var("HIE_TEST_EARN_POOL").unwrap_or_default().leak(),
            mirrors: &[],
        },
        _ => MAINNET,
    })
}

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
                signer::FeePayer::from_env(source, network().passphrase)?.map(Arc::new)
            }
            None => None,
        };
        Ok(Self {
            rpc: Client::new(url.as_str()).context("could not configure Stellar RPC client")?,
            mirrors: network()
                .mirrors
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
    if network.passphrase != self::network().passphrase {
        return Err(ConnectionError::NetworkMismatch);
    }
    mainnet.deployment.verify(&ledger).map_err(|error| {
        tracing::warn!(%error, "could not verify the pinned Stellar deployment");
        ConnectionError::DeploymentUnverified
    })?;

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(MainnetConnection {
            network_passphrase: self::network().passphrase,
            account_wasm_hash: ACCOUNT_WASM_HASH,
            webauthn_verifier_address: self::network().webauthn_verifier,
            protocol_version: network.protocol_version,
            latest_ledger: ledger.latest_ledger,
        }),
    )
        .into_response())
}
