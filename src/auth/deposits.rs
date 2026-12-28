//! Ult-style crypto deposits. Each user gets their own Base address, derived
//! from a server seed. A watcher polls those addresses for USDC; when money
//! arrives it is relayed to Stellar through Circle CCTP v2:
//!
//!   1. gas top-up for the deposit address (funder key, a few cents of ETH)
//!   2. approve + depositForBurnWithHook on Base (Fast Transfer, hookData
//!      carries the Stellar recipient; mint_recipient = the CctpForwarder)
//!   3. poll Circle Iris for the attestation (~8-20s)
//!   4. CctpForwarder.mint_and_forward on Stellar mints native USDC
//!
//! The recipient today is the treasury G-account; the cctp_deposits row
//! attributes the amount to the user (a forward to the user's own contract
//! can be layered on later).
//!
//! Env: HIE_EVM_DEPOSIT_SEED (32-byte hex, required to enable),
//! HIE_BASE_RPC_URL (optional), HIE_BASE_FUNDER_PRIVATE_KEY (optional, hex —
//! without it deposits are detected but not relayed until gas exists).

use std::{process::Stdio, sync::Arc, sync::OnceLock, time::Duration};

use anyhow::Context;
use axum::{Json, extract::State};
use axum_extra::extract::cookie::CookieJar;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use serde::Serialize;
use sha3::{Digest, Keccak256};
use uuid::Uuid;

use super::{controller::AuthState, error::AuthError};
use crate::stellar::FORWARDER;

/// Circle deploys TokenMessengerV2 at the same address on every EVM chain.
const TOKEN_MESSENGER_V2: &str = "0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d";
const STELLAR_DOMAIN: u32 = 27;

/// Every CCTP v2 EVM chain we relay from. USDC addresses and the
/// TokenMessenger were verified against each live RPC (symbol() == USDC,
/// decimals == 6, code present) before being trusted here. Gas floors are
/// sized to each chain's price regime (approve + burn is ~170k gas).
struct Chain {
    key: &'static str,
    name: &'static str,
    domain: u32,
    rpc: &'static str,
    usdc: &'static str,
    gas_floor_wei: u128,
    gas_topup_wei: u128,
}

const CHAINS: &[Chain] = &[
    Chain { key: "base", name: "Base", domain: 6, rpc: "https://mainnet.base.org",
            usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            gas_floor_wei: 2_000_000_000_000, gas_topup_wei: 5_000_000_000_000 },
    Chain { key: "ethereum", name: "Ethereum", domain: 0, rpc: "https://ethereum-rpc.publicnode.com",
            usdc: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            gas_floor_wei: 400_000_000_000_000, gas_topup_wei: 800_000_000_000_000 },
    Chain { key: "avalanchec", name: "Avalanche", domain: 1, rpc: "https://api.avax.network/ext/bc/C/rpc",
            usdc: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
            gas_floor_wei: 3_000_000_000_000_000, gas_topup_wei: 6_000_000_000_000_000 },
    Chain { key: "optimism", name: "OP Mainnet", domain: 2, rpc: "https://mainnet.optimism.io",
            usdc: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
            gas_floor_wei: 2_000_000_000_000, gas_topup_wei: 5_000_000_000_000 },
    Chain { key: "arbitrum", name: "Arbitrum", domain: 3, rpc: "https://arb1.arbitrum.io/rpc",
            usdc: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
            gas_floor_wei: 10_000_000_000_000, gas_topup_wei: 20_000_000_000_000 },
    Chain { key: "polygon", name: "Polygon", domain: 7, rpc: "https://polygon-bor-rpc.publicnode.com",
            usdc: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
            gas_floor_wei: 20_000_000_000_000_000, gas_topup_wei: 40_000_000_000_000_000 },
    Chain { key: "unichain", name: "Unichain", domain: 10, rpc: "https://mainnet.unichain.org",
            usdc: "0x078D782b760474a361dDA0AF3839290b0EF57AD6",
            gas_floor_wei: 2_000_000_000_000, gas_topup_wei: 5_000_000_000_000 },
    Chain { key: "linea", name: "Linea", domain: 11, rpc: "https://rpc.linea.build",
            usdc: "0x176211869cA2b568f2A7D4EE941E073a821EE1ff",
            gas_floor_wei: 10_000_000_000_000, gas_topup_wei: 20_000_000_000_000 },
    Chain { key: "sonic", name: "Sonic", domain: 13, rpc: "https://rpc.soniclabs.com",
            usdc: "0x29219dd400f2Bf60E5a23d13Be72B486D4038894",
            gas_floor_wei: 10_000_000_000_000_000, gas_topup_wei: 20_000_000_000_000_000 },
    Chain { key: "worldchain", name: "World Chain", domain: 14, rpc: "https://worldchain-mainnet.g.alchemy.com/public",
            usdc: "0x79A02482A880bCe3F13E09da970dC34dB4cD24D1",
            gas_floor_wei: 2_000_000_000_000, gas_topup_wei: 5_000_000_000_000 },
    Chain { key: "monad", name: "Monad", domain: 15, rpc: "https://rpc.monad.xyz",
            usdc: "0x754704Bc059F8C67012fEd69BC8A327a5aafb603",
            gas_floor_wei: 10_000_000_000_000_000, gas_topup_wei: 20_000_000_000_000_000 },
    Chain { key: "sei", name: "Sei", domain: 16, rpc: "https://evm-rpc.sei-apis.com",
            usdc: "0xe15fC38F6D8c56aF07bbCBe3BAf5708A2Bf42392",
            gas_floor_wei: 10_000_000_000_000_000, gas_topup_wei: 20_000_000_000_000_000 },
    Chain { key: "xdc", name: "XDC", domain: 18, rpc: "https://erpc.xinfin.network",
            usdc: "0xfA2958CB79b0491CC627c1557F441eF849Ca8eb1",
            gas_floor_wei: 10_000_000_000_000_000, gas_topup_wei: 20_000_000_000_000_000 },
    Chain { key: "hyperevm", name: "HyperEVM", domain: 19, rpc: "https://rpc.hyperliquid.xyz/evm",
            usdc: "0xb88339CB7199b77E23DB6E890353E22632Ba630f",
            gas_floor_wei: 200_000_000_000_000, gas_topup_wei: 500_000_000_000_000 },
    Chain { key: "ink", name: "Ink", domain: 21, rpc: "https://rpc-gel.inkonchain.com",
            usdc: "0x2D270e6886d130D724215A266106e6832161EAEd",
            gas_floor_wei: 2_000_000_000_000, gas_topup_wei: 5_000_000_000_000 },
    Chain { key: "plume", name: "Plume", domain: 22, rpc: "https://rpc.plume.org",
            usdc: "0x222365EF19F7947e5484218551B56bb3965Aa7aF",
            gas_floor_wei: 100_000_000_000_000_000, gas_topup_wei: 200_000_000_000_000_000 },
    Chain { key: "morph", name: "Morph", domain: 30, rpc: "https://rpc.morphl2.io",
            usdc: "0xCfb1186F4e93D60E60a8bDd997427D1F33bc372B",
            gas_floor_wei: 2_000_000_000_000, gas_topup_wei: 5_000_000_000_000 },
    Chain { key: "cronos", name: "Cronos", domain: 32, rpc: "https://evm.cronos.org",
            usdc: "0x3D7F2C478aAfdB65542BCB44bCeeC05849999d2D",
            gas_floor_wei: 2_000_000_000_000_000_000, gas_topup_wei: 4_000_000_000_000_000_000 },
    Chain { key: "plasma", name: "Plasma", domain: 33, rpc: "https://rpc.plasma.to",
            usdc: "0x2d661C89D812261039AF9764eceaAee884f5F67F",
            gas_floor_wei: 10_000_000_000_000_000, gas_topup_wei: 20_000_000_000_000_000 },
    Chain { key: "xlayer", name: "X Layer", domain: 37, rpc: "https://rpc.xlayer.tech",
            usdc: "0xB6CEceAB302E2E4948951eE7843FC24E92933061",
            gas_floor_wei: 200_000_000_000_000, gas_topup_wei: 500_000_000_000_000 },
    Chain { key: "codex", name: "Codex", domain: 12, rpc: "https://rpc.codex.xyz",
            usdc: "0xd996633a415985DBd7D6D12f4A4343E31f5037cf",
            gas_floor_wei: 2_000_000_000_000, gas_topup_wei: 5_000_000_000_000 },
    Chain { key: "arc", name: "Arc", domain: 26, rpc: "https://rpc.mainnet.arc.io",
            usdc: "0x3600000000000000000000000000000000000000",
            gas_floor_wei: 1_000_000_000_000_000, gas_topup_wei: 2_000_000_000_000_000 },
    Chain { key: "edge", name: "EDGE", domain: 28, rpc: "https://edge-mainnet.g.alchemy.com/public",
            usdc: "0x98d2919b9A214E6Fa5384AC81E6864bA686Ad74c",
            gas_floor_wei: 1_000_000_000_000_000, gas_topup_wei: 2_000_000_000_000_000 },
    Chain { key: "pharos", name: "Pharos", domain: 31, rpc: "https://rpc.pharos.xyz",
            usdc: "0xC879C018dB60520F4355C26eD1a6D572cdAC1815",
            gas_floor_wei: 10_000_000_000_000_000, gas_topup_wei: 20_000_000_000_000_000 },
    Chain { key: "injective", name: "Injective", domain: 29, rpc: "https://sentry.evm-rpc.injective.network",
            usdc: "0xa00C59fF5a080D2b954d0c75e46E22a0c371235a",
            gas_floor_wei: 1_000_000_000_000_000, gas_topup_wei: 2_000_000_000_000_000 },
];

impl Chain {
    /// Circle's canonical TokenMessengerV2, except EDGE's custom deploy
    /// (verified against Circle's contract reference and live code).
    fn token_messenger(&self) -> &'static str {
        if self.key == "edge" {
            "0x98706A006bc632Df31CAdFCBD43F38887ce2ca5c"
        } else {
            TOKEN_MESSENGER_V2
        }
    }
}

/// Per-chain RPC override: HIE_RPC_BASE, HIE_RPC_ETHEREUM, ...
fn chain_rpc(chain: &Chain) -> String {
    std::env::var(format!("HIE_RPC_{}", chain.key.to_ascii_uppercase()))
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| chain.rpc.to_owned())
}
const FAST_FINALITY_THRESHOLD: u32 = 1000;
/// Matches the UI's "Minimum deposit: 1 USDC".
const MIN_DEPOSIT_UNITS: u128 = 1_000_000;
const WATCH_INTERVAL: Duration = Duration::from_secs(20);
const ATTESTATION_POLL: Duration = Duration::from_secs(4);
const ATTESTATION_ATTEMPTS: u32 = 90; // 6 minutes; Fast Transfer needs ~8-20s

struct DepositConfig {
    /// BIP-39 master seed (64 bytes) from HIE_STELLAR_SOURCE_MNEMONIC —
    /// every deposit key below derives from it on standard paths, so the
    /// 12 words recover all of them in any ordinary wallet.
    master: [u8; 64],
    funder_key: Option<String>,
}

fn config() -> Option<&'static DepositConfig> {
    static CONFIG: OnceLock<Option<DepositConfig>> = OnceLock::new();
    CONFIG.get_or_init(DepositConfig::from_env).as_ref()
}

impl DepositConfig {
    fn from_env() -> Option<Self> {
        let mnemonic = std::env::var("HIE_STELLAR_SOURCE_MNEMONIC").ok()?;
        let mnemonic = mnemonic.trim().trim_matches('"');
        let master = match bip39::Mnemonic::parse_normalized(mnemonic) {
            Ok(parsed) => parsed.to_seed_normalized(""),
            Err(_) => {
                tracing::warn!("HIE_STELLAR_SOURCE_MNEMONIC is not valid BIP-39; deposits disabled");
                return None;
            }
        };
        let funder_key = std::env::var("HIE_BASE_FUNDER_PRIVATE_KEY")
            .ok()
            .map(|value| value.trim().trim_start_matches("0x").to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        if let Some(key) = &funder_key {
            if key.len() != 64 || hex::decode(key).is_err() {
                tracing::warn!("HIE_BASE_FUNDER_PRIVATE_KEY is not 32 bytes of hex; deposits disabled");
                return None;
            }
        }
        Some(Self { master, funder_key })
    }
}

/// Standard BIP-44 EVM key for the user's index: m/44'/60'/0'/0/{index}.
/// Returns (private key hex, checksummed address). Recoverable from the
/// master mnemonic in any ordinary wallet.
fn derive_evm(master: &[u8; 64], index: i32) -> anyhow::Result<(String, String)> {
    let path: bip32::DerivationPath = format!("m/44'/60'/0'/0/{index}")
        .parse()
        .context("invalid derivation path")?;
    let xprv = bip32::XPrv::derive_from_path(master, &path).context("BIP-32 derivation failed")?;
    let bytes = xprv.private_key().to_bytes();
    let secret = k256::SecretKey::from_slice(&bytes).context("invalid derived key")?;
    let point = secret.public_key().to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    Ok((hex::encode(bytes), checksum_address(&hash[12..])))
}

/// Non-EVM chains: per-user ed25519 keys from the same server seed.
/// USDC identifiers are from Circle's official contract-addresses page.
struct AltChain {
    kind: &'static str,
    name: &'static str,
}

const ALT_CHAINS: &[AltChain] = &[
    AltChain { kind: "solana", name: "Solana" },
    AltChain { kind: "sui", name: "Sui" },
    AltChain { kind: "aptos", name: "Aptos" },
];

const SOLANA_RPC: &str = "https://api.mainnet-beta.solana.com";
const SOLANA_USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const SUI_RPC: &str = "https://fullnode.mainnet.sui.io";
const SUI_USDC: &str =
    "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC";
const APTOS_API: &str = "https://fullnode.mainnet.aptoslabs.com/v1";
const APTOS_USDC: &str = "0xbae207659db88bea0cbead6da0ed00aac12edcdda169e591cd41c94180b46f3b";

/// Standard SLIP-0010 ed25519 key on each chain's registered coin type:
/// Solana m/44'/501'/{i}'/0', Sui m/44'/784'/{i}'/0'/0', Aptos
/// m/44'/637'/{i}'/0'/0'. Recoverable from the master mnemonic in the
/// chain's own wallets (Phantom, Sui Wallet, Petra).
fn derive_ed25519(
    master: &[u8; 64],
    index: i32,
    kind: &str,
) -> anyhow::Result<ed25519_dalek::SigningKey> {
    let path = match kind {
        "solana" => format!("m/44'/501'/{index}'/0'"),
        "sui" => format!("m/44'/784'/{index}'/0'/0'"),
        "aptos" => format!("m/44'/637'/{index}'/0'/0'"),
        _ => anyhow::bail!("unknown alt chain"),
    };
    let path: ed25519_dalek_bip32::DerivationPath =
        path.parse().map_err(|_| anyhow::anyhow!("invalid path"))?;
    let extended = ed25519_dalek_bip32::ExtendedSigningKey::from_seed(master)
        .map_err(|_| anyhow::anyhow!("SLIP-0010 seed failed"))?
        .derive(&path)
        .map_err(|_| anyhow::anyhow!("SLIP-0010 derivation failed"))?;
    Ok(extended.signing_key)
}

/// The chain's address for the user's derived ed25519 public key:
/// Solana base58(pubkey); Sui blake2b256(0x00 || pubkey); Aptos
/// sha3-256(pubkey || 0x00).
fn alt_address(master: &[u8; 64], index: i32, kind: &str) -> anyhow::Result<String> {
    let public = derive_ed25519(master, index, kind)?.verifying_key();
    let public = public.as_bytes();
    Ok(match kind {
        "solana" => bs58::encode(public).into_string(),
        "sui" => {
            use blake2::{Blake2b, Digest as _, digest::consts::U32};
            let digest = Blake2b::<U32>::new()
                .chain_update([0u8])
                .chain_update(public)
                .finalize();
            format!("0x{}", hex::encode(digest))
        }
        "aptos" => {
            let digest = sha3::Sha3_256::new()
                .chain_update(public)
                .chain_update([0u8])
                .finalize();
            format!("0x{}", hex::encode(digest))
        }
        _ => anyhow::bail!("unknown alt chain"),
    })
}

/// EIP-55 checksummed 0x address from 20 raw bytes.
fn checksum_address(raw: &[u8]) -> String {
    let lower = hex::encode(raw);
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

// ---------------------------------------------------------------- JSON-RPC

async fn rpc_hex_call(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> anyhow::Result<u128> {
    let reply: serde_json::Value = client
        .post(rpc_url)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let result = reply
        .get("result")
        .and_then(|value| value.as_str())
        .with_context(|| format!("{method} returned no result"))?;
    u128::from_str_radix(result.trim_start_matches("0x"), 16)
        .with_context(|| format!("{method} returned non-hex"))
}

async fn usdc_balance(
    client: &reqwest::Client,
    rpc_url: &str,
    usdc: &str,
    address: &str,
) -> anyhow::Result<u128> {
    let data = format!(
        "0x70a08231{:0>64}",
        address.trim_start_matches("0x").to_ascii_lowercase()
    );
    rpc_hex_call(
        client,
        rpc_url,
        "eth_call",
        serde_json::json!([{ "to": usdc, "data": data }, "latest"]),
    )
    .await
}

async fn eth_balance(
    client: &reqwest::Client,
    rpc_url: &str,
    address: &str,
) -> anyhow::Result<u128> {
    rpc_hex_call(
        client,
        rpc_url,
        "eth_getBalance",
        serde_json::json!([address, "latest"]),
    )
    .await
}

async fn solana_usdc_balance(
    client: &reqwest::Client,
    owner: &str,
) -> anyhow::Result<u128> {
    let reply: serde_json::Value = client
        .post(SOLANA_RPC)
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "getTokenAccountsByOwner",
            "params": [owner, {"mint": SOLANA_USDC_MINT}, {"encoding": "jsonParsed"}]
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let accounts = reply["result"]["value"]
        .as_array()
        .context("unexpected Solana RPC reply")?;
    let mut total: u128 = 0;
    for account in accounts {
        let amount = account["account"]["data"]["parsed"]["info"]["tokenAmount"]["amount"]
            .as_str()
            .unwrap_or("0");
        total = total.saturating_add(amount.parse().unwrap_or(0));
    }
    Ok(total)
}

async fn sui_usdc_balance(client: &reqwest::Client, owner: &str) -> anyhow::Result<u128> {
    let reply: serde_json::Value = client
        .post(SUI_RPC)
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "suix_getBalance",
            "params": [owner, SUI_USDC]
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(reply["result"]["totalBalance"]
        .as_str()
        .unwrap_or("0")
        .parse()
        .unwrap_or(0))
}

async fn aptos_usdc_balance(client: &reqwest::Client, owner: &str) -> anyhow::Result<u128> {
    let response = client
        .get(format!("{APTOS_API}/accounts/{owner}/balance/{APTOS_USDC}"))
        .send()
        .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(0);
    }
    let value: serde_json::Value = response.error_for_status()?.json().await?;
    Ok(value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .unwrap_or(0))
}

async fn alt_balance(
    client: &reqwest::Client,
    kind: &str,
    owner: &str,
) -> anyhow::Result<u128> {
    match kind {
        "solana" => solana_usdc_balance(client, owner).await,
        "sui" => sui_usdc_balance(client, owner).await,
        "aptos" => aptos_usdc_balance(client, owner).await,
        _ => anyhow::bail!("unknown alt chain"),
    }
}

// ------------------------------------------------------------------- Circle

/// Live Fast Transfer fee for this amount, with a 20% buffer.
async fn fast_fee_units(
    client: &reqwest::Client,
    source_domain: u32,
    amount_units: u128,
) -> anyhow::Result<(u128, u32)> {
    let url =
        format!("https://iris-api.circle.com/v2/burn/USDC/fees/{source_domain}/{STELLAR_DOMAIN}");
    let fees: serde_json::Value = client.get(url).send().await?.error_for_status()?.json().await?;
    let quote = |threshold: u32| {
        fees.as_array()
            .into_iter()
            .flatten()
            .find(|row| row["finalityThreshold"].as_u64() == Some(threshold as u64))
            .and_then(|row| row["minimumFee"].as_f64())
    };
    let (rate_bps, threshold) = match quote(FAST_FINALITY_THRESHOLD) {
        Some(rate) => (rate, FAST_FINALITY_THRESHOLD),
        None => (
            quote(2000).context("no fee quote for this route")?,
            2000,
        ),
    };
    let min_fee = ((amount_units as f64) * rate_bps / 10_000.0).ceil();
    Ok(((min_fee * 1.2) as u128, threshold))
}

/// 28 zero bytes + 4-byte big-endian length + the recipient's ASCII
/// G-address: the exact hookData layout the forwarder expects.
fn hook_data(recipient: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        recipient.len() == 56 && recipient.starts_with('G'),
        "hookData recipient must be a Stellar G address"
    );
    let mut hook = vec![0u8; 28];
    hook.extend((recipient.len() as u32).to_be_bytes());
    hook.extend(recipient.as_bytes());
    Ok(format!("0x{}", hex::encode(hook)))
}

fn forwarder_bytes32() -> anyhow::Result<String> {
    let stellar_strkey::Strkey::Contract(contract) =
        stellar_strkey::Strkey::from_string(FORWARDER).context("invalid forwarder strkey")?
    else {
        anyhow::bail!("forwarder is not a contract strkey");
    };
    Ok(format!("0x{}", hex::encode(contract.0)))
}

/// Polls Iris until the burn's attestation is complete; returns raw
/// (message, attestation) bytes for mint_and_forward.
async fn wait_for_attestation(
    client: &reqwest::Client,
    source_domain: u32,
    burn_tx: &str,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let url = format!(
        "https://iris-api.circle.com/v2/messages/{source_domain}?transactionHash={burn_tx}"
    );
    for _ in 0..ATTESTATION_ATTEMPTS {
        tokio::time::sleep(ATTESTATION_POLL).await;
        let Ok(response) = client.get(&url).send().await else {
            continue;
        };
        let Ok(body) = response.json::<serde_json::Value>().await else {
            continue;
        };
        let Some(message) = body["messages"].as_array().and_then(|list| list.first()) else {
            continue;
        };
        if message["status"].as_str() != Some("complete") {
            continue;
        }
        let decode = |key: &str| -> anyhow::Result<Vec<u8>> {
            hex::decode(
                message[key]
                    .as_str()
                    .with_context(|| format!("attestation reply missing {key}"))?
                    .trim_start_matches("0x"),
            )
            .context("attestation reply is not hex")
        };
        return Ok((decode("message")?, decode("attestation")?));
    }
    anyhow::bail!("attestation did not complete in time")
}

// --------------------------------------------------------------------- cast

/// Sends a Base transaction via foundry's `cast send --json` and returns the
/// receipt. The key is passed as an argument to a local subprocess; the
/// command line is never logged.
async fn cast_send(
    rpc_url: &str,
    private_key: &str,
    args: &[&str],
) -> anyhow::Result<serde_json::Value> {
    let output = tokio::process::Command::new("cast")
        .arg("send")
        .args(args)
        .args(["--rpc-url", rpc_url, "--json", "--private-key", private_key])
        .stdin(Stdio::null())
        .output()
        .await
        .context("could not run `cast` (is foundry installed and on PATH?)")?;
    anyhow::ensure!(
        output.status.success(),
        "cast send failed: {}",
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .last()
            .unwrap_or("unknown error")
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("cast send returned non-JSON")?;
    anyhow::ensure!(
        receipt["status"].as_str() == Some("0x1"),
        "transaction reverted"
    );
    Ok(receipt)
}

// ------------------------------------------------------------------ watcher

pub(super) fn spawn_deposit_watcher(state: Arc<AuthState>) {
    let Some(_) = config() else {
        tracing::info!("base deposit watcher disabled (HIE_EVM_DEPOSIT_SEED not set)");
        return;
    };
    let Some(stellar) = state.stellar.clone() else {
        tracing::warn!("base deposit watcher disabled (Stellar mainnet not configured)");
        return;
    };
    let Some(treasury) = stellar.source_account.clone() else {
        tracing::warn!("base deposit watcher disabled (no treasury account)");
        return;
    };
    tokio::spawn(async move {
        let client = reqwest::Client::new();
        tracing::info!("base deposit watcher running");
        loop {
            if let Err(error) = sweep_once(&state, &stellar, &treasury, &client).await {
                tracing::warn!(error = %error, "deposit sweep pass failed");
            }
            tokio::time::sleep(WATCH_INTERVAL).await;
        }
    });
}

async fn sweep_once(
    state: &AuthState,
    stellar: &crate::stellar::Mainnet,
    treasury: &str,
    client: &reqwest::Client,
) -> anyhow::Result<()> {
    let config = config().context("deposit config vanished")?;
    let addresses: Vec<(Uuid, String, i32)> = sqlx::query_as(
        "SELECT a.user_id, a.address, u.deposit_index
         FROM base_deposit_addresses a JOIN users u ON u.id = a.user_id",
    )
    .fetch_all(&state.pool)
    .await?;
    if addresses.is_empty() {
        return Ok(());
    }

    // Non-EVM chains: detect and record; the burn relay is manual for
    // now, so an open 'detected' row also stops duplicate detection.
    let alt_rows: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT a.user_id, a.kind, a.address FROM alt_deposit_addresses a
         WHERE NOT EXISTS (
             SELECT 1 FROM cctp_deposits d
             WHERE d.deposit_address = a.address AND d.chain = a.kind
               AND d.status NOT IN ('credited', 'failed')
         )",
    )
    .fetch_all(&state.pool)
    .await?;
    for (user_id, kind, address) in alt_rows {
        let balance = match alt_balance(client, &kind, &address).await {
            Ok(balance) => balance,
            Err(error) => {
                tracing::debug!(chain = %kind, error = %error, "alt balance check failed");
                continue;
            }
        };
        if balance < MIN_DEPOSIT_UNITS {
            continue;
        }
        let deposit_id: Uuid = sqlx::query_scalar(
            "INSERT INTO cctp_deposits
                 (user_id, deposit_address, amount_units, chain, status, error)
             VALUES ($1, $2, $3, $4, 'detected', 'relay pending: non-EVM burn not yet automated')
             RETURNING id",
        )
        .bind(user_id)
        .bind(&address)
        .bind(i64::try_from(balance).unwrap_or(i64::MAX))
        .bind(&kind)
        .fetch_one(&state.pool)
        .await?;
        tracing::info!(
            user = %user_id,
            deposit = %deposit_id,
            chain = %kind,
            units = balance,
            "USDC deposit detected on a non-EVM chain (manual relay)"
        );
    }

    for chain in CHAINS {
        let rpc_url = chain_rpc(chain);
        for (user_id, address, deposit_index) in &addresses {
            // One in-flight relay per (address, chain).
            let active: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM cctp_deposits
                 WHERE deposit_address = $1 AND chain = $2
                   AND status NOT IN ('credited', 'failed') LIMIT 1",
            )
            .bind(address)
            .bind(chain.key)
            .fetch_optional(&state.pool)
            .await?;
            if active.is_some() {
                continue;
            }
            let balance = match usdc_balance(client, &rpc_url, chain.usdc, address).await {
                Ok(balance) => balance,
                Err(error) => {
                    tracing::debug!(chain = chain.key, error = %error, "balance check failed");
                    continue;
                }
            };
            if balance < MIN_DEPOSIT_UNITS {
                continue;
            }
            let deposit_id: Uuid = sqlx::query_scalar(
                "INSERT INTO cctp_deposits (user_id, deposit_address, amount_units, chain)
                 VALUES ($1, $2, $3, $4) RETURNING id",
            )
            .bind(user_id)
            .bind(address)
            .bind(i64::try_from(balance).unwrap_or(i64::MAX))
            .bind(chain.key)
            .fetch_one(&state.pool)
            .await?;
            tracing::info!(
                user = %user_id,
                deposit = %deposit_id,
                chain = chain.key,
                units = balance,
                "USDC deposit detected; relaying to Stellar"
            );
            match relay(
                state, stellar, treasury, client, config, chain, &rpc_url, *deposit_index,
                deposit_id, address, balance,
            )
            .await
            {
                Ok(mint_tx) => {
                    tracing::info!(deposit = %deposit_id, mint_tx = %mint_tx, "deposit credited on Stellar");
                }
                Err(error) => {
                    tracing::warn!(deposit = %deposit_id, error = %error, "deposit relay failed");
                    let _ = sqlx::query(
                        "UPDATE cctp_deposits
                         SET status = 'failed', error = $2, updated_at = now() WHERE id = $1",
                    )
                    .bind(deposit_id)
                    .bind(error.to_string())
                    .execute(&state.pool)
                    .await;
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn relay(
    state: &AuthState,
    stellar: &crate::stellar::Mainnet,
    treasury: &str,
    client: &reqwest::Client,
    config: &DepositConfig,
    chain: &Chain,
    rpc_url: &str,
    deposit_index: i32,
    deposit_id: Uuid,
    address: &str,
    amount_units: u128,
) -> anyhow::Result<String> {
    let set_status = |status: &'static str, tx_column: Option<(&'static str, String)>| {
        let pool = state.pool.clone();
        async move {
            let query = match &tx_column {
                Some(("burn_tx", _)) => {
                    "UPDATE cctp_deposits SET status = $2, burn_tx = $3, updated_at = now() WHERE id = $1"
                }
                Some(("mint_tx", _)) => {
                    "UPDATE cctp_deposits SET status = $2, mint_tx = $3, updated_at = now() WHERE id = $1"
                }
                _ => "UPDATE cctp_deposits SET status = $2, updated_at = now() WHERE id = $1",
            };
            let mut q = sqlx::query(query).bind(deposit_id).bind(status);
            if let Some((_, value)) = tx_column {
                q = q.bind(value);
            }
            q.execute(&pool).await
        }
    };

    // 1. Gas for the deposit address on this chain.
    let gas = eth_balance(client, rpc_url, address).await?;
    if gas < chain.gas_floor_wei {
        let funder = config
            .funder_key
            .as_deref()
            .context("deposit address needs gas and HIE_BASE_FUNDER_PRIVATE_KEY is not set")?;
        cast_send(
            rpc_url,
            funder,
            &[address, "--value", &chain.gas_topup_wei.to_string()],
        )
        .await
        .context("gas top-up failed (does the funder hold gas on this chain?)")?;
    }

    // 2. Burn on Base through the forwarder, recipient in hookData.
    let (private_key, derived_address) = derive_evm(&config.master, deposit_index)?;
    anyhow::ensure!(
        derived_address.eq_ignore_ascii_case(address),
        "derived address does not match the stored deposit address"
    );
    let forwarder = forwarder_bytes32()?;
    let hook = hook_data(treasury)?;
    let (max_fee, finality_threshold) = fast_fee_units(client, chain.domain, amount_units).await?;
    anyhow::ensure!(
        max_fee < amount_units,
        "Fast Transfer fee would consume the whole deposit"
    );
    let units = amount_units.to_string();
    cast_send(
        rpc_url,
        &private_key,
        &[chain.usdc, "approve(address,uint256)", chain.token_messenger(), &units],
    )
    .await
    .context("approve failed")?;
    let max_fee = max_fee.to_string();
    let domain = STELLAR_DOMAIN.to_string();
    let finality = finality_threshold.to_string();
    let receipt = cast_send(
        rpc_url,
        &private_key,
        &[
            chain.token_messenger(),
            "depositForBurnWithHook(uint256,uint32,bytes32,address,bytes32,uint256,uint32,bytes)",
            &units,
            &domain,
            &forwarder,
            chain.usdc,
            &forwarder,
            &max_fee,
            &finality,
            &hook,
        ],
    )
    .await
    .context("depositForBurnWithHook failed")?;
    let burn_tx = receipt["transactionHash"]
        .as_str()
        .context("burn receipt missing transactionHash")?
        .to_owned();
    set_status("burned", Some(("burn_tx", burn_tx.clone()))).await?;

    // 3. Circle attestation.
    let (message, attestation) = wait_for_attestation(client, chain.domain, &burn_tx).await?;
    set_status("attested", None).await?;

    // 4. Mint native USDC on Stellar via the forwarder.
    let mint_tx = stellar.mint_and_forward(&message, &attestation).await?;
    set_status("credited", Some(("mint_tx", mint_tx.clone()))).await?;
    Ok(mint_tx)
}

// ------------------------------------------------------------------- routes

#[derive(Serialize)]
struct EvmChain {
    key: &'static str,
    name: &'static str,
}

#[derive(Serialize)]
pub(super) struct DepositAddresses {
    /// The user's own Soroban contract: direct Stellar USDC deposits.
    stellar: Option<String>,
    /// The user's personal EVM deposit address — the same address on
    /// every supported chain (CCTP-relayed to Stellar).
    evm: Option<String>,
    /// Chains the relay watches for this address.
    chains: Vec<EvmChain>,
    /// Non-EVM deposit addresses (solana, sui, aptos), per-user.
    alt: std::collections::HashMap<String, String>,
}

pub(super) async fn addresses(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<DepositAddresses>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let existing: Option<String> =
        sqlx::query_scalar("SELECT address FROM base_deposit_addresses WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_optional(&state.pool)
            .await?;
    let deposit_index: i32 =
        sqlx::query_scalar("SELECT deposit_index FROM users WHERE id = $1")
            .bind(user.user_id)
            .fetch_one(&state.pool)
            .await?;
    let evm = match (existing, config()) {
        (Some(address), _) => Some(address),
        (None, Some(config)) => {
            let (_, address) = derive_evm(&config.master, deposit_index)
                .map_err(|_| AuthError::AppSessionRequired)?;
            sqlx::query(
                "INSERT INTO base_deposit_addresses (user_id, address)
                 VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING",
            )
            .bind(user.user_id)
            .bind(&address)
            .execute(&state.pool)
            .await?;
            Some(address)
        }
        (None, None) => None,
    };
    let chains = if evm.is_some() {
        CHAINS
            .iter()
            .map(|chain| EvmChain { key: chain.key, name: chain.name })
            .collect()
    } else {
        Vec::new()
    };
    let mut alt = std::collections::HashMap::new();
    if let Some(config) = config() {
        let existing: Vec<(String, String)> =
            sqlx::query_as("SELECT kind, address FROM alt_deposit_addresses WHERE user_id = $1")
                .bind(user.user_id)
                .fetch_all(&state.pool)
                .await?;
        for (kind, address) in existing {
            alt.insert(kind, address);
        }
        for chain in ALT_CHAINS {
            if alt.contains_key(chain.kind) {
                continue;
            }
            let Ok(address) = alt_address(&config.master, deposit_index, chain.kind) else {
                continue;
            };
            sqlx::query(
                "INSERT INTO alt_deposit_addresses (user_id, kind, address)
                 VALUES ($1, $2, $3) ON CONFLICT (user_id, kind) DO NOTHING",
            )
            .bind(user.user_id)
            .bind(chain.kind)
            .bind(&address)
            .execute(&state.pool)
            .await?;
            alt.insert(chain.kind.to_owned(), address);
        }
    }
    Ok(Json(DepositAddresses {
        stellar: user.wallet_contract,
        evm,
        chains,
        alt,
    }))
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct DepositRow {
    id: Uuid,
    chain: String,
    status: String,
    amount_units: i64,
    burn_tx: Option<String>,
    mint_tx: Option<String>,
    created_at_epoch: i64,
}

#[derive(Serialize)]
pub(super) struct DepositList {
    deposits: Vec<DepositRow>,
}

pub(super) async fn list(
    State(state): State<Arc<AuthState>>,
    cookies: CookieJar,
) -> Result<Json<DepositList>, AuthError> {
    let user = state
        .signed_in_user(&cookies)
        .await?
        .ok_or(AuthError::AppSessionRequired)?;
    let deposits = sqlx::query_as(
        "SELECT id, chain, status, amount_units, burn_tx, mint_tx,
                EXTRACT(EPOCH FROM created_at)::BIGINT AS created_at_epoch
         FROM cctp_deposits WHERE user_id = $1
         ORDER BY created_at DESC LIMIT 50",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(DepositList { deposits }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn evm_derivation_matches_the_bip44_test_vector() {
        let master = bip39::Mnemonic::parse_normalized(TEST_MNEMONIC)
            .unwrap()
            .to_seed_normalized("");
        let (_, address) = derive_evm(&master, 0).unwrap();
        // The universally published first address for this mnemonic.
        assert_eq!(address, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    }

    #[test]
    fn alt_addresses_have_their_chains_formats() {
        let master = bip39::Mnemonic::parse_normalized(TEST_MNEMONIC)
            .unwrap()
            .to_seed_normalized("");
        let solana = alt_address(&master, 0, "solana").unwrap();
        assert!((32..=44).contains(&solana.len()), "{solana}");
        let sui = alt_address(&master, 0, "sui").unwrap();
        assert!(sui.starts_with("0x") && sui.len() == 66, "{sui}");
        let aptos = alt_address(&master, 0, "aptos").unwrap();
        assert!(aptos.starts_with("0x") && aptos.len() == 66, "{aptos}");
    }
}
