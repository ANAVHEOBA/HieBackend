//! Offramp deposit send: the user's passkey-controlled smart wallet transfers
//! USDC to Linq's deposit address, sponsored by the server fee payer.
//!
//! The private key never leaves the user's authenticator. The server builds
//! the authorization entry for the order's exact transfer, the passkey signs
//! its digest, and the server checks the entry again, pays the fee, and
//! broadcasts it. The entry comes from storage, never from the client, so this
//! can't be steered into moving funds anywhere but the order's deposit address.

use std::time::Duration;

use sha2::{Digest, Sha256};
use stellar_rpc_client::{AuthMode, Error as RpcError};
use stellar_xdr::{
    AccountId, AlphaNum4, Asset, AssetCode4, ContractDataDurability, ContractExecutable,
    ContractEventBody, ContractId,
    ContractIdPreimage, DiagnosticEvent, Hash, HashIdPreimage, HashIdPreimageContractId, HostFunction, Int128Parts,
    InvokeContractArgs, InvokeHostFunctionOp, LedgerEntryData, LedgerKey, LedgerKeyAccount,
    LedgerKeyContractData, LedgerKeyData, LedgerKeyTrustLine,
    Limits, Memo, MuxedAccount, MuxedAccountMed25519, Operation, OperationBody, PaymentOp, Preconditions, PublicKey, ReadXdr,
    ScAddress, ScError, ScMap, ScString, ScSymbol, ScVal, SequenceNumber, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAddressCredentials, SorobanAuthorizedInvocation,
    SorobanCredentials, SorobanTransactionData, String64, TimeBounds,
    TimePoint, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
    TrustLineAsset, TrustLineFlags, VecM, WriteXdr,
};
use time::OffsetDateTime;

use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use super::{
    Mainnet, RPC_TIMEOUT, network,
    passkey::{self, Assertion},
    wallet::{map_field, passkey_signer, symbol, vector},
};

/// The most we bid, in stroops (0.005 XLM), to get into a ledger. The network
/// charges the going rate (usually 100-200), not the bid. Bidding the minimum
/// leaves a payment waiting, then dropped, as soon as the network is busy.
const INCLUSION_FEE: u32 = 50_000;
const XDR_DEPTH: u32 = 64;
const TX_TTL_SECONDS: i64 = 300;
const SUBMISSION_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the network may still accept a wallet transfer. Short, so one that
/// never lands is known to be dead quickly.
const TRANSFER_TTL_SECONDS: i64 = 60;
/// Ledgers close about every 5 seconds; look often so the answer is quick.
const POLL_INTERVAL: Duration = Duration::from_millis(300);
/// How long a payment may wait behind others.
const TURN_WITHIN: Duration = Duration::from_secs(40);
/// Offer the same transaction again this often until it lands.
const RESEND_INTERVAL: Duration = Duration::from_secs(3);

/// Stellar is 7-decimal (10^7 base units per whole unit), including the USDC
/// Stellar Asset Contract.
const USDC_DECIMALS: u32 = 7;

/// How long a prepared transfer stays signable, in ledgers (about 5s each).
/// Slightly longer than the order's own 10-minute window.
const AUTH_TTL_LEDGERS: u32 = 150;
/// The fee payer is shared, so another transaction can take our sequence
/// number between building and sending. That is a clean refusal: try again.
pub(crate) const SUBMIT_ATTEMPTS: usize = 3;
/// How far past its expiry a transaction must be before "not seen" counts as
/// "never landed". Generous: a server can run behind.
const EXPIRY_MARGIN_SECONDS: i64 = 180;
/// Servers forget transactions after about a day. Past this, not being seen
/// proves nothing.
const FORGOTTEN_AFTER_SECONDS: i64 = 12 * 60 * 60;

#[derive(Debug)]
pub(crate) enum TransferError {
    /// No fee payer / source account configured — the backend can't sponsor.
    SigningUnavailable,
    /// The wallet, destination, or signed entry was not a valid address/XDR.
    InvalidInput,
    /// The signed authorization did not match the order's exact transfer.
    AuthMismatch,
    /// RPC/network failure talking to Stellar.
    NetworkUnavailable,
    /// Simulation rejected it — bad passkey signature, expired auth, or the
    /// wallet can't cover the amount.
    Rejected,
    /// It is over what a family member may still take.
    LimitReached,
    /// The family member's access is no longer on the wallet.
    AccessEnded,
    /// Submitted but did not land SUCCESS.
    NotConfirmed,
}

impl TransferError {
    /// True when the transfer definitely did NOT reach the network, so a caller
    /// may safely retry it. `NetworkUnavailable`/`NotConfirmed` are deliberately
    /// excluded: the transaction may already have been broadcast, and a blind
    /// retry would risk a double-send. Those are left for manual review.
    pub(crate) fn is_pre_submission(&self) -> bool {
        matches!(
            self,
            Self::SigningUnavailable
                | Self::InvalidInput
                | Self::AuthMismatch
                | Self::Rejected
                | Self::LimitReached
                | Self::AccessEnded
        )
    }
}

impl TransferError {
    pub(crate) fn http_error(&self) -> (axum::http::StatusCode, &'static str) {
        use axum::http::StatusCode;
        match self {
            Self::SigningUnavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "offramp_send_unavailable")
            }
            Self::InvalidInput => (StatusCode::BAD_REQUEST, "offramp_send_invalid"),
            Self::AuthMismatch => (StatusCode::BAD_REQUEST, "offramp_send_auth_mismatch"),
            Self::NetworkUnavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "stellar_mainnet_unavailable")
            }
            Self::Rejected => (StatusCode::UNPROCESSABLE_ENTITY, "offramp_send_rejected"),
            Self::LimitReached => (StatusCode::UNPROCESSABLE_ENTITY, "family_limit_reached"),
            Self::AccessEnded => (StatusCode::CONFLICT, "family_access_ended"),
            Self::NotConfirmed => (StatusCode::BAD_GATEWAY, "offramp_send_not_confirmed"),
        }
    }
}

/// What the order says the transfer must be. Built server-side from the stored
/// order, never from client input, so the signed entry is checked against the
/// payout the user actually created.
pub(crate) struct TransferRequest<'a> {
    /// The user's smart-wallet contract address (C…).
    pub wallet_contract: &'a str,
    /// Linq's Stellar deposit address for this order (G… or C…).
    pub destination: &'a str,
    /// Amount in USDC base units (10^7 per USDC).
    pub amount: i128,
    /// The wallet rule the signer pays under: `OWNER_RULE`, or a family
    /// member's own.
    pub rule: u32,
}

/// Parse a decimal USDC string (e.g. "12.5") into 10^7 base units. Rejects a
/// sign, non-digits, or more than 7 fractional places.
pub(crate) fn usdc_base_units(amount: &str) -> Option<i128> {
    let amount = amount.trim();
    if amount.is_empty() {
        return None;
    }
    let (whole, frac) = amount.split_once('.').unwrap_or((amount, ""));
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    if frac.len() as u32 > USDC_DECIMALS {
        return None;
    }
    if !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let whole: i128 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let mut padded = frac.to_owned();
    while (padded.len() as u32) < USDC_DECIMALS {
        padded.push('0');
    }
    let frac: i128 = if padded.is_empty() { 0 } else { padded.parse().ok()? };
    whole
        .checked_mul(10i128.pow(USDC_DECIMALS))
        .and_then(|w| w.checked_add(frac))
        .filter(|v| *v > 0)
}

/// The USDC Stellar Asset Contract address, derived from the asset so it can't
/// silently drift from a hardcoded string. Pinned by a unit test.
pub(super) fn usdc_contract() -> Result<ScAddress, TransferError> {
    let issuer: AccountId = network().usdc_issuer.parse().map_err(|_| TransferError::InvalidInput)?;
    let asset = Asset::CreditAlphanum4(AlphaNum4 {
        asset_code: AssetCode4(*b"USDC"),
        issuer,
    });
    let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(Sha256::digest(network().passphrase.as_bytes()).into()),
        contract_id_preimage: ContractIdPreimage::Asset(asset),
    });
    let xdr = preimage
        .to_xdr(Limits::depth(XDR_DEPTH))
        .map_err(|_| TransferError::InvalidInput)?;
    Ok(ScAddress::Contract(ContractId(Hash(Sha256::digest(xdr).into()))))
}

pub(super) fn parse_address(value: &str) -> Result<ScAddress, TransferError> {
    if let Ok(id) = value.parse::<ContractId>() {
        return Ok(ScAddress::Contract(id));
    }
    if let Ok(account) = value.parse::<AccountId>() {
        return Ok(ScAddress::Account(account));
    }
    Err(TransferError::InvalidInput)
}

/// Whether this is a wallet (`G…`) or contract (`C…`) address, checksum and all.
pub(crate) fn is_address(value: &str) -> bool {
    parse_address(value).is_ok()
}

/// The `G…` address and number inside an `M…` address.
pub(crate) fn split_muxed(value: &str) -> Option<(String, u64)> {
    match value.parse::<MuxedAccount>().ok()? {
        MuxedAccount::MuxedEd25519(muxed) => Some((
            AccountId(PublicKey::PublicKeyTypeEd25519(muxed.ed25519)).to_string(),
            muxed.id,
        )),
        MuxedAccount::Ed25519(_) => None,
    }
}

/// How an exchange knows whose deposit it is.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PaymentMemo {
    Text(String),
    Id(u64),
    /// Part of the address (`M…`) instead of a memo beside it.
    Muxed(u64),
}

impl PaymentMemo {
    pub(crate) fn parse(memo: &str, kind: &str) -> Option<Self> {
        match kind {
            "text" => (1..=28)
                .contains(&memo.len())
                .then(|| Self::Text(memo.to_owned())),
            "id" => memo.parse().ok().map(Self::Id),
            "muxed" => memo.parse().ok().map(Self::Muxed),
            _ => None,
        }
    }
}

/// What became of a transaction we stored before broadcasting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Fate {
    Landed,
    /// It failed, or expired without landing. It can never move money now.
    Dead,
    Unknown,
}

/// Can an address be sent USDC?
#[derive(Debug, PartialEq)]
pub(crate) enum RecipientCheck {
    Ready,
    /// Nothing exists at the address yet.
    NotActive,
    /// The account hasn't turned USDC on, or Circle has blocked it.
    NoUsdc,
    /// The owner (an exchange) needs a memo, which we can't attach.
    NeedsMemo,
    /// A token contract, not somewhere money can be spent from.
    NotAWallet,
}

pub(super) fn i128_scval(amount: i128) -> ScVal {
    ScVal::I128(Int128Parts {
        hi: (amount >> 64) as i64,
        lo: amount as u64,
    })
}

fn transfer_symbol() -> ScSymbol {
    ScSymbol("transfer".try_into().expect("short symbol"))
}

/// Build the canonical `USDC.transfer(from, to, amount)` arguments.
fn transfer_args(from: &ScAddress, to: &ScAddress, amount: i128) -> [ScVal; 3] {
    [
        ScVal::Address(from.clone()),
        ScVal::Address(to.clone()),
        i128_scval(amount),
    ]
}

/// The account contract's own signer-management entry point. OpenZeppelin
/// stellar-accounts v0.8.0: `add_signer(context_rule_id: u32, signer: Signer)`.
/// It runs `current_contract_address().require_auth()`, so the account itself
/// must authorize — satisfied by an existing signer's passkey assertion.
fn add_signer_symbol() -> ScSymbol {
    ScSymbol("add_signer".try_into().expect("short symbol"))
}

/// Rule 0 is the account's Default rule, created at deployment and holding the
/// original signer. Attaching the new signer here gives it the same authority
/// as the first — it can pay, and can itself add further signers.
pub(crate) const OWNER_RULE: u32 = 0;

/// `add_signer(OWNER_RULE, signer)` arguments. `signer` is the
/// `Signer::External(verifier, key)` ScVal from `passkey_signer`.
fn add_signer_args(signer: ScVal) -> [ScVal; 2] {
    [ScVal::U32(OWNER_RULE), signer]
}

/// Confirm the signed entry authorizes exactly this transfer and nothing else:
/// the wallet is the authorizer, the invoked function is `USDC.transfer` with
/// the expected `(from, to, amount)`, and there are no sub-invocations.
fn verify_authorization(
    entry: &SorobanAuthorizationEntry,
    usdc: &ScAddress,
    wallet: &ScAddress,
    args: &[ScVal; 3],
) -> Result<(), TransferError> {
    let SorobanCredentials::Address(credentials) = &entry.credentials else {
        return Err(TransferError::AuthMismatch);
    };
    if &credentials.address != wallet {
        return Err(TransferError::AuthMismatch);
    }
    let invocation = &entry.root_invocation;
    if !invocation.sub_invocations.is_empty() {
        return Err(TransferError::AuthMismatch);
    }
    let SorobanAuthorizedFunction::ContractFn(call) = &invocation.function else {
        return Err(TransferError::AuthMismatch);
    };
    if &call.contract_address != usdc
        || call.function_name != transfer_symbol()
        || call.args.as_slice() != args
    {
        return Err(TransferError::AuthMismatch);
    }
    Ok(())
}

/// Confirm the signed entry authorizes exactly `wallet.add_signer(0, signer)`
/// on the wallet itself and nothing else: the wallet is the authorizer, the
/// invoked contract is the wallet, the function is `add_signer` with the
/// expected `(rule_id, signer)`, and there are no sub-invocations. The `signer`
/// is rebuilt server-side from the target passkey, so a tampered entry that
/// tried to register a different key is refused here before it is sponsored.
fn verify_add_signer_authorization(
    entry: &SorobanAuthorizationEntry,
    wallet: &ScAddress,
    args: &[ScVal; 2],
) -> Result<(), TransferError> {
    let SorobanCredentials::Address(credentials) = &entry.credentials else {
        return Err(TransferError::AuthMismatch);
    };
    if &credentials.address != wallet {
        return Err(TransferError::AuthMismatch);
    }
    let invocation = &entry.root_invocation;
    if !invocation.sub_invocations.is_empty() {
        return Err(TransferError::AuthMismatch);
    }
    let SorobanAuthorizedFunction::ContractFn(call) = &invocation.function else {
        return Err(TransferError::AuthMismatch);
    };
    if &call.contract_address != wallet
        || call.function_name != add_signer_symbol()
        || call.args.as_slice() != args
    {
        return Err(TransferError::AuthMismatch);
    }
    Ok(())
}

fn remove_signer_symbol() -> ScSymbol {
    ScSymbol("remove_signer".try_into().expect("short symbol"))
}

pub(super) fn add_context_rule_symbol() -> ScSymbol {
    ScSymbol("add_context_rule".try_into().expect("short symbol"))
}

fn get_signer_id_symbol() -> ScSymbol {
    ScSymbol("get_signer_id".try_into().expect("short symbol"))
}

fn context_rules_count_symbol() -> ScSymbol {
    ScSymbol("get_context_rules_count".try_into().expect("short symbol"))
}

/// `remove_signer(context_rule_id, signer_id)` arguments. `signer_id` is the
/// account's global signer-registry id, which must be read from the chain — not
/// the rule-local position — so the correct key is removed.
fn remove_signer_args(context_rule_id: u32, signer_id: u32) -> Vec<ScVal> {
    vec![ScVal::U32(context_rule_id), ScVal::U32(signer_id)]
}

/// `add_context_rule(ContextRuleType::Default, name, None, [signer], {})`: a new
/// Default rule holding exactly one signer and no policy, so that key alone can
/// authorize. OpenZeppelin enums serialize as a vec led by the variant symbol;
/// `Option::None` is `Void`; an empty `Map<Address, Val>` is an empty map.
fn add_context_rule_args(name: &str, signer: ScVal) -> Result<Vec<ScVal>, TransferError> {
    let default_ctx = ScVal::Vec(Some(
        vec![ScVal::Symbol(ScSymbol(
            "Default".try_into().map_err(|_| TransferError::InvalidInput)?,
        ))]
        .try_into()
        .map_err(|_| TransferError::InvalidInput)?,
    ));
    let name = ScVal::String(ScString(
        name.try_into().map_err(|_| TransferError::InvalidInput)?,
    ));
    let valid_until = ScVal::Void;
    let signers = ScVal::Vec(Some(
        vec![signer]
            .try_into()
            .map_err(|_| TransferError::InvalidInput)?,
    ));
    let policies = ScVal::Map(Some(ScMap(VecM::default())));
    Ok(vec![default_ctx, name, valid_until, signers, policies])
}

/// Confirm a signed entry authorizes the wallet making exactly `call`, with no
/// sub-invocations. The call is rebuilt server-side, so a tampered entry that
/// calls something else is refused before it is sponsored.
fn verify_wallet_call(
    entry: &SorobanAuthorizationEntry,
    wallet: &ScAddress,
    call: &InvokeContractArgs,
) -> Result<(), TransferError> {
    let SorobanCredentials::Address(credentials) = &entry.credentials else {
        return Err(TransferError::AuthMismatch);
    };
    let invocation = &entry.root_invocation;
    if &credentials.address != wallet
        || !invocation.sub_invocations.is_empty()
        || !matches!(&invocation.function, SorobanAuthorizedFunction::ContractFn(signed) if signed == call)
    {
        return Err(TransferError::AuthMismatch);
    }
    Ok(())
}

/// Where the USDC contract keeps a smart wallet's balance.
pub(super) fn balance_key(wallet: ScAddress) -> Result<LedgerKey, TransferError> {
    Ok(LedgerKey::ContractData(LedgerKeyContractData {
        contract: usdc_contract()?,
        key: vector(vec![symbol("Balance"), ScVal::Address(wallet)]),
        durability: ContractDataDurability::Persistent,
    }))
}

pub(super) fn balance_in(entry: &LedgerEntryData) -> i128 {
    let LedgerEntryData::ContractData(data) = entry else {
        return 0;
    };
    match map_field(&data.val, "amount") {
        Some(ScVal::I128(parts)) => i128_from(parts),
        _ => 0,
    }
}

pub(super) fn i128_from(parts: &Int128Parts) -> i128 {
    (i128::from(parts.hi) << 64) | i128::from(parts.lo)
}

pub(super) fn rpc_error(error: RpcError) -> TransferError {
    tracing::warn!(%error, "offramp send Stellar RPC request failed");
    TransferError::NetworkUnavailable
}

/// The challenge a stored authorization was prepared with.
pub(crate) fn transfer_challenge(auth_entry_xdr: &str) -> Result<[u8; 32], TransferError> {
    rule_challenge(auth_entry_xdr, OWNER_RULE)
}

/// The same, for a signer who acts under `rule`.
pub(crate) fn rule_challenge(auth_entry_xdr: &str, rule: u32) -> Result<[u8; 32], TransferError> {
    let entry =
        SorobanAuthorizationEntry::from_xdr_base64(auth_entry_xdr, Limits::depth(XDR_DEPTH))
            .map_err(|_| TransferError::InvalidInput)?;
    passkey::challenge(&entry, rule)
}

/// The authorization for `wallet` making `call`, as base64 XDR, and the
/// challenge a signer under `rule` must approve.
fn unsigned_entry(
    wallet: ScAddress,
    call: InvokeContractArgs,
    rule: u32,
    latest_ledger: u32,
) -> Result<(String, [u8; 32]), TransferError> {
    let random = Uuid::new_v4().into_bytes();
    let nonce = i64::from_be_bytes(random[8..].try_into().expect("eight bytes"));
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: wallet,
            nonce,
            signature_expiration_ledger: latest_ledger + AUTH_TTL_LEDGERS,
            signature: ScVal::Void,
        }),
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(call),
            sub_invocations: Default::default(),
        },
    };
    let challenge = passkey::challenge(&entry, rule)?;
    let xdr = entry
        .to_xdr_base64(Limits::depth(XDR_DEPTH))
        .map_err(|_| TransferError::InvalidInput)?;
    Ok((xdr, challenge))
}

/// Why the wallet refused, when a family member's rule is the reason. The
/// numbers are OpenZeppelin's: `SpendingLimitExceeded`, `ContextRuleNotFound`.
fn refusal(error: Option<&str>, events: &[ContractEventBody]) -> TransferError {
    let mentions = |code: u32| {
        error.is_some_and(|text| text.contains(&format!("#{code})")))
            || events.iter().any(|event| {
                let ContractEventBody::V0(event) = event;
                event.topics.iter().any(|topic| {
                    matches!(topic, ScVal::Error(ScError::Contract(found)) if *found == code)
                })
            })
    };
    if mentions(3221) {
        TransferError::LimitReached
    } else if mentions(3000) {
        TransferError::AccessEnded
    } else {
        TransferError::Rejected
    }
}

fn memo_payment(
    source: &str,
    sequence: i64,
    expires: i64,
    destination: &str,
    amount: i64,
    memo: PaymentMemo,
) -> Result<Transaction, TransferError> {
    let key = |address: &str| {
        address
            .parse::<AccountId>()
            .map(|account| {
                let PublicKey::PublicKeyTypeEd25519(key) = account.0;
                key
            })
            .map_err(|_| TransferError::InvalidInput)
    };
    if amount <= 0 {
        return Err(TransferError::InvalidInput);
    }
    let to = key(destination)?;
    let (destination, memo) = match memo {
        PaymentMemo::Muxed(id) => (
            MuxedAccount::MuxedEd25519(MuxedAccountMed25519 { id, ed25519: to }),
            Memo::None,
        ),
        PaymentMemo::Id(id) => (MuxedAccount::Ed25519(to), Memo::Id(id)),
        PaymentMemo::Text(text) => (
            MuxedAccount::Ed25519(to),
            Memo::Text(
                text.as_str()
                    .try_into()
                    .map_err(|_| TransferError::InvalidInput)?,
            ),
        ),
    };
    Ok(Transaction {
        source_account: MuxedAccount::Ed25519(key(source)?),
        seq_num: SequenceNumber(sequence),
        fee: INCLUSION_FEE,
        cond: Preconditions::Time(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(expires as u64),
        }),
        memo,
        operations: vec![Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination,
                asset: Asset::CreditAlphanum4(AlphaNum4 {
                    asset_code: AssetCode4(*b"USDC"),
                    issuer: network().usdc_issuer.parse().map_err(|_| TransferError::InvalidInput)?,
                }),
                amount,
            }),
        }]
        .try_into()
        .expect("one operation"),
        ext: TransactionExt::V0,
    })
}

/// Follow one transaction on one server until it lands (true) or fails (false).
///
/// The client reports "try again later" as accepted, and a busy network can
/// drop a transaction it did accept, so keep offering the same one. It has one
/// hash and one sequence number: it can only land once.
async fn watch(
    rpc: stellar_rpc_client::Client,
    hash: Hash,
    transaction: TransactionEnvelope,
    mirror: bool,
) -> bool {
    let offer = || async {
        // A refusal here can just mean it already landed.
        let _ = tokio::time::timeout(RPC_TIMEOUT, rpc.send_transaction(&transaction)).await;
    };
    if mirror {
        offer().await;
    }
    let mut offered = tokio::time::Instant::now();
    loop {
        let seen = tokio::time::timeout(RPC_TIMEOUT, rpc.get_transaction(&hash)).await;
        if let Ok(Ok(result)) = seen {
            match result.status.as_str() {
                "SUCCESS" => return true,
                // A failure lets the user pay again, so only our own server's
                // word counts for that.
                "FAILED" if !mirror => return false,
                _ => {}
            }
        }
        if offered.elapsed() >= RESEND_INTERVAL {
            offered = tokio::time::Instant::now();
            offer().await;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

impl Mainnet {
    /// Wait to be the one paying from Hie's account. Hold it from sponsoring a
    /// transaction until its result.
    ///
    /// The network takes one transaction per account per ledger, in number
    /// order. Two built at once get the same number: one lands, and the other
    /// can only be waited out, which takes minutes.
    ///
    /// The wait is limited so that a payment never goes out after the
    /// reconcilers have given up on it. An error means nothing was sent.
    pub(crate) async fn turn(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, TransferError> {
        tokio::time::timeout(TURN_WITHIN, self.turn.lock())
            .await
            .map_err(|_| TransferError::NetworkUnavailable)
    }

    /// Build the unsigned authorization for `request`. Returns it as base64 XDR
    /// (to be stored with the order) and the challenge the passkey must sign.
    pub(crate) async fn prepare_transfer(
        &self,
        request: &TransferRequest<'_>,
    ) -> Result<(String, [u8; 32]), TransferError> {
        if self.fee_payer.is_none() {
            return Err(TransferError::SigningUnavailable);
        }
        self.prepare_transfer_at(request, self.latest_ledger().await?)
    }

    async fn latest_ledger(&self) -> Result<u32, TransferError> {
        let latest = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_latest_ledger())
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
            .map_err(rpc_error)?;
        Ok(latest.sequence)
    }

    /// `prepare_transfer` for a caller that already knows the latest ledger, so
    /// it needn't ask the network again.
    pub(crate) fn prepare_transfer_at(
        &self,
        request: &TransferRequest<'_>,
        latest_ledger: u32,
    ) -> Result<(String, [u8; 32]), TransferError> {
        let wallet = parse_address(request.wallet_contract)?;
        let destination = parse_address(request.destination)?;
        let call = InvokeContractArgs {
            contract_address: usdc_contract()?,
            function_name: transfer_symbol(),
            args: transfer_args(&wallet, &destination, request.amount)
                .to_vec()
                .try_into()
                .expect("three arguments"),
        };
        unsigned_entry(wallet, call, request.rule, latest_ledger)
    }

    /// The stored authorization with the signature of a passkey that acts under
    /// `rule` attached.
    pub(crate) fn authorize_transfer(
        &self,
        auth_entry_xdr: &str,
        passkey: &Passkey,
        assertion: &Assertion<'_>,
        rule: u32,
    ) -> Result<SorobanAuthorizationEntry, TransferError> {
        let mut entry =
            SorobanAuthorizationEntry::from_xdr_base64(auth_entry_xdr, Limits::depth(XDR_DEPTH))
                .map_err(|_| TransferError::InvalidInput)?;
        let (_, signer) = passkey_signer(passkey, &self.deployment.verifier_address)
            .map_err(|_| TransferError::InvalidInput)?;
        passkey::attach(&mut entry, signer, assertion, rule)?;
        Ok(entry)
    }

    /// Check a signed authorization against the order and simulate it, then
    /// return the sponsored transaction and its hash. Nothing is sent, so every
    /// error here means the funds did not move.
    pub(crate) async fn sponsor_transfer(
        &self,
        request: &TransferRequest<'_>,
        entry: SorobanAuthorizationEntry,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let fee_payer = self
            .fee_payer
            .as_ref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source = self
            .source_account
            .as_deref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source_id: AccountId = source.parse().map_err(|_| TransferError::SigningUnavailable)?;
        let PublicKey::PublicKeyTypeEd25519(source_key) = source_id.0;

        let usdc = usdc_contract()?;
        let wallet = parse_address(request.wallet_contract)?;
        if !matches!(wallet, ScAddress::Contract(_)) {
            // The smart wallet is a contract; a classic G-address can't authorize
            // a Soroban invocation.
            return Err(TransferError::InvalidInput);
        }
        let destination = parse_address(request.destination)?;
        let args = transfer_args(&wallet, &destination, request.amount);

        verify_authorization(&entry, &usdc, &wallet, &args)?;

        let function = HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: usdc,
            function_name: transfer_symbol(),
            args: args.to_vec().try_into().expect("three arguments"),
        });
        let auth = vec![entry]
            .try_into()
            .map_err(|_| TransferError::InvalidInput)?;
        let operation = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: function,
                auth,
            }),
        };

        tokio::time::timeout(RPC_TIMEOUT * 2, async {
            let expires_at = OffsetDateTime::now_utc().unix_timestamp() + TRANSFER_TTL_SECONDS;
            let mut tx = Transaction {
                source_account: MuxedAccount::Ed25519(source_key.clone()),
                seq_num: SequenceNumber(0),
                fee: INCLUSION_FEE,
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(expires_at as u64),
                }),
                memo: Memo::None,
                operations: vec![operation.clone()].try_into().expect("one operation"),
                ext: TransactionExt::V0,
            };

            // Enforce mode checks the provided (passkey-signed) auth on-chain, so
            // a bad signature, an expired entry, or an underfunded wallet surfaces
            // here instead of as a failed submission.
            let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: tx.clone(),
                signatures: Default::default(),
            });
            // Simulation ignores the sequence number, so both can run at once.
            let (account, sim) = tokio::try_join!(
                self.rpc.get_account(source),
                self.rpc
                    .simulate_transaction_envelope(&envelope, Some(AuthMode::Enforce)),
            )
            .map_err(rpc_error)?;
            tx.seq_num = SequenceNumber(
                account
                    .seq_num
                    .0
                    .checked_add(1)
                    .ok_or(TransferError::NetworkUnavailable)?,
            );
            if sim.error.is_some() || sim.restore_preamble.is_some() {
                let detail: Vec<_> = sim
                    .events
                    .iter()
                    .filter_map(|event| {
                        DiagnosticEvent::from_xdr_base64(event, Limits::depth(XDR_DEPTH)).ok()
                    })
                    .map(|event| event.event.body)
                    .collect();
                tracing::warn!(error = ?sim.error, "offramp transfer simulation rejected");
                tracing::debug!(?detail, "simulation events");
                if request.rule != OWNER_RULE {
                    return Err(refusal(sim.error.as_deref(), &detail));
                }
                return Err(TransferError::Rejected);
            }
            let soroban_data = SorobanTransactionData::from_xdr_base64(
                &sim.transaction_data,
                Limits::depth(XDR_DEPTH),
            )
            .map_err(|_| TransferError::Rejected)?;
            tx.ext = TransactionExt::V1(soroban_data);
            tx.fee = u32::try_from(sim.min_resource_fee)
                .ok()
                .and_then(|fee| fee.checked_add(INCLUSION_FEE))
                .ok_or(TransferError::Rejected)?;

            let (signed, hash) = fee_payer.sign(tx).map_err(|_| TransferError::Rejected)?;
            Ok((signed, hash.to_string()))
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
    }

    /// Broadcast a sponsored transfer and wait for its result.
    /// `Rejected` means the network refused it; any other error is unknown.
    pub(crate) async fn broadcast(
        &self,
        transaction: &TransactionEnvelope,
    ) -> Result<(), TransferError> {
        let hash = match tokio::time::timeout(RPC_TIMEOUT, self.rpc.send_transaction(transaction))
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
        {
            Ok(hash) => hash,
            // The client also uses this error for a dropped connection ("No
            // status yet"), where the transaction may well have gone through.
            Err(RpcError::TransactionSubmissionFailed(reason))
                if !reason.starts_with("No status yet") =>
            {
                tracing::warn!(%reason, "transfer refused at submission");
                return Err(TransferError::Rejected);
            }
            Err(error) => return Err(rpc_error(error)),
        };
        // Only now that our own server has taken it: if it had refused, the
        // caller would build another, and this one must not be out there.
        let mut watchers = tokio::task::JoinSet::new();
        for mirror in &self.mirrors {
            watchers.spawn(watch(mirror.clone(), hash.clone(), transaction.clone(), true));
        }
        watchers.spawn(watch(self.rpc.clone(), hash, transaction.clone(), false));
        let landed = tokio::time::timeout(SUBMISSION_TIMEOUT, async {
            while let Some(answer) = watchers.join_next().await {
                if let Ok(landed) = answer {
                    return Some(landed);
                }
            }
            None
        })
        .await;
        match landed {
            Ok(Some(true)) => Ok(()),
            Ok(Some(false)) => Err(TransferError::Rejected),
            Ok(None) | Err(_) => Err(TransferError::NotConfirmed),
        }
    }

    /// What became of a broadcast transfer: landed, failed, or not (yet) seen.
    pub(crate) async fn transfer_outcome(
        &self,
        hash: &str,
    ) -> Result<Option<bool>, TransferError> {
        let hash: Hash = hash.parse().map_err(|_| TransferError::InvalidInput)?;
        let result = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_transaction(&hash))
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
            .map_err(rpc_error)?;
        Ok(match result.status.as_str() {
            "SUCCESS" => Some(true),
            "FAILED" => Some(false),
            _ => None,
        })
    }

    /// Whether a stored transaction landed, can still land, or never will.
    pub(crate) async fn transaction_fate(&self, hash: &str, expires: i64) -> Fate {
        match self.transfer_outcome(hash).await {
            Ok(Some(true)) => return Fate::Landed,
            Ok(Some(false)) => return Fate::Dead,
            Ok(None) => {}
            Err(_) => return Fate::Unknown,
        }
        // Not seen. That only proves something once it is well past its expiry,
        // while servers still remember that far back, and if a second server
        // hasn't seen it either.
        let age = OffsetDateTime::now_utc().unix_timestamp() - expires;
        if age > FORGOTTEN_AFTER_SECONDS {
            tracing::error!(%hash, "too old to look up; needs checking by hand");
            return Fate::Unknown;
        }
        if age < EXPIRY_MARGIN_SECONDS {
            return Fate::Unknown;
        }
        let Ok(hash) = hash.parse::<Hash>() else {
            return Fate::Unknown;
        };
        let mut agreed = false;
        for mirror in &self.mirrors {
            let seen = tokio::time::timeout(RPC_TIMEOUT, mirror.get_transaction(&hash)).await;
            if let Ok(Ok(result)) = seen {
                match result.status.as_str() {
                    "SUCCESS" => return Fate::Landed,
                    "NOT_FOUND" => agreed = true,
                    _ => return Fate::Unknown,
                }
            }
        }
        if agreed { Fate::Dead } else { Fate::Unknown }
    }

    /// An ordinary Stellar payment of USDC from Hie's account, with a memo: what
    /// every exchange watches for. Returns the signed transaction, its hash and
    /// when it expires. Nothing is sent.
    pub(crate) async fn build_memo_payment(
        &self,
        destination: &str,
        amount: i64,
        memo: PaymentMemo,
    ) -> Result<(TransactionEnvelope, String, i64), TransferError> {
        let fee_payer = self
            .fee_payer
            .as_ref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source = self
            .source_account
            .as_deref()
            .ok_or(TransferError::SigningUnavailable)?;
        let account = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_account(source))
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
            .map_err(rpc_error)?;
        let sequence = account
            .seq_num
            .0
            .checked_add(1)
            .ok_or(TransferError::NetworkUnavailable)?;
        let expires = OffsetDateTime::now_utc().unix_timestamp() + TRANSFER_TTL_SECONDS;
        let tx = memo_payment(source, sequence, expires, destination, amount, memo)?;
        let (signed, hash) = fee_payer.sign(tx).map_err(|_| TransferError::Rejected)?;
        Ok((signed, hash.to_string(), expires))
    }

    /// Forward USDC from the treasury (our classic source account) to a user's
    /// smart-wallet contract — the onramp settlement leg, since Linq pays out to
    /// the treasury G-account, not the user's C-contract. The treasury is the
    /// transfer `from`, authorized by the transaction signature itself
    /// (SourceAccount credentials, no passkey entry). Returns the tx hash.
    pub(crate) async fn treasury_transfer(
        &self,
        destination: &str,
        amount: i128,
    ) -> Result<String, TransferError> {
        let (signed, hash, _) = self.build_treasury_transfer(destination, amount).await?;
        let submitted = tokio::time::timeout(
            SUBMISSION_TIMEOUT,
            self.rpc.send_transaction_polling(&signed),
        )
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
        .map_err(rpc_error)?;
        if submitted.status != "SUCCESS" {
            tracing::warn!(status = %submitted.status, "treasury transfer did not land");
            return Err(TransferError::NotConfirmed);
        }
        Ok(hash)
    }

    /// The signed treasury transfer, its hash and when it expires. Nothing is
    /// sent.
    pub(crate) async fn build_treasury_transfer(
        &self,
        destination: &str,
        amount: i128,
    ) -> Result<(TransactionEnvelope, String, i64), TransferError> {
        let fee_payer = self
            .fee_payer
            .as_ref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source = self
            .source_account
            .as_deref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source_id: AccountId = source.parse().map_err(|_| TransferError::SigningUnavailable)?;
        let PublicKey::PublicKeyTypeEd25519(source_key) = source_id.0.clone();

        if amount <= 0 {
            return Err(TransferError::InvalidInput);
        }
        let usdc = usdc_contract()?;
        let from = ScAddress::Account(source_id);
        let to = parse_address(destination)?;
        // The forward target is always a user's smart-wallet contract.
        if !matches!(to, ScAddress::Contract(_)) {
            return Err(TransferError::InvalidInput);
        }
        let args = transfer_args(&from, &to, amount);

        let function = HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: usdc.clone(),
            function_name: transfer_symbol(),
            args: args.to_vec().try_into().expect("three arguments"),
        });
        // The treasury (transaction source) authorizes its own transfer.
        let auth_entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: usdc,
                    function_name: transfer_symbol(),
                    args: args.to_vec().try_into().expect("three arguments"),
                }),
                sub_invocations: Default::default(),
            },
        };
        let auth = vec![auth_entry]
            .try_into()
            .map_err(|_| TransferError::InvalidInput)?;
        let operation = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: function,
                auth,
            }),
        };

        tokio::time::timeout(RPC_TIMEOUT * 2, async {
            let account = self.rpc.get_account(source).await.map_err(rpc_error)?;
            let sequence = account
                .seq_num
                .0
                .checked_add(1)
                .ok_or(TransferError::NetworkUnavailable)?;
            let expires_at = OffsetDateTime::now_utc().unix_timestamp() + TX_TTL_SECONDS;
            let mut tx = Transaction {
                source_account: MuxedAccount::Ed25519(source_key.clone()),
                seq_num: SequenceNumber(sequence),
                fee: INCLUSION_FEE,
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(expires_at as u64),
                }),
                memo: Memo::None,
                operations: vec![operation.clone()].try_into().expect("one operation"),
                ext: TransactionExt::V0,
            };

            // No passkey signature to enforce — record-mode simulation computes
            // the footprint and resource fee for the source-authorized call.
            let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: tx.clone(),
                signatures: Default::default(),
            });
            let sim = self
                .rpc
                .simulate_transaction_envelope(&envelope, None)
                .await
                .map_err(rpc_error)?;
            if sim.error.is_some() || sim.restore_preamble.is_some() {
                tracing::warn!(error = ?sim.error, "treasury transfer simulation rejected");
                return Err(TransferError::Rejected);
            }
            let soroban_data = SorobanTransactionData::from_xdr_base64(
                &sim.transaction_data,
                Limits::depth(XDR_DEPTH),
            )
            .map_err(|_| TransferError::Rejected)?;
            tx.ext = TransactionExt::V1(soroban_data);
            tx.fee = u32::try_from(sim.min_resource_fee)
                .ok()
                .and_then(|fee| fee.checked_add(INCLUSION_FEE))
                .ok_or(TransferError::Rejected)?;

            let (signed, hash) = fee_payer.sign(tx).map_err(|_| TransferError::Rejected)?;
            Ok((signed, hash.to_string(), expires_at))
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
    }

    /// Whether USDC sent to `address` would arrive somewhere it can be used.
    pub(crate) async fn check_recipient(
        &self,
        address: &str,
    ) -> Result<RecipientCheck, TransferError> {
        let target = parse_address(address)?;
        let keys = match &target {
            ScAddress::Account(account) => vec![
                LedgerKey::Account(LedgerKeyAccount { account_id: account.clone() }),
                LedgerKey::Trustline(LedgerKeyTrustLine {
                    account_id: account.clone(),
                    asset: TrustLineAsset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"USDC"),
                        issuer: network().usdc_issuer.parse().map_err(|_| TransferError::InvalidInput)?,
                    }),
                }),
                // SEP-29: how exchanges say a payment needs a memo.
                LedgerKey::Data(LedgerKeyData {
                    account_id: account.clone(),
                    data_name: String64(
                        "config.memo_required"
                            .try_into()
                            .map_err(|_| TransferError::InvalidInput)?,
                    ),
                }),
            ],
            ScAddress::Contract(_) => vec![LedgerKey::ContractData(LedgerKeyContractData {
                contract: target.clone(),
                key: ScVal::LedgerKeyContractInstance,
                durability: ContractDataDurability::Persistent,
            })],
            _ => return Err(TransferError::InvalidInput),
        };
        let ledger = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_full_ledger_entries(&keys))
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
            .map_err(|_| TransferError::NetworkUnavailable)?;

        let (mut exists, mut usdc, mut memo) = (false, false, false);
        for entry in &ledger.entries {
            match &entry.val {
                LedgerEntryData::Account(_) => exists = true,
                LedgerEntryData::Trustline(line) => {
                    usdc = line.flags & (TrustLineFlags::AuthorizedFlag as u32) != 0;
                }
                LedgerEntryData::Data(_) => memo = true,
                LedgerEntryData::ContractData(data) => {
                    return Ok(match &data.val {
                        ScVal::ContractInstance(instance)
                            if matches!(instance.executable, ContractExecutable::Wasm(_)) =>
                        {
                            RecipientCheck::Ready
                        }
                        _ => RecipientCheck::NotAWallet,
                    });
                }
                _ => {}
            }
        }
        Ok(match (exists, memo, usdc) {
            (false, ..) => RecipientCheck::NotActive,
            (_, _, false) => RecipientCheck::NoUsdc,
            (_, true, _) => RecipientCheck::NeedsMemo,
            _ => RecipientCheck::Ready,
        })
    }

    /// USDC balance of a smart wallet (C… address) in 7-decimal base units,
    /// read straight from the SAC's `Balance` ledger entry — no transaction,
    /// no simulation. A missing entry means the wallet has never held USDC:
    /// zero. (Classic G accounts keep USDC in trustlines, not contract data,
    /// so this reader is contract-holders only.)
    pub(crate) async fn usdc_balance_of(&self, holder: &str) -> Result<i128, TransferError> {
        let wallet = parse_address(holder)?;
        if !matches!(wallet, ScAddress::Contract(_)) {
            return Err(TransferError::InvalidInput);
        }
        let key = balance_key(wallet)?;
        let ledger = tokio::time::timeout(RPC_TIMEOUT, async {
            self.rpc
                .get_full_ledger_entries(std::slice::from_ref(&key))
                .await
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
        .map_err(|_| TransferError::NetworkUnavailable)?;

        Ok(ledger
            .entries
            .iter()
            .find(|entry| entry.key == key)
            .map_or(0, |entry| balance_in(&entry.val)))
    }

    /// Build the unsigned authorization for adding `new_passkey` as a signer on
    /// the wallet's Default rule. Returns the entry as base64 XDR and the
    /// challenge the EXISTING signer's passkey must sign. Mirrors
    /// `prepare_transfer`, but the invocation is the wallet calling
    /// `add_signer(0, <new signer>)` on itself.
    pub(crate) async fn prepare_add_signer(
        &self,
        wallet_contract: &str,
        new_passkey: &Passkey,
    ) -> Result<(String, [u8; 32]), TransferError> {
        if self.fee_payer.is_none() {
            return Err(TransferError::SigningUnavailable);
        }
        let wallet = parse_address(wallet_contract)?;
        if !matches!(wallet, ScAddress::Contract(_)) {
            return Err(TransferError::InvalidInput);
        }
        let (_, signer) = passkey_signer(new_passkey, &self.deployment.verifier_address)
            .map_err(|_| TransferError::InvalidInput)?;
        let latest = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_latest_ledger())
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
            .map_err(rpc_error)?;
        let random = Uuid::new_v4().into_bytes();
        let nonce = i64::from_be_bytes(random[8..].try_into().expect("eight bytes"));
        let entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: wallet.clone(),
                nonce,
                signature_expiration_ledger: latest.sequence + AUTH_TTL_LEDGERS,
                signature: ScVal::Void,
            }),
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: wallet,
                    function_name: add_signer_symbol(),
                    args: add_signer_args(signer)
                        .to_vec()
                        .try_into()
                        .expect("two arguments"),
                }),
                sub_invocations: Default::default(),
            },
        };
        let challenge = passkey::challenge(&entry, OWNER_RULE)?;
        let xdr = entry
            .to_xdr_base64(Limits::depth(XDR_DEPTH))
            .map_err(|_| TransferError::InvalidInput)?;
        Ok((xdr, challenge))
    }

    /// Verify the signed `add_signer` authorization against the exact target
    /// signer, simulate it under enforce mode (so a bad passkey signature or an
    /// unauthorized signer is rejected here, not at submission), sponsor the
    /// fee, and return the signed transaction and its hash. Nothing is sent, so
    /// every error here means the signer set did not change.
    pub(crate) async fn sponsor_add_signer(
        &self,
        wallet_contract: &str,
        new_passkey: &Passkey,
        entry: SorobanAuthorizationEntry,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let fee_payer = self
            .fee_payer
            .as_ref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source = self
            .source_account
            .as_deref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source_id: AccountId = source.parse().map_err(|_| TransferError::SigningUnavailable)?;
        let PublicKey::PublicKeyTypeEd25519(source_key) = source_id.0;

        let wallet = parse_address(wallet_contract)?;
        if !matches!(wallet, ScAddress::Contract(_)) {
            return Err(TransferError::InvalidInput);
        }
        let (_, signer) = passkey_signer(new_passkey, &self.deployment.verifier_address)
            .map_err(|_| TransferError::InvalidInput)?;
        let args = add_signer_args(signer);

        verify_add_signer_authorization(&entry, &wallet, &args)?;

        let function = HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: wallet,
            function_name: add_signer_symbol(),
            args: args.to_vec().try_into().expect("two arguments"),
        });
        let auth = vec![entry]
            .try_into()
            .map_err(|_| TransferError::InvalidInput)?;
        let operation = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: function,
                auth,
            }),
        };

        tokio::time::timeout(RPC_TIMEOUT * 2, async {
            let account = self.rpc.get_account(source).await.map_err(rpc_error)?;
            let sequence = account
                .seq_num
                .0
                .checked_add(1)
                .ok_or(TransferError::NetworkUnavailable)?;
            let expires_at = OffsetDateTime::now_utc().unix_timestamp() + TX_TTL_SECONDS;
            let mut tx = Transaction {
                source_account: MuxedAccount::Ed25519(source_key.clone()),
                seq_num: SequenceNumber(sequence),
                fee: INCLUSION_FEE,
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(expires_at as u64),
                }),
                memo: Memo::None,
                operations: vec![operation.clone()].try_into().expect("one operation"),
                ext: TransactionExt::V0,
            };

            // Enforce mode runs the account's __check_auth with the provided
            // passkey signature, so an invalid signature or a signer that no
            // rule authorizes surfaces here instead of as a failed submission.
            let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: tx.clone(),
                signatures: Default::default(),
            });
            let sim = self
                .rpc
                .simulate_transaction_envelope(&envelope, Some(AuthMode::Enforce))
                .await
                .map_err(rpc_error)?;
            if sim.error.is_some() || sim.restore_preamble.is_some() {
                let detail: Vec<_> = sim
                    .events
                    .iter()
                    .filter_map(|event| {
                        DiagnosticEvent::from_xdr_base64(event, Limits::depth(XDR_DEPTH)).ok()
                    })
                    .map(|event| event.event.body)
                    .collect();
                tracing::warn!(error = ?sim.error, "add_signer simulation rejected");
                tracing::debug!(?detail, "simulation events");
                return Err(TransferError::Rejected);
            }
            let soroban_data = SorobanTransactionData::from_xdr_base64(
                &sim.transaction_data,
                Limits::depth(XDR_DEPTH),
            )
            .map_err(|_| TransferError::Rejected)?;
            tx.ext = TransactionExt::V1(soroban_data);
            tx.fee = u32::try_from(sim.min_resource_fee)
                .ok()
                .and_then(|fee| fee.checked_add(INCLUSION_FEE))
                .ok_or(TransferError::Rejected)?;

            let (signed, hash) = fee_payer.sign(tx).map_err(|_| TransferError::Rejected)?;
            Ok((signed, hash.to_string()))
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
    }

    /// Build the unsigned authorization for the wallet calling
    /// `function_name(args)` on itself (a self-management call such as
    /// `remove_signer` or `add_context_rule`). Returns the entry as base64 XDR
    /// and the challenge the wallet's signer(s) must approve. Mirrors
    /// `prepare_add_signer` but for an arbitrary self-call.
    pub(crate) async fn prepare_self_call(
        &self,
        wallet_contract: &str,
        function_name: ScSymbol,
        args: Vec<ScVal>,
    ) -> Result<(String, [u8; 32]), TransferError> {
        let contract_address = parse_address(wallet_contract)?;
        let args = args.try_into().map_err(|_| TransferError::InvalidInput)?;
        self.prepare_wallet_call(
            wallet_contract,
            InvokeContractArgs { contract_address, function_name, args },
        )
        .await
    }

    /// The authorization for the wallet making `call`, for its owner to approve.
    pub(crate) async fn prepare_wallet_call(
        &self,
        wallet_contract: &str,
        call: InvokeContractArgs,
    ) -> Result<(String, [u8; 32]), TransferError> {
        if self.fee_payer.is_none() {
            return Err(TransferError::SigningUnavailable);
        }
        let wallet = parse_address(wallet_contract)?;
        if !matches!(wallet, ScAddress::Contract(_)) {
            return Err(TransferError::InvalidInput);
        }
        unsigned_entry(wallet, call, OWNER_RULE, self.latest_ledger().await?)
    }

    /// Attach one or more passkey assertions — all signing this entry's single
    /// challenge — to a stored authorization. A policy-less rule with two
    /// signers is n-of-n, so every signer must appear. Each signer is rebuilt
    /// server-side from its passkey, never taken from the client.
    pub(crate) fn authorize_multi(
        &self,
        auth_entry_xdr: &str,
        signers: &[(&Passkey, Assertion<'_>)],
    ) -> Result<SorobanAuthorizationEntry, TransferError> {
        let mut entry =
            SorobanAuthorizationEntry::from_xdr_base64(auth_entry_xdr, Limits::depth(XDR_DEPTH))
                .map_err(|_| TransferError::InvalidInput)?;
        let mut built: Vec<(ScVal, &Assertion<'_>)> = Vec::with_capacity(signers.len());
        for (passkey, assertion) in signers {
            let (_, signer) = passkey_signer(passkey, &self.deployment.verifier_address)
                .map_err(|_| TransferError::InvalidInput)?;
            built.push((signer, assertion));
        }
        passkey::attach_signers(&mut entry, &built, OWNER_RULE)?;
        Ok(entry)
    }

    /// Verify the signed self-call authorization, simulate under enforce mode
    /// (so a bad or missing passkey signature is rejected here, not at
    /// submission), sponsor the fee, and return the signed transaction and its
    /// hash. Nothing is sent, so every error here means the chain did not change.
    pub(crate) async fn sponsor_self_call(
        &self,
        wallet: ScAddress,
        function_name: ScSymbol,
        args: Vec<ScVal>,
        entry: SorobanAuthorizationEntry,
        label: &'static str,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let call = InvokeContractArgs {
            contract_address: wallet.clone(),
            function_name,
            args: args.try_into().map_err(|_| TransferError::InvalidInput)?,
        };
        self.sponsor_wallet_call(wallet, call, entry, label).await
    }

    /// The same, for the wallet making any `call`.
    pub(crate) async fn sponsor_wallet_call(
        &self,
        wallet: ScAddress,
        call: InvokeContractArgs,
        entry: SorobanAuthorizationEntry,
        label: &'static str,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let fee_payer = self
            .fee_payer
            .as_ref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source = self
            .source_account
            .as_deref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source_id: AccountId = source.parse().map_err(|_| TransferError::SigningUnavailable)?;
        let PublicKey::PublicKeyTypeEd25519(source_key) = source_id.0;

        if !matches!(wallet, ScAddress::Contract(_)) {
            return Err(TransferError::InvalidInput);
        }
        verify_wallet_call(&entry, &wallet, &call)?;

        let function = HostFunction::InvokeContract(call);
        let auth = vec![entry]
            .try_into()
            .map_err(|_| TransferError::InvalidInput)?;
        let operation = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: function,
                auth,
            }),
        };

        tokio::time::timeout(RPC_TIMEOUT * 2, async {
            let expires_at = OffsetDateTime::now_utc().unix_timestamp() + TRANSFER_TTL_SECONDS;
            let mut tx = Transaction {
                source_account: MuxedAccount::Ed25519(source_key.clone()),
                seq_num: SequenceNumber(0),
                fee: INCLUSION_FEE,
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(expires_at as u64),
                }),
                memo: Memo::None,
                operations: vec![operation.clone()].try_into().expect("one operation"),
                ext: TransactionExt::V0,
            };

            let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: tx.clone(),
                signatures: Default::default(),
            });
            // Simulation ignores the sequence number, so both can run at once.
            let (account, sim) = tokio::try_join!(
                self.rpc.get_account(source),
                self.rpc
                    .simulate_transaction_envelope(&envelope, Some(AuthMode::Enforce)),
            )
            .map_err(rpc_error)?;
            tx.seq_num = SequenceNumber(
                account
                    .seq_num
                    .0
                    .checked_add(1)
                    .ok_or(TransferError::NetworkUnavailable)?,
            );
            if sim.error.is_some() || sim.restore_preamble.is_some() {
                let detail: Vec<_> = sim
                    .events
                    .iter()
                    .filter_map(|event| {
                        DiagnosticEvent::from_xdr_base64(event, Limits::depth(XDR_DEPTH)).ok()
                    })
                    .map(|event| event.event.body)
                    .collect();
                tracing::warn!(error = ?sim.error, label, "wallet self-call simulation rejected");
                tracing::debug!(?detail, "simulation events");
                return Err(TransferError::Rejected);
            }
            let soroban_data = SorobanTransactionData::from_xdr_base64(
                &sim.transaction_data,
                Limits::depth(XDR_DEPTH),
            )
            .map_err(|_| TransferError::Rejected)?;
            tx.ext = TransactionExt::V1(soroban_data);
            tx.fee = u32::try_from(sim.min_resource_fee)
                .ok()
                .and_then(|fee| fee.checked_add(INCLUSION_FEE))
                .ok_or(TransferError::Rejected)?;

            let (signed, hash) = fee_payer.sign(tx).map_err(|_| TransferError::Rejected)?;
            Ok((signed, hash.to_string()))
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
    }

    /// Read a read-only getter on the account contract and return its decoded
    /// value. Recording-mode simulation, no auth — valid only for functions
    /// that do not `require_auth`.
    async fn simulate_getter(
        &self,
        wallet: ScAddress,
        function_name: ScSymbol,
        args: Vec<ScVal>,
    ) -> Result<ScVal, TransferError> {
        let source = self
            .source_account
            .as_deref()
            .ok_or(TransferError::SigningUnavailable)?;
        let source_id: AccountId = source.parse().map_err(|_| TransferError::SigningUnavailable)?;
        let PublicKey::PublicKeyTypeEd25519(source_key) = source_id.0;
        if !matches!(wallet, ScAddress::Contract(_)) {
            return Err(TransferError::InvalidInput);
        }
        let function = HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: wallet,
            function_name,
            args: args.try_into().map_err(|_| TransferError::InvalidInput)?,
        });
        let operation = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: function,
                auth: Default::default(),
            }),
        };
        tokio::time::timeout(RPC_TIMEOUT * 2, async {
            let account = self.rpc.get_account(source).await.map_err(rpc_error)?;
            let sequence = account
                .seq_num
                .0
                .checked_add(1)
                .ok_or(TransferError::NetworkUnavailable)?;
            let expires_at = OffsetDateTime::now_utc().unix_timestamp() + TX_TTL_SECONDS;
            let tx = Transaction {
                source_account: MuxedAccount::Ed25519(source_key.clone()),
                seq_num: SequenceNumber(sequence),
                fee: INCLUSION_FEE,
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(expires_at as u64),
                }),
                memo: Memo::None,
                operations: vec![operation.clone()].try_into().expect("one operation"),
                ext: TransactionExt::V0,
            };
            let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx,
                signatures: Default::default(),
            });
            let sim = self
                .rpc
                .simulate_transaction_envelope(&envelope, None)
                .await
                .map_err(rpc_error)?;
            if sim.error.is_some() {
                tracing::warn!(error = ?sim.error, "account getter simulation failed");
                return Err(TransferError::Rejected);
            }
            let results = sim.results().map_err(rpc_error)?;
            let [result] = results.as_slice() else {
                return Err(TransferError::Rejected);
            };
            Ok(result.xdr.clone())
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
    }

    /// The on-chain global signer-registry id of `passkey`, via the account's
    /// `get_signer_id` getter. Enforce-simulation cannot catch removing the
    /// wrong-but-valid signer, so the id to remove must come from the chain.
    pub(crate) async fn signer_id_of(
        &self,
        wallet_contract: &str,
        passkey: &Passkey,
    ) -> Result<u32, TransferError> {
        let wallet = parse_address(wallet_contract)?;
        let (_, signer) = passkey_signer(passkey, &self.deployment.verifier_address)
            .map_err(|_| TransferError::InvalidInput)?;
        match self
            .simulate_getter(wallet, get_signer_id_symbol(), vec![signer])
            .await?
        {
            ScVal::U32(id) => Ok(id),
            _ => Err(TransferError::Rejected),
        }
    }

    /// How many context rules the account currently holds, via
    /// `get_context_rules_count`.
    pub(crate) async fn context_rules_count(
        &self,
        wallet_contract: &str,
    ) -> Result<u32, TransferError> {
        let wallet = parse_address(wallet_contract)?;
        match self
            .simulate_getter(wallet, context_rules_count_symbol(), vec![])
            .await?
        {
            ScVal::U32(count) => Ok(count),
            _ => Err(TransferError::Rejected),
        }
    }

    // --- One-time signer-rule reconfiguration -----------------------------
    // A key was added into the Default rule (id 0), which — having no policy —
    // became 2-of-2, so every payment needed both keys. To give each key its
    // own single-signer rule: step 1 removes one key from rule 0 (needs both
    // keys), step 2 re-adds that key in its own new rule (needs only the key
    // left on rule 0). Leaving the phone on rule 0 means the ordinary payment
    // flow, which signs against rule 0, keeps working for it unchanged.

    /// Build the authorization for `remove_signer(0, <key's id>)` and the
    /// challenge both current signers must approve. The key's global signer id
    /// is read from the chain so exactly that key is removed.
    pub(crate) async fn prepare_remove_signer_key(
        &self,
        wallet_contract: &str,
        key: &Passkey,
    ) -> Result<(String, [u8; 32]), TransferError> {
        let signer_id = self.signer_id_of(wallet_contract, key).await?;
        self.prepare_self_call(
            wallet_contract,
            remove_signer_symbol(),
            remove_signer_args(OWNER_RULE, signer_id),
        )
        .await
    }

    /// Verify + enforce-simulate + sponsor `remove_signer(0, <key's id>)`. The
    /// id is re-read from the chain and must match the signed entry, so the
    /// call can only remove that key, never the surviving one.
    pub(crate) async fn sponsor_remove_signer_key(
        &self,
        wallet_contract: &str,
        key: &Passkey,
        entry: SorobanAuthorizationEntry,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let signer_id = self.signer_id_of(wallet_contract, key).await?;
        let wallet = parse_address(wallet_contract)?;
        self.sponsor_self_call(
            wallet,
            remove_signer_symbol(),
            remove_signer_args(OWNER_RULE, signer_id),
            entry,
            "remove_signer",
        )
        .await
    }

    /// Build the authorization for `add_context_rule(Default, name, None,
    /// [key], {})` — that key's own single-signer rule — and the challenge the
    /// surviving signer must approve.
    pub(crate) async fn prepare_add_key_rule(
        &self,
        wallet_contract: &str,
        key: &Passkey,
        name: &str,
    ) -> Result<(String, [u8; 32]), TransferError> {
        let (_, signer) = passkey_signer(key, &self.deployment.verifier_address)
            .map_err(|_| TransferError::InvalidInput)?;
        let args = add_context_rule_args(name, signer)?;
        self.prepare_self_call(wallet_contract, add_context_rule_symbol(), args)
            .await
    }

    /// Verify + enforce-simulate + sponsor a key's new single-signer rule.
    pub(crate) async fn sponsor_add_key_rule(
        &self,
        wallet_contract: &str,
        key: &Passkey,
        name: &str,
        entry: SorobanAuthorizationEntry,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let (_, signer) = passkey_signer(key, &self.deployment.verifier_address)
            .map_err(|_| TransferError::InvalidInput)?;
        let args = add_context_rule_args(name, signer)?;
        let wallet = parse_address(wallet_contract)?;
        self.sponsor_self_call(wallet, add_context_rule_symbol(), args, entry, "add_context_rule")
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{
        SorobanAddressCredentials, SorobanAuthorizedInvocation, VecM,
    };

    #[tokio::test]
    #[ignore = "reads live mainnet accounts"]
    async fn only_addresses_that_can_use_usdc_are_ready() {
        let mainnet = Mainnet::new(super::super::DEFAULT_MAINNET_RPC_URL).unwrap();
        let unused = AccountId(PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256([7; 32]))).to_string();
        let usdc = ContractId(match usdc_contract().unwrap() {
            ScAddress::Contract(id) => id.0,
            _ => unreachable!(),
        })
        .to_string();
        let mut cases = vec![
            (unused, RecipientCheck::NotActive),
            // Sending USDC back to its issuer would destroy it.
            (network().usdc_issuer.to_owned(), RecipientCheck::NoUsdc),
            (usdc, RecipientCheck::NotAWallet),
            (super::super::FORWARDER.to_owned(), RecipientCheck::Ready),
        ];
        if let Ok(ours) = std::env::var("HIE_STELLAR_SOURCE_ACCOUNT") {
            cases.push((ours, RecipientCheck::Ready));
        }
        for (address, expected) in cases {
            assert_eq!(mainnet.check_recipient(&address).await.unwrap(), expected, "{address}");
        }
    }

    #[tokio::test]
    #[ignore = "asks live mainnet servers about a payment that landed"]
    async fn every_server_recognises_a_landed_payment() {
        let mainnet = Mainnet::new(super::super::DEFAULT_MAINNET_RPC_URL).unwrap();
        let hash: Hash = "ada72cb2ec57b68efc0a86b2edfaeb0d8187eab1b82d6ffe44c381687cff6c99"
            .parse()
            .unwrap();
        // Unsigned and empty, so no server can accept it.
        let empty = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Default::default()),
                seq_num: SequenceNumber(0),
                fee: 0,
                cond: Preconditions::None,
                memo: Memo::None,
                operations: Default::default(),
                ext: TransactionExt::V0,
            },
            signatures: Default::default(),
        });
        for rpc in mainnet.mirrors.iter().chain([&mainnet.rpc]) {
            let seen = watch(rpc.clone(), hash.clone(), empty.clone(), true);
            assert!(tokio::time::timeout(RPC_TIMEOUT * 2, seen).await.unwrap());
        }
    }

    #[tokio::test]
    #[ignore = "reads a live mainnet USDC balance over RPC"]
    async fn usdc_balance_reads_a_known_funded_wallet() {
        let mainnet = Mainnet::new(super::super::DEFAULT_MAINNET_RPC_URL).unwrap();
        // The onramp forward delivered ~0.5966 USDC to this smart wallet.
        let bal = mainnet
            .usdc_balance_of("CB3EIWJ6F25MBLHGO6A64IZIOPVYEKJ4QAD6EQEUHWUTVNCT3PSYB3TV")
            .await
            .unwrap();
        println!("live USDC balance (base units) = {bal}");
        assert!(bal > 0, "reader returned 0 for a funded wallet — SAC key/shape is wrong");
    }

    #[test]
    fn usdc_base_units_handles_decimals_and_rejects_bad_input() {
        assert_eq!(usdc_base_units("1"), Some(10_000_000));
        assert_eq!(usdc_base_units("12.5"), Some(125_000_000));
        assert_eq!(usdc_base_units("0.0000001"), Some(1));
        assert_eq!(usdc_base_units("1000"), Some(10_000_000_000));
        assert_eq!(usdc_base_units("  3.25  "), Some(32_500_000));
        assert_eq!(usdc_base_units("0.00000001"), None); // 8 dp
        assert_eq!(usdc_base_units("-1"), None);
        assert_eq!(usdc_base_units("abc"), None);
        assert_eq!(usdc_base_units("0"), None); // must be > 0
        assert_eq!(usdc_base_units(""), None);
    }

    #[test]
    fn a_memo_payment_says_exactly_what_the_user_asked_for() {
        let to = AccountId(PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256([7; 32])));
        let address = to.to_string();
        let build = |memo| memo_payment(network().usdc_issuer, 5, 1000, &address, 25_000_000, memo).unwrap();
        let payment = |tx: &Transaction| match &tx.operations[0].body {
            OperationBody::Payment(op) => op.clone(),
            _ => panic!("not a payment"),
        };

        let text = build(PaymentMemo::parse("abc-123", "text").unwrap());
        assert_eq!(text.memo, Memo::Text("abc-123".try_into().unwrap()));
        assert_eq!((text.operations.len(), payment(&text).amount), (1, 25_000_000));
        assert_eq!(payment(&text).destination.to_string(), address);
        let id = build(PaymentMemo::parse("18446744073709551615", "id").unwrap());
        assert_eq!(id.memo, Memo::Id(u64::MAX));

        let muxed = build(PaymentMemo::Muxed(42));
        assert_eq!(muxed.memo, Memo::None);
        let m_address = payment(&muxed).destination.to_string();
        assert!(m_address.starts_with('M'));
        assert_eq!(split_muxed(&m_address), Some((address.clone(), 42)));
        assert_eq!(split_muxed(&address), None);

        assert_eq!(PaymentMemo::parse(&"x".repeat(29), "text"), None);
        assert_eq!(PaymentMemo::parse("18446744073709551616", "id"), None);
        assert_eq!(PaymentMemo::parse("12a", "id"), None);
    }

    #[test]
    fn usdc_contract_matches_the_known_mainnet_sac() {
        // The published USDC Stellar Asset Contract on mainnet.
        assert_eq!(
            usdc_contract().unwrap().to_string(),
            "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75"
        );
    }

    fn entry(
        usdc: &ScAddress,
        authorizer: &ScAddress,
        args: [ScVal; 3],
        function_name: ScSymbol,
        sub: VecM<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizationEntry {
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: authorizer.clone(),
                nonce: 1,
                signature_expiration_ledger: 1000,
                signature: ScVal::Void,
            }),
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: usdc.clone(),
                    function_name,
                    args: args.to_vec().try_into().unwrap(),
                }),
                sub_invocations: sub,
            },
        }
    }

    #[test]
    fn verify_authorization_accepts_the_exact_transfer_and_rejects_tampering() {
        let usdc = usdc_contract().unwrap();
        let wallet = ScAddress::Contract(ContractId(Hash([1; 32])));
        let dest = ScAddress::Contract(ContractId(Hash([2; 32])));
        let other = ScAddress::Contract(ContractId(Hash([9; 32])));
        let args = transfer_args(&wallet, &dest, 5_000_000);
        let empty: VecM<SorobanAuthorizedInvocation> = Vec::new().try_into().unwrap();

        // The honest entry passes.
        let ok = entry(&usdc, &wallet, args.clone(), transfer_symbol(), empty.clone());
        assert!(verify_authorization(&ok, &usdc, &wallet, &args).is_ok());

        // Authorized by someone other than the wallet.
        let wrong_signer = entry(&usdc, &other, args.clone(), transfer_symbol(), empty.clone());
        assert!(verify_authorization(&wrong_signer, &usdc, &wallet, &args).is_err());

        // Redirected to a different recipient than the order's destination.
        let redirected = transfer_args(&wallet, &other, 5_000_000);
        let diverted = entry(&usdc, &wallet, redirected, transfer_symbol(), empty.clone());
        assert!(verify_authorization(&diverted, &usdc, &wallet, &args).is_err());

        // Different amount than the order.
        let more = transfer_args(&wallet, &dest, 9_000_000);
        let inflated = entry(&usdc, &wallet, more, transfer_symbol(), empty.clone());
        assert!(verify_authorization(&inflated, &usdc, &wallet, &args).is_err());

        // A different contract function.
        let not_transfer = entry(
            &usdc,
            &wallet,
            args.clone(),
            ScSymbol("approve".try_into().unwrap()),
            empty.clone(),
        );
        assert!(verify_authorization(&not_transfer, &usdc, &wallet, &args).is_err());

        // A nested sub-invocation (e.g. a hidden second call) is refused.
        let nested: VecM<SorobanAuthorizedInvocation> = vec![SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: usdc.clone(),
                function_name: transfer_symbol(),
                args: transfer_args(&wallet, &other, 1).to_vec().try_into().unwrap(),
            }),
            sub_invocations: empty.clone(),
        }]
        .try_into()
        .unwrap();
        let with_sub = entry(&usdc, &wallet, args.clone(), transfer_symbol(), nested);
        assert!(verify_authorization(&with_sub, &usdc, &wallet, &args).is_err());
    }
}
