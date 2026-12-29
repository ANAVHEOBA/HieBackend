//! Offramp deposit send: the user's passkey-controlled smart wallet transfers
//! USDC to Linq's deposit address, sponsored by the server fee payer.
//!
//! The private key never leaves the user's authenticator. The frontend's
//! wallet SDK passkey-signs the Soroban authorization entry (it alone knows the
//! OpenZeppelin webauthn verifier's signature format); the backend's job is to
//! make sure that signed entry authorizes *exactly* the transfer the order
//! calls for — same token, same wallet, same destination, same amount, nothing
//! nested — and then pay the fee and broadcast it. A mismatched or tampered
//! entry is refused before anything is signed or sent, so this endpoint can
//! never be steered into moving funds anywhere but the order's deposit address.

use std::time::Duration;

use sha2::{Digest, Sha256};
use stellar_rpc_client::{AuthMode, Error as RpcError};
use stellar_xdr::{
    AccountId, AlphaNum4, Asset, AssetCode4, ContractDataDurability, ContractId,
    ContractIdPreimage, Hash, HashIdPreimage, HashIdPreimageContractId, HostFunction, Int128Parts,
    InvokeContractArgs, InvokeHostFunctionOp, LedgerEntryData, LedgerKey, LedgerKeyContractData,
    Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions, PublicKey, ReadXdr,
    ScAddress, ScSymbol, ScVal, SequenceNumber, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, SorobanTransactionData, TimeBounds, TimePoint,
    Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, WriteXdr,
};
use time::OffsetDateTime;

use super::{MAINNET_PASSPHRASE, Mainnet, RPC_TIMEOUT};

const BASE_FEE: u32 = 100;
const XDR_DEPTH: u32 = 64;
const TX_TTL_SECONDS: i64 = 300;
const SUBMISSION_TIMEOUT: Duration = Duration::from_secs(60);

/// Stellar is 7-decimal (10^7 base units per whole unit), including the USDC
/// Stellar Asset Contract.
pub(crate) const USDC_DECIMALS: u32 = 7;
/// Circle's USDC issuer on Stellar mainnet.
const USDC_ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// The network the frontend must sign against. Exposed for the prepare step.
pub(crate) fn network_passphrase() -> &'static str {
    MAINNET_PASSPHRASE
}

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
            Self::SigningUnavailable | Self::InvalidInput | Self::AuthMismatch | Self::Rejected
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
    /// The frontend-signed `SorobanAuthorizationEntry`, base64 XDR.
    pub signed_auth_entry_xdr: &'a str,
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
pub(crate) fn usdc_contract() -> Result<ScAddress, TransferError> {
    let issuer: AccountId = USDC_ISSUER.parse().map_err(|_| TransferError::InvalidInput)?;
    let asset = Asset::CreditAlphanum4(AlphaNum4 {
        asset_code: AssetCode4(*b"USDC"),
        issuer,
    });
    let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(Sha256::digest(MAINNET_PASSPHRASE.as_bytes()).into()),
        contract_id_preimage: ContractIdPreimage::Asset(asset),
    });
    let xdr = preimage
        .to_xdr(Limits::depth(XDR_DEPTH))
        .map_err(|_| TransferError::InvalidInput)?;
    Ok(ScAddress::Contract(ContractId(Hash(Sha256::digest(xdr).into()))))
}

fn parse_address(value: &str) -> Result<ScAddress, TransferError> {
    if let Ok(id) = value.parse::<ContractId>() {
        return Ok(ScAddress::Contract(id));
    }
    if let Ok(account) = value.parse::<AccountId>() {
        return Ok(ScAddress::Account(account));
    }
    Err(TransferError::InvalidInput)
}

fn i128_scval(amount: i128) -> ScVal {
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

fn rpc_error(error: RpcError) -> TransferError {
    tracing::warn!(%error, "offramp send Stellar RPC request failed");
    TransferError::NetworkUnavailable
}

impl Mainnet {
    /// Validate the frontend-signed transfer authorization, then sponsor and
    /// submit it with the server fee payer. Returns the transaction hash.
    pub(crate) async fn sponsor_and_submit_transfer(
        &self,
        request: TransferRequest<'_>,
    ) -> Result<String, TransferError> {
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

        let entry = SorobanAuthorizationEntry::from_xdr_base64(
            request.signed_auth_entry_xdr,
            Limits::depth(XDR_DEPTH),
        )
        .map_err(|_| TransferError::InvalidInput)?;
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

        tokio::time::timeout(RPC_TIMEOUT + SUBMISSION_TIMEOUT, async {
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
                fee: BASE_FEE,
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
            let sim = self
                .rpc
                .simulate_transaction_envelope(&envelope, Some(AuthMode::Enforce))
                .await
                .map_err(rpc_error)?;
            if sim.error.is_some() || sim.restore_preamble.is_some() {
                tracing::warn!(error = ?sim.error, "offramp transfer simulation rejected");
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
                .and_then(|fee| fee.checked_add(BASE_FEE))
                .ok_or(TransferError::Rejected)?;

            let (signed, hash) = fee_payer.sign(tx).map_err(|_| TransferError::Rejected)?;
            let submitted = self
                .rpc
                .send_transaction_polling(&signed)
                .await
                .map_err(rpc_error)?;
            if submitted.status != "SUCCESS" {
                tracing::warn!(status = %submitted.status, "offramp transfer did not land");
                return Err(TransferError::NotConfirmed);
            }
            Ok(hash.to_string())
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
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

        tokio::time::timeout(RPC_TIMEOUT + SUBMISSION_TIMEOUT, async {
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
                fee: BASE_FEE,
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
                .and_then(|fee| fee.checked_add(BASE_FEE))
                .ok_or(TransferError::Rejected)?;

            let (signed, hash) = fee_payer.sign(tx).map_err(|_| TransferError::Rejected)?;
            let submitted = self
                .rpc
                .send_transaction_polling(&signed)
                .await
                .map_err(rpc_error)?;
            if submitted.status != "SUCCESS" {
                tracing::warn!(status = %submitted.status, "treasury transfer did not land");
                return Err(TransferError::NotConfirmed);
            }
            Ok(hash.to_string())
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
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
        let key = LedgerKey::ContractData(LedgerKeyContractData {
            contract: usdc_contract()?,
            key: ScVal::Vec(Some(
                vec![
                    ScVal::Symbol(ScSymbol(
                        "Balance".try_into().map_err(|_| TransferError::InvalidInput)?,
                    )),
                    ScVal::Address(wallet),
                ]
                .try_into()
                .map_err(|_| TransferError::InvalidInput)?,
            )),
            durability: ContractDataDurability::Persistent,
        });
        let ledger = tokio::time::timeout(RPC_TIMEOUT, async {
            self.rpc
                .get_full_ledger_entries(std::slice::from_ref(&key))
                .await
        })
        .await
        .map_err(|_| TransferError::NetworkUnavailable)?
        .map_err(|_| TransferError::NetworkUnavailable)?;

        let Some(entry) = ledger.entries.iter().find(|entry| entry.key == key) else {
            return Ok(0);
        };
        let LedgerEntryData::ContractData(data) = &entry.val else {
            return Ok(0);
        };
        let ScVal::Map(Some(map)) = &data.val else {
            return Ok(0);
        };
        for pair in map.iter() {
            let ScVal::Symbol(symbol) = &pair.key else { continue };
            if symbol.to_utf8_string_lossy() != "amount" {
                continue;
            }
            if let ScVal::I128(parts) = &pair.val {
                return Ok((i128::from(parts.hi) << 64) | i128::from(parts.lo));
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{
        SorobanAddressCredentials, SorobanAuthorizedInvocation, VecM,
    };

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
