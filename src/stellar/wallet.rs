use axum::http::StatusCode;
use serde::Serialize;
use sha2::{Digest, Sha256};
use stellar_rpc_client::{AuthMode, Error as RpcError, FullLedgerEntries};
use stellar_xdr::{
    AccountId, ContractDataDurability, ContractExecutable, ContractId, ContractIdPreimage,
    ContractIdPreimageFromAddress, CreateContractArgsV2, FeeBumpTransactionInnerTx, Hash,
    HashIdPreimage, HashIdPreimageContractId, HostFunction, InvokeHostFunctionOp, LedgerEntryData,
    LedgerKey, LedgerKeyContractData, Limits, Memo, MuxedAccount, Operation, OperationBody,
    Preconditions, PublicKey, ReadXdr, ScAddress, ScBytes, ScMap, ScSymbol, ScVal, ScVec,
    SequenceNumber, SorobanCredentials, SorobanTransactionData, TimeBounds, TimePoint, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
};
use time::OffsetDateTime;
use webauthn_rs::prelude::{COSEAlgorithm, COSEKeyType, ECDSACurve, Passkey};

use super::{Mainnet, RPC_TIMEOUT, deployment::live_entry};

const BASE_FEE: u32 = 100;
const XDR_DEPTH: u32 = 64;
const DEPLOYMENT_TTL_SECONDS: i64 = 300;
// send_transaction_polling waits for a final status; Soroban inclusion is
// typically a handful of seconds, so this bounds a stuck RPC, not a slow one.
const SUBMISSION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
// OpenZeppelin v0.8.0 caps signer key data at 256 bytes, including the SEC1 point.
const MAX_CREDENTIAL_ID_BYTES: usize = 256 - 65;

#[derive(Debug)]
pub(crate) enum WalletError {
    InvalidSource,
    InvalidHash,
    UnsupportedPasskey,
    NotConfirmed,
    VerificationFailed,
    AlreadyLinked,
    NetworkUnavailable,
    SimulationFailed,
    SigningUnavailable,
    /// A client-supplied ML-DSA public key or signature was the wrong size.
    InvalidMlDsaKey,
}

impl WalletError {
    pub(crate) fn http_error(self) -> (StatusCode, &'static str) {
        match self {
            Self::InvalidSource => (StatusCode::BAD_REQUEST, "invalid_stellar_source"),
            Self::InvalidHash => (StatusCode::BAD_REQUEST, "invalid_deployment_hash"),
            Self::UnsupportedPasskey => (StatusCode::UNPROCESSABLE_ENTITY, "wallet_requires_es256"),
            Self::InvalidMlDsaKey => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_ml_dsa_key"),
            Self::NotConfirmed => (StatusCode::CONFLICT, "deployment_not_confirmed"),
            Self::VerificationFailed => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "wallet_verification_failed",
            ),
            Self::AlreadyLinked => (StatusCode::CONFLICT, "wallet_already_linked"),
            Self::NetworkUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "stellar_mainnet_unavailable",
            ),
            Self::SimulationFailed => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "deployment_simulation_failed",
            ),
            Self::SigningUnavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "fee_payer_unavailable")
            }
        }
    }
}

#[derive(Serialize)]
pub(crate) struct PreparedWallet {
    network_passphrase: &'static str,
    unsigned_transaction_xdr: String,
    fee_stroops: u32,
}

#[derive(sqlx::FromRow, Serialize)]
pub(crate) struct VerifiedWallet {
    pub(crate) contract_address: String,
    pub(crate) deployment_hash: String,
    pub(crate) verified_ledger: i64,
}

impl Mainnet {
    pub(crate) async fn prepare_wallet(
        &self,
        passkey: &Passkey,
        source: &str,
    ) -> Result<PreparedWallet, WalletError> {
        if source.len() != 56 {
            return Err(WalletError::InvalidSource);
        }
        let source_id: AccountId = source.parse().map_err(|_| WalletError::InvalidSource)?;
        let (salt, signer) = passkey_signer(passkey, &self.deployment.verifier_address)?;
        let preimage = ContractIdPreimage::Address(ContractIdPreimageFromAddress {
            address: ScAddress::Account(source_id.clone()),
            salt,
        });
        let expected_address = ScAddress::Contract(contract_id(&preimage)?);

        tokio::time::timeout(RPC_TIMEOUT, async {
            let (network, deployment, source_account) = tokio::try_join!(
                async { self.rpc.get_network().await.map_err(rpc_error) },
                async {
                    self.rpc
                        .get_full_ledger_entries(self.deployment.keys())
                        .await
                        .map_err(rpc_error)
                },
                async {
                    self.rpc
                        .get_account(source)
                        .await
                        .map_err(|error| match error {
                            RpcError::NotFound(..) => WalletError::InvalidSource,
                            error => rpc_error(error),
                        })
                },
            )?;
            if network.passphrase != super::network().passphrase {
                return Err(WalletError::NetworkUnavailable);
            }
            self.deployment
                .verify(&deployment)
                .map_err(deployment_error)?;
            if source_account.account_id != source_id || source_account.balance <= 0 {
                return Err(WalletError::InvalidSource);
            }

            let PublicKey::PublicKeyTypeEd25519(source_key) = source_id.0;
            let sequence = source_account
                .seq_num
                .0
                .checked_add(1)
                .ok_or(WalletError::InvalidSource)?;
            let expires_at = OffsetDateTime::now_utc().unix_timestamp() + DEPLOYMENT_TTL_SECONDS;
            let function = HostFunction::CreateContractV2(CreateContractArgsV2 {
                contract_id_preimage: preimage,
                executable: ContractExecutable::Wasm(self.deployment.account_hash.clone()),
                constructor_args: constructor_args(signer)
                    .try_into()
                    .expect("two constructor arguments"),
            });
            let operation = |auth| Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: function.clone(),
                    auth,
                }),
            };
            let mut tx = Transaction {
                source_account: MuxedAccount::Ed25519(source_key),
                seq_num: SequenceNumber(sequence),
                fee: BASE_FEE,
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(expires_at as u64),
                }),
                memo: Memo::None,
                operations: vec![operation(Default::default())]
                    .try_into()
                    .expect("one operation"),
                ext: TransactionExt::V0,
            };

            let sim = self
                .rpc
                .simulate_transaction_envelope(
                    &unsigned_envelope(tx.clone()),
                    Some(AuthMode::Record),
                )
                .await
                .map_err(rpc_error)?;
            if sim.error.is_some() || sim.restore_preamble.is_some() {
                return Err(WalletError::SimulationFailed);
            }
            let results = sim.results().map_err(rpc_error)?;
            let [result] = results.as_slice() else {
                return Err(WalletError::SimulationFailed);
            };
            if result.xdr != ScVal::Address(expected_address)
                || !result
                    .auth
                    .iter()
                    .all(|auth| auth.credentials == SorobanCredentials::SourceAccount)
            {
                return Err(WalletError::SimulationFailed);
            }
            let auth = result
                .auth
                .clone()
                .try_into()
                .map_err(|_| WalletError::SimulationFailed)?;
            tx.operations = vec![operation(auth)].try_into().expect("one operation");
            let soroban_data = SorobanTransactionData::from_xdr_base64(
                &sim.transaction_data,
                Limits::depth(XDR_DEPTH),
            )
            .map_err(|_| WalletError::SimulationFailed)?;
            tx.ext = TransactionExt::V1(soroban_data);
            let fee = u32::try_from(sim.min_resource_fee)
                .ok()
                .and_then(|fee| fee.checked_add(BASE_FEE))
                .ok_or(WalletError::SimulationFailed)?;
            tx.fee = fee;
            let unsigned_transaction_xdr = unsigned_envelope(tx)
                .to_xdr_base64(Limits::depth(XDR_DEPTH))
                .map_err(|_| WalletError::SimulationFailed)?;
            Ok(PreparedWallet {
                network_passphrase: super::network().passphrase,
                unsigned_transaction_xdr,
                fee_stroops: fee,
            })
        })
        .await
        .map_err(|_| WalletError::NetworkUnavailable)?
    }

    /// Sponsored deployment: prepares the wallet transaction, signs it with the
    /// server-held fee payer, submits it and waits for a final status. The
    /// user's own balance is never involved. Returns the transaction hash for
    /// `verify_wallet`.
    pub(crate) async fn deploy_wallet(
        &self,
        passkey: &Passkey,
        source: &str,
    ) -> Result<String, WalletError> {
        let fee_payer = self
            .fee_payer
            .as_ref()
            .ok_or(WalletError::SigningUnavailable)?;
        let prepared = self.prepare_wallet(passkey, source).await?;
        let envelope = TransactionEnvelope::from_xdr_base64(
            &prepared.unsigned_transaction_xdr,
            Limits::depth(XDR_DEPTH),
        )
        .map_err(|_| WalletError::SimulationFailed)?;
        let TransactionEnvelope::Tx(TransactionV1Envelope { tx, .. }) = envelope else {
            return Err(WalletError::SimulationFailed);
        };
        let (signed, hash) = fee_payer
            .sign(tx)
            .map_err(|_| WalletError::SimulationFailed)?;
        let submitted = tokio::time::timeout(
            SUBMISSION_TIMEOUT,
            self.rpc.send_transaction_polling(&signed),
        )
        .await
        .map_err(|_| WalletError::NotConfirmed)?
        .map_err(rpc_error)?;
        if submitted.status != "SUCCESS" {
            tracing::warn!(status = %submitted.status, "sponsored wallet deployment failed");
            return Err(WalletError::VerificationFailed);
        }
        Ok(hash.to_string())
    }

    pub(crate) async fn verify_wallet(
        &self,
        passkey: &Passkey,
        hash: &str,
    ) -> Result<VerifiedWallet, WalletError> {
        if hash.len() != 64 {
            return Err(WalletError::InvalidHash);
        }
        let hash: Hash = hash.parse().map_err(|_| WalletError::InvalidHash)?;
        let (salt, signer) = passkey_signer(passkey, &self.deployment.verifier_address)?;
        tokio::time::timeout(RPC_TIMEOUT, async {
            let (network, transaction) =
                tokio::try_join!(self.rpc.get_network(), self.rpc.get_transaction(&hash))
                    .map_err(rpc_error)?;
            if network.passphrase != super::network().passphrase {
                return Err(WalletError::NetworkUnavailable);
            }
            match transaction.status.as_str() {
                "SUCCESS" => (),
                "NOT_FOUND" => return Err(WalletError::NotConfirmed),
                _ => return Err(WalletError::VerificationFailed),
            }
            let birth_ledger = transaction
                .ledger
                .filter(|ledger| *ledger > 0)
                .ok_or(WalletError::VerificationFailed)?;
            let envelope = transaction
                .envelope
                .ok_or(WalletError::VerificationFailed)?;
            let address = verify_birth(&envelope, &salt, &self.deployment.account_hash, &signer)?;

            let wallet_keys = wallet_keys(&ScAddress::Contract(address.clone()));
            let mut keys = self.deployment.keys().to_vec();
            keys.extend(wallet_keys.iter().cloned());
            let ledger = self
                .rpc
                .get_full_ledger_entries(&keys)
                .await
                .map_err(rpc_error)?;
            self.deployment.verify(&ledger).map_err(deployment_error)?;

            if ledger.latest_ledger < i64::from(birth_ledger) {
                return Err(WalletError::NotConfirmed);
            }
            verify_live_wallet(
                &ledger,
                wallet_keys.each_ref(),
                &self.deployment.account_hash,
                &signer,
            )?;
            Ok(VerifiedWallet {
                contract_address: address.to_string(),
                deployment_hash: hash.to_string(),
                verified_ledger: ledger.latest_ledger,
            })
        })
        .await
        .map_err(|_| WalletError::NetworkUnavailable)?
    }
}

pub(crate) fn is_wallet_passkey(passkey: &Passkey) -> bool {
    p256_key(passkey).is_some() && (1..=MAX_CREDENTIAL_ID_BYTES).contains(&passkey.cred_id().len())
}

fn p256_key(passkey: &Passkey) -> Option<&webauthn_rs::prelude::COSEEC2Key> {
    let key = passkey.get_public_key();
    match &key.key {
        COSEKeyType::EC_EC2(point)
            if key.type_ == COSEAlgorithm::ES256
                && point.curve == ECDSACurve::SECP256R1
                && point.x.len() == 32
                && point.y.len() == 32 =>
        {
            Some(point)
        }
        _ => None,
    }
}

pub(super) fn passkey_signer(
    passkey: &Passkey,
    verifier: &ScAddress,
) -> Result<(Uint256, ScVal), WalletError> {
    let credential_id = passkey.cred_id().as_slice();
    if !(1..=MAX_CREDENTIAL_ID_BYTES).contains(&credential_id.len()) {
        return Err(WalletError::UnsupportedPasskey);
    }
    let point = p256_key(passkey).ok_or(WalletError::UnsupportedPasskey)?;
    // The verifier reads an uncompressed SEC1 point followed by the credential ID.
    let mut key_data = Vec::with_capacity(65 + credential_id.len());
    key_data.push(4);
    key_data.extend(&point.x);
    key_data.extend(&point.y);
    key_data.extend(credential_id);
    let signer = vector(vec![
        symbol("External"),
        ScVal::Address(verifier.clone()),
        ScVal::Bytes(ScBytes(
            key_data
                .try_into()
                .map_err(|_| WalletError::UnsupportedPasskey)?,
        )),
    ]);
    Ok((Uint256(Sha256::digest(credential_id).into()), signer))
}

fn unsigned_envelope(tx: Transaction) -> TransactionEnvelope {
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: Default::default(),
    })
}

fn constructor_args(signer: ScVal) -> [ScVal; 2] {
    [
        vector(vec![signer]),
        ScVal::Map(Some(ScMap(Default::default()))),
    ]
}

fn verify_birth(
    envelope: &TransactionEnvelope,
    salt: &Uint256,
    wasm: &Hash,
    signer: &ScVal,
) -> Result<ContractId, WalletError> {
    let transaction = match envelope {
        TransactionEnvelope::Tx(envelope) => &envelope.tx,
        TransactionEnvelope::TxFeeBump(envelope) => {
            let FeeBumpTransactionInnerTx::Tx(inner) = &envelope.tx.inner_tx;
            &inner.tx
        }
        _ => return Err(WalletError::VerificationFailed),
    };
    let [operation] = transaction.operations.as_slice() else {
        return Err(WalletError::VerificationFailed);
    };
    let OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
        host_function: HostFunction::CreateContractV2(create),
        ..
    }) = &operation.body
    else {
        return Err(WalletError::VerificationFailed);
    };
    let ContractIdPreimage::Address(preimage) = &create.contract_id_preimage else {
        return Err(WalletError::VerificationFailed);
    };
    if &preimage.salt != salt
        || !matches!(preimage.address, ScAddress::Account(_))
        || !matches!(&create.executable, ContractExecutable::Wasm(hash) if hash == wasm)
        || create.constructor_args.as_slice() != constructor_args(signer.clone())
    {
        return Err(WalletError::VerificationFailed);
    }
    contract_id(&create.contract_id_preimage)
}

fn contract_id(preimage: &ContractIdPreimage) -> Result<ContractId, WalletError> {
    let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(Sha256::digest(super::network().passphrase.as_bytes()).into()),
        contract_id_preimage: preimage.clone(),
    });
    let xdr = preimage
        .to_xdr(Limits::depth(XDR_DEPTH))
        .map_err(|_| WalletError::VerificationFailed)?;
    Ok(ContractId(Hash(Sha256::digest(xdr).into())))
}

fn verify_live_wallet(
    ledger: &FullLedgerEntries,
    [instance, rule, signer_key]: [&LedgerKey; 3],
    wasm: &Hash,
    signer: &ScVal,
) -> Result<(), WalletError> {
    let latest =
        u32::try_from(ledger.latest_ledger).map_err(|_| WalletError::VerificationFailed)?;
    let get = |key| match live_entry(ledger, key, latest) {
        Ok(LedgerEntryData::ContractData(data))
            if contract_key(&data.contract, data.key.clone()) == *key
                && data.durability == ContractDataDurability::Persistent =>
        {
            Ok(&data.val)
        }
        _ => Err(WalletError::VerificationFailed),
    };
    let ScVal::ContractInstance(instance) = get(instance)? else {
        return Err(WalletError::VerificationFailed);
    };
    let rule = get(rule)?;
    let signer_entry = get(signer_key)?;
    // OpenZeppelin v0.8.0 initializes default rule 0 and signer 0 at deployment.
    if !matches!(&instance.executable, ContractExecutable::Wasm(current) if current == wasm)
        || field(instance.storage.as_ref(), &vector(vec![symbol("Count")])) != Some(&ScVal::U32(1))
        || map_field(rule, "context_type") != Some(&vector(vec![symbol("Default")]))
        || map_field(rule, "valid_until") != Some(&ScVal::Void)
        || map_field(rule, "signer_ids") != Some(&vector(vec![ScVal::U32(0)]))
        || map_field(rule, "policy_ids") != Some(&vector(vec![]))
        || map_field(signer_entry, "signer") != Some(signer)
    {
        return Err(WalletError::VerificationFailed);
    }
    Ok(())
}

fn wallet_keys(contract: &ScAddress) -> [LedgerKey; 3] {
    [
        contract_key(contract, ScVal::LedgerKeyContractInstance),
        contract_key(
            contract,
            vector(vec![symbol("ContextRuleData"), ScVal::U32(0)]),
        ),
        contract_key(contract, vector(vec![symbol("SignerData"), ScVal::U32(0)])),
    ]
}

fn contract_key(contract: &ScAddress, key: ScVal) -> LedgerKey {
    LedgerKey::ContractData(LedgerKeyContractData {
        contract: contract.clone(),
        key,
        durability: ContractDataDurability::Persistent,
    })
}

fn field<'a>(map: Option<&'a ScMap>, key: &ScVal) -> Option<&'a ScVal> {
    map?.0
        .iter()
        .find(|entry| &entry.key == key)
        .map(|entry| &entry.val)
}

pub(super) fn map_field<'a>(value: &'a ScVal, key: &str) -> Option<&'a ScVal> {
    match value {
        ScVal::Map(map) => field(map.as_ref(), &symbol(key)),
        _ => None,
    }
}

pub(super) fn symbol(name: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(name.try_into().expect("short static symbol")))
}

pub(super) fn vector(values: Vec<ScVal>) -> ScVal {
    ScVal::Vec(Some(ScVec(
        values.try_into().expect("short contract vector"),
    )))
}

fn rpc_error(error: RpcError) -> WalletError {
    tracing::warn!(%error, "wallet setup Stellar RPC request failed");
    WalletError::NetworkUnavailable
}

fn deployment_error(error: anyhow::Error) -> WalletError {
    tracing::warn!(%error, "wallet setup could not verify the pinned deployment");
    WalletError::NetworkUnavailable
}

#[cfg(test)]
mod tests {
    use stellar_rpc_client::FullLedgerEntry;
    use stellar_xdr::{ContractDataEntry, ExtensionPoint, ScContractInstance, ScMapEntry};

    use super::*;

    /// Reads the live signer set of wisdomvolt's wallet after the add_signer
    /// rescue: rule 0 should now list TWO signer ids and SignerData(1) should
    /// exist. Prove a second signer really landed on-chain.
    #[tokio::test]
    #[ignore = "reads live mainnet contract storage over RPC"]
    async fn wallet_has_two_signers_after_add() {
        let rpc = stellar_rpc_client::Client::new(super::super::DEFAULT_MAINNET_RPC_URL).unwrap();
        let contract = ScAddress::Contract(
            "CB3EIWJ6F25MBLHGO6A64IZIOPVYEKJ4QAD6EQEUHWUTVNCT3PSYB3TV"
                .parse()
                .unwrap(),
        );
        let rule0 = contract_key(&contract, vector(vec![symbol("ContextRuleData"), ScVal::U32(0)]));
        let signer0 = contract_key(&contract, vector(vec![symbol("SignerData"), ScVal::U32(0)]));
        let signer1 = contract_key(&contract, vector(vec![symbol("SignerData"), ScVal::U32(1)]));
        let keys = [rule0.clone(), signer0.clone(), signer1.clone()];
        let ledger = rpc.get_full_ledger_entries(&keys).await.unwrap();

        let data_of = |want: &LedgerKey| -> Option<ScVal> {
            ledger.entries.iter().find(|e| &e.key == want).and_then(|e| {
                if let LedgerEntryData::ContractData(d) = &e.val {
                    Some(d.val.clone())
                } else {
                    None
                }
            })
        };

        let rule = data_of(&rule0).expect("rule 0 present");
        let signer_ids = map_field(&rule, "signer_ids").cloned();
        println!("rule 0 signer_ids = {signer_ids:?}");
        println!("SignerData(0) present = {}", data_of(&signer0).is_some());
        println!("SignerData(1) present = {}", data_of(&signer1).is_some());

        assert!(data_of(&signer1).is_some(), "SignerData(1) missing — second signer did not land");
        if let Some(ScVal::Vec(Some(ids))) = signer_ids {
            assert_eq!(ids.len(), 2, "rule 0 should list two signer ids");
        } else {
            panic!("rule 0 signer_ids not a vec");
        }
    }

    fn map(entries: Vec<(ScVal, ScVal)>) -> ScMap {
        ScMap(
            entries
                .into_iter()
                .map(|(key, val)| ScMapEntry { key, val })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn wallet_link_requires_the_exact_live_signer_and_a_single_rule() {
        let contract = ScAddress::Contract(ContractId(Hash([1; 32])));
        let wasm = Hash([2; 32]);
        let signer = vector(vec![
            symbol("External"),
            ScVal::Address(contract.clone()),
            ScVal::Bytes(ScBytes(vec![4; 81].try_into().unwrap())),
        ]);
        let entries = [
            (
                ScVal::LedgerKeyContractInstance,
                ScVal::ContractInstance(ScContractInstance {
                    executable: ContractExecutable::Wasm(wasm.clone()),
                    storage: Some(map(vec![(vector(vec![symbol("Count")]), ScVal::U32(1))])),
                }),
            ),
            (
                vector(vec![symbol("ContextRuleData"), ScVal::U32(0)]),
                ScVal::Map(Some(map(vec![
                    (symbol("context_type"), vector(vec![symbol("Default")])),
                    (symbol("policy_ids"), vector(vec![])),
                    (symbol("signer_ids"), vector(vec![ScVal::U32(0)])),
                    (symbol("valid_until"), ScVal::Void),
                ]))),
            ),
            (
                vector(vec![symbol("SignerData"), ScVal::U32(0)]),
                ScVal::Map(Some(map(vec![(symbol("signer"), signer.clone())]))),
            ),
        ];
        let keys = entries
            .each_ref()
            .map(|(key, _)| contract_key(&contract, key.clone()));
        let mut ledger = FullLedgerEntries {
            latest_ledger: 100,
            entries: entries
                .into_iter()
                .zip(keys.clone())
                .map(|((key, val), ledger_key)| FullLedgerEntry {
                    key: ledger_key,
                    val: LedgerEntryData::ContractData(ContractDataEntry {
                        ext: ExtensionPoint::V0,
                        contract: contract.clone(),
                        key,
                        val,
                        durability: ContractDataDurability::Persistent,
                    }),
                    live_until_ledger_seq: Some(120),
                    last_modified_ledger: 90,
                })
                .collect(),
        };
        assert!(verify_live_wallet(&ledger, keys.each_ref(), &wasm, &signer).is_ok());
        assert!(verify_live_wallet(&ledger, keys.each_ref(), &wasm, &ScVal::Void).is_err());
        let LedgerEntryData::ContractData(ref mut data) = ledger.entries[0].val else {
            panic!("expected contract data")
        };
        let ScVal::ContractInstance(ref mut instance) = data.val else {
            panic!("expected wallet instance")
        };
        instance.storage = Some(map(vec![(vector(vec![symbol("Count")]), ScVal::U32(2))]));
        assert!(verify_live_wallet(&ledger, keys.each_ref(), &wasm, &signer).is_err());
    }

    #[tokio::test]
    #[ignore = "uses read-only Stellar mainnet RPC"]
    async fn wallet_verifier_accepts_the_state_from_real_mainnet_simulation() {
        use stellar_rpc_client::LedgerEntryChange;
        use stellar_xdr::LedgerEntry;
        use uuid::Uuid;
        use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
        use webauthn_rs::prelude::{Url, WebauthnBuilder};

        let mainnet = Mainnet::new(super::super::DEFAULT_MAINNET_RPC_URL).unwrap();
        let origin = Url::parse("https://hie.example").unwrap();
        let webauthn = WebauthnBuilder::new("hie.example", &origin)
            .unwrap()
            .build()
            .unwrap();
        let (options, challenge) = webauthn
            .start_passkey_registration(Uuid::new_v4(), "test", "test", None)
            .unwrap();
        let registration = SoftPasskey::new(true)
            .do_registration(origin, options)
            .unwrap();
        let passkey = webauthn
            .finish_passkey_registration(&registration, &challenge)
            .unwrap();
        let (salt, signer) =
            passkey_signer(&passkey, &mainnet.deployment.verifier_address).unwrap();
        let prepared = mainnet
            .prepare_wallet(
                &passkey,
                "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N",
            )
            .await
            .unwrap();
        let envelope = TransactionEnvelope::from_xdr_base64(
            prepared.unsigned_transaction_xdr,
            Limits::depth(XDR_DEPTH),
        )
        .unwrap();
        let id = verify_birth(&envelope, &salt, &mainnet.deployment.account_hash, &signer).unwrap();
        let keys = wallet_keys(&ScAddress::Contract(id));
        let simulation = mainnet
            .rpc
            .simulate_transaction_envelope(&envelope, Some(AuthMode::Enforce))
            .await
            .unwrap();
        assert_eq!(simulation.error, None);
        let mut ledger = FullLedgerEntries {
            latest_ledger: i64::from(simulation.latest_ledger),
            entries: Vec::new(),
        };
        for change in simulation.state_changes.unwrap() {
            if let LedgerEntryChange::Created { key, after } = change {
                let key = LedgerKey::from_xdr_base64(key, Limits::depth(XDR_DEPTH)).unwrap();
                let entry = LedgerEntry::from_xdr_base64(after, Limits::depth(XDR_DEPTH)).unwrap();
                if keys.contains(&key) {
                    ledger.entries.push(FullLedgerEntry {
                        key,
                        val: entry.data,
                        live_until_ledger_seq: Some(simulation.latest_ledger + 20),
                        last_modified_ledger: simulation.latest_ledger,
                    });
                }
            }
        }
        assert_eq!(ledger.entries.len(), keys.len());
        assert!(
            verify_live_wallet(
                &ledger,
                keys.each_ref(),
                &mainnet.deployment.account_hash,
                &signer
            )
            .is_ok(),
            "{ledger:?}"
        );
    }
}
