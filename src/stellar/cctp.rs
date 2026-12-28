//! Completes a Base -> Stellar CCTP v2 transfer. Once Circle's attestation
//! is ready, `mint_and_forward` on the CctpForwarder mints native USDC and
//! delivers it to the recipient carried in the burn's hookData.
//!
//! Never call the MessageTransmitter's `receive_message` directly for a
//! Stellar destination: a bare G-address mint_recipient is interpreted as a
//! Contract-type Soroban address with no code behind it and the funds are
//! unrecoverable. The forwarder validates this (InvalidMintRecipient).

use std::time::Duration;

use anyhow::Context;
use stellar_xdr::{
    AccountId, ContractId, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo,
    MuxedAccount, Operation, OperationBody, Preconditions, PublicKey, ReadXdr, ScAddress, ScBytes,
    ScSymbol, ScVal, SequenceNumber, SorobanTransactionData, TimeBounds, TimePoint, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV1Envelope,
};
use time::OffsetDateTime;

use super::{Mainnet, RPC_TIMEOUT};

/// https://developers.circle.com/cctp/references/stellar-contracts
pub(crate) const FORWARDER: &str = "CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T";

const BASE_FEE: u32 = 100;
const XDR_DEPTH: u32 = 64;
const TX_TTL_SECONDS: i64 = 300;
const SUBMISSION_TIMEOUT: Duration = Duration::from_secs(60);

impl Mainnet {
    /// Submits `CctpForwarder.mint_and_forward(message, attestation)` signed
    /// by the server-held fee payer, waits for a final status, and returns
    /// the transaction hash. The call is permissionless; the fee payer only
    /// covers the fee.
    pub(crate) async fn mint_and_forward(
        &self,
        message: &[u8],
        attestation: &[u8],
    ) -> anyhow::Result<String> {
        let source = self
            .source_account
            .as_deref()
            .context("HIE_STELLAR_SOURCE_ACCOUNT is not configured")?;
        let fee_payer = self
            .fee_payer
            .as_ref()
            .context("HIE_STELLAR_SOURCE_SECRET is not configured")?;
        let source_id: AccountId = source.parse().context("invalid source account")?;
        let PublicKey::PublicKeyTypeEd25519(source_key) = source_id.0;

        let account = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_account(source))
            .await
            .context("Stellar RPC timed out")?
            .context("could not load the fee payer account")?;
        let sequence = account
            .seq_num
            .0
            .checked_add(1)
            .context("sequence overflow")?;

        let contract: ContractId = FORWARDER.parse().context("invalid forwarder address")?;
        let function = HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: ScAddress::Contract(contract),
            function_name: ScSymbol("mint_and_forward".try_into().expect("short symbol")),
            args: vec![
                ScVal::Bytes(ScBytes(
                    message.to_vec().try_into().context("message too large")?,
                )),
                ScVal::Bytes(ScBytes(
                    attestation
                        .to_vec()
                        .try_into()
                        .context("attestation too large")?,
                )),
            ]
            .try_into()
            .expect("two arguments"),
        });
        let operation = |auth| Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: function.clone(),
                auth,
            }),
        };
        let expires_at = OffsetDateTime::now_utc().unix_timestamp() + TX_TTL_SECONDS;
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

        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: tx.clone(),
            signatures: Default::default(),
        });
        let sim = tokio::time::timeout(
            RPC_TIMEOUT,
            self.rpc
                .simulate_transaction_envelope(&envelope, Some(stellar_rpc_client::AuthMode::Record)),
        )
        .await
        .context("simulation timed out")?
        .context("simulation failed")?;
        if let Some(error) = sim.error {
            anyhow::bail!("mint_and_forward simulation error: {error}");
        }
        anyhow::ensure!(
            sim.restore_preamble.is_none(),
            "forwarder state needs a restore first"
        );
        let results = sim.results().context("simulation returned no result")?;
        let [result] = results.as_slice() else {
            anyhow::bail!("expected exactly one simulation result");
        };
        let auth = result
            .auth
            .clone()
            .try_into()
            .map_err(|_| anyhow::anyhow!("unexpected auth entries"))?;
        tx.operations = vec![operation(auth)].try_into().expect("one operation");
        let soroban_data =
            SorobanTransactionData::from_xdr_base64(&sim.transaction_data, Limits::depth(XDR_DEPTH))
                .context("invalid simulated transaction data")?;
        tx.ext = TransactionExt::V1(soroban_data);
        tx.fee = u32::try_from(sim.min_resource_fee)
            .ok()
            .and_then(|fee| fee.checked_add(BASE_FEE))
            .context("resource fee overflow")?;

        let (signed, hash) = fee_payer.sign(tx).context("could not sign")?;
        let submitted = tokio::time::timeout(
            SUBMISSION_TIMEOUT,
            self.rpc.send_transaction_polling(&signed),
        )
        .await
        .context("submission timed out")?
        .context("submission failed")?;
        anyhow::ensure!(
            submitted.status == "SUCCESS",
            "mint_and_forward landed with status {}",
            submitted.status
        );
        Ok(hash.to_string())
    }
}
