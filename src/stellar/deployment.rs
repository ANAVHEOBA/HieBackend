use anyhow::Context;
use sha2::{Digest, Sha256};
use stellar_rpc_client::{FullLedgerEntries, FullLedgerEntry};
use stellar_xdr::{
    ContractDataDurability, ContractExecutable, ContractId, Hash, LedgerEntryData, LedgerKey,
    LedgerKeyContractCode, LedgerKeyContractData, ScAddress, ScContractInstance, ScVal,
};

// Pinned to the Smart Account Kit's stellar-accounts v0.8.0 mainnet manifest.
pub(super) const ACCOUNT_WASM_HASH: &str =
    "c514d35ea67eaea9bfc1fb3327854c0c06111bc1ddebd4fe217c504c1004b9e1";
pub(super) const WEBAUTHN_VERIFIER_ADDRESS: &str =
    "CB7HENHJ7NF34I5FFXQK7D5I3WWQRGB5O5XO77D3NXMT7LM7LOKRQ5YR";
const WEBAUTHN_VERIFIER_WASM_HASH: &str =
    "e63a030d0f1a1481e36059a4837c433083b33e704c1f9625b7314795b6d72b76";

#[derive(Clone)]
pub(super) struct Deployment {
    pub(super) account_hash: Hash,
    verifier_hash: Hash,
    pub(super) verifier_address: ScAddress,
    keys: [LedgerKey; 3],
}

impl Deployment {
    pub(super) fn mainnet() -> anyhow::Result<Self> {
        let account_hash: Hash = ACCOUNT_WASM_HASH
            .parse()
            .context("invalid account WASM hash")?;
        let verifier_hash: Hash = WEBAUTHN_VERIFIER_WASM_HASH
            .parse()
            .context("invalid verifier WASM hash")?;
        let verifier_id: ContractId = WEBAUTHN_VERIFIER_ADDRESS
            .parse()
            .context("invalid verifier contract address")?;
        let verifier_address = ScAddress::Contract(verifier_id);
        let keys = [
            LedgerKey::ContractCode(LedgerKeyContractCode {
                hash: account_hash.clone(),
            }),
            LedgerKey::ContractCode(LedgerKeyContractCode {
                hash: verifier_hash.clone(),
            }),
            LedgerKey::ContractData(LedgerKeyContractData {
                contract: verifier_address.clone(),
                key: ScVal::LedgerKeyContractInstance,
                durability: ContractDataDurability::Persistent,
            }),
        ];

        Ok(Self {
            account_hash,
            verifier_hash,
            verifier_address,
            keys,
        })
    }

    pub(super) fn keys(&self) -> &[LedgerKey] {
        &self.keys
    }

    pub(super) fn verify(&self, ledger: &FullLedgerEntries) -> anyhow::Result<()> {
        let latest = u32::try_from(ledger.latest_ledger).context("invalid latest ledger number")?;
        anyhow::ensure!(latest > 0, "invalid latest ledger number");

        let [account, verifier_code, verifier_instance] = &self.keys;
        verify_wasm(live_entry(ledger, account, latest)?, &self.account_hash)?;
        verify_wasm(
            live_entry(ledger, verifier_code, latest)?,
            &self.verifier_hash,
        )?;

        let LedgerEntryData::ContractData(data) = live_entry(ledger, verifier_instance, latest)?
        else {
            anyhow::bail!("expected the WebAuthn verifier contract instance");
        };
        let ScVal::ContractInstance(ScContractInstance { executable, .. }) = &data.val else {
            anyhow::bail!("invalid WebAuthn verifier instance");
        };
        anyhow::ensure!(
            data.contract == self.verifier_address
                && data.key == ScVal::LedgerKeyContractInstance
                && data.durability == ContractDataDurability::Persistent
                && matches!(executable, ContractExecutable::Wasm(hash) if hash == &self.verifier_hash),
            "WebAuthn verifier does not match the pinned mainnet deployment"
        );
        Ok(())
    }
}

pub(super) fn live_entry<'a>(
    ledger: &'a FullLedgerEntries,
    key: &LedgerKey,
    latest: u32,
) -> anyhow::Result<&'a LedgerEntryData> {
    let entry: &FullLedgerEntry = ledger
        .entries
        .iter()
        .find(|entry| &entry.key == key)
        .context("mainnet deployment entry is missing")?;
    anyhow::ensure!(
        entry.last_modified_ledger <= latest
            && entry
                .live_until_ledger_seq
                .is_some_and(|until| until >= latest),
        "mainnet deployment entry is not live at the reported ledger"
    );
    Ok(&entry.val)
}

fn verify_wasm(entry: &LedgerEntryData, expected: &Hash) -> anyhow::Result<()> {
    let LedgerEntryData::ContractCode(code) = entry else {
        anyhow::bail!("expected a WASM code entry");
    };
    anyhow::ensure!(
        &code.hash == expected
            && Sha256::digest(code.code.as_slice()).as_slice() == expected.as_slice(),
        "mainnet WASM code does not match its pinned hash"
    );
    Ok(())
}
