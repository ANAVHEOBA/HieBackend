//! Server-side fee-payer signing, so wallet deployments are sponsored by Hie's
//! funded source account with no operator in the loop: the user never needs
//! XLM, and never sees a transaction to sign. The secret seed stays in the
//! backend environment (a hot wallet by design — keep its balance small).

use anyhow::{Context, ensure};
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};
use stellar_xdr::{
    DecoratedSignature, Hash, Limits, Signature, SignatureHint, Transaction, TransactionEnvelope,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
    TransactionV1Envelope, WriteXdr,
};

pub(crate) struct FeePayer {
    key: SigningKey,
    network_id: Hash,
}

impl FeePayer {
    /// Reads `HIE_STELLAR_SOURCE_SECRET` and refuses to start with a seed that
    /// does not belong to `public_address`, so a copy-paste mix-up surfaces at
    /// boot instead of as on-chain `tx_bad_auth` failures.
    pub(crate) fn from_env(
        public_address: &str,
        network_passphrase: &str,
    ) -> anyhow::Result<Option<Self>> {
        let secret = match std::env::var("HIE_STELLAR_SOURCE_SECRET") {
            Ok(value) if value.trim().is_empty() => return Ok(None),
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(error) => return Err(error).context("invalid HIE_STELLAR_SOURCE_SECRET"),
        };
        let seed = stellar_strkey::ed25519::PrivateKey::from_string(secret.trim())
            .map_err(|_| anyhow::anyhow!("HIE_STELLAR_SOURCE_SECRET must be an S… secret seed"))?;
        let key = SigningKey::from_bytes(&seed.0);
        let expected = stellar_strkey::ed25519::PublicKey::from_string(public_address)
            .context("HIE_STELLAR_SOURCE_ACCOUNT is not a valid public key")?;
        ensure!(
            key.verifying_key().to_bytes() == expected.0,
            "HIE_STELLAR_SOURCE_SECRET does not match HIE_STELLAR_SOURCE_ACCOUNT"
        );
        Ok(Some(Self {
            key,
            network_id: Hash(Sha256::digest(network_passphrase.as_bytes()).into()),
        }))
    }

    /// Another secret of ours, for `id`. It says nothing about the seed.
    pub(super) fn derive(&self, purpose: &str, id: &[u8; 16]) -> [u8; 32] {
        let inner = Sha256::new()
            .chain_update(purpose)
            .chain_update(self.key.to_bytes())
            .chain_update(id)
            .finalize();
        Sha256::digest(inner).into()
    }

    /// Signs `tx` for this network and returns the envelope plus the
    /// transaction hash (the same hash the network reports after submission).
    pub(crate) fn sign(
        &self,
        tx: Transaction,
    ) -> Result<(TransactionEnvelope, Hash), stellar_xdr::Error> {
        let payload = TransactionSignaturePayload {
            network_id: self.network_id.clone(),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone()),
        };
        let hash: [u8; 32] = Sha256::digest(payload.to_xdr(Limits::depth(64))?).into();
        let signature = self.key.sign(&hash);
        let public = self.key.verifying_key().to_bytes();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![DecoratedSignature {
                hint: SignatureHint([public[28], public[29], public[30], public[31]]),
                signature: Signature(
                    signature
                        .to_bytes()
                        .to_vec()
                        .try_into()
                        .expect("ed25519 signatures are 64 bytes"),
                ),
            }]
            .try_into()
            .expect("exactly one signature"),
        });
        Ok((envelope, Hash(hash)))
    }
}
