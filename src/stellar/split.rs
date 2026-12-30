//! Split links: Hie may pay out of a wallet, up to a total and until an end
//! date, to people who are not known yet.
//!
//! It is a rule like a family member's (see `family`), with a key that only
//! this server has instead of someone's passkey. Every link has its own key,
//! worked out from the fee payer's secret, so none is stored. Changing that
//! secret ends the links that are open.

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use stellar_xdr::{
    InvokeContractArgs, ScAddress, ScBytes, ScVal, SorobanAuthorizationEntry, TransactionEnvelope,
};
use uuid::Uuid;

use super::{
    Mainnet,
    family::{LEDGERS_PER_DAY, policy, record, usdc_only},
    passkey::{self, Assertion},
    send::{
        TransferError, TransferRequest, add_context_rule_symbol, i128_scval, parse_address,
        read_entry,
    },
    wallet::{symbol, vector},
};

/// Anyone can read a wallet's rules.
const RULE_NAME: &str = "split";
/// Longer than any link lasts, so nothing paid out ever stops counting and the
/// limit is a total.
const PERIOD_LEDGERS: u32 = 60 * LEDGERS_PER_DAY;

/// What the owner approves.
pub(crate) struct SplitRule {
    pub link: Uuid,
    pub total: i128,
    /// The last ledger in which it works.
    pub valid_until: u32,
}

impl Mainnet {
    fn split_key(&self, link: Uuid) -> Result<SigningKey, TransferError> {
        let secret = self
            .fee_payer
            .as_ref()
            .ok_or(TransferError::SigningUnavailable)?
            .derive("hie split link v1", link.as_bytes());
        SigningKey::from_slice(&secret).map_err(|_| TransferError::SigningUnavailable)
    }

    fn split_signer(&self, link: Uuid) -> Result<ScVal, TransferError> {
        // The verifier reads the key, then any id for it.
        let mut key_data =
            self.split_key(link)?.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        key_data.extend(link.as_bytes());
        Ok(vector(vec![
            symbol("External"),
            ScVal::Address(self.deployment.verifier_address.clone()),
            ScVal::Bytes(ScBytes(key_data.try_into().map_err(|_| TransferError::InvalidInput)?)),
        ]))
    }

    fn split_call(
        &self,
        wallet: &ScAddress,
        rule: &SplitRule,
    ) -> Result<InvokeContractArgs, TransferError> {
        let limits = record(vec![
            (symbol("period_ledgers"), ScVal::U32(PERIOD_LEDGERS)),
            (symbol("spending_limit"), i128_scval(rule.total)),
        ])?;
        let name = RULE_NAME.try_into().map_err(|_| TransferError::InvalidInput)?;
        let args = vec![
            usdc_only()?,
            ScVal::String(stellar_xdr::ScString(name)),
            ScVal::U32(rule.valid_until),
            vector(vec![self.split_signer(rule.link)?]),
            record(vec![(ScVal::Address(policy()?), limits)])?,
        ];
        Ok(InvokeContractArgs {
            contract_address: wallet.clone(),
            function_name: add_context_rule_symbol(),
            args: args.try_into().map_err(|_| TransferError::InvalidInput)?,
        })
    }

    pub(crate) async fn prepare_split(
        &self,
        wallet: &str,
        rule: &SplitRule,
    ) -> Result<(String, [u8; 32]), TransferError> {
        let call = self.split_call(&parse_address(wallet)?, rule)?;
        self.prepare_wallet_call(wallet, call).await
    }

    /// Check the owner's approval is for exactly this rule, try it out, and
    /// return the sponsored transaction and its hash. Nothing is sent.
    pub(crate) async fn sponsor_split(
        &self,
        wallet: &str,
        rule: &SplitRule,
        entry: SorobanAuthorizationEntry,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let wallet = parse_address(wallet)?;
        let call = self.split_call(&wallet, rule)?;
        self.sponsor_wallet_call(wallet, call, entry, "split").await
    }

    /// Approve one share with the link's own key.
    pub(crate) async fn authorize_share(
        &self,
        link: Uuid,
        request: &TransferRequest<'_>,
    ) -> Result<SorobanAuthorizationEntry, TransferError> {
        let (entry, challenge) = self.prepare_transfer(request).await?;
        let mut entry = read_entry(&entry)?;

        // The verifier only knows what a passkey's signature looks like, so this
        // is one: present and verified, for this exact transfer.
        let mut authenticator_data = Sha256::digest(b"hie split link").to_vec();
        authenticator_data.push(0b0000_0101);
        authenticator_data.extend([0; 4]);
        let client_data = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"hie"}}"#,
            BASE64_URL_SAFE_NO_PAD.encode(challenge)
        );
        let mut message = authenticator_data.clone();
        message.extend(Sha256::digest(client_data.as_bytes()));
        let signature: Signature = self.split_key(link)?.sign(&message);
        passkey::attach(
            &mut entry,
            self.split_signer(link)?,
            &Assertion {
                authenticator_data: &authenticator_data,
                client_data_json: client_data.as_bytes(),
                signature_der: signature.to_der().as_bytes(),
            },
            request.rule,
        )?;
        Ok(entry)
    }
}
