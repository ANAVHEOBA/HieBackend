//! Passkey authorization for the smart wallet, in the exact shape the pinned
//! OpenZeppelin stellar-accounts v0.8.0 contracts check.
//!
//! What the authenticator signs is not the host's payload but the digest of
//! `AuthDigestPreimage { account, signature_payload, context_rule_ids }`. That
//! digest is the WebAuthn challenge, so one Face ID approves one transfer.

use p256::ecdsa::Signature as P256Signature;
use sha2::{Digest, Sha256};
use stellar_xdr::{
    Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, Limits, ScAddress, ScBytes, ScMap,
    ScMapEntry, ScVal, SorobanAuthorizationEntry, SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
};

use super::{
    network,
    send::TransferError,
    wallet::{symbol, vector},
};

const XDR_DEPTH: u32 = 64;
/// The parts of a WebAuthn assertion the verifier contract needs.
pub(crate) struct Assertion<'a> {
    pub authenticator_data: &'a [u8],
    pub client_data_json: &'a [u8],
    /// ASN.1 DER, as every browser returns it.
    pub signature_der: &'a [u8],
}

fn bytes(value: &[u8]) -> Result<ScVal, TransferError> {
    Ok(ScVal::Bytes(ScBytes(
        value
            .to_vec()
            .try_into()
            .map_err(|_| TransferError::InvalidInput)?,
    )))
}

/// A contract struct: a map keyed by field name. Keys must arrive sorted.
fn record(fields: Vec<(&str, ScVal)>) -> Result<ScVal, TransferError> {
    debug_assert!(fields.is_sorted_by(|a, b| a.0 < b.0));
    map(fields.into_iter().map(|(key, val)| (symbol(key), val)).collect())
}

fn map(entries: Vec<(ScVal, ScVal)>) -> Result<ScVal, TransferError> {
    let entries: Vec<ScMapEntry> = entries
        .into_iter()
        .map(|(key, val)| ScMapEntry { key, val })
        .collect();
    Ok(ScVal::Map(Some(ScMap(
        entries.try_into().map_err(|_| TransferError::InvalidInput)?,
    ))))
}

/// Which of the wallet's rules the signature is used under. The wallet wants
/// one for every call being approved: the main one and any inside it.
fn rule_ids(rule: u32, calls: usize) -> ScVal {
    vector(vec![ScVal::U32(rule); calls])
}

fn calls(invocation: &SorobanAuthorizedInvocation) -> usize {
    1 + invocation.sub_invocations.iter().map(calls).sum::<usize>()
}

fn xdr(value: &impl WriteXdr) -> Result<Vec<u8>, TransferError> {
    value
        .to_xdr(Limits::depth(XDR_DEPTH))
        .map_err(|_| TransferError::InvalidInput)
}

/// The 32 bytes the passkey signs (the WebAuthn challenge) for `entry`.
pub(crate) fn challenge(
    entry: &SorobanAuthorizationEntry,
    rule: u32,
) -> Result<[u8; 32], TransferError> {
    let SorobanCredentials::Address(credentials) = &entry.credentials else {
        return Err(TransferError::AuthMismatch);
    };
    let payload = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: Hash(Sha256::digest(network().passphrase.as_bytes()).into()),
        nonce: credentials.nonce,
        signature_expiration_ledger: credentials.signature_expiration_ledger,
        invocation: entry.root_invocation.clone(),
    });
    let payload: [u8; 32] = Sha256::digest(xdr(&payload)?).into();
    digest(&credentials.address, &payload, rule_ids(rule, calls(&entry.root_invocation)))
}

fn digest(account: &ScAddress, payload: &[u8; 32], rules: ScVal) -> Result<[u8; 32], TransferError> {
    let preimage = record(vec![
        ("account", ScVal::Address(account.clone())),
        ("context_rule_ids", rules),
        ("signature_payload", bytes(payload)?),
    ])?;
    Ok(Sha256::digest(xdr(&preimage)?).into())
}

/// Attach a single signer's assertion to `entry` as the wallet's `AuthPayload`.
pub(crate) fn attach(
    entry: &mut SorobanAuthorizationEntry,
    signer: ScVal,
    assertion: &Assertion<'_>,
    rule: u32,
) -> Result<(), TransferError> {
    attach_signers(entry, &[(signer, assertion)], rule)
}

/// Attach one or more signers' assertions to `entry`. A rule with no policy is
/// n-of-n, so a management call against the default rule once it holds two
/// signers must carry both signatures. All signers sign the same challenge
/// (`challenge` depends on the invocation and rule, not on the signer).
pub(crate) fn attach_signers(
    entry: &mut SorobanAuthorizationEntry,
    signers: &[(ScVal, &Assertion<'_>)],
    rule: u32,
) -> Result<(), TransferError> {
    let mut entries: Vec<(ScVal, ScVal)> = Vec::with_capacity(signers.len());
    for (signer, assertion) in signers {
        // The host only accepts a compact low-S signature.
        let signature = P256Signature::from_der(assertion.signature_der)
            .map_err(|_| TransferError::InvalidInput)?
            .normalize_s();
        let sig_data = record(vec![
            ("authenticator_data", bytes(assertion.authenticator_data)?),
            ("client_data", bytes(assertion.client_data_json)?),
            ("signature", bytes(&signature.to_bytes())?),
        ])?;
        entries.push((signer.clone(), bytes(&xdr(&sig_data)?)?));
    }
    // A Soroban map must have keys in ascending XDR order, or the host rejects it.
    entries.sort_by(|a, b| sort_key(&a.0).cmp(&sort_key(&b.0)));
    let auth_payload = record(vec![
        ("context_rule_ids", rule_ids(rule, calls(&entry.root_invocation))),
        ("signers", map(entries)?),
    ])?;
    let SorobanCredentials::Address(credentials) = &mut entry.credentials else {
        return Err(TransferError::AuthMismatch);
    };
    credentials.signature = auth_payload;
    Ok(())
}

/// A map key's canonical ordering is its XDR encoding; fall back to empty on the
/// (unreachable) encode error so the comparator stays total.
fn sort_key(value: &ScVal) -> Vec<u8> {
    xdr(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::{SigningKey, signature::Signer};
    use webauthn_rs::prelude::Passkey;

    use super::*;
    use crate::stellar::{Mainnet, TransferRequest};

    #[test]
    fn signatures_become_the_compact_low_s_form_the_host_accepts() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        for message in 0u8..16 {
            let signed: P256Signature = key.sign(&[message]);
            let low = signed.normalize_s();
            let high = P256Signature::from_scalars(low.r(), -low.s()).unwrap();
            for der in [low.to_der(), high.to_der()] {
                let raw = P256Signature::from_der(der.as_bytes()).unwrap().normalize_s();
                assert_eq!(raw.to_bytes(), low.to_bytes());
                assert_eq!(raw.to_bytes().len(), 64);
            }
        }
    }

    /// Read-only: simulates against a real wallet with a made-up signature. The
    /// contract must accept everything (rule, signer, encoding, challenge) and
    /// refuse only the signature maths. Needs HIE_TEST_WALLET (contract
    /// address), HIE_TEST_PASSKEY (credential JSON) and the fee payer vars.
    #[tokio::test]
    #[ignore = "simulates against Stellar mainnet"]
    async fn the_live_wallet_contract_accepts_our_payload_up_to_the_signature() {
        use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
        let wallet = std::env::var("HIE_TEST_WALLET").unwrap();
        let passkey: Passkey =
            serde_json::from_str(&std::env::var("HIE_TEST_PASSKEY").unwrap()).unwrap();
        let mainnet = Mainnet::new(crate::stellar::DEFAULT_MAINNET_RPC_URL).unwrap();
        let destination = mainnet.source_account.clone().unwrap();
        let request = TransferRequest {
            wallet_contract: &wallet,
            destination: &destination,
            amount: 1,
            rule: 0,
        };
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let mut authenticator_data = vec![0u8; 37];
        authenticator_data[32] = 0x05; // user present + verified

        for wrong_challenge in [false, true] {
            let (xdr, mut challenge) = mainnet.prepare_transfer(&request).await.unwrap();
            if wrong_challenge {
                challenge[0] ^= 1;
            }
            let client_data = format!(
                r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://hie.example"}}"#,
                BASE64_URL_SAFE_NO_PAD.encode(challenge)
            );
            let signed: P256Signature = key.sign(b"not the right message");
            let entry = mainnet
                .authorize_transfer(
                    &xdr,
                    &passkey,
                    &Assertion {
                        authenticator_data: &authenticator_data,
                        client_data_json: client_data.as_bytes(),
                        signature_der: signed.to_der().as_bytes(),
                    },
                    0,
                )
                .unwrap();
            println!("--- wrong_challenge={wrong_challenge}");
            assert!(mainnet.sponsor_transfer(&request, entry).await.is_err());
        }
    }
}
