//! Post-quantum (ML-DSA, FIPS 204) backup signer for the smart wallet.
//!
//! Self-custody: the ML-DSA private key is generated and held on the client.
//! The backend only ever sees the public key — to enrol the signer as its own
//! context rule — and a signature, when the backup key is actually used. Both
//! enrolment and use are authorised on-chain by an existing signer, exactly
//! like a passkey: the ML-DSA key signs the *same* 32-byte challenge that
//! [`super::passkey::challenge`] produces, so no new challenge path is added.
//!
//! On-chain the signature is checked by an ML-DSA verifier contract that calls
//! Soroban's native `ml_dsa_65_verify` host function (Protocol 30 / CAP-0087).
//! We use the Bellwether verifier (MIT), which mirrors the OpenZeppelin
//! stellar-accounts v0.8.0 `Verifier` interface. Its data formats, which this
//! module must produce byte-for-byte, are:
//!
//! * **key_data** (stored in the account, 33 bytes): `tag ‖ sha256(public_key)`.
//!   The raw ML-DSA-65 key is 1952 bytes — larger than the account's 256-byte
//!   `MAX_EXTERNAL_KEY_SIZE` — so only a tagged hash commitment is stored.
//! * **sig_data** (supplied per authorization): `public_key ‖ signature`.
//! * **message**: the 32-byte challenge, signed as pure ML-DSA under [`CONTEXT`].
//!
//! Parameter set: ML-DSA-65 (NIST security level 3), the balanced choice.

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use sha2::{Digest, Sha256};
use stellar_xdr::{ScAddress, ScBytes, ScVal, Uint256};

use super::wallet::{WalletError, symbol, vector};

/// ML-DSA-65 public-key length, in bytes (FIPS 204).
pub(crate) const PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
/// ML-DSA-65 signature length, in bytes (FIPS 204).
pub(crate) const SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
/// The parameter-set tag the verifier reads from the first key-data byte.
const ML_DSA_65_TAG: u8 = 65;
/// Key-data length: one tag byte followed by SHA-256 of the public key.
pub(crate) const KEY_DATA_LEN: usize = 33;
/// Per-signature data length: the public key followed by its signature.
pub(crate) const SIG_DATA_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN;

/// The ML-DSA signing context, matched exactly by the on-chain verifier and the
/// client signer. FIPS 204 binds it into the signed data, so it is pure domain
/// separation: a signature made with any other context does not verify here.
pub(crate) const CONTEXT: &[u8] = b"bellwether:oz-smart-account:v1";

/// Build the OpenZeppelin `External` signer for a client-held ML-DSA-65 public
/// key: `[symbol("External"), verifier_address, key_data]`, where `key_data` is
/// the 33-byte `tag ‖ sha256(public_key)` commitment the verifier expects. The
/// returned salt (the signer's stable identity) is `sha256(public_key)`, the
/// same hash embedded in the key data.
#[allow(dead_code)] // wired up by the enrolment endpoint in a later change.
pub(super) fn ml_dsa_signer(
    public_key: &[u8],
    verifier: &ScAddress,
) -> Result<(Uint256, ScVal), WalletError> {
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(WalletError::InvalidMlDsaKey);
    }
    let key_hash: [u8; 32] = Sha256::digest(public_key).into();
    let mut key_data = Vec::with_capacity(KEY_DATA_LEN);
    key_data.push(ML_DSA_65_TAG);
    key_data.extend_from_slice(&key_hash);
    let signer = vector(vec![
        symbol("External"),
        ScVal::Address(verifier.clone()),
        ScVal::Bytes(ScBytes(
            key_data
                .try_into()
                .map_err(|_| WalletError::InvalidMlDsaKey)?,
        )),
    ]);
    Ok((Uint256(key_hash), signer))
}

/// The per-authorization signature data the verifier consumes: the raw public
/// key followed by the raw signature. The verifier re-hashes the key and checks
/// it against the commitment stored in the signer's key data.
#[allow(dead_code)] // wired up by the enrolment/spend endpoints in a later change.
pub(super) fn sig_data(public_key: &[u8], signature: &[u8]) -> Result<Vec<u8>, WalletError> {
    if public_key.len() != PUBLIC_KEY_LEN || signature.len() != SIGNATURE_LEN {
        return Err(WalletError::InvalidMlDsaKey);
    }
    let mut out = Vec::with_capacity(SIG_DATA_LEN);
    out.extend_from_slice(public_key);
    out.extend_from_slice(signature);
    Ok(out)
}

/// Server-side sanity check of a client ML-DSA signature over a wallet
/// `challenge`, before it is attached to an auth entry and broadcast. The
/// on-chain verifier is the source of truth; this only rejects obvious garbage
/// early (wrong length, mismatched key) so a doomed transaction is never paid
/// for. Returns `false` on any size mismatch or verification failure.
#[allow(dead_code)] // wired up by the enrolment/spend endpoints in a later change.
pub(super) fn verify(public_key: &[u8], challenge: &[u8; 32], signature: &[u8]) -> bool {
    let (Ok(pk_bytes), Ok(sig_bytes)): (Result<[u8; PUBLIC_KEY_LEN], _>, Result<[u8; SIGNATURE_LEN], _>) =
        (public_key.try_into(), signature.try_into())
    else {
        return false;
    };
    let Ok(public_key) = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes) else {
        return false;
    };
    public_key.verify(challenge, &sig_bytes, CONTEXT)
}

#[cfg(test)]
mod tests {
    use fips204::traits::{SerDes, Signer};

    use super::*;

    /// A client-generated ML-DSA-65 key signs a 32-byte wallet challenge, and
    /// both our server-side `verify` and the signer/sig-data encodings accept
    /// it — the round trip the client and the on-chain verifier will perform.
    #[test]
    fn ml_dsa_round_trip_and_wire_formats() {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        let challenge = [7u8; 32];
        let signature = sk.try_sign(&challenge, CONTEXT).expect("sign");

        let pk_bytes = pk.into_bytes();
        assert_eq!(pk_bytes.len(), PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), SIGNATURE_LEN);

        // Pre-broadcast check: accept a good signature, reject a tampered one, a
        // wrong-length key, and a signature made under a different context.
        assert!(verify(&pk_bytes, &challenge, &signature));
        let mut bad = signature;
        bad[0] ^= 1;
        assert!(!verify(&pk_bytes, &challenge, &bad));
        assert!(!verify(&pk_bytes[..10], &challenge, &signature));
        let other_ctx = sk.try_sign(&challenge, b"other").expect("sign");
        assert!(!verify(&pk_bytes, &challenge, &other_ctx));

        // key_data = tag ‖ sha256(pubkey), 33 bytes; salt = sha256(pubkey).
        let verifier = ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([9; 32])));
        let (salt, signer) = ml_dsa_signer(&pk_bytes, &verifier).expect("signer");
        let key_hash = <[u8; 32]>::from(Sha256::digest(pk_bytes));
        assert_eq!(salt.0, key_hash);
        let ScVal::Vec(Some(parts)) = signer else { panic!("signer must be a vec") };
        assert_eq!(parts.len(), 3);
        assert!(matches!(&parts[0], ScVal::Symbol(s) if s.to_string() == "External"));
        assert!(matches!(&parts[1], ScVal::Address(a) if *a == verifier));
        let ScVal::Bytes(kd) = &parts[2] else { panic!("key_data must be bytes") };
        assert_eq!(kd.len() as usize, KEY_DATA_LEN);
        assert_eq!(kd.0[0], ML_DSA_65_TAG);
        assert_eq!(&kd.0[1..], &key_hash);

        // sig_data = pubkey ‖ signature.
        let sd = sig_data(&pk_bytes, &signature).expect("sig_data");
        assert_eq!(sd.len(), SIG_DATA_LEN);
        assert_eq!(&sd[..PUBLIC_KEY_LEN], &pk_bytes[..]);
        assert_eq!(&sd[PUBLIC_KEY_LEN..], &signature[..]);

        // Wrong-sized inputs are refused.
        assert!(ml_dsa_signer(&[0u8; 10], &verifier).is_err());
        assert!(sig_data(&[0u8; 10], &signature).is_err());
    }

    /// A verifier contract on Stellar's test network: Bellwether (MIT), from
    /// https://github.com/UranusLin/bellwether. It is not ours.
    const TEST_VERIFIER: &str = "CCJU7FGQ2JBR52OJQM6PDWPN3KV7ETW23WWADGJGG5OGAPK65TDOBZGK";

    /// Stellar itself accepts a signature in the format built here, and refuses
    /// it once a single bit is changed. Needs HIE_TEST_NETWORK=testnet and a
    /// test account in HIE_STELLAR_SOURCE_ACCOUNT / _SECRET. Sends nothing.
    #[tokio::test]
    #[ignore = "uses the Stellar test network"]
    async fn the_test_network_checks_the_backup_key() {
        assert_eq!(std::env::var("HIE_TEST_NETWORK").as_deref(), Ok("testnet"));
        let stellar = super::super::Mainnet::new("https://soroban-testnet.stellar.org").unwrap();
        let verifier = super::super::send::parse_address(TEST_VERIFIER).unwrap();
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        let challenge = [7u8; 32];
        let mut signature = sk.try_sign(&challenge, CONTEXT).expect("sign");
        let public_key = pk.into_bytes();
        let (_, signer) = ml_dsa_signer(&public_key, &verifier).expect("signer");
        let ScVal::Vec(Some(parts)) = signer else { panic!("signer must be a vec") };
        let ask = async |signature: &[u8]| {
            let bytes = |value: Vec<u8>| ScVal::Bytes(ScBytes(value.try_into().unwrap()));
            let ScVal::Symbol(verify) = symbol("verify") else { unreachable!() };
            let args = vec![
                bytes(challenge.to_vec()),
                parts[2].clone(),
                bytes(sig_data(&public_key, signature).unwrap()),
            ];
            stellar.simulate_getter(verifier.clone(), verify, args).await
        };
        assert!(matches!(ask(&signature).await, Ok(ScVal::Bool(true))));
        signature[0] ^= 1;
        assert!(matches!(ask(&signature).await, Err(super::super::TransferError::Rejected)));
    }
}
