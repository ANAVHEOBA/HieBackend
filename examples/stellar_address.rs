//! Offline lookup of the first Stellar public address for an English BIP-39 wallet.
use std::fs;

use anyhow::{Context, bail, ensure};
use bip39::{Language, Mnemonic};
use ed25519_dalek_bip32::{DerivationPath, ExtendedSigningKey};
use stellar_xdr::{PublicKey, Uint256};
use zeroize::Zeroizing;

fn public_address(words: &str) -> anyhow::Result<PublicKey> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, words).map_err(|_| {
        anyhow::anyhow!("Invalid English recovery phrase. Check the words and order privately.")
    })?;
    let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
    let path: DerivationPath = "m/44'/148'/0'".parse()?;
    let account = ExtendedSigningKey::from_seed(seed.as_slice())?.derive(&path)?;
    Ok(PublicKey::PublicKeyTypeEd25519(Uint256(
        account.verifying_key().to_bytes(),
    )))
}

fn wallet_words(contents: &str) -> anyhow::Result<&str> {
    // Only this offline tool recognizes the commented wallet entry.
    let mut entries = contents.lines().filter_map(|line| {
        let line = line.trim_start();
        let line = line.strip_prefix('#').unwrap_or(line).trim_start();
        let (key, value) = line.split_once('=')?;
        (key.trim() == "12_WORD_PHRASE").then_some(value.trim())
    });
    let entry = entries.next().context("Missing 12_WORD_PHRASE in .env")?;
    ensure!(entries.next().is_none(), "Duplicate 12_WORD_PHRASE entries");
    let words = entry.split('#').next().unwrap_or_default().trim();
    let words = words.trim_matches(['\'', '"']);
    ensure!(
        words.split_whitespace().count() == 12,
        "Expected 12 words in the local wallet entry."
    );
    Ok(words)
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let address = match (args.next(), args.next()) {
        (None, None) => {
            let words = Zeroizing::new(
                rpassword::prompt_password("Recovery words (hidden, local lookup only): ")
                    .context("Open an interactive terminal to enter the recovery phrase")?,
            );
            public_address(&words)?
        }
        (Some(flag), None) if flag == "--from-env" => {
            let contents =
                Zeroizing::new(fs::read_to_string(".env").context("Could not open .env")?);
            public_address(wallet_words(&contents)?)?
        }
        _ => bail!("Usage: stellar_address [--from-env]"),
    };
    println!("{address}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_sep5_first_stellar_address() {
        // Public SEP-5 test vector with 128 bits of zero entropy.
        let example = Mnemonic::from_entropy(&[0; 16]).unwrap();
        let address = public_address(&example.to_string()).unwrap();
        assert_eq!(
            address.to_string(),
            "GB3JDWCQJCWMJ3IILWIGDTQJJC5567PGVEVXSCVPEQOTDN64VJBDQBYX"
        );
    }

    #[test]
    fn reads_one_wallet_entry_and_rejects_ambiguous_input() {
        let words = Mnemonic::from_entropy(&[0; 16]).unwrap().to_string();
        for prefix in ["", "# "] {
            let fixture = format!("UNRELATED=other\n{prefix}12_WORD_PHRASE=\"{words}\"\n");
            assert_eq!(wallet_words(&fixture).unwrap(), words);
            assert!(wallet_words(&fixture.repeat(2)).is_err());
        }
        assert!(wallet_words("12_WORD_PHRASE=short").is_err());
        assert!(wallet_words("OTHER=empty").is_err());
    }
}
