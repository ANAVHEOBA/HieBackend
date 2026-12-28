-- Deposit keys move to standard derivation from the master mnemonic:
-- BIP-44 m/44'/60'/0'/0/{index} for EVM, SLIP-0010 hardened paths for
-- Solana (501'), Sui (784') and Aptos (637'). Each user gets a stable
-- integer index; previously derived (non-standard) addresses are
-- dropped and re-issued on next request.
ALTER TABLE users ADD COLUMN deposit_index INT GENERATED ALWAYS AS IDENTITY;
DELETE FROM base_deposit_addresses;
DELETE FROM alt_deposit_addresses;
