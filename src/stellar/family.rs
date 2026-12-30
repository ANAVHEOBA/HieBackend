//! Family access: a second person may take USDC from a wallet, up to a limit.
//!
//! The member's passkeys go in their own rule on the owner's wallet. The rule
//! only covers the USDC contract, and OpenZeppelin's spending-limit policy is
//! attached to it, so the limit is kept by the network and not by us. Because
//! the rule has a policy, any ONE of its passkeys is enough; they share the
//! limit. (Without a policy a rule needs all of them, see `reconfig`.)

use stellar_xdr::{
    ContractDataDurability, InvokeContractArgs, LedgerEntryData, LedgerKey, LedgerKeyContractData,
    ScAddress, ScMap, ScMapEntry, ScString, ScSymbol, ScVal, SorobanAuthorizationEntry,
    TransactionEnvelope,
};
use webauthn_rs::prelude::Passkey;

use super::{
    Mainnet, RPC_TIMEOUT, network,
    send::{
        TransferError, add_context_rule_symbol, balance_in, balance_key, i128_from, i128_scval,
        parse_address, rpc_error, usdc_contract,
    },
    wallet::{map_field, passkey_signer, symbol, vector},
};

/// Anyone can read a wallet's rules, so this never says who the person is.
const RULE_NAME: &str = "family";
/// Ledgers close every 5 seconds.
pub(crate) const LEDGERS_PER_DAY: u32 = 17_280;
pub(crate) const SECONDS_PER_LEDGER: i64 = 5;

/// A change to who may take money, for the wallet's owner to approve.
pub(crate) enum FamilyCall<'a> {
    Add { passkeys: &'a [Passkey], limit: i128, period_days: u32 },
    /// Keeps what was already spent, unlike removing and adding again.
    SetLimit { rule: u32, limit: i128 },
    AddPasskeys { rule: u32, passkeys: &'a [Passkey] },
    Remove { rule: u32 },
}

/// What a member's rule allows right now, read from the network.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Allowance {
    pub limit: i128,
    pub spent: i128,
    /// Ledgers until the oldest payment stops counting, if there is one.
    pub frees_in: Option<u32>,
}

impl Allowance {
    pub(crate) fn remaining(&self) -> i128 {
        (self.limit - self.spent).max(0)
    }
}

pub(crate) struct FamilyFunds {
    pub allowance: Option<Allowance>,
    /// USDC in the owner's wallet.
    pub balance: i128,
}

fn name(function: &str) -> ScSymbol {
    ScSymbol(function.try_into().expect("short symbol"))
}

pub(super) fn record(fields: Vec<(ScVal, ScVal)>) -> Result<ScVal, TransferError> {
    let entries: Vec<_> = fields.into_iter().map(|(key, val)| ScMapEntry { key, val }).collect();
    Ok(ScVal::Map(Some(ScMap(
        entries.try_into().map_err(|_| TransferError::InvalidInput)?,
    ))))
}

fn rule_name() -> ScVal {
    ScVal::String(ScString(RULE_NAME.try_into().expect("short name")))
}

/// Only calls to the USDC contract.
pub(super) fn usdc_only() -> Result<ScVal, TransferError> {
    Ok(vector(vec![symbol("CallContract"), ScVal::Address(usdc_contract()?)]))
}

pub(super) fn policy() -> Result<ScAddress, TransferError> {
    parse_address(network().spending_limit)
}

/// Where the policy keeps the limit and spending of one rule.
fn allowance_key(wallet: ScAddress, rule: u32) -> Result<LedgerKey, TransferError> {
    Ok(LedgerKey::ContractData(LedgerKeyContractData {
        contract: policy()?,
        key: vector(vec![
            symbol("AccountContext"),
            ScVal::Address(wallet),
            ScVal::U32(rule),
        ]),
        durability: ContractDataDurability::Persistent,
    }))
}

/// The policy's own arithmetic: a payment counts until it is a full period old.
fn allowance_in(entry: &LedgerEntryData, latest_ledger: u32) -> Option<Allowance> {
    let LedgerEntryData::ContractData(data) = entry else {
        return None;
    };
    let ScVal::I128(limit) = map_field(&data.val, "spending_limit")? else {
        return None;
    };
    let ScVal::U32(period) = map_field(&data.val, "period_ledgers")? else {
        return None;
    };
    let ScVal::Vec(Some(history)) = map_field(&data.val, "spending_history")? else {
        return None;
    };
    let cutoff = latest_ledger.saturating_sub(*period);
    let mut allowance = Allowance { limit: i128_from(limit), spent: 0, frees_in: None };
    for payment in history.iter() {
        let ScVal::I128(amount) = map_field(payment, "amount")? else {
            return None;
        };
        let ScVal::U32(at) = map_field(payment, "ledger_sequence")? else {
            return None;
        };
        if *at > cutoff {
            allowance.spent += i128_from(amount);
            allowance.frees_in.get_or_insert(at - cutoff);
        }
    }
    Some(allowance)
}

impl Mainnet {
    fn signers(&self, passkeys: &[Passkey]) -> Result<ScVal, TransferError> {
        let signers = passkeys
            .iter()
            .map(|passkey| {
                passkey_signer(passkey, &self.deployment.verifier_address)
                    .map(|(_, signer)| signer)
                    .map_err(|_| TransferError::InvalidInput)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if signers.is_empty() {
            return Err(TransferError::InvalidInput);
        }
        Ok(vector(signers))
    }

    fn family_call(
        &self,
        wallet: &ScAddress,
        call: &FamilyCall<'_>,
    ) -> Result<InvokeContractArgs, TransferError> {
        let (contract_address, function_name, args) = match call {
            FamilyCall::Add { passkeys, limit, period_days } => {
                let limits = record(vec![
                    (symbol("period_ledgers"), ScVal::U32(period_days * LEDGERS_PER_DAY)),
                    (symbol("spending_limit"), i128_scval(*limit)),
                ])?;
                (
                    wallet.clone(),
                    add_context_rule_symbol(),
                    vec![
                        usdc_only()?,
                        rule_name(),
                        ScVal::Void, // no end date
                        self.signers(passkeys)?,
                        record(vec![(ScVal::Address(policy()?), limits)])?,
                    ],
                )
            }
            FamilyCall::SetLimit { rule, limit } => (
                policy()?,
                name("set_spending_limit"),
                vec![
                    i128_scval(*limit),
                    // The policy wants the whole rule but only looks at its id,
                    // so the lists are left empty.
                    record(vec![
                        (symbol("context_type"), usdc_only()?),
                        (symbol("id"), ScVal::U32(*rule)),
                        (symbol("name"), rule_name()),
                        (symbol("policies"), vector(vec![])),
                        (symbol("policy_ids"), vector(vec![])),
                        (symbol("signer_ids"), vector(vec![])),
                        (symbol("signers"), vector(vec![])),
                        (symbol("valid_until"), ScVal::Void),
                    ])?,
                    ScVal::Address(wallet.clone()),
                ],
            ),
            FamilyCall::AddPasskeys { rule, passkeys } => (
                wallet.clone(),
                name("batch_add_signer"),
                vec![ScVal::U32(*rule), self.signers(passkeys)?],
            ),
            FamilyCall::Remove { rule } => (
                wallet.clone(),
                name("remove_context_rule"),
                vec![ScVal::U32(*rule)],
            ),
        };
        Ok(InvokeContractArgs {
            contract_address,
            function_name,
            args: args.try_into().map_err(|_| TransferError::InvalidInput)?,
        })
    }

    pub(crate) async fn prepare_family_call(
        &self,
        wallet: &str,
        call: &FamilyCall<'_>,
    ) -> Result<(String, [u8; 32]), TransferError> {
        let args = self.family_call(&parse_address(wallet)?, call)?;
        self.prepare_wallet_call(wallet, args).await
    }

    /// Check the owner's approval is for exactly this change, try it out, and
    /// return the sponsored transaction and its hash. Nothing is sent.
    pub(crate) async fn sponsor_family_call(
        &self,
        wallet: &str,
        call: &FamilyCall<'_>,
        entry: SorobanAuthorizationEntry,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let wallet = parse_address(wallet)?;
        let args = self.family_call(&wallet, call)?;
        self.sponsor_wallet_call(wallet, args, entry, "family").await
    }

    /// Limits and balances for several `(wallet, rule)` pairs, and the latest
    /// ledger, all in one request.
    pub(crate) async fn family_funds(
        &self,
        members: &[(&str, u32)],
    ) -> Result<(Vec<FamilyFunds>, u32), TransferError> {
        let mut keys = Vec::with_capacity(members.len() * 2);
        for (wallet, rule) in members {
            let wallet = parse_address(wallet)?;
            keys.push(allowance_key(wallet.clone(), *rule)?);
            keys.push(balance_key(wallet)?);
        }
        // The same wallet can be here twice; the network wants each key once.
        let mut asked: Vec<LedgerKey> = Vec::with_capacity(keys.len());
        for key in &keys {
            if !asked.contains(key) {
                asked.push(key.clone());
            }
        }
        let ledger = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_full_ledger_entries(&asked))
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
            .map_err(rpc_error)?;
        let latest =
            u32::try_from(ledger.latest_ledger).map_err(|_| TransferError::NetworkUnavailable)?;
        let find = |key: &LedgerKey| {
            ledger.entries.iter().find(|entry| &entry.key == key).map(|entry| &entry.val)
        };
        let funds = keys
            .chunks(2)
            .map(|pair| FamilyFunds {
                allowance: find(&pair[0]).and_then(|entry| allowance_in(entry, latest)),
                balance: find(&pair[1]).map_or(0, balance_in),
            })
            .collect();
        Ok((funds, latest))
    }

    /// The number the wallet gave the rule that transaction `hash` added. None
    /// when no server can show the transaction yet.
    pub(crate) async fn added_rule(&self, hash: &str) -> Option<u32> {
        let hash = hash.parse().ok()?;
        for rpc in std::iter::once(&self.rpc).chain(&self.mirrors) {
            let seen = tokio::time::timeout(RPC_TIMEOUT, rpc.get_transaction(&hash)).await;
            if let Ok(Ok(found)) = seen
                && let Some(meta) = &found.result_meta
                && let Ok(rule) = return_value(meta)
                && let Some(ScVal::U32(id)) = map_field(rule, "id")
            {
                return Some(*id);
            }
        }
        None
    }
}

fn return_value(meta: &stellar_xdr::TransactionMeta) -> Result<&ScVal, TransferError> {
    use stellar_xdr::TransactionMeta;
    match meta {
        TransactionMeta::V3(meta) => meta.soroban_meta.as_ref().map(|soroban| &soroban.return_value),
        TransactionMeta::V4(meta) => {
            meta.soroban_meta.as_ref().and_then(|soroban| soroban.return_value.as_ref())
        }
        _ => None,
    }
    .ok_or(TransferError::NotConfirmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{ContractDataEntry, ExtensionPoint};

    fn spending(limit: i128, period: u32, payments: &[(i128, u32)]) -> LedgerEntryData {
        let history = payments
            .iter()
            .map(|(amount, at)| {
                record(vec![
                    (symbol("amount"), i128_scval(*amount)),
                    (symbol("ledger_sequence"), ScVal::U32(*at)),
                ])
                .unwrap()
            })
            .collect();
        LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: policy().unwrap(),
            key: ScVal::Void,
            durability: ContractDataDurability::Persistent,
            val: record(vec![
                (symbol("cached_total_spent"), i128_scval(0)),
                (symbol("period_ledgers"), ScVal::U32(period)),
                (symbol("spending_history"), vector(history)),
                (symbol("spending_limit"), i128_scval(limit)),
            ])
            .unwrap(),
        })
    }

    #[test]
    fn a_payment_counts_until_it_is_a_full_period_old() {
        let entry = spending(50, 100, &[(10, 900), (15, 901), (5, 990)]);
        // At ledger 1000 the payment from 900 has just stopped counting.
        let now = allowance_in(&entry, 1000).unwrap();
        assert_eq!(now, Allowance { limit: 50, spent: 20, frees_in: Some(1) });
        assert_eq!(now.remaining(), 30);
        assert_eq!(allowance_in(&entry, 999).unwrap().spent, 30);
        let later = allowance_in(&entry, 5000).unwrap();
        assert_eq!((later.spent, later.frees_in), (0, None));
    }

    #[test]
    fn lowering_the_limit_below_what_was_spent_leaves_nothing_not_less() {
        assert_eq!(allowance_in(&spending(10, 100, &[(40, 990)]), 1000).unwrap().remaining(), 0);
    }
}
