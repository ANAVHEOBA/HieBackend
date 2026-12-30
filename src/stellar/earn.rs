//! Earn: a wallet lends its USDC to Blend, a lending pool on Stellar, and takes
//! it back with interest whenever it likes.
//!
//! The pool keeps the savings under the wallet's own address, so only the
//! wallet's owner can take them out, and Hie never holds them. We only ever
//! *supply*, never use the savings as collateral, so nothing can be borrowed
//! against them, and taking them out never depends on Blend's price feed.

use stellar_xdr::{
    ContractDataDurability, InvokeContractArgs, LedgerEntryData, LedgerKey, LedgerKeyContractData,
    ScAddress, ScSymbol, ScVal, SorobanAuthorizationEntry, TransactionEnvelope,
};

use super::{
    Mainnet, RPC_TIMEOUT,
    family::record,
    network,
    send::{
        TransferError, balance_in, balance_key, i128_from, i128_scval, parse_address, rpc_error,
        transfer_args, transfer_symbol, usdc_contract,
    },
    wallet::{map_field, symbol, vector},
};

// Blend's request types.
const SUPPLY: u32 = 0;
const WITHDRAW: u32 = 1;
/// More than anyone has. The pool gives back what there is, to the last unit,
/// so interest earned meanwhile isn't left behind.
const EVERYTHING: i128 = i64::MAX as i128;

/// Blend's rates have 7 decimals and its token price 12.
const ONE: i128 = 10_000_000;
const PRICE_ONE: i128 = 1_000_000_000_000;
const YEAR_SECONDS: i128 = 31_536_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum EarnMove {
    Deposit(i128),
    Withdraw(i128),
    WithdrawEverything,
}

/// A wallet's savings and the pool they are in, at one moment.
#[derive(Debug, PartialEq)]
pub(crate) struct Savings {
    /// What is in the pool, with interest up to now.
    pub value: i128,
    /// USDC still in the wallet.
    pub wallet: i128,
    /// Interest over a year at today's rate, before compounding. 7 decimals.
    pub rate: i128,
    /// What the pool could pay out now. The rest is lent out.
    pub free: i128,
    /// What it could still take in. 0 while it is closed to new money.
    pub room: i128,
    /// The network's latest ledger, for `prepare_earn`.
    pub ledger: u32,
}

fn uint(value: &ScVal, key: &str) -> Option<i128> {
    match map_field(value, key)? {
        ScVal::U32(number) => Some((*number).into()),
        ScVal::U64(number) => Some((*number).into()),
        ScVal::I128(parts) => Some(i128_from(parts)),
        _ => None,
    }
}

fn up(value: i128, times: i128, over: i128) -> i128 {
    (value * times + over - 1) / over
}

/// What borrowers pay a year, with 7 decimals: Blend's `calc_accrual`.
fn borrow_rate(config: &ScVal, modifier: i128, used: i128) -> Option<i128> {
    const STEEP: i128 = 9_500_000;
    let target = uint(config, "util")?;
    let (base, one, two) = (uint(config, "r_base")?, uint(config, "r_one")?, uint(config, "r_two")?);
    Some(if used <= target {
        up(up(up(used, ONE, target.max(1)), one, ONE) + base, modifier, ONE)
    } else if used <= STEEP {
        up(up(up(used - target, ONE, STEEP - target), two, ONE) + one + base, modifier, ONE)
    } else {
        up(up(used - STEEP, ONE, ONE - STEEP), uint(config, "r_three")?, ONE)
            + up(modifier, two + one + base, ONE)
    })
}

/// Work out the savings from what the pool stores. The pool only adds interest
/// when somebody uses it, so add what has built up since, as it would.
fn savings(
    pool: &ScVal,
    config: &ScVal,
    data: &ScVal,
    positions: Option<&ScVal>,
    wallet: i128,
    now: i64,
    ledger: u32,
) -> Option<Savings> {
    let (price, supply) = (uint(data, "b_rate")?, uint(data, "b_supply")?);
    let supplied = supply * price / PRICE_ONE;
    let borrowed = up(uint(data, "d_supply")?, uint(data, "d_rate")?, PRICE_ONE);
    let used = if supplied == 0 { 0 } else { up(borrowed, ONE, supplied).min(ONE) };
    let rate = borrow_rate(config, uint(data, "ir_mod")?, used)? * used / ONE
        * (ONE - uint(pool, "bstop_rate")?)
        / ONE;

    let index = match map_field(config, "index")? {
        ScVal::U32(index) => ScVal::U32(*index),
        _ => return None,
    };
    let tokens = match positions.and_then(|positions| map_field(positions, "supply")) {
        Some(ScVal::Map(Some(held))) => held
            .iter()
            .find(|entry| entry.key == index)
            .and_then(|entry| match &entry.val {
                ScVal::I128(parts) => Some(i128_from(parts)),
                _ => None,
            })
            .unwrap_or(0),
        _ => 0,
    };
    let value = tokens * price / PRICE_ONE;
    let seconds = (i128::from(now) - uint(data, "last_time")?).max(0);

    // 4 and up is frozen: nobody can add, everybody can take out.
    let open = uint(pool, "status")? <= 3
        && matches!(map_field(config, "enabled")?, ScVal::Bool(true));
    Some(Savings {
        value: value + value * rate / ONE * seconds / YEAR_SECONDS,
        wallet,
        rate,
        // While anything is lent out, the pool refuses to be emptied to the
        // last unit.
        free: if borrowed == 0 { supplied } else { (supplied - borrowed - 1).max(0) },
        room: if open { (uint(config, "supply_cap")? - supplied).max(0) } else { 0 },
        ledger,
    })
}

fn pool_key(pool: &ScAddress, key: ScVal) -> LedgerKey {
    LedgerKey::ContractData(LedgerKeyContractData {
        contract: pool.clone(),
        key,
        durability: ContractDataDurability::Persistent,
    })
}

fn stored(entry: &LedgerEntryData) -> Option<&ScVal> {
    match entry {
        LedgerEntryData::ContractData(data) => Some(&data.val),
        _ => None,
    }
}

/// The call to the pool, and the payment it makes from the wallet, if any.
fn pool_call(
    wallet: &ScAddress,
    change: EarnMove,
) -> Result<(InvokeContractArgs, Vec<InvokeContractArgs>), TransferError> {
    let pool = parse_address(network().earn_pool)?;
    let usdc = usdc_contract()?;
    let (kind, amount) = match change {
        EarnMove::Deposit(amount) => (SUPPLY, amount),
        EarnMove::Withdraw(amount) => (WITHDRAW, amount),
        EarnMove::WithdrawEverything => (WITHDRAW, EVERYTHING),
    };
    if amount <= 0 {
        return Err(TransferError::InvalidInput);
    }
    let request = record(vec![
        (symbol("address"), ScVal::Address(usdc.clone())),
        (symbol("amount"), i128_scval(amount)),
        (symbol("request_type"), ScVal::U32(kind)),
    ])?;
    let me = ScVal::Address(wallet.clone());
    let call = InvokeContractArgs {
        contract_address: pool.clone(),
        function_name: ScSymbol("submit".try_into().expect("short symbol")),
        // Whose savings, who pays, who is paid: always the wallet itself.
        args: vec![me.clone(), me.clone(), me, vector(vec![request])]
            .try_into()
            .expect("four arguments"),
    };
    let payment = matches!(change, EarnMove::Deposit(_)).then(|| InvokeContractArgs {
        contract_address: usdc,
        function_name: transfer_symbol(),
        args: transfer_args(wallet, &pool, amount).to_vec().try_into().expect("three arguments"),
    });
    Ok((call, payment.into_iter().collect()))
}

impl Mainnet {
    /// The wallet's savings, balance and today's rate, in one request.
    pub(crate) async fn savings_of(&self, wallet: &str) -> Result<Savings, TransferError> {
        let wallet = parse_address(wallet)?;
        let pool = parse_address(network().earn_pool)?;
        let usdc = ScVal::Address(usdc_contract()?);
        let keys = [
            pool_key(&pool, ScVal::LedgerKeyContractInstance),
            pool_key(&pool, vector(vec![symbol("ResConfig"), usdc.clone()])),
            pool_key(&pool, vector(vec![symbol("ResData"), usdc])),
            pool_key(&pool, vector(vec![symbol("Positions"), ScVal::Address(wallet.clone())])),
            balance_key(wallet)?,
        ];
        let ledger = tokio::time::timeout(RPC_TIMEOUT, self.rpc.get_full_ledger_entries(&keys))
            .await
            .map_err(|_| TransferError::NetworkUnavailable)?
            .map_err(rpc_error)?;
        let find = |key: &LedgerKey| {
            ledger.entries.iter().find(|entry| &entry.key == key).map(|entry| &entry.val)
        };
        let settings = match find(&keys[0]).and_then(stored) {
            Some(ScVal::ContractInstance(instance)) => instance
                .storage
                .as_ref()
                .and_then(|storage| storage.iter().find(|entry| entry.key == symbol("Config")))
                .map(|entry| &entry.val),
            _ => None,
        };
        let latest =
            u32::try_from(ledger.latest_ledger).map_err(|_| TransferError::NetworkUnavailable)?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let (Some(settings), Some(config), Some(data)) =
            (settings, find(&keys[1]).and_then(stored), find(&keys[2]).and_then(stored))
        else {
            tracing::warn!("the earn pool's state is missing");
            return Err(TransferError::NetworkUnavailable);
        };
        let positions = find(&keys[3]).and_then(stored);
        let balance = find(&keys[4]).map_or(0, balance_in);
        savings(settings, config, data, positions, balance, now, latest).ok_or_else(|| {
            tracing::warn!("the earn pool's state is not what we expect");
            TransferError::NetworkUnavailable
        })
    }

    /// The approval for `change`. `ledger` is the latest, which `savings_of`
    /// already brought, so this needn't ask the network.
    pub(crate) fn prepare_earn(
        &self,
        wallet: &str,
        change: EarnMove,
        ledger: u32,
    ) -> Result<(String, [u8; 32]), TransferError> {
        let (call, payment) = pool_call(&parse_address(wallet)?, change)?;
        self.prepare_wallet_calls(wallet, call, &payment, ledger)
    }

    /// Check the approval is for exactly this move, try it out, and return the
    /// sponsored transaction and its hash. Nothing is sent.
    pub(crate) async fn sponsor_earn(
        &self,
        wallet: &str,
        change: EarnMove,
        entry: SorobanAuthorizationEntry,
    ) -> Result<(TransactionEnvelope, String), TransferError> {
        let wallet = parse_address(wallet)?;
        let (call, payment) = pool_call(&wallet, change)?;
        self.sponsor_wallet_calls(wallet, call, &payment, entry, "earn").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(values: &[(&str, ScVal)]) -> ScVal {
        record(values.iter().map(|(key, val)| (symbol(key), val.clone())).collect()).unwrap()
    }

    fn config(enabled: bool) -> ScVal {
        fields(&[
            ("index", ScVal::U32(1)), ("util", ScVal::U32(8_000_000)),
            ("r_base", ScVal::U32(300_000)), ("r_one", ScVal::U32(400_000)),
            ("r_two", ScVal::U32(1_200_000)), ("r_three", ScVal::U32(50_000_000)),
            ("supply_cap", i128_scval(10_000_000_000_000_000)), ("enabled", ScVal::Bool(enabled)),
        ])
    }

    /// The real pool's numbers on 30 December 2026.
    fn data() -> ScVal {
        fields(&[
            ("b_rate", i128_scval(1_016_959_881_571)), ("b_supply", i128_scval(279_659_001_625_122)),
            ("d_rate", i128_scval(1_023_295_016_423)), ("d_supply", i128_scval(232_698_592_767_328)),
            ("ir_mod", i128_scval(6_924_660)), ("last_time", ScVal::U64(1_798_661_843)),
        ])
    }

    fn pool(status: u32) -> ScVal {
        fields(&[("bstop_rate", ScVal::U32(2_000_000)), ("status", ScVal::U32(status))])
    }

    fn holding(index: u32, tokens: i128) -> ScVal {
        let held = record(vec![(ScVal::U32(index), i128_scval(tokens))]).unwrap();
        fields(&[("supply", held)])
    }

    #[test]
    fn savings_match_blends_own_numbers_and_grow() {
        let at = |seconds: i64, tokens: i128| {
            savings(&pool(0), &config(true), &data(), Some(&holding(1, tokens)), 5, 1_798_661_843 + seconds, 1).unwrap()
        };
        let now = at(0, 1_000_000_000);
        assert_eq!(now.value, 1_016_959_881);
        assert_eq!(now.wallet, 5);
        // 4.63%, as DefiLlama and Blend's site had it that day.
        assert!((460_000..465_000).contains(&now.rate), "{}", now.rate);
        assert!((46_000_000_000_000..46_500_000_000_000).contains(&now.free), "{}", now.free);
        let later = at(YEAR_SECONDS as i64, 1_000_000_000);
        assert_eq!(later.value - now.value, now.value * now.rate / ONE);
        // A clock behind the network's never shrinks it.
        assert_eq!(at(-60, 1_000_000_000).value, now.value);
    }

    #[test]
    fn a_frozen_pool_takes_nothing_new_but_still_shows_savings() {
        let see = |status, enabled, held: Option<&ScVal>| {
            savings(&pool(status), &config(enabled), &data(), held, 0, 1_798_661_843, 1).unwrap()
        };
        let mine = holding(1, 1_000_000_000);
        for (status, enabled) in [(4, true), (5, true), (6, true), (0, false)] {
            let seen = see(status, enabled, Some(&mine));
            assert_eq!((seen.room, seen.value), (0, 1_016_959_881));
        }
        assert!(see(3, true, None).room > 0);
        // Someone else's asset, or nothing at all.
        assert_eq!(see(0, true, Some(&holding(0, 9))).value, 0);
        assert_eq!(see(0, true, None).value, 0);
    }

    #[test]
    fn the_only_saver_can_take_out_every_unit() {
        let unlent = fields(&[
            ("b_rate", i128_scval(PRICE_ONE)), ("b_supply", i128_scval(50)), ("d_rate", i128_scval(PRICE_ONE)),
            ("d_supply", i128_scval(0)), ("ir_mod", i128_scval(ONE)), ("last_time", ScVal::U64(0)),
        ]);
        let seen = savings(&pool(0), &config(true), &unlent, Some(&holding(1, 50)), 0, 1_000_000, 1).unwrap();
        assert_eq!((seen.value, seen.free, seen.rate), (50, 50, 0));
    }

    #[test]
    fn rates_follow_blends_curve_at_every_level() {
        for (used, rate) in [(0, 300_000), (4_000_000, 500_000), (8_000_000, 700_000), (9_500_000, 1_900_000), (10_000_000, 51_900_000)] {
            assert_eq!(borrow_rate(&config(true), ONE, used).unwrap(), rate, "{used}");
        }
    }

    #[test]
    fn only_a_deposit_pays_out_of_the_wallet() {
        let wallet = ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([7; 32])));
        let (call, paid) = pool_call(&wallet, EarnMove::Deposit(50)).unwrap();
        assert_eq!(paid.len(), 1);
        assert_eq!(paid[0].args[1], ScVal::Address(call.contract_address));
        assert_eq!(paid[0].args[2], i128_scval(50));
        for take in [EarnMove::Withdraw(50), EarnMove::WithdrawEverything] {
            let (call, paid) = pool_call(&wallet, take).unwrap();
            assert!(paid.is_empty());
            assert!(call.args[..3].iter().all(|who| who == &ScVal::Address(wallet.clone())));
        }
        assert!(pool_call(&wallet, EarnMove::Deposit(0)).is_err());
    }

    /// Reads only.
    #[tokio::test]
    #[ignore = "reads Stellar mainnet"]
    async fn the_real_pool_can_be_read() {
        let mainnet = Mainnet::new(crate::stellar::DEFAULT_MAINNET_RPC_URL).unwrap();
        let started = std::time::Instant::now();
        let seen = mainnet.savings_of("CCL3WITWFFXIHV2I52ECV5DPIEOFSTU3PBPR53ILPLF2IP5KHECXRUTY").await.unwrap();
        println!("{} ms {seen:?}", started.elapsed().as_millis());
        assert!((1_000..5_000_000).contains(&seen.rate));
        assert!(seen.free > 0 && seen.room > 0);
    }
}
