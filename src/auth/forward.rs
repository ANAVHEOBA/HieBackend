//! The second step of a payment that carries a memo: Hie's account pays the
//! exchange, or returns the money if the exchange can't be paid.
//!
//! Hie is holding someone's money here, so exactly one payment must go out.
//! Each attempt's hash is stored before it is broadcast, with a
//! compare-and-swap, and the next attempt is only made once the network proves
//! the stored one can't land. Any number of workers may run this at once.

use std::future::Future;

use sqlx::PgPool;
use stellar_xdr::TransactionEnvelope;
use uuid::Uuid;

use crate::stellar::{Fate, Mainnet, PaymentMemo, RecipientCheck, TransferError};

/// Attempts at the exchange before the money goes back to the user.
const TRIES_BEFORE_REFUND: i32 = 6;

pub(super) struct Attempt<T> {
    pub(super) transaction: T,
    pub(super) hash: String,
    pub(super) expires: i64,
}

/// What the second step needs from Stellar. A trait so tests can play the
/// network's part.
pub(super) trait Network: Sync {
    type Tx: Send + Sync;
    fn can_receive(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<bool, TransferError>> + Send;
    fn pay(
        &self,
        address: &str,
        amount: i64,
        memo: PaymentMemo,
    ) -> impl Future<Output = Result<Attempt<Self::Tx>, TransferError>> + Send;
    fn refund(
        &self,
        wallet: &str,
        amount: i64,
    ) -> impl Future<Output = Result<Attempt<Self::Tx>, TransferError>> + Send;
    /// `Rejected` means it can never land; other errors are unknown.
    fn broadcast(&self, tx: &Self::Tx) -> impl Future<Output = Result<(), TransferError>> + Send;
    fn fate(&self, hash: &str, expires: i64) -> impl Future<Output = Fate> + Send;
}

impl Network for Mainnet {
    type Tx = TransactionEnvelope;

    async fn can_receive(&self, address: &str) -> Result<bool, TransferError> {
        Ok(matches!(
            self.check_recipient(address).await?,
            RecipientCheck::Ready | RecipientCheck::NeedsMemo
        ))
    }

    async fn pay(
        &self,
        address: &str,
        amount: i64,
        memo: PaymentMemo,
    ) -> Result<Attempt<Self::Tx>, TransferError> {
        let (transaction, hash, expires) = self.build_memo_payment(address, amount, memo).await?;
        Ok(Attempt { transaction, hash, expires })
    }

    async fn refund(&self, wallet: &str, amount: i64) -> Result<Attempt<Self::Tx>, TransferError> {
        let (transaction, hash, expires) =
            self.build_treasury_transfer(wallet, amount.into()).await?;
        Ok(Attempt { transaction, hash, expires })
    }

    async fn broadcast(&self, tx: &Self::Tx) -> Result<(), TransferError> {
        Mainnet::broadcast(self, tx).await
    }

    async fn fate(&self, hash: &str, expires: i64) -> Fate {
        self.transaction_fate(hash, expires).await
    }
}

#[derive(sqlx::FromRow)]
struct Held {
    sender_wallet: String,
    recipient_wallet: String,
    amount_units: i64,
    memo: String,
    memo_type: String,
    forward_submitted: Option<String>,
    forward_expires: Option<i64>,
    forward_tries: i32,
    refunding: bool,
}

/// Payments Hie is holding the money for.
pub(super) async fn held(pool: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM hie_transfers
         WHERE via_wallet IS NOT NULL AND tx_hash IS NOT NULL AND forward_hash IS NULL
         ORDER BY sent_at LIMIT 50",
    )
    .fetch_all(pool)
    .await
}

/// Take the second step as far as it can go now. Does nothing for a payment
/// that has no second step, or has finished it.
pub(super) async fn advance<N: Network>(
    pool: &PgPool,
    network: &N,
    id: Uuid,
) -> Result<(), sqlx::Error> {
    // Our account is shared, so another transaction can take our place in line.
    for _ in 0..=crate::stellar::SUBMIT_ATTEMPTS {
        let held: Option<Held> = sqlx::query_as(
            "SELECT sender_wallet, recipient_wallet, amount_units, memo, memo_type,
                    forward_submitted, forward_expires, forward_tries, refunding
             FROM hie_transfers
             WHERE id = $1 AND via_wallet IS NOT NULL AND tx_hash IS NOT NULL
               AND forward_hash IS NULL",
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;
        let Some(held) = held else { return Ok(()) };

        if let Some(hash) = &held.forward_submitted {
            match network.fate(hash, held.forward_expires.unwrap_or(i64::MAX)).await {
                Fate::Landed => return finish(pool, id, hash).await,
                Fate::Dead => give_up(pool, id, hash).await?,
                Fate::Unknown => return Ok(()),
            }
            continue;
        }

        let Some(memo) = PaymentMemo::parse(&held.memo, &held.memo_type) else {
            tracing::error!(transfer = %id, "stored memo is unreadable");
            return Ok(());
        };
        let refunding = held.refunding
            || held.forward_tries >= TRIES_BEFORE_REFUND
            || match network.can_receive(&held.recipient_wallet).await {
                Ok(can) => !can,
                Err(_) => return Ok(()), // can't tell; ask again next pass
            };
        let attempt = if refunding {
            network.refund(&held.sender_wallet, held.amount_units).await
        } else {
            network.pay(&held.recipient_wallet, held.amount_units, memo).await
        };
        let attempt = match attempt {
            Ok(attempt) => attempt,
            Err(error) => {
                tracing::warn!(transfer = %id, ?error, refunding, "could not build the second step");
                return Ok(());
            }
        };
        // Only one worker gets past this, and only from the state read above.
        let ours = sqlx::query(
            "UPDATE hie_transfers
             SET forward_submitted = $2, forward_expires = $3, refunding = $4
             WHERE id = $1 AND forward_submitted IS NULL AND forward_hash IS NULL
               AND forward_tries = $5 AND refunding = $6",
        )
        .bind(id)
        .bind(&attempt.hash)
        .bind(attempt.expires)
        .bind(refunding)
        .bind(held.forward_tries)
        .bind(held.refunding)
        .execute(pool)
        .await?
        .rows_affected();
        if ours == 0 {
            return Ok(());
        }
        match network.broadcast(&attempt.transaction).await {
            Ok(()) => return finish(pool, id, &attempt.hash).await,
            Err(TransferError::Rejected) => give_up(pool, id, &attempt.hash).await?,
            Err(_) => return Ok(()), // it may have landed: `fate` decides later
        }
    }
    Ok(())
}

async fn finish(pool: &PgPool, id: Uuid, hash: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE hie_transfers SET forward_hash = $2
         WHERE id = $1 AND forward_submitted = $2 AND forward_hash IS NULL",
    )
    .bind(id)
    .bind(hash)
    .execute(pool)
    .await?;
    Ok(())
}

/// This attempt can never land: make room for another.
async fn give_up(pool: &PgPool, id: Uuid, hash: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE hie_transfers
         SET forward_submitted = NULL, forward_expires = NULL, forward_tries = forward_tries + 1
         WHERE id = $1 AND forward_submitted = $2 AND forward_hash IS NULL",
    )
    .bind(id)
    .bind(hash)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A pretend network. `answers` are what each broadcast reports, in order.
    struct Fake {
        receives: bool,
        answers: Mutex<Vec<Result<(), TransferError>>>,
        fate: Mutex<Fate>,
        sent: Mutex<Vec<String>>,
        built: Mutex<u32>,
    }

    impl Fake {
        fn new(receives: bool, mut answers: Vec<Result<(), TransferError>>) -> Self {
            answers.reverse();
            Self {
                receives,
                answers: Mutex::new(answers),
                fate: Mutex::new(Fate::Unknown),
                sent: Mutex::default(),
                built: Mutex::default(),
            }
        }
        fn attempt(&self, what: String) -> Attempt<String> {
            let mut built = self.built.lock().unwrap();
            *built += 1;
            Attempt { transaction: what, hash: Uuid::new_v4().to_string(), expires: 1 }
        }
        fn sent(&self) -> Vec<String> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl Network for Fake {
        type Tx = String;
        async fn can_receive(&self, _: &str) -> Result<bool, TransferError> {
            Ok(self.receives)
        }
        async fn pay(
            &self,
            to: &str,
            amount: i64,
            memo: PaymentMemo,
        ) -> Result<Attempt<String>, TransferError> {
            Ok(self.attempt(format!("pay {to} {amount} {memo:?}")))
        }
        async fn refund(&self, to: &str, amount: i64) -> Result<Attempt<String>, TransferError> {
            Ok(self.attempt(format!("refund {to} {amount}")))
        }
        async fn broadcast(&self, tx: &String) -> Result<(), TransferError> {
            self.sent.lock().unwrap().push(tx.clone());
            tokio::task::yield_now().await;
            self.answers.lock().unwrap().pop().unwrap_or(Err(TransferError::Rejected))
        }
        async fn fate(&self, _: &str, _: i64) -> Fate {
            *self.fate.lock().unwrap()
        }
    }

    const PAY: &str = "pay GEXCHANGE 5000000 Id(42)";
    const REFUND: &str = "refund CWALLET 5000000";

    /// A payment whose first step has landed (or not).
    async fn payment(pool: &PgPool, landed: bool) -> Uuid {
        let (user, id) = (Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("INSERT INTO users (id) VALUES ($1)").bind(user).execute(pool).await.unwrap();
        sqlx::query(
            "INSERT INTO hie_transfers
               (id, sender_id, sender_wallet, recipient_wallet, amount_units, auth_xdr,
                memo, memo_type, via_wallet, claimed_at, tx_hash, sent_at)
             VALUES ($1, $2, 'CWALLET', 'GEXCHANGE', 5000000, '', '42', 'id', 'GHIE', now(),
                     CASE WHEN $3 THEN $1::text END, now())",
        )
        .bind(id)
        .bind(user)
        .bind(landed)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn state(pool: &PgPool, id: Uuid) -> (bool, bool) {
        sqlx::query_as("SELECT forward_hash IS NOT NULL, refunding FROM hie_transfers WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn pays_the_exchange_once_and_never_before_the_money_arrives(pool: PgPool) {
        let network = Fake::new(true, vec![Ok(()), Ok(())]);
        let early = payment(&pool, false).await;
        advance(&pool, &network, early).await.unwrap();
        assert!(network.sent().is_empty());

        let id = payment(&pool, true).await;
        assert_eq!(held(&pool).await.unwrap(), [id]);
        for _ in 0..3 {
            advance(&pool, &network, id).await.unwrap();
        }
        assert_eq!(network.sent(), [PAY]);
        assert_eq!(state(&pool, id).await, (true, false));
        assert!(held(&pool).await.unwrap().is_empty());
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn many_workers_send_one_payment(pool: PgPool) {
        let network = Fake::new(true, (0..8).map(|_| Err(TransferError::NotConfirmed)).collect());
        let id = payment(&pool, true).await;
        tokio::join!(
            async { advance(&pool, &network, id).await.unwrap() },
            async { advance(&pool, &network, id).await.unwrap() },
            async { advance(&pool, &network, id).await.unwrap() },
            async { advance(&pool, &network, id).await.unwrap() },
        );
        assert_eq!(network.sent(), [PAY]);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn an_unknown_result_is_never_sent_again(pool: PgPool) {
        let network = Fake::new(true, vec![Err(TransferError::NotConfirmed), Ok(())]);
        let id = payment(&pool, true).await;
        for _ in 0..5 {
            advance(&pool, &network, id).await.unwrap();
        }
        assert_eq!(network.sent(), [PAY]);
        assert_eq!(state(&pool, id).await, (false, false));

        // It turns out it had landed.
        *network.fate.lock().unwrap() = Fate::Landed;
        advance(&pool, &network, id).await.unwrap();
        assert_eq!(network.sent(), [PAY]);
        assert_eq!(state(&pool, id).await, (true, false));

        // Another provably can't land any more: only then is it sent again.
        let network = Fake::new(true, vec![Err(TransferError::NetworkUnavailable), Ok(())]);
        let id = payment(&pool, true).await;
        advance(&pool, &network, id).await.unwrap();
        *network.fate.lock().unwrap() = Fate::Dead;
        advance(&pool, &network, id).await.unwrap();
        assert_eq!(network.sent(), [PAY, PAY]);
        assert_eq!(state(&pool, id).await, (true, false));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn money_comes_back_when_the_exchange_cannot_be_paid(pool: PgPool) {
        // It stopped accepting USDC.
        let network = Fake::new(false, vec![Ok(())]);
        let id = payment(&pool, true).await;
        advance(&pool, &network, id).await.unwrap();
        assert_eq!(network.sent(), [REFUND]);
        assert_eq!(state(&pool, id).await, (true, true));

        // Every attempt is refused.
        let mut answers: Vec<_> =
            (0..TRIES_BEFORE_REFUND).map(|_| Err(TransferError::Rejected)).collect();
        answers.push(Err(TransferError::NotConfirmed));
        let network = Fake::new(true, answers);
        let id = payment(&pool, true).await;
        for _ in 0..5 {
            advance(&pool, &network, id).await.unwrap();
        }
        let sent = network.sent();
        assert_eq!(sent.len(), TRIES_BEFORE_REFUND as usize + 1);
        assert_eq!(sent.last().unwrap(), REFUND);
        // The refund's result is unknown, so neither it nor the payment repeats.
        assert_eq!(state(&pool, id).await, (false, true));
    }
}
