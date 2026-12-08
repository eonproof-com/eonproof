//! Replacing a waiting transaction with one that pays more: how a payment
//! sent with too low a fee is raised, or withdrawn. It is the pool's
//! business only; a block holds one transaction per number either way.

use eonproof_core::chain::{Added, Chain};
use eonproof_core::hash::tagged;
use eonproof_core::mempool::{Mempool, MempoolError};
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{AccountKey, Address, Scheme, SecretKey};
use eonproof_core::state::{Account, State, min_fee};
use eonproof_core::tx::Tx;
use std::sync::Arc;

const T0: u64 = 1_800_000_000;

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

fn key() -> (SecretKey, Arc<AccountKey>) {
    let secret = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let public: AccountKey = secret.public_key().unwrap().into();
    (secret, Arc::new(public))
}

struct Setup {
    p: ChainParams,
    secret: SecretKey,
    a: Address,
    state: State,
    pool: Mempool,
}

/// An account with `coins`, already registered, and an empty pool.
fn setup(coins: u64) -> Setup {
    let p = ChainParams::dev(T0);
    let (secret, public) = key();
    let a = public.address();
    let mut state = State::new();
    state.set(a, Account { balance: coins * COIN, nonce: 0, key: Some(public) });
    let pool = Mempool::new(p.clone(), 8 << 20);
    Setup { p, secret, a, state, pool }
}

impl Setup {
    fn pay(&self, nonce: u64, fee: u64, to: Address, amount: u64) -> Tx {
        Tx::transfer(self.p.chain_id, &self.secret, self.a, nonce, fee, to, amount, false).unwrap()
    }

    /// The least a transaction of this size may pay at all.
    fn floor(&self, tx: &Tx) -> u64 {
        min_fee(&self.p, tx.encoded_len())
    }

    /// What the pool says it holds must be what it holds.
    fn check_books(&self) {
        let ids = self.pool.ids_by_sender();
        assert_eq!(ids.len(), self.pool.len());
        let bytes: usize = ids.iter().map(|id| self.pool.get(id).unwrap().encoded_len()).sum();
        assert_eq!(bytes, self.pool.bytes());
    }
}

#[test]
fn a_transaction_that_pays_enough_takes_the_place_of_the_one_waiting() {
    let mut s = setup(100);
    let first = s.pay(0, 10_000, addr(9), COIN);
    s.pool.add(first.clone(), &s.state).unwrap();

    // Enough: every fee it removes, and the minimum for its own size on top.
    let better = s.pay(0, 10_000 + s.floor(&first), addr(9), COIN);
    let id = s.pool.add(better.clone(), &s.state).unwrap();
    assert_eq!(id, better.id());
    assert!(s.pool.contains(&better.id()) && !s.pool.contains(&first.id()));
    assert_eq!(s.pool.len(), 1);
    assert_eq!(s.pool.next_nonce(&s.a, &s.state), 1);
    s.check_books();

    // The one replaced does not come back at its old fee.
    assert!(matches!(s.pool.add(first, &s.state), Err(MempoolError::ReplacementUnderpays { .. })));
    assert!(s.pool.contains(&better.id()));
}

#[test]
fn one_that_does_not_pay_enough_is_refused_and_changes_nothing() {
    let mut s = setup(100);
    let first = s.pay(0, 10_000, addr(9), COIN);
    s.pool.add(first.clone(), &s.state).unwrap();
    let required = 10_000 + s.floor(&first);

    for fee in [s.floor(&first), 10_000, 10_001, required - 1] {
        let attempt = s.pay(0, fee, addr(8), COIN);
        assert_eq!(s.pool.add(attempt, &s.state), Err(MempoolError::ReplacementUnderpays { required }), "fee {fee}");
        assert!(s.pool.contains(&first.id()));
        assert_eq!(s.pool.len(), 1);
        s.check_books();
    }

    // Paying more in all is not enough if it is less for each byte: a memo makes it larger.
    let padded = Tx::transfer_with_memo(s.p.chain_id, &s.secret, s.a, 0, required, addr(9), COIN, vec![b'x'; 80], false).unwrap();
    if u128::from(required) * first.encoded_len() as u128 <= 10_000u128 * padded.encoded_len() as u128 {
        assert!(matches!(s.pool.add(padded, &s.state), Err(MempoolError::ReplacementUnderpays { .. })));
        assert!(s.pool.contains(&first.id()));
    }

    // A replacement is checked like any transaction: a bad signature is a bad signature.
    let (stranger, _) = key();
    let forged = Tx::transfer(s.p.chain_id, &stranger, s.a, 0, 10 * required, addr(9), COIN, false).unwrap();
    assert!(matches!(s.pool.add(forged, &s.state), Err(MempoolError::Invalid(_))));
    assert!(s.pool.contains(&first.id()));
    s.check_books();
}

#[test]
fn later_transactions_that_still_stand_stay_and_follow_the_new_one() {
    let mut s = setup(100);
    let t0 = s.pay(0, 10_000, addr(9), COIN);
    let t1 = s.pay(1, 10_000, addr(9), COIN);
    let t2 = s.pay(2, 10_000, addr(9), COIN);
    for tx in [&t0, &t1, &t2] {
        s.pool.add(tx.clone(), &s.state).unwrap();
    }

    // The middle one is replaced; it is checked on top of the first, and the third on top of it.
    let better = s.pay(1, 10_000 + s.floor(&t1), addr(8), 2 * COIN);
    s.pool.add(better.clone(), &s.state).unwrap();
    assert!(s.pool.contains(&t0.id()) && s.pool.contains(&better.id()) && s.pool.contains(&t2.id()));
    assert!(!s.pool.contains(&t1.id()));
    assert_eq!(s.pool.next_nonce(&s.a, &s.state), 3);
    s.check_books();

    // What the pool believes the account will hold is what these three leave it with.
    let spent = (COIN + 10_000) + (2 * COIN + better.body.fee) + (COIN + 10_000);
    let last = s.pay(3, 10_000, addr(9), 100 * COIN - spent - 10_000);
    s.pool.add(last, &s.state).unwrap();
    let one_more = s.pay(4, s.floor(&t0), addr(9), 1);
    assert!(matches!(s.pool.add(one_more, &s.state), Err(MempoolError::Invalid(_))), "the pool lost count of the balance");
}

#[test]
fn later_transactions_it_leaves_no_money_for_are_dropped_and_must_be_paid_for() {
    let mut s = setup(10);
    let t0 = s.pay(0, 10_000, addr(9), COIN);
    let t1 = s.pay(1, 20_000, addr(9), 4 * COIN);
    let t2 = s.pay(2, 30_000, addr(9), 4 * COIN);
    for tx in [&t0, &t1, &t2] {
        s.pool.add(tx.clone(), &s.state).unwrap();
    }

    // Spending nearly everything in the first leaves nothing for the other two.
    // The nodes carried those two for nothing, so their fees are owed as well.
    let floor = s.floor(&t0);
    let required = 10_000 + 20_000 + 30_000 + floor;
    let cheap = s.pay(0, 10_000 + floor, addr(8), 9 * COIN);
    assert_eq!(s.pool.add(cheap, &s.state), Err(MempoolError::ReplacementUnderpays { required }));
    assert_eq!(s.pool.len(), 3);
    s.check_books();

    let paid = s.pay(0, required, addr(8), 9 * COIN);
    s.pool.add(paid.clone(), &s.state).unwrap();
    assert_eq!(s.pool.len(), 1);
    assert!(s.pool.contains(&paid.id()));
    assert_eq!(s.pool.next_nonce(&s.a, &s.state), 1);
    s.check_books();
}

#[test]
fn a_payment_is_withdrawn_by_paying_oneself_instead() {
    let mut s = setup(100);
    let regretted = s.pay(0, 10_000, addr(9), 50 * COIN);
    s.pool.add(regretted.clone(), &s.state).unwrap();
    let to_self = s.pay(0, 10_000 + s.floor(&regretted), s.a, 1);
    s.pool.add(to_self.clone(), &s.state).unwrap();
    assert!(!s.pool.contains(&regretted.id()));
    assert_eq!(s.pool.select(1 << 20).iter().map(|tx| tx.id()).collect::<Vec<_>>(), vec![to_self.id()]);
}

#[test]
fn replacing_a_payment_with_a_change_of_key_drops_what_the_old_key_signed_after_it() {
    let mut s = setup(100);
    let (new_secret, _) = key();
    let t0 = s.pay(0, 10_000, addr(9), COIN);
    let t1 = s.pay(1, 10_000, addr(9), COIN);
    s.pool.add(t0.clone(), &s.state).unwrap();
    s.pool.add(t1.clone(), &s.state).unwrap();

    // After the key changes, the second payment's signature is by a key the account no longer holds.
    let probe = Tx::rotate_key(s.p.chain_id, &s.secret, s.a, 0, 1, &new_secret, false).unwrap();
    let required = 10_000 + 10_000 + min_fee(&s.p, probe.encoded_len());
    let rotate = Tx::rotate_key(s.p.chain_id, &s.secret, s.a, 0, required.max(10_000 * probe.encoded_len() as u64 / t0.encoded_len() as u64 + 1), &new_secret, false).unwrap();
    s.pool.add(rotate.clone(), &s.state).unwrap();
    assert_eq!(s.pool.len(), 1);
    assert!(s.pool.contains(&rotate.id()) && !s.pool.contains(&t1.id()));
    s.check_books();

    // And the new key signs what follows.
    let next = Tx::transfer(s.p.chain_id, &new_secret, s.a, 1, 10_000, addr(9), COIN, false).unwrap();
    s.pool.add(next, &s.state).unwrap();
    // The old key does not.
    let stale = s.pay(2, 10_000, addr(9), COIN);
    assert!(matches!(s.pool.add(stale, &s.state), Err(MempoolError::Invalid(_))));
}

#[test]
fn a_full_run_can_still_be_replaced_and_never_grows() {
    let mut s = setup(1000);
    let mut first = None;
    for nonce in 0..eonproof_core::mempool::MAX_PENDING_PER_SENDER as u64 {
        let tx = s.pay(nonce, 10_000, addr(9), COIN);
        first.get_or_insert(tx.clone());
        s.pool.add(tx, &s.state).unwrap();
    }
    let extra = s.pay(eonproof_core::mempool::MAX_PENDING_PER_SENDER as u64, 10_000, addr(9), COIN);
    assert_eq!(s.pool.add(extra, &s.state), Err(MempoolError::TooManyPending));
    let first = first.unwrap();
    let better = s.pay(0, 10_000 + s.floor(&first), addr(9), COIN);
    s.pool.add(better, &s.state).unwrap();
    assert_eq!(s.pool.len(), eonproof_core::mempool::MAX_PENDING_PER_SENDER);
    s.check_books();
}

#[test]
fn a_block_made_after_a_replacement_holds_the_new_one_and_is_accepted() {
    let secret = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let a = secret.public_key().unwrap().address();
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.alloc = vec![(a, 100 * COIN)];
    let mut chain = Chain::new(p.clone()).unwrap();
    let mut pool = Mempool::new(p.clone(), 8 << 20);

    let first = Tx::transfer(p.chain_id, &secret, a, 0, 20_000, addr(9), COIN, true).unwrap();
    let second = Tx::transfer(p.chain_id, &secret, a, 1, 20_000, addr(9), COIN, false).unwrap();
    pool.add_at_tip(first.clone(), &chain).unwrap();
    pool.add_at_tip(second.clone(), &chain).unwrap();
    let better = Tx::transfer(p.chain_id, &secret, a, 0, 20_000 + min_fee(&p, first.encoded_len()), addr(8), 3 * COIN, true).unwrap();
    pool.add_at_tip(better.clone(), &chain).unwrap();

    let mut block = build_template(&chain, &pool, addr(1), p.genesis_time + p.block_time);
    assert!(block.header.grind(50_000_000));
    assert_eq!(block.txs.iter().map(|tx| tx.id()).collect::<Vec<_>>(), vec![better.id(), second.id()]);
    assert!(matches!(chain.add_block(&block, block.header.timestamp).unwrap(), Added::NewTip { .. }));
    assert_eq!(chain.tip_state().account(&addr(8)).balance, 3 * COIN);
    assert_eq!(chain.tip_state().account(&addr(9)).balance, COIN);

    // The block settled it: nothing of this is left waiting, and the loser cannot return.
    pool.set_next_height(chain.height() + 1);
    pool.revalidate(chain.tip_state(), Vec::new());
    assert!(pool.is_empty());
    assert!(matches!(pool.add_at_tip(first, &chain), Err(MempoolError::Invalid(_))));
}
