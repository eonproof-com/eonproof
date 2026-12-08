//! The pool checks what it holds again whenever the tip changes. Signatures
//! are the costly part of that, so one verified under the key an account
//! still holds is not verified twice. These tests are about what that must
//! never let through.

use eonproof_core::hash::tagged;
use eonproof_core::mempool::Mempool;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{AccountKey, Address, Scheme, SecretKey};
use eonproof_core::state::{Account, State};
use eonproof_core::tx::Tx;
use std::sync::Arc;
use std::time::Instant;

const FEE: u64 = 50_000;

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

fn params() -> ChainParams {
    ChainParams::dev(1_800_000_000)
}

fn key() -> (SecretKey, Arc<AccountKey>) {
    let secret = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let public: AccountKey = secret.public_key().unwrap().into();
    (secret, Arc::new(public))
}

/// A state in which `address` has sent `nonce` transactions and is held to `key`.
fn state_with(address: Address, nonce: u64, key: Option<Arc<AccountKey>>) -> State {
    let mut state = State::new();
    state.set(address, Account { balance: 100 * COIN, nonce, key });
    state
}

#[test]
fn a_signature_verified_under_one_key_is_checked_again_under_another() {
    let p = params();
    let (first, first_public) = key();
    let (second, second_public) = key();
    let a = first_public.address();

    // The account moved to its second key, and a payment signed with that key waits.
    let rotated = state_with(a, 1, Some(second_public.clone()));
    let mut pool = Mempool::new(p.clone(), 8 << 20);
    let tx = Tx::transfer(p.chain_id, &second, a, 1, FEE, addr(9), COIN, false).unwrap();
    pool.add(tx.clone(), &rotated).unwrap();

    // The same tip again: it stays, and was not the reason it stayed.
    pool.revalidate(&rotated, Vec::new());
    assert_eq!(pool.len(), 1);

    // The chain is replaced by one in which the account never changed its key.
    // The payment has the right number and enough money behind it, and its
    // signature is still a good one, but not by the key the account holds.
    let never_rotated = state_with(a, 1, Some(first_public));
    pool.revalidate(&never_rotated, Vec::new());
    assert_eq!(pool.len(), 0, "a payment signed by a key the account does not hold stayed in the pool");

    // And it is not let back in on the strength of having been there before.
    assert!(pool.add(tx, &never_rotated).is_err());
    let _ = first;
}

#[test]
fn a_first_payment_is_held_to_the_key_it_reveals_and_then_to_the_registered_one() {
    let p = params();
    let (secret, public) = key();
    let (_, other_public) = key();
    let a = public.address();

    let fresh = state_with(a, 0, None);
    let mut pool = Mempool::new(p.clone(), 8 << 20);
    pool.add(Tx::transfer(p.chain_id, &secret, a, 0, FEE, addr(9), COIN, true).unwrap(), &fresh).unwrap();
    pool.add(Tx::transfer(p.chain_id, &secret, a, 1, FEE, addr(9), COIN, false).unwrap(), &fresh).unwrap();
    pool.revalidate(&fresh, Vec::new());
    assert_eq!(pool.len(), 2);

    // The first is mined: the second is now held to the registered key, the same one.
    let mined = state_with(a, 1, Some(public));
    pool.revalidate(&mined, Vec::new());
    assert_eq!(pool.len(), 1);

    // Had the account been registered under some other key, it would not stand.
    let other = state_with(a, 1, Some(other_public));
    pool.revalidate(&other, Vec::new());
    assert_eq!(pool.len(), 0);
}

#[test]
fn a_payment_returned_by_a_block_that_left_the_chain_is_verified_in_full() {
    let p = params();
    let (secret, public) = key();
    let (stranger, _) = key();
    let a = public.address();
    let state = state_with(a, 0, Some(public));

    // Signed by someone else's key: nothing this pool ever verified.
    let forged = Tx::transfer(p.chain_id, &stranger, a, 0, FEE, addr(9), COIN, false).unwrap();
    let mut pool = Mempool::new(p.clone(), 8 << 20);
    pool.revalidate(&state, vec![forged]);
    assert_eq!(pool.len(), 0);

    let honest = Tx::transfer(p.chain_id, &secret, a, 0, FEE, addr(9), COIN, false).unwrap();
    pool.revalidate(&state, vec![honest]);
    assert_eq!(pool.len(), 1);
}

/// Not a test of correctness: prints what a new block costs a pool of waiting
/// payments. Run with `cargo test -p eonproof-core --release --test mempool_recheck -- --ignored --nocapture`.
#[test]
#[ignore]
fn what_a_new_block_costs_a_pool() {
    let p = params();
    let (secret, public) = key();
    let a = public.address();
    let mut state = State::new();
    // Many senders with the same key would share an address; give each its own.
    let senders: Vec<(SecretKey, Arc<AccountKey>)> = (0..32).map(|_| key()).collect();
    for (_, public) in &senders {
        state.set(public.address(), Account { balance: 100 * COIN, nonce: 0, key: Some(public.clone()) });
    }
    let mut pool = Mempool::new(p.clone(), 64 << 20);
    let started = Instant::now();
    for (secret, public) in &senders {
        for nonce in 0..60 {
            pool.add(Tx::transfer(p.chain_id, secret, public.address(), nonce, FEE, addr(9), COIN, false).unwrap(), &state).unwrap();
        }
    }
    let n = pool.len();
    println!("{n} payments signed and admitted in {:?}", started.elapsed());
    let started = Instant::now();
    pool.revalidate(&state, Vec::new());
    let each = started.elapsed() / n as u32;
    println!("checked again after a block in {:?} ({each:?} each); a full pool of 18,000 would take {:?}", started.elapsed(), each * 18_000);
    assert_eq!(pool.len(), n);

    // The same payments arriving as if nobody had verified them: what every block used to cost.
    let all: Vec<Tx> = pool.ids_by_sender().iter().filter_map(|id| pool.get(id)).map(|tx| (*tx).clone()).collect();
    let mut unverified = Mempool::new(p.clone(), 64 << 20);
    let started = Instant::now();
    unverified.revalidate(&state, all);
    let each = started.elapsed() / n as u32;
    println!("verified in full in {:?} ({each:?} each); a full pool of 18,000 would take {:?}", started.elapsed(), each * 18_000);
    assert_eq!(unverified.len(), n);
    let _ = (secret, a);
}
