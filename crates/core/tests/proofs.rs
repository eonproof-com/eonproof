//! Proofs that let someone holding only block headers check a balance.

use eonproof_core::codec::{Reader, Writer};
use eonproof_core::hash::{Hash32, tagged};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::{Account, AccountProof, BadProof, ProvenAccount, State};
use std::sync::Arc;

fn addr(n: u32) -> Address {
    Address(tagged("proof-addr", &[&n.to_be_bytes()]).0)
}

fn state_of(n: u32) -> State {
    let key = Arc::new(SecretKey::generate(Scheme::MlDsa65).unwrap().public_key().unwrap().into());
    let mut state = State::new();
    for i in 0..n {
        let key = (i % 3 == 0).then(|| Arc::clone(&key));
        state.set(addr(i), Account { balance: 1000 + u64::from(i), nonce: u64::from(i % 5), key });
    }
    state
}

fn roundtrip(proof: &AccountProof) -> AccountProof {
    let mut w = Writer::new();
    proof.encode(&mut w);
    let bytes = w.finish();
    let mut r = Reader::new(&bytes);
    let back = AccountProof::decode(&mut r).unwrap();
    assert_eq!(r.remaining(), 0);
    back
}

#[test]
fn every_account_and_every_absence_can_be_proved() {
    for n in [0u32, 1, 2, 3, 50, 400] {
        let state = state_of(n);
        let root = state.root_hash();
        for i in 0..n {
            let proof = roundtrip(&state.prove(&addr(i)));
            let account = state.account(&addr(i));
            let expected = ProvenAccount { balance: account.balance, nonce: account.nonce, key_digest: account.key.as_ref().map(|k| k.digest()) };
            assert_eq!(proof.verify(&root, &addr(i)), Ok(expected), "account {i} of {n}");
        }
        // Addresses that are not there are proved to be empty.
        for i in n..n + 40 {
            let proof = roundtrip(&state.prove(&addr(i)));
            assert_eq!(proof.verify(&root, &addr(i)), Ok(ProvenAccount::default()), "absent {i} of {n}");
        }
    }
    // A proof is about a kilobyte for a few hundred accounts, and grows with the logarithm of their number.
    let state = state_of(400);
    let mut w = Writer::new();
    state.prove(&addr(7)).encode(&mut w);
    assert!(w.finish().len() < 1000);
}

#[test]
fn a_proof_cannot_be_made_to_say_anything_else() {
    let state = state_of(200);
    let root = state.root_hash();
    let good = state.prove(&addr(9));
    assert!(good.verify(&root, &addr(9)).is_ok());

    // A larger balance, another nonce, a different key.
    for change in 0..3 {
        let mut forged = good.clone();
        let (_, account) = forged.leaf.as_mut().unwrap();
        match change {
            0 => account.balance += 1,
            1 => account.nonce += 1,
            _ => account.key_digest = Some(Hash32([7; 32])),
        }
        assert_eq!(forged.verify(&root, &addr(9)), Err(BadProof));
    }
    // Another state's root (one account changed elsewhere).
    let mut later = state.clone();
    later.set(addr(150), Account { balance: 5, nonce: 0, key: None });
    assert_eq!(good.verify(&later.root_hash(), &addr(9)), Err(BadProof));
    // A step removed, changed, or put out of order.
    let mut shorter = good.clone();
    shorter.path.remove(0);
    assert_eq!(shorter.verify(&root, &addr(9)), Err(BadProof));
    let mut altered = good.clone();
    altered.path[0].1 = Hash32([1; 32]);
    assert_eq!(altered.verify(&root, &addr(9)), Err(BadProof));
    if good.path.len() > 1 {
        let mut swapped = good.clone();
        swapped.path.swap(0, 1);
        assert_eq!(swapped.verify(&root, &addr(9)), Err(BadProof));
    }

    // The proof for one account says nothing false about another: an account
    // that exists cannot be shown as empty with someone else's proof.
    for other in 0..200 {
        if other != 9 {
            assert_ne!(good.verify(&root, &addr(other)), Ok(ProvenAccount::default()), "account {other} hidden");
            assert_eq!(good.verify(&root, &addr(other)), Err(BadProof));
        }
    }
    // "Nothing here" claimed for a state that has accounts.
    assert_eq!(AccountProof { path: Vec::new(), leaf: None }.verify(&root, &addr(9)), Err(BadProof));
    // A single-account state: the lone leaf proves itself and the absence of everything else.
    let one = state_of(1);
    assert_eq!(one.prove(&addr(5)).verify(&one.root_hash(), &addr(5)), Ok(ProvenAccount::default()));
}
