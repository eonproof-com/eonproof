//! Accounts controlled by several keys: "any 2 of these 3".

use eonproof_core::block::Block;
use eonproof_core::chain::{Added, Chain};
use eonproof_core::codec::{Reader, Writer};
use eonproof_core::hash::tagged;
use eonproof_core::mempool::{Mempool, MempoolError};
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{AccountKey, Address, CryptoError, Domain, MULTI_KEY_ID, MultiKey, PublicKey, Scheme, SecretKey};
use eonproof_core::state::{TxError, apply_tx};
use eonproof_core::tx::{Tx, TxAction, TxBody};

const T0: u64 = 1_800_000_000;
const FEE: u64 = 200_000;

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

struct Group {
    secrets: Vec<SecretKey>,
    multi: MultiKey,
    address: Address,
}

impl Group {
    fn new(threshold: usize, schemes: &[Scheme]) -> Group {
        let secrets: Vec<SecretKey> = schemes.iter().map(|s| SecretKey::generate(*s).unwrap()).collect();
        let multi = MultiKey::new(threshold, secrets.iter().map(|s| s.public_key().unwrap()).collect()).unwrap();
        let address = AccountKey::from(multi.clone()).address();
        Group { secrets, multi, address }
    }

    /// Signatures over `body` by the given members (numbered as created), each labelled with its key's position.
    fn parts(&self, domain: Domain, body: &TxBody, signers: &[usize]) -> Vec<(usize, Vec<u8>)> {
        signers
            .iter()
            .map(|i| {
                let position = self.multi.position(&self.secrets[*i].public_key().unwrap()).unwrap();
                (position, self.secrets[*i].sign(domain, body.signing_bytes()).unwrap())
            })
            .collect()
    }

    fn sign(&self, domain: Domain, body: &TxBody, signers: &[usize]) -> Vec<u8> {
        self.multi.join_signatures(self.parts(domain, body, signers))
    }

    fn pay(&self, p: &ChainParams, nonce: u64, signers: &[usize]) -> Tx {
        let body = TxBody { chain_id: p.chain_id, from: self.address, nonce, fee: FEE, valid_until: None, action: TxAction::Transfer { to: addr(7), amount: COIN, memo: Vec::new() } };
        let signature = self.sign(Domain::Transaction, &body, signers);
        Tx { body, auth_key: (nonce == 0).then(|| self.multi.clone().into()), signature, rotation_proof: Vec::new() }
    }
}

fn params(alloc: &[Address], upgrade_height: u64) -> ChainParams {
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.upgrade_height = upgrade_height;
    p.alloc = alloc.iter().map(|a| (*a, 100 * COIN)).collect();
    p
}

fn mine(chain: &mut Chain, txs: Vec<Tx>) -> Block {
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    for tx in txs {
        pool.add_at_tip(tx, chain).unwrap();
    }
    let p = chain.params();
    let mut block = build_template(chain, &pool, addr(1), p.genesis_time + (chain.height() + 1) * p.block_time);
    assert!(block.header.grind(50_000_000));
    assert!(matches!(chain.add_block(&block, block.header.timestamp).unwrap(), Added::NewTip { .. }));
    block
}

const THREE: [Scheme; 3] = [Scheme::MlDsa65, Scheme::MlDsa65, Scheme::MlDsa65];

#[test]
fn any_two_of_three_can_spend_and_one_cannot() {
    let g = Group::new(2, &THREE);
    let p = params(&[g.address], 0);
    let mut chain = Chain::new(p.clone()).unwrap();

    // The first payment shows the keys; any pair signs.
    let first = g.pay(&p, 0, &[0, 2]);
    assert_eq!(Tx::decode(&first.encode()).unwrap(), first);
    mine(&mut chain, vec![first]);
    let account = chain.tip_state().account(&g.address);
    assert_eq!(account.key.as_deref(), Some(&g.multi.clone().into()));
    assert_eq!(account.key.unwrap().describe(), "2-of-3 multi-signature");
    // Later payments do not repeat the keys, and a different pair works as well.
    mine(&mut chain, vec![g.pay(&p, 1, &[1, 2]), g.pay(&p, 2, &[0, 1])]);
    assert_eq!(chain.tip_state().account(&addr(7)).balance, 3 * COIN);

    let refused = |tx: Tx| {
        let mut pool = Mempool::new(p.clone(), 8 << 20);
        assert_eq!(pool.add_at_tip(tx, &chain), Err(MempoolError::Invalid(TxError::BadSignature)));
    };
    // One signature is not enough; neither is the same member twice.
    refused(g.pay(&p, 3, &[1]));
    let mut twice = g.pay(&p, 3, &[1, 2]);
    let one = g.parts(Domain::Transaction, &twice.body, &[1]).remove(0);
    twice.signature = g.multi.join_signatures(vec![one.clone(), one]);
    refused(twice);
    // Exactly the threshold: a third signature is not a second way to write the same approval.
    refused(g.pay(&p, 3, &[0, 1, 2]));
    // A good pair, written out of order, or with something after it.
    let good = g.pay(&p, 3, &[0, 1]);
    let mut parts = g.parts(Domain::Transaction, &good.body, &[0, 1]);
    parts.sort_by_key(|(position, _)| std::cmp::Reverse(*position));
    let mut backwards = vec![2u8];
    for (position, signature) in &parts {
        backwards.push(*position as u8);
        backwards.extend_from_slice(signature);
    }
    refused(Tx { signature: backwards, ..good.clone() });
    let mut trailing = good.clone();
    trailing.signature.push(0);
    refused(trailing);
    refused(Tx { signature: Vec::new(), ..good.clone() });
    refused(Tx { signature: vec![2], ..good.clone() });
    // An outsider's signature in a member's place.
    let outsider = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let mut parts = g.parts(Domain::Transaction, &good.body, &[0, 1]);
    parts[1].1 = outsider.sign(Domain::Transaction, good.body.signing_bytes()).unwrap();
    refused(Tx { signature: g.multi.join_signatures(parts), ..good.clone() });
    // Signatures made for one payment do not approve another.
    let mut other = g.pay(&p, 3, &[0, 1]);
    if let TxAction::Transfer { amount, .. } = &mut other.body.action {
        *amount = 50 * COIN;
    }
    refused(other);
    // And the untouched one is still good.
    let mut pool = Mempool::new(p.clone(), 8 << 20);
    assert!(pool.add_at_tip(good, &chain).is_ok());
}

#[test]
fn the_address_depends_on_the_keys_and_threshold_but_not_their_order() {
    let keys: Vec<PublicKey> = [Scheme::MlDsa65, Scheme::HybridEd25519MlDsa65, Scheme::SlhDsaShake192s]
        .iter()
        .map(|s| SecretKey::generate(*s).unwrap().public_key().unwrap())
        .collect();
    let address = |threshold: usize, keys: Vec<PublicKey>| AccountKey::from(MultiKey::new(threshold, keys).unwrap()).address();
    let forwards = address(2, keys.clone());
    let mut reversed = keys.clone();
    reversed.reverse();
    assert_eq!(address(2, reversed), forwards);
    assert_ne!(address(3, keys.clone()), forwards);
    assert_ne!(address(2, keys[..2].to_vec()), forwards);
    // Not the address of any member on their own.
    assert!(keys.iter().all(|k| k.address() != forwards));

    // What is not a multi-signature key.
    let bad = |threshold: usize, keys: Vec<PublicKey>| assert_eq!(MultiKey::new(threshold, keys).unwrap_err(), CryptoError::BadMultiKey);
    bad(0, keys.clone());
    bad(4, keys.clone());
    bad(1, keys[..1].to_vec());
    bad(2, vec![keys[0].clone(), keys[1].clone(), keys[0].clone()]);
    let nine: Vec<PublicKey> = (0..9).map(|_| SecretKey::generate(Scheme::MlDsa65).unwrap().public_key().unwrap()).collect();
    bad(2, nine.clone());
    assert!(MultiKey::new(8, nine[..8].to_vec()).is_ok());
}

#[test]
fn a_multi_signature_key_has_one_encoding() {
    let g = Group::new(2, &THREE);
    let key: AccountKey = g.multi.clone().into();
    let mut w = Writer::new();
    key.encode(&mut w);
    let bytes = w.finish();
    assert_eq!(bytes.len(), key.encoded_len());
    assert_eq!(bytes[0], MULTI_KEY_ID);
    let decode = |bytes: &[u8]| AccountKey::decode(&mut Reader::new(bytes));
    assert_eq!(decode(&bytes).unwrap(), key);

    // The same keys in another order are refused, not read as a second form of the same key.
    let each = 1 + Scheme::MlDsa65.public_key_len();
    let mut swapped = bytes[..3].to_vec();
    swapped.extend_from_slice(&bytes[3 + each..3 + 2 * each]);
    swapped.extend_from_slice(&bytes[3..3 + each]);
    swapped.extend_from_slice(&bytes[3 + 2 * each..]);
    assert!(decode(&swapped).is_err());
    // A key listed twice.
    let mut doubled = bytes[..3 + each].to_vec();
    doubled.extend_from_slice(&bytes[3..3 + each]);
    doubled.extend_from_slice(&bytes[3 + 2 * each..]);
    assert!(decode(&doubled).is_err());
    // Thresholds of nothing and of more than there are; a count that promises more keys than follow.
    for (at, value) in [(1, 0u8), (1, 4), (2, 4), (2, 200)] {
        let mut wrong = bytes.clone();
        wrong[at] = value;
        assert!(decode(&wrong).is_err(), "byte {at} = {value}");
    }
    // A single key still reads as a single key.
    let single: AccountKey = g.secrets[0].public_key().unwrap().into();
    let mut w = Writer::new();
    single.encode(&mut w);
    assert_eq!(decode(&w.finish()).unwrap(), single);
}

#[test]
fn an_account_can_move_between_one_key_and_several() {
    let alone = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let a = alone.public_key().unwrap().address();
    let g = Group::new(2, &[Scheme::MlDsa65, Scheme::HybridEd25519MlDsa65, Scheme::MlDsa87]);
    let p = params(&[a], 0);
    let mut chain = Chain::new(p.clone()).unwrap();

    // One key hands the account to the group. Two of the group must show they hold their keys.
    let body = TxBody { chain_id: p.chain_id, from: a, nonce: 0, fee: 5 * FEE, valid_until: None, action: TxAction::RotateKey { new_key: g.multi.clone().into() } };
    let to_group = |proof_by: &[usize]| Tx {
        body: body.clone(),
        auth_key: Some(alone.public_key().unwrap().into()),
        signature: alone.sign(Domain::Transaction, body.signing_bytes()).unwrap(),
        rotation_proof: g.sign(Domain::RotationProof, &body, proof_by),
    };
    let mut state = chain.tip_state().clone();
    assert_eq!(apply_tx(&mut state, &to_group(&[0]), &p, 1), Err(TxError::BadRotationProof));
    // Signatures made to authorise a transaction do not count as the proof.
    let mut wrong_purpose = to_group(&[0, 1]);
    wrong_purpose.rotation_proof = g.sign(Domain::Transaction, &body, &[0, 1]);
    assert_eq!(apply_tx(&mut state, &wrong_purpose, &p, 1), Err(TxError::BadRotationProof));
    mine(&mut chain, vec![to_group(&[0, 1])]);
    assert_eq!(chain.tip_state().account(&a).key.as_deref(), Some(&g.multi.clone().into()));

    // The address has not changed; the old key no longer works; the group's does, with mixed schemes.
    let old = Tx::transfer(p.chain_id, &alone, a, 1, FEE, addr(7), COIN, false).unwrap();
    assert_eq!(apply_tx(&mut chain.tip_state().clone(), &old, &p, 2), Err(TxError::BadSignature));
    let spend = TxBody { chain_id: p.chain_id, from: a, nonce: 1, fee: FEE, valid_until: None, action: TxAction::Transfer { to: addr(7), amount: COIN, memo: b"from the group".to_vec() } };
    let signature = g.sign(Domain::Transaction, &spend, &[1, 2]);
    mine(&mut chain, vec![Tx { body: spend, auth_key: None, signature, rotation_proof: Vec::new() }]);

    // And the group hands it back to a single key.
    let next = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let back = TxBody { chain_id: p.chain_id, from: a, nonce: 2, fee: 5 * FEE, valid_until: None, action: TxAction::RotateKey { new_key: next.public_key().unwrap().into() } };
    let tx = Tx {
        signature: g.sign(Domain::Transaction, &back, &[0, 2]),
        rotation_proof: next.sign(Domain::RotationProof, back.signing_bytes()).unwrap(),
        body: back,
        auth_key: None,
    };
    mine(&mut chain, vec![tx]);
    mine(&mut chain, vec![Tx::transfer(p.chain_id, &next, a, 3, FEE, addr(7), COIN, false).unwrap()]);
    assert_eq!(chain.tip_state().account(&addr(7)).balance, 2 * COIN);
}

#[test]
fn a_network_that_started_without_them_accepts_multi_signature_keys_only_from_its_upgrade_height() {
    let g = Group::new(2, &THREE);
    let alone = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let a = alone.public_key().unwrap().address();
    let p = params(&[g.address, a], 2);
    let mut chain = Chain::new(p.clone()).unwrap();
    let rotate = TxBody { chain_id: p.chain_id, from: a, nonce: 0, fee: 5 * FEE, valid_until: None, action: TxAction::RotateKey { new_key: g.multi.clone().into() } };
    let rotate = Tx {
        auth_key: Some(alone.public_key().unwrap().into()),
        signature: alone.sign(Domain::Transaction, rotate.signing_bytes()).unwrap(),
        rotation_proof: g.sign(Domain::RotationProof, &rotate, &[0, 1]),
        body: rotate,
    };
    for tx in [g.pay(&p, 0, &[0, 1]), rotate.clone()] {
        let mut pool = Mempool::new(p.clone(), 8 << 20);
        assert_eq!(pool.add_at_tip(tx, &chain), Err(MempoolError::Invalid(TxError::NotYetAllowed)));
    }
    // Coins can be sent to such an address at any time: an address is only a hash.
    mine(&mut chain, vec![]);
    mine(&mut chain, vec![g.pay(&p, 0, &[0, 1]), rotate]);
    assert_eq!(chain.height(), 2);
}

#[test]
fn a_chain_with_multi_signature_payments_survives_having_its_signatures_discarded() {
    let g = Group::new(2, &THREE);
    let p = params(&[g.address], 0);
    let mut chain = Chain::new(p.clone()).unwrap();
    let blocks = vec![mine(&mut chain, vec![g.pay(&p, 0, &[0, 1])]), mine(&mut chain, vec![g.pay(&p, 1, &[1, 2])])];
    let mut rebuilt = Chain::new(p).unwrap();
    for block in &blocks {
        let stripped = block.strip();
        assert!(stripped.encode().len() * 2 < block.encode().len());
        rebuilt.add_stripped_block(&stripped, block.header.timestamp).unwrap();
    }
    assert_eq!(rebuilt.tip_hash(), chain.tip_hash());
    assert_eq!(rebuilt.tip_state().root_hash(), chain.tip_state().root_hash());
}
