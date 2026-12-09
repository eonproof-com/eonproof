//! A transaction may name the last block it is valid in. Past it, it is
//! invalid for good: no block may hold it and no pool keeps it.

use eonproof_core::block::Block;
use eonproof_core::chain::{Added, BlockError, Chain};
use eonproof_core::hash::tagged;
use eonproof_core::mempool::{Mempool, MempoolError};
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::{TxError, apply_tx};
use eonproof_core::tx::{TX_VERSION, TX_VERSION_EXPIRING, Tx, TxAction, TxBody};

const T0: u64 = 1_800_000_000;
const FEE: u64 = 50_000;

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

struct Net {
    p: ChainParams,
    secret: SecretKey,
    a: Address,
    chain: Chain,
}

fn net(change: impl FnOnce(&mut ChainParams)) -> Net {
    let secret = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let a = secret.public_key().unwrap().address();
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.alloc = vec![(a, 100 * COIN)];
    change(&mut p);
    let chain = Chain::new(p.clone()).unwrap();
    Net { p, secret, a, chain }
}

impl Net {
    fn pay(&self, nonce: u64, valid_until: Option<u64>) -> Tx {
        let action = TxAction::Transfer { to: addr(9), amount: COIN, memo: Vec::new() };
        Tx::sign(TxBody { chain_id: self.p.chain_id, from: self.a, nonce, fee: FEE, valid_until, action }, &self.secret, nonce == 0).unwrap()
    }

    /// Mines one block holding exactly `txs`, valid or not, and gives the chain's answer.
    fn mine(&mut self, txs: Vec<Tx>) -> Result<Added, BlockError> {
        let mut pool = Mempool::new(self.p.clone(), 8 << 20);
        pool.set_next_height(self.chain.height() + 1);
        for tx in &txs {
            // What the pool refuses still goes in the block below, to see the chain refuse it.
            let _ = pool.add(tx.clone(), self.chain.tip_state());
        }
        let mut block = build_template(&self.chain, &pool, addr(1), self.chain.tip_header().timestamp + self.p.block_time);
        block.txs = txs;
        block.header.tx_root = Block::tx_root(&block.txs);
        assert!(block.header.grind(50_000_000));
        self.chain.add_block(&block, block.header.timestamp)
    }
}

#[test]
fn it_is_written_as_before_unless_it_names_a_last_block() {
    let n = net(|_| {});
    let plain = n.pay(0, None);
    let expiring = n.pay(0, Some(77));
    assert_eq!(plain.encode()[0], TX_VERSION);
    assert_eq!(expiring.encode()[0], TX_VERSION_EXPIRING);
    assert_eq!(expiring.encoded_len(), plain.encoded_len() + 8);
    assert_eq!(Tx::decode(&plain.encode()).unwrap(), plain);
    assert_eq!(Tx::decode(&expiring.encode()).unwrap(), expiring);
    // It is part of what is signed and of the id: nobody can extend another's transaction.
    assert_ne!(plain.id(), expiring.id());
    assert_ne!(n.pay(0, Some(78)).id(), expiring.id());
    let mut extended = expiring.clone();
    extended.body.valid_until = Some(1_000_000);
    assert_eq!(apply_tx(&mut n.chain.tip_state().clone(), &extended, &n.p, 1), Err(TxError::BadSignature));
    extended.body.valid_until = None;
    assert_eq!(apply_tx(&mut n.chain.tip_state().clone(), &extended, &n.p, 1), Err(TxError::BadSignature));
}

#[test]
fn it_is_valid_up_to_and_including_its_last_block_and_never_after() {
    let n = net(|_| {});
    let tx = n.pay(0, Some(5));
    for height in 1..=5 {
        assert!(apply_tx(&mut n.chain.tip_state().clone(), &tx, &n.p, height).is_ok(), "height {height}");
    }
    for height in [6, 7, 1_000_000] {
        assert_eq!(
            apply_tx(&mut n.chain.tip_state().clone(), &tx, &n.p, height),
            Err(TxError::Expired { valid_until: 5, height })
        );
    }
}

#[test]
fn a_block_holds_it_in_time_and_is_refused_for_holding_it_late() {
    let mut n = net(|_| {});
    // Blocks 1 and 2 pass; the transaction was good for block 2 at the latest.
    let late = n.pay(0, Some(2));
    n.mine(Vec::new()).unwrap();
    n.mine(Vec::new()).unwrap();
    assert_eq!(n.chain.height(), 2);
    assert_eq!(n.mine(vec![late]), Err(BlockError::BadTx { index: 0, error: TxError::Expired { valid_until: 2, height: 3 } }));
    assert_eq!(n.chain.height(), 2);

    // One good for block 3 goes into block 3.
    let in_time = n.pay(0, Some(3));
    assert!(matches!(n.mine(vec![in_time]), Ok(Added::NewTip { .. })));
    assert_eq!(n.chain.height(), 3);
    assert_eq!(n.chain.tip_state().account(&addr(9)).balance, COIN);
}

#[test]
fn the_pool_refuses_it_late_and_drops_it_when_its_time_passes() {
    let mut n = net(|_| {});
    let mut pool = Mempool::new(n.p.clone(), 8 << 20);
    pool.set_next_height(1);
    let short = n.pay(0, Some(1));
    let follows = n.pay(1, None);
    pool.add(short.clone(), n.chain.tip_state()).unwrap();
    pool.add(follows.clone(), n.chain.tip_state()).unwrap();
    assert_eq!(pool.len(), 2);

    // A block passes without them. The first can no longer be in any block,
    // and the second came after it, so it cannot either until the number is used.
    n.mine(Vec::new()).unwrap();
    pool.set_next_height(n.chain.height() + 1);
    pool.revalidate(n.chain.tip_state(), Vec::new());
    assert!(pool.is_empty());
    assert_eq!(
        pool.add(short, n.chain.tip_state()),
        Err(MempoolError::Invalid(TxError::Expired { valid_until: 1, height: 2 }))
    );

    // The sender is not stuck: the same number is free for a new transaction.
    pool.add(n.pay(0, Some(10)), n.chain.tip_state()).unwrap();
    pool.add(follows, n.chain.tip_state()).unwrap();
    assert_eq!(pool.len(), 2);
}

#[test]
fn a_network_that_gained_it_later_takes_it_only_from_that_block() {
    let n = net(|p| p.expiry_height = 4);
    let tx = n.pay(0, Some(100));
    for height in 1..4 {
        assert_eq!(apply_tx(&mut n.chain.tip_state().clone(), &tx, &n.p, height), Err(TxError::NotYetAllowed));
    }
    assert!(apply_tx(&mut n.chain.tip_state().clone(), &tx, &n.p, 4).is_ok());
    // The old kind stays good on such a network, before and after.
    let old = n.pay(0, None);
    for height in [1, 3, 4, 500] {
        assert!(apply_tx(&mut n.chain.tip_state().clone(), &old, &n.p, height).is_ok());
    }
}

#[test]
fn a_network_that_always_had_it_takes_nothing_without_one() {
    let n = net(|p| p.expiry_required = true);
    assert_eq!(apply_tx(&mut n.chain.tip_state().clone(), &n.pay(0, None), &n.p, 1), Err(TxError::MissingExpiry));
    assert!(apply_tx(&mut n.chain.tip_state().clone(), &n.pay(0, Some(1)), &n.p, 1).is_ok());
    // The standard parameters, which a network that carries value starts from, are of this kind.
    let standard = ChainParams::standard(T0);
    assert!(standard.expiry_required && standard.expiry_height == 0);
}

#[test]
fn where_it_is_required_it_is_required_only_from_its_first_block() {
    let n = net(|p| {
        p.expiry_height = 3;
        p.expiry_required = true;
    });
    assert!(apply_tx(&mut n.chain.tip_state().clone(), &n.pay(0, None), &n.p, 2).is_ok());
    assert_eq!(apply_tx(&mut n.chain.tip_state().clone(), &n.pay(0, None), &n.p, 3), Err(TxError::MissingExpiry));
}
