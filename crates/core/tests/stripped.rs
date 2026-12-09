//! Blocks whose signatures have been discarded: what a node keeps of a block
//! once it is buried too deep to be re-examined.

use eonproof_core::block::{Block, StrippedBlock};
use eonproof_core::chain::{Added, BlockError, Chain};
use eonproof_core::hash::{Hash32, tagged};
use eonproof_core::mempool::Mempool;
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::{TxError, apply_tx};
use eonproof_core::tx::{Tx, TxAction};

const T0: u64 = 1_800_000_000;

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

fn params(alloc: Vec<(Address, u64)>) -> ChainParams {
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.alloc = alloc;
    p
}

fn mine(chain: &mut Chain, txs: Vec<Tx>, miner: Address) -> Block {
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    for tx in txs {
        pool.add_at_tip(tx, chain).unwrap();
    }
    let p = chain.params();
    let ts = p.genesis_time + (chain.height() + 1) * p.block_time;
    let mut block = build_template(chain, &pool, miner, ts);
    assert!(block.header.grind(50_000_000), "no nonce found");
    assert!(matches!(chain.add_block(&block, block.header.timestamp).unwrap(), Added::NewTip { .. }));
    block
}

/// A short history with everything a transaction can do: a first payment
/// that registers a key, later payments, and a change of key.
fn history() -> (ChainParams, Vec<Block>, Chain, Address) {
    let alice = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let alice_new = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let a = alice.public_key().unwrap().address();
    let p = params(vec![(a, 100 * COIN)]);
    let id = p.chain_id;
    let mut chain = Chain::new(p.clone()).unwrap();
    let pay = |key: &SecretKey, nonce: u64, reveal: bool| Tx::transfer(id, key, a, nonce, 10_000, addr(7), COIN, reveal).unwrap();
    let blocks = vec![
        mine(&mut chain, vec![pay(&alice, 0, true), pay(&alice, 1, false)], addr(1)),
        mine(&mut chain, vec![Tx::rotate_key(id, &alice, a, 2, 20_000, &alice_new, false).unwrap()], addr(1)),
        mine(&mut chain, vec![pay(&alice_new, 3, false)], addr(2)),
        mine(&mut chain, vec![], addr(2)),
    ];
    (p, blocks, chain, a)
}

#[test]
fn a_chain_rebuilt_from_stripped_blocks_is_the_same_chain() {
    let (p, blocks, original, alice) = history();
    let mut rebuilt = Chain::new(p).unwrap();
    for block in &blocks {
        let stripped = block.strip();
        assert_eq!(stripped.hash(), block.hash());
        assert_eq!(stripped.tx_root(), block.header.tx_root);
        rebuilt.add_stripped_block(&stripped, block.header.timestamp).unwrap();
    }
    assert_eq!(rebuilt.tip_hash(), original.tip_hash());
    assert_eq!(rebuilt.total_work(), original.total_work());
    assert_eq!(rebuilt.tip_state().root_hash(), original.tip_state().root_hash());
    assert_eq!(rebuilt.tip_state().account(&alice).nonce, 4);
    assert_eq!(rebuilt.tip_state().account(&addr(7)).balance, 3 * COIN);
}

#[test]
fn stripping_removes_almost_all_of_a_block_and_survives_storage() {
    let (p, blocks, _, _) = history();
    let (full, stripped) = (blocks[2].encode(), blocks[2].strip().encode());
    // One payment from a known key: the signature was nearly all of it.
    assert!(stripped.len() * 8 < full.len(), "stripped {} bytes of {}", stripped.len(), full.len());
    for block in &blocks {
        let s = block.strip();
        assert_eq!(StrippedBlock::decode(&s.encode(), p.max_block_bytes as usize).unwrap(), s);
        assert_eq!(s.size as usize, block.encode().len());
    }
    assert!(StrippedBlock::decode(&stripped[..stripped.len() - 1], p.max_block_bytes as usize).is_err());
}

#[test]
fn a_stripped_block_that_was_altered_is_refused() {
    let (p, blocks, _, _) = history();
    let ready = |upto: usize| {
        let mut chain = Chain::new(p.clone()).unwrap();
        for block in &blocks[..upto] {
            chain.add_stripped_block(&block.strip(), block.header.timestamp).unwrap();
        }
        chain
    };
    let now = blocks[3].header.timestamp;

    // The amount: the state no longer matches what the header commits to.
    let mut richer = blocks[0].strip();
    if let TxAction::Transfer { amount, .. } = &mut richer.txs[0].body.action {
        *amount += 1;
    }
    assert_eq!(ready(0).add_stripped_block(&richer, now), Err(BlockError::BadStateRoot));

    // The recipient.
    let mut redirected = blocks[0].strip();
    if let TxAction::Transfer { to, .. } = &mut redirected.txs[1].body.action {
        *to = addr(99);
    }
    assert_eq!(ready(0).add_stripped_block(&redirected, now), Err(BlockError::BadStateRoot));

    // A transaction removed, or the record of the full transactions changed: the root no longer matches.
    let mut shorter = blocks[0].strip();
    shorter.txs.pop();
    assert_eq!(ready(0).add_stripped_block(&shorter, now), Err(BlockError::BadTxRoot));
    let mut other = blocks[2].strip();
    other.txs[0].witness_hash = Hash32([9; 32]);
    assert_eq!(ready(2).add_stripped_block(&other, now), Err(BlockError::BadTxRoot));

    // The recorded size of the full transaction is what the fee rule is
    // applied to: one so large that the fee paid no longer covers it is refused.
    let mut heavier = blocks[2].strip();
    heavier.txs[0].size = 50_000;
    assert!(matches!(ready(2).add_stripped_block(&heavier, now), Err(BlockError::BadTx { error: TxError::FeeTooLow { .. }, .. })));

    // Proof of work is still required of the header.
    let mut unworked = blocks[3].strip();
    // Any other nonce will do, as long as it is one that does not happen to solve the block too.
    unworked.header.nonce = (1..u64::MAX)
        .map(|n| unworked.header.nonce ^ n)
        .find(|nonce| {
            let mut tried = unworked.header.clone();
            tried.nonce = *nonce;
            !eonproof_core::block::pow_ok(&tried.hash(), tried.difficulty)
        })
        .unwrap();
    assert!(ready(3).add_stripped_block(&unworked, now).is_err());
}

#[test]
fn what_is_shown_of_a_stripped_transaction_can_never_pass_as_the_original() {
    let (p, blocks, _, _) = history();
    let shown = blocks[0].strip().for_display();
    assert_eq!(shown.txs[0].id(), blocks[0].txs[0].id());
    assert!(shown.txs[0].signature.is_empty());
    let mut chain = Chain::new(p.clone()).unwrap();
    assert!(chain.add_block(&shown, blocks[0].header.timestamp).is_err());
    let mut state = Chain::new(p.clone()).unwrap().tip_state().clone();
    assert_eq!(apply_tx(&mut state, &shown.txs[0], &p, 1), Err(TxError::BadSignature));
}
