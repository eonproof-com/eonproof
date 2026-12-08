//! End-to-end tests of block validation, fork choice, the mempool and mining.

use eonproof_core::block::{Block, pow_ok};
use eonproof_core::chain::{Added, BlockError, Chain, HeaderVerifier, genesis_block};
use eonproof_core::hash::{Hash32, tagged};
use eonproof_core::mempool::{MAX_PENDING_PER_SENDER, Mempool, MempoolError};
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams, Retarget};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::TxError;
use eonproof_core::tx::Tx;
use std::collections::HashMap;

const T0: u64 = 1_800_000_000;
const FEE: u64 = 100_000;

struct Wallet {
    sk: SecretKey,
    addr: Address,
}

fn wallet(scheme: Scheme) -> Wallet {
    let sk = SecretKey::generate(scheme).unwrap();
    let addr = sk.public_key().unwrap().address();
    Wallet { sk, addr }
}

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

fn params(alloc: &[(&Wallet, u64)]) -> ChainParams {
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.alloc = alloc.iter().map(|(w, amount)| (w.addr, *amount)).collect();
    p
}

/// The on-schedule timestamp for a block at `height`, which keeps difficulty constant.
fn time_at(p: &ChainParams, height: u64) -> u64 {
    p.genesis_time + height * p.block_time
}

fn mine_on(chain: &Chain, pool: &Mempool, miner: Address) -> Block {
    let ts = time_at(chain.params(), chain.height() + 1);
    let mut block = build_template(chain, pool, miner, ts);
    assert!(block.header.grind(50_000_000), "no nonce found");
    block
}

fn empty_pool(chain: &Chain) -> Mempool {
    Mempool::new(chain.params().clone(), 8 << 20)
}

/// Mines `n` empty blocks onto `chain`, returning them.
fn extend(chain: &mut Chain, n: usize, miner: Address) -> Vec<Block> {
    let pool = empty_pool(chain);
    (0..n)
        .map(|_| {
            let b = mine_on(chain, &pool, miner);
            let now = b.header.timestamp;
            assert!(matches!(chain.add_block(&b, now).unwrap(), Added::NewTip { .. }));
            b
        })
        .collect()
}

fn regrind(block: &mut Block) {
    block.header.nonce = 0;
    assert!(block.header.grind(50_000_000));
}

#[test]
fn mines_empty_blocks_and_issues_the_subsidy() {
    let mut chain = Chain::new(params(&[])).unwrap();
    let miner = addr(1);
    let blocks = extend(&mut chain, 20, miner);
    assert_eq!(chain.height(), 20);
    assert_eq!(chain.tip_hash(), blocks[19].hash());
    assert_eq!(chain.tip_state().account(&miner).balance, 20 * 50 * COIN);
    assert_eq!(chain.tip_state().total_supply(), 20 * 50 * u128::from(COIN));
    assert_eq!(chain.total_work(), 20 * 16);
    for b in &blocks {
        assert!(pow_ok(&b.hash(), b.header.difficulty));
        assert!(chain.is_on_main_chain(&b.hash()));
        assert_eq!(chain.add_block(b, time_at(chain.params(), 99)), Ok(Added::AlreadyKnown));
    }
}

#[test]
fn genesis_hash_commits_to_every_parameter() {
    let base = ChainParams::dev(T0);
    let h = |p: &ChainParams| genesis_block(p).0.hash();
    let g = h(&base);
    let mut variants: Vec<ChainParams> = (0..14).map(|_| base.clone()).collect();
    variants[0].chain_id += 1;
    variants[1].genesis_time += 1;
    variants[2].block_time += 1;
    variants[3].initial_difficulty += 1;
    variants[4].min_difficulty += 1;
    variants[5].difficulty_half_life += 1;
    variants[6].initial_subsidy += 1;
    variants[7].halving_interval += 1;
    variants[8].max_block_bytes += 1;
    variants[9].max_tx_bytes += 1;
    variants[10].min_fee_per_byte += 1;
    variants[11].max_future_drift += 1;
    variants[12].max_reorg_depth += 1;
    variants[13].alloc.push((addr(1), 1));
    for (i, v) in variants.iter().enumerate() {
        assert_ne!(h(v), g, "parameter {i} is not committed");
    }
    // Checkpoints are local policy and must not change the network identity.
    let mut cp = base.clone();
    cp.checkpoints.push((5, Hash32([1; 32])));
    assert_eq!(h(&cp), g);
}

#[test]
fn rejects_bad_parameters() {
    let mut p = ChainParams::dev(T0);
    p.initial_subsidy = u64::MAX;
    assert!(Chain::new(p).is_err(), "supply must fit in u64");
    let mut p = ChainParams::dev(T0);
    p.min_difficulty = 0;
    assert!(Chain::new(p).is_err());
    let mut p = ChainParams::dev(T0);
    p.alloc = vec![(addr(1), 5), (addr(1), 6)];
    assert!(Chain::new(p).is_err(), "duplicate alloc");
    let mut p = ChainParams::dev(T0);
    p.max_block_bytes = p.max_tx_bytes;
    assert!(Chain::new(p).is_err());
}

#[test]
fn transactions_move_funds_and_fees_go_to_the_miner() {
    let alice = wallet(Scheme::HybridEd25519MlDsa65);
    let bob = wallet(Scheme::MlDsa65);
    let p = params(&[(&alice, 1000 * COIN)]);
    let mut chain = Chain::new(p.clone()).unwrap();
    let mut pool = empty_pool(&chain);
    let miner = addr(1);

    let t1 = Tx::transfer(p.chain_id, &alice.sk, alice.addr, 0, FEE, bob.addr, 10 * COIN, true).unwrap();
    let t2 = Tx::transfer(p.chain_id, &alice.sk, alice.addr, 1, FEE, bob.addr, 5 * COIN, false).unwrap();
    pool.add(t1.clone(), chain.tip_state()).unwrap();
    pool.add(t2, chain.tip_state()).unwrap();
    assert_eq!(pool.next_nonce(&alice.addr, chain.tip_state()), 2);

    let block = mine_on(&chain, &pool, miner);
    assert_eq!(block.txs.len(), 2);
    chain.add_block(&block, block.header.timestamp).unwrap();
    pool.revalidate(chain.tip_state(), Vec::new());
    assert!(pool.is_empty(), "mined transactions leave the pool");

    let s = chain.tip_state();
    assert_eq!(s.account(&alice.addr).balance, 1000 * COIN - 15 * COIN - 2 * FEE);
    assert_eq!(s.account(&bob.addr).balance, 15 * COIN);
    assert_eq!(s.account(&miner).balance, 50 * COIN + 2 * FEE);
    assert_eq!(s.total_supply(), u128::from(1000 * COIN + 50 * COIN), "fees are moved, never created");

    // Bob spends what he received, in the next block.
    let t3 = Tx::transfer(p.chain_id, &bob.sk, bob.addr, 0, FEE, alice.addr, COIN, true).unwrap();
    pool.add(t3, chain.tip_state()).unwrap();
    // A mined transaction cannot be replayed.
    assert!(matches!(
        pool.add(t1, chain.tip_state()),
        Err(MempoolError::Invalid(TxError::BadNonce { .. }))
    ));
    let block = mine_on(&chain, &pool, miner);
    assert_eq!(block.txs.len(), 1);
    chain.add_block(&block, block.header.timestamp).unwrap();
    assert_eq!(chain.tip_state().account(&bob.addr).balance, 14 * COIN - FEE);
}

#[test]
fn rejects_every_kind_of_invalid_block() {
    let alice = wallet(Scheme::MlDsa65);
    let p = params(&[(&alice, 1000 * COIN)]);
    let mut chain = Chain::new(p.clone()).unwrap();
    let miner = addr(1);
    extend(&mut chain, 12, miner);
    let mut pool = empty_pool(&chain);
    let tx = Tx::transfer(p.chain_id, &alice.sk, alice.addr, 0, FEE, addr(2), COIN, true).unwrap();
    pool.add(tx.clone(), chain.tip_state()).unwrap();
    let good = mine_on(&chain, &pool, miner);
    assert_eq!(good.txs.len(), 1);
    let now = good.header.timestamp;
    let tip_before = chain.tip_hash();

    let mut expect = |mutate: &dyn Fn(&mut Block), regrind_after: bool, want: &dyn Fn(&BlockError) -> bool, what: &str| {
        let mut b = good.clone();
        mutate(&mut b);
        if regrind_after {
            regrind(&mut b);
        }
        let got = chain.add_block(&b, now).expect_err(what);
        assert!(want(&got), "{what}: unexpected error {got:?}");
        assert_eq!(chain.tip_hash(), tip_before, "{what}: tip moved");
        assert!(!chain.contains(&b.hash()), "{what}: invalid block was stored");
    };

    expect(&|b| b.header.version = 2, true, &|e| *e == BlockError::BadVersion, "version");
    expect(&|b| b.header.chain_id += 1, true, &|e| *e == BlockError::WrongChain, "chain id");
    expect(&|b| b.header.prev_hash = Hash32([7; 32]), true, &|e| *e == BlockError::UnknownParent, "parent");
    expect(&|b| b.header.height += 1, true, &|e| *e == BlockError::BadHeight, "height");
    expect(
        &|b| b.header.difficulty = 1,
        true,
        &|e| matches!(e, BlockError::BadDifficulty { expected: 16, got: 1 }),
        "claims lower difficulty",
    );
    expect(
        &|b| {
            // Search for a nonce that fails the proof of work.
            while pow_ok(&b.header.hash(), b.header.difficulty) {
                b.header.nonce += 1;
            }
        },
        false,
        &|e| *e == BlockError::BadProofOfWork,
        "proof of work",
    );
    expect(&|b| b.header.timestamp = T0, true, &|e| *e == BlockError::TimestampTooOld, "old timestamp");
    expect(
        &|b| b.header.timestamp = now + 100_000,
        true,
        // A far-future timestamp also changes the expected difficulty of later
        // blocks, but for this block the timestamp rule is what fails.
        &|e| *e == BlockError::TimestampTooFarAhead,
        "future timestamp",
    );
    expect(&|b| b.header.tx_root.0[0] ^= 1, true, &|e| *e == BlockError::BadTxRoot, "tx root");
    expect(&|b| b.header.state_root.0[0] ^= 1, true, &|e| *e == BlockError::BadStateRoot, "state root");
    expect(&|b| b.txs.clear(), true, &|e| *e == BlockError::BadTxRoot, "transactions removed");
    expect(
        &|b| {
            // Same transaction twice, with a matching root: the second fails on its nonce.
            b.txs.push(b.txs[0].clone());
            b.header.tx_root = Block::tx_root(&b.txs);
        },
        true,
        &|e| matches!(e, BlockError::BadTx { index: 1, error: TxError::BadNonce { .. } }),
        "duplicate transaction",
    );
    expect(
        &|b| {
            b.txs[0].signature[100] ^= 1;
            b.header.tx_root = Block::tx_root(&b.txs);
        },
        true,
        &|e| matches!(e, BlockError::BadTx { index: 0, error: TxError::BadSignature }),
        "forged signature",
    );
    expect(
        &|b| {
            // Miner pays itself more than allowed: the state root no longer matches execution.
            b.header.miner = addr(99);
        },
        true,
        &|e| *e == BlockError::BadStateRoot,
        "reward redirected without recomputing state",
    );

    // After all that, the untouched block is still accepted.
    assert!(matches!(chain.add_block(&good, now).unwrap(), Added::NewTip { .. }));
}

#[test]
fn oversize_block_is_rejected() {
    let p = {
        let mut p = params(&[]);
        p.max_tx_bytes = 8 * 1024;
        p.max_block_bytes = 16 * 1024;
        p
    };
    // Fund enough accounts that their first transactions overflow one block.
    let wallets: Vec<Wallet> = (0..6).map(|_| wallet(Scheme::MlDsa65)).collect();
    let mut p2 = p.clone();
    p2.alloc = wallets.iter().map(|w| (w.addr, COIN)).collect();
    let mut chain = Chain::new(p2.clone()).unwrap();
    let mut pool = empty_pool(&chain);
    for w in &wallets {
        let tx = Tx::transfer(p2.chain_id, &w.sk, w.addr, 0, FEE, addr(1), 1, true).unwrap();
        pool.add(tx, chain.tip_state()).unwrap();
    }
    // The template respects the limit...
    let block = mine_on(&chain, &pool, addr(2));
    assert!(block.txs.len() < wallets.len());
    assert!(block.encode().len() <= p2.max_block_bytes as usize);

    // ...and a hand-built block that ignores it is rejected.
    let mut big = block.clone();
    let included: Vec<_> = big.txs.iter().map(Tx::id).collect();
    for w in &wallets {
        let tx = Tx::transfer(p2.chain_id, &w.sk, w.addr, 0, FEE, addr(1), 1, true).unwrap();
        if !included.contains(&tx.id()) {
            big.txs.push(tx);
        }
    }
    big.header.tx_root = Block::tx_root(&big.txs);
    regrind(&mut big);
    assert!(big.encode().len() > p2.max_block_bytes as usize);
    assert_eq!(chain.add_block(&big, big.header.timestamp), Err(BlockError::TooLarge));
}

#[test]
fn follows_the_branch_with_most_work_and_reorganises_state() {
    let alice = wallet(Scheme::MlDsa65);
    let p = params(&[(&alice, 1000 * COIN)]);
    let (miner_a, miner_b) = (addr(1), addr(2));

    // Branch A: three blocks, the first containing a payment from Alice.
    let mut a = Chain::new(p.clone()).unwrap();
    let mut pool = empty_pool(&a);
    let pay = Tx::transfer(p.chain_id, &alice.sk, alice.addr, 0, FEE, addr(50), 7 * COIN, true).unwrap();
    pool.add(pay.clone(), a.tip_state()).unwrap();
    let a1 = mine_on(&a, &pool, miner_a);
    a.add_block(&a1, a1.header.timestamp).unwrap();
    let mut branch_a = vec![a1];
    branch_a.extend(extend(&mut a, 2, miner_a));

    // Branch B: four empty blocks from the same genesis.
    let mut b = Chain::new(p.clone()).unwrap();
    let branch_b = extend(&mut b, 4, miner_b);
    let now = time_at(&p, 10);

    // A node on branch A hears about branch B.
    assert_eq!(a.tip_state().account(&addr(50)).balance, 7 * COIN);
    assert_eq!(a.add_block(&branch_b[0], now), Ok(Added::SideBranch));
    assert_eq!(a.add_block(&branch_b[1], now), Ok(Added::SideBranch));
    // Equal work: the branch seen first stays.
    assert_eq!(a.add_block(&branch_b[2], now), Ok(Added::SideBranch));
    assert_eq!(a.tip_hash(), branch_a[2].hash());
    // More work: switch.
    let added = a.add_block(&branch_b[3], now).unwrap();
    assert_eq!(
        added,
        Added::NewTip {
            disconnected: branch_a.iter().rev().map(Block::hash).collect(),
            connected: branch_b.iter().map(Block::hash).collect(),
        }
    );
    assert_eq!(a.tip_hash(), b.tip_hash());
    assert_eq!(a.height(), 4);
    assert_eq!(a.tip_state().root_hash(), b.tip_state().root_hash());
    // Alice's payment is no longer part of history, and miner A's rewards are gone.
    assert_eq!(a.tip_state().account(&addr(50)).balance, 0);
    assert_eq!(a.tip_state().account(&alice.addr).balance, 1000 * COIN);
    assert_eq!(a.tip_state().account(&miner_a).balance, 0);
    assert_eq!(a.tip_state().account(&miner_b).balance, 200 * COIN);
    assert!(!a.is_on_main_chain(&branch_a[0].hash()));
    assert!(a.contains(&branch_a[0].hash()), "old branch is kept in case it wins later");

    // The orphaned payment can be put back in the pool and mined on the new branch.
    let mut pool = empty_pool(&a);
    pool.revalidate(a.tip_state(), branch_a.iter().flat_map(|b| b.txs.clone()).collect());
    assert!(pool.contains(&pay.id()));
    let next = mine_on(&a, &pool, miner_b);
    a.add_block(&next, next.header.timestamp).unwrap();
    assert_eq!(a.tip_state().account(&addr(50)).balance, 7 * COIN);

    // Locator-based fork-point discovery.
    assert_eq!(a.find_fork_point(&b.locator()), 4);
    assert_eq!(b.find_fork_point(&a.locator()), 4);
    let fresh = Chain::new(p).unwrap();
    assert_eq!(fresh.find_fork_point(&a.locator()), 0);
    assert_eq!(a.find_fork_point(&[Hash32([3; 32])]), 0);
}

#[test]
fn history_deeper_than_the_finality_depth_cannot_be_replaced() {
    let mut p = params(&[]);
    p.max_reorg_depth = 5;
    let mut main = Chain::new(p.clone()).unwrap();
    extend(&mut main, 12, addr(1));

    // A rival branch from genesis, longer and with more work.
    let mut rival = Chain::new(p.clone()).unwrap();
    let rival_blocks = extend(&mut rival, 20, addr(2));
    let now = time_at(&p, 30);
    assert_eq!(main.add_block(&rival_blocks[0], now), Err(BlockError::ForkTooDeep));
    assert_eq!(main.add_block(&rival_blocks[1], now), Err(BlockError::UnknownParent));
    assert_eq!(main.height(), 12);

    // A fork inside the window is still allowed.
    let mut c = Chain::new(p.clone()).unwrap();
    let base = extend(&mut c, 12, addr(1));
    let mut d = Chain::new(p.clone()).unwrap();
    for b in &base[..9] {
        d.add_block(b, now).unwrap();
    }
    let fork = extend(&mut d, 5, addr(3)); // heights 10..=14, forking at 9
    for b in &fork[..3] {
        assert_eq!(c.add_block(b, now), Ok(Added::SideBranch));
    }
    assert!(matches!(c.add_block(&fork[3], now).unwrap(), Added::NewTip { .. }));
    assert_eq!(c.height(), 13);
}

#[test]
fn checkpoints_pin_history() {
    let p = params(&[]);
    let mut honest = Chain::new(p.clone()).unwrap();
    let blocks = extend(&mut honest, 3, addr(1));

    let mut pinned = p.clone();
    pinned.checkpoints = vec![(2, blocks[1].hash())];
    let mut node = Chain::new(pinned.clone()).unwrap();
    assert_eq!(node.genesis_hash(), honest.genesis_hash());

    // A different chain is refused at the checkpoint height.
    let mut other = Chain::new(p).unwrap();
    let other_blocks = extend(&mut other, 3, addr(2));
    let now = time_at(&pinned, 5);
    assert!(node.add_block(&other_blocks[0], now).is_ok());
    assert_eq!(node.add_block(&other_blocks[1], now), Err(BlockError::CheckpointMismatch));
    for b in &blocks {
        node.add_block(b, now).unwrap();
    }
    assert_eq!(node.tip_hash(), honest.tip_hash());
}

#[test]
fn header_verifier_agrees_with_full_validation() {
    let p = params(&[]);
    let mut chain = Chain::new(p.clone()).unwrap();
    let blocks = extend(&mut chain, 30, addr(1));
    let now = time_at(&p, 40);

    let mut v = HeaderVerifier::new(p.clone()).unwrap();
    for b in &blocks {
        v.push(&b.header, now).unwrap();
    }
    assert_eq!(v.tip_hash(), chain.tip_hash());
    assert_eq!(v.height(), chain.height());
    assert_eq!(v.total_work(), chain.total_work());

    // Skipping, reordering or altering a header is caught.
    let mut v = HeaderVerifier::new(p.clone()).unwrap();
    assert_eq!(v.push(&blocks[1].header, now), Err(BlockError::UnknownParent));
    v.push(&blocks[0].header, now).unwrap();
    let mut forged = blocks[1].header.clone();
    forged.difficulty = 1;
    assert!(matches!(v.push(&forged, now), Err(BlockError::BadDifficulty { .. })));
    let mut forged = blocks[1].header.clone();
    forged.miner = addr(9);
    while pow_ok(&forged.hash(), forged.difficulty) {
        forged.nonce += 1;
    }
    assert_eq!(v.push(&forged, now), Err(BlockError::BadProofOfWork));
}

#[test]
fn difficulty_tracks_block_timing_through_real_blocks() {
    let mut p = params(&[]);
    p.initial_difficulty = 64;
    p.difficulty_half_life = 100;
    let mut chain = Chain::new(p.clone()).unwrap();
    let pool = empty_pool(&chain);

    // Blocks arriving one second apart are far ahead of a 10-second schedule: difficulty climbs.
    let mut ts = p.genesis_time;
    let mut last = 0;
    for _ in 0..40 {
        ts += 1;
        let mut b = build_template(&chain, &pool, addr(1), ts);
        assert!(b.header.grind(u64::MAX));
        assert!(b.header.difficulty >= last);
        last = b.header.difficulty;
        chain.add_block(&b, ts).unwrap();
    }
    assert!(last > 64 * 8, "difficulty should have risen well above the start, got {last}");

    // Then a long stall: the next block after it is easier again.
    ts += 2000;
    let mut b = build_template(&chain, &pool, addr(1), ts);
    assert!(b.header.grind(u64::MAX));
    chain.add_block(&b, ts).unwrap();
    assert!(chain.next_difficulty() < last / 100);
}

#[test]
fn mempool_rules() {
    let alice = wallet(Scheme::MlDsa65);
    let bob = wallet(Scheme::MlDsa65);
    let p = params(&[(&alice, 1000 * COIN), (&bob, 1000 * COIN)]);
    let chain = Chain::new(p.clone()).unwrap();
    let state = chain.tip_state();
    let mut pool = empty_pool(&chain);
    let pay = |w: &Wallet, nonce: u64, fee: u64, reveal: bool| {
        Tx::transfer(p.chain_id, &w.sk, w.addr, nonce, fee, addr(9), COIN, reveal).unwrap()
    };

    // A gap in nonces is refused; the run must be contiguous.
    assert!(matches!(
        pool.add(pay(&alice, 1, FEE, false), state),
        Err(MempoolError::Invalid(TxError::BadNonce { expected: 0, got: 1 }))
    ));
    let a0 = pay(&alice, 0, FEE, true);
    pool.add(a0.clone(), state).unwrap();
    assert_eq!(pool.add(a0.clone(), state), Err(MempoolError::AlreadyKnown));
    // A second transaction for the same nonce is not a second payment: it
    // either takes the first one's place or is refused (see mempool_replace.rs).
    // Paying the same again is not enough to take its place.
    assert!(matches!(pool.add(pay(&alice, 0, FEE + 1, true), state), Err(MempoolError::ReplacementUnderpays { .. })));
    assert!(pool.contains(&a0.id()));
    // Later transactions omit the key because the first one will register it.
    assert!(matches!(
        pool.add(pay(&alice, 1, FEE, true), state),
        Err(MempoolError::Invalid(TxError::UnexpectedKey))
    ));
    pool.add(pay(&alice, 1, FEE, false), state).unwrap();

    // Pending spends count against the balance.
    let greedy = Tx::transfer(p.chain_id, &alice.sk, alice.addr, 2, FEE, addr(9), 999 * COIN, false).unwrap();
    assert!(matches!(
        pool.add(greedy, state),
        Err(MempoolError::Invalid(TxError::InsufficientFunds { .. }))
    ));

    // Selection: highest fee rate first, but never out of nonce order.
    pool.add(pay(&alice, 2, 50 * FEE, false), state).unwrap();
    pool.add(pay(&bob, 0, 10 * FEE, true), state).unwrap();
    let picked = pool.select(1 << 20);
    let order: Vec<(Address, u64)> = picked.iter().map(|t| (t.body.from, t.body.nonce)).collect();
    assert_eq!(order, vec![(bob.addr, 0), (alice.addr, 0), (alice.addr, 1), (alice.addr, 2)]);
    // A size budget smaller than any transaction selects nothing.
    assert!(pool.select(100).is_empty());

    // Per-sender cap.
    let mut pool = empty_pool(&chain);
    pool.add(pay(&alice, 0, FEE, true), state).unwrap();
    for n in 1..MAX_PENDING_PER_SENDER as u64 {
        pool.add(pay(&alice, n, FEE, false), state).unwrap();
    }
    assert_eq!(
        pool.add(pay(&alice, MAX_PENDING_PER_SENDER as u64, FEE, false), state),
        Err(MempoolError::TooManyPending)
    );
}

#[test]
fn full_mempool_evicts_only_for_a_better_fee() {
    let alice = wallet(Scheme::MlDsa65);
    let bob = wallet(Scheme::MlDsa65);
    let carol = wallet(Scheme::MlDsa65);
    let p = params(&[(&alice, 1000 * COIN), (&bob, 1000 * COIN), (&carol, 1000 * COIN)]);
    let chain = Chain::new(p.clone()).unwrap();
    let state = chain.tip_state();
    let pay = |w: &Wallet, nonce: u64, fee: u64, reveal: bool| {
        Tx::transfer(p.chain_id, &w.sk, w.addr, nonce, fee, addr(9), COIN, reveal).unwrap()
    };
    let first = pay(&alice, 0, FEE, true);
    let size = first.encoded_len();
    // Room for exactly two first-transactions.
    let mut pool = Mempool::new(p.clone(), 2 * size + 10);
    pool.add(first.clone(), state).unwrap();
    let b0 = pay(&bob, 0, 2 * FEE, true);
    pool.add(b0.clone(), state).unwrap();

    // Same or lower rate than the cheapest: refused.
    assert_eq!(pool.add(pay(&carol, 0, FEE, true), state), Err(MempoolError::Full));
    assert_eq!(pool.len(), 2);
    // Higher rate: the cheapest (Alice's) is evicted.
    let c0 = pay(&carol, 0, 3 * FEE, true);
    pool.add(c0.clone(), state).unwrap();
    assert!(!pool.contains(&first.id()));
    assert!(pool.contains(&b0.id()) && pool.contains(&c0.id()));
    assert!(pool.bytes() <= 2 * size + 10);
    // Alice's nonce bookkeeping was unwound with the eviction.
    assert_eq!(pool.next_nonce(&alice.addr, state), 0);
}

/// Random transfers across many blocks, checked against a trivial model.
#[test]
fn random_activity_matches_a_reference_model() {
    let wallets: Vec<Wallet> = (0..6).map(|_| wallet(Scheme::MlDsa65)).collect();
    let start = 10_000 * COIN;
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 4;
    p.min_difficulty = 1;
    p.alloc = wallets.iter().map(|w| (w.addr, start)).collect();
    let mut chain = Chain::new(p.clone()).unwrap();
    let mut pool = empty_pool(&chain);
    let miner = addr(1);

    let mut balance: HashMap<Address, u64> = wallets.iter().map(|w| (w.addr, start)).collect();
    let mut nonce: HashMap<Address, u64> = HashMap::new();
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut mined = 0u64;
    let mut blocks = Vec::new();
    for _round in 0..12 {
        let mut fees = 0u64;
        for _ in 0..(next() % 8) {
            let from = &wallets[(next() % 6) as usize];
            let to = wallets[(next() % 6) as usize].addr;
            let amount = 1 + next() % (20 * COIN);
            let fee = FEE + next() % FEE;
            let n = *nonce.get(&from.addr).unwrap_or(&0);
            let tx = Tx::transfer(p.chain_id, &from.sk, from.addr, n, fee, to, amount, n == 0).unwrap();
            let affordable = balance[&from.addr] >= amount + fee;
            match pool.add(tx, chain.tip_state()) {
                Ok(_) => {
                    assert!(affordable);
                    *balance.get_mut(&from.addr).unwrap() -= amount + fee;
                    *balance.get_mut(&to).unwrap() += amount;
                    *nonce.entry(from.addr).or_default() += 1;
                    fees += fee;
                }
                Err(e) => assert!(!affordable, "unexpected rejection: {e}"),
            }
        }
        let block = mine_on(&chain, &pool, miner);
        chain.add_block(&block, block.header.timestamp).unwrap();
        blocks.push(block);
        pool.revalidate(chain.tip_state(), Vec::new());
        assert!(pool.is_empty());
        mined += 50 * COIN + fees;

        let s = chain.tip_state();
        for w in &wallets {
            assert_eq!(s.account(&w.addr).balance, balance[&w.addr]);
            assert_eq!(s.account(&w.addr).nonce, *nonce.get(&w.addr).unwrap_or(&0));
        }
        assert_eq!(s.account(&miner).balance, mined);
        assert_eq!(s.total_supply(), u128::from(6 * start) + u128::from(chain.height() * 50 * COIN));
    }

    // A fresh node replaying the same blocks reaches the identical state.
    let mut replica = Chain::new(p.clone()).unwrap();
    for b in &blocks {
        // Round-trip through the wire encoding, as a real peer would receive it.
        let decoded = Block::decode(&b.encode(), p.max_block_bytes as usize).unwrap();
        replica.add_block(&decoded, time_at(&p, 20)).unwrap();
    }
    assert_eq!(replica.tip_hash(), chain.tip_hash());
    assert_eq!(replica.tip_state().root_hash(), chain.tip_state().root_hash());
}

/// From its retarget height a network's difficulty follows the parent's and the
/// block's own time: the old schedule up to that block, the new rule from it,
/// with no jump where they meet.
#[test]
fn difficulty_changes_rule_at_the_retarget_height_without_a_jump() {
    let mut p = params(&[]);
    p.initial_difficulty = 4096;
    p.difficulty_half_life = 600;
    p.retarget = Some(Retarget { height: 6, half_life: 60 });
    let mut chain = Chain::new(p.clone()).unwrap();
    let pool = empty_pool(&chain);
    let mut headers = HeaderVerifier::new(p.clone()).unwrap();

    // On pace throughout: the difficulty never moves, across the change of rule either.
    // (The schedule from genesis counts a block on pace as one block early, hence not 4096.)
    let d = 4143;
    for height in 1..=10 {
        let ts = time_at(&p, height);
        let mut b = build_template(&chain, &pool, addr(1), ts);
        assert_eq!(b.header.difficulty, d, "height {height}");
        assert!(b.header.grind(u64::MAX));
        chain.add_block(&b, ts).unwrap();
        headers.push(&b.header, ts).unwrap();
    }

    // A block one half-life early must be twice as hard; one half-life late, half.
    let on_pace = time_at(&p, 11);
    assert_eq!(chain.difficulty_at(on_pace - 60), 2 * d);
    assert_eq!(chain.difficulty_at(on_pace + 60), d / 2);
    assert_eq!(chain.next_difficulty(), d);

    // The requirement falls while a block is awaited: the same block, stamped later, needs less.
    let late = on_pace + 600;
    let mut b = build_template(&chain, &pool, addr(1), late);
    assert_eq!(b.header.difficulty, d >> 10);
    assert!(b.header.grind(u64::MAX));

    // The stamp and the difficulty go together: neither can be changed alone.
    let mut easier = b.clone();
    easier.header.difficulty = 2;
    assert!(easier.header.grind(u64::MAX));
    assert_eq!(chain.add_block(&easier, late), Err(BlockError::BadDifficulty { expected: 4, got: 2 }));
    let mut restamped = b.clone();
    restamped.header.timestamp = on_pace;
    assert!(matches!(chain.add_block(&restamped, late), Err(BlockError::BadDifficulty { expected: 4143, got: 4 }) | Err(BlockError::BadProofOfWork)));
    // And a stamp ahead of the clock buys nothing beyond the drift every node allows.
    assert_eq!(chain.add_block(&b, on_pace), Err(BlockError::TimestampTooFarAhead));

    chain.add_block(&b, late).unwrap();
    headers.push(&b.header, late).unwrap();
    assert_eq!(headers.tip_hash(), chain.tip_hash());

    // The next block follows this one: back on pace after it, the difficulty stays where it fell to.
    assert_eq!(chain.next_difficulty(), 4);
}

/// However the blocks are spaced, the difficulty depends only on how far the
/// chain as a whole is ahead of its pace: spacing and order of stamps gain nothing.
#[test]
fn retargeted_difficulty_depends_on_the_total_time_not_on_the_spacing() {
    use eonproof_core::block::retargeted_difficulty;
    let mut p = params(&[]);
    p.block_time = 120;
    p.min_difficulty = 1;
    let start = 1u64 << 40;
    let walk = |gaps: &[u64]| {
        let (mut d, mut t) = (start, T0);
        for gap in gaps {
            d = retargeted_difficulty(&p, 3600, d, t, t + gap);
            t += gap;
        }
        d
    };
    // Six blocks in 720 seconds, three ways: all three end where they began, to within rounding.
    for gaps in [[120u64; 6], [1, 1, 1, 1, 1, 715], [700, 4, 4, 4, 4, 4]] {
        let end = walk(&gaps) as f64 / start as f64;
        assert!((end - 1.0).abs() < 1e-3, "{gaps:?} ended at {end}");
    }
    // Six blocks in six seconds are 714 seconds early: 2^(714/3600) harder.
    let fast = walk(&[1; 6]) as f64 / start as f64;
    assert!((fast - 2f64.powf(714.0 / 3600.0)).abs() < 1e-3, "{fast}");
    // Nothing overflows or panics at the edges.
    assert_eq!(retargeted_difficulty(&p, 1, u64::MAX, T0, T0), u64::MAX);
    assert_eq!(retargeted_difficulty(&p, 1, 1, 0, u64::MAX), 1);
    assert_eq!(retargeted_difficulty(&p, 3600, start, T0, T0 - 50), retargeted_difficulty(&p, 3600, start, T0 + 50, T0));
}
