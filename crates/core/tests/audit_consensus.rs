//! Regression tests for the findings of the consensus / state-transition
//! audit. Each test asserts the corrected behaviour.

use eonproof_core::block::{Block, next_difficulty};
use eonproof_core::chain::{Added, BlockError, Chain};
use eonproof_core::hash::tagged;
use eonproof_core::mempool::{Mempool, MempoolError};
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::tx::Tx;
use std::panic::{AssertUnwindSafe, catch_unwind};

const T0: u64 = 1_800_000_000;

fn addr(n: u32) -> Address {
    Address(tagged("audit-addr", &[&n.to_be_bytes()]).0)
}

fn base_params() -> ChainParams {
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p
}

fn time_at(p: &ChainParams, height: u64) -> u64 {
    p.genesis_time + height * p.block_time
}

/// Mines `n` on-schedule empty blocks onto `chain`.
fn extend(chain: &mut Chain, n: usize, miner: Address) -> Vec<Block> {
    let pool = Mempool::new(chain.params().clone(), 1 << 20);
    (0..n)
        .map(|_| {
            let ts = time_at(chain.params(), chain.height() + 1);
            let mut b = build_template(chain, &pool, miner, ts);
            assert!(b.header.grind(u64::MAX));
            assert!(matches!(chain.add_block(&b, ts).unwrap(), Added::NewTip { .. }));
            b
        })
        .collect()
}

/// FINDING 1 (fixed). `prune` used to delete side-branch blocks below the
/// finality height while keeping their descendants, which could still be
/// extended; when such a branch became the heaviest, fork choice indexed a
/// deleted ancestor and panicked. Now descendants are removed with their
/// ancestor, and the branch is simply unknown.
#[test]
fn regression_pruned_side_branch_cannot_be_extended_or_crash_the_node() {
    let mut p = base_params();
    p.max_reorg_depth = 2;
    let now = time_at(&p, 50);

    let mut builder_a = Chain::new(p.clone()).unwrap();
    let a = extend(&mut builder_a, 4, addr(1));
    let mut builder_b = Chain::new(p.clone()).unwrap();
    let b = extend(&mut builder_b, 5, addr(2));

    let mut node = Chain::new(p).unwrap();
    assert!(matches!(node.add_block(&a[0], now), Ok(Added::NewTip { .. })));
    assert!(matches!(node.add_block(&a[1], now), Ok(Added::NewTip { .. })));
    assert_eq!(node.add_block(&b[0], now), Ok(Added::SideBranch));
    assert_eq!(node.add_block(&b[1], now), Ok(Added::SideBranch));
    assert!(matches!(node.add_block(&a[2], now), Ok(Added::NewTip { .. })));
    assert_eq!(node.add_block(&b[2], now), Ok(Added::SideBranch));
    assert!(matches!(node.add_block(&a[3], now), Ok(Added::NewTip { .. })));

    // Height 1 is now final: B1 is gone, and so is everything built on it.
    for block in &b[..3] {
        assert!(!node.contains(&block.hash()));
    }
    // The branch can no longer be extended, and overtaking is impossible.
    let result = catch_unwind(AssertUnwindSafe(|| {
        assert_eq!(node.add_block(&b[3], now), Err(BlockError::UnknownParent));
        assert_eq!(node.add_block(&b[4], now), Err(BlockError::UnknownParent));
        // Re-offering the branch from its root is refused as below finality.
        assert_eq!(node.add_block(&b[0], now), Err(BlockError::ForkTooDeep));
    }));
    assert!(result.is_ok(), "node panicked");
    assert_eq!(node.height(), 4);
    assert_eq!(node.tip_hash(), a[3].hash());
}

/// FINDING 2 (fixed). A branch forking far below the tip, whose first block is
/// dated as far ahead as allowed, makes every later block on it nearly free to
/// mine. Such blocks used to be validated and stored without limit. Now a
/// block that does not become the tip is tracked only if its branch is within
/// `SIDE_BRANCH_WINDOW` blocks of work of the tip.
#[test]
fn regression_low_work_deep_fork_blocks_are_not_stored() {
    let mut p = base_params();
    p.initial_difficulty = 4096;
    p.max_reorg_depth = 100;
    p.difficulty_half_life = 60;

    let mut node = Chain::new(p.clone()).unwrap();
    let main = extend(&mut node, 100, addr(1));
    let now = time_at(&p, 100);

    // Attacker: replay main up to height 1, then fork with a far-future timestamp.
    let mut atk = Chain::new(p.clone()).unwrap();
    atk.add_block(&main[0], now).unwrap();
    let pool = Mempool::new(p.clone(), 1 << 20);
    let mut x = build_template(&atk, &pool, addr(2), now + p.max_future_drift);
    assert!(x.header.grind(u64::MAX));
    atk.add_block(&x, now).unwrap();
    assert_eq!(node.add_block(&x, now), Err(BlockError::InsufficientWork));
    assert!(!node.contains(&x.hash()));

    // Its cheap children have nothing to attach to.
    for i in 0..20u32 {
        let mut y = build_template(&atk, &pool, addr(1000 + i), now);
        assert!(y.header.grind(u64::MAX));
        atk.add_block(&y, now).unwrap();
        assert_eq!(node.add_block(&y, now), Err(BlockError::UnknownParent));
        assert!(!node.contains(&y.hash()));
    }
    assert_eq!(node.height(), 100);

    // A fork close to the tip is still tracked as usual.
    let mut near = Chain::new(p.clone()).unwrap();
    for b in &main[..98] {
        near.add_block(b, now).unwrap();
    }
    let rival = extend(&mut near, 1, addr(3));
    assert_eq!(node.add_block(&rival[0], now), Ok(Added::SideBranch));
}

/// FINDING 3 (fixed). `Mempool::add` used to evict before it knew the newcomer
/// would fit, so a transaction rejected as `Full` still removed others. Now
/// eviction is all-or-nothing.
#[test]
fn regression_rejected_transaction_evicts_nothing() {
    let mk = |scheme| {
        let sk = SecretKey::generate(scheme).unwrap();
        let a = sk.public_key().unwrap().address();
        (sk, a)
    };
    let (victim, victim_addr) = mk(Scheme::MlDsa65);
    let (rich, rich_addr) = mk(Scheme::MlDsa65);
    let (attacker, attacker_addr) = mk(Scheme::MlDsa87);
    let mut p = base_params();
    p.alloc = vec![(victim_addr, 10 * COIN), (rich_addr, 10 * COIN), (attacker_addr, 10 * COIN)];
    let chain = Chain::new(p.clone()).unwrap();
    let state = chain.tip_state();

    let cheap = Tx::transfer(p.chain_id, &victim, victim_addr, 0, 10_000, addr(1), 1, true).unwrap();
    let dear = Tx::transfer(p.chain_id, &rich, rich_addr, 0, 1_000_000, addr(1), 1, true).unwrap();
    // Larger than `cheap`, paying a rate between the two.
    let big = Tx::transfer(p.chain_id, &attacker, attacker_addr, 0, 100_000, addr(1), 1, true).unwrap();
    assert!(big.encoded_len() > cheap.encoded_len());

    let limit = cheap.encoded_len() + dear.encoded_len();
    let mut pool = Mempool::new(p, limit);
    pool.add(cheap.clone(), state).unwrap();
    pool.add(dear.clone(), state).unwrap();

    assert_eq!(pool.add(big.clone(), state), Err(MempoolError::Full));
    assert!(!pool.contains(&big.id()));
    assert!(pool.contains(&dear.id()));
    assert!(pool.contains(&cheap.id()), "a rejected transaction must not evict anything");
    assert_eq!(pool.bytes(), limit);
    assert_eq!(pool.len(), 2);
}

/// FINDING 4 (fixed). `next_difficulty` used to jump to u64::MAX at 46
/// half-lives ahead of schedule regardless of the starting difficulty. Now it
/// keeps doubling until the value genuinely no longer fits in 64 bits.
#[test]
fn regression_difficulty_doubles_until_it_truly_saturates() {
    let p = base_params(); // initial_difficulty = 16
    let h = 1_000_000u64;
    let on_time = p.genesis_time + (h + 1) * p.block_time;
    let at = |half_lives: u64| next_difficulty(&p, h, on_time - half_lives * p.difficulty_half_life);
    for n in 0..60u64 {
        assert_eq!(at(n), 16u64 << n, "{n} half-lives ahead");
    }
    assert_eq!(at(60), u64::MAX);
    assert_eq!(at(200), u64::MAX);
}

/// COVERAGE (found sound). The crit-bit root is independent of insertion order
/// and lookups are exact for adversarial key patterns: keys differing only in
/// the first bit, only in the last bit, in adjacent bits, and sharing long
/// prefixes; updates in place do not change the shape.
#[test]
fn audit_critbit_structured_keys_are_canonical() {
    use eonproof_core::state::{Account, State};
    let mut keys: Vec<Address> = Vec::new();
    let mut push = |k: [u8; 32]| {
        if !keys.contains(&Address(k)) {
            keys.push(Address(k));
        }
    };
    push([0u8; 32]);
    push([0xff; 32]);
    for bit in 0..256usize {
        let mut k = [0u8; 32];
        k[bit / 8] ^= 0x80 >> (bit % 8); // single bit set
        push(k);
        let mut k = [0xffu8; 32];
        k[bit / 8] ^= 0x80 >> (bit % 8); // single bit clear
        push(k);
        let mut k = [0u8; 32]; // prefix of ones up to `bit`
        for b in 0..=bit {
            k[b / 8] |= 0x80 >> (b % 8);
        }
        push(k);
        let mut k = [0xa5u8; 32]; // long shared prefix, two adjacent bits flipped
        k[bit / 8] ^= 0x80 >> (bit % 8);
        if bit + 1 < 256 {
            k[(bit + 1) / 8] ^= 0x80 >> ((bit + 1) % 8);
        }
        push(k);
    }
    let n = keys.len();
    let acct = |i: usize| Account { balance: i as u64 + 1, nonce: i as u64, key: None };
    let build = |order: &dyn Fn(usize) -> usize| {
        let mut s = State::new();
        for i in 0..n {
            let j = order(i);
            s.set(keys[j], Account::default()); // insert, then overwrite in place
            s.set(keys[j], acct(j));
        }
        s
    };
    let fwd = build(&|i| i);
    let rev = build(&|i| n - 1 - i);
    // 7919 is prime and larger than n, so i -> i * 7919 mod n is a permutation.
    assert!(n < 7919);
    let perm = build(&|i| (i * 7919) % n);
    assert_eq!(perm.len(), n);
    assert_eq!(fwd.root_hash(), rev.root_hash());
    assert_eq!(fwd.root_hash(), perm.root_hash());
    assert_eq!(fwd.len(), n);
    assert_eq!(rev.len(), n);
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(fwd.get(k), Some(&acct(i)));
        assert_eq!(rev.get(k), Some(&acct(i)));
    }
    let mut absent = [0x5au8; 32];
    absent[31] = 1;
    assert!(fwd.get(&Address(absent)).is_none());
    // Any single-value change moves the root.
    let mut changed = fwd.clone();
    changed.set(keys[n / 2], Account { balance: 0, nonce: 0, key: None });
    assert_ne!(changed.root_hash(), fwd.root_hash());
}
