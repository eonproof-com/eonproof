//! The reward maturity rule: a block's reward (new coins plus fees) is held
//! in a slot and paid to its miner `reward_maturity` blocks later.

use eonproof_core::block::Block;
use eonproof_core::chain::{Added, BlockError, Chain, execute_block, reward_slot};
use eonproof_core::hash::tagged;
use eonproof_core::mempool::Mempool;
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::TxError;
use eonproof_core::tx::Tx;

const T0: u64 = 1_800_000_000;
const MATURITY: u64 = 3;
const REWARD: u64 = 50 * COIN;

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

fn params(alloc: Vec<(Address, u64)>) -> ChainParams {
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.reward_maturity = MATURITY;
    p.alloc = alloc;
    p
}

fn pool(chain: &Chain) -> Mempool {
    Mempool::new(chain.params().clone(), 8 << 20)
}

fn template(chain: &Chain, pool: &Mempool, miner: Address) -> Block {
    let p = chain.params();
    let ts = p.genesis_time + (chain.height() + 1) * p.block_time;
    let mut block = build_template(chain, pool, miner, ts);
    assert!(block.header.grind(50_000_000), "no nonce found");
    block
}

/// Mines one block paying `miner` and adds it as the new tip.
fn mine(chain: &mut Chain, pool: &Mempool, miner: Address) -> Block {
    let block = template(chain, pool, miner);
    assert!(matches!(chain.add_block(&block, block.header.timestamp).unwrap(), Added::NewTip { .. }));
    block
}

fn mine_empty(chain: &mut Chain, miner: Address) -> Block {
    let empty = pool(chain);
    mine(chain, &empty, miner)
}

fn balance(chain: &Chain, who: &Address) -> u64 {
    chain.tip_state().account(who).balance
}

/// Everything in the state, which must equal everything ever issued.
fn assert_supply(chain: &Chain, allocated: u64) {
    let issued: u128 = (1..=chain.height()).map(|h| u128::from(chain.params().subsidy(h))).sum();
    assert_eq!(chain.tip_state().total_supply(), u128::from(allocated) + issued, "coins were created or lost");
}

#[test]
fn a_reward_is_paid_to_its_miner_exactly_maturity_blocks_later() {
    let mut chain = Chain::new(params(Vec::new())).unwrap();
    let empty = pool(&chain);
    // A different miner for each block, so every payout can be told apart.
    for height in 1..=10u64 {
        mine(&mut chain, &empty, addr(height as u32));
        assert_supply(&chain, 0);
        for earlier in 1..=height {
            let expected = if earlier + MATURITY <= height { REWARD } else { 0 };
            assert_eq!(balance(&chain, &addr(earlier as u32)), expected, "miner of block {earlier} at height {height}");
        }
        // The slots hold exactly the rewards that have not matured yet.
        let held: u64 = (0..MATURITY).map(|slot| balance(&chain, &reward_slot(slot))).sum();
        assert_eq!(held, REWARD * height.min(MATURITY));
    }
}

#[test]
fn fees_mature_with_the_block_that_collected_them_and_immature_coins_cannot_be_spent() {
    let alice = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let alice_addr = alice.public_key().unwrap().address();
    let miner = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let miner_addr = miner.public_key().unwrap().address();
    let p = params(vec![(alice_addr, 10 * COIN)]);
    let mut chain = Chain::new(p.clone()).unwrap();
    let fee = 1_000_000;

    mine_empty(&mut chain, miner_addr); // block 1

    // The miner tries to spend the reward of block 1 straight away.
    let early = Tx::transfer(p.chain_id, &miner, miner_addr, 0, fee, addr(9), COIN, true).unwrap();
    let mut with_early = pool(&chain);
    assert!(matches!(with_early.add(early.clone(), chain.tip_state()), Err(e) if format!("{e:?}").contains("Insufficient")));
    // A block that includes it anyway is invalid.
    let mut bad = template(&chain, &pool(&chain), addr(2));
    bad.txs.push(early.clone());
    bad.header.tx_root = Block::tx_root(&bad.txs);
    bad.header.nonce = 0;
    assert!(bad.header.grind(50_000_000));
    assert!(matches!(
        chain.add_block(&bad, bad.header.timestamp),
        Err(BlockError::BadTx { index: 0, error: TxError::InsufficientFunds { .. } })
    ));

    // Block 2 carries a payment from Alice; its fee belongs to block 2's miner.
    let mut with_payment = pool(&chain);
    let payment = Tx::transfer(p.chain_id, &alice, alice_addr, 0, fee, addr(9), COIN, true).unwrap();
    with_payment.add(payment, chain.tip_state()).unwrap();
    let block2 = mine(&mut chain, &with_payment, addr(2));
    assert_eq!(block2.txs.len(), 1);
    assert_eq!(balance(&chain, &addr(2)), 0);
    assert_supply(&chain, 10 * COIN);

    mine_empty(&mut chain, addr(3)); // block 3
    assert_eq!(balance(&chain, &miner_addr), 0);
    mine_empty(&mut chain, addr(4)); // block 4: block 1 matures
    assert_eq!(balance(&chain, &miner_addr), REWARD);
    assert_eq!(balance(&chain, &addr(2)), 0);
    mine_empty(&mut chain, addr(5)); // block 5: block 2 matures, fee included
    assert_eq!(balance(&chain, &addr(2)), REWARD + fee);
    assert_supply(&chain, 10 * COIN);

    // Now that it has matured, the reward of block 1 can be spent.
    let mut spend = pool(&chain);
    spend.add(early, chain.tip_state()).unwrap();
    let block6 = mine(&mut chain, &spend, addr(6));
    assert_eq!(block6.txs.len(), 1);
    assert_eq!(balance(&chain, &miner_addr), REWARD - COIN - fee);
    assert_eq!(balance(&chain, &addr(9)), 2 * COIN);
    assert_supply(&chain, 10 * COIN);
}

#[test]
fn each_branch_pays_the_miners_of_its_own_ancestors() {
    let p = params(Vec::new());
    let mut a = Chain::new(p.clone()).unwrap();
    let mut b = Chain::new(p).unwrap();
    // A shared block 1, then two histories with different miners.
    let shared = mine_empty(&mut a, addr(1));
    b.add_block(&shared, shared.header.timestamp).unwrap();
    let a_blocks: Vec<Block> = (2..=5u32).map(|h| mine_empty(&mut a, addr(100 + h))).collect();
    let b_blocks: Vec<Block> = (2..=7u32).map(|h| mine_empty(&mut b, addr(200 + h))).collect();
    assert_eq!(balance(&a, &addr(102)), REWARD); // block 2 of A matured at height 5
    let _ = a_blocks;

    // A learns of B's longer branch block by block. While it is a side branch
    // its blocks are validated against B's ancestors, not A's main chain.
    let mut switched = false;
    for block in &b_blocks {
        match a.add_block(block, block.header.timestamp).unwrap() {
            Added::SideBranch => assert!(!switched),
            Added::NewTip { .. } => switched = true,
            Added::AlreadyKnown => panic!("unexpected"),
        }
    }
    assert!(switched);
    assert_eq!(a.tip_hash(), b.tip_hash());
    assert_eq!(a.tip_state().root_hash(), b.tip_state().root_hash());
    // After the switch A's own miners hold nothing; B's matured miners are paid.
    for h in 2..=5u32 {
        assert_eq!(balance(&a, &addr(100 + h)), 0);
    }
    assert_eq!(balance(&a, &addr(1)), REWARD);
    for h in 2..=4u32 {
        assert_eq!(balance(&a, &addr(200 + h)), REWARD); // heights 2..4 matured by height 7
    }
    assert_eq!(balance(&a, &addr(205)), 0);
    assert_supply(&a, 0);
}

#[test]
fn a_block_that_pays_the_wrong_miner_is_rejected() {
    let mut chain = Chain::new(params(Vec::new())).unwrap();
    for h in 1..=4u32 {
        mine_empty(&mut chain, addr(h));
    }
    // Block 5 must pay the miner of block 2. Build one that pays a thief instead.
    let thief = addr(666);
    let mut block = template(&chain, &pool(&chain), addr(5));
    let stolen = execute_block(chain.params(), chain.tip_state(), 5, &addr(5), &[], Some(&thief)).unwrap();
    block.header.state_root = stolen.root_hash();
    block.header.nonce = 0;
    assert!(block.header.grind(50_000_000));
    assert_eq!(chain.add_block(&block, block.header.timestamp), Err(BlockError::BadStateRoot));

    // So is one that pays the miner at once, as if there were no maturity period.
    let mut no_wait = chain.params().clone();
    no_wait.reward_maturity = 0;
    let immediate = execute_block(&no_wait, chain.tip_state(), 5, &addr(5), &[], None).unwrap();
    block.header.state_root = immediate.root_hash();
    block.header.nonce = 0;
    assert!(block.header.grind(50_000_000));
    assert_eq!(chain.add_block(&block, block.header.timestamp), Err(BlockError::BadStateRoot));

    // The honest block is accepted and pays the miner of block 2.
    mine_empty(&mut chain, addr(5));
    assert_eq!(balance(&chain, &addr(2)), REWARD);
    assert_eq!(balance(&chain, &thief), 0);
}

#[test]
fn coins_sent_to_a_slot_or_mined_to_a_slot_are_never_lost() {
    let alice = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let alice_addr = alice.public_key().unwrap().address();
    let p = params(vec![(alice_addr, 10 * COIN)]);
    let mut chain = Chain::new(p.clone()).unwrap();
    let fee = 1_000_000;

    // Alice sends 2 coins to the slot that block 2 will use; block 1 is mined
    // *to* a slot address.
    let mut with_gift = pool(&chain);
    with_gift.add(Tx::transfer(p.chain_id, &alice, alice_addr, 0, fee, reward_slot(2), 2 * COIN, true).unwrap(), chain.tip_state()).unwrap();
    mine(&mut chain, &with_gift, reward_slot(1));
    for h in 2..=9u32 {
        mine_empty(&mut chain, addr(h));
        assert_supply(&chain, 10 * COIN);
    }
    // The gift was paid out together with block 2's reward.
    assert_eq!(balance(&chain, &addr(2)), REWARD + 2 * COIN);
    assert_eq!(balance(&chain, &addr(3)), REWARD);
    // Block 1's reward (and Alice's fee) went to slot 1 when it matured at
    // height 4, and from there to the next miner paid out of slot 1: block 4's.
    assert_eq!(balance(&chain, &addr(4)), 2 * REWARD + fee);
}

#[test]
fn the_maturity_period_is_part_of_the_network_identity() {
    let with = params(Vec::new());
    let mut without = with.clone();
    without.reward_maturity = 0;
    assert_ne!(with.digest(), without.digest());
    let mut too_long = with.clone();
    too_long.reward_maturity = 100_001;
    assert!(too_long.validate().is_err());
    assert_eq!(ChainParams::standard(T0).reward_maturity, 500);
}

/// The matured block can lie below the depth at which old states are
/// dropped; its miner is still found, because main-chain headers are kept.
#[test]
fn maturity_works_when_it_is_longer_than_the_reorganisation_depth() {
    let mut p = params(Vec::new());
    p.max_reorg_depth = 2;
    p.reward_maturity = 6;
    let mut chain = Chain::new(p).unwrap();
    for h in 1..=20u32 {
        mine_empty(&mut chain, addr(h));
        assert_supply(&chain, 0);
    }
    for h in 1..=20u32 {
        assert_eq!(balance(&chain, &addr(h)), if h <= 14 { REWARD } else { 0 }, "miner of block {h}");
    }
}

#[test]
fn a_miner_can_see_what_is_still_waiting_and_when_it_unlocks() {
    let (alice, bob) = (addr(1), addr(2));
    let mut chain = Chain::new(params(vec![])).unwrap();
    assert_eq!(chain.maturing_rewards(&alice), (0, 0, None));

    mine_empty(&mut chain, alice); // height 1
    assert_eq!(chain.maturing_rewards(&alice), (REWARD, 1, Some(1 + MATURITY)));
    mine_empty(&mut chain, bob); // 2
    mine_empty(&mut chain, alice); // 3
    assert_eq!(chain.maturing_rewards(&alice), (2 * REWARD, 2, Some(1 + MATURITY)));
    assert_eq!(chain.maturing_rewards(&bob), (REWARD, 1, Some(2 + MATURITY)));
    assert_eq!(balance(&chain, &alice), 0);

    // Block 4 pays out block 1: what waits and what can be spent always add up.
    mine_empty(&mut chain, bob); // 4
    assert_eq!(balance(&chain, &alice), REWARD);
    assert_eq!(chain.maturing_rewards(&alice), (REWARD, 1, Some(3 + MATURITY)));
    assert_eq!(chain.maturing_rewards(&bob), (2 * REWARD, 2, Some(2 + MATURITY)));
    for who in [alice, bob] {
        let mined = (1..=chain.height()).filter(|h| chain.header(&chain.main_hash_at(*h).unwrap()).unwrap().miner == who).count() as u64;
        assert_eq!(balance(&chain, &who) + chain.maturing_rewards(&who).0, mined * REWARD);
    }

    // Without a maturity period nothing ever waits.
    let mut instant = params(vec![]);
    instant.reward_maturity = 0;
    let mut chain = Chain::new(instant).unwrap();
    mine_empty(&mut chain, alice);
    assert_eq!(chain.maturing_rewards(&alice), (0, 0, None));
}
