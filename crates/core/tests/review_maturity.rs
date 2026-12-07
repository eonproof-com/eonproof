//! Independent review of the reward-maturity rule: random block trees checked
//! against a separate model, plus targeted edge cases.

use eonproof_core::block::{BLOCK_VERSION, Block, BlockHeader, next_difficulty};
use eonproof_core::chain::{Added, BlockError, Chain, MEDIAN_TIME_SPAN, execute_block, genesis_block, reward_slot};
use eonproof_core::hash::{Hash32, tagged};
use eonproof_core::mempool::Mempool;
use eonproof_core::miner::build_template;
use eonproof_core::params::ChainParams;
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::State;
use eonproof_core::tx::{Tx, TxAction};
use std::collections::HashMap;

const T0: u64 = 1_800_000_000;
const NOW: u64 = T0 + 10_000_000;
const ALLOC: u64 = 1_000_000_000;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

fn addr(n: u32) -> Address {
    Address(tagged("review-addr", &[&n.to_be_bytes()]).0)
}

struct MBlock {
    block: Block,
    parent: Hash32,
    height: u64,
    miner: Address,
    /// Subsidy plus fees of this block.
    reward: u64,
    /// Sum of subsidies from genesis to here.
    issued: u128,
    state: State,
    /// Independent ledger of spendable balances (strict mode only).
    ledger: HashMap<Address, u128>,
}

struct Model {
    params: ChainParams,
    blocks: HashMap<Hash32, MBlock>,
    counter: u64,
}

impl Model {
    fn new(params: ChainParams) -> (Model, Hash32) {
        let (block, state) = genesis_block(&params);
        let hash = block.hash();
        let mut ledger = HashMap::new();
        for (a, b) in &params.alloc {
            ledger.insert(*a, u128::from(*b));
        }
        let mut blocks = HashMap::new();
        blocks.insert(
            hash,
            MBlock { block, parent: Hash32([0; 32]), height: 0, miner: Address([0; 32]), reward: 0, issued: 0, state, ledger },
        );
        (Model { params, blocks, counter: 0 }, hash)
    }

    fn mtp(&self, hash: &Hash32) -> u64 {
        let mut times = Vec::new();
        let mut cursor = *hash;
        while times.len() < MEDIAN_TIME_SPAN {
            let b = &self.blocks[&cursor];
            times.push(b.block.header.timestamp);
            if b.height == 0 {
                break;
            }
            cursor = b.parent;
        }
        times.sort_unstable();
        times[times.len() / 2]
    }

    /// The ancestor `back` blocks above... below `hash` (0 = itself), by parent pointers only.
    fn ancestor(&self, hash: &Hash32, back: u64) -> Hash32 {
        let mut cursor = *hash;
        for _ in 0..back {
            cursor = self.blocks[&cursor].parent;
        }
        cursor
    }

    fn mine(&mut self, parent: Hash32, timestamp: u64, miner: Address, txs: Vec<Tx>) -> Hash32 {
        let m = self.params.reward_maturity;
        let pb = &self.blocks[&parent];
        let height = pb.height + 1;
        let difficulty = next_difficulty(&self.params, pb.height, pb.block.header.timestamp);
        // The model's own idea of whose reward matures: height - m, by parent pointers.
        let matured = if m > 0 && height > m { Some(self.ancestor(&parent, m - 1)) } else { None };
        let matured_miner = matured.map(|h| {
            assert_eq!(self.blocks[&h].height, height - m);
            self.blocks[&h].miner
        });
        let state =
            execute_block(&self.params, &pb.state, height, &miner, &txs, matured_miner.as_ref()).expect("model block must execute");

        let mut ledger = pb.ledger.clone();
        let mut fees = 0u64;
        for tx in &txs {
            fees += tx.body.fee;
            let TxAction::Transfer { to, amount, .. } = &tx.body.action else { panic!("transfers only") };
            *ledger.get_mut(&tx.body.from).unwrap() -= u128::from(tx.body.fee) + u128::from(*amount);
            *ledger.entry(*to).or_default() += u128::from(*amount);
        }
        let reward = self.params.subsidy(height) + fees;
        if m == 0 {
            *ledger.entry(miner).or_default() += u128::from(reward);
        } else if let Some(h) = matured {
            let b = &self.blocks[&h];
            *ledger.entry(b.miner).or_default() += u128::from(b.reward);
        }
        let issued = pb.issued + u128::from(self.params.subsidy(height));

        self.counter += 1;
        let mut header = BlockHeader {
            version: BLOCK_VERSION,
            chain_id: self.params.chain_id,
            height,
            prev_hash: parent,
            tx_root: Block::tx_root(&txs),
            state_root: state.root_hash(),
            timestamp,
            difficulty,
            miner,
            nonce: self.counter << 40,
        };
        assert!(header.grind(u64::MAX));
        let block = Block { header, txs };
        let hash = block.hash();
        self.blocks.insert(hash, MBlock { block, parent, height, miner, reward, issued, state, ledger });
        hash
    }

    /// Checks the state of `hash` against the independent ledger.
    fn check(&self, hash: &Hash32, strict: bool, allocated: u128) {
        let b = &self.blocks[hash];
        let m = self.params.reward_maturity;
        assert_eq!(b.state.total_supply(), allocated + b.issued, "supply at height {}", b.height);
        if !strict {
            return;
        }
        for (a, bal) in &b.ledger {
            assert_eq!(u128::from(b.state.account(a).balance), *bal, "balance at height {} (maturity {m})", b.height);
        }
        // The slots hold exactly the rewards of the last min(height, m) ancestors, each in its own slot.
        let mut cursor = *hash;
        let mut expected: HashMap<u64, u64> = HashMap::new();
        for _ in 0..m.min(b.height) {
            let c = &self.blocks[&cursor];
            expected.insert(c.height % m, c.reward);
            cursor = c.parent;
        }
        for slot in 0..m {
            assert_eq!(
                b.state.account(&reward_slot(slot)).balance,
                expected.get(&slot).copied().unwrap_or(0),
                "slot {slot} at height {} (maturity {m})",
                b.height
            );
        }
    }
}

struct Outcome {
    accepted: usize,
    side: usize,
    reorgs: usize,
    deepest_reorg: usize,
    too_deep: usize,
    low_work: usize,
    templates: usize,
}

fn run(seed: u64, maturity: u64, max_reorg_depth: u64, tiny_subsidy: bool, strict: bool, blocks: usize) -> Outcome {
    let mut rng = Rng(seed);
    let alice = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let alice_addr = alice.public_key().unwrap().address();
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 64;
    p.min_difficulty = 1;
    p.reward_maturity = maturity;
    p.max_reorg_depth = max_reorg_depth;
    p.alloc = vec![(alice_addr, ALLOC)];
    if tiny_subsidy {
        // Subsidy 5, 2, 1, 0, 0, ...: zero rewards from height 18.
        p.initial_subsidy = 5;
        p.halving_interval = 6;
    }
    let mut chain = Chain::new(p.clone()).unwrap();
    let (mut model, genesis) = Model::new(p.clone());
    let mut order: Vec<Hash32> = vec![genesis];
    let mut accepted_order: Vec<Hash32> = Vec::new();
    let mut last = genesis;
    let mut forced = 0u64;
    let mut out = Outcome { accepted: 0, side: 0, reorgs: 0, deepest_reorg: 0, too_deep: 0, low_work: 0, templates: 0 };

    let pick_miner = |rng: &mut Rng| -> Address {
        if !strict && maturity > 0 && rng.chance(1, 4) {
            reward_slot(rng.below(maturity + 1))
        } else {
            addr(rng.below(5) as u32)
        }
    };

    for _ in 0..blocks {
        // Parent: usually the tip; often continue the branch being built; sometimes anywhere.
        let roll = rng.below(100);
        if forced == 0 && rng.chance(1, 25) {
            // Start a branch some way below the tip and run it past the tip.
            let back = rng.below(15).min(chain.height());
            last = chain.main_hash_at(chain.height() - back).unwrap();
            forced = back + 1 + rng.below(3);
        }
        let mut parent = if forced > 0 {
            forced -= 1;
            last
        } else if roll < 45 {
            chain.tip_hash()
        } else if roll < 80 {
            last
        } else if roll < 93 {
            order[order.len() - 1 - rng.below(order.len().min(12) as u64) as usize]
        } else {
            order[rng.below(order.len() as u64) as usize]
        };
        if !chain.contains(&parent) {
            parent = chain.tip_hash();
        }
        let pb = &model.blocks[&parent];
        let height = pb.height + 1;
        let schedule = p.genesis_time + height * p.block_time;
        let jitter = rng.below(141) as i64 - 60;
        let ts = ((schedule as i64 + jitter) as u64).max(model.mtp(&parent) + 1);
        let miner = pick_miner(&mut rng);

        let mut txs = Vec::new();
        if rng.chance(1, 5) {
            let account = pb.state.account(&alice_addr);
            let to = if !strict && maturity > 0 && rng.chance(1, 2) { reward_slot(rng.below(maturity + 1)) } else { addr(rng.below(7) as u32) };
            let amount = 1 + rng.below(1000);
            if account.balance > 200_000 {
                txs.push(Tx::transfer(p.chain_id, &alice, alice_addr, account.nonce, 20_000 + rng.below(50), to, amount, account.key.is_none()).unwrap());
            }
        }

        // An honest miner on the tip must build exactly what validators expect.
        let template_root = if parent == chain.tip_hash() {
            let mut pool = Mempool::new(p.clone(), 8 << 20);
            for tx in &txs {
                pool.add(tx.clone(), chain.tip_state()).unwrap();
            }
            let t = build_template(&chain, &pool, miner, ts);
            assert_eq!(t.txs.len(), txs.len());
            out.templates += 1;
            Some(t.header.state_root)
        } else {
            None
        };

        let hash = model.mine(parent, ts, miner, txs);
        if let Some(root) = template_root {
            assert_eq!(root, model.blocks[&hash].block.header.state_root, "build_template disagrees with the model");
        }
        model.check(&hash, strict, u128::from(ALLOC));
        order.push(hash);
        last = hash;

        let block = &model.blocks[&hash].block;
        match chain.add_block(block, NOW) {
            Ok(Added::NewTip { disconnected, .. }) => {
                out.accepted += 1;
                accepted_order.push(hash);
                if !disconnected.is_empty() {
                    out.reorgs += 1;
                    out.deepest_reorg = out.deepest_reorg.max(disconnected.len());
                }
            }
            Ok(Added::SideBranch) => {
                out.accepted += 1;
                out.side += 1;
                accepted_order.push(hash);
            }
            Ok(Added::AlreadyKnown) => panic!("duplicate"),
            Err(BlockError::ForkTooDeep) => out.too_deep += 1,
            Err(BlockError::InsufficientWork) => out.low_work += 1,
            Err(e) => panic!(
                "seed {seed} maturity {maturity} depth {max_reorg_depth}: chain rejected a block the model considers valid at height {height}: {e}"
            ),
        }
        // The chain's tip state is the model's state for that block.
        let tip = chain.tip_hash();
        assert_eq!(chain.tip_state().root_hash(), model.blocks[&tip].state.root_hash());
        model.check(&tip, strict, u128::from(ALLOC));
    }

    // A restart (replay in arrival order) and a from-genesis download of the
    // main chain alone (the node's candidate-chain path) reach the same state.
    let mut replayed = Chain::new(p.clone()).unwrap();
    for h in &accepted_order {
        match replayed.add_block(&model.blocks[h].block, NOW) {
            Ok(_) => {}
            Err(e) => panic!("replay rejected a block: {e}"),
        }
    }
    assert_eq!(replayed.tip_hash(), chain.tip_hash());
    assert_eq!(replayed.tip_state().root_hash(), chain.tip_state().root_hash());
    let mut linear = Chain::new(p).unwrap();
    for height in 1..=chain.height() {
        let h = chain.main_hash_at(height).unwrap();
        assert!(matches!(linear.add_block(&model.blocks[&h].block, NOW), Ok(Added::NewTip { .. })));
    }
    assert_eq!(linear.tip_state().root_hash(), chain.tip_state().root_hash());
    out
}

fn sweep(strict: bool, tiny_subsidy: bool, seeds: u64, blocks: usize) {
    let mut total = Outcome { accepted: 0, side: 0, reorgs: 0, deepest_reorg: 0, too_deep: 0, low_work: 0, templates: 0 };
    let mut runs = 0;
    for &maturity in &[0u64, 1, 2, 3, 5, 8, 20] {
        for &depth in &[1u64, 2, 4, 9, 1000] {
            for seed in 0..seeds {
                let o = run(seed * 7919 + maturity * 131 + depth, maturity, depth, tiny_subsidy, strict, blocks);
                total.accepted += o.accepted;
                total.side += o.side;
                total.reorgs += o.reorgs;
                total.deepest_reorg = total.deepest_reorg.max(o.deepest_reorg);
                total.too_deep += o.too_deep;
                total.low_work += o.low_work;
                total.templates += o.templates;
                runs += 1;
            }
        }
    }
    eprintln!(
        "strict={strict} tiny={tiny_subsidy}: {runs} runs, {} accepted ({} side), {} reorgs (deepest {}), {} too deep, {} low work, {} templates",
        total.accepted, total.side, total.reorgs, total.deepest_reorg, total.too_deep, total.low_work, total.templates
    );
    assert!(total.reorgs > 0 && total.side > 0);
}

#[test]
fn random_trees_match_the_independent_model_strict() {
    sweep(true, false, 3, 220);
}

#[test]
fn random_trees_match_the_independent_model_strict_zero_rewards() {
    sweep(true, true, 3, 220);
}

#[test]
fn random_trees_conserve_supply_with_slots_as_miners_and_recipients() {
    sweep(false, false, 3, 220);
    sweep(false, true, 2, 220);
}
