//! Block validation and fork choice.
//!
//! The chain accepts a block only if every rule below holds, and follows the
//! branch with the most accumulated work. Checks are ordered cheapest first,
//! with proof of work ahead of anything expensive, so junk costs an attacker
//! far more to produce than it costs us to reject.

use crate::block::{BLOCK_VERSION, Block, BlockHeader, StrippedBlock, pow_ok, required_difficulty};
use crate::hash::{Hash32, merkle_root, tagged};
use crate::params::{ChainParams, ParamsError};
use crate::sig::Address;
use crate::state::{Account, State, TxError, apply_stripped_tx, apply_tx};
use crate::tx::{StrippedTx, Tx};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;

/// Number of previous blocks whose median timestamp a new block must exceed.
pub const MEDIAN_TIME_SPAN: usize = 11;

/// A block that does not become the tip is only tracked if its branch has at
/// least as much work as the main chain had this many blocks ago. Ordinary
/// short forks pass easily. A branch far behind is refused, so an attacker
/// cannot fill memory with cheap low-work blocks; a genuinely heavier chain
/// that forks further back is adopted through the header-verified path instead
/// (see `HeaderVerifier`).
pub const SIDE_BRANCH_WINDOW: u64 = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockError {
    BadVersion,
    WrongChain,
    /// The parent block is not known. Not necessarily invalid: fetch the parent first.
    UnknownParent,
    BadHeight,
    BadDifficulty { expected: u64, got: u64 },
    BadProofOfWork,
    TimestampTooOld,
    TimestampTooFarAhead,
    /// The block builds on a point older than `max_reorg_depth`, which is final.
    ForkTooDeep,
    /// The block's branch is too far behind the main chain to be worth tracking.
    InsufficientWork,
    CheckpointMismatch,
    TooLarge,
    BadTxRoot,
    BadTx { index: usize, error: TxError },
    BadStateRoot,
    RewardOverflow,
    /// The block whose reward matures here could not be found among the ancestors.
    MissingMaturedMiner,
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockError::BadVersion => write!(f, "unsupported block version"),
            BlockError::WrongChain => write!(f, "block is for a different chain"),
            BlockError::UnknownParent => write!(f, "parent block is unknown"),
            BlockError::BadHeight => write!(f, "height is not parent height + 1"),
            BlockError::BadDifficulty { expected, got } => write!(f, "difficulty {got}, expected {expected}"),
            BlockError::BadProofOfWork => write!(f, "hash does not meet the difficulty"),
            BlockError::TimestampTooOld => write!(f, "timestamp is not after the median of recent blocks"),
            BlockError::TimestampTooFarAhead => write!(f, "timestamp is too far in the future"),
            BlockError::ForkTooDeep => write!(f, "block forks from below the finality depth"),
            BlockError::InsufficientWork => write!(f, "block's branch has too little work to be tracked"),
            BlockError::CheckpointMismatch => write!(f, "block conflicts with a checkpoint"),
            BlockError::TooLarge => write!(f, "block exceeds the size limit"),
            BlockError::BadTxRoot => write!(f, "transaction root does not match the transactions"),
            BlockError::BadTx { index, error } => write!(f, "transaction {index} is invalid: {error}"),
            BlockError::BadStateRoot => write!(f, "state root does not match the result of execution"),
            BlockError::RewardOverflow => write!(f, "block reward overflows"),
            BlockError::MissingMaturedMiner => write!(f, "cannot find the block whose reward matures"),
        }
    }
}

impl std::error::Error for BlockError {}

/// The header rules that need no transaction data. Shared by full validation
/// and by `HeaderVerifier`, so the two can never disagree.
fn check_header(
    params: &ChainParams,
    header: &BlockHeader,
    hash: &Hash32,
    parent_hash: &Hash32,
    parent_height: u64,
    parent_time: u64,
    parent_difficulty: u64,
    median_time_past: u64,
    now: u64,
) -> Result<(), BlockError> {
    if header.version != BLOCK_VERSION {
        return Err(BlockError::BadVersion);
    }
    if header.chain_id != params.chain_id {
        return Err(BlockError::WrongChain);
    }
    if header.prev_hash != *parent_hash {
        return Err(BlockError::UnknownParent);
    }
    if parent_height.checked_add(1) != Some(header.height) {
        return Err(BlockError::BadHeight);
    }
    let expected = required_difficulty(params, parent_height, parent_time, parent_difficulty, header.timestamp);
    if header.difficulty != expected {
        return Err(BlockError::BadDifficulty { expected, got: header.difficulty });
    }
    if !pow_ok(hash, header.difficulty) {
        return Err(BlockError::BadProofOfWork);
    }
    if header.timestamp <= median_time_past {
        return Err(BlockError::TimestampTooOld);
    }
    if header.timestamp > now.saturating_add(params.max_future_drift) {
        return Err(BlockError::TimestampTooFarAhead);
    }
    if params.checkpoints.iter().any(|(h, expect)| *h == header.height && expect != hash) {
        return Err(BlockError::CheckpointMismatch);
    }
    Ok(())
}

fn median(times: &VecDeque<u64>) -> u64 {
    let mut v: Vec<u64> = times.iter().copied().collect();
    v.sort_unstable();
    v[v.len() / 2]
}

/// Where the reward of a block waits until it matures. There are
/// `reward_maturity` such slots, used in rotation: the block at `height` uses
/// slot `height % reward_maturity`, which is free again by then because its
/// previous occupant, the block `reward_maturity` earlier, has just matured.
///
/// A slot is an ordinary account that nobody can spend from: its address is a
/// hash under a tag that no public key hashes to.
pub fn reward_slot(slot: u64) -> Address {
    Address(tagged("eonproof/reward-slot", &[&slot.to_be_bytes()]).0)
}

/// Books the reward of the block at `height`.
///
/// Without a maturity period the miner is credited at once. With one, the
/// reward goes into this height's slot, and what the slot held (the reward of
/// the block `reward_maturity` earlier) is paid to `matured_miner`, the miner
/// of that earlier block. Coins are only ever moved, never created or lost:
/// anything sent to a slot by mistake is paid out with the reward it sits beside.
pub fn pay_reward(
    params: &ChainParams,
    state: &mut State,
    height: u64,
    miner: &Address,
    reward: u64,
    matured_miner: Option<&Address>,
) -> Result<(), BlockError> {
    let credit = |state: &mut State, to: &Address, amount: u64| -> Result<(), BlockError> {
        let mut account = state.account(to);
        account.balance = account.balance.checked_add(amount).ok_or(BlockError::RewardOverflow)?;
        state.set(*to, account);
        Ok(())
    };
    let maturity = params.reward_maturity;
    if maturity == 0 {
        return credit(state, miner, reward);
    }
    let slot = reward_slot(height % maturity);
    if height > maturity {
        let to = matured_miner.ok_or(BlockError::MissingMaturedMiner)?;
        // Empty the slot before crediting, so the books balance even if the
        // matured miner's address is the slot itself.
        let mut held = state.account(&slot);
        let payout = held.balance;
        held.balance = 0;
        state.set(slot, held);
        credit(state, to, payout)?;
    }
    credit(state, &slot, reward)
}

/// Applies a block's transactions and reward to `parent_state`.
/// `matured_miner` is the miner of the block `reward_maturity` below this one,
/// when there is such a block (see `Chain::matured_miner`).
pub fn execute_block(
    params: &ChainParams,
    parent_state: &State,
    height: u64,
    miner: &Address,
    txs: &[Tx],
    matured_miner: Option<&Address>,
) -> Result<State, BlockError> {
    let mut state = parent_state.clone();
    let mut reward = params.subsidy(height);
    for (index, tx) in txs.iter().enumerate() {
        let fee = apply_tx(&mut state, tx, params, height).map_err(|error| BlockError::BadTx { index, error })?;
        reward = reward.checked_add(fee).ok_or(BlockError::RewardOverflow)?;
    }
    pay_reward(params, &mut state, height, miner, reward, matured_miner)?;
    Ok(state)
}

/// As [`execute_block`], for a block whose signatures are no longer held.
pub fn execute_stripped_block(
    params: &ChainParams,
    parent_state: &State,
    height: u64,
    miner: &Address,
    txs: &[StrippedTx],
    matured_miner: Option<&Address>,
) -> Result<State, BlockError> {
    let mut state = parent_state.clone();
    let mut reward = params.subsidy(height);
    for (index, tx) in txs.iter().enumerate() {
        let fee = apply_stripped_tx(&mut state, tx, params, height).map_err(|error| BlockError::BadTx { index, error })?;
        reward = reward.checked_add(fee).ok_or(BlockError::RewardOverflow)?;
    }
    pay_reward(params, &mut state, height, miner, reward, matured_miner)?;
    Ok(state)
}

pub fn genesis_block(params: &ChainParams) -> (Block, State) {
    let mut state = State::new();
    for (addr, balance) in &params.alloc {
        state.set(*addr, Account { balance: *balance, nonce: 0, key: None });
    }
    let header = BlockHeader {
        version: BLOCK_VERSION,
        chain_id: params.chain_id,
        height: 0,
        // The genesis block has no parent; this slot commits to the chain
        // parameters instead, making them part of the network's identity.
        prev_hash: params.digest(),
        tx_root: merkle_root(&[]),
        state_root: state.root_hash(),
        timestamp: params.genesis_time,
        difficulty: params.initial_difficulty,
        miner: Address([0u8; 32]),
        nonce: 0,
    };
    (Block { header, txs: Vec::new() }, state)
}

struct Entry {
    header: BlockHeader,
    total_work: u128,
    /// State after this block. Dropped once the block is deeper than `max_reorg_depth`.
    state: Option<State>,
}

/// What happened to the main chain when a block was added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Added {
    /// The block was already known.
    AlreadyKnown,
    /// Stored on a side branch; the tip did not change.
    SideBranch,
    /// The block is the new tip. `disconnected` lists blocks that left the
    /// main chain (newest first) and `connected` those that joined it (oldest
    /// first); for a simple extension `disconnected` is empty.
    NewTip { disconnected: Vec<Hash32>, connected: Vec<Hash32> },
}

pub struct Chain {
    params: ChainParams,
    entries: HashMap<Hash32, Entry>,
    by_height: BTreeMap<u64, Vec<Hash32>>,
    /// Main-chain block hash at each height.
    main: Vec<Hash32>,
    /// Heights below this have had side branches and state snapshots dropped.
    pruned_below: u64,
}

impl Chain {
    pub fn new(params: ChainParams) -> Result<Chain, ParamsError> {
        params.validate()?;
        let (genesis, state) = genesis_block(&params);
        let hash = genesis.hash();
        let mut entries = HashMap::new();
        entries.insert(
            hash,
            Entry { header: genesis.header, total_work: 0, state: Some(state) },
        );
        let mut by_height = BTreeMap::new();
        by_height.insert(0, vec![hash]);
        Ok(Chain { params, entries, by_height, main: vec![hash], pruned_below: 0 })
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    pub fn genesis_hash(&self) -> Hash32 {
        self.main[0]
    }

    pub fn tip_hash(&self) -> Hash32 {
        *self.main.last().expect("chain always has genesis")
    }

    pub fn height(&self) -> u64 {
        self.main.len() as u64 - 1
    }

    pub fn tip_header(&self) -> &BlockHeader {
        &self.entries[&self.tip_hash()].header
    }

    pub fn tip_state(&self) -> &State {
        self.entries[&self.tip_hash()].state.as_ref().expect("tip state is never pruned")
    }

    pub fn total_work(&self) -> u128 {
        self.entries[&self.tip_hash()].total_work
    }

    pub fn header(&self, hash: &Hash32) -> Option<&BlockHeader> {
        self.entries.get(hash).map(|e| &e.header)
    }

    pub fn contains(&self, hash: &Hash32) -> bool {
        self.entries.contains_key(hash)
    }

    /// The state after the given block, while it is kept: for the newest `max_reorg_depth` blocks.
    pub fn state_after(&self, hash: &Hash32) -> Option<&State> {
        self.entries.get(hash)?.state.as_ref()
    }

    /// Mining rewards of `miner` that are still waiting to mature at the tip:
    /// the amount held for it, how many rewards that is, and the height of
    /// the block that will pay out the earliest of them.
    ///
    /// Read from the slots themselves, so it is exactly what will be paid.
    pub fn maturing_rewards(&self, miner: &Address) -> (u64, u64, Option<u64>) {
        let maturity = self.params.reward_maturity;
        let tip = self.height();
        if maturity == 0 {
            return (0, 0, None);
        }
        let state = self.tip_state();
        let (mut amount, mut count, mut next) = (0u64, 0u64, None);
        // The rewards still held are those of the last `maturity` blocks.
        for height in tip.saturating_sub(maturity - 1).max(1)..=tip {
            let mined_it = self.main_hash_at(height).and_then(|hash| self.header(&hash)).is_some_and(|h| h.miner == *miner);
            if mined_it {
                amount = amount.saturating_add(state.account(&reward_slot(height % maturity)).balance);
                count += 1;
                next.get_or_insert(height + maturity);
            }
        }
        (amount, count, next)
    }

    pub fn main_hash_at(&self, height: u64) -> Option<Hash32> {
        usize::try_from(height).ok().and_then(|h| self.main.get(h)).copied()
    }

    pub fn is_on_main_chain(&self, hash: &Hash32) -> bool {
        self.entries.get(hash).is_some_and(|e| self.main_hash_at(e.header.height) == Some(*hash))
    }

    /// Median timestamp of the block `hash` and its ancestors, up to `MEDIAN_TIME_SPAN` blocks.
    fn median_time_past(&self, hash: &Hash32) -> u64 {
        let mut times = VecDeque::with_capacity(MEDIAN_TIME_SPAN);
        let mut cursor = *hash;
        while times.len() < MEDIAN_TIME_SPAN {
            let Some(entry) = self.entries.get(&cursor) else { break };
            times.push_back(entry.header.timestamp);
            if entry.header.height == 0 {
                break;
            }
            cursor = entry.header.prev_hash;
        }
        median(&times)
    }

    /// The earliest timestamp a block on top of the current tip may carry.
    pub fn min_next_timestamp(&self) -> u64 {
        self.median_time_past(&self.tip_hash()).saturating_add(1)
    }

    /// The miner whose reward matures in a block at `height` built on
    /// `parent`: the miner of that block's ancestor `reward_maturity` below
    /// it. `None` while the chain is younger than the maturity period, or when
    /// there is no maturity period.
    pub fn matured_miner(&self, parent: &Hash32, height: u64) -> Result<Option<Address>, BlockError> {
        let maturity = self.params.reward_maturity;
        if maturity == 0 || height <= maturity {
            return Ok(None);
        }
        let target = height - maturity;
        let mut cursor = *parent;
        loop {
            let entry = self.entries.get(&cursor).ok_or(BlockError::MissingMaturedMiner)?;
            if entry.header.height < target {
                return Err(BlockError::MissingMaturedMiner);
            }
            if entry.header.height == target {
                return Ok(Some(entry.header.miner));
            }
            // Once the walk reaches the main chain, the rest of the way is the main chain.
            if self.main_hash_at(entry.header.height) == Some(cursor) {
                let hash = self.main_hash_at(target).ok_or(BlockError::MissingMaturedMiner)?;
                let found = self.entries.get(&hash).ok_or(BlockError::MissingMaturedMiner)?;
                return Ok(Some(found.header.miner));
            }
            cursor = entry.header.prev_hash;
        }
    }

    /// Difficulty required of a block on top of the tip that arrives exactly on pace.
    pub fn next_difficulty(&self) -> u64 {
        self.difficulty_at(self.tip_header().timestamp.saturating_add(self.params.block_time))
    }

    /// Difficulty required of a block on top of the tip that is stamped `time`.
    pub fn difficulty_at(&self, time: u64) -> u64 {
        let tip = self.tip_header();
        required_difficulty(&self.params, tip.height, tip.timestamp, tip.difficulty, time)
    }

    /// Fully validates `block` and adds it. `now` is the local clock in Unix seconds.
    pub fn add_block(&mut self, block: &Block, now: u64) -> Result<Added, BlockError> {
        let h = &block.header;
        self.add(h, block.encode().len(), || Block::tx_root(&block.txs), |params, parent, matured| {
            execute_block(params, parent, h.height, &h.miner, &block.txs, matured)
        }, now)
    }

    /// Adds a block this node accepted in full earlier and has since
    /// stripped of its signatures: on start-up, from its own disk. Every
    /// rule is applied except the signature checks themselves, and the
    /// result must still be exactly the state the header commits to, so the
    /// stored transactions cannot have been altered in any way that matters.
    pub fn add_stripped_block(&mut self, block: &StrippedBlock, now: u64) -> Result<Added, BlockError> {
        let h = &block.header;
        self.add(h, block.size as usize, || block.tx_root(), |params, parent, matured| {
            execute_stripped_block(params, parent, h.height, &h.miner, &block.txs, matured)
        }, now)
    }

    fn add(
        &mut self,
        header: &BlockHeader,
        size: usize,
        tx_root: impl FnOnce() -> Hash32,
        execute: impl FnOnce(&ChainParams, &State, Option<&Address>) -> Result<State, BlockError>,
        now: u64,
    ) -> Result<Added, BlockError> {
        let hash = header.hash();
        if self.entries.contains_key(&hash) {
            return Ok(Added::AlreadyKnown);
        }
        let parent = self.entries.get(&header.prev_hash).ok_or(BlockError::UnknownParent)?;
        check_header(
            &self.params,
            header,
            &hash,
            &header.prev_hash,
            parent.header.height,
            parent.header.timestamp,
            parent.header.difficulty,
            self.median_time_past(&header.prev_hash),
            now,
        )?;
        let parent_state = parent.state.as_ref().ok_or(BlockError::ForkTooDeep)?;
        // A block may also not displace history that is already final.
        if header.height < self.pruned_below {
            return Err(BlockError::ForkTooDeep);
        }

        if size > self.params.max_block_bytes as usize {
            return Err(BlockError::TooLarge);
        }
        if tx_root() != header.tx_root {
            return Err(BlockError::BadTxRoot);
        }
        let matured = self.matured_miner(&header.prev_hash, header.height)?;
        let state = execute(&self.params, parent_state, matured.as_ref())?;
        if state.root_hash() != header.state_root {
            return Err(BlockError::BadStateRoot);
        }

        let total_work = parent.total_work.saturating_add(u128::from(header.difficulty));
        let becomes_tip = total_work > self.total_work();

        let mut connected = vec![hash];
        let mut fork_hash = header.prev_hash;
        if becomes_tip {
            // Walk back to the main chain. Every ancestor must still be known;
            // a branch with a pruned ancestor forks below the finality depth.
            loop {
                let entry = self.entries.get(&fork_hash).ok_or(BlockError::ForkTooDeep)?;
                if self.main_hash_at(entry.header.height) == Some(fork_hash) {
                    break;
                }
                connected.push(fork_hash);
                fork_hash = entry.header.prev_hash;
            }
            // A checkpoint the main chain has already passed is permanent: no
            // branch may replace the checkpointed block, however much work it
            // has. (A branch can out-work the main chain while being shorter,
            // so it need not contain a block at the checkpoint height at all.)
            let fork_height = self.entries[&fork_hash].header.height;
            let tip_height = self.height();
            if self.params.checkpoints.iter().any(|(h, _)| *h > fork_height && *h <= tip_height) {
                return Err(BlockError::CheckpointMismatch);
            }
        } else {
            let reference_height = self.height().saturating_sub(SIDE_BRANCH_WINDOW);
            let reference_work = self.entries[&self.main[reference_height as usize]].total_work;
            if total_work < reference_work {
                return Err(BlockError::InsufficientWork);
            }
        }

        self.entries.insert(hash, Entry { header: header.clone(), total_work, state: Some(state) });
        self.by_height.entry(header.height).or_default().push(hash);

        // Fork choice: strictly more work wins; on a tie the block seen first stays.
        if !becomes_tip {
            return Ok(Added::SideBranch);
        }
        connected.reverse();
        let fork_height = self.entries[&fork_hash].header.height as usize;
        let disconnected: Vec<Hash32> = self.main[fork_height + 1..].iter().rev().copied().collect();
        self.main.truncate(fork_height + 1);
        self.main.extend_from_slice(&connected);
        self.prune();
        Ok(Added::NewTip { disconnected, connected })
    }

    /// Drops state snapshots and side branches that are now too deep to matter.
    fn prune(&mut self) {
        let keep_from = self.height().saturating_sub(self.params.max_reorg_depth);
        while self.pruned_below < keep_from {
            let height = self.pruned_below;
            let main_hash = self.main[height as usize];
            let mut removed: Vec<Hash32> = Vec::new();
            if let Some(hashes) = self.by_height.remove(&height) {
                for h in hashes {
                    if h == main_hash {
                        if let Some(entry) = self.entries.get_mut(&h) {
                            entry.state = None;
                        }
                    } else {
                        self.entries.remove(&h);
                        removed.push(h);
                    }
                }
            }
            // A removed side block's descendants can never rejoin the main
            // chain; remove them too, so no block is left without its ancestors.
            let mut above = height + 1;
            while !removed.is_empty() {
                let Some(hashes) = self.by_height.get_mut(&above) else { break };
                let mut next_removed = Vec::new();
                hashes.retain(|h| {
                    let orphaned = self.entries.get(h).is_some_and(|e| removed.contains(&e.header.prev_hash));
                    if orphaned {
                        next_removed.push(*h);
                    }
                    !orphaned
                });
                for h in &next_removed {
                    self.entries.remove(h);
                }
                removed = next_removed;
                above += 1;
            }
            self.pruned_below += 1;
        }
    }

    /// Main-chain hashes from the tip backwards, dense near the tip and
    /// exponentially sparser further back, always ending at genesis. A peer
    /// uses it to find the last block we have in common.
    pub fn locator(&self) -> Vec<Hash32> {
        self.locator_from_height(self.height())
    }

    fn locator_from_height(&self, from: u64) -> Vec<Hash32> {
        let mut out = Vec::new();
        let mut height = from.min(self.height());
        let mut step = 1u64;
        loop {
            out.push(self.main[height as usize]);
            if height == 0 {
                break;
            }
            if out.len() >= 10 {
                step = step.saturating_mul(2);
            }
            height = height.saturating_sub(step);
        }
        out
    }

    /// A locator that starts at `start`, which may be on a side branch: the
    /// branch's blocks back to where it leaves the main chain, then the usual
    /// main-chain locator from there. Used to continue downloading a branch
    /// that has not (yet) become the main chain. Falls back to the plain
    /// locator if `start` is unknown.
    pub fn locator_from(&self, start: &Hash32) -> Vec<Hash32> {
        const MAX_BRANCH_ENTRIES: usize = 32;
        let mut out = Vec::new();
        let mut cursor = *start;
        loop {
            let Some(entry) = self.entries.get(&cursor) else { return self.locator() };
            if self.main_hash_at(entry.header.height) == Some(cursor) {
                out.extend(self.locator_from_height(entry.header.height));
                return out;
            }
            if out.len() >= MAX_BRANCH_ENTRIES {
                out.extend(self.locator());
                return out;
            }
            out.push(cursor);
            cursor = entry.header.prev_hash;
        }
    }

    /// Height of the first locator entry that is on our main chain.
    pub fn find_fork_point(&self, locator: &[Hash32]) -> u64 {
        locator
            .iter()
            .find(|h| self.is_on_main_chain(h))
            .and_then(|h| self.entries.get(h))
            .map_or(0, |e| e.header.height)
    }
}

/// Verifies a chain of headers from genesis using constant memory, without
/// storing them. A node uses this to check a peer's claim of having more work
/// before committing to download that peer's blocks.
pub struct HeaderVerifier {
    params: ChainParams,
    tip_hash: Hash32,
    tip_height: u64,
    tip_time: u64,
    tip_difficulty: u64,
    recent_times: VecDeque<u64>,
    total_work: u128,
}

impl HeaderVerifier {
    pub fn new(params: ChainParams) -> Result<HeaderVerifier, ParamsError> {
        params.validate()?;
        let (genesis, _) = genesis_block(&params);
        let mut recent_times = VecDeque::with_capacity(MEDIAN_TIME_SPAN);
        recent_times.push_back(genesis.header.timestamp);
        Ok(HeaderVerifier {
            tip_hash: genesis.hash(),
            tip_height: 0,
            tip_time: genesis.header.timestamp,
            tip_difficulty: genesis.header.difficulty,
            recent_times,
            total_work: 0,
            params,
        })
    }

    pub fn push(&mut self, header: &BlockHeader, now: u64) -> Result<(), BlockError> {
        let hash = header.hash();
        check_header(
            &self.params,
            header,
            &hash,
            &self.tip_hash,
            self.tip_height,
            self.tip_time,
            self.tip_difficulty,
            median(&self.recent_times),
            now,
        )?;
        if self.recent_times.len() == MEDIAN_TIME_SPAN {
            self.recent_times.pop_front();
        }
        self.recent_times.push_back(header.timestamp);
        self.tip_hash = hash;
        self.tip_height = header.height;
        self.tip_time = header.timestamp;
        self.tip_difficulty = header.difficulty;
        self.total_work = self.total_work.saturating_add(u128::from(header.difficulty));
        Ok(())
    }

    pub fn tip_hash(&self) -> Hash32 {
        self.tip_hash
    }

    pub fn height(&self) -> u64 {
        self.tip_height
    }

    pub fn total_work(&self) -> u128 {
        self.total_work
    }
}
