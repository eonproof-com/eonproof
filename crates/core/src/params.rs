//! Chain parameters. Two nodes are on the same network only if every field
//! here is identical, which the genesis hash enforces: it commits to all of
//! them (see `ChainParams::digest`).

use crate::codec::Writer;
use crate::hash::{Hash32, tagged};
use crate::sig::Address;

/// Base units per coin.
pub const COIN: u64 = 100_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    /// Signed into every transaction, so a transaction for one network is not
    /// valid on a network with a different id. Two networks that share an id
    /// would accept each other's transactions, so every network must choose its
    /// own (`eonproof init` picks one at random).
    pub chain_id: u32,
    /// Timestamp of the genesis block, in seconds since the Unix epoch.
    pub genesis_time: u64,
    /// Target seconds between blocks.
    pub block_time: u64,
    /// Expected hashes per block at genesis.
    pub initial_difficulty: u64,
    /// Difficulty never drops below this.
    pub min_difficulty: u64,
    /// Seconds off schedule that double or halve the difficulty.
    pub difficulty_half_life: u64,
    /// Reward for each block until the first halving, in base units.
    pub initial_subsidy: u64,
    /// Blocks between reward halvings.
    pub halving_interval: u64,
    pub max_block_bytes: u32,
    pub max_tx_bytes: u32,
    /// Every transaction must pay at least this many base units per encoded
    /// byte. Post-quantum signatures are large; this prices the space they use.
    pub min_fee_per_byte: u64,
    /// Blocks dated further than this many seconds ahead of our clock are rejected.
    pub max_future_drift: u64,
    /// A block more than this many blocks below the tip is final: the node
    /// will not switch to a chain that forks below it.
    pub max_reorg_depth: u64,
    /// Balances that exist at genesis.
    pub alloc: Vec<(Address, u64)>,
    /// Block hashes that must appear at the given heights.
    pub checkpoints: Vec<(u64, Hash32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamsError(pub &'static str);

impl std::fmt::Display for ParamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid chain parameters: {}", self.0)
    }
}

impl std::error::Error for ParamsError {}

impl ChainParams {
    /// A local development network. `genesis_time` should be the moment the
    /// network is created: difficulty follows an absolute schedule from it.
    pub fn dev(genesis_time: u64) -> ChainParams {
        ChainParams {
            chain_id: 7701,
            genesis_time,
            block_time: 10,
            initial_difficulty: 1 << 18,
            min_difficulty: 1 << 12,
            difficulty_half_life: 600,
            initial_subsidy: 50 * COIN,
            halving_interval: 2_100_000,
            max_block_bytes: 2 * 1024 * 1024,
            max_tx_bytes: 100 * 1024,
            min_fee_per_byte: 1,
            max_future_drift: 120,
            max_reorg_depth: 1000,
            alloc: Vec::new(),
            checkpoints: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), ParamsError> {
        if self.block_time == 0 || self.difficulty_half_life == 0 {
            return Err(ParamsError("block_time and difficulty_half_life must be positive"));
        }
        // Upper bounds keep the difficulty arithmetic far from overflow.
        if self.block_time > 86_400 || self.difficulty_half_life > 10 * 365 * 86_400 {
            return Err(ParamsError("block_time or difficulty_half_life is unreasonably large"));
        }
        if self.min_fee_per_byte == 0 {
            return Err(ParamsError("min_fee_per_byte must be positive, or state could be filled for free"));
        }
        let mut checkpoint_heights = std::collections::BTreeSet::new();
        for (height, _) in &self.checkpoints {
            if *height == 0 || !checkpoint_heights.insert(*height) {
                return Err(ParamsError("checkpoint heights must be positive and unique"));
            }
        }
        if self.min_difficulty == 0 || self.initial_difficulty < self.min_difficulty {
            return Err(ParamsError("need 1 <= min_difficulty <= initial_difficulty"));
        }
        if self.halving_interval == 0 {
            return Err(ParamsError("halving_interval must be positive"));
        }
        if self.max_reorg_depth == 0 {
            return Err(ParamsError("max_reorg_depth must be positive"));
        }
        // The largest legal transaction must fit in a block alongside the header.
        if self.max_tx_bytes < 256 || u64::from(self.max_block_bytes) < u64::from(self.max_tx_bytes) + 1024 {
            return Err(ParamsError("max_block_bytes must exceed max_tx_bytes by at least 1024"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut allocated: u128 = 0;
        for (addr, amount) in &self.alloc {
            if !seen.insert(*addr) {
                return Err(ParamsError("duplicate address in alloc"));
            }
            allocated += u128::from(*amount);
        }
        // Total issuance is a geometric series bounded by 2 * subsidy * interval.
        // Requiring the whole supply to fit in a u64 means no balance can overflow.
        let mined = (2 * u128::from(self.initial_subsidy)).checked_mul(u128::from(self.halving_interval));
        if mined.and_then(|m| m.checked_add(allocated)).is_none_or(|total| total > u128::from(u64::MAX)) {
            return Err(ParamsError("total supply does not fit in 64 bits"));
        }
        Ok(())
    }

    /// Block reward at `height`. Genesis mints nothing beyond `alloc`.
    pub fn subsidy(&self, height: u64) -> u64 {
        if height == 0 {
            return 0;
        }
        let halvings = height / self.halving_interval;
        if halvings >= 64 { 0 } else { self.initial_subsidy >> halvings }
    }

    /// Commitment to every parameter; placed in the genesis block so that it
    /// is part of the genesis hash.
    pub fn digest(&self) -> Hash32 {
        let mut w = Writer::new();
        w.u32(self.chain_id)
            .u64(self.genesis_time)
            .u64(self.block_time)
            .u64(self.initial_difficulty)
            .u64(self.min_difficulty)
            .u64(self.difficulty_half_life)
            .u64(self.initial_subsidy)
            .u64(self.halving_interval)
            .u32(self.max_block_bytes)
            .u32(self.max_tx_bytes)
            .u64(self.min_fee_per_byte)
            .u64(self.max_future_drift)
            .u64(self.max_reorg_depth);
        let mut alloc = self.alloc.clone();
        alloc.sort();
        w.u32(alloc.len() as u32);
        for (addr, amount) in &alloc {
            w.fixed(&addr.0).u64(*amount);
        }
        // Checkpoints are local policy about which history to accept, not part
        // of the network's identity, so they are deliberately left out.
        tagged("eonproof/params", &[&w.finish()])
    }
}
