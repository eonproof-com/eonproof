//! Chain parameters. Two nodes are on the same network only if every field
//! here is identical, which the genesis hash enforces: it commits to all of
//! them (see `ChainParams::digest`).

use crate::codec::Writer;
use crate::hash::{Hash32, tagged};
use crate::sig::Address;

/// Base units per coin.
pub const COIN: u64 = 100_000_000;

/// The supply cap of a network using the standard economics, in base units:
/// 21 million coins. Mining issues slightly less than this in total, because
/// each halving rounds the reward down to a whole base unit.
pub const MAX_SUPPLY: u64 = 21_000_000 * COIN;

/// A rule for difficulty that reacts within hours and eases while a block is
/// awaited (see `block::retargeted_difficulty`), in force from `height` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retarget {
    /// The first block whose difficulty follows the rule.
    pub height: u64,
    /// Seconds off the target pace that double or halve the difficulty.
    pub half_life: u64,
}

/// What a payment costs, on top of its fee, when it goes to an address the
/// chain holds no account for, in force from `height` on. The amount is
/// destroyed (see `state::opened_accounts`). An account is kept by every node
/// for ever, and without this one could be opened for the fee of a single
/// payment, so filling every block with payments to new addresses would cost
/// under half a percent of the blocks' rewards and add about a hundred
/// megabytes a day to every node. See DESIGN.md, "Opening an account".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountCharge {
    /// The first block in which it is charged.
    pub height: u64,
    /// In base units.
    pub amount: u64,
}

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
    /// Blocks before a mining reward can be spent. A block's reward (new coins
    /// plus fees) is held aside and paid to its miner this many blocks later,
    /// so that coins from a block that is later reorganised away have not
    /// already been spent. Zero pays the miner at once.
    pub reward_maturity: u64,
    /// Height of the first block in which payments may carry a memo and
    /// accounts may be controlled by several keys. Zero for a network that
    /// has these from its first block. A network that started before they
    /// existed names a height here, the same in every node's software; it is
    /// not part of the network's identity, which was fixed at its genesis.
    pub upgrade_height: u64,
    /// First block in which a transaction may name the last block it is valid
    /// in (`TxBody::valid_until`). Like `upgrade_height`, the same in every
    /// node's software and not part of the network's identity.
    pub expiry_height: u64,
    /// Whether, from `expiry_height` on, every transaction must name one. A
    /// network that has always had them requires them, so that nothing on it
    /// can wait forever; one that gained them later still takes the old kind.
    pub expiry_required: bool,
    /// From which block difficulty follows the faster rule, and how fast; see
    /// `Retarget`. `None` for a network that keeps the schedule from genesis.
    /// Like `upgrade_height`, the same in every node's software and not part
    /// of the network's identity.
    pub retarget: Option<Retarget>,
    /// First block in which names may be registered (see the `names` module);
    /// `None` for a network that has none. Like `upgrade_height`, the same in
    /// every node's software and not part of the network's identity.
    pub names_height: Option<u64>,
    /// What opening an account costs and from which block; see
    /// `AccountCharge`. `None` for a network that charges nothing. Like
    /// `upgrade_height`, the same in every node's software and not part of
    /// the network's identity.
    pub account_charge: Option<AccountCharge>,
    /// Balances that exist at genesis.
    pub alloc: Vec<(Address, u64)>,
    /// Block hashes that must appear at the given heights.
    pub checkpoints: Vec<(u64, Hash32)>,
    /// Text fixed into the genesis block. A launch puts something here that
    /// nobody could have known earlier, such as the hash of a recent Bitcoin
    /// block: since the genesis hash depends on it, no block of this network
    /// can have been mined before that moment, by anyone. Empty for none.
    pub genesis_message: String,
}

/// Longest genesis message, in bytes.
pub const MAX_GENESIS_MESSAGE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamsError(pub &'static str);

impl std::fmt::Display for ParamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid chain parameters: {}", self.0)
    }
}

impl std::error::Error for ParamsError {}

impl ChainParams {
    /// The standard economics, for a network meant to carry value.
    ///
    /// A block every two minutes pays 10 coins, and the reward halves every
    /// 1,050,000 blocks (about four years), so no more than 21 million coins
    /// can ever be mined (`MAX_SUPPLY`). `genesis_time` should be the moment
    /// the network is created: difficulty follows an absolute schedule from it.
    pub fn standard(genesis_time: u64) -> ChainParams {
        ChainParams {
            chain_id: 7700,
            genesis_time,
            block_time: 120,
            initial_difficulty: 1 << 24,
            min_difficulty: 1 << 16,
            // Twelve hours (360 blocks) off schedule doubles or halves the difficulty.
            difficulty_half_life: 12 * 3600,
            initial_subsidy: 10 * COIN,
            halving_interval: 1_050_000,
            max_block_bytes: 2 * 1024 * 1024,
            max_tx_bytes: 100 * 1024,
            // Filling a whole block must cost at least as large a share of
            // the block's reward as it does on Bitcoin (0.01 BTC against
            // 3.125 BTC, 0.32%): here 0.042 against 10, 0.42%. See DESIGN.md.
            min_fee_per_byte: 2,
            max_future_drift: 120,
            max_reorg_depth: 1000,
            // 500 blocks is about 16 hours 40 minutes, the same waiting time as Bitcoin's 100 blocks.
            reward_maturity: 500,
            upgrade_height: 0,
            expiry_height: 0,
            expiry_required: true,
            retarget: None,
            // Switched on at a height announced for the network, never from its first block.
            names_height: None,
            // A hundredth of a coin: filling every block with new accounts then
            // costs about 60% of the blocks' rewards, not 0.42%.
            account_charge: Some(AccountCharge { height: 0, amount: COIN / 100 }),
            alloc: Vec::new(),
            checkpoints: Vec::new(),
            genesis_message: String::new(),
        }
    }

    /// A local development network: fast blocks and large rewards, for
    /// testing. Not the economics of a real network; see `standard`. `genesis_time` should be the moment the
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
            reward_maturity: 0,
            upgrade_height: 0,
            expiry_height: 0,
            // A development network takes both kinds, to try either.
            expiry_required: false,
            retarget: None,
            names_height: Some(0),
            account_charge: None,
            alloc: Vec::new(),
            checkpoints: Vec::new(),
            genesis_message: String::new(),
        }
    }

    pub fn validate(&self) -> Result<(), ParamsError> {
        if self.genesis_message.len() > MAX_GENESIS_MESSAGE || self.genesis_message.chars().any(char::is_control) {
            return Err(ParamsError("genesis_message must be at most 256 bytes of plain text"));
        }
        if self.block_time == 0 || self.difficulty_half_life == 0 {
            return Err(ParamsError("block_time and difficulty_half_life must be positive"));
        }
        // Upper bounds keep the difficulty arithmetic far from overflow.
        if self.block_time > 86_400 || self.difficulty_half_life > 10 * 365 * 86_400 {
            return Err(ParamsError("block_time or difficulty_half_life is unreasonably large"));
        }
        if let Some(retarget) = self.retarget
            && (retarget.half_life == 0 || retarget.half_life > 10 * 365 * 86_400)
        {
            return Err(ParamsError("the retarget half-life must be positive and not unreasonably large"));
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
        // Each maturity slot is a permanent entry in the state; keep the count modest.
        if self.reward_maturity > 100_000 {
            return Err(ParamsError("reward_maturity is unreasonably large"));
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

    /// What mining has issued in blocks 1 to `height`, in base units. Exact.
    pub fn issued_through(&self, height: u64) -> u128 {
        let (mut total, mut from) = (0u128, 1u64);
        while from <= height {
            let subsidy = self.subsidy(from);
            if subsidy == 0 {
                break;
            }
            // The last height that pays this much.
            let era_end = (from / self.halving_interval).saturating_add(1).saturating_mul(self.halving_interval).saturating_sub(1);
            let to = era_end.min(height);
            total += u128::from(subsidy) * u128::from(to - from + 1);
            from = to.saturating_add(1);
        }
        total
    }

    /// Everything mining will ever issue, in base units: the sum of the block
    /// reward over every height. Exact, not an estimate.
    pub fn max_issuance(&self) -> u128 {
        let interval = u128::from(self.halving_interval);
        let mut total: u128 = 0;
        for halvings in 0..64u32 {
            let reward = u128::from(self.initial_subsidy >> halvings);
            if reward == 0 {
                break;
            }
            // The first era is one block short: the genesis block mints nothing.
            let blocks = if halvings == 0 { interval - 1 } else { interval };
            total += reward * blocks;
        }
        total
    }

    /// The most coins that can ever exist on this network, in base units:
    /// the genesis allocation plus everything mining will issue.
    /// The half-life by which the difficulty of a block at `height` follows
    /// its parent's, if the faster rule applies to it. Never the genesis block.
    pub fn retarget_at(&self, height: u64) -> Option<u64> {
        self.retarget.filter(|r| height >= r.height.max(1)).map(|r| r.half_life)
    }

    /// True if a transaction in a block at `height` may name the last block it is valid in.
    pub fn expiry_allowed(&self, height: u64) -> bool {
        height >= self.expiry_height
    }

    /// True if a transaction in a block at `height` must.
    pub fn expiry_needed(&self, height: u64) -> bool {
        self.expiry_required && height >= self.expiry_height
    }

    /// True if a transaction in a block at `height` may register, renew or hand over a name.
    pub fn names_allowed(&self, height: u64) -> bool {
        self.names_height.is_some_and(|from| height >= from)
    }

    /// What a payment in a block at `height` pays, beyond its fee, to open an account. Zero if nothing.
    pub fn account_charge_at(&self, height: u64) -> u64 {
        self.account_charge.filter(|charge| height >= charge.height).map_or(0, |charge| charge.amount)
    }

    /// True if a block at `height` may use what `upgrade_height` introduces.
    pub fn upgraded(&self, height: u64) -> bool {
        height >= self.upgrade_height
    }

    pub fn max_supply(&self) -> u128 {
        self.alloc.iter().map(|(_, amount)| u128::from(*amount)).sum::<u128>() + self.max_issuance()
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
            .u64(self.max_reorg_depth)
            .u64(self.reward_maturity);
        let mut alloc = self.alloc.clone();
        alloc.sort();
        w.u32(alloc.len() as u32);
        for (addr, amount) in &alloc {
            w.fixed(&addr.0).u64(*amount);
        }
        // The message is added only when there is one, so a network without
        // one keeps the identity it had before messages existed.
        if !self.genesis_message.is_empty() {
            w.var_bytes(self.genesis_message.as_bytes());
        }
        // Checkpoints are local policy about which history to accept, not part
        // of the network's identity, so they are deliberately left out.
        tagged("eonproof/params", &[&w.finish()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_genesis_message_is_part_of_the_networks_identity() {
        let plain = ChainParams::standard(1_800_000_000);
        // That a network with no message keeps its identity is pinned by the testnet's genesis hash (node crate, networks.rs).
        let mut dated = plain.clone();
        dated.genesis_message = "Bitcoin block 930000 0000000000000000000184d3ad0c1c9e5c0a".into();
        assert!(dated.validate().is_ok());
        assert_ne!(dated.digest(), plain.digest());
        let mut other = dated.clone();
        other.genesis_message.push('!');
        assert_ne!(other.digest(), dated.digest());
        // Too long, or not plain text, is refused.
        other.genesis_message = "x".repeat(MAX_GENESIS_MESSAGE + 1);
        assert!(other.validate().is_err());
        other.genesis_message = "line\nbreak".into();
        assert!(other.validate().is_err());
    }

    #[test]
    fn issuance_so_far_is_the_sum_of_the_rewards() {
        let mut p = ChainParams::dev(0);
        p.halving_interval = 7;
        p.initial_subsidy = 1000;
        for height in [0u64, 1, 6, 7, 8, 13, 14, 15, 100] {
            let by_hand: u128 = (1..=height).map(|h| u128::from(p.subsidy(h))).sum();
            assert_eq!(p.issued_through(height), by_hand, "height {height}");
        }
        assert_eq!(ChainParams::standard(0).issued_through(u64::MAX), ChainParams::standard(0).max_issuance());
    }

    #[test]
    fn standard_economics_cap_supply_at_21_million() {
        let p = ChainParams::standard(1_800_000_000);
        p.validate().unwrap();
        assert_eq!((p.block_time, p.initial_subsidy, p.halving_interval), (120, 10 * COIN, 1_050_000));
        // A fair launch: nothing exists before the first block is mined.
        assert!(p.alloc.is_empty());
        assert_eq!(p.reward_maturity, 500);

        // Never more than the cap, and short of it only by halving round-off and the genesis block.
        let issued = p.max_issuance();
        assert!(issued <= u128::from(MAX_SUPPLY));
        assert!(u128::from(MAX_SUPPLY) - issued < u128::from(11 * COIN), "issuance {issued} is far below the cap");
        assert_eq!(p.max_supply(), issued);

        // The reward schedule: 10, 5, 2.5, ... and eventually nothing, forever.
        assert_eq!(p.subsidy(0), 0);
        assert_eq!(p.subsidy(1), 10 * COIN);
        assert_eq!(p.subsidy(1_049_999), 10 * COIN);
        assert_eq!(p.subsidy(1_050_000), 5 * COIN);
        assert_eq!(p.subsidy(2 * 1_050_000), 250_000_000);
        assert_eq!(p.subsidy(29 * 1_050_000), 1);
        assert_eq!(p.subsidy(30 * 1_050_000), 0);
        assert_eq!(p.subsidy(u64::MAX), 0);
        // About four years per halving.
        let years = (p.halving_interval * p.block_time) as f64 / (365.25 * 86_400.0);
        assert!((3.9..4.1).contains(&years));
    }

    /// `max_issuance` agrees with adding up `subsidy` height by height.
    #[test]
    fn max_issuance_matches_the_reward_schedule() {
        let mut p = ChainParams::dev(1_800_000_000);
        p.initial_subsidy = 1000;
        p.halving_interval = 7;
        let mut sum: u128 = 0;
        for height in 0..1000 {
            sum += u128::from(p.subsidy(height));
        }
        assert_eq!(p.subsidy(999), 0);
        assert_eq!(p.max_issuance(), sum);

        // A genesis allocation counts towards the total supply.
        p.alloc = vec![(Address([1; 32]), 500), (Address([2; 32]), 250)];
        assert_eq!(p.max_supply(), sum + 750);

        // The era-by-era sum is exact for the standard schedule too.
        let standard = ChainParams::standard(1_800_000_000);
        let mut by_era: u128 = 0;
        for era in 0..64u64 {
            let first = (era * standard.halving_interval).max(1);
            let blocks = (era + 1) * standard.halving_interval - first;
            by_era += u128::from(standard.subsidy(first)) * u128::from(blocks);
        }
        assert_eq!(standard.max_issuance(), by_era);
    }
}
