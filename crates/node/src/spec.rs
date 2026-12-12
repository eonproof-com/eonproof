//! The chain specification file: a JSON description of a network's
//! parameters. Every node on a network must load an identical file; the
//! genesis hash, which peers compare when they connect, commits to all of it
//! except the name and checkpoints.

use eonproof_core::hash::Hash32;
use eonproof_core::params::ChainParams;
use eonproof_core::sig::{ADDRESS_PREFIX, Address, valid_address_prefix};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AllocEntry {
    pub address: String,
    /// Base units (1 coin = 100,000,000 base units).
    pub balance: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CheckpointEntry {
    pub height: u64,
    pub hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChainSpec {
    pub name: String,
    pub chain_id: u32,
    /// What this network's addresses start with when shown or typed. A test
    /// network uses its own, so its addresses cannot pass for mainnet ones.
    /// Presentation only: not part of the network's identity.
    #[serde(default = "default_prefix")]
    pub address_prefix: String,
    pub genesis_time: u64,
    pub block_time_secs: u64,
    pub initial_difficulty: u64,
    pub min_difficulty: u64,
    pub difficulty_half_life_secs: u64,
    pub initial_subsidy: u64,
    pub halving_interval: u64,
    pub max_block_bytes: u32,
    pub max_tx_bytes: u32,
    pub min_fee_per_byte: u64,
    pub max_future_drift_secs: u64,
    pub max_reorg_depth: u64,
    /// Blocks before a mining reward can be spent; 0 means at once. Required:
    /// it is a consensus rule, so a file without it is refused, not guessed at.
    pub reward_maturity_blocks: u64,
    /// First block that may use memos and multi-signature accounts; see
    /// `ChainParams::upgrade_height`. Left out for a network that has them from the start.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub upgrade_height: u64,
    /// First block in which a transaction may name the last block it is valid
    /// in; see `ChainParams::expiry_height`. Left out for a network that has had them from the start.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expiry_height: u64,
    /// Whether every transaction must; see `ChainParams::expiry_required`.
    /// Left out, it is false: a chain file from before this existed describes
    /// a network that still takes the old kind.
    #[serde(default, skip_serializing_if = "is_false")]
    pub expiry_required: bool,
    /// First block whose difficulty follows the faster rule, and its half-life;
    /// see `ChainParams::retarget`. Both or neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retarget_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retarget_half_life_secs: Option<u64>,
    /// First block in which names may be registered; see `ChainParams::names_height`.
    /// Left out for a network that has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names_height: Option<u64>,
    /// First block in which paying an address with no account costs extra,
    /// and how much, in base units; see `ChainParams::account_charge`. Both
    /// or neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_charge_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_charge: Option<u64>,
    /// Text fixed into the genesis block; see `ChainParams::genesis_message`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub genesis_message: String,
    #[serde(default)]
    pub alloc: Vec<AllocEntry>,
    #[serde(default)]
    pub checkpoints: Vec<CheckpointEntry>,
    /// Bootstrap nodes, as `host:port`: where a new node first asks for the
    /// addresses of others. Like the name and the checkpoints, this is not
    /// part of the network's identity and can change between releases.
    #[serde(default)]
    pub seeds: Vec<String>,
}

fn default_prefix() -> String {
    ADDRESS_PREFIX.to_string()
}

impl ChainSpec {
    pub fn from_params(name: &str, p: &ChainParams) -> ChainSpec {
        ChainSpec {
            name: name.to_string(),
            chain_id: p.chain_id,
            address_prefix: default_prefix(),
            genesis_time: p.genesis_time,
            block_time_secs: p.block_time,
            initial_difficulty: p.initial_difficulty,
            min_difficulty: p.min_difficulty,
            difficulty_half_life_secs: p.difficulty_half_life,
            initial_subsidy: p.initial_subsidy,
            halving_interval: p.halving_interval,
            max_block_bytes: p.max_block_bytes,
            max_tx_bytes: p.max_tx_bytes,
            min_fee_per_byte: p.min_fee_per_byte,
            max_future_drift_secs: p.max_future_drift,
            max_reorg_depth: p.max_reorg_depth,
            reward_maturity_blocks: p.reward_maturity,
            upgrade_height: p.upgrade_height,
            expiry_height: p.expiry_height,
            expiry_required: p.expiry_required,
            retarget_height: p.retarget.map(|r| r.height),
            retarget_half_life_secs: p.retarget.map(|r| r.half_life),
            names_height: p.names_height,
            account_charge_height: p.account_charge.map(|c| c.height),
            account_charge: p.account_charge.map(|c| c.amount),
            genesis_message: p.genesis_message.clone(),
            alloc: p.alloc.iter().map(|(a, b)| AllocEntry { address: a.stored(), balance: *b }).collect(),
            checkpoints: p
                .checkpoints
                .iter()
                .map(|(h, hash)| CheckpointEntry { height: *h, hash: hash.to_hex() })
                .collect(),
            seeds: Vec::new(),
        }
    }

    pub fn to_params(&self) -> Result<ChainParams, String> {
        if !valid_address_prefix(&self.address_prefix) {
            return Err("address_prefix must be 1 to 8 lowercase letters".into());
        }
        let mut alloc = Vec::with_capacity(self.alloc.len());
        for entry in &self.alloc {
            // Always in the stored form (`ep`), whatever prefix the network shows.
            let addr = Address::parse_stored(&entry.address).map_err(|e| format!("alloc address {}: {e}", entry.address))?;
            alloc.push((addr, entry.balance));
        }
        let mut checkpoints = Vec::with_capacity(self.checkpoints.len());
        for cp in &self.checkpoints {
            let hash = Hash32::from_hex(&cp.hash).map_err(|e| format!("checkpoint at height {}: {e}", cp.height))?;
            checkpoints.push((cp.height, hash));
        }
        let retarget = match (self.retarget_height, self.retarget_half_life_secs) {
            (Some(height), Some(half_life)) => Some(eonproof_core::params::Retarget { height, half_life }),
            (None, None) => None,
            _ => return Err("retarget_height and retarget_half_life_secs must be given together".to_string()),
        };
        let account_charge = match (self.account_charge_height, self.account_charge) {
            (Some(height), Some(amount)) => Some(eonproof_core::params::AccountCharge { height, amount }),
            (None, None) => None,
            _ => return Err("account_charge_height and account_charge must be given together".to_string()),
        };
        let params = ChainParams {
            chain_id: self.chain_id,
            genesis_time: self.genesis_time,
            block_time: self.block_time_secs,
            initial_difficulty: self.initial_difficulty,
            min_difficulty: self.min_difficulty,
            difficulty_half_life: self.difficulty_half_life_secs,
            initial_subsidy: self.initial_subsidy,
            halving_interval: self.halving_interval,
            max_block_bytes: self.max_block_bytes,
            max_tx_bytes: self.max_tx_bytes,
            min_fee_per_byte: self.min_fee_per_byte,
            max_future_drift: self.max_future_drift_secs,
            max_reorg_depth: self.max_reorg_depth,
            reward_maturity: self.reward_maturity_blocks,
            upgrade_height: self.upgrade_height,
            expiry_height: self.expiry_height,
            expiry_required: self.expiry_required,
            retarget,
            names_height: self.names_height,
            account_charge,
            alloc,
            checkpoints,
            genesis_message: self.genesis_message.clone(),
        };
        params.validate().map_err(|e| e.to_string())?;
        if params.max_block_bytes > crate::node::MAX_SUPPORTED_BLOCK_BYTES {
            return Err(format!("max_block_bytes above {} is not supported", crate::node::MAX_SUPPORTED_BLOCK_BYTES));
        }
        Ok(params)
    }

    /// The chain id as the four characters it spells (`EPT1`), when it does.
    pub fn chain_tag(&self) -> Option<String> {
        chain_tag(self.chain_id)
    }

    /// Makes this the network this process talks about: addresses are shown
    /// and expected with its prefix from now on.
    pub fn announce(&self) -> Result<(), String> {
        eonproof_core::sig::set_address_prefix(&self.address_prefix).map_err(|e| e.to_string())?;
        crate::networks::set_current_name(&self.name);
        Ok(())
    }

    pub fn load(path: &Path) -> Result<ChainSpec, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("{} is not a valid chain spec: {e}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, text + "\n").map_err(|e| format!("cannot write {}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_the_network_identity() {
        let mut p = ChainParams::dev(1_800_000_000);
        p.alloc = vec![(Address([3; 32]), 500), (Address([4; 32]), u64::MAX / 4)];
        p.checkpoints = vec![(10, Hash32([8; 32]))];
        let spec = ChainSpec::from_params("test", &p);
        let json = serde_json::to_string(&spec).unwrap();
        let back: ChainSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back.to_params().unwrap(), p);
        assert_eq!(back.to_params().unwrap().digest(), p.digest());
    }

    #[test]
    fn rejects_typos_and_bad_values() {
        let spec = ChainSpec::from_params("test", &ChainParams::dev(1_800_000_000));
        let mut v = serde_json::to_value(&spec).unwrap();
        v["block_time_seconds"] = 5.into(); // misspelt field must not be silently ignored
        assert!(serde_json::from_value::<ChainSpec>(v).is_err());

        let mut bad = spec.clone();
        bad.alloc.push(AllocEntry { address: "ep00".into(), balance: 1 });
        assert!(bad.to_params().is_err());
        let mut bad = spec.clone();
        bad.min_difficulty = 0;
        assert!(bad.to_params().is_err());
    }
}

/// Chain ids of the official networks are four characters read as a number:
/// `EPT1` for the first testnet, `EPM1` for mainnet.
pub fn chain_tag(chain_id: u32) -> Option<String> {
    let bytes = chain_id.to_be_bytes();
    bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()).then(|| bytes.iter().map(|b| *b as char).collect())
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}
