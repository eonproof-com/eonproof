//! The networks this program knows by name, so that nobody has to find and
//! pass a chain file to join one, and so that a wallet can say which network
//! a node is on without taking the node's word for it.

use crate::spec::ChainSpec;
use std::sync::RwLock;

pub struct Known {
    /// What `--network` takes.
    pub name: &'static str,
    /// What people are shown.
    pub title: &'static str,
    /// True for networks whose coins are worth nothing.
    pub test: bool,
    /// The public block explorer for this network, without a trailing slash.
    pub explorer_url: &'static str,
    spec_json: &'static str,
}

pub const KNOWN: &[Known] =
    &[Known {
        name: "testnet",
        title: "Testnet",
        test: true,
        explorer_url: "https://explorer.testnet.eonproof.com",
        spec_json: include_str!("../networks/testnet.json"),
    }];

impl Known {
    pub fn spec(&self) -> ChainSpec {
        serde_json::from_str(self.spec_json).expect("built-in chain spec is valid")
    }

    /// The genesis hash, which with the chain id identifies the network.
    pub fn genesis(&self) -> String {
        let params = self.spec().to_params().expect("built-in chain spec is valid");
        eonproof_core::chain::genesis_block(&params).0.hash().to_hex()
    }
}

pub fn by_name(name: &str) -> Result<&'static Known, String> {
    if name == "mainnet" {
        return Err("mainnet has not launched yet; the only public network is `testnet`".into());
    }
    KNOWN.iter().find(|k| k.name == name).ok_or_else(|| {
        format!("unknown network '{name}'; known: {}", KNOWN.iter().map(|k| k.name).collect::<Vec<_>>().join(", "))
    })
}

/// The known network a node is on, judged by what cannot be faked without
/// being a different network: its genesis hash and chain id.
pub fn by_identity(genesis: &str, chain_id: u32) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.spec().chain_id == chain_id && k.genesis() == genesis)
}

static CURRENT_NAME: RwLock<String> = RwLock::new(String::new());

pub fn set_current_name(name: &str) {
    *CURRENT_NAME.write().unwrap_or_else(|e| e.into_inner()) = name.to_string();
}

/// The name of the network this process runs, as its chain spec gives it.
pub fn current_name() -> String {
    CURRENT_NAME.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The testnet's identity. If this changes, every node already on the
    /// testnet is on a different network from this build.
    #[test]
    fn the_testnet_is_the_network_that_is_running() {
        let testnet = by_name("testnet").unwrap();
        let spec = testnet.spec();
        assert_eq!(testnet.genesis(), "b7ac9687ece2777f24a75b36c9ce8266f5fb7064227922e1708c369abbbacf85");
        assert_eq!(spec.chain_id, 1162892337);
        assert_eq!(spec.chain_tag().as_deref(), Some("EPT1"));
        assert_eq!(spec.address_prefix, "tep");
        assert!(spec.alloc.is_empty(), "a public network starts with no coins");
        assert!(!spec.seeds.is_empty());
        assert!(by_identity(&testnet.genesis(), spec.chain_id).is_some());
        assert!(by_identity(&testnet.genesis(), spec.chain_id + 1).is_none());
        assert!(by_name("mainnet").err().unwrap().contains("not launched"));
        assert!(by_name("nonsense").is_err());
        assert_eq!(crate::spec::chain_tag(0x45504d31).as_deref(), Some("EPM1"));
        assert_eq!(crate::spec::chain_tag(7), None);
    }
}
