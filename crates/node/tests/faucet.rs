//! The faucet, against a real node over its HTTP interfaces.
use eonproof::client::call;
use eonproof::faucet::{self, FaucetConfig};
use eonproof::node::{self, NodeConfig, unix_now};
use eonproof::rpc;
use eonproof::wallet::Wallet;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

struct Setup {
    node: node::NodeHandle,
    rpc: SocketAddr,
    faucet: SocketAddr,
    faucet_address: Address,
}

fn setup(chain_id: u32, funds: u64, per_hour: usize) -> Setup {
    let wallet = Wallet::generate(Scheme::MlDsa65).unwrap();
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = chain_id;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    params.alloc = vec![(wallet.address, funds)];
    let genesis = eonproof_core::chain::genesis_block(&params).0.hash().to_hex();
    let mut config = NodeConfig::new(params);
    config.mine_to = Some(Address([0x11; 32]));
    let node = node::start(config).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (rpc, _) = rpc::serve(any, node.client(), stop.clone()).unwrap();
    let faucet_address = wallet.address;
    let config = FaucetConfig { rpc, wallet, network: (genesis, chain_id), amount: 5 * COIN, wait: Duration::from_secs(3600), max_per_hour: per_hour };
    let (faucet, _) = faucet::serve(any, config, stop).unwrap();
    Setup { node, rpc, faucet, faucet_address }
}

fn ask(setup: &Setup, address: &str, visitor: &str) -> Result<serde_json::Value, String> {
    call(setup.faucet, "POST", "/drip", &serde_json::json!({ "address": address, "client": visitor }).to_string())
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn person(n: u8) -> Address {
    Address([n; 32])
}

#[test]
fn the_faucet_pays_once_per_address_and_per_visitor() {
    let s = setup(9101, 100 * COIN, 60);
    let status = call(s.faucet, "GET", "/status", "").unwrap();
    assert_eq!(status["amount_coins"], "5");
    assert_eq!(status["address"], s.faucet_address.to_string());

    let paid = ask(&s, &person(1).to_string(), "203.0.113.1").unwrap();
    assert_eq!(paid["amount_coins"], "5");
    wait_for("the coins to arrive", || s.node.account(person(1)).unwrap().balance == 5 * COIN);

    // The same address again, from anywhere; and the same visitor, for any address.
    assert!(ask(&s, &person(1).to_string(), "203.0.113.2").unwrap_err().contains("recently"));
    assert!(ask(&s, &person(2).to_string(), "203.0.113.1").unwrap_err().contains("recently"));
    // Someone else is served, also while the first payment is still unconfirmed.
    ask(&s, &person(3).to_string(), "203.0.113.3").unwrap();
    ask(&s, &person(4).to_string(), "203.0.113.4").unwrap();
    wait_for("the later payments", || s.node.account(person(3)).unwrap().balance == 5 * COIN && s.node.account(person(4)).unwrap().balance == 5 * COIN);

    // Requests that make no sense are refused and cost the faucet nothing.
    let before = s.node.account(s.faucet_address).unwrap().balance;
    assert!(ask(&s, "not an address", "203.0.113.9").unwrap_err().contains("not a valid address"));
    assert!(ask(&s, &s.faucet_address.to_string(), "203.0.113.9").unwrap_err().contains("own address"));
    assert!(ask(&s, &person(5).to_string(), "").is_err());
    assert!(call(s.faucet, "POST", "/drip", "{").is_err());
    assert!(call(s.faucet, "GET", "/drip", "").is_err());
    assert_eq!(s.node.account(s.faucet_address).unwrap().balance, before);
    // The node itself is not exposed through the faucet.
    assert!(call(s.faucet, "GET", "/account/x", "").is_err());
    assert!(call(s.rpc, "GET", "/status", "").is_ok());
    s.node.stop();
}

#[test]
fn the_faucet_has_an_hourly_ceiling_and_skips_the_well_off() {
    let s = setup(9102, 100 * COIN, 2);
    // An address that already holds plenty gets nothing, and does not use up the ceiling.
    let miner = Address([0x11; 32]);
    wait_for("the miner to earn", || s.node.account(miner).unwrap().balance >= 25 * COIN);
    assert!(ask(&s, &miner.to_string(), "198.51.100.2").unwrap_err().contains("already holds"));

    // Two an hour in all, whoever asks.
    let served = (0..4u8).filter(|n| ask(&s, &person(20 + n).to_string(), &format!("198.51.100.{}", 10 + n)).is_ok()).count();
    assert_eq!(served, 2);
    assert!(ask(&s, &person(30).to_string(), "198.51.100.30").unwrap_err().contains("in an hour"));
    s.node.stop();
}

#[test]
fn an_empty_faucet_says_so_and_the_faucet_is_local_only() {
    let s = setup(9103, 6 * COIN, 60);
    ask(&s, &person(1).to_string(), "192.0.2.1").unwrap();
    assert!(ask(&s, &person(2).to_string(), "192.0.2.2").unwrap_err().contains("empty"));
    // Being turned away for that does not start the wait.
    assert!(ask(&s, &person(2).to_string(), "192.0.2.2").unwrap_err().contains("empty"));
    s.node.stop();

    let wallet = Wallet::generate(Scheme::MlDsa65).unwrap();
    let config = FaucetConfig { rpc: s.rpc, wallet, network: (String::new(), 1), amount: COIN, wait: Duration::from_secs(1), max_per_hour: 1 };
    let public: SocketAddr = "0.0.0.0:0".parse().unwrap();
    assert!(faucet::serve(public, config, Arc::new(AtomicBool::new(false))).is_err());
}
