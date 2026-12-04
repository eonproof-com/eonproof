//! Peer discovery, over real TCP connections on localhost.

use eonproof::node::{self, NodeConfig, NodeHandle, unix_now};
use eonproof_core::params::ChainParams;
use eonproof_core::sig::Address;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn fast_params(chain_id: u32) -> ChainParams {
    let mut p = ChainParams::dev(unix_now() - 1_000_000);
    p.chain_id = chain_id;
    p.initial_difficulty = 64;
    p.min_difficulty = 64;
    p
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eonproof-discovery-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_for(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < timeout, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A node on localhost that discovers peers, starting from `seeds`.
fn start(params: &ChainParams, seeds: &[String], configure: impl FnOnce(&mut NodeConfig)) -> NodeHandle {
    let mut config = NodeConfig::new(params.clone());
    config.listen = Some("127.0.0.1:0".parse().unwrap());
    config.discover = true;
    config.allow_private_peers = true;
    config.seeds = seeds.to_vec();
    config.log = std::env::var_os("EONPROOF_TEST_LOG").is_some();
    configure(&mut config);
    node::start(config).unwrap()
}

fn peers(node: &NodeHandle) -> usize {
    node.status().unwrap().peers
}

#[test]
fn nodes_find_each_other_from_one_seed_and_outlive_it() {
    let params = fast_params(606_001);
    let seed = start(&params, &[], |_| {});
    // The only thing the others are told is where the seed is; "localhost" exercises the name lookup.
    let seeds = vec![format!("localhost:{}", seed.p2p_addr.unwrap().port())];
    let b = start(&params, &seeds, |_| {});
    let c = start(&params, &seeds, |_| {});
    let dir = temp_dir("d");
    let d = start(&params, &seeds, |config| config.data_dir = Some(dir.clone()));

    // Nobody was told about anybody but the seed, yet all four end up connected to each other.
    wait_for("a full mesh", Duration::from_secs(90), || {
        if std::env::var_os("EONPROOF_TEST_LOG").is_some() {
            let view: Vec<_> = [&seed, &b, &c, &d].iter().map(|n| n.status().map(|s| (s.peers, s.outbound_peers, s.known_addrs)).unwrap()).collect();
            eprintln!("mesh {view:?}");
            std::thread::sleep(Duration::from_secs(2));
        }
        [&seed, &b, &c, &d].iter().all(|n| peers(n) == 3)
    });
    // Nodes never list themselves, and never connect to the same node twice.
    for node in [&seed, &b, &c, &d] {
        let status = node.status().unwrap();
        assert_eq!(status.peers, 3);
        // At most the three others, plus the seed's second (IPv6) address that "localhost" also names.
        assert!(status.known_addrs <= 4, "{} addresses known for 3 other nodes", status.known_addrs);
    }

    // The seed goes away. The rest stay connected and still pass blocks around.
    seed.stop();
    wait_for("the seed to be noticed gone", Duration::from_secs(30), || [&b, &c, &d].iter().all(|n| peers(n) == 2));
    let miner = start(&params, &[], |config| {
        config.discover = false;
        config.peers = vec![b.p2p_addr.unwrap().into()];
        config.mine_to = Some(Address([0x11; 32]));
    });
    wait_for("blocks to reach nodes the miner never heard of", Duration::from_secs(60), || {
        [&c, &d].iter().all(|n| n.status().unwrap().height >= 3)
    });

    // D restarts with no seeds at all: it remembers where the others were.
    d.stop();
    assert!(dir.join("peers.json").exists(), "the peer list was not saved on shutdown");
    let d = start(&params, &[], |config| config.data_dir = Some(dir.clone()));
    wait_for("the restarted node to rejoin from its saved peers", Duration::from_secs(60), || peers(&d) >= 2);
    wait_for("it to catch up", Duration::from_secs(60), || d.status().unwrap().height >= c.status().unwrap().height.min(5));

    for node in [b, c, d, miner] {
        node.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_public_node_refuses_private_addresses_and_a_quiet_node_shares_nothing() {
    let params = fast_params(606_002);
    let seed = start(&params, &[], |_| {});
    let seeds = vec![seed.p2p_addr.unwrap().to_string()];

    // Without the test-network switch, a loopback seed is not an address worth dialling.
    let public = start(&params, &seeds, |config| config.allow_private_peers = false);
    // With discovery off, seeds are ignored entirely.
    let quiet = start(&params, &seeds, |config| config.discover = false);
    std::thread::sleep(Duration::from_secs(4));
    for node in [&public, &quiet] {
        let status = node.status().unwrap();
        assert_eq!((status.peers, status.known_addrs), (0, 0));
    }

    // A node with discovery off still works as a fixed peer, but teaches nobody anything:
    // a discovering node connected only to it learns no addresses, however long it asks.
    let other = start(&params, &[], |_| {});
    let hub = start(&params, &[], |config| {
        config.discover = false;
        config.peers = vec![other.p2p_addr.unwrap().into()];
    });
    let learner = start(&params, &[hub.p2p_addr.unwrap().to_string()], |_| {});
    wait_for("the learner to reach the hub", Duration::from_secs(30), || peers(&learner) == 1);
    std::thread::sleep(Duration::from_secs(5));
    let status = learner.status().unwrap();
    assert_eq!((status.peers, status.known_addrs), (1, 1), "only the hub itself should be known");
    assert_eq!(peers(&other), 1);

    for node in [seed, public, quiet, other, hub, learner] {
        node.stop();
    }
}
