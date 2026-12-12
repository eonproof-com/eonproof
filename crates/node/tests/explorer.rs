//! The block explorer, exercised over real HTTP against a mining node.

use eonproof::explorer;
use eonproof::message::SignedMessage;
use eonproof::node::{self, NodeConfig, unix_now};
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::tx::Tx;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Sends one raw request and returns (status, head, body).
fn request(addr: SocketAddr, method: &str, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: explorer.example\r\nOrigin: http://other.example\r\n\r\n").unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_string(), body.to_string())
}

/// Sends a body and returns (status, the reply as JSON).
fn post(addr: SocketAddr, path: &str, body: &str) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(stream, "POST {path} HTTP/1.1\r\nHost: explorer.example\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    (head.split(' ').nth(1).unwrap().parse().unwrap(), serde_json::from_str(body).unwrap())
}

fn get(addr: SocketAddr, path: &str) -> (u16, String, String) {
    request(addr, "GET", path)
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn explorer_shows_blocks_transactions_and_addresses() {
    let alice = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let alice_addr = alice.public_key().unwrap().address();
    let bob_addr = Address([0x22; 32]);
    let miner = Address([0x11; 32]);
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = 515151;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    params.alloc = vec![(alice_addr, 100 * COIN)];

    let mut config = NodeConfig::new(params.clone());
    config.listen = None;
    config.mine_to = Some(miner);
    let node = node::start(config).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    // A hostile network name must come out escaped.
    let name = "test<script>alert(1)</script>net".to_string();
    let (addr, _thread) = explorer::serve("127.0.0.1:0".parse().unwrap(), node.client(), name, stop.clone()).unwrap();

    let tx = Tx::transfer(params.chain_id, &alice, alice_addr, 0, 10_000, bob_addr, 7 * COIN, true).unwrap();
    let id = node.submit_tx(tx).unwrap();
    wait_for("the payment to be mined", || node.account(bob_addr).unwrap().balance == 7 * COIN);
    wait_for("the explorer to index it", || get(addr, &format!("/tx/{id}")).0 == 200);

    // Overview: served to browsers (unlike the wallet interface), with strict headers and no scripts.
    let (status, head, body) = get(addr, "/");
    assert_eq!(status, 200);
    assert!(head.contains("Content-Security-Policy: default-src 'none'"));
    assert!(head.contains("X-Content-Type-Options: nosniff"));
    assert!(body.contains("test&lt;script&gt;alert(1)&lt;/script&gt;net"));
    assert!(!body.contains("<script"));
    assert!(body.contains("href=\"/block/1\""));

    // Transaction page.
    let (_, _, body) = get(addr, &format!("/tx/{id}"));
    assert!(body.contains(&alice_addr.to_string()) && body.contains(&bob_addr.to_string()));
    assert!(body.contains("7 EPROOF") && body.contains("Confirmed"));
    assert!(body.contains("hybrid-ed25519-ml-dsa-65"));

    // Address pages for both sides.
    let (status, _, body) = get(addr, &format!("/address/{alice_addr}"));
    assert_eq!(status, 200);
    assert!(body.contains("92.9999 EPROOF") && body.contains(">sent<") && body.contains(&id.to_string()));
    let (_, _, body) = get(addr, &format!("/address/{bob_addr}"));
    assert!(body.contains("7 EPROOF") && body.contains(">received<"));

    // Blocks by height and by hash agree; the genesis block renders.
    let block = node.block(node::BlockRef::Height(1)).unwrap().unwrap();
    let (status, _, by_height) = get(addr, "/block/1");
    assert_eq!(status, 200);
    assert!(by_height.contains(&block.hash().to_string()) && by_height.contains(&miner.to_string()));
    let (status, _, by_hash) = get(addr, &format!("/block/{}", block.hash()));
    assert_eq!(status, 200);
    assert!(by_hash.contains("50 new"));
    assert_eq!(get(addr, "/block/0").0, 200);

    // Search redirects to the right kind of page.
    for (query, target) in [
        (id.to_string(), format!("/tx/{id}")),
        (block.hash().to_string(), format!("/block/{}", block.hash())),
        (alice_addr.to_string(), format!("/address/{alice_addr}")),
        ("1".to_string(), "/block/1".to_string()),
    ] {
        let (status, head, _) = get(addr, &format!("/search?q={query}"));
        assert_eq!(status, 302, "search for {query}");
        assert!(head.contains(&format!("Location: {target}\r\n")), "search for {query}: {head}");
    }

    // Bad input is refused without echoing it, and nothing but GET is accepted.
    for (path, expected) in [
        ("/search?q=%3Cscript%3Ealert(2)%3C/script%3E", 400),
        ("/search?q=x%0d%0aSet-Cookie:a=b", 400),
        ("/block/notablock", 400),
        ("/block/99999999", 404),
        (&*format!("/tx/{}", "00".repeat(32)), 404),
        ("/address/ep00", 400),
        ("/nothing/here", 404),
    ] {
        let (status, head, body) = get(addr, path);
        assert_eq!(status, expected, "{path}");
        assert!(!body.contains("alert(2)") && !head.contains("Set-Cookie"), "{path} echoed input");
    }
    // The JSON API used by the separate web front end.
    let json = |path: &str| -> (u16, serde_json::Value) {
        let (status, head, body) = get(addr, path);
        assert!(head.contains("Content-Type: application/json"), "{path}: {head}");
        (status, serde_json::from_str(&body).unwrap())
    };
    let (status, v) = json("/api/status");
    assert_eq!(status, 200);
    assert_eq!(v["chain_id"], 515151);
    assert!(v["height"].as_u64().unwrap() >= 1 && v["next_reward_coins"] == "50");
    let (_, v) = json("/api/blocks?limit=3&before=2");
    let blocks = v["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!((blocks[0]["height"].as_u64(), blocks[1]["height"].as_u64()), (Some(1), Some(0)));
    assert_eq!(blocks[0]["hash"], block.hash().to_string());
    let (status, v) = json("/api/network");
    assert_eq!(status, 200);
    let height = v["height"].as_u64().unwrap();
    // Every block so far was found within the day, by the one miner, and the newest is listed last.
    assert!(v["day"]["blocks"].as_u64().unwrap() >= height.min(1));
    let found: u64 = v["day"]["miners"].as_array().unwrap().iter().map(|m| m["blocks"].as_u64().unwrap()).sum();
    assert_eq!(found, v["day"]["blocks"].as_u64().unwrap());
    assert_eq!(v["week"]["blocks"], v["day"]["blocks"]);
    let recent = v["recent"].as_array().unwrap();
    assert_eq!((recent[0]["height"].as_u64(), recent[1]["height"].as_u64()), (Some(0), Some(1)));
    assert_eq!(recent[1]["miner"], v["day"]["miners"][0]["address"]);
    assert!(!v["difficulty"].as_array().unwrap().is_empty());
    let (_, v) = json(&format!("/api/tx/{id}"));
    assert_eq!(v["type"], "transfer");
    assert_eq!(v["amount_coins"], "7");
    assert_eq!(v["from"], alice_addr.to_string());
    assert_eq!(v["registers_key"], "hybrid-ed25519-ml-dsa-65");
    let tx_height = v["block_height"].as_u64().unwrap();
    let (_, v) = json(&format!("/api/block/{tx_height}"));
    assert_eq!(v["main_chain"], true);
    assert_eq!(v["transactions"][0]["id"], id.to_string());
    assert_eq!(v["reward_coins"], "50.0001");
    let (_, v) = json(&format!("/api/address/{bob_addr}"));
    assert_eq!(v["balance_coins"], "7");
    assert_eq!(v["transactions"][0]["id"], id.to_string());
    assert_eq!(v["key_scheme"], serde_json::Value::Null);
    let (_, v) = json(&format!("/api/search?q={id}"));
    assert_eq!((v["type"].as_str(), v["value"].as_str()), (Some("tx"), Some(&*id.to_string())));
    for (path, expected) in [("/api/tx/zz", 400), ("/api/block/99999999", 404), ("/api/search?q=%3Cb%3E", 400), ("/api/nope", 404)] {
        let (status, v) = json(path);
        assert_eq!(status, expected, "{path}");
        assert!(v["error"].is_string());
    }
    assert_eq!(request(addr, "POST", "/api/status").0, 405);

    // Supply: what has been mined, and the two addresses that hold what was destroyed.
    let (_, v) = json("/api/network");
    let supply = &v["supply"];
    assert_eq!(supply["destroyed"][0]["address"], eonproof_core::names::names_account().to_string());
    assert_eq!(supply["destroyed"][1]["address"], eonproof_core::state::opened_accounts().to_string());
    assert_eq!((supply["destroyed_coins"].as_str(), supply["destroyed"][1]["for"].as_str()), (Some("0"), Some("accounts")));
    let mined: f64 = supply["issued_coins"].as_str().unwrap().parse().unwrap();
    assert!(mined >= 100.0 + 50.0, "the allocation and at least one reward: {mined}");

    // A signed message: the signature is checked, then the chain is asked which key the account answers to.
    let text = |signed: &SignedMessage| serde_json::to_string(signed).unwrap();
    let prefix = eonproof_core::sig::address_prefix();
    let good = SignedMessage::sign(&alice, alice_addr, &prefix, "I hold this address.").unwrap();
    let (status, v) = post(addr, "/api/verify-message", &text(&good));
    assert_eq!((status, v["good"].as_bool(), v["verdict"].as_str()), (200, Some(true), Some("holds_it_now")), "{v}");
    assert_eq!((v["address"].as_str(), v["message"].as_str()), (Some(&*alice_addr.to_string()), Some("I hold this address.")));
    // An address that never sent anything still answers to its own key.
    let carol = SecretKey::generate(Scheme::MlDsa87).unwrap();
    let carol_addr = carol.public_key().unwrap().address();
    let (_, v) = post(addr, "/api/verify-message", &text(&SignedMessage::sign(&carol, carol_addr, &prefix, "new here").unwrap()));
    assert_eq!((v["good"].as_bool(), v["verdict"].as_str()), (Some(true), Some("holds_it_unused")));
    // Someone else's key signing for alice's address shows nothing.
    let (_, v) = post(addr, "/api/verify-message", &text(&SignedMessage::sign(&carol, alice_addr, &prefix, "I am alice").unwrap()));
    assert_eq!((v["good"].as_bool(), v["verdict"].as_str()), (Some(false), Some("not_its_key")));
    // A changed message, another network's address, or anything else is refused.
    let mut changed = good.clone();
    changed.message.push('!');
    assert_eq!(post(addr, "/api/verify-message", &text(&changed)).0, 422);
    let mut elsewhere = good.clone();
    elsewhere.address_prefix = format!("x{prefix}");
    elsewhere.address = format!("x{}", good.address);
    assert_eq!(post(addr, "/api/verify-message", &text(&elsewhere)).0, 400);
    let (status, v) = post(addr, "/api/verify-message", "hello");
    assert!(status == 400 && v["error"].is_string());

    assert_eq!(request(addr, "POST", "/").0, 405);
    assert_eq!(request(addr, "DELETE", "/block/1").0, 405);

    stop.store(true, Ordering::SeqCst);
    node.stop();
}
