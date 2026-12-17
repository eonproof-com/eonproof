//! The block explorer, exercised over real HTTP against a mining node.

use eonproof::explorer;
use eonproof::message::SignedMessage;
use eonproof::node::{self, NodeConfig, unix_now};
use eonproof::store::BlockStore;
use eonproof_core::block::{BLOCK_VERSION, Block, BlockHeader};
use eonproof_core::chain::{Chain, execute_block};
use eonproof_core::names::{COMMIT_MIN_AGE, NameAction, commitment};
use eonproof_core::params::{AccountCharge, COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::tx::{Tx, TxAction, TxBody};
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

    // A puzzle hunt: an entry is sealed by a payment to oneself whose memo fingerprints the answer with
    // the sender's address and a key, and opened by a later payment whose memo gives the key.
    let key = [9u8; 16];
    let entry = eonproof::hunt::fingerprint(2, "nonce", &alice_addr, &key);
    let memo = eonproof::hunt::memo_for(2, &entry).into_bytes();
    let tx = Tx::transfer_with_memo(params.chain_id, &alice, alice_addr, 1, 10_000, alice_addr, 1, memo, false).unwrap();
    let entered = node.submit_tx(tx).unwrap();
    wait_for("the explorer to index the entry", || get(addr, &format!("/tx/{entered}")).0 == 200);
    assert_eq!(json("/api/hunt/2").1["entries"][0]["keys"].as_array().map(Vec::len), Some(0), "sealed, and not opened yet");
    let opening = eonproof::hunt::key_memo(2, &key).into_bytes();
    let tx = Tx::transfer_with_memo(params.chain_id, &alice, alice_addr, 2, 10_000, alice_addr, 1, opening, false).unwrap();
    let opened = node.submit_tx(tx).unwrap();
    wait_for("the explorer to index the opening", || get(addr, &format!("/tx/{opened}")).0 == 200);
    let keys = json("/api/hunt/2").1["entries"][0]["keys"].clone();
    assert_eq!((keys.as_array().map(Vec::len), keys[0]["key"].as_str()), (Some(1), Some("09".repeat(16).as_str())));
    assert!(keys[0]["block_height"].as_u64() > json("/api/hunt/2").1["entries"][0]["block_height"].as_u64());
    let (status, v) = json("/api/hunt/2");
    assert_eq!((status, v["entries"].as_array().map(Vec::len), v["more"].as_bool()), (200, Some(1), Some(false)));
    let listed = &v["entries"][0];
    assert_eq!(listed["by"], alice_addr.to_string());
    assert_eq!(listed["fingerprint"], eonproof_core::codec::to_hex(&entry));
    assert_eq!(listed["id"], entered.to_string());
    // A puzzle nobody has entered is an empty list, and a number written any other way is refused.
    assert_eq!(json("/api/hunt/3").1["entries"].as_array().map(Vec::len), Some(0));
    // The list goes on from a place in the chain: after the entry's own place there is nothing more.
    assert!(v["next"].is_null());
    let place = format!("{},{}", listed["block_height"], listed["position"]);
    let (status, after) = json(&format!("/api/hunt/2?after={place}"));
    assert_eq!((status, after["entries"].as_array().map(Vec::len), after["more"].as_bool()), (200, Some(0), Some(false)));
    assert_eq!(json("/api/hunt/2?after=0,0").1["entries"].as_array().map(Vec::len), Some(1));
    for bad in ["/api/hunt/2?after=", "/api/hunt/2?after=5", "/api/hunt/2?after=x,1", "/api/hunt/2?after=1,-1"] {
        assert_eq!(json(bad).0, 400, "{bad}");
    }
    for bad in ["/api/hunt/0", "/api/hunt/02", "/api/hunt/1000", "/api/hunt/x"] {
        assert_eq!(json(bad).0, 400, "{bad}");
    }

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

/// A payment confirmed in a block that is then replaced is confirmed again in the chain that
/// replaced it, often at the same place. The address it paid lists it once, and a place left
/// from a replaced block does not take the room of an earlier payment.
#[test]
fn an_address_lists_each_payment_once_after_a_reorganisation() {
    let keys: Vec<SecretKey> = (0..2).map(|_| SecretKey::generate(Scheme::MlDsa65).unwrap()).collect();
    let from: Vec<Address> = keys.iter().map(|key| key.public_key().unwrap().address()).collect();
    let bob = Address([0x22; 32]);
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = 515152;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    params.alloc = from.iter().map(|addr| (*addr, 1_000 * COIN)).collect();
    let pay = |who: usize, nonce: u64, to: Address| Tx::transfer(params.chain_id, &keys[who], from[who], nonce, 100_000, to, COIN, nonce == 0).unwrap();
    let payments: Vec<Tx> = (0..55).map(|nonce| pay(0, nonce, bob)).collect();
    // Two more that have nothing to do with the address, only in the heavier chain.
    let (other, last) = (pay(1, 0, Address([0x33; 32])), pay(1, 1, Address([0x33; 32])));

    let mine = |chain: &mut Chain, txs: Vec<Tx>, miner: u8| -> Block {
        let (height, miner) = (chain.height() + 1, Address([miner; 32]));
        let state = execute_block(&params, chain.tip_state(), height, &miner, &txs, None).unwrap();
        let header = BlockHeader {
            version: BLOCK_VERSION,
            chain_id: params.chain_id,
            height,
            prev_hash: chain.tip_hash(),
            tx_root: Block::tx_root(&txs),
            state_root: state.root_hash(),
            timestamp: chain.min_next_timestamp(),
            difficulty: chain.next_difficulty(),
            miner,
            nonce: 0,
        };
        let mut block = Block { header, txs };
        assert!(block.header.grind(u64::MAX));
        chain.add_block(&block, unix_now()).unwrap();
        block
    };
    // Both chains share 52 blocks with a payment in each. The last three payments are in the next
    // three blocks of either, the first of them one place later in the heavier chain.
    let (mut ours, mut theirs) = (Chain::new(params.clone()).unwrap(), Chain::new(params.clone()).unwrap());
    let mut light: Vec<Block> = payments[..52].iter().map(|tx| mine(&mut ours, vec![tx.clone()], 1)).collect();
    for block in &light {
        theirs.add_block(block, unix_now()).unwrap();
    }
    let mut heavy = light.clone();
    for (i, tx) in payments[52..].iter().enumerate() {
        light.push(mine(&mut ours, vec![tx.clone()], 1));
        heavy.push(mine(&mut theirs, if i == 0 { vec![other.clone(), tx.clone()] } else { vec![tx.clone()] }, 2));
    }
    heavy.push(mine(&mut theirs, vec![], 2));
    heavy.push(mine(&mut theirs, vec![last.clone()], 2));

    let start = |name: &str, blocks: &[Block], peers: Vec<SocketAddr>| {
        let dir = std::env::temp_dir().join(format!("eonproof-explorer-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (mut store, _) = BlockStore::open(&dir.join("blocks.log"), params.max_block_bytes as usize).unwrap();
        for block in blocks {
            store.append(block).unwrap();
        }
        drop(store);
        let mut config = NodeConfig::new(params.clone());
        config.listen = Some("127.0.0.1:0".parse().unwrap());
        config.data_dir = Some(dir.clone());
        config.peers = peers.into_iter().map(Into::into).collect();
        (node::start(config).unwrap(), dir)
    };
    let (node, dir) = start("lighter", &light, vec![]);
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, _thread) = explorer::serve("127.0.0.1:0".parse().unwrap(), node.client(), "test".into(), stop.clone()).unwrap();
    let json = |path: &str| -> serde_json::Value { serde_json::from_str(&get(addr, path).2).unwrap() };
    let ids = |value: &serde_json::Value| -> Vec<String> { value["transactions"].as_array().unwrap().iter().map(|tx| tx["id"].as_str().unwrap().to_string()).collect() };
    let newest: Vec<String> = payments.iter().rev().take(50).map(|tx| tx.id().to_hex()).collect();
    let indexed = |tx: &Tx| get(addr, &format!("/api/tx/{}", tx.id())).0 == 200;
    wait_for("the lighter chain to be indexed", || indexed(&payments[54]));
    assert_eq!(ids(&json(&format!("/api/address/{bob}"))), newest);

    let (peer, peer_dir) = start("heavier", &heavy, vec![node.p2p_addr.unwrap()]);
    wait_for("the heavier chain to be indexed", || indexed(&last));
    assert_eq!(ids(&json(&format!("/api/address/{bob}"))), newest, "after the reorganisation");
    // A wallet without a node of its own is given the same ones.
    let proved = json(&format!("/api/light/history/{bob}"));
    let heights: Vec<u64> = proved["transactions"].as_array().unwrap().iter().map(|tx| tx["height"].as_u64().unwrap()).collect();
    assert_eq!(heights, (6..=55).rev().collect::<Vec<u64>>());

    stop.store(true, Ordering::SeqCst);
    peer.stop();
    node.stop();
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(peer_dir);
}

/// The price of a name is neither the amount nor the fee of its transaction. What the explorer says it
/// was must be what left the account.
#[test]
fn a_transaction_that_pays_for_a_name_says_the_price() {
    let alice = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let alice_addr = alice.public_key().unwrap().address();
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = 515153;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    params.account_charge = Some(AccountCharge { height: 0, amount: COIN / 100 });
    params.alloc = vec![(alice_addr, 100 * COIN)];
    let mut config = NodeConfig::new(params.clone());
    config.listen = None;
    let miner = Address([0x11; 32]);
    config.mine_to = Some(miner);
    let node = node::start(config).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, _thread) = explorer::serve("127.0.0.1:0".parse().unwrap(), node.client(), "names".into(), stop.clone()).unwrap();

    const FEE: u64 = 10_000;
    let send = |nonce: u64, action: NameAction| {
        let body = TxBody { chain_id: params.chain_id, from: alice_addr, nonce, fee: FEE, valid_until: None, action: TxAction::Name(action) };
        node.submit_tx(Tx::sign(body, &alice, nonce == 0).unwrap()).unwrap()
    };
    let shown = |id: &eonproof_core::hash::Hash32| -> serde_json::Value { serde_json::from_str(&get(addr, &format!("/api/tx/{id}")).2).unwrap() };
    let confirmed = |id: &eonproof_core::hash::Hash32| wait_for("the transaction to be shown in a block", || shown(id)["pending"] == false);
    let balance = || node.account(alice_addr).unwrap().balance;

    // A reservation does not pay the price, only what opening an account pays.
    let salt = [9u8; 32];
    let reserved = send(0, NameAction::Commit { commitment: commitment("glibx", &alice_addr, &salt) });
    confirmed(&reserved);
    assert_eq!(shown(&reserved)["price_coins"], serde_json::Value::Null);

    // A tenth of the reward of 50. What was paid to reserve the name is part of it.
    let since = node.status().unwrap().height;
    wait_for("the reservation to be old enough", || node.status().unwrap().height >= since + COMMIT_MIN_AGE);
    let registered = send(1, NameAction::Register { name: "glibx".into(), salt });
    confirmed(&registered);
    let tx = shown(&registered);
    assert_eq!((tx["price_coins"].as_str(), tx["amount_coins"].as_str()), (Some("5"), None));
    assert_eq!(balance(), 100 * COIN - 5 * COIN - 2 * FEE);

    // Waiting, it has no block of its own to take the price from: it says what the next one would take.
    node.client().set_mining(None, 1).unwrap();
    let renewed = send(2, NameAction::Renew { name: "glibx".into() });
    let tx = shown(&renewed);
    assert_eq!((tx["pending"].as_bool(), tx["price_coins"].as_str()), (Some(true), Some("5")));
    node.client().set_mining(Some(miner), 1).unwrap();
    confirmed(&renewed);
    assert_eq!(shown(&renewed)["price_coins"], "5");
    assert_eq!(balance(), 100 * COIN - 10 * COIN - 3 * FEE);

    // Handing it over costs the fee alone.
    let given = send(3, NameAction::Transfer { name: "glibx".into(), to: Address([0x22; 32]) });
    confirmed(&given);
    assert_eq!(shown(&given)["price_coins"], serde_json::Value::Null);

    stop.store(true, Ordering::SeqCst);
    node.stop();
}
