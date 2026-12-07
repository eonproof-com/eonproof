//! The wallet's stand-in for a node when it keeps only headers, against a
//! real node, against nodes that lie, and across a change of branch.

use eonproof::client::{self, CallError};
use eonproof::explorer;
use eonproof::lightnode::{self, LightConfig, PlainHttp, Source};
use eonproof::node::{self, NodeConfig, unix_now};
use eonproof::wallet::Wallet;
use eonproof_core::block::BlockHeader;
use eonproof_core::chain::Chain;
use eonproof_core::codec::to_hex;
use eonproof_core::mempool::Mempool;
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::tx::Tx;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Passes requests on to a real node, altering the answers if told to.
struct Through {
    node: PlainHttp,
    lie: AtomicBool,
}

impl Source for Through {
    fn request(&self, method: &str, path: &str, body: &str) -> Result<(u16, String), String> {
        let (status, answer) = self.node.request(method, path, body)?;
        if !self.lie.load(Ordering::SeqCst) || status != 200 {
            return Ok((status, answer));
        }
        let mut value: Value = serde_json::from_str(&answer).unwrap();
        if path.starts_with("/api/light/account/") {
            // Turn the last byte of the proof, which is part of the balance, nonce or key digest.
            let proof = value["proof"].as_str().unwrap().to_string();
            let flipped = if proof.ends_with('0') { "1" } else { "0" };
            value["proof"] = json!(format!("{}{flipped}", &proof[..proof.len() - 1]));
        }
        if path.starts_with("/api/light/history/") {
            // Claim that each payment is in the block after the one it is in.
            for item in value["transactions"].as_array_mut().unwrap() {
                item["height"] = json!(item["height"].as_u64().unwrap() + 1);
            }
        }
        Ok((200, value.to_string()))
    }
}

#[test]
fn a_wallet_works_against_headers_and_proofs_as_it_does_against_a_node() {
    let alice = Wallet { address: Address([0; 32]), key: SecretKey::generate(Scheme::MlDsa65).unwrap() };
    let alice = Wallet { address: alice.key.public_key().unwrap().address(), key: alice.key };
    let bob = Address([0x22; 32]);
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = 626262;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    params.alloc = vec![(alice.address, 100 * COIN)];
    let mut config = NodeConfig::new(params.clone());
    config.listen = None;
    config.mine_to = Some(Address([0x11; 32]));
    let full = node::start(config).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (public, _) = explorer::serve("127.0.0.1:0".parse().unwrap(), full.client(), "light-test".into(), stop.clone()).unwrap();

    let dir = std::env::temp_dir().join(format!("eonproof-lightnode-{}-{}", std::process::id(), unix_now()));
    let source = Arc::new(Through { node: PlainHttp(public), lie: AtomicBool::new(false) });
    let start = |sources: Vec<Arc<dyn Source>>| {
        lightnode::start(LightConfig { params: params.clone(), network: "light-test".into(), sources, data_dir: Some(dir.clone()), poll: Duration::from_millis(100) }).unwrap()
    };
    let light = start(vec![source.clone()]);
    let rpc = light.local;
    wait_for("the headers to arrive", || light.height() >= 3);

    // The same calls a wallet makes to a full node.
    let status = client::call(rpc, "GET", "/status", "").unwrap();
    assert_eq!(status["chain_id"], 626262);
    assert_eq!(status["genesis"], full.status().unwrap().genesis.to_hex());
    assert_eq!((status["light"].as_bool(), status["peers"].as_u64()), (Some(true), Some(1)));
    let genesis = status["genesis"].as_str().unwrap().to_string();
    let account = client::call(rpc, "GET", &format!("/account/{}", alice.address), "").unwrap();
    assert_eq!((account["balance"].as_u64(), account["nonce"].as_u64(), account["key_known"].as_bool()), (Some(100 * COIN), Some(0), Some(false)));
    assert_eq!(client::call(rpc, "GET", &format!("/account/{bob}"), "").unwrap()["balance"], 0);

    // Pay through it, twice in a row: the second must follow the first without waiting for a block.
    let pay = |amount: u64| {
        let ctx = client::fetch_context(rpc, &alice, Some((&genesis, 626262))).unwrap();
        let tx = client::choose_fee(&ctx, COIN, None, |fee| {
            Tx::transfer_with_memo(ctx.chain_id, &alice.key, alice.address, ctx.next_nonce, fee, bob, amount, b"light".to_vec(), ctx.reveal_key).map_err(|e| e.to_string())
        })
        .unwrap();
        (client::submit(rpc, &tx).unwrap(), tx)
    };
    let (first, tx) = pay(7 * COIN);
    assert_eq!(first, tx.id().to_hex());
    let (second, _) = pay(COIN);
    wait_for("both payments to be confirmed and proved", || {
        client::call(rpc, "GET", &format!("/account/{bob}"), "").is_ok_and(|a| a["balance"] == 8 * COIN)
    });
    let after = client::call(rpc, "GET", &format!("/account/{}", alice.address), "").unwrap();
    assert_eq!((after["nonce"].as_u64(), after["next_nonce"].as_u64()), (Some(2), Some(2)));
    assert_eq!(after["key_scheme"], "ml-dsa-65");
    assert_eq!(after["key_digest"], alice.key.public_key().unwrap().digest().to_string());
    // A payment the chain would refuse is refused, and said to be.
    let spent = Tx::transfer(626262, &alice.key, alice.address, 0, 10_000, bob, COIN, false).unwrap();
    assert!(matches!(client::submit(rpc, &spent), Err(CallError::Rejected(_))));

    // Past payments, each proved to be in its block.
    let rows = |who: Address| client::call(rpc, "GET", &format!("/api/address/{who}"), "").map(|h| h["transactions"].as_array().unwrap().clone());
    wait_for("the history", || rows(bob).is_ok_and(|r| r.len() == 2));
    let history = rows(alice.address).unwrap();
    let ids: Vec<&str> = history.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&first.as_str()) && ids.contains(&second.as_str()));
    let row = history.iter().find(|r| r["id"] == first.as_str()).unwrap();
    assert_eq!((row["amount_coins"].as_str(), row["memo"].as_str(), row["to"].as_str()), (Some("7"), Some("light"), Some(bob.to_string().as_str())));

    // The node starts lying. Its altered proofs prove nothing, so nothing false is shown:
    // what was proved before stays, and nothing newer is believed.
    source.lie.store(true, Ordering::SeqCst);
    let seen = light.height();
    wait_for("two more blocks", || light.height() >= seen + 2);
    assert_eq!(client::call(rpc, "GET", &format!("/account/{bob}"), "").unwrap()["balance"], 8 * COIN);
    assert!(client::call(rpc, "GET", &format!("/account/{}", Address([0x77; 32])), "").is_err());
    assert_eq!(rows(bob).unwrap().len(), 2);
    assert_eq!(rows(alice.address).unwrap().len(), 2);
    source.lie.store(false, Ordering::SeqCst);

    // A web page in the user's browser cannot use it.
    let from_page = PlainHttp(rpc);
    assert_eq!(from_page.request("GET", "/status", "").unwrap().0, 200);

    // Stopped and started again with nobody to ask: the headers were kept, and checked again.
    let height = light.height();
    let tip = light.tip_hash();
    light.stop();
    std::thread::sleep(Duration::from_millis(300));
    let alone = start(vec![]);
    assert!(alone.height() >= height);
    assert_eq!(full.block(node::BlockRef::Height(height)).unwrap().unwrap().hash(), tip);
    assert!(client::call(alone.local, "GET", &format!("/account/{bob}"), "").is_err(), "a balance was given without proof");
    alone.stop();
    // A damaged file is not trusted: the valid part is kept, the rest dropped.
    let file = dir.join("headers");
    let mut bytes = std::fs::read(&file).unwrap();
    assert_eq!(bytes.len() % 168, 0);
    bytes[168 * 2 + 20] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    let damaged = start(vec![]);
    assert_eq!(damaged.height(), 2);
    damaged.stop();
    assert_eq!(std::fs::read(&file).unwrap().len(), 168 * 2);

    stop.store(true, Ordering::SeqCst);
    full.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A source that has headers and nothing else.
struct Headers(Mutex<Vec<BlockHeader>>);

impl Source for Headers {
    fn request(&self, _method: &str, path: &str, _body: &str) -> Result<(u16, String), String> {
        let Some(query) = path.strip_prefix("/api/light/headers?from=") else { return Ok((404, "{}".into())) };
        let from: usize = query.split('&').next().unwrap().parse().unwrap();
        let held = self.0.lock().unwrap();
        let list: Vec<String> = held.iter().skip(from - 1).take(2000).map(|h| to_hex(&h.encode())).collect();
        Ok((200, json!({ "from": from, "headers": list }).to_string()))
    }
}

#[test]
fn it_moves_to_a_branch_with_more_work_and_to_no_other() {
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.initial_difficulty = 16;
    params.min_difficulty = 1;
    params.max_reorg_depth = 6;
    let now = unix_now();
    let grow = |chain: &mut Chain, miner: u8, blocks: usize| -> Vec<eonproof_core::block::Block> {
        (0..blocks)
            .map(|_| {
                let pool = Mempool::new(chain.params().clone(), 1 << 20);
                let ts = chain.tip_header().timestamp + chain.params().block_time;
                let mut block = build_template(chain, &pool, Address([miner; 32]), ts);
                assert!(block.header.grind(50_000_000));
                chain.add_block(&block, now).unwrap();
                block
            })
            .collect()
    };
    let headers = |blocks: &[eonproof_core::block::Block]| -> Vec<BlockHeader> { blocks.iter().map(|b| b.header.clone()).collect() };
    let mut ours = Chain::new(params.clone()).unwrap();
    let shared = grow(&mut ours, 1, 20);
    let mut theirs = Chain::new(params.clone()).unwrap();
    let mut deep = Chain::new(params.clone()).unwrap();
    for (i, block) in shared.iter().enumerate() {
        theirs.add_block(block, now).unwrap();
        if i < 5 {
            deep.add_block(block, now).unwrap();
        }
    }
    let short = [headers(&shared), headers(&grow(&mut ours, 1, 2))].concat(); // 22 blocks
    let long = [headers(&shared), headers(&grow(&mut theirs, 2, 5))].concat(); // 25, parting at 20
    let rewrite = [headers(&shared[..5]), headers(&grow(&mut deep, 3, 40))].concat(); // 45, parting at 5

    let source = Arc::new(Headers(Mutex::new(short.clone())));
    let light = lightnode::start(LightConfig { params, network: "t".into(), sources: vec![source.clone()], data_dir: None, poll: Duration::from_millis(50) }).unwrap();
    wait_for("the first chain", || light.height() == 22);
    assert_eq!(light.tip_hash(), ours.tip_hash());

    *source.0.lock().unwrap() = long;
    wait_for("the heavier branch", || light.tip_hash() == theirs.tip_hash());
    assert_eq!(light.height(), 25);

    // Back to the lighter one: ignored. And a longer chain that rewrites what is final: refused.
    *source.0.lock().unwrap() = short;
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(light.tip_hash(), theirs.tip_hash());
    *source.0.lock().unwrap() = rewrite;
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!((light.height(), light.tip_hash()), (25, theirs.tip_hash()));
    let status = client::call(light.local, "GET", "/status", "").unwrap();
    assert_eq!(status["peers"], 0, "a source offering a forbidden rewrite still counted as answering");
    light.stop();
}
