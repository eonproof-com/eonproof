//! A wallet that keeps only headers, against a real node over HTTP.

use eonproof::explorer;
use eonproof::light::{self, LightChain, LightError};
use eonproof::node::{self, NodeConfig, unix_now};
use eonproof_core::block::BlockHeader;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::ProvenAccount;
use eonproof_core::tx::Tx;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn get(addr: SocketAddr, path: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: explorer.example\r\n\r\n").unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    (head.split(' ').nth(1).unwrap().parse().unwrap(), serde_json::from_str(body).unwrap_or(Value::Null))
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn headers(addr: SocketAddr, from: u64, limit: usize) -> Vec<BlockHeader> {
    let (status, reply) = get(addr, &format!("/api/light/headers?from={from}&limit={limit}"));
    assert_eq!(status, 200);
    reply["headers"].as_array().unwrap().iter().map(|h| light::header_from_hex(h.as_str().unwrap()).unwrap()).collect()
}

#[test]
fn a_wallet_with_only_headers_checks_its_balance_and_a_payment() {
    let alice = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let alice_addr = alice.public_key().unwrap().address();
    let bob = Address([0x22; 32]);
    let nobody = Address([0x99; 32]);
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = 616161;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    params.alloc = vec![(alice_addr, 100 * COIN)];
    let mut config = NodeConfig::new(params.clone());
    config.listen = None;
    config.mine_to = Some(Address([0x11; 32]));
    let node = node::start(config).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, _thread) = explorer::serve("127.0.0.1:0".parse().unwrap(), node.client(), "light-test".into(), stop.clone()).unwrap();

    let tx = Tx::transfer_with_memo(params.chain_id, &alice, alice_addr, 0, 10_000, bob, 7 * COIN, b"order 5".to_vec(), true).unwrap();
    let id = node.submit_tx(tx.clone()).unwrap();
    wait_for("the payment to be mined and buried", || node.account(bob).unwrap().balance == 7 * COIN && node.status().unwrap().height >= 12);

    // The wallet starts from the network's parameters alone and fetches headers a few at a time.
    let mut chain = LightChain::new(params.clone()).unwrap();
    loop {
        let batch = headers(addr, chain.height() + 1, 5);
        if batch.is_empty() {
            break;
        }
        chain.extend(&batch, unix_now()).unwrap();
    }
    let tip = chain.height();
    assert!(tip >= 12);
    // It arrived at a block the node also has; the node may have mined more since.
    assert_eq!(node.block(node::BlockRef::Height(tip)).unwrap().unwrap().hash(), chain.tip_hash());

    // Balances, proved against a header the wallet checked itself.
    let proved = |who: Address, height: u64| {
        let (status, reply) = get(addr, &format!("/api/light/account/{who}?height={height}"));
        assert_eq!(status, 200, "{reply}");
        assert_eq!(reply["height"], height);
        // The header in the answer is a convenience; the wallet uses its own.
        assert_eq!(light::header_from_hex(reply["header"].as_str().unwrap()).as_ref(), chain.header(height));
        (light::account_proof_from_hex(reply["proof"].as_str().unwrap()).unwrap(), reply)
    };
    let (proof, _) = proved(bob, tip);
    assert_eq!(chain.account(tip, &bob, &proof).unwrap().balance, 7 * COIN);
    let (alice_proof, _) = proved(alice_addr, tip);
    let alice_now = chain.account(tip, &alice_addr, &alice_proof).unwrap();
    assert_eq!((alice_now.balance, alice_now.nonce), (93 * COIN - 10_000, 1));
    assert_eq!(alice_now.key_digest, Some(alice.public_key().unwrap().digest()));
    // An address nobody has used is proved empty, not merely reported so.
    let (empty, _) = proved(nobody, tip);
    assert_eq!(chain.account(tip, &nobody, &empty).unwrap(), ProvenAccount::default());

    // A proof for one address or block is no proof for another.
    assert_eq!(chain.account(tip, &alice_addr, &proof), Err(LightError::BadProof));
    assert_eq!(chain.account(tip - 1, &alice_addr, &alice_proof).ok().filter(|a| *a != alice_now), None);
    assert_eq!(chain.account(tip + 50, &bob, &proof), Err(LightError::NoHeader));
    // A node that inflates the balance is caught.
    let mut inflated = proof.clone();
    inflated.leaf.as_mut().unwrap().1.balance = 700 * COIN;
    assert_eq!(chain.account(tip, &bob, &inflated), Err(LightError::BadProof));
    // Before the payment, at height 0 there is no header to prove against; at height 1 Bob may already be paid or not,
    // but whatever the proof says must match that block and no other.
    let (early, reply) = proved(bob, 1);
    let at_one = chain.account(1, &bob, &early).unwrap();
    assert!(at_one.balance == 0 || at_one.balance == 7 * COIN, "{reply}");

    // The payment itself, proved to be in its block.
    // The explorer's index follows the chain a moment behind the node itself.
    wait_for("the explorer to index the payment", || get(addr, &format!("/api/light/tx/{id}")).0 == 200);
    let (status, reply) = get(addr, &format!("/api/light/tx/{id}"));
    assert_eq!(status, 200, "{reply}");
    let height = reply["height"].as_u64().unwrap();
    let found = light::tx_from_hex(reply["tx"].as_str().unwrap()).unwrap();
    let inclusion = light::merkle_proof_from_hex(reply["proof"].as_str().unwrap()).unwrap();
    assert_eq!(found, tx);
    chain.contains_tx(height, &found, &inclusion).unwrap();
    // Not in any other block, and a different payment is not in this one.
    assert_eq!(chain.contains_tx(height + 1, &found, &inclusion), Err(LightError::BadProof));
    let other = Tx::transfer(params.chain_id, &alice, alice_addr, 0, 10_000, bob, 70 * COIN, true).unwrap();
    assert_eq!(chain.contains_tx(height, &other, &inclusion), Err(LightError::BadProof));

    // Bad requests are refused politely.
    assert_eq!(get(addr, "/api/light/account/nonsense").0, 400);
    assert_eq!(get(addr, &format!("/api/light/account/{bob}?height=999999")).0, 404);
    assert_eq!(get(addr, &format!("/api/light/tx/{}", "0".repeat(64))).0, 404);
    assert!(headers(addr, tip + 500, 5).is_empty());

    stop.store(true, Ordering::SeqCst);
    node.stop();
}

#[test]
fn headers_that_break_the_rules_are_refused_and_more_work_wins() {
    use eonproof_core::block::Block;
    use eonproof_core::chain::Chain;
    use eonproof_core::mempool::Mempool;
    use eonproof_core::miner::build_template;

    let mut params = ChainParams::dev(1_800_000_000);
    params.initial_difficulty = 16;
    params.min_difficulty = 1;
    params.max_reorg_depth = 6;
    let now = params.genesis_time + 10_000_000;
    let grow = |chain: &mut Chain, miner: u8, blocks: usize| -> Vec<Block> {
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
    let headers = |blocks: &[Block]| -> Vec<BlockHeader> { blocks.iter().map(|b| b.header.clone()).collect() };

    // Two histories that agree for 7 blocks: one goes on for 2 more, the other for 5.
    let mut ours = Chain::new(params.clone()).unwrap();
    let shared = grow(&mut ours, 1, 7);
    let mut theirs = Chain::new(params.clone()).unwrap();
    for block in &shared {
        theirs.add_block(block, now).unwrap();
    }
    let short = headers(&grow(&mut ours, 1, 2));
    let long = headers(&grow(&mut theirs, 2, 5));
    let shared = headers(&shared);

    let mut light = LightChain::new(params.clone()).unwrap();
    light.extend(&shared[..4], now).unwrap();
    // Skipping one, repeating one, claiming less work was needed, or work not done: refused, and what was held stays.
    assert!(matches!(light.extend(&shared[5..6], now), Err(LightError::Header { height: 6, .. })));
    assert!(matches!(light.extend(&shared[3..4], now), Err(LightError::Header { height: 4, .. })));
    let mut easier = shared[4].clone();
    easier.difficulty = 1;
    assert!(matches!(light.extend(&[easier], now), Err(LightError::Header { height: 5, .. })));
    // A header from the future.
    assert!(matches!(light.extend(&shared[4..5], params.genesis_time - 100_000), Err(LightError::Header { height: 5, .. })));
    assert_eq!(light.height(), 4);
    light.extend(&shared[4..], now).unwrap();
    light.extend(&short, now).unwrap();
    assert_eq!((light.height(), light.tip_hash()), (9, ours.tip_hash()));

    // The same chain offered again is no heavier and changes nothing; an invalid rival is refused.
    assert_eq!(light.switch(7, &short, now), Ok(false));
    assert!(matches!(light.switch(7, &long[1..], now), Err(LightError::Header { .. })));
    assert_eq!(light.tip_hash(), ours.tip_hash());
    // The heavier chain replaces the last two blocks.
    assert_eq!(light.switch(7, &long, now), Ok(true));
    assert_eq!((light.height(), light.tip_hash(), light.total_work()), (12, theirs.tip_hash(), theirs.total_work()));
    // Going back to the lighter one is not possible, and nothing may fork below what is final.
    assert_eq!(light.switch(7, &short, now), Ok(false));
    assert_eq!(light.switch(5, &[], now), Err(LightError::TooDeep));
    assert_eq!(light.switch(50, &[], now), Err(LightError::Gap));
}
