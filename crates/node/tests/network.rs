//! Multi-node tests over real TCP connections on localhost.

use eonproof::node::{self, BlockRef, NodeConfig, NodeHandle, unix_now};
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::tx::Tx;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Parameters under which mining is nearly instant: the genesis is dated in
/// the past, so the chain is "behind schedule" and stays at minimum difficulty.
fn fast_params() -> ChainParams {
    let mut p = ChainParams::dev(unix_now() - 1_000_000);
    p.chain_id = 424242;
    p.initial_difficulty = 64;
    p.min_difficulty = 64;
    p
}

fn local() -> Option<SocketAddr> {
    Some("127.0.0.1:0".parse().unwrap())
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eonproof-net-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_for(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < timeout, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn miner_addr() -> Address {
    Address([0x11; 32])
}

fn start(params: &ChainParams, configure: impl FnOnce(&mut NodeConfig)) -> NodeHandle {
    let mut config = NodeConfig::new(params.clone());
    config.listen = local();
    configure(&mut config);
    node::start(config).unwrap()
}

#[test]
fn nodes_sync_relay_transactions_and_agree_on_balances() {
    let alice = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let alice_addr = alice.public_key().unwrap().address();
    let bob_addr = Address([0x22; 32]);
    let mut params = fast_params();
    params.alloc = vec![(alice_addr, 100 * COIN)];

    // A mines alone for a while.
    let a = start(&params, |c| c.mine_to = Some(miner_addr()));
    wait_for("A to mine some blocks", Duration::from_secs(30), || a.status().unwrap().height >= 5);

    // B and C join later; C only knows B, so everything C learns is relayed.
    let b = start(&params, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    let c = start(&params, |c| c.peers = vec![b.p2p_addr.unwrap().into()]);
    wait_for("B and C to connect", Duration::from_secs(20), || {
        b.status().unwrap().peers == 2 && c.status().unwrap().peers == 1
    });
    wait_for("C to catch up through B", Duration::from_secs(30), || {
        let (sa, sc) = (a.status().unwrap(), c.status().unwrap());
        sc.height + 3 >= sa.height && sc.height >= 5
    });
    assert_eq!(a.status().unwrap().genesis, c.status().unwrap().genesis);

    // Alice submits a payment to C, which does not mine: it must travel C -> B -> A.
    let info = c.account(alice_addr).unwrap();
    assert_eq!(info.balance, 100 * COIN);
    assert!(!info.key_known);
    let fee = 10_000;
    let tx = Tx::transfer(params.chain_id, &alice, alice_addr, info.next_nonce, fee, bob_addr, 7 * COIN, true).unwrap();
    let id = c.submit_tx(tx.clone()).unwrap();
    assert_eq!(id, tx.id());
    // Submitting twice is harmless.
    assert_eq!(c.submit_tx(tx).unwrap(), id);

    wait_for("the payment to be mined and seen by every node", Duration::from_secs(30), || {
        [&a, &b, &c].iter().all(|n| n.account(bob_addr).unwrap().balance == 7 * COIN)
    });
    for n in [&a, &b, &c] {
        let alice_info = n.account(alice_addr).unwrap();
        assert_eq!(alice_info.balance, 93 * COIN - fee);
        assert_eq!(alice_info.nonce, 1);
        assert_eq!(alice_info.key_scheme, Some(Scheme::HybridEd25519MlDsa65));
    }

    // An invalid transaction is refused with a reason and changes nothing.
    let overdraft = Tx::transfer(params.chain_id, &alice, alice_addr, 1, fee, bob_addr, 1000 * COIN, false).unwrap();
    let err = c.submit_tx(overdraft).unwrap_err();
    assert!(err.contains("balance"), "unexpected error: {err}");

    // Blocks can be fetched by height and by hash, and agree across nodes.
    let block = a.block(BlockRef::Height(3)).unwrap().unwrap();
    wait_for("C to have block 3", Duration::from_secs(10), || c.block(BlockRef::Height(3)).unwrap().is_some());
    assert_eq!(c.block(BlockRef::Hash(block.hash())).unwrap().unwrap(), block);
    assert!(a.block(BlockRef::Height(u64::MAX)).unwrap().is_none());

    for n in [a, b, c] {
        n.stop();
    }
}

#[test]
fn chain_survives_a_restart() {
    let params = fast_params();
    let dir = temp_dir("restart");
    let a = start(&params, |c| {
        c.data_dir = Some(dir.clone());
        c.mine_to = Some(miner_addr());
    });
    wait_for("blocks", Duration::from_secs(30), || a.status().unwrap().height >= 10);
    let node_id = a.status().unwrap().node_id;
    a.stop();

    // Restart without mining: the chain and the node identity come back from disk.
    let a = start(&params, |c| c.data_dir = Some(dir.clone()));
    let status = a.status().unwrap();
    assert!(status.height >= 10);
    assert_eq!(status.node_id, node_id);
    let reward = a.account(miner_addr()).unwrap().balance;
    assert_eq!(reward, status.height * 50 * COIN);
    let tip = status.tip;
    a.stop();

    // A truncated block file (crash mid-write) loses only the torn block.
    let log = dir.join("blocks.log");
    let bytes = std::fs::read(&log).unwrap();
    std::fs::write(&log, &bytes[..bytes.len() - 20]).unwrap();
    let a = start(&params, |c| c.data_dir = Some(dir.clone()));
    let after = a.status().unwrap();
    assert_eq!(after.height, status.height - 1);
    assert_ne!(after.tip, tip);
    a.stop();
}

#[test]
fn nodes_on_different_networks_refuse_each_other() {
    let params = fast_params();
    let mut other = params.clone();
    other.initial_subsidy += 1; // any difference in parameters is a different network
    let a = start(&params, |_| {});
    let b = start(&other, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(a.status().unwrap().peers, 0);
    assert_eq!(b.status().unwrap().peers, 0);
    assert_ne!(a.status().unwrap().genesis, b.status().unwrap().genesis);
    a.stop();
    b.stop();
}

/// Two nodes built separate histories far longer than the finality depth. When
/// they meet, the one with less work must verify the other's headers, rebuild
/// the heavier chain beside its own, and switch.
#[test]
fn a_node_adopts_a_heavier_chain_that_forks_below_its_finality_depth() {
    let mut params = fast_params();
    params.max_reorg_depth = 3;
    let (dir_a, dir_b) = (temp_dir("heavy"), temp_dir("light"));

    let mine_to_height = |dir: &PathBuf, height: u64, miner: Address| {
        let n = start(&params, |c| {
            c.data_dir = Some(dir.clone());
            c.mine_to = Some(miner);
        });
        wait_for("mining", Duration::from_secs(60), || n.status().unwrap().height >= height);
        n.stop();
    };
    mine_to_height(&dir_b, 10, Address([0xbb; 32]));
    // Mine A well past wherever B stopped.
    let b_height = {
        let b = start(&params, |c| c.data_dir = Some(dir_b.clone()));
        let h = b.status().unwrap().height;
        b.stop();
        h
    };
    mine_to_height(&dir_a, b_height + 40, Address([0xaa; 32]));

    let a = start(&params, |c| c.data_dir = Some(dir_a.clone()));
    let b = start(&params, |c| {
        c.data_dir = Some(dir_b.clone());
        c.peers = vec![a.p2p_addr.unwrap().into()];
    });
    let target = a.status().unwrap();
    assert!(target.total_work > b.status().unwrap().total_work);
    assert_ne!(b.block(BlockRef::Height(1)).unwrap().unwrap().hash(), a.block(BlockRef::Height(1)).unwrap().unwrap().hash());

    wait_for("B to switch to A's chain", Duration::from_secs(60), || b.status().unwrap().tip == target.tip);
    assert_eq!(b.status().unwrap().height, target.height);
    assert_eq!(b.account(Address([0xbb; 32])).unwrap().balance, 0, "B's own rewards were on the abandoned chain");
    assert_eq!(b.account(Address([0xaa; 32])).unwrap().balance, target.height * 50 * COIN);
    // A, which had the heavier chain all along, is unmoved.
    assert_eq!(a.status().unwrap().tip, target.tip);
    let backups = std::fs::read_dir(&dir_b)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("blocks.replaced."))
        .count();
    assert_eq!(backups, 1, "the replaced chain is kept as a backup");
    assert!(!dir_b.join("blocks.candidate.log").exists(), "no leftover download file");
    a.stop();
    b.stop();

    // The switch is durable.
    let b = start(&params, |c| c.data_dir = Some(dir_b.clone()));
    assert_eq!(b.status().unwrap().tip, target.tip);
    b.stop();
}

/// With a maturity period, a syncing node and a restarted node both arrive at
/// the same balances as the miner: rewards are paid a fixed number of blocks late.
#[test]
fn reward_maturity_survives_sync_and_restart() {
    let mut params = fast_params();
    params.reward_maturity = 4;
    let dir = temp_dir("maturity");
    let a = start(&params, |c| {
        c.data_dir = Some(dir.clone());
        c.mine_to = Some(miner_addr());
    });
    wait_for("blocks", Duration::from_secs(30), || a.status().unwrap().height >= 12);
    let b = start(&params, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    wait_for("B to catch up", Duration::from_secs(30), || b.status().unwrap().height >= 12);
    a.stop();
    // With A gone, B's tip is fixed; its view of the miner's balance must follow the rule.
    std::thread::sleep(Duration::from_millis(300));
    let status = b.status().unwrap();
    assert_eq!(b.account(miner_addr()).unwrap().balance, (status.height - 4) * 50 * COIN);
    b.stop();

    let a = start(&params, |c| c.data_dir = Some(dir.clone()));
    let status = a.status().unwrap();
    assert!(status.height >= 12);
    assert_eq!(a.account(miner_addr()).unwrap().balance, (status.height - 4) * 50 * COIN);
    a.stop();
}

/// The interface the GPU miner uses: take a block to solve, hand back the answer.
#[test]
fn an_outside_miner_can_take_work_and_hand_back_a_block() {
    let params = fast_params();
    let a = start(&params, |_| {});
    let b = start(&params, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    wait_for("the nodes to connect", Duration::from_secs(20), || a.status().unwrap().peers == 1);
    let client = a.client();

    let mut header = client.work(miner_addr()).unwrap();
    assert_eq!((header.height, header.nonce, header.miner), (1, 0, miner_addr()));

    // A nonce that does not satisfy the difficulty is refused, and nothing is added.
    let mut wrong = header.clone();
    wrong.nonce = (0..).find(|n| {
        let mut h = header.clone();
        h.nonce = *n;
        !eonproof_core::block::pow_ok(&h.hash(), h.difficulty)
    }).unwrap();
    assert!(client.solution(wrong).unwrap_err().contains("refused"));
    // So is a header the node never handed out.
    let mut invented = header.clone();
    invented.timestamp += 1;
    assert!(invented.grind(10_000_000));
    assert!(client.solution(invented).unwrap_err().contains("not known"));
    assert_eq!(a.status().unwrap().height, 0);

    // The real answer becomes the next block, and reaches the other node.
    assert!(header.grind(10_000_000));
    let hash = client.solution(header.clone()).unwrap();
    assert_eq!(hash, header.hash());
    assert_eq!(a.status().unwrap().height, 1);
    assert_eq!(a.account(miner_addr()).unwrap().balance, params.subsidy(1));
    wait_for("the block to reach the other node", Duration::from_secs(20), || b.status().unwrap().height == 1);

    // The same answer again, or work for the old tip, is no longer wanted.
    assert!(client.solution(header).is_err());
    let next = client.work(miner_addr()).unwrap();
    assert_eq!(next.height, 2);
    a.stop();
    b.stop();
}

/// The switch a wallet uses: mining can be turned on, resized and off while the node runs.
#[test]
fn mining_can_be_switched_on_and_off_while_running() {
    let params = fast_params();
    let a = start(&params, |_| {});
    let client = a.client();
    let status = a.status().unwrap();
    assert_eq!((status.mining_threads, status.mining_hashes, status.height), (0, 0, 0));

    client.set_mining(Some(miner_addr()), 2).unwrap();
    wait_for("blocks to be mined", Duration::from_secs(30), || a.status().unwrap().height >= 3);
    let status = a.status().unwrap();
    assert_eq!(status.mining_threads, 2);
    assert!(status.mining_hashes > 0);
    assert!(a.account(miner_addr()).unwrap().balance > 0);

    // Off: the chain stops growing.
    client.set_mining(None, 0).unwrap();
    assert_eq!(a.status().unwrap().mining_threads, 0);
    std::thread::sleep(Duration::from_millis(500));
    let stopped_at = a.status().unwrap().height;
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(a.status().unwrap().height, stopped_at);

    // On again, to someone else, with one thread.
    let other = Address([0x33; 32]);
    client.set_mining(Some(other), 1).unwrap();
    wait_for("mining to resume for the new address", Duration::from_secs(30), || a.account(other).unwrap().balance > 0);
    assert_eq!(a.status().unwrap().mining_threads, 1);
    a.stop();
}

/// Signs `count` payments from each of `senders` fresh accounts funded at genesis.
fn many_payments(params: &mut ChainParams, senders: usize, count: u64) -> Vec<Tx> {
    let keys: Vec<SecretKey> = (0..senders).map(|_| SecretKey::generate(Scheme::MlDsa65).unwrap()).collect();
    params.alloc = keys.iter().map(|k| (k.public_key().unwrap().address(), 100 * COIN)).collect();
    let mut txs = Vec::new();
    for key in &keys {
        let from = key.public_key().unwrap().address();
        for nonce in 0..count {
            txs.push(Tx::transfer(params.chain_id, key, from, nonce, 10_000, Address([0x22; 32]), 1, nonce == 0).unwrap());
        }
    }
    txs
}

#[test]
fn a_burst_of_payments_reaches_every_node() {
    // Found on the testnet: 1,700 payments handed to one node within a few
    // seconds overflowed the queues between nodes, which then disconnected
    // from each other, and the payments that had not crossed yet never did.
    let mut params = fast_params();
    let txs = many_payments(&mut params, 20, 40);
    let a = start(&params, |_| {});
    let b = start(&params, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    let c = start(&params, |c| c.peers = vec![b.p2p_addr.unwrap().into()]);
    wait_for("the nodes to connect", Duration::from_secs(20), || b.status().unwrap().peers == 2 && c.status().unwrap().peers == 1);
    for tx in &txs {
        a.submit_tx(tx.clone()).unwrap();
    }
    // Nobody mines, so every payment must end up pending on the far node, two hops away.
    wait_for("every payment to reach the far node", Duration::from_secs(120), || c.status().unwrap().mempool_txs == txs.len());
    assert_eq!(b.status().unwrap().mempool_txs, txs.len());
    assert_eq!((a.status().unwrap().peers, b.status().unwrap().peers, c.status().unwrap().peers), (1, 2, 1));
}

#[test]
fn a_payment_made_while_alone_reaches_a_node_that_connects_later() {
    let mut params = fast_params();
    let txs = many_payments(&mut params, 3, 5);
    let a = start(&params, |_| {});
    for tx in &txs {
        a.submit_tx(tx.clone()).unwrap();
    }
    let b = start(&params, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    wait_for("the newcomer to learn of the pending payments", Duration::from_secs(30), || b.status().unwrap().mempool_txs == txs.len());
}

/// A node asked to discard old signatures keeps balances, history and its
/// place on the chain, in a fraction of the space, across a restart.
#[test]
fn a_node_that_discards_old_signatures_keeps_everything_else() {
    let mut params = fast_params();
    params.max_reorg_depth = 5; // so that "old" comes quickly: signatures are kept for at least twice this
    let txs = many_payments(&mut params, 4, 30);
    let sender = txs[0].body.from;
    let dir = temp_dir("discard-signatures");
    let configure = |c: &mut NodeConfig| {
        c.data_dir = Some(dir.clone());
        c.keep_signatures = Some(10);
    };
    let a = start(&params, |c| {
        configure(c);
        c.mine_to = Some(miner_addr());
    });
    for tx in &txs {
        a.submit_tx(tx.clone()).unwrap();
    }
    wait_for("the payments to be mined and buried", Duration::from_secs(120), || {
        let s = a.status().unwrap();
        s.mempool_txs == 0 && s.signatures_from > 250
    });
    let paid_in = (1..).find(|h| !a.block(BlockRef::Height(*h)).unwrap().unwrap().txs.is_empty()).unwrap();
    let before = a.status().unwrap();
    // 120 payments of about 3.4 KB each were stored; almost none of that is left.
    assert!(before.store_bytes < 200_000, "the block file is still {} bytes", before.store_bytes);
    let old = a.block(BlockRef::Height(paid_in)).unwrap().unwrap();
    assert!(old.txs.iter().all(|tx| tx.signature.is_empty()), "old signatures are gone");
    assert!(old.txs.iter().all(|tx| txs.iter().any(|sent| sent.id() == tx.id())), "the payments themselves are still there");
    let newest = a.block(BlockRef::Height(before.height)).unwrap().unwrap();
    assert_eq!(newest.hash(), before.tip);
    assert_eq!(a.account(sender).unwrap().next_nonce, 30);
    let balance = a.account(Address([0x22; 32])).unwrap().balance;
    assert_eq!(balance, 120);
    a.stop();

    // The same data directory, started again without mining.
    let again = start(&params, configure);
    let after = again.status().unwrap();
    assert!(after.height >= before.height && after.signatures_from >= before.signatures_from);
    assert_eq!(again.block(BlockRef::Height(before.height)).unwrap().unwrap().hash(), before.tip);
    assert_eq!(again.account(Address([0x22; 32])).unwrap().balance, balance);
    assert_eq!(again.account(sender).unwrap().next_nonce, 30);

    // A new node cannot get the old blocks from it (it must check signatures
    // itself), and is not harmed by asking. From a node that kept everything it catches up.
    let newcomer = start(&params, |c| c.peers = vec![again.p2p_addr.unwrap().into()]);
    wait_for("the newcomer to connect", Duration::from_secs(20), || newcomer.status().unwrap().peers == 1);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(newcomer.status().unwrap().height, 0);
    assert_eq!(again.status().unwrap().peers, 1, "the two stay connected");
    again.stop();
    newcomer.stop();
}

#[test]
fn a_node_tells_its_operator_who_it_is_connected_to() {
    let params = fast_params();
    let a = start(&params, |_| {});
    let b = start(&params, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    wait_for("A and B to connect", Duration::from_secs(20), || a.status().unwrap().peers == 1 && b.status().unwrap().peers == 1);

    // B connected out to A, at the address A listens on; each names the other's identity.
    let (seen_by_a, seen_by_b) = (a.client().peers().unwrap(), b.client().peers().unwrap());
    assert_eq!((seen_by_a.len(), seen_by_b.len()), (1, 1));
    assert!(seen_by_b[0].outbound && !seen_by_a[0].outbound);
    assert_eq!(seen_by_b[0].addr, a.p2p_addr.unwrap());
    assert_eq!(seen_by_b[0].node_id, a.status().unwrap().node_id);
    assert_eq!(seen_by_a[0].node_id, b.status().unwrap().node_id);

    // Over the local interface, as the operator's tools read it.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (rpc, _) = eonproof::rpc::serve("127.0.0.1:0".parse().unwrap(), b.client(), stop.clone()).unwrap();
    let listed = eonproof::client::call(rpc, "GET", "/peers", "").unwrap();
    assert_eq!(listed["peers"].as_array().unwrap().len(), 1);
    assert_eq!(listed["peers"][0]["address"], a.p2p_addr.unwrap().to_string());
    assert_eq!(listed["peers"][0]["outbound"], true);
    assert_eq!(listed["peers"][0]["node_id"], a.status().unwrap().node_id.to_hex());

    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    a.stop();
    wait_for("B to notice A has gone", Duration::from_secs(20), || b.client().peers().unwrap().is_empty());
    b.stop();
}

#[test]
fn nodes_agree_across_a_change_of_difficulty_rule() {
    let mut params = fast_params();
    params.retarget = Some(eonproof_core::params::Retarget { height: 4, half_life: 30 });
    let a = start(&params, |c| c.mine_to = Some(miner_addr()));
    let b = start(&params, |c| c.peers = vec![a.p2p_addr.unwrap().into()]);
    // Well past the change: blocks under both rules, mined by one node and checked by the other.
    wait_for("both to pass the change of rule", Duration::from_secs(120), || a.status().unwrap().height >= 12 && b.status().unwrap().height >= 12);
    let at = a.status().unwrap().height.min(b.status().unwrap().height);
    let (from_a, from_b) = (a.block(BlockRef::Height(at)).unwrap().unwrap(), b.block(BlockRef::Height(at)).unwrap().unwrap());
    assert_eq!(from_a.hash(), from_b.hash());

    // A node that starts from nothing checks the whole chain, both rules, and arrives at the same place.
    let c = start(&params, |c| c.peers = vec![b.p2p_addr.unwrap().into()]);
    wait_for("a new node to catch up", Duration::from_secs(60), || c.status().unwrap().height >= at);
    assert_eq!(c.block(BlockRef::Height(at)).unwrap().unwrap().hash(), from_a.hash());
    for node in [a, b, c] {
        node.stop();
    }
}
