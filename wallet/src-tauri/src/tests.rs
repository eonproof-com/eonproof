//! The wallet's trusted side, exercised against a real node over HTTP.

use super::*;
use eonproof::node::{self, NodeConfig, NodeHandle, unix_now};
use eonproof::{explorer, rpc};
use eonproof_core::params::ChainParams;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

const PASSWORD: &str = "correct horse battery";

fn temp_app(name: &str) -> App {
    let dir = std::env::temp_dir().join(format!("eonproof-wallet-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    App { dir, inner: Mutex::new(Inner { settings: Settings::default(), unlocked: None }) }
}

struct TestNode {
    handle: NodeHandle,
    rpc: SocketAddr,
    explorer: SocketAddr,
}

/// A mining node with `alloc` at genesis, its wallet interface and its explorer API.
fn start_node(chain_id: u32, alloc: Vec<(Address, u64)>) -> TestNode {
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = chain_id;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    params.alloc = alloc;
    let mut config = NodeConfig::new(params);
    config.mine_to = Some(Address([0x11; 32]));
    let handle = node::start(config).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (rpc, _) = rpc::serve(any, handle.client(), stop.clone()).unwrap();
    let (explorer, _) = explorer::serve(any, handle.client(), "test".into(), stop).unwrap();
    TestNode { handle, rpc, explorer }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn wallets_are_created_listed_locked_and_unlocked() {
    let app = temp_app("lifecycle");
    assert!(list_wallets_impl(&app).unwrap().is_empty());

    // Names that could escape the wallet folder, weak passwords and unknown schemes are refused.
    for bad in ["", "../evil", "a/b", "a\\b", " padded", ".hidden", "x".repeat(33).as_str()] {
        assert!(create_wallet_impl(&app, bad.into(), PASSWORD.into(), "ml-dsa-65".into()).is_err(), "name {bad:?} accepted");
    }
    assert!(create_wallet_impl(&app, "Main".into(), "short".into(), "ml-dsa-65".into()).unwrap_err().contains("at least 10"));
    assert!(create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "rsa".into()).is_err());
    assert!(list_wallets_impl(&app).unwrap().is_empty());
    assert!(!app.dir.join("evil.wallet.json").exists());

    let created = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    assert!(created.address.starts_with("ep") && created.scheme == "ml-dsa-65");
    // Creating opens it; a second wallet of the same name is refused, never overwritten.
    assert_eq!(session_impl(&app).unwrap().unwrap().address, created.address);
    assert!(create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap_err().contains("already exists"));

    let listed = list_wallets_impl(&app).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].name.as_str(), listed[0].address.as_str()), ("Main", created.address.as_str()));

    // The file on disk is encrypted: the password and key material do not appear in it.
    let file = std::fs::read_to_string(app.wallets_dir().join("Main.wallet.json")).unwrap();
    assert!(!file.contains(PASSWORD));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(app.wallets_dir().join("Main.wallet.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "wallet file is readable by other users");
    }

    lock_wallet_impl(&app).unwrap();
    assert!(session_impl(&app).unwrap().is_none());
    assert!(overview_impl(&app).unwrap_err().contains("locked"));
    assert!(quote_payment_impl(&app, created.address.clone(), "1".into()).unwrap_err().contains("locked"));

    assert!(unlock_impl(&app, "Main".into(), "wrong password!".into()).unwrap_err().contains("does not open"));
    assert!(session_impl(&app).unwrap().is_none());
    assert!(unlock_impl(&app, "Missing".into(), PASSWORD.into()).is_err());
    assert_eq!(unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap().address, created.address);
}

#[test]
fn the_wallet_locks_itself_when_idle() {
    let app = temp_app("idle");
    create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let rewind = |by: Duration| {
        let mut inner = app.lock().unwrap();
        let unlocked = inner.unlocked.as_mut().unwrap();
        unlocked.last_activity = Instant::now().checked_sub(by).expect("clock too young for this test");
    };
    rewind(AUTO_LOCK - Duration::from_secs(30));
    assert!(session_impl(&app).unwrap().unwrap().locks_in_secs <= 30);
    // Activity restarts the timer.
    activity_impl(&app).unwrap();
    assert!(session_impl(&app).unwrap().unwrap().locks_in_secs > 500);
    // Past the limit the key is dropped, and activity cannot bring it back.
    rewind(AUTO_LOCK + Duration::from_secs(1));
    activity_impl(&app).unwrap();
    assert!(session_impl(&app).unwrap().is_none());
    assert!(app.lock().unwrap().unlocked.is_none());
}

#[test]
fn a_payment_is_quoted_sent_confirmed_and_listed() {
    let app = temp_app("payment");
    let me = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "hybrid-ed25519-ml-dsa-65".into()).unwrap();
    let my_address = Address::parse(&me.address).unwrap();
    let node = start_node(909_001, vec![(my_address, 100 * COIN)]);
    let friend = Address([0x42; 32]).to_string();

    // Before a node is configured the wallet says so instead of failing.
    set_settings_impl(&app, "127.0.0.1:1".into(), String::new()).unwrap();
    let offline = overview_impl(&app).unwrap();
    assert!(!offline.connected && offline.problem.unwrap().contains("No node is answering"));

    assert!(set_settings_impl(&app, "not an address".into(), String::new()).is_err());
    assert!(set_settings_impl(&app, "example.com:80".into(), String::new()).is_err());
    set_settings_impl(&app, node.rpc.to_string(), node.explorer.to_string()).unwrap();

    let before = overview_impl(&app).unwrap();
    assert!(before.connected);
    assert_eq!(before.balance, "100");
    assert_eq!((before.chain_id, before.pending), (909_001, 0));
    // The first node contacted defines the network, and that is saved to disk.
    let saved: Settings = serde_json::from_str(&std::fs::read_to_string(app.dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(saved.network.unwrap().chain_id, 909_001);

    // Bad input is refused with nothing signed or sent.
    assert!(quote_payment_impl(&app, "ep1234".into(), "1".into()).unwrap_err().contains("not a valid address"));
    let typo = format!("{}0", &friend[..friend.len() - 1]);
    if typo != friend {
        assert!(quote_payment_impl(&app, typo, "1".into()).is_err(), "a mistyped address passed its checksum");
    }
    for bad in ["0", "", "-1", "1e3", "abc", "0.000000001"] {
        assert!(quote_payment_impl(&app, friend.clone(), bad.into()).is_err(), "amount {bad:?} accepted");
    }
    assert!(quote_payment_impl(&app, friend.clone(), "100".into()).unwrap_err().contains("Not enough funds"));

    let quote = quote_payment_impl(&app, friend.clone(), "12.5".into()).unwrap();
    assert_eq!((quote.to.as_str(), quote.amount.as_str()), (friend.as_str(), "12.5"));
    assert!(quote.first_payment);
    let fee = parse_coins(&quote.fee).unwrap();
    assert!(fee > 0 && fee < COIN / 100);
    assert_eq!(parse_coins(&quote.total).unwrap(), 12 * COIN + COIN / 2 + fee);
    assert_eq!(parse_coins(&quote.balance_after).unwrap(), 100 * COIN - 12 * COIN - COIN / 2 - fee);
    // Quoting sent nothing.
    assert_eq!(node.handle.account(Address([0x42; 32])).unwrap().balance, 0);
    assert_eq!(overview_impl(&app).unwrap().pending, 0);

    // A fee other than the one reviewed is refused.
    assert!(send_payment_impl(&app, friend.clone(), "12.5".into(), "0.5".into()).unwrap_err().contains("fee changed"));
    assert_eq!(overview_impl(&app).unwrap().pending, 0);

    let sent = send_payment_impl(&app, friend.clone(), "12.5".into(), quote.fee.clone()).unwrap();
    assert_eq!(sent.outcome, "sent");
    assert_eq!(sent.id.len(), 64);
    wait_for("the payment to confirm", || node.handle.account(Address([0x42; 32])).unwrap().balance == 12 * COIN + COIN / 2);
    wait_for("the wallet to show it", || {
        let now = overview_impl(&app).unwrap();
        now.pending == 0 && now.balance == quote.balance_after && now.history.as_ref().is_some_and(|h| h.as_array().is_some_and(|a| a.len() == 1))
    });
    let after = overview_impl(&app).unwrap();
    assert_eq!(after.chain_scheme.as_deref(), Some("hybrid-ed25519-ml-dsa-65"));
    let listed = &after.history.unwrap()[0];
    assert_eq!(listed["id"], sent.id);
    assert_eq!(listed["to"], friend);
    assert_eq!(listed["amount_coins"], "12.5");

    // A second payment no longer carries the public key, so it is cheaper.
    let second = quote_payment_impl(&app, friend, "1".into()).unwrap();
    assert!(!second.first_payment);
    assert!(parse_coins(&second.fee).unwrap() < fee);
    node.handle.stop();
}

#[test]
fn a_node_on_another_network_cannot_get_anything_signed() {
    let app = temp_app("network");
    let me = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let my_address = Address::parse(&me.address).unwrap();
    let home = start_node(909_002, vec![(my_address, 50 * COIN)]);
    // The same account has funds on the other network too, so only the network check stands in the way.
    let other = start_node(909_003, vec![(my_address, 50 * COIN)]);
    let friend = Address([0x43; 32]).to_string();

    set_settings_impl(&app, home.rpc.to_string(), String::new()).unwrap();
    assert!(overview_impl(&app).unwrap().connected);

    // Pointed at a node on a different network, the wallet shows no balance and signs nothing.
    set_settings_impl(&app, other.rpc.to_string(), String::new()).unwrap();
    let view = overview_impl(&app).unwrap();
    assert!(!view.connected);
    assert!(view.problem.unwrap().contains("different network"));
    assert!(quote_payment_impl(&app, friend.clone(), "1".into()).unwrap_err().contains("Nothing was signed"));
    assert!(send_payment_impl(&app, friend.clone(), "1".into(), "0.00003".into()).unwrap_err().contains("Nothing was signed"));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(other.handle.status().unwrap().mempool_txs, 0);
    assert_eq!(other.handle.account(Address([0x43; 32])).unwrap().balance, 0);

    // Only a deliberate reset lets the wallet adopt the other network.
    assert!(forget_network_impl(&app).unwrap().network.is_none());
    assert!(overview_impl(&app).unwrap().connected);
    assert_eq!(get_settings_impl(&app).unwrap().network.unwrap().chain_id, 909_003);
    assert!(quote_payment_impl(&app, friend, "1".into()).is_ok());
    home.handle.stop();
    other.handle.stop();
}
