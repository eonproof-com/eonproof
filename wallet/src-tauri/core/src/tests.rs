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
    // Tests bring their own nodes. Until one is set, nothing answers: the default
    // address may have a real node behind it on the machine running the tests.
    let settings = Settings { builtin_node: false, node: "127.0.0.1:1".into(), ..Settings::default() };
    App { dir, inner: Arc::new(Mutex::new(Inner::new(settings))), builtin_turn: Arc::default() }
}

struct TestNode {
    handle: NodeHandle,
    rpc: SocketAddr,
    explorer: SocketAddr,
}

/// A mining node with `alloc` at genesis, its wallet interface and its explorer API.
fn start_node(chain_id: u32, alloc: Vec<(Address, u64)>) -> TestNode {
    start_node_with(chain_id, alloc, |_| {})
}

fn start_node_with(chain_id: u32, alloc: Vec<(Address, u64)>, change: impl FnOnce(&mut ChainParams)) -> TestNode {
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    change(&mut params);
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
        unlocked.last_activity.steady = Instant::now().checked_sub(by).expect("clock too young for this test");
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

/// Moves the time of day noted at the last activity, and nothing else: what a computer that was asleep for `by`
/// looks like on macOS and Linux, where the other clock stood still meanwhile.
fn asleep_for(app: &App, by: Duration) {
    let mut inner = app.lock().unwrap();
    let unlocked = inner.unlocked.as_mut().unwrap();
    unlocked.last_activity.wall = SystemTime::now() - by;
}

#[test]
fn time_asleep_counts_towards_the_lock() {
    let app = temp_app("asleep");
    create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    asleep_for(&app, AUTO_LOCK - Duration::from_secs(30));
    assert!(session_impl(&app).unwrap().unwrap().locks_in_secs <= 30);
    activity_impl(&app).unwrap();
    assert!(session_impl(&app).unwrap().unwrap().locks_in_secs > 500);
    // Asleep past the limit: locked when it wakes, and activity cannot bring it back.
    asleep_for(&app, AUTO_LOCK + Duration::from_secs(1));
    activity_impl(&app).unwrap();
    assert!(session_impl(&app).unwrap().is_none());
    assert!(app.lock().unwrap().unlocked.is_none());

    // A clock set back does not keep the wallet open: the other clock still counts.
    unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap();
    {
        let mut inner = app.lock().unwrap();
        let unlocked = inner.unlocked.as_mut().unwrap();
        unlocked.last_activity.steady = Instant::now().checked_sub(AUTO_LOCK + Duration::from_secs(1)).expect("clock too young for this test");
        unlocked.last_activity.wall = SystemTime::now() + Duration::from_secs(3600);
    }
    assert!(session_impl(&app).unwrap().is_none());
}

#[test]
fn the_wallet_locks_itself_without_being_asked_anything() {
    let dir = std::env::temp_dir().join(format!("eonproof-wallet-test-{}-unasked", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Opened as the application opens it, with no node of its own to start.
    let settings = Settings { builtin_node: false, node: "127.0.0.1:1".into(), ..Settings::default() };
    std::fs::write(dir.join("settings.json"), serde_json::to_string(&settings).unwrap()).unwrap();
    let app = App::open(dir).unwrap();
    create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    // Not yet idle for long enough: several checks go by and it stays open.
    std::thread::sleep(3 * IDLE_CHECK);
    assert!(app.lock().unwrap().unlocked.is_some());
    asleep_for(&app, AUTO_LOCK + Duration::from_secs(1));
    // Only the state is looked at: no command is called, so nothing but the wallet's own check can have locked it.
    wait_for("the wallet to lock itself", || app.lock().unwrap().unlocked.is_none());
}

#[test]
fn whoever_listens_is_told_when_the_wallet_locks_itself() {
    let app = temp_app("told");
    let told = app.tells_when_locked().unwrap();
    create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    // Nothing to tell while it is open, nor when the user locks it.
    session_impl(&app).unwrap();
    lock_wallet_impl(&app).unwrap();
    session_impl(&app).unwrap();
    assert_eq!(told.try_recv(), Err(mpsc::TryRecvError::Empty));

    // Locked by a check that has nothing to do with the window, it is told, and once only.
    unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap();
    asleep_for(&app, AUTO_LOCK + Duration::from_secs(1));
    lock_when_idle(Arc::downgrade(&app.inner));
    told.recv_timeout(Duration::from_secs(60)).expect("told that the wallet locked itself");
    assert!(app.lock().unwrap().unlocked.is_none(), "it is locked by the time it is told");
    session_impl(&app).unwrap();
    std::thread::sleep(3 * IDLE_CHECK);
    assert_eq!(told.try_recv(), Err(mpsc::TryRecvError::Empty));

    // With nobody listening any more the wallet locks all the same.
    drop(told);
    unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap();
    asleep_for(&app, AUTO_LOCK + Duration::from_secs(1));
    assert!(session_impl(&app).unwrap().is_none());
}

#[test]
fn a_payment_is_quoted_sent_confirmed_and_listed() {
    let app = temp_app("payment");
    let me = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "hybrid-ed25519-ml-dsa-65".into()).unwrap();
    let my_address = Address::parse(&me.address).unwrap();
    let node = start_node(909_001, vec![(my_address, 100 * COIN)]);
    let friend = Address([0x42; 32]).to_string();

    // Before a node is configured the wallet says so instead of failing.
    set_settings_impl(&app, "127.0.0.1:1".into(), String::new(), false, false).unwrap();
    let offline = overview_impl(&app).unwrap();
    assert!(!offline.connected && offline.problem.unwrap().contains("No node is answering"));
    assert!(!arrivals_impl(&app, me.address.clone(), 0).unwrap().ready, "with no node there is no answer yet, not an empty one");

    assert!(set_settings_impl(&app, "not an address".into(), String::new(), false, false).is_err());
    assert!(set_settings_impl(&app, "example.com:80".into(), String::new(), false, false).is_err());
    set_settings_impl(&app, node.rpc.to_string(), node.explorer.to_string(), false, false).unwrap();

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

    // Whether a payment has arrived somewhere is asked without a key, and while locked.
    {
        use crate::dispatch::call;
        use serde_json::json;
        lock_wallet_impl(&app).unwrap();
        let block = listed["block_height"].as_u64().unwrap();
        let seen = call(&app, "arrivals", &json!({ "address": friend, "after": block - 1 })).unwrap();
        assert_eq!(seen["ready"], true);
        assert!(seen["height"].as_u64().unwrap() >= block);
        assert_eq!(seen["payments"].as_array().unwrap().len(), 1, "{seen}");
        assert_eq!(seen["payments"][0], json!({ "id": sent.id, "from": me.address, "amount_coins": "12.5", "block_height": block, "timestamp": listed["timestamp"] }));
        // Nothing after that block, and what the sender paid out is not an arrival for the sender.
        assert_eq!(call(&app, "arrivals", &json!({ "address": friend, "after": block })).unwrap()["payments"], json!([]));
        assert_eq!(call(&app, "arrivals", &json!({ "address": me.address })).unwrap()["payments"], json!([]));
        assert!(call(&app, "arrivals", &json!({ "address": "nonsense" })).is_err());
        unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap();
    }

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

    set_settings_impl(&app, home.rpc.to_string(), String::new(), false, false).unwrap();
    assert!(overview_impl(&app).unwrap().connected);

    // Pointed at a node on a different network, the wallet shows no balance and signs nothing.
    set_settings_impl(&app, other.rpc.to_string(), String::new(), false, false).unwrap();
    let view = overview_impl(&app).unwrap();
    assert!(!view.connected);
    assert!(view.problem.unwrap().contains("different network"));
    assert!(quote_payment_impl(&app, friend.clone(), "1".into()).unwrap_err().contains("Nothing was signed"));
    assert!(send_payment_impl(&app, friend.clone(), "1".into(), "0.00003".into()).unwrap_err().contains("Nothing was signed"));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(other.handle.status().unwrap().mempool_txs, 0);
    assert_eq!(other.handle.account(Address([0x43; 32])).unwrap().balance, 0);

    // Only a deliberate reset lets the wallet adopt the other network.
    // With the built-in node there is nothing to reset, and the wallet refuses to.
    app.lock().unwrap().settings.builtin_node = true;
    assert!(forget_network_impl(&app).unwrap_err().contains("built-in node is off"));
    assert!(app.lock().unwrap().settings.network.is_some());
    app.lock().unwrap().settings.builtin_node = false;
    assert!(forget_network_impl(&app).unwrap().network.is_none());
    assert!(overview_impl(&app).unwrap().connected);
    assert_eq!(get_settings_impl(&app).unwrap().network.unwrap().chain_id, 909_003);
    assert!(quote_payment_impl(&app, friend, "1".into()).is_ok());
    home.handle.stop();
    other.handle.stop();
}

/// Number of key files on disk for wallet "Main", counting the original.
fn key_file_count(app: &App) -> usize {
    1 + app.later_key_files("Main").len()
}

#[test]
fn the_signature_scheme_can_be_changed_and_the_address_stays() {
    let app = temp_app("keychange");
    let me = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let my_address = Address::parse(&me.address).unwrap();
    let node = start_node(909_004, vec![(my_address, 100 * COIN)]);
    let friend = Address([0x44; 32]);
    set_settings_impl(&app, node.rpc.to_string(), node.explorer.to_string(), false, false).unwrap();
    assert_eq!(overview_impl(&app).unwrap().key_change, "none");

    let quote = quote_key_change_impl(&app, "hybrid-ed25519-ml-dsa-65".into()).unwrap();
    assert_eq!((quote.from_scheme, quote.to_scheme, quote.resumes), ("ml-dsa-65", "hybrid-ed25519-ml-dsa-65", false));
    let fee = parse_coins(&quote.fee).unwrap();
    assert!(fee > 0 && fee < COIN / 10);
    // Quoting made no key file and sent nothing.
    assert_eq!(key_file_count(&app), 1);
    assert!(quote_key_change_impl(&app, "rsa".into()).is_err());

    // The wrong password or a fee other than the one reviewed changes nothing.
    let wrong = change_key_impl(&app, "hybrid-ed25519-ml-dsa-65".into(), "not the password".into(), quote.fee.clone());
    assert!(wrong.unwrap_err().contains("Nothing was changed"));
    assert!(change_key_impl(&app, "hybrid-ed25519-ml-dsa-65".into(), PASSWORD.into(), "0.5".into()).unwrap_err().contains("fee changed"));
    assert_eq!(key_file_count(&app), 1);
    assert_eq!(overview_impl(&app).unwrap().pending, 0);

    let sent = change_key_impl(&app, "hybrid-ed25519-ml-dsa-65".into(), PASSWORD.into(), quote.fee.clone()).unwrap();
    assert_eq!(sent.outcome, "sent");
    assert_eq!(key_file_count(&app), 2);
    wait_for("the key change to confirm", || {
        let now = overview_impl(&app).unwrap();
        now.key_change == "none" && now.chain_scheme.as_deref() == Some("hybrid-ed25519-ml-dsa-65")
    });
    let after = overview_impl(&app).unwrap();
    assert!(!after.key_missing);
    assert_eq!(parse_coins(&after.balance).unwrap(), 100 * COIN - fee);
    // Same address, new scheme; still one wallet in the list.
    let session = session_impl(&app).unwrap().unwrap();
    assert_eq!((session.address.as_str(), session.scheme), (me.address.as_str(), "hybrid-ed25519-ml-dsa-65"));
    assert_eq!(list_wallets_impl(&app).unwrap().len(), 1);

    // The new key pays; and it still does after the wallet is locked and reopened from disk.
    let pay = quote_payment_impl(&app, friend.to_string(), "3".into()).unwrap();
    assert!(!pay.first_payment);
    send_payment_impl(&app, friend.to_string(), "3".into(), pay.fee).unwrap();
    wait_for("the payment to confirm", || node.handle.account(friend).unwrap().balance == 3 * COIN);
    lock_wallet_impl(&app).unwrap();
    assert_eq!(unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap().address, me.address);
    wait_for("nothing pending", || overview_impl(&app).unwrap().pending == 0);
    let pay = quote_payment_impl(&app, friend.to_string(), "2".into()).unwrap();
    send_payment_impl(&app, friend.to_string(), "2".into(), pay.fee).unwrap();
    wait_for("the second payment to confirm", || node.handle.account(friend).unwrap().balance == 5 * COIN);

    // A change to another key of the same scheme works too: keys are told apart by digest, not by scheme.
    wait_for("nothing pending", || overview_impl(&app).unwrap().pending == 0);
    let again = quote_key_change_impl(&app, "hybrid-ed25519-ml-dsa-65".into()).unwrap();
    change_key_impl(&app, "hybrid-ed25519-ml-dsa-65".into(), PASSWORD.into(), again.fee).unwrap();
    assert_eq!(key_file_count(&app), 3);
    wait_for("the second change to confirm", || {
        let now = overview_impl(&app).unwrap();
        now.key_change == "none" && now.pending == 0
    });
    let pay = quote_payment_impl(&app, friend.to_string(), "1".into()).unwrap();
    send_payment_impl(&app, friend.to_string(), "1".into(), pay.fee).unwrap();
    wait_for("the third payment to confirm", || node.handle.account(friend).unwrap().balance == 6 * COIN);

    // A copy of the wallet folder from before the last change lacks the newest key file.
    // The recovery phrase rebuilds that key, so the wallet still works.
    lock_wallet_impl(&app).unwrap();
    let (_, newest) = app.later_key_files("Main").pop().unwrap();
    std::fs::rename(&newest, app.dir.join("set-aside.json")).unwrap();
    unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap();
    assert!(!overview_impl(&app).unwrap().key_missing);
    let pay = quote_payment_impl(&app, friend.to_string(), "1".into()).unwrap();
    send_payment_impl(&app, friend.to_string(), "1".into(), pay.fee).unwrap();
    wait_for("the fourth payment to confirm", || node.handle.account(friend).unwrap().balance == 7 * COIN);

    // Without a phrase (a wallet made from a bare key file) the same old copy is told so,
    // instead of signing with a dead key.
    lock_wallet_impl(&app).unwrap();
    std::fs::remove_file(app.seed_path("Main").unwrap()).unwrap();
    assert!(!unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap().has_phrase);
    assert!(overview_impl(&app).unwrap().key_missing);
    assert!(quote_payment_impl(&app, friend.to_string(), "1".into()).unwrap_err().contains("not in this wallet"));
    assert!(quote_key_change_impl(&app, "ml-dsa-87".into()).unwrap_err().contains("not in this wallet"));
    assert!(reveal_phrase_impl(&app, PASSWORD.into()).unwrap_err().contains("no recovery phrase"));
    node.handle.stop();
}

#[test]
fn a_key_change_that_never_reached_the_chain_can_be_finished() {
    let app = temp_app("unfinished");
    let me = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let my_address = Address::parse(&me.address).unwrap();
    let node = start_node(909_005, vec![(my_address, 100 * COIN)]);
    let friend = Address([0x45; 32]);
    set_settings_impl(&app, node.rpc.to_string(), String::new(), false, false).unwrap();
    lock_wallet_impl(&app).unwrap();

    // As if the app had saved a new key and then lost the node before the change was sent.
    let mut orphan = Wallet::generate(Scheme::MlDsa87).unwrap();
    orphan.address = my_address;
    orphan.save_new(&app.wallets_dir().join("Main.key2.wallet.json"), PASSWORD, DEFAULT_KDF_ITERATIONS).unwrap();
    // A key file for some other account under this wallet's name is refused outright.
    let stranger = Wallet::generate(Scheme::MlDsa65).unwrap();
    stranger.save_new(&app.wallets_dir().join("Main.key3.wallet.json"), PASSWORD, DEFAULT_KDF_ITERATIONS).unwrap();
    assert!(unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap_err().contains("different account"));
    assert!(session_impl(&app).unwrap().is_none());
    std::fs::remove_file(app.wallets_dir().join("Main.key3.wallet.json")).unwrap();

    unlock_impl(&app, "Main".into(), PASSWORD.into()).unwrap();
    let view = overview_impl(&app).unwrap();
    assert_eq!((view.key_change, view.new_scheme), ("unfinished", Some("ml-dsa-87")));
    assert_eq!(session_impl(&app).unwrap().unwrap().scheme, "ml-dsa-65");

    // The account still answers to the original key, which keeps working.
    let pay = quote_payment_impl(&app, friend.to_string(), "4".into()).unwrap();
    send_payment_impl(&app, friend.to_string(), "4".into(), pay.fee).unwrap();
    wait_for("the payment to confirm", || node.handle.account(friend).unwrap().balance == 4 * COIN);
    wait_for("nothing pending", || overview_impl(&app).unwrap().pending == 0);

    // Finishing the change reuses the key that was already saved.
    let quote = quote_key_change_impl(&app, "ml-dsa-87".into()).unwrap();
    assert!(quote.resumes);
    change_key_impl(&app, "ml-dsa-87".into(), PASSWORD.into(), quote.fee).unwrap();
    assert_eq!(key_file_count(&app), 2);
    wait_for("the change to confirm", || {
        let now = overview_impl(&app).unwrap();
        now.key_change == "none" && now.chain_scheme.as_deref() == Some("ml-dsa-87")
    });
    assert_eq!(session_impl(&app).unwrap().unwrap().scheme, "ml-dsa-87");
    node.handle.stop();
}

#[test]
fn a_wallet_is_restored_from_its_phrase_alone() {
    let app = temp_app("phrase-original");
    let me = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    assert!(me.has_phrase);
    let my_address = Address::parse(&me.address).unwrap();
    let node = start_node(909_006, vec![(my_address, 100 * COIN)]);
    let friend = Address([0x46; 32]);
    set_settings_impl(&app, node.rpc.to_string(), String::new(), false, false).unwrap();

    // The phrase is shown only for the right password, and is the same every time.
    assert!(reveal_phrase_impl(&app, "not the password".into()).unwrap_err().contains("does not open"));
    let phrase = reveal_phrase_impl(&app, PASSWORD.into()).unwrap();
    assert_eq!(phrase.split(' ').count(), 24);
    assert_eq!(reveal_phrase_impl(&app, PASSWORD.into()).unwrap(), phrase);
    // Neither file on disk contains the password, the phrase, or the secret behind the phrase.
    // (Single words are not checked: "address", "scheme" and "cipher" are both field names
    // in these files and words a phrase may contain.)
    let secret = eonproof_core::codec::to_hex(&eonproof::seed::from_phrase(&phrase).unwrap()[..]);
    for file in ["Main.wallet.json", "Main.seed.json"] {
        let text = std::fs::read_to_string(app.wallets_dir().join(file)).unwrap();
        assert!(!text.contains(PASSWORD) && !text.contains(&phrase) && !text.contains(&secret), "{file}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(app.seed_path("Main").unwrap()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "seed file is readable by other users");
    }

    // The account changes its key twice, to two different schemes, and pays in between.
    for (scheme, pay) in [("hybrid-ed25519-ml-dsa-65", "5"), ("ml-dsa-87", "6")] {
        wait_for("nothing pending", || overview_impl(&app).unwrap().pending == 0);
        let quote = quote_key_change_impl(&app, scheme.into()).unwrap();
        change_key_impl(&app, scheme.into(), PASSWORD.into(), quote.fee).unwrap();
        wait_for("the key change to confirm", || {
            let now = overview_impl(&app).unwrap();
            now.key_change == "none" && now.pending == 0 && now.chain_scheme.as_deref() == Some(scheme)
        });
        let quote = quote_payment_impl(&app, friend.to_string(), pay.into()).unwrap();
        send_payment_impl(&app, friend.to_string(), pay.into(), quote.fee).unwrap();
    }
    wait_for("the payments to confirm", || node.handle.account(friend).unwrap().balance == 11 * COIN);
    wait_for("nothing pending", || overview_impl(&app).unwrap().pending == 0);
    let balance = overview_impl(&app).unwrap().balance;

    // A different computer: nothing but the phrase, a new name and a new password.
    let other = temp_app("phrase-restored");
    set_settings_impl(&other, node.rpc.to_string(), String::new(), false, false).unwrap();
    assert!(recovery_candidates_impl(&other, "not a phrase".into()).is_err());
    let candidates = recovery_candidates_impl(&other, phrase.clone()).unwrap();
    assert_eq!(candidates.len(), Scheme::ALL.len());
    let used: Vec<&Candidate> = candidates.iter().filter(|c| c.used).collect();
    assert_eq!(used.len(), 1);
    assert_eq!((used[0].scheme, used[0].address.as_str(), used[0].balance.as_deref()), ("ml-dsa-65", me.address.as_str(), Some(balance.as_str())));
    // Finding candidates saved nothing.
    assert!(list_wallets_impl(&other).unwrap().is_empty());

    let mut wrong = phrase.split(' ').collect::<Vec<_>>();
    wrong.swap(0, 1);
    if wrong.join(" ") != phrase {
        assert!(recover_wallet_impl(&other, "Back".into(), wrong.join(" "), "a brand new password".into(), "ml-dsa-65".into()).is_err());
    }
    assert!(recover_wallet_impl(&other, "Back".into(), phrase.clone(), "short".into(), "ml-dsa-65".into()).is_err());
    assert!(list_wallets_impl(&other).unwrap().is_empty());

    let back = recover_wallet_impl(&other, "Back".into(), phrase.clone(), "a brand new password".into(), "ml-dsa-65".into()).unwrap();
    assert_eq!(back.address, me.address);
    assert!(back.has_phrase);
    // It finds the key the account answers to now, two changes later, and can spend.
    let view = overview_impl(&other).unwrap();
    assert!(view.connected && !view.key_missing);
    assert_eq!((view.balance.as_str(), view.key_change), (balance.as_str(), "none"));
    assert_eq!(session_impl(&other).unwrap().unwrap().scheme, "ml-dsa-87");
    let quote = quote_payment_impl(&other, friend.to_string(), "7".into()).unwrap();
    send_payment_impl(&other, friend.to_string(), "7".into(), quote.fee).unwrap();
    wait_for("the restored wallet's payment to confirm", || node.handle.account(friend).unwrap().balance == 18 * COIN);

    // The restored wallet can change the key again, survives a lock, and shows the same phrase.
    wait_for("nothing pending", || overview_impl(&other).unwrap().pending == 0);
    let quote = quote_key_change_impl(&other, "ml-dsa-65".into()).unwrap();
    change_key_impl(&other, "ml-dsa-65".into(), "a brand new password".into(), quote.fee).unwrap();
    wait_for("the third change to confirm", || {
        let now = overview_impl(&other).unwrap();
        now.key_change == "none" && now.pending == 0 && now.chain_scheme.as_deref() == Some("ml-dsa-65")
    });
    lock_wallet_impl(&other).unwrap();
    unlock_impl(&other, "Back".into(), "a brand new password".into()).unwrap();
    assert!(!overview_impl(&other).unwrap().key_missing);
    assert_eq!(reveal_phrase_impl(&other, "a brand new password".into()).unwrap(), phrase);

    // And the original computer, which never saw that third change, follows it from its own phrase.
    wait_for("the original to follow", || {
        let now = overview_impl(&app).unwrap();
        !now.key_missing && now.chain_scheme.as_deref() == Some("ml-dsa-65") && now.pending == 0
    });
    assert!(quote_payment_impl(&app, friend.to_string(), "1".into()).is_ok());
    node.handle.stop();
}

/// Two connected nodes on a private network; mining is driven on the second.
fn mining_pair(chain_id: u32) -> (NodeHandle, NodeHandle) {
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = chain_id;
    params.initial_difficulty = 64;
    params.min_difficulty = 64;
    let mut config = NodeConfig::new(params.clone());
    config.listen = Some("127.0.0.1:0".parse().unwrap());
    let a = node::start(config).unwrap();
    let mut config = NodeConfig::new(params);
    config.peers = vec![a.p2p_addr.unwrap().into()];
    let b = node::start(config).unwrap();
    (a, b)
}

fn mine_and_check(chain_id: u32, cpu: bool, gpu: bool) {
    let (a, b) = mining_pair(chain_id);
    let miner = Address([0x77; 32]);
    let session = mining::Mining::start(b.client(), miner, cpu, gpu, 1).unwrap();
    wait_for("mined coins to arrive", || b.account(miner).unwrap().balance > 0 || session.gpu_problem().is_some());
    assert_eq!(session.gpu_problem(), None);
    assert_eq!(session.phase(), mining::Phase::Mining);
    // What was mined here reaches the rest of the network.
    wait_for("the other node to see the blocks", || a.account(miner).unwrap().balance > 0);
    assert_eq!(b.status().unwrap().mining_threads, usize::from(cpu));
    if gpu {
        // With the processor also mining at this test's trivial difficulty the card rarely wins a block; it must at least be running.
        wait_for("the graphics card to start", || session.gpu_name().is_some() || session.gpu_problem().is_some());
        assert_eq!(session.gpu_problem(), None);
        assert!(session.gpu_found() > 0 || cpu);
    }
    session.stop();
    assert_eq!(b.status().unwrap().mining_threads, 0);
    // A block found in the instant before stopping may still be on its way into the chain.
    std::thread::sleep(Duration::from_millis(500));
    let height = b.status().unwrap().height;
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(b.status().unwrap().height, height, "mining went on after it was stopped");
    a.stop();
    b.stop();
}

#[test]
fn the_wallet_mines_on_the_processor_and_stops_when_told() {
    mine_and_check(881, true, false);
}

/// Needs a real graphics card, which test machines in CI do not have:
/// run with `cargo test -- --ignored` on a desktop.
#[test]
#[ignore]
fn the_wallet_mines_on_the_graphics_card() {
    mine_and_check(882, false, true);
    mine_and_check(883, true, true);
}

#[test]
fn mining_waits_for_another_node_and_needs_an_open_wallet() {
    // Alone, a node may be on a stale copy of the chain: nothing is mined.
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = 884;
    let alone = node::start(NodeConfig::new(params)).unwrap();
    let session = mining::Mining::start(alone.client(), Address([0x77; 32]), true, false, 1).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(session.phase(), mining::Phase::Peers);
    assert_eq!(alone.status().unwrap().height, 0);
    session.stop();
    alone.stop();

    // Through the wallet: no built-in node, or no open wallet, means no mining.
    let app = temp_app("mining-refused");
    assert!(start_mining_impl(&app, true, false, 0, "").unwrap_err().contains("locked"));
    create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    assert!(start_mining_impl(&app, false, false, 0, "").unwrap_err().contains("Choose"));
    assert!(start_mining_impl(&app, true, false, 0, "").unwrap_err().contains("built-in node"));
    let view = mining_status_impl(&app).unwrap();
    assert_eq!((view.node, view.mining), ("off", false));
    stop_mining_impl(&app).unwrap();
}

#[test]
fn settings_from_before_mining_existed_still_load() {
    let old: Settings = serde_json::from_str(r#"{"node":"127.0.0.1:8645","explorer":""}"#).unwrap();
    assert!(old.builtin_node && old.mine_cpu && !old.mine_gpu);
    assert_eq!(mining_threads(0), (cores() / 2).max(1));
    assert_eq!(mining_threads(10_000), cores());
}

/// Uses the internet and the real testnet, so it is not run by default:
/// `cargo test --release the_built_in_node -- --ignored`.
#[test]
#[ignore]
fn the_built_in_node_joins_the_public_testnet_without_opening_a_port() {
    let dir = std::env::temp_dir().join(format!("eonproof-wallet-test-{}-builtin", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let node = mining::Embedded::start(&dir, networks::by_name("testnet").unwrap()).unwrap();
    let client = node.client();
    wait_for("the node to find the network and catch up", || {
        let status = client.status().unwrap();
        status.peers > 0 && status.height > 300 && !status.behind
    });
    // The wallet reads it the way it reads any node.
    let status = client::call(node.rpc, "GET", "/status", "").unwrap();
    assert_eq!(status["network"], "eonproof-testnet");
    assert_eq!(status["address_prefix"], "tep");
    assert!(client::call(node.explorer, "GET", "/api/status", "").is_ok() || client::call(node.explorer, "GET", "/api/blocks", "").is_ok());
    println!("height {} with {} peers", client.status().unwrap().height, client.status().unwrap().peers);
    node.stop();
}

/// A start of the built-in node that was called off, and another begun before the first came to anything, is not
/// taken for the second when it does: the wallet waits for the start its settings asked for last.
#[test]
fn a_start_of_the_built_in_node_that_was_called_off_is_not_taken_for_the_next() {
    let app = temp_app("builtin-starts");
    let state = |app: &App| match &app.lock().unwrap().builtin {
        BuiltIn::Off => "off".to_string(),
        BuiltIn::Starting => "starting".to_string(),
        BuiltIn::Failed(problem) => problem.clone(),
        BuiltIn::Running(_) | BuiltIn::Light(_) => "running".to_string(),
    };
    // What `start_builtin` does before its thread has anything to say, twice over with a `stop_builtin` between:
    // the settings were changed while the first start was still under way.
    let begin = |app: &App| {
        let mut inner = app.lock().unwrap();
        inner.builtin = BuiltIn::Starting;
        inner.builtin_start += 1;
        inner.builtin_start
    };
    let first = begin(&app);
    stop_builtin(&app);
    assert_eq!(state(&app), "off");
    let second = begin(&app);

    // The first start comes to an end now. It is not the one waited for.
    started(&app.inner, first, Err("the first start failed".into()));
    assert_eq!(state(&app), "starting");
    started(&app.inner, second, Err("the second start failed".into()));
    assert_eq!(state(&app), "the second start failed");

    // One that ends after the node was turned off changes nothing, as before.
    let third = begin(&app);
    stop_builtin(&app);
    started(&app.inner, third, Err("the third start failed".into()));
    assert_eq!(state(&app), "off");
}

#[test]
fn a_start_of_the_built_in_node_waits_for_the_one_before_it_to_let_go_of_the_folder() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    let app = temp_app("builtin-turns");
    let begin = |app: &App| {
        let mut inner = app.lock().unwrap();
        inner.builtin = BuiltIn::Starting;
        inner.builtin_start += 1;
        inner.builtin_start
    };
    // How many starts are at work on the folder at this moment, the most there ever were at once, and how many in all.
    let (at_work, most, opened) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    // A start whose node takes until `done` is heard from to open; it says when it has begun.
    let run = |start: u64, begun: mpsc::Sender<u64>, done: mpsc::Receiver<()>| {
        let (turn, shared, at_work, most, opened) = (app.builtin_turn.clone(), app.inner.clone(), at_work.clone(), most.clone(), opened.clone());
        std::thread::spawn(move || {
            start_in_turn(&turn, &shared, start, || {
                most.fetch_max(at_work.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                opened.fetch_add(1, Ordering::SeqCst);
                begun.send(start).unwrap();
                let _ = done.recv_timeout(Duration::from_secs(30));
                at_work.fetch_sub(1, Ordering::SeqCst);
                Err(format!("start {start} came to nothing"))
            })
        })
    };
    let (begun, hear) = mpsc::channel();
    let ((finish_first, first_done), (finish_second, second_done), (finish_third, third_done)) = (mpsc::channel(), mpsc::channel(), mpsc::channel());

    // The first start is under way when the settings change twice: it is called off, a second is begun and called
    // off in its turn, and a third is the one wanted.
    let wait = Duration::from_secs(30);
    let first = run(begin(&app), begun.clone(), first_done);
    assert_eq!(hear.recv_timeout(wait).unwrap(), 1);
    stop_builtin(&app);
    let second = run(begin(&app), begun.clone(), second_done);
    stop_builtin(&app);
    let third = run(begin(&app), begun.clone(), third_done);

    // While the first has the folder, neither of the others touches it.
    assert!(hear.recv_timeout(Duration::from_millis(500)).is_err(), "a start opened the folder while another had it");
    assert_eq!(opened.load(Ordering::SeqCst), 1);

    // The first lets go. The second was called off while it waited and opens nothing; the third has its turn.
    finish_first.send(()).unwrap();
    assert_eq!(hear.recv_timeout(wait).unwrap(), 3);
    assert!(matches!(app.lock().unwrap().builtin, BuiltIn::Starting));
    finish_third.send(()).unwrap();
    for thread in [first, second, third] {
        thread.join().unwrap();
    }
    assert_eq!((opened.load(Ordering::SeqCst), most.load(Ordering::SeqCst)), (2, 1), "starts that opened the folder, and the most at once");
    assert!(matches!(&app.lock().unwrap().builtin, BuiltIn::Failed(problem) if problem == "start 3 came to nothing"));
    drop(finish_second);
}

#[test]
fn explorer_links_go_only_to_the_networks_own_explorer() {
    let app = temp_app("explorer-links");
    assert!(explorer_page(&app, "block", "5").unwrap_err().contains("not connected"));
    let testnet = networks::by_name("testnet").unwrap();
    app.lock().unwrap().settings.network = Some(Network { genesis: testnet.genesis().unwrap(), chain_id: testnet.spec().chain_id });
    let tx = "AB".repeat(32);
    assert_eq!(explorer_page(&app, "tx", &tx).unwrap(), format!("https://explorer.testnet.eonproof.com/tx/{}", tx.to_lowercase()));
    assert_eq!(explorer_page(&app, "block", "501").unwrap(), "https://explorer.testnet.eonproof.com/block/501");
    let address = Address([7; 32]).to_string();
    assert_eq!(explorer_page(&app, "address", &address).unwrap(), format!("https://explorer.testnet.eonproof.com/address/{address}"));
    // Nothing that could change where the browser goes gets through.
    for (what, id) in [("tx", "../../evil"), ("tx", "ab"), ("block", "5/../x"), ("block", "-1"), ("address", "https://evil.example"), ("page", "5"), ("tx", &format!("{}?x", "a".repeat(62)))] {
        assert!(explorer_page(&app, what, id).is_err(), "{what} {id} accepted");
    }
    // A private network has no public explorer.
    app.lock().unwrap().settings.network = Some(Network { genesis: "00".repeat(32), chain_id: 7 });
    assert!(explorer_page(&app, "block", "5").unwrap_err().contains("no public explorer"));
}

#[test]
fn the_wallet_lists_the_official_networks_and_moves_between_them() {
    let app = temp_app("networks");
    let testnet = networks::by_name("testnet").unwrap();
    let choices = networks_impl(&app).unwrap();
    assert_eq!(choices.len(), networks::KNOWN.len());
    assert!(choices.iter().all(|c| !c.current), "a wallet using its own node has not chosen until it reaches one");
    assert!(switch_network_impl(&app, "no-such-network").is_err());
    // Mainnet is listed, but until it has started there is nothing for a wallet to be on.
    assert!(choices.iter().any(|c| c.name == "mainnet" && !c.test && !c.current));
    assert!(switch_network_impl(&app, "mainnet").unwrap_err().contains("has not started"));
    assert!(app.lock().unwrap().settings.network.is_none());

    // A wallet that was on some other network is moved, and the choice is saved.
    app.lock().unwrap().settings.network = Some(Network { genesis: "00".repeat(32), chain_id: 7 });
    let settings = switch_network_impl(&app, "testnet").unwrap();
    assert_eq!(settings.network, Some(identity_of(testnet).unwrap()));
    assert!(networks_impl(&app).unwrap().iter().any(|c| c.name == "testnet" && c.current && c.test));
    let on_disk: Settings = serde_json::from_str(&std::fs::read_to_string(app.dir.join("settings.json")).unwrap()).unwrap();
    assert_eq!(on_disk.network, settings.network);
    // The built-in node was off and stays off; choosing the same network again changes nothing.
    assert!(matches!(app.lock().unwrap().builtin, BuiltIn::Off));
    assert_eq!(switch_network_impl(&app, "testnet").unwrap().network, settings.network);

    // A new wallet with the built-in node is on the first network before anything is remembered.
    let fresh = temp_app("networks-fresh");
    fresh.lock().unwrap().settings.builtin_node = true;
    assert!(networks_impl(&fresh).unwrap()[0].current);
}

#[test]
fn a_payment_carries_a_memo_and_the_quote_shows_it() {
    let app = temp_app("memo");
    let created = create_wallet_impl(&app, "main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let me = Address::parse(&created.address).unwrap();
    let node = start_node(909_021, vec![(me, 100 * COIN)]);
    app.lock().unwrap().settings.node = node.rpc.to_string();
    let friend = Address([0x45; 32]).to_string();

    let quote = quote_payment_with(&app, &friend, "2", "  order 1042 ").unwrap();
    assert_eq!(quote.memo, "order 1042");
    let plain = quote_payment_with(&app, &friend, "2", "").unwrap();
    assert!(quote.size_bytes > plain.size_bytes && plain.memo.is_empty());
    // Too long, or not one line of text: refused before anything is signed.
    assert!(quote_payment_with(&app, &friend, "2", &"x".repeat(81)).unwrap_err().contains("most a payment can carry"));
    assert!(quote_payment_with(&app, &friend, "2", "two\nlines").unwrap_err().contains("one line"));

    let sent = send_payment_with(&app, &friend, "2", "order 1042", &quote.fee).unwrap();
    assert_eq!(sent.outcome, "sent");
    wait_for("the payment to be mined", || node.handle.account(Address([0x45; 32])).unwrap().balance == 2 * COIN);
    let found = (1..=node.handle.status().unwrap().height)
        .filter_map(|h| node.handle.block(eonproof::node::BlockRef::Height(h)).unwrap())
        .flat_map(|b| b.txs)
        .any(|tx| matches!(&tx.body.action, eonproof_core::tx::TxAction::Transfer { memo, .. } if memo == b"order 1042"));
    assert!(found, "the memo is on the chain");
    node.handle.stop();
}

#[test]
fn in_light_mode_the_wallet_pays_changes_its_key_and_lists_payments_from_proofs() {
    use eonproof::lightnode::{self, LightConfig, PlainHttp, Source};
    let app = temp_app("light");
    let created = create_wallet_impl(&app, "main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let me = Address::parse(&created.address).unwrap();
    let node = start_node(909_031, vec![(me, 100 * COIN)]);
    let params = node.handle.client().params.clone();
    let friend = Address([0x46; 32]);
    // The wallet's only contact is the light service; the service's only contact is the node's public interface.
    let sources: Vec<Arc<dyn Source>> = vec![Arc::new(PlainHttp(node.explorer))];
    let light = lightnode::start(LightConfig { params, network: "test".into(), sources, data_dir: None, poll: Duration::from_millis(100) }).unwrap();
    set_settings_impl(&app, light.local.to_string(), light.local.to_string(), false, false).unwrap();

    wait_for("a proved balance", || overview_impl(&app).is_ok_and(|o| o.connected));
    let before = overview_impl(&app).unwrap();
    assert!(before.light && !before.behind);
    assert_eq!((parse_coins(&before.balance).unwrap(), before.peers, before.chain_id), (100 * COIN, 1, 909_031));

    // Two payments one after the other, the second before the first is in a block.
    let quote = quote_payment_with(&app, &friend.to_string(), "4", "light one").unwrap();
    assert!(quote.first_payment);
    assert_eq!(send_payment_with(&app, &friend.to_string(), "4", "light one", &quote.fee).unwrap().outcome, "sent");
    let quote = quote_payment_with(&app, &friend.to_string(), "1", "").unwrap();
    assert!(!quote.first_payment, "the key is on its way with the first payment");
    assert_eq!(send_payment_with(&app, &friend.to_string(), "1", "", &quote.fee).unwrap().outcome, "sent");
    wait_for("both payments to confirm", || node.handle.account(friend).unwrap().balance == 5 * COIN);
    wait_for("the wallet to see them", || overview_impl(&app).is_ok_and(|o| o.pending == 0 && o.history.as_ref().is_some_and(|h| h.as_array().is_some_and(|l| l.len() == 2))));
    let after = overview_impl(&app).unwrap();
    assert_eq!(after.chain_scheme.as_deref(), Some("ml-dsa-65"));
    let history = after.history.unwrap();
    assert!(history.as_array().unwrap().iter().any(|row| row["memo"] == "light one" && row["amount_coins"] == "4"));

    // A change of signing key, and a payment with the new key.
    let change = quote_key_change_impl(&app, "hybrid-ed25519-ml-dsa-65".into()).unwrap();
    change_key_impl(&app, "hybrid-ed25519-ml-dsa-65".into(), PASSWORD.into(), change.fee).unwrap();
    wait_for("the key change to confirm", || {
        overview_impl(&app).is_ok_and(|o| o.key_change == "none" && o.chain_scheme.as_deref() == Some("hybrid-ed25519-ml-dsa-65"))
    });
    let quote = quote_payment_with(&app, &friend.to_string(), "2", "").unwrap();
    send_payment_with(&app, &friend.to_string(), "2", "", &quote.fee).unwrap();
    wait_for("the payment with the new key", || node.handle.account(friend).unwrap().balance == 7 * COIN);

    // More than the account holds is refused before anything is sent.
    assert!(quote_payment_with(&app, &friend.to_string(), "500", "").is_err());
    light.stop();
    node.handle.stop();
}

#[test]
fn settings_from_before_light_mode_existed_still_load() {
    let old = r#"{"node":"127.0.0.1:8645","explorer":"","network":null,"builtin_node":true,"mine_cpu":true,"mine_threads":0,"mine_gpu":false}"#;
    let settings: Settings = serde_json::from_str(old).unwrap();
    assert!(settings.builtin_node && !settings.light);
}

/// Light mode against a real server, over the wallet's own HTTPS code:
/// `LIGHT_URL=https://... cargo test light_mode_against_a_server -- --ignored --nocapture`.
/// `LIGHT_ADDRESS` may name an address to look up.
#[test]
#[ignore = "needs a server: set LIGHT_URL"]
fn light_mode_against_a_server() {
    use eonproof::lightnode::{self, LightConfig, Source};
    let url = std::env::var("LIGHT_URL").expect("set LIGHT_URL");
    let known = networks::KNOWN.first().unwrap();
    let spec = known.spec();
    spec.announce().unwrap();
    let sources: Vec<Arc<dyn Source>> = vec![Arc::new(light::Https::new(&url))];
    let began = Instant::now();
    let node = lightnode::start(LightConfig { params: spec.to_params().unwrap(), network: spec.name.clone(), sources, data_dir: None, poll: Duration::from_secs(2) }).unwrap();
    let status = || client::call(node.local, "GET", "/status", "").unwrap();
    wait_for("the headers", || status()["tip_time"].as_u64().is_some_and(|at| at + 3600 > unix_now()));
    let now = status();
    println!("height {} after {:?}; tip {}; servers answering {}", now["height"], began.elapsed(), now["tip"], now["peers"]);
    assert_eq!(now["genesis"], known.genesis().unwrap());
    if let Ok(address) = std::env::var("LIGHT_ADDRESS") {
        let account = client::call(node.local, "GET", &format!("/account/{address}"), "").unwrap();
        println!("balance {} (nonce {}, key {}), proved at block {}", account["balance_coins"], account["nonce"], account["key_kind"], account["proved_at_height"]);
        let history = client::call(node.local, "GET", &format!("/api/address/{address}"), "").unwrap();
        let rows = history["transactions"].as_array().unwrap();
        println!("{} past payments proved; newest: {}", rows.len(), rows.first().map_or("none".to_string(), |r| r.to_string()));
    }
    node.stop();
}

#[test]
fn a_wallet_opened_for_light_mode_only_cannot_be_talked_out_of_it() {
    let dir = std::env::temp_dir().join(format!("eonproof-wallet-test-{}-lightonly", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Saved settings that ask for a full node, and for a private network so that nothing is contacted.
    let saved = r#"{"node":"127.0.0.1:8645","explorer":"","network":{"genesis":"00","chain_id":7},"builtin_node":true,"light":false}"#;
    std::fs::write(dir.join("settings.json"), saved).unwrap();
    let app = App::open_light_only(dir).unwrap();
    let now = get_settings_impl(&app).unwrap();
    assert!(now.builtin_node && now.light);
    let after = set_settings_impl(&app, "127.0.0.1:8645".into(), String::new(), false, false).unwrap();
    assert!(after.builtin_node && after.light);
    assert!(start_mining_impl(&app, true, false, 1, "").is_err());
    stop_builtin(&app);
}

#[test]
fn the_wallet_can_be_driven_by_command_name_and_json() {
    use crate::dispatch::{call, call_text};
    use serde_json::json;
    let app = temp_app("dispatch");
    let created = call(&app, "create_wallet", &json!({ "name": "phone", "password": PASSWORD, "scheme": "ml-dsa-65" })).unwrap();
    let address = created["address"].as_str().unwrap().to_string();
    assert_eq!(call(&app, "check_address", &json!({ "address": address })).unwrap(), true);
    assert_eq!(call(&app, "list_wallets", &json!({})).unwrap().as_array().unwrap().len(), 1);
    let me = Address::parse(&address).unwrap();
    let node = start_node(909_041, vec![(me, 50 * COIN)]);
    call(&app, "set_settings", &json!({ "node": node.rpc.to_string(), "builtinNode": false })).unwrap();
    let friend = Address([0x47; 32]).to_string();
    let quote = call(&app, "quote_payment", &json!({ "to": friend, "amount": "3", "memo": "by name" })).unwrap();
    let sent = call(&app, "send_payment", &json!({ "to": friend, "amount": "3", "memo": "by name", "fee": quote["fee"] })).unwrap();
    assert_eq!(sent["outcome"], "sent");
    wait_for("the payment", || node.handle.account(Address([0x47; 32])).unwrap().balance == 3 * COIN);
    assert_eq!(call(&app, "overview", &json!({})).unwrap()["connected"], true);

    // Locked, nothing that needs the key works; and nothing unknown or malformed is quietly accepted.
    call(&app, "lock_wallet", &json!({})).unwrap();
    assert!(call(&app, "quote_payment", &json!({ "to": friend, "amount": "1" })).is_err());
    assert!(call(&app, "unlock", &json!({ "name": "phone", "password": "not the password" })).is_err());
    assert!(call(&app, "unlock", &json!({ "name": "phone" })).unwrap_err().contains("'password' is missing"));
    assert!(call(&app, "drain_wallet", &json!({})).unwrap_err().contains("no command"));
    let as_text: serde_json::Value = serde_json::from_str(&call_text(&app, "session", "")).unwrap();
    assert!(as_text["ok"].is_null() && as_text.get("error").is_none());
    assert!(call_text(&app, "session", "{not json").contains("not valid JSON"));
    // The password never comes back in an answer.
    assert!(!created.to_string().contains(PASSWORD) && !sent.to_string().contains(PASSWORD));
    node.handle.stop();
}

#[test]
fn a_wallet_can_be_renamed_and_removed_only_while_open_and_with_its_password() {
    use crate::dispatch::call;
    use serde_json::json;
    let app = temp_app("rename-remove");
    let created = create_wallet_impl(&app, "first".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    create_wallet_impl(&app, "other".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    unlock_impl(&app, "first".into(), PASSWORD.into()).unwrap();
    let phrase = reveal_phrase_impl(&app, PASSWORD.into()).unwrap();

    // A taken name, or one that could be a path, is refused and nothing moves.
    assert!(call(&app, "rename_wallet", &json!({ "name": "other" })).unwrap_err().contains("already exists"));
    assert!(call(&app, "rename_wallet", &json!({ "name": "../escape" })).is_err());
    let renamed = call(&app, "rename_wallet", &json!({ "name": "savings" })).unwrap();
    assert_eq!(renamed["name"], "savings");
    assert_eq!(renamed["address"], created.address.as_str());
    let names: Vec<String> = list_wallets_impl(&app).unwrap().into_iter().map(|w| w.name).collect();
    assert!(names.contains(&"savings".to_string()) && !names.contains(&"first".to_string()), "{names:?}");
    // The recovery phrase came along, and the new name opens with the same password.
    assert_eq!(reveal_phrase_impl(&app, PASSWORD.into()).unwrap(), phrase);
    lock_wallet_impl(&app).unwrap();
    assert!(unlock_impl(&app, "first".into(), PASSWORD.into()).is_err());

    // Locked, nothing can be renamed or removed.
    assert!(call(&app, "rename_wallet", &json!({ "name": "x" })).is_err());
    assert!(call(&app, "remove_wallet", &json!({ "password": PASSWORD })).is_err());
    unlock_impl(&app, "savings".into(), PASSWORD.into()).unwrap();

    // Another wallet is removed by name, for its password, and the open one stays open.
    create_wallet_impl(&app, "spare".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    unlock_impl(&app, "savings".into(), PASSWORD.into()).unwrap();
    assert!(call(&app, "remove_wallet", &json!({ "password": "not the password", "name": "spare" })).unwrap_err().contains("does not open"));
    assert!(call(&app, "remove_wallet", &json!({ "password": PASSWORD, "name": "../escape" })).is_err());
    assert!(call(&app, "remove_wallet", &json!({ "password": PASSWORD, "name": "nobody" })).is_err());
    call(&app, "remove_wallet", &json!({ "password": PASSWORD, "name": "spare" })).unwrap();
    assert_eq!(session_impl(&app).unwrap().unwrap().name, "savings", "the open wallet is untouched");
    let names: Vec<String> = list_wallets_impl(&app).unwrap().into_iter().map(|w| w.name).collect();
    assert!(!names.contains(&"spare".to_string()) && names.contains(&"savings".to_string()) && names.contains(&"other".to_string()), "{names:?}");

    assert!(call(&app, "remove_wallet", &json!({ "password": "not the password" })).unwrap_err().contains("does not open"));
    assert!(session_impl(&app).unwrap().is_some(), "a wrong password leaves the wallet open and in place");
    call(&app, "remove_wallet", &json!({ "password": PASSWORD })).unwrap();
    assert!(session_impl(&app).unwrap().is_none());
    let left: Vec<String> = std::fs::read_dir(app.wallets_dir()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert!(left.iter().all(|f| f.starts_with("other.")), "only the other wallet's files remain: {left:?}");
    // The phrase still restores it.
    let back = recover_wallet_impl(&app, "again".into(), phrase, PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    assert_eq!(back.address, created.address);
}

#[test]
fn the_address_book_names_addresses_and_never_changes_one() {
    use crate::dispatch::call;
    use serde_json::json;
    let app = temp_app("contacts");
    // Locked, the book is not shown or changed.
    assert!(call(&app, "contacts", &json!({})).is_err());
    let alice = create_wallet_impl(&app, "a".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap().address;
    let bob = create_wallet_impl(&app, "b".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap().address;
    assert_eq!(call(&app, "contacts", &json!({})).unwrap(), json!([]));

    // Not an address, one wrong character, and names that are not names.
    let mut wrong = alice.clone();
    let last = if wrong.ends_with('0') { '1' } else { '0' };
    wrong.pop();
    wrong.push(last);
    for (name, address) in [("Alice", "hello"), ("Alice", wrong.as_str()), ("", alice.as_str()), ("line\nbreak", alice.as_str()), (&"x".repeat(33), alice.as_str())] {
        assert!(call(&app, "contact_save", &json!({ "name": name, "address": address })).is_err(), "{name:?} {address}");
    }
    assert_eq!(call(&app, "contacts", &json!({})).unwrap(), json!([]));

    call(&app, "contact_save", &json!({ "name": "  Zed ", "address": format!(" {alice} ") })).unwrap();
    let list = call(&app, "contact_save", &json!({ "name": "bob", "address": bob })).unwrap();
    assert_eq!(list, json!([{ "name": "bob", "address": bob }, { "name": "Zed", "address": alice }]), "by name, whatever the case");
    // A name stands for one address only; saving an address again renames it.
    assert!(call(&app, "contact_save", &json!({ "name": "BOB", "address": alice })).unwrap_err().contains("already saved"));
    let list = call(&app, "contact_save", &json!({ "name": "Alice", "address": alice })).unwrap();
    assert_eq!(list, json!([{ "name": "Alice", "address": alice }, { "name": "bob", "address": bob }]));

    // The file holds the network-independent form, and an entry tampered into nonsense is dropped, not shown.
    let path = app.dir.join("contacts.json");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"ep"), "{text}");
    let stored_bob = Address::parse(&bob).unwrap().stored();
    assert!(text.contains(&stored_bob));
    std::fs::write(&path, text.replace(&stored_bob, "epnonsense")).unwrap();
    assert_eq!(call(&app, "contacts", &json!({})).unwrap(), json!([{ "name": "Alice", "address": alice }]));

    assert!(call(&app, "contact_remove", &json!({ "address": "nonsense" })).is_err());
    call(&app, "contact_remove", &json!({ "address": alice })).unwrap();
    assert!(call(&app, "contact_remove", &json!({ "address": alice })).unwrap_err().contains("not in the address book"));
    lock_wallet_impl(&app).unwrap();
    assert!(call(&app, "contact_save", &json!({ "name": "x", "address": alice })).is_err(), "locked");
}

#[test]
fn one_phrase_holds_several_accounts_switched_between_without_a_password() {
    let app = temp_app("accounts");
    let first = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    assert_eq!(first.account, 0);
    let phrase = reveal_phrase_impl(&app, PASSWORD.into()).unwrap();

    // A new account needs the wallet's password, and a free name.
    assert!(add_account_impl(&app, "Savings".into(), "not the password".into()).unwrap_err().contains("does not open"));
    assert!(add_account_impl(&app, "Main".into(), PASSWORD.into()).unwrap_err().contains("already exists"));
    let second = add_account_impl(&app, "Savings".into(), PASSWORD.into()).unwrap();
    let third = add_account_impl(&app, "Shop".into(), PASSWORD.into()).unwrap();
    assert_eq!((second.account, third.account), (1, 2));
    assert!(second.has_phrase && second.scheme == "ml-dsa-65", "an account takes the scheme of the wallet it was added from");
    let addresses = [first.address.clone(), second.address.clone(), third.address.clone()];
    assert!(addresses[0] != addresses[1] && addresses[1] != addresses[2] && addresses[0] != addresses[2]);
    // Adding opens the new account, and every account shows the one phrase.
    assert_eq!(session_impl(&app).unwrap().unwrap().name, "Shop");
    assert_eq!(reveal_phrase_impl(&app, PASSWORD.into()).unwrap(), phrase);

    // A wallet from another phrase is on the same device.
    create_wallet_impl(&app, "Other".into(), "another long password".into(), "ml-dsa-65".into()).unwrap();
    let other_phrase = reveal_phrase_impl(&app, "another long password".into()).unwrap();
    assert_ne!(other_phrase, phrase);
    // From it, none of the three can be reached without their password.
    assert!(switch_account_impl(&app, "Main".into()).unwrap_err().contains("different recovery phrase"));
    assert!(accounts_impl(&app).unwrap().iter().all(|a| a.same_phrase == a.current));

    unlock_impl(&app, "Savings".into(), PASSWORD.into()).unwrap();
    let listed = accounts_impl(&app).unwrap();
    let seen: Vec<(&str, u32, bool, bool)> = listed.iter().map(|a| (a.name.as_str(), a.account, a.current, a.same_phrase)).collect();
    assert_eq!(seen, [("Main", 0, false, true), ("Other", 0, false, false), ("Savings", 1, true, true), ("Shop", 2, false, true)]);
    assert!(switch_account_impl(&app, "Other".into()).unwrap_err().contains("different recovery phrase"));
    assert!(switch_account_impl(&app, "Nobody".into()).is_err());
    assert_eq!(session_impl(&app).unwrap().unwrap().name, "Savings", "a refused switch leaves the open wallet open");

    // Fund the three accounts and pay from each after switching to it with no password.
    let fund: Vec<(Address, u64)> = addresses.iter().map(|a| (Address::parse(a).unwrap(), 20 * COIN)).collect();
    let node = start_node(909_051, fund);
    set_settings_impl(&app, node.rpc.to_string(), String::new(), false, false).unwrap();
    let friend = Address([0x51; 32]);
    for (name, address) in [("Shop", &addresses[2]), ("Main", &addresses[0]), ("Savings", &addresses[1])] {
        let session = switch_account_impl(&app, name.into()).unwrap();
        assert_eq!((session.name.as_str(), &session.address), (name, address));
        let quote = quote_payment_impl(&app, friend.to_string(), "2".into()).unwrap();
        assert_eq!(send_payment_impl(&app, friend.to_string(), "2".into(), quote.fee).unwrap().outcome, "sent");
    }
    wait_for("the three payments", || node.handle.account(friend).unwrap().balance == 6 * COIN);

    // An account whose signing key was changed is still reached without a password: the phrase gives the later key too.
    let quote = quote_key_change_impl(&app, "hybrid-ed25519-ml-dsa-65".into()).unwrap();
    change_key_impl(&app, "hybrid-ed25519-ml-dsa-65".into(), PASSWORD.into(), quote.fee).unwrap();
    wait_for("the key change", || overview_impl(&app).unwrap().chain_scheme.as_deref() == Some("hybrid-ed25519-ml-dsa-65"));
    switch_account_impl(&app, "Main".into()).unwrap();
    let back = switch_account_impl(&app, "Savings".into()).unwrap();
    assert_eq!(back.address, addresses[1]);
    wait_for("the changed key to be picked", || overview_impl(&app).is_ok_and(|o| !o.key_missing && o.key_change == "none"));
    let quote = quote_payment_impl(&app, friend.to_string(), "1".into()).unwrap();
    assert_eq!(send_payment_impl(&app, friend.to_string(), "1".into(), quote.fee).unwrap().outcome, "sent");
    wait_for("a payment with the changed key", || node.handle.account(friend).unwrap().balance == 7 * COIN);

    // Locked, nothing is reachable; and each account's file still opens on its own with the password.
    lock_wallet_impl(&app).unwrap();
    assert!(switch_account_impl(&app, "Main".into()).is_err() && accounts_impl(&app).is_err());
    assert!(add_account_impl(&app, "More".into(), PASSWORD.into()).is_err());
    assert_eq!(unlock_impl(&app, "Shop".into(), PASSWORD.into()).unwrap().account, 2);
    // No file holds the phrase or the secret of any account in the clear.
    let master = eonproof::seed::from_phrase(&phrase).unwrap();
    for entry in std::fs::read_dir(app.wallets_dir()).unwrap().flatten() {
        let text = std::fs::read_to_string(entry.path()).unwrap();
        for account in 0..3 {
            let secret = eonproof_core::codec::to_hex(&eonproof::seed::account_secret(&master, account)[..]);
            assert!(!text.contains(&secret) && !text.contains(&phrase), "{:?}", entry.file_name());
        }
    }
    node.handle.stop();
}

#[test]
fn restoring_a_phrase_finds_the_accounts_that_were_used() {
    // The original device: accounts 0 to 3, and one far beyond the others.
    let original = temp_app("accounts-original");
    create_wallet_impl(&original, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let phrase = reveal_phrase_impl(&original, PASSWORD.into()).unwrap();
    let mut addresses = vec![session_impl(&original).unwrap().unwrap().address];
    for n in 1..=9 {
        addresses.push(add_account_impl(&original, format!("Account {n}"), PASSWORD.into()).unwrap().address);
    }
    // Accounts 1 and 3 hold coins; 2 was never used; 9 holds coins but lies past the gap.
    let fund = [1usize, 3, 9].map(|n| (Address::parse(&addresses[n]).unwrap(), 5 * COIN)).to_vec();
    let node = start_node(909_052, fund);

    let app = temp_app("accounts-restored");
    // Without a node the first account is restored and nothing else; the search can be run later.
    let restored = recover_wallet_impl(&app, "Back".into(), phrase.clone(), "a different password".into(), "ml-dsa-65".into()).unwrap();
    assert_eq!((restored.address.as_str(), restored.account), (addresses[0].as_str(), 0));
    assert_eq!(list_wallets_impl(&app).unwrap().len(), 1);
    assert!(find_accounts_impl(&app, "a different password".into()).is_err(), "no node, so the search says so rather than finding nothing");

    set_settings_impl(&app, node.rpc.to_string(), String::new(), false, false).unwrap();
    assert!(find_accounts_impl(&app, "not the password".into()).unwrap_err().contains("does not open"));
    let added = find_accounts_impl(&app, "a different password".into()).unwrap();
    assert_eq!(added, ["Back 2", "Back 4"]);
    assert_eq!(session_impl(&app).unwrap().unwrap().name, "Back", "the open wallet stays open");
    let found: Vec<(String, String, u32)> = list_wallets_impl(&app).unwrap().into_iter().map(|w| (w.name, w.address, w.account)).collect();
    assert_eq!(
        found,
        [("Back".to_string(), addresses[0].clone(), 0), ("Back 2".to_string(), addresses[1].clone(), 1), ("Back 4".to_string(), addresses[3].clone(), 3)]
    );
    // Searching again finds nothing new and makes no second copy.
    assert!(find_accounts_impl(&app, "a different password".into()).unwrap().is_empty());
    // A found account spends, and a new account takes the number after the last one held.
    switch_account_impl(&app, "Back 4".into()).unwrap();
    let friend = Address([0x52; 32]);
    let quote = quote_payment_impl(&app, friend.to_string(), "1".into()).unwrap();
    assert_eq!(send_payment_impl(&app, friend.to_string(), "1".into(), quote.fee).unwrap().outcome, "sent");
    let next = add_account_impl(&app, "New".into(), "a different password".into()).unwrap();
    assert_eq!((next.account, next.address.as_str()), (4, addresses[4].as_str()));

    // With a node answering, restoring finds them in the same step.
    let again = temp_app("accounts-restored-online");
    set_settings_impl(&again, node.rpc.to_string(), String::new(), false, false).unwrap();
    let restored = recover_wallet_impl(&again, "Phone".into(), phrase, PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    assert_eq!(restored.name, "Phone");
    let names: Vec<String> = list_wallets_impl(&again).unwrap().into_iter().map(|w| w.name).collect();
    assert_eq!(names, ["Phone", "Phone 2", "Phone 4"]);
    assert_eq!(session_impl(&again).unwrap().unwrap().name, "Phone");
    node.handle.stop();
}

#[test]
fn a_restored_wallet_keeps_looking_until_its_node_has_caught_up() {
    let original = temp_app("search-original");
    create_wallet_impl(&original, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let phrase = reveal_phrase_impl(&original, PASSWORD.into()).unwrap();
    let second = add_account_impl(&original, "Second".into(), PASSWORD.into()).unwrap();
    let node = start_node(909_053, vec![(Address::parse(&second.address).unwrap(), 5 * COIN)]);

    // Restored with no node to ask: only the first account, and the search has nothing to go on yet.
    let app = temp_app("search-restored");
    recover_wallet_impl(&app, "Back".into(), phrase.clone(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let master = eonproof::seed::from_phrase(&phrase).unwrap();
    let mut last = None;
    assert!(search_round(&app, PASSWORD, "Back", &master, &mut last), "no node yet: try again later");
    assert_eq!(list_wallets_impl(&app).unwrap().len(), 1);
    assert!(overview_impl(&app).unwrap().found_accounts.is_empty());

    // The node appears. The first round finds the account but cannot yet tell whether the node has caught up.
    set_settings_impl(&app, node.rpc.to_string(), String::new(), false, false).unwrap();
    assert!(search_round(&app, PASSWORD, "Back", &master, &mut last));
    assert_eq!(list_wallets_impl(&app).unwrap().len(), 2);
    assert_eq!(overview_impl(&app).unwrap().found_accounts, ["Back 2"]);
    // The found account is remembered across a switch to it.
    switch_account_impl(&app, "Back 2".into()).unwrap();
    assert_eq!(overview_impl(&app).unwrap().found_accounts, ["Back 2"]);

    // Another phrase's wallet open, or the wallet locked: the search stops and adds nothing.
    create_wallet_impl(&app, "Other".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    assert!(!search_round(&app, PASSWORD, "Back", &master, &mut last));
    lock_wallet_impl(&app).unwrap();
    assert!(!search_round(&app, PASSWORD, "Back", &master, &mut last));
    // A wrong password never adds anything, however often it is tried.
    unlock_impl(&app, "Back".into(), PASSWORD.into()).unwrap();
    assert!(find_beside(&app, "not the password", "Back").unwrap_err().contains("does not open"));
    assert!(find_beside(&app, PASSWORD, "Other").unwrap_err().contains("different recovery phrase"));
    assert_eq!(list_wallets_impl(&app).unwrap().len(), 3);
    node.handle.stop();
}

#[test]
fn light_servers_are_checked_and_kept() {
    let app = temp_app("light-servers");
    let dir = app.dir.clone();
    // Nothing set: the network's own server.
    assert!(get_settings_impl(&app).unwrap().light_servers.is_empty());

    let set = set_light_servers_impl(&app, vec![" https://node.example.org/ ".into(), "https://node.example.org".into(), "".into(), "http://127.0.0.1:8646".into(), "https://[2001:db8::1]:8443/eonproof".into()]).unwrap();
    assert_eq!(set.light_servers, ["https://node.example.org", "http://127.0.0.1:8646", "https://[2001:db8::1]:8443/eonproof"]);
    // Kept across a restart of the wallet.
    assert_eq!(App::open(dir.clone()).unwrap().lock().unwrap().settings.light_servers, set.light_servers);

    for refused in ["node.example.org", "ftp://node.example.org", "http://node.example.org", "http://192.168.1.5:8646", "https://", "https://user@node.example.org", "https://node.example.org/?a=b", "https://node.example.org/a b"] {
        let problem = set_light_servers_impl(&app, vec![refused.into()]).unwrap_err();
        assert!(!problem.is_empty(), "{refused} was accepted");
    }
    assert!(set_light_servers_impl(&app, (0..9).map(|i| format!("https://n{i}.example.org")).collect()).is_err());
    // A refusal changes nothing.
    assert_eq!(get_settings_impl(&app).unwrap().light_servers, set.light_servers);

    // An empty list goes back to the network's own.
    assert!(set_light_servers_impl(&app, Vec::new()).unwrap().light_servers.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_shared_account_pays_once_enough_of_its_holders_have_signed() {
    let scheme = "hybrid-ed25519-ml-dsa-65";
    let apps: Vec<App> = ["shared-a", "shared-b", "shared-c"].iter().map(|name| temp_app(name)).collect();
    for app in &apps {
        create_wallet_impl(app, "Main".into(), PASSWORD.into(), scheme.into()).unwrap();
    }
    let keys: Vec<String> = apps.iter().map(|app| my_public_key_impl(app).unwrap()).collect();
    let (a, b, c) = (&apps[0], &apps[1], &apps[2]);

    // Any holder can work out the address, in whatever order the keys were collected.
    let preview = shared_preview_impl(a, 2, keys.clone()).unwrap();
    assert_eq!((preview.threshold, preview.holders.len()), (2, 3));
    assert_eq!(preview.holders.iter().filter(|h| h.mine).count(), 1);
    let reversed: Vec<String> = keys.iter().rev().cloned().collect();
    for (app, order) in [(a, keys.clone()), (b, reversed.clone()), (c, keys.clone())] {
        assert_eq!(shared_add_impl(app, "Treasury".into(), 2, order).unwrap().address, preview.address);
    }
    // Bad sets are refused, and so is saving an account this wallet has no key of.
    assert!(shared_preview_impl(a, 2, vec![keys[0].clone()]).unwrap_err().contains("2 to 8"));
    assert!(shared_preview_impl(a, 4, keys.clone()).unwrap_err().contains("1 to 3"));
    assert!(shared_preview_impl(a, 2, vec![keys[0].clone(), keys[0].clone()]).unwrap_err().contains("same as an earlier one"));
    assert!(shared_preview_impl(a, 2, vec![keys[0].clone(), "nonsense".into()]).unwrap_err().contains("Key 2"));
    assert!(shared_add_impl(a, "Treasury".into(), 2, keys[..2].to_vec()).unwrap_err().contains("already a shared account"));
    assert!(shared_add_impl(a, "Again".into(), 2, reversed).unwrap_err().contains("already saved"));
    assert!(shared_add_impl(a, "Theirs".into(), 2, keys[1..].to_vec()).unwrap_err().contains("None of these keys"));
    assert_eq!(shared_list_impl(a).unwrap().len(), 1);

    let shared = Address::parse(&preview.address).unwrap();
    let node = start_node(909_031, vec![(shared, 50 * COIN)]);
    let friend = Address([0x42; 32]);
    // Before a wallet has seen its network it cannot tell which one a transaction is for.
    for app in &apps {
        set_settings_impl(app, node.rpc.to_string(), String::new(), false, false).unwrap();
    }
    assert_eq!(shared_status_impl(a, "Treasury".into()).unwrap().balance, "50");
    assert!(shared_prepare_impl(a, "Treasury".into(), friend.to_string(), "500".into(), String::new()).unwrap_err().contains("Not enough funds"));

    let prepared = shared_prepare_impl(a, "Treasury".into(), friend.to_string(), "5".into(), "rent".into()).unwrap();
    assert_eq!((prepared.kind, prepared.needed, prepared.signed, prepared.complete, prepared.can_sign), ("payment", 2, 0, false, true));
    assert_eq!((prepared.to.as_deref(), prepared.amount.as_deref(), prepared.memo.as_deref()), (Some(friend.to_string().as_str()), Some("5"), Some("rent")));
    assert_eq!(prepared.from_name.as_deref(), Some("Treasury"));
    assert!(!prepared.own, "a shared account this wallet holds a key of is not its own account");
    assert!(request_send_impl(a, prepared.text.clone()).unwrap_err().contains("Not ready"));

    // B has not spoken to the node yet, so it knows no network and signs nothing.
    assert!(request_view_impl(b, prepared.text.clone()).unwrap_err().contains("not connected to a network"));
    overview_impl(b).unwrap();
    overview_impl(c).unwrap();

    assert!(request_sign_impl(a, prepared.text.clone(), "not the password".into()).unwrap_err().contains("Nothing was signed"));
    let once = request_sign_impl(a, prepared.text.clone(), PASSWORD.into()).unwrap();
    assert_eq!((once.signed, once.complete, once.can_sign), (1, false, false));
    assert!(request_sign_impl(a, once.text.clone(), PASSWORD.into()).unwrap_err().contains("already signed"));

    // What B is shown comes from the bytes to be signed.
    let seen = request_view_impl(b, once.text.clone()).unwrap();
    assert_eq!((seen.to.as_deref(), seen.amount.as_deref(), seen.signed, seen.can_sign), (Some(friend.to_string().as_str()), Some("5"), 1, true));
    let twice = request_sign_impl(b, once.text.clone(), PASSWORD.into()).unwrap();
    assert_eq!((twice.signed, twice.complete, twice.can_sign), (2, true, false));
    assert!(request_view_impl(c, "not a request".into()).unwrap_err().contains("not a transaction to sign"));
    // A changed amount no longer matches the signatures.
    let body = eonproof_core::tx::TxBody { fee: 1, ..serde_json::from_str::<eonproof::offline::Request>(&twice.text).unwrap().parts().unwrap().0 };
    let mut forged: eonproof::offline::Request = serde_json::from_str(&twice.text).unwrap();
    forged.body = { let mut w = eonproof_core::codec::Writer::new(); body.encode(&mut w); eonproof_core::codec::to_hex(&w.finish()) };
    assert!(request_send_impl(c, serde_json::to_string(&forged).unwrap()).unwrap_err().contains("Not ready"));

    // Any holder, signer or not, can send it once it is complete.
    let sent = request_send_impl(c, twice.text.clone()).unwrap();
    assert_eq!(sent.outcome, "sent");
    wait_for("the shared payment to confirm", || node.handle.account(friend).unwrap().balance == 5 * COIN);
    wait_for("the shared account to show it", || shared_status_impl(a, "Treasury".into()).is_ok_and(|s| s.pending == 0 && s.balance != "50"));
    assert!(request_send_impl(c, twice.text).unwrap_err().contains("can no longer be used"));

    // The account's keys are on the chain now, so the next payment is smaller.
    let next = shared_prepare_impl(b, "Treasury".into(), friend.to_string(), "1".into(), String::new()).unwrap();
    assert!(parse_coins(&next.fee).unwrap() < parse_coins(&prepared.fee).unwrap());
    assert_eq!(next.number, 1);

    shared_remove_impl(a, "Treasury".into()).unwrap();
    assert!(shared_list_impl(a).unwrap().is_empty());
    assert!(shared_remove_impl(a, "Treasury".into()).is_err());
    node.handle.stop();
    for app in &apps {
        let _ = std::fs::remove_dir_all(&app.dir);
    }
}

/// A transaction to sign need not be from a shared account. One written for the open wallet's own account is signed
/// by this wallet alone and is then complete, so what the holder is shown says whose account it is.
#[test]
fn a_transaction_to_sign_from_the_wallets_own_account_is_shown_as_its_own() {
    let app = temp_app("request-own");
    let created = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let me = Address::parse(&created.address).unwrap();
    let node = start_node(909_044, vec![(me, 50 * COIN)]);
    set_settings_impl(&app, node.rpc.to_string(), String::new(), false, false).unwrap();
    overview_impl(&app).unwrap();

    // Written by somebody else, who knows this wallet's public key and passes the text on "for a signature".
    let key: eonproof_core::sig::AccountKey = app.lock().unwrap().unlocked().unwrap().keys[0].key.public_key().unwrap().into();
    let status = client::call(node.rpc, "GET", "/status", "").unwrap();
    let thief = Address([0x48; 32]);
    let body = eonproof_core::tx::TxBody {
        chain_id: 909_044,
        from: me,
        nonce: 0,
        fee: COIN / 100,
        valid_until: client::valid_until_after(&status, client::VALID_FOR_SECS_PREPARED),
        action: eonproof_core::tx::TxAction::Transfer { to: thief, amount: 40 * COIN, memo: Vec::new() },
    };
    let request = eonproof::offline::Request::new(status["genesis"].as_str().unwrap(), "ep", &body, &key, true);
    let text = serde_json::to_string(&request).unwrap();

    let seen = request_view_impl(&app, text.clone()).unwrap();
    assert_eq!((seen.kind, seen.from.as_str(), seen.from_name.as_deref(), seen.needed, seen.can_sign), ("payment", created.address.as_str(), None, 1, true));
    assert!(seen.own, "it spends from this wallet's own account");
    // One signature, this wallet's, and anyone holding the text can send it.
    let signed = request_sign_impl(&app, text, PASSWORD.into()).unwrap();
    assert!(signed.own && signed.complete);

    node.handle.stop();
}

/// What a node holds waiting, as (id, fee) by sender number.
fn pool_of(node: &NodeHandle) -> Vec<(String, u64)> {
    let waiting = node.client().waiting(100).unwrap();
    let mut all: Vec<_> = waiting.next_block.iter().chain(&waiting.later).map(|tx| (tx.body.nonce, tx.id().to_string(), tx.body.fee)).collect();
    all.sort();
    all.into_iter().map(|(_, id, fee)| (id, fee)).collect()
}

#[test]
fn a_waiting_payment_has_its_fee_raised_or_is_withdrawn() {
    use crate::dispatch::call;
    use serde_json::json;
    let app = temp_app("waiting");
    let me = create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let my_address = Address::parse(&me.address).unwrap();
    // A node that finds no blocks, so that what is sent stays waiting.
    let mut params = ChainParams::dev(unix_now() - 1_000_000);
    params.chain_id = 909_077;
    params.alloc = vec![(my_address, 100 * COIN)];
    let handle = node::start(NodeConfig::new(params)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (rpc, _) = rpc::serve("127.0.0.1:0".parse().unwrap(), handle.client(), stop).unwrap();
    set_settings_impl(&app, rpc.to_string(), String::new(), false, false).unwrap();
    let friend = Address([0x42; 32]).to_string();

    assert!(waiting_impl(&app).unwrap().is_empty());
    let first = send_payment_impl(&app, friend.clone(), "10".into(), quote_payment_impl(&app, friend.clone(), "10".into()).unwrap().fee).unwrap();
    let second = send_payment_impl(&app, friend.clone(), "5".into(), quote_payment_impl(&app, friend.clone(), "5".into()).unwrap().fee).unwrap();
    let listed = waiting_impl(&app).unwrap();
    assert_eq!(listed.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), vec![first.id.as_str(), second.id.as_str()]);
    assert_eq!((listed[0].to.as_str(), listed[0].amount.as_str(), listed[0].cancels), (friend.as_str(), "10", false));
    assert!(listed[0].blocks_left.is_some_and(|left| left > 0), "a payment sent now names its last block");
    let old_fee = parse_coins(&listed[0].fee).unwrap();

    // Raising the fee: the same payment, costing more. Quoting sends nothing.
    let quote = replace_quote_impl(&app, first.id.clone(), false, String::new()).unwrap();
    assert_eq!((quote.to.as_str(), quote.amount.as_str(), quote.old_fee.as_str()), (friend.as_str(), "10", listed[0].fee.as_str()));
    assert!(parse_coins(&quote.fee).unwrap() > old_fee);
    assert_eq!(quote.choices[0], quote.fee, "the first choice is the least that will do");
    assert!(quote.choices.len() == 3 && parse_coins(&quote.choices[2]).unwrap() >= 10 * old_fee);
    assert_eq!(pool_of(&handle)[0], (first.id.clone(), old_fee));

    // Less than the least is refused before anything is signed; so is sending without a reviewed fee.
    assert!(replace_quote_impl(&app, first.id.clone(), false, listed[0].fee.clone()).unwrap_err().contains("at least"));
    assert!(replace_send_impl(&app, first.id.clone(), false, String::new()).is_err());
    assert!(replace_quote_impl(&app, "00".repeat(32), false, String::new()).unwrap_err().contains("no longer waiting"));

    let raised = replace_send_impl(&app, first.id.clone(), false, quote.choices[1].clone()).unwrap();
    assert_eq!(raised.outcome, "sent");
    let pool = pool_of(&handle);
    assert_eq!(pool, vec![(raised.id.clone(), parse_coins(&quote.choices[1]).unwrap()), (second.id.clone(), parse_coins(&listed[1].fee).unwrap())], "the later payment stays");
    let listed = waiting_impl(&app).unwrap();
    assert_eq!(listed.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), vec![raised.id.as_str(), second.id.as_str()]);
    // The one replaced is gone and cannot be acted on.
    assert!(replace_quote_impl(&app, first.id.clone(), true, String::new()).unwrap_err().contains("no longer waiting"));

    // Withdrawing the second: almost nothing, to this account itself, in its place.
    let cancel = call(&app, "replace_quote", &json!({ "id": second.id, "cancel": true })).unwrap();
    assert_eq!((cancel["to"].as_str().unwrap(), cancel["amount"].as_str().unwrap(), cancel["cancel"].as_bool().unwrap()), (me.address.as_str(), "0.00000001", true));
    let withdrawn = call(&app, "replace_send", &json!({ "id": second.id, "cancel": true, "fee": cancel["fee"] })).unwrap();
    let pool = pool_of(&handle);
    assert_eq!(pool.len(), 2);
    assert_eq!(pool[1].0, withdrawn["id"].as_str().unwrap());
    let listed = call(&app, "waiting", &json!({})).unwrap();
    assert_eq!(listed[1]["cancels"], true);
    assert_eq!(listed[1]["to"], me.address);
    // Of the 15 that were on their way, 10 still are.
    let on_the_way: u64 = handle.client().waiting(100).unwrap().next_block.iter().filter_map(|tx| match &tx.body.action {
        eonproof_core::tx::TxAction::Transfer { to, amount, .. } if *to == Address([0x42; 32]) => Some(*amount),
        _ => None,
    }).sum();
    assert_eq!(on_the_way, 10 * COIN);

    // The notes are for an open wallet only.
    lock_wallet_impl(&app).unwrap();
    assert!(waiting_impl(&app).is_err());
    handle.stop();
}

#[cfg(feature = "mining")]
/// A pool that gives every asker the same easy work and takes whatever is
/// handed back. Returns its address (HOST:PORT).
fn pretend_pool() -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let header = eonproof_core::codec::to_hex(&eonproof_miner::sample_header(u64::MAX).encode());
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let text = String::from_utf8_lossy(&request[..read]);
            let reply = if text.starts_with("GET /status") {
                r#"{"pool":"Pretend","network":"test","fee_percent":1.5}"#.to_string()
            } else if text.starts_with("GET /work/") {
                format!(r#"{{"header":"{header}","share_difficulty":1024,"nonce_prefix":"0"}}"#)
            } else {
                r#"{"accepted":true,"block":null}"#.to_string()
            };
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}", reply.len());
        }
    });
    at
}

#[cfg(feature = "mining")]
#[test]
fn mining_for_a_pool_needs_no_node_and_counts_shares() {
    let app = temp_app("mining-pool");
    create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    for bad in ["pool.example.com", "http://pool.example.com:8650", "pool example:1"] {
        assert!(start_mining_impl(&app, true, false, 1, bad).unwrap_err().contains("name and a port"), "{bad}");
    }

    // No built-in node is running: for a pool, none is needed.
    let pool = pretend_pool();
    start_mining_impl(&app, true, false, 1, &format!("  {pool} ")).unwrap();
    let began = std::time::Instant::now();
    let view = loop {
        let view = mining_status_impl(&app).unwrap();
        if view.shares >= 3 {
            break view;
        }
        assert!(began.elapsed() < Duration::from_secs(60), "the pool was sent no shares");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!((view.node, view.mining, view.phase), ("off", true, "mining"));
    assert_eq!((view.pool.as_str(), view.pool_name.as_deref(), view.pool_fee_percent, view.pool_problem), (pool.as_str(), Some("Pretend"), Some(1.5), None));
    assert_eq!((view.pool_found, view.block_secs), (0, None));
    stop_mining_impl(&app).unwrap();
    // The pool is remembered for next time; mining alone forgets it.
    let view = mining_status_impl(&app).unwrap();
    assert_eq!((view.mining, view.pool.as_str(), view.shares), (false, pool.as_str(), 0));

    // A pool that is not there: mining waits, and says why.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    start_mining_impl(&app, true, false, 1, &gone).unwrap();
    let began = std::time::Instant::now();
    let problem = loop {
        if let Some(problem) = mining_status_impl(&app).unwrap().pool_problem {
            break problem;
        }
        assert!(began.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(problem.contains("is not answering"), "{problem}");
    assert_eq!(mining_status_impl(&app).unwrap().phase, "peers");
    stop_mining_impl(&app).unwrap();
}

#[test]
fn a_message_is_signed_by_one_wallet_and_checked_by_another() {
    let scheme = "hybrid-ed25519-ml-dsa-65";
    let (signer, checker) = (temp_app("message-signer"), temp_app("message-checker"));
    let mine = create_wallet_impl(&signer, "Main".into(), PASSWORD.into(), scheme.into()).unwrap().address;

    assert!(sign_message_impl(&signer, "I hold this address.".into(), "not the password".into()).unwrap_err().contains("Nothing was signed"));
    assert!(sign_message_impl(&signer, "".into(), PASSWORD.into()).is_err());
    let proof = sign_message_impl(&signer, "I hold this address.\n9 December 2026".into(), PASSWORD.into()).unwrap();

    // Another wallet, locked and with no node, can still check it.
    let check = verify_message_impl(&checker, proof.clone()).unwrap();
    assert!(check.good && !check.checked_chain);
    assert_eq!((check.address.as_str(), check.message.as_str()), (mine.as_str(), "I hold this address.\n9 December 2026"));

    // A changed message, and text that is no signed message at all.
    assert!(verify_message_impl(&checker, proof.replace("9 December", "8 December")).unwrap_err().contains("does not match"));
    assert!(verify_message_impl(&checker, "hello".into()).unwrap_err().contains("not a signed message"));

    // Somebody else's address under this wallet's signature shows nothing.
    create_wallet_impl(&checker, "Main".into(), PASSWORD.into(), scheme.into()).unwrap();
    let theirs = sign_message_impl(&checker, "x".into(), PASSWORD.into()).unwrap();
    let their_address = serde_json::from_str::<serde_json::Value>(&theirs).unwrap()["address"].as_str().unwrap().to_string();
    assert!(verify_message_impl(&checker, proof.replace(&mine, &their_address)).is_err());
}

#[test]
fn a_name_is_registered_paid_to_renewed_and_handed_on() {
    let scheme = "hybrid-ed25519-ml-dsa-65";
    let (owner, payer) = (temp_app("name-owner"), temp_app("name-payer"));
    let mine = create_wallet_impl(&owner, "Main".into(), PASSWORD.into(), scheme.into()).unwrap().address;
    let theirs = create_wallet_impl(&payer, "Main".into(), PASSWORD.into(), scheme.into()).unwrap().address;
    let node = start_node(909_077, vec![(Address::parse(&mine).unwrap(), 100 * COIN), (Address::parse(&theirs).unwrap(), 100 * COIN)]);
    for app in [&owner, &payer] {
        set_settings_impl(app, node.rpc.to_string(), node.explorer.to_string(), false, false).unwrap();
    }

    // Free, priced, and not yet a way to pay anyone.
    let before = names_impl(&owner).unwrap();
    assert!(before.open && before.names.is_empty() && before.registering.is_empty());
    let free = lookup_name_impl(&owner, " Glibx ".into()).unwrap();
    assert_eq!((free.name.as_str(), free.state.as_str(), free.mine, free.price.as_str()), ("glibx", "free", false, "5"));
    assert!(lookup_name_impl(&owner, "a_b".into()).unwrap_err().contains("3 to 32"));
    assert!(resolve_recipient_impl(&payer, "glibx".into()).unwrap_err().contains("Nobody holds"));
    assert!(resolve_recipient_impl(&payer, "not a name!".into()).unwrap_err().contains("not a valid address"));
    assert_eq!(resolve_recipient_impl(&payer, mine.clone()).unwrap().name, None);

    // A price other than the one shown starts nothing. The right one reserves the name.
    assert!(register_name_impl(&owner, "glibx".into(), "4".into()).unwrap_err().contains("price changed"));
    let started = register_name_impl(&owner, "glibx".into(), "5".into()).unwrap();
    assert_eq!(started.registering.iter().map(|r| (r.name.as_str(), r.step.as_str())).collect::<Vec<_>>(), [("glibx", "reserved")]);
    // A second name can be started while the first is under way, but not the same one twice.
    assert!(register_name_impl(&owner, "glibx".into(), "5".into()).unwrap_err().contains("already being registered"));
    let both = register_name_impl(&owner, "second-name".into(), "5".into()).unwrap();
    assert_eq!(both.registering.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["glibx", "second-name"]);
    // The other wallet sees nothing of it, and has no registration of its own.
    assert!(names_impl(&payer).unwrap().registering.is_empty());

    // Looking again moves them on, as the open page does, until both names are the account's.
    wait_for("the names to be registered", || names_impl(&owner).is_ok_and(|n| n.registering.is_empty() && n.names.len() == 2));
    let held = names_impl(&owner).unwrap();
    assert!(held.note.is_none() && held.names.iter().all(|n| n.state == "held" && n.mine));
    let glibx = held.names.iter().find(|n| n.name == "glibx").expect("glibx is held").clone();
    assert!(!owner.dir.join("name-registration.json").exists());
    // They cost two prices and four small fees.
    let balance = |app: &App| parse_coins(&overview_impl(app).unwrap().balance).unwrap();
    assert!(balance(&owner) < 90 * COIN && balance(&owner) > 90 * COIN - COIN / 100);
    assert!(register_name_impl(&payer, "glibx".into(), "5".into()).unwrap_err().contains("taken"));

    // The other wallet pays to the name: it is shown the address, and the address is what is paid.
    let to = resolve_recipient_impl(&payer, "GLIBX".into()).unwrap();
    assert_eq!((to.address.as_str(), to.name.as_deref()), (mine.as_str(), Some("glibx")));
    let quote = quote_payment_impl(&payer, to.address.clone(), "2".into()).unwrap();
    send_payment_impl(&payer, to.address, "2".into(), quote.fee).unwrap();
    wait_for("the payment to the name to arrive", || balance(&owner) > 91 * COIN);

    // Anyone may renew it; the owner stays. Only the owner hands it on, with the password.
    assert!(renew_name_impl(&payer, "glibx".into(), "1".into()).unwrap_err().contains("price changed"));
    renew_name_impl(&payer, "glibx".into(), "5".into()).unwrap();
    let first_end = glibx.expires_height.unwrap();
    wait_for("the renewal", || lookup_name_impl(&owner, "glibx".into()).is_ok_and(|n| n.expires_height.unwrap() > first_end));
    assert!(lookup_name_impl(&payer, "glibx".into()).is_ok_and(|n| !n.mine && n.owner.as_deref() == Some(mine.as_str())));
    assert!(give_name_impl(&payer, "glibx".into(), Address([0x42; 32]).to_string(), PASSWORD.into()).unwrap_err().contains("does not hold"));
    assert!(give_name_impl(&owner, "glibx".into(), theirs.clone(), "wrong".into()).unwrap_err().contains("Nothing was sent"));
    assert!(give_name_impl(&owner, "glibx".into(), mine.clone(), PASSWORD.into()).unwrap_err().contains("already holds"));
    give_name_impl(&owner, "glibx".into(), theirs.clone(), PASSWORD.into()).unwrap();
    wait_for("the name to change hands", || names_impl(&payer).is_ok_and(|n| n.names.len() == 1 && n.names[0].mine));
    assert_eq!(names_impl(&owner).unwrap().names.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["second-name"]);
    assert_eq!(resolve_recipient_impl(&owner, "glibx".into()).unwrap().address, theirs);

    // By command name, as a phone shell calls it.
    let by_name = dispatch::call(&owner, "lookup_name", &serde_json::json!({ "name": "glibx" })).unwrap();
    assert_eq!((by_name["state"].as_str(), by_name["owner"].as_str()), (Some("held"), Some(theirs.as_str())));
    assert_eq!(dispatch::call(&owner, "resolve_recipient", &serde_json::json!({ "text": "glibx" })).unwrap()["address"], theirs.as_str());
    node.handle.stop();
}

/// What the Stamp a file screen sends: the smallest payment from the address
/// to itself, with the memo that stamps a fingerprint. The explorer must then
/// report the file as stamped by this address.
#[test]
fn a_file_is_stamped_by_paying_yourself_its_fingerprint() {
    let app = temp_app("stamp");
    let created = create_wallet_impl(&app, "main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let me = Address::parse(&created.address).unwrap();
    let node = start_node(909_031, vec![(me, 100 * COIN)]);
    app.lock().unwrap().settings.node = node.rpc.to_string();
    let fingerprint = "ab".repeat(32);
    let memo = format!("stamp:{fingerprint}");

    let quote = quote_payment_with(&app, &created.address, "0.00000001", &memo).unwrap();
    assert_eq!((quote.to.as_str(), quote.memo.as_str()), (created.address.as_str(), memo.as_str()));
    let sent = send_payment_with(&app, &quote.to, &quote.amount, &quote.memo, &quote.fee).unwrap();
    assert_eq!(sent.outcome, "sent");

    let path = format!("/api/stamp/{fingerprint}");
    wait_for("the stamp to be mined", || client::call(node.explorer, "GET", &path, "").is_ok());
    let stamps = client::call(node.explorer, "GET", &path, "").unwrap();
    assert_eq!((stamps["stamps"][0]["id"].as_str(), stamps["stamps"][0]["by"].as_str()), (Some(sent.id.as_str()), Some(created.address.as_str())));
    // Only the fee was spent.
    let fee = eonproof::rpc::parse_coins(&quote.fee).unwrap();
    assert_eq!(node.handle.account(me).unwrap().balance, 100 * COIN - fee);
    node.handle.stop();
}

/// A shared account's payment to an address that has never held coins needs the charge for opening it too. That is
/// counted when the payment is prepared, not left for the node to refuse after every holder has signed.
#[test]
fn a_shared_payment_that_opens_an_account_counts_what_that_costs() {
    let scheme = "hybrid-ed25519-ml-dsa-65";
    let (a, b) = (temp_app("shared-opening-a"), temp_app("shared-opening-b"));
    for app in [&a, &b] {
        create_wallet_impl(app, "Main".into(), PASSWORD.into(), scheme.into()).unwrap();
    }
    let keys = vec![my_public_key_impl(&a).unwrap(), my_public_key_impl(&b).unwrap()];
    let shared = Address::parse(&shared_add_impl(&a, "Treasury".into(), 2, keys.clone()).unwrap().address).unwrap();
    shared_add_impl(&b, "Treasury".into(), 2, keys).unwrap();
    let node = start_node_with(909_043, vec![(shared, 10 * COIN)], |params| {
        params.account_charge = Some(eonproof_core::params::AccountCharge { height: 0, amount: COIN });
    });
    for app in [&a, &b] {
        set_settings_impl(app, node.rpc.to_string(), String::new(), false, false).unwrap();
    }
    let friend = Address([0x47; 32]);

    // 9.5 and its fee are within the 10 the account holds; with 1 more to open the recipient's account they are not.
    let refused = shared_prepare_impl(&a, "Treasury".into(), friend.to_string(), "9.5".into(), String::new()).unwrap_err();
    assert!(refused.contains("open the recipient's account"), "{refused}");
    // The shared account paying itself opens nothing.
    shared_prepare_impl(&a, "Treasury".into(), shared.to_string(), "9.5".into(), String::new()).unwrap();

    // What does fit is signed, sent and taken by the chain, charge and all.
    let prepared = shared_prepare_impl(&a, "Treasury".into(), friend.to_string(), "8".into(), String::new()).unwrap();
    // Every holder is shown the charge: the one who prepares, one who reads the text passed on, and each who signs.
    assert_eq!(prepared.opens_account.as_deref(), Some("1"));
    overview_impl(&b).unwrap();
    assert_eq!(request_view_impl(&b, prepared.text.clone()).unwrap().opens_account.as_deref(), Some("1"));
    let once = request_sign_impl(&a, prepared.text, PASSWORD.into()).unwrap();
    assert_eq!(once.opens_account.as_deref(), Some("1"));
    let twice = request_sign_impl(&b, once.text, PASSWORD.into()).unwrap();
    assert!(twice.complete);
    assert_eq!(twice.opens_account.as_deref(), Some("1"));
    // A payment that opens nothing shows none.
    let to_itself = shared_prepare_impl(&a, "Treasury".into(), shared.to_string(), "1".into(), String::new()).unwrap();
    assert!(to_itself.opens_account.is_none());
    request_send_impl(&b, twice.text.clone()).unwrap();
    wait_for("the payment to be mined", || node.handle.account(friend).unwrap().balance == 8 * COIN);
    assert!(node.handle.account(shared).unwrap().balance < COIN, "the charge was taken as well as the payment and its fee");
    // Once the recipient has an account, the same text read again shows no charge: it is the node's answer, not the text's.
    assert!(request_view_impl(&b, twice.text.clone()).unwrap().opens_account.is_none());
    // A holder with no node to ask can still read the text; the charge is then not shown.
    node.handle.stop();
    wait_for("the node to stop answering", || client::call(node.rpc, "GET", "/status", "").is_err());
    assert!(request_view_impl(&b, twice.text).unwrap().opens_account.is_none());
}

/// Paying an address that has never held coins costs extra, once: the quote
/// says so and counts it, and the chain takes exactly that.
#[test]
fn a_payment_that_opens_an_account_says_what_that_costs() {
    let app = temp_app("opening");
    let created = create_wallet_impl(&app, "main".into(), PASSWORD.into(), "ml-dsa-65".into()).unwrap();
    let me = Address::parse(&created.address).unwrap();
    let node = start_node_with(909_041, vec![(me, 100 * COIN)], |params| {
        params.account_charge = Some(eonproof_core::params::AccountCharge { height: 0, amount: COIN / 100 });
    });
    app.lock().unwrap().settings.node = node.rpc.to_string();
    let friend = Address([0x46; 32]);

    let quote = quote_payment_with(&app, &friend.to_string(), "2", "").unwrap();
    assert_eq!(quote.opens_account.as_deref(), Some("0.01"));
    let fee = eonproof::rpc::parse_coins(&quote.fee).unwrap();
    assert_eq!(quote.total, eonproof::rpc::format_coins(2 * COIN + fee + COIN / 100));
    // Everything but the fee does not leave room for the charge.
    let too_much = eonproof::rpc::format_coins(100 * COIN - fee);
    assert!(quote_payment_with(&app, &friend.to_string(), &too_much, "").unwrap_err().contains("open the recipient's account"));
    // Paying yourself opens nothing.
    assert!(quote_payment_with(&app, &created.address, "1", "").unwrap().opens_account.is_none());

    send_payment_with(&app, &friend.to_string(), "2", "", &quote.fee).unwrap();
    wait_for("the payment to be mined", || node.handle.account(friend).unwrap().balance == 2 * COIN);
    assert_eq!(node.handle.account(me).unwrap().balance, 98 * COIN - fee - COIN / 100);
    // The second payment to the same address pays only its fee.
    wait_for("the wallet to see it", || quote_payment_with(&app, &friend.to_string(), "2", "").is_ok_and(|q| q.opens_account.is_none()));
    node.handle.stop();
}

/// A node's figures are used in sums: the next block's height, the time by which
/// its newest block is old. The node may be anyone's, and this build stops on an
/// overflow, so the largest numbers a node can send must come through as answers.
#[test]
fn the_largest_numbers_a_node_can_send_are_answered_not_overflowed() {
    use serde_json::json;
    let now = 1_800_000_000;
    assert!(crate::tip_is_old(&json!({ "tip_time": now - 3601, "block_time_secs": 120 }), now));
    assert!(!crate::tip_is_old(&json!({ "tip_time": now - 3599, "block_time_secs": 120 }), now));
    assert!(crate::tip_is_old(&json!({ "tip_time": now - 1801, "block_time_secs": 1 }), now), "never less than half an hour");
    assert!(!crate::tip_is_old(&json!({ "block_time_secs": 120 }), now), "a node that gives no time is not called behind");
    for status in [
        json!({ "tip_time": u64::MAX, "block_time_secs": 120 }),
        json!({ "tip_time": now, "block_time_secs": u64::MAX }),
        json!({ "tip_time": u64::MAX, "block_time_secs": u64::MAX }),
    ] {
        assert!(!crate::tip_is_old(&status, now), "{status}");
    }
    // The last block a payment may be in, worked out from a height that cannot be added to.
    let status = json!({ "height": u64::MAX, "expiry_height": 5, "block_time_secs": 120 });
    let _ = eonproof::client::valid_until_after(&status, 3600);
}

/// A wallet that chose a network before it started waits for the text of its first block, takes it
/// only from the network's signer, keeps it, and stops waiting the moment the wait is called off.
#[test]
fn the_wallet_waits_for_a_networks_first_text_and_takes_only_the_signers() {
    use eonproof::message::SignedMessage;
    use eonproof::spec::ChainSpec;
    use eonproof_core::params::ChainParams;
    use eonproof_core::sig::SecretKey;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let key = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let address = key.public_key().unwrap().address();
    let other = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let forged = SignedMessage::sign(&other, other.public_key().unwrap().address(), "ep", "somebody's own").unwrap();
    let good = SignedMessage::sign(&key, address, "ep", "the first text").unwrap();
    // A start long past, so that the wait asks again every few seconds and not every few minutes.
    let mut spec = ChainSpec::from_params("waiting", &ChainParams::dev(1_700_000_000));
    spec.start = Some(eonproof::start::Start { signer: address.stored(), urls: vec!["http://127.0.0.1:1/start.json".into()] });
    let folder = |name: &str| {
        let dir = std::env::temp_dir().join(format!("eonproof-wallet-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    };
    let step = Duration::from_millis(5);

    // Called off: nothing is fetched and nothing learned.
    let known = networks::Known::for_test("wait-a", "Waiting", &spec);
    let dir = folder("await-a");
    assert!(!await_start(&known, &dir, &|| false, &|_| panic!("asked after the wait was called off"), step));
    assert!(known.awaits_start());

    // Somebody's own text is offered, time after time, and never taken; then the wait is called off.
    let asked = AtomicUsize::new(0);
    let began = Instant::now();
    let wanted = || asked.load(Ordering::SeqCst) < 1;
    let fetch = |_: &eonproof::start::Start| {
        asked.fetch_add(1, Ordering::SeqCst);
        Some(forged.clone())
    };
    assert!(!await_start(&known, &dir, &wanted, &fetch, step));
    assert!(known.awaits_start() && eonproof::start::saved(&dir).is_none());
    assert!(began.elapsed() < Duration::from_secs(4), "the wait is left as soon as it is called off, not at the next asking");

    // The signer's text is taken, kept, and gives the network its identity.
    assert!(await_start(&known, &dir, &|| true, &|rules| {
        assert_eq!(rules.urls.len(), 1);
        Some(good.clone())
    }, step));
    assert!(!known.awaits_start());
    assert_eq!(eonproof::start::saved(&dir).unwrap().message, "the first text");
    let identity = identity_of(&known).unwrap();
    assert_eq!(Some(identity.genesis), known.genesis());
    // Asked again, there is nothing to wait for.
    assert!(await_start(&known, &dir, &|| true, &|_| panic!("asked for a text already held"), step));

    // Another run of the wallet finds the text on disk and asks nobody.
    let again = networks::Known::for_test("wait-b", "Waiting", &spec);
    assert!(again.awaits_start());
    assert!(await_start(&again, &dir, &|| true, &|_| panic!("asked though the text was kept"), step));
    assert_eq!(again.genesis(), known.genesis());
    // A kept file that is not the signer's text counts for nothing.
    let third = networks::Known::for_test("wait-c", "Waiting", &spec);
    let dir = folder("await-c");
    eonproof::start::save(&dir, &forged).unwrap();
    assert!(!await_start(&third, &dir, &|| false, &|_| None, step));
    assert!(third.awaits_start());
}

/// Mainnet before its start: a wallet with its own node cannot be put there; one with the built-in
/// node is put down as waiting, says so, and can be moved back.
#[test]
fn a_wallet_put_on_a_network_that_has_not_started_says_it_is_waiting() {
    let app = temp_app("awaiting");
    let mainnet = networks::by_name("mainnet").unwrap();
    assert!(mainnet.awaits_start(), "this test is for a build that does not carry mainnet's first text");
    assert!(switch_network_impl(&app, "mainnet").unwrap_err().contains("turn the built-in node on"));

    // Put down as waiting, as the switch does, without starting a node that would go and ask the network.
    {
        let mut inner = app.lock().unwrap();
        inner.settings = Settings { builtin_node: true, awaiting: Some("mainnet".into()), network: None, ..inner.settings.clone() };
        assert_eq!(inner.awaited().map(|known| known.name), Some("mainnet"));
        assert!(inner.node().unwrap_err().contains("Eonproof"));
    }
    let choices = networks_impl(&app).unwrap();
    let current: Vec<_> = choices.iter().filter(|c| c.current).map(|c| c.name).collect();
    assert_eq!(current, ["mainnet"]);
    assert_eq!(choices.iter().find(|c| c.name == "mainnet").unwrap().starts, Some(mainnet.start_time()));
    assert_eq!(choices.iter().find(|c| c.name == "testnet").unwrap().starts, None);
    // Written down, it is read back; a settings file from before this existed reads as not waiting.
    let text = serde_json::to_string(&app.lock().unwrap().settings).unwrap();
    assert_eq!(serde_json::from_str::<Settings>(&text).unwrap().awaiting.as_deref(), Some("mainnet"));
    assert!(serde_json::from_str::<Settings>(r#"{"node":"127.0.0.1:8645"}"#).unwrap().awaiting.is_none());
    assert!(!serde_json::to_string(&Settings::default()).unwrap().contains("awaiting"));
}

/// Turning the built-in node off ends a wait for a network to start. Left standing, the wait would
/// later move the wallet off the network its owner's own node had put it on.
#[test]
fn turning_the_built_in_node_off_ends_the_wait_for_a_network() {
    let app = temp_app("wait-ends");
    {
        let mut inner = app.lock().unwrap();
        inner.settings = Settings { builtin_node: true, awaiting: Some("mainnet".into()), network: None, ..inner.settings.clone() };
    }
    let settings = set_settings_impl(&app, "127.0.0.1:1".into(), String::new(), false, false).unwrap();
    assert!(settings.awaiting.is_none() && !settings.builtin_node);
    assert!(app.lock().unwrap().settings.awaiting.is_none());
    let saved: Settings = serde_json::from_str(&std::fs::read_to_string(app.dir.join("settings.json")).unwrap()).unwrap();
    assert!(saved.awaiting.is_none());
    // The owner's node then puts the wallet on its network, and nothing is left to move it off again.
    check_network(&app, &mut app.lock().unwrap(), &"11".repeat(32), 77).unwrap();
    let pinned = app.lock().unwrap().settings.network.clone();
    assert_eq!(pinned, Some(Network { genesis: "11".repeat(32), chain_id: 77 }));
    assert!(app.lock().unwrap().awaited().is_none());
}

/// While its node is off or starting, a wallet waiting for a network says which and when. Once the
/// node has failed it says the fault instead: nothing starts the node again, so that is not a wait.
#[test]
fn a_node_that_failed_during_the_wait_is_a_fault_and_not_a_wait() {
    let app = temp_app("wait-failed");
    create_wallet_impl(&app, "Main".into(), PASSWORD.into(), "hybrid-ed25519-ml-dsa-65".into()).unwrap();
    {
        let mut inner = app.lock().unwrap();
        inner.settings = Settings { builtin_node: true, awaiting: Some("mainnet".into()), network: None, ..inner.settings.clone() };
        inner.builtin = BuiltIn::Starting;
    }
    // Whatever the error's words, a failed node is not one that is starting; and one that is, is.
    {
        let mut inner = app.lock().unwrap();
        inner.settings = Settings { awaiting: None, ..inner.settings.clone() };
    }
    let starting = overview_impl(&app).unwrap();
    assert!(starting.starting && starting.problem.as_deref() == Some(NODE_STARTING));
    app.lock().unwrap().builtin = BuiltIn::Failed("The built-in node could not start: error starting the listener".into());
    assert!(!overview_impl(&app).unwrap().starting);
    {
        let mut inner = app.lock().unwrap();
        inner.settings = Settings { awaiting: Some("mainnet".into()), ..inner.settings.clone() };
        inner.builtin = BuiltIn::Starting;
    }
    // The rest is about a network that has not started; after mainnet's start it has nothing to say.
    if app.lock().unwrap().awaited().is_none() {
        return;
    }
    let waiting = overview_impl(&app).unwrap();
    assert!(!waiting.connected && waiting.awaiting.is_some() && waiting.starting);
    app.lock().unwrap().builtin = BuiltIn::Failed("The built-in node could not start.".into());
    let failed = overview_impl(&app).unwrap();
    assert!(!failed.connected && failed.awaiting.is_none() && !failed.starting);
    assert_eq!(failed.problem.as_deref(), Some("The built-in node could not start."));
}

/// A wallet with its own node learns a network's first text from that node's status, if it is signed
/// as the network requires, and keeps it; a node's word alone teaches it nothing.
#[test]
fn the_text_is_learned_from_the_owners_node_only_if_the_networks_signer_signed_it() {
    use eonproof::message::SignedMessage;
    use eonproof::spec::ChainSpec;
    use eonproof_core::params::ChainParams;
    use eonproof_core::sig::SecretKey;
    let key = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let address = key.public_key().unwrap().address();
    let other = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let mut spec = ChainSpec::from_params("waiting", &ChainParams::dev(1_700_000_000));
    spec.start = Some(eonproof::start::Start { signer: address.stored(), urls: Vec::new() });
    let known = networks::Known::for_test("learn-a", "Waiting", &spec);
    let dir = std::env::temp_dir().join(format!("eonproof-wallet-test-{}-learn-from", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let folder = dir.join("node").join("learn-a");
    let status = |signed: &SignedMessage| serde_json::json!({ "chain_id": spec.chain_id, "start": signed });

    // No text, a text for another chain id, somebody's own text: nothing is learned or kept.
    learn_from_among([&known].into_iter(), &dir, &serde_json::json!({ "chain_id": spec.chain_id, "start": null }), spec.chain_id);
    let forged = SignedMessage::sign(&other, other.public_key().unwrap().address(), "ep", "somebody's own").unwrap();
    learn_from_among([&known].into_iter(), &dir, &status(&forged), spec.chain_id);
    let good = SignedMessage::sign(&key, address, "ep", "the first text").unwrap();
    learn_from_among([&known].into_iter(), &dir, &status(&good), spec.chain_id + 1);
    assert!(known.awaits_start() && eonproof::start::saved(&folder).is_none());

    learn_from_among([&known].into_iter(), &dir, &status(&good), spec.chain_id);
    assert!(!known.awaits_start());
    assert_eq!(eonproof::start::saved(&folder).unwrap().message, "the first text");
}
