//! The Eonproof desktop wallet's trusted side.
//!
//! Everything that touches a secret key happens here, in the application's
//! own process. The interface (a web view) can only call the commands at the
//! bottom of this file: it never receives a key, cannot read files, and
//! cannot reach the network. It does see the password while the user types
//! it, and hands it over once per unlock.
//!
//! Wallet files are the same password-encrypted format the command-line tool
//! uses, so a file made by either opens in the other.

mod light;
mod mining;

use eonproof::client::{self, CallError};
use eonproof::networks;
use eonproof::rpc::{format_coins, parse_coins};
use eonproof::seed::{self, Entropy};
use eonproof::wallet::{DEFAULT_KDF_ITERATIONS, Wallet};
use eonproof_core::params::COIN;
use eonproof_core::sig::{ADDRESS_PREFIX, Address, Scheme, set_address_prefix, valid_address_prefix};
use eonproof_core::tx::{MAX_MEMO_BYTES, Tx, memo_text};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use zeroize::Zeroizing;

/// The wallet locks itself after this long without the user doing anything.
const AUTO_LOCK: Duration = Duration::from_secs(10 * 60);
/// How many key numbers a wallet restored from its phrase tries when looking
/// for the key an account answers to. Each change of key uses one number.
const KEY_SEARCH: u32 = 32;
/// Shortest password accepted for a new wallet.
const MIN_PASSWORD_CHARS: usize = 10;
/// The most this wallet will ever sign away as a fee, whatever a node claims
/// the minimum is.
const FEE_CEILING: u64 = COIN;
const DEFAULT_NODE: &str = "127.0.0.1:8645";

/// The network this wallet has decided to use: remembered from the first
/// node it talked to, and checked against every node afterwards. A
/// transaction is only valid on the network whose id it carries, so a node on
/// some other network must never be allowed to choose that id.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Network {
    genesis: String,
    chain_id: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Settings {
    /// Address of the node's wallet interface (`eonproof node --rpc`).
    node: String,
    /// Address of a node's explorer API, used only to list past
    /// transactions. Empty means no history.
    #[serde(default)]
    explorer: String,
    #[serde(default)]
    network: Option<Network>,
    /// Run a node inside the wallet instead of using the one at `node`.
    #[serde(default = "yes")]
    builtin_node: bool,
    /// Keep only block headers and ask a public server for proofs, instead of
    /// keeping the chain. Applies when `builtin_node` is on.
    #[serde(default)]
    light: bool,
    /// What the Mine screen last used: the processor, and how many of its
    /// threads (0 means half of them); the graphics card.
    #[serde(default = "yes")]
    mine_cpu: bool,
    #[serde(default)]
    mine_threads: usize,
    #[serde(default)]
    mine_gpu: bool,
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings { node: DEFAULT_NODE.into(), explorer: String::new(), network: None, builtin_node: true, light: false, mine_cpu: true, mine_threads: 0, mine_gpu: false }
    }
}

/// The node inside the wallet.
enum BuiltIn {
    Off,
    Starting,
    Running(mining::Embedded),
    /// Light mode: headers only (see `light.rs`).
    Light(eonproof::lightnode::LightHandle),
    Failed(String),
}

const NODE_STARTING: &str = "The built-in node is starting.";

struct Unlocked {
    name: String,
    address: Address,
    /// Every key this wallet holds for the account, oldest first. Changing
    /// the signature scheme adds a key; the address stays the same. Old keys
    /// are kept: until a change is confirmed the old key is the one that works.
    keys: Vec<Wallet>,
    /// Each key's number: 0 for the key the address was made from, counting
    /// up with every change. For a wallet with a recovery phrase this is the
    /// number the key is derived with.
    numbers: Vec<u32>,
    /// `PublicKey::digest` of each key, as the node reports the registered one.
    digests: Vec<String>,
    /// The key the account answered to when last checked.
    active: usize,
    /// The master secret behind the recovery phrase, if the wallet has one.
    seed: Option<Entropy>,
    /// A registered key already searched for in vain, so the search is not repeated on every refresh.
    searched: Option<String>,
    last_activity: Instant,
}

impl Unlocked {
    fn open(name: String, keys: Vec<(u32, Wallet)>, seed: Option<Entropy>) -> Reply<Unlocked> {
        let (numbers, keys): (Vec<u32>, Vec<Wallet>) = keys.into_iter().unzip();
        let digests = keys.iter().map(digest_of).collect::<Reply<Vec<_>>>()?;
        let address = keys.first().ok_or("internal error: wallet without a key")?.address;
        // Offline, assume the newest key: after a completed change it is the right one.
        Ok(Unlocked { name, address, active: keys.len() - 1, keys, numbers, digests, seed, searched: None, last_activity: Instant::now() })
    }

    /// Which key the account answers to, given what the node reports about
    /// the registered key (nothing before the account's first transaction,
    /// when only the key the address was made from can sign).
    ///
    /// A wallet with a recovery phrase can rebuild a key it has no file for,
    /// such as one made on another computer, because every key comes from the
    /// phrase; it tries the next key numbers of the registered scheme.
    fn select(&mut self, account: &Value) -> Reply<usize> {
        let Some(digest) = account["key_digest"].as_str() else {
            self.active = 0;
            return Ok(0);
        };
        if let Some(found) = self.digests.iter().position(|d| d == digest) {
            self.active = found;
            return Ok(found);
        }
        let scheme = account["key_scheme"].as_str().and_then(Scheme::from_name);
        if let (Some(seed), Some(scheme), true) = (&self.seed, scheme, self.searched.as_deref() != Some(digest)) {
            for number in 1..=KEY_SEARCH {
                if self.numbers.contains(&number) {
                    continue;
                }
                let key = seed::derive_key(seed, scheme, number)?;
                if key.public_key().map_err(|e| e.to_string())?.digest().to_string() == digest {
                    self.keys.push(Wallet { address: self.address, key });
                    self.numbers.push(number);
                    self.digests.push(digest.to_string());
                    self.active = self.keys.len() - 1;
                    return Ok(self.active);
                }
            }
            self.searched = Some(digest.to_string());
        }
        Err(KEY_MISSING.into())
    }

    /// True when a key newer than the active one exists: a change of key was
    /// started and is not (yet) confirmed.
    fn change_open(&self) -> bool {
        self.numbers.iter().any(|n| *n > self.numbers[self.active])
    }

    /// Position of the newest key.
    fn newest(&self) -> usize {
        (0..self.keys.len()).max_by_key(|i| self.numbers[*i]).unwrap_or(0)
    }
}

const KEY_MISSING: &str = "This account now signs with a key that is not in this wallet. Its key was changed somewhere else; \
                           open the wallet that made the change.";

fn digest_of(wallet: &Wallet) -> Reply<String> {
    Ok(wallet.key.public_key().map_err(|e| e.to_string())?.digest().to_string())
}

struct Inner {
    settings: Settings,
    unlocked: Option<Unlocked>,
    builtin: BuiltIn,
    /// Set while mining. Mining goes on when the wallet locks: it needs the address, not the key.
    mining: Option<mining::Mining>,
}

impl Inner {
    fn new(settings: Settings) -> Inner {
        Inner { settings, unlocked: None, builtin: BuiltIn::Off, mining: None }
    }
}

struct App {
    dir: PathBuf,
    inner: Arc<Mutex<Inner>>,
}

type Reply<T> = Result<T, String>;

impl App {
    fn lock(&self) -> Reply<std::sync::MutexGuard<'_, Inner>> {
        self.inner.lock().map_err(|_| "internal error: wallet state is unavailable".to_string())
    }

    fn wallets_dir(&self) -> PathBuf {
        self.dir.join("wallets")
    }

    /// The file for a wallet name. Names are restricted to characters that
    /// cannot form a path, so a name can never point outside the wallet folder.
    fn wallet_path(&self, name: &str) -> Reply<PathBuf> {
        let ok = !name.is_empty()
            && name.len() <= 32
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ' ')
            && name.trim() == name;
        if !ok {
            return Err("Use 1 to 32 letters, digits, spaces, hyphens or underscores for the wallet name.".into());
        }
        Ok(self.wallets_dir().join(format!("{name}.wallet.json")))
    }

    /// Files holding later keys of wallet `name`, as (number, path), oldest
    /// first. The first changed key is number 2. A wallet name cannot contain
    /// a dot, so these never collide with another wallet's file.
    fn later_key_files(&self, name: &str) -> Vec<(u32, PathBuf)> {
        let prefix = format!("{name}.key");
        let mut found = Vec::new();
        if let Ok(entries) = std::fs::read_dir(self.wallets_dir()) {
            for entry in entries.flatten() {
                let file = entry.file_name().to_string_lossy().into_owned();
                let number = file.strip_prefix(&prefix).and_then(|rest| rest.strip_suffix(".wallet.json")).and_then(|n| n.parse::<u32>().ok());
                if let Some(number) = number.filter(|n| *n >= 2) {
                    found.push((number, entry.path()));
                }
            }
        }
        found.sort();
        found
    }

    fn seed_path(&self, name: &str) -> Reply<PathBuf> {
        Ok(self.wallet_path(name)?.with_file_name(format!("{name}.seed.json")))
    }

    /// Opens every key of wallet `name`, with its number. All use the same password.
    fn open_keys(&self, name: &str, password: &str) -> Reply<Vec<(u32, Wallet)>> {
        let first = Wallet::load(&self.wallet_path(name)?, password).map_err(|e| {
            if e.contains("wrong password") { "That password does not open this wallet.".to_string() } else { e }
        })?;
        let mut keys = vec![(0, first)];
        for (number, path) in self.later_key_files(name) {
            // A later key may be the only one the account still answers to, so one that cannot be read is an error, never skipped.
            let key = Wallet::load(&path, password).map_err(|e| format!("Key file {number} of this wallet could not be opened ({}): {e}", path.display()))?;
            if key.address != keys[0].1.address {
                return Err(format!("Key file {number} of this wallet belongs to a different account ({}).", path.display()));
            }
            keys.push((number - 1, key));
        }
        Ok(keys)
    }

    fn save_settings(&self, settings: &Settings) -> Reply<()> {
        let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
        let path = self.dir.join("settings.json");
        let tmp = self.dir.join("settings.json.tmp");
        std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &path)).map_err(|e| format!("cannot save settings: {e}"))
    }
}

impl Inner {
    /// Locks the wallet if it has been idle too long. Dropping the wallet
    /// wipes the key from memory.
    fn expire(&mut self) {
        if self.unlocked.as_ref().is_some_and(|u| u.last_activity.elapsed() >= AUTO_LOCK) {
            self.unlocked = None;
        }
    }

    fn unlocked(&mut self) -> Reply<&mut Unlocked> {
        self.expire();
        self.unlocked.as_mut().ok_or_else(|| "The wallet is locked.".to_string())
    }

    /// The wallet interface of the node in use.
    fn node(&self) -> Reply<SocketAddr> {
        if !self.settings.builtin_node {
            return parse_socket(&self.settings.node, "node");
        }
        match &self.builtin {
            BuiltIn::Running(node) => Ok(node.rpc),
            BuiltIn::Light(light) => Ok(light.local),
            BuiltIn::Failed(problem) => Err(problem.clone()),
            BuiltIn::Off | BuiltIn::Starting => Err(NODE_STARTING.into()),
        }
    }

    /// The explorer interface used to list past payments; empty for none.
    fn explorer(&self) -> String {
        match &self.builtin {
            BuiltIn::Running(node) if self.settings.builtin_node => node.explorer.to_string(),
            BuiltIn::Light(light) if self.settings.builtin_node => light.local.to_string(),
            _ if self.settings.builtin_node => String::new(),
            _ => self.settings.explorer.clone(),
        }
    }
}

fn parse_socket(text: &str, what: &str) -> Reply<SocketAddr> {
    text.trim().parse().map_err(|_| format!("The {what} address must look like 127.0.0.1:8645 (an IP address and a port)."))
}

fn scheme_note(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::HybridEd25519MlDsa65 => "Recommended. Two signatures on every payment; safe unless both kinds of mathematics are broken.",
        Scheme::MlDsa65 => "Lattice-based, NIST security category 3.",
        Scheme::MlDsa87 => "Lattice-based, NIST security category 5.",
        Scheme::SlhDsaShake192s => "Hash-based, the most conservative choice. Larger fees and slower to sign.",
        Scheme::SlhDsaShake256s => "Hash-based, category 5. The largest fees.",
    }
}

#[derive(Serialize, Debug)]
struct SchemeInfo {
    name: &'static str,
    note: &'static str,
    recommended: bool,
}

#[derive(Serialize, Debug)]
struct WalletEntry {
    name: String,
    address: String,
    scheme: &'static str,
}

#[derive(Serialize, Clone, Debug)]
struct Session {
    name: String,
    address: String,
    scheme: &'static str,
    /// False for a wallet made from a bare key file: it has no recovery
    /// phrase, and only a copy of its files can restore it.
    has_phrase: bool,
    /// Seconds of inactivity left before the wallet locks itself.
    locks_in_secs: u64,
}

impl Unlocked {
    fn session(&self) -> Session {
        Session {
            name: self.name.clone(),
            address: self.address.to_string(),
            scheme: self.keys[self.active].key.scheme().name(),
            has_phrase: self.seed.is_some(),
            locks_in_secs: AUTO_LOCK.saturating_sub(self.last_activity.elapsed()).as_secs(),
        }
    }
}

// ---------------------------------------------------------------- commands

#[tauri::command]
fn schemes() -> Vec<SchemeInfo> {
    Scheme::ALL.iter().map(|s| SchemeInfo { name: s.name(), note: scheme_note(*s), recommended: *s == Scheme::DEFAULT }).collect()
}

fn list_wallets_impl(app: &App) -> Reply<Vec<WalletEntry>> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(app.wallets_dir()) else { return Ok(found) };
    for entry in entries.flatten() {
        let file = entry.file_name().to_string_lossy().into_owned();
        let Some(name) = file.strip_suffix(".wallet.json") else { continue };
        // Skip anything that is not a readable wallet rather than failing the whole list.
        if app.wallet_path(name).is_err() {
            continue;
        }
        if let Ok(info) = Wallet::info(&entry.path()) {
            found.push(WalletEntry { name: name.to_string(), address: info.address.to_string(), scheme: info.scheme.name() });
        }
    }
    found.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(found)
}

/// Where wallet files are kept, so the user can back them up.
#[tauri::command]
fn wallet_folder(app: State<'_, App>) -> String {
    app.wallets_dir().display().to_string()
}

/// Checks a new wallet's name and password; returns where its key file goes.
fn new_wallet_path(app: &App, name: &str, password: &str) -> Reply<PathBuf> {
    let path = app.wallet_path(name)?;
    if path.exists() || app.seed_path(name)?.exists() {
        return Err(format!("A wallet named \"{name}\" already exists."));
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!("Use a password of at least {MIN_PASSWORD_CHARS} characters. It protects the wallet's files on this computer."));
    }
    std::fs::create_dir_all(app.wallets_dir()).map_err(|e| format!("cannot create the wallet folder: {e}"))?;
    Ok(path)
}

/// Saves a wallet made from master secret `entropy` and opens it.
fn install_wallet(app: &App, name: String, password: &str, entropy: Entropy, scheme: Scheme, path: PathBuf) -> Reply<Session> {
    let key = seed::derive_key(&entropy, scheme, 0)?;
    let wallet = Wallet { address: key.public_key().map_err(|e| e.to_string())?.address(), key };
    let seed_path = app.seed_path(&name)?;
    seed::save_new(&seed_path, password, DEFAULT_KDF_ITERATIONS, &entropy, &wallet.address)?;
    let saved = wallet.save_new(&path, password, DEFAULT_KDF_ITERATIONS).and_then(|()| {
        // Read both back before telling the user the wallet exists: one that cannot be reopened is worse than none.
        let reopened = Wallet::load(&path, password)?;
        let entropy = seed::load(&seed_path, password, &reopened.address)?;
        Ok((reopened, entropy))
    });
    let (wallet, entropy) = match saved {
        Ok(pair) => pair,
        Err(e) => {
            // Nothing has been shown to the user yet, so the half-made wallet can go.
            let _ = std::fs::remove_file(&seed_path);
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    };
    let unlocked = Unlocked::open(name, vec![(0, wallet)], Some(entropy))?;
    let session = unlocked.session();
    app.lock()?.unlocked = Some(unlocked);
    Ok(session)
}

fn create_wallet_impl(app: &App, name: String, password: String, scheme: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let path = new_wallet_path(app, &name, &password)?;
    let scheme = Scheme::from_name(&scheme).ok_or("Unknown signature scheme.")?;
    install_wallet(app, name, &password, seed::new_entropy()?, scheme, path)
}

#[derive(Serialize, Debug)]
struct Candidate {
    scheme: &'static str,
    address: String,
    /// The account's balance, when a node could be asked.
    balance: Option<String>,
    /// True when the node shows the account holding or having sent something.
    used: bool,
    recommended: bool,
}

/// The accounts a recovery phrase can open: one per signature scheme, since
/// the address depends on the scheme the wallet was created with. Asks the
/// node, if one answers, which of them have been used. Saves nothing.
fn recovery_candidates_impl(app: &App, phrase: String) -> Reply<Vec<Candidate>> {
    let phrase = Zeroizing::new(phrase);
    let entropy = seed::from_phrase(&phrase)?;
    let (node, network) = {
        let inner = app.lock()?;
        (inner.node().ok(), inner.settings.network.clone())
    };
    // Only a node on the network this wallet uses is worth asking.
    let node = node.filter(|node| {
        client::call(*node, "GET", "/status", "").is_ok_and(|status| {
            network.as_ref().is_none_or(|n| status["genesis"].as_str() == Some(n.genesis.as_str()) && status["chain_id"].as_u64() == Some(u64::from(n.chain_id)))
        })
    });
    let mut found = Vec::new();
    for scheme in Scheme::ALL {
        let address = seed::derive_key(&entropy, scheme, 0)?.public_key().map_err(|e| e.to_string())?.address();
        let account = node.and_then(|node| client::call(node, "GET", &format!("/account/{address}"), "").ok());
        let used = account.as_ref().is_some_and(|a| {
            a["balance"].as_u64().unwrap_or(0) > 0 || a["next_nonce"].as_u64().unwrap_or(0) > 0 || a["key_known"].as_bool().unwrap_or(false)
        });
        found.push(Candidate {
            scheme: scheme.name(),
            address: address.to_string(),
            balance: account.and_then(|a| a["balance_coins"].as_str().map(str::to_string)),
            used,
            recommended: scheme == Scheme::DEFAULT,
        });
    }
    Ok(found)
}

/// Rebuilds a wallet from its recovery phrase, under a new name and password.
fn recover_wallet_impl(app: &App, name: String, phrase: String, password: String, scheme: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let phrase = Zeroizing::new(phrase);
    let entropy = seed::from_phrase(&phrase)?;
    let scheme = Scheme::from_name(&scheme).ok_or("Unknown signature scheme.")?;
    let path = new_wallet_path(app, &name, &password)?;
    install_wallet(app, name, &password, entropy, scheme, path)
}

/// The recovery phrase of the open wallet. Asks for the password again:
/// whoever reads the phrase owns the coins.
fn reveal_phrase_impl(app: &App, password: String) -> Reply<String> {
    let password = Zeroizing::new(password);
    let (name, address) = {
        let mut inner = app.lock()?;
        let unlocked = inner.unlocked()?;
        unlocked.last_activity = Instant::now();
        (unlocked.name.clone(), unlocked.address)
    };
    let path = app.seed_path(&name)?;
    if !path.exists() {
        return Err("This wallet has no recovery phrase. It was made from a key file; keep a copy of the wallet folder instead.".into());
    }
    let entropy = seed::load(&path, &password, &address).map_err(|e| {
        if e.contains("wrong password") { "That password does not open this wallet.".to_string() } else { e }
    })?;
    Ok(seed::to_phrase(&entropy).to_string())
}

fn unlock_impl(app: &App, name: String, password: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let keys = app.open_keys(&name, &password)?;
    let seed_path = app.seed_path(&name)?;
    let seed = if seed_path.exists() { Some(seed::load(&seed_path, &password, &keys[0].1.address)?) } else { None };
    let unlocked = Unlocked::open(name, keys, seed)?;
    let session = unlocked.session();
    app.lock()?.unlocked = Some(unlocked);
    Ok(session)
}

fn lock_wallet_impl(app: &App) -> Reply<()> {
    app.lock()?.unlocked = None;
    Ok(())
}

/// The open wallet, if any. Also where the idle timer is enforced.
fn session_impl(app: &App) -> Reply<Option<Session>> {
    let mut inner = app.lock()?;
    inner.expire();
    Ok(inner.unlocked.as_ref().map(Unlocked::session))
}

/// Called when the user does something in the window; restarts the idle timer.
fn activity_impl(app: &App) -> Reply<()> {
    let mut inner = app.lock()?;
    inner.expire();
    if let Some(unlocked) = inner.unlocked.as_mut() {
        unlocked.last_activity = Instant::now();
    }
    Ok(())
}

fn get_settings_impl(app: &App) -> Reply<Settings> {
    Ok(app.lock()?.settings.clone())
}

fn set_settings_impl(app: &App, node: String, explorer: String, builtin_node: bool, light: bool) -> Reply<Settings> {
    let node = parse_socket(&node, "node")?.to_string();
    let explorer = if explorer.trim().is_empty() { String::new() } else { parse_socket(&explorer, "explorer")?.to_string() };
    let (settings, changed) = {
        let mut inner = app.lock()?;
        let changed = inner.settings.light != light;
        let settings = Settings { node, explorer, builtin_node, light, ..inner.settings.clone() };
        app.save_settings(&settings)?;
        inner.settings = settings.clone();
        (settings, changed)
    };
    // Moving between keeping the chain and keeping only headers means stopping one and starting the other.
    if changed || !builtin_node {
        stop_builtin(app);
    }
    if builtin_node {
        start_builtin(app);
    }
    Ok(settings)
}

/// Starts the node inside the wallet, if it should run and is not running.
/// Returns at once; the node comes up in the background.
fn start_builtin(app: &App) {
    let (network, light) = {
        let Ok(mut inner) = app.lock() else { return };
        if !inner.settings.builtin_node || matches!(inner.builtin, BuiltIn::Starting | BuiltIn::Running(_) | BuiltIn::Light(_)) {
            return;
        }
        inner.builtin = BuiltIn::Starting;
        (inner.settings.network.clone(), inner.settings.light)
    };
    let (shared, dir) = (app.inner.clone(), app.dir.clone());
    let begin = move || {
        // The network this wallet has been using; a new wallet starts on the first one known.
        let known = match &network {
            None => networks::KNOWN.first(),
            Some(pinned) => networks::by_identity(&pinned.genesis, pinned.chain_id),
        };
        let outcome = match known {
            Some(known) if light => light::start(&dir, known).map(BuiltIn::Light),
            Some(known) => mining::Embedded::start(&dir, known).map(BuiltIn::Running),
            None => Err("This wallet has been using a private network, which the built-in node cannot join. \
                         Turn the built-in node off in Settings and give the address of your own node."
                .into()),
        };
        let Ok(mut inner) = shared.lock() else { return };
        match (matches!(inner.builtin, BuiltIn::Starting), outcome) {
            (true, Ok(node)) => inner.builtin = node,
            (true, Err(problem)) => inner.builtin = BuiltIn::Failed(problem),
            // Turned off while it was starting.
            (false, Ok(node)) => {
                drop(inner);
                match node {
                    BuiltIn::Running(node) => node.stop(),
                    BuiltIn::Light(light) => light.stop(),
                    _ => {}
                }
            }
            (false, Err(_)) => {}
        }
    };
    if std::thread::Builder::new().name("built-in node".into()).spawn(begin).is_err() {
        if let Ok(mut inner) = app.lock() {
            inner.builtin = BuiltIn::Failed("The built-in node could not start.".into());
        }
    }
}

fn stop_builtin(app: &App) {
    let (mining, node) = {
        let Ok(mut inner) = app.lock() else { return };
        (inner.mining.take(), std::mem::replace(&mut inner.builtin, BuiltIn::Off))
    };
    if let Some(mining) = mining {
        mining.stop();
    }
    match node {
        BuiltIn::Running(node) => node.stop(),
        BuiltIn::Light(light) => light.stop(),
        _ => {}
    }
}

#[derive(Serialize, Debug)]
struct MiningView {
    /// The built-in node: "off", "starting", "running", "light" or "failed".
    node: &'static str,
    node_problem: Option<String>,
    height: u64,
    peers: usize,
    /// True while the node is still downloading the chain.
    behind: bool,
    mining: bool,
    /// While mining: "peers", "sync", "mining" or "idle".
    phase: &'static str,
    /// The choices in force while mining, otherwise the ones last used.
    cpu: bool,
    gpu: bool,
    threads: usize,
    /// Processor threads this computer has.
    cores: usize,
    /// Hashes per second.
    cpu_rate: f64,
    gpu_rate: f64,
    gpu_name: Option<String>,
    gpu_problem: Option<String>,
    /// Blocks the graphics card has found since mining started.
    gpu_found: u64,
    /// Where rewards go while mining.
    address: Option<String>,
    /// Seconds a block is expected to take at the current speed, when that is known.
    block_secs: Option<f64>,
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// The number of processor threads to mine with: what was asked, within what the computer has.
fn mining_threads(asked: usize) -> usize {
    if asked == 0 { (cores() / 2).max(1) } else { asked.min(cores()) }
}

fn mining_status_impl(app: &App) -> Reply<MiningView> {
    let inner = app.lock()?;
    let settings = &inner.settings;
    let mut view = MiningView {
        node: "off",
        node_problem: None,
        height: 0,
        peers: 0,
        behind: false,
        mining: false,
        phase: "idle",
        cpu: settings.mine_cpu,
        gpu: settings.mine_gpu,
        threads: mining_threads(settings.mine_threads),
        cores: cores(),
        cpu_rate: 0.0,
        gpu_rate: 0.0,
        gpu_name: None,
        gpu_problem: None,
        gpu_found: 0,
        address: None,
        block_secs: None,
    };
    let node = match &inner.builtin {
        BuiltIn::Off => return Ok(view),
        BuiltIn::Starting => {
            view.node = "starting";
            return Ok(view);
        }
        BuiltIn::Failed(problem) => {
            (view.node, view.node_problem) = ("failed", Some(problem.clone()));
            return Ok(view);
        }
        // Mining needs the whole chain.
        BuiltIn::Light(_) => {
            view.node = "light";
            return Ok(view);
        }
        BuiltIn::Running(node) => node,
    };
    view.node = "running";
    let status = node.client().status()?;
    (view.height, view.peers, view.behind) = (status.height, status.peers, status.behind);
    if let Some(mining) = &inner.mining {
        let phase = mining.phase();
        (view.mining, view.phase) = (true, phase.name());
        (view.cpu, view.gpu, view.threads) = (mining.cpu, mining.gpu, mining.threads);
        (view.cpu_rate, view.gpu_rate) = mining.rates(status.mining_hashes);
        (view.gpu_name, view.gpu_problem, view.gpu_found) = (mining.gpu_name(), mining.gpu_problem(), mining.gpu_found());
        view.address = Some(mining.address.to_string());
        let rate = view.cpu_rate + view.gpu_rate;
        // A hash succeeds one time in `difficulty`.
        if phase == mining::Phase::Mining && rate > 0.0 {
            view.block_secs = Some(status.difficulty as f64 / rate);
        }
    }
    Ok(view)
}

/// Starts mining to the open wallet, or changes what an already running miner uses.
fn start_mining_impl(app: &App, cpu: bool, gpu: bool, threads: usize) -> Reply<()> {
    if !cpu && !gpu {
        return Err("Choose the processor, the graphics card, or both.".into());
    }
    let threads = mining_threads(threads);
    let mut inner = app.lock()?;
    let address = inner.unlocked()?.address;
    if !inner.settings.builtin_node {
        return Err("Mining from the wallet uses the built-in node. Turn it on in Settings.".into());
    }
    let client = match &inner.builtin {
        BuiltIn::Running(node) => node.client(),
        BuiltIn::Light(_) => return Err("Mining needs the whole chain. Turn light mode off in Settings, under Connection.".into()),
        BuiltIn::Failed(problem) => return Err(problem.clone()),
        BuiltIn::Off | BuiltIn::Starting => return Err(NODE_STARTING.into()),
    };
    let settings = Settings { mine_cpu: cpu, mine_gpu: gpu, mine_threads: threads, ..inner.settings.clone() };
    app.save_settings(&settings)?;
    inner.settings = settings;
    // The old session must have let go of the processor and graphics card before the new one takes them.
    if let Some(previous) = inner.mining.take() {
        drop(inner);
        previous.stop();
        inner = app.lock()?;
    }
    inner.mining = Some(mining::Mining::start(client, address, cpu, gpu, threads)?);
    Ok(())
}

fn stop_mining_impl(app: &App) -> Reply<()> {
    let mining = app.lock()?.mining.take();
    if let Some(mining) = mining {
        mining.stop();
    }
    Ok(())
}

/// Forgets the remembered network, so the next node contacted defines it
/// again. Only for moving a wallet that uses a separate node to a different
/// network on purpose.
fn forget_network_impl(app: &App) -> Reply<Settings> {
    let mut inner = app.lock()?;
    // The built-in node is on the wallet's network by construction: there is nothing to move.
    if inner.settings.builtin_node {
        return Err("The network can only be reset when the built-in node is off.".into());
    }
    let mut settings = inner.settings.clone();
    settings.network = None;
    app.save_settings(&settings)?;
    inner.settings = settings.clone();
    Ok(settings)
}

/// A network this build knows, for the chooser in Settings.
#[derive(Serialize, Debug, PartialEq, Eq)]
struct NetworkChoice {
    /// What `switch_network` takes.
    name: &'static str,
    title: &'static str,
    /// True when this network's coins are worth nothing.
    test: bool,
    /// True for the network this wallet is on.
    current: bool,
}

fn identity_of(known: &networks::Known) -> Reply<Network> {
    let chain_id = known.spec().to_params()?.chain_id;
    Ok(Network { genesis: known.genesis(), chain_id })
}

/// The official networks, and which one this wallet is on. A wallet that has
/// not chosen yet is on the first, which is where its built-in node starts.
fn networks_impl(app: &App) -> Reply<Vec<NetworkChoice>> {
    let inner = app.lock()?;
    let pinned = inner.settings.network.clone();
    let mut choices = Vec::new();
    for (i, known) in networks::KNOWN.iter().enumerate() {
        let current = match &pinned {
            Some(pinned) => *pinned == identity_of(known)?,
            None => i == 0 && inner.settings.builtin_node,
        };
        choices.push(NetworkChoice { name: known.name, title: known.title, test: known.test, current });
    }
    Ok(choices)
}

/// Moves the wallet to another official network. The keys and the wallet file
/// are the same on every network; balances, history and the copy of the chain
/// are each network's own. Mining stops, and the built-in node, if it is on,
/// is started again on the new network.
fn switch_network_impl(app: &App, name: &str) -> Reply<Settings> {
    let known = networks::by_name(name)?;
    let wanted = identity_of(known)?;
    if app.lock()?.settings.network.as_ref() == Some(&wanted) {
        return Ok(app.lock()?.settings.clone());
    }
    // Nothing of the old network may still be running when the wallet starts signing for the new one.
    stop_builtin(app);
    let settings = {
        let mut inner = app.lock()?;
        let settings = Settings { network: Some(wanted.clone()), ..inner.settings.clone() };
        app.save_settings(&settings)?;
        inner.settings = settings.clone();
        settings
    };
    start_builtin(app);
    Ok(settings)
}

/// Says whether text is a well-formed address (prefix, length and checksum).
#[tauri::command]
fn check_address(address: String) -> bool {
    Address::parse(address.trim()).is_ok()
}

#[derive(Serialize, Debug)]
struct Overview {
    /// False when the node could not be reached; the other fields are then empty.
    connected: bool,
    problem: Option<String>,
    balance: String,
    /// Payments sent that are not yet in a block.
    pending: u64,
    /// "Testnet" and the like for a network this build knows; otherwise "Private network".
    network: &'static str,
    /// True when this network's coins are worth nothing.
    network_test: bool,
    /// The chain id as the four characters it spells, when it does (`EPT1`).
    chain_tag: Option<String>,
    /// The host of this network's public explorer, if it has one (`explorer.testnet.eonproof.com`).
    explorer_site: Option<&'static str>,
    /// Mining rewards earned but not yet spendable; not part of `balance`.
    maturing: String,
    maturing_rewards: u64,
    /// Blocks until the earliest of them can be spent.
    unlock_in_blocks: u64,
    /// Seconds the network aims to leave between blocks.
    block_time_secs: u64,
    height: u64,
    peers: u64,
    chain_id: u32,
    genesis: String,
    /// The scheme registered on chain for this account, once it has sent a transaction.
    chain_scheme: Option<String>,
    /// True when the account answers to a key this wallet does not hold.
    key_missing: bool,
    /// "none"; "pending" while a change of signing key waits for a block;
    /// "unfinished" when one was started but never reached the chain.
    key_change: &'static str,
    /// The scheme being changed to, unless `key_change` is "none".
    new_scheme: Option<&'static str>,
    /// Past transactions, newest first; `None` when no explorer is configured or reachable.
    history: Option<Value>,
    /// True in light mode: the wallet holds only block headers, and what it shows is proved against them.
    light: bool,
    /// In light mode, true while the newest header held is old: the wallet is catching up or its server is behind.
    behind: bool,
}

impl Overview {
    fn offline(problem: String) -> Overview {
        Overview {
            connected: false,
            problem: Some(problem),
            balance: String::new(),
            pending: 0,
            network: "",
            network_test: false,
            chain_tag: None,
            explorer_site: None,
            maturing: String::new(),
            maturing_rewards: 0,
            unlock_in_blocks: 0,
            block_time_secs: 0,
            height: 0,
            peers: 0,
            chain_id: 0,
            genesis: String::new(),
            chain_scheme: None,
            key_missing: false,
            key_change: "none",
            new_scheme: None,
            history: None,
            light: false,
            behind: false,
        }
    }
}

/// Checks a node's network against the remembered one, remembering it if
/// this is the first node the wallet has talked to.
fn check_network(app: &App, inner: &mut Inner, genesis: &str, chain_id: u32) -> Reply<()> {
    let seen = Network { genesis: genesis.to_string(), chain_id };
    match &inner.settings.network {
        Some(known) if *known == seen => Ok(()),
        Some(_) => Err("This node is on a different network from the one this wallet has been using. Nothing will be signed. \
                        If you changed networks on purpose, reset the network in Settings."
            .into()),
        None => {
            let mut settings = inner.settings.clone();
            settings.network = Some(seen);
            app.save_settings(&settings)?;
            inner.settings = settings;
            Ok(())
        }
    }
}

/// Shows addresses the way the given network writes them. A network this
/// build knows is recognised by its genesis and chain id, which a node
/// cannot fake; for any other the node's word is taken, since the prefix
/// changes only how an address looks, never where coins go.
fn show_addresses_for(genesis: &str, chain_id: u32, claimed_prefix: Option<&str>) -> Option<&'static networks::Known> {
    let known = networks::by_identity(genesis, chain_id);
    let prefix = match known {
        Some(known) => known.spec().address_prefix,
        None => claimed_prefix.filter(|p| valid_address_prefix(p)).unwrap_or(ADDRESS_PREFIX).to_string(),
    };
    let _ = set_address_prefix(&prefix);
    known
}

fn overview_impl(app: &App) -> Reply<Overview> {
    let (address, node, explorer) = {
        let mut inner = app.lock()?;
        let address = inner.unlocked()?.address;
        match inner.node() {
            Ok(node) => (address, node, inner.explorer()),
            // The built-in node is not up (yet): say so on the balance screen.
            Err(problem) if inner.settings.builtin_node => return Ok(Overview::offline(problem)),
            Err(problem) => return Err(problem),
        }
    };
    let status = match client::call(node, "GET", "/status", "") {
        Ok(status) => status,
        Err(_) => return Ok(Overview::offline(format!("No node is answering at {node}."))),
    };
    let genesis = status["genesis"].as_str().unwrap_or_default().to_string();
    let chain_id = status["chain_id"].as_u64().and_then(|id| u32::try_from(id).ok()).unwrap_or_default();
    if genesis.is_empty() {
        return Ok(Overview::offline(format!("The program at {node} did not answer like an Eonproof node.")));
    }
    {
        let mut inner = app.lock()?;
        if let Err(problem) = check_network(app, &mut inner, &genesis, chain_id) {
            return Ok(Overview::offline(problem));
        }
    }
    let known = show_addresses_for(&genesis, chain_id, status["address_prefix"].as_str());
    let light = status["light"].as_bool().unwrap_or(false);
    let account = match client::call(node, "GET", &format!("/account/{address}"), "") {
        Ok(account) => account,
        // In light mode there is no balance until the headers are in and a server has proved it.
        Err(problem) if light => return Ok(Overview::offline(problem)),
        Err(problem) => return Err(problem),
    };
    let block_time = status["block_time_secs"].as_u64().unwrap_or(0);
    let behind = light && status["tip_time"].as_u64().is_some_and(|at| at + 30 * block_time.max(60) < eonproof::node::unix_now());
    let history = explorer
        .parse::<SocketAddr>()
        .ok()
        .and_then(|addr| client::call(addr, "GET", &format!("/api/address/{address}"), "").ok())
        .map(|reply| reply["transactions"].clone())
        .filter(Value::is_array);
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let next_nonce = account["next_nonce"].as_u64().unwrap_or(nonce);
    let (key_missing, key_change, new_scheme) = {
        let mut inner = app.lock()?;
        let unlocked = inner.unlocked()?;
        let key_missing = unlocked.select(&account).is_err();
        if key_missing || !unlocked.change_open() {
            (key_missing, "none", None)
        } else {
            let newest = unlocked.keys[unlocked.newest()].key.scheme().name();
            (false, if next_nonce > nonce { "pending" } else { "unfinished" }, Some(newest))
        }
    };
    Ok(Overview {
        connected: true,
        problem: None,
        balance: account["balance_coins"].as_str().unwrap_or("0").to_string(),
        pending: next_nonce.saturating_sub(nonce),
        network: known.map_or("Private network", |k| k.title),
        network_test: known.is_some_and(|k| k.test),
        chain_tag: eonproof::spec::chain_tag(chain_id),
        explorer_site: known.map(|k| k.explorer_url.trim_start_matches("https://")),
        maturing: account["maturing_coins"].as_str().unwrap_or("0").to_string(),
        maturing_rewards: account["maturing_rewards"].as_u64().unwrap_or(0),
        unlock_in_blocks: account["next_unlock_height"]
            .as_u64()
            .map_or(0, |at| at.saturating_sub(status["height"].as_u64().unwrap_or(at))),
        block_time_secs: status["block_time_secs"].as_u64().unwrap_or(0),
        height: status["height"].as_u64().unwrap_or(0),
        peers: status["peers"].as_u64().unwrap_or(0),
        chain_id,
        genesis,
        chain_scheme: account["key_scheme"].as_str().map(str::to_string),
        key_missing,
        key_change,
        new_scheme,
        history,
        light,
        behind,
    })
}

#[derive(Serialize, Debug)]
struct Quote {
    to: String,
    /// Empty for none.
    memo: String,
    amount: String,
    fee: String,
    total: String,
    balance: String,
    balance_after: String,
    size_bytes: usize,
    /// True when this is the account's first payment, which also publishes its public key.
    first_payment: bool,
}

/// What is needed to sign for the account right now.
struct Plan {
    ctx: client::Context,
    node: SocketAddr,
    /// Index of the key the account answers to.
    active: usize,
}

/// Asks the node which key the account answers to and for the signing
/// context, refusing a node on the wrong network. Signs nothing.
fn plan(app: &App, inner: &mut Inner) -> Reply<Plan> {
    let node = inner.node()?;
    let network = inner.settings.network.clone();
    let unlocked = inner.unlocked()?;
    unlocked.last_activity = Instant::now();
    let account = client::call(node, "GET", &format!("/account/{}", unlocked.address), "")?;
    let active = unlocked.select(&account)?;
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    if unlocked.change_open() && account["next_nonce"].as_u64().unwrap_or(nonce) > nonce {
        // Anything sent now would run after the change and need the new key's signature.
        return Err("A change of signing key is waiting for a block. Try again once it is confirmed, usually within a few minutes.".into());
    }
    let expected = network.as_ref().map(|n| (n.genesis.as_str(), n.chain_id));
    let ctx = client::fetch_context(node, &unlocked.keys[active], expected).map_err(|e| {
        if e.contains("not on the expected network") {
            "This node is on a different network from the one this wallet has been using. Nothing was signed.".to_string()
        } else {
            e
        }
    })?;
    // If this is the first node ever contacted, remember its network now, before anything is signed.
    if network.is_none() {
        let (genesis, chain_id) = (ctx.genesis.clone(), ctx.chain_id);
        check_network(app, inner, &genesis, chain_id)?;
    }
    Ok(Plan { ctx, node, active })
}

fn with_fee(ctx: &client::Context, build: impl Fn(u64) -> Result<Tx, String>) -> Reply<Tx> {
    client::choose_fee(ctx, FEE_CEILING, None, build).map_err(|e| {
        if e.contains("above the limit") {
            format!("The node asks for a fee above {} EPROOF, which this wallet refuses to pay.", format_coins(FEE_CEILING))
        } else {
            e
        }
    })
}

/// Builds and signs the payment, checked against the remembered network and
/// the account's balance. Nothing is sent.
fn build_payment(app: &App, to: &str, amount: &str, memo: &str) -> Reply<(Tx, client::Context, SocketAddr)> {
    let to = Address::parse(to.trim()).map_err(|e| {
        if e.to_string().contains("different Eonproof network") {
            "That address is for a different Eonproof network than the one this wallet is connected to.".to_string()
        } else {
            "That is not a valid address. Check it against the original.".to_string()
        }
    })?;
    let amount = parse_coins(amount.trim()).map_err(|_| "Enter an amount such as 1.5, with at most 8 decimal places.".to_string())?;
    if amount == 0 {
        return Err("Enter an amount greater than zero.".into());
    }
    let memo = memo.trim().as_bytes().to_vec();
    if memo.len() > MAX_MEMO_BYTES {
        return Err(format!("The memo is {} bytes long; the most a payment can carry is {MAX_MEMO_BYTES}.", memo.len()));
    }
    if memo_text(&memo).is_none() && !memo.is_empty() {
        return Err("A memo is one line of plain text.".into());
    }
    let mut inner = app.lock()?;
    let Plan { ctx, node, active } = plan(app, &mut inner)?;
    if !memo.is_empty() {
        // A network that started before memos existed accepts them from a set block onwards.
        let status = client::call(node, "GET", "/status", "")?;
        let (height, from) = (status["height"].as_u64().unwrap_or(0), status["upgrade_height"].as_u64().unwrap_or(0));
        if height + 1 < from {
            return Err(format!("This network accepts memos from block {from}; it is at block {height} now. Send without a memo, or wait."));
        }
    }
    let wallet = &inner.unlocked()?.keys[active];
    let tx = with_fee(&ctx, |fee| {
        Tx::transfer_with_memo(ctx.chain_id, &wallet.key, wallet.address, ctx.next_nonce, fee, to, amount, memo.clone(), ctx.reveal_key)
            .map_err(|e| e.to_string())
    })?;
    let total = u128::from(amount) + u128::from(tx.body.fee);
    if total > u128::from(ctx.balance) {
        return Err(format!(
            "Not enough funds. The balance is {} EPROOF; this payment needs {} plus a fee of {}.",
            format_coins(ctx.balance),
            format_coins(amount),
            format_coins(tx.body.fee)
        ));
    }
    Ok((tx, ctx, node))
}

fn quote_of(tx: &Tx, ctx: &client::Context) -> Quote {
    let (to, amount, memo) = match &tx.body.action {
        eonproof_core::tx::TxAction::Transfer { to, amount, memo } => (to.to_string(), *amount, String::from_utf8_lossy(memo).into_owned()),
        eonproof_core::tx::TxAction::RotateKey { .. } => (String::new(), 0, String::new()),
    };
    let total = amount.saturating_add(tx.body.fee);
    Quote {
        to,
        memo,
        amount: format_coins(amount),
        fee: format_coins(tx.body.fee),
        total: format_coins(total),
        balance: format_coins(ctx.balance),
        balance_after: format_coins(ctx.balance.saturating_sub(total)),
        size_bytes: tx.encoded_len(),
        first_payment: ctx.reveal_key,
    }
}

/// Works out what a payment would cost, for the user to review. Sends nothing.
fn quote_payment_with(app: &App, to: &str, amount: &str, memo: &str) -> Reply<Quote> {
    let (tx, ctx, _) = build_payment(app, to, amount, memo)?;
    Ok(quote_of(&tx, &ctx))
}

#[cfg(test)]
fn quote_payment_impl(app: &App, to: String, amount: String) -> Reply<Quote> {
    quote_payment_with(app, &to, &amount, "")
}

#[cfg(test)]
fn send_payment_impl(app: &App, to: String, amount: String, fee: String) -> Reply<Sent> {
    send_payment_with(app, &to, &amount, "", &fee)
}

#[derive(Serialize, Debug)]
struct Sent {
    /// "sent" when the node accepted it; "unknown" when contact was lost
    /// after sending, so it may or may not go through.
    outcome: &'static str,
    id: String,
    message: Option<String>,
}

/// Sends a payment the user has reviewed. `fee` is the fee they were shown;
/// if the fee would now be different, nothing is sent and they review again.
fn send_payment_with(app: &App, to: &str, amount: &str, memo: &str, fee: &str) -> Reply<Sent> {
    let (tx, _, node) = build_payment(app, to, amount, memo)?;
    if format_coins(tx.body.fee) != fee {
        return Err("The fee changed since you reviewed this payment. Review it again.".into());
    }
    let id = tx.id().to_string();
    match client::submit(node, &tx) {
        Ok(_) => Ok(Sent { outcome: "sent", id, message: None }),
        Err(CallError::Unknown(_)) => Ok(Sent {
            outcome: "unknown",
            id,
            message: Some(
                "Contact with the node was lost after the payment was sent, so it may or may not go through. \
                 Do not send it again yet: watch the balance and the activity list first."
                    .into(),
            ),
        }),
        Err(other) => Err(format!("The payment was not sent. {}", other.message())),
    }
}

#[derive(Serialize, Debug)]
struct KeyChangeQuote {
    from_scheme: &'static str,
    to_scheme: &'static str,
    fee: String,
    balance: String,
    balance_after: String,
    /// True when this finishes a change that was started earlier, using the key made then.
    resumes: bool,
}

/// The newest key, if it is an unused one of `scheme` left by a change that
/// never reached the chain. Finishing that change reuses it instead of
/// piling up key files.
fn unused_key(unlocked: &Unlocked, scheme: Scheme) -> Option<usize> {
    let newest = unlocked.newest();
    (unlocked.change_open() && unlocked.keys[newest].key.scheme() == scheme).then_some(newest)
}

fn key_change_tx(ctx: &client::Context, current: &Wallet, new: &Wallet) -> Reply<Tx> {
    let tx = with_fee(ctx, |fee| {
        Tx::rotate_key(ctx.chain_id, &current.key, current.address, ctx.next_nonce, fee, &new.key, ctx.reveal_key).map_err(|e| e.to_string())
    })?;
    if tx.body.fee > ctx.balance {
        return Err(format!(
            "Not enough funds for the fee. Changing the key costs {} EPROOF and the balance is {}.",
            format_coins(tx.body.fee),
            format_coins(ctx.balance)
        ));
    }
    Ok(tx)
}

/// Works out what moving the account to a new key of `scheme` would cost.
/// Creates and sends nothing.
fn quote_key_change_impl(app: &App, scheme: String) -> Reply<KeyChangeQuote> {
    let scheme = Scheme::from_name(&scheme).ok_or("Unknown signature scheme.")?;
    let mut inner = app.lock()?;
    let Plan { ctx, active, .. } = plan(app, &mut inner)?;
    let unlocked = inner.unlocked()?;
    let reuse = unused_key(unlocked, scheme);
    // The fee depends only on the sizes of the keys and signatures, which are
    // fixed per scheme, so a throwaway key gives the real figure.
    let stand_in;
    let new = match reuse {
        Some(index) => &unlocked.keys[index],
        None => {
            stand_in = Wallet::generate(scheme)?;
            &stand_in
        }
    };
    let tx = key_change_tx(&ctx, &unlocked.keys[active], new)?;
    Ok(KeyChangeQuote {
        from_scheme: unlocked.keys[active].key.scheme().name(),
        to_scheme: scheme.name(),
        fee: format_coins(tx.body.fee),
        balance: format_coins(ctx.balance),
        balance_after: format_coins(ctx.balance - tx.body.fee),
        resumes: reuse.is_some(),
    })
}

/// Moves the account to a new key of `scheme`. The address does not change.
///
/// The password is asked for again: it encrypts the new key's file, and it
/// confirms that whoever is at the keyboard owns the wallet. `fee` is the fee
/// the user was shown.
fn change_key_impl(app: &App, scheme: String, password: String, fee: String) -> Reply<Sent> {
    let password = Zeroizing::new(password);
    let scheme = Scheme::from_name(&scheme).ok_or("Unknown signature scheme.")?;
    let mut inner = app.lock()?;
    let name = inner.unlocked()?.name.clone();
    Wallet::load(&app.wallet_path(&name)?, &password).map_err(|e| {
        if e.contains("wrong password") { "That password does not open this wallet. Nothing was changed.".to_string() } else { e }
    })?;
    let Plan { ctx, node, active } = plan(app, &mut inner)?;
    let unlocked = inner.unlocked()?;
    let reuse = unused_key(unlocked, scheme);
    let number = unlocked.numbers.iter().max().map_or(1, |n| n + 1);
    let fresh = match reuse {
        Some(_) => None,
        // The new key controls the same account, so it keeps the address. With a
        // recovery phrase it is the next key the phrase gives, so the phrase still restores it.
        None => Some(match &unlocked.seed {
            Some(seed) => Wallet { address: unlocked.address, key: seed::derive_key(seed, scheme, number)? },
            None => {
                let mut fresh = Wallet::generate(scheme)?;
                fresh.address = unlocked.address;
                fresh
            }
        }),
    };
    let new = match (&fresh, reuse) {
        (Some(fresh), _) => fresh,
        (None, Some(index)) => &unlocked.keys[index],
        (None, None) => return Err("internal error: no new key".into()),
    };
    let tx = key_change_tx(&ctx, &unlocked.keys[active], new)?;
    if format_coins(tx.body.fee) != fee {
        return Err("The fee changed since you reviewed this. Review it again.".into());
    }
    // Save the new key before announcing the change: the other way round, a
    // crash in between would leave the account answering to a key that exists nowhere.
    if let Some(fresh) = fresh {
        let path = app.wallets_dir().join(format!("{name}.key{}.wallet.json", number + 1));
        fresh.save_new(&path, &password, DEFAULT_KDF_ITERATIONS)?;
        // Read it back: only a key that can be reopened may take over the account.
        let saved = Wallet::load(&path, &password)?;
        unlocked.digests.push(digest_of(&saved)?);
        unlocked.keys.push(saved);
        unlocked.numbers.push(number);
    }
    let id = tx.id().to_string();
    match client::submit(node, &tx) {
        Ok(_) => Ok(Sent { outcome: "sent", id, message: None }),
        Err(CallError::Unknown(_)) => Ok(Sent {
            outcome: "unknown",
            id,
            message: Some(
                "Contact with the node was lost after the change was sent, so it may or may not go through. \
                 The wallet holds both keys and will use whichever one the account answers to."
                    .into(),
            ),
        }),
        Err(other) => Err(format!(
            "The change was not sent, and the account still uses its current key. You can try again. {}",
            other.message()
        )),
    }
}

// The commands the window can call. Each is a thin wrapper, so the logic
// above can be tested without a window.

#[tauri::command]
fn list_wallets(app: State<'_, App>) -> Reply<Vec<WalletEntry>> {
    list_wallets_impl(&app)
}

#[tauri::command(async)]
fn create_wallet(app: State<'_, App>, name: String, password: String, scheme: String) -> Reply<Session> {
    create_wallet_impl(&app, name, password, scheme)
}

#[tauri::command(async)]
fn unlock(app: State<'_, App>, name: String, password: String) -> Reply<Session> {
    unlock_impl(&app, name, password)
}

#[tauri::command]
fn lock_wallet(app: State<'_, App>) -> Reply<()> {
    lock_wallet_impl(&app)
}

#[tauri::command]
fn session(app: State<'_, App>) -> Reply<Option<Session>> {
    session_impl(&app)
}

#[tauri::command]
fn activity(app: State<'_, App>) -> Reply<()> {
    activity_impl(&app)
}

#[tauri::command]
fn get_settings(app: State<'_, App>) -> Reply<Settings> {
    get_settings_impl(&app)
}

#[tauri::command]
fn set_settings(app: State<'_, App>, node: String, explorer: String, builtin_node: bool, light: Option<bool>) -> Reply<Settings> {
    set_settings_impl(&app, node, explorer, builtin_node, light.unwrap_or(false))
}

/// The page of this wallet's network's public explorer for an address, a
/// transaction or a block. The interface names the thing; the address of the
/// site is fixed here, so the interface can never send the browser elsewhere.
fn explorer_page(app: &App, what: &str, id: &str) -> Reply<String> {
    let network = app.lock()?.settings.network.clone().ok_or("The wallet has not connected to a network yet.")?;
    let known = networks::by_identity(&network.genesis, network.chain_id).ok_or("There is no public explorer for this network.")?;
    let id = id.trim();
    let path = match what {
        "address" => format!("address/{}", Address::parse(id).map_err(|e| e.to_string())?),
        "tx" if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) => format!("tx/{}", id.to_ascii_lowercase()),
        "block" if !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit()) => format!("block/{id}"),
        _ => return Err("That cannot be shown in the explorer.".into()),
    };
    Ok(format!("{}/{path}", known.explorer_url))
}

/// Opens a page of the public explorer in the computer's web browser.
#[tauri::command]
fn open_explorer(app: State<'_, App>, what: String, id: String) -> Reply<()> {
    let url = explorer_page(&app, &what, &id)?;
    let mut command = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(target_os = "windows") {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new("xdg-open")
    };
    command.arg(&url).spawn().map(|_| ()).map_err(|_| format!("Could not open the web browser. The page is {url}"))
}

#[tauri::command]
fn mining_status(app: State<'_, App>) -> Reply<MiningView> {
    mining_status_impl(&app)
}

#[tauri::command]
fn start_mining(app: State<'_, App>, cpu: bool, gpu: bool, threads: usize) -> Reply<()> {
    start_mining_impl(&app, cpu, gpu, threads)
}

#[tauri::command]
fn stop_mining(app: State<'_, App>) -> Reply<()> {
    stop_mining_impl(&app)
}

#[tauri::command]
fn forget_network(app: State<'_, App>) -> Reply<Settings> {
    forget_network_impl(&app)
}

#[tauri::command]
fn list_networks(app: State<'_, App>) -> Reply<Vec<NetworkChoice>> {
    networks_impl(&app)
}

#[tauri::command(async)]
fn switch_network(app: State<'_, App>, name: String) -> Reply<Settings> {
    let settings = switch_network_impl(&app, &name)?;
    // Addresses are written the new network's way at once, not only when its node answers.
    if let Some(network) = &settings.network {
        show_addresses_for(&network.genesis, network.chain_id, None);
    }
    Ok(settings)
}

#[tauri::command(async)]
fn overview(app: State<'_, App>) -> Reply<Overview> {
    overview_impl(&app)
}

#[tauri::command(async)]
fn quote_payment(app: State<'_, App>, to: String, amount: String, memo: Option<String>) -> Reply<Quote> {
    quote_payment_with(&app, &to, &amount, memo.as_deref().unwrap_or(""))
}

#[tauri::command(async)]
fn send_payment(app: State<'_, App>, to: String, amount: String, fee: String, memo: Option<String>) -> Reply<Sent> {
    send_payment_with(&app, &to, &amount, memo.as_deref().unwrap_or(""), &fee)
}

#[tauri::command(async)]
fn recovery_candidates(app: State<'_, App>, phrase: String) -> Reply<Vec<Candidate>> {
    recovery_candidates_impl(&app, phrase)
}

#[tauri::command(async)]
fn recover_wallet(app: State<'_, App>, name: String, phrase: String, password: String, scheme: String) -> Reply<Session> {
    recover_wallet_impl(&app, name, phrase, password, scheme)
}

#[tauri::command(async)]
fn reveal_phrase(app: State<'_, App>, password: String) -> Reply<String> {
    reveal_phrase_impl(&app, password)
}

#[tauri::command(async)]
fn quote_key_change(app: State<'_, App>, scheme: String) -> Reply<KeyChangeQuote> {
    quote_key_change_impl(&app, scheme)
}

#[tauri::command(async)]
fn change_key(app: State<'_, App>, scheme: String, password: String, fee: String) -> Reply<Sent> {
    change_key_impl(&app, scheme, password, fee)
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let settings = std::fs::read_to_string(dir.join("settings.json"))
                .ok()
                .and_then(|text| serde_json::from_str::<Settings>(&text).ok())
                .unwrap_or_default();
            // Addresses look right from the first screen, before any node has answered.
            if let Some(network) = &settings.network {
                show_addresses_for(&network.genesis, network.chain_id, None);
            }
            let state = App { dir, inner: Arc::new(Mutex::new(Inner::new(settings))) };
            start_builtin(&state);
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            schemes,
            list_wallets,
            wallet_folder,
            create_wallet,
            unlock,
            lock_wallet,
            session,
            activity,
            get_settings,
            set_settings,
            open_explorer,
            mining_status,
            start_mining,
            stop_mining,
            forget_network,
            list_networks,
            switch_network,
            check_address,
            overview,
            quote_payment,
            send_payment,
            quote_key_change,
            change_key,
            recovery_candidates,
            recover_wallet,
            reveal_phrase,
        ])
        .run(tauri::generate_context!())
        .expect("error while running the Eonproof wallet");
}

#[cfg(test)]
mod tests;
