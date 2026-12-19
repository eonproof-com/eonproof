//! What an Eonproof wallet does, without a window: wallet files and keys,
//! the connection to a node (built in, light, or the user's own), payments,
//! changes of key, recovery phrases and mining. The desktop wallet is this
//! plus a window; another wallet can be built on it the same way.
//!
//! Everything that touches a secret key happens here, in the application's
//! own process. The interface can only call the functions this crate
//! exposes: it never receives a key, cannot read files, and
//! cannot reach the network. It does see the password while the user types
//! it, and hands it over once per unlock.
//!
//! Wallet files are the same password-encrypted format the command-line tool
//! uses, so a file made by either opens in the other.

pub mod dispatch;
pub mod light;
pub mod mining;
mod arrivals;
mod contacts;
mod waiting;
mod shared;
mod messages;
mod names;
pub use arrivals::*;
pub use contacts::*;
pub use waiting::*;
pub use shared::*;
pub use messages::*;
pub use names::*;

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
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

/// The wallet locks itself after this long without the user doing anything.
pub const AUTO_LOCK: Duration = Duration::from_secs(10 * 60);
/// How often the wallet looks, by itself, whether it has been idle that long.
const IDLE_CHECK: Duration = Duration::from_secs(1);
/// How many key numbers a wallet restored from its phrase tries when looking
/// for the key an account answers to. Each change of key uses one number.
pub const KEY_SEARCH: u32 = 32;
/// When looking for the accounts of a recovery phrase: how many unused ones in a row end the search.
pub const ACCOUNT_GAP: u32 = 5;
/// Shortest password accepted for a new wallet.
pub const MIN_PASSWORD_CHARS: usize = 10;
/// The most this wallet will ever sign away as a fee, whatever a node claims
/// the minimum is.
pub const FEE_CEILING: u64 = COIN;
pub const DEFAULT_NODE: &str = "127.0.0.1:8645";

/// The network this wallet has decided to use: remembered from the first
/// node it talked to, and checked against every node afterwards. A
/// transaction is only valid on the network whose id it carries, so a node on
/// some other network must never be allowed to choose that id.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Network {
    genesis: String,
    chain_id: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Settings {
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
    /// In light mode, the servers to ask instead of the network's public one:
    /// web addresses of full nodes' explorer interfaces. Empty means the network's own.
    #[serde(default)]
    light_servers: Vec<String>,
    /// What the Mine screen last used: the processor, and how many of its
    /// threads (0 means half of them); the graphics card.
    #[serde(default = "yes")]
    mine_cpu: bool,
    #[serde(default)]
    mine_threads: usize,
    #[serde(default)]
    mine_gpu: bool,
    /// The pool last mined for (HOST:PORT). Empty means mining alone.
    #[serde(default)]
    mine_pool: String,
    /// The name of a network the wallet has chosen that has not started: its
    /// first block's text is not published yet, so it has no identity to put
    /// in `network`. The built-in node waits for the text and then moves the
    /// wallet there (see `await_start`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    awaiting: Option<String>,
}

pub fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings { node: DEFAULT_NODE.into(), explorer: String::new(), network: None, awaiting: None, builtin_node: true, light: false, light_servers: Vec::new(), mine_cpu: true, mine_threads: 0, mine_gpu: false, mine_pool: String::new() }
    }
}

/// The node inside the wallet.
pub enum BuiltIn {
    Off,
    Starting,
    Running(mining::Embedded),
    /// Light mode: headers only (see `light.rs`).
    Light(eonproof::lightnode::LightHandle),
    Failed(String),
}

pub const NODE_STARTING: &str = "The built-in node is starting.";

pub struct Unlocked {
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
    /// The secret this account's keys are derived from, if the wallet has a
    /// recovery phrase: `seed::account_secret` of the two fields below.
    seed: Option<Entropy>,
    /// The master secret behind the recovery phrase.
    master: Option<Entropy>,
    /// Which account of the phrase this is, from 0.
    account: u32,
    /// Other wallets on this device already checked for coming from the same
    /// phrase, by address: deriving a key to compare is not free.
    kin: HashMap<String, bool>,
    /// Accounts of this phrase found on the chain and added since the wallet was opened, by name.
    found: Vec<String>,
    /// A registered key already searched for in vain, so the search is not repeated on every refresh.
    searched: Option<String>,
    last_activity: LastActivity,
}

/// When the user last did something, read off two clocks.
///
/// The first only ever goes forwards, but on macOS and Linux it stands still
/// while the computer is asleep: by it alone, a laptop closed for an hour and
/// opened again has been idle for no time at all. The second is the time of
/// day, which goes on through sleep but can be set, forwards or back. The
/// wallet has been idle for the longer of the two, so setting the clock back
/// cannot keep it open, and time asleep counts. A clock set forwards (a
/// correction, a change made by hand) can lock the wallet early; that way
/// round costs the password once.
#[derive(Clone, Copy)]
struct LastActivity {
    steady: Instant,
    wall: SystemTime,
}

impl LastActivity {
    fn now() -> LastActivity {
        LastActivity { steady: Instant::now(), wall: SystemTime::now() }
    }

    fn idle(&self) -> Duration {
        // A time of day before the one noted means the clock was set back: it says nothing, and the other clock decides.
        let by_wall = SystemTime::now().duration_since(self.wall).unwrap_or(Duration::ZERO);
        self.steady.elapsed().max(by_wall)
    }
}

impl Unlocked {
    /// `phrase` is the master secret and the number of this account under it.
    fn open(name: String, keys: Vec<(u32, Wallet)>, phrase: Option<(Entropy, u32)>) -> Reply<Unlocked> {
        let account = phrase.as_ref().map_or(0, |(_, account)| *account);
        let seed = phrase.as_ref().map(|(master, account)| seed::account_secret(master, *account));
        let master = phrase.map(|(master, _)| master);
        let (numbers, keys): (Vec<u32>, Vec<Wallet>) = keys.into_iter().unzip();
        let digests = keys.iter().map(digest_of).collect::<Reply<Vec<_>>>()?;
        let address = keys.first().ok_or("internal error: wallet without a key")?.address;
        // Offline, assume the newest key: after a completed change it is the right one.
        Ok(Unlocked { name, address, active: keys.len() - 1, keys, numbers, digests, seed, master, account, kin: HashMap::new(), found: Vec::new(), searched: None, last_activity: LastActivity::now() })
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

pub const KEY_MISSING: &str = "This account now signs with a key that is not in this wallet. Its key was changed somewhere else; \
                           open the wallet that made the change.";

pub fn digest_of(wallet: &Wallet) -> Reply<String> {
    Ok(wallet.key.public_key().map_err(|e| e.to_string())?.digest().to_string())
}

pub struct Inner {
    settings: Settings,
    unlocked: Option<Unlocked>,
    builtin: BuiltIn,
    /// Which start of the built-in node is under way, counted from 1. A start that finishes after it was called off
    /// and another begun is told from the present one by this.
    builtin_start: u64,
    /// Set while mining. Mining goes on when the wallet locks: it needs the address, not the key.
    mining: Option<mining::Mining>,
    /// A wallet that only ever runs in light mode (a phone): the settings cannot say otherwise.
    light_only: bool,
    /// Where to say that the wallet has locked itself; see `App::tells_when_locked`.
    tell_locked: Option<mpsc::Sender<()>>,
}

impl Inner {
    fn new(settings: Settings) -> Inner {
        Inner { settings, unlocked: None, builtin: BuiltIn::Off, builtin_start: 0, mining: None, light_only: false, tell_locked: None }
    }
}

pub struct App {
    dir: PathBuf,
    inner: Arc<Mutex<Inner>>,
    /// Held by whichever start or stop of the built-in node is at work on the wallet's data folder; see `start_in_turn`.
    builtin_turn: Arc<Mutex<()>>,
}

pub type Reply<T> = Result<T, String>;

impl App {
    /// Gives a message each time the wallet locks itself for want of activity, so that a window can stop showing what
    /// was open without having to ask. Not for a lock the user asked for: whoever asked knows. One listener at a time,
    /// the last to call this; the messages end when the wallet's state is gone.
    pub fn tells_when_locked(&self) -> Reply<mpsc::Receiver<()>> {
        let (tell, told) = mpsc::channel();
        self.lock()?.tell_locked = Some(tell);
        Ok(told)
    }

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
        save_settings_in(&self.dir, settings)
    }
}

fn save_settings_in(dir: &std::path::Path, settings: &Settings) -> Reply<()> {
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    let path = dir.join("settings.json");
    let tmp = dir.join("settings.json.tmp");
    std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &path)).map_err(|e| format!("cannot save settings: {e}"))
}

impl Inner {
    /// Locks the wallet if it has been idle too long. Dropping the wallet
    /// wipes the key from memory.
    fn expire(&mut self) {
        if self.unlocked.as_ref().is_some_and(|u| u.last_activity.idle() >= AUTO_LOCK) {
            self.unlocked = None;
            // Sending never waits, so whoever listens cannot hold up the lock. If nobody does any more, there is nobody to tell.
            if let Some(tell) = &self.tell_locked {
                let _ = tell.send(());
            }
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
            BuiltIn::Off | BuiltIn::Starting => Err(match self.awaited() {
                Some(known) => waiting_for(known),
                None => NODE_STARTING.into(),
            }),
        }
    }

    /// The network whose start this wallet's built-in node is waiting for, if it is.
    fn awaited(&self) -> Option<&'static networks::Known> {
        if !self.settings.builtin_node {
            return None;
        }
        networks::by_name(self.settings.awaiting.as_deref()?).ok().filter(|known| known.awaits_start())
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

pub fn parse_socket(text: &str, what: &str) -> Reply<SocketAddr> {
    text.trim().parse().map_err(|_| format!("The {what} address must look like 127.0.0.1:8645 (an IP address and a port)."))
}

pub fn scheme_note(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::HybridEd25519MlDsa65 => "Recommended. Two signatures on every payment; safe unless both kinds of mathematics are broken.",
        Scheme::MlDsa65 => "Lattice-based, NIST security category 3.",
        Scheme::MlDsa87 => "Lattice-based, NIST security category 5.",
        Scheme::SlhDsaShake192s => "Hash-based: it relies on no lattices. Larger fees and slower to sign, and the software behind it has had less review than the others.",
        Scheme::SlhDsaShake256s => "Hash-based, category 5. The largest fees, and the software behind it has had less review than the others.",
    }
}

#[derive(Serialize, Debug)]
pub struct SchemeInfo {
    name: &'static str,
    note: &'static str,
    recommended: bool,
}

#[derive(Serialize, Debug)]
pub struct WalletEntry {
    name: String,
    address: String,
    scheme: &'static str,
    /// Which account of its recovery phrase the wallet says it is, from 0.
    account: u32,
}

#[derive(Serialize, Clone, Debug)]
pub struct Session {
    name: String,
    address: String,
    scheme: &'static str,
    /// False for a wallet made from a bare key file: it has no recovery
    /// phrase, and only a copy of its files can restore it.
    has_phrase: bool,
    /// Seconds of inactivity left before the wallet locks itself.
    locks_in_secs: u64,
    /// Which account of its recovery phrase this is, from 0.
    account: u32,
}

impl Unlocked {
    fn session(&self) -> Session {
        Session {
            name: self.name.clone(),
            address: self.address.to_string(),
            scheme: self.keys[self.active].key.scheme().name(),
            has_phrase: self.seed.is_some(),
            locks_in_secs: AUTO_LOCK.saturating_sub(self.last_activity.idle()).as_secs(),
            account: self.account,
        }
    }
}

// ---------------------------------------------------------------- what the interface may ask

pub fn schemes() -> Vec<SchemeInfo> {
    Scheme::ALL.iter().map(|s| SchemeInfo { name: s.name(), note: scheme_note(*s), recommended: *s == Scheme::DEFAULT }).collect()
}

pub fn list_wallets_impl(app: &App) -> Reply<Vec<WalletEntry>> {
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
            let account = app.seed_path(name).ok().and_then(|path| seed::account_of(&path).ok()).unwrap_or(0);
            found.push(WalletEntry { name: name.to_string(), address: info.address.to_string(), scheme: info.scheme.name(), account });
        }
    }
    found.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(found)
}

/// Where wallet files are kept, so the user can back them up.
pub fn wallet_folder(app: &App) -> String {
    app.wallets_dir().display().to_string()
}

/// Checks a new wallet's name and password; returns where its key file goes.
pub fn new_wallet_path(app: &App, name: &str, password: &str) -> Reply<PathBuf> {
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

/// Saves account `account` of master secret `entropy` as wallet `name`,
/// without opening it. Returns its first key.
fn save_wallet(app: &App, name: &str, password: &str, entropy: &Entropy, scheme: Scheme, path: &std::path::Path, account: u32) -> Reply<Wallet> {
    let key = seed::derive_key(&seed::account_secret(entropy, account), scheme, 0)?;
    let wallet = Wallet { address: key.public_key().map_err(|e| e.to_string())?.address(), key };
    let seed_path = app.seed_path(name)?;
    seed::save_account(&seed_path, password, DEFAULT_KDF_ITERATIONS, entropy, &wallet.address, account)?;
    let saved = wallet.save_new(path, password, DEFAULT_KDF_ITERATIONS).and_then(|()| {
        // Read both back before telling the user the wallet exists: one that cannot be reopened is worse than none.
        let reopened = Wallet::load(path, password)?;
        let (stored, number) = seed::load_account(&seed_path, password, &reopened.address)?;
        if *stored != **entropy || number != account {
            return Err("the recovery phrase did not read back as it was saved".to_string());
        }
        Ok(reopened)
    });
    saved.inspect_err(|_| {
        // Nothing has been shown to the user yet, so the half-made wallet can go.
        let _ = std::fs::remove_file(&seed_path);
        let _ = std::fs::remove_file(path);
    })
}

/// Saves a wallet made from master secret `entropy` and opens it.
pub fn install_wallet(app: &App, name: String, password: &str, entropy: Entropy, scheme: Scheme, path: PathBuf) -> Reply<Session> {
    install_account(app, name, password, entropy, scheme, path, 0)
}

/// The same for account number `account` of the phrase.
fn install_account(app: &App, name: String, password: &str, entropy: Entropy, scheme: Scheme, path: PathBuf, account: u32) -> Reply<Session> {
    let wallet = save_wallet(app, &name, password, &entropy, scheme, &path, account)?;
    let unlocked = Unlocked::open(name, vec![(0, wallet)], Some((entropy, account)))?;
    let session = unlocked.session();
    app.lock()?.unlocked = Some(unlocked);
    Ok(session)
}

pub fn create_wallet_impl(app: &App, name: String, password: String, scheme: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let path = new_wallet_path(app, &name, &password)?;
    let scheme = Scheme::from_name(&scheme).ok_or("Unknown signature scheme.")?;
    install_wallet(app, name, &password, seed::new_entropy()?, scheme, path)
}

#[derive(Serialize, Debug)]
pub struct Candidate {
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
pub fn recovery_candidates_impl(app: &App, phrase: String) -> Reply<Vec<Candidate>> {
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
pub fn recover_wallet_impl(app: &App, name: String, phrase: String, password: String, scheme: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let phrase = Zeroizing::new(phrase);
    let entropy = seed::from_phrase(&phrase)?;
    let scheme = Scheme::from_name(&scheme).ok_or("Unknown signature scheme.")?;
    let path = new_wallet_path(app, &name, &password)?;
    let session = install_wallet(app, name.clone(), &password, entropy, scheme, path)?;
    // The phrase may stand behind more accounts than the first. Look for them
    // now if a node answers, and keep looking while the node catches up.
    let _ = find_beside(app, &password, &name);
    if cfg!(not(test)) {
        search_in_background(app, password, name);
    }
    Ok(session)
}

/// The recovery phrase of the open wallet. Asks for the password again:
/// whoever reads the phrase owns the coins.
pub fn reveal_phrase_impl(app: &App, password: String) -> Reply<String> {
    let password = Zeroizing::new(password);
    let (name, address) = {
        let mut inner = app.lock()?;
        let unlocked = inner.unlocked()?;
        unlocked.last_activity = LastActivity::now();
        (unlocked.name.clone(), unlocked.address)
    };
    let path = app.seed_path(&name)?;
    if !path.exists() {
        return Err("This wallet has no recovery phrase. It was made from a key file; keep a copy of the wallet folder instead.".into());
    }
    let (entropy, _) = seed::load_account(&path, &password, &address).map_err(|e| {
        if e.contains("wrong password") { "That password does not open this wallet.".to_string() } else { e }
    })?;
    Ok(seed::to_phrase(&entropy).to_string())
}

pub fn unlock_impl(app: &App, name: String, password: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let keys = app.open_keys(&name, &password)?;
    let seed_path = app.seed_path(&name)?;
    let seed = if seed_path.exists() { Some(seed::load_account(&seed_path, &password, &keys[0].1.address)?) } else { None };
    let unlocked = Unlocked::open(name, keys, seed)?;
    let session = unlocked.session();
    app.lock()?.unlocked = Some(unlocked);
    Ok(session)
}

/// Every file of wallet `name`: its first key, its recovery phrase if it has one, and any later keys.
fn files_of(app: &App, name: &str) -> Reply<Vec<PathBuf>> {
    let mut files = vec![app.wallet_path(name)?];
    let seed = app.seed_path(name)?;
    if seed.exists() {
        files.push(seed);
    }
    files.extend(app.later_key_files(name).into_iter().map(|(_, path)| path));
    Ok(files)
}

/// Gives the open wallet another name. Only its files' names change; the
/// address, keys and password stay as they are.
pub fn rename_wallet_impl(app: &App, new_name: String) -> Reply<Session> {
    let mut inner = app.lock()?;
    let old = inner.unlocked()?.name.clone();
    if new_name == old {
        return Ok(inner.unlocked()?.session());
    }
    if app.wallet_path(&new_name)?.exists() || app.seed_path(&new_name)?.exists() || !app.later_key_files(&new_name).is_empty() {
        return Err(format!("A wallet named \"{new_name}\" already exists."));
    }
    let mut moves = Vec::new();
    for from in files_of(app, &old)? {
        let file = from.file_name().and_then(|f| f.to_str()).ok_or("a wallet file has an unreadable name")?;
        let rest = file.strip_prefix(old.as_str()).ok_or("a wallet file has an unexpected name")?;
        let to = from.with_file_name(format!("{new_name}{rest}"));
        moves.push((from, to));
    }
    // All of the files or none: a wallet separated from one of its keys could not spend.
    for (done, (from, to)) in moves.iter().enumerate() {
        if let Err(e) = std::fs::rename(from, to) {
            for (from, to) in moves[..done].iter().rev() {
                let _ = std::fs::rename(to, from);
            }
            return Err(format!("The wallet could not be renamed: {e}"));
        }
    }
    let unlocked = inner.unlocked()?;
    unlocked.name = new_name;
    unlocked.last_activity = LastActivity::now();
    Ok(unlocked.session())
}

/// Removes a wallet's files from this device: the open wallet, which is
/// then locked, or with `name` another one, which leaves the open wallet as
/// it is. Asks for the password of the wallet being removed: afterwards only
/// the recovery phrase (or a copy of the files) can bring it back. Nothing
/// on the chain changes.
pub fn remove_wallet_impl(app: &App, password: String, name: String) -> Reply<()> {
    let password = Zeroizing::new(password);
    let mut inner = app.lock()?;
    let open = inner.unlocked()?.name.clone();
    let name = if name.is_empty() { open.clone() } else { name };
    app.open_keys(&name, &password)?;
    let files = files_of(app, &name)?;
    if name == open {
        inner.unlocked = None;
    } else {
        inner.unlocked()?.last_activity = LastActivity::now();
    }
    // The first key last: while it is there the wallet is still listed, so a failure part-way can be seen and retried.
    for path in files.iter().rev() {
        std::fs::remove_file(path).map_err(|e| format!("The wallet could not be removed completely ({}): {e}", path.display()))?;
    }
    Ok(())
}

// ---------------------------------------------------------------- accounts of one phrase

const NO_PHRASE: &str = "This wallet has no recovery phrase, so it holds one account only.";

#[derive(Serialize, Debug)]
pub struct AccountEntry {
    name: String,
    address: String,
    scheme: &'static str,
    /// Which account of its recovery phrase it is, from 0.
    account: u32,
    /// The wallet that is open.
    current: bool,
    /// True when it comes from the same recovery phrase as the open wallet,
    /// and so can be switched to without its password.
    same_phrase: bool,
}

/// True when wallet `entry` on this device is an account of `master`: the
/// key the phrase gives for that account is the key in the wallet's file.
fn is_kin(app: &App, master: &Entropy, entry: &WalletEntry) -> bool {
    let Some(scheme) = Scheme::from_name(entry.scheme) else { return false };
    let Ok(info) = app.wallet_path(&entry.name).and_then(|path| Wallet::info(&path)) else { return false };
    seed::derive_key(&seed::account_secret(master, entry.account), scheme, 0)
        .ok()
        .and_then(|key| key.public_key().ok())
        .is_some_and(|public| public.address() == info.address && public.digest() == info.public_key.digest())
}

/// Every wallet on this device, saying which are accounts of the open
/// wallet's recovery phrase.
pub fn accounts_impl(app: &App) -> Reply<Vec<AccountEntry>> {
    let entries = list_wallets_impl(app)?;
    let mut inner = app.lock()?;
    let unlocked = inner.unlocked()?;
    let mut found = Vec::new();
    for entry in entries {
        let current = entry.name == unlocked.name;
        let same_phrase = current
            || match (&unlocked.master, unlocked.kin.get(&entry.address)) {
                (None, _) => false,
                (Some(_), Some(known)) => *known,
                (Some(master), None) => {
                    let kin = is_kin(app, master, &entry);
                    unlocked.kin.insert(entry.address.clone(), kin);
                    kin
                }
            };
        found.push(AccountEntry { name: entry.name, address: entry.address, scheme: entry.scheme, account: entry.account, current, same_phrase });
    }
    Ok(found)
}

/// Opens another account of the open wallet's recovery phrase in its place.
/// No password is asked: the phrase already in memory gives that account's
/// keys, and a wallet from any other phrase is refused.
pub fn switch_account_impl(app: &App, name: String) -> Reply<Session> {
    let entry = list_wallets_impl(app)?.into_iter().find(|w| w.name == name).ok_or("There is no such wallet on this device.")?;
    let mut inner = app.lock()?;
    let unlocked = inner.unlocked()?;
    if unlocked.name == name {
        return Ok(unlocked.session());
    }
    let master = unlocked.master.clone().ok_or(NO_PHRASE)?;
    if !is_kin(app, &master, &entry) {
        return Err("That wallet comes from a different recovery phrase. Unlock it with its own password.".into());
    }
    let scheme = Scheme::from_name(entry.scheme).ok_or("Unknown signature scheme.")?;
    let secret = seed::account_secret(&master, entry.account);
    let first = seed::derive_key(&secret, scheme, 0)?;
    let address = first.public_key().map_err(|e| e.to_string())?.address();
    let mut keys = vec![(0, Wallet { address, key: first })];
    for (number, path) in app.later_key_files(&name) {
        // Later keys come from the phrase as well. One whose file does not hold
        // the key the phrase gives was made some other way, and needs the password.
        let info = Wallet::info(&path)?;
        let key = seed::derive_key(&secret, info.scheme, number - 1)?;
        if key.public_key().map_err(|e| e.to_string())?.digest() != info.public_key.digest() {
            return Err("One of that wallet's keys does not come from the recovery phrase. Unlock it with its password.".into());
        }
        keys.push((number - 1, Wallet { address, key }));
    }
    let mut next = Unlocked::open(name, keys, Some((master, entry.account)))?;
    next.kin = std::mem::take(&mut unlocked.kin);
    next.found = std::mem::take(&mut unlocked.found);
    let session = next.session();
    inner.unlocked = Some(next);
    Ok(session)
}

/// The scheme wallet `name`'s address was made with, and the account numbers
/// of that scheme held on this device under phrase `master`.
fn family(app: &App, name: &str, master: &Entropy) -> Reply<(Scheme, Vec<u32>)> {
    let scheme = Wallet::info(&app.wallet_path(name)?)?.scheme;
    let held = list_wallets_impl(app)?.iter().filter(|entry| entry.scheme == scheme.name() && is_kin(app, master, entry)).map(|entry| entry.account).collect();
    Ok((scheme, held))
}

/// Adds the next account of the open wallet's recovery phrase, as wallet
/// `name`, and opens it. It has its own address; the phrase and the password
/// are the ones the open wallet already has, so there is nothing new to write down.
pub fn add_account_impl(app: &App, name: String, password: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let (master, scheme, next) = {
        let mut inner = app.lock()?;
        let unlocked = inner.unlocked()?;
        let master = unlocked.master.clone().ok_or(NO_PHRASE)?;
        // The new files are locked with the password given, so it must be the one this wallet already opens with.
        Wallet::load(&app.wallet_path(&unlocked.name)?, &password).map_err(|e| {
            if e.contains("wrong password") { "That password does not open this wallet.".to_string() } else { e }
        })?;
        let (scheme, held) = family(app, &unlocked.name, &master)?;
        let next = held.iter().max().map_or(1, |n| n + 1);
        (master, scheme, next)
    };
    let path = new_wallet_path(app, &name, &password)?;
    install_account(app, name, &password, master, scheme, path, next)
}

/// A name for account `account` beside wallet `base` that nothing on this device uses.
fn account_name(app: &App, base: &str, account: u32) -> Reply<String> {
    let base: String = base.chars().take(26).collect();
    let base = base.trim_end();
    for number in account + 1..account + 1000 {
        let name = format!("{base} {number}");
        if !app.wallet_path(&name)?.exists() && !app.seed_path(&name)?.exists() {
            return Ok(name);
        }
    }
    Err("No free name was found for the account.".into())
}

/// Looks on the chain for accounts of the open wallet's recovery phrase that
/// this device does not hold yet, and adds each one found. Accounts are
/// tried in order and the search ends after `ACCOUNT_GAP` unused ones in a
/// row. The open wallet stays open. Returns the names added.
pub fn find_accounts_impl(app: &App, password: String) -> Reply<Vec<String>> {
    let name = app.lock()?.unlocked()?.name.clone();
    find_beside(app, &Zeroizing::new(password), &name)
}

/// The search, for the phrase of wallet `beside`, which must be an account
/// of the phrase that is open and must open with `password`. New accounts
/// are named after it.
fn find_beside(app: &App, password: &str, beside: &str) -> Reply<Vec<String>> {
    let (master, scheme, held, node) = {
        let mut inner = app.lock()?;
        let node = inner.node()?;
        let unlocked = inner.unlocked()?;
        let master = unlocked.master.clone().ok_or(NO_PHRASE)?;
        let entry = list_wallets_impl(app)?.into_iter().find(|w| w.name == beside).ok_or("There is no such wallet on this device.")?;
        if !is_kin(app, &master, &entry) {
            return Err("That wallet comes from a different recovery phrase.".into());
        }
        Wallet::load(&app.wallet_path(beside)?, password).map_err(|e| {
            if e.contains("wrong password") { "That password does not open this wallet.".to_string() } else { e }
        })?;
        let (scheme, held) = family(app, beside, &master)?;
        (master, scheme, held, node)
    };
    let mut added = Vec::new();
    let mut unused = 0;
    let mut account = 0;
    while unused < ACCOUNT_GAP {
        account += 1;
        if held.contains(&account) {
            unused = 0;
            continue;
        }
        let address = seed::derive_key(&seed::account_secret(&master, account), scheme, 0)?.public_key().map_err(|e| e.to_string())?.address();
        // An account that cannot be asked about ends the search with an error, not with "unused".
        let state = client::call(node, "GET", &format!("/account/{address}"), "")?;
        let used = state["balance"].as_u64().unwrap_or(0) > 0 || state["next_nonce"].as_u64().unwrap_or(0) > 0 || state["key_known"].as_bool().unwrap_or(false);
        if !used {
            unused += 1;
            continue;
        }
        unused = 0;
        let name = account_name(app, beside, account)?;
        let path = new_wallet_path(app, &name, password)?;
        save_wallet(app, &name, password, &master, scheme, &path, account)?;
        added.push(name);
    }
    // Remembered while this phrase stays open, so the interface can say what turned up.
    if let Some(unlocked) = app.lock()?.unlocked.as_mut().filter(|u| u.master.as_deref() == Some(&*master)) {
        unlocked.found.extend(added.iter().cloned());
    }
    Ok(added)
}

/// How often a restored wallet looks again for its other accounts, and for how long.
const SEARCH_EVERY: Duration = Duration::from_secs(30);
const SEARCH_FOR: Duration = Duration::from_secs(6 * 3600);

/// One round of the search that follows a restore. Returns false when there
/// is no point in another: the phrase is no longer open, or the node has
/// caught up with the chain and has been asked.
fn search_round(app: &App, password: &str, beside: &str, master: &Entropy, last_height: &mut Option<u64>) -> bool {
    let node = {
        let Ok(mut inner) = app.lock() else { return false };
        match inner.unlocked() {
            Ok(unlocked) if unlocked.master.as_deref() == Some(&**master) => {}
            _ => return false,
        }
        inner.node().ok()
    };
    // A node that is still starting, or that nothing can be asked of yet, is tried again.
    let Some(status) = node.and_then(|node| client::call(node, "GET", "/status", "").ok()) else { return true };
    let height = status["height"].as_u64().unwrap_or(0);
    let connected = status["peers"].as_u64().unwrap_or(0) > 0;
    if find_beside(app, password, beside).is_err() {
        return true;
    }
    // A node still downloading the chain gains many blocks between rounds, and
    // may not know of an account yet. One that has stopped gaining has been asked properly.
    let settled = connected && last_height.is_some_and(|before| height <= before.saturating_add(2));
    *last_height = Some(height);
    !settled
}

/// After a restore: keeps looking for the phrase's other accounts until the
/// node has caught up, because a node that is still starting or still
/// downloading the chain cannot say which accounts were used. The password
/// is held for that long, in memory that is wiped, by a process that already
/// holds the phrase itself; it is dropped as soon as the search ends or the
/// wallet locks.
fn search_in_background(app: &App, password: Zeroizing<String>, beside: String) {
    let Some(master) = app.lock().ok().and_then(|inner| inner.unlocked.as_ref().and_then(|u| u.master.clone())) else { return };
    let app = App { dir: app.dir.clone(), inner: app.inner.clone(), builtin_turn: app.builtin_turn.clone() };
    let _ = std::thread::Builder::new().name("account search".into()).spawn(move || {
        let started = Instant::now();
        let mut last_height = None;
        while started.elapsed() < SEARCH_FOR {
            std::thread::sleep(SEARCH_EVERY);
            if !search_round(&app, &password, &beside, &master, &mut last_height) {
                break;
            }
        }
    });
}

pub fn lock_wallet_impl(app: &App) -> Reply<()> {
    app.lock()?.unlocked = None;
    Ok(())
}

/// Locks the wallet once it has been idle too long, without waiting to be asked anything. The window asks for the
/// session every few seconds, which locks it too, but a window that is hidden may be slowed or stopped by the system,
/// and the key should not stay in memory until it is shown again. Ends when the wallet's state is gone.
fn lock_when_idle(inner: Weak<Mutex<Inner>>) {
    let watch = move || {
        loop {
            std::thread::sleep(IDLE_CHECK);
            let Some(inner) = inner.upgrade() else { return };
            let Ok(mut inner) = inner.lock() else { return };
            inner.expire();
        }
    };
    // Without the thread the wallet still locks when it is next asked anything, as it did before there was one.
    let _ = std::thread::Builder::new().name("auto-lock".into()).spawn(watch);
}

/// The open wallet, if any. Also where the idle timer is enforced.
pub fn session_impl(app: &App) -> Reply<Option<Session>> {
    let mut inner = app.lock()?;
    inner.expire();
    Ok(inner.unlocked.as_ref().map(Unlocked::session))
}

/// Called when the user does something in the window; restarts the idle timer.
pub fn activity_impl(app: &App) -> Reply<()> {
    let mut inner = app.lock()?;
    inner.expire();
    if let Some(unlocked) = inner.unlocked.as_mut() {
        unlocked.last_activity = LastActivity::now();
    }
    Ok(())
}

pub fn get_settings_impl(app: &App) -> Reply<Settings> {
    Ok(app.lock()?.settings.clone())
}

pub fn set_settings_impl(app: &App, node: String, explorer: String, builtin_node: bool, light: bool) -> Reply<Settings> {
    let node = parse_socket(&node, "node")?.to_string();
    let explorer = if explorer.trim().is_empty() { String::new() } else { parse_socket(&explorer, "explorer")?.to_string() };
    let (settings, changed) = {
        let mut inner = app.lock()?;
        let (builtin_node, light) = if inner.light_only { (true, true) } else { (builtin_node, light) };
        let changed = inner.settings.light != light;
        // Only the built-in node waits for a network to start. Turned off, the wait is over: left
        // standing, it would move the wallet off whatever network its owner's node had put it on since.
        let awaiting = if builtin_node { inner.settings.awaiting.clone() } else { None };
        let settings = Settings { node, explorer, builtin_node, light, awaiting, ..inner.settings.clone() };
        app.save_settings(&settings)?;
        inner.settings = settings.clone();
        (settings, changed)
    };
    // Moving between keeping the chain and keeping only headers means stopping one and starting the other.
    if changed || !settings.builtin_node {
        stop_builtin(app);
    }
    if settings.builtin_node {
        start_builtin(app);
    }
    Ok(settings)
}

/// The most servers a wallet in light mode asks.
pub const MAX_LIGHT_SERVERS: usize = 8;

/// One server for light mode, as its owner typed it, in the form it is kept in.
///
/// It must be reached over HTTPS, so nobody between the wallet and the server
/// sees which addresses the wallet asks about; plain HTTP is accepted only
/// for a node on this same device.
fn light_server(typed: &str) -> Reply<String> {
    let typed = typed.trim().trim_end_matches('/');
    let (secure, rest) = match (typed.strip_prefix("https://"), typed.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return Err(format!("\"{typed}\" is not a web address. A server's address begins with https://")),
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.rsplit_once(':').map_or(authority, |(host, _)| host),
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':' | '[' | ']');
    if host.is_empty() || authority.contains('@') || !rest.chars().all(plain) || typed.len() > 200 {
        return Err(format!("\"{typed}\" is not a server's address."));
    }
    if !secure && !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return Err(format!("\"{typed}\" would be asked without encryption. Use an https:// address; http:// is only for a node on this device."));
    }
    Ok(typed.to_string())
}

/// Sets the servers light mode asks; an empty list goes back to the network's
/// public server. Light mode restarts with them if it is running.
pub fn set_light_servers_impl(app: &App, servers: Vec<String>) -> Reply<Settings> {
    let mut kept: Vec<String> = Vec::new();
    for typed in servers.iter().filter(|s| !s.trim().is_empty()) {
        let server = light_server(typed)?;
        if !kept.contains(&server) {
            kept.push(server);
        }
    }
    if kept.len() > MAX_LIGHT_SERVERS {
        return Err(format!("At most {MAX_LIGHT_SERVERS} servers."));
    }
    let (settings, restart) = {
        let mut inner = app.lock()?;
        let changed = inner.settings.light_servers != kept;
        let settings = Settings { light_servers: kept, ..inner.settings.clone() };
        app.save_settings(&settings)?;
        inner.settings = settings.clone();
        (settings, changed && inner.settings.builtin_node && inner.settings.light)
    };
    if restart {
        stop_builtin(app);
        start_builtin(app);
    }
    Ok(settings)
}

/// Starts the node inside the wallet, if it should run and is not running.
/// Returns at once; the node comes up in the background.
pub fn start_builtin(app: &App) {
    let (network, awaiting, light, servers, start) = {
        let Ok(mut inner) = app.lock() else { return };
        if !inner.settings.builtin_node || matches!(inner.builtin, BuiltIn::Starting | BuiltIn::Running(_) | BuiltIn::Light(_)) {
            return;
        }
        inner.builtin = BuiltIn::Starting;
        inner.builtin_start += 1;
        // A wallet that has never chosen starts on the network a new wallet belongs on. If that one
        // has no first block in this build, the choice is written down so that the wait is shown.
        if inner.settings.network.is_none() && inner.settings.awaiting.is_none() && first_network().awaits_start() {
            let settings = Settings { awaiting: Some(first_network().name.into()), ..inner.settings.clone() };
            if app.save_settings(&settings).is_ok() {
                inner.settings = settings;
            }
        }
        (inner.settings.network.clone(), inner.settings.awaiting.clone(), inner.settings.light, inner.settings.light_servers.clone(), inner.builtin_start)
    };
    let (shared, turn, dir) = (app.inner.clone(), app.builtin_turn.clone(), app.dir.clone());
    let waiting = shared.clone();
    let open = move || {
        // A network chosen before it started: wait for the text of its first block, then move there.
        if let Some(known) = awaiting.as_deref().and_then(|name| networks::by_name(name).ok()) {
            let _ = known.spec().announce();
            let wanted = || waiting.lock().is_ok_and(|inner| matches!(inner.builtin, BuiltIn::Starting) && inner.builtin_start == start);
            let fetch = |rules: &eonproof::start::Start| eonproof::start::fetch(&rules.urls, Duration::from_secs(5), |signed| rules.text(signed)).0;
            if !await_start(known, &dir.join("node").join(known.name), &wanted, &fetch, Duration::from_secs(1)) {
                return Err("The wait for the network to start was called off.".into());
            }
            settle(&waiting, &dir, known, start)?;
        }
        // The network this wallet has been using; a new wallet starts on the first one.
        let pinned = if awaiting.is_some() { waiting.lock().ok().and_then(|inner| inner.settings.network.clone()) } else { network.clone() };
        let known = match &pinned {
            None => Some(first_network()),
            Some(pinned) => networks::by_identity(&pinned.genesis, pinned.chain_id).or_else(|| {
                // The wallet is on a network this build knows only with its first block's text, and
                // the copy of the text kept here is gone. It is fetched again, and counts only if it
                // gives the network the wallet was on.
                let known = networks::KNOWN.iter().find(|known| known.awaits_start() && known.spec().chain_id == pinned.chain_id)?;
                let wanted = || waiting.lock().is_ok_and(|inner| matches!(inner.builtin, BuiltIn::Starting) && inner.builtin_start == start);
                let fetch = |rules: &eonproof::start::Start| eonproof::start::fetch(&rules.urls, Duration::from_secs(5), |signed| rules.text(signed)).0;
                await_start(known, &dir.join("node").join(known.name), &wanted, &fetch, Duration::from_secs(1));
                networks::by_identity(&pinned.genesis, pinned.chain_id)
            }),
        };
        match known {
            Some(known) if light => light::start(&dir, known, &servers).map(BuiltIn::Light),
            Some(known) => mining::Embedded::start(&dir, known).map(BuiltIn::Running),
            None => Err("This wallet has been using a private network, which the built-in node cannot join. \
                         Turn the built-in node off in Settings and give the address of your own node."
                .into()),
        }
    };
    let begin = move || start_in_turn(&turn, &shared, start, open);
    if std::thread::Builder::new().name("built-in node".into()).spawn(begin).is_err() {
        if let Ok(mut inner) = app.lock() {
            inner.builtin = BuiltIn::Failed("The built-in node could not start.".into());
        }
    }
}

/// The network a wallet that has never chosen is put on: the one whose coins
/// have value, from the moment it starts; until then the first test network.
pub fn first_network() -> &'static networks::Known {
    let now = eonproof::node::unix_now();
    networks::KNOWN.iter().find(|known| !known.test && now >= known.start_time()).unwrap_or(&networks::KNOWN[0])
}

/// What the wallet says while its built-in node waits for `known` to start.
fn waiting_for(known: &networks::Known) -> String {
    if eonproof::node::unix_now() < known.start_time() {
        format!("{} has not started yet. The wallet is waiting and will connect by itself when it does.", known.title)
    } else {
        format!("{} is starting. The wallet is fetching the text of its first block and will connect by itself.", known.title)
    }
}

/// Waits until `known` has its first block's text: kept in `folder` from an
/// earlier run, or fetched (`fetch`) from where the network publishes it,
/// asked again as `start::ask_again_in` says. The text is checked against the
/// network's own settings whoever sent it, and kept in `folder` once taken.
/// Gives up, with false, as soon as `wanted` says the wait was called off;
/// `step` is how often that is looked at while nothing else is happening.
pub fn await_start(
    known: &networks::Known,
    folder: &std::path::Path,
    wanted: &dyn Fn() -> bool,
    fetch: &dyn Fn(&eonproof::start::Start) -> Option<eonproof::message::SignedMessage>,
    step: Duration,
) -> bool {
    loop {
        // A file that does not pass is not this network's text, however it got there.
        if let Some(kept) = eonproof::start::saved(folder) {
            let _ = known.learn(&kept);
        }
        let Some(rules) = known.start_rules() else { return true };
        if !wanted() {
            return false;
        }
        if let Some(signed) = fetch(&rules)
            && known.learn(&signed).is_ok()
        {
            let _ = eonproof::start::save(folder, &signed);
            return true;
        }
        let pause = Duration::from_secs(eonproof::start::ask_again_in(known.start_time(), eonproof::node::unix_now()));
        let until = Instant::now() + pause;
        while Instant::now() < until {
            if !wanted() {
                return false;
            }
            std::thread::sleep(step.min(pause));
        }
    }
}

/// Takes the signed text a node gives in its status (`start`), if a network
/// this build knows by that chain id is still without its first block here,
/// and keeps it in that network's folder. The node's word counts for nothing:
/// `learn` takes only a text signed as the network's own settings require.
pub fn learn_from(dir: &std::path::Path, status: &Value, chain_id: u32) {
    learn_from_among(networks::KNOWN.iter(), dir, status, chain_id);
}

/// `learn_from`, for the networks given.
pub fn learn_from_among<'a>(mut among: impl Iterator<Item = &'a networks::Known>, dir: &std::path::Path, status: &Value, chain_id: u32) {
    let Some(known) = among.find(|known| known.awaits_start() && known.spec().chain_id == chain_id) else { return };
    let Ok(signed) = serde_json::from_value::<eonproof::message::SignedMessage>(status["start"].clone()) else { return };
    if known.learn(&signed).is_ok() {
        let _ = eonproof::start::save(&dir.join("node").join(known.name), &signed);
    }
}

/// Moves the wallet to `known`, which it was waiting for and which now has
/// its first block, if start number `start` is still the one wanted.
fn settle(shared: &Mutex<Inner>, dir: &std::path::Path, known: &'static networks::Known, start: u64) -> Reply<()> {
    let identity = identity_of(known)?;
    let mut inner = shared.lock().map_err(|_| "The wallet's state is broken.".to_string())?;
    if !(matches!(inner.builtin, BuiltIn::Starting) && inner.builtin_start == start) {
        return Err("The wait for the network to start was called off.".into());
    }
    let settings = Settings { network: Some(identity), awaiting: None, ..inner.settings.clone() };
    save_settings_in(dir, &settings)?;
    inner.settings = settings;
    Ok(())
}

/// Runs start number `start` of the built-in node when no other start is at work, and only if it is still the one
/// waited for by then.
///
/// A start called off while it is under way goes on until it has opened its node, which is then stopped (`started`).
/// Until that is done the next start waits: begun at once it would open the same data folder, which the node
/// refuses while another holds it, so the start that is wanted would fail because of the one that is not. And a
/// start called off while it waited opens nothing.
fn start_in_turn(turn: &Mutex<()>, shared: &Mutex<Inner>, start: u64, open: impl FnOnce() -> Result<BuiltIn, String>) {
    // The turn guards nothing but the order, so one left by a thread that died is as good as any.
    let _turn = turn.lock().unwrap_or_else(|left| left.into_inner());
    let wanted = shared.lock().is_ok_and(|inner| matches!(inner.builtin, BuiltIn::Starting) && inner.builtin_start == start);
    if wanted {
        started(shared, start, open());
    }
}

/// Takes in what start number `start` of the built-in node came to. It is kept only if that start is still the one
/// waited for. One called off since, whether or not another was begun after it, is stopped and forgotten: it was
/// begun under settings that have changed (full or light, which network, which servers), and the wallet would
/// otherwise run a node its settings do not describe and stop the one they do.
fn started(shared: &Mutex<Inner>, start: u64, outcome: Result<BuiltIn, String>) {
    let Ok(mut inner) = shared.lock() else { return };
    match (matches!(inner.builtin, BuiltIn::Starting) && inner.builtin_start == start, outcome) {
        (true, Ok(node)) => inner.builtin = node,
        (true, Err(problem)) => inner.builtin = BuiltIn::Failed(problem),
        // Turned off, or started again, while it was starting.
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
}

pub fn stop_builtin(app: &App) {
    let (mining, node) = {
        let Ok(mut inner) = app.lock() else { return };
        (inner.mining.take(), std::mem::replace(&mut inner.builtin, BuiltIn::Off))
    };
    if let Some(mining) = mining {
        mining.stop();
    }
    // A node that was running is stopped in its turn, so that a start begun meanwhile does not open the folder
    // before this one has let go of it. A start under way is not waited for: it finds out for itself that it
    // was called off.
    if matches!(node, BuiltIn::Running(_) | BuiltIn::Light(_)) {
        let _turn = app.builtin_turn.lock().unwrap_or_else(|left| left.into_inner());
        match node {
            BuiltIn::Running(node) => node.stop(),
            BuiltIn::Light(light) => light.stop(),
            _ => {}
        }
    }
}

#[derive(Serialize, Debug)]
pub struct MiningView {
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
    /// The pool in use while mining, otherwise the one last used (HOST:PORT). Empty: mining alone.
    pool: String,
    /// What the pool calls itself, and the part of each block it keeps, once it has answered.
    pool_name: Option<String>,
    pool_fee_percent: Option<f64>,
    /// Why the pool is giving no work, while that is so.
    pool_problem: Option<String>,
    /// Shares the pool has accepted, and blocks found for it, since mining started.
    shares: u64,
    pool_found: u64,
}

pub fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// The number of processor threads to mine with: what was asked, within what the computer has.
pub fn mining_threads(asked: usize) -> usize {
    if asked == 0 { (cores() / 2).max(1) } else { asked.min(cores()) }
}

pub fn mining_status_impl(app: &App) -> Reply<MiningView> {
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
        pool: settings.mine_pool.clone(),
        pool_name: None,
        pool_fee_percent: None,
        pool_problem: None,
        shares: 0,
        pool_found: 0,
    };
    // Mining for a pool needs no node: the pool hands out the work.
    let for_pool = inner.mining.as_ref().is_some_and(|m| m.pool.is_some());
    let node = match &inner.builtin {
        BuiltIn::Off => None,
        BuiltIn::Starting => {
            view.node = "starting";
            None
        }
        BuiltIn::Failed(problem) => {
            (view.node, view.node_problem) = ("failed", Some(problem.clone()));
            None
        }
        // Mining alone needs the whole chain.
        BuiltIn::Light(_) => {
            view.node = "light";
            None
        }
        BuiltIn::Running(node) => {
            view.node = "running";
            Some(node)
        }
    };
    let status = match node.map(|node| node.client().status()) {
        Some(Ok(status)) => Some(status),
        Some(Err(_)) if for_pool => None,
        Some(Err(problem)) => return Err(problem),
        None => None,
    };
    if let Some(status) = &status {
        (view.height, view.peers, view.behind) = (status.height, status.peers, status.behind);
    }
    let Some(mining) = inner.mining.as_ref().filter(|m| m.pool.is_some() || status.is_some()) else { return Ok(view) };
    let phase = mining.phase();
    (view.mining, view.phase) = (true, phase.name());
    (view.cpu, view.gpu, view.threads) = (mining.cpu, mining.gpu, mining.threads);
    (view.cpu_rate, view.gpu_rate) = mining.rates(status.as_ref().map_or(0, |s| s.mining_hashes));
    (view.gpu_name, view.gpu_problem, view.gpu_found) = (mining.gpu_name(), mining.gpu_problem(), mining.gpu_found());
    view.address = Some(mining.address.to_string());
    if let Some(pool) = &mining.pool {
        let known = mining.pool_view();
        view.pool = pool.clone();
        (view.pool_name, view.pool_fee_percent, view.pool_problem) = (known.name, known.fee_percent, known.problem);
        (view.shares, view.pool_found) = (mining.shares(), mining.found_for_pool());
    } else if let Some(status) = &status {
        let rate = view.cpu_rate + view.gpu_rate;
        // A hash succeeds one time in `difficulty`.
        if phase == mining::Phase::Mining && rate > 0.0 {
            view.block_secs = Some(status.difficulty as f64 / rate);
        }
    }
    Ok(view)
}

/// Starts mining to the open wallet, or changes what an already running miner
/// uses. With `pool` (HOST:PORT) it mines for that pool, which pays the
/// wallet its part of the blocks the pool finds; with none, alone.
pub fn start_mining_impl(app: &App, cpu: bool, gpu: bool, threads: usize, pool: &str) -> Reply<()> {
    if !cpu && !gpu {
        return Err("Choose the processor, the graphics card, or both.".into());
    }
    let pool = pool.trim();
    if !pool.is_empty() && !mining::pool_address_ok(pool) {
        return Err("A pool's address is a name and a port, like pool.example.com:8650.".into());
    }
    let threads = mining_threads(threads);
    let mut inner = app.lock()?;
    let address = inner.unlocked()?.address;
    // Alone, the work comes from the built-in node, which must have the whole chain.
    let client = if !pool.is_empty() {
        None
    } else if !inner.settings.builtin_node {
        return Err("Mining alone from the wallet uses the built-in node. Turn it on in Settings, or mine with a pool.".into());
    } else {
        Some(match &inner.builtin {
            BuiltIn::Running(node) => node.client(),
            BuiltIn::Light(_) => return Err("Mining alone needs the whole chain. Turn light mode off in Settings, under Connection, or mine with a pool.".into()),
            BuiltIn::Failed(problem) => return Err(problem.clone()),
            BuiltIn::Off | BuiltIn::Starting => return Err(NODE_STARTING.into()),
        })
    };
    let settings = Settings { mine_cpu: cpu, mine_gpu: gpu, mine_threads: threads, mine_pool: pool.to_string(), ..inner.settings.clone() };
    app.save_settings(&settings)?;
    inner.settings = settings;
    // The old session must have let go of the processor and graphics card before the new one takes them.
    if let Some(previous) = inner.mining.take() {
        drop(inner);
        previous.stop();
        inner = app.lock()?;
    }
    inner.mining = Some(match client {
        Some(client) => mining::Mining::start(client, address, cpu, gpu, threads)?,
        None => mining::Mining::start_for_pool(pool.to_string(), address, cpu, gpu, threads)?,
    });
    Ok(())
}

pub fn stop_mining_impl(app: &App) -> Reply<()> {
    let mining = app.lock()?.mining.take();
    if let Some(mining) = mining {
        mining.stop();
    }
    Ok(())
}

/// Forgets the remembered network, so the next node contacted defines it
/// again. Only for moving a wallet that uses a separate node to a different
/// network on purpose.
pub fn forget_network_impl(app: &App) -> Reply<Settings> {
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
pub struct NetworkChoice {
    /// What `switch_network` takes.
    name: &'static str,
    title: &'static str,
    /// True when this network's coins are worth nothing.
    test: bool,
    /// True for the network this wallet is on, or is waiting for the start of.
    current: bool,
    /// When this network starts (seconds since 1970), while this build has no first block for it.
    starts: Option<u64>,
}

pub fn identity_of(known: &networks::Known) -> Reply<Network> {
    let chain_id = known.spec().chain_id;
    // A network that has not started has no identity yet, and a wallet cannot be on it.
    Ok(Network { genesis: known.genesis().ok_or_else(|| known.not_started())?, chain_id })
}

/// The official networks, and which one this wallet is on. A wallet that has
/// not chosen yet is on the first, which is where its built-in node starts.
pub fn networks_impl(app: &App) -> Reply<Vec<NetworkChoice>> {
    let inner = app.lock()?;
    let pinned = inner.settings.network.clone();
    let mut choices = Vec::new();
    for known in networks::KNOWN {
        let current = match (&inner.settings.awaiting, &pinned) {
            (Some(awaiting), _) if inner.settings.builtin_node => awaiting == known.name,
            (_, Some(pinned)) => identity_of(known).is_ok_and(|identity| *pinned == identity),
            (_, None) => inner.settings.builtin_node && first_network().name == known.name,
        };
        let starts = known.awaits_start().then(|| known.start_time());
        choices.push(NetworkChoice { name: known.name, title: known.title, test: known.test, current, starts });
    }
    Ok(choices)
}

/// Moves the wallet to another official network. The keys and the wallet file
/// are the same on every network; balances, history and the copy of the chain
/// are each network's own. Mining stops, and the built-in node, if it is on,
/// is started again on the new network.
pub fn switch_network_impl(app: &App, name: &str) -> Reply<Settings> {
    let known = networks::by_name(name)?;
    // A network that has not started has no identity to move to. The wallet is put down as waiting
    // for it, and its built-in node moves it there when the network starts.
    if known.awaits_start() {
        {
            let inner = app.lock()?;
            if !inner.settings.builtin_node {
                return Err(if eonproof::node::unix_now() < known.start_time() {
                    format!("{} has not started yet. You can move this wallet there once it has, or turn the built-in node on to have it wait.", known.title)
                } else {
                    format!(
                        "This wallet does not have the text of {}'s first block yet. Turn the built-in node on and it fetches it by itself; \
                         or, to use your own node there, give its address and reset the network, both in Settings.",
                        known.title
                    )
                });
            }
            if inner.settings.awaiting.as_deref() == Some(known.name) {
                return Ok(inner.settings.clone());
            }
        }
        stop_builtin(app);
        let settings = {
            let mut inner = app.lock()?;
            let settings = Settings { network: None, awaiting: Some(known.name.into()), ..inner.settings.clone() };
            app.save_settings(&settings)?;
            inner.settings = settings.clone();
            settings
        };
        let _ = known.spec().announce();
        start_builtin(app);
        return Ok(settings);
    }
    let wanted = identity_of(known)?;
    {
        let inner = app.lock()?;
        if inner.settings.network.as_ref() == Some(&wanted) && inner.settings.awaiting.is_none() {
            return Ok(inner.settings.clone());
        }
    }
    // Nothing of the old network may still be running when the wallet starts signing for the new one.
    stop_builtin(app);
    let settings = {
        let mut inner = app.lock()?;
        let settings = Settings { network: Some(wanted.clone()), awaiting: None, ..inner.settings.clone() };
        app.save_settings(&settings)?;
        inner.settings = settings.clone();
        settings
    };
    start_builtin(app);
    Ok(settings)
}

/// Says whether text is a well-formed address (prefix, length and checksum).
pub fn check_address(address: String) -> bool {
    Address::parse(address.trim()).is_ok()
}

#[derive(Serialize, Debug)]
pub struct Overview {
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
    /// Accounts of this recovery phrase found on the chain and added since the wallet was opened.
    found_accounts: Vec<String>,
    /// Set while the wallet waits for a network to start: what it is called and when it starts.
    awaiting: Option<Awaiting>,
    /// True while there is no connection because the built-in node is on its way up: starting, waiting
    /// for a network to start, or in light mode with no block header yet. That ends by itself; any other missing connection is a fault. The screens
    /// go by this and not by the words of `problem`.
    starting: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Awaiting {
    title: &'static str,
    /// Seconds since 1970.
    starts: u64,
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
            found_accounts: Vec::new(),
            awaiting: None,
            starting: false,
        }
    }
}

/// Checks a node's network against the remembered one, remembering it if
/// this is the first node the wallet has talked to.
pub fn check_network(app: &App, inner: &mut Inner, genesis: &str, chain_id: u32) -> Reply<()> {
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
pub fn show_addresses_for(genesis: &str, chain_id: u32, claimed_prefix: Option<&str>) -> Option<&'static networks::Known> {
    let known = networks::by_identity(genesis, chain_id);
    let prefix = match known {
        Some(known) => known.spec().address_prefix,
        None => claimed_prefix.filter(|p| valid_address_prefix(p)).unwrap_or(ADDRESS_PREFIX).to_string(),
    };
    let _ = set_address_prefix(&prefix);
    known
}

/// Whether a node working from headers has a newest block old enough that it has
/// plainly fallen behind: thirty blocks' time, and never less than half an hour.
///
/// The figures come from the node, which need not be this wallet's own or an
/// honest one, so no sum of them may overflow: this build stops on an overflow.
pub(crate) fn tip_is_old(status: &Value, now: u64) -> bool {
    let block_time = status["block_time_secs"].as_u64().unwrap_or(0);
    status["tip_time"].as_u64().is_some_and(|at| at.saturating_add(block_time.max(60).saturating_mul(30)) < now)
}

pub fn overview_impl(app: &App) -> Reply<Overview> {
    let (address, node, explorer) = {
        let mut inner = app.lock()?;
        let address = inner.unlocked()?.address;
        match inner.node() {
            Ok(node) => (address, node, inner.explorer()),
            // The built-in node is not up (yet): say so on the balance screen.
            Err(problem) if inner.settings.builtin_node => {
                // A node that failed during the wait is a fault, not a wait: nothing starts it again by itself,
                // so it is shown as the problem it is and not as a countdown.
                let failed = matches!(inner.builtin, BuiltIn::Failed(_));
                let awaiting = inner.awaited().filter(|_| !failed).map(|known| Awaiting { title: known.title, starts: known.start_time() });
                return Ok(Overview { awaiting, starting: !failed, ..Overview::offline(problem) });
            }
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
    // A node on a network that took its first block's text when it started gives that text, signed.
    learn_from(&app.dir, &status, chain_id);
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
        // With no header yet the wallet is still fetching them, which ends by itself; with headers in,
        // a balance that cannot be proved is a fault.
        Err(problem) if light => {
            let starting = status["height"].as_u64().unwrap_or(0) == 0;
            return Ok(Overview { starting, ..Overview::offline(problem) });
        }
        Err(problem) => return Err(problem),
    };
    let behind = light && tip_is_old(&status, eonproof::node::unix_now());
    let history = explorer
        .parse::<SocketAddr>()
        .ok()
        .and_then(|addr| client::call(addr, "GET", &format!("/api/address/{address}"), "").ok())
        .map(|reply| reply["transactions"].clone())
        .filter(Value::is_array);
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let next_nonce = account["next_nonce"].as_u64().unwrap_or(nonce);
    let (key_missing, key_change, new_scheme, found_accounts) = {
        let mut inner = app.lock()?;
        let unlocked = inner.unlocked()?;
        let found = unlocked.found.clone();
        let key_missing = unlocked.select(&account).is_err();
        if key_missing || !unlocked.change_open() {
            (key_missing, "none", None, found)
        } else {
            let newest = unlocked.keys[unlocked.newest()].key.scheme().name();
            (false, if next_nonce > nonce { "pending" } else { "unfinished" }, Some(newest), found)
        }
    };
    Ok(Overview {
        awaiting: None,
        starting: false,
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
        found_accounts,
    })
}

#[derive(Serialize, Debug)]
pub struct Quote {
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
    /// What the payment also pays, once, because the recipient's address has
    /// never held coins; counted in `total`. `None` when it pays nothing.
    opens_account: Option<String>,
}

/// What is needed to sign for the account right now.
pub struct Plan {
    ctx: client::Context,
    node: SocketAddr,
    /// Index of the key the account answers to.
    active: usize,
}

/// Asks the node which key the account answers to and for the signing
/// context, refusing a node on the wrong network. Signs nothing.
pub fn plan(app: &App, inner: &mut Inner) -> Reply<Plan> {
    let node = inner.node()?;
    let network = inner.settings.network.clone();
    let unlocked = inner.unlocked()?;
    unlocked.last_activity = LastActivity::now();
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

pub fn with_fee(ctx: &client::Context, build: impl Fn(u64) -> Result<Tx, String>) -> Reply<Tx> {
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
pub fn build_payment(app: &App, to: &str, amount: &str, memo: &str) -> Reply<(Tx, client::Context, SocketAddr)> {
    let (tx, ctx, node, _) = build_payment_and_charge(app, to, amount, memo)?;
    Ok((tx, ctx, node))
}

/// The payment, and what it pays beyond its fee to open the recipient's account (zero if the recipient has one).
fn build_payment_and_charge(app: &App, to: &str, amount: &str, memo: &str) -> Reply<(Tx, client::Context, SocketAddr, u64)> {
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
        if height.saturating_add(1) < from {
            return Err(format!("This network accepts memos from block {from}; it is at block {height} now. Send without a memo, or wait."));
        }
    }
    let wallet = &inner.unlocked()?.keys[active];
    let tx = with_fee(&ctx, |fee| {
        ctx.pay(&wallet.key, wallet.address, fee, to, amount, memo.clone())
            .map_err(|e| e.to_string())
    })?;
    let charge = client::opening_charge(node, &wallet.address, &to)?;
    let total = u128::from(amount) + u128::from(tx.body.fee) + u128::from(charge);
    if total > u128::from(ctx.balance) {
        return Err(if charge > 0 {
            format!(
                "Not enough funds. The balance is {} EPROOF; this payment needs {}, a fee of {} and {} to open the recipient's account, which has never held coins.",
                format_coins(ctx.balance),
                format_coins(amount),
                format_coins(tx.body.fee),
                format_coins(charge)
            )
        } else {
            format!(
                "Not enough funds. The balance is {} EPROOF; this payment needs {} plus a fee of {}.",
                format_coins(ctx.balance),
                format_coins(amount),
                format_coins(tx.body.fee)
            )
        });
    }
    Ok((tx, ctx, node, charge))
}

pub fn quote_of(tx: &Tx, ctx: &client::Context) -> Quote {
    quote_with_charge(tx, ctx, 0)
}

fn quote_with_charge(tx: &Tx, ctx: &client::Context, charge: u64) -> Quote {
    let (to, amount, memo) = match &tx.body.action {
        eonproof_core::tx::TxAction::Transfer { to, amount, memo } => (to.to_string(), *amount, String::from_utf8_lossy(memo).into_owned()),
        eonproof_core::tx::TxAction::RotateKey { .. } | eonproof_core::tx::TxAction::Name(_) => (String::new(), 0, String::new()),
    };
    let total = amount.saturating_add(tx.body.fee).saturating_add(charge);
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
        opens_account: (charge > 0).then(|| format_coins(charge)),
    }
}

/// Works out what a payment would cost, for the user to review. Sends nothing.
pub fn quote_payment_with(app: &App, to: &str, amount: &str, memo: &str) -> Reply<Quote> {
    let (tx, ctx, _, charge) = build_payment_and_charge(app, to, amount, memo)?;
    Ok(quote_with_charge(&tx, &ctx, charge))
}

#[cfg(test)]
pub fn quote_payment_impl(app: &App, to: String, amount: String) -> Reply<Quote> {
    quote_payment_with(app, &to, &amount, "")
}

#[cfg(test)]
pub fn send_payment_impl(app: &App, to: String, amount: String, fee: String) -> Reply<Sent> {
    send_payment_with(app, &to, &amount, "", &fee)
}

#[derive(Serialize, Debug)]
pub struct Sent {
    /// "sent" when the node accepted it; "unknown" when contact was lost
    /// after sending, so it may or may not go through.
    outcome: &'static str,
    id: String,
    message: Option<String>,
}

/// Sends a payment the user has reviewed. `fee` is the fee they were shown;
/// if the fee would now be different, nothing is sent and they review again.
pub fn send_payment_with(app: &App, to: &str, amount: &str, memo: &str, fee: &str) -> Reply<Sent> {
    let (tx, ctx, node) = build_payment(app, to, amount, memo)?;
    if format_coins(tx.body.fee) != fee {
        return Err("The fee changed since you reviewed this payment. Review it again.".into());
    }
    let id = tx.id().to_string();
    let outcome = client::submit(node, &tx);
    if matches!(outcome, Ok(_) | Err(CallError::Unknown(_))) {
        // Kept until a block takes it, so that its fee can be raised or the payment withdrawn.
        note_sent(app, &ctx.genesis, &tx, false);
    }
    match outcome {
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
pub struct KeyChangeQuote {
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
pub fn unused_key(unlocked: &Unlocked, scheme: Scheme) -> Option<usize> {
    let newest = unlocked.newest();
    (unlocked.change_open() && unlocked.keys[newest].key.scheme() == scheme).then_some(newest)
}

pub fn key_change_tx(ctx: &client::Context, current: &Wallet, new: &Wallet) -> Reply<Tx> {
    let tx = with_fee(ctx, |fee| {
        ctx.change_key(&current.key, current.address, fee, &new.key).map_err(|e| e.to_string())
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
pub fn quote_key_change_impl(app: &App, scheme: String) -> Reply<KeyChangeQuote> {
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
pub fn change_key_impl(app: &App, scheme: String, password: String, fee: String) -> Reply<Sent> {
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

/// The page of this wallet's network's public explorer for an address, a
/// transaction or a block. The interface names the thing; the address of the
/// site is fixed here, so the interface can never send the browser elsewhere.
pub fn explorer_page(app: &App, what: &str, id: &str) -> Reply<String> {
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

impl App {
    /// Opens the wallet's data folder, with the settings saved there, and
    /// starts the built-in node or light mode if the settings say so.
    pub fn open(dir: PathBuf) -> std::io::Result<App> {
        App::open_as(dir, false)
    }

    /// The same, for a wallet that only ever keeps block headers, such as
    /// one on a phone: light mode is on whatever the saved settings say, and
    /// stays on.
    pub fn open_light_only(dir: PathBuf) -> std::io::Result<App> {
        App::open_as(dir, true)
    }

    fn open_as(dir: PathBuf, light_only: bool) -> std::io::Result<App> {
        std::fs::create_dir_all(&dir)?;
        let mut settings = std::fs::read_to_string(dir.join("settings.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<Settings>(&text).ok())
            .unwrap_or_default();
        if light_only {
            (settings.builtin_node, settings.light) = (true, true);
        }
        // A network that took its first block's text when it started is known again from the text kept on disk.
        for known in networks::KNOWN {
            if let Some(kept) = eonproof::start::saved(&dir.join("node").join(known.name)) {
                let _ = known.learn(&kept);
            }
        }
        // Addresses look right from the first screen, before any node has answered.
        if let Some(network) = &settings.network {
            show_addresses_for(&network.genesis, network.chain_id, None);
        } else if let Some(known) = settings.awaiting.as_deref().and_then(|name| networks::by_name(name).ok()) {
            let _ = known.spec().announce();
        }
        let app = App { dir, inner: Arc::new(Mutex::new(Inner { light_only, ..Inner::new(settings) })), builtin_turn: Arc::default() };
        lock_when_idle(Arc::downgrade(&app.inner));
        start_builtin(&app);
        Ok(app)
    }
}

/// Moves to another official network and writes addresses that network's way at once.
pub fn switch_network(app: &App, name: &str) -> Reply<Settings> {
    let settings = switch_network_impl(app, name)?;
    if let Some(network) = &settings.network {
        show_addresses_for(&network.genesis, network.chain_id, None);
    }
    Ok(settings)
}

#[cfg(test)]
mod tests;
