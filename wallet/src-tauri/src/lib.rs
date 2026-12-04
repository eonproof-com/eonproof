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

use eonproof::client::{self, CallError};
use eonproof::rpc::{format_coins, parse_coins};
use eonproof::wallet::{DEFAULT_KDF_ITERATIONS, Wallet};
use eonproof_core::params::COIN;
use eonproof_core::sig::{Address, Scheme};
use eonproof_core::tx::Tx;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use zeroize::Zeroizing;

/// The wallet locks itself after this long without the user doing anything.
const AUTO_LOCK: Duration = Duration::from_secs(10 * 60);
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
}

impl Default for Settings {
    fn default() -> Self {
        Settings { node: DEFAULT_NODE.into(), explorer: String::new(), network: None }
    }
}

struct Unlocked {
    name: String,
    wallet: Wallet,
    last_activity: Instant,
}

struct Inner {
    settings: Settings,
    unlocked: Option<Unlocked>,
}

struct App {
    dir: PathBuf,
    inner: Mutex<Inner>,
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

    fn node(&self) -> Reply<SocketAddr> {
        parse_socket(&self.settings.node, "node")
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
    /// Seconds of inactivity left before the wallet locks itself.
    locks_in_secs: u64,
}

impl Unlocked {
    fn session(&self) -> Session {
        Session {
            name: self.name.clone(),
            address: self.wallet.address.to_string(),
            scheme: self.wallet.key.scheme().name(),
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

fn create_wallet_impl(app: &App, name: String, password: String, scheme: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let path = app.wallet_path(&name)?;
    if path.exists() {
        return Err(format!("A wallet named \"{name}\" already exists."));
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!("Use a password of at least {MIN_PASSWORD_CHARS} characters. It is the only thing protecting the file."));
    }
    let scheme = Scheme::from_name(&scheme).ok_or("Unknown signature scheme.")?;
    std::fs::create_dir_all(app.wallets_dir()).map_err(|e| format!("cannot create the wallet folder: {e}"))?;
    let wallet = Wallet::generate(scheme)?;
    wallet.save_new(&path, &password, DEFAULT_KDF_ITERATIONS)?;
    // Read it back before telling the user it exists: a wallet that cannot be reopened is worse than none.
    let wallet = Wallet::load(&path, &password)?;
    let unlocked = Unlocked { name, wallet, last_activity: Instant::now() };
    let session = unlocked.session();
    app.lock()?.unlocked = Some(unlocked);
    Ok(session)
}

fn unlock_impl(app: &App, name: String, password: String) -> Reply<Session> {
    let password = Zeroizing::new(password);
    let path = app.wallet_path(&name)?;
    let wallet = Wallet::load(&path, &password).map_err(|e| {
        if e.contains("wrong password") { "That password does not open this wallet.".to_string() } else { e }
    })?;
    let unlocked = Unlocked { name, wallet, last_activity: Instant::now() };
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

fn set_settings_impl(app: &App, node: String, explorer: String) -> Reply<Settings> {
    let node = parse_socket(&node, "node")?.to_string();
    let explorer = if explorer.trim().is_empty() { String::new() } else { parse_socket(&explorer, "explorer")?.to_string() };
    let mut inner = app.lock()?;
    let settings = Settings { node, explorer, network: inner.settings.network.clone() };
    app.save_settings(&settings)?;
    inner.settings = settings.clone();
    Ok(settings)
}

/// Forgets the remembered network, so the next node contacted defines it
/// again. Only for moving the wallet to a different network on purpose.
fn forget_network_impl(app: &App) -> Reply<Settings> {
    let mut inner = app.lock()?;
    let mut settings = inner.settings.clone();
    settings.network = None;
    app.save_settings(&settings)?;
    inner.settings = settings.clone();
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
    height: u64,
    peers: u64,
    chain_id: u32,
    genesis: String,
    /// The scheme registered on chain for this account, once it has sent a transaction.
    chain_scheme: Option<String>,
    /// Past transactions, newest first; `None` when no explorer is configured or reachable.
    history: Option<Value>,
}

impl Overview {
    fn offline(problem: String) -> Overview {
        Overview {
            connected: false,
            problem: Some(problem),
            balance: String::new(),
            pending: 0,
            height: 0,
            peers: 0,
            chain_id: 0,
            genesis: String::new(),
            chain_scheme: None,
            history: None,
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

fn overview_impl(app: &App) -> Reply<Overview> {
    let (address, node, explorer) = {
        let mut inner = app.lock()?;
        let address = inner.unlocked()?.wallet.address;
        (address, inner.node()?, inner.settings.explorer.clone())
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
    let account = client::call(node, "GET", &format!("/account/{address}"), "")?;
    let history = explorer
        .parse::<SocketAddr>()
        .ok()
        .and_then(|addr| client::call(addr, "GET", &format!("/api/address/{address}"), "").ok())
        .map(|reply| reply["transactions"].clone())
        .filter(Value::is_array);
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let next_nonce = account["next_nonce"].as_u64().unwrap_or(nonce);
    Ok(Overview {
        connected: true,
        problem: None,
        balance: account["balance_coins"].as_str().unwrap_or("0").to_string(),
        pending: next_nonce.saturating_sub(nonce),
        height: status["height"].as_u64().unwrap_or(0),
        peers: status["peers"].as_u64().unwrap_or(0),
        chain_id,
        genesis,
        chain_scheme: account["key_scheme"].as_str().map(str::to_string),
        history,
    })
}

#[derive(Serialize, Debug)]
struct Quote {
    to: String,
    amount: String,
    fee: String,
    total: String,
    balance: String,
    balance_after: String,
    size_bytes: usize,
    /// True when this is the account's first payment, which also publishes its public key.
    first_payment: bool,
}

/// Builds and signs the payment, checked against the remembered network and
/// the account's balance. Nothing is sent.
fn build_payment(app: &App, to: &str, amount: &str) -> Reply<(Tx, client::Context, SocketAddr)> {
    let to = Address::parse(to.trim()).map_err(|_| "That is not a valid address. Check it against the original.".to_string())?;
    let amount = parse_coins(amount.trim()).map_err(|_| "Enter an amount such as 1.5, with at most 8 decimal places.".to_string())?;
    if amount == 0 {
        return Err("Enter an amount greater than zero.".into());
    }
    let mut inner = app.lock()?;
    let node = inner.node()?;
    let network = inner.settings.network.clone();
    let unlocked = inner.unlocked()?;
    unlocked.last_activity = Instant::now();
    let expected = network.as_ref().map(|n| (n.genesis.as_str(), n.chain_id));
    let ctx = client::fetch_context(node, &unlocked.wallet, expected).map_err(|e| {
        if e.contains("not on the expected network") {
            "This node is on a different network from the one this wallet has been using. Nothing was signed.".to_string()
        } else {
            e
        }
    })?;
    let wallet = &unlocked.wallet;
    let tx = client::choose_fee(&ctx, FEE_CEILING, None, |fee| {
        Tx::transfer(ctx.chain_id, &wallet.key, wallet.address, ctx.next_nonce, fee, to, amount, ctx.reveal_key).map_err(|e| e.to_string())
    })
    .map_err(|e| {
        if e.contains("above the limit") {
            format!("The node asks for a fee above {} EPROOF, which this wallet refuses to pay.", format_coins(FEE_CEILING))
        } else {
            e
        }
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
    // If this is the first node ever contacted, remember its network now, before anything can be sent.
    if network.is_none() {
        let (genesis, chain_id) = (ctx.genesis.clone(), ctx.chain_id);
        check_network(app, &mut inner, &genesis, chain_id)?;
    }
    Ok((tx, ctx, node))
}

fn quote_of(tx: &Tx, ctx: &client::Context) -> Quote {
    let (to, amount) = match &tx.body.action {
        eonproof_core::tx::TxAction::Transfer { to, amount } => (to.to_string(), *amount),
        eonproof_core::tx::TxAction::RotateKey { .. } => (String::new(), 0),
    };
    let total = amount.saturating_add(tx.body.fee);
    Quote {
        to,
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
fn quote_payment_impl(app: &App, to: String, amount: String) -> Reply<Quote> {
    let (tx, ctx, _) = build_payment(app, &to, &amount)?;
    Ok(quote_of(&tx, &ctx))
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
fn send_payment_impl(app: &App, to: String, amount: String, fee: String) -> Reply<Sent> {
    let (tx, _, node) = build_payment(app, &to, &amount)?;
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
fn set_settings(app: State<'_, App>, node: String, explorer: String) -> Reply<Settings> {
    set_settings_impl(&app, node, explorer)
}

#[tauri::command]
fn forget_network(app: State<'_, App>) -> Reply<Settings> {
    forget_network_impl(&app)
}

#[tauri::command(async)]
fn overview(app: State<'_, App>) -> Reply<Overview> {
    overview_impl(&app)
}

#[tauri::command(async)]
fn quote_payment(app: State<'_, App>, to: String, amount: String) -> Reply<Quote> {
    quote_payment_impl(&app, to, amount)
}

#[tauri::command(async)]
fn send_payment(app: State<'_, App>, to: String, amount: String, fee: String) -> Reply<Sent> {
    send_payment_impl(&app, to, amount, fee)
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
            app.manage(App { dir, inner: Mutex::new(Inner { settings, unlocked: None }) });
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
            forget_network,
            check_address,
            overview,
            quote_payment,
            send_payment,
        ])
        .run(tauri::generate_context!())
        .expect("error while running the Eonproof wallet");
}

#[cfg(test)]
mod tests;
