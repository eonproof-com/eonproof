//! A wallet's stand-in for a node, for when it keeps only headers.
//!
//! It follows the chain of headers offered by one or more full nodes
//! (`Source`s), checking every header itself, and answers on a local port
//! the same questions a wallet puts to a full node's wallet interface:
//! `/status`, `/account/ADDRESS`, `POST /tx`, and `/api/address/ADDRESS` for
//! past payments. A wallet written against a full node therefore works
//! against this unchanged.
//!
//! Nothing a source says is passed on unchecked. A balance is given only
//! with a proof against a header held here; a past payment only with a proof
//! that it is in its block. A source can decline to answer, or be behind;
//! it cannot make the wallet show a balance or a payment that is not on the
//! chain with the most work. See `light.rs` for what that does and does not
//! guarantee.

use crate::explorer::tx_summary;
use crate::light::{self, LightChain, MAX_HEADERS};
use crate::node::unix_now;
use crate::rpc::{Handler, HttpRequest, Reply, format_coins, from_browser, serve_http};
use eonproof_core::block::BlockHeader;
use eonproof_core::codec::{Reader, from_hex};
use eonproof_core::hash::Hash32;
use eonproof_core::params::ChainParams;
use eonproof_core::sig::{AccountKey, Address};
use eonproof_core::state::ProvenAccount;
use eonproof_core::tx::{Tx, TxAction};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// A full node's public interface, as reached by some transport. The desktop
/// wallet supplies one that speaks HTTPS; `PlainHttp` is for a node on a
/// trusted network and for tests.
pub trait Source: Send + Sync {
    /// Sends a request and returns the status code and the body.
    fn request(&self, method: &str, path: &str, body: &str) -> Result<(u16, String), String>;
}

/// Most that is read of one answer. A full page of headers is under 1 MB.
pub const MAX_ANSWER_BYTES: u64 = 8 << 20;

pub struct PlainHttp(pub SocketAddr);

impl Source for PlainHttp {
    fn request(&self, method: &str, path: &str, body: &str) -> Result<(u16, String), String> {
        let mut stream = TcpStream::connect_timeout(&self.0, Duration::from_secs(5)).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        stream.set_write_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        let request = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", self.0, body.len());
        stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
        let mut answer = Vec::new();
        stream.take(MAX_ANSWER_BYTES).read_to_end(&mut answer).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&answer);
        let (head, body) = text.split_once("\r\n\r\n").ok_or("malformed answer")?;
        let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or("malformed answer")?;
        Ok((status, body.to_string()))
    }
}

pub struct LightConfig {
    pub params: ChainParams,
    /// The network's name, as `/status` reports it.
    pub network: String,
    pub sources: Vec<Arc<dyn Source>>,
    /// Where the headers are kept between runs; `None` keeps them in memory only.
    pub data_dir: Option<PathBuf>,
    /// How often the sources are asked for new headers.
    pub poll: Duration,
}

/// A payment handed to a source and not yet seen in a block.
struct Pending {
    tx: Tx,
    hex: String,
    first_sent: Instant,
    last_sent: Instant,
}

/// Unconfirmed payments are offered again this often, and forgotten after `PENDING_KEPT`.
const RESEND_EVERY: Duration = Duration::from_secs(120);
const PENDING_KEPT: Duration = Duration::from_secs(2 * 3600);
/// How far back a source's competing branch is followed, in requests of `MAX_HEADERS`.
const MAX_BRANCH_PAGES: usize = 50;

#[derive(Clone)]
struct Proved {
    tip: Hash32,
    height: u64,
    account: ProvenAccount,
    /// The registered key, if a source supplied one that matches the proved digest.
    key: Option<AccountKey>,
}

struct Inner {
    chain: LightChain,
    /// Whether each source answered when last asked.
    answering: Vec<bool>,
    accounts: HashMap<Address, Proved>,
    histories: HashMap<Address, (Hash32, Value)>,
    pending: Vec<Pending>,
}

struct Shared {
    params: ChainParams,
    network: String,
    genesis: Hash32,
    sources: Vec<Arc<dyn Source>>,
    store: Option<PathBuf>,
    inner: Mutex<Inner>,
}

pub struct LightHandle {
    /// Where the local interface listens.
    pub local: SocketAddr,
    stop: Arc<AtomicBool>,
    shared: Arc<Shared>,
}

impl LightHandle {
    pub fn height(&self) -> u64 {
        self.shared.inner.lock().map_or(0, |inner| inner.chain.height())
    }

    pub fn tip_hash(&self) -> Hash32 {
        self.shared.inner.lock().map_or(self.shared.genesis, |inner| inner.chain.tip_hash())
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

type Failure = (u16, String);

fn fail(status: u16, message: &str) -> Failure {
    (status, message.to_string())
}

impl Shared {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, Failure> {
        self.inner.lock().map_err(|_| fail(500, "internal error"))
    }

    fn save_all(&self, headers: &[BlockHeader]) {
        if let Some(path) = &self.store {
            let bytes: Vec<u8> = headers.iter().flat_map(|h| h.encode()).collect();
            let _ = std::fs::write(path, bytes);
        }
    }

    fn save_more(&self, headers: &[BlockHeader]) {
        if let (Some(path), false) = (&self.store, headers.is_empty()) {
            let bytes: Vec<u8> = headers.iter().flat_map(|h| h.encode()).collect();
            let _ = std::fs::OpenOptions::new().create(true).append(true).open(path).and_then(|mut f| f.write_all(&bytes));
        }
    }

    fn fetch_headers(&self, source: &dyn Source, from: u64) -> Result<Vec<BlockHeader>, String> {
        let (status, body) = source.request("GET", &format!("/api/light/headers?from={from}&limit={MAX_HEADERS}"), "")?;
        if status != 200 {
            return Err(format!("status {status}"));
        }
        let value: Value = serde_json::from_str(&body).map_err(|_| "not JSON")?;
        let list = value["headers"].as_array().ok_or("no headers in the answer")?;
        if list.len() > MAX_HEADERS {
            return Err("too many headers in one answer".into());
        }
        list.iter().map(|h| h.as_str().and_then(light::header_from_hex).ok_or_else(|| "a header cannot be read".to_string())).collect()
    }

    /// Brings the chain up to date with one source. An error means the source did not answer or offered something invalid.
    fn sync(&self, source: &dyn Source) -> Result<(), String> {
        loop {
            let (height, tip) = {
                let inner = self.inner.lock().map_err(|_| "internal error")?;
                (inner.chain.height(), inner.chain.header(inner.chain.height()).cloned())
            };
            // Ask from our own newest header, not the one after it: if the source's header at
            // that height is another, it is on a different branch, however long.
            let batch = self.fetch_headers(source, height.max(1))?;
            let new = match (&tip, batch.first()) {
                (_, None) => return Ok(()), // the source is behind us
                (Some(ours), Some(theirs)) if ours != theirs => return self.consider_branch(source, height),
                (Some(_), Some(_)) => &batch[1..],
                (None, Some(_)) => &batch[..],
            };
            let mut inner = self.inner.lock().map_err(|_| "internal error")?;
            let before = inner.chain.height() as usize;
            let outcome = inner.chain.extend(new, unix_now());
            let added = inner.chain.headers()[before..].to_vec();
            drop(inner);
            self.save_more(&added);
            outcome.map_err(|e| e.to_string())?;
            if batch.len() < MAX_HEADERS {
                return Ok(());
            }
        }
    }

    /// The source's chain differs from ours at `height`. Finds where the two part and
    /// moves to the source's branch if it is valid and has more work.
    fn consider_branch(&self, source: &dyn Source, height: u64) -> Result<(), String> {
        let mut back = 1u64;
        loop {
            // `from` is a height at which the two might still agree (0 stands for the genesis block).
            let from = height.saturating_sub(back);
            let mut branch = Vec::new();
            for _ in 0..MAX_BRANCH_PAGES {
                let page = self.fetch_headers(source, from.max(1) + branch.len() as u64)?;
                let last = page.len() < MAX_HEADERS;
                branch.extend(page);
                if last {
                    break;
                }
            }
            let mut inner = self.inner.lock().map_err(|_| "internal error")?;
            let first = from.max(1);
            let common = branch.iter().enumerate().take_while(|(i, h)| inner.chain.header(first + *i as u64) == Some(*h)).count();
            if from > 0 && common == 0 {
                if back > self.params.max_reorg_depth {
                    return Err("its chain parts from ours below the point where history is final".into());
                }
                back *= 2;
                continue;
            }
            let fork = first - 1 + common as u64;
            return match inner.chain.switch(fork, &branch[common..], unix_now()) {
                Ok(true) => {
                    inner.accounts.clear();
                    inner.histories.clear();
                    let all = inner.chain.headers().to_vec();
                    drop(inner);
                    self.save_all(&all);
                    Ok(())
                }
                Ok(false) => Ok(()),
                Err(e) => Err(e.to_string()),
            };
        }
    }

    fn resend(&self) {
        let due: Vec<String> = {
            let Ok(mut inner) = self.inner.lock() else { return };
            inner.pending.retain(|p| p.first_sent.elapsed() < PENDING_KEPT);
            inner.pending.iter_mut().filter(|p| p.last_sent.elapsed() >= RESEND_EVERY).map(|p| { p.last_sent = Instant::now(); p.hex.clone() }).collect()
        };
        for hex in due {
            for source in &self.sources {
                let _ = source.request("POST", "/api/light/submit", &hex);
            }
        }
    }

    fn status(&self) -> Result<Value, Failure> {
        let inner = self.lock()?;
        let height = inner.chain.height();
        Ok(json!({
            "light": true,
            "height": height,
            "tip": inner.chain.tip_hash().to_hex(),
            // When the newest block held was made; a wallet can tell from it whether the chain is up to date.
            "tip_time": inner.chain.header(height).map(|h| h.timestamp),
            "total_work": inner.chain.total_work().to_string(),
            // How many of the full nodes this wallet asks are answering.
            "peers": inner.answering.iter().filter(|a| **a).count(),
            "mempool_transactions": inner.pending.len(),
            "genesis": self.genesis.to_hex(),
            "chain_id": self.params.chain_id,
            "chain_tag": crate::spec::chain_tag(self.params.chain_id),
            "network": self.network,
            "address_prefix": eonproof_core::sig::address_prefix(),
            "min_fee_per_byte": self.params.min_fee_per_byte,
            "block_time_secs": self.params.block_time,
            "final_after_blocks": self.params.max_reorg_depth,
            "reward_maturity_blocks": self.params.reward_maturity,
            "upgrade_height": self.params.upgrade_height,
            "expiry_height": self.params.expiry_height,
            "expiry_required": self.params.expiry_required,
            "names_height": self.params.names_height,
            "account_charge_height": self.params.account_charge.map(|c| c.height),
            "account_charge_coins": self.params.account_charge.map(|c| crate::rpc::format_coins(c.amount)),
            "name_reserve_blocks": eonproof_core::names::COMMIT_MIN_AGE,
        }))
    }

    /// The registration of a name as the newest header commits to it, proved by whichever source will.
    fn prove_name(&self, name: &str) -> Result<(u64, Option<eonproof_core::state::NameRecord>), Failure> {
        let (height, tip) = {
            let inner = self.lock()?;
            (inner.chain.height(), inner.chain.tip_hash())
        };
        if height == 0 {
            return Err(fail(503, "The wallet is still fetching block headers."));
        }
        for source in &self.sources {
            let Ok((200, body)) = source.request("GET", &format!("/api/light/name/{name}?height={height}"), "") else { continue };
            let Ok(value) = serde_json::from_str::<Value>(&body) else { continue };
            let Some(account) = value["account_proof"].as_str().and_then(light::account_proof_from_hex) else { continue };
            let Some(entry) = value["name_proof"].as_str().and_then(light::name_proof_from_hex) else { continue };
            let inner = self.lock()?;
            // Checked against the header held here, whatever header the source had in mind.
            let Ok(found) = inner.chain.name(height, name, &account, &entry) else { continue };
            if inner.chain.header(height).map(BlockHeader::hash) != Some(tip) {
                continue; // the chain moved while we asked
            }
            return Ok((height, found));
        }
        Err(fail(503, "No node gave a valid proof of who holds this name."))
    }

    fn name(&self, name: &str) -> Result<Value, Failure> {
        if !eonproof_core::names::valid_name(name) {
            return Err(fail(400, "a name is 3 to 32 lowercase letters, digits and hyphens, with no hyphen first, last or doubled"));
        }
        let (height, found) = self.prove_name(name)?;
        Ok(crate::rpc::name_json(&self.params, name, found.as_ref(), height))
    }

    /// The names an address holds. A source says which; each is then proved,
    /// and one that is not this address's is left out. A source can hide a
    /// name this way, but cannot invent one.
    fn names(&self, text: &str) -> Result<Value, Failure> {
        let addr = Address::parse(text).map_err(|_| fail(400, "invalid address"))?;
        let mut names = Vec::new();
        for source in &self.sources {
            let Ok((200, body)) = source.request("GET", &format!("/api/light/names/{addr}"), "") else { continue };
            let Ok(value) = serde_json::from_str::<Value>(&body) else { continue };
            for claimed in value["names"].as_array().into_iter().flatten().filter_map(|n| n["name"].as_str()).take(50) {
                if !eonproof_core::names::valid_name(claimed) {
                    continue;
                }
                if let Ok((height, Some(record))) = self.prove_name(claimed) {
                    if record.owner == addr {
                        names.push(crate::rpc::name_json(&self.params, claimed, Some(&record), height));
                    }
                }
            }
            break;
        }
        Ok(json!({ "address": addr.to_string(), "names": names }))
    }

    /// The account as the newest header commits to it, proved by whichever source will.
    fn prove_account(&self, addr: Address) -> Result<Proved, Failure> {
        let (height, tip) = {
            let inner = self.lock()?;
            (inner.chain.height(), inner.chain.tip_hash())
        };
        if height == 0 {
            return Err(fail(503, "The wallet is still fetching block headers."));
        }
        if let Some(found) = self.lock()?.accounts.get(&addr).filter(|p| p.tip == tip) {
            return Ok(found.clone());
        }
        for source in &self.sources {
            let Ok((200, body)) = source.request("GET", &format!("/api/light/account/{addr}?height={height}"), "") else { continue };
            let Ok(value) = serde_json::from_str::<Value>(&body) else { continue };
            let Some(proof) = value["proof"].as_str().and_then(light::account_proof_from_hex) else { continue };
            let mut inner = self.lock()?;
            // Checked against the header held here, whatever header the source had in mind.
            let Ok(account) = inner.chain.account(height, &addr, &proof) else { continue };
            if inner.chain.header(height).map(BlockHeader::hash) != Some(tip) {
                continue; // the chain moved while we asked
            }
            let key = value["key"].as_str().and_then(account_key_from_hex).filter(|key| Some(key.digest()) == account.key_digest);
            let proved = Proved { tip, height, account, key };
            // What this account has since had confirmed is no longer pending.
            inner.pending.retain(|p| p.tx.body.from != addr || p.tx.body.nonce >= proved.account.nonce);
            inner.accounts.insert(addr, proved.clone());
            return Ok(proved);
        }
        // Nobody proved it for the newest block: better the answer of a block ago than none.
        self.lock()?.accounts.get(&addr).cloned().ok_or_else(|| fail(503, "No node gave a valid proof of this account's balance."))
    }

    fn account(&self, text: &str) -> Result<Value, Failure> {
        let addr = Address::parse(text).map_err(|_| fail(400, "invalid address"))?;
        let proved = self.prove_account(addr)?;
        let inner = self.lock()?;
        let mine: Vec<u64> = inner.pending.iter().filter(|p| p.tx.body.from == addr).map(|p| p.tx.body.nonce).collect();
        let next_nonce = mine.iter().map(|n| n + 1).max().unwrap_or(0).max(proved.account.nonce);
        Ok(json!({
            "address": addr.to_string(),
            "balance": proved.account.balance,
            "balance_coins": format_coins(proved.account.balance),
            "nonce": proved.account.nonce,
            "next_nonce": next_nonce,
            "key_scheme": proved.key.as_ref().and_then(AccountKey::scheme).map(|s| s.name()),
            "key_kind": proved.key.as_ref().map(AccountKey::describe),
            "key_digest": proved.account.key_digest.map(|d| d.to_string()),
            "key_known": proved.account.key_digest.is_some() || !mine.is_empty(),
            // Mining rewards that are not yet spendable are not in the proved state; a wallet that keeps only headers does not see them.
            "maturing": 0,
            "maturing_coins": "0",
            "maturing_rewards": 0,
            "next_unlock_height": Value::Null,
            "proved_at_height": proved.height,
        }))
    }

    /// Past payments of an address: only those a source proved to be in a block held here.
    fn history(&self, text: &str) -> Result<Value, Failure> {
        let addr = Address::parse(text).map_err(|_| fail(400, "invalid address"))?;
        let tip = self.lock()?.chain.tip_hash();
        if let Some((_, found)) = self.lock()?.histories.get(&addr).filter(|(at, _)| *at == tip) {
            return Ok(found.clone());
        }
        for source in &self.sources {
            let Ok((200, body)) = source.request("GET", &format!("/api/light/history/{addr}"), "") else { continue };
            let Ok(value) = serde_json::from_str::<Value>(&body) else { continue };
            let Some(list) = value["transactions"].as_array() else { continue };
            let mut inner = self.lock()?;
            let mut rows: Vec<(u64, Value)> = Vec::new();
            let mut honest = true;
            for item in list.iter().take(200) {
                let (Some(height), Some(tx), Some(proof)) = (
                    item["height"].as_u64(),
                    item["tx"].as_str().and_then(light::tx_from_hex),
                    item["proof"].as_str().and_then(light::merkle_proof_from_hex),
                ) else {
                    honest = false;
                    break;
                };
                // A block newer than any held here: the source is a step ahead. Shown once its header arrives.
                let Some(time) = inner.chain.header(height).map(|h| h.timestamp) else { continue };
                let involved = tx.body.from == addr || matches!(&tx.body.action, TxAction::Transfer { to, .. } if *to == addr);
                if !involved || inner.chain.contains_tx(height, &tx, &proof).is_err() {
                    honest = false;
                    break;
                }
                let row = tx_summary(&tx, height, time);
                if !rows.iter().any(|(_, r)| r["id"] == row["id"]) {
                    rows.push((height, row));
                }
            }
            // One thing that does not check out, and nothing this source said is used.
            if !honest {
                continue;
            }
            rows.sort_by(|a, b| b.0.cmp(&a.0));
            let answer = json!({ "address": addr.to_string(), "transactions": rows.into_iter().map(|(_, r)| r).collect::<Vec<_>>() });
            inner.histories.insert(addr, (tip, answer.clone()));
            return Ok(answer);
        }
        self.lock()?.histories.get(&addr).map(|(_, found)| found.clone()).ok_or_else(|| fail(503, "No node answered."))
    }

    fn submit(&self, body: &[u8]) -> Result<Value, Failure> {
        let hex = std::str::from_utf8(body).map_err(|_| fail(400, "body must be hex text"))?.trim().to_string();
        let tx = light::tx_from_hex(&hex).ok_or_else(|| fail(400, "cannot decode transaction"))?;
        let mut sent = false;
        for source in &self.sources {
            let Ok((status, body)) = source.request("POST", "/api/light/submit", &hex) else { continue };
            sent = true;
            match status {
                200 => {
                    let now = Instant::now();
                    let mut inner = self.lock()?;
                    // One that takes another's place: the one replaced is not sent again.
                    inner.pending.retain(|p| p.tx.body.from != tx.body.from || p.tx.body.nonce != tx.body.nonce);
                    inner.pending.push(Pending { tx: tx.clone(), hex, first_sent: now, last_sent: now });
                    return Ok(json!({ "id": tx.id().to_hex() }));
                }
                // A refusal on the merits. Another node would say the same.
                422 => {
                    let reason = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["error"].as_str().map(|e| e.chars().take(300).collect::<String>()));
                    return Err((422, reason.unwrap_or_else(|| "the node refused the transaction".into())));
                }
                _ => {}
            }
        }
        // 503: the caller must treat the outcome as unknown.
        Err(fail(503, if sent { "The nodes asked did not confirm that they took the transaction." } else { "No node could be reached." }))
    }

    fn handle(&self, request: &HttpRequest) -> (u16, Value) {
        let path = request.path.split('?').next().unwrap_or("");
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        let outcome = match (request.method.as_str(), segments.as_slice()) {
            ("GET", ["status"]) => self.status(),
            ("GET", ["account", addr]) => self.account(addr),
            ("GET", ["name", name]) => self.name(name),
            ("GET", ["names", addr]) => self.names(addr),
            ("GET", ["api", "address", addr]) => self.history(addr),
            ("POST", ["tx"]) => self.submit(&request.body),
            _ => Err(fail(404, "A wallet that keeps only headers does not answer this.")),
        };
        match outcome {
            Ok(value) => (200, value),
            Err((status, message)) => (status, json!({ "error": message })),
        }
    }
}

fn account_key_from_hex(text: &str) -> Option<AccountKey> {
    let bytes = from_hex(text).ok()?;
    let mut r = Reader::new(&bytes);
    let key = AccountKey::decode(&mut r).ok()?;
    (r.remaining() == 0).then_some(key)
}

/// Starts following the chain and answering on a local port.
pub fn start(config: LightConfig) -> io::Result<LightHandle> {
    let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidInput, e);
    let mut chain = LightChain::new(config.params.clone()).map_err(|e| invalid(format!("{e:?}")))?;
    let genesis = chain.tip_hash();
    let store = match &config.data_dir {
        None => None,
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            Some(dir.join("headers"))
        }
    };
    // Headers kept from last time are checked again like any others; whatever does not pass is dropped.
    let mut kept_all = true;
    if let Some(bytes) = store.as_ref().and_then(|path| std::fs::read(path).ok()) {
        let stored: Vec<BlockHeader> = bytes.chunks_exact(168).map_while(|chunk| BlockHeader::decode(chunk).ok()).collect();
        kept_all = chain.extend(&stored, unix_now()).is_ok() && stored.len() * 168 == bytes.len();
    }
    let answering = vec![false; config.sources.len()];
    let shared = Arc::new(Shared {
        params: config.params,
        network: config.network,
        genesis,
        sources: config.sources,
        store,
        inner: Mutex::new(Inner { chain, answering, accounts: HashMap::new(), histories: HashMap::new(), pending: Vec::new() }),
    });
    if !kept_all {
        if let Ok(inner) = shared.inner.lock() {
            shared.save_all(inner.chain.headers());
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    {
        let (shared, stop, poll) = (shared.clone(), stop.clone(), config.poll);
        thread::Builder::new().name("light-sync".into()).spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                for (i, source) in shared.sources.iter().enumerate() {
                    let ok = shared.sync(source.as_ref()).is_ok();
                    if let Ok(mut inner) = shared.inner.lock() {
                        inner.answering[i] = ok;
                    }
                }
                shared.resend();
                let wake = Instant::now() + poll;
                while Instant::now() < wake && !stop.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(50).min(poll));
                }
            }
        })?;
    }
    let max_body = 2 * shared.params.max_tx_bytes as usize + 64;
    let for_handler = shared.clone();
    let handler: Handler = Arc::new(move |request| {
        let (status, value) = match request {
            Err(status) => (status, json!({ "error": "bad request" })),
            Ok(request) if from_browser(&request) => (403, json!({ "error": "requests from web pages are not accepted" })),
            Ok(request) => for_handler.handle(&request),
        };
        Reply::json(status, &value)
    });
    let (local, _) = serve_http(([127, 0, 0, 1], 0).into(), stop.clone(), max_body, "light", handler)?;
    Ok(LightHandle { local, stop, shared })
}
