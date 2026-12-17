//! A read-only block explorer served as plain HTML.
//!
//! It is a separate listener from the wallet interface (`rpc`), because the two
//! have opposite audiences: the wallet interface accepts transactions and must
//! stay private, while the explorer only shows public chain data and is meant
//! to be opened in a browser. Apart from a light wallet's transaction and a
//! signed message to check, it accepts nothing but `GET`, never changes node
//! state, and its pages contain no scripts.
//!
//! ```text
//! GET /                    network summary and recent blocks (?before=HEIGHT pages back)
//! GET /block/<height|hash> one block and its transactions
//! GET /tx/<id>             one confirmed transaction
//! GET /address/<address>   balance, key scheme and recent transactions
//! GET /search?q=...        height, block hash, transaction id or address
//! ```
//!
//! The same data is available as JSON for a separate web front end (the one in
//! `explorer/`), under `/api`:
//!
//! ```text
//! GET /api/status                    tip, difficulty, parameters, index progress
//! GET /api/blocks?before=H&limit=N   block summaries, newest first (N <= 100)
//! GET /api/block/<height|hash>       a block with its transactions
//! GET /api/tx/<id>                   a confirmed transaction
//! GET /api/address/<address>         balance, key scheme, recent transactions
//! GET /api/search?q=...              {"type": "block"|"tx"|"address", "value": ...}
//! POST /api/verify-message           checks a signed message given as the body
//! ```
//!
//! Amounts are given as decimal strings (`*_coins`), because base units can
//! exceed what a JavaScript number holds exactly.
//!
//! Transactions and addresses are found through an index the explorer builds
//! by reading main-chain blocks from the node. The index is a convenience, not
//! a source of truth: every page re-reads the blocks it shows from the node
//! and checks that they still say what the index claimed, so a reorganisation
//! can make an entry disappear but cannot make a page show stale data.

use crate::message::{SignedMessage, Verdict};
use crate::node::{BlockRef, NodeClient, SubmitError, unix_now};
use crate::rpc::{Handler, HttpRequest, Reply, format_coins, serve_http};
use eonproof_core::block::Block;
use eonproof_core::hash::Hash32;
use eonproof_core::names::NameAction;
use eonproof_core::params::ChainParams;
use eonproof_core::sig::Address;
use eonproof_core::codec::to_hex;
use eonproof_core::tx::{Tx, TxAction, memo_text};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const BLOCKS_PER_PAGE: u64 = 25;
/// Most transactions listed on an address page.
const ADDRESS_TXS_SHOWN: usize = 50;
/// Most places looked at to find them: some may be left from blocks since replaced.
const ADDRESS_PLACES_READ: usize = 2 * ADDRESS_TXS_SHOWN;
/// Most stamps of one document listed; the first is the one that matters.
const STAMPS_SHOWN: usize = 20;
/// Entries to one puzzle listed in one answer, oldest first. The rest follow a page at a time.
const HUNT_ENTRIES_PER_PAGE: usize = 500;
/// Keys kept for one address and one puzzle. An address pays for each it gives.
const HUNT_KEYS_KEPT: usize = 8;
/// Blocks indexed per pass, so that a long catch-up never holds the index lock
/// or monopolises the node for long.
const INDEX_BATCH: u64 = 200;

const SECURITY_HEADERS: &str = "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\r\n\
X-Content-Type-Options: nosniff\r\n\
Referrer-Policy: no-referrer\r\n\
Cache-Control: no-store\r\n";

/// What the index remembers about a main-chain block.
#[derive(Clone)]
struct BlockRow {
    hash: Hash32,
    timestamp: u64,
    miner: Address,
    difficulty: u64,
    txs: u32,
    size: u32,
}

/// The network's hash rate, in hashes per second, from the blocks it has
/// actually found: the work in the last `HASH_RATE_BLOCKS` blocks over the
/// time since the block before them, up to `now`. Counting up to `now` makes
/// the figure fall while a block is awaited, as it should when miners leave.
///
/// The difficulty alone does not say this: it is what the rule asks for, and
/// lags behind miners joining or leaving. It is used only when there are too
/// few blocks to measure.
fn measured_hash_rate(blocks: &[BlockRow], now: u64, difficulty: u64, block_time: u64) -> u64 {
    const HASH_RATE_BLOCKS: usize = 30;
    if blocks.len() < 3 {
        return difficulty / block_time.max(1);
    }
    let counted = HASH_RATE_BLOCKS.min(blocks.len() - 1);
    let first = blocks.len() - counted;
    let work: u128 = blocks[first..].iter().map(|row| row.difficulty as u128).sum();
    let seconds = now.max(blocks[blocks.len() - 1].timestamp).saturating_sub(blocks[first - 1].timestamp).max(1);
    u64::try_from(work / seconds as u128).unwrap_or(u64::MAX)
}

/// Position of a transaction: block height and index within the block.
type TxPos = (u64, u32);

#[derive(Default)]
struct Index {
    /// Main-chain blocks; the position in the vector is the height.
    blocks: Vec<BlockRow>,
    by_tx: HashMap<Hash32, TxPos>,
    /// Transactions an address sent or received, oldest first.
    by_address: HashMap<Address, Vec<TxPos>>,
    /// Payments that stamp a document (see `stamp`), by its fingerprint, oldest first.
    by_stamp: HashMap<[u8; 32], Vec<TxPos>>,
    /// Payments that enter a puzzle (see `hunt`), by the puzzle's number, oldest first.
    by_hunt: HashMap<u32, Vec<TxPos>>,
    /// The keys an address has given to open its entries to a puzzle, with where each was given.
    hunt_keys: HashMap<(u32, Address), Vec<(TxPos, crate::hunt::Key)>>,
}

impl Index {
    /// Forgets the newest block, which is no longer part of the chain. The lists of places are
    /// left as they are, because whoever reads one checks what is at each place now; the keys
    /// are read from here and nowhere else, so those the block gave go with it.
    fn pop(&mut self) {
        if self.blocks.pop().is_some() {
            let height = self.blocks.len() as u64;
            self.hunt_keys.retain(|_, keys| {
                keys.retain(|((at, _), _)| *at < height);
                !keys.is_empty()
            });
        }
    }

    fn push(&mut self, block: &Block) {
        let height = self.blocks.len() as u64;
        for (i, tx) in block.txs.iter().enumerate() {
            let pos = (height, i as u32);
            self.by_tx.insert(tx.id(), pos);
            let mut note = |addr: Address| {
                add_place(self.by_address.entry(addr).or_default(), pos);
            };
            note(tx.body.from);
            // The address a name is handed to sees that in its own history.
            if let TxAction::Name(NameAction::Transfer { to, .. }) = &tx.body.action {
                note(*to);
            }
            if let TxAction::Transfer { to, memo, .. } = &tx.body.action {
                note(*to);
                if let Some(fingerprint) = crate::stamp::fingerprint_in(memo) {
                    add_place(self.by_stamp.entry(fingerprint).or_default(), pos);
                }
                if let Some((puzzle, _)) = crate::hunt::entry_in(memo) {
                    add_place(self.by_hunt.entry(puzzle).or_default(), pos);
                }
                if let Some((puzzle, key)) = crate::hunt::key_in(memo) {
                    // The first few an address gives are kept; it has no use for more than its entries.
                    let list = self.hunt_keys.entry((puzzle, tx.body.from)).or_default();
                    if list.len() < HUNT_KEYS_KEPT {
                        list.push((pos, key));
                    }
                }
            }
        }
        self.blocks.push(BlockRow {
            hash: block.hash(),
            timestamp: block.header.timestamp,
            miner: block.header.miner,
            difficulty: block.header.difficulty,
            txs: block.txs.len() as u32,
            size: block.encode().len() as u32,
        });
    }
}

/// Adds the place of a transaction to a list kept in the chain's order. Blocks are added in
/// order, so a place already there that is not before this one was in a block since replaced, or
/// is this same place noted twice. Either way it goes, and no place is listed twice.
fn add_place(list: &mut Vec<TxPos>, place: TxPos) {
    while list.last().is_some_and(|last| *last >= place) {
        list.pop();
    }
    list.push(place);
}

/// Whether a transaction belongs in an address's history: it sent it, was paid by it, or was handed a name by it.
fn involves(tx: &Tx, addr: &Address) -> bool {
    tx.body.from == *addr || matches!(&tx.body.action, TxAction::Transfer { to, .. } | TxAction::Name(NameAction::Transfer { to, .. }) if to == addr)
}

/// Brings the index up to date with the node's main chain. Returns true if it
/// stopped early because there is more to do.
fn update_index(client: &NodeClient, index: &Mutex<Index>) -> bool {
    let Ok(status) = client.status() else { return false };
    // Drop blocks that are no longer on the main chain. Entries in the lookup
    // maps that pointed at them are left behind and filtered when read.
    loop {
        let top = {
            let Ok(guard) = index.lock() else { return false };
            match guard.blocks.last() {
                None => break,
                Some(row) => (guard.blocks.len() as u64 - 1, row.hash),
            }
        };
        match client.block(BlockRef::Height(top.0)) {
            Err(_) => return false,
            Ok(Some(block)) if block.hash() == top.1 => break,
            Ok(_) => {
                if let Ok(mut guard) = index.lock() {
                    // Only pop if nothing changed while the lock was released.
                    if guard.blocks.len() as u64 == top.0 + 1 {
                        guard.pop();
                    }
                }
            }
        }
    }
    for _ in 0..INDEX_BATCH {
        let (next, parent) = {
            let Ok(guard) = index.lock() else { return false };
            (guard.blocks.len() as u64, guard.blocks.last().map(|row| row.hash))
        };
        if next > status.height {
            return false;
        }
        let Ok(Some(block)) = client.block(BlockRef::Height(next)) else { return false };
        // The chain moved between reads; start over on the next pass.
        if parent.is_some_and(|p| p != block.header.prev_hash) {
            return true;
        }
        if let Ok(mut guard) = index.lock() {
            if guard.blocks.len() as u64 == next {
                guard.push(&block);
            }
        }
    }
    true
}

/// Starts the explorer. Returns the bound address and the server thread.
pub fn serve(
    addr: SocketAddr,
    client: NodeClient,
    network: String,
    stop: Arc<AtomicBool>,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let index = Arc::new(Mutex::new(Index::default()));
    {
        let (client, index, stop) = (client.clone(), index.clone(), stop.clone());
        thread::Builder::new().name("explorer-index".into()).spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if !update_index(&client, &index) {
                    thread::sleep(Duration::from_millis(500));
                }
            }
        })?;
    }
    // The one request with a body is a transaction from a light wallet, in hex.
    let max_body = 2 * client.params.max_tx_bytes as usize + 64;
    let explorer = Explorer { client, index, network, submissions: Mutex::new((SUBMIT_BURST, Instant::now())) };
    let handler: Handler = Arc::new(move |request| explorer.reply(request));
    serve_http(addr, stop, max_body, "explorer", handler)
}

struct Explorer {
    client: NodeClient,
    index: Arc<Mutex<Index>>,
    network: String,
    /// Transactions this interface may still accept, and when that was last
    /// topped up. Checking a signature costs the node time, so however many
    /// callers there are, only so many transactions are looked at per second.
    submissions: Mutex<(f64, Instant)>,
}

const SUBMIT_BURST: f64 = 40.0;
const SUBMIT_PER_SECOND: f64 = 4.0;

/// A page, or the reason there is none.
enum Page {
    Html { title: String, body: String },
    Json(Value),
    Redirect(String),
    NotFound(String),
    BadRequest(String),
    Unavailable,
}

impl Explorer {
    fn reply(&self, request: Result<HttpRequest, u16>) -> Reply {
        let page = match request {
            Err(status) => return self.render(status, "Bad request", &notice("The request could not be read.")),
            Ok(r) if r.method == "POST" && r.path == "/api/light/submit" => return self.light_submit(&r.body),
            Ok(r) if r.method == "POST" && r.path == "/api/verify-message" => return self.verify_message(&r.body),
            Ok(r) if r.method != "GET" => {
                return self.render(405, "Not allowed", &notice("The explorer is read-only."));
            }
            Ok(r) if r.path.starts_with("/api/") => return self.api_reply(&r.path),
            Ok(r) => self.route(&r.path),
        };
        match page {
            Page::Json(value) => Reply::json(200, &value),
            Page::Html { title, body } => self.render(200, &title, &body),
            Page::Redirect(location) => {
                // `location` is built only from values this module formatted itself.
                let mut reply = self.render(302, "Redirect", "");
                reply.extra_headers = format!("Location: {location}\r\n{SECURITY_HEADERS}");
                reply
            }
            Page::NotFound(what) => self.render(404, "Not found", &notice(&what)),
            Page::BadRequest(what) => self.render(400, "Bad request", &notice(&what)),
            Page::Unavailable => self.render(503, "Unavailable", &notice("The node did not answer. Try again in a moment.")),
        }
    }

    /// Answers an `/api` request. Every outcome, including errors, is JSON.
    fn api_reply(&self, path: &str) -> Reply {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        let page = match segments.as_slice() {
            ["api", "status"] => self.api_status(),
            ["api", "blocks"] => self.api_blocks(query),
            ["api", "network"] => self.api_network(),
            ["api", "block", which] => self.api_block(which),
            ["api", "tx", id] => self.api_tx(id),
            ["api", "mempool"] => self.api_mempool(),
            ["api", "stamp", fingerprint] => self.api_stamp(fingerprint),
            ["api", "hunt", puzzle] => self.api_hunt(puzzle, query),
            ["api", "address", addr] => self.api_address(addr),
            ["api", "name", name] => self.api_name(name),
            ["api", "search"] => self.api_search(query),
            ["api", "light", "headers"] => self.light_headers(query),
            ["api", "light", "account", addr] => self.light_account(addr, query),
            ["api", "light", "name", name] => self.light_name(name, query),
            ["api", "light", "names", addr] => self.light_names(addr),
            ["api", "light", "tx", id] => self.light_tx(id),
            ["api", "light", "history", addr] => self.light_history(addr),
            _ => Page::NotFound("unknown endpoint".into()),
        };
        let (status, value) = match page {
            Page::Json(value) => (200, value),
            Page::NotFound(what) => (404, json!({ "error": what })),
            Page::BadRequest(what) => (400, json!({ "error": what })),
            Page::Unavailable => (503, json!({ "error": "the node did not answer" })),
            Page::Html { .. } | Page::Redirect(_) => (500, json!({ "error": "internal error" })),
        };
        let mut reply = Reply::json(status, &value);
        reply.extra_headers = "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n".to_string();
        reply
    }

    fn api_status(&self) -> Page {
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let params = &self.client.params;
        let Ok((indexed, hash_rate)) = self.index.lock().map(|index| (index.blocks.len() as u64, measured_hash_rate(&index.blocks, unix_now(), status.difficulty, params.block_time))) else {
            return Page::Unavailable;
        };
        Page::Json(json!({
            "network": self.network,
            "chain_id": params.chain_id,
            "chain_tag": crate::spec::chain_tag(params.chain_id),
            "address_prefix": eonproof_core::sig::address_prefix(),
            "height": status.height,
            "tip": status.tip.to_hex(),
            "genesis": status.genesis.to_hex(),
            "next_difficulty": status.difficulty.to_string(),
            // Measured from the last blocks found, not read off the difficulty.
            "hash_rate": hash_rate.to_string(),
            "total_work": status.total_work.to_string(),
            "block_time_secs": params.block_time,
            "next_reward_coins": format_coins(params.subsidy(status.height + 1)),
            "min_fee_per_byte": params.min_fee_per_byte,
            "max_block_bytes": params.max_block_bytes,
            "expiry_height": params.expiry_height,
            "expiry_required": params.expiry_required,
            "reward_maturity_blocks": params.reward_maturity,
            "pending_transactions": status.mempool_txs,
            "peers": status.peers,
            "indexed_blocks": indexed,
            "time": unix_now(),
        }))
    }

    /// How the network is doing, from the chain alone: who found the blocks of the
    /// last day and week, how long the newest blocks took, and where difficulty has gone.
    fn api_network(&self) -> Page {
        const RECENT: usize = 240;
        const POINTS: usize = 168;
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        // Coins nobody can spend: what was paid for names and to open accounts sits at two addresses no key hashes to.
        // The node is asked before the index is taken, not while it is held: a node busy with a block answers when
        // it can, and meanwhile nothing else that reads the index, nor the thread that adds blocks to it, should wait.
        let held = |address: Address| self.client.account(address).map(|info| info.balance);
        let (names_account, opened_accounts) = (eonproof_core::names::names_account(), eonproof_core::state::opened_accounts());
        let (Ok(for_names), Ok(for_accounts)) = (held(names_account), held(opened_accounts)) else { return Page::Unavailable };
        let Ok(index) = self.index.lock() else { return Page::Unavailable };
        let now = unix_now();
        let window = |secs: u64| {
            let from = now.saturating_sub(secs);
            let mut found: HashMap<Address, (u64, u64)> = HashMap::new();
            let mut blocks = 0u64;
            for row in index.blocks.iter().rev().take_while(|row| row.timestamp >= from) {
                let entry = found.entry(row.miner).or_default();
                entry.0 += 1;
                entry.1 = entry.1.max(row.timestamp);
                blocks += 1;
            }
            let mut miners: Vec<(Address, (u64, u64))> = found.into_iter().collect();
            miners.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.0.cmp(&b.0.0)));
            json!({
                "seconds": secs,
                "blocks": blocks,
                "miners": miners.iter().map(|(address, (count, last))| json!({ "address": address.to_string(), "blocks": count, "last_block_time": last })).collect::<Vec<_>>(),
            })
        };
        let start = index.blocks.len().saturating_sub(RECENT);
        let recent: Vec<Value> = index.blocks[start..]
            .iter()
            .enumerate()
            .map(|(i, row)| json!({ "height": start + i, "timestamp": row.timestamp, "miner": row.miner.to_string(), "difficulty": row.difficulty.to_string(), "transactions": row.txs }))
            .collect();
        // Difficulty over the last week, at evenly spaced blocks.
        let week: Vec<(usize, &BlockRow)> = index.blocks.iter().enumerate().rev().take_while(|(_, row)| row.timestamp >= now.saturating_sub(7 * 86400)).collect();
        let step = week.len().div_ceil(POINTS).max(1);
        let difficulty: Vec<Value> = week.iter().rev().step_by(step).map(|(height, row)| json!([height, row.timestamp, row.difficulty.to_string()])).collect();
        let params = &self.client.params;
        let issued = params.alloc.iter().map(|(_, amount)| u128::from(*amount)).sum::<u128>() + params.issued_through(status.height);
        let destroyed = u128::from(for_names) + u128::from(for_accounts);
        let whole = |amount: u128| format_coins(u64::try_from(amount).unwrap_or(u64::MAX));
        Page::Json(json!({
            "supply": {
                "issued_coins": whole(issued),
                "destroyed_coins": whole(destroyed),
                "remaining_coins": whole(issued.saturating_sub(destroyed)),
                "cap_coins": whole(params.max_supply()),
                "unmined_coins": whole(params.max_supply().saturating_sub(issued)),
                "destroyed": [
                    { "for": "names", "address": names_account.to_string(), "coins": format_coins(for_names) },
                    { "for": "accounts", "address": opened_accounts.to_string(), "coins": format_coins(for_accounts) },
                ],
                "account_charge_height": params.account_charge.map(|c| c.height),
                "account_charge_coins": params.account_charge.map(|c| format_coins(c.amount)),
            },
            "time": now,
            "height": status.height,
            "block_time_secs": params.block_time,
            "next_difficulty": status.difficulty.to_string(),
            // Nodes connected to the one answering; the network has at least this many more.
            "peers": status.peers,
            "pending_transactions": status.mempool_txs,
            "upgrade_height": params.upgrade_height,
            "expiry_height": params.expiry_height,
            "expiry_required": params.expiry_required,
            "day": window(86400),
            "week": window(7 * 86400),
            "recent": recent,
            "difficulty": difficulty,
        }))
    }

    fn api_blocks(&self, query: &str) -> Page {
        let before = query_value(query, "before").and_then(|v| v.parse::<u64>().ok());
        let limit = query_value(query, "limit").and_then(|v| v.parse::<u64>().ok()).unwrap_or(BLOCKS_PER_PAGE).clamp(1, 100);
        let Ok(index) = self.index.lock() else { return Page::Unavailable };
        let end = before.unwrap_or(u64::MAX).min(index.blocks.len() as u64);
        let start = end.saturating_sub(limit);
        let blocks: Vec<Value> = (start..end)
            .rev()
            .map(|height| {
                let row = &index.blocks[height as usize];
                json!({
                    "height": height,
                    "hash": row.hash.to_hex(),
                    "timestamp": row.timestamp,
                    "miner": row.miner.to_string(),
                    "difficulty": row.difficulty.to_string(),
                    "transactions": row.txs,
                    "size_bytes": row.size,
                })
            })
            .collect();
        Page::Json(json!({ "blocks": blocks, "indexed_blocks": index.blocks.len() }))
    }

    fn api_block(&self, which: &str) -> Page {
        let reference = if let Ok(height) = which.parse::<u64>() {
            BlockRef::Height(height)
        } else if let Ok(hash) = Hash32::from_hex(which) {
            BlockRef::Hash(hash)
        } else {
            return Page::BadRequest("expected a block height or a 64-digit block hash".into());
        };
        let by_height = matches!(reference, BlockRef::Height(_));
        let block = match self.client.block(reference) {
            Err(_) => return Page::Unavailable,
            Ok(None) => return Page::NotFound("block not found".into()),
            Ok(Some(block)) => block,
        };
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let h = &block.header;
        let on_main = by_height || self.main_chain_height(&block).is_some();
        let fees = block.txs.iter().fold(0u64, |sum, tx| sum.saturating_add(tx.body.fee));
        let subsidy = if h.height == 0 { 0 } else { self.client.params.subsidy(h.height) };
        Page::Json(json!({
            "height": h.height,
            "hash": block.hash().to_hex(),
            "prev_hash": if h.height == 0 { Value::Null } else { json!(h.prev_hash.to_hex()) },
            "timestamp": h.timestamp,
            "miner": if h.height == 0 { Value::Null } else { json!(h.miner.to_string()) },
            "difficulty": h.difficulty.to_string(),
            "nonce": h.nonce.to_string(),
            "tx_root": h.tx_root.to_hex(),
            "state_root": h.state_root.to_hex(),
            "size_bytes": block.encode().len(),
            "main_chain": on_main,
            "confirmations": if on_main { status.height.saturating_sub(h.height) + 1 } else { 0 },
            "has_next": on_main && h.height < status.height,
            "subsidy_coins": format_coins(subsidy),
            "fees_coins": format_coins(fees),
            "reward_coins": format_coins(subsidy.saturating_add(fees)),
            // The height at which the miner can spend this block's reward.
            "reward_spendable_height": h.height.saturating_add(self.client.params.reward_maturity),
            // The text the network's first block was made with, if any.
            "message": if h.height == 0 && !self.client.params.genesis_message.is_empty() { json!(self.client.params.genesis_message) } else { Value::Null },
            "transactions": block.txs.iter().map(|tx| tx_summary(tx, h.height, h.timestamp)).collect::<Vec<_>>(),
        }))
    }

    /// Every confirmed payment that stamps the document with this SHA-256 fingerprint, oldest first.
    fn api_stamp(&self, text: &str) -> Page {
        let Some(fingerprint) = crate::stamp::parse_fingerprint(text) else {
            return Page::BadRequest("expected a SHA-256 fingerprint: 64 hex digits, lower case".into());
        };
        let positions: Vec<TxPos> = {
            let Ok(index) = self.index.lock() else { return Page::Unavailable };
            index.by_stamp.get(&fingerprint).map(|list| list.iter().take(STAMPS_SHOWN).copied().collect()).unwrap_or_default()
        };
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let mut stamps = Vec::new();
        for (height, i) in positions {
            let Ok(block) = self.client.block(BlockRef::Height(height)) else { return Page::Unavailable };
            // A position left behind by a reorganisation no longer holds this stamp.
            let Some(tx) = block.as_ref().and_then(|b| b.txs.get(i as usize)) else { continue };
            let TxAction::Transfer { memo, .. } = &tx.body.action else { continue };
            if crate::stamp::fingerprint_in(memo) != Some(fingerprint) {
                continue;
            }
            let block = block.as_ref().expect("checked above");
            stamps.push(json!({
                "id": tx.id().to_hex(),
                "by": tx.body.from.to_string(),
                "block_height": height,
                "block_hash": block.hash().to_hex(),
                "timestamp": block.header.timestamp,
                "confirmations": status.height.saturating_sub(height) + 1,
            }));
        }
        if stamps.is_empty() {
            return Page::NotFound("no confirmed payment stamps a document with this fingerprint".into());
        }
        Page::Json(json!({ "fingerprint": text, "stamps": stamps }))
    }

    /// The confirmed entries to a puzzle, oldest first, a page at a time:
    /// `?after=HEIGHT,POSITION` gives those that follow that place in the chain,
    /// and an answer with more to come says where to go on from in `next`.
    /// An entry says who sealed it and when, and carries the keys that address
    /// has given since, any of which may open it. Whether it is right shows
    /// once it is opened and the answer is known.
    fn api_hunt(&self, text: &str, query: &str) -> Page {
        let Some(puzzle) = text.parse::<u32>().ok().filter(|n| (1..=crate::hunt::MAX_PUZZLE).contains(n) && n.to_string() == text) else {
            return Page::BadRequest(format!("expected a puzzle number from 1 to {}", crate::hunt::MAX_PUZZLE));
        };
        let after = match query_value(query, "after") {
            None => None,
            Some(place) => match place.split_once(',').and_then(|(h, i)| Some((h.parse::<u64>().ok()?, i.parse::<u32>().ok()?))) {
                Some(place) => Some(place),
                None => return Page::BadRequest("expected after=HEIGHT,POSITION".into()),
            },
        };
        let (positions, more) = {
            let Ok(index) = self.index.lock() else { return Page::Unavailable };
            hunt_page(index.by_hunt.get(&puzzle).map(Vec::as_slice).unwrap_or(&[]), after, HUNT_ENTRIES_PER_PAGE)
        };
        let next = positions.last().filter(|_| more).map(|(height, i)| format!("{height},{i}"));
        let mut entries = Vec::new();
        let mut sealed_by = Vec::new();
        // Entries in one block are read from one copy of it.
        let mut held: Option<(u64, Option<Block>)> = None;
        for (height, i) in positions {
            if held.as_ref().map(|(at, _)| *at) != Some(height) {
                let Ok(block) = self.client.block(BlockRef::Height(height)) else { return Page::Unavailable };
                held = Some((height, block));
            }
            let Some(block) = held.as_ref().and_then(|(_, block)| block.as_ref()) else { continue };
            // A position left behind by a reorganisation no longer holds this entry.
            let Some(tx) = block.txs.get(i as usize) else { continue };
            let TxAction::Transfer { memo, .. } = &tx.body.action else { continue };
            let Some((number, fingerprint)) = crate::hunt::entry_in(memo) else { continue };
            if number != puzzle {
                continue;
            }
            entries.push(json!({
                "id": tx.id().to_hex(),
                "by": tx.body.from.to_string(),
                "fingerprint": eonproof_core::codec::to_hex(&fingerprint),
                "block_height": height,
                "position": i,
                "timestamp": block.header.timestamp,
            }));
            sealed_by.push(((height, i), tx.body.from));
        }
        // An entry is opened by a key its own address gave later in the chain than the seal.
        {
            let Ok(index) = self.index.lock() else { return Page::Unavailable };
            for (entry, (place, by)) in entries.iter_mut().zip(sealed_by) {
                let keys = index.hunt_keys.get(&(puzzle, by)).map(Vec::as_slice).unwrap_or(&[]);
                entry["keys"] = keys.iter().filter(|(at, _)| *at > place).map(|((height, i), key)| json!({ "key": eonproof_core::codec::to_hex(key), "block_height": height, "position": i })).collect();
            }
        }
        Page::Json(json!({ "puzzle": puzzle, "entries": entries, "more": more, "next": next }))
    }

    fn api_tx(&self, id: &str) -> Page {
        let Ok(id) = Hash32::from_hex(id) else {
            return Page::BadRequest("expected a 64-digit transaction id".into());
        };
        let (block, i) = match self.find_tx(&id) {
            Err(()) => return Page::Unavailable,
            Ok(None) => return self.api_waiting_tx(id),
            Ok(Some(found)) => found,
        };
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let tx = &block.txs[i];
        let mut value = tx_summary(tx, block.header.height, block.header.timestamp);
        if let Some(object) = value.as_object_mut() {
            object.insert("pending".into(), json!(false));
            object.insert("block_hash".into(), json!(block.hash().to_hex()));
            object.insert("position".into(), json!(i));
            object.insert("confirmations".into(), json!(status.height.saturating_sub(block.header.height) + 1));
            object.insert("nonce".into(), json!(tx.body.nonce.to_string()));
            object.insert("signature_bytes".into(), json!(tx.signature.len()));
            // A node that discards old signatures (--prune) no longer holds this one;
            // the sizes it reports for such a transaction are of what it kept.
            object.insert("signature_discarded".into(), json!(tx.signature.is_empty()));
            object.insert("registers_key".into(), json!(tx.auth_key.as_ref().map(|key| key.describe())));
            object.insert("price_coins".into(), json!(name_price(&self.client.params, tx, block.header.height).map(format_coins)));
        }
        Page::Json(value)
    }

    /// A transaction no block holds yet, as this node's pool has it. Other
    /// nodes may hold other transactions; nothing here is final.
    fn api_waiting_tx(&self, id: Hash32) -> Page {
        let (tx, place) = match self.client.waiting_tx(id) {
            Err(_) => return Page::Unavailable,
            Ok(None) => return Page::NotFound("no transaction with this id is known, confirmed or waiting".into()),
            Ok(Some(found)) => found,
        };
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let mut value = tx_summary(&tx, 0, 0);
        if let Some(object) = value.as_object_mut() {
            object.insert("pending".into(), json!(true));
            // Its place in the block a miner would make now, or null if that block has no room for it.
            object.insert("next_block_position".into(), json!(place));
            object.insert("confirmations".into(), json!(0));
            object.insert("nonce".into(), json!(tx.body.nonce.to_string()));
            object.insert("signature_bytes".into(), json!(tx.signature.len()));
            object.insert("signature_discarded".into(), json!(false));
            object.insert("registers_key".into(), json!(tx.auth_key.as_ref().map(|key| key.describe())));
            // The price follows the block reward, so this is what the next block would take.
            object.insert("price_coins".into(), json!(name_price(&self.client.params, &tx, status.height + 1).map(format_coins)));
        }
        Page::Json(value)
    }

    /// What is waiting to be mined, and what the next block would take of it.
    fn api_mempool(&self) -> Page {
        let Ok(waiting) = self.client.waiting(WAITING_LISTED) else { return Page::Unavailable };
        let params = &self.client.params;
        let budget = eonproof_core::miner::template_budget(params);
        let next_bytes: usize = waiting.next_block.iter().map(|tx| tx.encoded_len()).sum();
        let next_fees = waiting.next_block.iter().fold(0u64, |sum, tx| sum.saturating_add(tx.body.fee));
        // Fee per byte of each transaction the next block would take, lowest first.
        let mut rates: Vec<f64> = waiting.next_block.iter().map(|tx| tx.body.fee as f64 / tx.encoded_len().max(1) as f64).collect();
        rates.sort_by(|a, b| a.total_cmp(b));
        let rate = |at: usize| rates.get(at).map(|r| (r * 100.0).round() / 100.0);
        let listed = waiting.next_block.iter().chain(waiting.later.iter()).take(WAITING_LISTED);
        Page::Json(json!({
            "transactions": waiting.count,
            "size_bytes": waiting.bytes,
            "min_fee_per_byte": params.min_fee_per_byte,
            "next_block": {
                "transactions": waiting.next_block.len(),
                "size_bytes": next_bytes,
                "room_bytes": budget,
                "fees_coins": format_coins(next_fees),
                // In the smallest unit per byte; null when nothing is waiting.
                "fee_per_byte": { "low": rate(0), "median": rate(rates.len() / 2), "high": rates.len().checked_sub(1).and_then(rate) },
            },
            // True when more is waiting than one block takes: paying more than the lowest rate above gets in sooner.
            "congested": waiting.count > waiting.next_block.len(),
            // The next block's first, then some of the rest.
            "listed": listed.enumerate().map(|(i, tx)| {
                let mut value = tx_summary(tx, 0, 0);
                if let Some(object) = value.as_object_mut() {
                    object.insert("pending".into(), json!(true));
                    object.insert("next_block_position".into(), json!((i < waiting.next_block.len()).then_some(i)));
                }
                value
            }).collect::<Vec<_>>(),
        }))
    }

    // What a wallet that keeps only headers asks for (see `light.rs`). Every
    // answer is either headers, which it checks itself, or a proof against one.

    fn light_headers(&self, query: &str) -> Page {
        let from = query_value(query, "from").and_then(|v| v.parse::<u64>().ok()).unwrap_or(1).max(1);
        let limit = query_value(query, "limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(crate::light::MAX_HEADERS).clamp(1, crate::light::MAX_HEADERS);
        let Ok(headers) = self.client.headers(from, limit) else { return Page::Unavailable };
        Page::Json(json!({ "from": from, "headers": headers.iter().map(|h| to_hex(&h.encode())).collect::<Vec<_>>() }))
    }

    fn light_account(&self, text: &str, query: &str) -> Page {
        let Ok(addr) = Address::parse(text) else {
            return Page::BadRequest("not a valid address".into());
        };
        let height = match query_value(query, "height") {
            None => None,
            Some(text) => match text.parse::<u64>() {
                Ok(height) => Some(height),
                Err(_) => return Page::BadRequest("height must be a number".into()),
            },
        };
        match self.client.account_proof(addr, height) {
            Err(_) => Page::Unavailable,
            Ok(None) => Page::NotFound("this node keeps balances only for recent blocks; ask for a height nearer the tip".into()),
            Ok(Some((header, proof))) => {
                let mut w = eonproof_core::codec::Writer::new();
                proof.encode(&mut w);
                // The proof gives only the digest of the account's key. The key itself is sent
                // along (as it is now, which is nearly always as it was then) for the wallet to
                // compare with that digest.
                let key = self.client.account(addr).ok().and_then(|a| a.key).map(|k| {
                    let mut w = eonproof_core::codec::Writer::new();
                    k.encode(&mut w);
                    to_hex(&w.finish())
                });
                Page::Json(json!({ "height": header.height, "header": to_hex(&header.encode()), "proof": to_hex(&w.finish()), "key": key }))
            }
        }
    }

    /// What the state after a block holds for a name, with the two proofs a
    /// wallet that keeps only headers needs: of the names account under the
    /// header's state root, and of the name under the root that account carries.
    fn light_name(&self, name: &str, query: &str) -> Page {
        if !eonproof_core::names::valid_name(name) {
            return Page::BadRequest("not a name that can be registered".into());
        }
        let height = match query_value(query, "height") {
            None => None,
            Some(text) => match text.parse::<u64>() {
                Ok(height) => Some(height),
                Err(_) => return Page::BadRequest("height must be a number".into()),
            },
        };
        match self.client.name_proof(name.to_string(), height) {
            Err(_) => Page::Unavailable,
            Ok(None) => Page::NotFound("this node keeps names only for recent blocks; ask for a height nearer the tip".into()),
            Ok(Some((header, account_proof, name_proof))) => {
                let hex = |encode: &dyn Fn(&mut eonproof_core::codec::Writer)| {
                    let mut w = eonproof_core::codec::Writer::new();
                    encode(&mut w);
                    to_hex(&w.finish())
                };
                Page::Json(json!({
                    "height": header.height,
                    "header": to_hex(&header.encode()),
                    "account_proof": hex(&|w| account_proof.encode(w)),
                    "name_proof": hex(&|w| name_proof.encode(w)),
                }))
            }
        }
    }

    fn light_tx(&self, id: &str) -> Page {
        let Ok(id) = Hash32::from_hex(id) else {
            return Page::BadRequest("expected a 64-digit transaction id".into());
        };
        let (block, i) = match self.find_tx(&id) {
            Err(()) => return Page::Unavailable,
            Ok(None) => return Page::NotFound("no confirmed transaction with this id is known".into()),
            Ok(Some(found)) => found,
        };
        let tx = &block.txs[i];
        // The block commits to each transaction together with its signatures, so without them nothing can be proved.
        if tx.signature.is_empty() {
            return Page::NotFound("this node has discarded this transaction's signatures; ask a node that keeps everything".into());
        }
        let hashes: Vec<Hash32> = block.txs.iter().map(Tx::witness_hash).collect();
        let Some(proof) = eonproof_core::hash::merkle_proof(&hashes, i) else { return Page::Unavailable };
        let mut w = eonproof_core::codec::Writer::new();
        proof.encode(&mut w);
        Page::Json(json!({
            "height": block.header.height,
            "header": to_hex(&block.header.encode()),
            "proof": to_hex(&w.finish()),
            "tx": to_hex(&tx.encode()),
        }))
    }

    /// The recent transactions of an address, each with the proof that it is in its block.
    /// The names an address is said to hold, for a wallet that keeps only headers: it asks
    /// for a proof of each (`light_name`) and believes none without one.
    fn light_names(&self, text: &str) -> Page {
        let Ok(addr) = Address::parse(text) else {
            return Page::BadRequest("not a valid address".into());
        };
        match self.names_of(&addr) {
            Ok(names) => Page::Json(json!({ "address": addr.to_string(), "names": names })),
            Err(_) => Page::Unavailable,
        }
    }

    /// Those whose signatures this node has discarded are left out and counted in `unproved`.
    fn light_history(&self, text: &str) -> Page {
        let Ok(addr) = Address::parse(text) else {
            return Page::BadRequest("not a valid address".into());
        };
        let positions: Vec<TxPos> = {
            let Ok(index) = self.index.lock() else { return Page::Unavailable };
            let list = index.by_address.get(&addr).map(Vec::as_slice).unwrap_or(&[]);
            list.iter().rev().take(ADDRESS_PLACES_READ).copied().collect()
        };
        let mut blocks: HashMap<u64, Option<(Block, Vec<Hash32>)>> = HashMap::new();
        let (mut found, mut unproved) = (Vec::new(), 0u64);
        for (height, i) in positions {
            if found.len() as u64 + unproved == ADDRESS_TXS_SHOWN as u64 {
                break;
            }
            if !blocks.contains_key(&height) {
                let Ok(block) = self.client.block(BlockRef::Height(height)) else { return Page::Unavailable };
                blocks.insert(height, block.map(|b| { let hashes = b.txs.iter().map(Tx::witness_hash).collect(); (b, hashes) }));
            }
            let Some(Some((block, hashes))) = blocks.get(&height) else { continue };
            let Some(tx) = block.txs.get(i as usize) else { continue };
            // The index keeps entries of blocks that have since been replaced. What sits at such
            // a place now is someone else's transaction, and a light wallet that is sent one
            // believes nothing else in the answer.
            if !involves(tx, &addr) {
                continue;
            }
            if tx.signature.is_empty() {
                unproved += 1;
                continue;
            }
            let Some(proof) = eonproof_core::hash::merkle_proof(hashes, i as usize) else { continue };
            let mut w = eonproof_core::codec::Writer::new();
            proof.encode(&mut w);
            found.push(json!({ "height": height, "proof": to_hex(&w.finish()), "tx": to_hex(&tx.encode()) }));
        }
        Page::Json(json!({ "transactions": found, "unproved": unproved }))
    }

    /// Takes a transaction from a wallet that runs no node of its own and hands it to this node.
    fn light_submit(&self, body: &[u8]) -> Reply {
        let answer = |status: u16, value: Value| {
            let mut reply = Reply::json(status, &value);
            reply.extra_headers = "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n".to_string();
            reply
        };
        let error = |status: u16, message: &str| answer(status, json!({ "error": message }));
        if !self.may_check_a_signature() {
            return error(429, "too many transactions are being submitted; try again in a moment");
        }
        let Some(bytes) = std::str::from_utf8(body).ok().and_then(|text| eonproof_core::codec::from_hex(text.trim()).ok()) else {
            return error(400, "the body must be a transaction in hex");
        };
        let Ok(tx) = Tx::decode(&bytes) else {
            return error(400, "the transaction cannot be decoded");
        };
        match self.client.submit(tx) {
            Ok(id) => answer(200, json!({ "id": id.to_hex() })),
            Err(SubmitError::Rejected(e)) => error(422, &e),
            Err(SubmitError::NoAnswer(_)) => error(503, "the node did not answer"),
        }
    }

    /// Takes one from the allowance for work that checks a signature.
    fn may_check_a_signature(&self) -> bool {
        self.submissions.lock().is_ok_and(|mut bucket| {
            let (tokens, since) = *bucket;
            let tokens = (tokens + since.elapsed().as_secs_f64() * SUBMIT_PER_SECOND).min(SUBMIT_BURST);
            *bucket = (if tokens >= 1.0 { tokens - 1.0 } else { tokens }, Instant::now());
            tokens >= 1.0
        })
    }

    /// Checks a signed message (see `message`) and says how it stands with
    /// the account it speaks for: the signature, then which key the chain
    /// says the account answers to now, then the names the account holds.
    /// Nothing is kept, and the node's state does not change.
    fn verify_message(&self, body: &[u8]) -> Reply {
        let answer = |status: u16, value: Value| {
            let mut reply = Reply::json(status, &value);
            reply.extra_headers = "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n".to_string();
            reply
        };
        let error = |status: u16, message: &str| answer(status, json!({ "error": message }));
        if !self.may_check_a_signature() {
            return error(429, "too many signatures are being checked; try again in a moment");
        }
        let signed = match std::str::from_utf8(body).map_err(|_| "the body must be a signed message".to_string()).and_then(SignedMessage::parse) {
            Ok(signed) => signed,
            Err(e) => return error(400, &e),
        };
        if signed.address_prefix != eonproof_core::sig::address_prefix() {
            return error(400, "This message was signed for an address on a different Eonproof network.");
        }
        let Ok(standing) = signed.verify() else {
            return error(422, "The signature does not match. The message, the address or the signature was changed, or it was never signed by this address.");
        };
        let (Ok(addr), Ok(key)) = (signed.signer(), signed.public_key()) else {
            return error(400, "This is not a signed message.");
        };
        let Ok(info) = self.client.account(addr) else { return error(503, "the node did not answer") };
        let on_chain = info.key_digest.map(|digest| digest.to_string());
        let Ok(verdict) = signed.judge(&standing, Some(on_chain.as_deref())) else {
            return error(400, "This is not a signed message.");
        };
        let (code, words) = match verdict {
            Verdict::HoldsItNow => ("holds_it_now", "Signed by the key this address answers to now."),
            Verdict::HoldsItUnused | Verdict::HeldItAtFirst => ("holds_it_unused", "Signed by this address's own key. The address has never sent a payment."),
            // A key that was never this address's own and is not its key now: a stranger's.
            Verdict::NoLongerHolds if standing == crate::message::Standing::OtherKey => ("not_its_key", "The signature is sound, but it was not made with the key this address answers to. Whoever signed does not control it."),
            Verdict::NoLongerHolds => ("no_longer_holds", "The signature is sound, but this address now answers to a different key. Whoever signed no longer controls it."),
            Verdict::NotItsKey => ("not_its_key", "The signature is sound, but it was not made with this address's key, and nothing shows the address was moved to it."),
        };
        answer(
            200,
            json!({
                "good": verdict.good(),
                "verdict": code,
                "summary": words,
                "address": addr.to_string(),
                "message": signed.message,
                "scheme": key.scheme().name(),
                "names": if verdict.good() { self.names_of(&addr).unwrap_or_default() } else { Vec::new() },
            }),
        )
    }

    fn api_address(&self, text: &str) -> Page {
        let Ok(addr) = Address::parse(text) else {
            return Page::BadRequest("not a valid address".into());
        };
        let Ok(info) = self.client.account(addr) else { return Page::Unavailable };
        let Ok((found, total)) = self.address_txs(&addr) else { return Page::Unavailable };
        Page::Json(json!({
            "address": addr.to_string(),
            "balance_coins": format_coins(info.balance),
            "transactions_sent": info.nonce.to_string(),
            "key_scheme": info.key_scheme.map(|scheme| scheme.name()),
            "key_kind": info.key.as_ref().map(|key| key.describe()),
            "transaction_count": total,
            "transactions": found.iter().map(|(height, time, tx)| tx_summary(tx, *height, *time)).collect::<Vec<_>>(),
            // The names this address holds, in alphabetical order.
            "names": self.names_of(&addr).unwrap_or_default(),
        }))
    }

    /// The names an address holds, each as `/api/name` gives it.
    fn names_of(&self, addr: &Address) -> Result<Vec<Value>, String> {
        let height = self.client.status()?.height;
        let found = self.client.names(crate::node::NameQuery::OwnedBy(*addr))?;
        Ok(found.iter().map(|record| crate::rpc::name_json(&self.client.params, &record.name, Some(record), height)).collect())
    }

    /// Who holds a name and until when, or that it is free and what a year of it costs.
    fn api_name(&self, name: &str) -> Page {
        if !eonproof_core::names::valid_name(name) {
            return Page::BadRequest("a name is 3 to 32 lowercase letters, digits and hyphens, with no hyphen first, last or doubled".into());
        }
        match (self.client.names(crate::node::NameQuery::Named(name.to_string())), self.client.status()) {
            (Ok(found), Ok(status)) => Page::Json(crate::rpc::name_json(&self.client.params, name, found.first(), status.height)),
            _ => Page::Unavailable,
        }
    }

    fn api_search(&self, query: &str) -> Page {
        match self.search(query) {
            Page::Redirect(location) => {
                let mut parts = location.trim_matches('/').splitn(2, '/');
                match (parts.next(), parts.next()) {
                    (Some(kind @ ("block" | "tx" | "address")), Some(value)) => Page::Json(json!({ "type": kind, "value": value })),
                    _ => Page::BadRequest("empty search".into()),
                }
            }
            other => other,
        }
    }

    /// The most recent confirmed transactions involving an address, newest
    /// first, each with its block height and time, and the total the index
    /// knows of. Every block is re-read: an index entry may describe a block
    /// that has since been replaced.
    #[allow(clippy::type_complexity)]
    fn address_txs(&self, addr: &Address) -> Result<(Vec<(u64, u64, Tx)>, usize), ()> {
        let (positions, total) = {
            let index = self.index.lock().map_err(|_| ())?;
            let list = index.by_address.get(addr).map(Vec::as_slice).unwrap_or(&[]);
            (list.iter().rev().take(ADDRESS_PLACES_READ).copied().collect::<Vec<TxPos>>(), list.len())
        };
        let mut blocks: HashMap<u64, Block> = HashMap::new();
        let mut found = Vec::new();
        for (height, i) in positions {
            if found.len() == ADDRESS_TXS_SHOWN {
                break;
            }
            if !blocks.contains_key(&height) {
                match self.client.block(BlockRef::Height(height)).map_err(|_| ())? {
                    None => continue,
                    Some(block) => {
                        blocks.insert(height, block);
                    }
                }
            }
            let Some(block) = blocks.get(&height) else { continue };
            let Some(tx) = block.txs.get(i as usize) else { continue };
            if involves(tx, addr) {
                found.push((height, block.header.timestamp, tx.clone()));
            }
        }
        Ok((found, total))
    }

    fn route(&self, path: &str) -> Page {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        match segments.as_slice() {
            [""] => self.home(query),
            ["block", which] => self.block(which),
            ["tx", id] => self.tx(id),
            ["address", addr] => self.address(addr),
            ["search"] => self.search(query),
            _ => Page::NotFound("There is no such page.".into()),
        }
    }

    fn home(&self, query: &str) -> Page {
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let before = query_value(query, "before").and_then(|v| v.parse::<u64>().ok());
        let (rows, hash_rate): (Vec<(u64, BlockRow)>, u64) = {
            let Ok(index) = self.index.lock() else { return Page::Unavailable };
            let hash_rate = measured_hash_rate(&index.blocks, unix_now(), status.difficulty, self.client.params.block_time);
            let end = before.unwrap_or(u64::MAX).min(index.blocks.len() as u64);
            let start = end.saturating_sub(BLOCKS_PER_PAGE);
            ((start..end).rev().map(|h| (h, index.blocks[h as usize].clone())).collect(), hash_rate)
        };
        let indexed = rows.first().map(|(h, _)| h + 1).unwrap_or(0);
        let params = &self.client.params;
        let now = unix_now();
        let mut body = String::new();
        let _ = write!(
            body,
            "<div class=\"stats\">{}{}{}{}{}{}</div>",
            stat("Height", &group(status.height)),
            stat("Difficulty", &group(status.difficulty)),
            stat("Estimated hash rate", &format!("{} H/s", group(hash_rate))),
            stat("Block reward", &format!("{} EPROOF", format_coins(params.subsidy(status.height + 1)))),
            stat("Pending transactions", &group(status.mempool_txs as u64)),
            stat("Connected peers", &group(status.peers as u64)),
        );
        let _ = write!(
            body,
            "<dl class=\"facts\"><dt>Chain id</dt><dd>{}</dd><dt>Genesis</dt><dd class=\"mono\">{}</dd>\
             <dt>Target block time</dt><dd>{} s</dd></dl>",
            params.chain_id, status.genesis, params.block_time
        );
        body.push_str("<h2>Blocks</h2>");
        if before.is_none() && indexed <= status.height {
            let _ = write!(body, "<p class=\"muted\">Indexing: {} of {} blocks.</p>", group(indexed), group(status.height + 1));
        }
        body.push_str(
            "<div class=\"scroll\"><table><thead><tr><th>Height</th><th>Hash</th><th>Age</th><th>Mined by</th>\
             <th class=\"num\">Txs</th><th class=\"num\">Size</th><th class=\"num\">Difficulty</th></tr></thead><tbody>",
        );
        for (height, row) in &rows {
            let _ = write!(
                body,
                "<tr><td><a href=\"/block/{height}\">{}</a></td><td class=\"mono\"><a href=\"/block/{}\">{}</a></td>\
                 <td title=\"{}\">{}</td><td class=\"mono\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
                 <td class=\"num\">{}</td></tr>",
                group(*height),
                row.hash,
                short(&row.hash.to_string()),
                utc(row.timestamp),
                age(now, row.timestamp),
                address_link(&row.miner, true),
                row.txs,
                bytes(u64::from(row.size)),
                group(row.difficulty),
            );
        }
        body.push_str("</tbody></table></div>");
        if let Some((lowest, _)) = rows.last() {
            body.push_str("<p class=\"pager\">");
            if before.is_some() {
                body.push_str("<a href=\"/\">Newest</a>");
            }
            if *lowest > 0 {
                let _ = write!(body, "<a href=\"/?before={lowest}\">Older</a>");
            }
            body.push_str("</p>");
        }
        Page::Html { title: "Overview".into(), body }
    }

    /// The main-chain height of a block, if the index knows it as main chain.
    fn main_chain_height(&self, block: &Block) -> Option<u64> {
        let index = self.index.lock().ok()?;
        let row = index.blocks.get(usize::try_from(block.header.height).ok()?)?;
        (row.hash == block.hash()).then_some(block.header.height)
    }

    fn block(&self, which: &str) -> Page {
        let reference = if let Ok(height) = which.parse::<u64>() {
            BlockRef::Height(height)
        } else if let Ok(hash) = Hash32::from_hex(which) {
            BlockRef::Hash(hash)
        } else {
            return Page::BadRequest("Expected a block height or a 64-digit block hash.".into());
        };
        let by_height = matches!(reference, BlockRef::Height(_));
        let block = match self.client.block(reference) {
            Err(_) => return Page::Unavailable,
            Ok(None) => return Page::NotFound("This node has no such block.".into()),
            Ok(Some(block)) => block,
        };
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let h = &block.header;
        let on_main = by_height || self.main_chain_height(&block).is_some();
        let fees = block.txs.iter().fold(0u64, |sum, tx| sum.saturating_add(tx.body.fee));
        let subsidy = if h.height == 0 { 0 } else { self.client.params.subsidy(h.height) };
        let mut body = String::new();
        let _ = write!(body, "<h2>Block {}</h2>", group(h.height));
        if !on_main && h.height <= status.height {
            body.push_str("<p class=\"warn\">This block is not known to be on the main chain. Its transactions may not count.</p>");
        }
        let confirmations = if on_main { status.height.saturating_sub(h.height) + 1 } else { 0 };
        body.push_str("<dl class=\"facts\">");
        fact(&mut body, "Hash", &format!("<span class=\"mono\">{}</span>", block.hash()));
        fact(&mut body, "Confirmations", &group(confirmations));
        fact(&mut body, "Time", &format!("{} ({})", utc(h.timestamp), age(unix_now(), h.timestamp)));
        if h.height == 0 {
            fact(&mut body, "Previous", "none (genesis block)");
        } else {
            fact(&mut body, "Previous", &format!("<a class=\"mono\" href=\"/block/{0}\">{0}</a>", h.prev_hash));
            fact(&mut body, "Mined by", &address_link(&h.miner, false));
            fact(
                &mut body,
                "Reward",
                &format!("{} EPROOF ({} new + {} fees)", format_coins(subsidy.saturating_add(fees)), format_coins(subsidy), format_coins(fees)),
            );
        }
        fact(&mut body, "Difficulty", &group(h.difficulty));
        fact(&mut body, "Nonce", &h.nonce.to_string());
        fact(&mut body, "Size", &bytes(block.encode().len() as u64));
        fact(&mut body, "Transaction root", &format!("<span class=\"mono\">{}</span>", h.tx_root));
        fact(&mut body, "State root", &format!("<span class=\"mono\">{}</span>", h.state_root));
        body.push_str("</dl><p class=\"pager\">");
        if h.height > 0 {
            let _ = write!(body, "<a href=\"/block/{}\">Previous block</a>", h.height - 1);
        }
        if on_main && h.height < status.height {
            let _ = write!(body, "<a href=\"/block/{}\">Next block</a>", h.height + 1);
        }
        body.push_str("</p>");
        let _ = write!(body, "<h2>Transactions ({})</h2>", block.txs.len());
        if block.txs.is_empty() {
            body.push_str("<p class=\"muted\">This block contains no transactions.</p>");
        } else {
            tx_table(&mut body, block.txs.iter().map(|tx| (None, tx)), None);
        }
        Page::Html { title: format!("Block {}", h.height), body }
    }

    /// Finds a confirmed transaction, re-reading its block to make sure the
    /// index entry is still true.
    fn find_tx(&self, id: &Hash32) -> Result<Option<(Block, usize)>, ()> {
        let pos = {
            let index = self.index.lock().map_err(|_| ())?;
            index.by_tx.get(id).copied()
        };
        let Some((height, i)) = pos else { return Ok(None) };
        let Some(block) = self.client.block(BlockRef::Height(height)).map_err(|_| ())? else { return Ok(None) };
        let i = i as usize;
        Ok(block.txs.get(i).is_some_and(|tx| tx.id() == *id).then_some((block, i)))
    }

    fn tx(&self, id: &str) -> Page {
        let Ok(id) = Hash32::from_hex(id) else {
            return Page::BadRequest("Expected a 64-digit transaction id.".into());
        };
        let (block, i) = match self.find_tx(&id) {
            Err(()) => return Page::Unavailable,
            Ok(None) => {
                return Page::NotFound(
                    "No confirmed transaction with this id is known. It may still be pending, or the explorer may still be indexing.".into(),
                );
            }
            Ok(Some(found)) => found,
        };
        let Ok(status) = self.client.status() else { return Page::Unavailable };
        let tx = &block.txs[i];
        let height = block.header.height;
        let mut body = String::from("<h2>Transaction</h2><dl class=\"facts\">");
        fact(&mut body, "Id", &format!("<span class=\"mono\">{id}</span>"));
        fact(&mut body, "Status", &format!("Confirmed, {} confirmations", group(status.height.saturating_sub(height) + 1)));
        fact(&mut body, "Block", &format!("<a href=\"/block/{height}\">{}</a>, position {i}", group(height)));
        fact(&mut body, "Time", &format!("{} ({})", utc(block.header.timestamp), age(unix_now(), block.header.timestamp)));
        fact(&mut body, "From", &address_link(&tx.body.from, false));
        match &tx.body.action {
            TxAction::Transfer { to, amount, memo } => {
                fact(&mut body, "To", &address_link(to, false));
                fact(&mut body, "Amount", &format!("{} EPROOF", format_coins(*amount)));
                if !memo.is_empty() {
                    let shown = memo_text(memo).map_or_else(|| format!("{} (not text)", eonproof_core::codec::to_hex(memo)), str::to_string);
                    fact(&mut body, "Memo", &esc(&shown));
                }
            }
            TxAction::RotateKey { new_key } => {
                fact(&mut body, "Action", &format!("Key rotation to <strong>{}</strong>", esc(&new_key.describe())));
            }
            TxAction::Name(action) => {
                fact(&mut body, "Action", &esc(&capitalised(&action.describe())));
                if matches!(action, NameAction::Commit { .. }) && self.client.params.account_charge_at(height) > 0 {
                    let deposit = format_coins(self.client.params.account_charge_at(height));
                    fact(&mut body, "Paid to reserve", &format!("{deposit} EPROOF, which nobody can spend again. It comes off the price if the name is registered"));
                }
                if let Some(paid) = name_price(&self.client.params, tx, height) {
                    let what = if matches!(action, NameAction::Register { .. }) { "Price of the name" } else { "Paid for the name" };
                    let less = if matches!(action, NameAction::Register { .. }) && self.client.params.account_charge_at(height) > 0 {
                        ". What was paid to reserve it is part of this"
                    } else {
                        ""
                    };
                    fact(&mut body, what, &format!("{} EPROOF, which nobody can spend again{less}", format_coins(paid)));
                }
            }
        }
        fact(&mut body, "Fee", &format!("{} EPROOF", format_coins(tx.body.fee)));
        fact(&mut body, "Nonce", &tx.body.nonce.to_string());
        fact(&mut body, "Size", &bytes(tx.encoded_len() as u64));
        if let Some(key) = &tx.auth_key {
            fact(&mut body, "Registers key", &format!("{} (first transaction from this account)", esc(&key.describe())));
        }
        if tx.signature.is_empty() {
            fact(&mut body, "Signature", "checked when the block arrived; this node has since discarded it");
        } else {
            fact(&mut body, "Signature", &bytes(tx.signature.len() as u64));
        }
        body.push_str("</dl>");
        Page::Html { title: "Transaction".into(), body }
    }

    fn address(&self, text: &str) -> Page {
        let Ok(addr) = Address::parse(text) else {
            return Page::BadRequest("This is not a valid address. Check it for typing mistakes: addresses carry a checksum.".into());
        };
        let Ok(info) = self.client.account(addr) else { return Page::Unavailable };
        let Ok((found, total)) = self.address_txs(&addr) else { return Page::Unavailable };
        let mut body = String::from("<h2>Address</h2><dl class=\"facts\">");
        fact(&mut body, "Address", &format!("<span class=\"mono\">{addr}</span>"));
        fact(&mut body, "Balance", &format!("<strong>{} EPROOF</strong>", format_coins(info.balance)));
        fact(&mut body, "Transactions sent", &group(info.nonce));
        let scheme = match &info.key {
            Some(key) => esc(&key.describe()),
            None => "none yet (this account has not sent a transaction)".into(),
        };
        fact(&mut body, "Signature scheme", &scheme);
        let names: Vec<String> = self.names_of(&addr).unwrap_or_default().iter().filter_map(|name| Some(format!("<strong>{}</strong>", esc(name["name"].as_str()?)))).collect();
        if !names.is_empty() {
            fact(&mut body, if names.len() == 1 { "Name" } else { "Names" }, &names.join(", "));
        }
        body.push_str("</dl><h2>Transactions</h2>");
        if found.is_empty() {
            body.push_str("<p class=\"muted\">No confirmed transactions involve this address. Mining rewards are not listed here.</p>");
        } else {
            if total > found.len() {
                let _ = write!(body, "<p class=\"muted\">Showing the most recent {} of {}.</p>", found.len(), group(total as u64));
            }
            tx_table(&mut body, found.iter().map(|(h, _, tx)| (Some(*h), tx)), Some(&addr));
        }
        Page::Html { title: "Address".into(), body }
    }

    fn search(&self, query: &str) -> Page {
        let q = query_value(query, "q").unwrap_or("").trim_matches(|c: char| c == '+' || c.is_whitespace());
        if q.is_empty() {
            return Page::Redirect("/".into());
        }
        if let Ok(addr) = Address::parse(q) {
            return Page::Redirect(format!("/address/{addr}"));
        }
        if let Ok(hash) = Hash32::from_hex(q) {
            return match self.find_tx(&hash) {
                Err(()) => Page::Unavailable,
                Ok(Some(_)) => Page::Redirect(format!("/tx/{hash}")),
                Ok(None) => match self.client.block(BlockRef::Hash(hash)) {
                    Err(_) => Page::Unavailable,
                    Ok(Some(_)) => Page::Redirect(format!("/block/{hash}")),
                    Ok(None) => Page::NotFound("No block or confirmed transaction has this hash.".into()),
                },
            };
        }
        if let Ok(height) = q.replace(',', "").parse::<u64>() {
            return Page::Redirect(format!("/block/{height}"));
        }
        // A name leads to the address that holds it.
        let name = q.to_ascii_lowercase();
        if eonproof_core::names::valid_name(&name) {
            let Ok(found) = self.client.names(crate::node::NameQuery::Named(name.clone())) else { return Page::Unavailable };
            let height = self.client.status().map_or(0, |status| status.height);
            return match found.first().filter(|record| height < record.expires) {
                Some(record) => Page::Redirect(format!("/address/{}", record.owner)),
                None => Page::NotFound(format!("Nobody holds the name {name} now.")),
            };
        }
        Page::BadRequest("Search for a block height, a block hash, a transaction id, an address or a name.".into())
    }

    fn render(&self, status: u16, title: &str, body: &str) -> Reply {
        let network = esc(&self.network);
        let html = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <title>{title} · {network} explorer</title><style>{STYLE}</style></head><body>\
             <header><div class=\"wrap bar\"><a class=\"brand\" href=\"/\">{network}<span>explorer</span></a>\
             <form action=\"/search\" method=\"get\" role=\"search\">\
             <input name=\"q\" type=\"search\" autocomplete=\"off\" spellcheck=\"false\" \
             aria-label=\"Search\" placeholder=\"Height, block hash, transaction id, address or name\">\
             <button type=\"submit\">Search</button></form></div></header>\
             <main class=\"wrap\">{body}</main>\
             <footer class=\"wrap muted\">Read-only view of this node's chain. Signatures: ML-DSA and SLH-DSA. Hashing: SHA3-256.</footer>\
             </body></html>",
            title = esc(title),
        );
        Reply { status, content_type: "text/html; charset=utf-8", extra_headers: SECURITY_HEADERS.to_string(), body: html.into_bytes() }
    }
}

const STYLE: &str = "\
:root{--bg:#f6f7f9;--card:#fff;--ink:#16202b;--muted:#5d6b7a;--line:#dfe4ea;--accent:#0b6b5c;--warn-bg:#fff4d6;--warn-ink:#6b4a00}\
@media(prefers-color-scheme:dark){:root{--bg:#0f1419;--card:#18212b;--ink:#e6ecf2;--muted:#93a1b0;--line:#2a3643;--accent:#4fd1b5;--warn-bg:#3a2f10;--warn-ink:#ffd978}}\
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}\
.wrap{max-width:1100px;margin:0 auto;padding:0 16px}header{background:var(--card);border-bottom:1px solid var(--line)}\
.bar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding-top:12px;padding-bottom:12px}\
.brand{font-weight:700;font-size:18px;color:var(--ink);text-decoration:none}.brand span{color:var(--accent);margin-left:6px;font-weight:500}\
form{display:flex;flex:1 1 320px;gap:8px}input{flex:1;min-width:0;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);font:inherit}\
button{padding:8px 14px;border:0;border-radius:6px;background:var(--accent);color:var(--card);font:inherit;font-weight:600;cursor:pointer}\
main{padding-top:20px;padding-bottom:28px}h2{font-size:18px;margin:26px 0 10px}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}\
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}\
.stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}\
.stat b{display:block;font-size:20px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}.stat span{color:var(--muted);font-size:13px}\
.facts{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:8px 18px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px;margin:14px 0}\
.facts dt{color:var(--muted)}.facts dd{margin:0;overflow-wrap:anywhere;min-width:0}\
@media(max-width:560px){.facts{grid-template-columns:1fr;gap:2px}.facts dd{margin-bottom:8px}}\
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}\
.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}\
table{border-collapse:collapse;width:100%;white-space:nowrap}th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line)}\
tr:last-child td{border-bottom:0}th{color:var(--muted);font-weight:500;font-size:13px}.num{text-align:right;font-variant-numeric:tabular-nums}\
.muted{color:var(--muted)}.warn,.notice{background:var(--warn-bg);color:var(--warn-ink);border-radius:8px;padding:10px 14px}\
.pager{display:flex;gap:16px}.in{color:var(--accent)}.out{color:var(--muted)}footer{padding-top:8px;padding-bottom:28px;font-size:13px}";

/// Writes a table of transactions. With `viewpoint`, a direction column says
/// whether each one was sent or received by that address.
fn tx_table<'a>(out: &mut String, txs: impl Iterator<Item = (Option<u64>, &'a Tx)>, viewpoint: Option<&Address>) {
    out.push_str("<div class=\"scroll\"><table><thead><tr><th>Id</th>");
    if viewpoint.is_some() {
        out.push_str("<th>Block</th><th></th>");
    }
    out.push_str("<th>From</th><th>To</th><th class=\"num\">Amount</th><th class=\"num\">Fee</th></tr></thead><tbody>");
    for (height, tx) in txs {
        let id = tx.id().to_string();
        let _ = write!(out, "<tr><td class=\"mono\"><a href=\"/tx/{id}\">{}</a></td>", short(&id));
        if let Some(me) = viewpoint {
            let direction = match &tx.body.action {
                TxAction::RotateKey { .. } => "<span class=\"out\">key</span>",
                TxAction::Name(_) => "<span class=\"out\">name</span>",
                TxAction::Transfer { to, .. } if tx.body.from == *me && to == me => "<span class=\"out\">self</span>",
                TxAction::Transfer { .. } if tx.body.from == *me => "<span class=\"out\">sent</span>",
                TxAction::Transfer { .. } => "<span class=\"in\">received</span>",
            };
            let h = height.unwrap_or(0);
            let _ = write!(out, "<td><a href=\"/block/{h}\">{}</a></td><td>{direction}</td>", group(h));
        }
        let _ = write!(out, "<td class=\"mono\">{}</td>", address_link(&tx.body.from, true));
        match &tx.body.action {
            TxAction::Transfer { to, amount, .. } => {
                let _ = write!(out, "<td class=\"mono\">{}</td><td class=\"num\">{}</td>", address_link(to, true), format_coins(*amount));
            }
            TxAction::RotateKey { new_key } => {
                let _ = write!(out, "<td>key rotation to {}</td><td class=\"num\">–</td>", esc(&new_key.describe()));
            }
            TxAction::Name(action) => {
                let _ = write!(out, "<td>{}</td><td class=\"num\">–</td>", esc(&action.describe()));
            }
        }
        let _ = write!(out, "<td class=\"num\">{}</td></tr>", format_coins(tx.body.fee));
    }
    out.push_str("</tbody></table></div>");
}

/// The same words with their first letter large, to stand alone as a table entry.
fn capitalised(text: &str) -> String {
    let mut letters = text.chars();
    letters.next().map_or_else(String::new, |first| first.to_uppercase().chain(letters).collect())
}

/// What a year of the name costs, for a transaction that registers or renews one in a block at
/// `height`; nothing for any other. For a registration, what was paid to reserve the name is part of it.
fn name_price(params: &ChainParams, tx: &Tx, height: u64) -> Option<u64> {
    match &tx.body.action {
        TxAction::Name(NameAction::Register { name, .. } | NameAction::Renew { name }) => Some(eonproof_core::names::price(params, name, height)),
        _ => None,
    }
}

/// A transaction as JSON, with the block that confirmed it.
/// How many waiting transactions the explorer lists at most.
const WAITING_LISTED: usize = 200;

pub(crate) fn tx_summary(tx: &Tx, height: u64, timestamp: u64) -> Value {
    let (kind, to, amount, new_scheme) = match &tx.body.action {
        TxAction::Transfer { to, amount, .. } => ("transfer", Some(to.to_string()), Some(format_coins(*amount)), None),
        TxAction::RotateKey { new_key } => ("rotate_key", None, None, Some(new_key.describe())),
        TxAction::Name(action) => (action.kind(), action.to().map(|to| to.to_string()), None, None),
    };
    let name = match &tx.body.action {
        TxAction::Name(action) => action.name(),
        _ => None,
    };
    let memo = match &tx.body.action {
        TxAction::Transfer { memo, .. } => memo.as_slice(),
        TxAction::RotateKey { .. } | TxAction::Name(_) => &[],
    };
    json!({
        "id": tx.id().to_hex(),
        "type": kind,
        "from": tx.body.from.to_string(),
        "to": to,
        "amount_coins": amount,
        "new_scheme": new_scheme,
        // For a transaction about a name: the name, unless it is a reservation, which does not say.
        "name": name,
        // `memo` is null unless the memo is plain text; `memo_hex` is its exact bytes, empty for none.
        "memo": memo_text(memo),
        "memo_hex": eonproof_core::codec::to_hex(memo),
        "fee_coins": format_coins(tx.body.fee),
        // The last block it may be in; null if it names none.
        "valid_until": tx.body.valid_until,
        // In the smallest unit per byte, to two places.
        "fee_per_byte": (tx.body.fee as f64 / tx.encoded_len().max(1) as f64 * 100.0).round() / 100.0,
        "size_bytes": tx.encoded_len(),
        "block_height": height,
        "timestamp": timestamp,
    })
}

fn stat(label: &str, value: &str) -> String {
    format!("<div class=\"stat\"><b>{}</b><span>{}</span></div>", esc(value), esc(label))
}

/// Appends one row of a fact list. `value` is HTML and must already be safe.
fn fact(out: &mut String, label: &str, value: &str) {
    let _ = write!(out, "<dt>{}</dt><dd>{value}</dd>", esc(label));
}

fn notice(text: &str) -> String {
    format!("<p class=\"notice\">{}</p><p><a href=\"/\">Back to the overview</a></p>", esc(text))
}

fn address_link(addr: &Address, shorten: bool) -> String {
    let full = addr.to_string();
    let shown = if shorten { short(&full) } else { full.clone() };
    format!("<a class=\"mono\" href=\"/address/{full}\" title=\"{full}\">{shown}</a>")
}

/// Shortens a long hex string for a table cell: first ten and last eight characters.
fn short(text: &str) -> String {
    if text.len() <= 22 || !text.is_ascii() {
        return text.to_string();
    }
    format!("{}…{}", &text[..10], &text[text.len() - 8..])
}

/// Escapes text for use in HTML content or a double-quoted attribute.
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The raw value of one query-string parameter. Values are not percent-decoded:
/// everything the explorer accepts is plain letters and digits.
/// The places of a puzzle's entries that follow `after`, in the chain's order and each once, at
/// most `most` of them, and whether there are more.
///
/// The index only ever adds to its lists. After a reorganisation a list holds the places of the
/// replaced block beside those of the block that replaced it, so a place can be there twice, and
/// a lower position after a higher one. The order is what a hunt is decided by, so it is put right here.
fn hunt_page(list: &[TxPos], after: Option<TxPos>, most: usize) -> (Vec<TxPos>, bool) {
    let mut places: Vec<TxPos> = list.iter().copied().filter(|place| after.is_none_or(|a| *place > a)).collect();
    places.sort_unstable();
    places.dedup();
    let more = places.len() > most;
    places.truncate(most);
    (places, more)
}

fn query_value<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then_some(value)
    })
}

/// Groups digits in threes: `1234567` -> `1,234,567`.
fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn bytes(n: u64) -> String {
    if n < 1024 { format!("{n} B") } else { format!("{}.{} KB", n / 1024, (n % 1024) * 10 / 1024) }
}

fn age(now: u64, then: u64) -> String {
    if then > now {
        return "just now".into();
    }
    let secs = now - then;
    match secs {
        0..=89 => format!("{secs} s ago"),
        90..=5399 => format!("{} min ago", secs / 60),
        5400..=172_799 => format!("{} h ago", secs / 3600),
        _ => format!("{} days ago", secs / 86_400),
    }
}

/// Formats seconds since the Unix epoch as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn utc(timestamp: u64) -> String {
    let days = timestamp / 86_400;
    let secs = timestamp % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm), for dates from 1970 on.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC", secs / 3600, secs % 3600 / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_given_in_a_block_that_is_replaced_goes_with_it() {
        let row = || BlockRow { hash: Hash32([0; 32]), timestamp: 0, miner: Address([0; 32]), difficulty: 1, txs: 0, size: 0 };
        let mut index = Index { blocks: vec![row(), row(), row()], ..Index::default() };
        let who = (4, Address([1; 32]));
        index.hunt_keys.insert(who, vec![((1, 0), [1; 16]), ((2, 3), [2; 16])]);
        index.hunt_keys.insert((4, Address([2; 32])), vec![((2, 0), [3; 16])]);
        index.pop();
        assert_eq!(index.blocks.len(), 2);
        assert_eq!(index.hunt_keys.get(&who), Some(&vec![((1, 0), [1; 16])]));
        assert_eq!(index.hunt_keys.len(), 1, "an address left with no key is forgotten");
    }

    #[test]
    fn a_puzzles_entries_are_paged_in_the_chains_order_and_each_once() {
        // A block at height 5 held an entry at position 1. The block that replaced it holds
        // entries at positions 0 and 1, and the index added both to what it had.
        let list: Vec<TxPos> = vec![(3, 0), (5, 1), (5, 0), (5, 1), (6, 2)];
        assert_eq!(hunt_page(&list, None, 10), (vec![(3, 0), (5, 0), (5, 1), (6, 2)], false));
        // A page at a time, going on from the last place of the page before.
        assert_eq!(hunt_page(&list, None, 2), (vec![(3, 0), (5, 0)], true));
        assert_eq!(hunt_page(&list, Some((5, 0)), 2), (vec![(5, 1), (6, 2)], false));
        assert_eq!(hunt_page(&list, Some((6, 2)), 2), (vec![], false));
        assert_eq!(hunt_page(&[], None, 2), (vec![], false));
    }

    #[test]
    fn the_hash_rate_is_measured_from_the_blocks_found_not_read_off_the_difficulty() {
        let row = |timestamp: u64, difficulty: u64| BlockRow { hash: Hash32([0; 32]), timestamp, miner: Address([0; 32]), difficulty, txs: 0, size: 0 };
        // Blocks every 12 s at a difficulty set for 120 s: ten times the hash rate the difficulty alone suggests.
        let fast: Vec<BlockRow> = (0..100).map(|i| row(1_000 + 12 * i, 120_000_000)).collect();
        let now = fast[99].timestamp;
        assert_eq!(measured_hash_rate(&fast, now, 120_000_000, 120), 10_000_000);
        // On pace, the two agree.
        let steady: Vec<BlockRow> = (0..100).map(|i| row(1_000 + 120 * i, 120_000_000)).collect();
        assert_eq!(measured_hash_rate(&steady, steady[99].timestamp, 120_000_000, 120), 1_000_000);
        // While a block is awaited the figure falls: the miners may have gone.
        assert!(measured_hash_rate(&fast, now + 3_600, 120_000_000, 120) < 1_000_000);
        // Too few blocks to measure, a clock behind the last block, and no blocks at all.
        assert_eq!(measured_hash_rate(&fast[..2], now, 120_000_000, 120), 1_000_000);
        assert_eq!(measured_hash_rate(&[], now, 120_000_000, 0), 120_000_000);
        assert!(measured_hash_rate(&fast, 0, 120_000_000, 120) > 0);
    }

    #[test]
    fn dates_are_formatted_in_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc(1_796_318_631), "2026-12-03 17:23:51 UTC");
        assert_eq!(utc(4_102_444_799), "2099-12-31 23:59:59 UTC");
    }

    #[test]
    fn text_is_escaped_and_numbers_grouped() {
        assert_eq!(esc("<script>\"a\" & 'b'</script>"), "&lt;script&gt;&quot;a&quot; &amp; &#39;b&#39;&lt;/script&gt;");
        assert_eq!(group(0), "0");
        assert_eq!(group(999), "999");
        assert_eq!(group(1000), "1,000");
        assert_eq!(group(1_234_567), "1,234,567");
        assert_eq!(short("abc"), "abc");
        assert_eq!(short(&"a".repeat(10).repeat(4)), format!("{}…{}", "a".repeat(10), "a".repeat(8)));
        assert_eq!(query_value("a=1&before=20", "before"), Some("20"));
        assert_eq!(query_value("a=1", "before"), None);
    }
}
