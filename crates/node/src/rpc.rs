//! A small HTTP interface for wallets and operators.
//!
//! It is unauthenticated, so it must only be reachable by people who are
//! allowed to submit transactions and read chain data through this node: keep
//! it bound to the loopback address (the default). It never handles secret
//! keys; transactions arrive already signed.
//!
//! ```text
//! GET  /status             chain tip, peers, network parameters
//! GET  /account/<address>  balance and nonce
//! GET  /block/<height>     a main-chain block
//! GET  /block/<hash>       any stored block
//! POST /tx                 body: a signed transaction, hex-encoded
//! ```

use crate::node::{BlockRef, NameQuery, NodeClient, SubmitError};
use eonproof_core::block::{Block, BlockHeader};
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::hash::Hash32;
use eonproof_core::names;
use eonproof_core::state::NameRecord;
use eonproof_core::params::COIN;
use eonproof_core::sig::Address;
use eonproof_core::tx::{Tx, TxAction, memo_text};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Formats base units as a decimal coin amount, e.g. `150000000` -> `"1.5"`.
pub fn format_coins(units: u64) -> String {
    let whole = units / COIN;
    let frac = units % COIN;
    if frac == 0 {
        return whole.to_string();
    }
    let digits = format!("{frac:08}");
    format!("{whole}.{}", digits.trim_end_matches('0'))
}

/// Parses a decimal coin amount into base units. Exact: no floating point.
pub fn parse_coins(text: &str) -> Result<u64, String> {
    let bad = || format!("'{text}' is not a valid amount");
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty() && frac.is_empty() {
        return Err(bad());
    }
    if !whole.bytes().all(|c| c.is_ascii_digit()) || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    if frac.len() > 8 {
        return Err(format!("'{text}' has more than 8 decimal places"));
    }
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().map_err(|_| bad())? };
    let frac: u64 = format!("{frac:0<8}").parse().map_err(|_| bad())?;
    whole.checked_mul(COIN).and_then(|w| w.checked_add(frac)).ok_or_else(|| format!("'{text}' is too large"))
}

/// A name as interfaces report it. `height` is the tip's; what is said about
/// the name is what holds for a transaction in the next block.
pub(crate) fn name_json(params: &eonproof_core::params::ChainParams, name: &str, record: Option<&NameRecord>, height: u64) -> Value {
    let next = height + 1;
    // `held`: its owner's to use. `lapsed`: run out, but only renewable, not yet anyone's. `free`: anyone may register it.
    let state = match record {
        Some(record) if next <= record.expires => "held",
        Some(record) if next <= record.expires.saturating_add(names::grace(params)) => "lapsed",
        _ => "free",
    };
    let record = record.filter(|_| state != "free");
    let price = names::price(params, name, next);
    json!({
        "name": name,
        "state": state,
        "owner": record.map(|r| r.owner.to_string()),
        // The last block the name is its owner's to use, and roughly how many seconds away that is.
        "expires_height": record.map(|r| r.expires),
        "expires_in_secs": record.map(|r| r.expires.saturating_sub(height).saturating_mul(params.block_time)),
        // After this block, if it is not renewed, anyone may register it.
        "free_after_height": record.map(|r| r.expires.saturating_add(names::grace(params))),
        // What a year of it costs now, to register or to renew.
        "price_per_year": price,
        "price_per_year_coins": format_coins(price),
        "names_open": params.names_allowed(next),
    })
}

fn tx_json(tx: &Tx) -> Value {
    let action = match &tx.body.action {
        TxAction::Transfer { to, amount, memo } => json!({
            "type": "transfer", "to": to.to_string(), "amount": amount, "amount_coins": format_coins(*amount),
            // `memo` is null unless the memo is plain text; `memo_hex` is always its exact bytes.
            "memo": memo_text(memo), "memo_hex": eonproof_core::codec::to_hex(memo),
        }),
        TxAction::RotateKey { new_key } => json!({ "type": "rotate_key", "new_scheme": new_key.describe() }),
        TxAction::Name(action) => json!({ "type": action.kind(), "name": action.name(), "to": action.to().map(|to| to.to_string()) }),
    };
    json!({
        "id": tx.id().to_hex(),
        "from": tx.body.from.to_string(),
        "nonce": tx.body.nonce,
        "fee": tx.body.fee,
        "action": action,
        "size_bytes": tx.encoded_len(),
    })
}

fn block_json(block: &Block) -> Value {
    let h = &block.header;
    json!({
        "hash": block.hash().to_hex(),
        "height": h.height,
        "prev_hash": h.prev_hash.to_hex(),
        "timestamp": h.timestamp,
        "difficulty": h.difficulty,
        "miner": h.miner.to_string(),
        "tx_root": h.tx_root.to_hex(),
        "state_root": h.state_root.to_hex(),
        "nonce": h.nonce,
        "size_bytes": block.encode().len(),
        "transactions": block.txs.iter().map(tx_json).collect::<Vec<_>>(),
    })
}

/// Routes one request. Returns the HTTP status and a JSON body.
fn handle(client: &NodeClient, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
    let error = |status: u16, message: String| (status, json!({ "error": message }));
    let unavailable = |e: String| error(503, e);
    let segments: Vec<&str> = path.split('?').next().unwrap_or("").trim_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        ("GET", ["status"]) => match client.status() {
            Err(e) => unavailable(e),
            Ok(s) => (
                200,
                json!({
                    "height": s.height,
                    "tip": s.tip.to_hex(),
                    "total_work": s.total_work.to_string(),
                    "next_difficulty": s.difficulty,
                    "peers": s.peers,
                    "store_bytes": s.store_bytes,
                    "signatures_from": s.signatures_from,
                    "outbound_peers": s.outbound_peers,
                    "known_addresses": s.known_addrs,
                    "mempool_transactions": s.mempool_txs,
                    "genesis": s.genesis.to_hex(),
                    "node_id": s.node_id.to_hex(),
                    "chain_id": client.params.chain_id,
                    "chain_tag": crate::spec::chain_tag(client.params.chain_id),
                    "network": crate::networks::current_name(),
                    "address_prefix": eonproof_core::sig::address_prefix(),
                    "min_fee_per_byte": client.params.min_fee_per_byte,
                    "block_time_secs": client.params.block_time,
                    // A block this many blocks below the tip can no longer be replaced.
                    "final_after_blocks": client.params.max_reorg_depth,
                    "reward_maturity_blocks": client.params.reward_maturity,
                    // First block in which a transaction may name the last block it is valid in, and whether each must.
                    "expiry_height": client.params.expiry_height,
                    "expiry_required": client.params.expiry_required,
                    // First block that may carry memos and multi-signature keys; 0 if always.
                    "upgrade_height": client.params.upgrade_height,
                    // First block whose difficulty follows the faster rule; null if this network has none.
                    "retarget_height": client.params.retarget.map(|r| r.height),
                    // First block in which names may be registered; null if this network has none.
                    "names_height": client.params.names_height,
                    // What paying an address with no account costs beyond the fee, and from which block; null if nothing.
                    "account_charge_height": client.params.account_charge.map(|c| c.height),
                    "account_charge_coins": client.params.account_charge.map(|c| format_coins(c.amount)),
                    // Blocks a reservation must be buried under before its name can be registered.
                    "name_reserve_blocks": names::COMMIT_MIN_AGE,
                }),
            ),
        },
        // For the node's operator: who it is connected to. Like everything here it is
        // served on the address given with --rpc, which should be this machine only.
        ("GET", ["peers"]) => match client.peers() {
            Err(e) => unavailable(e),
            Ok(peers) => (
                200,
                json!({
                    "peers": peers.iter().map(|p| json!({
                        "address": p.addr.to_string(),
                        "listens_on": p.listen_addr.map(|a| a.to_string()),
                        "node_id": p.node_id.to_hex(),
                        "outbound": p.outbound,
                        "claimed_work": p.claimed_work.to_string(),
                        "connected_secs": p.connected_secs,
                    })).collect::<Vec<_>>(),
                }),
            ),
        },
        ("GET", ["account", address]) => {
            let Ok(addr) = Address::parse(address) else {
                return error(400, "invalid address".into());
            };
            match client.account(addr) {
                Err(e) => unavailable(e),
                Ok(a) => (
                    200,
                    json!({
                        "address": addr.to_string(),
                        "balance": a.balance,
                        "balance_coins": format_coins(a.balance),
                        "nonce": a.nonce,
                        "next_nonce": a.next_nonce,
                        "key_scheme": a.key_scheme.map(|s| s.name()),
                        // "ml-dsa-65", "2-of-3 multi-signature", ...; null until a key is registered.
                        "key_kind": a.key.as_ref().map(|k| k.describe()),
                        // The registered key in its chain encoding, for preparing a transaction to sign elsewhere.
                        "key_hex": a.key.as_ref().map(|k| { let mut w = eonproof_core::codec::Writer::new(); k.encode(&mut w); to_hex(&w.finish()) }),
                        // For a multi-signature account: how many must sign, and the keys in their order.
                        "multisig": a.key.as_ref().and_then(|k| k.as_multi()).map(|m| json!({
                            "threshold": m.threshold(),
                            "keys": m.keys().iter().map(|k| json!({ "scheme": k.scheme().name(), "public_key": to_hex(k.as_bytes()) })).collect::<Vec<_>>(),
                        })),
                        "key_digest": a.key_digest.map(|d| d.to_string()),
                        "key_known": a.key_known,
                        "maturing": a.maturing,
                        "maturing_coins": format_coins(a.maturing),
                        "maturing_rewards": a.maturing_rewards,
                        "next_unlock_height": a.next_unlock_height,
                    }),
                ),
            }
        }
        // One name: who holds it and until when, or that it is free and what a year of it costs.
        ("GET", ["name", name]) => {
            if !names::valid_name(name) {
                return error(400, "a name is 3 to 32 lowercase letters, digits and hyphens, with no hyphen first, last or doubled".into());
            }
            match (client.names(NameQuery::Named(name.to_string())), client.status()) {
                (Ok(found), Ok(status)) => (200, name_json(&client.params, name, found.first(), status.height)),
                (Err(e), _) | (_, Err(e)) => unavailable(e),
            }
        }
        // The names an address holds, in alphabetical order.
        ("GET", ["names", address]) => {
            let Ok(addr) = Address::parse(address) else {
                return error(400, "invalid address".into());
            };
            match (client.names(NameQuery::OwnedBy(addr)), client.status()) {
                (Ok(found), Ok(status)) => (
                    200,
                    json!({
                        "address": addr.to_string(),
                        "names": found.iter().map(|record| name_json(&client.params, &record.name, Some(record), status.height)).collect::<Vec<_>>(),
                    }),
                ),
                (Err(e), _) | (_, Err(e)) => unavailable(e),
            }
        }
        ("GET", ["block", which]) => {
            let reference = if let Ok(height) = which.parse::<u64>() {
                BlockRef::Height(height)
            } else if let Ok(hash) = Hash32::from_hex(which) {
                BlockRef::Hash(hash)
            } else {
                return error(400, "expected a block height or a 64-digit block hash".into());
            };
            match client.block(reference) {
                Err(e) => unavailable(e),
                Ok(None) => error(404, "block not found".into()),
                Ok(Some(block)) => (200, block_json(&block)),
            }
        }
        ("POST", ["tx"]) => {
            let Ok(text) = std::str::from_utf8(body) else {
                return error(400, "body must be hex text".into());
            };
            let Ok(bytes) = from_hex(text.trim()) else {
                return error(400, "body must be a hex-encoded transaction".into());
            };
            let tx = match Tx::decode(&bytes) {
                Ok(tx) => tx,
                Err(e) => return error(400, format!("cannot decode transaction: {e}")),
            };
            match client.submit(tx) {
                Ok(id) => (200, json!({ "id": id.to_hex() })),
                Err(SubmitError::Rejected(e)) => error(422, e),
                // No answer is not a refusal: the caller must treat the outcome as unknown.
                Err(SubmitError::NoAnswer(e)) => unavailable(e),
            }
        }
        // For a miner outside this process (the GPU miner). The reply is a
        // block header with a zero nonce; the miner searches for a nonce and
        // posts the same header back with it filled in.
        ("GET", ["mining", "work", address]) => {
            let Ok(addr) = Address::parse(address) else {
                return error(400, "invalid address".into());
            };
            match client.work(addr) {
                Err(e) => unavailable(e),
                Ok(header) => (
                    200,
                    json!({
                        "header": to_hex(&header.encode()),
                        "height": header.height,
                        "difficulty": header.difficulty,
                        "prev_hash": header.prev_hash.to_hex(),
                    }),
                ),
            }
        }
        ("POST", ["mining", "solution"]) => {
            let header = std::str::from_utf8(body).ok().and_then(|text| from_hex(text.trim()).ok()).and_then(|bytes| BlockHeader::decode(&bytes).ok());
            let Some(header) = header else {
                return error(400, "body must be a hex-encoded block header".into());
            };
            match client.solution(header) {
                Ok(hash) => (200, json!({ "block": hash.to_hex() })),
                Err(e) => error(422, e),
            }
        }
        _ => error(404, "unknown endpoint".into()),
    }
}

/// Limits for the HTTP server. Requests are tiny, so the limits are tight.
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 32;
/// A request must arrive in full within this long, however it is paced.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// A reply must be written within this long, however slowly the client reads.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(10);

pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    /// Header names are lower-cased.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// A complete HTTP reply.
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) content_type: &'static str,
    /// Extra header lines, each ending in `\r\n`.
    pub(crate) extra_headers: String,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    pub(crate) fn json(status: u16, value: &Value) -> Reply {
        Reply { status, content_type: "application/json", extra_headers: String::new(), body: (value.to_string() + "\n").into_bytes() }
    }
}

/// Turns a request (or the status code of a request that could not be read)
/// into a reply.
pub(crate) type Handler = Arc<dyn Fn(Result<HttpRequest, u16>) -> Reply + Send + Sync>;

impl HttpRequest {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// True if the request appears to come from a web page rather than a local
/// tool. Browsers attach an `Origin` header to cross-site requests, and a page
/// using DNS rebinding reaches us under a domain name instead of an IP address
/// or `localhost`. Refusing both stops a website the user happens to visit
/// from driving the node through their browser.
pub(crate) fn from_browser(request: &HttpRequest) -> bool {
    if request.header("origin").is_some() {
        return true;
    }
    let Some(host) = request.header("host") else { return false };
    let name = match host.parse::<SocketAddr>() {
        Ok(_) => return false, // an IP address with a port: not a domain name
        Err(_) => match host.rsplit_once(':') {
            // "name:port" (but not a bare IPv6 address, which contains more colons).
            Some((h, port)) if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) && !h.contains(':') => h,
            _ => host,
        },
    };
    let name = name.trim_matches(['[', ']']);
    !(name.eq_ignore_ascii_case("localhost") || name.parse::<std::net::IpAddr>().is_ok())
}

/// Reads one HTTP request. Returns the status code to answer with on failure.
///
/// The parser is deliberately strict and small: one request per connection,
/// a bounded header, a declared `Content-Length` no larger than `max_body`
/// (checked before any of the body is read or allocated), and an absolute
/// deadline so that a client cannot hold a connection by sending slowly.
fn read_request(stream: &mut TcpStream, max_body: usize) -> Result<HttpRequest, u16> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let read_some = |stream: &mut TcpStream, buf: &mut Vec<u8>| -> Result<(), u16> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(408);
        }
        stream.set_read_timeout(Some(remaining)).map_err(|_| 400u16)?;
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => Err(400),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Err(_) => Err(408),
        }
    };

    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(431);
        }
        read_some(stream, &mut buf)?;
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| 400u16)?;
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().ok_or(400u16)?.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (request_line.next(), request_line.next(), request_line.next(), request_line.next())
    else {
        return Err(400);
    };
    if !version.starts_with("HTTP/1.") {
        return Err(400);
    }
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(400u16)?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    let mut request = HttpRequest { method: method.to_string(), path: path.to_string(), headers, body: Vec::new() };
    // Chunked bodies are not supported; refusing them avoids any ambiguity about where a request ends.
    if request.header("transfer-encoding").is_some() {
        return Err(400);
    }
    let length = match request.header("content-length") {
        None => 0,
        Some(text) => text.parse::<u64>().map_err(|_| 400u16)?,
    };
    if length > max_body as u64 {
        return Err(413);
    }
    let length = length as usize;
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        read_some(stream, &mut body)?;
    }
    body.truncate(length);
    request.body = body;
    Ok(request)
}

fn respond(stream: &mut TcpStream, reply: &Reply) {
    let status = reply.status;
    let reason = match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
        reply.content_type,
        reply.body.len(),
        reply.extra_headers,
    );
    // An absolute deadline for the whole reply, not a timeout per write.
    let deadline = Instant::now() + RESPONSE_DEADLINE;
    let mut data = head.into_bytes();
    data.extend_from_slice(&reply.body);
    let mut sent = 0;
    while sent < data.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || stream.set_write_timeout(Some(remaining)).is_err() {
            break;
        }
        match stream.write(&data[sent..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => sent += n,
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

/// Starts the wallet and operator HTTP interface. Returns the bound address
/// and the server thread.
pub fn serve(addr: SocketAddr, client: NodeClient, stop: Arc<AtomicBool>) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    // A hex-encoded transaction is twice its binary size.
    let max_body = 2 * client.params.max_tx_bytes as usize + 64;
    let handler: Handler = Arc::new(move |request| {
        let (status, value) = match request {
            Err(status) => (status, json!({ "error": "bad request" })),
            Ok(request) if from_browser(&request) => (403, json!({ "error": "requests from web pages are not accepted" })),
            Ok(request) => handle(&client, &request.method, &request.path, &request.body),
        };
        Reply::json(status, &value)
    });
    serve_http(addr, stop, max_body, "http", handler)
}

/// Runs a small strict HTTP server: one request per connection, one thread
/// per connection, a bounded number of connections with the oldest closed to
/// make room, and absolute deadlines for reading a request and writing a reply.
pub(crate) fn serve_http(
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    max_body: usize,
    thread_name: &str,
    handler: Handler,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;
    // Open connections, oldest first. When the limit is reached the oldest is
    // closed to make room, so idle connections cannot lock other clients out.
    let open: Arc<Mutex<Vec<(usize, TcpStream)>>> = Arc::new(Mutex::new(Vec::new()));
    let next_id = AtomicUsize::new(0);
    let handle = thread::Builder::new().name(thread_name.into()).spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(200));
                    continue;
                }
            };
            let id = next_id.fetch_add(1, Ordering::SeqCst);
            let Ok(handle_copy) = stream.try_clone() else { continue };
            if let Ok(mut list) = open.lock() {
                if list.len() >= MAX_CONNECTIONS {
                    let (_, oldest) = list.remove(0);
                    let _ = oldest.shutdown(Shutdown::Both);
                }
                list.push((id, handle_copy));
            }
            // Each connection gets its own thread, so one slow client delays nobody else.
            let (handler, open_in_thread) = (handler.clone(), open.clone());
            let spawned = thread::Builder::new().spawn(move || {
                let mut stream = stream;
                if stream.set_nonblocking(false).is_ok() {
                    let reply = handler(read_request(&mut stream, max_body));
                    respond(&mut stream, &reply);
                }
                if let Ok(mut list) = open_in_thread.lock() {
                    list.retain(|(i, _)| *i != id);
                }
            });
            if spawned.is_err() {
                if let Ok(mut list) = open.lock() {
                    list.retain(|(i, s)| {
                        if *i == id {
                            let _ = s.shutdown(Shutdown::Both);
                        }
                        *i != id
                    });
                }
            }
        }
    })?;
    Ok((bound, handle))
}

/// Hex helper re-exported for the command-line client.
pub fn tx_to_hex(tx: &Tx) -> String {
    to_hex(&tx.encode())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with(headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            path: "/status".into(),
            headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn browser_requests_are_recognised() {
        assert!(!from_browser(&request_with(&[])));
        for host in ["127.0.0.1:8645", "127.0.0.1", "localhost:8645", "LOCALHOST", "[::1]:8645", "[::1]", "10.0.0.5:8645"] {
            assert!(!from_browser(&request_with(&[("host", host)])), "{host} should be allowed");
        }
        for host in ["evil.example", "evil.example:8645", "127.0.0.1.evil.example:8645", "localhost.evil.example", "x"] {
            assert!(from_browser(&request_with(&[("host", host)])), "{host} should be refused");
        }
        assert!(from_browser(&request_with(&[("host", "127.0.0.1:8645"), ("origin", "http://evil.example")])));
    }

    #[test]
    fn coin_amounts_are_exact() {
        assert_eq!(parse_coins("1").unwrap(), COIN);
        assert_eq!(parse_coins("1.5").unwrap(), 150_000_000);
        assert_eq!(parse_coins("0.00000001").unwrap(), 1);
        assert_eq!(parse_coins(".5").unwrap(), 50_000_000);
        assert_eq!(parse_coins("184467440737.09551615").unwrap(), u64::MAX);
        assert!(parse_coins("184467440737.09551616").is_err());
        for bad in ["", ".", "-1", "1e3", "1.000000001", "abc", "1,5", " 1", "+1", "0x10"] {
            assert!(parse_coins(bad).is_err(), "{bad:?} should be rejected");
        }
        for units in [0, 1, 99_999_999, COIN, 150_000_000, 123_456_789_012, u64::MAX] {
            assert_eq!(parse_coins(&format_coins(units)).unwrap(), units);
        }
        assert_eq!(format_coins(150_000_000), "1.5");
        assert_eq!(format_coins(1), "0.00000001");
    }
}
