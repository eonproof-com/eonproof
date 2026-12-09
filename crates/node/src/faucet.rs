//! A faucet: gives a small, fixed amount of coins to anyone who asks, so
//! that people can try a test network without mining first.
//!
//! It is a wallet with a web address in front of it, so everything here is
//! about not being drained: one payment per address and per visitor in a
//! period, a ceiling on payments per hour, and nothing for an address that
//! already holds plenty. It refuses to run on a network whose coins are
//! worth something.
//!
//! ```text
//! GET  /status   {"address", "amount_coins", "balance_coins", "wait_hours"}
//! POST /drip     body {"address": "...", "client": "<the visitor's IP address>"}
//! ```
//!
//! The faucet trusts its caller to say who the visitor is, so it listens on
//! this computer only; the website in front of it passes the visitor's address.

use crate::client::{self, CallError};
use crate::rpc::{HttpRequest, Reply, format_coins, from_browser, serve_http};
use crate::wallet::Wallet;
use eonproof_core::params::COIN;
use eonproof_core::sig::Address;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub struct FaucetConfig {
    /// The node's wallet interface.
    pub rpc: SocketAddr,
    /// The wallet the coins come from.
    pub wallet: Wallet,
    /// The network the node must be on, as (genesis hash, chain id).
    pub network: (String, u32),
    /// Base units given per request.
    pub amount: u64,
    /// How long an address, and a visitor, must wait between requests.
    pub wait: Duration,
    /// Most payments in any one hour, whoever asks.
    pub max_per_hour: usize,
}

/// An address holding this many times the faucet amount is given nothing more.
const PLENTY: u64 = 5;
/// Remembered addresses and visitors are bounded; beyond this the oldest are forgotten.
const MAX_REMEMBERED: usize = 200_000;

#[derive(Default)]
struct Ledger {
    /// When each address, and each visitor, was last paid.
    paid: HashMap<String, Instant>,
    /// Times of the payments in the last hour.
    recent: VecDeque<Instant>,
}

impl Ledger {
    fn waiting(&self, who: &str, wait: Duration) -> Option<Duration> {
        self.paid.get(who).and_then(|at| wait.checked_sub(at.elapsed())).filter(|left| !left.is_zero())
    }

    fn forget_old(&mut self, wait: Duration) {
        while self.recent.front().is_some_and(|at| at.elapsed() >= Duration::from_secs(3600)) {
            self.recent.pop_front();
        }
        if self.paid.len() > MAX_REMEMBERED {
            self.paid.retain(|_, at| at.elapsed() < wait);
        }
        if self.paid.len() > MAX_REMEMBERED {
            self.paid.clear();
        }
    }
}

fn error(status: u16, message: impl Into<String>) -> (u16, Value) {
    (status, json!({ "error": message.into() }))
}

fn hours(left: Duration) -> String {
    let minutes = left.as_secs().div_ceil(60);
    if minutes >= 120 { format!("{} hours", minutes.div_ceil(60)) } else { format!("{minutes} minutes") }
}

fn status(config: &FaucetConfig) -> (u16, Value) {
    let balance = client::call(config.rpc, "GET", &format!("/account/{}", config.wallet.address), "")
        .ok()
        .and_then(|account| account["balance"].as_u64());
    (
        200,
        json!({
            "address": config.wallet.address.to_string(),
            "amount_coins": format_coins(config.amount),
            "balance_coins": balance.map(format_coins),
            "wait_hours": config.wait.as_secs() / 3600,
        }),
    )
}

/// One request for coins. Holding the ledger for the whole of it means
/// payments are made one at a time, so their sequence numbers never collide
/// and the limits cannot be raced.
/// Who a visitor counts as. One internet connection is one visitor: an IPv6
/// connection comes with billions of addresses (a /64, often more), so those
/// count together, and an IPv4 address written the IPv6 way counts as itself.
/// Anything that is not an IP address counts as written.
fn visitor_group(visitor: &str) -> String {
    match visitor.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        Err(_) => visitor.to_string(),
    }
}

fn drip(config: &FaucetConfig, ledger: &Mutex<Ledger>, body: &[u8]) -> (u16, Value) {
    let Ok(request) = serde_json::from_slice::<Value>(body) else {
        return error(400, "the request must be JSON");
    };
    let Ok(to) = Address::parse(request["address"].as_str().unwrap_or_default().trim()) else {
        return error(400, "That is not a valid address on this network.");
    };
    if to == config.wallet.address {
        return error(400, "That is the faucet's own address.");
    }
    let visitor = request["client"].as_str().unwrap_or_default().trim();
    if visitor.is_empty() || visitor.len() > 64 {
        return error(400, "the request does not say who is asking");
    }
    let (address_key, visitor_key) = (format!("a:{to}"), format!("v:{}", visitor_group(visitor)));

    let Ok(mut ledger) = ledger.lock() else { return error(503, "The faucet is unavailable.") };
    ledger.forget_old(config.wait);
    if let Some(left) = ledger.waiting(&address_key, config.wait).or_else(|| ledger.waiting(&visitor_key, config.wait)) {
        return error(429, format!("You have had coins from the faucet recently. Try again in {}.", hours(left)));
    }
    if ledger.recent.len() >= config.max_per_hour {
        return error(429, "The faucet has given out all it gives in an hour. Try again later.");
    }
    match client::call(config.rpc, "GET", &format!("/account/{to}"), "") {
        Ok(account) if account["balance"].as_u64().unwrap_or(0) >= config.amount.saturating_mul(PLENTY) => {
            return error(429, "That address already holds enough to try things out.");
        }
        Ok(_) => {}
        Err(_) => return error(503, "The faucet cannot reach the network right now."),
    }

    let expected = (config.network.0.as_str(), config.network.1);
    let ctx = match client::fetch_context(config.rpc, &config.wallet, Some(expected)) {
        Ok(ctx) => ctx,
        Err(_) => return error(503, "The faucet cannot reach the network right now."),
    };
    let wallet = &config.wallet;
    let built = client::choose_fee(&ctx, COIN, None, |fee| {
        ctx.pay(&wallet.key, wallet.address, fee, to, config.amount, Vec::new()).map_err(|e| e.to_string())
    });
    let Ok(tx) = built else { return error(503, "The faucet could not prepare the payment.") };
    if u128::from(config.amount) + u128::from(tx.body.fee) > u128::from(ctx.balance) {
        return error(503, "The faucet is empty right now. It refills as its mining rewards mature.");
    }
    let sent = client::submit(config.rpc, &tx);
    // A payment whose fate is unknown counts as made: better to make someone wait than to pay twice.
    if !matches!(sent, Err(CallError::NotSent(_)) | Err(CallError::Rejected(_))) {
        let now = Instant::now();
        ledger.paid.insert(address_key, now);
        ledger.paid.insert(visitor_key, now);
        ledger.recent.push_back(now);
    }
    match sent {
        Ok(id) => (200, json!({ "id": id, "amount_coins": format_coins(config.amount), "to": to.to_string() })),
        // The balance read above does not count the faucet's own payments still waiting for a block; the node's does.
        Err(CallError::Rejected(reason)) if reason.contains("is less than") => error(503, "The faucet is empty right now. It refills as its mining rewards mature."),
        Err(_) => error(503, "The payment could not be sent. Try again in a few minutes."),
    }
}

/// Starts the faucet's HTTP interface. Returns the bound address and the server thread.
pub fn serve(addr: SocketAddr, config: FaucetConfig, stop: Arc<AtomicBool>) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the faucet must listen on this computer only (127.0.0.1)"));
    }
    let ledger = Mutex::new(Ledger::default());
    let handler = Arc::new(move |request: Result<HttpRequest, u16>| {
        let (status, value) = match request {
            Err(status) => error(status, "bad request"),
            Ok(request) if from_browser(&request) => error(403, "requests from web pages are not accepted"),
            Ok(request) => match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/status") => status(&config),
                ("POST", "/drip") => drip(&config, &ledger, &request.body),
                _ => error(404, "unknown endpoint"),
            },
        };
        Reply::json(status, &value)
    });
    serve_http(addr, stop, 1024, "faucet", handler)
}

#[cfg(test)]
mod tests {
    use super::visitor_group;

    #[test]
    fn one_connection_is_one_visitor_however_many_addresses_it_has() {
        // Two addresses on the same IPv6 connection are one visitor; a neighbour's is another.
        assert_eq!(visitor_group("2001:db8:1:2:aaaa::1"), visitor_group("2001:db8:1:2:ffff:1:2:3"));
        assert_ne!(visitor_group("2001:db8:1:2::1"), visitor_group("2001:db8:1:3::1"));
        // IPv4 is one address per visitor, however it is written.
        assert_eq!(visitor_group("::ffff:203.0.113.7"), visitor_group("203.0.113.7"));
        assert_ne!(visitor_group("203.0.113.7"), visitor_group("203.0.113.8"));
        // Not an address at all: taken as written.
        assert_eq!(visitor_group("unknown"), "unknown");
    }
}
