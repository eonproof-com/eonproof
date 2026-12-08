//! Payments that have arrived at an address, for a notice that one has.
//!
//! This needs no key and works while the wallet is locked: which payments
//! reached an address is public, and the wallet is only being asked whether
//! there is something to tell its owner. In light mode the answer is proved
//! against the headers held here like everything else, so a server cannot
//! make the wallet announce a payment that is not on the chain.

use super::*;

/// A payment into the address asked about.
#[derive(Serialize, Debug)]
pub struct Arrival {
    pub id: String,
    pub from: String,
    pub amount_coins: String,
    pub block_height: u64,
    pub timestamp: u64,
}

#[derive(Serialize, Debug)]
pub struct Arrivals {
    /// False while the wallet cannot say: no node answers, the headers are
    /// still arriving, or past payments cannot be listed. Ask again later.
    pub ready: bool,
    /// The newest block the answer covers.
    pub height: u64,
    /// Payments from somebody else in blocks after the one asked about, newest first.
    pub payments: Vec<Arrival>,
}

/// The payments that reached `address` in blocks after `after`.
pub fn arrivals_impl(app: &App, address: String, after: u64) -> Reply<Arrivals> {
    let address = Address::parse(address.trim()).map_err(|_| "This is not a valid address.".to_string())?.to_string();
    let not_yet = Arrivals { ready: false, height: 0, payments: Vec::new() };
    let (node, explorer) = {
        let inner = app.lock()?;
        match inner.node() {
            Ok(node) => (node, inner.explorer()),
            Err(_) => return Ok(not_yet),
        }
    };
    let Ok(status) = client::call(node, "GET", "/status", "") else { return Ok(not_yet) };
    let block_time = status["block_time_secs"].as_u64().unwrap_or(0);
    let behind = status["light"].as_bool().unwrap_or(false) && status["tip_time"].as_u64().is_some_and(|at| at + 30 * block_time.max(60) < eonproof::node::unix_now());
    let history = explorer.parse::<SocketAddr>().ok().and_then(|addr| client::call(addr, "GET", &format!("/api/address/{address}"), "").ok());
    let Some(rows) = history.as_ref().and_then(|reply| reply["transactions"].as_array()).filter(|_| !behind) else { return Ok(not_yet) };
    let payments = rows
        .iter()
        .filter(|row| row["type"] == "transfer" && row["to"] == address.as_str() && row["from"] != address.as_str())
        .filter_map(|row| {
            Some(Arrival {
                id: row["id"].as_str()?.to_string(),
                from: row["from"].as_str()?.to_string(),
                amount_coins: row["amount_coins"].as_str()?.to_string(),
                block_height: row["block_height"].as_u64().filter(|height| *height > after)?,
                timestamp: row["timestamp"].as_u64().unwrap_or(0),
            })
        })
        .collect();
    Ok(Arrivals { ready: true, height: status["height"].as_u64().unwrap_or(0), payments })
}
