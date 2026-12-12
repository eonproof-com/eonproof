//! Talking to a node's wallet interface, and preparing transactions for it.
//! Shared by the command-line tool and the desktop wallet, so that both sign
//! and submit through the same code.

use crate::rpc::{format_coins, tx_to_hex};
use crate::wallet::Wallet;
use eonproof_core::sig::{Address, CryptoError, SecretKey};
use eonproof_core::tx::{Tx, TxAction, TxBody};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Why a request to the node failed. The distinction matters for anything
/// that changes state: only `NotSent` and `Rejected` mean nothing happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The request never reached the node.
    NotSent(String),
    /// The node answered and refused.
    Rejected(String),
    /// The request was sent but no definite answer came back. It may still take effect.
    Unknown(String),
}

impl CallError {
    pub fn message(self) -> String {
        match self {
            CallError::NotSent(m) | CallError::Rejected(m) | CallError::Unknown(m) => m,
        }
    }
}

/// Minimal HTTP client for talking to a node.
pub fn call_checked(rpc: SocketAddr, method: &str, path: &str, body: &str) -> Result<Value, CallError> {
    let mut stream = TcpStream::connect_timeout(&rpc, Duration::from_secs(5))
        .map_err(|e| CallError::NotSent(format!("cannot reach a node at {rpc}: {e}\nIs one running? Start it with `eonproof node`.")))?;
    let unknown = |e: String| CallError::Unknown(format!("lost contact with the node at {rpc}: {e}"));
    stream.set_read_timeout(Some(Duration::from_secs(60))).map_err(|e| CallError::NotSent(e.to_string()))?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {rpc}\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).map_err(|e| unknown(e.to_string()))?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).map_err(|e| unknown(e.to_string()))?;
    let text = String::from_utf8_lossy(&response);
    let malformed = || unknown("malformed response".to_string());
    let (head, payload) = text.split_once("\r\n\r\n").ok_or_else(malformed)?;
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(malformed)?;
    let value: Value = serde_json::from_str(payload.trim()).map_err(|_| malformed())?;
    let error = || value["error"].as_str().unwrap_or("request failed").to_string();
    match status {
        200 => Ok(value),
        // The node was reached but could not say what happened to the request.
        500..=599 => Err(CallError::Unknown(error())),
        _ => Err(CallError::Rejected(error())),
    }
}

pub fn call(rpc: SocketAddr, method: &str, path: &str, body: &str) -> Result<Value, String> {
    call_checked(rpc, method, path, body).map_err(CallError::message)
}

pub fn field_u64(value: &Value, name: &str) -> Result<u64, String> {
    value[name].as_u64().ok_or_else(|| format!("node response is missing '{name}'"))
}

/// What a wallet needs to know from the node before it can sign.
#[derive(Debug, Clone)]
pub struct Context {
    pub chain_id: u32,
    /// Genesis hash of the node's network, in hex.
    pub genesis: String,
    pub min_fee_per_byte: u64,
    pub balance: u64,
    pub next_nonce: u64,
    pub reveal_key: bool,
    /// The last block a transaction signed now should be valid in; see
    /// [`valid_until`]. `None` where the network does not have that yet.
    pub valid_until: Option<u64>,
}

/// How long a transaction stays valid when its sender does not say: a day.
pub const VALID_FOR_SECS: u64 = 24 * 60 * 60;

/// The last block a transaction signed now should name as its last: about a
/// day of blocks past the node's tip. After it the payment can no longer go
/// through, so one that got stuck comes to a definite end instead of
/// waiting for as long as any node remembers it.
///
/// `None` if the node's network does not take such transactions yet, or the
/// node is too old to say. A node that lies here gains nothing: too low and
/// the payment is refused, too high and it is as lasting as every payment
/// was before.
pub fn valid_until(status: &Value) -> Option<u64> {
    valid_until_after(status, VALID_FOR_SECS)
}

/// For a transaction that is passed from holder to holder to be signed
/// before it can be sent, which takes people time: a week.
pub const VALID_FOR_SECS_PREPARED: u64 = 7 * VALID_FOR_SECS;

/// As [`valid_until`], for a transaction meant to stay valid about `secs`.
pub fn valid_until_after(status: &Value, secs: u64) -> Option<u64> {
    let height = status["height"].as_u64()?;
    let from = status["expiry_height"].as_u64()?;
    if height + 1 < from {
        return None;
    }
    let blocks = secs / status["block_time_secs"].as_u64().filter(|secs| *secs > 0)?;
    Some(height.saturating_add(blocks.max(1)))
}

impl Context {
    /// A signed payment from the account this context is for.
    pub fn pay(&self, key: &SecretKey, from: Address, fee: u64, to: Address, amount: u64, memo: Vec<u8>) -> Result<Tx, CryptoError> {
        let action = TxAction::Transfer { to, amount, memo };
        Tx::sign(TxBody { chain_id: self.chain_id, from, nonce: self.next_nonce, fee, valid_until: self.valid_until, action }, key, self.reveal_key)
    }

    /// A signed transaction about a name: reserving, registering, renewing or handing one on.
    pub fn name(&self, key: &SecretKey, from: Address, fee: u64, action: eonproof_core::names::NameAction) -> Result<Tx, CryptoError> {
        Tx::sign(TxBody { chain_id: self.chain_id, from, nonce: self.next_nonce, fee, valid_until: self.valid_until, action: TxAction::Name(action) }, key, self.reveal_key)
    }

    /// A signed change of the account's key to `new`.
    pub fn change_key(&self, current: &SecretKey, from: Address, fee: u64, new: &SecretKey) -> Result<Tx, CryptoError> {
        let action = TxAction::RotateKey { new_key: new.public_key()?.into() };
        Tx::sign_rotation(TxBody { chain_id: self.chain_id, from, nonce: self.next_nonce, fee, valid_until: self.valid_until, action }, current, new, self.reveal_key)
    }
}

/// Asks the node for the signing context of `wallet`'s account.
///
/// The node tells the wallet which network it is signing for, and a
/// transaction is only valid on the network whose id it carries. So a caller
/// that knows which network it means passes `expected` (genesis hash in hex,
/// chain id); a node on any other network is refused before anything is signed.
pub fn fetch_context(rpc: SocketAddr, wallet: &Wallet, expected: Option<(&str, u32)>) -> Result<Context, String> {
    let status = call(rpc, "GET", "/status", "")?;
    let genesis = status["genesis"].as_str().ok_or("node response is missing 'genesis'")?.to_string();
    let chain_id = u32::try_from(field_u64(&status, "chain_id")?).map_err(|_| "bad chain id from node")?;
    if let Some((expected_genesis, expected_id)) = expected {
        if genesis != expected_genesis || chain_id != expected_id {
            return Err(format!("the node at {rpc} is not on the expected network; nothing was signed"));
        }
    }
    let account = call(rpc, "GET", &format!("/account/{}", wallet.address), "")?;
    if let Some(registered) = account["key_scheme"].as_str() {
        if registered != wallet.key.scheme().name() {
            return Err(format!(
                "this account's key was rotated to scheme {registered}; this wallet file holds an older {} key",
                wallet.key.scheme().name()
            ));
        }
    }
    // The scheme alone cannot tell two keys of the same scheme apart; the key's digest can.
    if let Some(registered) = account["key_digest"].as_str() {
        let mine = wallet.key.public_key().map_err(|e| e.to_string())?.digest().to_string();
        if registered != mine {
            return Err("this account's key was rotated; this wallet file holds an older key".into());
        }
    }
    Ok(Context {
        chain_id,
        genesis,
        min_fee_per_byte: field_u64(&status, "min_fee_per_byte")?,
        balance: field_u64(&account, "balance")?,
        next_nonce: field_u64(&account, "next_nonce")?,
        reveal_key: !account["key_known"].as_bool().unwrap_or(false),
        valid_until: valid_until(&status),
    })
}

/// Builds the transaction once to learn its size, then again with the fee:
/// `explicit` if given, otherwise the network minimum for that size.
///
/// `ceiling` bounds what gets signed, so a misconfigured or dishonest node
/// cannot talk the wallet into paying an absurd fee.
/// What a payment to `to` would cost beyond its fee because `to` has no
/// account yet (see `ChainParams::account_charge`), in base units. Zero on a
/// network that charges nothing, before the block it starts at, and for an
/// address that has ever held coins. An estimate, as a fee is: the chain
/// decides when the payment is put in a block, and someone else may open the
/// account first.
pub fn opening_charge(rpc: SocketAddr, from: &eonproof_core::sig::Address, to: &eonproof_core::sig::Address) -> Result<u64, String> {
    if from == to {
        return Ok(0);
    }
    let status = call(rpc, "GET", "/status", "")?;
    let (Some(from_height), Some(coins)) = (status["account_charge_height"].as_u64(), status["account_charge_coins"].as_str()) else {
        return Ok(0);
    };
    if status["height"].as_u64().unwrap_or(0) + 1 < from_height {
        return Ok(0);
    }
    // An account is made by receiving coins and never removed, and it cannot have spent them all without a nonce to show for it.
    let account = call(rpc, "GET", &format!("/account/{to}"), "")?;
    if account["balance"].as_u64().unwrap_or(0) > 0 || account["nonce"].as_u64().unwrap_or(0) > 0 {
        return Ok(0);
    }
    crate::rpc::parse_coins(coins)
}

/// What reserving a name in a block at `height` pays as a deposit, which
/// comes off the price when the name is registered: the charge for opening
/// an account, from the block that starts at. Zero where nothing is charged.
pub fn reservation_deposit(rpc: SocketAddr, height: u64) -> Result<u64, String> {
    let status = call(rpc, "GET", "/status", "")?;
    match (status["account_charge_height"].as_u64(), status["account_charge_coins"].as_str()) {
        (Some(from_height), Some(coins)) if height >= from_height => crate::rpc::parse_coins(coins),
        _ => Ok(0),
    }
}

pub fn choose_fee(ctx: &Context, ceiling: u64, explicit: Option<u64>, build: impl Fn(u64) -> Result<Tx, String>) -> Result<Tx, String> {
    let minimum = ctx.min_fee_per_byte.saturating_mul(build(0)?.encoded_len() as u64);
    if minimum > ceiling {
        return Err(format!(
            "the node says the minimum fee is {} EPROOF, above the limit of {} EPROOF; pass --max-fee to allow it",
            format_coins(minimum),
            format_coins(ceiling)
        ));
    }
    let fee = match explicit {
        None => minimum,
        Some(fee) if fee < minimum => {
            return Err(format!("--fee is below the network minimum of {} EPROOF for this transaction", format_coins(minimum)));
        }
        Some(fee) => fee,
    };
    build(fee)
}

/// Submits a signed transaction. Returns its id as the node reports it.
pub fn submit(rpc: SocketAddr, tx: &Tx) -> Result<String, CallError> {
    let reply = call_checked(rpc, "POST", "/tx", &tx_to_hex(tx))?;
    Ok(reply["id"].as_str().unwrap_or("?").to_string())
}
