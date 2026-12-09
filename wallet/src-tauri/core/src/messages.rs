//! Signed messages: showing that this wallet holds its address, and checking
//! someone else's claim. Nothing here moves coins; see `eonproof::message`.

use crate::{App, Reply};
use eonproof::client;
use eonproof::message::{SignedMessage, Verdict};
use serde::Serialize;
use std::time::Instant;
use zeroize::Zeroizing;

/// Signs `message` with the key the open account answers to. The password is
/// asked for again: a signature is a statement in the owner's name.
pub fn sign_message_impl(app: &App, message: String, password: String) -> Reply<String> {
    let password = Zeroizing::new(password);
    let mut inner = app.lock()?;
    let name = inner.unlocked()?.name.clone();
    app.open_keys(&name, &password).map_err(|e| format!("{e} Nothing was signed."))?;
    // Ask which key the account answers to now, if a node can be reached; otherwise the one last known.
    let node = inner.node().ok();
    let unlocked = inner.unlocked()?;
    unlocked.last_activity = Instant::now();
    if let Some(account) = node.and_then(|node| client::call(node, "GET", &format!("/account/{}", unlocked.address), "").ok()) {
        unlocked.select(&account)?;
    }
    let signed = SignedMessage::sign(&unlocked.keys[unlocked.active].key, unlocked.address, &eonproof_core::sig::address_prefix(), message.trim_end())
        .map_err(|e| format!("{}{}.", e[..1].to_uppercase(), &e[1..]))?;
    serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())
}

/// What checking a signed message found.
#[derive(Serialize, Clone, Debug)]
pub struct MessageCheck {
    pub address: String,
    pub message: String,
    pub scheme: String,
    /// Whether the message shows that its signer holds the address.
    pub good: bool,
    /// Whether the chain was asked which key the account answers to now.
    pub checked_chain: bool,
    pub verdict: String,
}

/// Checks a signed message someone gave you. Works with the wallet locked.
pub fn verify_message_impl(app: &App, text: String) -> Reply<MessageCheck> {
    let signed = SignedMessage::parse(&text)?;
    if signed.address_prefix != eonproof_core::sig::address_prefix() {
        return Err("This message was signed for an address on a different Eonproof network from the one this wallet is using.".into());
    }
    let standing = signed.verify().map_err(|_| "The signature does not match. The message, the address or the signature was changed, or it was never signed by this address.".to_string())?;
    let node = app.lock()?.node().ok();
    let account = node.and_then(|node| client::call(node, "GET", &format!("/account/{}", signed.address), "").ok());
    let on_chain = account.as_ref().map(|account| account["key_digest"].as_str());
    let verdict = signed.judge(&standing, on_chain)?;
    let words = match verdict {
        Verdict::HoldsItNow => "Signed by the key this address answers to now.",
        Verdict::HoldsItUnused => "Signed by this address's own key. The address has never sent a payment.",
        Verdict::HeldItAtFirst => "Signed by this address's own key. The network could not be reached to check that the address still answers to it.",
        Verdict::NoLongerHolds => "The signature is sound, but this address now answers to a different key. Whoever signed no longer controls it.",
        Verdict::NotItsKey => "The signature is sound, but it was not made with this address's key, and nothing shows the address was moved to it.",
    };
    Ok(MessageCheck {
        address: signed.address.clone(),
        message: signed.message.clone(),
        scheme: signed.public_key()?.scheme().name().to_string(),
        good: verdict.good(),
        checked_chain: on_chain.is_some(),
        verdict: words.to_string(),
    })
}
