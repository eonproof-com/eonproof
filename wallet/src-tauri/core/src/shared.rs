//! Shared accounts: an account that any k of n keys control.
//!
//! Nothing about a shared account is secret or kept by a server. Each holder
//! gives the others a public key; anyone with all the keys and the threshold
//! can work out the address, and every holder should, before coins are sent
//! to it. A payment from it is prepared by one holder as a block of text,
//! passed to the others to sign in any order, and sent by whoever holds it
//! once enough have signed. The text is `eonproof::offline::Request`, the
//! same thing the command-line tool writes, so the two work together.
//!
//! What a holder is shown before signing is read out of the bytes that will
//! be signed, never from a description beside them.

use super::*;
use eonproof::offline::{self, FORMAT, Request};
use eonproof_core::sig::{AccountKey, MAX_MULTI_KEYS, MultiKey, PublicKey};
use eonproof_core::tx::{TxAction, TxBody};

/// A shared account this device knows: a name, and what makes the address.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Saved {
    name: String,
    threshold: usize,
    /// Every holder's public key, as `scheme:hex`.
    keys: Vec<String>,
}

fn file(app: &App) -> PathBuf {
    app.dir.join("shared.json")
}

fn load(app: &App) -> Reply<Vec<Saved>> {
    match std::fs::read_to_string(file(app)) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("The list of shared accounts cannot be read: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("The list of shared accounts cannot be read: {e}")),
    }
}

fn store(app: &App, list: &[Saved]) -> Reply<()> {
    let text = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    let tmp = app.dir.join("shared.json.tmp");
    std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, file(app))).map_err(|e| format!("The shared account could not be saved: {e}"))
}

/// The account key that `threshold` of `keys` make.
fn key_of(threshold: usize, keys: &[String]) -> Reply<AccountKey> {
    let typed: Vec<&str> = keys.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).collect();
    if !(2..=MAX_MULTI_KEYS).contains(&typed.len()) {
        return Err(format!("A shared account has 2 to {MAX_MULTI_KEYS} keys; this has {}.", typed.len()));
    }
    let mut parsed: Vec<PublicKey> = Vec::new();
    for (i, text) in typed.iter().enumerate() {
        let key = offline::parse_public_key(text).map_err(|e| format!("Key {} cannot be read: {e}.", i + 1))?;
        if parsed.contains(&key) {
            return Err(format!("Key {} is the same as an earlier one. Each holder gives a different key.", i + 1));
        }
        parsed.push(key);
    }
    if threshold == 0 || threshold > parsed.len() {
        return Err(format!("Say how many of the {} holders must sign: a number from 1 to {}.", parsed.len(), parsed.len()));
    }
    Ok(MultiKey::new(threshold, parsed).map_err(|e| e.to_string())?.into())
}

/// The open wallet's public keys, newest first, as text.
fn my_keys(unlocked: &Unlocked) -> Reply<Vec<String>> {
    let mut order: Vec<usize> = (0..unlocked.keys.len()).collect();
    order.sort_by_key(|i| std::cmp::Reverse(unlocked.numbers[*i]));
    order.into_iter().map(|i| Ok(offline::public_key_text(&unlocked.keys[i].key.public_key().map_err(|e| e.to_string())?))).collect()
}

/// One holder of a shared account.
#[derive(Serialize, Debug, Clone)]
pub struct Holder {
    /// Place among the account's keys, from 1: how its signature is labelled.
    pub(crate) position: usize,
    pub(crate) scheme: &'static str,
    /// A short fingerprint of the key, for comparing by eye or by voice.
    pub(crate) digest: String,
    /// True if the open wallet holds this key.
    pub(crate) mine: bool,
    /// In a request: true once this holder has signed.
    pub(crate) signed: bool,
}

fn holders(key: &AccountKey, mine: &[String], signed: &[usize]) -> Vec<Holder> {
    let keys: Vec<&PublicKey> = match key {
        AccountKey::Single(single) => vec![single],
        AccountKey::Multi(multi) => multi.keys().iter().collect(),
    };
    keys.into_iter()
        .enumerate()
        .map(|(i, k)| Holder {
            position: i + 1,
            scheme: k.scheme().name(),
            digest: k.digest().to_string(),
            mine: mine.contains(&offline::public_key_text(k)),
            signed: signed.contains(&i),
        })
        .collect()
}

#[derive(Serialize, Debug)]
pub struct SharedAccount {
    pub(crate) name: String,
    pub(crate) address: String,
    pub(crate) threshold: usize,
    pub(crate) holders: Vec<Holder>,
    /// Every key, in the account's own order, to give to another holder.
    pub(crate) keys: Vec<String>,
    /// True if the open wallet holds one of the keys.
    pub(crate) mine: bool,
}

fn view(saved: &Saved, mine: &[String]) -> Reply<SharedAccount> {
    let key = key_of(saved.threshold, &saved.keys)?;
    let holders = holders(&key, mine, &[]);
    let keys = key.as_multi().map(|m| m.keys().iter().map(offline::public_key_text).collect()).unwrap_or_default();
    Ok(SharedAccount { name: saved.name.clone(), address: key.address().to_string(), threshold: saved.threshold, mine: holders.iter().any(|h| h.mine), holders, keys })
}

/// The open wallet's public key, to give to the other holders. It lets them
/// make a shared account with this wallet and nothing else.
pub fn my_public_key_impl(app: &App) -> Reply<String> {
    let mut inner = app.lock()?;
    let unlocked = inner.unlocked()?;
    let active = unlocked.active;
    Ok(offline::public_key_text(&unlocked.keys[active].key.public_key().map_err(|e| e.to_string())?))
}

/// What address `threshold` of `keys` would control, without saving anything.
pub fn shared_preview_impl(app: &App, threshold: usize, keys: Vec<String>) -> Reply<SharedAccount> {
    let mine = my_keys(app.lock()?.unlocked()?)?;
    view(&Saved { name: String::new(), threshold, keys }, &mine)
}

/// Saves a shared account under a name. The open wallet must hold one of the keys.
pub fn shared_add_impl(app: &App, name: String, threshold: usize, keys: Vec<String>) -> Reply<SharedAccount> {
    let name = name.trim().to_string();
    if name.is_empty() || name.chars().count() > 32 || name.chars().any(char::is_control) {
        return Err("Give the shared account a name of 1 to 32 characters.".into());
    }
    let mut inner = app.lock()?;
    let mine = my_keys(inner.unlocked()?)?;
    let saved = Saved { name: name.clone(), threshold, keys: keys.iter().map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect() };
    let account = view(&saved, &mine)?;
    if !account.mine {
        return Err("None of these keys is this wallet's. Add this wallet's own public key to the list, exactly as shown above.".into());
    }
    let mut list = load(app)?;
    for other in &list {
        if other.name.eq_ignore_ascii_case(&name) {
            return Err(format!("There is already a shared account named {}.", other.name));
        }
        if view(other, &mine).is_ok_and(|v| v.address == account.address) {
            return Err(format!("This shared account is already saved, as {}.", other.name));
        }
    }
    list.push(saved);
    store(app, &list)?;
    Ok(account)
}

/// The shared accounts saved on this device that the open wallet holds a key of.
pub fn shared_list_impl(app: &App) -> Reply<Vec<SharedAccount>> {
    let mine = my_keys(app.lock()?.unlocked()?)?;
    Ok(load(app)?.iter().filter_map(|saved| view(saved, &mine).ok()).filter(|account| account.mine).collect())
}

/// Forgets a shared account on this device. Nothing on the chain changes;
/// the same keys and threshold bring it back.
pub fn shared_remove_impl(app: &App, name: String) -> Reply<()> {
    app.lock()?.unlocked()?;
    let mut list = load(app)?;
    let before = list.len();
    list.retain(|saved| saved.name != name);
    if list.len() == before {
        return Err("There is no shared account by that name.".into());
    }
    store(app, &list)
}

#[derive(Serialize, Debug)]
pub struct SharedStatus {
    pub(crate) balance: String,
    /// Payments of this account waiting for a block.
    pub(crate) pending: u64,
    /// The block from which this network accepts shared accounts' payments; 0 if it always has.
    pub(crate) opens_at: u64,
    pub(crate) height: u64,
}

fn saved_named(app: &App, name: &str) -> Reply<Saved> {
    load(app)?.into_iter().find(|saved| saved.name == name).ok_or_else(|| "There is no shared account by that name.".to_string())
}

/// What the node says about a shared account: its balance and whether it can pay yet.
pub fn shared_status_impl(app: &App, name: String) -> Reply<SharedStatus> {
    let saved = saved_named(app, &name)?;
    let address = key_of(saved.threshold, &saved.keys)?.address();
    let node = {
        let mut inner = app.lock()?;
        inner.unlocked()?;
        inner.node()?
    };
    let status = client::call(node, "GET", "/status", "")?;
    let account = client::call(node, "GET", &format!("/account/{address}"), "")?;
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    Ok(SharedStatus {
        balance: format_coins(client::field_u64(&account, "balance")?),
        pending: account["next_nonce"].as_u64().unwrap_or(nonce).saturating_sub(nonce),
        opens_at: status["upgrade_height"].as_u64().unwrap_or(0),
        height: status["height"].as_u64().unwrap_or(0),
    })
}

/// A transaction waiting for signatures, as a holder sees it.
#[derive(Serialize, Debug)]
pub struct RequestView {
    /// The request itself: the text to pass on.
    pub(crate) text: String,
    /// "payment" or "key_change".
    pub(crate) kind: &'static str,
    pub(crate) from: String,
    /// The shared account's name on this device, if it is saved here.
    pub(crate) from_name: Option<String>,
    pub(crate) to: Option<String>,
    pub(crate) amount: Option<String>,
    pub(crate) memo: Option<String>,
    /// For a change of key: what the account would answer to afterwards.
    pub(crate) new_key: Option<String>,
    pub(crate) fee: String,
    /// The account's transactions are numbered; this is the number of this one.
    pub(crate) number: u64,
    pub(crate) needed: usize,
    pub(crate) signed: usize,
    pub(crate) holders: Vec<Holder>,
    /// For a change of key: how many of the new key's holders must still show they hold it.
    pub(crate) proofs_missing: usize,
    /// True if the open wallet holds a key that has not signed yet.
    pub(crate) can_sign: bool,
    /// True once it has every signature it needs and can be sent.
    pub(crate) complete: bool,
}

fn parse(text: &str) -> Reply<Request> {
    let request: Request = serde_json::from_str(text.trim()).map_err(|_| "This is not a transaction to sign. Paste the whole text, from the first { to the last }.".to_string())?;
    if request.format != FORMAT {
        return Err("This transaction was written by a newer version. Update the wallet to read it.".into());
    }
    request.parts()?;
    Ok(request)
}

/// Refuses a request made for another network than the one this wallet uses.
fn same_network(inner: &Inner, request: &Request) -> Reply<()> {
    match &inner.settings.network {
        Some(network) if network.genesis == request.genesis && network.chain_id == request.chain_id => Ok(()),
        Some(_) => Err("This transaction is for a different network from the one this wallet uses. Nothing was signed.".into()),
        None => Err("This wallet has not connected to a network yet, so it cannot tell which one this transaction is for. Connect first.".into()),
    }
}

fn describe(app: &App, request: &Request, mine: &[String]) -> Reply<RequestView> {
    let (body, key) = request.parts()?;
    let needed = key.as_multi().map_or(1, MultiKey::threshold);
    let signed_at: Vec<usize> = request.signatures.iter().map(|part| part.position).collect();
    let holders = holders(&key, mine, &signed_at);
    let complete = request.finish().is_ok();
    let (kind, to, amount, memo, new_key, proofs_missing, mine_in_new) = match &body.action {
        TxAction::Transfer { to, amount, memo } => {
            let memo = (!memo.is_empty()).then(|| memo_text(memo).map_or_else(|| "(not text)".to_string(), str::to_string));
            ("payment", Some(to.to_string()), Some(format_coins(*amount)), memo, None, 0, false)
        }
        TxAction::RotateKey { new_key } => {
            let wanted = new_key.as_multi().map_or(1, MultiKey::threshold);
            let proved: Vec<usize> = request.proofs.iter().map(|part| part.position).collect();
            let waiting = self::holders(new_key, mine, &proved).iter().any(|h| h.mine && !h.signed);
            ("key_change", None, None, None, Some(new_key.describe()), wanted.saturating_sub(proved.len()), waiting)
        }
        // Not something this wallet prepares for a shared account; shown for what it is if one arrives.
        TxAction::Name(action) => ("name", action.to().map(|to| to.to_string()), None, Some(action.describe()), None, 0, false),
    };
    let address = body.from.to_string();
    let from_name = load(app)?.into_iter().find(|saved| key_of(saved.threshold, &saved.keys).is_ok_and(|k| k.address().to_string() == address)).map(|saved| saved.name);
    Ok(RequestView {
        text: serde_json::to_string_pretty(request).map_err(|e| e.to_string())?,
        kind,
        from: address,
        from_name,
        to,
        amount,
        memo,
        new_key,
        fee: format_coins(body.fee),
        number: body.nonce,
        needed,
        signed: holders.iter().filter(|h| h.signed).count(),
        can_sign: !complete && (holders.iter().any(|h| h.mine && !h.signed) || mine_in_new),
        holders,
        proofs_missing,
        complete,
    })
}

/// Prepares a payment from a shared account, signed by nobody yet.
pub fn shared_prepare_impl(app: &App, name: String, to: String, amount: String, memo: String) -> Reply<RequestView> {
    let saved = saved_named(app, &name)?;
    let key = key_of(saved.threshold, &saved.keys)?;
    let from = key.address();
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
    let mine = my_keys(inner.unlocked()?)?;
    inner.unlocked()?.last_activity = Instant::now();
    let node = inner.node()?;
    let status = client::call(node, "GET", "/status", "")?;
    let genesis = status["genesis"].as_str().ok_or("The node did not say which network it is on.")?.to_string();
    let chain_id = u32::try_from(client::field_u64(&status, "chain_id")?).map_err(|_| "The node did not say which network it is on.")?;
    check_network(app, &mut inner, &genesis, chain_id)?;
    let (height, opens_at) = (status["height"].as_u64().unwrap_or(0), status["upgrade_height"].as_u64().unwrap_or(0));
    if height + 1 < opens_at {
        return Err(format!("This network accepts payments from shared accounts from block {opens_at}; it is at block {height} now."));
    }
    let account = client::call(node, "GET", &format!("/account/{from}"), "")?;
    if account["key_digest"].as_str().is_some_and(|registered| registered != key.digest().to_string()) {
        return Err("This account has moved to a different set of keys since it was saved here. Ask the other holders for the present keys.".into());
    }
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let next = client::field_u64(&account, "next_nonce")?;
    if next > nonce {
        return Err("A transaction from this shared account is already waiting for a block. Prepare the next one once it is confirmed.".into());
    }
    let reveal = !account["key_known"].as_bool().unwrap_or(false);
    let mut body = TxBody { chain_id, from, nonce: next, fee: 0, valid_until: client::valid_until_after(&status, client::VALID_FOR_SECS_PREPARED), action: TxAction::Transfer { to, amount, memo } };
    body.fee = client::field_u64(&status, "min_fee_per_byte")?.saturating_mul(offline::signed_len(&body, &key, reveal) as u64);
    if body.fee > FEE_CEILING {
        return Err(format!("The node asks for a fee above {} EPROOF, which this wallet refuses to pay.", format_coins(FEE_CEILING)));
    }
    let balance = client::field_u64(&account, "balance")?;
    if u128::from(amount) + u128::from(body.fee) > u128::from(balance) {
        return Err(format!(
            "Not enough funds. The shared account holds {} EPROOF; this payment needs {} plus a fee of {}.",
            format_coins(balance),
            format_coins(amount),
            format_coins(body.fee)
        ));
    }
    let prefix = status["address_prefix"].as_str().unwrap_or(ADDRESS_PREFIX);
    describe(app, &Request::new(&genesis, prefix, &body, &key, reveal), &mine)
}

/// Reads a transaction someone passed on, and says what signing it would approve.
pub fn request_view_impl(app: &App, text: String) -> Reply<RequestView> {
    let request = parse(&text)?;
    let mut inner = app.lock()?;
    same_network(&inner, &request)?;
    let mine = my_keys(inner.unlocked()?)?;
    drop(inner);
    describe(app, &request, &mine)
}

/// Adds the open wallet's signature, for its password. Signing approves
/// exactly what `request_view_impl` shows for the same text.
pub fn request_sign_impl(app: &App, text: String, password: String) -> Reply<RequestView> {
    let password = Zeroizing::new(password);
    let mut request = parse(&text)?;
    let mut inner = app.lock()?;
    same_network(&inner, &request)?;
    let name = inner.unlocked()?.name.clone();
    app.open_keys(&name, &password).map_err(|e| format!("{e} Nothing was signed."))?;
    let unlocked = inner.unlocked()?;
    unlocked.last_activity = Instant::now();
    let mine = my_keys(unlocked)?;
    let before = (request.signatures.len(), request.proofs.len());
    let mut held = false;
    for wallet in &unlocked.keys {
        held |= request.sign(&wallet.key).is_ok();
    }
    if !held {
        return Err("This wallet holds none of the keys this transaction needs. Nothing was signed.".into());
    }
    if (request.signatures.len(), request.proofs.len()) == before {
        return Err("This wallet has already signed this transaction. Pass it on to the next holder.".into());
    }
    drop(inner);
    describe(app, &request, &mine)
}

/// Sends a transaction that has every signature it needs.
pub fn request_send_impl(app: &App, text: String) -> Reply<Sent> {
    let request = parse(&text)?;
    let node = {
        let mut inner = app.lock()?;
        same_network(&inner, &request)?;
        inner.unlocked()?.last_activity = Instant::now();
        inner.node()?
    };
    let tx = request.finish().map_err(|progress| format!("Not ready to send: {progress}."))?;
    let status = client::call(node, "GET", "/status", "")?;
    if status["genesis"].as_str() != Some(request.genesis.as_str()) || status["chain_id"].as_u64() != Some(u64::from(request.chain_id)) {
        return Err("The node is on a different network from this transaction. Nothing was sent.".into());
    }
    let account = client::call(node, "GET", &format!("/account/{}", tx.body.from), "")?;
    if account["next_nonce"].as_u64().is_some_and(|next| next != tx.body.nonce) {
        return Err("This account has sent another transaction since this one was prepared, so this one can no longer be used. Prepare it again.".into());
    }
    let id = tx.id().to_string();
    match client::submit(node, &tx) {
        Ok(_) => Ok(Sent { outcome: "sent", id, message: None }),
        Err(CallError::Unknown(_)) => Ok(Sent {
            outcome: "unknown",
            id,
            message: Some(
                "Contact with the node was lost after the transaction was sent, so it may or may not go through. \
                 Do not prepare it again yet: watch the shared account's balance first."
                    .into(),
            ),
        }),
        Err(other) => Err(format!("The transaction was not sent. {}", other.message())),
    }
}
