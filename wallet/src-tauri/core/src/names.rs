//! Names registered on the chain: finding the address a name leads to,
//! registering one for this account, renewing it and handing it on.
//!
//! A name never stands in for an address. Paying to a name means looking up
//! the address it leads to now, showing that address whole, and paying it.
//!
//! Registering takes two transactions a few blocks apart (see
//! `eonproof_core::names`). The secret that ties them together is kept in
//! the wallet folder between the two, so closing the wallet loses nothing.

use super::*;
use eonproof_core::names::{COMMIT_MIN_AGE, NameAction, commitment, valid_name};

/// A registration under way: reserved, and waiting to be registered.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Pending {
    genesis: String,
    /// The account registering, in the form kept in files.
    address: String,
    name: String,
    salt: String,
    /// The number of the transaction that reserved it, and the block height when it was sent.
    reserved_nonce: u64,
    started_at: u64,
    /// The tip's height when the reservation was first seen in a block.
    seen_at: Option<u64>,
    /// The number of the transaction that registers it, once that is sent.
    registered_nonce: Option<u64>,
}

/// A name as the interface shows it.
#[derive(Serialize, Clone, Debug)]
pub struct NameView {
    pub name: String,
    /// "held", "lapsed" (run out, but still only renewable) or "free".
    pub state: String,
    pub owner: Option<String>,
    /// Whether the open account holds it.
    pub mine: bool,
    pub expires_height: Option<u64>,
    pub expires_in_secs: Option<u64>,
    /// What a year of it costs now, in coins.
    pub price: String,
}

/// A registration under way, as the interface shows it.
#[derive(Serialize, Clone, Debug)]
pub struct Registering {
    pub name: String,
    /// "reserved": waiting for the reservation to be deep enough. "registering": the registration is sent and waiting for a block.
    pub step: String,
    pub blocks_left: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Names {
    pub names: Vec<NameView>,
    pub registering: Option<Registering>,
    /// How a registration that is no longer under way ended, if it did not end with the name.
    pub note: Option<String>,
    /// Whether this network registers names yet, and from which block if it will.
    pub open: bool,
    pub opens_at: Option<u64>,
}

/// Where a payment typed as an address or a name goes.
#[derive(Serialize, Clone, Debug)]
pub struct Recipient {
    pub address: String,
    /// The name that led to it, if a name was typed.
    pub name: Option<String>,
}

fn file(app: &App) -> PathBuf {
    app.dir.join("name-registration.json")
}

fn load(app: &App) -> Option<Pending> {
    serde_json::from_str(&std::fs::read_to_string(file(app)).ok()?).ok()
}

fn store(app: &App, pending: &Pending) -> Reply<()> {
    let text = serde_json::to_string_pretty(pending).map_err(|e| e.to_string())?;
    let tmp = app.dir.join("name-registration.json.tmp");
    std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, file(app))).map_err(|e| format!("The registration could not be saved, so it was not started: {e}"))
}

fn clear(app: &App) {
    let _ = std::fs::remove_file(file(app));
}

fn typed_name(text: &str) -> Reply<String> {
    let name = text.trim().to_lowercase();
    if !valid_name(&name) {
        return Err("A name is 3 to 32 letters, digits and hyphens, with no hyphen first, last or doubled.".into());
    }
    Ok(name)
}

fn view(found: &Value, me: &Address) -> NameView {
    let owner = found["owner"].as_str().map(str::to_string);
    NameView {
        name: found["name"].as_str().unwrap_or_default().to_string(),
        state: found["state"].as_str().unwrap_or("free").to_string(),
        mine: owner.as_deref() == Some(me.to_string().as_str()),
        owner,
        expires_height: found["expires_height"].as_u64(),
        expires_in_secs: found["expires_in_secs"].as_u64(),
        price: found["price_per_year_coins"].as_str().unwrap_or("?").to_string(),
    }
}

fn find(node: SocketAddr, name: &str) -> Reply<Value> {
    client::call(node, "GET", &format!("/name/{name}"), "").map_err(|e| {
        if e.contains("404") || e.contains("not found") {
            "The node this wallet is connected to does not know about names yet. It needs a newer version.".to_string()
        } else {
            e
        }
    })
}

/// Who holds a name, or that it is free and what a year of it costs.
pub fn lookup_name_impl(app: &App, name: String) -> Reply<NameView> {
    let name = typed_name(&name)?;
    let mut inner = app.lock()?;
    let node = inner.node()?;
    let me = inner.unlocked()?.address;
    drop(inner);
    Ok(view(&find(node, &name)?, &me))
}

/// The address a payment typed as `text` goes to: the address itself, or the
/// one that holds the name now. The caller shows it whole before anything is signed.
pub fn resolve_recipient_impl(app: &App, text: String) -> Reply<Recipient> {
    let text = text.trim();
    if let Ok(address) = Address::parse(text) {
        return Ok(Recipient { address: address.to_string(), name: None });
    }
    let name = text.to_lowercase();
    if !valid_name(&name) {
        return Err("That is not a valid address, nor a name. Check it against the original.".into());
    }
    let mut inner = app.lock()?;
    let node = inner.node()?;
    inner.unlocked()?;
    drop(inner);
    let found = find(node, &name)?;
    match (found["state"].as_str(), found["owner"].as_str()) {
        (Some("held"), Some(owner)) => Ok(Recipient { address: owner.to_string(), name: Some(name) }),
        (Some("lapsed"), _) => Err(format!("The name {name} has run out and has not been renewed, so it leads nowhere for now. Ask for the address.")),
        _ => Err(format!("Nobody holds the name {name}. Check the spelling, or ask for the address.")),
    }
}

/// Sends one transaction about a name from the open account. Returns the
/// number it was sent under, and how sending went.
fn send(app: &App, inner: &mut Inner, action: NameAction, price: u64) -> Reply<(u64, String, Sent)> {
    let Plan { ctx, node, active } = plan(app, inner)?;
    let wallet = &inner.unlocked()?.keys[active];
    let tx = with_fee(&ctx, |fee| ctx.name(&wallet.key, wallet.address, fee, action.clone()).map_err(|e| e.to_string()))?;
    let needed = u128::from(price) + u128::from(tx.body.fee);
    if needed > u128::from(ctx.balance) {
        return Err(format!("Not enough funds. The balance is {} EPROOF; this needs {} with the fee.", format_coins(ctx.balance), format_coins(needed as u64)));
    }
    let id = tx.id().to_string();
    let sent = match client::submit(node, &tx) {
        Ok(_) => Sent { outcome: "sent", id, message: None },
        Err(CallError::Unknown(_)) => Sent {
            outcome: "unknown",
            id,
            message: Some("Contact with the node was lost after this was sent, so it may or may not go through. This page will show which.".into()),
        },
        Err(other) => return Err(format!("Nothing was sent. {}", other.message())),
    };
    Ok((ctx.next_nonce, ctx.genesis, sent))
}

/// Moves a registration under way one step on, if it is time, and says where it stands.
fn progress(app: &App, inner: &mut Inner, node: SocketAddr, status: &Value) -> (Option<Registering>, Option<String>) {
    let Some(mut pending) = load(app) else { return (None, None) };
    let Ok(me) = inner.unlocked().map(|unlocked| unlocked.address) else { return (None, None) };
    if status["genesis"].as_str() != Some(pending.genesis.as_str()) || pending.address != me.stored() {
        return (None, None); // another account's, or another network's: left for when that one is open
    }
    let waiting = |step: &str, blocks_left: u64| (Some(Registering { name: pending.name.clone(), step: step.to_string(), blocks_left }), None);
    let (Some(height), Ok(account), Ok(found)) = (status["height"].as_u64(), client::call(node, "GET", &format!("/account/{me}"), ""), find(node, &pending.name)) else {
        return waiting("reserved", COMMIT_MIN_AGE);
    };
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let state = view(&found, &me);
    if state.mine {
        clear(app);
        return (None, None);
    }
    let gave_up = |why: String| {
        clear(app);
        (None, Some(why))
    };
    if state.state != "free" {
        return gave_up(format!("Someone else registered {} first. What was paid was only the small fee for reserving it.", pending.name));
    }
    let day = 86_400 / status["block_time_secs"].as_u64().unwrap_or(120).max(1);
    if height > pending.seen_at.unwrap_or(pending.started_at).saturating_add(day) {
        return gave_up(format!("Registering {} took longer than a day, so its reservation ran out. Start again; only the small fee was spent.", pending.name));
    }
    if let Some(sent_as) = pending.registered_nonce {
        if nonce > sent_as {
            // Its number has been used and the name is not ours: the registration did not go through as sent.
            return gave_up(format!("The registration of {} did not go through. Start again; only small fees were spent.", pending.name));
        }
        return waiting("registering", 1);
    }
    if pending.seen_at.is_none() && nonce > pending.reserved_nonce {
        pending.seen_at = Some(height);
        let _ = store(app, &pending);
    }
    let Some(seen_at) = pending.seen_at else { return waiting("reserved", COMMIT_MIN_AGE) };
    // The registration goes in the block after the tip, which must be deep enough over the reservation.
    let ready_at = seen_at + COMMIT_MIN_AGE;
    if height + 1 < ready_at {
        return waiting("reserved", ready_at - (height + 1));
    }
    let Some(salt) = eonproof_core::codec::from_hex(&pending.salt).ok().and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()) else {
        return gave_up(format!("The saved registration of {} could not be read. Start again.", pending.name));
    };
    let price = found["price_per_year"].as_u64().unwrap_or(u64::MAX);
    match send(app, inner, NameAction::Register { name: pending.name.clone(), salt }, price) {
        Ok((sent_as, _, _)) => {
            pending.registered_nonce = Some(sent_as);
            let _ = store(app, &pending);
            waiting("registering", 1)
        }
        // Not sent: say why, and try again on the next look while the reservation lasts.
        Err(why) => (Some(Registering { name: pending.name.clone(), step: "reserved".into(), blocks_left: 0 }), Some(why)),
    }
}

/// The names the open account holds, and any registration under way, which
/// this moves on if it is time. Call it again to follow one through.
pub fn names_impl(app: &App) -> Reply<Names> {
    let mut inner = app.lock()?;
    let node = inner.node()?;
    let me = inner.unlocked()?.address;
    let status = client::call(node, "GET", "/status", "")?;
    let opens_at = status["names_height"].as_u64();
    let open = opens_at.is_some_and(|from| status["height"].as_u64().unwrap_or(0) + 1 >= from);
    let (registering, note) = if open { progress(app, &mut inner, node, &status) } else { (None, None) };
    drop(inner);
    let held = client::call(node, "GET", &format!("/names/{me}"), "").ok();
    let names = held.iter().flat_map(|held| held["names"].as_array().into_iter().flatten()).map(|found| view(found, &me)).collect();
    Ok(Names { names, registering, note, open, opens_at })
}

/// Starts registering `name` to the open account by reserving it. `price` is
/// the price the user was shown; if it is different now, nothing is sent.
pub fn register_name_impl(app: &App, name: String, price: String) -> Reply<Names> {
    let name = typed_name(&name)?;
    let mut inner = app.lock()?;
    let node = inner.node()?;
    let me = inner.unlocked()?.address;
    let status = client::call(node, "GET", "/status", "")?;
    if !status["names_height"].as_u64().is_some_and(|from| status["height"].as_u64().unwrap_or(0) + 1 >= from) {
        return Err("This network does not register names yet.".into());
    }
    if let Some(pending) = load(app).filter(|p| status["genesis"].as_str() == Some(p.genesis.as_str()) && p.address == me.stored()) {
        return Err(format!("{} is still being registered. One name at a time.", pending.name));
    }
    let found = find(node, &name)?;
    if found["state"] != "free" {
        return Err(format!("The name {name} is taken."));
    }
    if found["price_per_year_coins"].as_str() != Some(price.as_str()) {
        return Err("The price changed since you looked. Check it again.".into());
    }
    let cost = found["price_per_year"].as_u64().unwrap_or(u64::MAX);
    let balance = client::call(node, "GET", &format!("/account/{me}"), "")?["balance"].as_u64().unwrap_or(0);
    if balance <= cost {
        return Err(format!("Not enough funds. The name costs {} EPROOF and two small fees; the balance is {}.", format_coins(cost), format_coins(balance)));
    }
    let salt: [u8; 32] = eonproof::wallet::random()?;
    let started_at = status["height"].as_u64().unwrap_or(0);
    // Saved before anything is sent: a reservation whose secret is lost is a fee wasted.
    let mut pending = Pending {
        genesis: status["genesis"].as_str().unwrap_or_default().to_string(),
        address: me.stored(),
        name: name.clone(),
        salt: eonproof_core::codec::to_hex(&salt),
        reserved_nonce: u64::MAX,
        started_at,
        seen_at: None,
        registered_nonce: None,
    };
    store(app, &pending)?;
    match send(app, &mut inner, NameAction::Commit { commitment: commitment(&name, &me, &salt) }, 0) {
        Ok((sent_as, _, _)) => {
            pending.reserved_nonce = sent_as;
            store(app, &pending)?;
        }
        Err(why) => {
            clear(app);
            return Err(why);
        }
    }
    drop(inner);
    names_impl(app)
}

/// Stops following a registration under way. What was reserved simply runs out.
pub fn cancel_name_registration_impl(app: &App) -> Reply<Names> {
    app.lock()?.unlocked()?;
    clear(app);
    names_impl(app)
}

/// Adds a year to a name, at the price the user was shown.
pub fn renew_name_impl(app: &App, name: String, price: String) -> Reply<Sent> {
    let name = typed_name(&name)?;
    let mut inner = app.lock()?;
    let node = inner.node()?;
    inner.unlocked()?;
    let found = find(node, &name)?;
    if found["state"] == "free" {
        return Err(format!("Nobody holds {name} now, so there is nothing to renew."));
    }
    if found["price_per_year_coins"].as_str() != Some(price.as_str()) {
        return Err("The price changed since you looked. Check it again.".into());
    }
    let cost = found["price_per_year"].as_u64().unwrap_or(u64::MAX);
    send(app, &mut inner, NameAction::Renew { name }, cost).map(|(_, _, sent)| sent)
}

/// Hands a name the open account holds to another address. The password is
/// asked for again: it cannot be taken back.
pub fn give_name_impl(app: &App, name: String, to: String, password: String) -> Reply<Sent> {
    let password = Zeroizing::new(password);
    let name = typed_name(&name)?;
    let to = Address::parse(to.trim()).map_err(|_| "That is not a valid address. Check it against the original.".to_string())?;
    let mut inner = app.lock()?;
    let node = inner.node()?;
    let unlocked = inner.unlocked()?;
    let (me, wallet_name) = (unlocked.address, unlocked.name.clone());
    app.open_keys(&wallet_name, &password).map_err(|e| format!("{e} Nothing was sent."))?;
    if to == me {
        return Err("This account already holds the name.".into());
    }
    let found = find(node, &name)?;
    if found["state"] != "held" || found["owner"].as_str() != Some(me.to_string().as_str()) {
        return Err(format!("This account does not hold {name} now."));
    }
    send(app, &mut inner, NameAction::Transfer { name, to }, 0).map(|(_, _, sent)| sent)
}
