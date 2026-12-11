//! Payments this device sent that no block has taken yet, and replacing one.
//!
//! While a payment waits, its sender can put another transaction with the
//! same number in its place, if that one pays more: the same payment with a
//! higher fee, to have it taken sooner, or a payment of almost nothing to
//! oneself, so that the first never goes through. At most one of the two
//! can ever be in a block. Once a block holds the payment, nothing can
//! change it; and a block may still take the first one if it comes before
//! the replacement has spread.
//!
//! To build the replacement the wallet must know what it sent, so it keeps
//! a note of each payment until the chain has used its number. The note is
//! not secret (the payment is public) and nothing is signed from it without
//! the user reviewing the replacement in full.

use super::*;
use eonproof_core::tx::{TxAction, TxBody};

/// The most notes kept; the oldest go first.
const MAX_NOTES: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Note {
    /// The network it was sent on, by genesis hash.
    genesis: String,
    /// Addresses in the form kept in files, the same on every network.
    from: String,
    nonce: u64,
    to: String,
    amount: u64,
    memo_hex: String,
    fee: u64,
    size: usize,
    id: String,
    valid_until: Option<u64>,
    /// True if this is itself a cancellation: a payment to oneself in another's place.
    cancels: bool,
}

/// A waiting payment, as the interface shows it.
#[derive(Serialize, Debug)]
pub struct WaitingPayment {
    pub(crate) id: String,
    pub(crate) to: String,
    pub(crate) amount: String,
    pub(crate) memo: String,
    pub(crate) fee: String,
    /// The last block that can take it, and how many are left; `None` if it names none.
    pub(crate) valid_until: Option<u64>,
    pub(crate) blocks_left: Option<u64>,
    pub(crate) cancels: bool,
}

fn file(app: &App) -> PathBuf {
    app.dir.join("waiting.json")
}

fn load(app: &App) -> Vec<Note> {
    // A file that cannot be read costs the convenience of replacing, nothing else.
    std::fs::read_to_string(file(app)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

fn store(app: &App, notes: &[Note]) {
    let start = notes.len().saturating_sub(MAX_NOTES);
    if let Ok(text) = serde_json::to_string(&notes[start..]) {
        let tmp = app.dir.join("waiting.json.tmp");
        let _ = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, file(app)));
    }
}

/// Notes a payment that was just sent, in place of any other with its number.
pub fn note_sent(app: &App, genesis: &str, tx: &Tx, cancels: bool) {
    let TxAction::Transfer { to, amount, memo } = &tx.body.action else { return };
    let from = tx.body.from.stored();
    let mut notes = load(app);
    notes.retain(|n| n.genesis != genesis || n.from != from || n.nonce != tx.body.nonce);
    notes.push(Note {
        genesis: genesis.to_string(),
        from,
        nonce: tx.body.nonce,
        to: to.stored(),
        amount: *amount,
        memo_hex: eonproof_core::codec::to_hex(memo),
        fee: tx.body.fee,
        size: tx.encoded_len(),
        id: tx.id().to_string(),
        valid_until: tx.body.valid_until,
        cancels,
    });
    store(app, &notes);
}

/// What the node says of the account, and this account's notes that are
/// still waiting there. Forgets the notes the chain has settled.
struct Standing {
    node: SocketAddr,
    status: Value,
    account: Value,
    waiting: Vec<Note>,
}

fn standing(app: &App, inner: &mut Inner) -> Reply<Standing> {
    let node = inner.node()?;
    let address = inner.unlocked()?.address;
    let status = client::call(node, "GET", "/status", "")?;
    let genesis = status["genesis"].as_str().unwrap_or_default().to_string();
    let chain_id = status["chain_id"].as_u64().and_then(|id| u32::try_from(id).ok()).unwrap_or_default();
    check_network(app, inner, &genesis, chain_id)?;
    let account = client::call(node, "GET", &format!("/account/{address}"), "")?;
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let next = account["next_nonce"].as_u64().unwrap_or(nonce);
    let height = status["height"].as_u64().unwrap_or(0);
    let from = address.stored();
    let notes = load(app);
    let mine = |n: &Note| n.genesis == genesis && n.from == from;
    // Settled: the chain has used the number, or no block can take it any more.
    let kept: Vec<Note> = notes.iter().filter(|n| !mine(n) || (n.nonce >= nonce && n.valid_until.is_none_or(|last| last > height))).cloned().collect();
    if kept.len() != notes.len() {
        store(app, &kept);
    }
    // Waiting: the node holds a transaction under this number. One it does not hold cannot be replaced there.
    let waiting = kept.into_iter().filter(|n| mine(n) && n.nonce < next).collect();
    Ok(Standing { node, status, account, waiting })
}

/// The account's payments that are waiting for a block, oldest first.
pub fn waiting_impl(app: &App) -> Reply<Vec<WaitingPayment>> {
    let mut inner = app.lock()?;
    let standing = standing(app, &mut inner)?;
    let height = standing.status["height"].as_u64().unwrap_or(0);
    let mut list = standing.waiting;
    list.sort_by_key(|n| n.nonce);
    Ok(list
        .into_iter()
        .map(|n| WaitingPayment {
            id: n.id,
            to: Address::parse_stored(&n.to).map(|a| a.to_string()).unwrap_or_default(),
            amount: format_coins(n.amount),
            memo: eonproof_core::codec::from_hex(&n.memo_hex).ok().map(|m| String::from_utf8_lossy(&m).into_owned()).unwrap_or_default(),
            fee: format_coins(n.fee),
            valid_until: n.valid_until,
            blocks_left: n.valid_until.map(|last| last.saturating_sub(height)),
            cancels: n.cancels,
        })
        .collect())
}

/// What replacing a waiting payment would cost, for the user to review.
#[derive(Serialize, Debug)]
pub struct ReplaceQuote {
    pub(crate) id: String,
    pub(crate) cancel: bool,
    /// What the replacement pays to, and how much: the same as the payment
    /// when raising its fee, the account itself and almost nothing when cancelling.
    pub(crate) to: String,
    pub(crate) amount: String,
    pub(crate) memo: String,
    pub(crate) old_fee: String,
    pub(crate) fee: String,
    /// The lowest fee that replaces it, and two higher ones to choose from.
    pub(crate) choices: Vec<String>,
}

/// The fees offered for a replacement of `size` bytes: the least the network
/// takes in the place of one that paid `old_fee` for `old_size` bytes, then
/// five and ten times the old fee where that is more. (The least is already
/// about twice the old fee when that was the minimum.)
fn fees(old_fee: u64, old_size: usize, size: usize, min_fee_per_byte: u64) -> Vec<u64> {
    // More than the old fee by the minimum for its own size, and more for each byte.
    let per_byte = (u128::from(old_fee) * size as u128 / old_size.max(1) as u128) as u64 + 1;
    let least = old_fee.saturating_add(min_fee_per_byte.saturating_mul(size as u64)).max(per_byte);
    let mut out = vec![least, least.max(old_fee.saturating_mul(5)), least.max(old_fee.saturating_mul(10))];
    out.dedup();
    out
}

/// Builds and signs the replacement for the waiting payment `id`. `fee` is
/// the fee chosen, in coins; empty for the least that will do. Sends nothing.
fn build(app: &App, inner: &mut Inner, id: &str, cancel: bool, fee: &str) -> Reply<(Tx, ReplaceQuote, SocketAddr, String)> {
    let Standing { node, status, account, waiting } = standing(app, inner)?;
    let gone = "This payment is no longer waiting: a block has taken it, or the node no longer holds it. Nothing was changed.";
    let note = waiting.into_iter().find(|n| n.id == id).ok_or(gone)?;
    let unlocked = inner.unlocked()?;
    unlocked.last_activity = Instant::now();
    let active = unlocked.select(&account)?;
    let wallet = &unlocked.keys[active];
    let chain_nonce = account["nonce"].as_u64().unwrap_or(0);
    let body = |fee: u64| -> Reply<TxBody> {
        let action = if cancel {
            TxAction::Transfer { to: wallet.address, amount: 1, memo: Vec::new() }
        } else {
            let to = Address::parse_stored(&note.to).map_err(|e| e.to_string())?;
            TxAction::Transfer { to, amount: note.amount, memo: eonproof_core::codec::from_hex(&note.memo_hex).map_err(|e| e.to_string())? }
        };
        let chain_id = u32::try_from(client::field_u64(&status, "chain_id")?).map_err(|_| "The node did not say which network it is on.")?;
        Ok(TxBody { chain_id, from: wallet.address, nonce: note.nonce, fee, valid_until: client::valid_until(&status), action })
    };
    // The account's first transaction carries its key; a replacement of that one must too.
    let reveal = account["key_digest"].is_null() && note.nonce == chain_nonce;
    let sign = |fee: u64| Tx::sign(body(fee)?, &wallet.key, reveal).map_err(|e| e.to_string());
    let size = sign(0)?.encoded_len();
    let choices = fees(note.fee, note.size, size, client::field_u64(&status, "min_fee_per_byte")?);
    let fee = match fee.trim() {
        "" => choices[0],
        chosen => {
            let fee = parse_coins(chosen).map_err(|_| "That is not a fee.".to_string())?;
            if fee < choices[0] {
                return Err(format!("The fee must be at least {} EPROOF to take the place of the payment that is waiting.", format_coins(choices[0])));
            }
            fee
        }
    };
    if fee > FEE_CEILING {
        return Err(format!("That would be a fee above {} EPROOF, which this wallet refuses to pay.", format_coins(FEE_CEILING)));
    }
    let tx = sign(fee)?;
    let (to, amount, memo) = match &tx.body.action {
        TxAction::Transfer { to, amount, memo } => (to.to_string(), format_coins(*amount), String::from_utf8_lossy(memo).into_owned()),
        TxAction::RotateKey { .. } | TxAction::Name(_) => (String::new(), String::new(), String::new()),
    };
    let quote = ReplaceQuote {
        id: note.id.clone(),
        cancel,
        to,
        amount,
        memo,
        old_fee: format_coins(note.fee),
        fee: format_coins(fee),
        choices: choices.into_iter().filter(|c| *c <= FEE_CEILING).map(format_coins).collect(),
    };
    Ok((tx, quote, node, status["genesis"].as_str().unwrap_or_default().to_string()))
}

/// What raising the fee of the waiting payment `id`, or cancelling it, would cost. Sends nothing.
pub fn replace_quote_impl(app: &App, id: String, cancel: bool, fee: String) -> Reply<ReplaceQuote> {
    let mut inner = app.lock()?;
    Ok(build(app, &mut inner, &id, cancel, &fee)?.1)
}

/// Sends the replacement the user reviewed, at the fee they were shown.
pub fn replace_send_impl(app: &App, id: String, cancel: bool, fee: String) -> Reply<Sent> {
    if fee.trim().is_empty() {
        return Err("Review the replacement first.".into());
    }
    let (tx, _, node, genesis) = {
        let mut inner = app.lock()?;
        build(app, &mut inner, &id, cancel, &fee)?
    };
    let new_id = tx.id().to_string();
    match client::submit(node, &tx) {
        Ok(_) => {
            note_sent(app, &genesis, &tx, cancel);
            Ok(Sent { outcome: "sent", id: new_id, message: None })
        }
        Err(CallError::Unknown(_)) => Ok(Sent {
            outcome: "unknown",
            id: new_id,
            message: Some("Contact with the node was lost after this was sent, so it may or may not have taken the place of the payment. Watch the activity list.".into()),
        }),
        Err(other) => {
            let reason = other.message();
            Err(if reason.contains("BadNonce") || reason.contains("nonce") {
                "This payment is no longer waiting: a block has taken it. Nothing was changed.".to_string()
            } else if reason.contains("already waiting") {
                format!("The network asks for more to replace this payment, because later payments of yours would be dropped with it. {reason}")
            } else if reason.contains("is less than") {
                "The balance does not cover the higher fee together with the payments that are waiting.".to_string()
            } else {
                format!("The payment was not replaced. {reason}")
            })
        }
    }
}
