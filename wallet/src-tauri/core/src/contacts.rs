//! The address book: names for addresses this device pays.
//!
//! It is a convenience and nothing more. The file is not secret and not
//! protected: anything that can write to the wallet folder could change an
//! address in it. That is why a name never stands in for an address: the
//! review of a payment always shows the whole address, as it does without
//! the book, and that is what is signed.

use super::*;

/// The most addresses the book holds.
const MAX_CONTACTS: usize = 500;

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Saved {
    name: String,
    /// In the form kept in files, the same on every network.
    address: String,
}

/// A saved address, as the interface shows it.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Contact {
    pub name: String,
    pub address: String,
}

fn file(app: &App) -> PathBuf {
    app.dir.join("contacts.json")
}

fn load(app: &App) -> Reply<Vec<(String, Address)>> {
    let text = match std::fs::read_to_string(file(app)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("The address book cannot be read: {e}")),
    };
    let saved: Vec<Saved> = serde_json::from_str(&text).map_err(|e| format!("The address book cannot be read: {e}"))?;
    // An entry whose address does not check out is left out rather than shown: it could not be paid anyway.
    Ok(saved.into_iter().filter_map(|entry| Address::parse_stored(&entry.address).ok().map(|address| (entry.name, address))).collect())
}

fn store(app: &App, list: &[(String, Address)]) -> Reply<()> {
    let saved: Vec<Saved> = list.iter().map(|(name, address)| Saved { name: name.clone(), address: address.stored() }).collect();
    let text = serde_json::to_string_pretty(&saved).map_err(|e| e.to_string())?;
    let tmp = app.dir.join("contacts.json.tmp");
    std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, file(app))).map_err(|e| format!("The address book could not be saved: {e}"))
}

fn shown(mut list: Vec<(String, Address)>) -> Vec<Contact> {
    list.sort_by_key(|(name, _)| name.to_lowercase());
    list.into_iter().map(|(name, address)| Contact { name, address: address.to_string() }).collect()
}

/// The saved addresses, by name.
pub fn contacts_impl(app: &App) -> Reply<Vec<Contact>> {
    app.lock()?.unlocked()?;
    Ok(shown(load(app)?))
}

/// Saves an address under a name. An address already in the book takes the
/// new name; a name already in the book, for another address, is refused.
pub fn contact_save_impl(app: &App, name: String, address: String) -> Reply<Vec<Contact>> {
    let name = name.trim().to_string();
    if name.is_empty() || name.chars().count() > 32 || name.chars().any(char::is_control) {
        return Err("Give the address a name of 1 to 32 characters.".into());
    }
    let address = Address::parse(address.trim()).map_err(|_| "This is not a valid address. One wrong character is enough; compare it with the original.".to_string())?;
    let mut inner = app.lock()?;
    inner.unlocked()?;
    let mut list = load(app)?;
    if list.iter().any(|(other, at)| *at != address && other.to_lowercase() == name.to_lowercase()) {
        return Err(format!("Another address is already saved as \"{name}\"."));
    }
    match list.iter().position(|(_, at)| *at == address) {
        Some(i) => list[i].0 = name,
        None if list.len() >= MAX_CONTACTS => return Err(format!("The address book holds at most {MAX_CONTACTS} addresses.")),
        None => list.push((name, address)),
    }
    store(app, &list)?;
    drop(inner);
    Ok(shown(list))
}

/// Takes an address out of the book. Nothing else changes.
pub fn contact_remove_impl(app: &App, address: String) -> Reply<Vec<Contact>> {
    let address = Address::parse(address.trim()).map_err(|_| "This is not a valid address.".to_string())?;
    let mut inner = app.lock()?;
    inner.unlocked()?;
    let mut list = load(app)?;
    let before = list.len();
    list.retain(|(_, at)| *at != address);
    if list.len() == before {
        return Err("That address is not in the address book.".into());
    }
    store(app, &list)?;
    drop(inner);
    Ok(shown(list))
}
