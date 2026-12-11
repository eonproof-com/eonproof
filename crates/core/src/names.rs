//! Names: a short, readable word that an address owns for a time.
//!
//! A name is registered for a year at a price that is destroyed, renewed
//! before it runs out, and may be handed to another address. Nothing else in
//! the chain depends on a name: a payment is always to an address, and a name
//! is only a way to find one.
//!
//! Registering takes two transactions, so that nobody who sees the request
//! can take the name first. The first records a commitment: a hash of the
//! name, the address that wants it and a secret. The second, some blocks
//! later, shows all three. Someone who sees the second would have to commit
//! and wait in turn, by which time the name is taken.
//!
//! What is registered is kept in its own tree beside the accounts, and the
//! root of that tree is committed to by the leaf of one fixed address in the
//! accounts tree ([`names_account`]). The coins paid for names are held by
//! that address, which no key can spend from, so the sum of all balances
//! still equals everything ever issued.

use crate::codec::{DecodeError, Reader, Writer};
use crate::hash::{Hash32, tagged};
use crate::params::ChainParams;
use crate::sig::Address;
use std::sync::OnceLock;

pub const MIN_NAME_BYTES: usize = 3;
pub const MAX_NAME_BYTES: usize = 32;

/// Blocks a commitment must be buried under before the name it hides may be registered.
pub const COMMIT_MIN_AGE: u64 = 3;

/// Whether `name` may be registered: 3 to 32 of `a`–`z`, `0`–`9` and `-`,
/// with no hyphen first, last or twice in a row. One alphabet and one case,
/// so no two names can be told apart only by how they are drawn.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (MIN_NAME_BYTES..=MAX_NAME_BYTES).contains(&bytes.len())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && !bytes.windows(2).any(|pair| pair == b"--")
}

/// What a transaction does to a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameAction {
    /// Record [`commitment`] for a name the sender means to register.
    Commit { commitment: Hash32 },
    /// Register `name` to the sender for a year. The sender must have
    /// committed to it with `salt` at least [`COMMIT_MIN_AGE`] blocks ago.
    Register { name: String, salt: [u8; 32] },
    /// Add a year to `name`. Anyone may pay for this; the owner does not change.
    Renew { name: String },
    /// Hand `name` to another address. Only its owner may.
    Transfer { name: String, to: Address },
}

/// The commitment that hides `name` until `owner` registers it.
pub fn commitment(name: &str, owner: &Address, salt: &[u8; 32]) -> Hash32 {
    let mut w = Writer::new();
    w.var_bytes(name.as_bytes()).fixed(&owner.0).fixed(salt);
    tagged("eonproof/name-commitment", &[&w.finish()])
}

impl NameAction {
    /// A word for the kind of action, as interfaces report it.
    pub fn kind(&self) -> &'static str {
        match self {
            NameAction::Commit { .. } => "name_commit",
            NameAction::Register { .. } => "name_register",
            NameAction::Renew { .. } => "name_renew",
            NameAction::Transfer { .. } => "name_transfer",
        }
    }

    /// The name it is about. A commitment does not say.
    pub fn name(&self) -> Option<&str> {
        match self {
            NameAction::Commit { .. } => None,
            NameAction::Register { name, .. } | NameAction::Renew { name } | NameAction::Transfer { name, .. } => Some(name),
        }
    }

    /// The address a name is handed to.
    pub fn to(&self) -> Option<&Address> {
        match self {
            NameAction::Transfer { to, .. } => Some(to),
            _ => None,
        }
    }

    /// What it does, in a few words.
    pub fn describe(&self) -> String {
        match self {
            NameAction::Commit { .. } => "reserves a name, not shown until it is registered".to_string(),
            NameAction::Register { name, .. } => format!("registers the name {name} for a year"),
            NameAction::Renew { name } => format!("renews the name {name} for a year"),
            NameAction::Transfer { name, to } => format!("hands the name {name} to {to}"),
        }
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        let name = |w: &mut Writer, name: &str| {
            w.u8(name.len() as u8).fixed(name.as_bytes());
        };
        match self {
            NameAction::Commit { commitment } => {
                w.u8(0).fixed(&commitment.0);
            }
            NameAction::Register { name: n, salt } => {
                w.u8(1);
                name(w, n);
                w.fixed(salt);
            }
            NameAction::Renew { name: n } => {
                w.u8(2);
                name(w, n);
            }
            NameAction::Transfer { name: n, to } => {
                w.u8(3);
                name(w, n);
                w.fixed(&to.0);
            }
        }
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<NameAction, DecodeError> {
        // A name that could not be registered is not written at all, so there is one way to write each.
        fn name(r: &mut Reader<'_>) -> Result<String, DecodeError> {
            let len = usize::from(r.u8()?);
            let text = std::str::from_utf8(r.take(len)?).map_err(|_| DecodeError::Invalid("name is not text"))?;
            if !valid_name(text) {
                return Err(DecodeError::Invalid("not a name that can be registered"));
            }
            Ok(text.to_string())
        }
        Ok(match r.u8()? {
            0 => NameAction::Commit { commitment: Hash32(r.fixed()?) },
            1 => NameAction::Register { name: name(r)?, salt: r.fixed()? },
            2 => NameAction::Renew { name: name(r)? },
            3 => NameAction::Transfer { name: name(r)?, to: Address(r.fixed()?) },
            _ => return Err(DecodeError::Invalid("unknown name action")),
        })
    }
}

/// The address whose leaf in the accounts tree commits to the names tree and
/// whose balance is everything paid for names. No key hashes to it.
pub fn names_account() -> Address {
    static ADDRESS: OnceLock<Address> = OnceLock::new();
    *ADDRESS.get_or_init(|| Address(tagged("eonproof/names-account", &[]).0))
}

/// One thing the names tree holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameEntry {
    /// A registered name. After `expires` it stays here, and may be renewed
    /// for [`grace`] more blocks, until someone else registers it.
    Name { name: String, owner: Address, expires: u64 },
    /// A commitment recorded in the block at `height`.
    Commitment { height: u64 },
}

impl NameEntry {
    pub(crate) fn leaf_hash(&self, key: &Address) -> Hash32 {
        let mut w = Writer::new();
        w.fixed(&key.0);
        match self {
            NameEntry::Name { name, owner, expires } => w.u8(0).var_bytes(name.as_bytes()).fixed(&owner.0).u64(*expires),
            NameEntry::Commitment { height } => w.u8(1).u64(*height),
        };
        tagged("eonproof/name-leaf", &[&w.finish()])
    }

    pub fn encode(&self, w: &mut Writer) {
        match self {
            NameEntry::Name { name, owner, expires } => w.u8(0).var_bytes(name.as_bytes()).fixed(&owner.0).u64(*expires),
            NameEntry::Commitment { height } => w.u8(1).u64(*height),
        };
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<NameEntry, DecodeError> {
        Ok(match r.u8()? {
            0 => {
                let name = std::str::from_utf8(r.var_bytes(MAX_NAME_BYTES)?).map_err(|_| DecodeError::Invalid("name is not text"))?.to_string();
                NameEntry::Name { name, owner: Address(r.fixed()?), expires: r.u64()? }
            }
            1 => NameEntry::Commitment { height: r.u64()? },
            _ => return Err(DecodeError::Invalid("unknown kind of name entry")),
        })
    }
}

/// Where the names tree keeps `name`.
pub fn name_key(name: &str) -> Address {
    Address(tagged("eonproof/name", &[name.as_bytes()]).0)
}

/// Where the names tree keeps a commitment.
pub fn commitment_key(commitment: &Hash32) -> Address {
    Address(tagged("eonproof/name-commitment-key", &[&commitment.0]).0)
}

const YEAR_SECONDS: u64 = 365 * 86_400;

/// Blocks a registration or a renewal lasts: a year of them.
pub fn year(params: &ChainParams) -> u64 {
    (YEAR_SECONDS / params.block_time.max(1)).max(1)
}

/// Blocks after a name runs out in which it can still be renewed, and nobody else can register it: thirty days.
pub fn grace(params: &ChainParams) -> u64 {
    (30 * 86_400 / params.block_time.max(1)).max(1)
}

/// Blocks after which a commitment nobody used is worth nothing: a day.
pub fn commit_max_age(params: &ChainParams) -> u64 {
    (86_400 / params.block_time.max(1)).max(COMMIT_MIN_AGE + 1)
}

/// The furthest ahead a name may be paid for: five years from the block that pays.
pub fn max_ahead(params: &ChainParams) -> u64 {
    5 * year(params)
}

/// What a year of `name` costs in a block at `height`, in base units. It
/// follows the block reward, so it halves when the reward does: a tenth of
/// the reward for five characters or more, the whole reward for four, ten
/// times the reward for three. Never nothing.
pub fn price(params: &ChainParams, name: &str, height: u64) -> u64 {
    let reward = params.subsidy(height);
    let price = match name.len() {
        0..=3 => reward.saturating_mul(10),
        4 => reward,
        _ => reward / 10,
    };
    price.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::COIN;

    #[test]
    fn only_plain_lowercase_names_can_be_registered() {
        for good in ["abc", "glibx", "eon-proof", "a1b2c3", "0x0", &"a".repeat(32)] {
            assert!(valid_name(good), "{good}");
        }
        for bad in ["", "ab", &"a".repeat(33), "Glibx", "glíbx", "-abc", "abc-", "a--b", "a b", "a.b", "a_b", "abc\n"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_price_follows_the_block_reward_and_the_length() {
        let p = ChainParams::standard(1_800_000_000);
        assert_eq!(price(&p, "glibx", 1), COIN);
        assert_eq!(price(&p, "a-much-longer-name", 1), COIN);
        assert_eq!(price(&p, "glib", 1), 10 * COIN);
        assert_eq!(price(&p, "eon", 1), 100 * COIN);
        // It halves with the reward, and is never free.
        assert_eq!(price(&p, "glibx", p.halving_interval), COIN / 2);
        assert_eq!(price(&p, "eon", p.halving_interval), 50 * COIN);
        assert_eq!(price(&p, "glibx", u64::MAX), 1);
        // A year of two-minute blocks, thirty days of grace, a day to use a commitment.
        assert_eq!((year(&p), grace(&p), commit_max_age(&p)), (262_800, 21_600, 720));
    }

    #[test]
    fn a_commitment_hides_the_name_and_binds_the_owner() {
        let (a, b) = (Address([1; 32]), Address([2; 32]));
        let c = commitment("glibx", &a, &[7; 32]);
        assert_ne!(c, commitment("glibx", &b, &[7; 32]));
        assert_ne!(c, commitment("glibx", &a, &[8; 32]));
        assert_ne!(c, commitment("glibxx", &a, &[7; 32]));
    }

    #[test]
    fn actions_are_written_one_way() {
        let actions = [
            NameAction::Commit { commitment: Hash32([9; 32]) },
            NameAction::Register { name: "glibx".into(), salt: [3; 32] },
            NameAction::Renew { name: "eon".into() },
            NameAction::Transfer { name: "eon-proof".into(), to: Address([4; 32]) },
        ];
        for action in &actions {
            let mut w = Writer::new();
            action.encode(&mut w);
            let bytes = w.finish();
            let mut r = Reader::new(&bytes);
            assert_eq!(&NameAction::decode(&mut r).unwrap(), action);
            r.finish().unwrap();
        }
        // A name that could not be registered does not decode.
        let mut w = Writer::new();
        w.u8(2).u8(5).fixed(b"Glibx");
        assert!(NameAction::decode(&mut Reader::new(&w.finish())).is_err());
    }
}
