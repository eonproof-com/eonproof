//! Account state and the state transition for a single transaction.
//!
//! State is a map from address to account, stored in a persistent crit-bit
//! tree: a binary radix tree in which each branch records the first bit where
//! its two subtrees differ. Two properties matter for consensus:
//!
//! * The shape of the tree depends only on the set of keys, never on the
//!   order they were inserted, so every node computes the same root hash.
//! * Updating one account rebuilds only the path to it and shares everything
//!   else with the previous version, so keeping a snapshot per block is cheap.

use crate::codec::Writer;
use crate::hash::{Hash32, tagged};
use crate::names::{COMMIT_MIN_AGE, NameAction, NameEntry, commit_max_age, commitment, commitment_key, grace, max_ahead, name_key, names_account, price, valid_name, year};
use crate::params::ChainParams;
use crate::sig::{AccountKey, Address, Domain};
use crate::tx::{MAX_MEMO_BYTES, StrippedTx, Tx, TxAction, TxBody};
use std::fmt;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Account {
    pub balance: u64,
    /// Number of transactions this account has sent.
    pub nonce: u64,
    /// The key that may sign for this account. `None` until the account sends
    /// its first transaction, which must reveal a key hashing to the address.
    pub key: Option<Arc<AccountKey>>,
}

fn leaf_hash(addr: &Address, balance: u64, nonce: u64, key_digest: Option<&Hash32>) -> Hash32 {
    let mut w = Writer::new();
    w.fixed(&addr.0).u64(balance).u64(nonce);
    match key_digest {
        None => w.u8(0).fixed(&[0u8; 32]),
        Some(digest) => w.u8(1).fixed(&digest.0),
    };
    tagged("eonproof/state-leaf", &[&w.finish()])
}

fn branch_hash(bit: u16, left: &Hash32, right: &Hash32) -> Hash32 {
    tagged("eonproof/state-node", &[&bit.to_be_bytes(), &left.0, &right.0])
}

/// What a state holds for one address, as a proof establishes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ProvenAccount {
    pub balance: u64,
    pub nonce: u64,
    /// `AccountKey::digest` of the registered key, if there is one.
    pub key_digest: Option<Hash32>,
}

/// Proof of what a state with a known root hash holds for an address: the
/// account, or that there is none. A block header commits to the state's
/// root, so someone who has only headers can check a balance with this.
///
/// It is the search for the address written down: at each branch on the way
/// from the root, the bit tested and the hash of the side not taken, and
/// then the leaf the search arrives at. If that leaf is the address, these
/// are its balance, nonce and key. If it is some other address, the address
/// is not in the state: a search for a key that is present always ends at it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountProof {
    /// From the root downwards.
    pub path: Vec<(u16, Hash32)>,
    /// The leaf the search ends at; `None` only for a state with no accounts.
    pub leaf: Option<(Address, ProvenAccount)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadProof;

impl AccountProof {
    /// Checks the proof against a state root and returns what that state
    /// holds for `addr` (an empty account if it holds nothing).
    pub fn verify(&self, root: &Hash32, addr: &Address) -> Result<ProvenAccount, BadProof> {
        let Some((leaf_addr, account)) = &self.leaf else {
            let empty = self.path.is_empty() && *root == tagged("eonproof/state-empty", &[]);
            return if empty { Ok(ProvenAccount::default()) } else { Err(BadProof) };
        };
        let leaf = leaf_hash(leaf_addr, account.balance, account.nonce, account.key_digest.as_ref());
        if climb(&self.path, leaf_addr, leaf, addr) != Some(*root) {
            return Err(BadProof);
        }
        Ok(if leaf_addr == addr { *account } else { ProvenAccount::default() })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.u16(self.path.len() as u16);
        for (bit, beside) in &self.path {
            w.u16(*bit).fixed(&beside.0);
        }
        match &self.leaf {
            None => {
                w.u8(0);
            }
            Some((addr, account)) => {
                w.u8(1).fixed(&addr.0).u64(account.balance).u64(account.nonce);
                match &account.key_digest {
                    None => w.u8(0),
                    Some(digest) => w.u8(1).fixed(&digest.0),
                };
            }
        }
    }

    pub fn decode(r: &mut crate::codec::Reader<'_>) -> Result<AccountProof, crate::codec::DecodeError> {
        use crate::codec::DecodeError::Invalid;
        let steps = r.u16()?;
        // An address has 256 bits, so no search is longer.
        if steps > 256 {
            return Err(Invalid("account proof too long"));
        }
        let path = (0..steps).map(|_| Ok((r.u16()?, Hash32(r.fixed()?)))).collect::<Result<Vec<_>, crate::codec::DecodeError>>()?;
        let flag = |r: &mut crate::codec::Reader<'_>| match r.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Invalid("bad flag in account proof")),
        };
        let leaf = if flag(r)? {
            let (addr, balance, nonce) = (Address(r.fixed()?), r.u64()?, r.u64()?);
            let key_digest = if flag(r)? { Some(Hash32(r.fixed()?)) } else { None };
            Some((addr, ProvenAccount { balance, nonce, key_digest }))
        } else {
            None
        };
        Ok(AccountProof { path, leaf })
    }
}

enum Node<V> {
    Leaf { addr: Address, value: V, hash: Hash32 },
    Branch { bit: u16, left: Arc<Node<V>>, right: Arc<Node<V>>, hash: Hash32 },
}

impl<V> Node<V> {
    fn hash(&self) -> Hash32 {
        match self {
            Node::Leaf { hash, .. } | Node::Branch { hash, .. } => *hash,
        }
    }

    fn branch(bit: u16, left: Arc<Node<V>>, right: Arc<Node<V>>) -> Arc<Node<V>> {
        let hash = branch_hash(bit, &left.hash(), &right.hash());
        Arc::new(Node::Branch { bit, left, right, hash })
    }
}

/// Bit `i` of the address, counting from the most significant bit of byte 0.
fn bit_at(addr: &Address, i: u16) -> bool {
    addr.0[(i / 8) as usize] & (0x80 >> (i % 8)) != 0
}

/// Index of the first bit where two addresses differ, or `None` if equal.
fn first_difference(a: &Address, b: &Address) -> Option<u16> {
    for i in 0..32 {
        let x = a.0[i] ^ b.0[i];
        if x != 0 {
            return Some(i as u16 * 8 + x.leading_zeros() as u16);
        }
    }
    None
}

/// The tree itself: 32-byte keys to values, each leaf hashed as its caller says.
struct Tree<V> {
    root: Option<Arc<Node<V>>>,
    len: usize,
}

impl<V> Clone for Tree<V> {
    fn clone(&self) -> Self {
        Tree { root: self.root.clone(), len: self.len }
    }
}

impl<V> Default for Tree<V> {
    fn default() -> Self {
        Tree { root: None, len: 0 }
    }
}

impl<V> Tree<V> {
    fn get(&self, addr: &Address) -> Option<&V> {
        let mut node = self.root.as_deref()?;
        loop {
            match node {
                Node::Leaf { addr: a, value, .. } => return (a == addr).then_some(value),
                Node::Branch { bit, left, right, .. } => {
                    node = if bit_at(addr, *bit) { right } else { left };
                }
            }
        }
    }

    /// The search for `addr` written down: at each branch the bit tested and
    /// the hash of the side not taken, and the leaf the search ends at.
    fn search(&self, addr: &Address) -> (Vec<(u16, Hash32)>, Option<(&Address, &V)>) {
        let mut path = Vec::new();
        let Some(mut node) = self.root.as_deref() else { return (path, None) };
        loop {
            match node {
                Node::Leaf { addr: found, value, .. } => return (path, Some((found, value))),
                Node::Branch { bit, left, right, .. } => {
                    let (taken, beside) = if bit_at(addr, *bit) { (right, left) } else { (left, right) };
                    path.push((*bit, beside.hash()));
                    node = taken;
                }
            }
        }
    }

    /// Puts `value` at `addr`; `hash` is the hash of that leaf.
    fn set(&mut self, addr: Address, value: V, hash: Hash32) {
        let leaf = Arc::new(Node::Leaf { addr, value, hash });
        let Some(root) = &self.root else {
            self.root = Some(leaf);
            self.len = 1;
            return;
        };
        // Find the leaf this address would collide with, then the first bit
        // where the two differ: that is where the new branch belongs.
        let mut node = root.as_ref();
        let existing = loop {
            match node {
                Node::Leaf { addr: a, .. } => break a,
                Node::Branch { bit, left, right, .. } => {
                    node = if bit_at(&addr, *bit) { right } else { left };
                }
            }
        };
        let diff = first_difference(&addr, existing);
        if diff.is_some() {
            self.len += 1;
        }
        self.root = Some(insert(root, &addr, diff, leaf));
    }

    /// Takes `addr` out, if it is there. What is left is the tree those keys
    /// would have made had `addr` never been in it.
    fn remove(&mut self, addr: &Address) {
        fn without<V>(node: &Arc<Node<V>>, addr: &Address) -> Option<Arc<Node<V>>> {
            match node.as_ref() {
                Node::Leaf { .. } => None,
                Node::Branch { bit, left, right, .. } => {
                    let (taken, beside) = if bit_at(addr, *bit) { (right, left) } else { (left, right) };
                    match without(taken, addr) {
                        // The side taken was the leaf itself: the other side takes this branch's place.
                        None => Some(beside.clone()),
                        Some(rest) if bit_at(addr, *bit) => Some(Node::branch(*bit, left.clone(), rest)),
                        Some(rest) => Some(Node::branch(*bit, rest, right.clone())),
                    }
                }
            }
        }
        if self.get(addr).is_none() {
            return;
        }
        self.root = self.root.as_ref().and_then(|root| without(root, addr));
        self.len -= 1;
    }

    fn root_hash(&self) -> Hash32 {
        match &self.root {
            None => tagged("eonproof/state-empty", &[]),
            Some(node) => node.hash(),
        }
    }

    fn each(&self, mut visit: impl FnMut(&Address, &V)) {
        fn walk<V>(node: &Node<V>, visit: &mut impl FnMut(&Address, &V)) {
            match node {
                Node::Leaf { addr, value, .. } => visit(addr, value),
                Node::Branch { left, right, .. } => {
                    walk(left, visit);
                    walk(right, visit);
                }
            }
        }
        if let Some(root) = self.root.as_deref() {
            walk(root, &mut visit);
        }
    }
}

fn insert<V>(node: &Arc<Node<V>>, addr: &Address, diff: Option<u16>, leaf: Arc<Node<V>>) -> Arc<Node<V>> {
    match (node.as_ref(), diff) {
        // Descend while this branch splits on an earlier bit than the new key's difference.
        (Node::Branch { bit, left, right, .. }, d) if d.is_none_or(|d| *bit < d) => {
            if bit_at(addr, *bit) {
                Node::branch(*bit, left.clone(), insert(right, addr, diff, leaf))
            } else {
                Node::branch(*bit, insert(left, addr, diff, leaf), right.clone())
            }
        }
        (Node::Leaf { .. }, None) => leaf,
        (_, Some(d)) => {
            if bit_at(addr, d) {
                Node::branch(d, node.clone(), leaf)
            } else {
                Node::branch(d, leaf, node.clone())
            }
        }
        (Node::Branch { .. }, None) => unreachable!("guard above always descends when diff is None"),
    }
}

/// Follows a written-down search back up to the root it implies. `None` if
/// the search could not have been for `addr`.
fn climb(path: &[(u16, Hash32)], leaf_addr: &Address, leaf: Hash32, addr: &Address) -> Option<Hash32> {
    let mut hash = leaf;
    let mut bit_below = 256u32;
    for (bit, beside) in path.iter().rev() {
        // Bits are tested in rising order from the root, and the search
        // goes the way the address's bit says; so does the leaf it ends at.
        if u32::from(*bit) >= bit_below || bit_at(leaf_addr, *bit) != bit_at(addr, *bit) {
            return None;
        }
        bit_below = u32::from(*bit);
        hash = if bit_at(addr, *bit) { branch_hash(*bit, beside, &hash) } else { branch_hash(*bit, &hash, beside) };
    }
    Some(hash)
}

/// Proof of what the names tree holds at one key, checkable against the
/// tree's root: which is the key digest an [`AccountProof`] gives for
/// [`names_account`], or nothing registered at all if that account has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameProof {
    pub path: Vec<(u16, Hash32)>,
    pub leaf: Option<(Address, NameEntry)>,
}

impl NameProof {
    /// What a names tree with this root holds at `key`.
    pub fn verify(&self, root: &Hash32, key: &Address) -> Result<Option<NameEntry>, BadProof> {
        let Some((leaf_key, entry)) = &self.leaf else {
            let empty = self.path.is_empty() && *root == tagged("eonproof/state-empty", &[]);
            return if empty { Ok(None) } else { Err(BadProof) };
        };
        if climb(&self.path, leaf_key, entry.leaf_hash(leaf_key), key) != Some(*root) {
            return Err(BadProof);
        }
        Ok((leaf_key == key).then(|| entry.clone()))
    }

    pub fn encode(&self, w: &mut Writer) {
        w.u16(self.path.len() as u16);
        for (bit, beside) in &self.path {
            w.u16(*bit).fixed(&beside.0);
        }
        match &self.leaf {
            None => {
                w.u8(0);
            }
            Some((key, entry)) => {
                w.u8(1).fixed(&key.0);
                entry.encode(w);
            }
        }
    }

    pub fn decode(r: &mut crate::codec::Reader<'_>) -> Result<NameProof, crate::codec::DecodeError> {
        use crate::codec::DecodeError::Invalid;
        let steps = r.u16()?;
        if steps > 256 {
            return Err(Invalid("name proof too long"));
        }
        let path = (0..steps).map(|_| Ok((r.u16()?, Hash32(r.fixed()?)))).collect::<Result<Vec<_>, crate::codec::DecodeError>>()?;
        let leaf = match r.u8()? {
            0 => None,
            1 => Some((Address(r.fixed()?), NameEntry::decode(r)?)),
            _ => return Err(Invalid("bad flag in name proof")),
        };
        Ok(NameProof { path, leaf })
    }
}

/// A registered name as the state holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameRecord {
    pub name: String,
    pub owner: Address,
    /// The last block the name is its owner's to use.
    pub expires: u64,
}

#[derive(Clone, Default)]
pub struct State {
    accounts: Tree<Account>,
    /// Registered names and commitments; see the `names` module.
    names: Tree<NameEntry>,
}

impl State {
    pub fn new() -> State {
        State::default()
    }

    pub fn len(&self) -> usize {
        self.accounts.len
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.len == 0
    }

    pub fn get(&self, addr: &Address) -> Option<&Account> {
        self.accounts.get(addr)
    }

    /// The key digest the leaf at `addr` is hashed with. For every address
    /// but one it is the account's key. The names account has no key, and
    /// once anything is registered its leaf carries the root of the names
    /// tree there instead, so that the state's root commits to every name.
    fn committed_digest(&self, addr: &Address, account: &Account) -> Option<Hash32> {
        if *addr == names_account() && self.names.len > 0 {
            return Some(self.names.root_hash());
        }
        account.key.as_ref().map(|key| key.digest())
    }

    /// Proof of what this state holds for `addr`, checkable against [`State::root_hash`].
    pub fn prove(&self, addr: &Address) -> AccountProof {
        let (path, leaf) = self.accounts.search(addr);
        let leaf = leaf.map(|(found, account)| {
            (*found, ProvenAccount { balance: account.balance, nonce: account.nonce, key_digest: self.committed_digest(found, account) })
        });
        AccountProof { path, leaf }
    }

    /// The account at `addr`, or an empty account if it does not exist yet.
    pub fn account(&self, addr: &Address) -> Account {
        self.get(addr).cloned().unwrap_or_default()
    }

    pub fn set(&mut self, addr: Address, account: Account) {
        let hash = leaf_hash(&addr, account.balance, account.nonce, self.committed_digest(&addr, &account).as_ref());
        self.accounts.set(addr, account, hash);
    }

    pub fn root_hash(&self) -> Hash32 {
        self.accounts.root_hash()
    }

    /// Sum of all balances. Linear in the number of accounts; for tests and audits.
    pub fn total_supply(&self) -> u128 {
        let mut total = 0u128;
        self.accounts.each(|_, account| total += u128::from(account.balance));
        total
    }

    /// The registration of `name`, if it has ever been registered and nobody
    /// has registered it since. It may have run out: compare `expires`.
    pub fn name(&self, name: &str) -> Option<NameRecord> {
        match self.names.get(&name_key(name))? {
            NameEntry::Name { name, owner, expires } => Some(NameRecord { name: name.clone(), owner: *owner, expires: *expires }),
            NameEntry::Commitment { .. } => None,
        }
    }

    /// Every registration, in no particular order. Linear in their number.
    pub fn names(&self) -> Vec<NameRecord> {
        let mut all = Vec::new();
        self.names.each(|_, entry| {
            if let NameEntry::Name { name, owner, expires } = entry {
                all.push(NameRecord { name: name.clone(), owner: *owner, expires: *expires });
            }
        });
        all
    }

    /// Root of the names tree: what the leaf of [`names_account`] commits to.
    pub fn names_root(&self) -> Hash32 {
        self.names.root_hash()
    }

    /// Everything ever paid to open accounts, which nobody can spend.
    pub fn paid_for_accounts(&self) -> u64 {
        self.account(&opened_accounts()).balance
    }

    /// Everything ever paid for names, which nobody can spend.
    pub fn paid_for_names(&self) -> u64 {
        self.account(&names_account()).balance
    }

    /// Proof of what the names tree holds for `name`, checkable against [`State::names_root`].
    pub fn prove_name(&self, name: &str) -> NameProof {
        let (path, leaf) = self.names.search(&name_key(name));
        NameProof { path, leaf: leaf.map(|(key, entry)| (*key, entry.clone())) }
    }

    /// Changes the names tree and adds `paid` to what the names account
    /// holds, whose leaf is then hashed again over the tree's new root.
    fn change_names(&mut self, change: NameChange, paid: u64) {
        match change {
            NameChange::Put { key, entry, spent } => {
                if let Some(commitment) = spent {
                    self.names.remove(&commitment);
                }
                let hash = entry.leaf_hash(&key);
                self.names.set(key, entry, hash);
            }
        }
        let mut holder = self.account(&names_account());
        holder.balance += paid;
        self.set(names_account(), holder);
    }
}

/// A change to the names tree that has passed every check.
enum NameChange {
    /// Put `entry` at `key`, and take out the commitment it used, if it used one.
    Put { key: Address, entry: NameEntry, spent: Option<Address> },
}

/// Checks what `action` asks for against the names registered so far.
/// Returns what it costs and the change to make.
fn plan_name(state: &State, from: &Address, action: &NameAction, params: &ChainParams, height: u64) -> Result<(u64, NameChange), TxError> {
    // The registration of `name` that still stands in the way of anyone else.
    let held = |name: &str| state.name(name).filter(|record| height <= record.expires.saturating_add(grace(params)));
    match action {
        NameAction::Commit { commitment } => {
            let key = commitment_key(commitment);
            if let Some(NameEntry::Commitment { height: at }) = state.names.get(&key) {
                if height.saturating_sub(*at) <= commit_max_age(params) {
                    return Err(TxError::AlreadyCommitted);
                }
            }
            // A reservation that is never used stays in the tree for ever, as an account does, so it
            // pays what opening an account pays. It is taken off the price if the name is registered.
            Ok((params.account_charge_at(height), NameChange::Put { key, entry: NameEntry::Commitment { height }, spent: None }))
        }
        NameAction::Register { name, salt } => {
            if !valid_name(name) {
                return Err(TxError::BadName);
            }
            let committed = commitment_key(&commitment(name, from, salt));
            let Some(NameEntry::Commitment { height: at }) = state.names.get(&committed) else { return Err(TxError::NoCommitment) };
            let age = height.saturating_sub(*at);
            if age < COMMIT_MIN_AGE {
                return Err(TxError::CommitmentTooNew { wait: COMMIT_MIN_AGE - age });
            }
            if age > commit_max_age(params) {
                return Err(TxError::NoCommitment);
            }
            if held(name).is_some() {
                return Err(TxError::NameTaken);
            }
            let entry = NameEntry::Name { name: name.clone(), owner: *from, expires: height.saturating_add(year(params)) };
            // Less what the reservation paid, which depends on the block it was in.
            let owed = price(params, name, height).saturating_sub(params.account_charge_at(*at));
            Ok((owed, NameChange::Put { key: name_key(name), entry, spent: Some(committed) }))
        }
        NameAction::Renew { name } => {
            let Some(record) = held(name) else { return Err(TxError::NameNotRegistered) };
            let expires = record.expires.saturating_add(year(params));
            if expires.saturating_sub(height) > max_ahead(params) {
                return Err(TxError::NameTooFarAhead);
            }
            let entry = NameEntry::Name { name: record.name, owner: record.owner, expires };
            Ok((price(params, name, height), NameChange::Put { key: name_key(name), entry, spent: None }))
        }
        NameAction::Transfer { name, to } => {
            let Some(record) = state.name(name).filter(|record| height <= record.expires) else { return Err(TxError::NameNotRegistered) };
            if record.owner != *from {
                return Err(TxError::NotNameOwner);
            }
            let entry = NameEntry::Name { name: record.name, owner: *to, expires: record.expires };
            Ok((0, NameChange::Put { key: name_key(name), entry, spent: None }))
        }
    }
}

// ------------------------------------------------------- transaction execution

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    WrongChain,
    TooLarge { size: usize, max: usize },
    FeeTooLow { fee: u64, required: u64 },
    ZeroAmount,
    BadNonce { expected: u64, got: u64 },
    NonceExhausted,
    /// The account has no registered key and the transaction did not reveal one.
    MissingKey,
    /// The account already has a registered key; revealing one is not allowed.
    UnexpectedKey,
    /// The revealed key does not hash to the sender's address.
    KeyAddressMismatch,
    InsufficientFunds { balance: u64, needed: u128 },
    BadSignature,
    BadRotationProof,
    /// A transfer carried a rotation proof.
    UnexpectedRotationProof,
    /// Rotating to the key the account already uses.
    RotationToSameKey,
    BalanceOverflow,
    MemoTooLong,
    /// Uses something this network allows only from a later block.
    NotYetAllowed,
    /// The last block the transaction named for itself has passed.
    Expired { valid_until: u64, height: u64 },
    /// This network takes only transactions that name the last block they are valid in.
    MissingExpiry,
    /// Not a name that can be registered.
    BadName,
    /// The name is someone's, or was until too recently.
    NameTaken,
    /// Nobody holds the name, or its time has run out.
    NameNotRegistered,
    NotNameOwner,
    /// The sender has not committed to this name with this secret, or did so too long ago.
    NoCommitment,
    /// The commitment must be buried under this many more blocks first.
    CommitmentTooNew { wait: u64 },
    AlreadyCommitted,
    /// The name is already paid for as far ahead as it may be.
    NameTooFarAhead,
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxError::WrongChain => write!(f, "transaction is for a different chain"),
            TxError::BadName => write!(f, "a name is 3 to 32 lowercase letters, digits and hyphens, with no hyphen first, last or doubled"),
            TxError::NameTaken => write!(f, "that name is taken"),
            TxError::NameNotRegistered => write!(f, "nobody holds that name now"),
            TxError::NotNameOwner => write!(f, "that name belongs to another address"),
            TxError::NoCommitment => write!(f, "the name has to be reserved first, by this address, within the last day"),
            TxError::CommitmentTooNew { wait } => write!(f, "the reservation needs {wait} more blocks before the name can be registered"),
            TxError::AlreadyCommitted => write!(f, "that reservation is already recorded"),
            TxError::NameTooFarAhead => write!(f, "the name is already paid for as far ahead as it can be"),
            TxError::MemoTooLong => write!(f, "memo is longer than {MAX_MEMO_BYTES} bytes"),
            TxError::NotYetAllowed => write!(f, "this network does not accept this kind of transaction yet"),
            TxError::Expired { valid_until, height } => write!(f, "the transaction was valid until block {valid_until}; the next block is {height}"),
            TxError::MissingExpiry => write!(f, "this network needs every transaction to name the last block it is valid in"),
            TxError::TooLarge { size, max } => write!(f, "transaction is {size} bytes, limit is {max}"),
            TxError::FeeTooLow { fee, required } => write!(f, "fee {fee} is below the minimum {required}"),
            TxError::ZeroAmount => write!(f, "transfer amount must be positive"),
            TxError::BadNonce { expected, got } => write!(f, "nonce {got} does not match account nonce {expected}"),
            TxError::NonceExhausted => write!(f, "account nonce is exhausted"),
            TxError::MissingKey => write!(f, "first transaction from an account must include its public key"),
            TxError::UnexpectedKey => write!(f, "account key is already registered; do not include it"),
            TxError::KeyAddressMismatch => write!(f, "public key does not match the sender address"),
            TxError::InsufficientFunds { balance, needed } => write!(f, "balance {balance} is less than {needed}"),
            TxError::BadSignature => write!(f, "invalid signature"),
            TxError::BadRotationProof => write!(f, "new key did not sign the rotation"),
            TxError::UnexpectedRotationProof => write!(f, "only key rotations carry a rotation proof"),
            TxError::RotationToSameKey => write!(f, "new key is the same as the current key"),
            TxError::BalanceOverflow => write!(f, "recipient balance would overflow"),
        }
    }
}

impl std::error::Error for TxError {}

/// The address that holds everything paid to open accounts (see
/// `params::AccountCharge`). No key hashes to it, so the coins are out of
/// circulation for good, and they still count in the sum of all balances.
pub fn opened_accounts() -> Address {
    static ADDRESS: std::sync::OnceLock<Address> = std::sync::OnceLock::new();
    *ADDRESS.get_or_init(|| Address(tagged("eonproof/opened-accounts", &[]).0))
}

/// What `body` would pay to open an account if applied to `state` in a block at `height`: zero unless it pays an address with no account.
pub fn account_charge_for(state: &State, body: &TxBody, params: &ChainParams, height: u64) -> u64 {
    match &body.action {
        TxAction::Transfer { to, .. } if *to != body.from && state.get(to).is_none() => params.account_charge_at(height),
        _ => 0,
    }
}

/// Minimum fee for a transaction of `size` encoded bytes.
pub fn min_fee(params: &ChainParams, size: usize) -> u64 {
    params.min_fee_per_byte.saturating_mul(size as u64)
}

/// Validates `tx` against `state` and applies it. Returns the fee paid.
///
/// All checks run before any change is made, so on error `state` is untouched.
/// Cheap checks run before signature verification so that invalid
/// transactions cost little to reject.
///
/// `height` is that of the block the transaction is in, or would be in.
pub fn apply_tx(state: &mut State, tx: &Tx, params: &ChainParams, height: u64) -> Result<u64, TxError> {
    apply(state, &tx.body, tx.auth_key.as_ref(), tx.encoded_len(), Some((&tx.signature, &tx.rotation_proof)), params, height)
}

/// Applies a transaction without checking its signatures again.
///
/// Only for a caller that has itself verified them against the very key that
/// `state` now holds for the sender (see [`signing_key_digest`]): whether a
/// signature is good depends on nothing else in the state. Every other rule
/// is applied as for [`apply_tx`]. Never for a transaction taken from a peer
/// or a block.
pub fn apply_verified_tx(state: &mut State, tx: &Tx, params: &ChainParams, height: u64) -> Result<u64, TxError> {
    apply(state, &tx.body, tx.auth_key.as_ref(), tx.encoded_len(), None, params, height)
}

/// The key `state` would hold `tx` to, by digest: the one registered for the
/// sender, or for an account that has none the key the transaction reveals.
/// `None` if there is neither. A signature verified under one digest says
/// nothing about another.
pub fn signing_key_digest(state: &State, tx: &Tx) -> Option<Hash32> {
    match state.account(&tx.body.from).key {
        Some(registered) => Some(registered.digest()),
        None => tx.auth_key.as_ref().map(|key| key.digest()),
    }
}

/// Applies a transaction whose signatures were checked when its block was
/// accepted and have since been discarded. Every other rule is applied as
/// for a full transaction; the caller must compare the resulting state with
/// the one the block's header commits to.
pub fn apply_stripped_tx(state: &mut State, tx: &StrippedTx, params: &ChainParams, height: u64) -> Result<u64, TxError> {
    apply(state, &tx.body, tx.auth_key.as_ref(), tx.size as usize, None, params, height)
}

/// `signatures` is the transaction's signature and rotation proof, or `None`
/// when they were verified earlier and are no longer held.
fn apply(
    state: &mut State,
    body: &TxBody,
    revealed_key: Option<&AccountKey>,
    size: usize,
    signatures: Option<(&[u8], &[u8])>,
    params: &ChainParams,
    height: u64,
) -> Result<u64, TxError> {
    if body.chain_id != params.chain_id {
        return Err(TxError::WrongChain);
    }
    if let TxAction::Transfer { memo, .. } = &body.action {
        if memo.len() > MAX_MEMO_BYTES {
            return Err(TxError::MemoTooLong);
        }
        if !memo.is_empty() && !params.upgraded(height) {
            return Err(TxError::NotYetAllowed);
        }
    }
    if matches!(body.action, TxAction::Name(_)) && !params.names_allowed(height) {
        return Err(TxError::NotYetAllowed);
    }
    let new_multi_key = match &body.action {
        TxAction::RotateKey { new_key } => new_key.as_multi().is_some(),
        TxAction::Transfer { .. } | TxAction::Name(_) => false,
    };
    if (new_multi_key || revealed_key.is_some_and(|key| key.as_multi().is_some())) && !params.upgraded(height) {
        return Err(TxError::NotYetAllowed);
    }
    match body.valid_until {
        Some(_) if !params.expiry_allowed(height) => return Err(TxError::NotYetAllowed),
        Some(valid_until) if height > valid_until => return Err(TxError::Expired { valid_until, height }),
        Some(_) => {}
        None if params.expiry_needed(height) => return Err(TxError::MissingExpiry),
        None => {}
    }
    if size > params.max_tx_bytes as usize {
        return Err(TxError::TooLarge { size, max: params.max_tx_bytes as usize });
    }
    let required = min_fee(params, size);
    if body.fee < required {
        return Err(TxError::FeeTooLow { fee: body.fee, required });
    }

    let mut sender = state.account(&body.from);
    if body.nonce != sender.nonce {
        return Err(TxError::BadNonce { expected: sender.nonce, got: body.nonce });
    }
    let next_nonce = sender.nonce.checked_add(1).ok_or(TxError::NonceExhausted)?;

    // For a name: what to change, once everything else has been checked. `amount` is then its price.
    let mut name_change = None;
    let amount = match &body.action {
        TxAction::Transfer { amount, .. } => {
            if *amount == 0 {
                return Err(TxError::ZeroAmount);
            }
            if signatures.is_some_and(|(_, proof)| !proof.is_empty()) {
                return Err(TxError::UnexpectedRotationProof);
            }
            *amount
        }
        TxAction::RotateKey { .. } => 0,
        TxAction::Name(action) => {
            if signatures.is_some_and(|(_, proof)| !proof.is_empty()) {
                return Err(TxError::UnexpectedRotationProof);
            }
            let (cost, change) = plan_name(state, &body.from, action, params, height)?;
            name_change = Some(change);
            cost
        }
    };
    // A payment to an address the chain holds nothing for opens an account, which every node then keeps for ever.
    let charge = account_charge_for(state, body, params, height);
    let needed = u128::from(body.fee) + u128::from(amount) + u128::from(charge);
    if u128::from(sender.balance) < needed {
        return Err(TxError::InsufficientFunds { balance: sender.balance, needed });
    }

    // Which key must have signed: the registered one, or, for a first
    // transaction, a revealed key that hashes to the address.
    let auth_key: Arc<AccountKey> = match (&sender.key, revealed_key) {
        (Some(registered), None) => registered.clone(),
        (Some(_), Some(_)) => return Err(TxError::UnexpectedKey),
        (None, None) => return Err(TxError::MissingKey),
        (None, Some(revealed)) => {
            if revealed.address() != body.from {
                return Err(TxError::KeyAddressMismatch);
            }
            Arc::new(revealed.clone())
        }
    };

    // Checked before any signature work, so a pointless rotation costs nothing to reject.
    if let TxAction::RotateKey { new_key: rotated } = &body.action {
        if *rotated == *auth_key {
            return Err(TxError::RotationToSameKey);
        }
    }

    let signed = body.signing_bytes();
    if let Some((signature, _)) = signatures {
        if !auth_key.verify(Domain::Transaction, &signed, signature) {
            return Err(TxError::BadSignature);
        }
    }

    let mut new_key = auth_key.clone();
    if let TxAction::RotateKey { new_key: rotated } = &body.action {
        if let Some((_, proof)) = signatures {
            if !rotated.verify(Domain::RotationProof, &signed, proof) {
                return Err(TxError::BadRotationProof);
            }
        }
        new_key = Arc::new(rotated.clone());
    }

    // When sending to yourself the credit lands on the debited balance.
    let recipient_credit = match &body.action {
        TxAction::Transfer { to, amount, .. } => {
            let base = if *to == body.from { sender.balance - (needed as u64) } else { state.account(to).balance };
            Some((*to, base.checked_add(*amount).ok_or(TxError::BalanceOverflow)?))
        }
        TxAction::RotateKey { .. } | TxAction::Name(_) => None,
    };

    // ---- all checks passed; apply ----
    sender.balance -= needed as u64;
    sender.nonce = next_nonce;
    sender.key = Some(new_key);
    state.set(body.from, sender);
    if let Some((to, new_balance)) = recipient_credit {
        let mut recipient = state.account(&to);
        recipient.balance = new_balance;
        state.set(to, recipient);
    }
    if charge > 0 {
        // Cannot overflow: every coin paid in already existed.
        let mut holder = state.account(&opened_accounts());
        holder.balance += charge;
        state.set(opened_accounts(), holder);
    }
    if let Some(change) = name_change {
        // The price cannot overflow what the names account holds: every coin it is paid already existed.
        state.change_names(change, amount);
    }
    Ok(body.fee)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::{Scheme, SecretKey};

    fn addr(n: u32) -> Address {
        Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
    }

    fn params() -> ChainParams {
        ChainParams::dev(1_700_000_000)
    }

    fn funded(scheme: Scheme, balance: u64) -> (State, SecretKey, Address) {
        let sk = SecretKey::generate(scheme).unwrap();
        let a = sk.public_key().unwrap().address();
        let mut s = State::new();
        s.set(a, Account { balance, nonce: 0, key: None });
        (s, sk, a)
    }

    const FEE: u64 = 100_000;

    /// Taking keys out leaves exactly the tree the rest would have made.
    #[test]
    fn removing_keys_leaves_the_tree_the_others_make() {
        let entry = |n: u32| NameEntry::Commitment { height: u64::from(n) };
        let put = |tree: &mut Tree<NameEntry>, n: u32| tree.set(addr(n), entry(n), entry(n).leaf_hash(&addr(n)));
        let mut all = Tree::default();
        let mut kept = Tree::default();
        for n in 0..200u32 {
            put(&mut all, n);
            if n % 3 != 0 {
                put(&mut kept, n);
            }
        }
        for n in (0..200u32).rev().filter(|n| n % 3 == 0) {
            all.remove(&addr(n));
            all.remove(&addr(n)); // a second time changes nothing
        }
        all.remove(&addr(9_999)); // nor does a key that was never there
        assert_eq!((all.root_hash(), all.len), (kept.root_hash(), kept.len));
        assert!(all.get(&addr(3)).is_none() && all.get(&addr(4)).is_some());
        // Down to nothing.
        for n in 0..200u32 {
            all.remove(&addr(n));
        }
        assert_eq!((all.root_hash(), all.len), (Tree::<NameEntry>::default().root_hash(), 0));
    }

    #[test]
    fn tree_shape_is_independent_of_insertion_order() {
        let n = 300u32;
        let mut forward = State::new();
        for i in 0..n {
            forward.set(addr(i), Account { balance: u64::from(i), nonce: 0, key: None });
        }
        let mut backward = State::new();
        for i in (0..n).rev() {
            backward.set(addr(i), Account { balance: u64::from(i), nonce: 0, key: None });
        }
        let mut shuffled = State::new();
        for i in 0..n {
            let j = (i * 7919) % n; // 7919 is coprime to 300, so this is a permutation
            shuffled.set(addr(j), Account { balance: u64::from(j), nonce: 0, key: None });
        }
        assert_eq!(forward.root_hash(), backward.root_hash());
        assert_eq!(forward.root_hash(), shuffled.root_hash());
        assert_eq!(forward.len(), n as usize);
        for i in 0..n {
            assert_eq!(forward.get(&addr(i)).unwrap().balance, u64::from(i));
        }
        assert!(forward.get(&addr(n)).is_none());
        assert_eq!(forward.total_supply(), u128::from(n * (n - 1) / 2));
    }

    #[test]
    fn snapshots_are_isolated_and_updates_change_the_root() {
        let mut s = State::new();
        assert_eq!(s.root_hash(), State::new().root_hash());
        for i in 0..50 {
            s.set(addr(i), Account { balance: 1, nonce: 0, key: None });
        }
        let snapshot = s.clone();
        let before = s.root_hash();
        s.set(addr(7), Account { balance: 2, nonce: 0, key: None });
        assert_ne!(s.root_hash(), before);
        assert_eq!(snapshot.root_hash(), before, "snapshot must not see later writes");
        assert_eq!(snapshot.get(&addr(7)).unwrap().balance, 1);
        assert_eq!(s.len(), 50);
        // Writing the old value back restores the old root exactly.
        s.set(addr(7), Account { balance: 1, nonce: 0, key: None });
        assert_eq!(s.root_hash(), before);
        // Nonce and key are committed too.
        let mut t = snapshot.clone();
        t.set(addr(7), Account { balance: 1, nonce: 1, key: None });
        assert_ne!(t.root_hash(), before);
    }

    #[test]
    fn transfer_moves_funds_and_registers_the_key() {
        let p = params();
        let (mut s, sk, a) = funded(Scheme::HybridEd25519MlDsa65, 10_000_000);
        let b = addr(1);
        let supply = s.total_supply();

        let tx = Tx::transfer(p.chain_id, &sk, a, 0, FEE, b, 1_000, true).unwrap();
        assert_eq!(apply_tx(&mut s, &tx, &p, 1), Ok(FEE));
        assert_eq!(s.account(&a).balance, 10_000_000 - FEE - 1_000);
        assert_eq!(s.account(&a).nonce, 1);
        assert!(s.account(&a).key.is_some());
        assert_eq!(s.account(&b).balance, 1_000);
        assert_eq!(s.total_supply() + u128::from(FEE), supply, "only the fee leaves the accounts");

        // Replaying the same transaction fails on the nonce.
        assert_eq!(apply_tx(&mut s, &tx, &p, 1), Err(TxError::BadNonce { expected: 1, got: 0 }));

        // The second transaction must omit the key...
        let again = Tx::transfer(p.chain_id, &sk, a, 1, FEE, b, 1, true).unwrap();
        assert_eq!(apply_tx(&mut s, &again, &p, 1), Err(TxError::UnexpectedKey));
        // ...and is much smaller for it.
        let lean = Tx::transfer(p.chain_id, &sk, a, 1, FEE, b, 1, false).unwrap();
        assert!(lean.encoded_len() + 1900 < again.encoded_len());
        assert_eq!(apply_tx(&mut s, &lean, &p, 1), Ok(FEE));
    }

    #[test]
    fn rejections_leave_state_untouched() {
        let p = params();
        let (s0, sk, a) = funded(Scheme::MlDsa65, 1_000_000);
        let b = addr(1);
        let root = s0.root_hash();
        let (other_sk, _) = {
            let sk = SecretKey::generate(Scheme::MlDsa65).unwrap();
            let a = sk.public_key().unwrap().address();
            (sk, a)
        };

        let good = Tx::transfer(p.chain_id, &sk, a, 0, FEE, b, 10, true).unwrap();
        let check = |tx: &Tx, expect: TxError| {
            let mut s = s0.clone();
            assert_eq!(apply_tx(&mut s, tx, &p, 1), Err(expect));
            assert_eq!(s.root_hash(), root);
        };

        check(&Tx::transfer(p.chain_id + 1, &sk, a, 0, FEE, b, 10, true).unwrap(), TxError::WrongChain);
        check(&Tx::transfer(p.chain_id, &sk, a, 5, FEE, b, 10, true).unwrap(), TxError::BadNonce { expected: 0, got: 5 });
        check(&Tx::transfer(p.chain_id, &sk, a, 0, FEE, b, 0, true).unwrap(), TxError::ZeroAmount);
        check(&Tx::transfer(p.chain_id, &sk, a, 0, FEE, b, 10, false).unwrap(), TxError::MissingKey);
        check(
            &Tx::transfer(p.chain_id, &sk, a, 0, FEE, b, 1_000_000, true).unwrap(),
            TxError::InsufficientFunds { balance: 1_000_000, needed: 1_000_000 + u128::from(FEE) },
        );
        check(
            &Tx::transfer(p.chain_id, &sk, a, 0, u64::MAX, b, u64::MAX, true).unwrap(),
            TxError::InsufficientFunds { balance: 1_000_000, needed: 2 * u128::from(u64::MAX) },
        );
        let size = good.encoded_len() as u64;
        check(
            &Tx::transfer(p.chain_id, &sk, a, 0, size - 1, b, 10, true).unwrap(),
            TxError::FeeTooLow { fee: size - 1, required: size },
        );

        // Someone else's key: does not hash to the sender address.
        let mut stolen = good.clone();
        stolen.auth_key = Some(other_sk.public_key().unwrap().into());
        stolen.signature = other_sk.sign(Domain::Transaction, stolen.body.signing_bytes()).unwrap();
        check(&stolen, TxError::KeyAddressMismatch);

        // Right key, signature over a different body.
        let mut forged = good.clone();
        forged.body.action = TxAction::Transfer { to: b, amount: 11, memo: Vec::new() };
        check(&forged, TxError::BadSignature);

        let mut corrupt = good.clone();
        corrupt.signature[40] ^= 1;
        check(&corrupt, TxError::BadSignature);

        let mut with_proof = good.clone();
        with_proof.rotation_proof = vec![1, 2, 3];
        check(&with_proof, TxError::UnexpectedRotationProof);

        let mut s = s0.clone();
        assert!(apply_tx(&mut s, &good, &p, 1).is_ok());
    }

    #[test]
    fn paying_an_address_with_no_account_costs_extra_and_only_the_first_time() {
        use crate::params::{AccountCharge, COIN};
        let (mut s, sk, a) = funded(Scheme::MlDsa65, 10 * COIN);
        let mut p = params();
        p.account_charge = Some(AccountCharge { height: 5, amount: COIN / 100 });
        let fee = 100_000;
        let pay = |nonce: u64, to: Address, amount: u64| Tx::transfer(p.chain_id, &sk, a, nonce, fee, to, amount, nonce == 0).unwrap();
        let before = s.total_supply();

        // Before the height: nothing extra.
        apply_tx(&mut s, &pay(0, addr(1), COIN), &p, 4).unwrap();
        assert_eq!((s.account(&a).balance, s.paid_for_accounts()), (9 * COIN - fee, 0));

        // From the height: a new address costs the charge, which nobody can spend.
        apply_tx(&mut s, &pay(1, addr(2), COIN), &p, 5).unwrap();
        assert_eq!(s.account(&a).balance, 8 * COIN - 2 * fee - COIN / 100);
        assert_eq!((s.account(&addr(2)).balance, s.paid_for_accounts()), (COIN, COIN / 100));

        // An address that has an account, and the sender's own, cost nothing extra.
        apply_tx(&mut s, &pay(2, addr(2), COIN), &p, 6).unwrap();
        apply_tx(&mut s, &pay(3, a, COIN), &p, 6).unwrap();
        assert_eq!((s.account(&a).balance, s.paid_for_accounts()), (7 * COIN - 4 * fee - COIN / 100, COIN / 100));

        // The charge counts towards what the sender must hold, and a refusal changes nothing.
        let all = s.account(&a).balance - fee;
        let kept = s.clone().root_hash();
        assert!(matches!(apply_tx(&mut s, &pay(4, addr(3), all), &p, 6), Err(TxError::InsufficientFunds { .. })));
        assert_eq!(s.root_hash(), kept);
        apply_tx(&mut s, &pay(4, addr(3), all - COIN / 100), &p, 6).unwrap();
        assert_eq!(s.account(&a).balance, 0);

        // No coin was made or lost: fees aside, the sum of balances is what it was.
        assert_eq!(s.total_supply(), before - 5 * u128::from(fee));
    }

    #[test]
    fn self_transfer_costs_only_the_fee() {
        let p = params();
        let (mut s, sk, a) = funded(Scheme::MlDsa65, 1_000_000);
        let tx = Tx::transfer(p.chain_id, &sk, a, 0, FEE, a, 500_000, true).unwrap();
        assert_eq!(apply_tx(&mut s, &tx, &p, 1), Ok(FEE));
        assert_eq!(s.account(&a).balance, 1_000_000 - FEE);
        assert_eq!(s.account(&a).nonce, 1);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn recipient_overflow_is_rejected() {
        let p = params();
        let (mut s, sk, a) = funded(Scheme::MlDsa65, 1_000_000);
        let b = addr(1);
        s.set(b, Account { balance: u64::MAX - 5, nonce: 0, key: None });
        let root = s.root_hash();
        let tx = Tx::transfer(p.chain_id, &sk, a, 0, FEE, b, 6, true).unwrap();
        assert_eq!(apply_tx(&mut s, &tx, &p, 1), Err(TxError::BalanceOverflow));
        assert_eq!(s.root_hash(), root);
    }

    #[test]
    fn key_rotation_migrates_scheme_and_retires_the_old_key() {
        let p = params();
        let (mut s, old, a) = funded(Scheme::HybridEd25519MlDsa65, 100_000_000);
        let new = SecretKey::generate(Scheme::SlhDsaShake192s).unwrap();
        let b = addr(1);

        // The first transaction can itself be a rotation.
        let rot = Tx::rotate_key(p.chain_id, &old, a, 0, 5_000_000, &new, true).unwrap();
        assert_eq!(apply_tx(&mut s, &rot, &p, 1), Ok(5_000_000));
        assert_eq!(s.account(&a).key.as_ref().unwrap().scheme(), Some(Scheme::SlhDsaShake192s));

        // The old key no longer works, even though the address still derives from it.
        let stale = Tx::transfer(p.chain_id, &old, a, 1, FEE, b, 1, false).unwrap();
        assert_eq!(apply_tx(&mut s, &stale, &p, 1), Err(TxError::BadSignature));
        let stale_reveal = Tx::transfer(p.chain_id, &old, a, 1, FEE, b, 1, true).unwrap();
        assert_eq!(apply_tx(&mut s, &stale_reveal, &p, 1), Err(TxError::UnexpectedKey));

        // The new key does.
        let ok = Tx::transfer(p.chain_id, &new, a, 1, 2_000_000, b, 1, false).unwrap();
        assert_eq!(apply_tx(&mut s, &ok, &p, 1), Ok(2_000_000));

        // A rotation whose proof was not made by the new key is rejected.
        let third = SecretKey::generate(Scheme::MlDsa87).unwrap();
        let mut bad = Tx::rotate_key(p.chain_id, &new, a, 2, 5_000_000, &third, false).unwrap();
        bad.rotation_proof = old.sign(Domain::RotationProof, bad.body.signing_bytes()).unwrap();
        assert_eq!(apply_tx(&mut s, &bad, &p, 1), Err(TxError::BadRotationProof));
        // The authorising signature cannot double as the proof (different domain).
        let mut reuse = Tx::rotate_key(p.chain_id, &new, a, 2, 5_000_000, &third, false).unwrap();
        reuse.rotation_proof = third.sign(Domain::Transaction, reuse.body.signing_bytes()).unwrap();
        assert_eq!(apply_tx(&mut s, &reuse, &p, 1), Err(TxError::BadRotationProof));

        let same = Tx::rotate_key(p.chain_id, &new, a, 2, 5_000_000, &new, false).unwrap();
        assert_eq!(apply_tx(&mut s, &same, &p, 1), Err(TxError::RotationToSameKey));
    }
}
