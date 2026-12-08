//! Pending transactions waiting to be mined.
//!
//! Every transaction is fully validated (signature included) against the
//! current tip before it is admitted, so the pool never holds something that
//! could not be mined. Each sender's transactions must form an unbroken run of
//! nonces starting at the account's current nonce.

use crate::chain::Chain;
use crate::hash::Hash32;
use crate::params::ChainParams;
use crate::sig::Address;
use crate::state::{Account, State, TxError, apply_tx, apply_verified_tx, min_fee, signing_key_digest};
use crate::tx::Tx;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

/// Most transactions one sender may have pending.
pub const MAX_PENDING_PER_SENDER: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    AlreadyKnown,
    Invalid(TxError),
    TooManyPending,
    /// The pool is full and this transaction does not pay enough to displace another.
    Full,
    /// The sender already has a transaction waiting under this number, and
    /// this one does not pay enough to take its place: it must pay a higher
    /// fee per byte, and at least `required` in all.
    ReplacementUnderpays { required: u64 },
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MempoolError::AlreadyKnown => write!(f, "transaction is already in the pool"),
            MempoolError::Invalid(e) => write!(f, "{e}"),
            MempoolError::TooManyPending => write!(f, "sender has too many pending transactions"),
            MempoolError::Full => write!(f, "pool is full and the fee is too low to displace another transaction"),
            MempoolError::ReplacementUnderpays { required } => write!(
                f,
                "a transaction with this number is already waiting; to replace it, pay a higher fee per byte and at least {required} base units"
            ),
        }
    }
}

impl std::error::Error for MempoolError {}

struct Pending {
    tx: Arc<Tx>,
    size: usize,
    /// The sender's account as it will be once this transaction (and all the
    /// sender's earlier pending ones) are mined.
    account_after: Account,
    /// The key, by digest, that this transaction's signatures were verified
    /// under. While the sender's account still holds that key they need not
    /// be verified again.
    verified_under: Hash32,
}

struct Sender {
    /// Pending transactions by nonce; always a contiguous run.
    txs: BTreeMap<u64, Hash32>,
}

pub struct Mempool {
    params: ChainParams,
    max_bytes: usize,
    bytes: usize,
    txs: HashMap<Hash32, Pending>,
    senders: HashMap<Address, Sender>,
    /// Height of the block these transactions would go into.
    next_height: u64,
}

/// Compares fee rates `fee_a/size_a` and `fee_b/size_b` exactly, without division.
fn rate_gt(fee_a: u64, size_a: usize, fee_b: u64, size_b: usize) -> bool {
    u128::from(fee_a) * size_b as u128 > u128::from(fee_b) * size_a as u128
}

impl Mempool {
    pub fn new(params: ChainParams, max_bytes: usize) -> Mempool {
        Mempool { params, max_bytes, bytes: 0, txs: HashMap::new(), senders: HashMap::new(), next_height: 1 }
    }

    /// Tells the pool the height of the next block, which decides which
    /// kinds of transaction it may hold (see `ChainParams::upgrade_height`).
    /// Call it whenever the tip changes, before [`Mempool::revalidate`].
    pub fn set_next_height(&mut self, height: u64) {
        self.next_height = height;
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn contains(&self, id: &Hash32) -> bool {
        self.txs.contains_key(id)
    }

    pub fn get(&self, id: &Hash32) -> Option<Arc<Tx>> {
        self.txs.get(id).map(|p| p.tx.clone())
    }

    /// The sender's account after all their pending transactions, if they have any.
    fn pending_account(&self, addr: &Address) -> Option<&Account> {
        let (_, last) = self.senders.get(addr)?.txs.last_key_value()?;
        Some(&self.txs[last].account_after)
    }

    /// The nonce the next transaction from `addr` should use, counting pending ones.
    pub fn next_nonce(&self, addr: &Address, state: &State) -> u64 {
        match self.pending_account(addr) {
            Some(account) => account.nonce,
            None => state.account(addr).nonce,
        }
    }

    /// True if `addr` has pending transactions, the first of which registers its key.
    pub fn has_pending(&self, addr: &Address) -> bool {
        self.senders.contains_key(addr)
    }

    /// Validates `tx` on top of `state` (the chain tip) plus the sender's
    /// already-pending transactions, and admits it.
    pub fn add(&mut self, tx: Tx, state: &State) -> Result<Hash32, MempoolError> {
        self.admit(tx, state, None)
    }

    /// As [`Mempool::add`]. `verified_under` is the key this pool already
    /// verified the transaction's signatures under, if it did: when the
    /// sender's account still holds that key, they are not verified again.
    fn admit(&mut self, tx: Tx, state: &State, verified_under: Option<Hash32>) -> Result<Hash32, MempoolError> {
        let id = tx.id();
        if self.txs.contains_key(&id) {
            return Err(MempoolError::AlreadyKnown);
        }
        let from = tx.body.from;
        if let Some(replaced) = self.senders.get(&from).and_then(|s| s.txs.get(&tx.body.nonce)).copied() {
            return self.replace(tx, state, replaced);
        }
        if self.senders.get(&from).is_some_and(|s| s.txs.len() >= MAX_PENDING_PER_SENDER) {
            return Err(MempoolError::TooManyPending);
        }

        // Validate against a scratch copy in which the sender's account
        // already reflects their pending transactions. Cloning the state is
        // cheap: it shares structure with the original.
        let mut scratch = state.clone();
        if let Some(account) = self.pending_account(&from) {
            scratch.set(from, account.clone());
        }
        // Signatures are the costly part of the check, and a new block makes
        // the pool check everything it holds again. Whether a signature is
        // good depends only on the key it is held to, so one verified under
        // the key the account holds now is not verified a second time.
        let key = signing_key_digest(&scratch, &tx);
        if key.is_some() && key == verified_under {
            apply_verified_tx(&mut scratch, &tx, &self.params, self.next_height).map_err(MempoolError::Invalid)?;
        } else {
            apply_tx(&mut scratch, &tx, &self.params, self.next_height).map_err(MempoolError::Invalid)?;
        }
        // The check passed, so there was a key.
        let Some(verified_under) = key else { return Err(MempoolError::Invalid(TxError::MissingKey)) };

        let size = tx.encoded_len();
        if self.bytes + size > self.max_bytes {
            // Decide the whole eviction first; nothing is removed unless the
            // newcomer will actually fit.
            let victims = self.plan_eviction(tx.body.fee, size, &from).ok_or(MempoolError::Full)?;
            for (addr, victim) in victims {
                if let Some(p) = self.txs.remove(&victim) {
                    self.bytes -= p.size;
                }
                if let Some(sender) = self.senders.get_mut(&addr) {
                    sender.txs.pop_last();
                    if sender.txs.is_empty() {
                        self.senders.remove(&addr);
                    }
                }
            }
        }

        let account_after = scratch.account(&from);
        self.senders.entry(from).or_insert_with(|| Sender { txs: BTreeMap::new() }).txs.insert(tx.body.nonce, id);
        self.bytes += size;
        self.txs.insert(id, Pending { tx: Arc::new(tx), size, account_after, verified_under });
        Ok(id)
    }

    /// Puts `tx` in the place of the sender's waiting transaction with the
    /// same number, if it pays enough to.
    ///
    /// This is how a payment sent with too low a fee is raised, or withdrawn
    /// by paying oneself instead. Nothing about it is a rule of the chain: a
    /// block may hold either transaction, and never both.
    ///
    /// The sender's later transactions were checked on top of the one being
    /// replaced, so they are checked again on top of the new one, and those
    /// that no longer stand (the money is gone, or the key changed) are
    /// dropped with everything after them. Every node passed all of these
    /// on to its peers for nothing, so the replacement must pay for them:
    /// more than every fee it removes from the pool, by at least the minimum
    /// fee for its own size, and at a higher fee per byte than the
    /// transaction it replaces. Each replacement therefore costs more than
    /// the last, and replacing cannot be used to make the network carry
    /// transactions that will never pay.
    fn replace(&mut self, tx: Tx, state: &State, replaced: Hash32) -> Result<Hash32, MempoolError> {
        let id = tx.id();
        let from = tx.body.from;
        let nonce = tx.body.nonce;
        let size = tx.encoded_len();
        let (old_fee, old_size) = {
            let old = &self.txs[&replaced];
            (old.tx.body.fee, old.size)
        };

        // The sender's account as it stands before this number: after their
        // earlier waiting transactions, or as the chain has it.
        let mut scratch = state.clone();
        let run = &self.senders[&from].txs;
        if let Some((_, before)) = run.range(..nonce).next_back() {
            scratch.set(from, self.txs[before].account_after.clone());
        }
        let key = signing_key_digest(&scratch, &tx);
        apply_tx(&mut scratch, &tx, &self.params, self.next_height).map_err(MempoolError::Invalid)?;
        let Some(verified_under) = key else { return Err(MempoolError::Invalid(TxError::MissingKey)) };
        let account_after = scratch.account(&from);

        // The later ones, on top of the newcomer, until one does not stand.
        let mut kept: Vec<(Hash32, Account, Hash32)> = Vec::new();
        let mut dropped: Vec<(u64, Hash32)> = Vec::new();
        for (later_nonce, later_id) in run.range(nonce + 1..) {
            let later = &self.txs[later_id];
            if dropped.is_empty() {
                let key = signing_key_digest(&scratch, &later.tx);
                let stands = if key == Some(later.verified_under) {
                    apply_verified_tx(&mut scratch, &later.tx, &self.params, self.next_height)
                } else {
                    apply_tx(&mut scratch, &later.tx, &self.params, self.next_height)
                };
                if let (Ok(_), Some(key)) = (stands, key) {
                    kept.push((*later_id, scratch.account(&from), key));
                    continue;
                }
            }
            dropped.push((*later_nonce, *later_id));
        }

        let removed_fees = dropped.iter().fold(old_fee, |sum, (_, id)| sum.saturating_add(self.txs[id].tx.body.fee));
        let removed_bytes = dropped.iter().fold(old_size, |sum, (_, id)| sum + self.txs[id].size);
        let required = removed_fees.saturating_add(min_fee(&self.params, size));
        if tx.body.fee < required || !rate_gt(tx.body.fee, size, old_fee, old_size) {
            return Err(MempoolError::ReplacementUnderpays { required });
        }
        // A replacement makes room for itself or not at all; nobody else's transaction is pushed out for it.
        if self.bytes - removed_bytes + size > self.max_bytes {
            return Err(MempoolError::Full);
        }

        // Decided; now change the pool.
        self.txs.remove(&replaced);
        let run = &mut self.senders.get_mut(&from).expect("the sender has waiting transactions").txs;
        for (later_nonce, later_id) in &dropped {
            run.remove(later_nonce);
            self.txs.remove(later_id);
        }
        run.insert(nonce, id);
        for (later_id, account_after, verified_under) in kept {
            if let Some(later) = self.txs.get_mut(&later_id) {
                later.account_after = account_after;
                later.verified_under = verified_under;
            }
        }
        self.bytes = self.bytes - removed_bytes + size;
        self.txs.insert(id, Pending { tx: Arc::new(tx), size, account_after, verified_under });
        Ok(id)
    }

    /// Chooses transactions to evict so that a newcomer of `size` bytes fits.
    ///
    /// Victims are taken lowest fee rate first, always from the end of a
    /// sender's run (so no gap is created), and each must pay a strictly lower
    /// rate than the newcomer. The newcomer's own sender (`protect`) is never
    /// touched, since the newcomer depends on those transactions. Returns
    /// `None`, evicting nothing, if that cannot free enough space.
    fn plan_eviction(&self, fee: u64, size: usize, protect: &Address) -> Option<Vec<(Address, Hash32)>> {
        if size > self.max_bytes {
            return None;
        }
        let mut victims: Vec<(Address, Hash32)> = Vec::new();
        // How many transactions have already been taken from the end of each sender's run.
        let mut taken: HashMap<Address, usize> = HashMap::new();
        let mut bytes = self.bytes;
        while bytes + size > self.max_bytes {
            let mut worst: Option<(Address, Hash32, u64, usize)> = None;
            for (addr, sender) in &self.senders {
                if addr == protect {
                    continue;
                }
                let skip = taken.get(addr).copied().unwrap_or(0);
                let Some((_, id)) = sender.txs.iter().rev().nth(skip) else { continue };
                let p = &self.txs[id];
                let is_worse = match &worst {
                    None => true,
                    Some((_, _, wfee, wsize)) => rate_gt(*wfee, *wsize, p.tx.body.fee, p.size),
                };
                if is_worse {
                    worst = Some((*addr, *id, p.tx.body.fee, p.size));
                }
            }
            let (addr, id, wfee, wsize) = worst?;
            if !rate_gt(fee, size, wfee, wsize) {
                return None;
            }
            bytes -= wsize;
            *taken.entry(addr).or_default() += 1;
            victims.push((addr, id));
        }
        Some(victims)
    }

    /// Rebuilds the pool against a new tip state, dropping whatever was mined
    /// or is no longer valid. `extra` are transactions from blocks that left
    /// the main chain in a reorganisation; they get another chance.
    pub fn revalidate(&mut self, state: &State, extra: Vec<Tx>) {
        // What the pool held was verified when it came in; what comes back
        // from a block that left the chain was verified by nobody here.
        let mut all: Vec<(Arc<Tx>, Option<Hash32>)> = self.txs.drain().map(|(_, p)| (p.tx, Some(p.verified_under))).collect();
        all.extend(extra.into_iter().map(|tx| (Arc::new(tx), None)));
        self.senders.clear();
        self.bytes = 0;
        // Per sender in nonce order, so runs rebuild from the front.
        all.sort_by(|a, b| (a.0.body.from, a.0.body.nonce).cmp(&(b.0.body.from, b.0.body.nonce)));
        for (tx, verified_under) in all {
            let _ = self.admit(Arc::unwrap_or_clone(tx), state, verified_under);
        }
    }

    /// Every pending transaction's id, each sender's in nonce order, which is
    /// an order in which another node can accept them.
    pub fn ids_by_sender(&self) -> Vec<Hash32> {
        self.senders.values().flat_map(|s| s.txs.values().copied()).collect()
    }

    /// Picks transactions for a block of at most `max_bytes`, highest fee rate
    /// first, while keeping each sender's transactions in nonce order.
    pub fn select(&self, max_bytes: usize) -> Vec<Arc<Tx>> {
        let mut heads: Vec<(Address, u64)> = self
            .senders
            .iter()
            .filter_map(|(addr, s)| s.txs.first_key_value().map(|(nonce, _)| (*addr, *nonce)))
            .collect();
        let mut out = Vec::new();
        let mut used = 0usize;
        loop {
            let mut best: Option<(usize, &Pending, Hash32)> = None;
            for (i, (addr, nonce)) in heads.iter().enumerate() {
                let Some(id) = self.senders[addr].txs.get(nonce) else { continue };
                let p = &self.txs[id];
                if used + p.size > max_bytes {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((_, b, best_id)) => {
                        rate_gt(p.tx.body.fee, p.size, b.tx.body.fee, b.size)
                            // Deterministic tie-break so templates are reproducible.
                            || (!rate_gt(b.tx.body.fee, b.size, p.tx.body.fee, p.size) && *id < best_id)
                    }
                };
                if better {
                    best = Some((i, p, *id));
                }
            }
            let Some((i, p, _)) = best else { break };
            used += p.size;
            out.push(p.tx.clone());
            heads[i].1 += 1;
        }
        out
    }

    /// The transactions a block of at most `max_bytes` would take now, in
    /// order, and after them the rest of the pool up to `limit` in all. For
    /// showing what is waiting; `select` is what builds a block.
    pub fn waiting(&self, max_bytes: usize, limit: usize) -> (Vec<Arc<Tx>>, Vec<Arc<Tx>>) {
        let next = self.select(max_bytes);
        let chosen: std::collections::HashSet<Hash32> = next.iter().map(|tx| tx.id()).collect();
        let room = limit.saturating_sub(next.len());
        let rest = self.ids_by_sender().into_iter().filter(|id| !chosen.contains(id)).take(room).filter_map(|id| self.get(&id)).collect();
        (next, rest)
    }

    /// Convenience for callers holding a chain.
    pub fn add_at_tip(&mut self, tx: Tx, chain: &Chain) -> Result<Hash32, MempoolError> {
        self.next_height = chain.height() + 1;
        self.add(tx, chain.tip_state())
    }
}
