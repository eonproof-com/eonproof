//! A wallet that keeps only block headers.
//!
//! A header is 168 bytes and carries the proof of work, a commitment to
//! every balance after the block (`state_root`) and a commitment to the
//! block's transactions (`tx_root`). A light wallet downloads the headers,
//! checks the proof of work and the difficulty rule on each itself, and
//! follows the chain with the most work, as a full node does. Whatever else
//! it wants to know it asks a full node, which must answer with a proof
//! that the wallet checks against a header:
//!
//! * a balance: [`LightChain::account`];
//! * that a transaction is in a block: [`LightChain::contains_tx`].
//!
//! So the node it asks cannot give it a false balance or invent a payment.
//! What a node can do is not answer, or show an older chain; the wallet
//! asks several and keeps whichever chain has the most work.
//!
//! What the wallet takes on trust is that the chain with the most work
//! follows the rules: it does not see other people's transactions, so it
//! cannot check their signatures. Full nodes do, and refuse blocks that
//! break the rules; a light wallet relies on miners building on blocks that
//! full nodes accept. For that reason it should count a payment as settled
//! only when it is several blocks deep, not when it first appears.

use eonproof_core::block::BlockHeader;
use eonproof_core::chain::{BlockError, HeaderVerifier};
use eonproof_core::codec::{Reader, from_hex};
use eonproof_core::hash::{Hash32, MerkleProof};
use eonproof_core::params::{ChainParams, ParamsError};
use eonproof_core::sig::Address;
use eonproof_core::names::{NameEntry, name_key, names_account};
use eonproof_core::state::{AccountProof, NameProof, NameRecord, ProvenAccount};
use eonproof_core::tx::Tx;

/// Most headers a node gives in one answer.
pub const MAX_HEADERS: usize = 2000;

pub struct LightChain {
    params: ChainParams,
    /// The header at height `h` is `headers[h - 1]`; the genesis block is not kept.
    headers: Vec<BlockHeader>,
    verifier: HeaderVerifier,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LightError {
    /// A header breaks a rule.
    Header { height: u64, error: BlockError },
    /// The headers do not start where they were said to.
    Gap,
    /// No header is held at that height.
    NoHeader,
    /// The other chain forks below the point where history is final.
    TooDeep,
    /// The proof does not prove it.
    BadProof,
}

impl std::fmt::Display for LightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LightError::Header { height, error } => write!(f, "header {height} is invalid: {error}"),
            LightError::Gap => write!(f, "the headers do not continue the chain"),
            LightError::NoHeader => write!(f, "no header is held at that height"),
            LightError::TooDeep => write!(f, "the other chain rewrites history that is final"),
            LightError::BadProof => write!(f, "the proof does not match the header"),
        }
    }
}

impl LightChain {
    pub fn new(params: ChainParams) -> Result<LightChain, ParamsError> {
        Ok(LightChain { verifier: HeaderVerifier::new(params.clone())?, headers: Vec::new(), params })
    }

    pub fn height(&self) -> u64 {
        self.headers.len() as u64
    }

    pub fn total_work(&self) -> u128 {
        self.verifier.total_work()
    }

    pub fn tip_hash(&self) -> Hash32 {
        self.verifier.tip_hash()
    }

    /// Every header held, from height 1.
    pub fn headers(&self) -> &[BlockHeader] {
        &self.headers
    }

    pub fn header(&self, height: u64) -> Option<&BlockHeader> {
        self.headers.get(usize::try_from(height.checked_sub(1)?).ok()?)
    }

    /// Adds headers that continue the chain from its tip. Each is checked in
    /// full: parent, height, difficulty, proof of work, timestamp. If one is
    /// invalid, those before it are kept and the rest refused.
    pub fn extend(&mut self, headers: &[BlockHeader], now: u64) -> Result<(), LightError> {
        for header in headers {
            self.verifier.push(header, now).map_err(|error| LightError::Header { height: header.height, error })?;
            self.headers.push(header.clone());
        }
        Ok(())
    }

    /// Considers another chain that leaves this one after `fork_height`:
    /// `headers` are its blocks from `fork_height + 1` on. It replaces what
    /// is held if it is valid and has more work. Returns whether it did.
    ///
    /// A fork more than `max_reorg_depth` below the tip is refused whatever
    /// its work, as full nodes refuse it.
    pub fn switch(&mut self, fork_height: u64, headers: &[BlockHeader], now: u64) -> Result<bool, LightError> {
        if fork_height > self.height() {
            return Err(LightError::Gap);
        }
        if self.height() - fork_height > self.params.max_reorg_depth {
            return Err(LightError::TooDeep);
        }
        let mut other = LightChain::new(self.params.clone()).map_err(|_| LightError::Gap)?;
        other.extend(&self.headers[..fork_height as usize], now)?;
        other.extend(headers, now)?;
        if other.total_work() <= self.total_work() {
            return Ok(false);
        }
        *self = other;
        Ok(true)
    }

    /// What the state after the block at `height` holds for `addr`, if `proof` proves it.
    pub fn account(&self, height: u64, addr: &Address, proof: &AccountProof) -> Result<ProvenAccount, LightError> {
        let header = self.header(height).ok_or(LightError::NoHeader)?;
        proof.verify(&header.state_root, addr).map_err(|_| LightError::BadProof)
    }

    /// The registration of `name` in the state after the block at `height`, if
    /// the two proofs prove it: `account` shows what the names account's leaf
    /// carries under the header's state root, which is the root of the names,
    /// and `entry` shows the name under that. `None` if nobody has registered it.
    pub fn name(&self, height: u64, name: &str, account: &AccountProof, entry: &NameProof) -> Result<Option<NameRecord>, LightError> {
        let holder = self.account(height, &names_account(), account)?;
        // An account that carries no root: nothing has ever been registered.
        let Some(names_root) = holder.key_digest else { return Ok(None) };
        match entry.verify(&names_root, &name_key(name)).map_err(|_| LightError::BadProof)? {
            Some(NameEntry::Name { name: found, owner, expires }) if found == name => Ok(Some(NameRecord { name: found, owner, expires })),
            Some(NameEntry::Name { .. }) => Err(LightError::BadProof),
            Some(NameEntry::Commitment { .. }) | None => Ok(None),
        }
    }

    /// True if `proof` proves that `tx`, signatures and all, is in the block at `height`.
    pub fn contains_tx(&self, height: u64, tx: &Tx, proof: &MerkleProof) -> Result<(), LightError> {
        let header = self.header(height).ok_or(LightError::NoHeader)?;
        if proof.root(&tx.witness_hash()) == Some(header.tx_root) { Ok(()) } else { Err(LightError::BadProof) }
    }
}

/// Reads what a node's `/api/light/...` answers carry in hex.
pub fn header_from_hex(text: &str) -> Option<BlockHeader> {
    BlockHeader::decode(&from_hex(text).ok()?).ok()
}

fn whole<T>(text: &str, decode: impl FnOnce(&mut Reader<'_>) -> Result<T, eonproof_core::codec::DecodeError>) -> Option<T> {
    let bytes = from_hex(text).ok()?;
    let mut r = Reader::new(&bytes);
    let value = decode(&mut r).ok()?;
    (r.remaining() == 0).then_some(value)
}

pub fn account_proof_from_hex(text: &str) -> Option<AccountProof> {
    whole(text, AccountProof::decode)
}

pub fn name_proof_from_hex(text: &str) -> Option<NameProof> {
    whole(text, NameProof::decode)
}

pub fn merkle_proof_from_hex(text: &str) -> Option<MerkleProof> {
    whole(text, MerkleProof::decode)
}

pub fn tx_from_hex(text: &str) -> Option<Tx> {
    whole(text, Tx::decode_from)
}
