//! Transactions.
//!
//! A transaction has a *body* (what is being authorised) and a *witness* (the
//! proof that the account holder authorised it). The transaction id is the
//! hash of the body only. Post-quantum signatures are randomised, so the same
//! body can carry many different valid signatures; keeping the witness out of
//! the id means none of them can change it.

use crate::codec::{DecodeError, Reader, Writer};
use crate::hash::{Hash32, tagged};
use crate::names::NameAction;
use crate::sig::{AccountKey, Address, CryptoError, Domain, MAX_AUTH_LEN, SecretKey};

pub const TX_VERSION: u8 = 1;
/// A transaction that names the last block it may be in; see `TxBody::valid_until`.
pub const TX_VERSION_EXPIRING: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxAction {
    /// Move `amount` base units to `to`.
    /// `memo` is up to [`MAX_MEMO_BYTES`] bytes the sender attaches, such
    /// as an order number or the tag an exchange gives a customer. The chain
    /// attaches no meaning to it. Usually empty.
    Transfer { to: Address, amount: u64, memo: Vec<u8> },
    /// Replace the account's signing key. The address does not change. This is
    /// how an account migrates to a different signature scheme.
    RotateKey { new_key: AccountKey },
    /// Register, renew or hand over a name; see the `names` module.
    Name(NameAction),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxBody {
    pub chain_id: u32,
    pub from: Address,
    /// Must equal the sender's current account nonce; prevents replay.
    pub nonce: u64,
    /// Paid to the miner, in base units.
    pub fee: u64,
    /// The last block this transaction may be in. Past that height it is
    /// invalid for good: a payment that did not go through by then never
    /// will, and its sender can be told so. `None` is a transaction of the
    /// kind made before this existed, which stays valid until its nonce is
    /// used; whether a network still takes those is `ChainParams::expiry_required`.
    pub valid_until: Option<u64>,
    pub action: TxAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    pub body: TxBody,
    /// The sender's public key. Present only in an account's first
    /// transaction; afterwards the key is in the state and is omitted, saving
    /// about two kilobytes per transaction.
    pub auth_key: Option<AccountKey>,
    /// Signature by the account's current key over the transaction body.
    pub signature: Vec<u8>,
    /// For `RotateKey` only: signature by the *new* key over the transaction
    /// body, proving the sender actually holds it. Empty otherwise.
    pub rotation_proof: Vec<u8>,
}

const ACTION_TRANSFER: u8 = 0;
const ACTION_ROTATE_KEY: u8 = 1;
const ACTION_TRANSFER_WITH_MEMO: u8 = 2;
const ACTION_NAME: u8 = 3;

/// A memo as text, if it is text: valid UTF-8 with no control characters.
/// Anything else is shown as hexadecimal by whoever displays it.
pub fn memo_text(memo: &[u8]) -> Option<&str> {
    std::str::from_utf8(memo).ok().filter(|text| !text.is_empty() && !text.chars().any(char::is_control))
}

/// Most bytes a memo may hold.
pub const MAX_MEMO_BYTES: usize = 80;

impl TxBody {
    pub fn encode(&self, w: &mut Writer) {
        // One that names no last block is written exactly as it was before any could.
        match self.valid_until {
            None => w.u8(TX_VERSION).u32(self.chain_id).fixed(&self.from.0).u64(self.nonce).u64(self.fee),
            Some(last) => w.u8(TX_VERSION_EXPIRING).u32(self.chain_id).fixed(&self.from.0).u64(self.nonce).u64(self.fee).u64(last),
        };
        match &self.action {
            // A payment without a memo is written exactly as it was before memos existed.
            TxAction::Transfer { to, amount, memo } if memo.is_empty() => {
                w.u8(ACTION_TRANSFER).fixed(&to.0).u64(*amount);
            }
            TxAction::Transfer { to, amount, memo } => {
                w.u8(ACTION_TRANSFER_WITH_MEMO).fixed(&to.0).u64(*amount).u8(memo.len() as u8).fixed(memo);
            }
            TxAction::RotateKey { new_key } => {
                w.u8(ACTION_ROTATE_KEY);
                new_key.encode(w);
            }
            TxAction::Name(action) => {
                w.u8(ACTION_NAME);
                action.encode(w);
            }
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if version != TX_VERSION && version != TX_VERSION_EXPIRING {
            return Err(DecodeError::Invalid("unsupported transaction version"));
        }
        let chain_id = r.u32()?;
        let from = Address(r.fixed()?);
        let nonce = r.u64()?;
        let fee = r.u64()?;
        let valid_until = if version == TX_VERSION_EXPIRING { Some(r.u64()?) } else { None };
        let action = match r.u8()? {
            ACTION_TRANSFER => TxAction::Transfer { to: Address(r.fixed()?), amount: r.u64()?, memo: Vec::new() },
            ACTION_TRANSFER_WITH_MEMO => {
                let (to, amount) = (Address(r.fixed()?), r.u64()?);
                let len = usize::from(r.u8()?);
                // One way to write each payment: an empty memo is the plain form, never this one.
                if len == 0 || len > MAX_MEMO_BYTES {
                    return Err(DecodeError::Invalid("memo length out of range"));
                }
                TxAction::Transfer { to, amount, memo: r.take(len)?.to_vec() }
            }
            ACTION_ROTATE_KEY => TxAction::RotateKey { new_key: AccountKey::decode(r)? },
            ACTION_NAME => TxAction::Name(NameAction::decode(r)?),
            _ => return Err(DecodeError::Invalid("unknown transaction action")),
        };
        Ok(TxBody { chain_id, from, nonce, fee, valid_until, action })
    }

    /// The canonical body encoding. This is what signatures cover.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.finish()
    }

    /// The transaction id: hash of the body alone. Used to refer to a
    /// transaction; signatures cover the body itself, not this hash.
    pub fn id(&self) -> Hash32 {
        tagged("eonproof/txid", &[&self.signing_bytes()])
    }
}

impl Tx {
    /// Builds and signs a transfer.
    ///
    /// `reveal_key` must be true for the account's first transaction and
    /// false afterwards.
    pub fn transfer(
        chain_id: u32,
        key: &SecretKey,
        from: Address,
        nonce: u64,
        fee: u64,
        to: Address,
        amount: u64,
        reveal_key: bool,
    ) -> Result<Tx, CryptoError> {
        Tx::transfer_with_memo(chain_id, key, from, nonce, fee, to, amount, Vec::new(), reveal_key)
    }

    /// As [`Tx::transfer`], with a memo of at most [`MAX_MEMO_BYTES`] bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer_with_memo(
        chain_id: u32,
        key: &SecretKey,
        from: Address,
        nonce: u64,
        fee: u64,
        to: Address,
        amount: u64,
        memo: Vec<u8>,
        reveal_key: bool,
    ) -> Result<Tx, CryptoError> {
        Tx::sign(TxBody { chain_id, from, nonce, fee, valid_until: None, action: TxAction::Transfer { to, amount, memo } }, key, reveal_key)
    }

    /// Signs a payment whose body the caller has filled in, `valid_until`
    /// included. `reveal_key` as for [`Tx::transfer`]. Not for a change of
    /// key, which the new key must sign as well: see [`Tx::sign_rotation`].
    pub fn sign(body: TxBody, key: &SecretKey, reveal_key: bool) -> Result<Tx, CryptoError> {
        let signature = key.sign(Domain::Transaction, body.signing_bytes())?;
        let auth_key = if reveal_key { Some(key.public_key()?.into()) } else { None };
        Ok(Tx { body, auth_key, signature, rotation_proof: Vec::new() })
    }

    /// Signs a change of key whose body the caller has filled in: by the
    /// current key, and by the new one to prove the sender holds it.
    pub fn sign_rotation(body: TxBody, current: &SecretKey, new: &SecretKey, reveal_key: bool) -> Result<Tx, CryptoError> {
        let bytes = body.signing_bytes();
        let signature = current.sign(Domain::Transaction, &bytes)?;
        let rotation_proof = new.sign(Domain::RotationProof, &bytes)?;
        let auth_key = if reveal_key { Some(current.public_key()?.into()) } else { None };
        Ok(Tx { body, auth_key, signature, rotation_proof })
    }

    /// Builds and signs a key rotation from `current` to `new`.
    pub fn rotate_key(
        chain_id: u32,
        current: &SecretKey,
        from: Address,
        nonce: u64,
        fee: u64,
        new: &SecretKey,
        reveal_key: bool,
    ) -> Result<Tx, CryptoError> {
        let body = TxBody { chain_id, from, nonce, fee, valid_until: None, action: TxAction::RotateKey { new_key: new.public_key()?.into() } };
        let bytes = body.signing_bytes();
        let signature = current.sign(Domain::Transaction, &bytes)?;
        let rotation_proof = new.sign(Domain::RotationProof, &bytes)?;
        let auth_key = if reveal_key { Some(current.public_key()?.into()) } else { None };
        Ok(Tx { body, auth_key, signature, rotation_proof })
    }

    pub fn id(&self) -> Hash32 {
        self.body.id()
    }

    pub fn encode_into(&self, w: &mut Writer) {
        self.body.encode(w);
        match &self.auth_key {
            None => {
                w.u8(0);
            }
            Some(key) => {
                w.u8(1);
                key.encode(w);
            }
        }
        w.var_bytes(&self.signature);
        if matches!(self.body.action, TxAction::RotateKey { .. }) {
            w.var_bytes(&self.rotation_proof);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode_into(&mut w);
        w.finish()
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Tx, DecodeError> {
        let body = TxBody::decode(r)?;
        let auth_key = match r.u8()? {
            0 => None,
            1 => Some(AccountKey::decode(r)?),
            _ => return Err(DecodeError::Invalid("bad key-present flag")),
        };
        let signature = r.var_bytes(MAX_AUTH_LEN)?.to_vec();
        let rotation_proof = match body.action {
            TxAction::RotateKey { .. } => r.var_bytes(MAX_AUTH_LEN)?.to_vec(),
            TxAction::Transfer { .. } | TxAction::Name(_) => Vec::new(),
        };
        Ok(Tx { body, auth_key, signature, rotation_proof })
    }

    pub fn decode(bytes: &[u8]) -> Result<Tx, DecodeError> {
        let mut r = Reader::new(bytes);
        let tx = Tx::decode_from(&mut r)?;
        r.finish()?;
        Ok(tx)
    }

    /// Hash of the full transaction, witness included. Blocks commit to these,
    /// so a block's hash pins down the exact signatures it contains.
    pub fn witness_hash(&self) -> Hash32 {
        tagged("eonproof/wtxid", &[&self.encode()])
    }

    pub fn encoded_len(&self) -> usize {
        self.encode().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::Scheme;

    fn key(scheme: Scheme) -> (SecretKey, Address) {
        let sk = SecretKey::generate(scheme).unwrap();
        let addr = sk.public_key().unwrap().address();
        (sk, addr)
    }

    #[test]
    fn roundtrip_all_shapes() {
        let (a, a_addr) = key(Scheme::HybridEd25519MlDsa65);
        let (b, b_addr) = key(Scheme::SlhDsaShake192s);
        let txs = [
            Tx::transfer(1, &a, a_addr, 0, 9000, b_addr, 5, true).unwrap(),
            Tx::transfer(1, &a, a_addr, 1, 9000, b_addr, 5, false).unwrap(),
            Tx::rotate_key(1, &a, a_addr, 2, 90000, &b, false).unwrap(),
            Tx::rotate_key(1, &a, a_addr, 0, 90000, &b, true).unwrap(),
        ];
        for tx in &txs {
            let bytes = tx.encode();
            assert_eq!(&Tx::decode(&bytes).unwrap(), tx);
            assert_eq!(bytes.len(), tx.encoded_len());
            // Truncation and padding are both rejected.
            assert!(Tx::decode(&bytes[..bytes.len() - 1]).is_err());
            let mut padded = bytes.clone();
            padded.push(0);
            assert_eq!(Tx::decode(&padded), Err(DecodeError::TrailingBytes));
        }
    }

    #[test]
    fn id_ignores_witness_but_witness_hash_does_not() {
        let (a, a_addr) = key(Scheme::MlDsa65);
        let (_, b_addr) = key(Scheme::MlDsa65);
        let t1 = Tx::transfer(1, &a, a_addr, 0, 9000, b_addr, 5, true).unwrap();
        let t2 = Tx::transfer(1, &a, a_addr, 0, 9000, b_addr, 5, true).unwrap();
        // Signing is randomised: same body, different signature bytes.
        assert_ne!(t1.signature, t2.signature);
        assert_eq!(t1.id(), t2.id());
        assert_ne!(t1.witness_hash(), t2.witness_hash());

        let t3 = Tx::transfer(2, &a, a_addr, 0, 9000, b_addr, 5, true).unwrap();
        assert_ne!(t1.id(), t3.id(), "chain id is part of the id");
    }

    #[test]
    fn rejects_unknown_versions_and_actions() {
        let (a, a_addr) = key(Scheme::MlDsa65);
        let tx = Tx::transfer(1, &a, a_addr, 0, 9000, a_addr, 5, false).unwrap();
        let mut bytes = tx.encode();
        bytes[0] = 2;
        assert!(Tx::decode(&bytes).is_err());
        let mut bytes = tx.encode();
        bytes[1 + 4 + 32 + 8 + 8] = 7; // action tag
        assert!(Tx::decode(&bytes).is_err());
        let mut bytes = tx.encode();
        bytes[1 + 4 + 32 + 8 + 8 + 1 + 32 + 8] = 2; // key-present flag
        assert!(Tx::decode(&bytes).is_err());
    }
}

/// A transaction with its signatures removed, as a node keeps it once the
/// block that holds it is buried too deep to ever be re-examined.
///
/// What remains is everything that changes balances (the body, and the public
/// key if this transaction registered one), the hash of the full transaction
/// (so the block's transaction root can still be recomputed and matched to
/// its header), and the full transaction's size (which the fee rule needs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrippedTx {
    pub body: TxBody,
    pub auth_key: Option<AccountKey>,
    pub witness_hash: Hash32,
    pub size: u32,
}

impl Tx {
    pub fn strip(&self) -> StrippedTx {
        StrippedTx { body: self.body.clone(), auth_key: self.auth_key.clone(), witness_hash: self.witness_hash(), size: self.encoded_len() as u32 }
    }
}

impl StrippedTx {
    pub fn id(&self) -> Hash32 {
        self.body.id()
    }

    pub fn encode_into(&self, w: &mut Writer) {
        self.body.encode(w);
        match &self.auth_key {
            None => {
                w.u8(0);
            }
            Some(key) => {
                w.u8(1);
                key.encode(w);
            }
        }
        w.fixed(&self.witness_hash.0);
        w.u32(self.size);
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<StrippedTx, DecodeError> {
        let body = TxBody::decode(r)?;
        let auth_key = match r.u8()? {
            0 => None,
            1 => Some(AccountKey::decode(r)?),
            _ => return Err(DecodeError::Invalid("bad key-present flag")),
        };
        Ok(StrippedTx { body, auth_key, witness_hash: Hash32(r.fixed()?), size: r.u32()? })
    }

    /// The transaction as it can still be shown: the body and key are real,
    /// the signatures are gone. Never valid, so it can never be mistaken for
    /// the original by anything that checks.
    pub fn for_display(&self) -> Tx {
        Tx { body: self.body.clone(), auth_key: self.auth_key.clone(), signature: Vec::new(), rotation_proof: Vec::new() }
    }
}
