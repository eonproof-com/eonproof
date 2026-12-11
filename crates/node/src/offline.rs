//! Signing away from the network.
//!
//! A transaction is prepared on a machine that can see a node but holds no
//! keys, written to a file, carried to wherever a key is kept (a machine
//! that is never connected, or another person), signed there, and carried
//! back to be sent. The same file collects the signatures of a
//! multi-signature account, one holder at a time.
//!
//! The file says what is to be signed (`body`, the exact bytes) and who must
//! sign (`key`). Everything shown to a signer is read back out of those
//! bytes, never taken from a description beside them, so what a signer
//! approves is what the network will carry out.

use eonproof_core::codec::{Reader, Writer, from_hex, to_hex};
use crate::rpc::format_coins;
use eonproof_core::sig::{AccountKey, Address, Domain, PublicKey, Scheme, SecretKey, verify};
use eonproof_core::tx::{Tx, TxAction, TxBody, memo_text};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const FORMAT: &str = "eonproof-transaction-to-sign-1";

/// One holder's signature, with the position of their key in the account's key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub position: usize,
    pub signature: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub format: String,
    /// The network this is for. The chain id is also inside `body`, which is what binds it.
    pub genesis: String,
    pub chain_id: u32,
    pub address_prefix: String,
    /// The transaction body, in hex: the bytes that are signed.
    pub body: String,
    /// The key the account answers to now, in hex.
    pub key: String,
    /// True if this is the account's first transaction, which must show its key.
    pub reveal: bool,
    #[serde(default)]
    pub signatures: Vec<Part>,
    /// For a change of key: signatures by the new key's holders, proving they hold it.
    #[serde(default)]
    pub proofs: Vec<Part>,
}

fn hex_of(encode: impl FnOnce(&mut Writer)) -> String {
    let mut w = Writer::new();
    encode(&mut w);
    to_hex(&w.finish())
}

fn whole<T>(text: &str, what: &str, decode: impl FnOnce(&mut Reader<'_>) -> Result<T, eonproof_core::codec::DecodeError>) -> Result<T, String> {
    let bytes = from_hex(text).map_err(|_| format!("the {what} in this file is not valid"))?;
    let mut r = Reader::new(&bytes);
    let value = decode(&mut r).map_err(|e| format!("the {what} in this file is not valid: {e}"))?;
    if r.remaining() != 0 {
        return Err(format!("the {what} in this file has something after it"));
    }
    Ok(value)
}

/// A public key as text: `scheme:hex`.
pub fn public_key_text(key: &PublicKey) -> String {
    format!("{}:{}", key.scheme().name(), to_hex(key.as_bytes()))
}

pub fn parse_public_key(text: &str) -> Result<PublicKey, String> {
    let (scheme, hex) = text.trim().split_once(':').ok_or("a public key is written scheme:hex")?;
    let scheme = Scheme::from_name(scheme).ok_or_else(|| format!("unknown signature scheme '{scheme}'"))?;
    PublicKey::new(scheme, from_hex(hex).map_err(|_| "the public key is not valid hex")?).map_err(|e| e.to_string())
}

/// How many signatures of `key` a transaction needs.
fn needed(key: &AccountKey) -> usize {
    key.as_multi().map_or(1, |multi| multi.threshold())
}

/// Where `public` is among the keys of `key`: 0 for a single key that is it.
fn position_in(key: &AccountKey, public: &PublicKey) -> Option<usize> {
    match key {
        AccountKey::Single(single) => (single == public).then_some(0),
        AccountKey::Multi(multi) => multi.position(public),
    }
}

fn key_at(key: &AccountKey, position: usize) -> Option<&PublicKey> {
    match key {
        AccountKey::Single(single) => (position == 0).then_some(single),
        AccountKey::Multi(multi) => multi.keys().get(position),
    }
}

/// The signature field of a transaction, from the holders' signatures.
fn join(key: &AccountKey, domain: Domain, signed: &[u8], parts: &[Part], what: &str) -> Result<Vec<u8>, String> {
    let mut good: Vec<(usize, Vec<u8>)> = Vec::new();
    for part in parts {
        let signature = from_hex(&part.signature).map_err(|_| format!("a {what} in this file is not valid hex"))?;
        let holder = key_at(key, part.position).ok_or_else(|| format!("a {what} in this file is for a key the account does not have"))?;
        if !verify(holder, domain, signed, &signature) {
            return Err(format!("the {what} by key {} is not valid for this transaction", part.position + 1));
        }
        if !good.iter().any(|(position, _)| *position == part.position) {
            good.push((part.position, signature));
        }
    }
    let wanted = needed(key);
    if good.len() < wanted {
        return Err(format!("{} of {wanted} needed {what}s so far", good.len()));
    }
    good.sort_by_key(|(position, _)| *position);
    good.truncate(wanted);
    Ok(match key {
        AccountKey::Single(_) => good.remove(0).1,
        AccountKey::Multi(multi) => multi.join_signatures(good),
    })
}

/// The size the finished transaction will have at most, which is what the fee must cover.
pub fn signed_len(body: &TxBody, key: &AccountKey, reveal: bool) -> usize {
    let rotation_proof = match &body.action {
        TxAction::RotateKey { new_key } => vec![0; new_key.max_signature_len()],
        TxAction::Transfer { .. } | TxAction::Name(_) => Vec::new(),
    };
    Tx { body: body.clone(), auth_key: reveal.then(|| key.clone()), signature: vec![0; key.max_signature_len()], rotation_proof }.encoded_len()
}

impl Request {
    pub fn new(genesis: &str, address_prefix: &str, body: &TxBody, key: &AccountKey, reveal: bool) -> Request {
        Request {
            format: FORMAT.into(),
            genesis: genesis.into(),
            chain_id: body.chain_id,
            address_prefix: address_prefix.into(),
            body: hex_of(|w| body.encode(w)),
            key: hex_of(|w| key.encode(w)),
            reveal,
            signatures: Vec::new(),
            proofs: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Request, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let request: Request = serde_json::from_str(&text).map_err(|e| format!("{} is not a transaction to sign: {e}", path.display()))?;
        if request.format != FORMAT {
            return Err(format!("{} is in a format this version does not know ({})", path.display(), request.format));
        }
        request.parts()?;
        Ok(request)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, path)).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// The body and the account's key, checked against each other and the rest of the file.
    pub fn parts(&self) -> Result<(TxBody, AccountKey), String> {
        let body = whole(&self.body, "transaction", TxBody::decode)?;
        let key = whole(&self.key, "account key", AccountKey::decode)?;
        if body.chain_id != self.chain_id {
            return Err("this file names one network and its transaction another".into());
        }
        if self.reveal && key.address() != body.from {
            return Err("the key in this file is not the key of the sending account".into());
        }
        Ok((body, key))
    }

    /// What signing this approves, read from the bytes that will be signed.
    pub fn describe(&self) -> Result<String, String> {
        let (body, key) = self.parts()?;
        let mut out = format!("network      chain id {} (genesis {})\nfrom         {}\n", body.chain_id, self.genesis, body.from);
        match &body.action {
            TxAction::Transfer { to, amount, memo } => {
                out += &format!("pay          {} EPROOF\nto           {to}\n", format_coins(*amount));
                if !memo.is_empty() {
                    let shown = memo_text(memo).map_or_else(|| format!("{} (not text)", to_hex(memo)), str::to_string);
                    out += &format!("memo         {shown}\n");
                }
            }
            TxAction::RotateKey { new_key } => {
                out += &format!("change key   the account will answer to a new key: {}\n", new_key.describe());
                if let Some(multi) = new_key.as_multi() {
                    for (i, holder) in multi.keys().iter().enumerate() {
                        out += &format!("             key {}: {} {}\n", i + 1, holder.scheme().name(), holder.digest());
                    }
                }
            }
            TxAction::Name(action) => {
                out += &format!("name         {}\n", action.describe());
            }
        }
        out += &format!("fee          {} EPROOF\nnumber       {} (this account's transactions are numbered from 0)\n", format_coins(body.fee), body.nonce);
        if let Some(last) = body.valid_until {
            out += &format!("valid until  block {last}; after it this can no longer be sent\n");
        }
        // Known before anything is signed or sent: it depends only on what the transaction says.
        out += &format!("id           {}\n", body.id());
        out += &format!("signed by    {} ({} of {} so far)", key.describe(), self.signatures.len().min(needed(&key)), needed(&key));
        if let TxAction::RotateKey { new_key } = &body.action {
            out += &format!("\nnew key      {} of {} holders have shown they hold it", self.proofs.len().min(needed(new_key)), needed(new_key));
        }
        Ok(out)
    }

    /// Adds `secret`'s signature wherever its key is called for: as a holder
    /// of the account's key, of the new key in a change of key, or both.
    /// Returns what it signed as; an error if this key has no part in it.
    pub fn sign(&mut self, secret: &SecretKey) -> Result<Vec<&'static str>, String> {
        let (body, key) = self.parts()?;
        let public = secret.public_key().map_err(|e| e.to_string())?;
        let signed = body.signing_bytes();
        let mut roles = Vec::new();
        let add = |parts: &mut Vec<Part>, position: usize, domain: Domain| -> Result<(), String> {
            if !parts.iter().any(|part| part.position == position) {
                let signature = secret.sign(domain, &signed).map_err(|e| e.to_string())?;
                parts.push(Part { position, signature: to_hex(&signature) });
                parts.sort_by_key(|part| part.position);
            }
            Ok(())
        };
        if let Some(position) = position_in(&key, &public) {
            add(&mut self.signatures, position, Domain::Transaction)?;
            roles.push("a holder of the account's key");
        }
        if let TxAction::RotateKey { new_key } = &body.action {
            if let Some(position) = position_in(new_key, &public) {
                add(&mut self.proofs, position, Domain::RotationProof)?;
                roles.push("a holder of the new key");
            }
        }
        if roles.is_empty() {
            return Err("this wallet's key is not one this transaction needs a signature from".into());
        }
        Ok(roles)
    }

    /// The finished transaction, if it has every signature it needs. Every
    /// signature is checked first, so a bad one is reported here and not by the network.
    pub fn finish(&self) -> Result<Tx, String> {
        let (body, key) = self.parts()?;
        let signed = body.signing_bytes();
        let signature = join(&key, Domain::Transaction, &signed, &self.signatures, "signature")?;
        let rotation_proof = match &body.action {
            TxAction::RotateKey { new_key } => join(new_key, Domain::RotationProof, &signed, &self.proofs, "new-key signature")?,
            TxAction::Transfer { .. } | TxAction::Name(_) => Vec::new(),
        };
        Ok(Tx { body, auth_key: self.reveal.then_some(key), signature, rotation_proof })
    }
}

/// The address of the sender, for messages.
pub fn sender(request: &Request) -> Result<Address, String> {
    Ok(request.parts()?.0.from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use eonproof_core::params::{COIN, ChainParams};
    use eonproof_core::sig::MultiKey;
    use eonproof_core::state::{State, apply_tx, Account};

    fn secrets(n: usize) -> Vec<SecretKey> {
        (0..n).map(|_| SecretKey::generate(Scheme::MlDsa65).unwrap()).collect()
    }

    fn funded(p: &ChainParams, address: Address) -> State {
        let mut state = State::new();
        state.set(address, Account { balance: 100 * COIN, nonce: 0, key: None });
        let _ = p;
        state
    }

    fn payment(p: &ChainParams, key: &AccountKey, memo: &[u8]) -> TxBody {
        let mut body = TxBody {
            chain_id: p.chain_id,
            from: key.address(),
            nonce: 0,
            fee: 0,
            valid_until: None,
            action: TxAction::Transfer { to: Address([7; 32]), amount: COIN, memo: memo.to_vec() },
        };
        body.fee = p.min_fee_per_byte * signed_len(&body, key, true) as u64;
        body
    }

    #[test]
    fn a_payment_is_prepared_signed_elsewhere_and_finished() {
        let p = ChainParams::dev(1_800_000_000);
        let secret = &secrets(1)[0];
        let key: AccountKey = secret.public_key().unwrap().into();
        let body = payment(&p, &key, b"invoice 7");
        let mut request = Request::new("ab", "ep", &body, &key, true);
        assert!(request.finish().unwrap_err().contains("0 of 1"));
        let shown = request.describe().unwrap();
        assert!(shown.contains("pay          1 EPROOF") && shown.contains("memo         invoice 7") && shown.contains("0 of 1"), "{shown}");

        // Through a file, as it would travel.
        let path = std::env::temp_dir().join(format!("eonproof-offline-{}.json", std::process::id()));
        request.save(&path).unwrap();
        let mut carried = Request::load(&path).unwrap();
        assert_eq!(carried, request);
        assert_eq!(carried.sign(secret).unwrap(), vec!["a holder of the account's key"]);
        carried.sign(secret).unwrap(); // signing twice adds nothing
        assert_eq!(carried.signatures.len(), 1);
        carried.save(&path).unwrap();
        let tx = Request::load(&path).unwrap().finish().unwrap();
        let _ = std::fs::remove_file(&path);

        // The fee chosen before signing covers the finished size exactly.
        assert_eq!(tx.encoded_len(), signed_len(&body, &key, true));
        let mut state = funded(&p, key.address());
        assert_eq!(apply_tx(&mut state, &tx, &p, 1), Ok(body.fee));

        // Someone else's key has no part in it.
        assert!(request.sign(&secrets(1)[0]).is_err());
    }

    #[test]
    fn a_multi_signature_payment_collects_signatures_one_holder_at_a_time() {
        let p = ChainParams::dev(1_800_000_000);
        let holders = secrets(3);
        let multi = MultiKey::new(2, holders.iter().map(|s| s.public_key().unwrap()).collect()).unwrap();
        let key: AccountKey = multi.into();
        let body = payment(&p, &key, b"");
        let mut request = Request::new("ab", "ep", &body, &key, true);
        request.sign(&holders[2]).unwrap();
        assert!(request.finish().unwrap_err().contains("1 of 2"));
        assert!(request.describe().unwrap().contains("2-of-3 multi-signature (1 of 2 so far)"));
        request.sign(&holders[0]).unwrap();
        let tx = request.finish().unwrap();
        let mut state = funded(&p, key.address());
        assert_eq!(apply_tx(&mut state, &tx, &p, 1), Ok(body.fee));
        // A third signature is not needed and does no harm: the finished transaction carries two.
        request.sign(&holders[1]).unwrap();
        let again = request.finish().unwrap();
        assert_eq!(apply_tx(&mut funded(&p, key.address()), &again, &p, 1), Ok(body.fee));
    }

    #[test]
    fn a_file_that_was_altered_does_not_produce_a_transaction() {
        let p = ChainParams::dev(1_800_000_000);
        let holders = secrets(2);
        let key: AccountKey = holders[0].public_key().unwrap().into();
        let body = payment(&p, &key, b"");
        let mut request = Request::new("ab", "ep", &body, &key, true);
        request.sign(&holders[0]).unwrap();

        // The amount changed after signing.
        let mut richer = body.clone();
        if let TxAction::Transfer { amount, .. } = &mut richer.action {
            *amount = 90 * COIN;
        }
        let mut altered = request.clone();
        altered.body = hex_of(|w| richer.encode(w));
        assert!(altered.finish().unwrap_err().contains("not valid for this transaction"));
        // Another key put in place of the account's.
        let mut other_key = request.clone();
        other_key.key = hex_of(|w| AccountKey::from(holders[1].public_key().unwrap()).encode(w));
        assert!(other_key.parts().unwrap_err().contains("not the key of the sending account"));
        // The file says one network, the transaction another.
        let mut other_network = request.clone();
        other_network.chain_id += 1;
        assert!(other_network.describe().is_err());
        // Rubbish after the body.
        let mut longer = request.clone();
        longer.body.push_str("00");
        assert!(longer.parts().is_err());
        assert!(request.finish().is_ok());
    }

    #[test]
    fn an_account_is_handed_to_a_group_with_signatures_from_both_sides() {
        let p = ChainParams::dev(1_800_000_000);
        let owner = &secrets(1)[0];
        let holders = secrets(3);
        let old: AccountKey = owner.public_key().unwrap().into();
        let new: AccountKey = MultiKey::new(2, holders.iter().map(|s| s.public_key().unwrap()).collect()).unwrap().into();
        let mut body = TxBody { chain_id: p.chain_id, from: old.address(), nonce: 0, fee: 0, valid_until: None, action: TxAction::RotateKey { new_key: new.clone() } };
        body.fee = p.min_fee_per_byte * signed_len(&body, &old, true) as u64;
        let mut request = Request::new("ab", "ep", &body, &old, true);
        assert!(request.describe().unwrap().contains("2-of-3 multi-signature"));
        assert_eq!(request.sign(owner).unwrap(), vec!["a holder of the account's key"]);
        assert!(request.finish().unwrap_err().contains("0 of 2 needed new-key signatures"));
        assert_eq!(request.sign(&holders[0]).unwrap(), vec!["a holder of the new key"]);
        request.sign(&holders[1]).unwrap();
        let tx = request.finish().unwrap();
        let mut state = funded(&p, old.address());
        assert_eq!(apply_tx(&mut state, &tx, &p, 1), Ok(body.fee));
        assert_eq!(state.account(&old.address()).key.as_deref(), Some(&new));
    }

    #[test]
    fn public_keys_are_written_and_read_as_text() {
        let key = secrets(1)[0].public_key().unwrap();
        assert_eq!(parse_public_key(&public_key_text(&key)).unwrap(), key);
        assert!(parse_public_key("ml-dsa-65:00").is_err());
        assert!(parse_public_key("nonsense").is_err());
    }
}
