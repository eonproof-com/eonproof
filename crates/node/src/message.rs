//! Messages signed with an account's key: proof that whoever wrote some text
//! holds an address, without sending a transaction. An exchange shows it
//! holds its reserves this way; a person shows an address is theirs.
//!
//! The signature is made under its own purpose (`Domain::Message`), so a
//! signed message can never pass for a transaction, and no text someone is
//! talked into signing can move coins.

use crate::offline::{parse_public_key, public_key_text};
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::sig::{Address, Domain, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use std::path::Path;

const FORMAT: &str = "eonproof-signed-message-1";

/// Longest message that can be signed, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 2000;

/// A message, who signed it and the signature: everything needed to check it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignedMessage {
    pub format: String,
    /// How the address below is written (`ep`, or `tep` on the testnet).
    pub address_prefix: String,
    pub address: String,
    pub message: String,
    /// The key that signed, as `scheme:hex`. An address is a hash of its
    /// key, so the key has to come along for anyone to check the signature.
    pub key: String,
    pub signature: String,
}

/// What is signed: the address the message speaks for, then the message.
fn payload(address: &Address, message: &str) -> Vec<u8> {
    let mut bytes = address.0.to_vec();
    bytes.extend_from_slice(message.as_bytes());
    bytes
}

fn check_text(message: &str) -> Result<(), String> {
    if message.is_empty() {
        return Err("the message is empty".into());
    }
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(format!("the message is {} bytes; the most that can be signed is {MAX_MESSAGE_BYTES}", message.len()));
    }
    if message.chars().any(|c| c.is_control() && c != '\n') {
        return Err("the message has characters that cannot be shown; only plain text and line breaks can be signed".into());
    }
    Ok(())
}

/// How a signed message stands with the account it speaks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Standing {
    /// The key is the one the address was made from.
    FirstKey,
    /// The key is not the one the address was made from. The account may have
    /// moved to it since: only the chain can say (see `key_digest`).
    OtherKey,
}

/// What a sound signature shows about who controls the account, once the
/// chain has been asked (or could not be).
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The chain says the account answers to the key that signed.
    HoldsItNow,
    /// The key is the address's own and the chain says the account never sent anything.
    HoldsItUnused,
    /// The key is the address's own; nobody asked the chain whether it was changed since.
    HeldItAtFirst,
    /// The chain says the account answers to another key now.
    NoLongerHolds,
    /// The key is not the address's own and nothing shows the account moved to it.
    NotItsKey,
}

impl Verdict {
    pub fn good(&self) -> bool {
        matches!(self, Verdict::HoldsItNow | Verdict::HoldsItUnused | Verdict::HeldItAtFirst)
    }
}

impl SignedMessage {
    /// Reads a signed message from its text.
    pub fn parse(text: &str) -> Result<SignedMessage, String> {
        let signed: SignedMessage = serde_json::from_str(text.trim()).map_err(|_| "This is not a signed message. It starts with { and ends with }; paste all of it.".to_string())?;
        if signed.format != FORMAT {
            return Err(format!("This signed message is in a format this version does not know ({}).", signed.format));
        }
        Ok(signed)
    }

    /// Weighs a sound signature against what the chain says. `on_chain` is
    /// `None` if nobody asked, `Some(None)` if the account has no key
    /// registered, and otherwise the digest of the key it answers to.
    pub fn judge(&self, standing: &Standing, on_chain: Option<Option<&str>>) -> Result<Verdict, String> {
        let mine = self.public_key()?.digest().to_string();
        Ok(match (standing, on_chain) {
            (_, Some(Some(now))) if now == mine => Verdict::HoldsItNow,
            (_, Some(Some(_))) => Verdict::NoLongerHolds,
            (Standing::FirstKey, Some(None)) => Verdict::HoldsItUnused,
            (Standing::FirstKey, None) => Verdict::HeldItAtFirst,
            (Standing::OtherKey, _) => Verdict::NotItsKey,
        })
    }

    /// Signs `message` as the holder of `address`. `prefix` is how the network writes addresses.
    pub fn sign(key: &SecretKey, address: Address, prefix: &str, message: &str) -> Result<SignedMessage, String> {
        check_text(message)?;
        let public = key.public_key().map_err(|e| e.to_string())?;
        let signature = key.sign(Domain::Message, payload(&address, message)).map_err(|e| e.to_string())?;
        Ok(SignedMessage {
            format: FORMAT.into(),
            address_prefix: prefix.into(),
            address: address.with_prefix(prefix),
            message: message.into(),
            key: public_key_text(&public),
            signature: to_hex(&signature),
        })
    }

    pub fn load(path: &Path) -> Result<SignedMessage, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let signed: SignedMessage = serde_json::from_str(&text).map_err(|e| format!("{} is not a signed message: {e}", path.display()))?;
        if signed.format != FORMAT {
            return Err(format!("{} is in a format this version does not know ({})", path.display(), signed.format));
        }
        Ok(signed)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// The address this message speaks for, whatever prefix it was written with.
    pub fn signer(&self) -> Result<Address, String> {
        let hex = self.address.strip_prefix(self.address_prefix.as_str()).ok_or("the address does not start with the prefix the file names")?;
        Address::parse_stored(&format!("ep{hex}")).map_err(|e| format!("the address in the file is not valid: {e}"))
    }

    pub fn public_key(&self) -> Result<PublicKey, String> {
        parse_public_key(&self.key)
    }

    /// Checks the signature. `Ok` says the holder of the key in the file
    /// signed exactly this message for exactly this address; the `Standing`
    /// says whether that key is the address's own.
    pub fn verify(&self) -> Result<Standing, String> {
        check_text(&self.message)?;
        let address = self.signer()?;
        let key = self.public_key()?;
        let signature = from_hex(&self.signature).map_err(|_| "the signature is not valid hex")?;
        if !eonproof_core::sig::verify(&key, Domain::Message, payload(&address, &self.message), &signature) {
            return Err("the signature does not match: the message, the address or the signature was changed, or it was never signed".into());
        }
        Ok(if key.address() == address { Standing::FirstKey } else { Standing::OtherKey })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eonproof_core::sig::Scheme;

    fn signed(message: &str) -> (SecretKey, SignedMessage) {
        let key = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
        let address = key.public_key().unwrap().address();
        let signed = SignedMessage::sign(&key, address, "ep", message).unwrap();
        (key, signed)
    }

    #[test]
    fn a_signed_message_verifies_and_any_change_breaks_it() {
        let (_, good) = signed("I hold this address. 2026-12-09");
        assert_eq!(good.verify(), Ok(Standing::FirstKey));

        let mut other = good.clone();
        other.message.push('!');
        assert!(other.verify().is_err());

        let (_, stranger) = signed("I hold this address. 2026-12-09");
        let mut other = good.clone();
        other.address = stranger.address.clone();
        assert!(other.verify().is_err(), "a signature does not carry over to another address");

        let mut other = good.clone();
        other.key = stranger.key.clone();
        assert!(other.verify().is_err());

        // The same proof written for the testnet is the same proof.
        let mut testnet = good.clone();
        testnet.address_prefix = "tep".into();
        testnet.address = format!("t{}", good.address);
        assert_eq!(testnet.verify(), Ok(Standing::FirstKey));
    }

    #[test]
    fn a_key_that_is_not_the_addresss_own_is_said_to_be_so() {
        let (key, _) = signed("x");
        let (_, stranger) = signed("x");
        let theirs = stranger.signer().unwrap();
        let claim = SignedMessage::sign(&key, theirs, "ep", "this address is mine").unwrap();
        assert_eq!(claim.verify(), Ok(Standing::OtherKey));
    }

    #[test]
    fn a_message_signature_is_not_a_transaction_signature() {
        let key = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
        let public = key.public_key().unwrap();
        let bytes = payload(&public.address(), "pay everything to someone");
        let as_message = key.sign(Domain::Message, &bytes).unwrap();
        assert!(eonproof_core::sig::verify(&public, Domain::Message, &bytes, &as_message));
        assert!(!eonproof_core::sig::verify(&public, Domain::Transaction, &bytes, &as_message));
        assert!(!eonproof_core::sig::verify(&public, Domain::RotationProof, &bytes, &as_message));
    }

    #[test]
    fn only_plain_text_of_a_sensible_length_is_signed() {
        let key = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
        let address = key.public_key().unwrap().address();
        assert!(SignedMessage::sign(&key, address, "ep", "").is_err());
        assert!(SignedMessage::sign(&key, address, "ep", "bell\u{7}").is_err());
        assert!(SignedMessage::sign(&key, address, "ep", &"x".repeat(MAX_MESSAGE_BYTES + 1)).is_err());
        assert!(SignedMessage::sign(&key, address, "ep", "two\nlines").is_ok());
    }
}
