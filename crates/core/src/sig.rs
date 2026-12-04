//! Signature schemes and addresses.
//!
//! Every account names the scheme its key uses, so the chain is not tied to
//! one algorithm: if a scheme is ever weakened, accounts rotate to another
//! one without changing address (see `TxAction::RotateKey`).
//!
//! | id | scheme                  | public key | signature | basis                    |
//! |----|-------------------------|-----------:|----------:|--------------------------|
//! | 1  | Ed25519 + ML-DSA-65     |       1984 |      3373 | lattice AND elliptic curve |
//! | 2  | ML-DSA-65 (FIPS 204)    |       1952 |      3309 | lattice, NIST category 3 |
//! | 3  | ML-DSA-87 (FIPS 204)    |       2592 |      4627 | lattice, NIST category 5 |
//! | 4  | SLH-DSA-SHAKE-192s (FIPS 205) |   48 |     16224 | hash only, category 3    |
//! | 5  | SLH-DSA-SHAKE-256s (FIPS 205) |   64 |     29792 | hash only, category 5    |
//!
//! Scheme 1 is the default. Both component signatures must verify, so it stays
//! secure against a quantum attacker (who breaks only Ed25519) and against an
//! unexpected classical break of the much younger lattice scheme (which would
//! break only ML-DSA).
//!
//! ML-DSA and Ed25519 come from AWS-LC (`aws-lc-rs`). SLH-DSA comes from the
//! RustCrypto `slh-dsa` crate, which has not been independently audited; the
//! tests cross-check it against known-answer vectors.

use crate::codec::{DecodeError, Reader, Writer, from_hex, to_hex};
use crate::hash::{Hash32, tagged};
use aws_lc_rs::signature::{
    self as awssig, Ed25519KeyPair, KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm, UnparsedPublicKey,
};
use slh_dsa::{ParameterSet, Shake192s, Shake256s};
use std::fmt;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    UnknownScheme,
    BadKeyLength,
    BadKey,
    Rng,
    SigningFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CryptoError::UnknownScheme => "unknown signature scheme",
            CryptoError::BadKeyLength => "key has the wrong length for its scheme",
            CryptoError::BadKey => "key was rejected",
            CryptoError::Rng => "system random number generator failed",
            CryptoError::SigningFailed => "signing failed",
        };
        f.write_str(s)
    }
}

impl std::error::Error for CryptoError {}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(u8)]
pub enum Scheme {
    HybridEd25519MlDsa65 = 1,
    MlDsa65 = 2,
    MlDsa87 = 3,
    SlhDsaShake192s = 4,
    SlhDsaShake256s = 5,
}

const ED_PK: usize = 32;
const ED_SIG: usize = 64;
const ED_SEED: usize = 32;
const MLDSA_SEED: usize = 32;
const MLDSA65_PK: usize = 1952;
const MLDSA65_SIG: usize = 3309;
const MLDSA87_PK: usize = 2592;
const MLDSA87_SIG: usize = 4627;

impl Scheme {
    pub const DEFAULT: Scheme = Scheme::HybridEd25519MlDsa65;

    pub const ALL: [Scheme; 5] = [
        Scheme::HybridEd25519MlDsa65,
        Scheme::MlDsa65,
        Scheme::MlDsa87,
        Scheme::SlhDsaShake192s,
        Scheme::SlhDsaShake256s,
    ];

    pub fn id(self) -> u8 {
        self as u8
    }

    pub fn from_id(id: u8) -> Option<Scheme> {
        Scheme::ALL.into_iter().find(|s| s.id() == id)
    }

    pub fn name(self) -> &'static str {
        match self {
            Scheme::HybridEd25519MlDsa65 => "hybrid-ed25519-ml-dsa-65",
            Scheme::MlDsa65 => "ml-dsa-65",
            Scheme::MlDsa87 => "ml-dsa-87",
            Scheme::SlhDsaShake192s => "slh-dsa-shake-192s",
            Scheme::SlhDsaShake256s => "slh-dsa-shake-256s",
        }
    }

    pub fn from_name(name: &str) -> Option<Scheme> {
        Scheme::ALL.into_iter().find(|s| s.name() == name)
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Scheme::HybridEd25519MlDsa65 => ED_PK + MLDSA65_PK,
            Scheme::MlDsa65 => MLDSA65_PK,
            Scheme::MlDsa87 => MLDSA87_PK,
            Scheme::SlhDsaShake192s => 48,
            Scheme::SlhDsaShake256s => 64,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Scheme::HybridEd25519MlDsa65 => ED_SIG + MLDSA65_SIG,
            Scheme::MlDsa65 => MLDSA65_SIG,
            Scheme::MlDsa87 => MLDSA87_SIG,
            Scheme::SlhDsaShake192s => 16224,
            Scheme::SlhDsaShake256s => 29792,
        }
    }

    /// Bytes of seed a key of this scheme is generated from; see
    /// [`SecretKey::from_seed`].
    pub const fn seed_len(self) -> usize {
        match self {
            Scheme::HybridEd25519MlDsa65 => ED_SEED + MLDSA_SEED,
            Scheme::MlDsa65 | Scheme::MlDsa87 => MLDSA_SEED,
            Scheme::SlhDsaShake192s => 72,
            Scheme::SlhDsaShake256s => 96,
        }
    }

    /// Length of the stored secret: seeds for Ed25519 and ML-DSA, the full
    /// FIPS 205 private key for SLH-DSA.
    pub const fn secret_len(self) -> usize {
        match self {
            Scheme::HybridEd25519MlDsa65 => ED_SEED + MLDSA_SEED,
            Scheme::MlDsa65 | Scheme::MlDsa87 => MLDSA_SEED,
            Scheme::SlhDsaShake192s => 96,
            Scheme::SlhDsaShake256s => 128,
        }
    }
}

/// Largest public key and signature of any scheme; decoders use these as bounds.
pub const MAX_PUBLIC_KEY_LEN: usize = 2592;
pub const MAX_SIGNATURE_LEN: usize = 29792;

/// What a signature is for. Signed into the message so a signature made for
/// one purpose is never valid for another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Domain {
    /// Authorises a transaction; the payload is the encoded transaction body.
    Transaction = 1,
    /// Proves possession of the new key in a key rotation.
    RotationProof = 2,
    /// Authenticates a peer-to-peer handshake transcript.
    PeerAuth = 3,
}

const SIG_PREFIX: &[u8; 15] = b"eonproof-sig-v1";

/// The exact bytes handed to the signature primitive: a fixed prefix, the
/// scheme, the purpose, then the payload itself.
///
/// The payload is signed in full rather than as a 32-byte hash. A signature
/// over a hash is only as strong as that hash's collision resistance; signing
/// the data lets each scheme apply its own, stronger message binding (ML-DSA
/// hashes the message together with the public key to 512 bits, and SLH-DSA
/// uses a randomised message hash that collisions do not defeat).
fn message(scheme: Scheme, domain: Domain, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_PREFIX.len() + 2 + payload.len());
    m.extend_from_slice(SIG_PREFIX);
    m.push(scheme.id());
    m.push(domain as u8);
    m.extend_from_slice(payload);
    m
}

fn random(len: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut v = Zeroizing::new(vec![0u8; len]);
    aws_lc_rs::rand::fill(&mut v).map_err(|_| CryptoError::Rng)?;
    Ok(v)
}

// ---------------------------------------------------------------- public keys

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    scheme: Scheme,
    bytes: Vec<u8>,
}

impl PublicKey {
    pub fn new(scheme: Scheme, bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() != scheme.public_key_len() {
            return Err(CryptoError::BadKeyLength);
        }
        Ok(PublicKey { scheme, bytes })
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The address this key controls when it is an account's first key.
    pub fn address(&self) -> Address {
        Address(tagged("eonproof/address", &[&[self.scheme.id()], &self.bytes]).0)
    }

    /// Commitment to the key, used in the state tree.
    pub fn digest(&self) -> Hash32 {
        tagged("eonproof/public-key", &[&[self.scheme.id()], &self.bytes])
    }

    pub fn encode(&self, w: &mut Writer) {
        w.u8(self.scheme.id()).fixed(&self.bytes);
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let scheme = Scheme::from_id(r.u8()?).ok_or(DecodeError::Invalid("unknown signature scheme"))?;
        let bytes = r.take(scheme.public_key_len())?.to_vec();
        Ok(PublicKey { scheme, bytes })
    }

    pub fn encoded_len(&self) -> usize {
        1 + self.bytes.len()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({}, {})", self.scheme.name(), self.address())
    }
}

/// Verifies `sig` over `(domain, payload)`. Never panics; any malformed input is
/// simply an invalid signature.
pub fn verify(pk: &PublicKey, domain: Domain, payload: impl AsRef<[u8]>, sig: &[u8]) -> bool {
    if sig.len() != pk.scheme.signature_len() {
        return false;
    }
    let msg = message(pk.scheme, domain, payload.as_ref());
    match pk.scheme {
        Scheme::HybridEd25519MlDsa65 => {
            let (ed_pk, ml_pk) = pk.bytes.split_at(ED_PK);
            let (ed_sig, ml_sig) = sig.split_at(ED_SIG);
            // Evaluate both halves unconditionally; both must hold.
            let ed_ok = UnparsedPublicKey::new(&awssig::ED25519, ed_pk).verify(&msg, ed_sig).is_ok();
            let ml_ok = ml_dsa_verify(&awssig::ML_DSA_65, ml_pk, &msg, ml_sig);
            ed_ok & ml_ok
        }
        Scheme::MlDsa65 => ml_dsa_verify(&awssig::ML_DSA_65, &pk.bytes, &msg, sig),
        Scheme::MlDsa87 => ml_dsa_verify(&awssig::ML_DSA_87, &pk.bytes, &msg, sig),
        Scheme::SlhDsaShake192s => slh_verify::<Shake192s>(&pk.bytes, &msg, sig),
        Scheme::SlhDsaShake256s => slh_verify::<Shake256s>(&pk.bytes, &msg, sig),
    }
}

fn ml_dsa_verify(alg: &'static PqdsaVerificationAlgorithm, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(alg, pk).verify(msg, sig).is_ok()
}

fn slh_verify<P: ParameterSet>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, &[], &sig).is_ok()
}

// ---------------------------------------------------------------- secret keys

pub struct SecretKey {
    scheme: Scheme,
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretKey {
    pub fn generate(scheme: Scheme) -> Result<Self, CryptoError> {
        Self::from_seed(scheme, &random(scheme.seed_len())?)
    }

    /// Deterministic key generation: the same seed always gives the same key.
    ///
    /// Each scheme's standard defines key generation from seed bytes (RFC 8032
    /// for Ed25519, `ML-DSA.KeyGen_internal` in FIPS 204, `slh_keygen_internal`
    /// in FIPS 205), so this mapping does not depend on the library used. A
    /// wallet that derives `seed` from a recovery phrase can rebuild its keys
    /// from the phrase alone; changing this mapping would strand such wallets.
    pub fn from_seed(scheme: Scheme, seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != scheme.seed_len() {
            return Err(CryptoError::BadKeyLength);
        }
        let bytes = match scheme {
            Scheme::HybridEd25519MlDsa65 | Scheme::MlDsa65 | Scheme::MlDsa87 => Zeroizing::new(seed.to_vec()),
            Scheme::SlhDsaShake192s => slh_from_seed::<Shake192s>(seed),
            Scheme::SlhDsaShake256s => slh_from_seed::<Shake256s>(seed),
        };
        Self::from_bytes(scheme, &bytes)
    }

    pub fn from_bytes(scheme: Scheme, bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != scheme.secret_len() {
            return Err(CryptoError::BadKeyLength);
        }
        let sk = SecretKey { scheme, bytes: Zeroizing::new(bytes.to_vec()) };
        sk.public_key()?; // reject secrets the primitives will not accept
        Ok(sk)
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The secret material. Handle with care: whoever has these bytes controls the account.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn public_key(&self) -> Result<PublicKey, CryptoError> {
        let bytes = match self.scheme {
            Scheme::HybridEd25519MlDsa65 => {
                let (ed_seed, ml_seed) = self.bytes.split_at(ED_SEED);
                let mut pk = ed_keypair(ed_seed)?.public_key().as_ref().to_vec();
                pk.extend_from_slice(ml_dsa_keypair(&awssig::ML_DSA_65_SIGNING, ml_seed)?.public_key().as_ref());
                pk
            }
            Scheme::MlDsa65 => ml_dsa_keypair(&awssig::ML_DSA_65_SIGNING, &self.bytes)?.public_key().as_ref().to_vec(),
            Scheme::MlDsa87 => ml_dsa_keypair(&awssig::ML_DSA_87_SIGNING, &self.bytes)?.public_key().as_ref().to_vec(),
            Scheme::SlhDsaShake192s => slh_public::<Shake192s>(&self.bytes)?,
            Scheme::SlhDsaShake256s => slh_public::<Shake256s>(&self.bytes)?,
        };
        PublicKey::new(self.scheme, bytes)
    }

    pub fn sign(&self, domain: Domain, payload: impl AsRef<[u8]>) -> Result<Vec<u8>, CryptoError> {
        let msg = message(self.scheme, domain, payload.as_ref());
        let sig = match self.scheme {
            Scheme::HybridEd25519MlDsa65 => {
                let (ed_seed, ml_seed) = self.bytes.split_at(ED_SEED);
                let mut sig = ed_keypair(ed_seed)?.try_sign(&msg).map_err(|_| CryptoError::SigningFailed)?.as_ref().to_vec();
                sig.extend_from_slice(&ml_dsa_sign(&awssig::ML_DSA_65_SIGNING, ml_seed, &msg)?);
                sig
            }
            Scheme::MlDsa65 => ml_dsa_sign(&awssig::ML_DSA_65_SIGNING, &self.bytes, &msg)?,
            Scheme::MlDsa87 => ml_dsa_sign(&awssig::ML_DSA_87_SIGNING, &self.bytes, &msg)?,
            Scheme::SlhDsaShake192s => slh_sign::<Shake192s>(&self.bytes, &msg)?,
            Scheme::SlhDsaShake256s => slh_sign::<Shake256s>(&self.bytes, &msg)?,
        };
        if sig.len() != self.scheme.signature_len() {
            return Err(CryptoError::SigningFailed);
        }
        Ok(sig)
    }
}

fn ed_keypair(seed: &[u8]) -> Result<Ed25519KeyPair, CryptoError> {
    Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| CryptoError::BadKey)
}

fn ml_dsa_keypair(alg: &'static PqdsaSigningAlgorithm, seed: &[u8]) -> Result<PqdsaKeyPair, CryptoError> {
    PqdsaKeyPair::from_seed(alg, seed).map_err(|_| CryptoError::BadKey)
}

fn ml_dsa_sign(alg: &'static PqdsaSigningAlgorithm, seed: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let kp = ml_dsa_keypair(alg, seed)?;
    let mut sig = vec![0u8; alg.signature_len()];
    let n = kp.sign(msg, &mut sig).map_err(|_| CryptoError::SigningFailed)?;
    sig.truncate(n);
    Ok(sig)
}

/// FIPS 205 key generation from `3n` seed bytes (`SK.seed | SK.prf |
/// PK.seed`); returns the `4n`-byte private key.
fn slh_from_seed<P: ParameterSet>(seed: &[u8]) -> Zeroizing<Vec<u8>> {
    let n = seed.len() / 3;
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..]);
    let bytes = Zeroizing::new(sk.to_bytes());
    Zeroizing::new(bytes.to_vec())
}

/// Parses a FIPS 205 private key (`SK.seed | SK.prf | PK.seed | PK.root`,
/// each `n` bytes) and checks that the stored public half is the one the secret
/// half actually generates. Without this check a damaged key file would load
/// and yield an address that nothing can ever sign for.
fn slh_signing_key<P: ParameterSet>(sk: &[u8]) -> Result<slh_dsa::SigningKey<P>, CryptoError> {
    let key = slh_dsa::SigningKey::<P>::try_from(sk).map_err(|_| CryptoError::BadKey)?;
    let n = sk.len() / 4;
    let regenerated = slh_dsa::SigningKey::<P>::slh_keygen_internal(&sk[..n], &sk[n..2 * n], &sk[2 * n..3 * n]);
    let (stored, expected): (&slh_dsa::VerifyingKey<P>, &slh_dsa::VerifyingKey<P>) = (key.as_ref(), regenerated.as_ref());
    if stored.to_bytes() != expected.to_bytes() {
        return Err(CryptoError::BadKey);
    }
    Ok(key)
}

fn slh_public<P: ParameterSet>(sk: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let sk = slh_signing_key::<P>(sk)?;
    let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
    Ok(vk.to_bytes().to_vec())
}

fn slh_sign<P: ParameterSet>(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let n = sk.len() / 4;
    let sk = slh_signing_key::<P>(sk)?;
    // Hedged signing: fresh randomness is mixed in, as FIPS 205 recommends.
    let rnd = random(n)?;
    let sig = sk.try_sign_with_context(msg, &[], Some(&rnd)).map_err(|_| CryptoError::SigningFailed)?;
    Ok(sig.to_bytes().to_vec())
}

// ------------------------------------------------------------------ addresses

/// A 32-byte account identifier: the hash of the account's first public key.
///
/// Addresses are deliberately not truncated to 20 bytes. A 160-bit hash gives
/// only about 80 bits of collision resistance classically and less against a
/// quantum attacker; 256 bits keeps a comfortable margin.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub [u8; 32]);

const ADDRESS_PREFIX: &str = "ep";

impl Address {
    fn checksum(&self) -> [u8; 4] {
        let h = tagged("eonproof/address-checksum", &[&self.0]);
        [h.0[0], h.0[1], h.0[2], h.0[3]]
    }

    /// Parses the text form: `ep`, 64 hex digits, then an 8-digit checksum that
    /// catches typos before funds are sent to a mistyped address.
    pub fn parse(s: &str) -> Result<Address, DecodeError> {
        let rest = s.strip_prefix(ADDRESS_PREFIX).ok_or(DecodeError::Invalid("address must start with 'ep'"))?;
        if rest.len() != 72 || !rest.is_ascii() {
            return Err(DecodeError::Invalid("address has the wrong length"));
        }
        if rest.bytes().any(|c| c.is_ascii_uppercase()) {
            return Err(DecodeError::Invalid("address must be lowercase"));
        }
        let body: [u8; 32] = from_hex(&rest[..64])?.try_into().map_err(|_| DecodeError::Invalid("address"))?;
        let addr = Address(body);
        if from_hex(&rest[64..])? != addr.checksum() {
            return Err(DecodeError::Invalid("address checksum mismatch"));
        }
        Ok(addr)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ADDRESS_PREFIX}{}{}", to_hex(&self.0), to_hex(&self.checksum()))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(n: u8) -> Hash32 {
        tagged("test", &[&[n]])
    }

    #[test]
    fn declared_lengths_match_the_primitives() {
        for scheme in Scheme::ALL {
            let sk = SecretKey::generate(scheme).unwrap();
            assert_eq!(sk.expose_bytes().len(), scheme.secret_len(), "{}", scheme.name());
            let pk = sk.public_key().unwrap();
            assert_eq!(pk.as_bytes().len(), scheme.public_key_len(), "{}", scheme.name());
            let sig = sk.sign(Domain::Transaction, &digest(1)).unwrap();
            assert_eq!(sig.len(), scheme.signature_len(), "{}", scheme.name());
            assert!(scheme.public_key_len() <= MAX_PUBLIC_KEY_LEN);
            assert!(scheme.signature_len() <= MAX_SIGNATURE_LEN);
            assert_eq!(Scheme::from_id(scheme.id()), Some(scheme));
            assert_eq!(Scheme::from_name(scheme.name()), Some(scheme));
        }
        assert_eq!(Scheme::from_id(0), None);
        assert_eq!(Scheme::from_id(6), None);
    }

    #[test]
    fn sign_verify_and_reject_everything_else() {
        for scheme in Scheme::ALL {
            let sk = SecretKey::generate(scheme).unwrap();
            let pk = sk.public_key().unwrap();
            let other = SecretKey::generate(scheme).unwrap().public_key().unwrap();
            let sig = sk.sign(Domain::Transaction, &digest(1)).unwrap();
            let name = scheme.name();

            assert!(verify(&pk, Domain::Transaction, &digest(1), &sig), "{name}: valid");
            assert!(!verify(&pk, Domain::Transaction, &digest(2), &sig), "{name}: other message");
            assert!(!verify(&pk, Domain::RotationProof, &digest(1), &sig), "{name}: other domain");
            assert!(!verify(&other, Domain::Transaction, &digest(1), &sig), "{name}: other key");
            assert!(!verify(&pk, Domain::Transaction, &digest(1), &sig[..sig.len() - 1]), "{name}: short");
            assert!(!verify(&pk, Domain::Transaction, &digest(1), &[]), "{name}: empty");
            let mut long = sig.clone();
            long.push(0);
            assert!(!verify(&pk, Domain::Transaction, &digest(1), &long), "{name}: long");

            // Flip one bit at several positions across the signature.
            let step = (sig.len() / 16).max(1);
            for i in (0..sig.len()).step_by(step) {
                let mut bad = sig.clone();
                bad[i] ^= 0x01;
                assert!(!verify(&pk, Domain::Transaction, &digest(1), &bad), "{name}: bit flip at {i}");
            }
        }
    }

    #[test]
    fn hybrid_needs_both_halves() {
        let sk = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
        let pk = sk.public_key().unwrap();
        let d = digest(9);
        let sig = sk.sign(Domain::Transaction, &d).unwrap();
        assert!(verify(&pk, Domain::Transaction, &d, &sig));

        // A valid ML-DSA half with a broken Ed25519 half, and the reverse.
        let mut bad_ed = sig.clone();
        bad_ed[10] ^= 0xff;
        assert!(!verify(&pk, Domain::Transaction, &d, &bad_ed));
        let mut bad_ml = sig.clone();
        bad_ml[ED_SIG + 100] ^= 0xff;
        assert!(!verify(&pk, Domain::Transaction, &d, &bad_ml));

        // The ML-DSA half cannot be lifted out and replayed as a plain ML-DSA-65
        // signature, because the scheme id is part of the signed message.
        let ml_only = PublicKey::new(Scheme::MlDsa65, pk.as_bytes()[ED_PK..].to_vec()).unwrap();
        assert!(!verify(&ml_only, Domain::Transaction, &d, &sig[ED_SIG..]));
    }

    #[test]
    fn keys_are_deterministic_from_secret_bytes() {
        for scheme in Scheme::ALL {
            let sk = SecretKey::generate(scheme).unwrap();
            let again = SecretKey::from_bytes(scheme, sk.expose_bytes()).unwrap();
            assert_eq!(sk.public_key().unwrap(), again.public_key().unwrap());
            assert!(SecretKey::from_bytes(scheme, &sk.expose_bytes()[1..]).is_err());
        }
    }

    #[test]
    fn public_key_codec() {
        for scheme in Scheme::ALL {
            let pk = SecretKey::generate(scheme).unwrap().public_key().unwrap();
            let mut w = Writer::new();
            pk.encode(&mut w);
            let bytes = w.finish();
            assert_eq!(bytes.len(), pk.encoded_len());
            let mut r = Reader::new(&bytes);
            assert_eq!(PublicKey::decode(&mut r).unwrap(), pk);
            r.finish().unwrap();
            assert!(PublicKey::decode(&mut Reader::new(&bytes[..bytes.len() - 1])).is_err());
        }
        assert!(PublicKey::decode(&mut Reader::new(&[99, 0, 0])).is_err());
        assert!(PublicKey::new(Scheme::MlDsa65, vec![0; 10]).is_err());
    }

    #[test]
    fn address_text_form() {
        let pk = SecretKey::generate(Scheme::MlDsa65).unwrap().public_key().unwrap();
        let addr = pk.address();
        let text = addr.to_string();
        assert_eq!(text.len(), 74);
        assert_eq!(Address::parse(&text).unwrap(), addr);

        // Any single-character typo is caught.
        let mut chars: Vec<char> = text.chars().collect();
        chars[20] = if chars[20] == '0' { '1' } else { '0' };
        let typo: String = chars.into_iter().collect();
        assert!(Address::parse(&typo).is_err());
        assert!(Address::parse(&text.to_uppercase()).is_err());
        assert!(Address::parse(&text[2..]).is_err());
        assert!(Address::parse("ep").is_err());

        // The prefix is fixed: the same digits under any other prefix are refused.
        assert!(text.starts_with("ep"));
        for other in ["pq", "EP", "eq", "0x", "e"] {
            assert!(Address::parse(&format!("{other}{}", &text[2..])).is_err(), "prefix {other:?} was accepted");
        }

        // Same key bytes under a different scheme id give a different address.
        let a = tagged("eonproof/address", &[&[2], pk.as_bytes()]);
        let b = tagged("eonproof/address", &[&[3], pk.as_bytes()]);
        assert_ne!(a, b);
    }

    /// Cross-check our ML-DSA (AWS-LC) against an independent implementation
    /// (RustCrypto `ml-dsa`): same seed must give the same public key, and each
    /// must accept the other's signatures.
    #[test]
    fn ml_dsa_agrees_with_independent_implementation() {
        use ml_dsa::signature::{Keypair, Signer, Verifier};
        use ml_dsa::{MlDsa65, SigningKey};

        let sk = SecretKey::generate(Scheme::MlDsa65).unwrap();
        let pk = sk.public_key().unwrap();
        let seed: [u8; 32] = sk.expose_bytes().try_into().unwrap();
        let theirs = SigningKey::<MlDsa65>::from_seed(&seed.into());
        assert_eq!(theirs.verifying_key().encode().as_slice(), pk.as_bytes());

        let d = digest(42);
        let msg = message(Scheme::MlDsa65, Domain::Transaction, d.as_ref());

        let ours = sk.sign(Domain::Transaction, &d).unwrap();
        let parsed = ml_dsa::Signature::<MlDsa65>::try_from(ours.as_slice()).unwrap();
        assert!(theirs.verifying_key().verify(&msg, &parsed).is_ok());

        let their_sig = theirs.sign(&msg);
        assert!(verify(&pk, Domain::Transaction, &d, their_sig.encode().as_slice()));
    }
}
