//! Encrypted, authenticated peer connections.
//!
//! Key exchange is hybrid: an X25519 Diffie-Hellman and an ML-KEM-768
//! (FIPS 203) encapsulation run side by side, and both shared secrets feed
//! one key derivation. An attacker must break both to read the traffic, so a
//! recording of today's traffic stays private against a future quantum
//! computer (which breaks only X25519) and against an unexpected flaw in
//! ML-KEM (which leaves X25519). All keys are ephemeral, giving forward
//! secrecy. After the exchange each side proves its long-term identity by
//! signing the handshake transcript with its node key, a post-quantum
//! signature, inside the encrypted channel.
//!
//! ```text
//! initiator -> responder   "PQC1" | genesis hash | X25519 public | ML-KEM-768 encapsulation key
//! responder -> initiator   X25519 public | ML-KEM-768 ciphertext
//!        both derive       HKDF-SHA512(salt = transcript hash, ikm = x25519 secret | ml-kem secret)
//! initiator, then responder, encrypted:
//!                          node public key | signature over (role, transcript hash)
//! ```
//!
//! Records are ChaCha20-Poly1305 with a 256-bit key and a counter nonce; the
//! two directions use different keys.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use aws_lc_rs::hkdf::{HKDF_SHA512, KeyType, Salt};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use eonproof_core::codec::{Reader, Writer};
use eonproof_core::hash::{Hash32, tagged};
use eonproof_core::sig::{self, Domain, MAX_SIGNATURE_LEN, PublicKey, SecretKey};
use std::fmt;
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"PQC1";
const X25519_LEN: usize = 32;
const KEM_PUBLIC_LEN: usize = 1184;
const KEM_CIPHERTEXT_LEN: usize = 1088;
const HELLO_LEN: usize = 4 + 32 + X25519_LEN + KEM_PUBLIC_LEN;
const REPLY_LEN: usize = X25519_LEN + KEM_CIPHERTEXT_LEN;
const TAG_LEN: usize = 16;

/// Largest plaintext record. Bounds the memory a peer can make us allocate.
pub const MAX_RECORD: usize = 8 * 1024 * 1024;
/// Largest record accepted before the peer has authenticated. The only record
/// sent at that point is a public key and a signature (at most about 33 KiB).
const MAX_AUTH_RECORD: usize = 48 * 1024;

#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    /// The peer is on a different network or speaks a different protocol.
    WrongNetwork,
    Crypto(&'static str),
    BadPeerSignature,
    RecordTooLarge(usize),
    /// Decryption failed: the record was tampered with or the keys differ.
    BadRecord,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Io(e) => write!(f, "connection error: {e}"),
            TransportError::WrongNetwork => write!(f, "peer is on a different network"),
            TransportError::Crypto(what) => write!(f, "handshake failed: {what}"),
            TransportError::BadPeerSignature => write!(f, "peer failed to prove its identity"),
            TransportError::RecordTooLarge(n) => write!(f, "record of {n} bytes exceeds the limit"),
            TransportError::BadRecord => write!(f, "record failed authentication"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        TransportError::Io(e)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Initiator,
    Responder,
}

struct KeyLen;
impl KeyType for KeyLen {
    fn len(&self) -> usize {
        32
    }
}

fn derive_key(prk: &aws_lc_rs::hkdf::Prk, label: &[u8]) -> Result<LessSafeKey, TransportError> {
    let mut key = Zeroizing::new([0u8; 32]);
    prk.expand(&[label], KeyLen)
        .and_then(|okm| okm.fill(&mut key[..]))
        .map_err(|_| TransportError::Crypto("key derivation"))?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key[..]).map_err(|_| TransportError::Crypto("cipher key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

/// The sending half of a secure connection.
pub struct SecureWriter<W: Write> {
    inner: W,
    key: LessSafeKey,
    counter: u64,
}

impl<W: Write> SecureWriter<W> {
    pub fn send(&mut self, plaintext: &[u8]) -> Result<(), TransportError> {
        if plaintext.len() > MAX_RECORD {
            return Err(TransportError::RecordTooLarge(plaintext.len()));
        }
        let len = (plaintext.len() + TAG_LEN) as u32;
        let header = len.to_be_bytes();
        let mut buf = Vec::with_capacity(4 + plaintext.len() + TAG_LEN);
        buf.extend_from_slice(&header);
        let mut body = plaintext.to_vec();
        // The counter never repeats under one key: a connection would need
        // 2^64 records to wrap, and we refuse to send at that point.
        let counter = self.counter;
        self.counter = counter.checked_add(1).ok_or(TransportError::Crypto("nonce exhausted"))?;
        self.key
            .seal_in_place_append_tag(nonce(counter), Aad::from(header), &mut body)
            .map_err(|_| TransportError::Crypto("encryption"))?;
        buf.extend_from_slice(&body);
        self.inner.write_all(&buf)?;
        self.inner.flush()?;
        Ok(())
    }
}

/// The receiving half of a secure connection.
pub struct SecureReader<R: Read> {
    inner: R,
    key: LessSafeKey,
    counter: u64,
}

impl<R: Read> SecureReader<R> {
    pub fn recv(&mut self) -> Result<Vec<u8>, TransportError> {
        self.recv_at_most(MAX_RECORD)
    }

    /// Receives one record whose plaintext is at most `max` bytes. The limit
    /// is enforced on the length header, before anything is allocated.
    pub fn recv_at_most(&mut self, max: usize) -> Result<Vec<u8>, TransportError> {
        let mut header = [0u8; 4];
        self.inner.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header) as usize;
        if len < TAG_LEN || len > max.min(MAX_RECORD) + TAG_LEN {
            return Err(TransportError::RecordTooLarge(len));
        }
        let mut body = vec![0u8; len];
        self.inner.read_exact(&mut body)?;
        let counter = self.counter;
        self.counter = counter.checked_add(1).ok_or(TransportError::Crypto("nonce exhausted"))?;
        let plain_len = self
            .key
            .open_in_place(nonce(counter), Aad::from(header), &mut body)
            .map_err(|_| TransportError::BadRecord)?
            .len();
        body.truncate(plain_len);
        Ok(body)
    }
}

/// Identifies a node: the hash of its long-term public key.
pub fn node_id(key: &PublicKey) -> Hash32 {
    tagged("eonproof/node-id", &[&[key.scheme().id()], key.as_bytes()])
}

fn auth_digest(role: Role, transcript: &Hash32) -> Hash32 {
    let role_byte = match role {
        Role::Initiator => b'I',
        Role::Responder => b'R',
    };
    tagged("eonproof/p2p-auth", &[&[role_byte], &transcript.0])
}

fn x25519_shared(private: EphemeralPrivateKey, peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    let peer = UnparsedPublicKey::new(&agreement::X25519, peer_public);
    agreement::agree_ephemeral(private, peer, TransportError::Crypto("x25519"), |shared| {
        Ok(Zeroizing::new(shared.to_vec()))
    })
}

/// Runs the handshake over `reader`/`writer` (the two halves of one
/// connection) and returns the encrypted channel and the peer's verified
/// long-term public key.
pub fn handshake<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    role: Role,
    identity: &SecretKey,
    genesis: &Hash32,
) -> Result<(SecureReader<R>, SecureWriter<W>, PublicKey), TransportError> {
    let rng = SystemRandom::new();
    let x_private =
        EphemeralPrivateKey::generate(&agreement::X25519, &rng).map_err(|_| TransportError::Crypto("x25519 keygen"))?;
    let x_public = x_private.compute_public_key().map_err(|_| TransportError::Crypto("x25519 public"))?;

    let mut hello = [0u8; HELLO_LEN];
    let mut reply = [0u8; REPLY_LEN];
    let x_secret;
    let kem_secret: Zeroizing<Vec<u8>>;

    match role {
        Role::Initiator => {
            let kem_private = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| TransportError::Crypto("ml-kem keygen"))?;
            let kem_public = kem_private
                .encapsulation_key()
                .and_then(|k| k.key_bytes())
                .map_err(|_| TransportError::Crypto("ml-kem public"))?;
            let mut w = Writer::new();
            w.fixed(MAGIC).fixed(&genesis.0).fixed(x_public.as_ref()).fixed(kem_public.as_ref());
            hello.copy_from_slice(&w.finish());
            writer.write_all(&hello)?;
            writer.flush()?;

            reader.read_exact(&mut reply)?;
            x_secret = x25519_shared(x_private, &reply[..X25519_LEN])?;
            let secret = kem_private
                .decapsulate(Ciphertext::from(&reply[X25519_LEN..]))
                .map_err(|_| TransportError::Crypto("ml-kem decapsulation"))?;
            kem_secret = Zeroizing::new(secret.as_ref().to_vec());
        }
        Role::Responder => {
            reader.read_exact(&mut hello)?;
            if &hello[..4] != MAGIC || hello[4..36] != genesis.0 {
                return Err(TransportError::WrongNetwork);
            }
            let peer_x = &hello[36..36 + X25519_LEN];
            let peer_kem = &hello[36 + X25519_LEN..];
            let (ciphertext, secret) = EncapsulationKey::new(&ML_KEM_768, peer_kem)
                .map_err(|_| TransportError::Crypto("ml-kem public key rejected"))?
                .encapsulate()
                .map_err(|_| TransportError::Crypto("ml-kem encapsulation"))?;
            kem_secret = Zeroizing::new(secret.as_ref().to_vec());
            let mut w = Writer::new();
            w.fixed(x_public.as_ref()).fixed(ciphertext.as_ref());
            reply.copy_from_slice(&w.finish());
            writer.write_all(&reply)?;
            writer.flush()?;
            x_secret = x25519_shared(x_private, peer_x)?;
        }
    }

    // Everything both sides sent in the clear goes into the transcript, so any
    // tampering changes the keys and the signed digest.
    let transcript = tagged("eonproof/p2p-transcript", &[&hello, &reply]);
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(&x_secret);
    ikm.extend_from_slice(&kem_secret);
    let prk = Salt::new(HKDF_SHA512, &transcript.0).extract(&ikm);
    let initiator_key = derive_key(&prk, b"eonproof p2p initiator to responder")?;
    let responder_key = derive_key(&prk, b"eonproof p2p responder to initiator")?;
    let (send_key, recv_key) = match role {
        Role::Initiator => (initiator_key, responder_key),
        Role::Responder => (responder_key, initiator_key),
    };
    let mut secure_writer = SecureWriter { inner: writer, key: send_key, counter: 0 };
    let mut secure_reader = SecureReader { inner: reader, key: recv_key, counter: 0 };

    // Each side proves its identity by signing the transcript. The initiator
    // goes first, so a responder does no signing work for a caller that has
    // not yet proved it holds a key.
    let peer_role = match role {
        Role::Initiator => Role::Responder,
        Role::Responder => Role::Initiator,
    };
    let send_auth = |writer: &mut SecureWriter<W>| -> Result<(), TransportError> {
        let my_public = identity.public_key().map_err(|_| TransportError::Crypto("identity key"))?;
        let signature = identity
            .sign(Domain::PeerAuth, auth_digest(role, &transcript))
            .map_err(|_| TransportError::Crypto("identity signature"))?;
        let mut w = Writer::new();
        my_public.encode(&mut w);
        w.var_bytes(&signature);
        writer.send(&w.finish())
    };
    let recv_auth = |reader: &mut SecureReader<R>| -> Result<PublicKey, TransportError> {
        let auth = reader.recv_at_most(MAX_AUTH_RECORD)?;
        let mut r = Reader::new(&auth);
        let peer_key = PublicKey::decode(&mut r).map_err(|_| TransportError::BadPeerSignature)?;
        let peer_sig = r.var_bytes(MAX_SIGNATURE_LEN).map_err(|_| TransportError::BadPeerSignature)?;
        r.finish().map_err(|_| TransportError::BadPeerSignature)?;
        if !sig::verify(&peer_key, Domain::PeerAuth, auth_digest(peer_role, &transcript), peer_sig) {
            return Err(TransportError::BadPeerSignature);
        }
        Ok(peer_key)
    };
    let peer_key = match role {
        Role::Initiator => {
            send_auth(&mut secure_writer)?;
            recv_auth(&mut secure_reader)?
        }
        Role::Responder => {
            let key = recv_auth(&mut secure_reader)?;
            send_auth(&mut secure_writer)?;
            key
        }
    };
    Ok((secure_reader, secure_writer, peer_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use eonproof_core::sig::Scheme;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    type Channel = (SecureReader<TcpStream>, SecureWriter<TcpStream>, PublicKey);

    fn connect(genesis_a: Hash32, genesis_b: Hash32) -> (Result<Channel, TransportError>, Result<Channel, TransportError>, PublicKey, PublicKey) {
        let (client, server) = pair();
        let id_a = SecretKey::generate(Scheme::MlDsa65).unwrap();
        let id_b = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
        let (pub_a, pub_b) = (id_a.public_key().unwrap(), id_b.public_key().unwrap());
        let t = thread::spawn(move || {
            handshake(server.try_clone().unwrap(), server, Role::Responder, &id_b, &genesis_b)
        });
        let a = handshake(client.try_clone().unwrap(), client, Role::Initiator, &id_a, &genesis_a);
        (a, t.join().unwrap(), pub_a, pub_b)
    }

    #[test]
    fn both_sides_agree_and_authenticate() {
        let g = Hash32([5; 32]);
        let (a, b, pub_a, pub_b) = connect(g, g);
        let (mut a_rx, mut a_tx, a_sees) = a.unwrap();
        let (mut b_rx, mut b_tx, b_sees) = b.unwrap();
        assert_eq!(a_sees, pub_b);
        assert_eq!(b_sees, pub_a);
        assert_ne!(node_id(&pub_a), node_id(&pub_b));

        a_tx.send(b"hello").unwrap();
        a_tx.send(&[]).unwrap();
        let big = vec![0xabu8; 300_000];
        a_tx.send(&big).unwrap();
        assert_eq!(b_rx.recv().unwrap(), b"hello");
        assert_eq!(b_rx.recv().unwrap(), b"");
        assert_eq!(b_rx.recv().unwrap(), big);
        b_tx.send(b"reply").unwrap();
        assert_eq!(a_rx.recv().unwrap(), b"reply");
        assert!(matches!(a_tx.send(&vec![0; MAX_RECORD + 1]), Err(TransportError::RecordTooLarge(_))));
    }

    #[test]
    fn different_networks_do_not_connect() {
        let (a, b, _, _) = connect(Hash32([1; 32]), Hash32([2; 32]));
        assert!(matches!(b, Err(TransportError::WrongNetwork)));
        assert!(a.is_err());
    }

    /// A relay that flips one bit in the given message of the handshake.
    fn tampering_relay(flip_in_hello: bool) -> (Result<Channel, TransportError>, Result<Channel, TransportError>) {
        let (client, relay_in) = pair();
        let (relay_out, server) = pair();
        let g = Hash32([5; 32]);
        let id_a = SecretKey::generate(Scheme::MlDsa65).unwrap();
        let id_b = SecretKey::generate(Scheme::MlDsa65).unwrap();
        // Bound the test: a stalled handshake errors out instead of hanging.
        for s in [&client, &server] {
            s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        }
        let relay = thread::spawn(move || {
            let (mut cin, mut cout) = (relay_in.try_clone().unwrap(), relay_in);
            let (mut sin, mut sout) = (relay_out.try_clone().unwrap(), relay_out);
            let mut hello = [0u8; HELLO_LEN];
            cin.read_exact(&mut hello).unwrap();
            if flip_in_hello {
                hello[100] ^= 1; // inside the ML-KEM encapsulation key
            }
            sout.write_all(&hello).unwrap();
            let mut reply = [0u8; REPLY_LEN];
            sin.read_exact(&mut reply).unwrap();
            if !flip_in_hello {
                reply[5] ^= 1; // inside the X25519 public key
            }
            cout.write_all(&reply).unwrap();
            // Pass the rest through untouched, in both directions.
            let t = thread::spawn(move || io::copy(&mut cin, &mut sout));
            let _ = io::copy(&mut sin, &mut cout);
            let _ = t.join();
        });
        let server_thread =
            thread::spawn(move || handshake(server.try_clone().unwrap(), server, Role::Responder, &id_b, &g));
        let a = handshake(client.try_clone().unwrap(), client, Role::Initiator, &id_a, &g);
        let b = server_thread.join().unwrap();
        drop(relay);
        (a, b)
    }

    #[test]
    fn tampering_with_the_key_exchange_is_detected() {
        for flip_in_hello in [true, false] {
            let (a, b) = tampering_relay(flip_in_hello);
            assert!(a.is_err(), "initiator accepted a tampered handshake (hello={flip_in_hello})");
            assert!(b.is_err(), "responder accepted a tampered handshake (hello={flip_in_hello})");
        }
    }

    fn test_key() -> LessSafeKey {
        LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &[7u8; 32]).unwrap())
    }

    fn reader(bytes: Vec<u8>) -> SecureReader<io::Cursor<Vec<u8>>> {
        SecureReader { inner: io::Cursor::new(bytes), key: test_key(), counter: 0 }
    }

    #[test]
    fn tampered_replayed_or_reordered_records_are_rejected() {
        let mut one = Vec::new();
        let mut two = Vec::new();
        {
            let mut tx = SecureWriter { inner: &mut one, key: test_key(), counter: 0 };
            tx.send(b"pay 5 coins").unwrap();
        }
        {
            let mut tx = SecureWriter { inner: &mut two, key: test_key(), counter: 1 };
            tx.send(b"pay 6 coins").unwrap();
        }
        assert!(!one.windows(5).any(|w| w == b"coins"), "payload must not appear in the clear");

        // In order: both decrypt.
        let mut rx = reader([one.clone(), two.clone()].concat());
        assert_eq!(rx.recv().unwrap(), b"pay 5 coins");
        assert_eq!(rx.recv().unwrap(), b"pay 6 coins");

        // Any flipped bit, in the length, the ciphertext or the tag, fails authentication.
        for i in 0..one.len() {
            let mut bad = one.clone();
            bad[i] ^= 0x01;
            assert!(reader(bad).recv().is_err(), "bit flip at byte {i} went unnoticed");
        }
        // Replaying a record fails: the receiver's counter has moved on.
        let mut rx = reader([one.clone(), one.clone()].concat());
        rx.recv().unwrap();
        assert!(matches!(rx.recv(), Err(TransportError::BadRecord)));
        // So does delivering records out of order, or dropping one.
        assert!(matches!(reader([two.clone(), one.clone()].concat()).recv(), Err(TransportError::BadRecord)));
        // A length header beyond the limit is refused before any allocation.
        let mut huge = one.clone();
        huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(reader(huge).recv(), Err(TransportError::RecordTooLarge(_))));
        assert!(matches!(reader(vec![0, 0, 0, 3, 1, 2, 3]).recv(), Err(TransportError::RecordTooLarge(3))));
    }
}
