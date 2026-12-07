//! Cryptography audit tests.
//!
//! Three kinds of test live here:
//!
//! * Known-answer tests against fixed vectors in `tests/vectors/`: vectors
//!   produced by OpenSSL (an implementation independent of both AWS-LC and the
//!   RustCrypto `slh-dsa` crate) and a subset of the NIST ACVP vectors.
//! * A live interoperability test that shells out to `node` (OpenSSL 3.5+).
//!   It is `#[ignore]`d because it needs Node.js on the PATH; run it with
//!   `cargo test -p eonproof-core --test audit_crypto -- --ignored`.
//! * Tests named `finding_*`, which pin down behaviour the audit reported as
//!   a finding. They assert what the code does today; when a finding is
//!   fixed the matching test is expected to fail and should be inverted.

use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::hash::{Hash32, merkle_root, tagged};
use eonproof_core::params::ChainParams;
use eonproof_core::sig::{Domain, PublicKey, Scheme, SecretKey, verify};
use eonproof_core::state::{Account, State, apply_tx};
use eonproof_core::tx::Tx;
use slh_dsa::{ParameterSet, Shake192s, Shake256s};
use std::collections::HashMap;
use std::path::PathBuf;

// ------------------------------------------------------------------ helpers

type Record = HashMap<String, String>;

/// Reads a fixture: `key = value` lines, records separated by blank lines, `#` comments.
fn load(name: &str) -> Vec<Record> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut records = Vec::new();
    let mut current = Record::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if line.trim().is_empty() {
            if !current.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            continue;
        }
        let (key, value) = line.split_once('=').unwrap_or_else(|| panic!("{name}: bad line {line:?}"));
        current.insert(key.trim().to_string(), value.trim().to_string());
    }
    if !current.is_empty() {
        records.push(current);
    }
    assert!(!records.is_empty(), "{name} holds no records");
    records
}

fn field<'a>(r: &'a Record, key: &str) -> &'a str {
    r.get(key).unwrap_or_else(|| panic!("record lacks {key:?}"))
}

fn bytes(r: &Record, key: &str) -> Vec<u8> {
    from_hex(field(r, key)).unwrap()
}

fn domain_from(byte: u8) -> Domain {
    match byte {
        1 => Domain::Transaction,
        2 => Domain::RotationProof,
        3 => Domain::PeerAuth,
        other => panic!("unknown domain {other}"),
    }
}

const DOMAINS: [Domain; 3] = [Domain::Transaction, Domain::RotationProof, Domain::PeerAuth];

/// The 49 bytes handed to the signature primitive, rebuilt independently of
/// the private `sig::message`.
fn message(scheme: Scheme, domain: Domain, digest: &Hash32) -> Vec<u8> {
    let mut m = b"eonproof-sig-v1".to_vec();
    m.push(scheme.id());
    m.push(domain as u8);
    m.extend_from_slice(&digest.0);
    assert_eq!(m.len(), 49);
    m
}

fn digest(n: u32) -> Hash32 {
    tagged("audit-test", &[&n.to_be_bytes()])
}

fn slh_det_sign<P: ParameterSet>(sk: &[u8], msg: &[u8], ctx: &[u8], rnd: Option<&[u8]>) -> Vec<u8> {
    let sk = slh_dsa::SigningKey::<P>::try_from(sk).unwrap();
    sk.try_sign_with_context(msg, ctx, rnd).unwrap().to_bytes().to_vec()
}

fn slh_raw_verify<P: ParameterSet>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

fn slh_keygen<P: ParameterSet>(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
    (sk.to_bytes().to_vec(), vk.to_bytes().to_vec())
}

// ------------------------------------------- known answers: OpenSSL vectors

const OPENSSL_FILES: [&str; 5] = [
    "openssl_hybrid_ed25519_ml_dsa_65.txt",
    "openssl_ml_dsa_65.txt",
    "openssl_ml_dsa_87.txt",
    "openssl_slh_dsa_shake_192s.txt",
    "openssl_slh_dsa_shake_256s.txt",
];

/// Every signature OpenSSL produced over our 49-byte message verifies with
/// `sig::verify`, and nothing near it does.
#[test]
fn verify_accepts_openssl_signatures() {
    let mut seen = Vec::new();
    for file in OPENSSL_FILES {
        for r in load(file) {
            let scheme = Scheme::from_id(field(&r, "scheme").parse().unwrap()).unwrap();
            let domain = domain_from(field(&r, "domain").parse().unwrap());
            let d = Hash32(bytes(&r, "digest").try_into().unwrap());
            let sig = bytes(&r, "signature");
            let pk = PublicKey::new(scheme, bytes(&r, "public")).unwrap();
            let what = format!("{file} domain {}", domain as u8);

            // The fixture's message is exactly the documented 49-byte format.
            assert_eq!(bytes(&r, "message"), message(scheme, domain, &d), "{what}");

            assert!(verify(&pk, domain, &d, &sig), "{what}: OpenSSL signature must verify");

            for other in DOMAINS {
                if other != domain {
                    assert!(!verify(&pk, other, &d, &sig), "{what}: accepted under another domain");
                }
            }
            let mut d2 = d;
            d2.0[31] ^= 1;
            assert!(!verify(&pk, domain, &d2, &sig), "{what}: accepted for another digest");

            // One flipped bit anywhere invalidates the signature. Positions are
            // spread over the whole encoding, and every one of the last 100
            // bytes (where ML-DSA keeps its hint encoding) is touched.
            let stride = (sig.len() / 211).max(1);
            let positions = (0..sig.len()).step_by(stride).chain(sig.len().saturating_sub(100)..sig.len());
            for i in positions {
                let mut bad = sig.clone();
                bad[i] ^= 1 << (i % 8);
                assert!(!verify(&pk, domain, &d, &bad), "{what}: bit flip in byte {i} accepted");
            }

            // Key generation agrees with OpenSSL: its secret gives its public key.
            let sk = SecretKey::from_bytes(scheme, &bytes(&r, "secret")).unwrap();
            assert_eq!(sk.public_key().unwrap(), pk, "{what}: key derivation differs from OpenSSL");

            // And our own signature under OpenSSL's key verifies.
            let ours = sk.sign(domain, &d).unwrap();
            assert!(verify(&pk, domain, &d, &ours), "{what}");
            assert_ne!(ours, sig, "{what}: signing should be randomised");

            // Deterministic SLH-DSA signatures must match OpenSSL byte for byte.
            if field(&r, "signer") == "openssl-cli-deterministic" {
                let msg = message(scheme, domain, &d);
                let secret = bytes(&r, "secret");
                let det = match scheme {
                    Scheme::SlhDsaShake192s => slh_det_sign::<Shake192s>(&secret, &msg, &[], None),
                    Scheme::SlhDsaShake256s => slh_det_sign::<Shake256s>(&secret, &msg, &[], None),
                    _ => panic!("deterministic vectors exist only for SLH-DSA"),
                };
                assert!(det == sig, "{what}: deterministic signature differs from OpenSSL");
                seen.push((scheme, true));
            } else {
                seen.push((scheme, false));
            }
        }
    }
    for scheme in Scheme::ALL {
        assert!(seen.iter().any(|(s, _)| *s == scheme), "no vector for {}", scheme.name());
    }
    for scheme in [Scheme::SlhDsaShake192s, Scheme::SlhDsaShake256s] {
        assert!(seen.contains(&(scheme, true)), "no deterministic vector for {}", scheme.name());
    }
}

/// The halves of an OpenSSL-made hybrid signature cannot be reused on their
/// own, swapped, or combined with a half made for a different scheme id.
#[test]
fn hybrid_halves_are_bound_to_the_hybrid_scheme() {
    let records = load("openssl_hybrid_ed25519_ml_dsa_65.txt");
    let r = &records[0];
    let domain = domain_from(field(r, "domain").parse().unwrap());
    let d = Hash32(bytes(r, "digest").try_into().unwrap());
    let sig = bytes(r, "signature");
    let public = bytes(r, "public");
    let hybrid = PublicKey::new(Scheme::HybridEd25519MlDsa65, public.clone()).unwrap();
    assert!(verify(&hybrid, domain, &d, &sig));

    // The ML-DSA half presented as a plain ML-DSA-65 signature by the same ML-DSA key.
    let ml_only = PublicKey::new(Scheme::MlDsa65, public[32..].to_vec()).unwrap();
    assert!(!verify(&ml_only, domain, &d, &sig[64..]));

    // A plain ML-DSA-65 signature by that key spliced into the hybrid slot.
    let secret = bytes(r, "secret");
    let ml_sk = SecretKey::from_bytes(Scheme::MlDsa65, &secret[32..]).unwrap();
    assert_eq!(ml_sk.public_key().unwrap(), ml_only);
    let plain = ml_sk.sign(domain, &d).unwrap();
    assert!(verify(&ml_only, domain, &d, &plain));
    let mut spliced = sig[..64].to_vec();
    spliced.extend_from_slice(&plain);
    assert!(!verify(&hybrid, domain, &d, &spliced));

    // Either half zeroed, and halves from two different messages mixed.
    let mut no_ed = sig.clone();
    no_ed[..64].fill(0);
    assert!(!verify(&hybrid, domain, &d, &no_ed));
    let mut no_ml = sig.clone();
    no_ml[64..].fill(0);
    assert!(!verify(&hybrid, domain, &d, &no_ml));
    let r2 = &records[1];
    let sig2 = bytes(r2, "signature");
    let mut mixed = sig[..64].to_vec();
    mixed.extend_from_slice(&sig2[64..]);
    assert!(!verify(&hybrid, domain, &d, &mixed));
    let mut mixed = sig2[..64].to_vec();
    mixed.extend_from_slice(&sig[64..]);
    assert!(!verify(&hybrid, domain, &d, &mixed));

    // A different Ed25519 key with the same ML-DSA key is a different hybrid key.
    let other = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap().public_key().unwrap();
    let mut swapped = other.as_bytes()[..32].to_vec();
    swapped.extend_from_slice(&public[32..]);
    let swapped = PublicKey::new(Scheme::HybridEd25519MlDsa65, swapped).unwrap();
    assert!(!verify(&swapped, domain, &d, &sig));
    assert_ne!(swapped.address(), hybrid.address());
}

// ---------------------------------------------- known answers: NIST ACVP

fn acvp_slh<P: ParameterSet>(file: &str, scheme: Scheme) {
    let (mut keygen, mut siggen, mut hedged, mut valid, mut invalid) = (0, 0, 0, 0, 0);
    for r in load(file) {
        let tc = field(&r, "tcid");
        match field(&r, "kind") {
            "keygen" => {
                let (sk, pk) = slh_keygen::<P>(&bytes(&r, "sk_seed"), &bytes(&r, "sk_prf"), &bytes(&r, "pk_seed"));
                assert_eq!(to_hex(&sk), field(&r, "secret"), "{file} tc {tc}: private key");
                assert_eq!(to_hex(&pk), field(&r, "public"), "{file} tc {tc}: public key");
                // Through the chain's own key type as well.
                let ours = SecretKey::from_bytes(scheme, &sk).unwrap();
                assert_eq!(to_hex(ours.public_key().unwrap().as_bytes()), field(&r, "public"));
                keygen += 1;
            }
            "siggen" => {
                let rnd = r.get("rnd").map(|h| from_hex(h).unwrap());
                let sig = slh_det_sign::<P>(&bytes(&r, "secret"), &bytes(&r, "message"), &bytes(&r, "context"), rnd.as_deref());
                assert!(sig == bytes(&r, "signature"), "{file} tc {tc}: signature differs from NIST's");
                assert!(slh_raw_verify::<P>(&bytes(&r, "public"), &bytes(&r, "message"), &bytes(&r, "context"), &sig));
                siggen += 1;
                // The chain signs with fresh randomness and an empty context: that exact shape.
                if rnd.is_some() && field(&r, "context").is_empty() {
                    hedged += 1;
                }
            }
            "sigver" => {
                let ok = slh_raw_verify::<P>(&bytes(&r, "public"), &bytes(&r, "message"), &bytes(&r, "context"), &bytes(&r, "signature"));
                let expect = field(&r, "expect") == "valid";
                assert_eq!(ok, expect, "{file} tc {tc}: {}", field(&r, "reason"));
                if expect { valid += 1 } else { invalid += 1 }
            }
            other => panic!("unknown record kind {other}"),
        }
    }
    assert!(keygen >= 10 && siggen >= 4 && hedged >= 1 && valid >= 1 && invalid >= 6, "{file}: fixture is incomplete");
}

#[test]
fn slh_dsa_shake_192s_matches_nist_acvp_vectors() {
    acvp_slh::<Shake192s>("acvp_slh_dsa_shake_192s.txt", Scheme::SlhDsaShake192s);
}

#[test]
fn slh_dsa_shake_256s_matches_nist_acvp_vectors() {
    acvp_slh::<Shake256s>("acvp_slh_dsa_shake_256s.txt", Scheme::SlhDsaShake256s);
}

/// `PqdsaKeyPair::from_seed` is FIPS 204 ML-DSA.KeyGen_internal(xi).
#[test]
fn ml_dsa_key_generation_matches_nist_acvp_vectors() {
    let mut count = [0; 2];
    for r in load("acvp_ml_dsa_keygen.txt") {
        let scheme = Scheme::from_id(field(&r, "scheme").parse().unwrap()).unwrap();
        let sk = SecretKey::from_bytes(scheme, &bytes(&r, "seed")).unwrap();
        assert_eq!(to_hex(sk.public_key().unwrap().as_bytes()), field(&r, "public"), "tc {}", field(&r, "tcid"));
        count[usize::from(scheme == Scheme::MlDsa87)] += 1;
    }
    assert!(count[0] >= 3 && count[1] >= 3);
}

// --------------------------------------- live cross-check against OpenSSL

const NODE_SCRIPT: &str = r#"
const c = require('crypto');
const der = (tag, ...parts) => {
  const b = Buffer.concat(parts);
  const l = b.length < 128 ? [b.length] : b.length < 256 ? [0x81, b.length] : [0x82, b.length >> 8, b.length & 255];
  return Buffer.concat([Buffer.from([tag]), Buffer.from(l), b]);
};
const OID = {
  'ed25519': '2b6570', 'ml-dsa-65': '608648016503040312', 'ml-dsa-87': '608648016503040313',
  'slh-dsa-shake-192s': '60864801650304031c', 'slh-dsa-shake-256s': '60864801650304031e',
};
const algId = a => der(0x30, der(0x06, Buffer.from(OID[a], 'hex')));
const spki = (a, raw) => der(0x30, algId(a), der(0x03, Buffer.from([0]), raw));
const pkcs8 = (a, secret) => {
  const inner = a === 'ed25519' ? der(0x04, secret) : a.startsWith('ml-dsa') ? der(0x80, secret) : secret;
  return der(0x30, Buffer.from([2, 1, 0]), algId(a), der(0x04, inner));
};
let input = '';
process.stdin.on('data', d => input += d).on('end', () => {
  for (const line of input.split('\n').filter(Boolean)) {
    const [alg, secret, pub, msg, sig] = line.split(' ').map((x, i) => i ? Buffer.from(x, 'hex') : x);
    const pk = c.createPublicKey({ key: spki(alg, pub), format: 'der', type: 'spki' });
    const sk = c.createPrivateKey({ key: pkcs8(alg, secret), format: 'der', type: 'pkcs8' });
    const derived = c.createPublicKey(sk).export({ format: 'der', type: 'spki' });
    const ok = c.verify(null, msg, pk, sig);
    const bad = Buffer.from(msg); bad[47] ^= 1;
    const rejects = !c.verify(null, bad, pk, sig);
    const same = derived.subarray(derived.length - pub.length).equals(pub);
    console.log([alg, ok ? 1 : 0, rejects ? 1 : 0, same ? 1 : 0, c.sign(null, msg, sk).toString('hex')].join(' '));
  }
});
"#;

/// OpenSSL accepts the signatures our code produces, derives the same public
/// keys from our secrets, and signs with our secrets in a way we accept.
#[test]
#[ignore = "needs Node.js 24+ built against OpenSSL 3.5+ on the PATH"]
fn openssl_accepts_our_signatures() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // (algorithm, secret, public, message, signature); the hybrid scheme
    // contributes one line per component.
    let mut lines: Vec<(&str, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut keys = Vec::new();
    for (round, scheme) in Scheme::ALL.into_iter().cycle().take(10).enumerate() {
        let domain = DOMAINS[round % 3];
        let d = digest(round as u32);
        let sk = SecretKey::generate(scheme).unwrap();
        let pk = sk.public_key().unwrap();
        let sig = sk.sign(domain, &d).unwrap();
        assert!(verify(&pk, domain, &d, &sig));
        let msg = message(scheme, domain, &d);
        let (secret, public) = (sk.expose_bytes().to_vec(), pk.as_bytes().to_vec());
        match scheme {
            Scheme::HybridEd25519MlDsa65 => {
                lines.push(("ed25519", secret[..32].to_vec(), public[..32].to_vec(), msg.clone(), sig[..64].to_vec()));
                lines.push(("ml-dsa-65", secret[32..].to_vec(), public[32..].to_vec(), msg, sig[64..].to_vec()));
            }
            _ => lines.push((scheme.name(), secret, public, msg, sig)),
        }
        keys.push((scheme, pk, domain, d));
    }

    let mut child = Command::new("node")
        .args(["-e", NODE_SCRIPT])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("could not start node");
    {
        let mut stdin = child.stdin.take().unwrap();
        for (alg, secret, public, msg, sig) in &lines {
            writeln!(stdin, "{alg} {} {} {} {}", to_hex(secret), to_hex(public), to_hex(msg), to_hex(sig)).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "node failed");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let replies: Vec<Vec<&str>> = stdout.lines().map(|l| l.split(' ').collect()).collect();
    assert_eq!(replies.len(), lines.len());
    for (reply, line) in replies.iter().zip(&lines) {
        assert_eq!(reply[0], line.0);
        assert_eq!(reply[1], "1", "{}: OpenSSL rejected our signature", line.0);
        assert_eq!(reply[2], "1", "{}: OpenSSL accepted our signature for another message", line.0);
        assert_eq!(reply[3], "1", "{}: OpenSSL derives a different public key from our secret", line.0);
    }

    // Signatures OpenSSL made with our secrets verify under our public keys.
    let mut replies = replies.iter();
    for (scheme, pk, domain, d) in keys {
        let sig = match scheme {
            Scheme::HybridEd25519MlDsa65 => {
                let mut sig = from_hex(replies.next().unwrap()[4]).unwrap();
                sig.extend_from_slice(&from_hex(replies.next().unwrap()[4]).unwrap());
                sig
            }
            _ => from_hex(replies.next().unwrap()[4]).unwrap(),
        };
        assert!(verify(&pk, domain, &d, &sig), "{}: OpenSSL's signature with our key was rejected", scheme.name());
    }
}

// ------------------------------------------------------ malformed inputs

/// `verify` neither panics nor accepts for degenerate keys and signatures.
#[test]
fn verify_rejects_degenerate_keys_and_signatures() {
    for scheme in Scheme::ALL {
        let name = scheme.name();
        let (pk_len, sig_len) = (scheme.public_key_len(), scheme.signature_len());
        let sk = SecretKey::generate(scheme).unwrap();
        let good_pk = sk.public_key().unwrap();
        let d = digest(7);
        let good_sig = sk.sign(Domain::Transaction, &d).unwrap();

        // Public keys of the wrong length cannot be constructed at all.
        for len in [0, 1, pk_len - 1, pk_len + 1, 32, 64, 1952, 2592, 4096] {
            if len != pk_len {
                assert!(PublicKey::new(scheme, vec![0; len]).is_err(), "{name}: key of {len} bytes");
            }
        }

        let patterns: [fn(usize) -> u8; 4] = [|_| 0x00, |_| 0xff, |i| i as u8, |i| (i * 131 + 17) as u8];
        for fill in patterns {
            let junk_pk = PublicKey::new(scheme, (0..pk_len).map(fill).collect()).unwrap();
            let junk_sig: Vec<u8> = (0..sig_len).map(fill).collect();
            assert!(!verify(&junk_pk, Domain::Transaction, &d, &junk_sig), "{name}: junk key, junk signature");
            assert!(!verify(&junk_pk, Domain::Transaction, &d, &good_sig), "{name}: junk key, real signature");
            assert!(!verify(&good_pk, Domain::Transaction, &d, &junk_sig), "{name}: real key, junk signature");
            let _ = junk_pk.address();
        }

        // Signatures of every wrong length, including other schemes' lengths.
        for len in [0, 1, 63, 64, 65, sig_len - 1, sig_len + 1, 3309, 3373, 4627, 16224, 29792, 29793] {
            if len != sig_len {
                let mut sig = good_sig.clone();
                sig.resize(len, 0);
                assert!(!verify(&good_pk, Domain::Transaction, &d, &sig), "{name}: {len}-byte signature");
            }
        }

        // A signature by a key of one scheme under a key of another.
        for other in Scheme::ALL {
            if other != scheme {
                let other_sig = SecretKey::generate(other).unwrap().sign(Domain::Transaction, &d).unwrap();
                assert!(!verify(&good_pk, Domain::Transaction, &d, &other_sig), "{name} vs {}", other.name());
            }
        }
    }
}

/// Order of the Ed25519 base point, little-endian.
const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn add_le(a: &[u8], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let s = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0);
    out
}

/// The Ed25519 half is not malleable: the classic `S + L` variant, which
/// verifies under lax implementations, is rejected, so a third party cannot
/// derive a second valid witness from a hybrid signature.
#[test]
fn ed25519_half_rejects_malleated_scalars() {
    let sk = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let pk = sk.public_key().unwrap();
    for n in 0..8 {
        let d = digest(100 + n);
        let sig = sk.sign(Domain::Transaction, &d).unwrap();
        assert!(verify(&pk, Domain::Transaction, &d, &sig));
        let mut malleated = sig.clone();
        let s_plus_l = add_le(&sig[32..64], &ED25519_L);
        malleated[32..64].copy_from_slice(&s_plus_l);
        assert_ne!(malleated, sig);
        assert!(!verify(&pk, Domain::Transaction, &d, &malleated), "S + L accepted");
    }
}

/// Encoding of the Edwards identity point (0, 1) and a non-canonical
/// encoding of the same point (y = p + 1).
const ED_IDENTITY: [u8; 32] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const ED_IDENTITY_NON_CANONICAL: [u8; 32] = [
    0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// FINDING (info): AWS-LC performs no small-order check on Ed25519 public
/// keys. A hybrid key whose Ed25519 half is the identity point has an Ed25519
/// component that "verifies" for every message with the fixed signature
/// (R = identity, S = 0). Such a key is exactly as strong as its ML-DSA-65
/// half: this test shows that the ML-DSA half is still required, and that
/// non-canonical encodings of the same point are rejected.
#[test]
fn finding_hybrid_accepts_small_order_ed25519_key_but_still_needs_ml_dsa() {
    let sk = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let honest = sk.public_key().unwrap();

    let mut weak = ED_IDENTITY.to_vec();
    weak.extend_from_slice(&honest.as_bytes()[32..]);
    let weak = PublicKey::new(Scheme::HybridEd25519MlDsa65, weak).unwrap();

    let mut universal_ed = ED_IDENTITY.to_vec();
    universal_ed.extend_from_slice(&[0u8; 32]);

    for n in 0..4 {
        let d = digest(200 + n);
        let sig = sk.sign(Domain::Transaction, &d).unwrap();

        // Fixed Ed25519 bytes plus a genuine ML-DSA half: accepted for every message.
        let mut forged = universal_ed.clone();
        forged.extend_from_slice(&sig[64..]);
        assert!(verify(&weak, Domain::Transaction, &d, &forged), "current behaviour: small-order key accepted");

        // Without a valid ML-DSA half the degenerate Ed25519 half achieves nothing.
        let mut no_ml = universal_ed.clone();
        no_ml.extend_from_slice(&vec![0u8; Scheme::MlDsa65.signature_len()]);
        assert!(!verify(&weak, Domain::Transaction, &d, &no_ml));
        let other = sk.sign(Domain::Transaction, &digest(999)).unwrap();
        let mut wrong_ml = universal_ed.clone();
        wrong_ml.extend_from_slice(&other[64..]);
        assert!(!verify(&weak, Domain::Transaction, &d, &wrong_ml));

        // The honest key does not accept the degenerate Ed25519 signature.
        assert!(!verify(&honest, Domain::Transaction, &d, &forged));

        // Non-canonical encodings of the point are rejected, as key and as R.
        let mut nc = ED_IDENTITY_NON_CANONICAL.to_vec();
        nc.extend_from_slice(&honest.as_bytes()[32..]);
        let nc_key = PublicKey::new(Scheme::HybridEd25519MlDsa65, nc).unwrap();
        assert!(!verify(&nc_key, Domain::Transaction, &d, &forged), "non-canonical public key accepted");
        let mut nc_r = ED_IDENTITY_NON_CANONICAL.to_vec();
        nc_r.extend_from_slice(&[0u8; 32]);
        nc_r.extend_from_slice(&sig[64..]);
        assert!(!verify(&weak, Domain::Transaction, &d, &nc_r), "non-canonical R accepted");
    }
}

// ----------------------------------------------------- domain separation

/// A signature is valid for exactly one (scheme, domain, digest) triple.
#[test]
fn signatures_are_bound_to_scheme_domain_and_digest() {
    for scheme in Scheme::ALL {
        let sk = SecretKey::generate(scheme).unwrap();
        let pk = sk.public_key().unwrap();
        for domain in DOMAINS {
            let d = digest(300);
            let sig = sk.sign(domain, &d).unwrap();
            for check in DOMAINS {
                assert_eq!(verify(&pk, check, &d, &sig), check == domain, "{} {:?}/{:?}", scheme.name(), domain, check);
            }
            assert!(!verify(&pk, domain, &digest(301), &sig));
        }
    }
    // The 49-byte messages of all (scheme, domain) pairs are distinct for one digest.
    let d = digest(1);
    let mut all = Vec::new();
    for scheme in Scheme::ALL {
        for domain in DOMAINS {
            all.push(message(scheme, domain, &d));
        }
    }
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 15);
}

/// A transaction signature is bound to chain id, sender, nonce and action.
#[test]
fn transaction_signatures_do_not_transfer() {
    let p = ChainParams::dev(1_800_000_000);
    let sk = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let a = sk.public_key().unwrap().address();
    let other = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let b = other.public_key().unwrap().address();
    let mut state = State::new();
    state.set(a, Account { balance: 10_000_000, nonce: 0, key: None });
    state.set(b, Account { balance: 10_000_000, nonce: 0, key: None });

    let fee = 100_000;
    let tx = Tx::transfer(p.chain_id, &sk, a, 0, fee, b, 5, true).unwrap();

    // Same signature on a body that differs in any one field.
    let mut variants = Vec::new();
    let mut v = tx.clone();
    v.body.chain_id += 1;
    variants.push(v);
    let mut v = tx.clone();
    v.body.fee += 1;
    variants.push(v);
    let mut v = tx.clone();
    v.body.nonce = 1;
    variants.push(v);
    let mut v = tx.clone();
    v.body.from = b;
    v.auth_key = Some(other.public_key().unwrap().into());
    variants.push(v);
    let mut v = tx.clone();
    v.body.action = eonproof_core::tx::TxAction::Transfer { to: a, amount: 5, memo: Vec::new() };
    variants.push(v);
    let mut v = tx.clone();
    v.body.action = eonproof_core::tx::TxAction::RotateKey { new_key: other.public_key().unwrap().into() };
    v.rotation_proof = tx.signature.clone();
    variants.push(v);
    for v in &variants {
        let mut s = state.clone();
        assert!(apply_tx(&mut s, v, &p, 1).is_err(), "{:?}", v.body);
        assert_eq!(s.root_hash(), state.root_hash());
    }

    // A rotation proof cannot authorise, and an authorisation cannot prove possession.
    let new = SecretKey::generate(Scheme::SlhDsaShake192s).unwrap();
    let rot = Tx::rotate_key(p.chain_id, &sk, a, 0, 5_000_000, &new, true).unwrap();
    let mut swapped_domains = rot.clone();
    swapped_domains.signature = sk.sign(Domain::RotationProof, &rot.id()).unwrap();
    assert!(apply_tx(&mut state.clone(), &swapped_domains, &p, 1).is_err());
    let mut swapped_domains = rot.clone();
    swapped_domains.rotation_proof = new.sign(Domain::Transaction, &rot.id()).unwrap();
    assert!(apply_tx(&mut state.clone(), &swapped_domains, &p, 1).is_err());
    let mut peer = rot.clone();
    peer.signature = sk.sign(Domain::PeerAuth, &rot.id()).unwrap();
    assert!(apply_tx(&mut state.clone(), &peer, &p, 1).is_err());

    // The untouched transactions are fine, and replay fails afterwards.
    let mut s = state.clone();
    assert_eq!(apply_tx(&mut s, &tx, &p, 1), Ok(fee));
    assert!(apply_tx(&mut s, &tx, &p, 1).is_err());
    assert!(apply_tx(&mut state.clone(), &rot, &p, 1).is_ok());
}

/// Re-signing does not change the id, and a block commits to the witness.
#[test]
fn witness_is_outside_the_id_and_inside_the_witness_hash() {
    let p = ChainParams::dev(1_800_000_000);
    for scheme in Scheme::ALL {
        let sk = SecretKey::generate(scheme).unwrap();
        let a = sk.public_key().unwrap().address();
        let t1 = Tx::transfer(p.chain_id, &sk, a, 0, 100_000, a, 5, true).unwrap();
        let t2 = Tx::transfer(p.chain_id, &sk, a, 0, 100_000, a, 5, true).unwrap();
        assert_ne!(t1.signature, t2.signature, "{}: signing is randomised", scheme.name());
        assert_eq!(t1.id(), t2.id());
        assert_ne!(t1.witness_hash(), t2.witness_hash());
        assert_eq!(t1.encoded_len(), t2.encoded_len(), "witness size, hence the minimum fee, is fixed per scheme");
    }
}

/// Second-preimage shapes against the Merkle tree: a list that contains an
/// inner node in place of the two leaves below it, and lists that differ only
/// in length, never share a root.
#[test]
fn merkle_root_has_no_structural_second_preimages() {
    let leaf = |h: &Hash32| tagged("eonproof/merkle-leaf", &[&h.0]);
    let node = |l: &Hash32, r: &Hash32| tagged("eonproof/merkle-node", &[&l.0, &r.0]);
    let items: Vec<Hash32> = (0..9).map(digest).collect();

    let mut roots = Vec::new();
    for n in 0..=items.len() {
        roots.push(merkle_root(&items[..n]));
    }
    // Reference computation for three and four items.
    assert_eq!(roots[3], node(&node(&leaf(&items[0]), &leaf(&items[1])), &leaf(&items[2])));
    assert_eq!(
        roots[4],
        node(&node(&leaf(&items[0]), &leaf(&items[1])), &node(&leaf(&items[2]), &leaf(&items[3])))
    );
    let mut sorted = roots.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), roots.len(), "prefixes of different length share a root");

    for n in 2..=items.len() {
        let inner = node(&leaf(&items[0]), &leaf(&items[1]));
        // The inner node, or its raw preimage halves, offered as a leaf.
        let mut collapsed = vec![inner];
        collapsed.extend_from_slice(&items[2..n]);
        assert_ne!(merkle_root(&collapsed), roots[n]);
        // Duplicating the last item (CVE-2012-2459 shape).
        let mut dup = items[..n].to_vec();
        dup.push(items[n - 1]);
        assert_ne!(merkle_root(&dup), roots[n]);
    }
}

// ---------------------------------------------------------------- findings

/// FINDING (low, fixed): for SLH-DSA the stored secret is the full FIPS 205
/// private key, whose second half is a copy of the public key. A key whose
/// public half does not match its secret half used to load without error and
/// yield an address nothing could sign for. It is now rejected on load.
#[test]
fn regression_slh_dsa_secret_with_inconsistent_public_half_is_rejected() {
    for (scheme, n) in [(Scheme::SlhDsaShake192s, 24), (Scheme::SlhDsaShake256s, 32)] {
        let sk = SecretKey::generate(scheme).unwrap();
        // Corrupt PK.root (last n bytes), then PK.seed (third n bytes).
        for offset in [3 * n + 5, 2 * n + 5] {
            let mut corrupt = sk.expose_bytes().to_vec();
            corrupt[offset] ^= 0x01;
            assert!(SecretKey::from_bytes(scheme, &corrupt).is_err(), "{}: offset {offset}", scheme.name());
        }
        // The untouched key still loads and gives the same public key.
        let again = SecretKey::from_bytes(scheme, sk.expose_bytes()).unwrap();
        assert_eq!(again.public_key().unwrap(), sk.public_key().unwrap());
    }
}

/// KNOWN LIMITATION (documented, by design): replay protection across networks
/// rests on the 32-bit `chain_id`, as on Ethereum. Each network must pick its
/// own id; `eonproof init` chooses one at random. This test records the behaviour.
#[test]
fn finding_transactions_replay_across_networks_that_share_a_chain_id() {
    let p1 = ChainParams::dev(1_800_000_000);
    let mut p2 = ChainParams::dev(1_900_000_000);
    p2.initial_subsidy = 7;
    assert_eq!(p1.chain_id, p2.chain_id);
    assert_ne!(p1.digest(), p2.digest(), "different networks");

    let sk = SecretKey::generate(Scheme::HybridEd25519MlDsa65).unwrap();
    let a = sk.public_key().unwrap().address();
    let tx = Tx::transfer(p1.chain_id, &sk, a, 0, 100_000, unrelated_address(), 1_000, true).unwrap();
    for p in [&p1, &p2] {
        let mut state = State::new();
        state.set(a, Account { balance: 1_000_000, nonce: 0, key: None });
        assert!(apply_tx(&mut state, &tx, p, 1).is_ok(), "current behaviour: valid on both networks");
    }
}

fn unrelated_address() -> eonproof_core::sig::Address {
    eonproof_core::sig::Address(tagged("audit-test-addr", &[]).0)
}
