//! Adversarial and fuzz tests for the consensus core.
//!
//! Everything here is driven by a fixed-seed splitmix64 generator, so the
//! inputs are reproducible (signatures themselves are randomised by the
//! primitives, which does not affect any property checked here).
//!
//! The library changed while this audit ran. Tests marked `// FINDING:` fail
//! against the library as it stands and reproduce a defect; tests described as
//! regression tests reproduce defects that were present when the audit began
//! and have since been fixed.

use eonproof_core::block::{BLOCK_VERSION, Block, BlockHeader, HEADER_LEN, next_difficulty, pow_ok};
use eonproof_core::chain::{Added, BlockError, Chain, HeaderVerifier, MEDIAN_TIME_SPAN, SIDE_BRANCH_WINDOW, execute_block, genesis_block};
use eonproof_core::codec::{self, Reader, Writer};
use eonproof_core::hash::{Hash32, tagged};
use eonproof_core::mempool::{Mempool, MempoolError};
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{self, AccountKey, Address, Domain, MAX_SIGNATURE_LEN, MultiKey, PublicKey, Scheme, SecretKey};
use eonproof_core::state::{Account, State, TxError, apply_tx};
use eonproof_core::tx::{Tx, TxAction, TxBody};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

const T0: u64 = 1_800_000_000;

// ------------------------------------------------------------------ utilities

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn usize(&mut self, n: usize) -> usize {
        self.below(n as u64) as usize
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n);
        while v.len() < n {
            let x = self.next().to_le_bytes();
            let take = (n - v.len()).min(8);
            v.extend_from_slice(&x[..take]);
        }
        v
    }
    fn arr32(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
    fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T {
        &s[self.usize(s.len())]
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.usize(i + 1);
            v.swap(i, j);
        }
    }
}

/// Runs `f`, turning a panic into an `Err` carrying the panic message.
fn guarded<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|e| {
        if let Some(s) = e.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = e.downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic".to_string()
        }
    })
}

fn short_hex(b: &[u8]) -> String {
    let n = b.len().min(240);
    format!("{}{} ({} bytes)", codec::to_hex(&b[..n]), if n < b.len() { "..." } else { "" }, b.len())
}

fn report(what: &str, failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{what}: {} failure(s), first few:\n{}",
        failures.len(),
        failures.iter().take(5).cloned().collect::<Vec<_>>().join("\n")
    );
}

struct Wallet {
    sk: SecretKey,
    pk: PublicKey,
    addr: Address,
}

fn wallet_from(sk: SecretKey) -> Wallet {
    let pk = sk.public_key().unwrap();
    let addr = pk.address();
    Wallet { sk, pk, addr }
}

/// Deterministic wallet for the seed-based schemes (hybrid, ML-DSA).
fn seeded_wallet(scheme: Scheme, rng: &mut Rng) -> Wallet {
    assert!(!is_slh(scheme));
    wallet_from(SecretKey::from_bytes(scheme, &rng.bytes(scheme.secret_len())).unwrap())
}

fn is_slh(scheme: Scheme) -> bool {
    matches!(scheme, Scheme::SlhDsaShake192s | Scheme::SlhDsaShake256s)
}

fn any_wallet(scheme: Scheme, rng: &mut Rng) -> Wallet {
    if is_slh(scheme) { wallet_from(SecretKey::generate(scheme).unwrap()) } else { seeded_wallet(scheme, rng) }
}

/// Random bytes of a random length below `max`.
fn rand_vec(rng: &mut Rng, max: usize) -> Vec<u8> {
    let n = rng.usize(max);
    rng.bytes(n)
}

/// Uniform below a random power of two below 2^`bits`.
fn rand_pow(rng: &mut Rng, bits: u64) -> u64 {
    let b = rng.below(bits);
    rng.below(1 << b)
}

fn test_addr(n: u64) -> Address {
    Address(tagged("audit-fuzz-addr", &[&n.to_be_bytes()]).0)
}

// ================================================================= 1. decoders

fn arb_pk(rng: &mut Rng) -> PublicKey {
    // Bias towards the small-key schemes to keep inputs short.
    let scheme = if rng.chance(3, 4) { *rng.pick(&[Scheme::SlhDsaShake192s, Scheme::SlhDsaShake256s]) } else { *rng.pick(&Scheme::ALL) };
    PublicKey::new(scheme, rng.bytes(scheme.public_key_len())).unwrap()
}

/// A single key three times in four, otherwise a multi-signature key.
fn arb_key(rng: &mut Rng) -> AccountKey {
    if rng.chance(3, 4) {
        return arb_pk(rng).into();
    }
    let keys: Vec<PublicKey> = (0..2 + rng.below(3)).map(|_| arb_pk(rng)).collect();
    MultiKey::new(1 + rng.usize(keys.len()), keys).unwrap().into()
}

/// The key with one bit changed (a multi-signature key is returned as it is).
fn flipped(rng: &mut Rng, key: &AccountKey) -> AccountKey {
    match key {
        AccountKey::Single(key) => {
            let mut b = key.as_bytes().to_vec();
            flip_bit(rng, &mut b);
            PublicKey::new(key.scheme(), b).unwrap().into()
        }
        multi => multi.clone(),
    }
}

fn single(key: &AccountKey) -> Option<&PublicKey> {
    match key {
        AccountKey::Single(key) => Some(key),
        AccountKey::Multi(_) => None,
    }
}

fn arb_sig(rng: &mut Rng) -> Vec<u8> {
    let n = match rng.below(16) {
        0 => 0,
        1 => 1,
        2 => MAX_SIGNATURE_LEN,
        3 => rng.pick(&Scheme::ALL).signature_len(),
        4 => rng.pick(&Scheme::ALL).signature_len() - 1,
        5 => rng.usize(4000),
        _ => rng.usize(120),
    };
    rng.bytes(n)
}

fn arb_tx(rng: &mut Rng) -> Tx {
    let action = if rng.chance(1, 2) {
        TxAction::Transfer {
            to: Address(rng.arr32()),
            amount: rng.next() >> rng.below(64),
            // Half with no memo, the rest with one of every allowed length.
            memo: (0..rng.below(2) * rng.below(81)).map(|_| rng.next() as u8).collect(),
        }
    } else {
        TxAction::RotateKey { new_key: arb_key(rng) }
    };
    let rotation_proof = if matches!(action, TxAction::RotateKey { .. }) { arb_sig(rng) } else { Vec::new() };
    Tx {
        body: TxBody {
            chain_id: rng.next() as u32,
            from: Address(rng.arr32()),
            nonce: rng.next() >> rng.below(64),
            fee: rng.next() >> rng.below(64),
            valid_until: if rng.chance(1, 2) { Some(rng.next() >> rng.below(64)) } else { None },
            action,
        },
        auth_key: if rng.chance(1, 2) { Some(arb_key(rng)) } else { None },
        signature: arb_sig(rng),
        rotation_proof,
    }
}

fn arb_header(rng: &mut Rng) -> BlockHeader {
    BlockHeader {
        version: if rng.chance(1, 2) { BLOCK_VERSION } else { rng.next() as u32 },
        chain_id: rng.next() as u32,
        height: rng.next() >> rng.below(64),
        prev_hash: Hash32(rng.arr32()),
        tx_root: Hash32(rng.arr32()),
        state_root: Hash32(rng.arr32()),
        timestamp: rng.next(),
        difficulty: rng.next() >> rng.below(64),
        miner: Address(rng.arr32()),
        nonce: rng.next(),
    }
}

/// Offsets of the structural fields of an encoded transaction: the action tag,
/// the key-present flag and the length prefixes.
fn tx_hot_offsets(tx: &Tx) -> Vec<usize> {
    let mut w = Writer::new();
    tx.body.encode(&mut w);
    let body = w.finish().len();
    let key = tx.auth_key.as_ref().map_or(0, AccountKey::encoded_len);
    let sig_len_at = body + 1 + key;
    let mut hot = vec![0, 53, 54, body, body + 1, sig_len_at];
    if matches!(tx.body.action, TxAction::RotateKey { .. }) {
        hot.push(sig_len_at + 4 + tx.signature.len());
    }
    hot
}

fn interesting_u32(rng: &mut Rng, len: usize) -> u32 {
    let len = len as u32;
    let table = [
        0,
        1,
        2,
        63,
        64,
        65,
        255,
        256,
        29_791,
        29_792,
        29_793,
        0xffff,
        0x1_0000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_fffe,
        0xffff_ffff,
        len,
        len.wrapping_sub(1),
        len.wrapping_add(1),
        len / 64,
        len / 64 + 1,
    ];
    if rng.chance(1, 6) { rng.next() as u32 } else { *rng.pick(&table) }
}

/// Bit flips, insertions, deletions, truncations and length-field corruption.
fn mutate_bytes(rng: &mut Rng, src: &[u8], hot: &[usize]) -> Vec<u8> {
    let mut v = src.to_vec();
    for _ in 0..1 + rng.usize(3) {
        let pos = if v.is_empty() { 0 } else { rng.usize(v.len()) };
        match rng.below(11) {
            0 if !v.is_empty() => v[pos] ^= 1 << rng.below(8),
            1 if !v.is_empty() => v[pos] = rng.next() as u8,
            2 => {
                let n = 1 + rng.usize(8);
                let ins = rng.bytes(n);
                let at = rng.usize(v.len() + 1);
                v.splice(at..at, ins);
            }
            3 if !v.is_empty() => {
                let end = (pos + 1 + rng.usize(8)).min(v.len());
                v.drain(pos..end);
            }
            4 => v.truncate(pos),
            5 => {
                let n = 1 + rng.usize(16);
                v.extend(rng.bytes(n));
            }
            6 | 7 | 8 => {
                let at = if !hot.is_empty() && rng.chance(4, 5) { *rng.pick(hot) } else { pos };
                let val = interesting_u32(rng, v.len()).to_be_bytes();
                if at + 4 <= v.len() {
                    v[at..at + 4].copy_from_slice(&val);
                }
            }
            9 if !hot.is_empty() => {
                let at = *rng.pick(hot) + rng.usize(4);
                if at < v.len() {
                    v[at] ^= 1 << rng.below(8);
                }
            }
            10 if !v.is_empty() => {
                let end = (pos + 1 + rng.usize(64)).min(v.len());
                let chunk = v[pos..end].to_vec();
                let at = rng.usize(v.len() + 1);
                v.splice(at..at, chunk);
            }
            _ => {}
        }
    }
    v
}

/// Ok(true) if the input decoded (and was canonical), Ok(false) if rejected.
fn probe_tx(x: &[u8]) -> Result<bool, String> {
    match guarded(|| Tx::decode(x)).map_err(|p| format!("Tx::decode panicked ({p}) on {}", short_hex(x)))? {
        Err(_) => Ok(false),
        Ok(tx) => {
            let re = tx.encode();
            if re != x {
                return Err(format!("Tx non-canonical: decode ok but re-encodes to {} from {}", short_hex(&re), short_hex(x)));
            }
            if tx.encoded_len() != x.len() {
                return Err(format!("Tx::encoded_len disagrees on {}", short_hex(x)));
            }
            if Tx::decode(&re) != Ok(tx) {
                return Err(format!("Tx decode not idempotent on {}", short_hex(x)));
            }
            Ok(true)
        }
    }
}

fn probe_block(x: &[u8], max: usize) -> Result<bool, String> {
    match guarded(|| Block::decode(x, max)).map_err(|p| format!("Block::decode panicked ({p}) on {}", short_hex(x)))? {
        Err(_) => Ok(false),
        Ok(b) => {
            if x.len() > max {
                return Err(format!("Block::decode accepted {} bytes with max {max}", x.len()));
            }
            let re = b.encode();
            if re != x {
                return Err(format!("Block non-canonical: {} re-encodes to {}", short_hex(x), short_hex(&re)));
            }
            Ok(true)
        }
    }
}

fn probe_header(x: &[u8]) -> Result<bool, String> {
    match guarded(|| BlockHeader::decode(x)).map_err(|p| format!("BlockHeader::decode panicked ({p}) on {}", short_hex(x)))? {
        Err(_) => Ok(false),
        Ok(h) => {
            if x.len() != HEADER_LEN || h.encode()[..] != *x {
                return Err(format!("BlockHeader non-canonical on {}", short_hex(x)));
            }
            Ok(true)
        }
    }
}

fn probe_pk(x: &[u8]) -> Result<bool, String> {
    let mut r = Reader::new(x);
    let res = guarded(|| PublicKey::decode(&mut r)).map_err(|p| format!("PublicKey::decode panicked ({p}) on {}", short_hex(x)))?;
    match res {
        Err(_) => Ok(false),
        Ok(pk) => {
            let used = x.len() - r.remaining();
            let mut w = Writer::new();
            pk.encode(&mut w);
            let re = w.finish();
            if re != x[..used] || pk.encoded_len() != used || pk.as_bytes().len() != pk.scheme().public_key_len() {
                return Err(format!("PublicKey non-canonical on {}", short_hex(x)));
            }
            Ok(true)
        }
    }
}

fn note(failures: &mut Vec<String>, r: Result<bool, String>) -> bool {
    match r {
        Ok(ok) => ok,
        Err(e) => {
            if failures.len() < 20 {
                failures.push(e);
            }
            false
        }
    }
}

#[test]
fn decoders_survive_random_bytes() {
    let mut rng = Rng::new(0xD0C0_DE01);
    let mut failures = Vec::new();
    let mut accepted = [0u64; 4];
    const N: u64 = 1_000_000;
    for i in 0..N {
        let len = match rng.below(10) {
            0 => rng.usize(8),
            1 => HEADER_LEN + rng.usize(3) - 1,
            2 => HEADER_LEN + 4 + rng.usize(300),
            3 => rng.usize(6000),
            _ => rng.usize(400),
        };
        let mut x = rng.bytes(len);
        // Half the time, steer past the first few tag checks so the decoder gets deeper.
        if i % 2 == 0 && !x.is_empty() {
            x[0] = 1; // tx version / public-key scheme id
            if x.len() > 53 {
                x[53] = rng.below(3) as u8; // action tag
            }
            if x.len() > 54 {
                x[54] = 1 + rng.below(6) as u8; // scheme id of a rotated key
            }
            if x.len() > 94 {
                x[94] = rng.below(3) as u8; // key-present flag of a transfer
            }
            if x.len() > 99 && rng.chance(1, 2) {
                let n = (x.len() - 99) as u32; // a matching signature length
                x[95..99].copy_from_slice(&n.to_be_bytes());
            }
        }
        accepted[0] += u64::from(note(&mut failures, probe_tx(&x)));
        accepted[1] += u64::from(note(&mut failures, probe_block(&x, 1 << 20)));
        accepted[2] += u64::from(note(&mut failures, probe_header(&x)));
        accepted[3] += u64::from(note(&mut failures, probe_pk(&x)));
    }
    eprintln!("random bytes: {N} inputs; accepted tx/block/header/pk = {accepted:?}");
    report("decoders on random bytes", &failures);
    // The steering above must actually reach the success paths.
    assert!(accepted[0] > 100, "random-byte fuzz never produced a decodable transaction");
    assert!(accepted[3] > 100);
}

#[test]
fn decoders_are_canonical_under_mutation_of_valid_encodings() {
    let mut rng = Rng::new(0xD0C0_DE02);
    let mut failures = Vec::new();
    let (mut tx_ok, mut tx_total) = (0u64, 0u64);

    // Real signed transactions of the fast schemes, plus structurally valid random ones.
    let mut seeds: Vec<Tx> = Vec::new();
    for scheme in [Scheme::HybridEd25519MlDsa65, Scheme::MlDsa65, Scheme::MlDsa87] {
        let a = seeded_wallet(scheme, &mut rng);
        let b = seeded_wallet(Scheme::MlDsa65, &mut rng);
        seeds.push(Tx::transfer(7, &a.sk, a.addr, 0, 9000, b.addr, 5, true).unwrap());
        seeds.push(Tx::transfer(7, &a.sk, a.addr, 1, 9000, b.addr, 5, false).unwrap());
        seeds.push(Tx::rotate_key(7, &a.sk, a.addr, 2, 9000, &b.sk, false).unwrap());
        seeds.push(Tx::rotate_key(7, &a.sk, a.addr, 0, 9000, &b.sk, true).unwrap());
    }
    for _ in 0..1500 {
        seeds.push(arb_tx(&mut rng));
    }

    for tx in &seeds {
        let bytes = tx.encode();
        assert_eq!(Tx::decode(&bytes).as_ref(), Ok(tx), "a valid encoding must round-trip");
        assert!(note(&mut failures, probe_tx(&bytes)));
        let hot = tx_hot_offsets(tx);
        for _ in 0..250 {
            let m = mutate_bytes(&mut rng, &bytes, &hot);
            tx_total += 1;
            tx_ok += u64::from(note(&mut failures, probe_tx(&m)));
        }
        // Every proper prefix and every one-byte extension is rejected.
        for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
            assert!(Tx::decode(&bytes[..cut]).is_err(), "truncated transaction accepted");
        }
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(Tx::decode(&padded).is_err(), "padded transaction accepted");
        // Oversized length prefixes are rejected without reading (or allocating) the claimed size.
        let sig_at = *hot.iter().rev().find(|&&o| o + 4 <= bytes.len() && o >= 95).unwrap();
        for bogus in [MAX_SIGNATURE_LEN as u32 + 1, 0x7fff_ffff, u32::MAX] {
            let mut m = bytes.clone();
            m[sig_at..sig_at + 4].copy_from_slice(&bogus.to_be_bytes());
            assert!(Tx::decode(&m).is_err(), "bogus length {bogus} accepted");
        }
    }

    // Blocks.
    let (mut blk_ok, mut blk_total) = (0u64, 0u64);
    for i in 0..300 {
        let n = if i % 3 == 0 { 0 } else { rng.usize(5) };
        let block = Block { header: arb_header(&mut rng), txs: (0..n).map(|_| arb_tx(&mut rng)).collect() };
        let bytes = block.encode();
        assert_eq!(Block::decode(&bytes, bytes.len()).as_ref(), Ok(&block));
        assert!(Block::decode(&bytes, bytes.len() - 1).is_err(), "size limit not enforced");
        let mut hot = vec![HEADER_LEN, HEADER_LEN + 4];
        let mut off = HEADER_LEN + 4;
        for tx in &block.txs {
            hot.extend(tx_hot_offsets(tx).into_iter().map(|o| o + off));
            off += tx.encoded_len();
        }
        for _ in 0..150 {
            let m = mutate_bytes(&mut rng, &bytes, &hot);
            blk_total += 1;
            blk_ok += u64::from(note(&mut failures, probe_block(&m, 1 << 22)));
        }
        // Huge and off-by-one transaction counts.
        for bogus in [u32::MAX, 0x7fff_ffff, n as u32 + 1, (n as u32).wrapping_sub(1), ((bytes.len() - HEADER_LEN - 4) / 64) as u32] {
            let mut m = bytes.clone();
            m[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&bogus.to_be_bytes());
            if bogus as usize != n {
                assert!(Block::decode(&m, 1 << 22).is_err(), "bogus transaction count {bogus} accepted");
            }
        }
        // Headers.
        let h = block.header.encode();
        assert!(note(&mut failures, probe_header(&h)));
        for _ in 0..40 {
            let m = mutate_bytes(&mut rng, &h, &[]);
            note(&mut failures, probe_header(&m));
        }
    }

    // A maximal claimed count over a large body of zeros must fail fast rather than
    // allocate per claimed transaction beyond what the input could hold.
    let mut big = vec![0u8; 2 << 20];
    let count = ((big.len() - HEADER_LEN - 4) / 64) as u32;
    big[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&count.to_be_bytes());
    assert!(Block::decode(&big, big.len()).is_err());
    big[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(Block::decode(&big, big.len()).is_err());

    // Public keys: every scheme id, lengths around the exact one.
    for id in 0..=255u8 {
        for _ in 0..8 {
            let want = Scheme::from_id(id).map_or(40, Scheme::public_key_len);
            let len = (want + rng.usize(5)).saturating_sub(2);
            let mut x = vec![id];
            x.extend(rng.bytes(len));
            let ok = note(&mut failures, probe_pk(&x));
            assert_eq!(ok, Scheme::from_id(id).is_some() && len >= want, "scheme id {id}, {len} key bytes");
        }
    }

    eprintln!("mutation: tx {tx_ok}/{tx_total} still decoded, block {blk_ok}/{blk_total} still decoded");
    report("decoders under mutation", &failures);
    assert!(tx_ok > 1000, "mutations never produced an alternative decodable transaction ({tx_ok})");
}

#[test]
fn text_decoders_never_panic_and_round_trip() {
    let mut rng = Rng::new(0xD0C0_DE03);
    let mut failures: Vec<String> = Vec::new();
    let alphabet: Vec<char> = "0123456789abcdefABCDEFgGpPqQxz \n\0-+é\u{00DF}\u{0661}\u{1F600}".chars().collect();

    let mutate = |rng: &mut Rng, s: &str| -> String {
        let mut c: Vec<char> = s.chars().collect();
        for _ in 0..1 + rng.usize(3) {
            let pos = if c.is_empty() { 0 } else { rng.usize(c.len()) };
            match rng.below(8) {
                0 | 1 if !c.is_empty() => c[pos] = *rng.pick(&alphabet),
                2 => c.insert(rng.usize(c.len() + 1), *rng.pick(&alphabet)),
                3 if !c.is_empty() => {
                    c.remove(pos);
                }
                4 if !c.is_empty() => c[pos] = c[pos].to_ascii_uppercase(),
                5 if c.len() > 1 => {
                    let other = rng.usize(c.len());
                    c.swap(pos, other);
                }
                6 => c.truncate(pos),
                7 if !c.is_empty() => {
                    // Replace one hex digit by a different hex digit.
                    let d = *rng.pick(&alphabet[..16]);
                    c[pos] = d;
                }
                _ => {}
            }
        }
        c.into_iter().collect()
    };

    let mut parsed_mutants = 0u64;
    const N: u64 = 150_000;
    for i in 0..N {
        // Addresses.
        let addr = match i % 50 {
            0 => Address([0; 32]),
            1 => Address([0xff; 32]),
            _ => Address(rng.arr32()),
        };
        let text = addr.to_string();
        if i % 16 == 0 {
            assert_eq!(Address::parse(&text), Ok(addr));
        }
        let m = if i % 7 == 0 { String::from_utf8_lossy(&rand_vec(&mut rng, 90)).into_owned() } else { mutate(&mut rng, &text) };
        match guarded(|| Address::parse(&m)) {
            Err(p) => failures.push(format!("Address::parse panicked ({p}) on {m:?}")),
            Ok(Ok(a)) => {
                if a.to_string() != m {
                    failures.push(format!("Address::parse accepted non-canonical text {m:?}"));
                } else if m != text {
                    // A different valid address out of a typo: the checksum failed to catch it.
                    failures.push(format!("typo {m:?} of {text:?} parsed as a valid address"));
                }
                parsed_mutants += 1;
            }
            Ok(Err(_)) => {
                if m == text {
                    failures.push(format!("canonical address {m:?} rejected"));
                }
            }
        }

        // Hash32::from_hex.
        let h = Hash32(rng.arr32());
        let hm = if i % 5 == 0 { h.to_hex() } else { mutate(&mut rng, &h.to_hex()) };
        match guarded(|| Hash32::from_hex(&hm)) {
            Err(p) => failures.push(format!("Hash32::from_hex panicked ({p}) on {hm:?}")),
            Ok(Ok(parsed)) => {
                // Hex is documented as case-insensitive, so compare modulo ASCII case.
                if hm.len() != 64 || parsed.to_hex() != hm.to_ascii_lowercase() {
                    failures.push(format!("Hash32::from_hex accepted {hm:?} as {parsed}"));
                }
            }
            Ok(Err(_)) => {
                if hm.len() == 64 && hm.bytes().all(|c| c.is_ascii_hexdigit()) {
                    failures.push(format!("Hash32::from_hex rejected valid {hm:?}"));
                }
            }
        }

        // codec::from_hex on arbitrary strings.
        let s = match i % 4 {
            0 => String::from_utf8_lossy(&rand_vec(&mut rng, 40)).into_owned(),
            1 => (0..rng.usize(40)).map(|_| *rng.pick(&alphabet)).collect(),
            _ => {
                let hex = codec::to_hex(&rand_vec(&mut rng, 24));
                mutate(&mut rng, &hex)
            }
        };
        match guarded(|| codec::from_hex(&s)) {
            Err(p) => failures.push(format!("from_hex panicked ({p}) on {s:?}")),
            Ok(Ok(bytes)) => {
                if codec::to_hex(&bytes) != s.to_ascii_lowercase() {
                    failures.push(format!("from_hex accepted {s:?} which re-encodes differently"));
                }
            }
            Ok(Err(_)) => {
                if s.len() % 2 == 0 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
                    failures.push(format!("from_hex rejected valid {s:?}"));
                }
            }
        }
        if failures.len() > 20 {
            break;
        }
    }
    eprintln!("text decoders: {N} rounds, {parsed_mutants} address strings parsed");
    report("text decoders", &failures);
}

// ===================================================== 2. mutated transactions

const BIG_FEE: u64 = 500_000;

struct Case {
    name: String,
    state: State,
    tx: Tx,
}

fn funded_state(addrs: &[Address]) -> State {
    let mut s = State::new();
    for a in addrs {
        s.set(*a, Account { balance: 100 * COIN, nonce: 0, key: None });
    }
    s
}

/// Valid (state, transaction) pairs covering every shape of transaction signed
/// by `scheme`. `full` adds two more signatures per scheme (skipped for SLH-DSA,
/// whose signing is slow).
fn build_cases(scheme: Scheme, rng: &mut Rng, full: bool) -> Vec<Case> {
    let p = ChainParams::dev(T0);
    let other = if scheme == Scheme::MlDsa65 { Scheme::MlDsa87 } else { Scheme::MlDsa65 };
    let w = any_wallet(scheme, rng);
    let p1 = seeded_wallet(other, rng);
    let p2 = seeded_wallet(other, rng);
    let by = test_addr(rng.next());
    let name = scheme.name();
    let mut cases = Vec::new();

    let s0 = funded_state(&[w.addr, p2.addr, by]);
    let t1 = Tx::transfer(p.chain_id, &w.sk, w.addr, 0, BIG_FEE, by, 12_345, true).unwrap();
    cases.push(Case { name: format!("{name}/first-transfer"), state: s0.clone(), tx: t1.clone() });
    let mut s1 = s0.clone();
    apply_tx(&mut s1, &t1, &p, 1).unwrap();

    // Rotation away from `scheme` (authorising signature by `scheme`).
    let rot = Tx::rotate_key(p.chain_id, &w.sk, w.addr, 1, BIG_FEE, &p1.sk, false).unwrap();
    cases.push(Case { name: format!("{name}/rotate-out"), state: s1.clone(), tx: rot });

    // Rotation into `scheme` (rotation proof by `scheme`), as a first transaction.
    let rot_in = Tx::rotate_key(p.chain_id, &p2.sk, p2.addr, 0, BIG_FEE, &w.sk, true).unwrap();
    cases.push(Case { name: format!("{name}/rotate-in"), state: s0.clone(), tx: rot_in.clone() });

    if full {
        let t2 = Tx::transfer(p.chain_id, &w.sk, w.addr, 1, BIG_FEE, w.addr, 777, false).unwrap();
        cases.push(Case { name: format!("{name}/self-transfer"), state: s1.clone(), tx: t2 });
        // An account whose registered key no longer hashes to its address.
        let mut s2 = s0.clone();
        apply_tx(&mut s2, &rot_in, &p, 1).unwrap();
        let t3 = Tx::transfer(p.chain_id, &w.sk, p2.addr, 1, BIG_FEE, by, 5, false).unwrap();
        cases.push(Case { name: format!("{name}/after-rotation"), state: s2, tx: t3 });
    }

    // Every case must be valid as built, and move exactly what it says.
    for c in &cases {
        let mut s = c.state.clone();
        let before = s.total_supply();
        assert_eq!(apply_tx(&mut s, &c.tx, &p, 1), Ok(BIG_FEE), "{}", c.name);
        assert_eq!(s.total_supply() + u128::from(BIG_FEE), before, "{}", c.name);
        assert_ne!(s.root_hash(), c.state.root_hash());
    }
    cases
}

fn flip_bit(rng: &mut Rng, v: &mut [u8]) {
    if !v.is_empty() {
        let i = rng.usize(v.len());
        v[i] ^= 1 << rng.below(8);
    }
}

fn mutate_blob(rng: &mut Rng, v: &mut Vec<u8>, donors: &[Vec<u8>]) {
    match rng.below(9) {
        0 | 1 | 2 => flip_bit(rng, v),
        3 => {
            v.pop();
        }
        4 => v.push(rng.next() as u8),
        5 => v.clear(),
        6 => v.iter_mut().for_each(|b| *b = 0),
        7 => *v = rng.pick(donors).clone(),
        _ => *v = rng.bytes(v.len()),
    }
}

/// Changes one or two fields of a transaction at the struct level.
fn mutate_struct(rng: &mut Rng, tx: &Tx, donor_sigs: &[Vec<u8>], donor_keys: &[PublicKey], donor_addrs: &[Address]) -> Tx {
    let mut m = tx.clone();
    for _ in 0..1 + rng.usize(2) {
        match rng.below(12) {
            0 => m.body.chain_id = if rng.chance(1, 2) { m.body.chain_id.wrapping_add(1) } else { rng.next() as u32 },
            1 => {
                if rng.chance(1, 2) {
                    flip_bit(rng, &mut m.body.from.0);
                } else {
                    m.body.from = *rng.pick(donor_addrs);
                }
            }
            2 => {
                let r = rng.next();
                m.body.nonce = *rng.pick(&[m.body.nonce.wrapping_add(1), m.body.nonce.wrapping_sub(1), u64::MAX, r]);
            }
            3 => {
                let r = rng.next() >> 40;
                m.body.fee = *rng.pick(&[m.body.fee.wrapping_add(1), m.body.fee.wrapping_sub(1), 0, u64::MAX, m.body.fee.wrapping_mul(2), r]);
            }
            4 => match &mut m.body.action {
                TxAction::Transfer { to, amount, .. } => match rng.below(4) {
                    0 => flip_bit(rng, &mut to.0),
                    1 => *to = *rng.pick(donor_addrs),
                    2 => *amount = *rng.pick(&[amount.wrapping_add(1), amount.wrapping_sub(1), 0, 1, u64::MAX, 50 * COIN]),
                    _ => m.body.action = TxAction::RotateKey { new_key: rng.pick(donor_keys).clone().into() },
                },
                TxAction::RotateKey { new_key } => match rng.below(3) {
                    0 => *new_key = flipped(rng, new_key),
                    1 => *new_key = rng.pick(donor_keys).clone().into(),
                    _ => m.body.action = TxAction::Transfer { to: *rng.pick(donor_addrs), amount: 1 + rng.below(1000), memo: Vec::new() },
                },
                TxAction::Name(_) => {}
            },
            5 => {
                m.auth_key = match &m.auth_key {
                    Some(k) if rng.chance(1, 2) => Some(flipped(rng, k)),
                    Some(_) if rng.chance(1, 2) => None,
                    _ => Some(rng.pick(donor_keys).clone().into()),
                }
            }
            6 | 7 | 8 => mutate_blob(rng, &mut m.signature, donor_sigs),
            9 | 10 => mutate_blob(rng, &mut m.rotation_proof, donor_sigs),
            _ => std::mem::swap(&mut m.signature, &mut m.rotation_proof),
        }
    }
    m
}

/// `m` must be rejected by `apply_tx`, leaving the state exactly as it was.
fn must_reject(state: &State, m: &Tx, p: &ChainParams, what: &str, failures: &mut Vec<String>) {
    let mut s = state.clone();
    let root = s.root_hash();
    let (len, supply) = (s.len(), s.total_supply());
    let res = guarded(|| apply_tx(&mut s, m, p, 1));
    let problem = match res {
        Err(panic) => Some(format!("apply_tx panicked: {panic}")),
        Ok(Ok(fee)) => Some(format!("MUTATED TRANSACTION ACCEPTED (fee {fee})")),
        Ok(Err(_)) => {
            if s.root_hash() != root || s.len() != len || s.total_supply() != supply {
                Some("rejected but the state changed".to_string())
            } else {
                None
            }
        }
    };
    if let Some(problem) = problem {
        if failures.len() < 20 {
            failures.push(format!("{what}: {problem}; tx = {}", short_hex(&m.encode())));
        }
    }
}

fn fuzz_cases(cases: &[Case], extra_donors: &[Case], seed: u64, n_struct: usize, n_bytes: usize, n_sig_flips: usize) {
    let p = ChainParams::dev(T0);
    let mut rng = Rng::new(seed);
    let mut failures = Vec::new();

    // Material to splice in from other transactions, schemes and accounts.
    let mut donor_sigs: Vec<Vec<u8>> = Vec::new();
    let mut donor_keys: Vec<PublicKey> = Vec::new();
    let mut donor_addrs: Vec<Address> = vec![Address([0; 32]), Address([0xff; 32])];
    for c in cases.iter().chain(extra_donors) {
        donor_sigs.push(c.tx.signature.clone());
        if !c.tx.rotation_proof.is_empty() {
            donor_sigs.push(c.tx.rotation_proof.clone());
        }
        donor_keys.extend(c.tx.auth_key.as_ref().and_then(single).cloned());
        if let TxAction::RotateKey { new_key } = &c.tx.body.action {
            donor_keys.extend(single(new_key).cloned());
        }
        donor_addrs.push(c.tx.body.from);
        if let TxAction::Transfer { to, .. } = &c.tx.body.action {
            donor_addrs.push(*to);
        }
    }

    let (mut rejected, mut noops) = (0u64, 0u64);
    for c in cases {
        let bytes = c.tx.encode();
        let hot = tx_hot_offsets(&c.tx);
        for i in 0..n_struct {
            let m = mutate_struct(&mut rng, &c.tx, &donor_sigs, &donor_keys, &donor_addrs);
            if m == c.tx {
                noops += 1;
                continue;
            }
            must_reject(&c.state, &m, &p, &format!("{} struct mutation #{i}", c.name), &mut failures);
            rejected += 1;
        }
        for i in 0..n_bytes {
            let mb = if rng.chance(1, 2) {
                let mut v = bytes.clone();
                flip_bit(&mut rng, &mut v);
                v
            } else {
                mutate_bytes(&mut rng, &bytes, &hot)
            };
            let Ok(m) = Tx::decode(&mb) else { continue };
            if m == c.tx {
                if mb != bytes {
                    failures.push(format!("{}: two encodings of one transaction", c.name));
                }
                noops += 1;
                continue;
            }
            must_reject(&c.state, &m, &p, &format!("{} byte mutation #{i}", c.name), &mut failures);
            rejected += 1;
        }
        // Signature malleability: no single-bit change to either witness may still verify.
        for i in 0..n_sig_flips {
            let mut m = c.tx.clone();
            let which = if m.rotation_proof.is_empty() || i % 2 == 0 { &mut m.signature } else { &mut m.rotation_proof };
            // Sweep positions spread over the whole signature, hitting both ends.
            let pos = match i {
                0 | 1 => 0,
                2 | 3 => which.len() - 1,
                _ => rng.usize(which.len()),
            };
            which[pos] ^= 1 << rng.below(8);
            must_reject(&c.state, &m, &p, &format!("{} witness bit flip at byte {pos}", c.name), &mut failures);
            rejected += 1;
        }
    }
    eprintln!("tx mutation (seed {seed:#x}): {} cases, {rejected} mutants rejected, {noops} no-ops skipped", cases.len());
    report("mutated transactions", &failures);
}

#[test]
fn mutated_transactions_never_apply_fast_schemes() {
    let mut rng = Rng::new(0x7AC5_0001);
    let mut cases = Vec::new();
    for scheme in [Scheme::HybridEd25519MlDsa65, Scheme::MlDsa65, Scheme::MlDsa87] {
        cases.extend(build_cases(scheme, &mut rng, true));
    }
    fuzz_cases(&cases, &[], 0x7AC5_1001, 4000, 4000, 2000);
}

#[test]
fn mutated_transactions_never_apply_slh_dsa_192s() {
    let mut rng = Rng::new(0x7AC5_0002);
    let cases = build_cases(Scheme::SlhDsaShake192s, &mut rng, false);
    let donors = build_cases(Scheme::MlDsa65, &mut rng, false);
    fuzz_cases(&cases, &donors, 0x7AC5_1002, 1500, 1500, 600);
}

#[test]
fn mutated_transactions_never_apply_slh_dsa_256s() {
    let mut rng = Rng::new(0x7AC5_0003);
    let cases = build_cases(Scheme::SlhDsaShake256s, &mut rng, false);
    let donors = build_cases(Scheme::HybridEd25519MlDsa65, &mut rng, false);
    fuzz_cases(&cases, &donors, 0x7AC5_1003, 1500, 1500, 600);
}

/// Targeted witness-confusion attacks: signatures moved between transactions,
/// accounts, schemes and signing domains.
#[test]
fn witness_confusion_attacks_are_rejected() {
    let p = ChainParams::dev(T0);
    let mut rng = Rng::new(0x7AC5_0004);
    let mut failures = Vec::new();
    let fast = [Scheme::HybridEd25519MlDsa65, Scheme::MlDsa65, Scheme::MlDsa87];

    for scheme in fast {
        let a = seeded_wallet(scheme, &mut rng);
        let b = seeded_wallet(scheme, &mut rng);
        let n = seeded_wallet(if scheme == Scheme::MlDsa87 { Scheme::MlDsa65 } else { Scheme::MlDsa87 }, &mut rng);
        let dest = test_addr(1);
        let s0 = funded_state(&[a.addr, b.addr, n.addr]);
        let name = scheme.name();
        let check = |failures: &mut Vec<String>, state: &State, tx: &Tx, what: &str| must_reject(state, tx, &p, &format!("{name}: {what}"), failures);

        let ta0 = Tx::transfer(p.chain_id, &a.sk, a.addr, 0, BIG_FEE, dest, 10, true).unwrap();
        let ta1 = Tx::transfer(p.chain_id, &a.sk, a.addr, 1, BIG_FEE, dest, 10, false).unwrap();
        let tb0 = Tx::transfer(p.chain_id, &b.sk, b.addr, 0, BIG_FEE, dest, 10, true).unwrap();

        // Signature of one transaction on another from the same account.
        let mut m = ta0.clone();
        m.signature = ta1.signature.clone();
        check(&mut failures, &s0, &m, "signature of the account's next transaction");

        // B's key and signature authorising a spend from A.
        let mut m = ta0.clone();
        m.auth_key = tb0.auth_key.clone();
        m.signature = b.sk.sign(Domain::Transaction, m.body.signing_bytes()).unwrap();
        check(&mut failures, &s0, &m, "another account's key and signature");
        let mut m = ta0.clone();
        m.signature = b.sk.sign(Domain::Transaction, m.body.signing_bytes()).unwrap();
        check(&mut failures, &s0, &m, "another account's signature under the right key");
        let mut m = tb0.clone();
        m.body.from = a.addr;
        check(&mut failures, &s0, &m, "B's whole witness with the sender changed to A");

        // Signatures made for another purpose.
        for domain in [Domain::RotationProof, Domain::PeerAuth] {
            let mut m = ta0.clone();
            m.signature = a.sk.sign(domain, m.body.signing_bytes()).unwrap();
            check(&mut failures, &s0, &m, "signature from another domain authorising a transfer");
        }
        // A signature over the 32-byte transaction id instead of the body.
        let mut m = ta0.clone();
        m.signature = a.sk.sign(Domain::Transaction, m.id()).unwrap();
        check(&mut failures, &s0, &m, "signature over the id rather than the body");
        // A signature over the full encoding (witness included) instead of the body.
        let mut m = ta0.clone();
        m.signature = a.sk.sign(Domain::Transaction, m.encode()).unwrap();
        check(&mut failures, &s0, &m, "signature over the whole encoded transaction");

        // Replay on the same chain and on another chain.
        let mut s1 = s0.clone();
        apply_tx(&mut s1, &ta0, &p, 1).unwrap();
        check(&mut failures, &s1, &ta0, "replay");
        let mut m = ta1.clone();
        m.auth_key = ta0.auth_key.clone();
        check(&mut failures, &s1, &m, "key revealed twice");
        let mut other_chain = p.clone();
        other_chain.chain_id += 1;
        must_reject(&s0, &ta0, &other_chain, &format!("{name}: cross-chain replay"), &mut failures);

        // Rotations.
        let rot = Tx::rotate_key(p.chain_id, &a.sk, a.addr, 1, BIG_FEE, &n.sk, false).unwrap();
        assert!(apply_tx(&mut s1.clone(), &rot, &p, 1).is_ok());
        let id = rot.body.signing_bytes();
        let mut m = rot.clone();
        m.rotation_proof = n.sk.sign(Domain::Transaction, &id).unwrap();
        check(&mut failures, &s1, &m, "transaction-domain signature as rotation proof");
        let mut m = rot.clone();
        m.rotation_proof = n.sk.sign(Domain::PeerAuth, &id).unwrap();
        check(&mut failures, &s1, &m, "peer-auth signature as rotation proof");
        let mut m = rot.clone();
        m.rotation_proof = a.sk.sign(Domain::RotationProof, &id).unwrap();
        check(&mut failures, &s1, &m, "rotation proof by the old key");
        let mut m = rot.clone();
        m.rotation_proof = rot.signature.clone();
        check(&mut failures, &s1, &m, "authorising signature reused as rotation proof");
        let mut m = rot.clone();
        std::mem::swap(&mut m.signature, &mut m.rotation_proof);
        check(&mut failures, &s1, &m, "signature and proof swapped");
        let mut m = rot.clone();
        m.signature = n.sk.sign(Domain::Transaction, &id).unwrap();
        check(&mut failures, &s1, &m, "new key authorising its own installation");
        let mut m = rot.clone();
        m.rotation_proof.clear();
        check(&mut failures, &s1, &m, "missing rotation proof");
        // The proof for one rotation does not carry over to another transaction by the same account.
        let rot_b = Tx::rotate_key(p.chain_id, &b.sk, b.addr, 0, BIG_FEE, &n.sk, true).unwrap();
        let mut m = rot.clone();
        m.rotation_proof = rot_b.rotation_proof.clone();
        check(&mut failures, &s1, &m, "rotation proof made for another account");
        let same = Tx::rotate_key(p.chain_id, &a.sk, a.addr, 1, BIG_FEE, &a.sk, false).unwrap();
        check(&mut failures, &s1, &same, "rotation to the current key");

        // After rotation the old key is dead, with or without revealing it again.
        let mut s2 = s1.clone();
        apply_tx(&mut s2, &rot, &p, 1).unwrap();
        check(&mut failures, &s2, &Tx::transfer(p.chain_id, &a.sk, a.addr, 2, BIG_FEE, dest, 1, false).unwrap(), "old key after rotation");
        check(&mut failures, &s2, &Tx::transfer(p.chain_id, &a.sk, a.addr, 2, BIG_FEE, dest, 1, true).unwrap(), "old key revealed after rotation");
        // The new key controls only the rotated account, not its own address-derived one twice over.
        let ok = Tx::transfer(p.chain_id, &n.sk, a.addr, 2, BIG_FEE, dest, 1, false).unwrap();
        assert!(apply_tx(&mut s2.clone(), &ok, &p, 1).is_ok());
        let mut m = ok.clone();
        m.body.from = n.addr;
        m.body.nonce = 0;
        m.auth_key = Some(n.pk.clone().into());
        check(&mut failures, &s2, &m, "signature for the rotated account replayed from the key's own address");
    }

    // Cross-scheme: the ML-DSA half of a hybrid key reused as a plain ML-DSA-65 key.
    let h = seeded_wallet(Scheme::HybridEd25519MlDsa65, &mut rng);
    let ml_only = PublicKey::new(Scheme::MlDsa65, h.pk.as_bytes()[32..].to_vec()).unwrap();
    let ml_addr = ml_only.address();
    let state = funded_state(&[h.addr, ml_addr]);
    let dest = test_addr(2);
    // The hybrid holder signs a body spending from the ML-only address...
    let body = TxBody { chain_id: p.chain_id, from: ml_addr, nonce: 0, fee: BIG_FEE, valid_until: None, action: TxAction::Transfer { to: dest, amount: 1, memo: Vec::new() } };
    let hybrid_sig = h.sk.sign(Domain::Transaction, body.signing_bytes()).unwrap();
    let lifted = Tx { body: body.clone(), auth_key: Some(ml_only.clone().into()), signature: hybrid_sig[64..].to_vec(), rotation_proof: Vec::new() };
    must_reject(&state, &lifted, &p, "ML-DSA half of a hybrid signature as a plain ML-DSA-65 signature", &mut failures);
    let whole = Tx { body, auth_key: Some(h.pk.clone().into()), signature: hybrid_sig, rotation_proof: Vec::new() };
    must_reject(&state, &whole, &p, "hybrid key spending from the address of its ML-DSA half", &mut failures);
    // ...and a plain ML-DSA-65 signature (same seed) padded into a hybrid one.
    let ml_sk = SecretKey::from_bytes(Scheme::MlDsa65, &h.sk.expose_bytes()[32..]).unwrap();
    assert_eq!(ml_sk.public_key().unwrap(), ml_only);
    let good = Tx::transfer(p.chain_id, &h.sk, h.addr, 0, BIG_FEE, dest, 1, true).unwrap();
    let mut m = good.clone();
    let ml_sig = ml_sk.sign(Domain::Transaction, m.body.signing_bytes()).unwrap();
    m.signature = [&good.signature[..64], &ml_sig[..]].concat();
    must_reject(&state, &m, &p, "plain ML-DSA-65 signature inside a hybrid signature", &mut failures);
    let mut m = good.clone();
    m.signature = [&[0u8; 64][..], &good.signature[64..]].concat();
    must_reject(&state, &m, &p, "hybrid signature with a zeroed Ed25519 half", &mut failures);
    // Ed25519 malleability: s + L is the same scalar mod L and must not verify.
    const ED25519_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x10,
    ];
    let mut m = good.clone();
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(m.signature[32 + i]) + u16::from(ED25519_L[i]) + carry;
        m.signature[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "s + L always fits in 256 bits");
    must_reject(&state, &m, &p, "Ed25519 half with s replaced by s + L", &mut failures);
    assert!(apply_tx(&mut state.clone(), &good, &p, 1).is_ok());

    // sig::verify never panics on junk keys and junk signatures of the right length.
    for scheme in Scheme::ALL {
        for i in 0..40 {
            let key_bytes = match i % 4 {
                0 => vec![0u8; scheme.public_key_len()],
                1 => vec![0xff; scheme.public_key_len()],
                _ => rng.bytes(scheme.public_key_len()),
            };
            let pk = PublicKey::new(scheme, key_bytes).unwrap();
            let sig = match i % 3 {
                0 => vec![0u8; scheme.signature_len()],
                1 => vec![0xff; scheme.signature_len()],
                _ => rng.bytes(scheme.signature_len()),
            };
            let digest = Hash32(rng.arr32());
            match guarded(|| sig::verify(&pk, Domain::Transaction, &digest, &sig)) {
                Err(panic) => failures.push(format!("sig::verify panicked for {}: {panic}", scheme.name())),
                Ok(true) => failures.push(format!("sig::verify accepted junk for {}", scheme.name())),
                Ok(false) => {}
            }
        }
    }
    report("witness confusion", &failures);
}

// ============================================================== 3. state tree

fn adversarial_keys(rng: &mut Rng) -> Vec<Address> {
    let mut v = vec![Address([0; 32]), Address([0xff; 32])];
    // Every single-bit neighbour of four bases: differs only in the first bit,
    // only in the last bit, and everything in between.
    for base in [[0u8; 32], [0xff; 32], rng.arr32(), rng.arr32()] {
        v.push(Address(base));
        for bit in 0..256 {
            let mut a = base;
            a[bit / 8] ^= 0x80 >> (bit % 8);
            v.push(Address(a));
        }
    }
    // Long shared prefixes of every length with a common base.
    let base = rng.arr32();
    for k in 0..=256usize {
        let mut a = rng.arr32();
        for bit in 0..k {
            let mask = 0x80u8 >> (bit % 8);
            a[bit / 8] = (a[bit / 8] & !mask) | (base[bit / 8] & mask);
        }
        v.push(Address(a));
    }
    for _ in 0..150 {
        v.push(Address(rng.arr32()));
    }
    v.sort();
    v.dedup();
    v
}

fn model_fingerprint(addr: &Address, acct: &Account) -> u128 {
    let mut w = Writer::new();
    w.fixed(&addr.0).u64(acct.balance).u64(acct.nonce);
    match &acct.key {
        None => {
            w.u8(0);
        }
        Some(k) => {
            w.u8(1);
            k.encode(&mut w);
        }
    }
    u128::from_be_bytes(tagged("audit-fuzz-model", &[&w.finish()]).0[..16].try_into().unwrap())
}

fn build_in_order(order: &[(Address, Account)]) -> State {
    let mut s = State::new();
    for (a, acct) in order {
        s.set(*a, acct.clone());
    }
    s
}

fn compare_with_model(state: &State, model: &BTreeMap<Address, Account>, probes: &[Address]) {
    assert_eq!(state.len(), model.len());
    assert_eq!(state.is_empty(), model.is_empty());
    assert_eq!(state.total_supply(), model.values().map(|a| u128::from(a.balance)).sum::<u128>());
    for (addr, acct) in model {
        assert_eq!(state.get(addr), Some(acct));
    }
    for addr in probes {
        assert_eq!(state.get(addr), model.get(addr));
        assert_eq!(state.account(addr), model.get(addr).cloned().unwrap_or_default());
    }
}

#[test]
fn state_tree_matches_a_btreemap_model() {
    const SEEDS: u64 = 16;
    const OPS: usize = 3000;
    // Root hash <-> contents must be a bijection over everything we ever observe.
    let mut root_to_fp: HashMap<Hash32, u128> = HashMap::new();
    let mut fp_to_root: HashMap<u128, Hash32> = HashMap::new();
    root_to_fp.insert(State::new().root_hash(), 0);
    fp_to_root.insert(0, State::new().root_hash());
    let mut observed = 0u64;

    for seed in 0..SEEDS {
        let mut rng = Rng::new(0x57A7_E000 + seed);
        let keys = adversarial_keys(&mut rng);
        let mut pks: Vec<Arc<AccountKey>> = Vec::new();
        for i in 0..6 {
            let scheme = if i < 4 { Scheme::SlhDsaShake192s } else { Scheme::SlhDsaShake256s };
            pks.push(Arc::new(PublicKey::new(scheme, rng.bytes(scheme.public_key_len())).unwrap().into()));
        }
        let mut state = State::new();
        let mut model: BTreeMap<Address, Account> = BTreeMap::new();
        let mut fp: u128 = 0;
        let mut snapshots: Vec<(State, BTreeMap<Address, Account>, Hash32)> = Vec::new();
        // Small seeds use a small key universe so overwrites dominate.
        let universe = if seed % 2 == 0 { keys.len() } else { 60 + rng.usize(200) };

        for op in 0..OPS {
            let addr = keys[rng.usize(universe)];
            let acct = if rng.chance(1, 8) && model.contains_key(&addr) {
                model[&addr].clone() // overwrite with the identical value
            } else {
                Account {
                    balance: match rng.below(6) {
                        0 => 0,
                        1 => u64::MAX,
                        2 => rng.below(3),
                        _ => rng.next(),
                    },
                    nonce: if rng.chance(1, 2) { 0 } else { rng.below(4) },
                    key: if rng.chance(1, 3) { Some(rng.pick(&pks).clone()) } else { None },
                }
            };
            let root_before = state.root_hash();
            let old = model.insert(addr, acct.clone());
            if let Some(old) = &old {
                fp = fp.wrapping_sub(model_fingerprint(&addr, old));
            }
            fp = fp.wrapping_add(model_fingerprint(&addr, &acct));
            state.set(addr, acct.clone());

            assert_eq!(state.len(), model.len(), "seed {seed} op {op}");
            assert_eq!(state.get(&addr), Some(&acct));
            let root = state.root_hash();
            let changed = old.as_ref() != Some(&acct);
            assert_eq!(root != root_before, changed, "seed {seed} op {op}: root must change exactly when contents do");
            if let Some(prev) = root_to_fp.insert(root, fp) {
                assert_eq!(prev, fp, "seed {seed} op {op}: two different contents share a state root");
            }
            if let Some(prev) = fp_to_root.insert(fp, root) {
                assert_eq!(prev, root, "seed {seed} op {op}: identical contents gave two state roots");
            }
            observed += 1;

            // A neighbour that is absent must read as absent.
            let probe = keys[rng.usize(keys.len())];
            assert_eq!(state.get(&probe), model.get(&probe));
            assert_eq!(state.account(&probe), model.get(&probe).cloned().unwrap_or_default());

            if op % 500 == 499 {
                compare_with_model(&state, &model, &keys);
                // The same contents inserted in other orders give the same root.
                let mut order: Vec<(Address, Account)> = model.iter().map(|(a, b)| (*a, b.clone())).collect();
                assert_eq!(build_in_order(&order).root_hash(), root, "ascending order");
                order.reverse();
                assert_eq!(build_in_order(&order).root_hash(), root, "descending order");
                for _ in 0..2 {
                    rng.shuffle(&mut order);
                    let rebuilt = build_in_order(&order);
                    assert_eq!(rebuilt.root_hash(), root, "shuffled order");
                    assert_eq!(rebuilt.len(), model.len());
                }
                // Earlier snapshots are unaffected by everything written since.
                for (snap, snap_model, snap_root) in &snapshots {
                    assert_eq!(snap.root_hash(), *snap_root, "snapshot root moved");
                    compare_with_model(snap, snap_model, &keys[..keys.len().min(64)]);
                }
                snapshots.push((state.clone(), model.clone(), root));
            }
        }
    }
    eprintln!("state tree: {SEEDS} seeds x {OPS} ops, {observed} roots checked for collisions");
}

// =================================================================== 4. chain

const NOW: u64 = T0 + 1_000_000;

struct MBlock {
    block: Block,
    parent: Hash32,
    height: u64,
    work: u128,
    state: State,
    style: u8,
}

/// An independent record of every block ever mined in a scenario.
struct Model {
    params: ChainParams,
    blocks: HashMap<Hash32, MBlock>,
    order: Vec<Hash32>,
    genesis: Hash32,
    counter: u64,
}

impl Model {
    fn new(params: ChainParams) -> Model {
        let (block, state) = genesis_block(&params);
        let genesis = block.hash();
        let mut blocks = HashMap::new();
        blocks.insert(genesis, MBlock { block, parent: Hash32::ZERO, height: 0, work: 0, state, style: 0 });
        Model { params, blocks, order: vec![genesis], genesis, counter: 0 }
    }

    /// Median timestamp of `hash` and up to ten ancestors.
    fn mtp(&self, hash: &Hash32) -> u64 {
        let mut times = Vec::new();
        let mut cursor = *hash;
        while times.len() < MEDIAN_TIME_SPAN {
            let b = &self.blocks[&cursor];
            times.push(b.block.header.timestamp);
            if b.height == 0 {
                break;
            }
            cursor = b.parent;
        }
        times.sort_unstable();
        times[times.len() / 2]
    }

    fn mine(&mut self, parent: Hash32, timestamp: u64, miner: Address, txs: Vec<Tx>, style: u8) -> Hash32 {
        let pb = &self.blocks[&parent];
        let height = pb.height + 1;
        let difficulty = next_difficulty(&self.params, pb.height, pb.block.header.timestamp);
        let state = execute_block(&self.params, &pb.state, height, &miner, &txs, None).expect("model block must execute");
        self.counter += 1;
        let mut header = BlockHeader {
            version: BLOCK_VERSION,
            chain_id: self.params.chain_id,
            height,
            prev_hash: parent,
            tx_root: Block::tx_root(&txs),
            state_root: state.root_hash(),
            timestamp,
            difficulty,
            miner,
            nonce: self.counter << 40,
        };
        assert!(header.grind(u64::MAX), "no nonce found");
        let work = pb.work + u128::from(difficulty);
        let block = Block { header, txs };
        let hash = block.hash();
        self.blocks.insert(hash, MBlock { block, parent, height, work, state, style });
        self.order.push(hash);
        hash
    }

    /// Hashes from genesis to `hash`, inclusive.
    fn path(&self, hash: &Hash32) -> Vec<Hash32> {
        let mut out = vec![*hash];
        let mut cursor = *hash;
        while cursor != self.genesis {
            cursor = self.blocks[&cursor].parent;
            out.push(cursor);
        }
        out.reverse();
        out
    }

    /// Timestamp for a child of `parent` in the given style: 0 on schedule,
    /// 1 early (raises difficulty), 2 late (lowers it).
    fn styled_timestamp(&self, parent: &Hash32, style: u8, rng: &mut Rng) -> u64 {
        let height = self.blocks[parent].height + 1;
        let schedule = (self.params.genesis_time + height * self.params.block_time) as i64;
        let offset = match style {
            1 => -60 + rng.below(31) as i64,
            2 => 30 + rng.below(51) as i64,
            _ => -5 + rng.below(11) as i64,
        };
        ((schedule + offset) as u64).max(self.mtp(parent) + 1)
    }

    /// Up to two valid transfers on top of `parent`'s state.
    fn random_txs(&self, parent: &Hash32, wallets: &[Wallet], rng: &mut Rng) -> Vec<Tx> {
        let mut scratch = self.blocks[parent].state.clone();
        let mut txs = Vec::new();
        for _ in 0..rng.usize(3) {
            if !rng.chance(1, 2) {
                continue;
            }
            let w = rng.pick(wallets);
            let acct = scratch.account(&w.addr);
            if acct.balance < COIN {
                continue;
            }
            let to = if rng.chance(1, 2) { rng.pick(wallets).addr } else { test_addr(rng.below(8)) };
            let fee = 100_000 + rng.below(1000);
            let tx = Tx::transfer(self.params.chain_id, &w.sk, w.addr, acct.nonce, fee, to, 1 + rng.below(1000), acct.key.is_none()).unwrap();
            apply_tx(&mut scratch, &tx, &self.params, 1).expect("generated transaction must be valid");
            txs.push(tx);
        }
        txs
    }
}

struct Node {
    chain: Chain,
    /// Most total work of any block this node accepted.
    best_work: u128,
    /// Our prediction of the height below which the node has discarded state.
    pruned_below: u64,
}

impl Node {
    fn new(params: &ChainParams) -> Node {
        Node { chain: Chain::new(params.clone()).unwrap(), best_work: 0, pruned_below: 0 }
    }
    fn main(&self) -> Vec<Hash32> {
        (0..=self.chain.height()).map(|h| self.chain.main_hash_at(h).expect("main chain has a hash at every height")).collect()
    }
}

#[derive(Debug, PartialEq)]
enum Expect {
    AlreadyKnown,
    UnknownParent,
    ForkTooDeep,
    /// Valid, but not the new tip and too far behind the main chain to be stored.
    InsufficientWork,
    Accept { fork_height: u64, new_tip: bool },
}

fn expectation(model: &Model, node: &Node, hash: &Hash32) -> Expect {
    let b = &model.blocks[hash];
    if node.chain.contains(hash) {
        return Expect::AlreadyKnown;
    }
    if !node.chain.contains(&b.parent) {
        return Expect::UnknownParent;
    }
    let mut ancestor = b.parent;
    while !node.chain.is_on_main_chain(&ancestor) {
        // Pruning must never leave a stored block without its ancestors.
        assert!(node.chain.contains(&ancestor), "a stored side block has a pruned ancestor");
        ancestor = model.blocks[&ancestor].parent;
    }
    let fork_height = model.blocks[&ancestor].height;
    // State below `pruned_below` is gone, so nothing can be built directly on
    // those main-chain blocks. A side block stored at exactly `pruned_below`
    // keeps its state, so its branch (forking at `pruned_below - 1`) stays alive.
    if ancestor == b.parent && fork_height < node.pruned_below {
        return Expect::ForkTooDeep;
    }
    assert!(fork_height + 1 >= node.pruned_below, "a side branch forking below the finality depth is still stored");
    if b.work > node.chain.total_work() {
        return Expect::Accept { fork_height, new_tip: true };
    }
    let reference = node.chain.main_hash_at(node.chain.height().saturating_sub(SIDE_BRANCH_WINDOW)).unwrap();
    if b.work < model.blocks[&reference].work {
        return Expect::InsufficientWork;
    }
    Expect::Accept { fork_height, new_tip: false }
}

fn independent_subsidy(p: &ChainParams, height: u64) -> u64 {
    let halvings = height / p.halving_interval;
    if height == 0 || halvings >= 64 { 0 } else { p.initial_subsidy >> halvings }
}

fn check_node(model: &Model, node: &Node, replay: bool) {
    let c = &node.chain;
    let p = &model.params;
    let tip = c.tip_hash();
    let mb = model.blocks.get(&tip).expect("the tip is a block nobody mined");
    assert_eq!(c.height(), mb.height);
    assert_eq!(c.total_work(), mb.work);
    assert_eq!(c.total_work(), node.best_work, "the tip is not the heaviest branch the node accepted");
    assert_eq!(c.tip_header(), &mb.block.header);
    assert_eq!(c.genesis_hash(), model.genesis);

    // main_hash_at / is_on_main_chain / header agree with the ancestry of the tip.
    let path = model.path(&tip);
    assert_eq!(path.len() as u64, mb.height + 1);
    for (h, hash) in path.iter().enumerate() {
        assert_eq!(c.main_hash_at(h as u64), Some(*hash), "main chain at height {h}");
        assert!(c.contains(hash));
        assert_eq!(c.header(hash), Some(&model.blocks[hash].block.header));
    }
    assert_eq!(c.main_hash_at(mb.height + 1), None);
    assert_eq!(c.main_hash_at(u64::MAX), None);
    for (hash, b) in &model.blocks {
        let on_main = path.get(b.height as usize) == Some(hash);
        assert_eq!(c.is_on_main_chain(hash), on_main, "is_on_main_chain for a block at height {}", b.height);
    }
    assert!(!c.is_on_main_chain(&Hash32([0xEE; 32])));
    for (hash, b) in &model.blocks {
        if *hash != model.genesis && c.contains(hash) {
            assert!(c.contains(&b.parent), "a stored block at height {} has no stored parent", b.height);
            if !c.is_on_main_chain(hash) {
                assert!(b.height >= node.pruned_below, "a side block below the pruning height is still stored");
            }
        }
    }

    // State and supply.
    let state = c.tip_state();
    assert_eq!(state.root_hash(), mb.block.header.state_root);
    assert_eq!(state.root_hash(), mb.state.root_hash());
    let minted: u128 = (1..=mb.height).map(|h| u128::from(independent_subsidy(p, h))).sum();
    let alloc: u128 = p.alloc.iter().map(|(_, v)| u128::from(*v)).sum();
    assert_eq!(state.total_supply(), alloc + minted, "supply at height {}", mb.height);

    // Locator shape: tip first, genesis last, dense for ten entries, then doubling gaps.
    let loc = c.locator();
    assert_eq!(loc[0], tip);
    assert_eq!(*loc.last().unwrap(), model.genesis);
    let heights: Vec<u64> = loc.iter().map(|h| model.blocks[h].height).collect();
    for (i, h) in loc.iter().enumerate() {
        assert!(c.is_on_main_chain(h), "locator entry {i} is off the main chain");
        if i > 0 {
            let gap = heights[i - 1] - heights[i];
            let want = if i < 10 { 1 } else { 1u64 << (i - 9).min(63) };
            assert!(gap >= 1 && (gap == want || (heights[i] == 0 && gap <= want)), "locator gap {gap} at entry {i}, expected {want}");
        }
    }
    assert_eq!(c.find_fork_point(&loc), mb.height);
    assert_eq!(c.find_fork_point(&[]), 0);
    assert_eq!(c.find_fork_point(&[Hash32([0xEE; 32])]), 0);
    for k in 0..loc.len() {
        assert_eq!(c.find_fork_point(&loc[k..]), heights[k]);
    }

    assert_eq!(c.next_difficulty(), next_difficulty(p, mb.height, mb.block.header.timestamp));
    assert_eq!(c.min_next_timestamp(), model.mtp(&tip) + 1);

    if replay {
        // A fresh node fed the main chain in order ends in the identical place,
        // and the constant-memory header verifier agrees on the work.
        let mut fresh = Chain::new(p.clone()).unwrap();
        let mut hv = HeaderVerifier::new(p.clone()).unwrap();
        for hash in &path[1..] {
            let b = &model.blocks[hash].block;
            assert_eq!(fresh.add_block(b, NOW), Ok(Added::NewTip { disconnected: vec![], connected: vec![*hash] }));
            assert_eq!(hv.push(&b.header, NOW), Ok(()));
        }
        assert_eq!(fresh.tip_hash(), tip);
        assert_eq!(fresh.tip_state().root_hash(), state.root_hash());
        assert_eq!(fresh.total_work(), c.total_work());
        assert_eq!((hv.tip_hash(), hv.height(), hv.total_work()), (tip, mb.height, mb.work));
    }
}

#[derive(Default, Debug)]
struct ChainStats {
    delivered: u64,
    new_tips: u64,
    reorgs: u64,
    shorter_reorgs: u64,
    max_reorg: usize,
    side: u64,
    known: u64,
    unknown_parent: u64,
    too_deep: u64,
    insufficient_work: u64,
    mutants: u64,
    blocks: u64,
}

fn deliver(model: &Model, node: &mut Node, hash: &Hash32, stats: &mut ChainStats) {
    let exp = expectation(model, node, hash);
    let b = &model.blocks[hash];
    let pre_main = node.main();
    let pre_work = node.chain.total_work();
    let res = guarded(|| node.chain.add_block(&b.block, NOW)).unwrap_or_else(|p| panic!("add_block panicked: {p}"));
    stats.delivered += 1;
    let mut tip_changed = false;
    match exp {
        Expect::AlreadyKnown => {
            assert_eq!(res, Ok(Added::AlreadyKnown));
            stats.known += 1;
        }
        Expect::UnknownParent => {
            assert_eq!(res, Err(BlockError::UnknownParent));
            stats.unknown_parent += 1;
        }
        Expect::ForkTooDeep => {
            assert_eq!(res, Err(BlockError::ForkTooDeep));
            stats.too_deep += 1;
        }
        Expect::Accept { fork_height, new_tip } => {
            if new_tip {
                let path = model.path(hash);
                let connected = path[fork_height as usize + 1..].to_vec();
                let disconnected: Vec<Hash32> = pre_main[fork_height as usize + 1..].iter().rev().copied().collect();
                stats.new_tips += 1;
                if !disconnected.is_empty() {
                    stats.reorgs += 1;
                    stats.max_reorg = stats.max_reorg.max(disconnected.len());
                    if b.height < pre_main.len() as u64 - 1 {
                        stats.shorter_reorgs += 1;
                    }
                }
                assert_eq!(res, Ok(Added::NewTip { disconnected, connected }));
                node.pruned_below = node.pruned_below.max(b.height.saturating_sub(model.params.max_reorg_depth));
                tip_changed = true;
            } else {
                assert_eq!(res, Ok(Added::SideBranch));
                stats.side += 1;
            }
            node.best_work = node.best_work.max(b.work);
        }
        Expect::InsufficientWork => {
            assert_eq!(res, Err(BlockError::InsufficientWork));
            assert!(!node.chain.contains(hash), "a refused block was stored");
            stats.insufficient_work += 1;
        }
    }
    if tip_changed {
        assert_eq!(node.chain.tip_hash(), *hash);
        assert!(node.chain.total_work() > pre_work, "the tip moved to a branch without more work");
    } else {
        assert_eq!(node.main(), pre_main, "the main chain changed without a NewTip result");
    }
    check_node(model, node, tip_changed);
}

fn regrind(b: &mut Block) {
    b.header.nonce = 0;
    assert!(b.header.grind(u64::MAX));
}

/// Delivers an invalid variant of an otherwise acceptable block and checks the
/// specific rejection, then that nothing about the node changed.
fn inject_mutant(model: &Model, node: &mut Node, hash: &Hash32, rng: &mut Rng, stats: &mut ChainStats) {
    if !matches!(expectation(model, node, hash), Expect::Accept { .. }) {
        return;
    }
    let mb = &model.blocks[hash];
    let mut b = mb.block.clone();
    let kind = rng.below(13);
    let want: Box<dyn Fn(&BlockError) -> bool> = match kind {
        0 => {
            b.header.version += 1;
            regrind(&mut b);
            Box::new(|e| *e == BlockError::BadVersion)
        }
        1 => {
            b.header.chain_id += 1;
            regrind(&mut b);
            Box::new(|e| *e == BlockError::WrongChain)
        }
        2 => {
            b.header.height += if rng.chance(1, 2) { 1 } else { u64::MAX - b.header.height };
            regrind(&mut b);
            Box::new(|e| *e == BlockError::BadHeight)
        }
        3 => {
            let d = b.header.difficulty;
            b.header.difficulty = if rng.chance(1, 2) { d + 1 } else { 1.max(d / 2) };
            if b.header.difficulty == d {
                return;
            }
            regrind(&mut b);
            let got = b.header.difficulty;
            Box::new(move |e| *e == BlockError::BadDifficulty { expected: d, got })
        }
        4 => {
            if b.header.difficulty == 1 {
                return;
            }
            b.header.nonce = rng.next();
            while pow_ok(&b.header.hash(), b.header.difficulty) {
                b.header.nonce = b.header.nonce.wrapping_add(1);
            }
            Box::new(|e| *e == BlockError::BadProofOfWork)
        }
        5 => {
            b.header.timestamp = model.mtp(&mb.parent) - rng.below(2);
            regrind(&mut b);
            Box::new(|e| *e == BlockError::TimestampTooOld)
        }
        6 => {
            b.header.timestamp = if rng.chance(1, 2) { NOW + model.params.max_future_drift + 1 } else { u64::MAX };
            regrind(&mut b);
            Box::new(|e| *e == BlockError::TimestampTooFarAhead)
        }
        7 => {
            b.header.state_root.0[rng.usize(32)] ^= 1;
            regrind(&mut b);
            Box::new(|e| *e == BlockError::BadStateRoot)
        }
        8 => {
            b.header.tx_root.0[rng.usize(32)] ^= 1;
            regrind(&mut b);
            Box::new(|e| *e == BlockError::BadTxRoot)
        }
        9 => {
            b.header.miner.0[rng.usize(32)] ^= 1;
            regrind(&mut b);
            Box::new(|e| *e == BlockError::BadStateRoot)
        }
        10 => {
            // Same header (so the same block hash), different transactions.
            if b.txs.pop().is_none() {
                return;
            }
            Box::new(|e| *e == BlockError::BadTxRoot)
        }
        11 => {
            if b.txs.is_empty() {
                return;
            }
            let i = rng.usize(b.txs[0].signature.len());
            b.txs[0].signature[i] ^= 1;
            b.header.tx_root = Block::tx_root(&b.txs);
            regrind(&mut b);
            Box::new(|e| matches!(e, BlockError::BadTx { index: 0, error: TxError::BadSignature }))
        }
        _ => {
            b.header.prev_hash = Hash32(rng.arr32());
            regrind(&mut b);
            Box::new(|e| *e == BlockError::UnknownParent)
        }
    };
    let pre_main = node.main();
    let pre_work = node.chain.total_work();
    let res = guarded(|| node.chain.add_block(&b, NOW)).unwrap_or_else(|p| panic!("add_block panicked on mutant {kind}: {p}"));
    match res {
        Ok(added) => panic!("invalid block (mutant kind {kind}) was accepted: {added:?}"),
        Err(e) => assert!(want(&e), "mutant kind {kind}: unexpected error {e:?}"),
    }
    assert_eq!(node.main(), pre_main);
    assert_eq!(node.chain.total_work(), pre_work);
    assert!(!node.chain.contains(&b.hash()), "an invalid block was stored");
    stats.mutants += 1;
    check_node(model, node, false);
}

fn chain_params(depth: u64, wallets: &[Wallet]) -> ChainParams {
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.block_time = 10;
    p.difficulty_half_life = 40;
    p.max_reorg_depth = depth;
    p.halving_interval = 7;
    p.alloc = wallets.iter().map(|w| (w.addr, 1000 * COIN)).collect();
    p.validate().unwrap();
    p
}

fn check_fork_points(model: &Model, a: &Node, b: &Node) {
    let (ma, mb) = (a.main(), b.main());
    let common = ma.iter().zip(&mb).take_while(|(x, y)| x == y).count() as u64 - 1;
    let fp = a.chain.find_fork_point(&b.chain.locator());
    assert!(fp <= common, "fork point {fp} is above the real common ancestor {common}");
    assert_eq!(a.chain.main_hash_at(fp), b.chain.main_hash_at(fp));
    // Within the dense part of the peer's locator the answer is exact.
    if common + 9 >= b.chain.height() {
        assert_eq!(fp, common);
    }
    let _ = model;
}

#[test]
fn chain_fuzz_with_competing_branches() {
    const SEEDS: u64 = 48;
    const STEPS: usize = 170;
    let mut total = ChainStats::default();
    for seed in 0..SEEDS {
        let mut rng = Rng::new(0xC4A1_0000 + seed);
        let wallets: Vec<Wallet> = (0..3).map(|_| seeded_wallet(Scheme::MlDsa65, &mut rng)).collect();
        let depth = [3, 4, 5, 6, 20, 1000, 4, 24][(seed % 8) as usize];
        let params = chain_params(depth, &wallets);
        let mut model = Model::new(params.clone());
        let mut nodes: Vec<Node> = (0..3).map(|_| Node::new(&params)).collect();
        let mut stats = ChainStats::default();
        let mut last = model.genesis;

        // Deep finality depths need longer chains to reach the side-branch work window.
        let steps = if depth >= 20 { 3 * STEPS } else { STEPS };
        for _ in 0..steps {
            if rng.chance(6, 10) {
                // Mine on: a node's tip (usually), a recent block, or anything at all.
                let parent = match rng.below(10) {
                    0..=5 => rng.pick(&nodes).chain.tip_hash(),
                    6..=7 => {
                        let n = model.order.len();
                        model.order[n - 1 - rng.usize(n.min(8))]
                    }
                    _ => *rng.pick(&model.order),
                };
                let style = if rng.chance(4, 5) && parent != model.genesis { model.blocks[&parent].style } else { rng.below(3) as u8 };
                let ts = model.styled_timestamp(&parent, style, &mut rng);
                let txs = model.random_txs(&parent, &wallets, &mut rng);
                // Usually a per-style miner; sometimes an account that also sends transactions.
                let miner = if rng.chance(1, 5) { rng.pick(&wallets).addr } else { test_addr(100 + u64::from(style)) };
                last = model.mine(parent, ts, miner, txs, style);
                stats.blocks += 1;
            }
            let n = rng.usize(nodes.len());
            match rng.below(12) {
                0..=3 => deliver(&model, &mut nodes[n], &last, &mut stats),
                4 => {
                    let h = *rng.pick(&model.order);
                    deliver(&model, &mut nodes[n], &h, &mut stats);
                }
                5..=7 => {
                    // Catch up to some block: all its ancestors, oldest first.
                    let target = match rng.below(3) {
                        0 => last,
                        1 => nodes[(n + 1) % 3].chain.tip_hash(),
                        _ => *rng.pick(&model.order),
                    };
                    for h in model.path(&target) {
                        if !nodes[n].chain.contains(&h) {
                            deliver(&model, &mut nodes[n], &h, &mut stats);
                        }
                    }
                }
                8 => {
                    // The same, newest first: mostly UnknownParent, and must leave no trace.
                    let target = nodes[(n + 1) % 3].chain.tip_hash();
                    for h in model.path(&target).iter().rev().take(6) {
                        deliver(&model, &mut nodes[n], h, &mut stats);
                    }
                }
                9 => {
                    for node in nodes.iter_mut() {
                        deliver(&model, node, &last, &mut stats);
                    }
                }
                _ => {
                    let h = if rng.chance(1, 2) { last } else { *rng.pick(&model.order) };
                    inject_mutant(&model, &mut nodes[n], &h, &mut rng, &mut stats);
                    // The genuine block is still acceptable afterwards.
                    deliver(&model, &mut nodes[n], &h, &mut stats);
                }
            }
            let (i, j) = (rng.usize(3), rng.usize(3));
            check_fork_points(&model, &nodes[i], &nodes[j]);
        }
        // Finally bring every node up to the heaviest block in the model where possible.
        for node in nodes.iter_mut() {
            check_node(&model, node, true);
        }
        eprintln!("chain fuzz seed {seed} (max_reorg_depth {depth}): {stats:?}");
        total.delivered += stats.delivered;
        total.new_tips += stats.new_tips;
        total.reorgs += stats.reorgs;
        total.shorter_reorgs += stats.shorter_reorgs;
        total.max_reorg = total.max_reorg.max(stats.max_reorg);
        total.side += stats.side;
        total.known += stats.known;
        total.unknown_parent += stats.unknown_parent;
        total.too_deep += stats.too_deep;
        total.insufficient_work += stats.insufficient_work;
        total.mutants += stats.mutants;
        total.blocks += stats.blocks;
    }
    eprintln!("chain fuzz total: {total:?}");
    // The scenario generator must actually exercise the interesting paths.
    assert!(total.reorgs > 200, "too few reorgs: {total:?}");
    assert!(total.shorter_reorgs > 0, "no reorg to a heavier but shorter branch: {total:?}");
    assert!(total.too_deep > 0 && total.unknown_parent > 0 && total.side > 0 && total.known > 0, "{total:?}");
    assert!(total.insufficient_work > 0, "the side-branch work window was never exercised: {total:?}");
    assert!(total.mutants > 300, "{total:?}");
}

/// A deterministic reorg from a long, low-difficulty branch to a shorter
/// branch with more total work, and the same attempt across the finality depth.
#[test]
fn reorg_to_heavier_but_shorter_branch() {
    let mut rng = Rng::new(0xC4A1_5005);
    let wallets = vec![seeded_wallet(Scheme::MlDsa65, &mut rng)];
    for depth in [1000u64, 5] {
        let params = chain_params(depth, &wallets);
        let mut model = Model::new(params.clone());
        let mut node = Node::new(&params);
        let mut stats = ChainStats::default();

        // Branch A: late timestamps, so each block carries little work.
        let mut a_tip = model.genesis;
        let mut a_blocks = Vec::new();
        for i in 0..12 {
            let ts = model.styled_timestamp(&a_tip, 2, &mut rng);
            let txs = if i == 2 { model.random_txs(&a_tip, &wallets, &mut Rng::new(3)) } else { vec![] };
            a_tip = model.mine(a_tip, ts, test_addr(1), txs, 2);
            a_blocks.push(a_tip);
        }
        // Branch B from genesis: the earliest legal timestamps, so difficulty climbs.
        let mut b_tip = model.genesis;
        let mut b_blocks = Vec::new();
        while model.blocks[&b_tip].work <= model.blocks[&a_tip].work {
            let ts = model.mtp(&b_tip) + 1;
            b_tip = model.mine(b_tip, ts, test_addr(2), vec![], 1);
            b_blocks.push(b_tip);
        }
        assert!(b_blocks.len() < a_blocks.len(), "branch B should be shorter ({} vs {})", b_blocks.len(), a_blocks.len());
        assert!(model.blocks[&b_tip].block.header.difficulty > model.blocks[&a_tip].block.header.difficulty);

        for h in &a_blocks {
            deliver(&model, &mut node, h, &mut stats);
        }
        assert_eq!(node.chain.height(), 12);
        for h in &b_blocks {
            // `deliver` predicts and asserts the exact outcome of each block.
            deliver(&model, &mut node, h, &mut stats);
        }
        if depth == 1000 {
            assert_eq!(node.chain.tip_hash(), b_tip, "the heavier branch must win although it is shorter");
            assert_eq!(node.chain.height(), b_blocks.len() as u64);
            assert_eq!(stats.shorter_reorgs, 1);
            assert_eq!(stats.max_reorg, 12);
            assert_eq!(node.chain.main_hash_at(12), None);
            assert!(!node.chain.is_on_main_chain(&a_tip));
            // Going back needs strictly more work again.
            let ts = model.styled_timestamp(&a_tip, 2, &mut rng);
            let a13 = model.mine(a_tip, ts, test_addr(1), vec![], 2);
            deliver(&model, &mut node, &a13, &mut stats);
            assert_eq!(node.chain.tip_hash(), b_tip);
        } else {
            // Genesis is 12 blocks below the tip, far beyond a depth of 5.
            assert_eq!(node.chain.tip_hash(), a_tip, "a fork below the finality depth must not win");
            assert_eq!(stats.too_deep, 1, "the first block of branch B is rejected as too deep");
            assert_eq!(stats.unknown_parent as usize, b_blocks.len() - 1);
        }
    }
}

// Regression test. Against the source as first audited, `Chain::prune` removed
// side blocks below the pruning height but kept their descendants, and
// `add_block` only required the parent to have a state snapshot; the reorg walk
// (`&self.entries[&cursor]`) then panicked on the pruned ancestor once the stale
// branch out-worked the main chain. chain.rs was changed while this audit ran
// (prune now removes descendants, the walk returns `ForkTooDeep`); this pins it.
#[test]
fn stale_side_branch_below_finality_depth_cannot_be_extended() {
    let params = chain_params(3, &[]);
    let mut model = Model::new(params.clone());
    let mut chain = Chain::new(params.clone()).unwrap();
    let on_schedule = |h: u64| T0 + h * 10;

    let mut main = vec![model.genesis];
    let mut side = vec![model.genesis];
    for h in 1..=6u64 {
        main.push(model.mine(main[h as usize - 1], on_schedule(h), test_addr(1), vec![], 0));
        side.push(model.mine(side[h as usize - 1], on_schedule(h), test_addr(2), vec![], 0));
    }
    // A block arriving late directly on the (by then final) fork point, for comparison.
    let late = model.mine(model.genesis, on_schedule(1), test_addr(3), vec![], 0);
    let block = |h: &Hash32| model.blocks[h].block.clone();

    for h in 1..=3 {
        assert!(matches!(chain.add_block(&block(&main[h]), NOW), Ok(Added::NewTip { .. })));
    }
    for h in 1..=3 {
        assert_eq!(chain.add_block(&block(&side[h]), NOW), Ok(Added::SideBranch), "equal work: first seen stays");
    }
    for h in 4..=5 {
        assert!(matches!(chain.add_block(&block(&main[h]), NOW), Ok(Added::NewTip { .. })));
    }
    // The tip is at height 5 and max_reorg_depth is 3: heights 0 and 1 are final,
    // and the side branch forks from genesis. A fresh block on the fork point is refused...
    assert_eq!(chain.add_block(&block(&late), NOW), Err(BlockError::ForkTooDeep));

    // ...so extending the stale side branch must be refused as well, and must not panic.
    let tip_before = chain.tip_hash();
    for h in 4..=6 {
        let b = block(&side[h]);
        let r = guarded(|| chain.add_block(&b, NOW)).unwrap_or_else(|p| panic!("add_block panicked on the side block at height {h}: {p}"));
        assert!(
            matches!(r, Err(BlockError::ForkTooDeep) | Err(BlockError::UnknownParent)),
            "a branch forking 5 blocks below the tip (max_reorg_depth 3) was extended at height {h}: {r:?}"
        );
        assert!(!chain.contains(&side[h]));
    }
    assert_eq!(chain.tip_hash(), tip_before);
    // The whole stale branch is gone, not just its pruned root.
    for h in 1..=3 {
        assert!(!chain.contains(&side[h]), "stale side block at height {h} is still stored");
    }
}

// ============================================================== 5. difficulty

fn edge_u64(rng: &mut Rng) -> u64 {
    match rng.below(9) {
        0 => 0,
        1 => 1,
        2 => u64::MAX,
        3 => u64::MAX - rng.below(1000),
        4 => rng.below(1000),
        5 => 1u64 << rng.below(64),
        6 => (1u64 << rng.below(64)).wrapping_sub(1),
        7 => rng.next() >> rng.below(64),
        _ => rng.next(),
    }
}

/// Largest values `ChainParams::validate` accepts.
const MAX_BLOCK_TIME: u64 = 86_400;
const MAX_HALF_LIFE: u64 = 10 * 365 * 86_400;

/// Arbitrary parameters within what `ChainParams::validate` allows.
fn difficulty_params(rng: &mut Rng) -> ChainParams {
    let mut p = ChainParams::dev(0);
    p.genesis_time = edge_u64(rng);
    p.block_time = match rng.below(3) {
        0 => MAX_BLOCK_TIME,
        1 => 1,
        _ => 1 + edge_u64(rng) % MAX_BLOCK_TIME,
    };
    p.difficulty_half_life = match rng.below(3) {
        0 => MAX_HALF_LIFE,
        1 => 1,
        _ => 1 + edge_u64(rng) % MAX_HALF_LIFE,
    };
    p.initial_difficulty = edge_u64(rng).max(1);
    p.min_difficulty = if rng.chance(1, 3) { 1 } else { 1 + edge_u64(rng) % p.initial_difficulty };
    p.validate().expect("generated parameters must be valid");
    p
}

#[test]
fn difficulty_is_bounded_and_monotonic() {
    let mut rng = Rng::new(0xD1FF_0001);
    let mut failures: Vec<String> = Vec::new();
    let (mut evals, mut interior) = (0u64, 0u64);

    let mut eval = |p: &ChainParams, h: u64, t: u64, failures: &mut Vec<String>| -> Option<u64> {
        evals += 1;
        match guarded(|| next_difficulty(p, h, t)) {
            Err(panic) => {
                if failures.len() < 20 {
                    failures.push(format!("next_difficulty panicked ({panic}) for height {h}, time {t}, {p:?}"));
                }
                None
            }
            Ok(d) => {
                if d < p.min_difficulty && failures.len() < 20 {
                    failures.push(format!("difficulty {d} below the minimum for height {h}, time {t}, {p:?}"));
                }
                if d > p.min_difficulty && d < u64::MAX {
                    interior += 1;
                }
                Some(d)
            }
        }
    };

    // Any valid parameters with any height and any timestamp, extremes included.
    for _ in 0..250_000u64 {
        let p = difficulty_params(&mut rng);
        let (h1, h2) = (edge_u64(&mut rng), edge_u64(&mut rng));
        let (t1, t2) = (edge_u64(&mut rng), edge_u64(&mut rng));
        let (h_lo, h_hi) = (h1.min(h2), h1.max(h2));
        let (t_lo, t_hi) = (t1.min(t2), t1.max(t2));
        let a = eval(&p, h_lo, t_lo, &mut failures);
        let b = eval(&p, h_lo, t_hi, &mut failures);
        let c = eval(&p, h_hi, t_lo, &mut failures);
        if let (Some(a), Some(b), Some(c)) = (a, b, c) {
            if b > a {
                failures.push(format!("difficulty rose from {a} to {b} as parent time went {t_lo} -> {t_hi} (height {h_lo}, {p:?})"));
            }
            if c < a {
                failures.push(format!("difficulty fell from {a} to {c} as height went {h_lo} -> {h_hi} (time {t_lo}, {p:?})"));
            }
        }
        if failures.len() > 20 {
            break;
        }
    }

    // Near the schedule, where the result is not clamped: fine-grained steps.
    for _ in 0..250_000u64 {
        let mut p = ChainParams::dev(0);
        p.genesis_time = rng.below(1 << 40);
        p.block_time = (1 + rand_pow(&mut rng, 18)).min(MAX_BLOCK_TIME);
        p.difficulty_half_life = (1 + rand_pow(&mut rng, 29)).min(MAX_HALF_LIFE);
        p.initial_difficulty = 1 + (rng.next() >> rng.below(64));
        p.min_difficulty = 1 + rng.below(p.initial_difficulty.min(1 << 10));
        p.validate().expect("generated parameters must be valid");
        let h = rng.below(1 << 20);
        let on_time = p.genesis_time + (h + 1) * p.block_time;
        // Up to +-40 half-lives off schedule.
        let span = p.difficulty_half_life.saturating_mul(40).min(1 << 40);
        let t = (on_time + rng.below(span)).saturating_sub(rng.below(span));
        let dt = match rng.below(4) {
            0 => 1,
            1 => rng.below(p.difficulty_half_life) + 1,
            2 => p.difficulty_half_life,
            _ => rng.below(span) + 1,
        };
        let dh = 1 + rand_pow(&mut rng, 12);
        let d = eval(&p, h, t, &mut failures);
        let later = eval(&p, h, t + dt, &mut failures);
        let higher = eval(&p, h + dh, t, &mut failures);
        if let (Some(d), Some(later), Some(higher)) = (d, later, higher) {
            if later > d {
                failures.push(format!("difficulty rose {d} -> {later} for time {t} -> {} (height {h}, {p:?})", t + dt));
            }
            if higher < d {
                failures.push(format!("difficulty fell {d} -> {higher} for height {h} -> {} (time {t}, {p:?})", h + dh));
            }
        }
        // Exactly on schedule the difficulty is the initial one, at any height.
        if eval(&p, h, on_time, &mut failures) != Some(p.initial_difficulty) {
            failures.push(format!("on-schedule difficulty is not the initial difficulty (height {h}, {p:?})"));
        }
        // One half-life early doubles it, one late halves it (when not clamped).
        if on_time >= p.difficulty_half_life && p.initial_difficulty < 1 << 62 {
            if eval(&p, h, on_time - p.difficulty_half_life, &mut failures) != Some(p.initial_difficulty * 2) {
                failures.push(format!("one half-life early is not double (height {h}, {p:?})"));
            }
            let half = (p.initial_difficulty / 2).max(p.min_difficulty);
            if eval(&p, h, on_time + p.difficulty_half_life, &mut failures) != Some(half) {
                failures.push(format!("one half-life late is not half (height {h}, {p:?})"));
            }
        }
        if failures.len() > 20 {
            break;
        }
    }
    eprintln!("difficulty: {evals} evaluations, {interior} strictly inside (min, u64::MAX)");
    report("next_difficulty", &failures);
    assert!(interior > 200_000, "the monotonicity checks were mostly vacuous ({interior} interior results)");
}

#[test]
fn pow_ok_matches_exact_arithmetic() {
    let mut rng = Rng::new(0xD1FF_0002);
    for _ in 0..1_000_000u64 {
        let d = edge_u64(&mut rng);
        let mut hash = rng.arr32();
        // Half the time sit right on the threshold for this difficulty.
        if d != 0 && rng.chance(1, 2) {
            let threshold = u128::MAX / u128::from(d);
            let top = match rng.below(3) {
                0 => threshold,
                1 => threshold.saturating_add(1 + u128::from(rng.below(3))),
                _ => threshold.saturating_sub(u128::from(rng.below(3))),
            };
            hash[..16].copy_from_slice(&top.to_be_bytes());
        }
        let top = u128::from_be_bytes(hash[..16].try_into().unwrap());
        // top <= floor((2^128-1)/d)  <=>  top * d <= 2^128-1.
        let want = d != 0 && top.checked_mul(u128::from(d)).is_some();
        let got = pow_ok(&Hash32(hash), d);
        assert_eq!(got, want, "pow_ok(top = {top:#x}, difficulty = {d})");
        if got && d > 1 {
            assert!(pow_ok(&Hash32(hash), d - 1), "passing a difficulty must pass every lower one");
        }
        if !got && d != 0 && d < u64::MAX {
            assert!(!pow_ok(&Hash32(hash), d + 1));
        }
    }
    assert!(!pow_ok(&Hash32([0; 32]), 0));
    assert!(pow_ok(&Hash32([0xff; 32]), 1));
    assert!(pow_ok(&Hash32([0; 32]), u64::MAX));
}

// Regression test. Against the source as first audited, `validate` accepted any
// positive `block_time`, and `(parent_height + 1) * block_time * 65536` could
// overflow i128 inside `next_difficulty` (a panic, since overflow checks are on
// in every profile). params.rs now bounds both `block_time` and
// `difficulty_half_life`; this pins the bound and the worst case inside it.
#[test]
fn difficulty_parameters_that_could_overflow_are_rejected() {
    for (block_time, half_life) in [(u64::MAX, 600), (MAX_BLOCK_TIME + 1, 600), (10, u64::MAX), (10, MAX_HALF_LIFE + 1), (0, 600), (10, 0)] {
        let mut p = ChainParams::dev(T0);
        p.block_time = block_time;
        p.difficulty_half_life = half_life;
        assert!(p.validate().is_err(), "block_time {block_time}, half-life {half_life} accepted");
        assert!(Chain::new(p).is_err());
    }
    for genesis_time in [0, T0, u64::MAX] {
        for half_life in [1, MAX_HALF_LIFE] {
            let mut p = ChainParams::dev(genesis_time);
            p.block_time = MAX_BLOCK_TIME;
            p.difficulty_half_life = half_life;
            p.initial_difficulty = u64::MAX;
            p.validate().unwrap();
            for height in [0, 1, u64::MAX - 1, u64::MAX] {
                for time in [0, 1, genesis_time, u64::MAX] {
                    let d = guarded(|| next_difficulty(&p, height, time)).unwrap_or_else(|m| panic!("next_difficulty panicked: {m}"));
                    assert!(d >= p.min_difficulty);
                }
            }
            // A chain whose genesis is at the end of time still answers without panicking.
            let chain = Chain::new(p).unwrap();
            let _ = guarded(|| (chain.min_next_timestamp(), chain.next_difficulty())).unwrap_or_else(|m| panic!("panicked: {m}"));
        }
    }
}

// ================================================================= 6. mempool

fn check_order(selected: &[Arc<Tx>], tip: &State) {
    let mut next: HashMap<Address, u64> = HashMap::new();
    let mut seen = HashSet::new();
    for tx in selected {
        assert!(seen.insert(tx.id()), "select returned a transaction twice");
        let expect = next.entry(tx.body.from).or_insert_with(|| tip.account(&tx.body.from).nonce);
        assert_eq!(tx.body.nonce, *expect, "select returned a sender's transactions out of order or with a gap");
        *expect += 1;
    }
}

fn check_pool(pool: &Mempool, chain: &Chain, known: &HashMap<Hash32, Tx>, wallets: &[Wallet], max_bytes: usize, rng: &mut Rng) {
    let tip = chain.tip_state();
    let (mut sum, mut count) = (0usize, 0usize);
    let mut per_sender: HashMap<Address, u64> = HashMap::new();
    for id in known.keys() {
        if let Some(tx) = pool.get(id) {
            assert!(pool.contains(id));
            assert_eq!(tx.id(), *id);
            sum += tx.encoded_len();
            count += 1;
            *per_sender.entry(tx.body.from).or_default() += 1;
        } else {
            assert!(!pool.contains(id));
        }
    }
    assert_eq!(count, pool.len(), "the pool holds a transaction it was never given");
    assert_eq!(sum, pool.bytes(), "byte accounting drifted");
    assert!(pool.bytes() <= max_bytes, "pool exceeds its byte limit");
    assert_eq!(pool.is_empty(), count == 0);

    let all = pool.select(usize::MAX);
    assert_eq!(all.len(), pool.len(), "a pooled transaction is not selectable");
    check_order(&all, tip);
    let budget = rng.usize(26_000);
    let some = pool.select(budget);
    assert!(some.iter().map(|t| t.encoded_len()).sum::<usize>() <= budget, "select exceeded its budget");
    check_order(&some, tip);
    assert!(pool.select(0).is_empty());

    for w in wallets {
        let pending = per_sender.get(&w.addr).copied().unwrap_or(0);
        assert_eq!(pool.next_nonce(&w.addr, tip), tip.account(&w.addr).nonce + pending);
        assert_eq!(pool.has_pending(&w.addr), pending > 0);
    }
}

#[test]
fn mempool_fuzz_accounting_ordering_and_templates() {
    const SEEDS: u64 = 10;
    const OPS: usize = 500;
    const MAX_POOL: usize = 30_000;
    let (mut adds, mut fulls, mut evicting_adds, mut blocks, mut reorgs, mut mined_txs) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);

    for seed in 0..SEEDS {
        let mut rng = Rng::new(0x9001_0000 + seed);
        let wallets: Vec<Wallet> = [Scheme::MlDsa65, Scheme::MlDsa65, Scheme::MlDsa65, Scheme::MlDsa65, Scheme::HybridEd25519MlDsa65, Scheme::MlDsa87]
            .into_iter()
            .map(|s| seeded_wallet(s, &mut rng))
            .collect();
        let mut p = ChainParams::dev(T0);
        p.initial_difficulty = 4;
        p.min_difficulty = 1;
        p.max_tx_bytes = 8192;
        p.max_block_bytes = 20_000;
        p.alloc = wallets.iter().map(|w| (w.addr, 1000 * COIN)).collect();
        let alloc_total: u128 = 1000 * u128::from(COIN) * wallets.len() as u128;
        let block_budget = p.max_block_bytes as usize - HEADER_LEN - 4;
        let ts_at = |h: u64| T0 + h * 10;

        let mut chain = Chain::new(p.clone()).unwrap();
        let mut pool = Mempool::new(p.clone(), MAX_POOL);
        let mut known: HashMap<Hash32, Tx> = HashMap::new();
        let mut store: HashMap<Hash32, Block> = HashMap::new();
        let mut main_blocks: Vec<Block> = Vec::new();

        let make_tx = |rng: &mut Rng, w: &Wallet, pool: &Mempool, tip: &State| -> Tx {
            let nonce = pool.next_nonce(&w.addr, tip);
            let reveal = tip.account(&w.addr).key.is_none() && !pool.has_pending(&w.addr);
            let to = if rng.chance(1, 2) { rng.pick(&wallets).addr } else { test_addr(rng.below(5)) };
            let fee = 8000 + rng.below(80_000);
            Tx::transfer(p.chain_id, &w.sk, w.addr, nonce, fee, to, 1 + rng.below(COIN), reveal).unwrap()
        };

        for op in 0..OPS {
            let roll = rng.below(100);
            if roll < 55 {
                // A valid transaction.
                let w = rng.pick(&wallets);
                let tx = make_tx(&mut rng, w, &pool, chain.tip_state());
                let id = tx.id();
                let pre_len = pool.len();
                known.insert(id, tx.clone());
                adds += 1;
                match pool.add_at_tip(tx, &chain) {
                    Ok(got) => {
                        assert_eq!(got, id);
                        assert!(pool.contains(&id));
                        if pool.len() <= pre_len {
                            evicting_adds += 1;
                        }
                    }
                    Err(MempoolError::Full) => {
                        fulls += 1;
                        assert!(!pool.contains(&id));
                        assert_eq!(pool.len(), pre_len, "a transaction refused as Full still evicted others");
                    }
                    Err(e) => panic!("seed {seed} op {op}: a valid transaction was refused: {e:?}"),
                }
            } else if roll < 67 {
                // Invalid submissions must be refused and leave the pool untouched.
                let w = rng.pick(&wallets);
                let tip = chain.tip_state();
                let good = make_tx(&mut rng, w, &pool, tip);
                let before = (pool.len(), pool.bytes());
                let (bad, want): (Tx, Box<dyn Fn(&MempoolError) -> bool>) = match rng.below(5) {
                    0 => {
                        let t = Tx::transfer(p.chain_id, &w.sk, w.addr, good.body.nonce + 1, 50_000, test_addr(1), 1, good.auth_key.is_some()).unwrap();
                        (t, Box::new(|e| matches!(e, MempoolError::Invalid(TxError::BadNonce { .. }))))
                    }
                    1 => {
                        let mut t = good.clone();
                        let i = rng.usize(t.signature.len());
                        t.signature[i] ^= 0x10;
                        (t, Box::new(|e| *e == MempoolError::Invalid(TxError::BadSignature)))
                    }
                    2 => {
                        let mut t = good.clone();
                        t.body.fee += 1; // body changed after signing
                        (t, Box::new(|e| *e == MempoolError::Invalid(TxError::BadSignature)))
                    }
                    3 => {
                        let t = Tx::transfer(p.chain_id + 1, &w.sk, w.addr, good.body.nonce, 50_000, test_addr(1), 1, good.auth_key.is_some()).unwrap();
                        (t, Box::new(|e| *e == MempoolError::Invalid(TxError::WrongChain)))
                    }
                    _ => {
                        let Some(dup) = known.keys().find_map(|id| pool.get(id)) else { continue };
                        ((*dup).clone(), Box::new(|e| *e == MempoolError::AlreadyKnown))
                    }
                };
                match pool.add(bad, tip) {
                    Ok(_) => panic!("seed {seed} op {op}: an invalid transaction entered the pool"),
                    Err(e) => assert!(want(&e), "seed {seed} op {op}: unexpected error {e:?}"),
                }
                assert_eq!((pool.len(), pool.bytes()), before, "a refused transaction changed the pool");
            } else if roll < 85 {
                // Mine whatever the pool offers; the template must be accepted as is.
                let h = chain.height() + 1;
                let mut block = build_template(&chain, &pool, test_addr(900 + rng.below(3)), ts_at(h));
                let selected = pool.select(block_budget);
                assert_eq!(
                    block.txs.iter().map(Tx::id).collect::<Vec<_>>(),
                    selected.iter().map(|t| t.id()).collect::<Vec<_>>(),
                    "the template dropped or reordered pooled transactions"
                );
                assert!(block.encode().len() <= p.max_block_bytes as usize);
                assert!(block.header.grind(u64::MAX));
                let hash = block.hash();
                let res = chain.add_block(&block, block.header.timestamp);
                assert_eq!(res, Ok(Added::NewTip { disconnected: vec![], connected: vec![hash] }), "seed {seed} op {op}: template rejected");
                let pre_len = pool.len();
                pool.revalidate(chain.tip_state(), Vec::new());
                for tx in &block.txs {
                    assert!(!pool.contains(&tx.id()), "a mined transaction stayed in the pool");
                }
                assert_eq!(pool.len(), pre_len - block.txs.len(), "revalidation dropped transactions that are still valid");
                mined_txs += block.txs.len() as u64;
                blocks += 1;
                store.insert(hash, block.clone());
                main_blocks.push(block);
            } else if roll < 93 && chain.height() >= 1 {
                // A competing branch replaces the last one or two blocks.
                let k = (1 + rng.usize(2)).min(chain.height() as usize);
                let fork = chain.height() as usize - k;
                let mut rival = Chain::new(p.clone()).unwrap();
                for b in &main_blocks[..fork] {
                    rival.add_block(b, NOW).unwrap();
                }
                let mut rival_pool = Mempool::new(p.clone(), 1 << 20);
                let mut new_blocks = Vec::new();
                for _ in 0..=k {
                    // Sometimes the rival branch carries its own (conflicting) transactions.
                    if rng.chance(1, 2) {
                        let w = rng.pick(&wallets);
                        let tx = make_tx(&mut rng, w, &rival_pool, rival.tip_state());
                        known.insert(tx.id(), tx.clone());
                        rival_pool.add_at_tip(tx, &rival).unwrap();
                    }
                    let h = rival.height() + 1;
                    let mut b = build_template(&rival, &rival_pool, test_addr(10_000 + reorgs + 1000 * seed), ts_at(h));
                    assert!(b.header.grind(u64::MAX));
                    assert!(matches!(rival.add_block(&b, NOW), Ok(Added::NewTip { .. })));
                    rival_pool.revalidate(rival.tip_state(), Vec::new());
                    new_blocks.push(b);
                }
                let mut extra = Vec::new();
                for (i, b) in new_blocks.iter().enumerate() {
                    match chain.add_block(b, NOW).unwrap() {
                        Added::SideBranch => assert!(i < k),
                        Added::NewTip { disconnected, connected } => {
                            assert_eq!(i, k, "the rival branch won before it had more work");
                            assert_eq!(disconnected.len(), k);
                            assert_eq!(connected.len(), k + 1);
                            for h in &disconnected {
                                extra.extend(store[h].txs.iter().cloned());
                            }
                        }
                        Added::AlreadyKnown => panic!("rival block already known"),
                    }
                    store.insert(b.hash(), b.clone());
                }
                assert_eq!(chain.tip_hash(), rival.tip_hash());
                main_blocks.truncate(fork);
                main_blocks.extend(new_blocks);
                pool.revalidate(chain.tip_state(), extra);
                reorgs += 1;
            } else {
                // Revalidating against an unchanged tip must not lose anything.
                let before: HashSet<Hash32> = known.keys().filter(|id| pool.contains(id)).copied().collect();
                pool.revalidate(chain.tip_state(), Vec::new());
                let after: HashSet<Hash32> = known.keys().filter(|id| pool.contains(id)).copied().collect();
                assert_eq!(before, after, "a no-op revalidation changed the pool");
            }

            check_pool(&pool, &chain, &known, &wallets, MAX_POOL, &mut rng);
            assert_eq!(chain.height() as usize, main_blocks.len());
            assert_eq!(chain.tip_state().total_supply(), alloc_total + u128::from(chain.height()) * u128::from(p.initial_subsidy));
        }
    }
    eprintln!(
        "mempool fuzz: {adds} valid adds, {fulls} refused as full, {evicting_adds} admitted by evicting others, \
         {blocks} template blocks with {mined_txs} transactions, {reorgs} reorgs"
    );
    assert!(blocks > 100 && reorgs > 20 && fulls > 20 && evicting_adds > 20 && mined_txs > 200, "the scenario did not exercise the pool enough");
}

/// A pending rotation followed by a transaction signed with the new key is
/// admitted, selected in order and mined from the template.
#[test]
fn mempool_handles_pending_key_rotation() {
    let mut rng = Rng::new(0x9001_5005);
    let a = seeded_wallet(Scheme::MlDsa65, &mut rng);
    let n = seeded_wallet(Scheme::HybridEd25519MlDsa65, &mut rng);
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 4;
    p.min_difficulty = 1;
    p.alloc = vec![(a.addr, 10 * COIN)];
    let mut chain = Chain::new(p.clone()).unwrap();
    let mut pool = Mempool::new(p.clone(), 1 << 20);

    let rot = Tx::rotate_key(p.chain_id, &a.sk, a.addr, 0, BIG_FEE, &n.sk, true).unwrap();
    let old_key_next = Tx::transfer(p.chain_id, &a.sk, a.addr, 1, BIG_FEE, test_addr(1), 5, false).unwrap();
    let new_key_next = Tx::transfer(p.chain_id, &n.sk, a.addr, 1, BIG_FEE, test_addr(1), 5, false).unwrap();
    pool.add_at_tip(rot, &chain).unwrap();
    assert_eq!(pool.add_at_tip(old_key_next, &chain), Err(MempoolError::Invalid(TxError::BadSignature)));
    pool.add_at_tip(new_key_next, &chain).unwrap();
    check_order(&pool.select(usize::MAX), chain.tip_state());

    let mut block = build_template(&chain, &pool, test_addr(2), T0 + 10);
    assert_eq!(block.txs.len(), 2);
    assert!(block.header.grind(u64::MAX));
    assert!(matches!(chain.add_block(&block, NOW), Ok(Added::NewTip { .. })));
    pool.revalidate(chain.tip_state(), Vec::new());
    assert!(pool.is_empty() && pool.bytes() == 0);
    assert_eq!(chain.tip_state().account(&a.addr).key.as_deref(), Some(&n.pk.clone().into()));
}

// Regression test. Against the source as first audited, `Mempool::add` evicted
// cheaper transactions one at a time and only then found the newcomer still
// did not fit, returning `Full` with the victims gone (so an oversized or
// mid-priced transaction could flush other senders' transactions for free).
// mempool.rs now plans the whole eviction first; this pins it.
#[test]
fn mempool_refused_transaction_evicts_nothing() {
    let mut rng = Rng::new(0x9001_F001);
    let a = seeded_wallet(Scheme::MlDsa65, &mut rng);
    let b = seeded_wallet(Scheme::MlDsa65, &mut rng);
    let c = seeded_wallet(Scheme::MlDsa87, &mut rng);
    let mut p = ChainParams::dev(T0);
    p.alloc = vec![(a.addr, 100 * COIN), (b.addr, 100 * COIN), (c.addr, 100 * COIN)];
    let chain = Chain::new(p.clone()).unwrap();
    let dest = test_addr(1);
    let ta = Tx::transfer(p.chain_id, &a.sk, a.addr, 0, 6_000, dest, 1, true).unwrap(); // about 1.1 per byte
    let tb = Tx::transfer(p.chain_id, &b.sk, b.addr, 0, 5_000_000, dest, 1, true).unwrap(); // about 930 per byte
    let tc = Tx::transfer(p.chain_id, &c.sk, c.addr, 0, 1_000_000, dest, 1, true).unwrap(); // about 137 per byte
    let (sa, sc) = (ta.encoded_len(), tc.encoded_len());
    assert!(sc > sa);
    let mut problems = Vec::new();

    // Variant 1: the newcomer is larger than the entire pool, so it can never be admitted.
    let mut pool = Mempool::new(p.clone(), sc - 1);
    pool.add_at_tip(ta.clone(), &chain).unwrap();
    assert_eq!(pool.add_at_tip(tc.clone(), &chain), Err(MempoolError::Full));
    if !pool.contains(&ta.id()) {
        problems.push(format!(
            "a {sc}-byte transaction that cannot fit a {}-byte pool was refused as Full, but evicted the pooled transaction (pool now holds {})",
            sc - 1,
            pool.len()
        ));
    }

    // Variant 2: evicting the one cheaper transaction is not enough, and the other is not cheaper.
    let mut pool = Mempool::new(p.clone(), 2 * sa + 1000);
    pool.add_at_tip(ta.clone(), &chain).unwrap();
    pool.add_at_tip(tb.clone(), &chain).unwrap();
    assert_eq!(pool.add_at_tip(tc.clone(), &chain), Err(MempoolError::Full));
    if !pool.contains(&ta.id()) {
        problems.push("a transaction refused as Full evicted a cheaper one on the way and was not admitted itself".to_string());
    }
    assert!(pool.contains(&tb.id()));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// ==================================================================== findings

// FINDING (medium, fixed): chain.rs: a checkpoint is enforced only on a block *at* the
// checkpoint height (`check_header`), and the fork choice in `Chain::add_block`
// never consults checkpoints. A branch that forks below a checkpoint and has
// more total work with FEWER blocks than the checkpoint height (early
// timestamps raise its per-block difficulty) never presents a block at that
// height, so the node reorganises off the checkpointed block. It then sits on a
// branch that can never pass the checkpoint: the next block on it, including
// the node's own template, fails `CheckpointMismatch`.
// Expected: a reorg whose fork point is below a checkpoint that the current
// main chain satisfies is refused (checkpointed blocks are final).
#[test]
fn regression_heavier_shorter_branch_cannot_reorg_past_a_checkpoint() {
    let base = chain_params(1000, &[]);
    let mut model = Model::new(base.clone());
    let mut rng = Rng::new(0xF1_0001);
    // Honest chain A: eight blocks with late timestamps (low difficulty each).
    let mut a = vec![model.genesis];
    for _ in 0..8 {
        let tip = *a.last().unwrap();
        let ts = model.styled_timestamp(&tip, 2, &mut rng);
        a.push(model.mine(tip, ts, test_addr(1), vec![], 2));
    }
    // Attacker chain B from genesis: earliest legal timestamps, so few blocks carry more work.
    let mut b = vec![model.genesis];
    while model.blocks[b.last().unwrap()].work <= model.blocks[&a[8]].work {
        let tip = *b.last().unwrap();
        let ts = model.mtp(&tip) + 1;
        b.push(model.mine(tip, ts, test_addr(2), vec![], 1));
    }
    let b_height = b.len() as u64 - 1;
    assert!(b_height < 5, "branch B must stay below the checkpoint height (it has {b_height} blocks)");

    // The node pins block 5 of chain A. Checkpoints are local policy: same genesis.
    let mut params = base.clone();
    params.checkpoints = vec![(5, a[5])];
    let mut chain = Chain::new(params).unwrap();
    assert_eq!(chain.genesis_hash(), model.genesis);
    for h in &a[1..] {
        assert!(matches!(chain.add_block(&model.blocks[h].block, NOW), Ok(Added::NewTip { .. })));
    }
    // A competing block at the checkpoint height itself is refused, as intended.
    let ts = model.styled_timestamp(&a[4], 0, &mut rng);
    let rival5 = model.mine(a[4], ts, test_addr(3), vec![], 0);
    assert_eq!(chain.add_block(&model.blocks[&rival5].block, NOW), Err(BlockError::CheckpointMismatch));

    let mut log = Vec::new();
    for h in &b[1..] {
        let r = chain.add_block(&model.blocks[h].block, NOW);
        log.push(format!("  B block at height {}: {}", model.blocks[h].height, match &r {
            Ok(Added::NewTip { disconnected, .. }) => format!("NewTip, {} blocks disconnected", disconnected.len()),
            other => format!("{other:?}"),
        }));
    }
    // Where that leaves the node: its own next block cannot be accepted.
    let pool = Mempool::new(chain.params().clone(), 1 << 20);
    let mut next = build_template(&chain, &pool, test_addr(4), NOW);
    assert!(next.header.grind(u64::MAX));
    let own = chain.add_block(&next, NOW);
    assert!(
        chain.is_on_main_chain(&a[5]),
        "the node left the checkpointed block: main chain height is now {} (checkpoint at height 5)\n{}\n  its own next template: {own:?}",
        chain.height(),
        log.join("\n")
    );
}

// FINDING (low, fixed): params.rs:123, `ChainParams::validate` computes
// `2 * initial_subsidy * halving_interval` in u128, which overflows (and panics,
// since overflow checks are on in every profile and release aborts on panic)
// once the product reaches 2^128, instead of returning `ParamsError`. Reachable
// only from the node's own configuration, not from the network.
// Expected: `checked_mul`, treating overflow as "does not fit in 64 bits".
#[test]
fn regression_validate_rejects_huge_subsidy_schedule_without_panicking() {
    let mut problems = Vec::new();
    for (subsidy, interval) in [(u64::MAX, u64::MAX), (1 << 63, u64::MAX), (u64::MAX, 1 << 63)] {
        let mut p = ChainParams::dev(T0);
        p.initial_subsidy = subsidy;
        p.halving_interval = interval;
        match guarded(|| p.validate()) {
            Ok(Err(_)) => {}
            Ok(Ok(())) => problems.push(format!("subsidy {subsidy} x interval {interval}: accepted")),
            Err(panic) => problems.push(format!("subsidy {subsidy} x interval {interval}: validate() panicked: {panic}")),
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The hash-based schemes come from a library with less review behind it
/// than the others, and a node is built to stop on a panic. So: keys and
/// signatures of the right length and arbitrary content, and real signatures
/// with bytes changed, must all be refused without one.
#[test]
fn slh_dsa_verification_refuses_arbitrary_and_altered_input_without_panicking() {
    let mut rng = Rng::new(0x51_4D_5A_01);
    for scheme in [Scheme::SlhDsaShake192s, Scheme::SlhDsaShake256s] {
        let secret = SecretKey::generate(scheme).unwrap();
        let public = secret.public_key().unwrap();
        let good = secret.sign(Domain::Transaction, b"payload").unwrap();
        assert!(sig::verify(&public, Domain::Transaction, b"payload", &good));

        let outcome = catch_unwind(AssertUnwindSafe(|| {
            for round in 0..400u32 {
                // Arbitrary bytes under the real key, then under an arbitrary key.
                let noise = rng.bytes(scheme.signature_len());
                assert!(!sig::verify(&public, Domain::Transaction, b"payload", &noise), "{scheme:?} took noise");
                if let Ok(stranger) = PublicKey::new(scheme, rng.bytes(scheme.public_key_len())) {
                    assert!(!sig::verify(&stranger, Domain::Transaction, b"payload", &good), "{scheme:?} took a stranger's key");
                    assert!(!sig::verify(&stranger, Domain::Transaction, b"payload", &noise));
                }
                // A real signature with one byte changed, a run of bytes zeroed, or two parts swapped.
                let mut altered = good.clone();
                match round % 3 {
                    0 => {
                        let at = rng.usize(altered.len());
                        altered[at] ^= 1 << rng.below(8);
                    }
                    1 => {
                        let at = rng.usize(altered.len() - 64);
                        altered[at..at + 64].fill(if round % 2 == 0 { 0 } else { 0xFF });
                    }
                    _ => {
                        let (a, b) = (rng.usize(altered.len() - 32), rng.usize(altered.len() - 32));
                        for i in 0..32 {
                            altered.swap(a + i, b + i);
                        }
                    }
                }
                if altered != good {
                    assert!(!sig::verify(&public, Domain::Transaction, b"payload", &altered), "{scheme:?} took an altered signature (round {round})");
                }
                // The wrong length is refused before the library sees it.
                assert!(!sig::verify(&public, Domain::Transaction, b"payload", &good[..good.len() - 1]));
            }
        }));
        assert!(outcome.is_ok(), "{scheme:?}: verification panicked");
    }
}
