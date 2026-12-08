//! Blocks, proof of work and the difficulty schedule.
//!
//! Proof of work is plain SHA3-256 over the block header. Its security rests
//! only on the hash function. Grover's algorithm would give a quantum miner at
//! most a quadratic speed-up per search, and that speed-up does not parallelise
//! well. Difficulty adjustment absorbs it like any other hardware improvement,
//! so it does not let anyone rewrite history cheaply; as with any mining
//! hardware advantage, it would let its owner out-compete other miners.

use crate::codec::{DecodeError, Reader, Writer};
use crate::hash::{Hash32, merkle_root, tagged};
use crate::params::ChainParams;
use crate::sig::Address;
use crate::tx::{StrippedTx, Tx};

pub const BLOCK_VERSION: u32 = 1;
pub const HEADER_LEN: usize = 168;
pub const NONCE_OFFSET: usize = HEADER_LEN - 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub chain_id: u32,
    pub height: u64,
    pub prev_hash: Hash32,
    /// Merkle root over the witness hashes of the block's transactions.
    pub tx_root: Hash32,
    /// Root of the account state after applying this block.
    pub state_root: Hash32,
    /// Seconds since the Unix epoch.
    pub timestamp: u64,
    /// Expected number of hashes needed to find this block.
    pub difficulty: u64,
    /// Account credited with the block reward and fees.
    pub miner: Address,
    pub nonce: u64,
}

impl BlockHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut w = Writer::new();
        w.u32(self.version)
            .u32(self.chain_id)
            .u64(self.height)
            .fixed(&self.prev_hash.0)
            .fixed(&self.tx_root.0)
            .fixed(&self.state_root.0)
            .u64(self.timestamp)
            .u64(self.difficulty)
            .fixed(&self.miner.0)
            .u64(self.nonce);
        w.finish().try_into().expect("header length is fixed")
    }

    pub fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(BlockHeader {
            version: r.u32()?,
            chain_id: r.u32()?,
            height: r.u64()?,
            prev_hash: Hash32(r.fixed()?),
            tx_root: Hash32(r.fixed()?),
            state_root: Hash32(r.fixed()?),
            timestamp: r.u64()?,
            difficulty: r.u64()?,
            miner: Address(r.fixed()?),
            nonce: r.u64()?,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let h = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(h)
    }

    /// The block id, which is also the proof-of-work hash.
    pub fn hash(&self) -> Hash32 {
        hash_header_bytes(&self.encode())
    }

    /// Tries `iterations` nonces starting at the current one. Returns true and
    /// leaves the winning nonce in place if one satisfies the difficulty.
    pub fn grind(&mut self, iterations: u64) -> bool {
        let mut bytes = self.encode();
        for _ in 0..iterations {
            bytes[NONCE_OFFSET..].copy_from_slice(&self.nonce.to_be_bytes());
            if pow_ok(&hash_header_bytes(&bytes), self.difficulty) {
                return true;
            }
            self.nonce = self.nonce.wrapping_add(1);
        }
        false
    }
}

fn hash_header_bytes(bytes: &[u8; HEADER_LEN]) -> Hash32 {
    tagged("eonproof/block", &[bytes])
}

/// True if `hash` meets `difficulty`.
///
/// The first 16 bytes of the hash, read as a big-endian integer, must not
/// exceed `(2^128 - 1) / difficulty`. A uniformly random hash passes with
/// probability 1/difficulty, so `difficulty` is the expected work in hashes.
pub fn pow_ok(hash: &Hash32, difficulty: u64) -> bool {
    if difficulty == 0 {
        return false;
    }
    let mut top = [0u8; 16];
    top.copy_from_slice(&hash.0[..16]);
    u128::from_be_bytes(top) <= u128::MAX / u128::from(difficulty)
}

/// Difficulty required of the block that follows a parent at `parent_height`
/// with timestamp `parent_time`.
///
/// This is ASERT (the scheme Bitcoin Cash adopted as aserti3-2d), expressed in
/// difficulty rather than target. The chain has an ideal schedule of one block
/// every `block_time` seconds from genesis. For every `difficulty_half_life`
/// seconds the chain is ahead of that schedule the difficulty doubles, and for
/// every half-life behind it halves. Because the result depends only on height
/// and timestamp, not on the path taken, it cannot be gamed by oscillating
/// timestamps, and it uses integer arithmetic only.
pub fn next_difficulty(params: &ChainParams, parent_height: u64, parent_time: u64) -> u64 {
    const RADIX: i128 = 65536;
    let ideal = (i128::from(parent_height) + 1) * i128::from(params.block_time);
    let actual = i128::from(parent_time) - i128::from(params.genesis_time);
    let exponent = ((ideal - actual) * RADIX).div_euclid(i128::from(params.difficulty_half_life));
    let shifts = exponent.div_euclid(RADIX);
    let frac = exponent.rem_euclid(RADIX) as u128; // 0..65535

    // 2^(frac/65536) in 16-bit fixed point, by the aserti3-2d cubic approximation.
    let factor: u128 =
        65536 + ((195_766_423_245_049 * frac + 971_821_376 * frac * frac + 5_127 * frac * frac * frac + (1 << 47)) >> 48);

    // initial_difficulty < 2^64 and factor < 2^18, so the product is below 2^82.
    let mut d: u128 = u128::from(params.initial_difficulty) * factor;
    if shifts >= 0 {
        // Saturate only when the shift really would not fit; `d` is non-zero.
        if shifts > i128::from(d.leading_zeros()) {
            return u64::MAX;
        }
        d <<= shifts as u32;
    } else {
        d = if shifts <= -127 { 0 } else { d >> ((-shifts) as u32) };
    }
    d >>= 16;
    d.clamp(u128::from(params.min_difficulty), u128::from(u64::MAX)) as u64
}

/// Difficulty required of a block stamped `time` whose parent, stamped
/// `parent_time`, had `parent_difficulty`: the rule in force from a network's
/// `retarget` height.
///
/// The difficulty is the parent's, doubled for every `half_life` seconds the
/// block comes sooner than `block_time` after its parent and halved for every
/// half-life it comes later. Two things follow that the schedule from genesis
/// (`next_difficulty`) does not give:
///
/// - It reads the block's own time, so the requirement falls while a block is
///   awaited. Mining power that leaves cannot strand the chain behind a
///   difficulty nobody remaining can meet.
/// - With a short half-life, power that arrives is priced in within a few
///   dozen blocks instead of hundreds.
///
/// Along a chain the steps multiply out to the first difficulty times two to
/// the power of how far the whole chain is ahead of its pace, so nothing is
/// gained by the order or spacing of timestamps. A miner can make its own
/// block easier only by stamping it later, which `max_future_drift` bounds.
pub fn retargeted_difficulty(params: &ChainParams, half_life: u64, parent_difficulty: u64, parent_time: u64, time: u64) -> u64 {
    const RADIX: i128 = 65536;
    let early = i128::from(params.block_time) + i128::from(parent_time) - i128::from(time);
    let exponent = (early * RADIX).div_euclid(i128::from(half_life.max(1)));
    let shifts = exponent.div_euclid(RADIX);
    let frac = exponent.rem_euclid(RADIX) as u128; // 0..65535

    // 2^(frac/65536) in 16-bit fixed point, by the same cubic as `next_difficulty`.
    let factor: u128 =
        65536 + ((195_766_423_245_049 * frac + 971_821_376 * frac * frac + 5_127 * frac * frac * frac + (1 << 47)) >> 48);

    // parent_difficulty < 2^64 and factor < 2^18, so the product is below 2^82.
    let mut d: u128 = u128::from(parent_difficulty.max(1)) * factor;
    if shifts >= 0 {
        if shifts > i128::from(d.leading_zeros()) {
            return u64::MAX;
        }
        d <<= shifts as u32;
    } else {
        d = if shifts <= -127 { 0 } else { d >> ((-shifts) as u32) };
    }
    d >>= 16;
    d.clamp(u128::from(params.min_difficulty), u128::from(u64::MAX)) as u64
}

/// Difficulty required of a block at `parent_height + 1` stamped `time`,
/// by whichever rule is in force at that height.
pub fn required_difficulty(params: &ChainParams, parent_height: u64, parent_time: u64, parent_difficulty: u64, time: u64) -> u64 {
    match params.retarget_at(parent_height.saturating_add(1)) {
        Some(half_life) => retargeted_difficulty(params, half_life, parent_difficulty, parent_time, time),
        None => next_difficulty(params, parent_height, parent_time),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<Tx>,
}

impl Block {
    pub fn tx_root(txs: &[Tx]) -> Hash32 {
        let hashes: Vec<Hash32> = txs.iter().map(Tx::witness_hash).collect();
        merkle_root(&hashes)
    }

    pub fn hash(&self) -> Hash32 {
        self.header.hash()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.header.encode());
        w.u32(self.txs.len() as u32);
        for tx in &self.txs {
            tx.encode_into(&mut w);
        }
        w.finish()
    }

    /// Decodes a block of at most `max_bytes`. Transactions are self-delimiting,
    /// so the count cannot make the decoder allocate more than the input holds.
    pub fn decode(bytes: &[u8], max_bytes: usize) -> Result<Block, DecodeError> {
        if bytes.len() > max_bytes {
            return Err(DecodeError::TooLong { len: bytes.len(), max: max_bytes });
        }
        let mut r = Reader::new(bytes);
        let header = BlockHeader::decode_from(&mut r)?;
        let count = r.u32()? as usize;
        // Every transaction is far larger than 64 bytes; this bounds `count` by the input size.
        if count > r.remaining() / 64 {
            return Err(DecodeError::Invalid("transaction count exceeds block size"));
        }
        let mut txs = Vec::with_capacity(count);
        for _ in 0..count {
            txs.push(Tx::decode_from(&mut r)?);
        }
        r.finish()?;
        Ok(Block { header, txs })
    }
}

/// A block whose transactions have had their signatures removed. See [`StrippedTx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrippedBlock {
    pub header: BlockHeader,
    pub txs: Vec<StrippedTx>,
    /// Size of the full block, in bytes.
    pub size: u32,
}

impl Block {
    pub fn strip(&self) -> StrippedBlock {
        StrippedBlock { header: self.header.clone(), txs: self.txs.iter().map(Tx::strip).collect(), size: self.encode().len() as u32 }
    }
}

impl StrippedBlock {
    /// The same root the full block has: it is built from the hashes of the full transactions.
    pub fn tx_root(&self) -> Hash32 {
        let hashes: Vec<Hash32> = self.txs.iter().map(|tx| tx.witness_hash).collect();
        merkle_root(&hashes)
    }

    pub fn hash(&self) -> Hash32 {
        self.header.hash()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.header.encode());
        w.u32(self.size);
        w.u32(self.txs.len() as u32);
        for tx in &self.txs {
            tx.encode_into(&mut w);
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8], max_bytes: usize) -> Result<StrippedBlock, DecodeError> {
        if bytes.len() > max_bytes {
            return Err(DecodeError::TooLong { len: bytes.len(), max: max_bytes });
        }
        let mut r = Reader::new(bytes);
        let header = BlockHeader::decode_from(&mut r)?;
        let size = r.u32()?;
        let count = r.u32()? as usize;
        // A stripped transaction is still more than 64 bytes; this bounds `count` by the input size.
        if count > r.remaining() / 64 {
            return Err(DecodeError::Invalid("transaction count exceeds block size"));
        }
        let mut txs = Vec::with_capacity(count);
        for _ in 0..count {
            txs.push(StrippedTx::decode_from(&mut r)?);
        }
        r.finish()?;
        Ok(StrippedBlock { header, txs, size })
    }

    /// The block as it can still be shown. See [`StrippedTx::for_display`].
    pub fn for_display(&self) -> Block {
        Block { header: self.header.clone(), txs: self.txs.iter().map(StrippedTx::for_display).collect() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> BlockHeader {
        BlockHeader {
            version: BLOCK_VERSION,
            chain_id: 7,
            height: 3,
            prev_hash: tagged("p", &[]),
            tx_root: tagged("t", &[]),
            state_root: tagged("s", &[]),
            timestamp: 1_700_000_123,
            difficulty: 64,
            miner: Address([9; 32]),
            nonce: 0,
        }
    }

    #[test]
    fn header_codec() {
        let h = header();
        let bytes = h.encode();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(BlockHeader::decode(&bytes).unwrap(), h);
        assert!(BlockHeader::decode(&bytes[..HEADER_LEN - 1]).is_err());
        // Every field feeds the hash.
        let base = h.hash();
        let mut variants = vec![h.clone(); 10];
        variants[0].version += 1;
        variants[1].chain_id += 1;
        variants[2].height += 1;
        variants[3].prev_hash.0[0] ^= 1;
        variants[4].tx_root.0[0] ^= 1;
        variants[5].state_root.0[0] ^= 1;
        variants[6].timestamp += 1;
        variants[7].difficulty += 1;
        variants[8].miner.0[0] ^= 1;
        variants[9].nonce += 1;
        for v in variants {
            assert_ne!(v.hash(), base);
        }
    }

    #[test]
    fn pow_threshold() {
        let zero = Hash32([0; 32]);
        let max = Hash32([0xff; 32]);
        assert!(pow_ok(&zero, u64::MAX));
        assert!(pow_ok(&max, 1), "difficulty 1 accepts every hash");
        assert!(!pow_ok(&max, 2));
        assert!(!pow_ok(&zero, 0), "difficulty 0 is never valid");
        // Exactly at the boundary for difficulty 2: top bit clear passes, set fails.
        let mut just_under = [0xff; 32];
        just_under[0] = 0x7f;
        assert!(pow_ok(&Hash32(just_under), 2));
        let mut just_over = [0x00; 32];
        just_over[0] = 0x80;
        assert!(!pow_ok(&Hash32(just_over), 2));
    }

    #[test]
    fn grind_finds_a_valid_nonce() {
        let mut h = header();
        assert!(h.grind(100_000));
        assert!(pow_ok(&h.hash(), h.difficulty));
        // Roughly 1 in 64 hashes should pass at difficulty 64.
        let mut hits = 0;
        for n in 0..6400u64 {
            h.nonce = 1_000_000 + n;
            if pow_ok(&h.hash(), 64) {
                hits += 1;
            }
        }
        assert!((50..=150).contains(&hits), "expected about 100 hits, got {hits}");
    }

    #[test]
    fn difficulty_schedule() {
        let mut p = ChainParams::dev(1_000_000);
        p.block_time = 10;
        p.difficulty_half_life = 600;
        p.initial_difficulty = 1 << 20;
        p.min_difficulty = 16;
        let d0 = p.initial_difficulty;
        let on_time = |h: u64| p.genesis_time + (h + 1) * 10;

        // Exactly on schedule: unchanged, at any height.
        assert_eq!(next_difficulty(&p, 0, on_time(0)), d0);
        assert_eq!(next_difficulty(&p, 123_456, on_time(123_456)), d0);
        // One half-life ahead of schedule: doubled. One behind: halved.
        assert_eq!(next_difficulty(&p, 100, on_time(100) - 600), 2 * d0);
        assert_eq!(next_difficulty(&p, 100, on_time(100) + 600), d0 / 2);
        assert_eq!(next_difficulty(&p, 100, on_time(100) + 6000), d0 >> 10);
        // Monotonic in time: later parent timestamps never raise difficulty.
        let mut last = u64::MAX;
        for dt in (0..5000).step_by(7) {
            let d = next_difficulty(&p, 200, p.genesis_time + dt);
            assert!(d <= last, "difficulty rose as time advanced at dt={dt}");
            last = d;
        }
        // Half a half-life ahead is close to sqrt(2).
        let d = next_difficulty(&p, 100, on_time(100) - 300) as f64 / d0 as f64;
        assert!((d - std::f64::consts::SQRT_2).abs() < 0.001, "got {d}");
        // Extremes clamp instead of overflowing.
        assert_eq!(next_difficulty(&p, 100, u64::MAX / 2), p.min_difficulty);
        assert_eq!(next_difficulty(&p, u64::MAX / 1024, p.genesis_time), u64::MAX);
        assert_eq!(next_difficulty(&p, 100, 0), next_difficulty(&p, 100, 0)); // timestamp before genesis: no panic
    }

    #[test]
    fn block_codec_rejects_oversize_and_bogus_counts() {
        let b = Block { header: header(), txs: Vec::new() };
        let bytes = b.encode();
        assert_eq!(Block::decode(&bytes, 1 << 20).unwrap(), b);
        assert!(Block::decode(&bytes, bytes.len() - 1).is_err());
        let mut lying = bytes.clone();
        let n = lying.len();
        lying[n - 4..].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Block::decode(&lying, 1 << 20).is_err());
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(Block::decode(&padded, 1 << 20).is_err());
    }
}
