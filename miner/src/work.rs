//! The CPU's side of mining: what the GPU is given, and the check of what it returns.

use eonproof_core::block::{BlockHeader, HEADER_LEN, NONCE_OFFSET, pow_ok};

/// The tag the block hash is computed under (`eonproof_core::block`).
const TAG: &[u8] = b"eonproof/block";
/// SHA3-256 absorbs 136 bytes at a time.
const RATE: usize = 136;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const ROTC: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PILN: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

fn keccak_f(a: &mut [u64; 25]) {
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                a[y + x] ^= d;
            }
        }
        let mut t = a[1];
        for i in 0..24 {
            let kept = a[PILN[i]];
            a[PILN[i]] = t.rotate_left(ROTC[i]);
            t = kept;
        }
        for y in (0..25).step_by(5) {
            c.copy_from_slice(&a[y..y + 5]);
            for x in 0..5 {
                a[y + x] ^= !c[(x + 1) % 5] & c[(x + 2) % 5];
            }
        }
        a[0] ^= rc;
    }
}

fn absorb(state: &mut [u64; 25], block: &[u8; RATE]) {
    for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
        *lane ^= u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
    }
}

/// What the GPU needs to try nonces for one header.
#[derive(Clone)]
pub struct Job {
    pub header: BlockHeader,
    /// The sponge after the first block, with the second block (nonce zero,
    /// padding in place) mixed in but not yet permuted.
    pub state: [u64; 25],
    pub target: u128,
}

impl Job {
    pub fn new(mut header: BlockHeader) -> Job {
        header.nonce = 0;
        let mut message = Vec::with_capacity(1 + TAG.len() + HEADER_LEN);
        message.push(TAG.len() as u8);
        message.extend_from_slice(TAG);
        message.extend_from_slice(&header.encode());
        // The layout the shader relies on: two blocks, the nonce 39 bytes into the second.
        assert_eq!(message.len(), 183);
        assert_eq!(1 + TAG.len() + NONCE_OFFSET - RATE, 39);

        let mut state = [0u64; 25];
        absorb(&mut state, message[..RATE].try_into().expect("one block"));
        keccak_f(&mut state);
        let mut second = [0u8; RATE];
        let rest = &message[RATE..];
        second[..rest.len()].copy_from_slice(rest);
        second[rest.len()] = 0x06;
        second[RATE - 1] |= 0x80;
        absorb(&mut state, &second);

        let target = if header.difficulty == 0 { 0 } else { u128::MAX / u128::from(header.difficulty) };
        Job { header, state, target }
    }

    /// The first 16 bytes of the block hash under `nonce`, computed the way the GPU does.
    pub fn top_of_hash(&self, nonce: u64) -> u128 {
        let mut a = self.state;
        let swapped = nonce.swap_bytes();
        a[4] ^= (swapped & 0xff) << 56;
        a[5] ^= swapped >> 8;
        keccak_f(&mut a);
        (u128::from(a[0].swap_bytes()) << 64) | u128::from(a[1].swap_bytes())
    }

    /// Searches for a hash that meets `difficulty` in place of the block's
    /// own: what a pool asks for, so that it hears from a miner often enough
    /// to measure its work. Such a hash is a block too whenever it also
    /// meets the block's difficulty.
    pub fn for_share(mut self, difficulty: u64) -> Job {
        self.target = if difficulty == 0 { 0 } else { u128::MAX / u128::from(difficulty) };
        self
    }

    /// The header with `nonce`, if its hash really meets `difficulty`, checked with the consensus code.
    pub fn meets(&self, nonce: u64, difficulty: u64) -> Option<BlockHeader> {
        let mut header = self.header.clone();
        header.nonce = nonce;
        pow_ok(&header.hash(), difficulty).then_some(header)
    }

    /// The header with `nonce`, if it really satisfies the difficulty. This
    /// uses the consensus code, not this crate's arithmetic, so nothing the
    /// GPU or this file gets wrong can produce a block that is submitted.
    pub fn solved(&self, nonce: u64) -> Option<BlockHeader> {
        let mut header = self.header.clone();
        header.nonce = nonce;
        pow_ok(&header.hash(), header.difficulty).then_some(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eonproof_core::hash::Hash32;
    use eonproof_core::sig::Address;

    fn header(seed: u8, difficulty: u64) -> BlockHeader {
        BlockHeader {
            version: 1,
            chain_id: 0x4550_5431,
            height: 1000 + u64::from(seed),
            prev_hash: Hash32([seed; 32]),
            tx_root: Hash32([seed.wrapping_add(1); 32]),
            state_root: Hash32([seed.wrapping_add(2); 32]),
            timestamp: 1_800_000_000 + u64::from(seed),
            difficulty,
            miner: Address([seed.wrapping_add(3); 32]),
            nonce: 0,
        }
    }

    /// The split hash must be the real block hash, for every nonce byte position.
    #[test]
    fn the_midstate_hash_is_the_consensus_hash() {
        for seed in 0..8u8 {
            let job = Job::new(header(seed, 1 << 20));
            for nonce in [0, 1, 0xff, 0x0102_0304_0506_0708, u64::MAX, 1 << 56, 0x8000_0000_0000_0000, 0xdead_beef] {
                let mut real = job.header.clone();
                real.nonce = nonce;
                let hash = real.hash();
                let top = u128::from_be_bytes(hash.0[..16].try_into().unwrap());
                assert_eq!(job.top_of_hash(nonce), top, "seed {seed} nonce {nonce:#x}");
                assert_eq!(top <= job.target, pow_ok(&hash, real.difficulty));
            }
        }
    }

    #[test]
    fn the_shader_parses() {
        let source = include_str!("keccak.wgsl");
        if let Err(e) = naga::front::wgsl::parse_str(source) {
            panic!("{}", e.emit_to_string(source));
        }
    }

    /// A pool's easier difficulty changes what is searched for, not the block.
    #[test]
    fn a_share_meets_the_pools_difficulty_and_is_a_block_only_at_the_blocks_own() {
        let job = Job::new(header(5, 1 << 16)).for_share(1 << 6);
        assert_eq!(job.header.difficulty, 1 << 16, "the header is untouched");
        let share = (0..).find(|n| job.top_of_hash(*n) <= job.target && job.solved(*n).is_none()).unwrap();
        assert!(job.meets(share, 1 << 6).is_some());
        assert!(job.meets(share, 1 << 16).is_none());
        let block = (0..).find(|n| job.solved(*n).is_some()).unwrap();
        assert!(job.top_of_hash(block) <= job.target, "a block is a share too");
        let miss = (0..).find(|n| job.top_of_hash(*n) > job.target).unwrap();
        assert!(job.meets(miss, 1 << 6).is_none());
    }

    #[test]
    fn only_a_real_solution_is_accepted() {
        let job = Job::new(header(9, 1 << 12));
        let nonce = (0..).find(|n| job.top_of_hash(*n) <= job.target).unwrap();
        let solved = job.solved(nonce).unwrap();
        assert_eq!(solved.nonce, nonce);
        let miss = (0..).find(|n| job.top_of_hash(*n) > job.target).unwrap();
        assert!(job.solved(miss).is_none());
    }
}
