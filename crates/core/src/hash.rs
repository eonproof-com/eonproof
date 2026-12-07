//! Hashing. The chain uses a single hash function, SHA3-256, always with a
//! domain-separation tag so a hash computed for one purpose can never be
//! reinterpreted as a hash for another.
//!
//! Quantum note: Grover's algorithm gives at most a quadratic speed-up on
//! preimage search, leaving about 128 bits of preimage security for a 256-bit
//! digest. That is why every identifier on this chain (addresses included) is a
//! full 32 bytes and never truncated. Collision resistance of a 256-bit hash is
//! lower (2^128 classically, less in theory for a quantum attacker), so
//! signatures are never made over one of these hashes: they cover the full
//! data instead (see `sig::message`).

use crate::codec::{DecodeError, from_hex, to_hex};
use aws_lc_rs::digest;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub const ZERO: Hash32 = Hash32([0u8; 32]);

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        let bytes = from_hex(s)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| DecodeError::Invalid("hash must be 32 bytes"))?;
        Ok(Hash32(arr))
    }
}

impl AsRef<[u8]> for Hash32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// `SHA3-256(len(tag) || tag || parts...)`.
///
/// Parts are concatenated without separators, so callers must only pass
/// fixed-length parts or a single canonical encoding.
pub fn tagged(tag: &str, parts: &[&[u8]]) -> Hash32 {
    let tag = tag.as_bytes();
    assert!(tag.len() <= 255, "hash tag too long");
    let mut ctx = digest::Context::new(&digest::SHA3_256);
    ctx.update(&[tag.len() as u8]);
    ctx.update(tag);
    for p in parts {
        ctx.update(p);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    Hash32(out)
}

const TAG_MERKLE_EMPTY: &str = "eonproof/merkle-empty";
const TAG_MERKLE_LEAF: &str = "eonproof/merkle-leaf";
const TAG_MERKLE_NODE: &str = "eonproof/merkle-node";

/// Merkle root over a list of item hashes.
///
/// Leaves and inner nodes use different tags (as in RFC 6962), and an odd node
/// is promoted unchanged instead of being paired with itself, which avoids the
/// duplicate-leaf ambiguity of Bitcoin's original tree (CVE-2012-2459).
pub fn merkle_root(items: &[Hash32]) -> Hash32 {
    if items.is_empty() {
        return tagged(TAG_MERKLE_EMPTY, &[]);
    }
    let mut level: Vec<Hash32> = items.iter().map(|h| tagged(TAG_MERKLE_LEAF, &[&h.0])).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [l, r] => next.push(tagged(TAG_MERKLE_NODE, &[&l.0, &r.0])),
                [single] => next.push(*single),
                _ => unreachable!(),
            }
        }
        level = next;
    }
    level[0]
}

/// Proof that one item is at a given place in a list with a known
/// [`merkle_root`]: the hashes beside the path from the item up to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub index: u32,
    /// How many items the list has, which fixes the shape of the tree.
    pub count: u32,
    pub siblings: Vec<Hash32>,
}

/// The proof for `items[index]`; `None` if there is no such item.
pub fn merkle_proof(items: &[Hash32], index: usize) -> Option<MerkleProof> {
    if index >= items.len() || items.len() > u32::MAX as usize {
        return None;
    }
    let mut level: Vec<Hash32> = items.iter().map(|h| tagged(TAG_MERKLE_LEAF, &[&h.0])).collect();
    let (mut at, mut siblings) = (index, Vec::new());
    while level.len() > 1 {
        // The last node of an odd level has nothing beside it and moves up unchanged.
        if let Some(beside) = level.get(at ^ 1) {
            siblings.push(*beside);
        }
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => tagged(TAG_MERKLE_NODE, &[&l.0, &r.0]),
                _ => pair[0],
            })
            .collect();
        at /= 2;
    }
    Some(MerkleProof { index: index as u32, count: items.len() as u32, siblings })
}

impl MerkleProof {
    /// The root this proof gives for `item`. It proves the item is in a list
    /// only if this equals that list's root; `None` if the proof is malformed.
    /// What is proved is that the item is in the list, at `index`. The
    /// length of the list is not: `count` only says how to read the proof.
    pub fn root(&self, item: &Hash32) -> Option<Hash32> {
        if self.index >= self.count {
            return None;
        }
        let mut hash = tagged(TAG_MERKLE_LEAF, &[&item.0]);
        let (mut at, mut width) = (self.index, self.count);
        let mut siblings = self.siblings.iter();
        while width > 1 {
            if at ^ 1 < width {
                let beside = siblings.next()?;
                hash = if at & 1 == 0 { tagged(TAG_MERKLE_NODE, &[&hash.0, &beside.0]) } else { tagged(TAG_MERKLE_NODE, &[&beside.0, &hash.0]) };
            }
            (at, width) = (at / 2, width.div_ceil(2));
        }
        // Nothing may be left over: a proof has one form.
        siblings.next().is_none().then_some(hash)
    }

    pub fn encode(&self, w: &mut crate::codec::Writer) {
        w.u32(self.index).u32(self.count).u8(self.siblings.len() as u8);
        for sibling in &self.siblings {
            w.fixed(&sibling.0);
        }
    }

    pub fn decode(r: &mut crate::codec::Reader<'_>) -> Result<MerkleProof, DecodeError> {
        let (index, count, n) = (r.u32()?, r.u32()?, r.u8()?);
        // A tree of at most 2^32 items is at most 32 levels deep.
        if n > 32 {
            return Err(DecodeError::Invalid("merkle proof too long"));
        }
        let siblings = (0..n).map(|_| r.fixed().map(Hash32)).collect::<Result<_, _>>()?;
        Ok(MerkleProof { index, count, siblings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Sha3_256};

    #[test]
    fn a_merkle_proof_gives_the_root_for_its_item_and_for_nothing_else() {
        for count in 1..=17usize {
            let items: Vec<Hash32> = (0..count).map(|i| tagged("item", &[&(i as u32).to_be_bytes()])).collect();
            let root = merkle_root(&items);
            for index in 0..count {
                let proof = merkle_proof(&items, index).unwrap();
                assert_eq!(proof.root(&items[index]), Some(root), "{index} of {count}");
                // Another item, another place, or another size of list does not give the root.
                assert_ne!(proof.root(&tagged("item", &[b"other"])), Some(root));
                assert_ne!(MerkleProof { index: proof.index + 1, ..proof.clone() }.root(&items[index]), Some(root), "{index} of {count}");
                // One hash more or fewer than the shape calls for is malformed.
                let mut longer = proof.clone();
                longer.siblings.push(root);
                assert_eq!(longer.root(&items[index]), None);
                if !proof.siblings.is_empty() {
                    let mut shorter = proof.clone();
                    shorter.siblings.pop();
                    assert_eq!(shorter.root(&items[index]), None);
                }
                let mut w = crate::codec::Writer::new();
                proof.encode(&mut w);
                assert_eq!(MerkleProof::decode(&mut crate::codec::Reader::new(&w.finish())).unwrap(), proof);
            }
            assert!(merkle_proof(&items, count).is_none());
        }
        assert!(merkle_proof(&[], 0).is_none());
    }

    #[test]
    fn matches_independent_sha3_implementation() {
        // Known answer: SHA3-256("") from FIPS 202.
        let empty = digest::digest(&digest::SHA3_256, b"");
        assert_eq!(
            to_hex(empty.as_ref()),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        // Differential check of the tagged construction against the RustCrypto implementation.
        for n in [0usize, 1, 31, 32, 135, 136, 137, 1000] {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let mut h = Sha3_256::new();
            h.update([3u8]);
            h.update(b"abc");
            h.update(&data);
            let expect: [u8; 32] = h.finalize().into();
            assert_eq!(tagged("abc", &[&data]).0, expect);
        }
    }

    #[test]
    fn tags_separate_domains() {
        assert_ne!(tagged("a", &[b"x"]), tagged("b", &[b"x"]));
        // The length prefix stops a tag from absorbing the first data byte.
        assert_ne!(tagged("ab", &[b"c"]), tagged("a", &[b"bc"]));
    }

    #[test]
    fn merkle_is_sensitive_to_every_change() {
        let h = |i: u8| tagged("t", &[&[i]]);
        let items: Vec<Hash32> = (0..7).map(h).collect();
        let root = merkle_root(&items);
        for n in 0..7 {
            assert_ne!(merkle_root(&items[..n]), root, "prefix of length {n}");
        }
        let mut dup = items.clone();
        dup.push(items[6]);
        assert_ne!(merkle_root(&dup), root, "duplicating the last leaf must change the root");
        let mut swapped = items.clone();
        swapped.swap(0, 1);
        assert_ne!(merkle_root(&swapped), root);
        // A single leaf is not its own root, so a leaf cannot pose as a tree.
        assert_ne!(merkle_root(&items[..1]), items[0]);
    }
}
