//! Block storage: one file of records, appended to as blocks arrive.
//!
//! Each record is `magic | length | block bytes | checksum`. Each append is
//! flushed to disk before the node acts on the block. If the process dies
//! mid-write, the incomplete record at the end fails its length or checksum
//! test on the next start and is cut off; nothing before it is affected.
//!
//! A record holds either a full block or a stripped one (signatures
//! removed, see `StrippedBlock`). Blocks are only ever stripped by
//! [`BlockStore::rewrite`], which writes a complete new file beside the old
//! one and renames it into place, so a crash leaves one file or the other.

use eonproof_core::block::{Block, BlockHeader, StrippedBlock};
use eonproof_core::hash::{Hash32, tagged};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const FULL_MAGIC: [u8; 4] = *b"PQBK";
const STRIPPED_MAGIC: [u8; 4] = *b"PQBS";
const CHECKSUM_LEN: usize = 8;

fn checksum(data: &[u8]) -> [u8; CHECKSUM_LEN] {
    let h = tagged("eonproof/store-record", &[data]);
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&h.0[..CHECKSUM_LEN]);
    out
}

/// A block as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stored {
    Full(Block),
    Stripped(StrippedBlock),
}

impl Stored {
    pub fn header(&self) -> &BlockHeader {
        match self {
            Stored::Full(b) => &b.header,
            Stored::Stripped(b) => &b.header,
        }
    }

    /// The block for showing to a person. A stripped block's transactions come without signatures.
    pub fn for_display(self) -> Block {
        match self {
            Stored::Full(b) => b,
            Stored::Stripped(b) => b.for_display(),
        }
    }
}

/// What [`BlockStore::rewrite`] is to do with a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    AsItIs,
    Stripped,
    Not,
}

#[derive(Clone, Copy)]
struct Place {
    /// Where the block's bytes start, and how many there are.
    offset: u64,
    len: u32,
    stripped: bool,
}

pub struct BlockStore {
    /// `None` for a purely in-memory store (tests, throwaway nodes).
    file: Option<File>,
    path: Option<PathBuf>,
    memory: Vec<u8>,
    index: HashMap<Hash32, Place>,
    /// Blocks in the order their records appear.
    order: Vec<Hash32>,
    end: u64,
    max_block_bytes: usize,
}

fn record(magic: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(8 + body.len() + CHECKSUM_LEN);
    record.extend_from_slice(&magic);
    record.extend_from_slice(&(body.len() as u32).to_be_bytes());
    record.extend_from_slice(body);
    record.extend_from_slice(&checksum(body));
    record
}

/// Reads the next record: whether it is stripped, and its body. `None` at
/// the end of the data or at the first incomplete or damaged record.
fn next_record(input: &mut impl Read, max_block_bytes: usize) -> Option<(bool, Vec<u8>)> {
    let mut head = [0u8; 8];
    input.read_exact(&mut head).ok()?;
    let stripped = match [head[0], head[1], head[2], head[3]] {
        FULL_MAGIC => false,
        STRIPPED_MAGIC => true,
        _ => return None,
    };
    let len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if len > max_block_bytes {
        return None;
    }
    let mut body = vec![0u8; len];
    input.read_exact(&mut body).ok()?;
    let mut sum = [0u8; CHECKSUM_LEN];
    input.read_exact(&mut sum).ok()?;
    (sum == checksum(&body)).then_some((stripped, body))
}

fn decode(stripped: bool, body: &[u8], max_block_bytes: usize) -> Option<Stored> {
    if stripped {
        StrippedBlock::decode(body, max_block_bytes).ok().map(Stored::Stripped)
    } else {
        Block::decode(body, max_block_bytes).ok().map(Stored::Full)
    }
}

/// Reads every intact record, one at a time, and returns where each block
/// is, the order they appear in, and where the intact part ends.
fn scan(input: &mut impl Read, max_block_bytes: usize) -> (HashMap<Hash32, Place>, Vec<Hash32>, u64) {
    let (mut index, mut order, mut pos) = (HashMap::new(), Vec::new(), 0u64);
    while let Some((stripped, body)) = next_record(input, max_block_bytes) {
        let Some(block) = decode(stripped, &body, max_block_bytes) else { break };
        let hash = block.header().hash();
        if index.insert(hash, Place { offset: pos + 8, len: body.len() as u32, stripped }).is_none() {
            order.push(hash);
        }
        pos += (8 + body.len() + CHECKSUM_LEN) as u64;
    }
    (index, order, pos)
}

impl BlockStore {
    pub fn in_memory(max_block_bytes: usize) -> BlockStore {
        BlockStore { file: None, path: None, memory: Vec::new(), index: HashMap::new(), order: Vec::new(), end: 0, max_block_bytes }
    }

    /// Opens (or creates) the store at `path` and returns it together with
    /// the hash of every intact block in the order they were written, for
    /// replay. The file is read a record at a time, never held whole.
    pub fn open(path: &Path, max_block_bytes: usize) -> io::Result<(BlockStore, Vec<Hash32>)> {
        // A rewrite that did not finish left its unfinished file behind; the old file is still whole.
        let _ = std::fs::remove_file(rewrite_path(path));
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        let (index, order, end) = scan(&mut BufReader::with_capacity(1 << 20, &mut file), max_block_bytes);
        if end != file.metadata()?.len() {
            // A torn or corrupt tail: drop it so new records start on a clean boundary.
            file.set_len(end)?;
            file.sync_all()?;
        }
        let store =
            BlockStore { file: Some(file), path: Some(path.to_path_buf()), memory: Vec::new(), index, order: order.clone(), end, max_block_bytes };
        Ok((store, order))
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn contains(&self, hash: &Hash32) -> bool {
        self.index.contains_key(hash)
    }

    /// True if the block is held without its signatures.
    pub fn is_stripped(&self, hash: &Hash32) -> bool {
        self.index.get(hash).is_some_and(|p| p.stripped)
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Bytes the stored blocks occupy.
    pub fn bytes(&self) -> u64 {
        self.end
    }

    /// Appends a block and flushes it to disk. A block already present is not written again.
    pub fn append(&mut self, block: &Block) -> io::Result<()> {
        let hash = block.hash();
        if self.index.contains_key(&hash) {
            return Ok(());
        }
        let body = block.encode();
        let record = record(FULL_MAGIC, &body);
        match &mut self.file {
            Some(file) => {
                file.seek(SeekFrom::Start(self.end))?;
                file.write_all(&record)?;
                file.sync_data()?;
            }
            None => self.memory.extend_from_slice(&record),
        }
        self.index.insert(hash, Place { offset: self.end + 8, len: body.len() as u32, stripped: false });
        self.order.push(hash);
        self.end += record.len() as u64;
        Ok(())
    }

    /// The block as held: full, or stripped of its signatures.
    pub fn get_stored(&mut self, hash: &Hash32) -> io::Result<Option<Stored>> {
        let Some(&place) = self.index.get(hash) else { return Ok(None) };
        let mut body = vec![0u8; place.len as usize];
        match &mut self.file {
            Some(file) => {
                file.seek(SeekFrom::Start(place.offset))?;
                file.read_exact(&mut body)?;
            }
            None => body.copy_from_slice(&self.memory[place.offset as usize..place.offset as usize + place.len as usize]),
        }
        let block = decode(place.stripped, &body, self.max_block_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stored block is corrupt"))?;
        if block.header().hash() != *hash {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "stored block does not match its index entry"));
        }
        Ok(Some(block))
    }

    /// The full block, signatures included. `None` if it is not held, or is
    /// held stripped: only a full block may be validated or given to a peer.
    pub fn get(&mut self, hash: &Hash32) -> io::Result<Option<Block>> {
        if self.is_stripped(hash) {
            return Ok(None);
        }
        Ok(match self.get_stored(hash)? {
            Some(Stored::Full(block)) => Some(block),
            _ => None,
        })
    }

    /// Writes the store out again, block by block in the same order, with
    /// each block kept as it is, stripped of its signatures, or left out, as
    /// `keep` says. The new file replaces the old one only once it is
    /// complete and on disk. Returns the size before and after.
    pub fn rewrite(&mut self, mut keep: impl FnMut(&Hash32, &BlockHeader) -> Keep) -> io::Result<(u64, u64)> {
        let before = self.end;
        let mut out: Box<dyn Write> = match &self.path {
            Some(path) => Box::new(BufWriter::with_capacity(1 << 20, File::create(rewrite_path(path))?)),
            None => Box::new(Vec::new()),
        };
        let mut memory = Vec::new();
        let (mut index, mut order, mut end) = (HashMap::new(), Vec::new(), 0u64);
        for hash in self.order.clone() {
            let Some(stored) = self.get_stored(&hash)? else { continue };
            let (magic, body) = match (keep(&hash, stored.header()), stored) {
                (Keep::Not, _) => continue,
                (Keep::Stripped, Stored::Full(block)) => (STRIPPED_MAGIC, block.strip().encode()),
                (_, Stored::Full(block)) => (FULL_MAGIC, block.encode()),
                (_, Stored::Stripped(block)) => (STRIPPED_MAGIC, block.encode()),
            };
            let record = record(magic, &body);
            if self.path.is_some() {
                out.write_all(&record)?;
            } else {
                memory.extend_from_slice(&record);
            }
            index.insert(hash, Place { offset: end + 8, len: body.len() as u32, stripped: magic == STRIPPED_MAGIC });
            order.push(hash);
            end += record.len() as u64;
        }
        out.flush()?;
        drop(out);
        if let Some(path) = self.path.clone() {
            let new = rewrite_path(&path);
            File::open(&new)?.sync_all()?;
            std::fs::rename(&new, &path)?;
            self.file = Some(OpenOptions::new().read(true).write(true).open(&path)?);
        }
        self.memory = memory;
        (self.index, self.order, self.end) = (index, order, end);
        Ok((before, end))
    }
}

fn rewrite_path(path: &Path) -> PathBuf {
    path.with_extension("log.rewrite")
}

#[cfg(test)]
mod tests {
    use super::*;
    use eonproof_core::chain::Chain;
    use eonproof_core::mempool::Mempool;
    use eonproof_core::miner::build_template;
    use eonproof_core::params::ChainParams;
    use eonproof_core::sig::Address;

    fn some_blocks(n: usize) -> Vec<Block> {
        let mut p = ChainParams::dev(1_800_000_000);
        p.initial_difficulty = 4;
        p.min_difficulty = 1;
        let mut chain = Chain::new(p.clone()).unwrap();
        let pool = Mempool::new(p.clone(), 1 << 20);
        (0..n)
            .map(|i| {
                let ts = p.genesis_time + (i as u64 + 1) * p.block_time;
                let mut b = build_template(&chain, &pool, Address([1; 32]), ts);
                assert!(b.header.grind(u64::MAX));
                chain.add_block(&b, ts).unwrap();
                b
            })
            .collect()
    }

    fn hashes(blocks: &[Block]) -> Vec<Hash32> {
        blocks.iter().map(Block::hash).collect()
    }

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("eonproof-store-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("blocks.log")
    }

    #[test]
    fn persists_and_reloads() {
        let path = temp_path("reload");
        let blocks = some_blocks(5);
        {
            let (mut store, existing) = BlockStore::open(&path, 1 << 21).unwrap();
            assert!(existing.is_empty());
            for b in &blocks {
                store.append(b).unwrap();
                store.append(b).unwrap(); // idempotent
            }
            assert_eq!(store.len(), 5);
            assert_eq!(store.get(&blocks[3].hash()).unwrap().unwrap(), blocks[3]);
            assert!(store.get(&Hash32([9; 32])).unwrap().is_none());
        }
        let (mut store, replay) = BlockStore::open(&path, 1 << 21).unwrap();
        assert_eq!(replay, hashes(&blocks));
        assert_eq!(store.get(&blocks[0].hash()).unwrap().unwrap(), blocks[0]);
    }

    #[test]
    fn recovers_from_a_torn_write_and_from_corruption() {
        let path = temp_path("torn");
        let blocks = some_blocks(4);
        {
            let (mut store, _) = BlockStore::open(&path, 1 << 21).unwrap();
            for b in &blocks {
                store.append(b).unwrap();
            }
        }
        let full = std::fs::read(&path).unwrap();
        let record = full.len() / 4;

        // Crash halfway through writing the last record.
        std::fs::write(&path, &full[..full.len() - record / 2]).unwrap();
        let (mut store, replay) = BlockStore::open(&path, 1 << 21).unwrap();
        assert_eq!(replay, hashes(&blocks[..3]));
        assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, 3 * record, "torn tail is cut off");
        // The store keeps working after recovery.
        store.append(&blocks[3]).unwrap();
        drop(store);
        assert_eq!(BlockStore::open(&path, 1 << 21).unwrap().1, hashes(&blocks));

        // A flipped bit inside the third record: everything from it onwards is discarded.
        let mut corrupt = full.clone();
        corrupt[2 * record + 50] ^= 1;
        std::fs::write(&path, &corrupt).unwrap();
        assert_eq!(BlockStore::open(&path, 1 << 21).unwrap().1, hashes(&blocks[..2]));
    }

    #[test]
    fn in_memory_store() {
        let blocks = some_blocks(3);
        let mut store = BlockStore::in_memory(1 << 21);
        for b in &blocks {
            store.append(b).unwrap();
        }
        for b in &blocks {
            assert_eq!(store.get(&b.hash()).unwrap().as_ref(), Some(b));
        }
    }

    #[test]
    fn rewriting_strips_and_drops_blocks_and_the_result_reloads() {
        for on_disk in [true, false] {
            let path = temp_path("rewrite");
            let blocks = some_blocks(6);
            let mut store = if on_disk { BlockStore::open(&path, 1 << 21).unwrap().0 } else { BlockStore::in_memory(1 << 21) };
            for b in &blocks {
                store.append(b).unwrap();
            }
            // Strip the first three, leave out the fourth, keep the last two whole.
            let (before, after) = store
                .rewrite(|_, header| match header.height {
                    1..=3 => Keep::Stripped,
                    4 => Keep::Not,
                    _ => Keep::AsItIs,
                })
                .unwrap();
            assert!(after < before);
            assert_eq!(store.len(), 5);
            let check = |store: &mut BlockStore| {
                assert_eq!(store.get_stored(&blocks[1].hash()).unwrap(), Some(Stored::Stripped(blocks[1].strip())));
                assert!(store.is_stripped(&blocks[1].hash()));
                assert_eq!(store.get(&blocks[1].hash()).unwrap(), None, "a stripped block is never given out as a full one");
                assert!(!store.contains(&blocks[3].hash()));
                assert_eq!(store.get(&blocks[5].hash()).unwrap().as_ref(), Some(&blocks[5]));
            };
            check(&mut store);
            // It can still be appended to, and rewritten again without change.
            let more = some_blocks(7).pop().unwrap();
            store.append(&more).unwrap();
            assert_eq!(store.get(&more.hash()).unwrap(), Some(more.clone()));
            let (b, a) = store.rewrite(|_, _| Keep::AsItIs).unwrap();
            assert_eq!(b, a);
            check(&mut store);
            if on_disk {
                drop(store);
                let (mut again, order) = BlockStore::open(&path, 1 << 21).unwrap();
                assert_eq!(order.len(), 6);
                check(&mut again);
                assert!(!rewrite_path(&path).exists());
            }
        }
    }

    #[test]
    fn an_unfinished_rewrite_is_ignored() {
        let path = temp_path("rewrite-crash");
        let blocks = some_blocks(3);
        {
            let (mut store, _) = BlockStore::open(&path, 1 << 21).unwrap();
            for b in &blocks {
                store.append(b).unwrap();
            }
        }
        std::fs::write(rewrite_path(&path), b"half a file").unwrap();
        let (mut store, order) = BlockStore::open(&path, 1 << 21).unwrap();
        assert_eq!(order, hashes(&blocks));
        assert_eq!(store.get(&blocks[2].hash()).unwrap().as_ref(), Some(&blocks[2]));
        assert!(!rewrite_path(&path).exists());
    }
}
