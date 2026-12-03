//! Block storage: one append-only file.
//!
//! Each record is `magic | length | block bytes | checksum`. Blocks are only
//! ever appended, and each append is flushed to disk before the node acts on
//! the block. If the process dies mid-write, the incomplete record at the end
//! fails its length or checksum test on the next start and is cut off; nothing
//! before it is affected.

use eonproof_core::block::Block;
use eonproof_core::hash::{Hash32, tagged};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const RECORD_MAGIC: [u8; 4] = *b"PQBK";
const CHECKSUM_LEN: usize = 8;

fn checksum(data: &[u8]) -> [u8; CHECKSUM_LEN] {
    let h = tagged("eonproof/store-record", &[data]);
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&h.0[..CHECKSUM_LEN]);
    out
}

pub struct BlockStore {
    /// `None` for a purely in-memory store (tests, throwaway nodes).
    file: Option<File>,
    path: Option<PathBuf>,
    memory: Vec<u8>,
    index: HashMap<Hash32, (u64, u32)>,
    end: u64,
    max_block_bytes: usize,
}

impl BlockStore {
    pub fn in_memory(max_block_bytes: usize) -> BlockStore {
        BlockStore { file: None, path: None, memory: Vec::new(), index: HashMap::new(), end: 0, max_block_bytes }
    }

    /// Opens (or creates) the store at `path` and returns it together with
    /// every intact block in the order they were written, for replay.
    pub fn open(path: &Path, max_block_bytes: usize) -> io::Result<(BlockStore, Vec<Block>)> {
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;

        let mut index = HashMap::new();
        let mut blocks = Vec::new();
        let mut pos = 0usize;
        while let Some((block, body_start, body_len)) = read_record(&data[pos..], max_block_bytes) {
            index.insert(block.hash(), ((pos + body_start) as u64, body_len as u32));
            blocks.push(block);
            pos += body_start + body_len + CHECKSUM_LEN;
        }
        if pos != data.len() {
            // A torn or corrupt tail: drop it so new records start on a clean boundary.
            file.set_len(pos as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(pos as u64))?;
        let store = BlockStore {
            file: Some(file),
            path: Some(path.to_path_buf()),
            memory: Vec::new(),
            index,
            end: pos as u64,
            max_block_bytes,
        };
        Ok((store, blocks))
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn contains(&self, hash: &Hash32) -> bool {
        self.index.contains_key(hash)
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Appends a block and flushes it to disk. A block already present is not written again.
    pub fn append(&mut self, block: &Block) -> io::Result<()> {
        let hash = block.hash();
        if self.index.contains_key(&hash) {
            return Ok(());
        }
        let body = block.encode();
        let mut record = Vec::with_capacity(8 + body.len() + CHECKSUM_LEN);
        record.extend_from_slice(&RECORD_MAGIC);
        record.extend_from_slice(&(body.len() as u32).to_be_bytes());
        record.extend_from_slice(&body);
        record.extend_from_slice(&checksum(&body));
        match &mut self.file {
            Some(file) => {
                file.seek(SeekFrom::Start(self.end))?;
                file.write_all(&record)?;
                file.sync_data()?;
            }
            None => self.memory.extend_from_slice(&record),
        }
        self.index.insert(hash, (self.end + 8, body.len() as u32));
        self.end += record.len() as u64;
        Ok(())
    }

    pub fn get(&mut self, hash: &Hash32) -> io::Result<Option<Block>> {
        let Some(&(offset, len)) = self.index.get(hash) else { return Ok(None) };
        let mut body = vec![0u8; len as usize];
        match &mut self.file {
            Some(file) => {
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(&mut body)?;
            }
            None => body.copy_from_slice(&self.memory[offset as usize..offset as usize + len as usize]),
        }
        let block = Block::decode(&body, self.max_block_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("stored block is corrupt: {e}")))?;
        if block.hash() != *hash {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "stored block does not match its index entry"));
        }
        Ok(Some(block))
    }
}

/// Parses one record from the front of `data`. Returns the block, the offset
/// of its body within the record, and the body length; `None` if the record is
/// incomplete or corrupt.
fn read_record(data: &[u8], max_block_bytes: usize) -> Option<(Block, usize, usize)> {
    if data.len() < 8 || data[..4] != RECORD_MAGIC {
        return None;
    }
    let len = u32::from_be_bytes(data[4..8].try_into().ok()?) as usize;
    if len > max_block_bytes || data.len() < 8 + len + CHECKSUM_LEN {
        return None;
    }
    let body = &data[8..8 + len];
    if data[8 + len..8 + len + CHECKSUM_LEN] != checksum(body) {
        return None;
    }
    let block = Block::decode(body, max_block_bytes).ok()?;
    Some((block, 8, len))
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
        assert_eq!(replay, blocks);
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
        assert_eq!(replay, blocks[..3]);
        assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, 3 * record, "torn tail is cut off");
        // The store keeps working after recovery.
        store.append(&blocks[3]).unwrap();
        drop(store);
        assert_eq!(BlockStore::open(&path, 1 << 21).unwrap().1, blocks);

        // A flipped bit inside the third record: everything from it onwards is discarded.
        let mut corrupt = full.clone();
        corrupt[2 * record + 50] ^= 1;
        std::fs::write(&path, &corrupt).unwrap();
        assert_eq!(BlockStore::open(&path, 1 << 21).unwrap().1, blocks[..2]);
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
}
