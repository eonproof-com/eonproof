//! The Eonproof GPU miner, as a library: the `eonproof-miner` program and the
//! desktop wallet both mine through this.
//!
//! It asks a node for a block to solve, searches for a nonce on the GPU, and
//! hands the answer back. The node does everything else: it builds the block,
//! checks the answer and sends the block to the network.

pub mod cpu;
pub mod gpu;
pub mod pool;
pub mod work;

use eonproof_core::block::BlockHeader;
use eonproof_core::hash::Hash32;
use eonproof_core::sig::Address;
use gpu::Gpu;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use work::Job;

/// How often to ask the node whether there is newer work.
const WORK_INTERVAL: Duration = Duration::from_secs(2);
/// Work is replaced at least this often, so new transactions get into blocks.
const WORK_MAX_AGE: Duration = Duration::from_secs(20);

/// A header nothing depends on, for tests that need no node.
pub fn sample_header(difficulty: u64) -> BlockHeader {
    BlockHeader {
        version: 1,
        chain_id: 0,
        height: 1,
        prev_hash: Hash32([0x11; 32]),
        tx_root: Hash32([0x22; 32]),
        state_root: Hash32([0x33; 32]),
        timestamp: 1_800_000_000,
        difficulty,
        miner: Address([0x44; 32]),
        nonce: 0,
    }
}

/// Before any real work: the GPU must find answers the consensus code
/// accepts, and must not miss ones the CPU finds. A driver or shader fault
/// shows up here, not as hours of mining that never finds a block.
pub fn self_test(gpu: &mut Gpu) -> Result<(), String> {
    let broken = |what: &str| format!("this GPU does not compute the hash correctly ({what}); it cannot be used to mine");
    let batch = gpu.batch();
    gpu.set_batch(1 << 20);
    let outcome = (|| {
        // Easy enough that every pass holds many answers.
        let job = Job::new(sample_header(1 << 12));
        for first in [0u64, 0xffff_ffff_ffff_0000, 0x0123_4567_89ab_0000] {
            let nonce = gpu.search(&job, first)?.ok_or_else(|| broken("it found no answer where there are many"))?;
            if nonce.wrapping_sub(first) >= gpu.batch() {
                return Err(broken("it reported a nonce it was not asked to try"));
            }
            job.solved(nonce).ok_or_else(|| broken("its answer does not satisfy the difficulty"))?;
        }
        // Hard enough that a pass holds only a few: when the CPU finds one in
        // a range, the GPU given exactly that range must report one too.
        let job = Job::new(sample_header(1 << 18));
        if !(0..gpu.batch()).any(|n| job.top_of_hash(n) <= job.target) {
            return Err("internal error: the self-test range holds no answer".into());
        }
        let nonce = gpu.search(&job, 0)?.ok_or_else(|| broken("it missed an answer the CPU found"))?;
        job.solved(nonce).ok_or_else(|| broken("its answer does not satisfy the difficulty"))?;
        // Impossible work must yield nothing.
        let mut impossible = Job::new(sample_header(u64::MAX));
        impossible.target = 0;
        if gpu.search(&impossible, 0)?.is_some() {
            return Err(broken("it reported an answer to impossible work"));
        }
        Ok(())
    })();
    gpu.set_batch(batch);
    outcome
}

/// Where work comes from and answers go: a node, reached however the caller likes.
pub trait Node {
    /// An unsolved block header paying the miner.
    fn work(&self) -> Result<BlockHeader, String>;
    /// Hands back a solved header. Returns the new block's hash.
    fn submit(&self, header: &BlockHeader) -> Result<String, String>;
    /// For a pool: what it asked for with the work it last gave out. `None`
    /// when mining for oneself, where only a whole block counts.
    fn terms(&self) -> Option<Terms> {
        None
    }
    /// For a pool: hands back a header that meets the share difficulty.
    /// Returns the block's hash if it was a block as well.
    fn share(&self, header: &BlockHeader) -> Result<Option<String>, String> {
        self.submit(header).map(Some)
    }
}

/// Something that can search for a nonce: a graphics card, or the processor.
pub trait Device {
    /// Tries `batch()` nonces from `first` on. Returns one whose hash meets the job's target, if any did.
    fn search(&self, job: &Job, first: u64) -> Result<Option<u64>, String>;
    /// Nonces tried in one pass.
    fn batch(&self) -> u64;
}

impl Device for Gpu {
    fn search(&self, job: &Job, first: u64) -> Result<Option<u64>, String> {
        Gpu::search(self, job, first)
    }
    fn batch(&self) -> u64 {
        Gpu::batch(self)
    }
}

/// What a pool asks of one miner for a piece of work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    /// The difficulty a hash must meet to count as a share.
    pub share_difficulty: u64,
    /// The top bits of every nonce this miner tries, so that no two of the
    /// pool's miners search the same ground. The low [`NONCE_BITS`] are the miner's own.
    pub nonce_prefix: u64,
}

/// How many of a nonce's low bits a pool leaves to each miner: about a
/// million million tries for each piece of work, hours at a gigahash a second.
pub const NONCE_BITS: u32 = 40;

/// What a running miner has done, readable from another thread.
#[derive(Default)]
pub struct Counters {
    pub hashes: AtomicU64,
    pub found: AtomicU64,
    /// Shares a pool has accepted.
    pub shares: AtomicU64,
}

pub enum Event<'a> {
    /// Now working on the block at this height.
    Mining { height: u64, difficulty: u64 },
    Found { height: u64, hash: &'a str },
    /// The pool accepted a share (a block, if there was one, is reported as `Found` too).
    Share { difficulty: u64 },
    /// The node did not take a solved block (usually: someone else was first).
    NotAccepted(&'a str),
    /// The node is not answering; trying again.
    Waiting(&'a str),
    /// The GPU reported an answer that does not hold.
    WrongAnswer,
}

/// Mines until `stop` is set. Returns early only if the device fails.
pub fn mine(gpu: &dyn Device, node: &dyn Node, stop: &AtomicBool, counters: &Counters, report: &mut dyn FnMut(Event)) -> Result<(), String> {
    let stopped = || stop.load(Ordering::SeqCst);
    // Sleeps in short steps so that stopping is prompt.
    let pause = |for_how_long: Duration| {
        let until = Instant::now() + for_how_long;
        while !stopped() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let mut job = loop {
        if stopped() {
            return Ok(());
        }
        match node.work() {
            Ok(header) => break Job::new(header),
            Err(problem) => {
                report(Event::Waiting(problem.lines().next().unwrap_or("the node is not answering")));
                pause(Duration::from_secs(3));
            }
        }
    };
    let mut fetched = Instant::now();
    let mut asked = Instant::now();
    // A pool says what counts and where to search; it may change either with any work it gives.
    let mut terms = node.terms();
    if let Some(terms) = terms {
        job = job.for_share(terms.share_difficulty);
    }
    let own = (1u64 << NONCE_BITS) - 1;
    // Start somewhere of our own, so two miners on one address do not repeat each other's work.
    let mut nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64) << 20;
    report(Event::Mining { height: job.header.height, difficulty: job.header.difficulty });
    while !stopped() {
        if asked.elapsed() >= WORK_INTERVAL {
            asked = Instant::now();
            match node.work() {
                Ok(header) => {
                    let newer = Job::new(header);
                    if newer.header.prev_hash != job.header.prev_hash {
                        report(Event::Mining { height: newer.header.height, difficulty: newer.header.difficulty });
                    }
                    let asks = node.terms();
                    // A pool's work is replaced whenever the pool replaces it: it takes shares only for work it still holds.
                    let replaced = asks.is_some() && (newer.header != job.header || asks != terms);
                    if newer.header.prev_hash != job.header.prev_hash || fetched.elapsed() >= WORK_MAX_AGE || replaced {
                        job = match asks {
                            Some(asks) => newer.for_share(asks.share_difficulty),
                            None => newer,
                        };
                        terms = asks;
                        fetched = Instant::now();
                    }
                }
                Err(problem) => {
                    report(Event::Waiting(problem.lines().next().unwrap_or("the node is not answering")));
                    pause(Duration::from_secs(3));
                    continue;
                }
            }
        }
        if let Some(terms) = terms {
            nonce = terms.nonce_prefix | (nonce & own);
        }
        let candidate = gpu.search(&job, nonce)?;
        counters.hashes.fetch_add(gpu.batch(), Ordering::Relaxed);
        nonce = nonce.wrapping_add(gpu.batch());
        if let (Some(candidate), Some(terms)) = (candidate, terms) {
            match job.meets(candidate, terms.share_difficulty) {
                None => report(Event::WrongAnswer),
                Some(header) => match node.share(&header) {
                    Ok(block) => {
                        counters.shares.fetch_add(1, Ordering::SeqCst);
                        report(Event::Share { difficulty: terms.share_difficulty });
                        if let Some(hash) = block {
                            counters.found.fetch_add(1, Ordering::SeqCst);
                            report(Event::Found { height: header.height, hash: &hash });
                            asked = Instant::now().checked_sub(WORK_INTERVAL).unwrap_or(asked);
                        }
                    }
                    Err(problem) => {
                        report(Event::NotAccepted(problem.lines().next().unwrap_or("?")));
                        // Most often the work is stale; ask for what the pool has now.
                        asked = Instant::now().checked_sub(WORK_INTERVAL).unwrap_or(asked);
                    }
                },
            }
        } else if let Some(candidate) = candidate {
            match job.solved(candidate) {
                None => report(Event::WrongAnswer),
                Some(header) => match node.submit(&header) {
                    Ok(hash) => {
                        counters.found.fetch_add(1, Ordering::SeqCst);
                        report(Event::Found { height: header.height, hash: &hash });
                    }
                    Err(problem) => report(Event::NotAccepted(problem.lines().next().unwrap_or("?"))),
                },
            }
            // Either way this work is finished; get the next block's.
            asked = Instant::now().checked_sub(WORK_INTERVAL).unwrap_or(asked);
        }
    }
    Ok(())
}
