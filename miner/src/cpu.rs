//! Searching on the processor.
//!
//! Far slower than a graphics card, and it works on every computer. Used
//! where the node's own miner cannot be: when mining for a pool, which
//! hands out the work and counts hashes that meet a difficulty of its own.

use crate::Device;
use crate::work::Job;
use std::sync::atomic::{AtomicU64, Ordering};

/// Nonces each thread tries in one pass: a fraction of a second, so that
/// new work and a request to stop are noticed promptly.
const PER_THREAD: u64 = 1 << 17;
const NONE: u64 = u64::MAX;

pub struct Cpu {
    threads: usize,
}

impl Cpu {
    pub fn new(threads: usize) -> Cpu {
        Cpu { threads: threads.max(1) }
    }
}

impl Device for Cpu {
    fn batch(&self) -> u64 {
        PER_THREAD * self.threads as u64
    }

    fn search(&self, job: &Job, first: u64) -> Result<Option<u64>, String> {
        let found = AtomicU64::new(NONE);
        std::thread::scope(|scope| {
            for thread in 0..self.threads as u64 {
                let found = &found;
                scope.spawn(move || {
                    let start = first.wrapping_add(thread * PER_THREAD);
                    for step in 0..PER_THREAD {
                        let nonce = start.wrapping_add(step);
                        if job.top_of_hash(nonce) <= job.target {
                            found.store(nonce, Ordering::SeqCst);
                            return;
                        }
                        // Another thread has an answer: one is all a pass reports.
                        if step % 4096 == 0 && found.load(Ordering::Relaxed) != NONE {
                            return;
                        }
                    }
                });
            }
        });
        let nonce = found.load(Ordering::SeqCst);
        Ok((nonce != NONE).then_some(nonce))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample_header;

    #[test]
    fn finds_a_nonce_the_consensus_code_accepts() {
        let job = Job::new(sample_header(1 << 12));
        let cpu = Cpu::new(2);
        let mut first = 0;
        let nonce = loop {
            if let Some(nonce) = cpu.search(&job, first).unwrap() {
                break nonce;
            }
            first += cpu.batch();
            assert!(first < 1 << 26, "no answer where one in 4096 hashes is one");
        };
        assert!(job.solved(nonce).is_some());
        // An answer lies in the range that was searched.
        assert!(nonce >= first && nonce < first + cpu.batch());
    }

    #[test]
    fn reports_nothing_where_there_is_nothing() {
        let job = Job::new(sample_header(u64::MAX));
        assert_eq!(Cpu::new(1).search(&job, 0).unwrap(), None);
    }
}
