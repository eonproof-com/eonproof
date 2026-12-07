//! A mining session on the processor and the graphics card.

use super::Phase;
use eonproof::node::NodeClient;
use eonproof_core::block::BlockHeader;
use eonproof_core::sig::Address;
use eonproof_miner::gpu::Gpu;
use eonproof_miner::{Counters, Node};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long one pass on the graphics card should take. Short passes leave
/// the card free often enough that the rest of the screen stays smooth.
const GPU_PASS: Duration = Duration::from_millis(30);
/// If the node says it is behind but its height has not moved for this long,
/// stop waiting: a peer's claim of a longer chain is only a claim.
const SYNC_PATIENCE: Duration = Duration::from_secs(90);

struct Sample {
    at: Instant,
    cpu: u64,
    gpu: u64,
    cpu_rate: f64,
    gpu_rate: f64,
}

struct Shared {
    phase: Mutex<Phase>,
    counters: Counters,
    gpu_name: Mutex<Option<String>>,
    gpu_problem: Mutex<Option<String>>,
    sample: Mutex<Option<Sample>>,
}

fn set<T>(slot: &Mutex<T>, value: T) {
    if let Ok(mut held) = slot.lock() {
        *held = value;
    }
}

/// A mining session: from "start" to "stop".
pub struct Mining {
    pub address: Address,
    pub cpu: bool,
    pub gpu: bool,
    pub threads: usize,
    stop: Arc<AtomicBool>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

/// The built-in node as a source of work for the graphics card.
struct Local {
    client: NodeClient,
    address: Address,
}

impl Node for Local {
    fn work(&self) -> Result<BlockHeader, String> {
        self.client.work(self.address)
    }

    fn submit(&self, header: &BlockHeader) -> Result<String, String> {
        self.client.solution(header.clone()).map(|hash| hash.to_hex())
    }
}

impl Mining {
    pub fn start(client: NodeClient, address: Address, cpu: bool, gpu: bool, threads: usize) -> Result<Mining, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Shared {
            phase: Mutex::new(Phase::Peers),
            counters: Counters::default(),
            gpu_name: Mutex::new(None),
            gpu_problem: Mutex::new(None),
            sample: Mutex::new(None),
        });
        let thread = {
            let (stop, shared) = (stop.clone(), shared.clone());
            std::thread::Builder::new()
                .name("mining".into())
                .spawn(move || control(&client, address, cpu, gpu, threads, &stop, &shared))
                .map_err(|e| format!("Mining could not start: {e}"))?
        };
        Ok(Mining { address, cpu, gpu, threads, stop, shared, thread: Some(thread) })
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    pub fn phase(&self) -> Phase {
        self.shared.phase.lock().map_or(Phase::Idle, |p| *p)
    }

    pub fn gpu_name(&self) -> Option<String> {
        self.shared.gpu_name.lock().ok().and_then(|n| n.clone())
    }

    pub fn gpu_problem(&self) -> Option<String> {
        self.shared.gpu_problem.lock().ok().and_then(|p| p.clone())
    }

    /// Blocks the graphics card has found in this session.
    pub fn gpu_found(&self) -> u64 {
        self.shared.counters.found.load(Ordering::SeqCst)
    }

    /// Hashes per second on the processor and on the graphics card, measured
    /// between calls. `cpu_hashes` is the node's running count.
    pub fn rates(&self, cpu_hashes: u64) -> (f64, f64) {
        let gpu_hashes = self.shared.counters.hashes.load(Ordering::Relaxed);
        let Ok(mut sample) = self.shared.sample.lock() else { return (0.0, 0.0) };
        match sample.as_mut() {
            None => {
                *sample = Some(Sample { at: Instant::now(), cpu: cpu_hashes, gpu: gpu_hashes, cpu_rate: 0.0, gpu_rate: 0.0 });
                (0.0, 0.0)
            }
            Some(last) => {
                let over = last.at.elapsed().as_secs_f64();
                if over >= 1.5 {
                    last.cpu_rate = cpu_hashes.saturating_sub(last.cpu) as f64 / over;
                    last.gpu_rate = gpu_hashes.saturating_sub(last.gpu) as f64 / over;
                    (last.at, last.cpu, last.gpu) = (Instant::now(), cpu_hashes, gpu_hashes);
                }
                (last.cpu_rate, last.gpu_rate)
            }
        }
    }
}

fn control(client: &NodeClient, address: Address, cpu: bool, gpu: bool, threads: usize, stop: &AtomicBool, shared: &Shared) {
    let stopped = || stop.load(Ordering::SeqCst);
    // Mining on an old copy of the chain finds blocks nobody will accept, so wait until this node has caught up.
    let mut height = None;
    let mut moved = Instant::now();
    loop {
        if stopped() {
            return;
        }
        if let Ok(status) = client.status() {
            if height != Some(status.height) {
                (height, moved) = (Some(status.height), Instant::now());
            }
            if status.peers == 0 {
                set(&shared.phase, Phase::Peers);
            } else if status.behind && moved.elapsed() < SYNC_PATIENCE {
                set(&shared.phase, Phase::Sync);
            } else {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    set(&shared.phase, if cpu || gpu { Phase::Mining } else { Phase::Idle });
    if cpu {
        let _ = client.set_mining(Some(address), threads);
    }
    if gpu {
        let outcome = Gpu::open(1 << 20).and_then(|mut card| {
            eonproof_miner::self_test(&mut card)?;
            card.tune(GPU_PASS)?;
            set(&shared.gpu_name, Some(card.name.clone()));
            eonproof_miner::mine(&card, &Local { client: client.clone(), address }, stop, &shared.counters, &mut |_| {})
        });
        if let Err(problem) = outcome {
            set(&shared.gpu_problem, Some(problem));
            if !cpu {
                set(&shared.phase, Phase::Idle);
            }
        }
    }
    while !stopped() {
        std::thread::sleep(Duration::from_millis(200));
    }
    if cpu {
        let _ = client.set_mining(None, 0);
    }
}
