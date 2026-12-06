//! The Eonproof GPU miner.
//!
//! It asks a node for a block to solve, searches for a nonce on the GPU, and
//! hands the answer back. The node does everything else: it builds the block,
//! checks the answer and sends the block to the network.

mod gpu;
mod work;

use eonproof::client::call;
use eonproof_core::block::BlockHeader;
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::hash::Hash32;
use eonproof_core::sig::Address;
use gpu::Gpu;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use work::Job;

const USAGE: &str = "\
eonproof-miner: GPU miner for Eonproof

USAGE
  eonproof-miner --mine ADDRESS [--rpc ADDR] [--batch N]
      Mine to ADDRESS through the node at ADDR (default 127.0.0.1:8645).
      Start that node first: eonproof node --network testnet
  eonproof-miner --benchmark [--batch N]
      Measure this GPU's hash rate without a node.

  --batch N   Nonces tried per GPU pass (default 16777216). Larger passes are
              a little faster but make the computer less responsive.
";

/// How often to ask the node whether there is newer work.
const WORK_INTERVAL: Duration = Duration::from_secs(2);
/// Work is replaced at least this often, so new transactions get into blocks.
const WORK_MAX_AGE: Duration = Duration::from_secs(20);

fn main() {
    if let Err(problem) = run() {
        eprintln!("error: {problem}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = |name: &str| args.iter().position(|a| a == name).and_then(|at| args.get(at + 1)).cloned();
    let flag = |name: &str| args.iter().any(|a| a == name);
    if args.is_empty() || flag("--help") || flag("-h") {
        print!("{USAGE}");
        return Ok(());
    }
    let batch = match value("--batch") {
        None => 1 << 24,
        Some(text) => text.parse::<u64>().ok().filter(|n| *n >= 256).ok_or("--batch must be a number, at least 256")?,
    };
    let gpu = Gpu::open(batch)?;
    eprintln!("gpu      {}", gpu.name);
    eprintln!("batch    {} nonces per pass", gpu.batch());
    self_test(&gpu)?;

    if flag("--benchmark") {
        return benchmark(&gpu);
    }
    let address = value("--mine").ok_or("say where rewards go: --mine ADDRESS (or try --benchmark)")?;
    let rpc: SocketAddr = value("--rpc").unwrap_or_else(|| "127.0.0.1:8645".into()).parse().map_err(|_| "--rpc must be an address like 127.0.0.1:8645")?;
    mine(&gpu, rpc, &address)
}

/// A header nothing depends on, for tests that need no node.
fn sample_header(difficulty: u64) -> BlockHeader {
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
fn self_test(gpu: &Gpu) -> Result<(), String> {
    let broken = |what: &str| format!("this GPU does not compute the hash correctly ({what}); it cannot be used to mine");
    // Easy enough that every pass holds many answers.
    let job = Job::new(sample_header(1 << 12));
    for first in [0u64, 0xffff_ffff_ffff_0000, 0x0123_4567_89ab_0000] {
        let nonce = gpu.search(&job, first)?.ok_or_else(|| broken("it found no answer where there are many"))?;
        if nonce.wrapping_sub(first) >= gpu.batch() {
            return Err(broken("it reported a nonce it was not asked to try"));
        }
        job.solved(nonce).ok_or_else(|| broken("its answer does not satisfy the difficulty"))?;
    }
    // Hard enough that a pass holds at most a few: every one the CPU finds in
    // a small range must be reported when the GPU is given exactly that range.
    let job = Job::new(sample_header(1 << 18));
    let expected = (0..1u64 << 20).filter(|n| job.top_of_hash(*n) <= job.target).count();
    if expected == 0 {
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
    eprintln!("self-test passed");
    Ok(())
}

fn rate(hashes: u64, over: Duration) -> String {
    let per_sec = hashes as f64 / over.as_secs_f64().max(1e-9);
    if per_sec >= 1e9 {
        format!("{:.2} GH/s", per_sec / 1e9)
    } else if per_sec >= 1e6 {
        format!("{:.1} MH/s", per_sec / 1e6)
    } else {
        format!("{:.0} kH/s", per_sec / 1e3)
    }
}

fn benchmark(gpu: &Gpu) -> Result<(), String> {
    let job = Job::new(sample_header(1 << 40));
    eprintln!("measuring for about 10 seconds...");
    gpu.search(&job, 0)?; // warm-up
    let began = Instant::now();
    let mut tried = 0u64;
    let mut first = gpu.batch();
    while began.elapsed() < Duration::from_secs(10) {
        if let Some(nonce) = gpu.search(&job, first)? {
            job.solved(nonce).ok_or("the GPU reported a wrong answer during the benchmark")?;
        }
        tried += gpu.batch();
        first = first.wrapping_add(gpu.batch());
    }
    let took = began.elapsed();
    println!("GPU            {} ({:.0} ms per pass)", rate(tried, took), took.as_secs_f64() * 1000.0 / (tried / gpu.batch()) as f64);

    // For comparison: one processor core doing what `eonproof node --mine --threads 1` does.
    let mut header = sample_header(u64::MAX);
    let began = Instant::now();
    let mut cpu = 0u64;
    while began.elapsed() < Duration::from_secs(2) {
        header.grind(50_000);
        cpu += 50_000;
    }
    let one_core = cpu as f64 / began.elapsed().as_secs_f64();
    println!("one CPU core   {}", rate(cpu, began.elapsed()));
    println!("the GPU does the work of about {:.0} cores", tried as f64 / took.as_secs_f64() / one_core);
    Ok(())
}

fn fetch_work(rpc: SocketAddr, address: &str) -> Result<Job, String> {
    let reply = call(rpc, "GET", &format!("/mining/work/{address}"), "")?;
    let bytes = reply["header"].as_str().and_then(|hex| from_hex(hex).ok()).ok_or("the node's reply has no block header; is it an up-to-date eonproof node?")?;
    let header = BlockHeader::decode(&bytes).map_err(|e| format!("the node sent a header that cannot be read: {e}"))?;
    Ok(Job::new(header))
}

fn mine(gpu: &Gpu, rpc: SocketAddr, address: &str) -> Result<(), String> {
    let status = call(rpc, "GET", "/status", "")?;
    if let Some(name) = status["network"].as_str().filter(|n| !n.is_empty()) {
        eprintln!("network  {name}");
    }
    eprintln!("paying   {address}");
    let mut job = fetch_work(rpc, address)?;
    let mut fetched = Instant::now();
    let mut asked = Instant::now();
    // Start somewhere of our own, so two miners on one address do not repeat each other's work.
    let mut nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64) << 20;
    let (mut tried, mut since) = (0u64, Instant::now());
    let mut found = 0u64;
    eprintln!("mining   block {} at difficulty {}", job.header.height, job.header.difficulty);
    loop {
        if asked.elapsed() >= WORK_INTERVAL {
            asked = Instant::now();
            match fetch_work(rpc, address) {
                Ok(newer) => {
                    if newer.header.prev_hash != job.header.prev_hash {
                        eprintln!("mining   block {} at difficulty {}", newer.header.height, newer.header.difficulty);
                    }
                    if newer.header.prev_hash != job.header.prev_hash || fetched.elapsed() >= WORK_MAX_AGE {
                        job = newer;
                        fetched = Instant::now();
                    }
                }
                Err(problem) => {
                    eprintln!("waiting  {}", problem.lines().next().unwrap_or("the node is not answering"));
                    std::thread::sleep(Duration::from_secs(3));
                    continue;
                }
            }
        }
        let candidate = gpu.search(&job, nonce)?;
        tried += gpu.batch();
        nonce = nonce.wrapping_add(gpu.batch());
        if let Some(candidate) = candidate {
            match job.solved(candidate) {
                None => eprintln!("warning  the GPU reported an answer that does not hold; ignoring it"),
                Some(header) => match call(rpc, "POST", "/mining/solution", &to_hex(&header.encode())) {
                    Ok(reply) => {
                        found += 1;
                        eprintln!("FOUND    block {} ({}); {found} so far", header.height, reply["block"].as_str().map_or("?", |h| &h[..16.min(h.len())]));
                    }
                    Err(problem) => eprintln!("not accepted: {}", problem.lines().next().unwrap_or("?")),
                },
            }
            // Either way this work is finished; get the next block's.
            asked = Instant::now() - WORK_INTERVAL;
        }
        if since.elapsed() >= Duration::from_secs(10) {
            eprintln!("rate     {}", rate(tried, since.elapsed()));
            (tried, since) = (0, Instant::now());
        }
    }
}
