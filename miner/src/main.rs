//! The Eonproof GPU miner.
//!
//! It asks a node for a block to solve, searches for a nonce on the GPU, and
//! hands the answer back. The node does everything else: it builds the block,
//! checks the answer and sends the block to the network.

use eonproof::client::call;
use eonproof_core::block::BlockHeader;
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_miner::gpu::Gpu;
use eonproof_miner::work::Job;
use eonproof_miner::{Counters, Event, Node, Terms, sample_header, self_test};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const USAGE: &str = "\
eonproof-miner: GPU miner for Eonproof

USAGE
  eonproof-miner --mine ADDRESS [--rpc ADDR] [--batch N]
      Mine to ADDRESS through the node at ADDR (default 127.0.0.1:8645).
      Start that node first: eonproof node --network testnet
  eonproof-miner --mine ADDRESS --pool HOST:PORT [--worker NAME] [--batch N]
      Mine for a pool, which pays ADDRESS its part of every block the pool
      finds. Needs no node. NAME tells your machines apart in the pool's figures.
  eonproof-miner --benchmark [--batch N]
      Measure this GPU's hash rate without a node.

  --batch N   Nonces tried per GPU pass (default 16777216). Larger passes are
              a little faster but make the computer less responsive.
";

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
    let mut gpu = Gpu::open(batch)?;
    eprintln!("gpu      {}", gpu.name);
    eprintln!("batch    {} nonces per pass", gpu.batch());
    self_test(&mut gpu)?;
    eprintln!("self-test passed");

    if flag("--benchmark") {
        return benchmark(&gpu);
    }
    let address = value("--mine").ok_or("say where rewards go: --mine ADDRESS (or try --benchmark)")?;
    if let Some(pool) = value("--pool") {
        if value("--rpc").is_some() {
            return Err("give --pool or --rpc, not both: a pool has its own node".into());
        }
        let worker = value("--worker").unwrap_or_default();
        if worker.len() > 32 || !worker.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err("--worker is up to 32 letters, digits, - and _".into());
        }
        return mine_for_pool(&gpu, &pool, &address, &worker);
    }
    let rpc: SocketAddr = value("--rpc").unwrap_or_else(|| "127.0.0.1:8645".into()).parse().map_err(|_| "--rpc must be an address like 127.0.0.1:8645")?;
    mine(&gpu, rpc, &address)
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

/// A node reached over its local HTTP interface.
struct Remote {
    rpc: SocketAddr,
    address: String,
}

impl Node for Remote {
    fn work(&self) -> Result<BlockHeader, String> {
        let reply = call(self.rpc, "GET", &format!("/mining/work/{}", self.address), "")?;
        let bytes = reply["header"].as_str().and_then(|hex| from_hex(hex).ok()).ok_or("the node's reply has no block header; is it an up-to-date eonproof node?")?;
        BlockHeader::decode(&bytes).map_err(|e| format!("the node sent a header that cannot be read: {e}"))
    }

    fn submit(&self, header: &BlockHeader) -> Result<String, String> {
        let reply = call(self.rpc, "POST", "/mining/solution", &to_hex(&header.encode()))?;
        Ok(reply["block"].as_str().unwrap_or("?").to_string())
    }
}

/// A pool, reached over HTTP. It gives out block headers that pay the pool,
/// and counts the hashes handed back that meet the difficulty it set.
struct Pool {
    name: String,
    address: String,
    worker: String,
    terms: Mutex<Option<Terms>>,
}

impl Pool {
    /// Where the pool is now; looked up each time, so a pool that moves is
    /// followed. A name may have several addresses: the first that answers.
    fn at(&self) -> Result<SocketAddr, String> {
        let found: Vec<SocketAddr> = self.name.to_socket_addrs().map_err(|_| format!("cannot find the pool at {}", self.name))?.collect();
        found
            .iter()
            .find(|at| found.len() == 1 || TcpStream::connect_timeout(at, Duration::from_secs(5)).is_ok())
            .copied()
            .ok_or_else(|| format!("the pool at {} is not answering", self.name))
    }
}

impl Node for Pool {
    fn work(&self) -> Result<BlockHeader, String> {
        let reply = call(self.at()?, "GET", &format!("/work/{}?worker={}", self.address, self.worker), "")?;
        let bytes = reply["header"].as_str().and_then(|hex| from_hex(hex).ok()).ok_or("the pool's reply has no block header")?;
        let header = BlockHeader::decode(&bytes).map_err(|e| format!("the pool sent a header that cannot be read: {e}"))?;
        let share_difficulty = reply["share_difficulty"].as_u64().filter(|d| *d > 0).ok_or("the pool did not say what counts as a share")?;
        let nonce_prefix = reply["nonce_prefix"].as_str().and_then(|text| text.parse::<u64>().ok()).ok_or("the pool did not say where to search")?;
        *self.terms.lock().unwrap_or_else(|e| e.into_inner()) = Some(Terms { share_difficulty, nonce_prefix });
        Ok(header)
    }

    fn submit(&self, header: &BlockHeader) -> Result<String, String> {
        self.share(header).map(|block| block.unwrap_or_default())
    }

    fn terms(&self) -> Option<Terms> {
        *self.terms.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn share(&self, header: &BlockHeader) -> Result<Option<String>, String> {
        let reply = call(self.at()?, "POST", "/share", &to_hex(&header.encode()))?;
        Ok(reply["block"].as_str().map(str::to_string))
    }
}

fn mine_for_pool(gpu: &Gpu, name: &str, address: &str, worker: &str) -> Result<(), String> {
    let pool = Pool { name: name.to_string(), address: address.to_string(), worker: worker.to_string(), terms: Mutex::new(None) };
    let status = call(pool.at()?, "GET", "/status", "")?;
    eprintln!("pool     {} ({})", status["pool"].as_str().unwrap_or(name), status["network"].as_str().unwrap_or("?"));
    if let Some(fee) = status["fee_percent"].as_f64() {
        eprintln!("fee      {fee}% of what the pool's blocks pay");
    }
    eprintln!("paying   {address}");
    pool.work()?; // a wrong address is reported now, not retried forever
    run_miner(gpu, &pool)
}

fn mine(gpu: &Gpu, rpc: SocketAddr, address: &str) -> Result<(), String> {
    let status = call(rpc, "GET", "/status", "")?;
    if let Some(name) = status["network"].as_str().filter(|n| !n.is_empty()) {
        eprintln!("network  {name}");
    }
    eprintln!("paying   {address}");
    let node = Remote { rpc, address: address.to_string() };
    node.work()?; // a wrong address or an old node is reported now, not retried forever
    run_miner(gpu, &node)
}

fn run_miner(gpu: &Gpu, node: &dyn Node) -> Result<(), String> {
    let counters = Counters::default();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut counted = 0u64;
            loop {
                std::thread::sleep(Duration::from_secs(10));
                let total = counters.hashes.load(Ordering::Relaxed);
                let shares = counters.shares.load(Ordering::Relaxed);
                let with_shares = if shares > 0 { format!("   {shares} shares accepted") } else { String::new() };
                eprintln!("rate     {}{with_shares}", rate(total - counted, Duration::from_secs(10)));
                counted = total;
            }
        });
        let outcome = eonproof_miner::mine(gpu, node, &AtomicBool::new(false), &counters, &mut |event| match event {
            Event::Mining { height, difficulty } => eprintln!("mining   block {height} at difficulty {difficulty}"),
            Event::Share { .. } => {}
            Event::Found { height, hash } => eprintln!("FOUND    block {height} ({}); {} so far", &hash[..16.min(hash.len())], counters.found.load(Ordering::SeqCst)),
            Event::NotAccepted(why) => eprintln!("not accepted: {why}"),
            Event::Waiting(why) => eprintln!("waiting  {why}"),
            Event::WrongAnswer => eprintln!("warning  the GPU reported an answer that does not hold; ignoring it"),
        });
        // Mining only returns if the GPU failed; the rate thread never ends, so leave from here.
        if let Err(problem) = &outcome {
            eprintln!("error: {problem}");
        }
        std::process::exit(1)
    })
}
