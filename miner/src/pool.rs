//! A mining pool, reached over HTTP.
//!
//! A pool gives out block headers that pay the pool, counts the hashes
//! handed back that meet a difficulty it sets (shares), and pays each miner
//! its part of the blocks the pool finds. The interface is three requests:
//! `GET /status`, `GET /work/ADDRESS?worker=NAME` and `POST /share`.

use crate::{Node, Terms};
use eonproof::client::call;
use eonproof_core::block::BlockHeader;
use eonproof_core::codec::{from_hex, to_hex};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

pub struct Pool {
    name: String,
    address: String,
    worker: String,
    terms: Mutex<Option<Terms>>,
}

/// What a pool says about itself.
#[derive(Clone, Debug, PartialEq)]
pub struct About {
    pub name: String,
    pub network: String,
    pub fee_percent: Option<f64>,
}

/// True if `name` is a worker's name a pool takes: up to 32 letters, digits, - and _.
pub fn worker_ok(name: &str) -> bool {
    name.len() <= 32 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// True if `at` reads as HOST:PORT.
pub fn address_ok(at: &str) -> bool {
    at.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && host.len() <= 253 && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':')) && port.parse::<u16>().is_ok_and(|p| p > 0)
    })
}

impl Pool {
    /// The pool at `name` (HOST:PORT), mining for `address`. `worker` tells
    /// one of the miner's machines from another in the pool's figures.
    pub fn new(name: &str, address: &str, worker: &str) -> Pool {
        Pool { name: name.to_string(), address: address.to_string(), worker: worker.to_string(), terms: Mutex::new(None) }
    }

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

    fn ask(&self, method: &str, path: &str, body: &str) -> Result<serde_json::Value, String> {
        // The helper's advice is about nodes; a pool's miner has none to start.
        call(self.at()?, method, path, body).map_err(|e| match e.strip_prefix("cannot reach a node at ") {
            Some(_) => format!("the pool at {} is not answering", self.name),
            None => e.replace("the node at", "the pool at"),
        })
    }

    pub fn about(&self) -> Result<About, String> {
        let status = self.ask("GET", "/status", "")?;
        Ok(About {
            name: status["pool"].as_str().unwrap_or(&self.name).to_string(),
            network: status["network"].as_str().unwrap_or("?").to_string(),
            fee_percent: status["fee_percent"].as_f64(),
        })
    }
}

impl Node for Pool {
    fn work(&self) -> Result<BlockHeader, String> {
        let reply = self.ask("GET", &format!("/work/{}?worker={}", self.address, self.worker), "")?;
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
        let reply = self.ask("POST", "/share", &to_hex(&header.encode()))?;
        Ok(reply["block"].as_str().map(str::to_string))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::Cpu;
    use crate::{Counters, NONCE_BITS, sample_header};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const PREFIX: u64 = 5 << NONCE_BITS;
    const SHARE: u64 = 1 << 10;

    /// A pool that gives out one piece of work and takes every share that
    /// meets what it asked, searched where it said. Returns its address
    /// and what it was sent that it would not have taken.
    fn pretend_pool() -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap().to_string();
        let wrong = Arc::new(Mutex::new(Vec::new()));
        let noted = wrong.clone();
        std::thread::spawn(move || {
            let header = sample_header(u64::MAX);
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut request = Vec::new();
                let mut buffer = [0u8; 2048];
                // Headers, then as many bytes of body as they announce.
                let text = loop {
                    let Ok(read) = stream.read(&mut buffer) else { break String::new() };
                    request.extend_from_slice(&buffer[..read]);
                    let text = String::from_utf8_lossy(&request).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").and_then(|n| n.trim().parse::<usize>().ok())).unwrap_or(0);
                        if body.len() >= length {
                            break text;
                        }
                    }
                    if read == 0 {
                        break text;
                    }
                };
                let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", ""));
                let line = head.lines().next().unwrap_or("");
                let reply = if line.starts_with("GET /status") {
                    r#"{"pool":"Pretend","network":"test","fee_percent":1.0}"#.to_string()
                } else if line.starts_with("GET /work/someone?worker=rig-1") {
                    format!(r#"{{"header":"{}","height":{},"difficulty":"{}","share_difficulty":{SHARE},"nonce_prefix":"{PREFIX}"}}"#, to_hex(&header.encode()), header.height, header.difficulty)
                } else if line.starts_with("POST /share") {
                    let sent = from_hex(body.trim()).ok().and_then(|bytes| BlockHeader::decode(&bytes).ok());
                    let good = sent.as_ref().is_some_and(|h| h.nonce >> NONCE_BITS == PREFIX >> NONCE_BITS && eonproof_core::block::pow_ok(&h.hash(), SHARE));
                    if !good {
                        noted.lock().unwrap().push(body.to_string());
                    }
                    r#"{"accepted":true,"block":null}"#.to_string()
                } else {
                    noted.lock().unwrap().push(line.to_string());
                    r#"{"error":"?"}"#.to_string()
                };
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}", reply.len());
            }
        });
        (at, wrong)
    }

    #[test]
    fn the_processor_mines_for_a_pool_where_and_as_it_was_told() {
        let (at, wrong) = pretend_pool();
        let pool = Pool::new(&at, "someone", "rig-1");
        assert_eq!(pool.about().unwrap(), About { name: "Pretend".into(), network: "test".into(), fee_percent: Some(1.0) });

        let (stop, counters) = (AtomicBool::new(false), Counters::default());
        std::thread::scope(|scope| {
            scope.spawn(|| crate::mine(&Cpu::new(2), &pool, &stop, &counters, &mut |_| {}).unwrap());
            let began = std::time::Instant::now();
            while counters.shares.load(Ordering::SeqCst) < 5 {
                assert!(began.elapsed() < Duration::from_secs(60), "no shares where one in 1024 hashes is one");
                std::thread::sleep(Duration::from_millis(50));
            }
            stop.store(true, Ordering::SeqCst);
        });
        assert_eq!(*wrong.lock().unwrap(), Vec::<String>::new());
        // A share is not a block.
        assert_eq!(counters.found.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_pool_that_is_not_there_is_said_plainly() {
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
        let problem = Pool::new(&gone, "someone", "").work().unwrap_err();
        assert_eq!(problem, format!("the pool at {gone} is not answering"));
    }

    #[test]
    fn what_reads_as_a_pool_address_and_a_worker() {
        for good in ["pool.example.com:8650", "127.0.0.1:8650", "[::1]:8650", "localhost:1"] {
            assert!(address_ok(good), "{good}");
        }
        for bad in ["", "pool.example.com", "pool.example.com:", ":8650", "pool.example.com:0", "pool.example.com:99999", "http://pool.example.com:8650", "pool example:8650", "pool/x:8650"] {
            assert!(!address_ok(bad), "{bad}");
        }
        assert!(worker_ok("rig-1_a") && worker_ok(""));
        assert!(!worker_ok("rig 1") && !worker_ok(&"a".repeat(33)));
    }
}
