//! The node inside the wallet, and mining with it.
//!
//! With the built-in node the wallet needs nothing else installed: it joins
//! the network itself, and can mine on the processor, the graphics card, or
//! both, paying the open wallet.

use eonproof::networks::Known;
use eonproof::node::{self, NodeClient, NodeConfig, NodeHandle};
use eonproof::{explorer, rpc};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A node running inside this program.
pub struct Embedded {
    handle: NodeHandle,
    /// Stops the two local interfaces below.
    stop: Arc<AtomicBool>,
    /// The node's wallet interface, on this computer only.
    pub rpc: SocketAddr,
    /// Its explorer interface, for the list of past payments.
    pub explorer: SocketAddr,
}

impl Embedded {
    pub fn start(dir: &Path, network: &Known) -> Result<Embedded, String> {
        let spec = network.spec();
        let params = spec.to_params()?;
        spec.announce()?;
        let mut config = NodeConfig::new(params);
        config.data_dir = Some(dir.join("node").join(network.name));
        // Outbound connections only: a wallet should not open a port on its owner's computer.
        config.listen = None;
        // Nobody catches up from this node (it accepts no connections), so it need
        // not keep old signatures: the chain then takes a fraction of the disk.
        config.keep_signatures = Some(eonproof::node::DEFAULT_KEEP_SIGNATURES);
        config.discover = true;
        config.seeds = spec.seeds.clone();
        let handle = node::start(config).map_err(|e| format!("The built-in node could not start: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let local: SocketAddr = ([127, 0, 0, 1], 0).into();
        let interfaces = rpc::serve(local, handle.client(), stop.clone())
            .and_then(|(rpc, _)| explorer::serve(local, handle.client(), spec.name.clone(), stop.clone()).map(|(explorer, _)| (rpc, explorer)));
        match interfaces {
            Ok((rpc, explorer)) => Ok(Embedded { handle, stop, rpc, explorer }),
            Err(e) => {
                stop.store(true, Ordering::SeqCst);
                handle.stop();
                Err(format!("The built-in node could not start: {e}"))
            }
        }
    }

    pub fn client(&self) -> NodeClient {
        self.handle.client()
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        self.handle.stop();
    }
}

/// What the miner is doing, for the screen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// No other node is connected yet.
    Peers,
    /// Still downloading the chain.
    Sync,
    Mining,
    /// Asked to mine, but nothing can: the graphics card failed and the processor is off.
    Idle,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Peers => "peers",
            Phase::Sync => "sync",
            Phase::Mining => "mining",
            Phase::Idle => "idle",
        }
    }
}

#[cfg(feature = "mining")]
#[path = "mining_session.rs"]
mod session;

/// Built without mining (a phone wallet): the same interface, and a session never starts.
#[cfg(not(feature = "mining"))]
mod session {
    use super::Phase;
    use eonproof::node::NodeClient;
    use eonproof_core::sig::Address;

    pub struct Mining {
        pub address: Address,
        pub cpu: bool,
        pub gpu: bool,
        pub threads: usize,
        pub pool: Option<String>,
    }

    #[derive(Clone, Default)]
    pub struct PoolView {
        pub name: Option<String>,
        pub fee_percent: Option<f64>,
        pub problem: Option<String>,
    }

    impl Mining {
        pub fn start_for_pool(_: String, _: Address, _: bool, _: bool, _: usize) -> Result<Mining, String> {
            Err("This wallet does not mine.".into())
        }
        pub fn pool_view(&self) -> PoolView {
            PoolView::default()
        }
        pub fn shares(&self) -> u64 {
            0
        }
        pub fn found_for_pool(&self) -> u64 {
            0
        }
        pub fn start(_: NodeClient, _: Address, _: bool, _: bool, _: usize) -> Result<Mining, String> {
            Err("This wallet does not mine.".into())
        }
        pub fn stop(self) {}
        pub fn phase(&self) -> Phase {
            Phase::Idle
        }
        pub fn gpu_name(&self) -> Option<String> {
            None
        }
        pub fn gpu_problem(&self) -> Option<String> {
            None
        }
        pub fn gpu_found(&self) -> u64 {
            0
        }
        pub fn rates(&self, _: u64) -> (f64, f64) {
            (0.0, 0.0)
        }
    }
}

pub use session::{Mining, PoolView};

/// True if `at` reads as a pool's address, HOST:PORT.
pub fn pool_address_ok(at: &str) -> bool {
    at.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && host.len() <= 253 && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':')) && port.parse::<u16>().is_ok_and(|p| p > 0)
    })
}
