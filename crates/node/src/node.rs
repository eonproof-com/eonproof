//! The node: one event loop that owns the chain, the mempool and the peer
//! table, fed by reader threads (one per peer), miner threads and local
//! requests. Because a single thread owns all consensus state, there are no
//! locks around it and no ordering races between blocks and transactions.

use crate::addrbook::{AddrBook, NetGroup, net_group};
use crate::protocol::{MAX_BLOCKS_BYTES, MAX_BLOCKS_PER_MESSAGE, MAX_HEADERS_PER_MESSAGE, MAX_PEERS_PER_MESSAGE, Message};
use crate::store::{BlockStore, Keep, Stored};
use crate::transport::{self, Role, SecureReader};
use eonproof_core::block::{Block, BlockHeader};
use eonproof_core::chain::{Added, BlockError, Chain, HeaderVerifier};
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::hash::Hash32;
use eonproof_core::mempool::{Mempool, MempoolError};
use eonproof_core::miner::{build_template, template_budget};
use eonproof_core::params::ChainParams;
use eonproof_core::sig::{AccountKey, Address, Scheme, SecretKey};
use eonproof_core::state::{AccountProof, NameProof, NameRecord, TxError};
use eonproof_core::tx::Tx;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The whole handshake must finish within this long, however slowly a peer sends.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Inbound connections that have not finished the handshake, across all addresses.
/// Each holds a thread and a few file descriptors, so the number is kept small.
const MAX_PENDING_INBOUND: usize = 64;
/// A peer silent for this long is dropped. Peers send status well inside it.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const REDIAL_INTERVAL: Duration = Duration::from_secs(5);
const STATUS_INTERVAL: Duration = Duration::from_secs(20);
/// Shortest gap between connection attempts to discovered addresses.
const DISCOVERY_DIAL_INTERVAL: Duration = Duration::from_secs(2);
/// How often a connected peer is asked for more addresses.
const PEER_REQUEST_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// The same, while the node knows very few addresses.
const PEER_REQUEST_INTERVAL_WHEN_FEW: Duration = Duration::from_secs(20);
/// A peer's request for addresses is answered at most this often. Shorter
/// than the shortest interval at which an honest node asks.
const PEER_REPLY_INTERVAL: Duration = Duration::from_secs(15);
/// How often the address book is written to disk when it has changed.
const BOOK_SAVE_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// How often the bootstrap names are looked up again while the node has no peers.
const SEED_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// Outbound messages queued per peer before the peer is judged too slow and dropped.
const PEER_SEND_QUEUE: usize = 16;
/// Transactions are passed on a few at a time, every quarter of a second,
/// and only to a peer whose send queue is at most half full. A burst of
/// thousands of transactions then trickles to every peer at a rate each can
/// take (well under the limit at which a peer counts as flooding), instead
/// of overflowing the queues and disconnecting the nodes from each other.
const RELAY_PER_TICK: usize = 12;
const RELAY_QUEUE_ROOM: usize = PEER_SEND_QUEUE / 2;
/// A peer that has this much waiting to be sent to it gets no answer to
/// further requests for blocks or headers until it has taken some. An honest
/// peer asks, reads the answer, and asks again, so it never notices. Without
/// this, a peer that asks many times and never reads makes the node hold a
/// full answer (megabytes) for each request.
const SERVE_BACKLOG_BYTES: usize = MAX_BLOCKS_BYTES;
/// An allowance of bytes that refills at a steady rate up to a ceiling.
struct Budget {
    bytes: f64,
    at: Instant,
}

impl Budget {
    fn full(burst: u64) -> Budget {
        Budget { bytes: burst as f64, at: Instant::now() }
    }

    fn refill(&mut self, rate: u64, burst: u64) {
        let now = Instant::now();
        self.bytes = (self.bytes + now.duration_since(self.at).as_secs_f64() * rate as f64).min(burst as f64);
        self.at = now;
    }

    /// True while something is left. One answer may overdraw it; the debt is repaid before the next.
    fn has_some(&mut self, rate: u64, burst: u64) -> bool {
        self.refill(rate, burst);
        self.bytes > 0.0
    }

    fn spend(&mut self, bytes: usize) {
        self.bytes -= bytes as f64;
    }
}

/// Signatures kept by a node asked to discard old ones without saying how
/// many to keep: about three days of blocks.
pub const DEFAULT_KEEP_SIGNATURES: u64 = 2000;
/// The block file is rewritten once this many more blocks have become old enough to strip.
const PRUNE_EVERY: u64 = 200;

/// How often pending transactions are written to disk, and how soon after one is handed to this node directly.
const PENDING_SAVE_INTERVAL: Duration = Duration::from_secs(5 * 60);
const PENDING_SAVE_SOON: Duration = Duration::from_secs(10);
const PENDING_FILE: &str = "pending.dat";

/// Reads transactions saved by `Node::save_pending`. A damaged file yields what could be read.
fn read_pending(path: &std::path::Path, max_tx_bytes: usize) -> Vec<Tx> {
    let Ok(bytes) = std::fs::read(path) else { return Vec::new() };
    let mut txs = Vec::new();
    let mut rest = &bytes[..];
    while rest.len() >= 4 {
        let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if len > max_tx_bytes || rest.len() < 4 + len {
            break;
        }
        let Ok(tx) = Tx::decode(&rest[4..4 + len]) else { break };
        txs.push(tx);
        rest = &rest[4 + len..];
    }
    txs
}

/// What is waiting to be written to one peer.
#[derive(Default)]
struct SendLoad {
    messages: AtomicUsize,
    bytes: AtomicUsize,
}
/// Most transactions that may wait to be passed on to one peer.
const MAX_RELAY_BACKLOG: usize = 100_000;
/// Messages a peer may send per second before it is dropped for flooding.
const MAX_MESSAGES_PER_SECOND: u32 = 200;
/// A chain replacement that makes no progress for this long is abandoned.
const CANDIDATE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on verifying a peer's header chain, whatever its length.
const CANDIDATE_HEADERS_DEADLINE: Duration = Duration::from_secs(15 * 60);
/// When a chain is replaced, transactions from this many of the old chain's
/// most recent blocks are offered back to the mempool.
const RETURN_TXS_FROM_BLOCKS: u64 = 200;
/// Remembered ids of transactions already found invalid, to avoid re-checking them.
const MAX_REJECTED_CACHE: usize = 20_000;
/// During a chain replacement the peer must sustain at least this download
/// rate, measured generously as bytes plus a per-block allowance.
const CANDIDATE_MIN_BYTES_PER_SEC: u64 = 100_000;
const CANDIDATE_MIN_BLOCKS_PER_SEC: u64 = 4;
/// Signature failures tolerated per minute, per source and sending account,
/// where the failure could be explained by the two nodes having seen different
/// pending transactions for that account. Past this, further key-less
/// transactions *for that account from that source* are ignored for the rest
/// of the minute. The peer is not disconnected, because an honest peer can
/// produce these, and other accounts' transactions are unaffected.
const MAX_UNPROVABLE_BAD_SIGNATURES_PER_ACCOUNT: u32 = 3;
/// A ceiling across all accounts for one source. Past it, all that source's
/// key-less transactions are ignored until the minute ends.
const MAX_UNPROVABLE_BAD_SIGNATURES_PER_SOURCE: u32 = 200;
/// Window over which `NodeConfig::max_connects_per_window` is counted.
const CONNECT_RATE_WINDOW: Duration = Duration::from_secs(10);
/// The largest block a network may configure: a batch reply must fit in one record.
pub const MAX_SUPPORTED_BLOCK_BYTES: u32 = 4 * 1024 * 1024;

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A peer to stay connected to, optionally pinned to an identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAddr {
    pub addr: SocketAddr,
    /// If set, the connection is kept only if the peer proves this identity.
    /// Without it, anyone able to intercept the connection could answer.
    pub node_id: Option<Hash32>,
}

impl From<SocketAddr> for PeerAddr {
    fn from(addr: SocketAddr) -> Self {
        PeerAddr { addr, node_id: None }
    }
}

pub struct NodeConfig {
    pub params: ChainParams,
    /// Where blocks and the node key are kept. `None` keeps everything in memory.
    pub data_dir: Option<PathBuf>,
    /// Address to accept peer connections on.
    pub listen: Option<SocketAddr>,
    /// Peers to connect to and stay connected to. These never compete with
    /// inbound connections for slots.
    pub peers: Vec<PeerAddr>,
    /// Mine, paying rewards to this address.
    pub mine_to: Option<Address>,
    pub mining_threads: usize,
    /// Most inbound peers at once.
    pub max_inbound: usize,
    /// Most inbound peers from one IP address (one /64 for IPv6).
    pub max_inbound_per_ip: usize,
    /// Inbound connections from one address that may be mid-handshake at once.
    pub max_pending_per_ip: usize,
    /// New inbound connections accepted from one source per 10 seconds.
    pub max_connects_per_window: u32,
    pub mempool_bytes: usize,
    /// How fast one source (an IP address, or a /64 for IPv6) may download
    /// blocks and headers it asks for, in bytes a second, once it has used
    /// up `serve_burst` bytes. The whole node serves at most eight times
    /// each. A request beyond the allowance is answered late, not refused.
    /// Newly found blocks are announced regardless.
    pub serve_rate: u64,
    pub serve_burst: u64,
    /// Keep the signatures of only this many of the newest blocks; older
    /// blocks are kept without them (see `prune_store`). `None` keeps
    /// everything, which a node that others catch up from must do.
    pub keep_signatures: Option<u64>,
    /// Find other nodes by asking peers for addresses, and keep
    /// `target_outbound` connections to nodes found that way.
    pub discover: bool,
    /// Bootstrap nodes for discovery, as `host:port`. Names are looked up in
    /// the DNS. These are only starting points: nothing they say is trusted
    /// more than what any other peer says.
    pub seeds: Vec<String>,
    /// Outbound connections discovery tries to keep.
    pub target_outbound: usize,
    /// Accept loopback and private-network addresses in discovery. For local
    /// and test networks only: on a public network it would let a peer point
    /// this node at machines inside its operator's own network.
    pub allow_private_peers: bool,
    pub log: bool,
}

impl NodeConfig {
    pub fn new(params: ChainParams) -> NodeConfig {
        NodeConfig {
            params,
            data_dir: None,
            listen: None,
            peers: Vec::new(),
            mine_to: None,
            mining_threads: 1,
            max_inbound: 32,
            max_inbound_per_ip: 8,
            max_pending_per_ip: 8,
            max_connects_per_window: 20,
            mempool_bytes: 64 * 1024 * 1024,
            // A node catching up gets 64 MB at once, then 1 MB a second: about
            // sixty times faster than the chain can grow. Asking for the same
            // data over and over gets no more than that either.
            serve_rate: 1024 * 1024,
            serve_burst: 64 * 1024 * 1024,
            keep_signatures: None,
            discover: false,
            seeds: Vec::new(),
            target_outbound: 8,
            allow_private_peers: false,
            log: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Status {
    pub height: u64,
    pub tip: Hash32,
    pub total_work: u128,
    pub difficulty: u64,
    pub peers: usize,
    /// Peers this node connected out to (the rest connected in).
    pub outbound_peers: usize,
    /// Addresses in the discovery address book.
    pub known_addrs: usize,
    pub mempool_txs: usize,
    pub genesis: Hash32,
    pub node_id: Hash32,
    /// True while some peer claims a chain with more work than ours: this
    /// node is probably still catching up. A claim, not a fact; peers can lie.
    pub behind: bool,
    /// Processor threads mining in this node now.
    pub mining_threads: usize,
    /// Hashes this node's own miner has tried since it started.
    pub mining_hashes: u64,
    /// Bytes the stored blocks occupy.
    pub store_bytes: u64,
    /// The lowest height from which this node still holds signatures (1 if it holds them all).
    pub signatures_from: u64,
}

/// One connected peer, for the operator of this node.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub addr: SocketAddr,
    /// Where the peer says it accepts connections, if it connected to us and said.
    pub listen_addr: Option<SocketAddr>,
    pub node_id: Hash32,
    /// True if this node connected out to it.
    pub outbound: bool,
    /// Total work the peer last claimed. A claim, not a fact.
    pub claimed_work: u128,
    pub connected_secs: u64,
}

/// Which registered names to list.
pub enum NameQuery {
    Named(String),
    OwnedBy(Address),
    All,
}

#[derive(Clone, Debug)]
pub struct AccountInfo {
    pub balance: u64,
    /// Nonce confirmed on chain.
    pub nonce: u64,
    /// Nonce the next transaction should use, counting pending ones.
    pub next_nonce: u64,
    /// Scheme of the registered key, if the account has sent a transaction
    /// and is controlled by one key.
    pub key_scheme: Option<Scheme>,
    /// The registered key itself, single or multi-signature.
    pub key: Option<Arc<AccountKey>>,
    /// Commitment to the registered key (`PublicKey::digest`). Unlike the
    /// scheme, this tells two keys of the same scheme apart, so a wallet can
    /// tell which of its keys the account answers to.
    pub key_digest: Option<Hash32>,
    /// True once a key is registered on chain or a pending transaction will register one.
    pub key_known: bool,
    /// Mining rewards earned but not yet spendable: not part of `balance`.
    pub maturing: u64,
    /// How many rewards `maturing` is made of.
    pub maturing_rewards: u64,
    /// Height of the block that pays out the earliest of them.
    pub next_unlock_height: Option<u64>,
}

pub enum BlockRef {
    Height(u64),
    Hash(Hash32),
}

/// Why a transaction submission did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitError {
    /// The node examined the transaction and refused it. Nothing happened.
    Rejected(String),
    /// The node did not answer. The transaction may still be accepted later.
    NoAnswer(String),
}

impl SubmitError {
    pub fn message(&self) -> &str {
        match self {
            SubmitError::Rejected(m) | SubmitError::NoAnswer(m) => m,
        }
    }
}

/// The transactions waiting to be mined, as this node holds them.
pub struct Waiting {
    pub count: usize,
    pub bytes: usize,
    /// What a block made now would take, in order.
    pub next_block: Vec<Arc<Tx>>,
    /// Some of the rest.
    pub later: Vec<Arc<Tx>>,
}

enum Request {
    Status(Sender<Status>),
    /// What is waiting to be mined, listing at most this many transactions.
    Waiting(usize, Sender<Waiting>),
    /// One waiting transaction, and its place in the next block if it would be in it.
    WaitingTx(Hash32, Sender<Option<(Arc<Tx>, Option<usize>)>>),
    Peers(Sender<Vec<PeerInfo>>),
    Account(Address, Sender<AccountInfo>),
    /// Registered names, as of the tip: one, those of an address, or all of them.
    Names(NameQuery, Sender<Vec<NameRecord>>),
    /// What the state after the main-chain block at a height (the tip if `None`) holds for a name, with proof:
    /// the header, the proof of the names account under its state root, and the proof of the name under that.
    NameProof(String, Option<u64>, Sender<Option<(BlockHeader, AccountProof, NameProof)>>),
    Block(BlockRef, Sender<Option<Block>>),
    /// Up to this many main-chain headers from a height upwards.
    Headers(u64, usize, Sender<Vec<BlockHeader>>),
    /// What the state after the main-chain block at a height (the tip if `None`) holds for an address, with proof.
    AccountProof(Address, Option<u64>, Sender<Option<(BlockHeader, AccountProof)>>),
    SubmitTx(Box<Tx>, Sender<Result<Hash32, String>>),
    /// Start, stop or resize this node's own processor miner.
    SetMining(Option<Address>, usize, Sender<Result<(), String>>),
    /// An unmined block paying the address, for a miner outside this process.
    Work(Address, Sender<BlockHeader>),
    /// A header handed out by `Work`, now with a nonce that satisfies it.
    Solution(Box<BlockHeader>, Sender<Result<Hash32, String>>),
}

enum Event {
    PeerUp { id: u64, node_id: Hash32, addr: SocketAddr, outbound: bool, tx: SyncSender<Arc<Vec<u8>>>, queued: Arc<SendLoad>, stream: TcpStream },
    PeerMessage { id: u64, message: Box<Message> },
    PeerDown { id: u64, addr: SocketAddr, outbound: bool },
    Mined(Box<Block>),
    /// Addresses the bootstrap names resolved to.
    Seeds(Vec<SocketAddr>),
    Request(Request),
    Tick,
    Stop,
}

/// More mining threads than any computer has cores for; a guard against a wild request.
const MAX_MINING_THREADS: usize = 256;

/// Unsolved blocks kept for outside miners. A miner asks every few seconds, so this is minutes of work.
const MAX_WORK_KEPT: usize = 64;

/// How long a local caller waits for the node to answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn ask<T>(events: &SyncSender<Event>, make: impl FnOnce(Sender<T>) -> Request) -> Result<T, String> {
    let (tx, rx) = mpsc::channel();
    events.send(Event::Request(make(tx))).map_err(|_| "node has stopped".to_string())?;
    rx.recv_timeout(REQUEST_TIMEOUT).map_err(|_| "node did not answer in time".to_string())
}

/// A running node. Dropping the handle does not stop the node; call `stop`.
pub struct NodeHandle {
    events: SyncSender<Event>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    /// The address actually bound for peer connections (useful when the port was 0).
    pub p2p_addr: Option<SocketAddr>,
    pub params: ChainParams,
}

impl NodeHandle {
    pub fn status(&self) -> Result<Status, String> {
        self.client().status()
    }

    pub fn account(&self, addr: Address) -> Result<AccountInfo, String> {
        self.client().account(addr)
    }

    pub fn block(&self, which: BlockRef) -> Result<Option<Block>, String> {
        self.client().block(which)
    }

    pub fn submit_tx(&self, tx: Tx) -> Result<Hash32, String> {
        self.client().submit_tx(tx)
    }

    /// A cloneable handle for other threads (the HTTP server).
    pub fn client(&self) -> NodeClient {
        NodeClient { events: self.events.clone(), params: self.params.clone() }
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.events.send(Event::Stop);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[derive(Clone)]
pub struct NodeClient {
    events: SyncSender<Event>,
    pub params: ChainParams,
}

impl NodeClient {
    pub fn status(&self) -> Result<Status, String> {
        ask(&self.events, Request::Status)
    }

    /// What is waiting to be mined; at most `limit` transactions are listed.
    pub fn waiting(&self, limit: usize) -> Result<Waiting, String> {
        ask(&self.events, |reply| Request::Waiting(limit, reply))
    }

    /// A waiting transaction, and its place in the next block if it would be in it.
    pub fn waiting_tx(&self, id: Hash32) -> Result<Option<(Arc<Tx>, Option<usize>)>, String> {
        ask(&self.events, |reply| Request::WaitingTx(id, reply))
    }

    /// The peers connected now.
    pub fn peers(&self) -> Result<Vec<PeerInfo>, String> {
        ask(&self.events, Request::Peers)
    }

    pub fn account(&self, addr: Address) -> Result<AccountInfo, String> {
        ask(&self.events, |tx| Request::Account(addr, tx))
    }

    /// Registered names as of the tip. A name whose time has run out is still listed until someone else registers it.
    pub fn names(&self, which: NameQuery) -> Result<Vec<NameRecord>, String> {
        ask(&self.events, |tx| Request::Names(which, tx))
    }

    /// `None` if the node no longer keeps the state at that height.
    pub fn name_proof(&self, name: String, height: Option<u64>) -> Result<Option<(BlockHeader, AccountProof, NameProof)>, String> {
        ask(&self.events, |tx| Request::NameProof(name, height, tx))
    }

    pub fn block(&self, which: BlockRef) -> Result<Option<Block>, String> {
        ask(&self.events, |tx| Request::Block(which, tx))
    }

    pub fn headers(&self, from_height: u64, count: usize) -> Result<Vec<BlockHeader>, String> {
        ask(&self.events, |tx| Request::Headers(from_height, count, tx))
    }

    /// `None` if the node no longer keeps the state at that height.
    pub fn account_proof(&self, addr: Address, height: Option<u64>) -> Result<Option<(BlockHeader, AccountProof)>, String> {
        ask(&self.events, |tx| Request::AccountProof(addr, height, tx))
    }

    /// Submits a transaction, distinguishing a refusal from no answer.
    pub fn submit(&self, tx: Tx) -> Result<Hash32, SubmitError> {
        match ask(&self.events, |reply| Request::SubmitTx(Box::new(tx), reply)) {
            Err(no_answer) => Err(SubmitError::NoAnswer(no_answer)),
            Ok(Err(refused)) => Err(SubmitError::Rejected(refused)),
            Ok(Ok(id)) => Ok(id),
        }
    }

    /// Starts this node's processor miner paying `to` with `threads` threads,
    /// changes either, or with `None` stops it.
    pub fn set_mining(&self, to: Option<Address>, threads: usize) -> Result<(), String> {
        ask(&self.events, |reply| Request::SetMining(to, threads, reply))?
    }

    /// The header of a block for an outside miner to find a nonce for. The
    /// node keeps the block's transactions until the header comes back.
    pub fn work(&self, miner: Address) -> Result<BlockHeader, String> {
        ask(&self.events, |reply| Request::Work(miner, reply))
    }

    /// Takes back a header from `work` with its nonce found, and adds the block.
    pub fn solution(&self, header: BlockHeader) -> Result<Hash32, String> {
        ask(&self.events, |reply| Request::Solution(Box::new(header), reply))?
    }

    /// Like `submit`, with the error flattened to its message.
    pub fn submit_tx(&self, tx: Tx) -> Result<Hash32, String> {
        self.submit(tx).map_err(|e| e.message().to_string())
    }
}

// ------------------------------------------------------------------- start-up

fn load_or_create_identity(data_dir: Option<&PathBuf>) -> io::Result<SecretKey> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let generate = || SecretKey::generate(Scheme::DEFAULT).map_err(|e| io::Error::other(e.to_string()));
    let Some(dir) = data_dir else { return generate() };
    let path = dir.join("node.key");
    if path.exists() {
        let text = std::fs::read_to_string(&path)?;
        let bytes = from_hex(text.trim()).map_err(|_| invalid("node.key is not hex"))?;
        let (id, secret) = bytes.split_first().ok_or_else(|| invalid("node.key is empty"))?;
        let scheme = Scheme::from_id(*id).ok_or_else(|| invalid("node.key has an unknown scheme"))?;
        return SecretKey::from_bytes(scheme, secret).map_err(|_| invalid("node.key is corrupt"));
    }
    let key = generate()?;
    let mut bytes = vec![key.scheme().id()];
    bytes.extend_from_slice(key.expose_bytes());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(&path)?;
    file.write_all(to_hex(&bytes).as_bytes())?;
    file.sync_all()?;
    Ok(key)
}

/// How many finished connections the system may hold for this node to accept.
/// The standard library asks for 128; the system caps the figure at its own limit.
const LISTEN_BACKLOG: i32 = 4096;

/// Asks the system for a longer queue of connections waiting to be accepted.
///
/// That queue is shared by everyone connecting: until a connection has been
/// accepted the node cannot tell one source from another, so its per-source
/// limits do not apply yet, and a source that fills the queue makes the
/// system drop other people's connection attempts. A longer queue makes that
/// harder to do. If the system refuses, the queue stays as it was.
fn deepen_backlog(listener: TcpListener) -> TcpListener {
    let socket = socket2::Socket::from(listener);
    // Listening again on a listening socket only changes the length of its queue.
    let _ = socket.listen(LISTEN_BACKLOG);
    socket.into()
}

/// Replays stored blocks into `chain`. Blocks are normally stored parents
/// first, but after a disk error a parent can end up written after its
/// children, so blocks whose parent is not yet known are retried until a pass
/// makes no progress. Returns how many blocks could not be applied.
fn replay(chain: &mut Chain, store: &mut BlockStore, order: Vec<Hash32>, now: u64) -> usize {
    let mut waiting = order;
    let mut rejected = 0usize;
    loop {
        let before = waiting.len();
        let mut next = Vec::new();
        for hash in waiting {
            // One block in memory at a time. Stored blocks were valid when
            // written; re-validating on start-up means a damaged or doctored
            // file cannot alter state. A block kept without its signatures is
            // checked in every other respect, including that it produces
            // exactly the state its header commits to.
            let added = match store.get_stored(&hash) {
                Ok(Some(Stored::Full(block))) => chain.add_block(&block, now),
                Ok(Some(Stored::Stripped(block))) => chain.add_stripped_block(&block, now),
                _ => {
                    rejected += 1;
                    continue;
                }
            };
            match added {
                Ok(_) => {}
                Err(BlockError::UnknownParent) => next.push(hash),
                Err(_) => rejected += 1,
            }
        }
        if next.is_empty() || next.len() == before {
            return rejected + next.len();
        }
        waiting = next;
    }
}

pub fn start(config: NodeConfig) -> io::Result<NodeHandle> {
    let params = config.params.clone();
    let bad_input = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
    if params.max_block_bytes > MAX_SUPPORTED_BLOCK_BYTES {
        return Err(bad_input(format!("max_block_bytes above {MAX_SUPPORTED_BLOCK_BYTES} is not supported by the network protocol")));
    }
    let max_block = params.max_block_bytes as usize;
    let mut chain = Chain::new(params.clone()).map_err(|e| bad_input(e.to_string()))?;

    if let Some(dir) = &config.data_dir {
        std::fs::create_dir_all(dir)?;
    }
    let identity = load_or_create_identity(config.data_dir.as_ref())?;
    let my_node_id = transport::node_id(&identity.public_key().map_err(|e| io::Error::other(e.to_string()))?);

    let store = match &config.data_dir {
        None => BlockStore::in_memory(max_block),
        Some(dir) => {
            // A leftover from an interrupted chain replacement is never trusted.
            let _ = std::fs::remove_file(dir.join("blocks.candidate.log"));
            let (mut store, order) = BlockStore::open(&dir.join("blocks.log"), max_block)?;
            let count = order.len();
            let rejected = replay(&mut chain, &mut store, order, unix_now());
            if config.log {
                eprintln!("loaded {count} blocks from disk ({rejected} rejected), height {}", chain.height());
            }
            store
        }
    };

    let listener = match config.listen {
        Some(addr) => {
            let l = deepen_backlog(TcpListener::bind(addr)?);
            l.set_nonblocking(true)?;
            Some(l)
        }
        None => None,
    };
    let p2p_addr = listener.as_ref().and_then(|l| l.local_addr().ok());

    let (events_tx, events_rx) = mpsc::sync_channel::<Event>(1024);
    let stop = Arc::new(AtomicBool::new(false));
    let conn = Arc::new(ConnContext {
        identity,
        genesis: chain.genesis_hash(),
        events: events_tx.clone(),
        next_id: AtomicU64::new(1),
        max_block_bytes: max_block,
        max_tx_bytes: params.max_tx_bytes as usize,
        stop: stop.clone(),
        pending: Mutex::new(Vec::new()),
        connect_rate: Mutex::new(HashMap::new()),
        max_connects_per_window: config.max_connects_per_window,
        max_pending_per_ip: config.max_pending_per_ip,
    });
    let miner = Arc::new(MinerShared {
        generation: AtomicU64::new(0),
        job: Mutex::new(None),
        stop: stop.clone(),
        wanted: AtomicUsize::new(0),
        started: AtomicUsize::new(0),
        hashes: AtomicU64::new(0),
    });
    let mut threads = Vec::new();
    let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| thread::Builder::new().name(name.to_string()).spawn(f);

    if let Some(listener) = listener {
        let conn = conn.clone();
        let stop = stop.clone();
        threads.push(spawn("accept", Box::new(move || accept_loop(listener, conn, stop)))?);
    }
    {
        let events = events_tx.clone();
        let stop = stop.clone();
        threads.push(spawn(
            "ticker",
            Box::new(move || {
                while !stop.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(250));
                    let _ = events.try_send(Event::Tick);
                }
            }),
        )?);
    }
    if config.mine_to.is_some() {
        miner.wanted.store(config.mining_threads.max(1), Ordering::SeqCst);
        for n in 0..config.mining_threads.max(1) {
            let miner = miner.clone();
            let events = events_tx.clone();
            threads.push(spawn("miner", Box::new(move || mine_loop(miner, events, n as u64)))?);
        }
        miner.started.store(config.mining_threads.max(1), Ordering::SeqCst);
    }

    let mut mempool = Mempool::new(params.clone(), config.mempool_bytes);
    mempool.set_next_height(chain.height() + 1);
    // Transactions that were pending when the node last stopped. Each is
    // checked again as if new; those mined or invalidated meanwhile drop out.
    if let Some(dir) = &config.data_dir {
        let saved = read_pending(&dir.join(PENDING_FILE), params.max_tx_bytes as usize);
        let kept = saved.into_iter().filter(|tx| mempool.add(tx.clone(), chain.tip_state()).is_ok()).count();
        if config.log && kept > 0 {
            eprintln!("loaded {kept} pending transactions from disk");
        }
    }
    let mut book = AddrBook::new(config.allow_private_peers);
    if config.discover {
        if let Some(dir) = &config.data_dir {
            let loaded = book.load(&dir.join("peers.json"));
            if config.log && loaded > 0 {
                eprintln!("loaded {loaded} peer addresses from disk");
            }
        }
        resolve_seeds(config.seeds.clone(), events_tx.clone());
    }
    let mut node = Node {
        chain,
        mempool,
        store,
        peers: HashMap::new(),
        dialing: HashSet::new(),
        last_dial: HashMap::new(),
        addr_node: HashMap::new(),
        book,
        self_addrs: HashSet::new(),
        dial_ok: HashSet::new(),
        listen_port: p2p_addr.map(|a| a.port()),
        last_discovery_dial: Instant::now(),
        last_peer_request: Instant::now(),
        last_book_save: Instant::now(),
        last_pending_save: Instant::now(),
        pending_saved: None,
        pending_save_soon: false,
        serve_total: Budget::full(config.serve_burst.saturating_mul(8)),
        serve_by_source: HashMap::new(),
        stripped_below: 1,
        last_seed_lookup: Instant::now(),
        conn,
        miner,
        my_node_id,
        config,
        candidate: None,
        rejected_txs: HashSet::new(),
        signature_failures: SignatureFailures::default(),
        job_dirty: true,
        last_job: Instant::now(),
        work: Vec::new(),
        last_status: Instant::now(),
    };
    threads.push(spawn("node", Box::new(move || node.run(events_rx)))?);

    Ok(NodeHandle { events: events_tx, stop, threads, p2p_addr, params })
}

// ---------------------------------------------------------------- connections

struct ConnContext {
    identity: SecretKey,
    genesis: Hash32,
    events: SyncSender<Event>,
    next_id: AtomicU64,
    max_block_bytes: usize,
    max_tx_bytes: usize,
    stop: Arc<AtomicBool>,
    /// Inbound connections still in the handshake, oldest first. Each one
    /// holds a thread and a socket before the peer has proved anything, so
    /// their number is capped.
    pending: Mutex<Vec<PendingEntry>>,
    max_pending_per_ip: usize,
    /// Recent inbound connection counts per source, for rate limiting.
    connect_rate: Mutex<HashMap<IpGroup, (Instant, u32)>>,
    max_connects_per_window: u32,
}

impl ConnContext {
    /// True if `ip`'s source may open another inbound connection now. A source
    /// that connects faster than the limit is refused outright, which stops it
    /// from using a stream of throwaway connections to push other peers'
    /// handshakes out of the pending table.
    fn allow_connect(&self, ip: IpAddr) -> bool {
        let Ok(mut rates) = self.connect_rate.lock() else { return false };
        let now = Instant::now();
        if rates.len() > 10_000 {
            rates.retain(|_, (start, _)| now.duration_since(*start) < CONNECT_RATE_WINDOW);
        }
        let entry = rates.entry(ip_group(ip)).or_insert((now, 0));
        if now.duration_since(entry.0) >= CONNECT_RATE_WINDOW {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= self.max_connects_per_window
    }
}

struct PendingEntry {
    id: u64,
    group: IpGroup,
    stream: TcpStream,
}

/// What counts as "one source" for per-address limits: an IPv4 address, or an
/// IPv6 /64 (a single subscriber typically controls a whole /64).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum IpGroup {
    V4([u8; 4]),
    V6([u8; 8]),
}

fn ip_group(ip: IpAddr) -> IpGroup {
    match ip {
        IpAddr::V4(v4) => IpGroup::V4(v4.octets()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpGroup::V4(v4.octets()),
            None => {
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&v6.octets()[..8]);
                IpGroup::V6(prefix)
            }
        },
    }
}

/// A slot for an unauthenticated inbound connection; released on drop.
struct PendingSlot {
    conn: Arc<ConnContext>,
    id: u64,
}

impl PendingSlot {
    /// Reserves a slot. When the table is full the oldest unfinished handshake
    /// is closed to make room (from the same source if that source is at its
    /// limit, otherwise the oldest overall). Refusing newcomers instead would
    /// let an attacker shut everyone out just by keeping idle connections
    /// open. The per-source connection rate limit applied before this keeps a
    /// flood of new connections from evicting handshakes that are in progress.
    fn reserve(conn: &Arc<ConnContext>, stream: &TcpStream, ip: IpAddr) -> Option<PendingSlot> {
        let group = ip_group(ip);
        let stream = stream.try_clone().ok()?;
        let id = conn.next_id.fetch_add(1, Ordering::SeqCst);
        let mut pending = conn.pending.lock().ok()?;
        let evict = if pending.iter().filter(|e| e.group == group).count() >= conn.max_pending_per_ip {
            pending.iter().position(|e| e.group == group)
        } else if pending.len() >= MAX_PENDING_INBOUND {
            Some(0)
        } else {
            None
        };
        if let Some(index) = evict {
            let old = pending.remove(index);
            let _ = old.stream.shutdown(Shutdown::Both);
        }
        pending.push(PendingEntry { id, group, stream });
        Some(PendingSlot { conn: conn.clone(), id })
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.conn.pending.lock() {
            pending.retain(|e| e.id != self.id);
        }
    }
}

fn accept_loop(listener: TcpListener, conn: Arc<ConnContext>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, addr)) => {
                if !conn.allow_connect(addr.ip()) {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let Some(slot) = PendingSlot::reserve(&conn, &stream, addr.ip()) else {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                };
                let conn = conn.clone();
                let closer = stream.try_clone();
                let spawned = thread::Builder::new()
                    .spawn(move || run_connection(stream, addr, Role::Responder, conn, Some(slot)));
                // If the system cannot give us a thread, drop this connection and carry on.
                if spawned.is_err() {
                    if let Ok(s) = closer {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
            Err(_) => thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// Starts an outbound connection. Returns false if no thread could be started.
/// Looks the bootstrap names up on a thread of its own (a DNS lookup can
/// take a while) and hands the addresses to the node.
fn resolve_seeds(seeds: Vec<String>, events: SyncSender<Event>) {
    if seeds.is_empty() {
        return;
    }
    let _ = thread::Builder::new().name("seeds".into()).spawn(move || {
        let mut found = Vec::new();
        for seed in &seeds {
            if let Ok(addrs) = seed.to_socket_addrs() {
                found.extend(addrs.take(8));
            }
        }
        if !found.is_empty() {
            let _ = events.send(Event::Seeds(found));
        }
    });
}

fn dial(addr: SocketAddr, conn: Arc<ConnContext>) -> bool {
    thread::Builder::new()
        .spawn(move || match TcpStream::connect_timeout(&addr, DIAL_TIMEOUT) {
            Ok(stream) => run_connection(stream, addr, Role::Initiator, conn, None),
            Err(_) => {
                let _ = conn.events.send(Event::PeerDown { id: 0, addr, outbound: true });
            }
        })
        .is_ok()
}

/// The read half of a connection, with an optional absolute deadline. While
/// the deadline is set, the total time spent reading cannot exceed it, no
/// matter how the peer paces its bytes.
struct DeadlineReader {
    stream: TcpStream,
    deadline: Arc<Mutex<Option<Instant>>>,
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = self.deadline.lock().map(|d| *d).unwrap_or(None);
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "handshake deadline passed"));
            }
            self.stream.set_read_timeout(Some(remaining))?;
        }
        self.stream.read(buf)
    }
}

/// Handshakes, then pumps messages from the peer into the event loop until the
/// connection ends. Runs on its own thread.
fn run_connection(stream: TcpStream, addr: SocketAddr, role: Role, conn: Arc<ConnContext>, pending: Option<PendingSlot>) {
    let id = conn.next_id.fetch_add(1, Ordering::SeqCst);
    let outbound = role == Role::Initiator;
    let result = (|| -> Result<(), transport::TransportError> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        let deadline = Arc::new(Mutex::new(Some(Instant::now() + HANDSHAKE_TIMEOUT)));
        let reader = DeadlineReader { stream: stream.try_clone()?, deadline: deadline.clone() };
        let (mut reader, mut writer, peer_key) =
            transport::handshake(reader, stream.try_clone()?, role, &conn.identity, &conn.genesis)?;
        drop(pending); // authenticated: no longer counts against the handshake limit
        if let Ok(mut d) = deadline.lock() {
            *d = None;
        }
        stream.set_read_timeout(Some(IDLE_TIMEOUT))?;

        // Writes happen on their own thread so a slow peer can never stall the event loop.
        let (tx, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(PEER_SEND_QUEUE);
        let write_stream = stream.try_clone()?;
        let queued = Arc::new(SendLoad::default());
        let waiting = queued.clone();
        thread::Builder::new().spawn(move || {
            for bytes in rx {
                let sent = writer.send(&bytes);
                // Counted until it is written: a message being written still occupies memory.
                waiting.messages.fetch_sub(1, Ordering::Relaxed);
                waiting.bytes.fetch_sub(bytes.len(), Ordering::Relaxed);
                if sent.is_err() {
                    break;
                }
            }
            let _ = write_stream.shutdown(Shutdown::Both);
        })?;

        let up = Event::PeerUp { id, node_id: transport::node_id(&peer_key), addr, outbound, tx, queued, stream: stream.try_clone()? };
        if conn.events.send(up).is_err() {
            return Ok(());
        }
        read_messages(&mut reader, id, &conn)
    })();
    let _ = result;
    let _ = stream.shutdown(Shutdown::Both);
    let _ = conn.events.send(Event::PeerDown { id, addr, outbound });
}

fn read_messages(reader: &mut SecureReader<DeadlineReader>, id: u64, conn: &ConnContext) -> Result<(), transport::TransportError> {
    let mut window_start = Instant::now();
    let mut window_count = 0u32;
    while !conn.stop.load(Ordering::SeqCst) {
        let bytes = reader.recv()?;
        if window_start.elapsed() >= Duration::from_secs(1) {
            window_start = Instant::now();
            window_count = 0;
        }
        window_count += 1;
        if window_count > MAX_MESSAGES_PER_SECOND {
            return Err(transport::TransportError::Crypto("peer is flooding"));
        }
        // A message that does not decode ends the connection: honest peers never send one.
        let Ok(message) = Message::decode(&bytes, conn.max_block_bytes, conn.max_tx_bytes) else {
            return Err(transport::TransportError::Crypto("undecodable message"));
        };
        // Blocks when the event loop is busy, which applies back-pressure to the peer.
        if conn.events.send(Event::PeerMessage { id, message: Box::new(message) }).is_err() {
            break;
        }
    }
    Ok(())
}

// --------------------------------------------------------------------- mining

struct MinerShared {
    /// Bumped whenever the job changes, so miners notice without taking the lock.
    generation: AtomicU64,
    job: Mutex<Option<Block>>,
    stop: Arc<AtomicBool>,
    /// How many threads should be mining now. Threads numbered at or above this rest.
    wanted: AtomicUsize,
    /// How many miner threads exist. They are started when first needed and kept.
    started: AtomicUsize,
    /// Hashes tried since start-up, for reporting a rate.
    hashes: AtomicU64,
}

fn mine_loop(shared: Arc<MinerShared>, events: SyncSender<Event>, thread_index: u64) {
    const BATCH: u64 = 2_000;
    let mut solved_generation = u64::MAX;
    while !shared.stop.load(Ordering::SeqCst) {
        if thread_index as usize >= shared.wanted.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        let generation = shared.generation.load(Ordering::SeqCst);
        let job = if generation == solved_generation { None } else { shared.job.lock().ok().and_then(|j| j.clone()) };
        let Some(mut block) = job else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };
        // Each thread searches its own slice of the nonce space.
        block.header.nonce = thread_index << 56;
        while shared.generation.load(Ordering::SeqCst) == generation
            && !shared.stop.load(Ordering::SeqCst)
            && (thread_index as usize) < shared.wanted.load(Ordering::SeqCst)
        {
            let solved = block.header.grind(BATCH);
            shared.hashes.fetch_add(BATCH, Ordering::Relaxed);
            if solved {
                solved_generation = generation;
                let _ = events.send(Event::Mined(Box::new(block)));
                break;
            }
        }
    }
}

// ----------------------------------------------------------------- event loop

struct Peer {
    node_id: Hash32,
    addr: SocketAddr,
    outbound: bool,
    tx: SyncSender<Arc<Vec<u8>>>,
    /// How much waits in `tx` for the peer to take.
    queued: Arc<SendLoad>,
    /// Transactions still to be passed on to this peer, oldest first.
    relay: VecDeque<Hash32>,
    /// The peer's latest request for blocks or headers, if it has to wait
    /// for its allowance or for the peer to read what it was already sent.
    waiting_request: Option<Message>,
    stream: TcpStream,
    /// Total work the peer last claimed.
    claimed_work: u128,
    /// The newest block of this peer's chain that we have stored. Sync
    /// continues from here, even while that block is still on a side branch.
    sync_tip: Option<Hash32>,
    /// True while we wait for this peer's answer to our request for
    /// addresses. Addresses nobody asked for are ignored.
    asked_peers: bool,
    /// When we last answered this peer's request for addresses.
    last_shared: Option<Instant>,
    /// Where this peer says it accepts connections (inbound peers only).
    listen_addr: Option<SocketAddr>,
    /// When the connection was set up.
    since: Instant,
}

/// A heavier chain that cannot be reached by an ordinary reorganisation
/// (it forks below our finality depth, or too far behind our tip). Its
/// headers are verified first; only if they prove more work than we have is
/// it downloaded, block by block and in exactly the verified order, into a
/// second chain beside the active one, which keeps running until the
/// replacement is fully validated and heavier.
struct Candidate {
    peer: u64,
    started: Instant,
    last_progress: Instant,
    stage: CandidateStage,
}

enum CandidateStage {
    Headers {
        verifier: Box<HeaderVerifier>,
        /// Hash of every verified header, in order; the block stage accepts exactly these.
        hashes: Vec<Hash32>,
    },
    Blocks {
        chain: Box<Chain>,
        store: BlockStore,
        hashes: Vec<Hash32>,
        /// Index into `hashes` of the next block to accept.
        next: usize,
        /// When the download began and how much has arrived, to enforce a minimum rate.
        began: Instant,
        bytes: u64,
    },
}

/// True if `error` shows the transaction is invalid in every possible state,
/// so an honest peer that verified it could not have relayed it. Failures that
/// depend on state (which key is registered, the nonce, the balance) are not
/// evidence of misbehaviour: two honest nodes can simply have seen different
/// pending transactions.
fn provably_invalid(tx: &Tx, error: &TxError) -> bool {
    match error {
        // The transaction carries its own key, so the signature check did not depend on our state.
        TxError::BadSignature => tx.auth_key.is_some(),
        // The proof is checked against the new key named in the transaction itself.
        TxError::BadRotationProof => true,
        TxError::KeyAddressMismatch | TxError::WrongChain | TxError::ZeroAmount | TxError::UnexpectedRotationProof => true,
        // Late, or of a kind not yet taken: true of our tip, not of the transaction. An honest peer a block behind sends these.
        TxError::Expired { .. } | TxError::NotYetAllowed | TxError::MissingExpiry => false,
        // Rotating to the very key the transaction itself reveals.
        TxError::RotationToSameKey => tx.auth_key.is_some(),
        _ => false,
    }
}

/// True if a transaction rejected with `error` will be rejected again for as
/// long as the tip does not change, so it need not be re-examined.
fn rejection_is_stable(error: &TxError) -> bool {
    !matches!(
        error,
        // These can be cured by another pending transaction arriving first.
        TxError::BadNonce { .. } | TxError::InsufficientFunds { .. } | TxError::MissingKey | TxError::UnexpectedKey
    )
}

/// Counts of unprovable signature failures in the current one-minute window.
struct SignatureFailures {
    window: Instant,
    per_source: HashMap<IpGroup, u32>,
    per_account: HashMap<(IpGroup, Address), u32>,
}

impl Default for SignatureFailures {
    fn default() -> Self {
        SignatureFailures { window: Instant::now(), per_source: HashMap::new(), per_account: HashMap::new() }
    }
}

impl SignatureFailures {
    /// Starts a fresh window once the minute is up. Clearing everything at
    /// once also bounds the memory these tables can use.
    fn roll(&mut self) {
        if self.window.elapsed() >= Duration::from_secs(60) {
            *self = SignatureFailures::default();
        }
    }

    fn spent(&mut self, group: IpGroup, account: &Address) -> bool {
        self.roll();
        self.per_source.get(&group).is_some_and(|n| *n >= MAX_UNPROVABLE_BAD_SIGNATURES_PER_SOURCE)
            || self.per_account.get(&(group, *account)).is_some_and(|n| *n >= MAX_UNPROVABLE_BAD_SIGNATURES_PER_ACCOUNT)
    }

    fn note(&mut self, group: IpGroup, account: Address) {
        self.roll();
        *self.per_source.entry(group).or_default() += 1;
        *self.per_account.entry((group, account)).or_default() += 1;
    }
}

struct Node {
    chain: Chain,
    mempool: Mempool,
    store: BlockStore,
    peers: HashMap<u64, Peer>,
    dialing: HashSet<SocketAddr>,
    last_dial: HashMap<SocketAddr, Instant>,
    /// Which node each dialled address turned out to be.
    addr_node: HashMap<SocketAddr, Hash32>,
    /// Addresses of other nodes, for discovery.
    book: AddrBook,
    /// Addresses that turned out to be this node itself.
    self_addrs: HashSet<SocketAddr>,
    /// Outbound addresses whose current connection completed the handshake.
    dial_ok: HashSet<SocketAddr>,
    /// The port this node accepts connections on, if it does.
    listen_port: Option<u16>,
    last_discovery_dial: Instant,
    last_peer_request: Instant,
    last_book_save: Instant,
    last_pending_save: Instant,
    /// What the pending-transactions file holds: how many, and a fingerprint of which.
    pending_saved: Option<(usize, u64)>,
    /// A transaction was handed to this node directly and is not on disk yet.
    pending_save_soon: bool,
    /// What is left of the allowance for answering requests for blocks and headers.
    serve_total: Budget,
    serve_by_source: HashMap<IpGroup, Budget>,
    /// Main-chain blocks below this height are held without signatures.
    stripped_below: u64,
    last_seed_lookup: Instant,
    conn: Arc<ConnContext>,
    miner: Arc<MinerShared>,
    my_node_id: Hash32,
    config: NodeConfig,
    candidate: Option<Candidate>,
    /// Witness hashes of transactions already rejected at the current tip.
    rejected_txs: HashSet<Hash32>,
    /// Signature failures in the current minute that could not be proved to be
    /// the relaying peer's fault: per source, and per source and account.
    signature_failures: SignatureFailures,
    job_dirty: bool,
    last_job: Instant,
    /// Blocks handed to outside miners, by the hash of their header with a zero nonce.
    work: Vec<(Hash32, Block)>,
    last_status: Instant,
}

impl Node {
    fn log(&self, msg: impl FnOnce() -> String) {
        if self.config.log {
            eprintln!("[{}] {}", unix_now(), msg());
        }
    }

    fn run(&mut self, events: Receiver<Event>) {
        self.find_stripped_below();
        self.prune_store(true);
        self.refresh_job();
        for event in events {
            match event {
                Event::Stop => break,
                Event::Tick => self.on_tick(),
                Event::PeerUp { id, node_id, addr, outbound, tx, queued, stream } => self.on_peer_up(id, node_id, addr, outbound, tx, queued, stream),
                Event::PeerDown { id, addr, outbound } => self.on_peer_down(id, addr, outbound),
                Event::PeerMessage { id, message } => {
                    if self.peers.contains_key(&id) {
                        self.on_message(id, *message);
                    }
                }
                Event::Mined(block) => {
                    // Only blocks for the current tip are useful; a stale solve is simply dropped.
                    if block.header.prev_hash == self.chain.tip_hash() {
                        let _ = self.accept_block(&block, None, true);
                    }
                }
                Event::Seeds(addrs) => {
                    let added = addrs.into_iter().filter(|addr| !self.self_addrs.contains(addr) && self.book.add_seed(*addr)).count();
                    if added > 0 {
                        self.log(|| format!("{added} bootstrap address(es) added"));
                    }
                }
                Event::Request(request) => self.on_request(request),
            }
        }
        self.save_book();
        self.save_pending();
        for peer in self.peers.values() {
            let _ = peer.stream.shutdown(Shutdown::Both);
        }
    }

    // ---- peers

    fn send(&mut self, id: u64, message: &Message) {
        self.send_bytes(id, Arc::new(message.encode()));
    }

    fn send_bytes(&mut self, id: u64, bytes: Arc<Vec<u8>>) {
        let Some(peer) = self.peers.get(&id) else { return };
        // Counted before it is queued: the writer may take it at once.
        peer.queued.messages.fetch_add(1, Ordering::Relaxed);
        peer.queued.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        match peer.tx.try_send(bytes) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => self.drop_peer(id, "send queue full or closed"),
        }
    }

    fn broadcast(&mut self, message: &Message, except: Option<u64>) {
        let bytes = Arc::new(message.encode());
        let ids: Vec<u64> = self.peers.keys().copied().filter(|id| Some(*id) != except).collect();
        for id in ids {
            self.send_bytes(id, bytes.clone());
        }
    }

    /// True if this peer already has a full answer's worth of data waiting to be read.
    fn has_unread_answers(&self, id: u64) -> bool {
        self.peers.get(&id).is_some_and(|p| p.queued.bytes.load(Ordering::Relaxed) >= SERVE_BACKLOG_BYTES)
    }

    /// Queues a pending transaction to be passed on to every peer but `except`.
    fn relay_tx(&mut self, tx: Hash32, except: Option<u64>) {
        for (id, peer) in &mut self.peers {
            if Some(*id) != except && peer.relay.len() < MAX_RELAY_BACKLOG {
                peer.relay.push_back(tx);
            }
        }
    }

    /// Passes on the next few queued transactions to each peer that has room for them.
    fn relay_pending(&mut self) {
        let mut out: Vec<(u64, Arc<Vec<u8>>)> = Vec::new();
        for (id, peer) in &mut self.peers {
            let room = RELAY_QUEUE_ROOM.saturating_sub(peer.queued.messages.load(Ordering::Relaxed)).min(RELAY_PER_TICK);
            let mut sent = 0;
            while sent < room {
                let Some(tx_id) = peer.relay.pop_front() else { break };
                // Mined or dropped since it was queued: nothing to pass on.
                if let Some(tx) = self.mempool.get(&tx_id) {
                    out.push((*id, Arc::new(Message::NewTx { tx: (*tx).clone() }.encode())));
                    sent += 1;
                }
            }
        }
        for (id, bytes) in out {
            self.send_bytes(id, bytes);
        }
    }

    fn drop_peer(&mut self, id: u64, why: &str) {
        if let Some(peer) = self.peers.remove(&id) {
            self.log(|| format!("dropping peer {} ({why})", peer.addr));
            let _ = peer.stream.shutdown(Shutdown::Both);
            if peer.outbound {
                self.dialing.remove(&peer.addr);
            }
        }
        if self.candidate.as_ref().is_some_and(|c| c.peer == id) {
            self.abandon_candidate("peer disconnected");
        }
    }

    fn status_message(&self) -> Message {
        Message::Status { height: self.chain.height(), total_work: self.chain.total_work(), tip: self.chain.tip_hash() }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_peer_up(
        &mut self,
        id: u64,
        node_id: Hash32,
        addr: SocketAddr,
        outbound: bool,
        tx: SyncSender<Arc<Vec<u8>>>,
        queued: Arc<SendLoad>,
        stream: TcpStream,
    ) {
        let refuse = |stream: &TcpStream| {
            let _ = stream.shutdown(Shutdown::Both);
        };
        if outbound {
            // A pinned peer must be exactly who we were told to expect.
            let expected = self.config.peers.iter().find(|p| p.addr == addr).and_then(|p| p.node_id);
            if expected.is_some_and(|want| want != node_id) {
                self.log(|| format!("peer at {addr} has identity {node_id}, not the pinned one; disconnecting"));
                return refuse(&stream);
            }
            self.addr_node.insert(addr, node_id);
            self.dial_ok.insert(addr);
            if self.config.discover {
                if node_id == self.my_node_id {
                    // One of the addresses we were told about is our own.
                    self.self_addrs.insert(addr);
                    self.book.remove(&addr);
                } else {
                    // The handshake proves a node of this network listens there,
                    // even if the connection turns out to be a duplicate below.
                    self.book.mark_success(addr, unix_now());
                }
            }
        }
        if node_id == self.my_node_id {
            return refuse(&stream);
        }
        // Two nodes configured to dial each other end up with two connections.
        // Both sides must keep the same one, so the rule is symmetric: keep the
        // connection that was initiated by the node with the smaller id.
        let preferred = |is_outbound: bool| is_outbound == (self.my_node_id < node_id);
        if let Some((&existing, old)) = self.peers.iter().find(|(_, p)| p.node_id == node_id) {
            if preferred(old.outbound) || !preferred(outbound) {
                return refuse(&stream);
            }
            self.drop_peer(existing, "replaced by the preferred duplicate connection");
        }
        if !outbound {
            // Inbound connections have their own budget, so that however many
            // strangers connect, the peers we chose to dial always have room.
            let group = ip_group(addr.ip());
            let inbound = self.peers.values().filter(|p| !p.outbound).count();
            let same_source = self.peers.values().filter(|p| !p.outbound && ip_group(p.addr.ip()) == group).count();
            if inbound >= self.config.max_inbound || same_source >= self.config.max_inbound_per_ip {
                return refuse(&stream);
            }
        }
        self.log(|| format!("peer connected: {addr} ({})", if outbound { "outbound" } else { "inbound" }));
        self.peers.insert(
            id,
            Peer {
                node_id,
                addr,
                outbound,
                tx,
                queued,
                // A new peer is told about everything pending here, so a transaction
                // that was made while this node had no peers still gets out.
                relay: self.mempool.ids_by_sender().into(),
                waiting_request: None,
                stream,
                claimed_work: 0,
                sync_tip: None,
                asked_peers: false,
                last_shared: None,
                listen_addr: None,
                since: Instant::now(),
            },
        );
        let status = self.status_message();
        self.send(id, &status);
        if self.config.discover {
            if let Some(port) = self.listen_port {
                self.send(id, &Message::Listening { port });
            }
            // A node we chose to connect to is a better source of addresses than one that chose us.
            if outbound {
                self.ask_for_peers(id);
            }
        }
    }

    fn ask_for_peers(&mut self, id: u64) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.asked_peers = true;
            self.last_peer_request = Instant::now();
            self.send(id, &Message::GetPeers);
        }
    }

    fn save_book(&mut self) {
        self.last_book_save = Instant::now();
        if !self.config.discover || !self.book.is_dirty() {
            return;
        }
        if let Some(dir) = &self.config.data_dir {
            if let Err(e) = self.book.save(&dir.join("peers.json")) {
                self.log(|| format!("cannot save the peer list: {e}"));
            }
        }
    }

    /// How many of the newest blocks keep their signatures, if this node discards old ones.
    /// Never fewer than can still be reorganised away, with as many again to spare.
    fn signatures_kept(&self) -> Option<u64> {
        self.config.keep_signatures.map(|keep| keep.max(2 * self.chain.params().max_reorg_depth))
    }

    /// Finds where the stored main chain's signatures begin.
    fn find_stripped_below(&mut self) {
        let mut height = 1;
        while self.chain.main_hash_at(height).is_some_and(|hash| self.store.is_stripped(&hash)) {
            height += 1;
        }
        self.stripped_below = height;
    }

    /// Discards the signatures of blocks buried deeper than this node keeps
    /// them, and blocks that are no longer part of any chain it follows.
    ///
    /// A signature proves a transaction was authorised. This node checked it
    /// when the block arrived; once the block can no longer be reorganised
    /// away, nothing here will check it again. What is kept of each
    /// transaction is everything that affects balances, and the hash of the
    /// full transaction, so the block still matches its header. Signatures
    /// are about 95% of a payment's bytes.
    ///
    /// A node that has done this cannot give those blocks to a node that is
    /// catching up, which must verify signatures for itself; it answers such
    /// requests with nothing, and the other node asks elsewhere.
    fn prune_store(&mut self, force: bool) {
        let Some(keep) = self.signatures_kept() else { return };
        let strip_below = self.chain.height().saturating_sub(keep).saturating_add(1);
        if strip_below <= self.stripped_below || (!force && strip_below - self.stripped_below < PRUNE_EVERY) {
            return;
        }
        let chain = &self.chain;
        let result = self.store.rewrite(|hash, header| {
            if header.height >= strip_below {
                Keep::AsItIs
            } else if chain.main_hash_at(header.height) == Some(*hash) {
                Keep::Stripped
            } else {
                Keep::Not
            }
        });
        match result {
            Ok((before, after)) => {
                self.stripped_below = strip_below;
                self.log(|| format!("discarded signatures below height {strip_below}: block file {before} -> {after} bytes"));
            }
            Err(e) => self.log(|| format!("could not rewrite the block file: {e}")),
        }
    }

    /// Writes the pending transactions to disk, so that a restart does not
    /// forget them. Skipped when the file already holds exactly these.
    fn save_pending(&mut self) {
        self.last_pending_save = Instant::now();
        self.pending_save_soon = false;
        let Some(dir) = self.config.data_dir.clone() else { return };
        let ids = self.mempool.ids_by_sender();
        let mark = ids.iter().fold(0u64, |acc, id| acc ^ u64::from_le_bytes(id.0[..8].try_into().expect("8 bytes")));
        if self.pending_saved == Some((ids.len(), mark)) || (self.pending_saved.is_none() && ids.is_empty() && !dir.join(PENDING_FILE).exists()) {
            return;
        }
        let mut out = Vec::with_capacity(self.mempool.bytes() + 4 * ids.len());
        for tx in ids.iter().filter_map(|id| self.mempool.get(id)) {
            let bytes = tx.encode();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
        let (tmp, path) = (dir.join("pending.tmp"), dir.join(PENDING_FILE));
        match std::fs::write(&tmp, &out).and_then(|()| std::fs::rename(&tmp, &path)) {
            Ok(()) => self.pending_saved = Some((ids.len(), mark)),
            Err(e) => self.log(|| format!("cannot save pending transactions: {e}")),
        }
    }

    /// True if this peer's source, and the node as a whole, still have an
    /// allowance for downloading blocks and headers.
    fn may_download(&mut self, id: u64) -> bool {
        let Some(group) = self.peers.get(&id).map(|p| ip_group(p.addr.ip())) else { return false };
        let (rate, burst) = (self.config.serve_rate, self.config.serve_burst);
        // Sources that have their whole allowance back need not be remembered.
        if self.serve_by_source.len() > 4096 {
            self.serve_by_source.retain(|_, b| {
                b.refill(rate, burst);
                b.bytes < burst as f64
            });
        }
        self.serve_total.has_some(rate.saturating_mul(8), burst.saturating_mul(8))
            && self.serve_by_source.entry(group).or_insert_with(|| Budget::full(burst)).has_some(rate, burst)
    }

    /// Keeps a request to be answered once the peer may download again. Only
    /// the latest is kept: an honest peer has one outstanding at a time.
    fn answer_later(&mut self, id: u64, request: Message) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.waiting_request = Some(request);
        }
    }

    /// Answers the waiting requests of peers that may download again.
    fn answer_waiting(&mut self) {
        let waiting: Vec<u64> = self.peers.iter().filter(|(_, p)| p.waiting_request.is_some()).map(|(id, _)| *id).collect();
        for id in waiting {
            if self.has_unread_answers(id) || !self.may_download(id) {
                continue;
            }
            if let Some(request) = self.peers.get_mut(&id).and_then(|p| p.waiting_request.take()) {
                self.on_message(id, request);
            }
        }
    }

    /// Sends an answer to a request for blocks or headers and counts it against the allowances.
    fn send_download(&mut self, id: u64, message: &Message) {
        let bytes = Arc::new(message.encode());
        if let Some(group) = self.peers.get(&id).map(|p| ip_group(p.addr.ip())) {
            self.serve_total.spend(bytes.len());
            if let Some(budget) = self.serve_by_source.get_mut(&group) {
                budget.spend(bytes.len());
            }
        }
        self.send_bytes(id, bytes);
    }

    /// True if we are connected to the node at this address, or already trying to be.
    fn connected_to(&self, addr: &SocketAddr) -> bool {
        self.dialing.contains(addr)
            || self.peers.values().any(|p| p.addr == *addr || p.listen_addr == Some(*addr))
            || self.addr_node.get(addr).is_some_and(|n| self.peers.values().any(|p| p.node_id == *n))
    }

    /// Keeps the node connected to enough peers found by discovery.
    fn discover(&mut self) {
        let outbound = self.peers.values().filter(|p| p.outbound).count();
        // With no peers at all, look harder.
        let interval = if self.peers.is_empty() { DISCOVERY_DIAL_INTERVAL / 4 } else { DISCOVERY_DIAL_INTERVAL };
        if outbound + self.dialing.len() < self.config.target_outbound && self.last_discovery_dial.elapsed() >= interval {
            self.last_discovery_dial = Instant::now();
            // On a public network, at most one outbound peer per network, so that
            // one operator cannot become all of this node's view of the chain.
            let taken: HashSet<NetGroup> = if self.config.allow_private_peers {
                HashSet::new()
            } else {
                self.peers.values().filter(|p| p.outbound).map(|p| net_group(p.addr.ip())).collect()
            };
            let choice = self.book.pick(|addr| {
                // A peer that connected to us and named its listening port is dialled
                // once anyway: until we have reached that address ourselves it is only
                // a claim, and claims are not passed on to other nodes.
                let unverified_claim = !self.book.is_tried(addr) && self.peers.values().any(|p| p.listen_addr == Some(*addr));
                self.self_addrs.contains(addr)
                    || (self.connected_to(addr) && !unverified_claim)
                    || self.config.peers.iter().any(|p| p.addr == *addr)
                    || taken.contains(&net_group(addr.ip()))
            });
            if let Some(addr) = choice {
                self.book.mark_attempt(&addr);
                if dial(addr, self.conn.clone()) {
                    self.dialing.insert(addr);
                }
            }
        }
        // Ask one peer for more addresses now and then, sooner while the book is nearly empty.
        let every = if self.book.len() < self.config.target_outbound { PEER_REQUEST_INTERVAL_WHEN_FEW } else { PEER_REQUEST_INTERVAL };
        if self.last_peer_request.elapsed() >= every {
            self.last_peer_request = Instant::now();
            let ids: Vec<u64> = self.peers.keys().copied().collect();
            if !ids.is_empty() {
                let mut pick = [0u8; 8];
                let _ = aws_lc_rs::rand::fill(&mut pick);
                self.ask_for_peers(ids[(u64::from_le_bytes(pick) % ids.len() as u64) as usize]);
            }
        }
        // Alone and out of addresses: look the bootstrap names up again.
        if self.peers.is_empty() && self.dialing.is_empty() && self.last_seed_lookup.elapsed() >= SEED_RETRY_INTERVAL {
            self.last_seed_lookup = Instant::now();
            resolve_seeds(self.config.seeds.clone(), self.conn.events.clone());
        }
        if self.last_book_save.elapsed() >= BOOK_SAVE_INTERVAL {
            self.save_book();
        }
    }

    fn on_peer_down(&mut self, id: u64, addr: SocketAddr, outbound: bool) {
        if outbound {
            self.dialing.remove(&addr);
            // An attempt that never completed the handshake counts against the address.
            if !self.dial_ok.remove(&addr) {
                self.book.mark_failure(&addr);
            }
        }
        if self.peers.remove(&id).is_some() {
            self.log(|| format!("peer disconnected: {addr}"));
            if self.candidate.as_ref().is_some_and(|c| c.peer == id) {
                self.abandon_candidate("peer disconnected");
            }
        }
    }

    fn on_tick(&mut self) {
        self.relay_pending();
        self.answer_waiting();
        let since = self.last_pending_save.elapsed();
        if since >= PENDING_SAVE_INTERVAL || (self.pending_save_soon && since >= PENDING_SAVE_SOON) {
            self.save_pending();
        }
        // Keep configured peers connected. This is not limited by how many inbound peers there are.
        let addrs: Vec<SocketAddr> = self.config.peers.iter().map(|p| p.addr).collect();
        for addr in addrs {
            let recently = self.last_dial.get(&addr).is_some_and(|t| t.elapsed() < REDIAL_INTERVAL);
            // Already connected to the node behind this address (perhaps because it dialled us)?
            let connected = self
                .addr_node
                .get(&addr)
                .is_some_and(|n| *n == self.my_node_id || self.peers.values().any(|p| p.node_id == *n));
            if !self.dialing.contains(&addr) && !recently && !connected {
                self.last_dial.insert(addr, Instant::now());
                if dial(addr, self.conn.clone()) {
                    self.dialing.insert(addr);
                }
            }
        }
        if self.config.discover {
            self.discover();
        }
        // Periodic status doubles as a keep-alive and heals missed announcements.
        if self.last_status.elapsed() >= STATUS_INTERVAL {
            self.last_status = Instant::now();
            let status = self.status_message();
            self.broadcast(&status, None);
        }
        if let Some(c) = &self.candidate {
            let headers_overdue = matches!(c.stage, CandidateStage::Headers { .. }) && c.started.elapsed() > CANDIDATE_HEADERS_DEADLINE;
            // The download must keep up a minimum average rate. Without this a
            // peer could hold the single replacement slot for as long as it
            // liked by delivering one block just inside each stall timeout.
            let too_slow = match &c.stage {
                CandidateStage::Blocks { began, bytes, next, .. } => {
                    let earned = *bytes / CANDIDATE_MIN_BYTES_PER_SEC + *next as u64 / CANDIDATE_MIN_BLOCKS_PER_SEC;
                    began.elapsed() > CANDIDATE_STALL_TIMEOUT + Duration::from_secs(earned)
                }
                CandidateStage::Headers { .. } => false,
            };
            if c.last_progress.elapsed() > CANDIDATE_STALL_TIMEOUT || headers_overdue || too_slow {
                let peer = c.peer;
                self.abandon_candidate("no progress");
                self.drop_peer(peer, "stalled a chain replacement");
                self.retry_sync_elsewhere();
            }
        }
        // Refresh the mining job when transactions arrived, and periodically so its timestamp stays current.
        if self.job_dirty || self.last_job.elapsed() >= Duration::from_secs(5) {
            self.refresh_job();
        }
    }

    // ---- mining

    fn refresh_job(&mut self) {
        self.job_dirty = false;
        self.last_job = Instant::now();
        let Some(miner) = self.config.mine_to else { return };
        let template = build_template(&self.chain, &self.mempool, miner, unix_now());
        if let Ok(mut job) = self.miner.job.lock() {
            *job = Some(template);
        }
        self.miner.generation.fetch_add(1, Ordering::SeqCst);
    }

    // ---- blocks

    /// Validates a block and, if it is new, stores it. With `relay`, a block
    /// that becomes the tip is announced to the other peers.
    fn accept_block(&mut self, block: &Block, from: Option<u64>, relay: bool) -> Result<Added, BlockError> {
        let added = self.chain.add_block(block, unix_now())?;
        match &added {
            Added::AlreadyKnown => {}
            Added::SideBranch => self.persist(block),
            Added::NewTip { disconnected, .. } => {
                self.persist(block);
                self.prune_store(false);
                // Transactions from blocks that left the main chain go back to the pool.
                let mut returned = Vec::new();
                for hash in disconnected {
                    if let Ok(Some(old)) = self.store.get(hash) {
                        returned.extend(old.txs);
                    }
                }
                if !disconnected.is_empty() {
                    self.log(|| format!("reorganised: {} blocks replaced", disconnected.len()));
                }
                self.on_new_tip(returned);
                self.log(|| format!("new tip: height {} {} ({} txs)", block.header.height, block.hash(), block.txs.len()));
                if relay {
                    self.broadcast(&Message::NewBlock { block: block.clone() }, from);
                }
            }
        }
        Ok(added)
    }

    fn on_new_tip(&mut self, returned: Vec<Tx>) {
        self.rejected_txs.clear();
        self.mempool.set_next_height(self.chain.height() + 1);
        self.mempool.revalidate(self.chain.tip_state(), returned);
        self.refresh_job();
    }

    fn persist(&mut self, block: &Block) {
        if let Err(e) = self.store.append(block) {
            // The block is valid and in memory; losing the disk copy only costs a re-download after restart.
            eprintln!("warning: could not write block to disk: {e}");
        }
    }

    /// Handles a block a peer sent. Returns false if processing of further
    /// blocks from the same message should stop.
    fn on_peer_block(&mut self, id: u64, block: &Block, relay: bool) -> bool {
        match self.accept_block(block, Some(id), relay) {
            Ok(_) => {
                if let Some(peer) = self.peers.get_mut(&id) {
                    peer.sync_tip = Some(block.hash());
                }
                true
            }
            Err(BlockError::UnknownParent) => {
                // We are missing history between our chain and this block.
                self.request_blocks(id);
                false
            }
            // Either the block forks below our finality depth, or its branch is
            // too far behind to track block by block. If the peer claims more
            // total work than we have, check that claim by headers instead.
            Err(BlockError::ForkTooDeep) | Err(BlockError::InsufficientWork) => {
                self.consider_candidate(id);
                false
            }
            // Clocks differ; a block slightly ahead of ours is not an attack.
            Err(BlockError::TimestampTooFarAhead) => false,
            Err(e) => {
                self.drop_peer(id, &format!("sent an invalid block: {e}"));
                false
            }
        }
    }

    /// Asks a peer for the blocks that follow what we already have of its chain.
    fn request_blocks(&mut self, id: u64) {
        // If the newest block we got from this peer is still on a side branch,
        // continue from it; asking from our own tip would fetch the same
        // first batch again and never reach the end of a long branch.
        let branch_tip =
            self.peers.get(&id).and_then(|p| p.sync_tip).filter(|h| self.chain.contains(h) && !self.chain.is_on_main_chain(h));
        let locator = match branch_tip {
            Some(hash) => self.chain.locator_from(&hash),
            None => self.chain.locator(),
        };
        self.send(id, &Message::GetBlocks { locator });
    }

    fn main_blocks_after(&mut self, fork_height: u64) -> Vec<Block> {
        let mut blocks = Vec::new();
        let mut bytes = 0usize;
        let mut height = fork_height + 1;
        while blocks.len() < MAX_BLOCKS_PER_MESSAGE {
            let Some(hash) = self.chain.main_hash_at(height) else { break };
            let Ok(Some(block)) = self.store.get(&hash) else { break };
            bytes += block.encode().len();
            if !blocks.is_empty() && bytes > MAX_BLOCKS_BYTES {
                break;
            }
            blocks.push(block);
            height += 1;
        }
        blocks
    }

    fn is_candidate_in_block_stage(&self, id: u64) -> bool {
        self.candidate.as_ref().is_some_and(|c| c.peer == id && matches!(c.stage, CandidateStage::Blocks { .. }))
    }

    fn on_message(&mut self, id: u64, message: Message) {
        match message {
            Message::Ping => self.send(id, &Message::Pong),
            Message::Pong => {}
            Message::Status { total_work, tip, .. } => {
                if let Some(peer) = self.peers.get_mut(&id) {
                    peer.claimed_work = total_work;
                }
                // While this peer's chain is being fetched as a replacement, that process drives its requests.
                let busy = self.candidate.as_ref().is_some_and(|c| c.peer == id);
                if total_work > self.chain.total_work() && !self.chain.contains(&tip) && !busy {
                    self.request_blocks(id);
                }
            }
            Message::GetBlocks { locator } => {
                if self.has_unread_answers(id) || !self.may_download(id) {
                    return self.answer_later(id, Message::GetBlocks { locator });
                }
                let fork = self.chain.find_fork_point(&locator);
                let blocks = self.main_blocks_after(fork);
                self.send_download(id, &Message::Blocks { blocks });
            }
            Message::Blocks { blocks } => {
                if self.is_candidate_in_block_stage(id) {
                    self.on_candidate_blocks(id, blocks);
                } else {
                    self.on_sync_blocks(id, blocks);
                }
            }
            Message::NewBlock { block } => {
                // The replacement download takes blocks strictly in verified
                // order; this peer's newer blocks are fetched once it is installed.
                if !self.is_candidate_in_block_stage(id) {
                    self.on_peer_block(id, &block, true);
                }
            }
            Message::NewTx { tx } => self.on_peer_tx(id, tx),
            Message::GetHeaders { from_height } => {
                if self.has_unread_answers(id) || !self.may_download(id) {
                    return self.answer_later(id, Message::GetHeaders { from_height });
                }
                let mut headers: Vec<BlockHeader> = Vec::new();
                let mut height = from_height;
                while headers.len() < MAX_HEADERS_PER_MESSAGE {
                    let Some(hash) = self.chain.main_hash_at(height) else { break };
                    let Some(header) = self.chain.header(&hash) else { break };
                    headers.push(header.clone());
                    height += 1;
                }
                self.send_download(id, &Message::Headers { headers });
            }
            Message::Headers { headers } => self.on_candidate_headers(id, headers),
            Message::Listening { port } => {
                if !self.config.discover || port == 0 {
                    return;
                }
                let Some(peer) = self.peers.get_mut(&id) else { return };
                // Only the first announcement counts, and only from a peer that connected
                // to us: we already know the address of one we connected to.
                if peer.outbound || peer.listen_addr.is_some() {
                    return;
                }
                // The address is the one the connection really came from; the peer chooses only the port.
                let (source, addr) = (peer.addr.ip(), SocketAddr::new(peer.addr.ip(), port));
                peer.listen_addr = Some(addr);
                if !self.self_addrs.contains(&addr) {
                    self.book.add_new(addr, source);
                }
            }
            Message::GetPeers => {
                let Some(peer) = self.peers.get_mut(&id) else { return };
                if peer.last_shared.is_some_and(|t| t.elapsed() < PEER_REPLY_INTERVAL) {
                    return; // asked again too soon; no answer
                }
                peer.last_shared = Some(Instant::now());
                let (own, listening) = (peer.addr, peer.listen_addr);
                let addrs = if self.config.discover {
                    self.book.share(MAX_PEERS_PER_MESSAGE, unix_now(), |addr| *addr == own || Some(*addr) == listening)
                } else {
                    Vec::new()
                };
                self.send(id, &Message::Peers { addrs });
            }
            Message::Peers { addrs } => {
                let Some(peer) = self.peers.get_mut(&id) else { return };
                // Addresses are taken only in answer to our own request, one answer per request.
                if !self.config.discover || !std::mem::take(&mut peer.asked_peers) {
                    return;
                }
                let source = peer.addr.ip();
                for addr in addrs.into_iter().take(MAX_PEERS_PER_MESSAGE) {
                    if !self.self_addrs.contains(&addr) {
                        self.book.add_new(addr, source);
                    }
                }
            }
        }
    }

    /// A batch of blocks requested from a peer during ordinary sync.
    fn on_sync_blocks(&mut self, id: u64, blocks: Vec<Block>) {
        let tip_before = self.chain.tip_hash();
        let mut progressed = false;
        let mut completed = true;
        for block in &blocks {
            let known = self.chain.contains(&block.hash());
            // History is not announced block by block: a node catching up would
            // otherwise flood its neighbours with thousands of old blocks.
            if !self.on_peer_block(id, block, false) {
                completed = false;
                break;
            }
            progressed |= !known;
        }
        let claimed = self.peers.get(&id).map_or(0, |p| p.claimed_work);
        let caught_up = claimed <= self.chain.total_work();
        if self.chain.tip_hash() != tip_before && caught_up {
            // Caught up: tell the other peers where we ended, once. A status
            // carries our total work, so a peer that is behind keeps pulling
            // until it has everything rather than stopping after one batch.
            let status = self.status_message();
            self.broadcast(&status, Some(id));
        }
        // Keep pulling while the peer claims more work and is actually delivering new blocks.
        if completed && progressed && !caught_up {
            self.request_blocks(id);
        }
    }

    fn remember_rejection(&mut self, witness: Hash32) {
        if self.rejected_txs.len() >= MAX_REJECTED_CACHE {
            self.rejected_txs.clear();
        }
        self.rejected_txs.insert(witness);
    }

    fn on_peer_tx(&mut self, id: u64, tx: Tx) {
        let witness = tx.witness_hash();
        if self.rejected_txs.contains(&witness) {
            return;
        }
        let Some(group) = self.peers.get(&id).map(|p| ip_group(p.addr.ip())) else { return };
        // A transaction without its own key is checked against whatever key we
        // have on record for the account, so a failure proves nothing about the
        // sender. Such failures are tolerated up to a small budget per source
        // and account; past it, we stop spending signature checks on that
        // account's key-less transactions from that source for the rest of
        // the minute. Other accounts are unaffected. The peer stays connected:
        // honest peers with a different view of pending transactions produce
        // these too, and disconnecting them would let an attacker split the network.
        if tx.auth_key.is_none() && self.signature_failures.spent(group, &tx.body.from) {
            return;
        }
        match self.mempool.add(tx.clone(), self.chain.tip_state()) {
            Ok(_) => {
                self.job_dirty = true;
                self.relay_tx(tx.id(), Some(id));
            }
            Err(MempoolError::Invalid(error)) => {
                if rejection_is_stable(&error) {
                    self.remember_rejection(witness);
                }
                if provably_invalid(&tx, &error) {
                    self.drop_peer(id, &format!("relayed an invalid transaction: {error}"));
                } else if error == TxError::BadSignature {
                    self.signature_failures.note(group, tx.body.from);
                }
            }
            // The pool had no room for it (or for more from this sender). It
            // was fully checked to find that out, so remember it: replaying it
            // must not cost another check. The memory is cleared when the tip moves.
            Err(MempoolError::Full) | Err(MempoolError::TooManyPending) | Err(MempoolError::ReplacementUnderpays { .. }) => self.remember_rejection(witness),
            Err(MempoolError::AlreadyKnown) => {}
        }
    }

    // ---- replacing the chain when an ordinary reorganisation cannot reach it

    /// True if a chain reaching `height` contains every checkpointed block that
    /// our own chain has already passed. The header rules guarantee the hash at
    /// a checkpoint height is right if the chain gets that far; what must be
    /// checked here is that it does get that far, since a chain can have more
    /// work while being shorter.
    fn covers_passed_checkpoints(&self, height: u64) -> bool {
        let ours = self.chain.height();
        self.chain.params().checkpoints.iter().all(|(h, _)| *h > ours || *h <= height)
    }

    /// A peer offered a block we cannot attach by an ordinary reorganisation.
    /// If it also claims more total work, start verifying that claim.
    fn consider_candidate(&mut self, id: u64) {
        if self.candidate.is_some() {
            return;
        }
        let claimed = self.peers.get(&id).map_or(0, |p| p.claimed_work);
        if claimed <= self.chain.total_work() {
            return;
        }
        let Ok(verifier) = HeaderVerifier::new(self.chain.params().clone()) else { return };
        self.log(|| "a peer claims a heavier chain that an ordinary reorganisation cannot reach; verifying its headers".to_string());
        let now = Instant::now();
        self.candidate = Some(Candidate {
            peer: id,
            started: now,
            last_progress: now,
            stage: CandidateStage::Headers { verifier: Box::new(verifier), hashes: Vec::new() },
        });
        self.send(id, &Message::GetHeaders { from_height: 1 });
    }

    /// After a replacement attempt fails, asks another peer that claims more
    /// work, so the next attempt starts at once instead of at the next status
    /// round. Peers this node was configured to dial are asked first: they
    /// were chosen by the operator, whereas anyone can open inbound connections.
    fn retry_sync_elsewhere(&mut self) {
        let ours = self.chain.total_work();
        let best = self
            .peers
            .iter()
            .filter(|(_, p)| p.claimed_work > ours)
            .max_by_key(|(_, p)| (p.outbound, p.claimed_work))
            .map(|(id, _)| *id);
        if let Some(id) = best {
            self.request_blocks(id);
        }
    }

    fn abandon_candidate(&mut self, why: &str) {
        if let Some(candidate) = self.candidate.take() {
            self.discard_candidate(candidate, why);
        }
    }

    fn discard_candidate(&mut self, candidate: Candidate, why: &str) {
        self.log(|| format!("abandoned chain replacement: {why}"));
        if let CandidateStage::Blocks { store, .. } = candidate.stage {
            if let Some(path) = store.path().map(|p| p.to_path_buf()) {
                drop(store);
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn on_candidate_headers(&mut self, id: u64, headers: Vec<BlockHeader>) {
        // Take the candidate out while working on it; put it back only if it continues.
        let Some(mut candidate) = self.candidate.take() else { return };
        if candidate.peer != id {
            self.candidate = Some(candidate);
            return;
        }
        let CandidateStage::Headers { verifier, hashes } = &mut candidate.stage else {
            self.candidate = Some(candidate);
            return;
        };
        let now = unix_now();
        for header in &headers {
            if let Err(e) = verifier.push(header, now) {
                self.discard_candidate(candidate, "header chain is invalid");
                self.drop_peer(id, &format!("sent an invalid header: {e}"));
                return;
            }
            hashes.push(verifier.tip_hash());
        }
        candidate.last_progress = Instant::now();
        // A full batch means there is more. Anything shorter is the end of the
        // peer's chain, so a peer cannot hold our attention by trickling headers.
        if headers.len() == MAX_HEADERS_PER_MESSAGE {
            let next = verifier.height() + 1;
            self.candidate = Some(candidate);
            self.send(id, &Message::GetHeaders { from_height: next });
            return;
        }
        let (proven_work, proven_height) = (verifier.total_work(), verifier.height());
        if proven_work <= self.chain.total_work() {
            self.discard_candidate(candidate, "peer's chain does not have more work than ours");
            return;
        }
        if !self.covers_passed_checkpoints(proven_height) {
            self.discard_candidate(candidate, "peer's chain does not contain a checkpointed block");
            self.drop_peer(id, "offered a chain that conflicts with a checkpoint");
            return;
        }
        let params = self.chain.params().clone();
        let max_block = params.max_block_bytes as usize;
        let Ok(chain) = Chain::new(params) else { return };
        let store = match &self.config.data_dir {
            None => BlockStore::in_memory(max_block),
            Some(dir) => {
                let path = dir.join("blocks.candidate.log");
                let _ = std::fs::remove_file(&path);
                match BlockStore::open(&path, max_block) {
                    Ok((store, _)) => store,
                    Err(e) => {
                        self.discard_candidate(candidate, &format!("cannot create candidate block file: {e}"));
                        return;
                    }
                }
            }
        };
        let hashes = match &mut candidate.stage {
            CandidateStage::Headers { hashes, .. } => std::mem::take(hashes),
            CandidateStage::Blocks { .. } => return,
        };
        self.log(|| format!("{} headers verified; downloading the heavier chain", hashes.len()));
        let locator = chain.locator();
        candidate.stage = CandidateStage::Blocks { chain: Box::new(chain), store, hashes, next: 0, began: Instant::now(), bytes: 0 };
        self.candidate = Some(candidate);
        self.send(id, &Message::GetBlocks { locator });
    }

    fn on_candidate_blocks(&mut self, id: u64, blocks: Vec<Block>) {
        let Some(mut candidate) = self.candidate.take() else { return };
        let CandidateStage::Blocks { chain, store, hashes, next, bytes, .. } = &mut candidate.stage else {
            self.candidate = Some(candidate);
            return;
        };
        let now = unix_now();
        let mut progressed = false;
        let mut failure: Option<(String, Option<String>)> = None;
        for block in &blocks {
            // Only the next block of the verified header chain is accepted.
            // Anything else (a reply to an older request, the peer's chain
            // having moved on) is ignored without blame; if it keeps
            // happening, the stall timeout ends the attempt.
            if hashes.get(*next) != Some(&block.hash()) {
                break;
            }
            match chain.add_block(block, now) {
                Ok(_) => {
                    if let Err(e) = store.append(block) {
                        failure = Some((format!("cannot write candidate block: {e}"), None));
                        break;
                    }
                }
                Err(e) => {
                    // The header was valid and the body is not: the chain is bad.
                    failure = Some(("candidate block is invalid".to_string(), Some(format!("sent an invalid block: {e}"))));
                    break;
                }
            }
            *next += 1;
            *bytes += block.encode().len() as u64;
            progressed = true;
        }
        if let Some((why, blame)) = failure {
            self.discard_candidate(candidate, &why);
            if let Some(blame) = blame {
                self.drop_peer(id, &blame);
            }
            return;
        }
        let complete = *next == hashes.len();
        let locator = chain.locator();
        let (new_work, new_height) = (chain.total_work(), chain.height());
        if progressed {
            candidate.last_progress = Instant::now();
        }
        if !complete {
            self.candidate = Some(candidate);
            if progressed {
                self.send(id, &Message::GetBlocks { locator });
            }
            return;
        }
        // Every verified block has been fully validated. Our own chain may have
        // grown meanwhile, so compare again before switching.
        if new_work <= self.chain.total_work() || !self.covers_passed_checkpoints(new_height) {
            self.discard_candidate(candidate, "replacement is no longer better than our chain");
            return;
        }
        if let CandidateStage::Blocks { chain, store, .. } = candidate.stage {
            self.install_chain(*chain, store);
            // The peer's chain may have grown past the headers we verified.
            self.request_blocks(id);
        }
    }

    /// Transactions in the most recent blocks of the current main chain.
    fn recent_main_txs(&mut self) -> Vec<Tx> {
        let mut txs = Vec::new();
        let tip = self.chain.height();
        for height in (tip.saturating_sub(RETURN_TXS_FROM_BLOCKS).max(1)..=tip).rev() {
            let Some(hash) = self.chain.main_hash_at(height) else { continue };
            if let Ok(Some(block)) = self.store.get(&hash) {
                txs.extend(block.txs);
            }
        }
        txs
    }

    /// Makes the candidate's block file the active one. The old file is kept
    /// under a new name first, and the switch itself is a single atomic
    /// rename, so a crash at any point leaves a complete `blocks.log`.
    fn swap_block_files(dir: &Path, candidate: &Path) -> io::Result<()> {
        let active = dir.join("blocks.log");
        let backup = dir.join(format!("blocks.replaced.{}.log", unix_now()));
        let _ = std::fs::remove_file(&backup);
        std::fs::hard_link(&active, &backup)?;
        std::fs::rename(candidate, &active)?;
        // Make the renames themselves durable.
        std::fs::File::open(dir)?.sync_all()
    }

    fn install_chain(&mut self, chain: Chain, store: BlockStore) {
        let old_height = self.chain.height();
        let max_block = chain.params().max_block_bytes as usize;
        let returned = self.recent_main_txs();
        let new_store = match (self.config.data_dir.clone(), store.path().map(|p| p.to_path_buf())) {
            (Some(dir), Some(candidate_path)) => {
                drop(store);
                if let Err(e) = Self::swap_block_files(&dir, &candidate_path) {
                    // Nothing has changed on disk that matters: stay on the chain we have.
                    eprintln!("warning: could not switch block files ({e}); keeping the current chain");
                    let _ = std::fs::remove_file(&candidate_path);
                    return;
                }
                // From here the file on disk is the new chain, so memory must follow it.
                match BlockStore::open(&dir.join("blocks.log"), max_block) {
                    Ok((store, _)) => store,
                    Err(e) => {
                        eprintln!("warning: could not reopen the block file ({e}); serving blocks is disabled until restart");
                        BlockStore::in_memory(max_block)
                    }
                }
            }
            _ => store,
        };
        self.chain = chain;
        self.store = new_store;
        self.find_stripped_below();
        for peer in self.peers.values_mut() {
            peer.sync_tip = None;
        }
        // Transactions confirmed only on the replaced chain get another chance.
        self.on_new_tip(returned);
        self.log(|| format!("switched to a heavier chain: height {old_height} -> {}", self.chain.height()));
        let status = self.status_message();
        self.broadcast(&status, None);
    }

    // ---- local requests

    fn on_request(&mut self, request: Request) {
        match request {
            Request::Status(reply) => {
                let _ = reply.send(Status {
                    height: self.chain.height(),
                    tip: self.chain.tip_hash(),
                    total_work: self.chain.total_work(),
                    // What a block found now would need.
                    difficulty: self.chain.difficulty_at(unix_now().max(self.chain.min_next_timestamp())),
                    peers: self.peers.len(),
                    outbound_peers: self.peers.values().filter(|p| p.outbound).count(),
                    known_addrs: self.book.len(),
                    mempool_txs: self.mempool.len(),
                    genesis: self.chain.genesis_hash(),
                    node_id: self.my_node_id,
                    behind: self.peers.values().any(|p| p.claimed_work > self.chain.total_work()),
                    mining_threads: if self.config.mine_to.is_some() { self.miner.wanted.load(Ordering::SeqCst) } else { 0 },
                    mining_hashes: self.miner.hashes.load(Ordering::Relaxed),
                    store_bytes: self.store.bytes(),
                    signatures_from: self.stripped_below,
                });
            }
            Request::Peers(reply) => {
                let mut list: Vec<PeerInfo> = self
                    .peers
                    .values()
                    .map(|p| PeerInfo {
                        addr: p.addr,
                        listen_addr: p.listen_addr,
                        node_id: p.node_id,
                        outbound: p.outbound,
                        claimed_work: p.claimed_work,
                        connected_secs: p.since.elapsed().as_secs(),
                    })
                    .collect();
                list.sort_by_key(|p| std::cmp::Reverse(p.connected_secs));
                let _ = reply.send(list);
            }
            Request::Account(addr, reply) => {
                let state = self.chain.tip_state();
                let account = state.account(&addr);
                let (maturing, maturing_rewards, next_unlock_height) = self.chain.maturing_rewards(&addr);
                let _ = reply.send(AccountInfo {
                    maturing,
                    maturing_rewards,
                    next_unlock_height,
                    balance: account.balance,
                    nonce: account.nonce,
                    next_nonce: self.mempool.next_nonce(&addr, state),
                    key_scheme: account.key.as_ref().and_then(|k| k.scheme()),
                    key: account.key.clone(),
                    key_digest: account.key.as_ref().map(|k| k.digest()),
                    key_known: account.key.is_some() || self.mempool.has_pending(&addr),
                });
            }
            Request::Names(which, reply) => {
                let state = self.chain.tip_state();
                let mut found = match which {
                    NameQuery::Named(name) => state.name(&name).into_iter().collect(),
                    NameQuery::OwnedBy(owner) => state.names().into_iter().filter(|record| record.owner == owner).collect(),
                    NameQuery::All => state.names(),
                };
                found.sort_by(|a: &NameRecord, b| a.name.cmp(&b.name));
                let _ = reply.send(found);
            }
            Request::NameProof(name, height, reply) => {
                let found = self.chain.main_hash_at(height.unwrap_or(self.chain.height())).and_then(|hash| {
                    let state = self.chain.state_after(&hash)?;
                    Some((self.chain.header(&hash)?.clone(), state.prove(&eonproof_core::names::names_account()), state.prove_name(&name)))
                });
                let _ = reply.send(found);
            }
            Request::Headers(from, count, reply) => {
                let headers = (from..from.saturating_add(count as u64))
                    .map_while(|height| self.chain.main_hash_at(height).and_then(|hash| self.chain.header(&hash)).cloned())
                    .collect();
                let _ = reply.send(headers);
            }
            Request::AccountProof(addr, height, reply) => {
                let found = self.chain.main_hash_at(height.unwrap_or(self.chain.height())).and_then(|hash| {
                    let state = self.chain.state_after(&hash)?;
                    Some((self.chain.header(&hash)?.clone(), state.prove(&addr)))
                });
                let _ = reply.send(found);
            }
            Request::Waiting(limit, reply) => {
                let (next_block, later) = self.mempool.waiting(template_budget(self.chain.params()), limit);
                let _ = reply.send(Waiting { count: self.mempool.len(), bytes: self.mempool.bytes(), next_block, later });
            }
            Request::WaitingTx(id, reply) => {
                let found = self.mempool.get(&id).map(|tx| {
                    let place = self.mempool.select(template_budget(self.chain.params())).iter().position(|other| other.id() == id);
                    (tx, place)
                });
                let _ = reply.send(found);
            }
            Request::Block(which, reply) => {
                let hash = match which {
                    BlockRef::Height(h) => self.chain.main_hash_at(h),
                    // Only blocks the chain currently knows; the file may also hold stale ones.
                    BlockRef::Hash(h) => Some(h).filter(|h| self.chain.contains(h)),
                };
                let block = match hash {
                    Some(h) if h == self.chain.genesis_hash() => Some(eonproof_core::chain::genesis_block(self.chain.params()).0),
                    // For showing, not for checking: an old block may come without its signatures.
                    Some(h) => self.store.get_stored(&h).ok().flatten().map(Stored::for_display),
                    None => None,
                };
                let _ = reply.send(block);
            }
            Request::SubmitTx(tx, reply) => {
                let result = match self.mempool.add((*tx).clone(), self.chain.tip_state()) {
                    Ok(id) => {
                        self.job_dirty = true;
                        self.relay_tx(id, None);
                        self.pending_save_soon = true;
                        Ok(id)
                    }
                    Err(MempoolError::AlreadyKnown) => Ok(tx.id()),
                    Err(e) => Err(e.to_string()),
                };
                let _ = reply.send(result);
            }
            Request::SetMining(to, threads, reply) => {
                let threads = if to.is_some() { threads.clamp(1, MAX_MINING_THREADS) } else { 0 };
                let mut result = Ok(());
                // Threads are created the first time they are needed and then kept.
                while self.miner.started.load(Ordering::SeqCst) < threads {
                    let n = self.miner.started.load(Ordering::SeqCst);
                    let (miner, events) = (self.miner.clone(), self.conn.events.clone());
                    match thread::Builder::new().name("miner".to_string()).spawn(move || mine_loop(miner, events, n as u64)) {
                        Ok(_) => self.miner.started.store(n + 1, Ordering::SeqCst),
                        Err(e) => {
                            result = Err(format!("cannot start a mining thread: {e}"));
                            break;
                        }
                    }
                }
                self.config.mine_to = to;
                self.miner.wanted.store(threads.min(self.miner.started.load(Ordering::SeqCst)), Ordering::SeqCst);
                if to.is_none() {
                    if let Ok(mut job) = self.miner.job.lock() {
                        *job = None;
                    }
                    self.miner.generation.fetch_add(1, Ordering::SeqCst);
                }
                self.refresh_job();
                let _ = reply.send(result);
            }
            Request::Work(miner, reply) => {
                let mut block = build_template(&self.chain, &self.mempool, miner, unix_now());
                block.header.nonce = 0;
                let header = block.header.clone();
                // Work for an older tip can no longer win; forget it, and cap what is kept.
                let tip = self.chain.tip_hash();
                self.work.retain(|(_, kept)| kept.header.prev_hash == tip);
                if self.work.len() >= MAX_WORK_KEPT {
                    self.work.remove(0);
                }
                self.work.push((header.hash(), block));
                let _ = reply.send(header);
            }
            Request::Solution(header, reply) => {
                let mut unsolved = (*header).clone();
                unsolved.nonce = 0;
                let key = unsolved.hash();
                let result = match self.work.iter().position(|(k, _)| *k == key) {
                    None => Err("this work is not known here, or the chain has moved on; fetch new work".to_string()),
                    Some(at) => {
                        let mut block = self.work[at].1.clone();
                        block.header.nonce = header.nonce;
                        if block.header.prev_hash != self.chain.tip_hash() {
                            Err("the chain has moved on; fetch new work".to_string())
                        } else {
                            match self.accept_block(&block, None, true) {
                                Ok(_) => {
                                    self.work.clear();
                                    Ok(block.hash())
                                }
                                Err(e) => Err(format!("block refused: {e}")),
                            }
                        }
                    }
                };
                let _ = reply.send(result);
            }
        }
    }
}
