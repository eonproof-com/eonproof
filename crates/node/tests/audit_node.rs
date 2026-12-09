//! Regression suite for the node-crate audit.
//!
//! Every finding of the audit has a test here. Tests named `regression_*`
//! mount the original attack (or a stronger variation of it) and pass only
//! if the node now withstands it. Tests named `sound_*` check behaviour that
//! was correct all along. Tests named `finding_*` are the exceptions: each
//! one demonstrates a problem that is STILL present (or that a fix
//! introduced) and passes while that problem exists, so a `finding_*` test
//! that starts failing means the problem has gone and the test should be
//! turned into a regression test.
//!
//! Run with `cargo test -p eonproof --test audit_node -- --test-threads=4`.

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
use eonproof::node::{self, BlockRef, NodeConfig, NodeHandle, PeerAddr, unix_now};
use eonproof::protocol::Message;
use eonproof::store::BlockStore;
use eonproof::transport::{self, MAX_RECORD, Role, SecureReader, SecureWriter};
use eonproof_core::block::{BLOCK_VERSION, Block, BlockHeader};
use eonproof_core::chain::{Chain, execute_block, genesis_block};
use eonproof_core::hash::Hash32;
use eonproof_core::mempool::Mempool;
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{self, Address, Domain, Scheme, SecretKey};
use eonproof_core::tx::{Tx, TxAction, TxBody};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------ helpers

fn fast_params() -> ChainParams {
    let mut p = ChainParams::dev(unix_now() - 1_000_000);
    p.chain_id = 515151;
    p.initial_difficulty = 64;
    p.min_difficulty = 64;
    p
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eonproof-audit-node-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_for(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < timeout, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start(params: &ChainParams, configure: impl FnOnce(&mut NodeConfig)) -> NodeHandle {
    let mut config = NodeConfig::new(params.clone());
    config.log = std::env::var("AUDIT_LOG").is_ok();
    config.listen = Some("127.0.0.1:0".parse().unwrap());
    configure(&mut config);
    node::start(config).unwrap()
}

fn genesis_hash(params: &ChainParams) -> Hash32 {
    genesis_block(params).0.hash()
}

/// One honest handshake attempt as an initiator; true if the node completed it.
fn try_handshake(addr: SocketAddr, params: &ChainParams, wait: Duration) -> bool {
    let Ok(stream) = TcpStream::connect(addr) else { return false };
    stream.set_read_timeout(Some(wait)).unwrap();
    let id = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let Ok(read_half) = stream.try_clone() else { return false };
    transport::handshake(read_half, stream, Role::Initiator, &id, &genesis_hash(params)).is_ok()
}

enum Polled {
    Message(Message),
    Quiet,
    Closed,
}

/// A hand-driven peer speaking the real protocol.
struct Peer {
    rx: SecureReader<TcpStream>,
    tx: SecureWriter<TcpStream>,
    stream: TcpStream,
    max_block: usize,
    max_tx: usize,
}

impl Peer {
    fn connect(addr: SocketAddr, params: &ChainParams) -> Peer {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let id = SecretKey::generate(Scheme::MlDsa65).unwrap();
        let read_half = stream.try_clone().unwrap();
        // As the initiator this sends its authentication record first, as the protocol now requires.
        let (rx, tx, _) =
            transport::handshake(stream.try_clone().unwrap(), stream, Role::Initiator, &id, &genesis_hash(params)).unwrap();
        Peer { rx, tx, stream: read_half, max_block: params.max_block_bytes as usize, max_tx: params.max_tx_bytes as usize }
    }

    fn send(&mut self, m: &Message) -> bool {
        self.tx.send(&m.encode()).is_ok()
    }

    /// `None` when the connection is closed (or silent for the read timeout).
    fn recv(&mut self) -> Option<Message> {
        let bytes = self.rx.recv().ok()?;
        Some(Message::decode(&bytes, self.max_block, self.max_tx).expect("node sent an undecodable message"))
    }

    /// Waits up to `wait` for one message, telling silence from a closed connection.
    fn poll(&mut self, wait: Duration) -> Polled {
        if self.stream.set_read_timeout(Some(wait)).is_err() {
            return Polled::Closed;
        }
        match self.rx.recv() {
            Ok(bytes) => Polled::Message(Message::decode(&bytes, self.max_block, self.max_tx).expect("undecodable message")),
            Err(transport::TransportError::Io(e)) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                Polled::Quiet
            }
            Err(_) => Polled::Closed,
        }
    }

    /// Reads until a message matches, skipping others (periodic `Status`, etc.).
    fn expect<T>(&mut self, what: &str, mut pick: impl FnMut(&Message) -> Option<T>) -> T {
        loop {
            let m = self.recv().unwrap_or_else(|| panic!("connection ended while waiting for {what}"));
            if let Some(v) = pick(&m) {
                return v;
            }
        }
    }

    /// Sends `Ping` and returns everything the node sent before the `Pong`.
    /// The node handles messages in order, so this is its complete reaction
    /// to whatever was sent before the ping. `None` if the node hung up.
    fn reaction(&mut self) -> Option<Vec<Message>> {
        if !self.send(&Message::Ping) {
            return None;
        }
        let mut seen = Vec::new();
        loop {
            match self.recv()? {
                Message::Pong => return Some(seen),
                m => seen.push(m),
            }
        }
    }

    /// True if the node hangs up within `wait`.
    fn closed_within(&mut self, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        while Instant::now() < until {
            if let Polled::Closed = self.poll(Duration::from_millis(200)) {
                return true;
            }
        }
        false
    }
}

/// How many of these connections the node has not closed.
fn count_open(peers: &mut [Peer]) -> usize {
    let mut open = 0;
    for p in peers {
        // A connection the node keeps may have periodic messages waiting; read past them.
        loop {
            match p.poll(Duration::from_millis(150)) {
                Polled::Message(_) => continue,
                Polled::Quiet => open += 1,
                Polled::Closed => {}
            }
            break;
        }
    }
    open
}

fn asks_for_blocks(messages: &[Message]) -> bool {
    messages.iter().any(|m| matches!(m, Message::GetBlocks { .. }))
}

/// Mines an empty block on `chain`'s tip.
fn mine_on(chain: &mut Chain, miner: Address, ts: u64) -> Block {
    let pool = Mempool::new(chain.params().clone(), 1 << 20);
    let mut b = build_template(chain, &pool, miner, ts);
    assert!(b.header.grind(u64::MAX));
    chain.add_block(&b, unix_now()).unwrap();
    b
}

/// Mines a block carrying `txs` on `chain`'s tip.
fn mine_with_txs(chain: &mut Chain, txs: Vec<Tx>, miner: Address, ts: u64) -> Block {
    let params = chain.params().clone();
    let height = chain.height() + 1;
    let state = execute_block(&params, chain.tip_state(), height, &miner, &txs, None).unwrap();
    let header = BlockHeader {
        version: BLOCK_VERSION,
        chain_id: params.chain_id,
        height,
        prev_hash: chain.tip_hash(),
        tx_root: Block::tx_root(&txs),
        state_root: state.root_hash(),
        timestamp: ts.max(chain.min_next_timestamp()),
        difficulty: chain.next_difficulty(),
        miner,
        nonce: 0,
    };
    let mut b = Block { header, txs };
    assert!(b.header.grind(u64::MAX));
    chain.add_block(&b, unix_now()).unwrap();
    b
}

fn write_log(dir: &Path, params: &ChainParams, blocks: &[Block]) {
    let (mut store, _) = BlockStore::open(&dir.join("blocks.log"), params.max_block_bytes as usize).unwrap();
    for b in blocks {
        store.append(b).unwrap();
    }
}

/// What an honest node would answer, from a chain held by the test.
struct Served {
    chain: Chain,
    blocks: HashMap<Hash32, Block>,
    /// Highest block the "node" has so far (lets a test mine one more later).
    visible: u64,
}

impl Served {
    fn new(params: &ChainParams, blocks: &[Block]) -> Served {
        let mut chain = Chain::new(params.clone()).unwrap();
        let mut map = HashMap::new();
        for b in blocks {
            chain.add_block(b, unix_now()).unwrap();
            map.insert(b.hash(), b.clone());
        }
        let visible = chain.height();
        Served { chain, blocks: map, visible }
    }

    fn block_at(&self, height: u64) -> Option<Block> {
        if height > self.visible {
            return None;
        }
        self.chain.main_hash_at(height).and_then(|h| self.blocks.get(&h)).cloned()
    }

    /// Same rule as `Node::main_blocks_after` (block-count cap only; blocks here are tiny).
    fn blocks_after(&self, locator: &[Hash32]) -> Vec<Block> {
        let fork = self.chain.find_fork_point(locator);
        (fork + 1..).map_while(|h| self.block_at(h)).take(32).collect()
    }

    fn headers_from(&self, from: u64) -> Vec<BlockHeader> {
        (from..).map_while(|h| self.block_at(h)).map(|b| b.header).take(2000).collect()
    }

    fn status(&self) -> Message {
        let tip = self.block_at(self.visible).unwrap();
        // Every block in these tests has difficulty 64.
        Message::Status { height: self.visible, total_work: u128::from(self.visible) * 64, tip: tip.hash() }
    }
}

enum Probe {
    Data,
    Closed,
    Idle,
}

/// Tries to read one byte: tells an open-but-silent connection from a closed one.
fn probe(stream: &mut TcpStream, wait: Duration) -> Probe {
    // On some systems a socket the peer has already reset refuses new options.
    if stream.set_read_timeout(Some(wait)).is_err() {
        return Probe::Closed;
    }
    let mut b = [0u8; 1];
    match stream.read(&mut b) {
        Ok(0) => Probe::Closed,
        Ok(_) => Probe::Data,
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Probe::Idle,
        Err(_) => Probe::Closed,
    }
}

fn valid_kem_public() -> Vec<u8> {
    let k = DecapsulationKey::generate(&ML_KEM_768).unwrap();
    k.encapsulation_key().unwrap().key_bytes().unwrap().as_ref().to_vec()
}

fn raw_hello(params: &ChainParams, x25519: &[u8; 32], kem: &[u8]) -> Vec<u8> {
    let mut hello = b"PQC1".to_vec();
    hello.extend_from_slice(&genesis_hash(params).0);
    hello.extend_from_slice(x25519);
    hello.extend_from_slice(kem);
    assert_eq!(hello.len(), 1252);
    hello
}

const REPLY_LEN: usize = 32 + 1088;
/// `transport::MAX_AUTH_RECORD` (private): the largest plaintext accepted before authentication.
const MAX_AUTH_RECORD: usize = 48 * 1024;
/// Length of the AEAD tag that follows every record's plaintext.
const TAG_LEN: usize = 16;
/// `node::HANDSHAKE_TIMEOUT` (private).
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

/// Connects, sends a well-formed hello and reads the node's reply. The node is
/// then waiting for the initiator's (our) authentication record.
fn raw_connect_past_hello(addr: SocketAddr, params: &ChainParams) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_nodelay(true).unwrap();
    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    s.write_all(&raw_hello(params, &basepoint, &valid_kem_public())).unwrap();
    let mut reply = [0u8; REPLY_LEN];
    s.read_exact(&mut reply).unwrap();
    s
}

// ------------------------------------------------------------ transport

/// SOUND: an all-zero X25519 share (which would force an all-zero shared
/// secret) and an ML-KEM encapsulation key with out-of-range coefficients are
/// both refused by the responder.
///
/// (Adapted to the new handshake order: after its reply the responder now
/// waits for the initiator's authentication record instead of sending its
/// own, so the control case is "still open and silent", and a full honest
/// handshake is run as well.)
#[test]
fn sound_degenerate_key_shares_are_rejected() {
    let params = fast_params();
    let a = start(&params, |_| {});
    let addr = a.p2p_addr.unwrap();
    let kem = valid_kem_public();

    // Control: a well-formed hello gets a reply, and the node then waits for our authentication.
    let mut s = TcpStream::connect(addr).unwrap();
    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    s.write_all(&raw_hello(&params, &basepoint, &kem)).unwrap();
    let mut reply = [0u8; REPLY_LEN];
    s.read_exact(&mut reply).unwrap();
    assert!(
        matches!(probe(&mut s, Duration::from_secs(2)), Probe::Idle),
        "after a good hello the node should wait for the initiator's auth record, sending nothing first"
    );
    drop(s);
    assert!(try_handshake(addr, &params, Duration::from_secs(5)), "an honest handshake must succeed");

    // All-zero X25519 public key: the reply is sent (it precedes the DH), then the node hangs up.
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(&raw_hello(&params, &[0u8; 32], &kem)).unwrap();
    s.read_exact(&mut reply).unwrap();
    assert!(matches!(probe(&mut s, Duration::from_secs(5)), Probe::Closed), "zero X25519 share must abort the handshake");

    // Another small-order point (order 2 on the twist / u = 1).
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(&raw_hello(&params, &one, &kem)).unwrap();
    s.read_exact(&mut reply).unwrap();
    assert!(matches!(probe(&mut s, Duration::from_secs(5)), Probe::Closed), "small-order X25519 share must abort the handshake");

    // ML-KEM key whose coefficients are all 4095 (>= q): rejected before any reply.
    let mut bad_kem = kem.clone();
    for b in &mut bad_kem[..1152] {
        *b = 0xff;
    }
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(&raw_hello(&params, &basepoint, &bad_kem)).unwrap();
    assert!(matches!(probe(&mut s, Duration::from_secs(5)), Probe::Closed), "non-reduced ML-KEM key must be rejected");
    a.stop();
}

struct Drip {
    inner: TcpStream,
    dripped: bool,
}

impl Write for Drip {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.dripped {
            return self.inner.write(buf);
        }
        // The first write is the 1252-byte hello: 626 two-byte chunks, 30 ms apart = ~19 s.
        for chunk in buf.chunks(2) {
            self.inner.write_all(chunk)?;
            std::thread::sleep(Duration::from_millis(30));
        }
        self.dripped = true;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// M5, REGRESSION. The bug: the handshake timeout was a per-read socket
/// timeout, so a client dripping two bytes every 30 ms kept an
/// unauthenticated connection (thread, descriptors, pending slot) for as long
/// as it liked; a 19-second hello still succeeded.
///
/// Now asserted: the same drip is cut off at the absolute 10 s deadline, the
/// handshake fails, and the peer is never admitted.
#[test]
fn regression_handshake_has_an_absolute_deadline() {
    let params = fast_params();
    let a = start(&params, |_| {});
    let stream = TcpStream::connect(a.p2p_addr.unwrap()).unwrap();
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut watch = stream.try_clone().unwrap();
    let id = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let began = Instant::now();
    let result = transport::handshake(
        stream.try_clone().unwrap(),
        Drip { inner: stream, dripped: false },
        Role::Initiator,
        &id,
        &genesis_hash(&params),
    );
    let took = began.elapsed();
    assert!(result.is_err(), "a hello dripped over ~19 s completed the handshake: the deadline is not absolute");
    assert!(
        took > HANDSHAKE_DEADLINE - Duration::from_secs(1) && took < HANDSHAKE_DEADLINE + Duration::from_secs(3),
        "the node should hang up at its 10 s deadline, but the attempt ended after {took:?}"
    );
    assert!(matches!(probe(&mut watch, Duration::from_secs(2)), Probe::Closed), "the node closed the connection");
    assert_eq!(a.status().unwrap().peers, 0);
    a.stop();
}

/// M5, REGRESSION. The bug: before the peer had authenticated, the node
/// accepted a record header announcing MAX_RECORD (8 MiB) and buffered the
/// whole body, so every unauthenticated connection could pin 8 MiB.
///
/// Now asserted (the peer sends its record first under the new handshake
/// order, so no node record is read here):
/// * a header announcing 8 MiB, or just one byte more than the 48 KiB
///   pre-authentication limit, is refused at once, before any body is sent;
/// * the largest admissible record (48 KiB) is still subject to the absolute
///   handshake deadline: dripping its body one byte at a time does not keep
///   the connection beyond 10 s from the start.
#[test]
fn regression_unauthenticated_peer_cannot_make_node_buffer_more_than_48kib() {
    let params = fast_params();
    let a = start(&params, |_| {});
    let addr = a.p2p_addr.unwrap();

    for (what, len) in [("8 MiB", MAX_RECORD + TAG_LEN), ("48 KiB + 1", MAX_AUTH_RECORD + TAG_LEN + 1), ("4 GiB", u32::MAX as usize)] {
        let mut s = raw_connect_past_hello(addr, &params);
        s.write_all(&(len as u32).to_be_bytes()).unwrap();
        // No body at all: the header alone must be enough for the node to refuse.
        let asked = Instant::now();
        assert!(
            matches!(probe(&mut s, Duration::from_secs(3)), Probe::Closed),
            "node kept waiting for a {what} record from an unauthenticated peer"
        );
        assert!(asked.elapsed() < Duration::from_secs(2), "refusing a {what} record took {:?}", asked.elapsed());
    }

    // The largest record the node will read before authentication, dripped.
    let began = Instant::now();
    let mut s = raw_connect_past_hello(addr, &params);
    s.write_all(&((MAX_AUTH_RECORD + TAG_LEN) as u32).to_be_bytes()).unwrap();
    assert!(matches!(probe(&mut s, Duration::from_secs(2)), Probe::Idle), "a 48 KiB record is within the limit; node waits for it");
    let mut sent = 0usize;
    loop {
        if s.write_all(&[0]).is_err() {
            break;
        }
        sent += 1;
        if matches!(probe(&mut s, Duration::from_millis(250)), Probe::Closed) {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "a dripped auth record kept the connection for 20 s");
    }
    let held = began.elapsed();
    assert!(sent < MAX_AUTH_RECORD, "the record was never completed, so only the deadline can have ended it");
    assert!(
        held > HANDSHAKE_DEADLINE - Duration::from_secs(1) && held < HANDSHAKE_DEADLINE + Duration::from_secs(2),
        "connection was closed after {held:?}, expected the 10 s deadline"
    );
    assert_eq!(a.status().unwrap().peers, 0);
    a.stop();
}

// ------------------------------------------------------------ peer slots

/// H1, REGRESSION. The bug: every authenticated connection counted against
/// one `max_peers` pool and nothing was reserved for configured peers, so an
/// attacker who filled the pool with inbound connections (identities are free
/// to mint) also stopped the node dialling its own `--peer` list: a complete
/// eclipse, as there is no peer discovery.
///
/// Now asserted: with the inbound budget (`max_inbound`) completely taken by
/// the attacker, the victim still dials and keeps its configured peer, and
/// the attacker holds no more than the inbound budget however often it tries.
/// (An honest INBOUND node is still turned away while the budget is full;
/// that is the budget working as designed, and it is asserted so that this
/// test keeps describing the real behaviour.)
#[test]
fn regression_inbound_connections_cannot_block_configured_peers() {
    let params = fast_params();
    // Reserve a port for a node the victim is configured to dial; it comes up later.
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let victim = start(&params, |c| {
        c.max_inbound = 4;
        c.peers = vec![reserved.into()];
    });
    let mut attackers: Vec<Peer> = (0..4).map(|_| Peer::connect(victim.p2p_addr.unwrap(), &params)).collect();
    wait_for("attacker connections to be admitted", Duration::from_secs(10), || victim.status().unwrap().peers == 4);
    // The attacker keeps trying for more than its budget.
    attackers.extend((0..6).map(|_| Peer::connect(victim.p2p_addr.unwrap(), &params)));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(victim.status().unwrap().peers, 4, "inbound peers exceed max_inbound");

    // The victim's configured peer comes online, and another honest node tries to dial in.
    let configured = start(&params, |c| c.listen = Some(reserved));
    let honest_inbound = start(&params, |c| c.peers = vec![victim.p2p_addr.unwrap().into()]);
    // REDIAL_INTERVAL is 5 s.
    wait_for("the victim to dial its configured peer despite a full inbound budget", Duration::from_secs(12), || {
        configured.status().unwrap().peers == 1
    });
    // Let the honest inbound node try (and retry) as well.
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(victim.status().unwrap().peers, 5, "4 inbound attackers + the configured outbound peer");
    assert_eq!(configured.status().unwrap().peers, 1, "the configured peer stays connected");
    assert_eq!(honest_inbound.status().unwrap().peers, 0, "inbound budget is full, so further inbound peers wait");
    // The first four attacker connections are the ones that hold the slots.
    assert_eq!(count_open(&mut attackers), 4);
    drop(attackers);
    for n in [victim, configured, honest_inbound] {
        n.stop();
    }
}

/// H1, REGRESSION (variation: many inbound connections from one address).
/// `max_inbound_per_ip` caps what one address can hold, so a single source
/// cannot take the whole inbound budget, and an honest node arriving from a
/// different address is admitted. Needs a second local address (the IPv6
/// loopback); the per-address cap itself is checked regardless.
#[test]
fn regression_one_address_cannot_take_every_inbound_slot() {
    let params = fast_params();
    let Ok(victim) = ({
        let mut config = NodeConfig::new(params.clone());
        config.listen = Some("[::]:0".parse().unwrap());
        config.max_inbound = 8;
        config.max_inbound_per_ip = 3;
        node::start(config)
    }) else {
        println!("skipped: cannot listen on [::]");
        return;
    };
    let port = victim.p2p_addr.unwrap().port();
    let attacker_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    if TcpStream::connect(attacker_addr).is_err() {
        println!("skipped: the [::] listener does not accept IPv4 on this host");
        victim.stop();
        return;
    }
    let mut attackers: Vec<Peer> = (0..10).map(|_| Peer::connect(attacker_addr, &params)).collect();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(victim.status().unwrap().peers, 3, "one address holds more than max_inbound_per_ip inbound slots");
    assert_eq!(count_open(&mut attackers), 3, "the surplus connections were closed");

    // Honest nodes arriving from other addresses still get in. Only the IPv6
    // loopback is used: connecting to it makes it the connection's source too.
    // Other 127.x addresses are not usable here, because Linux gives such
    // connections the source 127.0.0.1, the same address as the attacker.
    let mut admitted = 0;
    let mut others = Vec::new();
    for other in ["[::1]"] {
        let addr: SocketAddr = format!("{other}:{port}").parse().unwrap();
        if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err() {
            continue;
        }
        std::thread::sleep(Duration::from_millis(300)); // let the probe connection above go away
        let before = victim.status().unwrap().peers;
        others.push(Peer::connect(addr, &params));
        wait_for("an honest peer from another address to be admitted", Duration::from_secs(5), || {
            victim.status().unwrap().peers == before + 1
        });
        admitted += 1;
    }
    if admitted == 0 {
        println!("note: no second local address available; only the per-address cap was checked");
    }
    assert_eq!(victim.status().unwrap().peers, 3 + admitted);
    drop(attackers);
    drop(others);
    victim.stop();
}

/// L (peer pinning), REGRESSION. `--peer ADDR@NODEID` / `PeerAddr::node_id`:
/// a configured peer that proves a different identity than the pinned one is
/// not kept, and the right identity is.
#[test]
fn regression_pinned_peer_identity_is_enforced() {
    let params = fast_params();
    let target = start(&params, |_| {});
    let target_addr = target.p2p_addr.unwrap();
    let target_id = target.status().unwrap().node_id;

    let wrong = start(&params, |c| c.peers = vec![PeerAddr { addr: target_addr, node_id: Some(Hash32([0x5a; 32])) }]);
    let right = start(&params, |c| c.peers = vec![PeerAddr { addr: target_addr, node_id: Some(target_id) }]);
    wait_for("the correctly pinned node to connect", Duration::from_secs(10), || right.status().unwrap().peers == 1);
    // Sample for a while: the mispinned node must never count the target as a peer.
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(3) {
        assert_eq!(wrong.status().unwrap().peers, 0, "a peer with the wrong identity was kept");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(right.status().unwrap().peers, 1);
    for n in [wrong, right, target] {
        n.stop();
    }
}

// ------------------------------------------------------------ candidate chain

fn sibling_of_block_one(params: &ChainParams, n: u32, ts: u64) -> Block {
    let chain = Chain::new(params.clone()).unwrap();
    let pool = Mempool::new(params.clone(), 1 << 20);
    let mut miner = [0xe0u8; 32];
    miner[..4].copy_from_slice(&n.to_be_bytes());
    let mut b = build_template(&chain, &pool, Address(miner), ts);
    assert!(b.header.grind(u64::MAX));
    b
}

/// The H3 attack up to the block stage. The honest chain is 50 blocks; the
/// victim has synced the first 30. The attacker (1) claims huge work in
/// `Status`, (2) sends one cheap block that forks at genesis, which starts the
/// candidate mechanism, and (3) passes the header stage by replaying the
/// honest chain's public headers, which outweigh the lagging victim.
struct Lagging {
    params: ChainParams,
    ts: u64,
    blocks: Vec<Block>,
    dir: PathBuf,
    victim: NodeHandle,
    tip_before: Hash32,
    attacker: Peer,
    block_stage_began: Instant,
}

fn lagging_victim_in_block_stage(name: &str) -> Lagging {
    let params = fast_params();
    let ts = unix_now() - 600;
    let mut honest = Chain::new(params.clone()).unwrap();
    let blocks: Vec<Block> = (0..50).map(|_| mine_on(&mut honest, Address([0xaa; 32]), ts)).collect();
    let dir = temp_dir(name);
    write_log(&dir, &params, &blocks[..30]);
    let victim = start(&params, |c| c.data_dir = Some(dir.clone()));
    let before = victim.status().unwrap();
    assert_eq!(before.height, 30);

    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    assert!(p.send(&Message::Status { height: 1 << 40, total_work: u128::MAX, tip: Hash32([7; 32]) }));
    assert!(p.send(&Message::NewBlock { block: sibling_of_block_one(&params, 0, ts) }));
    p.expect("GetHeaders from 1", |m| matches!(m, Message::GetHeaders { from_height: 1 }).then_some(()));
    assert!(p.send(&Message::Headers { headers: blocks.iter().map(|b| b.header.clone()).collect() }));
    // A batch shorter than the maximum is the end of the peer's chain: the
    // node goes straight to the block stage, without asking for more headers.
    let genesis = genesis_hash(&params);
    p.expect("GetBlocks from genesis", |m| match m {
        Message::GetHeaders { .. } => panic!("the node asked for more headers after a short batch"),
        Message::GetBlocks { locator } if locator == &vec![genesis] => Some(()),
        _ => None,
    });
    let block_stage_began = Instant::now();
    Lagging { params, ts, blocks, dir, victim, tip_before: before.tip, attacker: p, block_stage_began }
}

fn candidate_log_len(dir: &Path) -> Option<u64> {
    std::fs::metadata(dir.join("blocks.candidate.log")).ok().map(|m| m.len())
}

/// H3, REGRESSION. The bug: in the block stage of a chain replacement the
/// node accepted ANY valid block from the candidate peer - endless siblings
/// of block 1 - fsynced each to `blocks.candidate.log`, counted each (and
/// even duplicates) as progress, and asked for more: unbounded disk writes
/// that never ended.
///
/// Now asserted, with the attack run at least as hard as before: none of 640
/// junk blocks is written (the candidate file stays empty), none triggers
/// another request, duplicates and out-of-order blocks of the real chain
/// count for nothing either, and although the attacker keeps sending
/// throughout, the attempt is abandoned at the 30 s stall timeout, the
/// candidate file is deleted and the attacker is disconnected.
#[test]
fn regression_candidate_stage_ignores_unrelated_blocks_and_times_out() {
    let Lagging { params, ts, blocks, dir, victim, tip_before, attacker: mut p, block_stage_began } =
        lagging_victim_in_block_stage("candidate-junk");
    assert_eq!(candidate_log_len(&dir), Some(0));

    for round in 0..20u32 {
        let junk: Vec<Block> = (0..32).map(|i| sibling_of_block_one(&params, 1 + round * 32 + i, ts)).collect();
        assert!(p.send(&Message::Blocks { blocks: junk }));
        let seen = p.reaction().expect("unexpected blocks carry no penalty, so the connection stays up");
        assert!(!asks_for_blocks(&seen), "a batch of unrelated blocks made the node ask for more");
    }
    assert_eq!(candidate_log_len(&dir), Some(0), "unrelated blocks were written to the candidate file");

    // Keep feeding it until the stall timeout: junk, duplicates of junk, and
    // blocks that ARE in the verified list but not next in order.
    let mut dropped_after = None;
    let mut round = 0u32;
    while block_stage_began.elapsed() < Duration::from_secs(40) {
        round += 1;
        let batch = match round % 3 {
            0 => vec![sibling_of_block_one(&params, 1, ts)],
            1 => blocks[1..33].to_vec(),
            _ => (0..32).map(|i| sibling_of_block_one(&params, 5000 + round * 32 + i, ts)).collect(),
        };
        if !p.send(&Message::Blocks { blocks: batch }) {
            dropped_after = Some(block_stage_began.elapsed());
            break;
        }
        match p.reaction() {
            Some(seen) => assert!(!asks_for_blocks(&seen), "blocks outside the verified order counted as progress"),
            None => {
                dropped_after = Some(block_stage_began.elapsed());
                break;
            }
        }
        if let Some(len) = candidate_log_len(&dir) {
            assert_eq!(len, 0, "the candidate file grew");
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    let dropped_after = dropped_after.expect("the attacker was still connected 40 s into a stalled block stage");
    assert!(
        dropped_after > Duration::from_secs(28) && dropped_after < Duration::from_secs(34),
        "attacker dropped after {dropped_after:?}; expected the 30 s stall timeout"
    );
    wait_for("the attacker to be removed", Duration::from_secs(3), || victim.status().unwrap().peers == 0);
    assert_eq!(candidate_log_len(&dir), None, "the abandoned candidate file was deleted");
    assert_eq!(victim.status().unwrap().tip, tip_before, "main chain untouched");
    victim.stop();
}

/// H3, REGRESSION (variations). The block stage accepts exactly the next
/// block of the verified header chain:
/// * blocks 2..33 delivered before block 1 are ignored;
/// * blocks 1..32 in order are accepted, written, and followed by a request
///   that continues from block 32;
/// * the same batch again (duplicates) is not progress and is not rewritten;
/// * a block whose header is the next verified one but whose body is not the
///   one the header commits to ends the attempt and costs the peer its
///   connection.
#[test]
fn regression_candidate_stage_accepts_only_the_next_verified_block() {
    let Lagging { params, blocks, dir, victim, tip_before, attacker: mut p, .. } = lagging_victim_in_block_stage("candidate-order");

    assert!(p.send(&Message::Blocks { blocks: blocks[1..33].to_vec() }));
    assert!(!asks_for_blocks(&p.reaction().unwrap()), "out-of-order blocks were accepted");
    assert_eq!(candidate_log_len(&dir), Some(0));

    assert!(p.send(&Message::Blocks { blocks: blocks[..32].to_vec() }));
    let seen = p.reaction().unwrap();
    let continues_from = seen.iter().find_map(|m| match m {
        Message::GetBlocks { locator } => locator.first().copied(),
        _ => None,
    });
    assert_eq!(continues_from, Some(blocks[31].hash()), "after 32 in-order blocks the node asks for what follows block 32");
    let written = candidate_log_len(&dir).unwrap();
    let record = 8 + 168 + 4 + 8; // magic+len, header, tx count, checksum
    assert_eq!(written, 32 * record);

    assert!(p.send(&Message::Blocks { blocks: blocks[..32].to_vec() }));
    assert!(!asks_for_blocks(&p.reaction().unwrap()), "duplicates counted as progress");
    assert_eq!(candidate_log_len(&dir), Some(written));

    // Block 33's verified header with a body it does not commit to.
    let stranger = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let from = stranger.public_key().unwrap().address();
    let tx = Tx::transfer(params.chain_id, &stranger, from, 0, 100_000, Address([0x22; 32]), 1, true).unwrap();
    let forged = Block { header: blocks[32].header.clone(), txs: vec![tx] };
    assert_eq!(forged.hash(), blocks[32].hash());
    assert!(p.send(&Message::Blocks { blocks: vec![forged] }));
    assert!(p.closed_within(Duration::from_secs(5)), "a verified header with a wrong body was tolerated");
    wait_for("the peer to be removed", Duration::from_secs(3), || victim.status().unwrap().peers == 0);
    assert_eq!(candidate_log_len(&dir), None, "the candidate file was deleted with the attempt");
    assert_eq!(victim.status().unwrap().tip, tip_before);
    victim.stop();
}

/// Builds: `common` shared blocks, then two branches. Returns (light, heavy, extra)
/// where `extra` is one more block on top of the heavy chain. If `light_tx` is
/// given it is confirmed in the first block that only the light chain has.
fn forked_chains(params: &ChainParams, common: usize, light: usize, heavy: usize, light_tx: Option<Tx>) -> (Vec<Block>, Vec<Block>, Block) {
    let ts = unix_now() - 600;
    let mut l = Chain::new(params.clone()).unwrap();
    let mut h = Chain::new(params.clone()).unwrap();
    let mut light_blocks = Vec::new();
    for _ in 0..common {
        let b = mine_on(&mut l, Address([0xcc; 32]), ts);
        h.add_block(&b, unix_now()).unwrap();
        light_blocks.push(b);
    }
    let mut heavy_blocks = light_blocks.clone();
    let mut light_tx = light_tx;
    for _ in 0..light {
        light_blocks.push(match light_tx.take() {
            Some(tx) => mine_with_txs(&mut l, vec![tx], Address([0xbb; 32]), ts),
            None => mine_on(&mut l, Address([0xbb; 32]), ts),
        });
    }
    for _ in 0..heavy {
        heavy_blocks.push(mine_on(&mut h, Address([0xaa; 32]), ts));
    }
    let extra = mine_on(&mut h, Address([0xaa; 32]), ts);
    (light_blocks, heavy_blocks, extra)
}

fn replaced_logs(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("blocks.replaced.") && n.ends_with(".log")))
        .collect()
}

/// Runs an honest heavier peer against a victim on a lighter chain that forked
/// below the finality depth. If `announce`, the peer behaves like a node on a
/// live network: it mines one more block and announces it just as the block
/// stage starts, and a late reply to an earlier request arrives during the
/// block stage as well.
///
/// Asserts the complete outcome: the victim ends on the peer's tip without
/// ever hanging up, the replaced block file is kept as
/// `blocks.replaced.<time>.log`, a transaction that was confirmed only on the
/// replaced chain is back in the mempool, and a restart loads the new chain.
fn run_replacement(name: &str, announce: bool) {
    let sender = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let sender_addr = sender.public_key().unwrap().address();
    let mut params = fast_params();
    params.max_reorg_depth = 3;
    params.alloc = vec![(sender_addr, 100 * COIN)];
    let payment = Tx::transfer(params.chain_id, &sender, sender_addr, 0, 100_000, Address([0x22; 32]), COIN, true).unwrap();
    let (light, heavy, extra) = forked_chains(&params, 100, 10, 60, Some(payment.clone()));
    assert_eq!(light[100].txs, vec![payment]);
    let dir = temp_dir(name);
    write_log(&dir, &params, &light);
    let old_file_len = std::fs::metadata(dir.join("blocks.log")).unwrap().len();
    let victim = start(&params, |c| c.data_dir = Some(dir.clone()));
    assert_eq!(victim.status().unwrap().height, 110);
    assert_eq!(victim.status().unwrap().mempool_txs, 0);

    let mut all = heavy.clone();
    all.push(extra.clone());
    let mut served = Served::new(&params, &all);
    served.visible = 160;
    let target = if announce { extra.hash() } else { heavy.last().unwrap().hash() };

    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    assert!(p.send(&served.status()));
    let mut in_block_stage = false;
    let mut hung_up = false;
    let mut last_status = Instant::now();
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(40) && victim.status().unwrap().tip != target {
        // Like a real node, repeat our status periodically (real interval: 20 s).
        if last_status.elapsed() > Duration::from_secs(2) {
            last_status = Instant::now();
            p.send(&served.status());
        }
        match p.poll(Duration::from_millis(500)) {
            Polled::Quiet => {}
            Polled::Closed => {
                hung_up = true;
                break;
            }
            Polled::Message(Message::GetBlocks { locator }) => {
                // The first request that carries only genesis opens the candidate's block stage.
                if !in_block_stage && locator.len() == 1 {
                    in_block_stage = true;
                    if announce {
                        served.visible = 161;
                        p.send(&Message::NewBlock { block: extra.clone() });
                        p.send(&served.status());
                        // A late answer to the main chain's earlier request: blocks from the fork point on.
                        p.send(&Message::Blocks { blocks: all[100..132].to_vec() });
                    }
                }
                p.send(&Message::Blocks { blocks: served.blocks_after(&locator) });
            }
            Polled::Message(Message::GetHeaders { from_height }) => {
                p.send(&Message::Headers { headers: served.headers_from(from_height) });
            }
            Polled::Message(_) => {}
        }
    }
    assert!(in_block_stage, "the candidate mechanism never reached its block stage");
    let status = victim.status().unwrap();
    println!("replacement {name}: announce={announce} took {:?}, height {}, hung_up={hung_up}", began.elapsed(), status.height);
    assert!(!hung_up, "the victim disconnected an honest peer during a chain replacement");
    assert_eq!(status.tip, target, "the victim did not end on the heavier chain's tip");
    assert_eq!(status.peers, 1);

    // The replaced chain's transaction gets another chance.
    assert_eq!(status.mempool_txs, 1, "a transaction confirmed only on the replaced chain was not returned to the mempool");
    // Files: the old chain is kept under a new name, the candidate file became blocks.log.
    let kept = replaced_logs(&dir);
    assert_eq!(kept.len(), 1, "expected one blocks.replaced.<time>.log, found {kept:?}");
    assert_eq!(std::fs::metadata(&kept[0]).unwrap().len(), old_file_len, "the kept file is the complete old block file");
    assert_eq!(candidate_log_len(&dir), None);
    victim.stop();
    let reopened = start(&params, |c| c.data_dir = Some(dir.clone()));
    assert_eq!(reopened.status().unwrap().tip, target, "after a restart the node is on the new chain");
    reopened.stop();
}

/// SOUND (control for the next test): with a quiet peer the replacement works.
/// Also the regression test for the reworked `install_chain` (M7): old block
/// file kept, atomic switch survives a restart, replaced transactions return
/// to the mempool.
#[test]
fn sound_candidate_replacement_completes_with_a_quiet_peer() {
    run_replacement("replace-quiet", false);
}

/// H4, REGRESSION. The bug: during the block stage every `Blocks` message
/// from the candidate peer was fed to the candidate chain. When the honest
/// peer announced a new tip, the main chain answered with its ordinary
/// `GetBlocks`; the reply started near the fork point, which the candidate
/// (rebuilt from genesis) had not reached, so it was "invalid": the candidate
/// was discarded and the honest peer disconnected. On a live network a deep
/// replacement therefore kept aborting.
///
/// Now asserted: with the peer announcing a new block as the block stage
/// starts AND an out-of-place `Blocks` batch arriving in the middle of it,
/// the replacement completes, the peer is never dropped, and the victim then
/// also fetches the newly announced block.
#[test]
fn regression_new_block_announcement_does_not_abort_a_chain_replacement() {
    run_replacement("replace-announce", true);
}

/// N1 (round-1 finding), REGRESSION. The round-1 problem: the single
/// chain-replacement slot had no minimum rate, so a peer that delivered one
/// expected block just inside each 30 s stall timeout held the slot for as
/// long as the chain was long, while every other peer's offer of the same
/// chain was ignored.
///
/// Round 2 adds a minimum average rate in `on_tick`: the block stage may run
/// no longer than `30 s + bytes/100_000 + blocks/4` seconds. For the tiny
/// empty blocks here (bytes negligible) that is 30 s plus a quarter-second
/// per accepted block, i.e. a floor of roughly one block every 4 s after a
/// 30 s grace. A peer delivering slower is now dropped.
///
/// Asserted: a peer that delivers one block every 9 s (survived round 1) is
/// dropped a little after 30 s, and an honest node that has the whole chain,
/// connected throughout, then gets the victim onto it. The quiet-peer and
/// announce replacements (which deliver 160 blocks in ~1.5 s, far inside the
/// limit) show an honest fast peer is never cut off by the rule.
#[test]
fn regression_a_slow_peer_can_no_longer_hold_the_chain_replacement_slot() {
    let mut params = fast_params();
    params.max_reorg_depth = 3;
    let (light, heavy, _) = forked_chains(&params, 100, 10, 60, None);
    let dir = temp_dir("slot-victim");
    write_log(&dir, &params, &light);
    let victim = start(&params, |c| c.data_dir = Some(dir.clone()));
    assert_eq!(victim.status().unwrap().height, 110);
    let served = Served::new(&params, &heavy);
    let genesis = genesis_hash(&params);

    // The slow peer gets to the block stage first.
    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    assert!(p.send(&served.status()));
    loop {
        match p.recv().expect("the peer connection ended before the block stage") {
            Message::GetBlocks { locator } if locator == vec![genesis] => break,
            Message::GetBlocks { locator } => assert!(p.send(&Message::Blocks { blocks: served.blocks_after(&locator) })),
            Message::GetHeaders { from_height } => assert!(p.send(&Message::Headers { headers: served.headers_from(from_height) })),
            _ => {}
        }
    }
    let began = Instant::now();

    // An honest node that has the heavy chain; the victim is connected to it throughout.
    let dir_h = temp_dir("slot-honest");
    write_log(&dir_h, &params, &heavy);
    let honest = start(&params, |c| {
        c.data_dir = Some(dir_h.clone());
        c.peers = vec![victim.p2p_addr.unwrap().into()];
    });
    assert_eq!(honest.status().unwrap().height, 160);
    wait_for("the honest node to connect", Duration::from_secs(10), || victim.status().unwrap().peers == 2);

    // Deliver one block every 9 s; the minimum-rate rule drops the peer not long after 30 s.
    let mut dropped_after = None;
    for block in heavy.iter().take(6) {
        if !p.send(&Message::Blocks { blocks: vec![block.clone()] }) {
            dropped_after = Some(began.elapsed());
            break;
        }
        let round = Instant::now();
        while round.elapsed() < Duration::from_secs(9) {
            if let Polled::Closed = p.poll(Duration::from_millis(500)) {
                dropped_after = Some(began.elapsed());
                break;
            }
        }
        if dropped_after.is_some() {
            break;
        }
    }
    let dropped_after = dropped_after.expect("a peer delivering one block every 9 s held the slot past 54 s");
    println!("the slow peer was dropped after {dropped_after:?}");
    assert!(
        dropped_after > Duration::from_secs(30) && dropped_after < Duration::from_secs(45),
        "slow peer dropped after {dropped_after:?}; expected the 30 s + blocks/4 rate limit"
    );
    // The honest node, which was ignored while the slot was taken, now completes the replacement.
    wait_for("the honest node's chain to be adopted once the slow peer is dropped", Duration::from_secs(45), || {
        victim.status().unwrap().tip == heavy.last().unwrap().hash()
    });
    victim.stop();
    honest.stop();
}

// ------------------------------------------------------------ ordinary sync

/// H5, REGRESSION (size dimension: 4 MiB per batch). The bug: a
/// reorganisation needing more than one `Blocks` batch never completed,
/// because the next request always carried the MAIN-chain locator and blocks
/// stored on a side branch do not change it, so the same first batch was
/// served forever.
///
/// Same set-up as the original: two real nodes; the victim has 3 small
/// blocks, the peer a heavier branch of 5 blocks of ~1.45 MB (two fit in a
/// batch), of which the first three do not yet outweigh the victim's chain.
/// Now asserted: the victim continues from its side-branch tip and ends on
/// the peer's chain.
#[test]
fn regression_reorg_larger_than_one_batch_by_size_completes() {
    let sender = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let sender_addr = sender.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = vec![(sender_addr, 1_000_000 * COIN)];
    let ts = unix_now() - 600;

    let mut x = Chain::new(params.clone()).unwrap();
    let light: Vec<Block> = (0..3).map(|_| mine_on(&mut x, Address([0xbb; 32]), ts)).collect();

    let mut y = Chain::new(params.clone()).unwrap();
    let mut nonce = 0u64;
    let mut heavy = Vec::new();
    for _ in 0..5 {
        let mut txs = Vec::new();
        let mut bytes = 0usize;
        while bytes < 1_450_000 {
            let tx = Tx::transfer(params.chain_id, &sender, sender_addr, nonce, 10_000, Address([0x22; 32]), 1, nonce == 0).unwrap();
            bytes += tx.encoded_len();
            nonce += 1;
            txs.push(tx);
        }
        heavy.push(mine_with_txs(&mut y, txs, Address([0xaa; 32]), ts));
    }
    assert!(heavy.iter().all(|b| b.encode().len() > 1_400_000 && b.encode().len() < 2 * 1024 * 1024));

    let (dir_v, dir_p) = (temp_dir("batch-victim"), temp_dir("batch-peer"));
    write_log(&dir_v, &params, &light);
    write_log(&dir_p, &params, &heavy);
    let peer = start(&params, |c| c.data_dir = Some(dir_p.clone()));
    let target = peer.status().unwrap();
    assert_eq!(target.height, 5, "the heavy chain is valid");
    let victim = start(&params, |c| {
        c.data_dir = Some(dir_v.clone());
        c.peers = vec![peer.p2p_addr.unwrap().into()];
    });
    let began = Instant::now();
    // Well inside STATUS_INTERVAL (20 s): the victim must keep pulling by itself, batch after batch.
    wait_for("the victim to reorganise onto the 5-block branch", Duration::from_secs(15), || {
        victim.status().unwrap().tip == target.tip
    });
    println!("3-batch reorganisation (by size) completed in {:?}", began.elapsed());
    let done = victim.status().unwrap();
    assert_eq!((done.height, done.total_work, done.peers), (5, target.total_work, 1));
    assert!(victim.block(BlockRef::Hash(heavy[4].hash())).unwrap().is_some());
    victim.stop();
    peer.stop();
}

/// REGRESSION, found on the testnet. A peer asked for megabytes of blocks
/// fifteen times over and never read an answer; the node prepared and held
/// every answer (six such connections cost a server 460 MB, and its 32
/// inbound slots would have exhausted it). Now a peer with a full answer
/// still unread gets no further answers until it reads.
#[test]
fn regression_a_peer_that_never_reads_cannot_make_the_node_hold_many_answers() {
    let sender = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let sender_addr = sender.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = vec![(sender_addr, 1_000_000 * COIN)];
    let ts = unix_now() - 600;
    let mut chain = Chain::new(params.clone()).unwrap();
    let mut nonce = 0u64;
    let mut heavy = Vec::new();
    for _ in 0..4 {
        let mut txs = Vec::new();
        let mut bytes = 0usize;
        while bytes < 1_450_000 {
            let tx = Tx::transfer(params.chain_id, &sender, sender_addr, nonce, 10_000, Address([0x22; 32]), 1, nonce == 0).unwrap();
            bytes += tx.encoded_len();
            nonce += 1;
            txs.push(tx);
        }
        heavy.push(mine_with_txs(&mut chain, txs, Address([0xaa; 32]), ts));
    }
    let dir = temp_dir("unread-answers");
    write_log(&dir, &params, &heavy);
    let node = start(&params, |c| c.data_dir = Some(dir.clone()));
    assert_eq!(node.status().unwrap().height, 4);

    let mut greedy = Peer::connect(node.p2p_addr.unwrap(), &params);
    let ask = Message::GetBlocks { locator: vec![genesis_hash(&params)] };
    for _ in 0..15 {
        assert!(greedy.send(&ask));
    }
    // Give the node time to deal with all fifteen requests, reading nothing meanwhile.
    std::thread::sleep(Duration::from_secs(3));
    assert!(node.status().is_ok(), "the node still answers its operator");
    // Now read: only the answers the node agreed to prepare are there.
    let mut answers = 0;
    while let Polled::Message(m) = greedy.poll(Duration::from_secs(2)) {
        if matches!(m, Message::Blocks { .. }) {
            answers += 1;
        }
    }
    assert!((1..=3).contains(&answers), "expected a few answers, not one per request; got {answers}");
    // Having read, the peer is served again: an honest peer asks, reads, and asks again.
    assert!(greedy.send(&ask));
    greedy.expect("an answer after reading", |m| matches!(m, Message::Blocks { .. }).then_some(()));
    node.stop();
}

/// A chain of `count` blocks of about 1.45 MB each, in a data directory a node can start from.
fn heavy_chain_dir(name: &str, count: usize) -> (ChainParams, PathBuf) {
    let sender = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let sender_addr = sender.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = vec![(sender_addr, 1_000_000 * COIN)];
    let ts = unix_now() - 600;
    let mut chain = Chain::new(params.clone()).unwrap();
    let mut nonce = 0u64;
    let mut heavy = Vec::new();
    for _ in 0..count {
        let mut txs = Vec::new();
        let mut bytes = 0usize;
        while bytes < 1_450_000 {
            let tx = Tx::transfer(params.chain_id, &sender, sender_addr, nonce, 10_000, Address([0x22; 32]), 1, nonce == 0).unwrap();
            bytes += tx.encoded_len();
            nonce += 1;
            txs.push(tx);
        }
        heavy.push(mine_with_txs(&mut chain, txs, Address([0xaa; 32]), ts));
    }
    let dir = temp_dir(name);
    write_log(&dir, &params, &heavy);
    (params, dir)
}

/// REGRESSION, found on the testnet: one address could download the same
/// blocks over and over at 2 MB/s for as long as it liked, at the operator's
/// expense. Each source now has an allowance; past it, answers come at a
/// set rate. They still come: a node catching up is slowed, never refused.
#[test]
fn regression_downloads_beyond_the_allowance_are_slowed_not_refused() {
    let (params, dir) = heavy_chain_dir("download-allowance", 4);
    let node = start(&params, |c| {
        c.data_dir = Some(dir.clone());
        c.serve_burst = 3 * 1024 * 1024; // two answers' worth
        c.serve_rate = 1024 * 1024;
    });
    let mut peer = Peer::connect(node.p2p_addr.unwrap(), &params);
    let ask = Message::GetBlocks { locator: vec![genesis_hash(&params)] };
    let mut answer = |peer: &mut Peer| {
        let began = Instant::now();
        assert!(peer.send(&ask));
        let bytes = peer.expect("blocks", |m| match m {
            Message::Blocks { blocks } => Some(blocks.iter().map(|b| b.encode().len()).sum::<usize>()),
            _ => None,
        });
        (began.elapsed(), bytes)
    };
    // Within the allowance: at once.
    let (first, size) = answer(&mut peer);
    assert!(size > 2_800_000, "an answer is two heavy blocks, got {size} bytes");
    assert!(first < Duration::from_millis(900), "the first answer took {first:?}");
    let (second, _) = answer(&mut peer);
    assert!(second < Duration::from_millis(900), "the second answer took {second:?}");
    // The allowance is now overdrawn by about 2.8 MB, repaid at 1 MB a second.
    let (third, size) = answer(&mut peer);
    assert!(size > 2_800_000);
    assert!(third > Duration::from_millis(1500) && third < Duration::from_secs(8), "the third answer took {third:?}");
    // A second connection from the same address shares the allowance.
    let mut other = Peer::connect(node.p2p_addr.unwrap(), &params);
    let (shared, _) = answer(&mut other);
    assert!(shared > Duration::from_millis(1500), "a second connection got a fresh allowance: {shared:?}");
    node.stop();
}

/// Pending transactions used to live in memory only: a node that restarted
/// forgot every payment it had been handed and not yet seen mined.
#[test]
fn regression_pending_transactions_survive_a_restart() {
    let key = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let from = key.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = vec![(from, 100 * COIN)];
    let dir = temp_dir("pending-restart");
    let node = start(&params, |c| c.data_dir = Some(dir.clone()));
    let txs: Vec<Tx> =
        (0..5).map(|n| Tx::transfer(params.chain_id, &key, from, n, 10_000, Address([0x22; 32]), COIN, n == 0).unwrap()).collect();
    for tx in &txs {
        node.submit_tx(tx.clone()).unwrap();
    }
    node.stop();

    let again = start(&params, |c| c.data_dir = Some(dir.clone()));
    assert_eq!(again.status().unwrap().mempool_txs, 5, "the payments are pending again after the restart");
    assert_eq!(again.account(from).unwrap().next_nonce, 5);
    again.stop();

    // A file cut short (a crash while writing is prevented by writing beside
    // it and renaming, but disks fail) yields what could be read, and the node starts.
    let path = dir.join("pending.dat");
    let whole = std::fs::read(&path).unwrap();
    std::fs::write(&path, &whole[..whole.len() - 100]).unwrap();
    let damaged = start(&params, |c| c.data_dir = Some(dir.clone()));
    assert_eq!(damaged.status().unwrap().mempool_txs, 4);
    damaged.stop();
}

/// H5, REGRESSION (count dimension: 32 blocks per batch). A branch that
/// stays a side branch for MORE than three full batches: the victim's chain
/// is 6 high-difficulty blocks, the peer's branch is low-difficulty blocks
/// and only overtakes after block 126, so the victim must continue from a
/// side-branch tip that is 32, 64 and 96 blocks long (the last two beyond the
/// 32 branch entries a locator carries). Asserted: it ends on the peer's
/// chain without waiting for a periodic status.
#[test]
fn regression_reorg_larger_than_one_batch_by_count_completes() {
    let mut params = fast_params();
    params.difficulty_half_life = 10; // lets a few blocks be heavy, cheaply, in a test
    // Victim: blocks dated right after genesis, so each is ahead of schedule and difficulty doubles.
    let mut x = Chain::new(params.clone()).unwrap();
    let light: Vec<Block> = (0..6).map(|_| mine_on(&mut x, Address([0xbb; 32]), params.genesis_time + 1)).collect();
    // Peer: blocks far behind schedule, at (almost) minimum difficulty.
    let mut y = Chain::new(params.clone()).unwrap();
    let mut heavy = Vec::new();
    let mut overtakes_at = None;
    while heavy.len() < 140 {
        heavy.push(mine_on(&mut y, Address([0xaa; 32]), unix_now() - 600));
        if overtakes_at.is_none() && y.total_work() > x.total_work() {
            overtakes_at = Some(heavy.len());
        }
    }
    let overtakes_at = overtakes_at.expect("the long branch never outweighs the short one");
    assert!(overtakes_at > 96 && overtakes_at < 130, "branch overtakes at block {overtakes_at}; the test needs more than 3 batches");

    let (dir_v, dir_p) = (temp_dir("count-victim"), temp_dir("count-peer"));
    write_log(&dir_v, &params, &light);
    write_log(&dir_p, &params, &heavy);
    let peer = start(&params, |c| c.data_dir = Some(dir_p.clone()));
    let target = peer.status().unwrap();
    assert_eq!(target.height, 140);
    let victim = start(&params, |c| {
        c.data_dir = Some(dir_v.clone());
        c.peers = vec![peer.p2p_addr.unwrap().into()];
    });
    assert_eq!(victim.status().unwrap().tip, light[5].hash());
    let began = Instant::now();
    wait_for("the victim to reorganise onto the 140-block branch", Duration::from_secs(15), || {
        victim.status().unwrap().tip == target.tip
    });
    println!("5-batch reorganisation (by count, overtaking at block {overtakes_at}) completed in {:?}", began.elapsed());
    assert_eq!(victim.status().unwrap().peers, 1);
    victim.stop();
    peer.stop();
}

/// L (start-up replay), REGRESSION. A block file whose records are not in
/// parent-first order (possible after a failed write was retried later) is
/// still loaded completely: blocks whose parent appears later are retried.
#[test]
fn regression_startup_replay_handles_blocks_stored_out_of_order() {
    let params = fast_params();
    let mut chain = Chain::new(params.clone()).unwrap();
    let blocks: Vec<Block> = (0..40).map(|_| mine_on(&mut chain, Address([0xaa; 32]), unix_now() - 600)).collect();
    let dir = temp_dir("replay-order");
    let mut shuffled: Vec<Block> = blocks.iter().rev().cloned().collect();
    shuffled.swap(3, 30);
    write_log(&dir, &params, &shuffled);
    let n = start(&params, |c| {
        c.data_dir = Some(dir.clone());
        c.listen = None;
    });
    let status = n.status().unwrap();
    assert_eq!((status.height, status.tip), (40, blocks[39].hash()));
    n.stop();
}

// ------------------------------------------------------------ transactions

/// M3, REGRESSION. The bug: a peer was disconnected for relaying a
/// transaction whose signature did not verify against the RECEIVER's view of
/// the account key, and that view depends on the receiver's mempool. One
/// funded account could therefore make two honest nodes cut their connection:
/// give node 1 a key rotation (nonce n) and node 2 a conflicting transfer
/// (nonce n), then give node 1 a transaction at nonce n+1 signed with the new
/// key. Node 1 accepts and relays it; node 2 checks it against the old key.
///
/// Now asserted: after exactly that sequence the two nodes stay connected
/// (node 2 simply does not take the transaction). And so the test cannot pass
/// merely because nothing is penalised any more, a transaction that is
/// invalid in EVERY state (a revealed key whose signature does not verify)
/// still costs its relayer the connection.
#[test]
fn regression_conflicting_mempools_do_not_disconnect_honest_nodes() {
    let old = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let new = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let other = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let addr = old.public_key().unwrap().address();
    let other_addr = other.public_key().unwrap().address();
    let bob = Address([0x22; 32]);
    let mut params = fast_params();
    params.alloc = vec![(addr, 100 * COIN), (other_addr, 100 * COIN)];
    let fee = 100_000;
    let rotation = Tx::rotate_key(params.chain_id, &old, addr, 0, fee, &new, true).unwrap();
    let conflicting = Tx::transfer(params.chain_id, &old, addr, 0, fee, bob, COIN, true).unwrap();
    let follow_up = Tx::transfer(params.chain_id, &new, addr, 1, fee, bob, COIN, false).unwrap();

    let n2 = start(&params, |_| {});
    n2.submit_tx(conflicting).unwrap();
    let n1 = start(&params, |c| c.peers = vec![n2.p2p_addr.unwrap().into()]);
    n1.submit_tx(rotation).unwrap();
    wait_for("the nodes to connect", Duration::from_secs(10), || {
        n1.status().unwrap().peers == 1 && n2.status().unwrap().peers == 1
    });
    assert_eq!(n1.status().unwrap().mempool_txs, 1);
    assert_eq!(n2.status().unwrap().mempool_txs, 1);

    // Valid for node 1, which relays it as any honest node would.
    n1.submit_tx(follow_up).unwrap();
    assert_eq!(n1.status().unwrap().mempool_txs, 2);
    let start_at = Instant::now();
    while start_at.elapsed() < Duration::from_secs(4) {
        assert_eq!(n2.status().unwrap().peers, 1, "node 2 dropped its honest peer over a state-dependent signature failure");
        assert_eq!(n1.status().unwrap().peers, 1, "node 1 lost its honest peer");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(n2.status().unwrap().mempool_txs, 1, "node 2 cannot use the follow-up, and keeps what it had");

    // Control: a provably invalid transaction is still penalised.
    let mut bad = Tx::transfer(params.chain_id, &other, other_addr, 0, fee, bob, COIN, true).unwrap();
    bad.signature[10] ^= 1;
    let mut p = Peer::connect(n2.p2p_addr.unwrap(), &params);
    wait_for("the hand-driven peer to be admitted", Duration::from_secs(5), || n2.status().unwrap().peers == 2);
    assert!(p.send(&Message::NewTx { tx: bad }));
    assert!(p.closed_within(Duration::from_secs(5)), "a transaction with a revealed key and a bad signature went unpunished");
    wait_for("only the honest peer to remain", Duration::from_secs(3), || n2.status().unwrap().peers == 1);
    n1.stop();
    n2.stop();
}

/// A first-transaction "rotation" to the key the account already has: the
/// signature is valid, and the transaction then fails `RotationToSameKey`.
/// It can never be mined and never pays a fee.
fn never_mineable_rotation(params: &ChainParams, key: &SecretKey) -> Tx {
    let public = key.public_key().unwrap();
    let body = TxBody {
        chain_id: params.chain_id,
        from: public.address(),
        nonce: 0,
        fee: 10 * COIN,
        valid_until: None,
        action: TxAction::RotateKey { new_key: public.clone().into() },
    };
    let signature = key.sign(Domain::Transaction, body.signing_bytes()).unwrap();
    Tx { body, auth_key: Some(public.into()), signature, rotation_proof: Vec::new() }
}

/// Sends `txs` as `NewTx` and returns how long the node's event loop took to work through them.
fn time_burst(p: &mut Peer, txs: &[Tx]) -> Duration {
    let t = Instant::now();
    for tx in txs {
        assert!(p.send(&Message::NewTx { tx: tx.clone() }));
    }
    assert!(p.send(&Message::Ping));
    p.expect("pong after the burst", |m| matches!(m, Message::Pong).then_some(()));
    t.elapsed()
}

/// What the node spends on one copy of the transaction when nothing is cached.
fn local_verify_cost(tx: &Tx, count: u32) -> Duration {
    let key = tx.auth_key.as_ref().unwrap();
    let signed = tx.body.signing_bytes();
    let t = Instant::now();
    for _ in 0..count {
        assert!(key.verify(Domain::Transaction, &signed, &tx.signature));
    }
    t.elapsed()
}

/// A network whose only block registers the key of one SLH-DSA account (the
/// costliest scheme to verify), and a node that has loaded it.
struct Registered {
    params: ChainParams,
    key: SecretKey,
    account: Address,
    victim: NodeHandle,
}

fn node_with_registered_slh_account(name: &str, configure: impl FnOnce(&mut NodeConfig)) -> Registered {
    let key = SecretKey::generate(Scheme::SlhDsaShake256s).unwrap();
    let account = key.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = vec![(account, 100 * COIN)];
    let mut chain = Chain::new(params.clone()).unwrap();
    let first = Tx::transfer(params.chain_id, &key, account, 0, COIN, Address([0x22; 32]), COIN, true).unwrap();
    let block = mine_with_txs(&mut chain, vec![first], Address([0xaa; 32]), unix_now() - 600);
    let dir = temp_dir(name);
    write_log(&dir, &params, &[block]);
    let victim = start(&params, |c| {
        c.data_dir = Some(dir.clone());
        configure(c);
    });
    assert_eq!(victim.status().unwrap().height, 1);
    Registered { params, key, account, victim }
}

/// A transfer "from" `account` at nonce 1 with bytes nobody signed. Anyone can
/// build these; no key is involved. Different `n` gives a different witness.
fn forged_transfer(params: &ChainParams, account: Address, n: u32) -> Tx {
    let body = TxBody {
        chain_id: params.chain_id,
        from: account,
        nonce: 1,
        fee: COIN,
        valid_until: None,
        action: TxAction::Transfer { to: Address([0x33; 32]), amount: 1, memo: Vec::new() },
    };
    let mut signature = vec![0x5au8; Scheme::SlhDsaShake256s.signature_len()];
    signature[..4].copy_from_slice(&n.to_be_bytes());
    Tx { body, auth_key: None, signature, rotation_proof: Vec::new() }
}

/// What `count` signature verifications for that account cost when nothing is cached.
fn forged_verify_cost(key: &SecretKey, tx: &Tx, count: u32) -> Duration {
    let public = key.public_key().unwrap();
    let t = Instant::now();
    for _ in 0..count {
        assert!(!sig::verify(&public, Domain::Transaction, tx.body.signing_bytes(), &tx.signature));
    }
    t.elapsed()
}

/// L (rejected-transaction cache), REGRESSION. The bug: a transaction that
/// cost a signature verification to reject cost one again EVERY time it was
/// re-sent, with no memory of the failure.
///
/// (Round 2: the original example, a rotation to the key the transaction
/// itself reveals, is now refused before any signature work and its sender
/// dropped - see the next test. The replay is therefore made with a rejection
/// that is stable but cannot be blamed on the sender: a signature that does
/// not verify against the account's registered key.)
///
/// Now asserted: 150 replays of one such transaction are worked through in a
/// small fraction of the time 150 verifications take, and, being remembered,
/// count once against the sender's bad-signature budget, so it stays connected.
#[test]
fn regression_replaying_a_rejected_transaction_is_not_verified_again() {
    let Registered { params, key, account, victim } = node_with_registered_slh_account("replay-cache", |_| {});
    let tx = forged_transfer(&params, account, 0);
    let count = 150u32; // within the 200 messages/second allowance
    let uncached = forged_verify_cost(&key, &tx, count);

    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    let replays = time_burst(&mut p, &vec![tx; count as usize]);
    println!("{count} replays took the node {replays:?}; {count} verifications take {uncached:?}");
    assert!(replays < uncached / 4, "replays cost {replays:?}, about what {count} fresh verifications cost ({uncached:?})");
    let status = victim.status().unwrap();
    assert_eq!((status.peers, status.mempool_txs), (1, 0));
    victim.stop();
}

/// L (rejected-transaction cache), REGRESSION for the round-1 finding. The
/// problem: `apply_tx` returned `RotationToSameKey` only AFTER verifying the
/// signature and before looking at the rotation proof, so one valid signature
/// with 150 different (unchecked) proofs cost 150 verifications, defeated the
/// witness-hash cache, and went unpunished.
///
/// Now asserted:
/// * with a revealed key (invalid in every state) the first such transaction
///   costs its sender the connection;
/// * with a registered key (not provably the sender's fault) 150 variants,
///   differing in proof and signature bytes, are refused without any
///   signature verification: they take a small fraction of what 150
///   verifications take, and the sender is not penalised.
#[test]
fn regression_pointless_rotation_is_refused_before_any_signature_work() {
    // Revealed key.
    let fresh = SecretKey::generate(Scheme::SlhDsaShake256s).unwrap();
    let mut params = fast_params();
    params.alloc = vec![(fresh.public_key().unwrap().address(), 100 * COIN)];
    let revealed = never_mineable_rotation(&params, &fresh);
    let victim = start(&params, |_| {});
    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    assert!(p.send(&Message::NewTx { tx: revealed }));
    assert!(p.closed_within(Duration::from_secs(5)), "a rotation to the revealed key itself went unpunished");
    victim.stop();

    // Registered key.
    let Registered { params, key, account, victim } = node_with_registered_slh_account("same-key", |_| {});
    let count = 150u32;
    let uncached = forged_verify_cost(&key, &forged_transfer(&params, account, 0), count);
    let variants: Vec<Tx> = (0..count)
        .map(|i| {
            let mut v = forged_transfer(&params, account, i);
            v.body.action = TxAction::RotateKey { new_key: key.public_key().unwrap().into() };
            v.rotation_proof = i.to_be_bytes().to_vec();
            v
        })
        .collect();
    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    let busy = time_burst(&mut p, &variants);
    println!("{count} pointless rotations took the node {busy:?}; {count} verifications take {uncached:?}");
    assert!(busy < uncached / 4, "pointless rotations still cost a signature verification each: {busy:?} vs {uncached:?}");
    let status = victim.status().unwrap();
    assert_eq!((status.peers, status.mempool_txs), (1, 0));
    victim.stop();
}

/// A4 (round-2 finding), REGRESSION. The problem: a VALID transaction that
/// did not fit a full pool was fully verified (signature included) on every
/// replay, because a `Full` rejection was neither remembered nor counted.
///
/// Now asserted: `MempoolError::Full`/`TooManyPending` are remembered by
/// witness hash until the tip changes, so 150 replays against a full pool
/// cost a small fraction of 150 verifications; the sender stays connected and
/// the pool is unchanged.
#[test]
fn regression_replays_against_a_full_pool_are_not_verified_again() {
    let rich = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let rich_addr = rich.public_key().unwrap().address();
    let slow = SecretKey::generate(Scheme::SlhDsaShake256s).unwrap();
    let slow_addr = slow.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = vec![(rich_addr, 100 * COIN), (slow_addr, 100 * COIN)];
    let occupant = Tx::transfer(params.chain_id, &rich, rich_addr, 0, 10 * COIN, Address([0x22; 32]), COIN, true).unwrap();
    let replayed = Tx::transfer(params.chain_id, &slow, slow_addr, 0, 100_000, Address([0x22; 32]), COIN, true).unwrap();
    // A pool the replayed transaction fits into on its own, but not next to the better-paying occupant.
    let victim = start(&params, |c| c.mempool_bytes = replayed.encoded_len() + 1000);
    victim.submit_tx(occupant).unwrap();
    let refusal = victim.submit_tx(replayed.clone()).unwrap_err();
    assert!(refusal.contains("pool is full"), "{refusal}");

    let count = 150u32;
    let uncached = local_verify_cost(&replayed, count);
    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    let busy = time_burst(&mut p, &vec![replayed; count as usize]);
    println!("{count} replays against a full pool took the node {busy:?}; {count} verifications take {uncached:?}");
    assert!(busy < uncached / 4, "replays against a full pool were verified again: {busy:?} vs {uncached:?}");
    let status = victim.status().unwrap();
    assert_eq!((status.peers, status.mempool_txs), (1, 1));
    victim.stop();
}

/// N2 / A1 / A2, REGRESSION. History: after the M3 fix, transactions naming
/// an account with a registered key and carrying random bytes as the
/// signature each cost a full verification with no consequence (N2); the
/// first budget counted per connection and disconnected at 21, which let 21
/// accounts split honest nodes (A1) and was reset by reconnecting (A2).
///
/// Now asserted (budget per source address, never a disconnect):
/// * of 150 such transactions only about 20 are verified: the burst costs a
///   fraction of 150 verifications, and the sender stays connected;
/// * a second connection from the same address gets no fresh budget: 150 more
///   cost next to nothing;
/// * a provably invalid transaction still costs its sender the connection.
#[test]
fn regression_garbage_signatures_stop_being_verified_after_a_small_budget_per_source() {
    let Registered { params, key, account, victim } = node_with_registered_slh_account("garbage-sigs", |_| {});
    let count = 150u32;
    let uncached = forged_verify_cost(&key, &forged_transfer(&params, account, 0), count);

    let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
    let first: Vec<Tx> = (0..count).map(|n| forged_transfer(&params, account, n)).collect();
    let busy = time_burst(&mut p, &first);
    println!("{count} garbage signatures took the node {busy:?}; {count} verifications take {uncached:?}");
    assert!(busy < uncached / 3, "more than the budget of 20 was verified: {busy:?} vs {uncached:?}");
    assert_eq!(victim.status().unwrap().peers, 1, "a state-dependent signature failure must never disconnect");

    std::thread::sleep(Duration::from_millis(1100)); // stay inside the 200 messages/second allowance
    let mut again = Peer::connect(victim.p2p_addr.unwrap(), &params);
    let second: Vec<Tx> = (count..2 * count).map(|n| forged_transfer(&params, account, n)).collect();
    let busy = time_burst(&mut again, &second);
    println!("{count} more over a new connection took {busy:?}");
    assert!(busy < uncached / 8, "a second connection from the same address got a fresh budget: {busy:?} vs {uncached:?}");
    assert_eq!(victim.status().unwrap().peers, 2);

    // Provably invalid in every state (a zero-amount transfer is rejected before
    // balance, key or signature are even looked at), so the sender is still dropped.
    let stranger = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let from = stranger.public_key().unwrap().address();
    let bad = Tx::transfer(params.chain_id, &stranger, from, 0, 100_000, Address([0x22; 32]), 0, true).unwrap();
    assert!(again.send(&Message::NewTx { tx: bad }));
    assert!(again.closed_within(Duration::from_secs(5)), "a provably invalid transaction went unpunished");
    victim.stop();
}

/// Twenty-five funded accounts, with a key rotation for each pending at node
/// 1 and a conflicting transfer for each pending at node 2, plus one "third
/// party" account whose key is already registered on chain. The set-up a
/// single honest node would relay that another counts as bad signatures.
struct Conflicted {
    params: ChainParams,
    keys: Vec<(SecretKey, SecretKey, Address)>,
    third: SecretKey,
    third_addr: Address,
    n1: NodeHandle,
    n2: NodeHandle,
}

fn nodes_with_conflicting_mempools(name: &str) -> Conflicted {
    let bob = Address([0x22; 32]);
    let fee = 100_000;
    let keys: Vec<(SecretKey, SecretKey, Address)> = (0..25)
        .map(|_| {
            let old = SecretKey::generate(Scheme::MlDsa65).unwrap();
            let addr = old.public_key().unwrap().address();
            (old, SecretKey::generate(Scheme::MlDsa65).unwrap(), addr)
        })
        .collect();
    let third = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let third_addr = third.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = keys.iter().map(|(_, _, addr)| (*addr, 100 * COIN)).chain([(third_addr, 100 * COIN)]).collect();
    let mut chain = Chain::new(params.clone()).unwrap();
    let first = Tx::transfer(params.chain_id, &third, third_addr, 0, fee, bob, COIN, true).unwrap();
    let block = mine_with_txs(&mut chain, vec![first], Address([0xaa; 32]), unix_now() - 600);
    let (d1, d2) = (temp_dir(&format!("{name}-1")), temp_dir(&format!("{name}-2")));
    write_log(&d1, &params, &[block.clone()]);
    write_log(&d2, &params, &[block]);

    let n2 = start(&params, |c| c.data_dir = Some(d2.clone()));
    for (old, _, addr) in &keys {
        n2.submit_tx(Tx::transfer(params.chain_id, old, *addr, 0, fee, bob, COIN, true).unwrap()).unwrap();
    }
    let n1 = start(&params, |c| {
        c.data_dir = Some(d1.clone());
        c.peers = vec![n2.p2p_addr.unwrap().into()];
    });
    for (old, new, addr) in &keys {
        n1.submit_tx(Tx::rotate_key(params.chain_id, old, *addr, 0, fee, new, true).unwrap()).unwrap();
    }
    wait_for("the nodes to connect", Duration::from_secs(10), || {
        n1.status().unwrap().peers == 1 && n2.status().unwrap().peers == 1
    });
    Conflicted { params, keys, third, third_addr, n1, n2 }
}

/// A1 (round-2 finding), REGRESSION. The problem: the first budget
/// disconnected, and what it counted is exactly what an honest node relays
/// when two nodes hold conflicting pending transactions, so 21 funded
/// accounts made two honest nodes cut their connection (M3 again).
///
/// Now asserted: with 25 accounts set up that way and node 1 relaying a
/// follow-up for each (valid for node 1, a bad signature against node 2's
/// view), the two nodes stay connected.
#[test]
fn regression_many_conflicting_accounts_do_not_disconnect_honest_nodes() {
    let Conflicted { params, keys, n1, n2, .. } = nodes_with_conflicting_mempools("conflict-25");
    for (_, new, addr) in &keys {
        n1.submit_tx(Tx::transfer(params.chain_id, new, *addr, 1, 100_000, Address([0x22; 32]), COIN, false).unwrap()).unwrap();
    }
    assert_eq!(n1.status().unwrap().mempool_txs, 50);
    let start_at = Instant::now();
    while start_at.elapsed() < Duration::from_secs(4) {
        assert_eq!(n2.status().unwrap().peers, 1, "node 2 dropped its honest peer");
        assert_eq!(n1.status().unwrap().peers, 1, "node 1 lost its honest peer");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(n2.status().unwrap().mempool_txs, 25);
    n1.stop();
    n2.stop();
}

/// Regression (was a finding against an intermediate fix). The budget for
/// signature failures that cannot be blamed on the relaying peer used to be
/// counted per source only: once node 1 had relayed 21 transactions that node
/// 2 could not verify (because the two nodes held conflicting pending
/// transactions for those accounts), node 2 ignored every key-less transaction
/// from node 1 for the rest of the minute, including those of uninvolved
/// accounts. The budget is now counted per source AND sending account (with a
/// much higher ceiling per source), so failures about some accounts do not
/// silence others.
///
/// Asserts that a third party's transaction relayed by node 1 after 25
/// accounts' worth of such failures still reaches node 2, and that the two
/// nodes stay connected.
#[test]
fn regression_signature_failures_for_some_accounts_do_not_silence_other_accounts() {
    let Conflicted { params, keys, third, third_addr, n1, n2 } = nodes_with_conflicting_mempools("conflict-deaf");
    let bob = Address([0x22; 32]);
    // Before: the third party's transaction travels from node 1 to node 2.
    n1.submit_tx(Tx::transfer(params.chain_id, &third, third_addr, 1, 100_000, bob, COIN, false).unwrap()).unwrap();
    wait_for("an ordinary transaction to be relayed", Duration::from_secs(5), || n2.status().unwrap().mempool_txs == 26);

    // Node 1 relays 25 follow-ups that node 2 cannot verify (it holds a conflicting transaction for each account).
    for (_, new, addr) in &keys {
        n1.submit_tx(Tx::transfer(params.chain_id, new, *addr, 1, 100_000, bob, COIN, false).unwrap()).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(n2.status().unwrap().mempool_txs, 26, "node 2 must not accept what it cannot verify");

    // After: the third party's next transaction is relayed by node 1 and accepted by node 2.
    n1.submit_tx(Tx::transfer(params.chain_id, &third, third_addr, 2, 100_000, bob, COIN, false).unwrap()).unwrap();
    assert_eq!(n1.status().unwrap().mempool_txs, 25 + 25 + 2);
    wait_for("the third party's transaction to reach node 2", Duration::from_secs(5), || n2.status().unwrap().mempool_txs == 27);
    assert_eq!(n2.status().unwrap().peers, 1, "the nodes stay connected");
    assert_eq!(n1.status().unwrap().peers, 1);
    n1.stop();
    n2.stop();
}

// ------------------------------------------------------------ rpc

fn read_response(s: &mut TcpStream) -> Option<String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    if out.is_empty() { None } else { Some(String::from_utf8_lossy(&out).into_owned()) }
}

/// Sends one raw request and returns the whole response, if any arrives within `wait`.
fn http(addr: SocketAddr, request: &[u8], wait: Duration) -> Option<String> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(wait)).ok()?;
    s.write_all(request).ok()?;
    read_response(&mut s)
}

fn http_code(response: &Option<String>) -> Option<u16> {
    response.as_ref()?.split_whitespace().nth(1)?.parse().ok()
}

/// The RPC server only answers requests whose `Host` is an IP address or `localhost`.
fn http_get_status(addr: SocketAddr, wait: Duration) -> Option<String> {
    http(addr, b"GET /status HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n", wait)
}

fn rpc_node(params: &ChainParams) -> (NodeHandle, SocketAddr, std::thread::JoinHandle<()>) {
    let n = start(params, |c| c.listen = None);
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, thread) = eonproof::rpc::serve("127.0.0.1:0".parse().unwrap(), n.client(), stop).unwrap();
    (n, addr, thread)
}

/// M2, REGRESSION. The bug: the HTTP loop read request bodies on its single
/// thread with no timeout, so ONE connection that announced a body and never
/// sent it blocked every other RPC user until it went away.
///
/// Now asserted, with 20 such connections instead of one (half of them
/// dripping a byte every second, which defeated per-read timeouts): other
/// clients are answered immediately throughout, and every stalled request is
/// ended by the server with 408 at the absolute 10 s deadline.
#[test]
fn regression_rpc_is_not_stalled_by_bodies_that_never_arrive() {
    let params = fast_params();
    let (n, addr, _thread) = rpc_node(&params);
    assert_eq!(http_code(&http_get_status(addr, Duration::from_secs(5))), Some(200));

    let began = Instant::now();
    let mut slow: Vec<TcpStream> = (0..20)
        .map(|_| {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(b"POST /tx HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000\r\n\r\n").unwrap();
            s
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    while began.elapsed() < Duration::from_secs(8) {
        let asked = Instant::now();
        let response = http_get_status(addr, Duration::from_secs(4));
        assert_eq!(http_code(&response), Some(200), "RPC did not answer while request bodies were pending");
        assert!(asked.elapsed() < Duration::from_secs(1), "RPC answer was delayed by {:?}", asked.elapsed());
        for s in slow.iter_mut().take(10) {
            let _ = s.write_all(b"a");
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    // Each stalled request is answered 408 and closed at the deadline, dripped or not.
    for (i, s) in slow.iter_mut().enumerate() {
        s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        let response = read_response(s);
        assert_eq!(http_code(&response), Some(408), "stalled request {i} was not timed out: {response:?}");
    }
    let ended = began.elapsed();
    assert!(ended > Duration::from_secs(9) && ended < Duration::from_secs(13), "stalled requests ended after {ended:?}, expected ~10 s");
    assert_eq!(http_code(&http_get_status(addr, Duration::from_secs(5))), Some(200));
    n.stop();
}

/// M1, REGRESSION. The bug: a request with an absurd Content-Length killed
/// the HTTP thread (tiny_http discarded the unread body with
/// `vec![0; content_length]`: capacity overflow; an abort of the whole node
/// in release builds, which use `panic = "abort"`).
///
/// Now asserted: the same request, and several other oversized or malformed
/// lengths, are answered at once with 413 (or 400) although no body is ever
/// sent, the HTTP thread is still running, and RPC keeps answering.
#[test]
fn regression_rpc_rejects_oversized_content_length_without_reading_it() {
    let params = fast_params();
    let (n, addr, thread) = rpc_node(&params);
    assert_eq!(http_code(&http_get_status(addr, Duration::from_secs(5))), Some(200));
    let max_body = 2 * params.max_tx_bytes as u64 + 64;

    let cases: [(String, u16); 6] = [
        ("18446744073709551615".to_string(), 413), // the original attack: u64::MAX
        ("9223372036854775808".to_string(), 413),
        ("4294967296".to_string(), 413),
        ((max_body + 1).to_string(), 413), // one byte over the limit
        ("18446744073709551616".to_string(), 400), // does not fit in 64 bits
        ("-1".to_string(), 400),
    ];
    for (length, expected) in &cases {
        let request = format!("POST /tx HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {length}\r\n\r\n");
        let asked = Instant::now();
        let response = http(addr, request.as_bytes(), Duration::from_secs(5));
        assert_eq!(http_code(&response), Some(*expected), "Content-Length {length}: {response:?}");
        assert!(asked.elapsed() < Duration::from_secs(2), "Content-Length {length} was only refused after {:?}", asked.elapsed());
        assert!(!thread.is_finished(), "the HTTP thread died on Content-Length {length}");
    }
    // Chunked bodies have no declared length at all and are refused too.
    let chunked = http(addr, b"POST /tx HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n", Duration::from_secs(5));
    assert_eq!(http_code(&chunked), Some(400));
    // A header section that never ends is cut off as well.
    let endless = format!("GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {}", "a".repeat(64 * 1024));
    let response = http(addr, endless.as_bytes(), Duration::from_secs(5));
    assert!(matches!(http_code(&response), Some(431) | None), "an endless header was accepted: {response:?}");

    assert!(!thread.is_finished());
    assert_eq!(http_code(&http_get_status(addr, Duration::from_secs(5))), Some(200), "RPC is still serving");
    assert!(n.status().is_ok());
    n.stop();
}

/// N4 (round-1 finding), REGRESSION. The problem: the reworked HTTP server
/// capped connections at 32 and closed the 33rd, so 32 idle sockets (renewed
/// every 10 s) locked every other client out.
///
/// Now asserted: with 32 idle connections open, and then with 100 more opened
/// on top, every request is still answered at once (rather than the client
/// being refused), because the server makes room by closing an existing idle
/// connection. The earliest idle connections are the ones closed.
#[test]
fn regression_rpc_idle_connections_do_not_lock_out_other_clients() {
    let params = fast_params();
    let (n, addr, _thread) = rpc_node(&params);
    assert_eq!(http_code(&http_get_status(addr, Duration::from_secs(5))), Some(200));
    let mut idle: Vec<TcpStream> = (0..32).map(|_| TcpStream::connect(addr).unwrap()).collect();
    for s in &idle {
        s.set_nonblocking(true).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    for attempt in 0..5 {
        let asked = Instant::now();
        let response = http_get_status(addr, Duration::from_secs(2));
        assert_eq!(http_code(&response), Some(200), "attempt {attempt} was refused because 32 idle connections exist");
        assert!(asked.elapsed() < Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(100));
    }
    // Serving the requests meant closing idle connections to make room, oldest first.
    std::thread::sleep(Duration::from_millis(200));
    let closed: Vec<bool> = idle.iter().map(is_closed).collect();
    let n_closed = closed.iter().filter(|c| **c).count();
    assert!(n_closed >= 1, "no idle connection was evicted, so the requests cannot have been served past a full table");
    assert!(closed[..n_closed].iter().all(|c| *c), "the connections closed were not the oldest ones");

    idle.extend((0..100).map(|_| TcpStream::connect(addr).unwrap()));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(http_code(&http_get_status(addr, Duration::from_secs(2))), Some(200), "a client was refused behind 132 idle connections");
    drop(idle);
    n.stop();
}

/// M6 (round-1 finding), REGRESSION at the HTTP layer. The problem: `POST
/// /tx` answered 422 for EVERY error from the node, including "the node did
/// not answer", which is an unknown outcome (the request may still be
/// processed); the command-line client reads every 4xx as "rejected, nothing
/// happened".
///
/// Now asserted: a genuine rejection is 422; when the node gives no answer
/// (here: it has stopped; a 30 s stall takes the same `SubmitError::NoAnswer`
/// path) both `GET /status` and `POST /tx` answer 503. What the command-line
/// client makes of 422 and 503 is checked in the next test.
#[test]
fn regression_rpc_reports_no_answer_as_503_not_as_a_rejection() {
    let key = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let addr_of_key = key.public_key().unwrap().address();
    let mut params = fast_params();
    params.alloc = vec![(addr_of_key, 100 * COIN)];
    let (n, addr, _thread) = rpc_node(&params);
    let post = |tx: &Tx| {
        let body = eonproof::rpc::tx_to_hex(tx);
        let request = format!("POST /tx HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        http(addr, request.as_bytes(), Duration::from_secs(40))
    };
    // A genuine rejection (wrong nonce) is 422.
    let wrong_nonce = Tx::transfer(params.chain_id, &key, addr_of_key, 7, 100_000, Address([0x22; 32]), COIN, true).unwrap();
    assert_eq!(http_code(&post(&wrong_nonce)), Some(422));
    let client = n.client();
    assert!(matches!(client.submit(wrong_nonce), Err(eonproof::node::SubmitError::Rejected(_))));

    n.stop();
    assert_eq!(http_code(&http_get_status(addr, Duration::from_secs(5))), Some(503));
    let valid = Tx::transfer(params.chain_id, &key, addr_of_key, 0, 100_000, Address([0x22; 32]), COIN, true).unwrap();
    let response = post(&valid);
    assert_eq!(http_code(&response), Some(503), "no answer from the node was reported as something else: {response:?}");
    assert!(matches!(client.submit(valid), Err(eonproof::node::SubmitError::NoAnswer(_))));
}

/// A stand-in for a node's HTTP interface that answers the wallet's
/// preparatory GETs normally and every `POST /tx` with `tx_status`.
fn fake_rpc(params: &ChainParams, tx_status: u16) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let chain_id = params.chain_id;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            // Read the head, then as much body as it declares.
            let mut data = Vec::new();
            let mut buf = [0u8; 8192];
            let complete = |data: &[u8]| {
                let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
                let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                let length: usize =
                    head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                data.len() >= end + 4 + length
            };
            while !complete(&data) {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => data.extend_from_slice(&buf[..n]),
                }
            }
            let request = String::from_utf8_lossy(&data).into_owned();
            let (status, body) = if request.starts_with("GET /status") {
                (200, serde_json::json!({ "chain_id": chain_id, "min_fee_per_byte": 1, "genesis": "" }))
            } else if request.starts_with("GET /account/") {
                (200, serde_json::json!({ "balance": 100 * COIN, "nonce": 0, "next_nonce": 0, "key_scheme": null, "key_known": false }))
            } else if tx_status == 200 {
                (200, serde_json::json!({ "id": "00" }))
            } else {
                (tx_status, serde_json::json!({ "error": "simulated answer" }))
            };
            let body = body.to_string();
            let _ = stream.write_all(format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    addr
}

fn eonproof_cli(args: &[&str], password: &str) -> (bool, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_eonproof")).args(args).env("EONPROOF_PASSWORD", password).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// M6, REGRESSION end to end, through the real `eonproof` binary. The bug:
/// `rotate` and `send` treated every failure of the final request alike, so
/// after an answer that left the outcome open the user was told the new
/// wallet file was unused (delete it and the account is lost if the rotation
/// did go through) or was invited to re-send a payment.
///
/// Now asserted, against a stand-in node that answers `POST /tx` with a
/// chosen status:
/// * 422 (rejected): `rotate` says the rotation was not submitted and the
///   new file is unused;
/// * 503 (no answer): `rotate` says the outcome is NOT known and to keep both
///   files; `send` says not to retry blindly;
/// * no node at all: reported as not sent.
/// In every case the new wallet file was written before the request was made.
#[test]
fn regression_cli_distinguishes_rejected_from_unknown_outcome() {
    use eonproof::wallet::{MIN_KDF_ITERATIONS, Wallet};
    let params = fast_params();
    let dir = temp_dir("cli-outcomes");
    let wallet = dir.join("w.json");
    Wallet::generate(Scheme::MlDsa65).unwrap().save_new(&wallet, "pw", MIN_KDF_ITERATIONS).unwrap();
    let wallet = wallet.to_str().unwrap();
    let rotate = |rpc: SocketAddr, out: &str| {
        let out = dir.join(out);
        let result = eonproof_cli(&["rotate", "--wallet", wallet, "--out", out.to_str().unwrap(), "--rpc", &rpc.to_string()], "pw");
        (result, out.exists())
    };

    let ((ok, _, err), new_file) = rotate(fake_rpc(&params, 422), "rejected.json");
    assert!(!ok && new_file);
    assert!(err.contains("was not submitted") && err.contains("is unused"), "after a rejection: {err}");
    assert!(!err.contains("NOT known"), "{err}");

    let ((ok, _, err), new_file) = rotate(fake_rpc(&params, 503), "unknown.json");
    assert!(!ok && new_file);
    assert!(err.contains("NOT known") && err.contains("KEEP BOTH"), "after no answer: {err}");
    assert!(!err.contains("is unused"), "an unknown outcome was reported as if nothing had happened: {err}");

    let ((ok, out, _), new_file) = rotate(fake_rpc(&params, 200), "accepted.json");
    assert!(ok && new_file && out.contains("Keep BOTH"), "{out}");

    let to = Address([0x22; 32]).to_string();
    let send = |rpc: SocketAddr| eonproof_cli(&["send", "--wallet", wallet, "--to", &to, "--amount", "1", "--rpc", &rpc.to_string()], "pw");
    let (ok, _, err) = send(fake_rpc(&params, 503));
    assert!(!ok && err.contains("not known whether the payment was accepted") && err.contains("Do NOT simply retry"), "{err}");
    let (ok, _, err) = send(fake_rpc(&params, 422));
    assert!(!ok && err.contains("simulated answer") && !err.contains("not known"), "{err}");

    // Nothing listening: the request was never sent.
    let nowhere = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let (ok, _, err) = send(nowhere);
    assert!(!ok && err.contains("cannot reach a node"), "{err}");
}

// ------------------------------------------------------------ threads

/// SOUND since the 06:12 revision of node.rs (run alone, it is heavy:
/// `cargo test -p eonproof --test audit_node -- --ignored idle_connection`).
///
/// Against the revision this audit started from, the same flood made
/// `thread::spawn` panic inside the accept loop ("failed to spawn thread:
/// Resource temporarily unavailable" after ~4,100 idle connections on this
/// host), which killed the listener, and would abort the whole node in release
/// builds (`panic = "abort"`). The per-address and global caps on connections
/// that are still handshaking now prevent that from a single address.
#[test]
#[ignore]
fn sound_idle_connection_flood_from_one_address_does_not_kill_the_listener() {
    let params = fast_params();
    let a = start(&params, |_| {});
    let addr = a.p2p_addr.unwrap();
    let mut held = Vec::new();
    for i in 0..6000 {
        match TcpStream::connect(addr) {
            Ok(s) => held.push(s),
            Err(_) => break,
        }
        if i % 200 == 0 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    println!("opened {} idle connections", held.len());
    std::thread::sleep(Duration::from_secs(20));
    drop(held);
    std::thread::sleep(Duration::from_secs(2));
    let id = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    transport::handshake(stream.try_clone().unwrap(), stream, Role::Initiator, &id, &genesis_hash(&params)).unwrap();
    a.stop();
}

/// True if the node has closed this (non-blocking) connection.
fn is_closed(s: &TcpStream) -> bool {
    let mut b = [0u8; 1];
    match s.peek(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
        Err(_) => true,
    }
}

/// M5, REGRESSION. The bug: the handshake timeout was per read, so 16
/// connections from one address, each dripping a byte every few seconds, held
/// every pending-handshake slot of that address indefinitely.
///
/// Round 2: a full pending table no longer refuses newcomers; it closes its
/// oldest unfinished handshake to make room. So now asserted: while the same
/// 16 connections keep dripping, an honest handshake from the same address
/// succeeds at every attempt, and the dripping connections are all closed by
/// the node by the 10 s deadline. Also checked: the caps themselves (8
/// pending per address by default, 64 in total) and that a full global table
/// does not keep an honest handshake out.
///
/// (Round 3 added a per-source connection-rate limit; this test raises it out
/// of the way with `max_connects_per_window`, because here the attacker's
/// connections are few and slow and the property under test is the pending
/// table and the deadline, not the rate limit.)
#[test]
fn regression_dripping_connections_cannot_hold_the_pending_slots() {
    let params = fast_params();
    let a = start(&params, |c| c.max_connects_per_window = 100_000);
    let addr = a.p2p_addr.unwrap();
    let began = Instant::now();
    let held: Vec<TcpStream> = (0..16).map(|_| TcpStream::connect(addr).unwrap()).collect();
    for s in &held {
        s.set_nonblocking(true).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    let open: Vec<bool> = held.iter().map(|s| !is_closed(s)).collect();
    assert_eq!(open.iter().filter(|o| **o).count(), 8, "max_pending_per_ip (8) unfinished handshakes are kept per address");
    assert!(open[8..].iter().all(|o| *o), "the newest are kept; the oldest made room");

    let mut attempts = 0;
    while began.elapsed() < Duration::from_secs(12) {
        for mut s in &held {
            let _ = s.write_all(b"P");
        }
        attempts += 1;
        assert!(
            try_handshake(addr, &params, Duration::from_secs(2)),
            "an honest handshake was kept out by dripping connections {:?} in",
            began.elapsed()
        );
        std::thread::sleep(Duration::from_millis(700));
    }
    assert!(attempts >= 10);
    assert!(held.iter().all(is_closed), "every dripping connection was closed by the node within the handshake deadline");
    assert_eq!(a.status().unwrap().peers, 0);
    a.stop();

    // The global cap: with the per-address cap out of the way, 64 pending handshakes are kept.
    let b = start(&params, |c| {
        c.max_pending_per_ip = 1000;
        c.max_connects_per_window = 100_000;
    });
    let flood: Vec<TcpStream> = (0..80).map(|_| TcpStream::connect(b.p2p_addr.unwrap()).unwrap()).collect();
    for s in &flood {
        s.set_nonblocking(true).unwrap();
    }
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(flood.iter().filter(|s| !is_closed(s)).count(), 64, "MAX_PENDING_INBOUND");
    assert!(try_handshake(b.p2p_addr.unwrap(), &params, Duration::from_secs(2)), "a full global table kept an honest handshake out");
    b.stop();
}

/// A writer that waits before every write, modelling an honest client `delay`
/// away from the node over the network. The handshake makes two writes (the
/// hello, then the authentication record), so the node sees the whole
/// handshake take about twice the delay.
struct Distant {
    inner: TcpStream,
    delay: Duration,
}

impl Write for Distant {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        std::thread::sleep(self.delay);
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn try_distant_handshake(addr: SocketAddr, params: &ChainParams, delay: Duration) -> bool {
    let began = Instant::now();
    match distant_handshake(addr, params, delay, None) {
        Ok(()) => true,
        Err(why) => {
            // Shown only if the test fails: where an attempt was lost, and after how long.
            println!("handshake with {addr} failed after {:?}: {why:?}", began.elapsed());
            false
        }
    }
}

/// Where a handshake attempt was lost.
#[derive(Debug)]
enum Lost {
    /// The connection was never established: the system did not complete it,
    /// so the node never saw this peer and decided nothing about it.
    BeforeTheNode(String),
    /// The node had the connection and it ended without a session.
    AtTheNode(String),
}

fn distant_handshake(addr: SocketAddr, params: &ChainParams, delay: Duration, connect_within: Option<Duration>) -> Result<(), Lost> {
    let stream = match connect_within {
        Some(limit) => TcpStream::connect_timeout(&addr, limit),
        None => TcpStream::connect(addr),
    }
    .map_err(|e| Lost::BeforeTheNode(format!("could not connect: {e}")))?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let id = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let read_half = stream.try_clone().map_err(|e| Lost::BeforeTheNode(format!("could not clone the stream: {e}")))?;
    transport::handshake(read_half, Distant { inner: stream, delay }, Role::Initiator, &id, &genesis_hash(params))
        .map(|_| ())
        .map_err(|e| Lost::AtTheNode(format!("the handshake did not complete: {e:?}")))
}

/// An honest peer as a real one behaves: an attempt the system never
/// completed is made again, for up to `patience`. Anything the node itself
/// does to the connection counts at once, and is never retried.
fn honest_handshake(addr: SocketAddr, params: &ChainParams, delay: Duration, patience: Duration) -> bool {
    let began = Instant::now();
    loop {
        match distant_handshake(addr, params, delay, Some(Duration::from_secs(2))) {
            Ok(()) => return true,
            Err(Lost::BeforeTheNode(why)) if began.elapsed() < patience => {
                println!("attempt to reach {addr} did not get to the node after {:?} ({why}); trying again", began.elapsed());
            }
            Err(lost) => {
                println!("handshake with {addr} failed after {:?}: {lost:?}", began.elapsed());
                return false;
            }
        }
    }
}

/// A background load generator: opens brief connections to `addr` as fast as
/// it can until stopped (keeping only the most recent handful open), from the
/// source the OS picks for `addr`. Returns how many it opened.
fn connection_load(addr: SocketAddr, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        let mut held = std::collections::VecDeque::new();
        let mut opened = 0usize;
        while !stop.load(Ordering::SeqCst) {
            match TcpStream::connect(addr) {
                Ok(s) => {
                    held.push_back(s);
                    opened += 1;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
            if held.len() > 80 {
                held.pop_front();
            }
        }
        opened
    })
}

fn successes(attempts: u32, mut attempt: impl FnMut() -> bool) -> u32 {
    (0..attempts).filter(|_| attempt()).count() as u32
}

/// Starts a node listening on `[::]:0` so that connections from different
/// local addresses count as different sources, and returns the handle and a
/// list of (label, address) the test can reach it on. `None` if dual-stack
/// loopback is not available. Always configures a small inbound budget.
fn dual_stack_node(params: &ChainParams, configure: impl FnOnce(&mut NodeConfig)) -> Option<(NodeHandle, Vec<(&'static str, SocketAddr)>)> {
    let mut config = NodeConfig::new(params.clone());
    config.listen = Some("[::]:0".parse().unwrap());
    config.log = std::env::var("AUDIT_LOG").is_ok();
    configure(&mut config);
    let node = node::start(config).ok()?;
    let port = node.p2p_addr.unwrap().port();
    let mut sources = Vec::new();
    for (label, host) in [("127.0.0.1", "127.0.0.1"), ("::1", "[::1]"), ("127.0.2.2", "127.0.2.2"), ("127.0.2.3", "127.0.2.3")] {
        let addr: SocketAddr = format!("{host}:{port}").parse().unwrap();
        if TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
            sources.push((label, addr));
        }
    }
    if sources.len() < 2 { None } else { Some((node, sources)) }
}

/// A3 (round-2 finding), REGRESSION. Round 2's eviction let a sustained
/// connection rate from one source push a slower honest handshake out of the
/// pending table before it finished. Round 3 adds a per-source
/// connection-rate limit (`max_connects_per_window`, default 20 per 10 s):
/// a source over the rate is refused before any slot is reserved, so it can
/// no longer generate evictions. By design this shares the rate budget among
/// everything behind one address, so a flood does lock out honest peers at
/// the SAME source (documented as an accepted limitation; see the report).
///
/// What must hold, and is asserted here: a flood from one source does not keep
/// out an honest peer at ANOTHER source. The node listens on `[::]:0`; an
/// attacker opens connections as fast as it can from 127.0.0.1 throughout,
/// and an honest ~100 ms client from a different local address connects on
/// every attempt. Skipped (with a note) if the host has no second loopback
/// address. The accepted same-source cost is recorded too: during the flood,
/// a client at the attacker's own address is refused.
#[test]
fn regression_a_connection_flood_does_not_lock_out_peers_at_other_sources() {
    let params = fast_params();
    let Some((node, sources)) = dual_stack_node(&params, |_| {}) else {
        println!("skipped: fewer than two usable loopback source addresses");
        return;
    };
    let flood_addr = sources[0].1; // 127.0.0.1
    let (other_label, other_addr) = sources[1];

    // Confirm the honest client connects when left alone.
    assert_eq!(successes(3, || try_distant_handshake(other_addr, &params, Duration::from_millis(100))), 3);

    let stop = Arc::new(AtomicBool::new(false));
    let load = connection_load(flood_addr, stop.clone());
    std::thread::sleep(Duration::from_millis(500));

    // The queue of connections waiting to be accepted belongs to the system and is shared by every
    // source, so under a flood the system itself may drop an attempt before the node ever sees it. That
    // is not the node keeping a peer out, and a real peer tries again; so does this one. What the node
    // does once it has a connection is held to the full standard: every one of the eight must get in.
    let from_other = successes(8, || honest_handshake(other_addr, &params, Duration::from_millis(100), Duration::from_secs(30)));
    // Accepted, documented cost: the flood's own source is rate-limited, so a client there is kept out.
    let from_same = successes(8, || try_distant_handshake(flood_addr, &params, Duration::from_millis(100)));
    stop.store(true, Ordering::SeqCst);
    let opened = load.join().unwrap();
    println!(
        "while one source opened {opened} connections: honest peer at {other_label} {from_other}/8, at the flooded address {from_same}/8"
    );
    assert_eq!(from_other, 8, "a flood at one source kept out an honest peer at another source");
    // Once the flood stops, even the shared source recovers.
    stop.store(true, Ordering::SeqCst);
    wait_for("the flooded address to recover once the flood stops", Duration::from_secs(15), || {
        try_distant_handshake(flood_addr, &params, Duration::from_millis(100))
    });
    node.stop();
}

/// Measurement behind the figures in the report: for a flood from one source
/// against a node on `[::]:0`, with the per-source connection-rate limit at
/// several values, how often a 100 ms honest handshake from the SAME source
/// and from ANOTHER source completes. Prints a table and asserts nothing.
/// Ignored because it takes about a minute.
/// `cargo test -p eonproof --test audit_node -- --ignored measure_handshake_eviction --nocapture`
#[test]
#[ignore]
fn measure_handshake_eviction() {
    let params = fast_params();
    for cap in [20u32, 100, 1000, 100_000] {
        let Some((node, sources)) = dual_stack_node(&params, |c| c.max_connects_per_window = cap) else {
            println!("skipped: fewer than two usable loopback source addresses");
            return;
        };
        let flood_addr = sources[0].1;
        let (other_label, other_addr) = sources[1];
        let stop = Arc::new(AtomicBool::new(false));
        let load = connection_load(flood_addr, stop.clone());
        std::thread::sleep(Duration::from_millis(1000));
        let same = successes(8, || try_distant_handshake(flood_addr, &params, Duration::from_millis(100)));
        let other = successes(8, || try_distant_handshake(other_addr, &params, Duration::from_millis(100)));
        stop.store(true, Ordering::SeqCst);
        let opened = load.join().unwrap();
        println!("max_connects_per_window={cap}: same-source 100ms {same}/8, {other_label} 100ms {other}/8   (flood opened {opened})");
        node.stop();
        std::thread::sleep(Duration::from_millis(500));
    }
}

// ------------------------------------------------------------ relay during sync

/// M4, REGRESSION. The bug: every block that became the tip was re-broadcast
/// to all other peers as `NewBlock`, including each historical block during
/// initial sync. A node syncing a few thousand small blocks sent them faster
/// than the receiver's flood limit (200 messages/s) and its own 16-slot send
/// queue allowed, so honest nodes disconnected each other while syncing.
///
/// Now asserted: B syncs 3000 blocks from A while connected to C, nobody is
/// disconnected at any point, and C ends up with the chain as well (it hears
/// of the final tip only, and pulls the rest in batches).
#[test]
fn regression_initial_sync_does_not_flood_other_peers() {
    let params = fast_params();
    let ts = unix_now() - 100_000;
    let mut chain = Chain::new(params.clone()).unwrap();
    let blocks: Vec<Block> = (0..3000).map(|_| mine_on(&mut chain, Address([0xaa; 32]), ts)).collect();
    let dir = temp_dir("sync-relay");
    write_log(&dir, &params, &blocks);

    // C <- B first; then A (which has the chain) dials B, and B starts syncing.
    let c = start(&params, |_| {});
    let b = start(&params, |cfg| cfg.peers = vec![c.p2p_addr.unwrap().into()]);
    wait_for("B and C to connect", Duration::from_secs(10), || {
        b.status().unwrap().peers == 1 && c.status().unwrap().peers == 1
    });
    let a = start(&params, |cfg| {
        cfg.data_dir = Some(dir.clone());
        cfg.peers = vec![b.p2p_addr.unwrap().into()];
    });
    assert_eq!(a.status().unwrap().height, 3000);
    let began = Instant::now();
    let mut b_done = None;
    let mut c_done = None;
    while began.elapsed() < Duration::from_secs(60) && c_done.is_none() {
        let (sb, sc) = (b.status().unwrap(), c.status().unwrap());
        if sb.height > 0 {
            assert_eq!(sc.peers, 1, "C lost its only peer while B was at height {}", sb.height);
            assert_eq!(sb.peers, 2, "B lost a peer at height {}", sb.height);
        }
        if sb.height == 3000 && b_done.is_none() {
            b_done = Some(began.elapsed());
        }
        if sc.height == 3000 {
            c_done = Some(began.elapsed());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    println!("B synced 3000 blocks in {b_done:?}; C followed after {c_done:?}");
    assert!(b_done.is_some(), "B never finished syncing");
    assert!(c_done.is_some(), "C never received the chain from B (C is at height {})", c.status().unwrap().height);
    assert_eq!(c.status().unwrap().tip, blocks[2999].hash());
    for n in [a, b, c] {
        n.stop();
    }
}

/// N3 (round-1 finding), REGRESSION. The problem: a node that caught up in
/// batches announced its final tip as a bare `NewBlock`, which carries no
/// total work; its neighbour fetched one batch of 32 blocks, compared its
/// work with a stale figure, concluded it had caught up and stalled until the
/// next periodic status (up to 20 s per hop).
///
/// Now asserted: B syncs 200 blocks from A, and C, connected only to B, has
/// all 200 within 5 s of B (it now hears B's status, which carries the work).
#[test]
fn regression_peer_of_a_node_that_synced_in_batches_follows_without_stalling() {
    let params = fast_params();
    let mut chain = Chain::new(params.clone()).unwrap();
    let blocks: Vec<Block> = (0..200).map(|_| mine_on(&mut chain, Address([0xaa; 32]), unix_now() - 100_000)).collect();
    let dir = temp_dir("sync-stall");
    write_log(&dir, &params, &blocks);

    let c = start(&params, |_| {});
    let b = start(&params, |cfg| cfg.peers = vec![c.p2p_addr.unwrap().into()]);
    wait_for("B and C to connect", Duration::from_secs(10), || {
        b.status().unwrap().peers == 1 && c.status().unwrap().peers == 1
    });
    let a = start(&params, |cfg| {
        cfg.data_dir = Some(dir.clone());
        cfg.peers = vec![b.p2p_addr.unwrap().into()];
    });
    wait_for("B to sync from A", Duration::from_secs(8), || b.status().unwrap().height == 200);
    let began = Instant::now();
    wait_for("C to follow B all the way, without waiting for a periodic status", Duration::from_secs(5), || {
        c.status().unwrap().height == 200
    });
    println!("C completed {:?} after B did", began.elapsed());
    assert_eq!(c.status().unwrap().tip, blocks[199].hash());
    for n in [a, b, c] {
        n.stop();
    }
}

// ------------------------------------------------------------ wallet

fn edit_wallet(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    edit(&mut v);
    std::fs::write(path, serde_json::to_string(&v).unwrap()).unwrap();
}

/// L (wallet address), REGRESSION for the edit the audit originally made:
/// replacing only the `address` field of a wallet file. `Wallet::info` (used
/// by `eonproof address`) cannot authenticate the file without the password,
/// but it now reports that the address is not the hash of the file's public
/// key, and the command prints a warning. Opening with the password rejects
/// the file outright, as before.
#[test]
fn regression_wallet_info_flags_an_address_that_does_not_match_the_key() {
    use eonproof::wallet::{MIN_KDF_ITERATIONS, Wallet};
    let path = temp_dir("wallet-info").join("w.json");
    let mine = Wallet::generate(Scheme::MlDsa65).unwrap();
    mine.save_new(&path, "pw", MIN_KDF_ITERATIONS).unwrap();
    let untouched = Wallet::info(&path).unwrap();
    assert!(untouched.address_matches_key);
    assert_eq!(untouched.address, mine.address);

    let attacker = Wallet::generate(Scheme::MlDsa65).unwrap().address;
    edit_wallet(&path, |v| v["address"] = attacker.to_string().into());
    let info = Wallet::info(&path).unwrap();
    assert_eq!(info.address, attacker);
    assert!(!info.address_matches_key, "info() did not flag an address that is not derived from the key");
    assert!(Wallet::load(&path, "pw").is_err());
}

/// L (wallet address), round 2. `Wallet::info` reads the file without the
/// password and therefore authenticates nothing: someone who can write to the
/// wallet file can replace `address` AND `public_key` (and `scheme`) with
/// their own, and `info` returns the attacker's address with
/// `address_matches_key == true`. That is now a documented property of
/// `info` rather than a defect (it is what "without the password" means);
/// the defect was that `eonproof address` presented the value as the wallet's
/// address. The command now labels it unverified and offers `--verify`.
///
/// Asserted here: the library property as documented (so nobody starts
/// relying on `address_matches_key` as authentication), and that opening the
/// file with the password rejects the edit.
#[test]
fn sound_wallet_info_is_unauthenticated_and_only_the_password_detects_a_swapped_key() {
    use eonproof::wallet::Wallet;
    let dir = temp_dir("wallet-swap");
    let path = dir.join("w.json");
    let (mine, theirs) = swap_wallet_identity(&dir);
    let info = Wallet::info(&path).unwrap();
    assert_eq!(info.address, theirs);
    assert!(info.address_matches_key, "the unauthenticated consistency check cannot notice a swapped key");
    assert_ne!(info.address, mine);
    let refused = Wallet::load(&path, "pw").err().expect("opening the edited wallet with its password must fail");
    assert!(refused.contains("altered"), "{refused}");
}

/// Creates `dir/w.json` (password "pw") and then replaces its address, public
/// key and scheme with those of another wallet. Returns (real, substituted) addresses.
fn swap_wallet_identity(dir: &Path) -> (Address, Address) {
    use eonproof::wallet::{MIN_KDF_ITERATIONS, Wallet};
    let (path, theirs_path) = (dir.join("w.json"), dir.join("attacker.json"));
    let mine = Wallet::generate(Scheme::MlDsa65).unwrap();
    mine.save_new(&path, "pw", MIN_KDF_ITERATIONS).unwrap();
    let theirs = Wallet::generate(Scheme::MlDsa87).unwrap();
    theirs.save_new(&theirs_path, "x", MIN_KDF_ITERATIONS).unwrap();
    let donor: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&theirs_path).unwrap()).unwrap();
    edit_wallet(&path, |v| {
        for field in ["address", "public_key", "scheme"] {
            v[field] = donor[field].clone();
        }
    });
    (mine.address, theirs.address)
}

/// L (wallet address), REGRESSION for the round-1 finding, through the real
/// `eonproof` binary. The problem: `eonproof address` printed whatever address
/// the file contained, with no warning when address and key had been replaced
/// together.
///
/// Now asserted: without `--verify` the command always says the value was
/// not checked and how to check it; with `--verify` an intact wallet prints
/// its address and nothing else, and the edited wallet (and a wrong password)
/// is refused without printing any address.
#[test]
fn regression_cli_address_is_labelled_unverified_and_verify_rejects_an_edited_wallet() {
    use eonproof::wallet::{MIN_KDF_ITERATIONS, Wallet};
    let dir = temp_dir("cli-address");
    let intact = dir.join("intact.json");
    let good = Wallet::generate(Scheme::MlDsa65).unwrap();
    good.save_new(&intact, "pw", MIN_KDF_ITERATIONS).unwrap();
    let intact = intact.to_str().unwrap();

    let (ok, out, err) = eonproof_cli(&["address", "--wallet", intact], "pw");
    assert!(ok && out.trim() == good.address.to_string());
    assert!(err.contains("without checking it") && err.contains("--verify"), "no warning on an unverified address: {err}");
    let (ok, out, err) = eonproof_cli(&["address", "--wallet", intact, "--verify"], "pw");
    assert!(ok && out.trim() == good.address.to_string() && err.is_empty(), "{out} {err}");
    let (ok, out, _) = eonproof_cli(&["address", "--wallet", intact, "--verify"], "wrong");
    assert!(!ok && out.is_empty());

    let (_, theirs) = swap_wallet_identity(&dir);
    let edited = dir.join("w.json");
    let edited = edited.to_str().unwrap();
    let (ok, out, err) = eonproof_cli(&["address", "--wallet", edited], "pw");
    assert!(ok && out.trim() == theirs.to_string(), "unverified output shows what the file says");
    assert!(err.contains("without checking it"), "{err}");
    let (ok, out, err) = eonproof_cli(&["address", "--wallet", edited, "--verify"], "pw");
    assert!(!ok && out.is_empty(), "--verify printed an address from an edited wallet: {out}");
    assert!(err.contains("altered"), "{err}");
}

// ------------------------------------------------------------ checkpoints

/// H2, REGRESSION. The bug: chain replacement ignored checkpoints the node
/// had already passed. `Chain::add_block` refused a reorganisation across a
/// checkpoint, but the candidate path built a fresh chain and swapped it in
/// without asking whether it contained the checkpointed blocks; a heavier
/// chain SHORTER than the checkpoint height never met the per-height check
/// and replaced checkpointed history.
///
/// Now asserted: the same heavier-but-shorter chain gets as far as having its
/// headers verified and is then refused - no block is ever requested for it,
/// the peer offering it is disconnected, and the checkpointed block is still
/// on the victim's chain. Second variation: a heavier chain that IS long
/// enough but has a different block at the checkpoint height is refused in
/// the header stage as well.
#[test]
fn regression_candidate_replacement_cannot_bypass_a_passed_checkpoint() {
    let mut params = fast_params();
    params.difficulty_half_life = 10; // lets a short chain be heavy, cheaply, in a test
    // Honest chain: 30 blocks at (almost) minimum difficulty.
    let mut honest = Chain::new(params.clone()).unwrap();
    let honest_blocks: Vec<Block> = (0..30).map(|_| mine_on(&mut honest, Address([0xaa; 32]), unix_now() - 600)).collect();
    // The attacker's chains are mined before the checkpoint is configured:
    // checkpoints are local policy and not part of the genesis hash.
    // (1) 6 blocks dated right after genesis, so each is ahead of schedule and difficulty doubles.
    let mut short = Chain::new(params.clone()).unwrap();
    let short_blocks: Vec<Block> = (0..6).map(|_| mine_on(&mut short, Address([0xee; 32]), params.genesis_time + 1)).collect();
    assert!(short.total_work() > honest.total_work());
    assert!(short.height() < 20);
    // (2) the same heavy start, then cheap blocks up to height 25: past the checkpoint height, with another block there.
    let mut long = Chain::new(params.clone()).unwrap();
    let mut long_blocks: Vec<Block> = (0..6).map(|_| mine_on(&mut long, Address([0xed; 32]), params.genesis_time + 1)).collect();
    while long.height() < 25 {
        long_blocks.push(mine_on(&mut long, Address([0xed; 32]), unix_now() - 600));
    }
    assert!(long.total_work() > honest.total_work());

    params.checkpoints = vec![(20, honest_blocks[19].hash())];
    let dir = temp_dir("checkpoint");
    write_log(&dir, &params, &honest_blocks);
    let victim = start(&params, |c| c.data_dir = Some(dir.clone()));
    let before = victim.status().unwrap();
    assert_eq!(before.height, 30);
    assert_eq!(victim.block(BlockRef::Height(20)).unwrap().unwrap().hash(), honest_blocks[19].hash());
    let genesis = genesis_hash(&params);

    for (what, chain, blocks) in [("shorter than the checkpoint height", &short, &short_blocks), ("different block at the checkpoint", &long, &long_blocks)] {
        let mut p = Peer::connect(victim.p2p_addr.unwrap(), &params);
        assert!(p.send(&Message::Status { height: chain.height(), total_work: chain.total_work(), tip: chain.tip_hash() }));
        // Serve whatever the victim asks for until it hangs up (or goes quiet).
        let mut headers_requested = false;
        let mut block_stage = false;
        let mut dropped = false;
        let mut last = Instant::now();
        while last.elapsed() < Duration::from_secs(6) && !dropped {
            match p.poll(Duration::from_millis(500)) {
                Polled::Closed => dropped = true,
                Polled::Quiet => {}
                Polled::Message(Message::GetHeaders { from_height }) => {
                    last = Instant::now();
                    headers_requested = true;
                    let from = (from_height as usize).saturating_sub(1).min(blocks.len());
                    p.send(&Message::Headers { headers: blocks[from..].iter().map(|b| b.header.clone()).collect() });
                }
                Polled::Message(Message::GetBlocks { locator }) => {
                    last = Instant::now();
                    block_stage |= locator == vec![genesis];
                    let known = blocks.iter().rposition(|b| locator.contains(&b.hash())).map_or(0, |i| i + 1);
                    p.send(&Message::Blocks { blocks: blocks[known..].to_vec() });
                }
                Polled::Message(_) => {}
            }
        }
        assert!(headers_requested, "{what}: the chain-replacement path was never entered, so the test proved nothing");
        assert!(!block_stage, "{what}: the node started downloading a chain that conflicts with a checkpoint");
        assert!(dropped, "{what}: the peer offering a chain that conflicts with a checkpoint was not disconnected");
        let after = victim.status().unwrap();
        assert_eq!((after.tip, after.height), (before.tip, 30), "{what}: the victim left its checkpointed chain");
        assert_eq!(victim.block(BlockRef::Height(20)).unwrap().unwrap().hash(), honest_blocks[19].hash());
        assert_eq!(candidate_log_len(&dir), None);
    }
    victim.stop();
}
