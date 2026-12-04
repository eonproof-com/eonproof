//! The address book: where a node remembers other nodes it could connect to.
//!
//! Addresses come from two places. *Tried* addresses are ones this node has
//! itself connected to and completed the encrypted handshake with. *New*
//! addresses are ones a peer told it about and it has not checked yet.
//!
//! Anyone can run a node and say anything, so the book is built to limit what
//! a liar gains:
//!
//! - Only tried addresses are ever passed on to other nodes, so a node cannot
//!   be used to spread addresses it has not verified itself.
//! - Each source may contribute only a few new addresses, and the book has a
//!   fixed size, so one peer cannot fill it.
//! - On a public network, private and otherwise unroutable addresses are
//!   refused, so a peer cannot point this node at someone's internal network.
//! - Addresses that keep failing back off and are eventually forgotten.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

/// Most tried addresses remembered.
pub const MAX_TRIED: usize = 1000;
/// Most unchecked addresses remembered.
pub const MAX_NEW: usize = 1000;
/// Most unchecked addresses accepted from one source network.
pub const MAX_NEW_PER_SOURCE: usize = 32;
/// An unchecked address is forgotten after this many failed connections.
const NEW_FAILURE_LIMIT: u32 = 3;
/// A tried address is forgotten after this many failures in a row.
const TRIED_FAILURE_LIMIT: u32 = 12;
/// Tried addresses not reached for this long are no longer passed on.
const SHARE_MAX_AGE_SECS: u64 = 7 * 24 * 3600;
const FILE_VERSION: u32 = 1;

/// The network an address belongs to, for spreading connections across
/// operators: a /16 for IPv4, a /32 for IPv6.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum NetGroup {
    V4([u8; 2]),
    V6([u8; 4]),
}

pub fn net_group(ip: IpAddr) -> NetGroup {
    match ip.to_canonical() {
        IpAddr::V4(v4) => NetGroup::V4([v4.octets()[0], v4.octets()[1]]),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            NetGroup::V6([o[0], o[1], o[2], o[3]])
        }
    }
}

/// True for addresses that can be reached across the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // carrier-grade NAT, 100.64.0.0/10
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking, 198.18.0.0/15
                || o[0] >= 240) // reserved
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local, fc00::/7
                || (first & 0xffc0) == 0xfe80 // link local, fe80::/10
                || (first == 0x2001 && v6.segments()[1] == 0x0db8)) // documentation
        }
    }
}

struct Entry {
    tried: bool,
    /// Unix time of the last completed handshake; 0 if never.
    last_success: u64,
    last_attempt: Option<Instant>,
    failures: u32,
    /// The network that told us about it; `None` for seeds and our own finds.
    source: Option<NetGroup>,
}

impl Entry {
    /// How long to leave an address alone after a failed attempt.
    fn backoff(&self) -> Duration {
        Duration::from_secs(match self.failures {
            0 => 10,
            n => (30u64 << n.min(7)).min(3600),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedPeer {
    addr: SocketAddr,
    last_success: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedBook {
    version: u32,
    peers: Vec<SavedPeer>,
}

pub struct AddrBook {
    entries: HashMap<SocketAddr, Entry>,
    allow_private: bool,
    dirty: bool,
}

fn random_index(len: usize) -> usize {
    let mut bytes = [0u8; 8];
    // If the system generator fails the choice is merely predictable, not unsafe.
    let _ = aws_lc_rs::rand::fill(&mut bytes);
    (u64::from_le_bytes(bytes) % len.max(1) as u64) as usize
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

impl AddrBook {
    /// `allow_private` admits loopback and private-network addresses; it is
    /// for local and test networks only.
    pub fn new(allow_private: bool) -> AddrBook {
        AddrBook { entries: HashMap::new(), allow_private, dirty: false }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn tried_len(&self) -> usize {
        self.entries.values().filter(|e| e.tried).count()
    }

    pub fn contains(&self, addr: &SocketAddr) -> bool {
        self.entries.contains_key(&canonical(*addr))
    }

    /// True if this node has itself completed a handshake with the address.
    pub fn is_tried(&self, addr: &SocketAddr) -> bool {
        self.entries.get(&canonical(*addr)).is_some_and(|e| e.tried)
    }

    /// True when there are changes `save` has not written yet.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn acceptable(&self, addr: &SocketAddr) -> bool {
        addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast() && (self.allow_private || is_public(addr.ip()))
    }

    /// Drops one unchecked address chosen at random, to make room.
    fn evict_new(&mut self) {
        let new: Vec<SocketAddr> = self.entries.iter().filter(|(_, e)| !e.tried).map(|(a, _)| *a).collect();
        if !new.is_empty() {
            self.entries.remove(&new[random_index(new.len())]);
        }
    }

    /// Remembers an address a peer told us about. `source` is that peer's
    /// own address. Returns whether it was added.
    pub fn add_new(&mut self, addr: SocketAddr, source: IpAddr) -> bool {
        let addr = canonical(addr);
        if !self.acceptable(&addr) || self.entries.contains_key(&addr) {
            return false;
        }
        let group = net_group(source);
        if self.entries.values().filter(|e| !e.tried && e.source == Some(group)).count() >= MAX_NEW_PER_SOURCE {
            return false;
        }
        if self.entries.values().filter(|e| !e.tried).count() >= MAX_NEW {
            self.evict_new();
        }
        self.entries.insert(addr, Entry { tried: false, last_success: 0, last_attempt: None, failures: 0, source: Some(group) });
        true
    }

    /// Remembers an address from the network's own bootstrap list or the
    /// operator. Not subject to the per-source limit.
    pub fn add_seed(&mut self, addr: SocketAddr) -> bool {
        let addr = canonical(addr);
        if !self.acceptable(&addr) || self.entries.contains_key(&addr) {
            return false;
        }
        if self.entries.values().filter(|e| !e.tried).count() >= MAX_NEW {
            self.evict_new();
        }
        self.entries.insert(addr, Entry { tried: false, last_success: 0, last_attempt: None, failures: 0, source: None });
        true
    }

    /// Records that a connection attempt to `addr` is starting.
    pub fn mark_attempt(&mut self, addr: &SocketAddr) {
        if let Some(entry) = self.entries.get_mut(&canonical(*addr)) {
            entry.last_attempt = Some(Instant::now());
        }
    }

    /// Records a completed handshake with the node at `addr`: it is now tried.
    pub fn mark_success(&mut self, addr: SocketAddr, now: u64) {
        let addr = canonical(addr);
        if !self.acceptable(&addr) {
            return;
        }
        if !self.entries.contains_key(&addr) && self.tried_len() >= MAX_TRIED {
            return;
        }
        let entry = self.entries.entry(addr).or_insert(Entry { tried: false, last_success: 0, last_attempt: None, failures: 0, source: None });
        if !entry.tried && self.entries.values().filter(|e| e.tried).count() >= MAX_TRIED {
            return;
        }
        let entry = self.entries.get_mut(&addr).expect("just inserted");
        entry.tried = true;
        entry.last_success = now;
        entry.failures = 0;
        entry.source = None;
        self.dirty = true;
    }

    /// Records a failed connection. Addresses that keep failing are forgotten.
    pub fn mark_failure(&mut self, addr: &SocketAddr) {
        let addr = canonical(*addr);
        let Some(entry) = self.entries.get_mut(&addr) else { return };
        entry.failures += 1;
        entry.last_attempt = Some(Instant::now());
        let limit = if entry.tried { TRIED_FAILURE_LIMIT } else { NEW_FAILURE_LIMIT };
        if entry.failures >= limit {
            if entry.tried {
                self.dirty = true;
            }
            self.entries.remove(&addr);
        }
    }

    /// Forgets an address for good reason (it turned out to be this node itself).
    pub fn remove(&mut self, addr: &SocketAddr) {
        if self.entries.remove(&canonical(*addr)).is_some_and(|e| e.tried) {
            self.dirty = true;
        }
    }

    /// An address worth connecting to now, or `None`. `skip` rules out
    /// addresses the caller is already connected to or does not want.
    pub fn pick(&self, skip: impl Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        let ready = |tried: bool| -> Vec<SocketAddr> {
            self.entries
                .iter()
                .filter(|(addr, e)| e.tried == tried && e.last_attempt.is_none_or(|t| t.elapsed() >= e.backoff()) && !skip(addr))
                .map(|(addr, _)| *addr)
                .collect()
        };
        let (tried, new) = (ready(true), ready(false));
        // Half the time prefer a known-good node, half the time check a new one,
        // so the book both stays connected and keeps learning.
        let from = match (tried.is_empty(), new.is_empty()) {
            (true, true) => return None,
            (false, true) => tried,
            (true, false) => new,
            (false, false) => {
                if random_index(2) == 0 {
                    tried
                } else {
                    new
                }
            }
        };
        Some(from[random_index(from.len())])
    }

    /// Up to `max` addresses to tell a peer about: tried ones only, chosen at random.
    pub fn share(&self, max: usize, now: u64, skip: impl Fn(&SocketAddr) -> bool) -> Vec<SocketAddr> {
        let mut good: Vec<SocketAddr> = self
            .entries
            .iter()
            .filter(|(addr, e)| e.tried && now.saturating_sub(e.last_success) <= SHARE_MAX_AGE_SECS && !skip(addr))
            .map(|(addr, _)| *addr)
            .collect();
        let mut out = Vec::with_capacity(max.min(good.len()));
        while out.len() < max && !good.is_empty() {
            out.push(good.swap_remove(random_index(good.len())));
        }
        out
    }

    /// Writes the tried addresses to `path`, replacing it atomically.
    pub fn save(&mut self, path: &Path) -> std::io::Result<()> {
        let mut peers: Vec<SavedPeer> =
            self.entries.iter().filter(|(_, e)| e.tried).map(|(addr, e)| SavedPeer { addr: *addr, last_success: e.last_success }).collect();
        peers.sort_by_key(|p| std::cmp::Reverse(p.last_success));
        let text = serde_json::to_string_pretty(&SavedBook { version: FILE_VERSION, peers }).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text + "\n")?;
        std::fs::rename(&tmp, path)?;
        self.dirty = false;
        Ok(())
    }

    /// Reads addresses saved by `save`. They were good once, but are treated
    /// as unchecked until this run reaches them again. A missing or damaged
    /// file is not an error: the node simply starts from its seeds.
    pub fn load(&mut self, path: &Path) -> usize {
        let Ok(text) = std::fs::read_to_string(path) else { return 0 };
        let Ok(saved) = serde_json::from_str::<SavedBook>(&text) else { return 0 };
        if saved.version != FILE_VERSION {
            return 0;
        }
        saved.peers.into_iter().take(MAX_TRIED).filter(|p| self.add_seed(p.addr)).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_are_accepted_on_a_public_network() {
        let mut book = AddrBook::new(false);
        let source: IpAddr = "8.8.8.8".parse().unwrap();
        for bad in [
            "127.0.0.1:8644",
            "10.1.2.3:8644",
            "172.16.0.9:8644",
            "192.168.1.1:8644",
            "169.254.1.1:8644",
            "100.64.0.1:8644",
            "0.0.0.0:8644",
            "224.0.0.1:8644",
            "255.255.255.255:8644",
            "240.0.0.1:8644",
            "198.18.0.1:8644",
            "192.0.2.1:8644",
            "[::1]:8644",
            "[::]:8644",
            "[fe80::1]:8644",
            "[fd00::1]:8644",
            "[ff02::1]:8644",
            "[2001:db8::1]:8644",
            "[::ffff:10.0.0.1]:8644",
            "[::ffff:127.0.0.1]:8644",
            "1.2.3.4:0",
        ] {
            assert!(!book.add_new(addr(bad), source), "{bad} accepted");
            assert!(!book.add_seed(addr(bad)), "{bad} accepted as a seed");
            book.mark_success(addr(bad), 1);
        }
        assert!(book.is_empty());
        assert!(book.add_new(addr("1.2.3.4:8644"), source));
        assert!(book.add_new(addr("[2606:4700::1111]:8644"), source));
        // The same address in IPv4-mapped form is one entry, not two.
        assert!(!book.add_new(addr("[::ffff:1.2.3.4]:8644"), source));
        assert_eq!(book.len(), 2);

        let mut local = AddrBook::new(true);
        assert!(local.add_new(addr("127.0.0.1:8644"), source));
        assert!(!local.add_new(addr("0.0.0.0:8644"), source));
    }

    #[test]
    fn one_source_cannot_fill_the_book() {
        let mut book = AddrBook::new(false);
        let liar: IpAddr = "5.5.5.5".parse().unwrap();
        // Another address in the same /16 counts as the same source.
        let accomplice: IpAddr = "5.5.200.1".parse().unwrap();
        let mut accepted = 0;
        for i in 0..5000u32 {
            let a = SocketAddr::new(IpAddr::V4((0x0b00_0000 + i).into()), 8644);
            accepted += usize::from(book.add_new(a, if i % 2 == 0 { liar } else { accomplice }));
        }
        assert_eq!(accepted, MAX_NEW_PER_SOURCE);

        // Many sources together still cannot exceed the cap.
        for i in 0..200_000u32 {
            let source = IpAddr::V4(((i / 16) << 16 | 0x0100_0000).into());
            let a = SocketAddr::new(IpAddr::V4((0x2000_0000 + i).into()), 8644);
            book.add_new(a, source);
            if i % 4096 == 0 {
                assert!(book.len() <= MAX_NEW);
            }
        }
        assert!(book.len() <= MAX_NEW);
        // Nothing unverified is ever passed on.
        assert!(book.share(64, 1, |_| false).is_empty());
    }

    #[test]
    fn only_tried_addresses_are_shared_and_failures_are_forgotten() {
        let mut book = AddrBook::new(false);
        let source: IpAddr = "8.8.8.8".parse().unwrap();
        let (good, unchecked, flaky) = (addr("1.1.1.1:8644"), addr("2.2.2.2:8644"), addr("3.3.3.3:8644"));
        book.add_new(good, source);
        book.add_new(unchecked, source);
        book.add_new(flaky, source);
        let now = 1_000_000;
        book.mark_success(good, now);
        assert_eq!(book.share(64, now, |_| false), vec![good]);
        assert!(book.share(64, now, |a| *a == good).is_empty());
        // A tried address not reached for a long time is no longer passed on.
        assert!(book.share(64, now + SHARE_MAX_AGE_SECS + 1, |_| false).is_empty());
        assert!(book.share(0, now, |_| false).is_empty());

        for _ in 0..NEW_FAILURE_LIMIT {
            assert!(book.contains(&flaky));
            book.mark_failure(&flaky);
        }
        assert!(!book.contains(&flaky));
        // A tried address survives more failures, and a success resets the count.
        for _ in 0..TRIED_FAILURE_LIMIT - 1 {
            book.mark_failure(&good);
        }
        assert!(book.contains(&good));
        book.mark_success(good, now);
        for _ in 0..TRIED_FAILURE_LIMIT - 1 {
            book.mark_failure(&good);
        }
        assert!(book.contains(&good));
        book.mark_failure(&good);
        assert!(!book.contains(&good));
    }

    #[test]
    fn pick_respects_skips_and_backs_off_after_failure() {
        let mut book = AddrBook::new(false);
        assert_eq!(book.pick(|_| false), None);
        let (a, b) = (addr("1.1.1.1:8644"), addr("2.2.2.2:8644"));
        book.add_seed(a);
        book.add_seed(b);
        for _ in 0..50 {
            assert_eq!(book.pick(|x| *x == a), Some(b));
        }
        assert_eq!(book.pick(|_| true), None);
        // A just-attempted or just-failed address is left alone for a while.
        book.mark_attempt(&b);
        assert_eq!(book.pick(|x| *x == a), None);
        book.mark_failure(&a);
        assert_eq!(book.pick(|_| false), None);
        // Both kinds get picked.
        let mut book = AddrBook::new(false);
        book.add_seed(a);
        book.add_seed(b);
        book.mark_success(a, 5);
        let picks: std::collections::HashSet<SocketAddr> = (0..200).filter_map(|_| book.pick(|_| false)).collect();
        assert_eq!(picks.len(), 2);
    }

    #[test]
    fn the_book_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("eonproof-addrbook-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peers.json");
        let mut book = AddrBook::new(false);
        let (good, unchecked) = (addr("1.1.1.1:8644"), addr("2.2.2.2:8644"));
        book.add_seed(good);
        book.add_seed(unchecked);
        assert!(!book.is_dirty());
        book.mark_success(good, 77);
        assert!(book.is_dirty());
        book.save(&path).unwrap();
        assert!(!book.is_dirty());

        let mut again = AddrBook::new(false);
        assert_eq!(again.load(&path), 1);
        assert!(again.contains(&good) && !again.contains(&unchecked));
        // Loaded addresses must be reached again before they are passed on.
        assert!(again.share(64, 78, |_| false).is_empty());

        // A file from a private test network is not believed on a public one, and junk is ignored.
        let mut local = AddrBook::new(true);
        local.add_seed(addr("127.0.0.1:9000"));
        local.mark_success(addr("127.0.0.1:9000"), 1);
        local.save(&path).unwrap();
        assert_eq!(AddrBook::new(false).load(&path), 0);
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(AddrBook::new(false).load(&path), 0);
        assert_eq!(AddrBook::new(false).load(&dir.join("missing.json")), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
