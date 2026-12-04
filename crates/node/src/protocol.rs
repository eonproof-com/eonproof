//! Messages peers exchange inside the encrypted channel.

use eonproof_core::block::{Block, BlockHeader, HEADER_LEN};
use eonproof_core::codec::{DecodeError, Reader, Writer};
use eonproof_core::hash::Hash32;
use eonproof_core::tx::Tx;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Most locator hashes a peer may send.
pub const MAX_LOCATOR: usize = 80;
/// Most blocks in one `Blocks` reply.
pub const MAX_BLOCKS_PER_MESSAGE: usize = 32;
/// Soft cap on the encoded size of one `Blocks` reply.
pub const MAX_BLOCKS_BYTES: usize = 4 * 1024 * 1024;
/// Most headers in one `Headers` reply.
pub const MAX_HEADERS_PER_MESSAGE: usize = 2000;
/// Most addresses in one `Peers` reply.
pub const MAX_PEERS_PER_MESSAGE: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// The sender's current best chain.
    Status { height: u64, total_work: u128, tip: Hash32 },
    /// "Send me main-chain blocks after the newest of these that you have."
    GetBlocks { locator: Vec<Hash32> },
    /// Reply to `GetBlocks`: consecutive main-chain blocks, oldest first. Empty when there is nothing newer.
    Blocks { blocks: Vec<Block> },
    /// A newly mined or newly accepted tip.
    NewBlock { block: Block },
    NewTx { tx: Tx },
    /// "Send me main-chain headers starting at this height."
    GetHeaders { from_height: u64 },
    /// Reply to `GetHeaders`. Empty when the height is beyond the sender's tip.
    Headers { headers: Vec<BlockHeader> },
    Ping,
    Pong,
    /// "I accept connections on this port." Sent once by a node that
    /// listens. The receiver pairs it with the address the connection came
    /// from, so a node can only ever advertise its own address.
    Listening { port: u16 },
    /// "Tell me about other nodes."
    GetPeers,
    /// Reply to `GetPeers`: addresses of nodes the sender has itself connected to.
    Peers { addrs: Vec<SocketAddr> },
}

const T_STATUS: u8 = 1;
const T_GET_BLOCKS: u8 = 2;
const T_BLOCKS: u8 = 3;
const T_NEW_BLOCK: u8 = 4;
const T_NEW_TX: u8 = 5;
const T_GET_HEADERS: u8 = 6;
const T_HEADERS: u8 = 7;
const T_PING: u8 = 8;
const T_PONG: u8 = 9;
const T_LISTENING: u8 = 10;
const T_GET_PEERS: u8 = 11;
const T_PEERS: u8 = 12;
const ADDR_V4: u8 = 4;
const ADDR_V6: u8 = 6;

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Message::Status { height, total_work, tip } => {
                w.u8(T_STATUS).u64(*height).fixed(&total_work.to_be_bytes()).fixed(&tip.0);
            }
            Message::GetBlocks { locator } => {
                w.u8(T_GET_BLOCKS).u32(locator.len() as u32);
                for h in locator {
                    w.fixed(&h.0);
                }
            }
            Message::Blocks { blocks } => {
                w.u8(T_BLOCKS).u32(blocks.len() as u32);
                for b in blocks {
                    w.var_bytes(&b.encode());
                }
            }
            Message::NewBlock { block } => {
                w.u8(T_NEW_BLOCK).var_bytes(&block.encode());
            }
            Message::NewTx { tx } => {
                w.u8(T_NEW_TX).var_bytes(&tx.encode());
            }
            Message::GetHeaders { from_height } => {
                w.u8(T_GET_HEADERS).u64(*from_height);
            }
            Message::Headers { headers } => {
                w.u8(T_HEADERS).u32(headers.len() as u32);
                for h in headers {
                    w.fixed(&h.encode());
                }
            }
            Message::Ping => {
                w.u8(T_PING);
            }
            Message::Pong => {
                w.u8(T_PONG);
            }
            Message::Listening { port } => {
                w.u8(T_LISTENING).fixed(&port.to_be_bytes());
            }
            Message::GetPeers => {
                w.u8(T_GET_PEERS);
            }
            Message::Peers { addrs } => {
                w.u8(T_PEERS).u32(addrs.len() as u32);
                for addr in addrs {
                    match addr.ip() {
                        IpAddr::V4(ip) => w.u8(ADDR_V4).fixed(&ip.octets()),
                        IpAddr::V6(ip) => w.u8(ADDR_V6).fixed(&ip.octets()),
                    };
                    w.fixed(&addr.port().to_be_bytes());
                }
            }
        }
        w.finish()
    }

    /// Decodes a message. `max_block_bytes` and `max_tx_bytes` come from the
    /// chain parameters and bound what a peer can make us parse.
    pub fn decode(bytes: &[u8], max_block_bytes: usize, max_tx_bytes: usize) -> Result<Message, DecodeError> {
        let mut r = Reader::new(bytes);
        let msg = match r.u8()? {
            T_STATUS => Message::Status {
                height: r.u64()?,
                total_work: u128::from_be_bytes(r.fixed()?),
                tip: Hash32(r.fixed()?),
            },
            T_GET_BLOCKS => {
                let n = r.u32()? as usize;
                if n > MAX_LOCATOR {
                    return Err(DecodeError::TooLong { len: n, max: MAX_LOCATOR });
                }
                let mut locator = Vec::with_capacity(n);
                for _ in 0..n {
                    locator.push(Hash32(r.fixed()?));
                }
                Message::GetBlocks { locator }
            }
            T_BLOCKS => {
                let n = r.u32()? as usize;
                if n > MAX_BLOCKS_PER_MESSAGE {
                    return Err(DecodeError::TooLong { len: n, max: MAX_BLOCKS_PER_MESSAGE });
                }
                let mut blocks = Vec::with_capacity(n);
                for _ in 0..n {
                    blocks.push(Block::decode(r.var_bytes(max_block_bytes)?, max_block_bytes)?);
                }
                Message::Blocks { blocks }
            }
            T_NEW_BLOCK => Message::NewBlock { block: Block::decode(r.var_bytes(max_block_bytes)?, max_block_bytes)? },
            T_NEW_TX => Message::NewTx { tx: Tx::decode(r.var_bytes(max_tx_bytes)?)? },
            T_GET_HEADERS => Message::GetHeaders { from_height: r.u64()? },
            T_HEADERS => {
                let n = r.u32()? as usize;
                if n > MAX_HEADERS_PER_MESSAGE || n > r.remaining() / HEADER_LEN {
                    return Err(DecodeError::TooLong { len: n, max: MAX_HEADERS_PER_MESSAGE });
                }
                let mut headers = Vec::with_capacity(n);
                for _ in 0..n {
                    headers.push(BlockHeader::decode(r.take(HEADER_LEN)?)?);
                }
                Message::Headers { headers }
            }
            T_PING => Message::Ping,
            T_PONG => Message::Pong,
            T_LISTENING => Message::Listening { port: u16::from_be_bytes(r.fixed()?) },
            T_GET_PEERS => Message::GetPeers,
            T_PEERS => {
                let n = r.u32()? as usize;
                // The smallest address takes 7 bytes, so a count the message cannot hold is refused before allocating.
                if n > MAX_PEERS_PER_MESSAGE || n > r.remaining() / 7 {
                    return Err(DecodeError::TooLong { len: n, max: MAX_PEERS_PER_MESSAGE });
                }
                let mut addrs = Vec::with_capacity(n);
                for _ in 0..n {
                    let ip = match r.u8()? {
                        ADDR_V4 => IpAddr::V4(Ipv4Addr::from(r.fixed::<4>()?)),
                        ADDR_V6 => IpAddr::V6(Ipv6Addr::from(r.fixed::<16>()?)),
                        _ => return Err(DecodeError::Invalid("unknown address family")),
                    };
                    addrs.push(SocketAddr::new(ip, u16::from_be_bytes(r.fixed()?)));
                }
                Message::Peers { addrs }
            }
            _ => return Err(DecodeError::Invalid("unknown message type")),
        };
        r.finish()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eonproof_core::chain::genesis_block;
    use eonproof_core::params::ChainParams;

    #[test]
    fn roundtrip() {
        let (genesis, _) = genesis_block(&ChainParams::dev(1_800_000_000));
        let msgs = vec![
            Message::Status { height: 9, total_work: u128::MAX - 3, tip: Hash32([4; 32]) },
            Message::GetBlocks { locator: vec![Hash32([1; 32]), Hash32([2; 32])] },
            Message::GetBlocks { locator: vec![] },
            Message::Blocks { blocks: vec![genesis.clone(), genesis.clone()] },
            Message::Blocks { blocks: vec![] },
            Message::NewBlock { block: genesis.clone() },
            Message::GetHeaders { from_height: 77 },
            Message::Headers { headers: vec![genesis.header.clone()] },
            Message::Ping,
            Message::Pong,
            Message::Listening { port: 8644 },
            Message::GetPeers,
            Message::Peers { addrs: vec![] },
            Message::Peers { addrs: vec!["1.2.3.4:8644".parse().unwrap(), "[2606:4700::1111]:65535".parse().unwrap()] },
        ];
        for m in msgs {
            let bytes = m.encode();
            assert_eq!(Message::decode(&bytes, 1 << 21, 1 << 17).unwrap(), m);
            let mut padded = bytes.clone();
            padded.push(0);
            assert!(Message::decode(&padded, 1 << 21, 1 << 17).is_err());
        }
    }

    #[test]
    fn rejects_oversized_counts_without_allocating() {
        for tag in [T_GET_BLOCKS, T_BLOCKS, T_HEADERS, T_PEERS] {
            let mut bytes = vec![tag];
            bytes.extend_from_slice(&u32::MAX.to_be_bytes());
            assert!(Message::decode(&bytes, 1 << 21, 1 << 17).is_err());
        }
        assert!(Message::decode(&[], 1 << 21, 1 << 17).is_err());
        assert!(Message::decode(&[200], 1 << 21, 1 << 17).is_err());
        // One address more than the limit, and an address of an unknown family.
        let too_many = Message::Peers { addrs: vec!["1.2.3.4:1".parse().unwrap(); MAX_PEERS_PER_MESSAGE + 1] }.encode();
        assert!(Message::decode(&too_many, 1 << 21, 1 << 17).is_err());
        assert!(Message::decode(&[T_PEERS, 0, 0, 0, 1, 9, 1, 2, 3, 4, 0, 1], 1 << 21, 1 << 17).is_err());
    }
}
