//! Memos on payments, and the height from which an older network accepts them.

use eonproof_core::block::Block;
use eonproof_core::chain::{Added, BlockError, Chain};
use eonproof_core::codec::{Reader, Writer};
use eonproof_core::hash::tagged;
use eonproof_core::mempool::{Mempool, MempoolError};
use eonproof_core::miner::build_template;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::TxError;
use eonproof_core::tx::{MAX_MEMO_BYTES, Tx, TxAction, memo_text};

const T0: u64 = 1_800_000_000;

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

fn setup(upgrade_height: u64) -> (Chain, SecretKey, Address) {
    let key = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let a = key.public_key().unwrap().address();
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p.upgrade_height = upgrade_height;
    p.alloc = vec![(a, 100 * COIN)];
    (Chain::new(p).unwrap(), key, a)
}

fn template(chain: &Chain, pool: &Mempool) -> Block {
    let p = chain.params();
    let mut block = build_template(chain, pool, addr(1), p.genesis_time + (chain.height() + 1) * p.block_time);
    assert!(block.header.grind(50_000_000));
    block
}

fn mine(chain: &mut Chain, txs: Vec<Tx>) -> Block {
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    for tx in txs {
        pool.add_at_tip(tx, chain).unwrap();
    }
    let block = template(chain, &pool);
    assert!(matches!(chain.add_block(&block, block.header.timestamp).unwrap(), Added::NewTip { .. }));
    block
}

fn pay(chain: &Chain, key: &SecretKey, from: Address, nonce: u64, memo: &[u8]) -> Tx {
    Tx::transfer_with_memo(chain.params().chain_id, key, from, nonce, 20_000, addr(7), COIN, memo.to_vec(), nonce == 0).unwrap()
}

fn encoded(tx: &Tx) -> Vec<u8> {
    let mut w = Writer::new();
    tx.encode_into(&mut w);
    w.finish()
}

#[test]
fn a_memo_travels_with_the_payment_and_is_covered_by_the_signature() {
    let (mut chain, key, a) = setup(0);
    let tx = pay(&chain, &key, a, 0, b"order 1042");
    let bytes = encoded(&tx);
    let back = Tx::decode_from(&mut Reader::new(&bytes)).unwrap();
    assert_eq!(back, tx);
    let block = mine(&mut chain, vec![tx.clone()]);
    let TxAction::Transfer { memo, .. } = &block.txs[0].body.action else { panic!() };
    assert_eq!(memo_text(memo), Some("order 1042"));
    assert_eq!(chain.tip_state().account(&addr(7)).balance, COIN);

    // Changing the memo afterwards breaks the signature, and gives a different transaction id.
    let mut altered = pay(&chain, &key, a, 1, b"order 1042");
    let id = altered.id();
    if let TxAction::Transfer { memo, .. } = &mut altered.body.action {
        *memo = b"order 9999".to_vec();
    }
    assert_ne!(altered.id(), id);
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    assert_eq!(pool.add_at_tip(altered, &chain), Err(MempoolError::Invalid(TxError::BadSignature)));
}

#[test]
fn a_payment_without_a_memo_is_written_exactly_as_before() {
    let (chain, key, a) = setup(0);
    let plain = Tx::transfer(chain.params().chain_id, &key, a, 0, 20_000, addr(7), COIN, true).unwrap();
    let body = plain.body.signing_bytes();
    // version, chain id, from, nonce, fee, action 0, to, amount: nothing else.
    assert_eq!(body.len(), 1 + 4 + 32 + 8 + 8 + 1 + 32 + 8);
    assert_eq!(body[53], 0);
    let with = pay(&chain, &key, a, 0, b"x");
    assert_eq!(with.body.signing_bytes().len(), body.len() + 2);
    // The memo is paid for like every other byte.
    assert_eq!(with.encoded_len(), plain.encoded_len() + 2);
}

#[test]
fn memos_have_one_encoding_and_a_length_limit() {
    let (chain, key, a) = setup(0);
    let longest = pay(&chain, &key, a, 0, &[b'm'; MAX_MEMO_BYTES]);
    assert!(Tx::decode_from(&mut Reader::new(&encoded(&longest))).is_ok());
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    assert!(pool.add_at_tip(longest.clone(), &chain).is_ok());

    // One byte more is refused whether it arrives over the wire or is built in memory.
    let too_long = pay(&chain, &key, a, 0, &[b'm'; MAX_MEMO_BYTES + 1]);
    assert!(Tx::decode_from(&mut Reader::new(&encoded(&too_long))).is_err());
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    assert_eq!(pool.add_at_tip(too_long, &chain), Err(MempoolError::Invalid(TxError::MemoTooLong)));

    // The memo form with nothing in it is not a second way to write a plain payment.
    let mut bytes = encoded(&pay(&chain, &key, a, 0, b"x"));
    assert_eq!((bytes[53], bytes[94], bytes[95]), (2, 1, b'x'));
    bytes[94] = 0;
    bytes.remove(95);
    assert!(Tx::decode_from(&mut Reader::new(&bytes)).is_err());

    // Text is shown as text; anything else is not mistaken for it.
    assert_eq!(memo_text("café 12".as_bytes()), Some("café 12"));
    assert_eq!(memo_text(b"line\nbreak"), None);
    assert_eq!(memo_text(&[0xff, 0xfe]), None);
    assert_eq!(memo_text(b""), None);
}

#[test]
fn a_network_that_started_without_memos_accepts_them_only_from_its_upgrade_height() {
    let (mut chain, key, a) = setup(3);
    let with_memo = pay(&chain, &key, a, 0, b"early");

    // Before: the pool refuses it, so it is never relayed to nodes that would not understand it.
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    assert_eq!(pool.add_at_tip(with_memo.clone(), &chain), Err(MempoolError::Invalid(TxError::NotYetAllowed)));
    // A miner who includes it anyway produces a block every node rejects.
    let mut early = template(&chain, &pool);
    early.txs.push(with_memo.clone());
    early.header.tx_root = Block::tx_root(&early.txs);
    assert!(early.header.grind(50_000_000));
    assert!(matches!(
        chain.add_block(&early, early.header.timestamp),
        Err(BlockError::BadTx { index: 0, error: TxError::NotYetAllowed })
    ));
    // Plain payments are unaffected.
    let plain = Tx::transfer(chain.params().chain_id, &key, a, 0, 20_000, addr(7), COIN, true).unwrap();
    mine(&mut chain, vec![plain]);
    mine(&mut chain, vec![]);
    assert_eq!(chain.height(), 2);

    // The next block is height 3: from here it is accepted.
    let on_time = pay(&chain, &key, a, 1, b"on time");
    let block = mine(&mut chain, vec![on_time]);
    assert_eq!(block.header.height, 3);
    assert_eq!(block.txs.len(), 1);

    // A pool told of the new height keeps such a transaction through revalidation.
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    pool.add_at_tip(pay(&chain, &key, a, 2, b"later"), &chain).unwrap();
    pool.revalidate(chain.tip_state(), Vec::new());
    assert_eq!(pool.len(), 1);
}

#[test]
fn the_upgrade_height_is_not_part_of_a_networks_identity() {
    let mut p = ChainParams::dev(T0);
    let before = p.digest();
    p.upgrade_height = 5_000;
    assert_eq!(p.digest(), before);
}
