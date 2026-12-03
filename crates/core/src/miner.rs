//! Block template construction.

use crate::block::{BLOCK_VERSION, Block, BlockHeader, HEADER_LEN};
use crate::chain::Chain;
use crate::mempool::Mempool;
use crate::sig::Address;
use crate::state::apply_tx;
use crate::tx::Tx;

/// Builds an unmined block on top of the current tip, paying `miner`.
///
/// Every included transaction is re-executed here, so the template's state
/// root is exactly what validators will compute. The caller then searches for
/// a nonce with `BlockHeader::grind`.
pub fn build_template(chain: &Chain, mempool: &Mempool, miner: Address, now: u64) -> Block {
    let params = chain.params();
    let parent = chain.tip_header();
    let height = parent.height + 1;

    let budget = (params.max_block_bytes as usize).saturating_sub(HEADER_LEN + 4);
    let mut state = chain.tip_state().clone();
    let mut reward = params.subsidy(height);
    let mut txs: Vec<Tx> = Vec::new();
    for tx in mempool.select(budget) {
        // The pool only holds valid transactions, but a later one from the
        // same sender depends on an earlier one; skipping is always safe.
        let Some(total) = reward.checked_add(tx.body.fee) else { continue };
        if apply_tx(&mut state, &tx, params).is_ok() {
            reward = total;
            txs.push((*tx).clone());
        }
    }
    let mut account = state.account(&miner);
    account.balance = account.balance.saturating_add(reward);
    state.set(miner, account);

    let header = BlockHeader {
        version: BLOCK_VERSION,
        chain_id: params.chain_id,
        height,
        prev_hash: chain.tip_hash(),
        tx_root: Block::tx_root(&txs),
        state_root: state.root_hash(),
        timestamp: now.max(chain.min_next_timestamp()),
        difficulty: chain.next_difficulty(),
        miner,
        nonce: 0,
    };
    Block { header, txs }
}
