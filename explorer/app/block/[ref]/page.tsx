import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { TxTable } from "@/components/tx-table";
import { AddressLink, Fact, Facts, PageTitle, Pager, WorkHash } from "@/components/ui";
import { getBlock, getStatus } from "@/lib/api";
import { TICKER, age, bytes, coins, full, group, rate, utc } from "@/lib/format";

export const metadata: Metadata = { title: "Block" };

export default async function BlockPage({ params }: PageProps<"/block/[ref]">) {
  const { ref } = await params;
  const [block, status] = await Promise.all([getBlock(ref.toLowerCase()), getStatus()]);
  if (!block) notFound();
  const rates = block.transactions.flatMap((tx) => (tx.fee_per_byte === undefined ? [] : [tx.fee_per_byte])).sort((a, b) => a - b);

  return (
    <>
      <PageTitle kind={block.height === 0 ? "Genesis block" : "Block"}>
        <span className="tabular-nums">{group(block.height)}</span>
      </PageTitle>
      {!block.main_chain && (
        <p className="mb-4 rounded-lg border border-amber bg-card px-4 py-3">
          This block is not on the main chain. The network built on a different block at this height, so the
          transactions listed here may not count.
        </p>
      )}
      {block.message && (
        <figure className="mb-6 rounded-lg border border-line bg-card px-5 py-4">
          <blockquote className="selectable font-mono text-base break-words">{block.message}</blockquote>
          <figcaption className="mt-2 text-sm text-slate">
            Written into this block when the network started. Every later block rests on it, so none can be older
            than this text.
          </figcaption>
        </figure>
      )}
      <Facts>
        <Fact label="Hash">
          <WorkHash hash={block.hash} />
        </Fact>
        <Fact label="Confirmations">{block.main_chain ? group(block.confirmations) : "None"}</Fact>
        <Fact label="Found">
          {utc(block.timestamp)} <span className="text-slate">({age(status.time, block.timestamp)})</span>
        </Fact>
        {block.miner && (
          <Fact label="Mined by">
            <AddressLink address={block.miner} />
          </Fact>
        )}
        {block.height > 0 && (
          <Fact label="Miner received">
            <strong>{coins(block.reward_coins)} {TICKER}</strong>{" "}
            <span className="text-slate">
              ({coins(block.subsidy_coins)} newly issued + {coins(block.fees_coins)} in fees)
            </span>
            {block.reward_spendable_height > block.height && (
              <p className="mt-1 text-sm text-slate">
                {status.height >= block.reward_spendable_height
                  ? `Spendable since block ${group(block.reward_spendable_height)}.`
                  : `Held until block ${group(block.reward_spendable_height)}, ${group(block.reward_spendable_height - status.height)} blocks from now. New coins wait ${group(status.reward_maturity_blocks)} blocks before they can be spent.`}
              </p>
            )}
          </Fact>
        )}
        <Fact label="Difficulty">
          {group(block.difficulty)} <span className="text-slate">expected hashes to find this block</span>
        </Fact>
        <Fact label="Size">
          {bytes(block.size_bytes)}
          {status.max_block_bytes && (
            <span className="text-slate">
              {" "}
              · {full(block.size_bytes, status.max_block_bytes)} of the {bytes(status.max_block_bytes)} a block may hold
            </span>
          )}
        </Fact>
        {rates.length > 0 && (
          <Fact label="Fees paid">
            {rates[0] === rates[rates.length - 1] ? `${rate(rates[0])} a byte` : `${rate(rates[0])} to ${rate(rates[rates.length - 1])} a byte`}
            <span className="text-slate"> · the minimum is {rate(status.min_fee_per_byte)}</span>
          </Fact>
        )}
        {block.prev_hash && (
          <Fact label="Previous block">
            <Link href={`/block/${block.prev_hash}`} className="hover:underline">
              <WorkHash hash={block.prev_hash} />
            </Link>
          </Fact>
        )}
        <Fact label="Transaction root">
          <span className="font-mono text-xs break-all">{block.tx_root}</span>
        </Fact>
        <Fact label="State root">
          <span className="font-mono text-xs break-all">{block.state_root}</span>
        </Fact>
        <Fact label="Nonce">
          <span className="font-mono text-xs">{block.nonce}</span>
        </Fact>
      </Facts>
      <Pager>
        {block.height > 0 && <Link href={`/block/${block.height - 1}`}>Block {group(block.height - 1)}</Link>}
        {block.has_next && <Link href={`/block/${block.height + 1}`}>Block {group(block.height + 1)}</Link>}
      </Pager>

      <h2 className="mt-10 mb-3 font-display text-xl font-bold">
        {block.transactions.length === 1 ? "1 transaction" : `${group(block.transactions.length)} transactions`}
      </h2>
      {block.transactions.length === 0 ? (
        <p className="text-slate">
          {block.height === 0
            ? "The first block carries no payments and pays no reward: every coin is mined after it."
            : "Nobody sent a payment in time for this block. The miner still earned the block reward."}
        </p>
      ) : (
        <TxTable txs={block.transactions} />
      )}
    </>
  );
}
