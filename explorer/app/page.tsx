import Link from "next/link";
import { Arrivals } from "@/components/arrivals";
import { AutoRefresh } from "@/components/auto-refresh";
import { AddressLink, Pager, WorkHash } from "@/components/ui";
import { NextBlock } from "@/components/next-block";
import { getBlocks, getMempool, getStatus } from "@/lib/api";
import { TICKER, age, bytes, coins, full, group, hashRate, utc } from "@/lib/format";

const PAGE = 25;

export default async function Home({ searchParams }: PageProps<"/">) {
  const params = await searchParams;
  const beforeText = typeof params.before === "string" ? params.before : "";
  const before = /^[0-9]{1,15}$/.test(beforeText) ? Number(beforeText) : undefined;
  const latest = before === undefined;

  const [status, blocks, recent, pool] = await Promise.all([
    getStatus(),
    getBlocks(PAGE, before),
    latest ? getBlocks(60) : Promise.resolve([]),
    latest ? getMempool().catch(() => null) : Promise.resolve(null),
  ]);
  const newest = recent[0] ?? blocks[0];
  const lowest = blocks.at(-1)?.height ?? 0;
  const catchingUp = status.indexed_blocks <= status.height;
  const room = status.max_block_bytes;

  return (
    <>
      {latest && <AutoRefresh seconds={5} />}
      {latest && (
        <section className="mb-8">
          <div className="mb-5 flex flex-wrap items-end justify-between gap-x-8 gap-y-2">
            <div>
              <p className="text-sm text-slate">
                {status.network} · {status.chain_tag ?? `chain id ${status.chain_id}`}
              </p>
              <h1 className="font-display text-4xl font-extrabold tracking-tight sm:text-5xl">
                Block <span className="tabular-nums">{group(status.height)}</span>
              </h1>
            </div>
            <p className="max-w-md text-sm text-slate">
              Each block is sealed by SHA3-256 proof of work, and every payment in it is signed with a post-quantum
              signature.
            </p>
          </div>
          <Arrivals blocks={recent} now={status.time} target={status.block_time_secs} />
          <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-4 rounded-lg border border-line bg-card px-4 py-4 sm:grid-cols-3 lg:grid-cols-5">
            <Figure label="Last block" value={newest ? age(status.time, newest.timestamp) : "–"} />
            <Figure label="Network hash rate" value={hashRate(status.hash_rate)} />
            <Figure label="Difficulty" value={group(status.next_difficulty)} />
            <Figure label="Reward per block" value={`${coins(status.next_reward_coins)} ${TICKER}`} />
            <Figure label="Peers of this node" value={group(status.peers)} />
          </dl>
          {pool && (
            <div className="mt-4">
              <NextBlock pool={pool} />
            </div>
          )}
        </section>
      )}

      <section>
        <h2 className="mb-3 font-display text-xl font-bold">{latest ? "Latest blocks" : `Blocks below ${group(before)}`}</h2>
        {latest && catchingUp && (
          <p className="mb-3 text-sm text-slate">
            Still reading the chain: {group(status.indexed_blocks)} of {group(status.height + 1)} blocks so far.
          </p>
        )}
        <div className="overflow-x-auto rounded-lg border border-line bg-card">
          <table className="w-full text-left whitespace-nowrap">
            <thead className="text-sm text-slate">
              <tr className="border-b border-line">
                <th className="px-4 py-2.5 font-medium">Height</th>
                <th className="px-4 py-2.5 font-medium">Hash</th>
                <th className="px-4 py-2.5 font-medium">Found</th>
                <th className="px-4 py-2.5 font-medium">Mined by</th>
                <th className="px-4 py-2.5 text-right font-medium">Transactions</th>
                <th className="px-4 py-2.5 text-right font-medium">Size</th>
                {room && <th className="px-4 py-2.5 text-right font-medium">Full</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {blocks.map((block) => (
                <tr key={block.hash}>
                  <td className="px-4 py-2.5 font-semibold tabular-nums">
                    <Link href={`/block/${block.height}`} className="text-verdigris hover:underline">
                      {group(block.height)}
                    </Link>
                  </td>
                  <td className="px-4 py-2.5">
                    <WorkHash hash={block.hash} short />
                  </td>
                  <td className="px-4 py-2.5 text-sm" title={utc(block.timestamp)}>
                    {age(status.time, block.timestamp)}
                  </td>
                  <td className="px-4 py-2.5">
                    {block.height === 0 ? <span className="text-sm text-slate">genesis</span> : <AddressLink address={block.miner} short />}
                  </td>
                  <td className={`px-4 py-2.5 text-right tabular-nums ${block.transactions > 0 ? "font-semibold text-amber" : "text-slate"}`}>
                    {block.transactions}
                  </td>
                  <td className="px-4 py-2.5 text-right text-sm text-slate tabular-nums">{bytes(block.size_bytes)}</td>
                  {room && <td className="px-4 py-2.5 text-right text-sm text-slate tabular-nums">{full(block.size_bytes, room)}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <Pager>
          {!latest && <Link href="/">Latest blocks</Link>}
          {lowest > 0 && <Link href={`/?before=${lowest}`}>Older blocks</Link>}
        </Pager>
      </section>
    </>
  );
}

function Figure({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-sm text-slate">{label}</dt>
      <dd className="font-display text-xl font-bold tabular-nums">{value}</dd>
    </div>
  );
}
