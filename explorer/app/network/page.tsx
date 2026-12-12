import Link from "next/link";
import type { Metadata } from "next";
import { AutoRefresh } from "@/components/auto-refresh";
import { AddressLink, PageTitle } from "@/components/ui";
import { getNetwork, getStatus, type Network, type Supply } from "@/lib/api";
import { age, coins, duration, group, hashRate } from "@/lib/format";

export const metadata: Metadata = { title: "Network" };

/** One colour per address, in order of blocks found over the week; the rest share the last. */
const COLOURS = ["var(--verdigris)", "var(--violet)", "var(--amber)", "#c2557a", "#3d7fc9", "var(--slate)"];

export default async function NetworkPage({ searchParams }: PageProps<"/network">) {
  const params = await searchParams;
  const span = params.span === "week" ? "week" : "day";
  const [status, network] = await Promise.all([getStatus(), getNetwork()]);
  const target = network.block_time_secs;
  const window = network[span];
  const colour = new Map(network.week.miners.map((m, i) => [m.address, COLOURS[Math.min(i, COLOURS.length - 1)]]));
  const tip = network.recent.at(-1);

  // By the clock: how many blocks the last three hours held, however fast the ones before came.
  const lately = network.recent.filter((b) => b.timestamp > network.time - 10800).length;
  const pace = lately > 0 && lately < network.recent.length ? Math.round(10800 / lately) : null;
  const expected = Math.round(86400 / target);

  return (
    <>
      <AutoRefresh seconds={20} />
      <PageTitle kind={status.network}>Network</PageTitle>

      <dl className="grid grid-cols-2 gap-x-6 gap-y-4 rounded-lg border border-line bg-card px-4 py-4 sm:grid-cols-3 lg:grid-cols-6">
        <Figure label="Height" value={group(network.height)} note={tip ? `last block ${age(network.time, tip.timestamp)}` : undefined} />
        <Figure label="Block time, last 3 hours" value={pace ? duration(pace) : "–"} note={`target ${duration(target)}`} />
        <Figure label="Blocks, last 24 hours" value={group(network.day.blocks)} note={`${group(expected)} at the target pace`} />
        <Figure label="Network hash rate" value={hashRate(status.hash_rate)} note={`difficulty ${group(network.next_difficulty)}`} />
        <Figure label="Mining addresses" value={group(network.day.miners.length)} note={`${group(network.week.miners.length)} over 7 days`} />
        <Figure label="Peers of this node" value={group(network.peers)} note="the network has at least this many more nodes" />
      </dl>

      {network.supply && <SupplySection supply={network.supply} height={network.height} />}

      <section className="mt-8">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
          <h2 className="font-display text-xl font-bold">Who found the blocks</h2>
          <p className="text-sm text-slate">The newest {network.recent.length} blocks, oldest on the left. A taller bar took longer to find.</p>
        </div>
        <div className="rounded-lg border border-line bg-card">
          <div className="px-4 pb-4 pt-6">
            <Ribbon network={network} colour={colour} />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-2.5 text-sm">
            <p className="text-slate">
              {group(window.blocks)} blocks in the last {span === "day" ? "24 hours" : "7 days"}, paid to {group(window.miners.length)}{" "}
              {window.miners.length === 1 ? "address" : "addresses"}
            </p>
            <nav className="flex gap-1" aria-label="Span of time">
              {(["day", "week"] as const).map((s) => (
                <Link
                  key={s}
                  href={s === "day" ? "/network" : "/network?span=week"}
                  aria-current={span === s ? "true" : undefined}
                  className={`rounded-md px-2.5 py-1 ${span === s ? "bg-tint font-semibold text-verdigris" : "text-slate hover:text-ink"}`}
                >
                  {s === "day" ? "24 hours" : "7 days"}
                </Link>
              ))}
            </nav>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-t border-line text-sm">
              <thead>
                <tr className="text-left text-slate">
                  <th className="px-4 py-2 font-normal">Rewards paid to</th>
                  <th className="w-[34%] px-4 py-2 font-normal">Share of blocks</th>
                  <th className="px-4 py-2 text-right font-normal">Blocks</th>
                  <th className="px-4 py-2 text-right font-normal">Last block</th>
                </tr>
              </thead>
              <tbody>
                {window.miners.map((m) => {
                  const part = m.blocks / Math.max(1, window.blocks);
                  return (
                    <tr key={m.address} className="border-t border-line">
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <span className="mr-2 inline-block size-2.5 rounded-sm align-middle" style={{ background: colour.get(m.address) ?? COLOURS.at(-1) }} />
                        <AddressLink address={m.address} short />
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <div className="h-2 min-w-16 flex-1 overflow-hidden rounded-full bg-fog">
                            <div className="h-full rounded-full" style={{ width: `${part * 100}%`, background: colour.get(m.address) ?? COLOURS.at(-1) }} />
                          </div>
                          <span className="w-12 text-right tabular-nums">{(part * 100).toFixed(1)}%</span>
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-right tabular-nums">{group(m.blocks)}</td>
                      <td className="px-4 py-2.5 text-right whitespace-nowrap text-slate">{age(network.time, m.last_block_time)}</td>
                    </tr>
                  );
                })}
                {window.miners.length === 0 && (
                  <tr className="border-t border-line">
                    <td colSpan={4} className="px-4 py-4 text-slate">
                      No block was found in this time.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
        <p className="mt-2 text-sm text-slate">
          An address is where a block&apos;s reward went, not a person: one miner can use several addresses, and several miners can share one.
        </p>
      </section>

      <section className="mt-8">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
          <h2 className="font-display text-xl font-bold">Difficulty, last 7 days</h2>
          <p className="text-sm text-slate">It rises when blocks come faster than one every {duration(target)}, and falls when they come slower.</p>
        </div>
        <div className="rounded-lg border border-line bg-card px-4 py-4">
          <Difficulty points={network.difficulty} />
        </div>
      </section>
    </>
  );
}

const DESTROYED_FOR = {
  names: { title: "Paid for names", note: "The price of registering or renewing a name." },
  accounts: { title: "Paid to open accounts", note: "Charged once when an address first receives coins." },
} as const;

/** Coins mined, coins destroyed, and the two addresses the destroyed ones sit at. */
function SupplySection({ supply, height }: { supply: Supply; height: number }) {
  const charge = supply.account_charge_height;
  return (
    <section className="mt-8">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <h2 className="font-display text-xl font-bold">Supply</h2>
        <p className="text-sm text-slate">Coins come only from block rewards. Some are destroyed and never come back.</p>
      </div>
      <div className="rounded-lg border border-line bg-card">
        <dl className="grid grid-cols-2 gap-x-6 gap-y-4 px-4 py-4 lg:grid-cols-4">
          <Figure label="Mined so far" value={coins(supply.issued_coins)} note={`of ${coins(supply.cap_coins)} that can ever be mined`} />
          <Figure label="Destroyed" value={coins(supply.destroyed_coins)} note="held where no key can spend them" />
          <Figure label="Not destroyed" value={coins(supply.remaining_coins)} note="mined so far, less destroyed" />
          <Figure label="Still to be mined" value={coins(supply.unmined_coins)} note="the reward halves as it runs out" />
        </dl>
        <div className="border-t border-line px-4 py-4">
          <p className="text-sm text-slate">
            Destroyed coins are not erased. They are paid to two addresses that were made from a label, not from a key, so
            nobody can ever sign for them. Anyone can check the totals below against the chain.
          </p>
          <ul className="mt-3 space-y-3">
            {supply.destroyed.map((row) => (
              <li key={row.for} className="grid gap-x-6 gap-y-1 sm:grid-cols-[14rem_1fr_auto] sm:items-baseline">
                <div>
                  <p className="font-semibold">{DESTROYED_FOR[row.for].title}</p>
                  <p className="text-xs text-slate">
                    {DESTROYED_FOR[row.for].note}
                    {row.for === "accounts" && charge !== null && charge > height && ` Starts at block ${group(charge)}.`}
                  </p>
                </div>
                <AddressLink address={row.address} />
                <p className="font-mono text-sm tabular-nums sm:text-right">{coins(row.coins)}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}

function Figure({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div>
      <dt className="text-sm text-slate">{label}</dt>
      <dd className="font-display text-xl font-bold tabular-nums">{value}</dd>
      {note && <dd className="text-xs leading-snug text-slate">{note}</dd>}
    </div>
  );
}

/** One bar a block, coloured by the address it paid; the height is how long it took, up to five times the target. */
function Ribbon({ network, colour }: { network: Network; colour: Map<string, string> }) {
  const target = network.block_time_secs;
  const cap = target * 5;
  const bars = network.recent.slice(1).map((b, i) => ({ ...b, took: Math.max(1, b.timestamp - network.recent[i].timestamp) }));
  return (
    <div className="relative h-28" role="img" aria-label="The newest blocks, coloured by the address each one paid">
      <div className="absolute inset-x-0 border-t border-dashed border-slate/50" style={{ bottom: `${(target / cap) * 100}%` }}>
        <span className="absolute -top-5 left-0 bg-card pr-1 text-xs text-slate">target {duration(target)}</span>
      </div>
      <div className="absolute inset-0 flex items-end gap-px">
        {bars.map((b) => (
          <Link
            key={b.height}
            href={`/block/${b.height}`}
            title={`Block ${group(b.height)}, found in ${duration(b.took)}`}
            className="min-w-0 flex-1 rounded-t-[1px] hover:opacity-60"
            style={{ height: `${Math.max(4, (Math.min(b.took, cap) / cap) * 100)}%`, background: colour.get(b.miner) ?? COLOURS.at(-1) }}
          />
        ))}
      </div>
    </div>
  );
}

function Difficulty({ points }: { points: [number, number, string][] }) {
  if (points.length < 2) return <p className="text-sm text-slate">Not enough blocks yet to draw this.</p>;
  const values = points.map((p) => Number(p[2]));
  const [from, to] = [points[0][1], points.at(-1)![1]];
  const top = Math.max(...values);
  const W = 1000;
  const H = 160;
  const x = (t: number) => ((t - from) / Math.max(1, to - from)) * W;
  const y = (v: number) => H - (v / top) * (H - 8);
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(p[1]).toFixed(1)} ${y(values[i]).toFixed(1)}`).join(" ");
  return (
    <figure>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="h-40 w-full" role="img" aria-label={`Difficulty from ${group(values[0])} to ${group(values.at(-1)!)}`}>
        <path d={`${line} L${W} ${H} L0 ${H} Z`} fill="var(--tint)" />
        <path d={line} fill="none" stroke="var(--verdigris)" strokeWidth="2" vectorEffect="non-scaling-stroke" />
      </svg>
      <figcaption className="mt-2 flex justify-between text-xs text-slate">
        <span>{new Date(from * 1000).toISOString().slice(0, 10)}</span>
        <span>
          highest {group(top)} · now {group(values.at(-1)!)}
        </span>
        <span>{new Date(to * 1000).toISOString().slice(0, 10)}</span>
      </figcaption>
    </figure>
  );
}
