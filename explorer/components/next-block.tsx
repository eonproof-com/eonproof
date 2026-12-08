import Link from "next/link";
import type { Mempool } from "@/lib/api";
import { TICKER, bytes, coins, group, rate } from "@/lib/format";

/**
 * The block a miner would make now: how much of its room the waiting
 * transactions take, one segment each, and what they pay per byte.
 */
export function NextBlock({ pool }: { pool: Mempool }) {
  const next = pool.next_block;
  const filled = next.room_bytes > 0 ? Math.min(1, next.size_bytes / next.room_bytes) : 0;
  const percent = filled > 0 && filled < 0.001 ? "under 0.1" : (filled * 100).toFixed(filled < 0.1 ? 1 : 0);
  const inNext = pool.listed.filter((tx) => tx.next_block_position != null);
  const later = pool.transactions - next.transactions;
  // A segment's width is the transaction's share of the block; its colour says whether it pays more than it has to.
  const drawn = inNext.length === next.transactions && inNext.length <= 240;

  return (
    <div className="rounded-lg border border-line bg-card">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 px-4 pt-3.5">
        <h2 className="font-display text-lg font-bold">Next block</h2>
        <p className="text-sm text-slate">
          {next.transactions === 0 ? (
            "Nothing is waiting. The next block will carry only the miner's reward."
          ) : (
            <>
              <Link href="/pending" className="font-semibold text-verdigris hover:underline">
                {next.transactions === 1 ? "1 transaction" : `${group(next.transactions)} transactions`}
              </Link>{" "}
              waiting, {bytes(next.size_bytes)} of the {bytes(next.room_bytes)} a block holds
            </>
          )}
        </p>
      </div>
      <div className="px-4 pt-3 pb-4">
        <div
          className="flex h-7 overflow-hidden rounded-md border border-line bg-fog"
          role="img"
          aria-label={`The next block is ${percent}% full`}
        >
          {drawn ? (
            inNext.map((tx) => (
              <Link
                key={tx.id}
                href={`/tx/${tx.id}`}
                title={`${bytes(tx.size_bytes)} · ${rate(tx.fee_per_byte ?? pool.min_fee_per_byte)} a byte`}
                style={{ width: `${Math.max(0.15, (tx.size_bytes / next.room_bytes) * 100)}%` }}
                className={`h-full shrink-0 border-r border-card last:border-r-0 hover:opacity-70 ${(tx.fee_per_byte ?? 0) > pool.min_fee_per_byte ? "bg-amber" : "bg-verdigris"}`}
              />
            ))
          ) : (
            <span style={{ width: `${filled * 100}%` }} className="h-full bg-verdigris" />
          )}
        </div>
        <div className="mt-2 flex flex-wrap justify-between gap-x-6 gap-y-1 text-sm text-slate">
          <span>
            <strong className="font-semibold text-ink tabular-nums">{percent}%</strong> full
            {later > 0 && (
              <>
                {" · "}
                <span className="font-semibold text-amber">{group(later)} more will wait for a later block</span>
              </>
            )}
          </span>
          {next.transactions > 0 && (
            <span>
              Fees to the miner: <span className="tabular-nums text-ink">{coins(next.fees_coins)} {TICKER}</span>
            </span>
          )}
        </div>
      </div>
      <dl className="grid grid-cols-3 gap-x-6 border-t border-line px-4 py-3">
        <Rate label="Lowest fee per byte" value={next.fee_per_byte.low} />
        <Rate label="Typical" value={next.fee_per_byte.median} />
        <Rate label="Highest" value={next.fee_per_byte.high} />
      </dl>
      <p className="border-t border-line px-4 py-2.5 text-sm text-slate">
        {pool.congested
          ? "More is waiting than one block holds. A payment gets in sooner by paying more per byte than the lowest fee above."
          : `There is room for everything waiting, so the minimum fee of ${rate(pool.min_fee_per_byte)} a byte is enough.`}
      </p>
    </div>
  );
}

function Rate({ label, value }: { label: string; value: number | null }) {
  return (
    <div>
      <dt className="text-sm text-slate">{label}</dt>
      <dd className="font-display text-lg font-bold tabular-nums">{value === null ? "–" : rate(value)}</dd>
    </div>
  );
}
