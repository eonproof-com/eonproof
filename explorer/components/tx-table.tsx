import Link from "next/link";
import type { Tx } from "@/lib/api";
import { coins, group, scheme } from "@/lib/format";
import { AddressLink, TxLink } from "./ui";

/**
 * A table of transactions. With `viewpoint`, each row also says whether that
 * address sent or received it, and which block confirmed it.
 */
export function TxTable({ txs, viewpoint }: { txs: Tx[]; viewpoint?: string }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-line bg-card">
      <table className="w-full text-left whitespace-nowrap">
        <thead className="text-sm text-slate">
          <tr className="border-b border-line">
            <th className="px-4 py-2.5 font-medium">Transaction</th>
            {viewpoint && <th className="px-4 py-2.5 font-medium">Block</th>}
            {viewpoint && <th className="px-4 py-2.5 font-medium">Direction</th>}
            <th className="px-4 py-2.5 font-medium">From</th>
            <th className="px-4 py-2.5 font-medium">To</th>
            <th className="px-4 py-2.5 text-right font-medium">Amount</th>
            <th className="px-4 py-2.5 text-right font-medium">Fee</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {txs.map((tx) => (
            <tr key={tx.id}>
              <td className="px-4 py-2.5">
                <TxLink id={tx.id} short />
              </td>
              {viewpoint && (
                <td className="px-4 py-2.5 tabular-nums">
                  <Link href={`/block/${tx.block_height}`} className="text-verdigris hover:underline">
                    {group(tx.block_height)}
                  </Link>
                </td>
              )}
              {viewpoint && <td className="px-4 py-2.5">{direction(tx, viewpoint)}</td>}
              <td className="px-4 py-2.5">
                <AddressLink address={tx.from} short />
              </td>
              <td className="px-4 py-2.5">
                {tx.to ? (
                  <AddressLink address={tx.to} short />
                ) : (
                  <span className="text-sm text-slate">new key: {scheme(tx.new_scheme ?? "").label}</span>
                )}
              </td>
              <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums">
                {tx.amount_coins === null ? "–" : coins(tx.amount_coins)}
              </td>
              <td className="px-4 py-2.5 text-right font-mono text-xs text-slate tabular-nums">{coins(tx.fee_coins)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function direction(tx: Tx, viewpoint: string) {
  if (tx.type === "rotate_key") return <span className="text-violet">Key change</span>;
  if (tx.from === viewpoint && tx.to === viewpoint) return <span className="text-slate">To itself</span>;
  if (tx.from === viewpoint) return <span className="text-slate">Sent</span>;
  return <span className="font-medium text-verdigris">Received</span>;
}
