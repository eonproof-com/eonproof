import type { Metadata } from "next";
import { AutoRefresh } from "@/components/auto-refresh";
import { NextBlock } from "@/components/next-block";
import { TxTable } from "@/components/tx-table";
import { Notice, PageTitle } from "@/components/ui";
import { getMempool, getStatus } from "@/lib/api";
import { bytes, group } from "@/lib/format";

export const metadata: Metadata = { title: "Waiting transactions" };
// What is waiting changes by the second; never rendered ahead of a request.
export const dynamic = "force-dynamic";

export default async function PendingPage() {
  const [status, pool] = await Promise.all([getStatus(), getMempool()]);
  if (!pool) {
    return (
      <Notice title="This node cannot list what is waiting">
        <p>It runs an older version. There are {group(status.pending_transactions)} transactions waiting.</p>
      </Notice>
    );
  }
  const unlisted = pool.transactions - pool.listed.length;

  return (
    <>
      <AutoRefresh seconds={5} />
      <PageTitle kind={status.network}>
        {pool.transactions === 1 ? "1 transaction waiting" : `${group(pool.transactions)} transactions waiting`}
      </PageTitle>
      <NextBlock pool={pool} />

      <h2 className="mt-10 mb-1 font-display text-xl font-bold">Waiting for a block</h2>
      <p className="mb-3 max-w-3xl text-sm text-slate">
        Signed and sent, but in no block yet: {bytes(pool.size_bytes)} in all. This is what one node holds; another may have heard of
        more, or fewer. Nothing here is final until a block includes it.
      </p>
      {pool.listed.length === 0 ? (
        <p className="rounded-lg border border-line bg-card px-4 py-6 text-slate">
          Nothing is waiting. A payment sent now would be in the next block.
        </p>
      ) : (
        <TxTable txs={pool.listed} waiting />
      )}
      {unlisted > 0 && <p className="mt-3 text-sm text-slate">And {group(unlisted)} more that are not listed.</p>}
    </>
  );
}
