import type { Metadata } from "next";
import Link from "next/link";
import { AddressLink, Fact, Facts, Notice, PageTitle, SchemeBadge, WorkHash } from "@/components/ui";
import { getStatus, getTx } from "@/lib/api";
import { TICKER, age, bytes, coins, group, utc } from "@/lib/format";

export const metadata: Metadata = { title: "Transaction" };

export default async function TxPage({ params }: PageProps<"/tx/[id]">) {
  const { id } = await params;
  const [tx, status] = await Promise.all([getTx(id.toLowerCase()), getStatus()]);
  if (!tx) {
    return (
      <Notice title="No confirmed transaction has this id">
        <p>
          If you sent it moments ago it may still be waiting for a block; there are {group(status.pending_transactions)}{" "}
          waiting now. Check the id for typing mistakes, then try again shortly.
        </p>
      </Notice>
    );
  }

  return (
    <>
      <PageTitle kind="Transaction">
        {tx.type === "transfer" ? `${coins(tx.amount_coins ?? "0")} ${TICKER} sent` : "Signing key changed"}
      </PageTitle>
      <Facts>
        <Fact label="Id">
          <span className="font-mono text-xs break-all">{tx.id}</span>
        </Fact>
        <Fact label="Status">
          <span className="font-semibold text-verdigris">Confirmed</span>{" "}
          <span className="text-slate">
            {tx.confirmations === 1 ? "1 confirmation" : `${group(tx.confirmations)} confirmations`}
          </span>
        </Fact>
        <Fact label="Confirmed">
          {utc(tx.timestamp)} <span className="text-slate">({age(status.time, tx.timestamp)})</span>
        </Fact>
        <Fact label="In block">
          <Link href={`/block/${tx.block_height}`} className="font-semibold text-verdigris hover:underline">
            {group(tx.block_height)}
          </Link>{" "}
          <span className="text-slate">position {tx.position}</span>
          <div>
            <WorkHash hash={tx.block_hash} />
          </div>
        </Fact>
        <Fact label="From">
          <AddressLink address={tx.from} />
        </Fact>
        {tx.to && (
          <Fact label="To">
            <AddressLink address={tx.to} />
          </Fact>
        )}
        {tx.amount_coins !== null && (
          <Fact label="Amount">
            <strong>{coins(tx.amount_coins)} {TICKER}</strong>
          </Fact>
        )}
        {tx.memo_hex && (
          <Fact label="Memo">
            <span className="font-mono text-sm break-all">{tx.memo ?? tx.memo_hex}</span>
            <p className="mt-1 text-sm text-slate">
              {tx.memo ? "Attached by the sender, for example an order number or a deposit tag." : "Attached by the sender. It is not text, so its bytes are shown."}
            </p>
          </Fact>
        )}
        {tx.new_scheme && (
          <Fact label="New signing key">
            <SchemeBadge name={tx.new_scheme} />
            <p className="mt-1 text-sm text-slate">
              The account keeps its address. From this block on, only the new key can sign for it.
            </p>
          </Fact>
        )}
        <Fact label="Fee">{coins(tx.fee_coins)} {TICKER}</Fact>
        {tx.registers_key && (
          <Fact label="First key">
            <SchemeBadge name={tx.registers_key} />
            <p className="mt-1 text-sm text-slate">This was the account&apos;s first transaction, so it carried its public key.</p>
          </Fact>
        )}
        <Fact label="Size">
          {bytes(tx.size_bytes)} <span className="text-slate">of which the signature is {bytes(tx.signature_bytes)}</span>
        </Fact>
        <Fact label="Sequence number">
          <span className="tabular-nums">{tx.nonce}</span>{" "}
          <span className="text-slate">counts this account&apos;s transactions, starting at 0</span>
        </Fact>
      </Facts>
    </>
  );
}
