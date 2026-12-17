import type { Metadata } from "next";
import Link from "next/link";
import { AutoRefresh } from "@/components/auto-refresh";
import { AddressLink, Fact, Facts, Notice, PageTitle, SchemeBadge, WorkHash } from "@/components/ui";
import { getStatus, getTx } from "@/lib/api";
import { TICKER, age, bytes, coins, duration, group, nameAction, rate, utc } from "@/lib/format";

export const metadata: Metadata = { title: "Transaction" };

export default async function TxPage({ params }: PageProps<"/tx/[id]">) {
  const { id } = await params;
  const [tx, status] = await Promise.all([getTx(id.toLowerCase()), getStatus()]);
  if (!tx) {
    return (
      <Notice title="No transaction has this id">
        <p>
          It is in no block, and this node is not holding it among the {group(status.pending_transactions)} waiting for one. If you sent it
          moments ago it may not have reached this node yet. Check the id for typing mistakes, then try again shortly.
        </p>
      </Notice>
    );
  }

  const pending = tx.pending === true;
  const inNext = tx.next_block_position != null;

  return (
    <>
      {pending && <AutoRefresh seconds={5} />}
      <PageTitle kind={pending ? "Transaction, not yet in a block" : "Transaction"}>
        {tx.type === "transfer"
          ? `${coins(tx.amount_coins ?? "0")} ${TICKER} ${pending ? "on its way" : "sent"}`
          : nameAction(tx)
            ? `${nameAction(tx)}${pending ? ", once a block includes it" : ""}`
          : pending
            ? "Signing key about to change"
            : "Signing key changed"}
      </PageTitle>
      <Facts>
        <Fact label="Id">
          <span className="font-mono text-xs break-all">{tx.id}</span>
        </Fact>
        {pending ? (
          <>
            <Fact label="Status">
              <span className="font-semibold text-amber">Waiting for a block</span>{" "}
              <span className="text-slate">no confirmations</span>
              <p className="mt-1 text-sm text-slate">
                Signed and sent, and valid as things stand, but not final: it counts only once a block includes it. This page updates by
                itself.
              </p>
            </Fact>
            <Fact label="Expected">
              {inNext ? (
                <>
                  <strong>In the next block</strong>{" "}
                  <span className="text-slate">
                    which takes about {duration(status.block_time_secs)} on average, sometimes much longer
                  </span>
                </>
              ) : (
                <>
                  <strong>Not in the next block</strong>{" "}
                  <span className="text-slate">
                    more is waiting than one block holds, and others pay more per byte.{" "}
                    <Link href="/pending" className="font-semibold text-verdigris hover:underline">
                      See what is waiting
                    </Link>
                  </span>
                </>
              )}
            </Fact>
          </>
        ) : (
          <>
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
          </>
        )}
        <Fact label="From">
          <AddressLink address={tx.from} />
        </Fact>
        {nameAction(tx) && (
          <Fact label="Name">
            {tx.name ? <strong>{tx.name}</strong> : <span className="text-slate">Not shown yet</span>}
            <p className="mt-1 text-sm text-slate">
              {tx.type === "name_commit" && "A reservation. It hides the name until the sender registers it a few blocks later, so that nobody who sees the registration can take the name first."}
              {tx.type === "name_register" && "Registered to the sender for a year. The price of the name is destroyed; it is not part of the fee."}
              {tx.type === "name_renew" && "A year added. The price of the year is destroyed; it is not part of the fee. The name stays with its owner, whoever paid."}
              {tx.type === "name_transfer" && "Handed to another address, which now holds it for the time it had left."}
            </p>
          </Fact>
        )}
        {tx.to && (
          <Fact label={tx.type === "name_transfer" ? "Handed to" : "To"}>
            <AddressLink address={tx.to} />
          </Fact>
        )}
        {tx.amount_coins !== null && (
          <Fact label="Amount">
            <strong>{coins(tx.amount_coins)} {TICKER}</strong>
          </Fact>
        )}
        {tx.price_coins && (
          <Fact label={tx.type === "name_renew" ? "Price of the year" : "Price of the name"}>
            <strong>{coins(tx.price_coins)} {TICKER}</strong>
            {pending && <span className="text-slate"> if the next block includes it</span>}
            {tx.type === "name_register" && <p className="mt-1 text-sm text-slate">Anything paid to reserve the name is part of this.</p>}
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
              The account keeps its address. {pending ? "Once a block includes this" : "From this block on"}, only the new key can sign for it.
            </p>
          </Fact>
        )}
        <Fact label="Fee">
          {coins(tx.fee_coins)} {TICKER}
          {tx.fee_per_byte !== undefined && (
            <span className="text-slate">
              {" "}
              · {rate(tx.fee_per_byte)} a byte
              {tx.fee_per_byte <= status.min_fee_per_byte ? ", the minimum" : `, the minimum being ${rate(status.min_fee_per_byte)}`}
            </span>
          )}
        </Fact>
        {typeof tx.valid_until === "number" && (
          <Fact label="Valid until">
            Block {group(tx.valid_until)}
            <p className="mt-1 text-sm text-slate">
              {pending
                ? tx.valid_until > status.height
                  ? `${group(tx.valid_until - status.height)} more ${tx.valid_until - status.height === 1 ? "block" : "blocks"} can include it. If none does, it can never go through, and the money stays with the sender.`
                  : "No later block can include it. It will not go through, and the money stays with the sender."
                : "The sender set this as the last block it could be in."}
            </p>
          </Fact>
        )}
        {tx.registers_key && (
          <Fact label="First key">
            <SchemeBadge name={tx.registers_key} />
            <p className="mt-1 text-sm text-slate">
              {pending ? "This is" : "This was"} the account&apos;s first transaction, so it {pending ? "carries" : "carried"} its public key.
            </p>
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
