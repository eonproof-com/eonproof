import type { Metadata } from "next";
import { TxTable } from "@/components/tx-table";
import { Fact, Facts, Notice, PageTitle, SchemeBadge } from "@/components/ui";
import { getAddress } from "@/lib/api";
import { TICKER, coins, group } from "@/lib/format";

export const metadata: Metadata = { title: "Address" };

export default async function AddressPage({ params }: PageProps<"/address/[address]">) {
  const { address } = await params;
  const info = await getAddress(address.toLowerCase());
  if (!info) {
    return (
      <Notice title="This is not a valid address">
        <p>
          Addresses start with <span className="font-mono text-sm">ep</span> and end in a checksum, so a single wrong
          character is caught. Compare it with the original, character by character.
        </p>
      </Notice>
    );
  }
  const shown = info.transactions.length;

  return (
    <>
      <PageTitle kind="Address">
        <span className="tabular-nums">{coins(info.balance_coins)}</span> <span className="text-slate">{TICKER}</span>
      </PageTitle>
      <Facts>
        <Fact label="Address">
          <span className="font-mono text-xs break-all">{info.address}</span>
        </Fact>
        <Fact label="Signing key">
          {(info.key_kind ?? info.key_scheme) ? (
            <SchemeBadge name={info.key_kind ?? info.key_scheme ?? ""} />
          ) : (
            <span className="text-slate">Not published yet. An account reveals its key with its first transaction.</span>
          )}
        </Fact>
        <Fact label="Transactions sent">{group(info.transactions_sent)}</Fact>
        {info.names && info.names.length > 0 && (
          <Fact label={info.names.length === 1 ? "Name" : "Names"}>
            {info.names.map((name) => (
              <span key={name.name} className="mr-3 inline-block">
                <strong>{name.name}</strong>
                {name.state === "lapsed" && <span className="ml-1 text-sm text-amber">ran out, can still be renewed</span>}
              </span>
            ))}
            <p className="mt-1 text-sm text-slate">Registered on the chain to this address. Searching for a name leads here.</p>
          </Fact>
        )}
      </Facts>

      <h2 className="mt-10 mb-3 font-display text-xl font-bold">Transactions</h2>
      {shown === 0 ? (
        <p className="text-slate">
          No confirmed payment has been sent from or to this address. Mining rewards arrive without a transaction, so
          they change the balance but are not listed here, and they are added only once they can be spent.
        </p>
      ) : (
        <>
          {info.transaction_count > shown && (
            <p className="mb-3 text-sm text-slate">
              The most recent {shown} of {group(info.transaction_count)}.
            </p>
          )}
          <TxTable txs={info.transactions} viewpoint={info.address} />
        </>
      )}
    </>
  );
}
