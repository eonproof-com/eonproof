import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { FaucetForm } from "@/components/faucet-form";
import { AddressLink } from "@/components/ui";
import { faucetEnabled, faucetStatus } from "@/lib/faucet";
import { TICKER, coins } from "@/lib/format";

export const metadata: Metadata = { title: "Faucet" };
export const dynamic = "force-dynamic";

export default async function FaucetPage() {
  if (!faucetEnabled) notFound();
  const status = await faucetStatus();
  return (
    <div className="mx-auto max-w-2xl">
      <p className="text-sm text-slate">Test network</p>
      <h1 className="font-display text-3xl font-bold tracking-tight">Faucet</h1>
      <p className="mt-3 text-slate">
        Free coins for trying things out, so you can send a payment without mining first. They are test coins and have
        no value.
      </p>
      <section className="mt-6 rounded-lg border border-line bg-card p-5">
        {status ? (
          <FaucetForm amount={coins(status.amount_coins)} ticker={TICKER} />
        ) : (
          <p className="text-amber">The faucet is not answering right now. Try again in a few minutes.</p>
        )}
      </section>
      {status && (
        <ul className="mt-5 space-y-1 text-sm text-slate">
          <li>
            One request per address and per person every {status.wait_hours === 1 ? "hour" : `${status.wait_hours} hours`}, and nothing for an address that
            already holds enough.
          </li>
          {status.balance_coins !== null && (
            <li>
              The faucet holds {coins(status.balance_coins)} {TICKER}, refilled from mining.
            </li>
          )}
          <li>
            Finished testing? Send what you have left back to <AddressLink address={status.address} short />.
          </li>
        </ul>
      )}
    </div>
  );
}
