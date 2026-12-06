"use client";

import Link from "next/link";
import { useActionState } from "react";
import { requestCoins, type FaucetState } from "@/app/faucet/actions";

export function FaucetForm({ amount, ticker }: { amount: string; ticker: string }) {
  const [state, action, pending] = useActionState<FaucetState, FormData>(requestCoins, null);
  return (
    <form action={action} className="space-y-3">
      <label htmlFor="address" className="block text-sm font-semibold">
        Your address
      </label>
      <div className="flex flex-wrap gap-2">
        <input
          id="address"
          name="address"
          required
          autoComplete="off"
          spellCheck={false}
          placeholder="Paste your address"
          className="min-w-0 flex-1 basis-72 rounded-md border border-line bg-fog px-3 py-2 font-mono text-xs"
        />
        <button type="submit" disabled={pending} className="rounded-md bg-ink px-4 py-2 text-sm font-semibold text-fog disabled:opacity-60">
          {pending ? "Sending…" : `Send me ${amount} ${ticker}`}
        </button>
      </div>
      <div aria-live="polite" className="min-h-6 text-sm">
        {state?.ok === false && <p className="text-amber">{state.message}</p>}
        {state?.ok && (
          <p>
            Sent {state.amount_coins} {ticker}. It arrives with the next block, usually within a few minutes:{" "}
            <Link href={`/address/${state.to}`} className="font-semibold text-verdigris hover:underline">
              watch your address
            </Link>
            .
          </p>
        )}
      </div>
    </form>
  );
}
