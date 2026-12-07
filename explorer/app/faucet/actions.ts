"use server";

import { headers } from "next/headers";
import { drip, type Drip } from "@/lib/faucet";
import { visitorOf } from "@/lib/visitor";

export type FaucetState = Drip | null;

const visitor = async () => visitorOf(await headers());

export async function requestCoins(_previous: FaucetState, form: FormData): Promise<FaucetState> {
  const address = String(form.get("address") ?? "").trim();
  if (!/^[a-z]{1,8}[0-9a-f]{72}$/.test(address)) {
    return { ok: false, message: "That is not a valid address. Copy it from the Receive screen of your wallet." };
  }
  return drip(address, await visitor());
}
