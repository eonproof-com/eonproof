"use server";

import { headers } from "next/headers";
import { drip, type Drip } from "@/lib/faucet";

export type FaucetState = Drip | null;

/**
 * Who is asking, as far as this server can tell. Behind a proxy, the last
 * address in X-Forwarded-For is the one the proxy itself saw; earlier ones
 * are whatever the visitor chose to send. With no proxy every visitor counts
 * as the same one, which errs on the side of giving out less.
 */
async function visitor(): Promise<string> {
  const forwarded = (await headers()).get("x-forwarded-for") ?? "";
  const last = forwarded.split(",").at(-1)?.trim() ?? "";
  return /^[0-9a-fA-F.:]{2,45}$/.test(last) ? last : "unknown";
}

export async function requestCoins(_previous: FaucetState, form: FormData): Promise<FaucetState> {
  const address = String(form.get("address") ?? "").trim();
  if (!/^[a-z]{1,8}[0-9a-f]{72}$/.test(address)) {
    return { ok: false, message: "That is not a valid address. Copy it from the Receive screen of your wallet." };
  }
  return drip(address, await visitor());
}
