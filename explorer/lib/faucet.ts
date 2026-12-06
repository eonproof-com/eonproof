import "server-only";

/**
 * Client for a faucet (`eonproof faucet`), for test networks. The faucet
 * page exists only when FAUCET_API_URL is set. Like the node, the faucet is
 * reached from this server only, never from a browser.
 */
const FAUCET = process.env.FAUCET_API_URL?.replace(/\/+$/, "") ?? null;

export const faucetEnabled = FAUCET !== null;

export type FaucetStatus = { address: string; amount_coins: string; balance_coins: string | null; wait_hours: number };

export async function faucetStatus(): Promise<FaucetStatus | null> {
  if (!FAUCET) return null;
  try {
    const response = await fetch(`${FAUCET}/status`, { cache: "no-store", signal: AbortSignal.timeout(8000) });
    return response.ok ? ((await response.json()) as FaucetStatus) : null;
  } catch {
    return null;
  }
}

export type Drip = { ok: true; id: string; amount_coins: string; to: string } | { ok: false; message: string };

/** Asks the faucet to pay `address`. `visitor` is who is asking, for its once-per-visitor rule. */
export async function drip(address: string, visitor: string): Promise<Drip> {
  const unavailable: Drip = { ok: false, message: "The faucet is not answering right now. Try again in a few minutes." };
  if (!FAUCET) return unavailable;
  try {
    const response = await fetch(`${FAUCET}/drip`, {
      method: "POST",
      body: JSON.stringify({ address, client: visitor }),
      cache: "no-store",
      signal: AbortSignal.timeout(20000),
    });
    const reply = (await response.json()) as { id?: string; amount_coins?: string; to?: string; error?: string };
    if (response.ok && reply.id && reply.amount_coins && reply.to) {
      return { ok: true, id: reply.id, amount_coins: reply.amount_coins, to: reply.to };
    }
    return reply.error ? { ok: false, message: reply.error } : unavailable;
  } catch {
    return unavailable;
  }
}
