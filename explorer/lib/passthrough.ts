import { NODE_API } from "@/lib/api";
import { limiter, visitorOf } from "@/lib/visitor";

/**
 * Public, read-only answers straight from the node, for programs that follow
 * the chain (a service that tells a wallet a payment has arrived, a block
 * watcher). Everything here is already on the explorer's pages; this is the
 * same in JSON. One caller is limited so that it cannot occupy the node.
 */
const mayRead = limiter(600);

function answer(status: number, body: string): Response {
  return new Response(body, { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
}

export async function passthrough(request: Request, path: string): Promise<Response> {
  if (!mayRead(visitorOf(request.headers))) return answer(429, JSON.stringify({ error: "too many requests; try again in a minute" }));
  try {
    const response = await fetch(`${NODE_API}${path}`, { cache: "no-store", signal: AbortSignal.timeout(20000) });
    return answer(response.status, await response.text());
  } catch {
    return answer(503, JSON.stringify({ error: "the node did not answer" }));
  }
}
