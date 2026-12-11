import { NODE_API } from "@/lib/api";
import { limiter, visitorOf } from "@/lib/visitor";

/**
 * Checks a signed message: the node checks the signature and says which key
 * the address answers to now. A signed message is public by nature (it is
 * made to be shown), and nothing here is kept.
 */
const mayCheck = limiter(30);
/** The largest signature there is, in hex, with a full-length message, is well under this. */
const MAX_CHARS = 120_000;

function answer(status: number, body: string): Response {
  return new Response(body, { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
}

const refuse = (status: number, error: string) => answer(status, JSON.stringify({ error }));

export async function POST(request: Request) {
  if (!mayCheck(visitorOf(request.headers))) return refuse(429, "Too many checks from here just now. Try again in a minute.");
  const body = (await request.text()).trim();
  if (body.length > MAX_CHARS || !body.startsWith("{")) return refuse(400, "This is not a signed message. It starts with { and ends with }; paste all of it.");
  try {
    const response = await fetch(`${NODE_API}/api/verify-message`, { method: "POST", body, cache: "no-store", signal: AbortSignal.timeout(20000) });
    return answer(response.status, await response.text());
  } catch {
    return refuse(503, "The explorer could not check this just now. Try again shortly.");
  }
}
