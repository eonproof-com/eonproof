import { NODE_API } from "@/lib/api";
import { limiter, visitorOf } from "@/lib/visitor";

/**
 * What a wallet in light mode asks a full node: block headers, and proofs
 * against them (see docs/DESIGN.md, "Wallets that keep only headers").
 * Passed through to the node as they are. The wallet checks every answer
 * against proof of work, so nothing here needs to be trusted or kept secret;
 * the limits are only to keep one caller from occupying the node.
 */
const READS = /^(headers|account\/[a-z]{1,8}[0-9a-f]{72}|history\/[a-z]{1,8}[0-9a-f]{72}|tx\/[0-9a-f]{64}|name\/[a-z0-9-]{3,32}|names\/[a-z]{1,8}[0-9a-f]{72})$/;
const QUERY = /^(\?[a-z]+=[0-9]{1,20}(&[a-z]+=[0-9]{1,20})?)?$/;
/** A transaction in hex: the largest the chain allows is well under this. */
const MAX_SUBMIT_CHARS = 400_000;

const mayRead = limiter(600);
const maySubmit = limiter(30);

function answer(status: number, body: string): Response {
  return new Response(body, { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}

const refuse = (status: number, error: string) => answer(status, JSON.stringify({ error }));

async function forward(path: string, init: RequestInit): Promise<Response> {
  try {
    const response = await fetch(`${NODE_API}/api/light/${path}`, { ...init, cache: "no-store", signal: AbortSignal.timeout(20000) });
    return answer(response.status, await response.text());
  } catch {
    return refuse(503, "the node did not answer");
  }
}

export async function GET(request: Request, { params }: { params: Promise<{ path: string[] }> }) {
  const path = (await params).path.join("/");
  const query = new URL(request.url).search;
  if (!READS.test(path) || !QUERY.test(query)) return refuse(404, "unknown endpoint");
  if (!mayRead(visitorOf(request.headers))) return refuse(429, "too many requests; try again in a minute");
  return forward(path + query, {});
}

export async function POST(request: Request, { params }: { params: Promise<{ path: string[] }> }) {
  if ((await params).path.join("/") !== "submit") return refuse(404, "unknown endpoint");
  if (!maySubmit(visitorOf(request.headers))) return refuse(429, "too many transactions from this address; try again in a minute");
  const body = (await request.text()).trim();
  if (body.length > MAX_SUBMIT_CHARS || !/^[0-9a-f]+$/.test(body)) return refuse(400, "the body must be a transaction in hex");
  return forward("submit", { method: "POST", body });
}
