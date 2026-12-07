import "server-only";

/**
 * Who is asking, as far as this server can tell. Behind a proxy, the last
 * address in X-Forwarded-For is the one the proxy itself saw; earlier ones
 * are whatever the visitor chose to send. With no proxy every visitor counts
 * as the same one, which errs on the side of allowing less.
 */
export function visitorOf(headers: Headers): string {
  const forwarded = headers.get("x-forwarded-for") ?? "";
  const last = forwarded.split(",").at(-1)?.trim() ?? "";
  return /^[0-9a-fA-F.:]{2,45}$/.test(last) ? last : "unknown";
}

/** One home or office has a whole /64 of IPv6 addresses: count it as one visitor. */
function group(visitor: string): string {
  return visitor.includes(":") ? visitor.split(":").slice(0, 4).join(":") : visitor;
}

/**
 * Allows each visitor `limit` requests a minute. Kept in memory: a restart
 * forgets, which only ever allows more for a moment.
 */
export function limiter(limit: number): (visitor: string) => boolean {
  const seen = new Map<string, { since: number; count: number }>();
  return (visitor) => {
    const now = Date.now();
    const key = group(visitor);
    const entry = seen.get(key);
    if (!entry || now - entry.since >= 60_000) {
      if (seen.size > 20_000) seen.clear();
      seen.set(key, { since: now, count: 1 });
      return true;
    }
    entry.count += 1;
    return entry.count <= limit;
  };
}
