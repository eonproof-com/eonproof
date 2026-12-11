/** The currency's ticker symbol. */
export const TICKER = "EPROOF";

/** Groups the digits of a whole number in threes: "1234567" -> "1,234,567". */
export function group(value: number | string): string {
  return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/** Formats a decimal coin amount, grouping only the whole part. */
export function coins(amount: string): string {
  const [whole, fraction] = amount.split(".");
  return fraction ? `${group(whole)}.${fraction}` : group(whole);
}

/** A fee rate in base units per byte: "2", "2.5", "12.25". A coin is 100,000,000 base units. */
export function rate(perByte: number): string {
  const text = Number.isInteger(perByte) ? String(perByte) : perByte.toFixed(2).replace(/0$/, "");
  return `${group(text.split(".")[0])}${text.includes(".") ? `.${text.split(".")[1]}` : ""} ${perByte === 1 ? "base unit" : "base units"}`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

/** How much of a block's room its bytes take: "0.1%", "37%". */
export function full(size: number, room: number): string {
  const share = (size / room) * 100;
  return `${share < 10 ? share.toFixed(1) : share.toFixed(0)}%`;
}

/** A compact hash rate from hashes per second (given as a decimal string). */
export function hashRate(perSecond: string): string {
  const units = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
  let value = Number(perSecond);
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return `${value >= 100 || unit === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
}

export function age(now: number, then: number): string {
  const s = Math.max(0, now - then);
  if (s < 90) return `${s} s ago`;
  if (s < 5400) return `${Math.floor(s / 60)} min ago`;
  if (s < 172800) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} days ago`;
}

export function duration(seconds: number): string {
  if (seconds < 90) return `${seconds} s`;
  if (seconds < 5400) return seconds % 60 ? `${Math.floor(seconds / 60)} min ${seconds % 60} s` : `${seconds / 60} min`;
  return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`;
}

export function utc(timestamp: number): string {
  return new Date(timestamp * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
}

/** First and last characters of a long identifier, for table cells. */
export function shorten(text: string, head = 10, tail = 8): string {
  return text.length <= head + tail + 1 ? text : `${text.slice(0, head)}…${text.slice(-tail)}`;
}

const SCHEMES: Record<string, { label: string; parts: ("classical" | "lattice" | "hash")[] }> = {
  "hybrid-ed25519-ml-dsa-65": { label: "Hybrid Ed25519 + ML-DSA-65", parts: ["classical", "lattice"] },
  "ml-dsa-65": { label: "ML-DSA-65", parts: ["lattice"] },
  "ml-dsa-87": { label: "ML-DSA-87", parts: ["lattice"] },
  "slh-dsa-shake-192s": { label: "SLH-DSA-SHAKE-192s", parts: ["hash"] },
  "slh-dsa-shake-256s": { label: "SLH-DSA-SHAKE-256s", parts: ["hash"] },
};

/** How to present a signature scheme: its name and the kinds of mathematics it rests on. */
export function scheme(name: string) {
  return SCHEMES[name] ?? { label: name, parts: [] };
}

/** What a transaction about a name does, in a few words; null for any other transaction. */
export function nameAction(tx: { type: string; name?: string | null }): string | null {
  switch (tx.type) {
    case "name_commit":
      return "Reserves a name";
    case "name_register":
      return `Registers ${tx.name ?? "a name"}`;
    case "name_renew":
      return `Renews ${tx.name ?? "a name"}`;
    case "name_transfer":
      return `Hands on ${tx.name ?? "a name"}`;
    default:
      return null;
  }
}
