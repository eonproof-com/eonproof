import "server-only";

/**
 * Client for the node's read-only explorer API (`eonproof node --explorer ADDR`).
 * It runs on the server only: browsers talk to this app, never to the node.
 */
const API = (process.env.EXPLORER_API_URL ?? "http://127.0.0.1:8646").replace(/\/+$/, "");
/** Where the node's explorer interface is, for the few requests passed straight through to it. */
export const NODE_API = API;

export type Status = {
  network: string;
  chain_id: number;
  chain_tag: string | null;
  height: number;
  tip: string;
  genesis: string;
  next_difficulty: string;
  hash_rate: string;
  total_work: string;
  block_time_secs: number;
  next_reward_coins: string;
  min_fee_per_byte: number;
  /** Absent from nodes older than 0.3.2. */
  max_block_bytes?: number;
  reward_maturity_blocks: number;
  pending_transactions: number;
  peers: number;
  indexed_blocks: number;
  time: number;
};

export type BlockSummary = {
  height: number;
  hash: string;
  timestamp: number;
  miner: string;
  difficulty: string;
  transactions: number;
  size_bytes: number;
};

export type Tx = {
  id: string;
  type: "transfer" | "rotate_key" | "name_commit" | "name_register" | "name_renew" | "name_transfer";
  /** For a transaction about a name: the name. A reservation does not say which. */
  name?: string | null;
  from: string;
  to: string | null;
  amount_coins: string | null;
  new_scheme: string | null;
  /** The memo if it is plain text; `memo_hex` is its exact bytes, empty for none. */
  memo?: string | null;
  memo_hex?: string;
  fee_coins: string;
  /** In base units per byte. Absent from nodes older than 0.3.2. */
  fee_per_byte?: number;
  /** The last block the transaction may be in; null or absent if it names none. */
  valid_until?: number | null;
  size_bytes: number;
  /** Both 0 for a transaction no block holds yet. */
  block_height: number;
  timestamp: number;
  /** True while no block holds it; then the rest says only what this node's pool knows. */
  pending?: boolean;
  /** Its place in the block a miner would make now; null if that block has no room for it. */
  next_block_position?: number | null;
};

export type TxDetail = Tx & {
  block_hash: string;
  position: number;
  confirmations: number;
  nonce: string;
  signature_bytes: number;
  registers_key: string | null;
  /** What was paid for the name, besides the fee; null unless one is registered or renewed. Absent from older nodes. */
  price_coins?: string | null;
};

export type Block = {
  height: number;
  hash: string;
  prev_hash: string | null;
  /** The text the first block was made with; only the genesis block has one. */
  message?: string | null;
  timestamp: number;
  miner: string | null;
  difficulty: string;
  nonce: string;
  tx_root: string;
  state_root: string;
  size_bytes: number;
  main_chain: boolean;
  confirmations: number;
  has_next: boolean;
  subsidy_coins: string;
  fees_coins: string;
  reward_coins: string;
  reward_spendable_height: number;
  transactions: Tx[];
};

export type AddressInfo = {
  address: string;
  balance_coins: string;
  transactions_sent: string;
  key_scheme: string | null;
  /** A scheme name, or for several keys "2-of-3 multi-signature". */
  key_kind?: string | null;
  transaction_count: number;
  transactions: Tx[];
  /** The names the address holds. Absent from nodes that have none. */
  names?: NameInfo[];
};

/** A name: held by its owner, lapsed (run out, but only renewable), or free. */
export type NameInfo = {
  name: string;
  state: "held" | "lapsed" | "free";
  owner: string | null;
  expires_height: number | null;
  expires_in_secs: number | null;
  price_per_year_coins: string;
};

export type SearchHit = { type: "block" | "tx" | "address"; value: string };

/** The node could not be reached or did not answer. */
export class NodeUnavailable extends Error {
  constructor() {
    super("The node did not answer.");
    this.name = "NodeUnavailable";
  }
}

/** Returns the parsed reply, or `null` when the node says there is no such thing. */
async function get<T>(path: string): Promise<T | null> {
  let response: Response;
  try {
    response = await fetch(`${API}${path}`, { cache: "no-store", signal: AbortSignal.timeout(8000) });
  } catch {
    throw new NodeUnavailable();
  }
  if (response.status === 404 || response.status === 400) return null;
  if (!response.ok) throw new NodeUnavailable();
  return (await response.json()) as T;
}

async function must<T>(path: string): Promise<T> {
  const value = await get<T>(path);
  if (value === null) throw new NodeUnavailable();
  return value;
}

export const getStatus = () => must<Status>("/api/status");

/** Blocks found in a span of time, and which address each miner's rewards went to. */
export type MiningWindow = { seconds: number; blocks: number; miners: { address: string; blocks: number; last_block_time: number }[] };

export type Network = {
  time: number;
  height: number;
  block_time_secs: number;
  next_difficulty: string;
  peers: number;
  pending_transactions: number;
  upgrade_height: number;
  day: MiningWindow;
  week: MiningWindow;
  /** The newest blocks, oldest first. */
  recent: { height: number; timestamp: number; miner: string; difficulty: string; transactions: number }[];
  /** Height, time and difficulty at evenly spaced blocks of the last week, oldest first. */
  difficulty: [number, number, string][];
  /** Absent from a node older than this field. */
  supply?: Supply;
};

/** Coins mined so far and coins destroyed. The destroyed ones sit at addresses no key hashes to. */
export type Supply = {
  issued_coins: string;
  destroyed_coins: string;
  remaining_coins: string;
  cap_coins: string;
  unmined_coins: string;
  destroyed: { for: "names" | "accounts"; address: string; coins: string }[];
  account_charge_height: number | null;
  account_charge_coins: string | null;
};

export const getNetwork = () => must<Network>("/api/network");

/** What is waiting to be mined, as this node holds it; other nodes may hold more or less. */
export type Mempool = {
  transactions: number;
  size_bytes: number;
  min_fee_per_byte: number;
  next_block: {
    transactions: number;
    size_bytes: number;
    room_bytes: number;
    fees_coins: string;
    /** Base units per byte among what the next block would take; null when nothing waits. */
    fee_per_byte: { low: number | null; median: number | null; high: number | null };
  };
  /** More is waiting than one block takes. */
  congested: boolean;
  /** The next block's transactions in order, then some of the rest. */
  listed: Tx[];
};

/** Null from a node too old to say. */
export const getMempool = () => get<Mempool>("/api/mempool");

export async function getBlocks(limit: number, before?: number): Promise<BlockSummary[]> {
  const query = before === undefined ? `limit=${limit}` : `limit=${limit}&before=${before}`;
  return (await must<{ blocks: BlockSummary[] }>(`/api/blocks?${query}`)).blocks;
}

// Everything interpolated below is checked first, so user input never shapes the request path.
const HEX64 = /^[0-9a-f]{64}$/;
const HEIGHT = /^[0-9]{1,19}$/;
// Any network's prefix (ep on mainnet, tep on testnet); the node checks it is this network's.
const ADDRESS = /^[a-z]{1,8}[0-9a-f]{72}$/;

export const getBlock = (ref: string) =>
  HEX64.test(ref) || HEIGHT.test(ref) ? get<Block>(`/api/block/${ref}`) : Promise.resolve(null);

export const getTx = (id: string) => (HEX64.test(id) ? get<TxDetail>(`/api/tx/${id}`) : Promise.resolve(null));

export const getAddress = (address: string) =>
  ADDRESS.test(address) ? get<AddressInfo>(`/api/address/${address}`) : Promise.resolve(null);

/** A name that can be registered: 3 to 32 lowercase letters, digits and hyphens, no hyphen first, last or doubled. */
const NAME = /^(?!.*--)[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;

export function search(query: string): Promise<SearchHit | null> {
  const q = query.trim().toLowerCase().replaceAll(",", "");
  if (!(HEX64.test(q) || HEIGHT.test(q) || ADDRESS.test(q) || NAME.test(q))) return Promise.resolve(null);
  return get<SearchHit>(`/api/search?q=${q}`);
}
