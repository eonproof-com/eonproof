import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

/** Typed access to the wallet's Rust side. Keys never cross this boundary. */

export type SchemeInfo = { name: string; note: string; recommended: boolean };
export type WalletEntry = { name: string; address: string; scheme: string; account: number };
/** A wallet on this computer, seen from the open one: `same_phrase` ones open without a password. */
export type AccountEntry = WalletEntry & { current: boolean; same_phrase: boolean };
export type Session = { name: string; address: string; scheme: string; has_phrase: boolean; locks_in_secs: number; account: number };
/** This build's version, as shown to the user. */
export const VERSION: string = __APP_VERSION__;

export type Candidate = { scheme: string; address: string; balance: string | null; used: boolean; recommended: boolean };
/** An official network this version of the wallet knows. */
/** `starts` is set (seconds since 1970) for a network that has not started as far as this wallet knows. */
export type NetworkChoice = { name: string; title: string; test: boolean; current: boolean; starts: number | null };
export type Settings = {
  node: string;
  explorer: string;
  network: { genesis: string; chain_id: number } | null;
  /** Run a node inside the wallet instead of using the one at `node`. */
  builtin_node: boolean;
  /** Keep only block headers and ask a public server for proofs. */
  light: boolean;
  /** In light mode, the servers asked instead of the network's public one. Empty means that one. */
  light_servers: string[];
};

export type MiningStatus = {
  node: "off" | "starting" | "running" | "light" | "failed";
  node_problem: string | null;
  height: number;
  peers: number;
  behind: boolean;
  mining: boolean;
  phase: "peers" | "sync" | "mining" | "idle";
  cpu: boolean;
  gpu: boolean;
  threads: number;
  cores: number;
  /** Hashes per second. */
  cpu_rate: number;
  gpu_rate: number;
  gpu_name: string | null;
  gpu_problem: string | null;
  gpu_found: number;
  address: string | null;
  /** The pool in use while mining, otherwise the one last used (HOST:PORT). Empty: mining alone. */
  pool: string;
  pool_name: string | null;
  pool_fee_percent: number | null;
  /** Why the pool is giving no work, while that is so. */
  pool_problem: string | null;
  /** Shares the pool has accepted, and blocks found for it, since mining started. */
  shares: number;
  pool_found: number;
  block_secs: number | null;
};

export type HistoryTx = {
  id: string;
  type: "transfer" | "rotate_key" | "name_commit" | "name_register" | "name_renew" | "name_transfer";
  /** For a transaction about a name: the name, unless it is a reservation, which does not say. */
  name?: string | null;
  from: string;
  to: string | null;
  amount_coins: string | null;
  new_scheme: string | null;
  /** The memo if it is plain text. */
  memo?: string | null;
  fee_coins: string;
  block_height: number;
  timestamp: number;
};

/** A saved address. */
export type Contact = { name: string; address: string };

export type Overview = {
  connected: boolean;
  problem: string | null;
  balance: string;
  pending: number;
  network: string;
  network_test: boolean;
  chain_tag: string | null;
  /** The host of this network's public explorer, if it has one. */
  explorer_site: string | null;
  maturing: string;
  maturing_rewards: number;
  unlock_in_blocks: number;
  block_time_secs: number;
  height: number;
  peers: number;
  chain_id: number;
  genesis: string;
  chain_scheme: string | null;
  key_missing: boolean;
  key_change: "none" | "pending" | "unfinished";
  new_scheme: string | null;
  history: HistoryTx[] | null;
  /** Light mode: the wallet holds only block headers. */
  light: boolean;
  /** In light mode, the newest header held is old. */
  behind: boolean;
  /** Accounts of this recovery phrase found on the chain and added since the wallet was opened. */
  found_accounts: string[];
  /** Set while the wallet waits for a network to start: its name and its start time (seconds since 1970). */
  awaiting: { title: string; starts: number } | null;
  /** True while there is no connection because the built-in node is on its way up. It ends by itself; anything else is a fault. */
  starting: boolean;
};

export type Quote = {
  to: string;
  /** Empty for none. */
  memo: string;
  amount: string;
  fee: string;
  total: string;
  balance: string;
  balance_after: string;
  size_bytes: number;
  first_payment: boolean;
  /** What the payment also pays, once, to open the recipient's account; counted in `total`. Null if nothing. */
  opens_account: string | null;
};

export type KeyChangeQuote = {
  from_scheme: string;
  to_scheme: string;
  fee: string;
  balance: string;
  balance_after: string;
  resumes: boolean;
};

/** One holder of a shared account. */
export type Holder = { position: number; scheme: string; digest: string; mine: boolean; signed: boolean };

/** An account that any `threshold` of its holders control. */
export type SharedAccount = { name: string; address: string; threshold: number; holders: Holder[]; keys: string[]; mine: boolean };

export type SharedStatus = { balance: string; pending: number; opens_at: number; height: number };

/** A transaction waiting for signatures, as read from the bytes to be signed. */
export type SigningRequest = {
  /** The request itself: the text to pass on. */
  text: string;
  kind: "payment" | "key_change" | "name";
  from: string;
  /** True if it is from the open wallet's own account, not a shared one: this wallet's signature alone completes it. */
  own: boolean;
  from_name: string | null;
  to: string | null;
  amount: string | null;
  memo: string | null;
  new_key: string | null;
  fee: string;
  /** What the chain takes on top to open the recipient's account, as the node says now; null if nothing, or if no node could be asked. */
  opens_account: string | null;
  number: number;
  needed: number;
  signed: number;
  holders: Holder[];
  proofs_missing: number;
  can_sign: boolean;
  complete: boolean;
};

/** A payment this device sent that no block has taken yet. */
export type WaitingPayment = {
  id: string;
  to: string;
  amount: string;
  memo: string;
  fee: string;
  /** The last block that can take it, and how many are left; null if it names none. */
  valid_until: number | null;
  blocks_left: number | null;
  /** True if this is itself a cancellation of an earlier payment. */
  cancels: boolean;
};

/** What putting another transaction in a waiting payment's place would cost. */
export type ReplaceQuote = {
  id: string;
  cancel: boolean;
  to: string;
  amount: string;
  memo: string;
  old_fee: string;
  fee: string;
  /** The lowest fee that replaces it, then higher ones. */
  choices: string[];
};

export type Sent = { outcome: "sent" | "unknown"; id: string; message: string | null };

export const api = {
  schemes: () => invoke<SchemeInfo[]>("schemes"),
  listWallets: () => invoke<WalletEntry[]>("list_wallets"),
  walletFolder: () => invoke<string>("wallet_folder"),
  createWallet: (name: string, password: string, scheme: string) =>
    invoke<Session>("create_wallet", { name, password, scheme }),
  unlock: (name: string, password: string) => invoke<Session>("unlock", { name, password }),
  lock: () => invoke<void>("lock_wallet"),
  accounts: () => invoke<AccountEntry[]>("accounts"),
  switchAccount: (name: string) => invoke<Session>("switch_account", { name }),
  addAccount: (name: string, password: string) => invoke<Session>("add_account", { name, password }),
  /** Looks on the chain for accounts of the open wallet's phrase not yet on this computer; returns the names added. */
  findAccounts: (password: string) => invoke<string[]>("find_accounts", { password }),
  renameWallet: (name: string) => invoke<Session>("rename_wallet", { name }),
  /** Removes the open wallet's files from this computer and locks. */
  /** Removes the open wallet, or with a name another one, which leaves the open wallet as it is. */
  removeWallet: (password: string, name?: string) => invoke<void>("remove_wallet", { password, name: name ?? null }),
  session: () => invoke<Session | null>("session"),
  /** Calls `then` whenever the wallet has locked itself. Returns what stops it. */
  onLocked: (then: () => void) => {
    const stop = listen("wallet-locked", then);
    // If listening fails, the window still finds out when it next asks for the session.
    stop.catch(() => {});
    return () => void stop.then((off) => off()).catch(() => {});
  },
  activity: () => invoke<void>("activity"),
  getSettings: () => invoke<Settings>("get_settings"),
  setSettings: (node: string, explorer: string, builtinNode: boolean, light: boolean) =>
    invoke<Settings>("set_settings", { node, explorer, builtinNode, light }),
  setLightServers: (servers: string[]) => invoke<Settings>("set_light_servers", { servers }),
  myPublicKey: () => invoke<string>("my_public_key"),
  sharedPreview: (threshold: number, keys: string[]) => invoke<SharedAccount>("shared_preview", { threshold, keys }),
  sharedAdd: (name: string, threshold: number, keys: string[]) => invoke<SharedAccount>("shared_add", { name, threshold, keys }),
  contacts: () => invoke<Contact[]>("contacts"),
  /** Saves an address under a name; an address already saved takes the new name. Answers the whole book. */
  contactSave: (name: string, address: string) => invoke<Contact[]>("contact_save", { name, address }),
  contactRemove: (address: string) => invoke<Contact[]>("contact_remove", { address }),
  sharedList: () => invoke<SharedAccount[]>("shared_list"),
  sharedRemove: (name: string) => invoke<void>("shared_remove", { name }),
  sharedStatus: (name: string) => invoke<SharedStatus>("shared_status", { name }),
  sharedPrepare: (name: string, to: string, amount: string, memo: string) => invoke<SigningRequest>("shared_prepare", { name, to, amount, memo }),
  requestView: (text: string) => invoke<SigningRequest>("request_view", { text }),
  signMessage: (message: string, password: string) => invoke<string>("sign_message", { message, password }),
  verifyMessage: (text: string) => invoke<MessageCheck>("verify_message", { text }),
  /** Who holds a name on the chain, or that it is free and what a year costs. */
  lookupName: (name: string) => invoke<NameView>("lookup_name", { name }),
  /** The address a payment typed as an address or a name goes to. */
  resolveRecipient: (text: string) => invoke<Recipient>("resolve_recipient", { text }),
  /** The account's names and any registration under way, which this moves on when it is time. */
  names: () => invoke<Names>("names"),
  registerName: (name: string, price: string) => invoke<Names>("register_name", { name, price }),
  renewName: (name: string, price: string) => invoke<Sent>("renew_name", { name, price }),
  giveName: (name: string, to: string, password: string) => invoke<Sent>("give_name", { name, to, password }),
  requestSign: (text: string, password: string) => invoke<SigningRequest>("request_sign", { text, password }),
  requestSend: (text: string) => invoke<Sent>("request_send", { text }),
  openExplorer: (what: "address" | "tx" | "block", id: string) => invoke<void>("open_explorer", { what, id }),
  miningStatus: () => invoke<MiningStatus>("mining_status"),
  /** `pool` is HOST:PORT, or empty to mine alone. */
  startMining: (cpu: boolean, gpu: boolean, threads: number, pool: string) => invoke<void>("start_mining", { cpu, gpu, threads, pool }),
  stopMining: () => invoke<void>("stop_mining"),
  forgetNetwork: () => invoke<Settings>("forget_network"),
  listNetworks: () => invoke<NetworkChoice[]>("list_networks"),
  switchNetwork: (name: string) => invoke<Settings>("switch_network", { name }),
  checkAddress: (address: string) => invoke<boolean>("check_address", { address }),
  overview: () => invoke<Overview>("overview"),
  quotePayment: (to: string, amount: string, memo: string) => invoke<Quote>("quote_payment", { to, amount, memo }),
  sendPayment: (to: string, amount: string, fee: string, memo: string) => invoke<Sent>("send_payment", { to, amount, fee, memo }),
  waiting: () => invoke<WaitingPayment[]>("waiting"),
  replaceQuote: (id: string, cancel: boolean, fee = "") => invoke<ReplaceQuote>("replace_quote", { id, cancel, fee }),
  replaceSend: (id: string, cancel: boolean, fee: string) => invoke<Sent>("replace_send", { id, cancel, fee }),
  recoveryCandidates: (phrase: string) => invoke<Candidate[]>("recovery_candidates", { phrase }),
  recoverWallet: (name: string, phrase: string, password: string, scheme: string) =>
    invoke<Session>("recover_wallet", { name, phrase, password, scheme }),
  revealPhrase: (password: string) => invoke<string>("reveal_phrase", { password }),
  quoteKeyChange: (scheme: string) => invoke<KeyChangeQuote>("quote_key_change", { scheme }),
  changeKey: (scheme: string, password: string, fee: string) => invoke<Sent>("change_key", { scheme, password, fee }),
};

/** Commands fail with a plain sentence meant for the user. */
export function message(error: unknown): string {
  return typeof error === "string" ? error : "Something went wrong. Try again.";
}

export const TICKER = "EPROOF";

/** Groups the whole part of a decimal amount in threes. */
export function coins(amount: string): string {
  const [whole, fraction] = amount.split(".");
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return fraction ? `${grouped}.${fraction}` : grouped;
}

export function group(n: number): string {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

export function shorten(text: string, head = 10, tail = 8): string {
  return text.length <= head + tail + 1 ? text : `${text.slice(0, head)}…${text.slice(-tail)}`;
}

/** Splits an address into groups of four so two can be compared by eye. */
export function chunks(address: string): string[] {
  return address.match(/.{1,4}/g) ?? [address];
}

export function when(timestamp: number): string {
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - timestamp);
  if (seconds < 90) return "just now";
  if (seconds < 5400) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 172800) return `${Math.floor(seconds / 3600)} h ago`;
  return new Date(timestamp * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

const SCHEMES: Record<string, { label: string; parts: ("classical" | "lattice" | "hash")[] }> = {
  "hybrid-ed25519-ml-dsa-65": { label: "Hybrid Ed25519 + ML-DSA-65", parts: ["classical", "lattice"] },
  "ml-dsa-65": { label: "ML-DSA-65", parts: ["lattice"] },
  "ml-dsa-87": { label: "ML-DSA-87", parts: ["lattice"] },
  "slh-dsa-shake-192s": { label: "SLH-DSA-SHAKE-192s", parts: ["hash"] },
  "slh-dsa-shake-256s": { label: "SLH-DSA-SHAKE-256s", parts: ["hash"] },
};

export function scheme(name: string) {
  return SCHEMES[name] ?? { label: name, parts: [] };
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** What checking a signed message found. */
/** A name registered on the chain. */
export type NameView = {
  name: string;
  state: "held" | "lapsed" | "free";
  owner: string | null;
  mine: boolean;
  expires_height: number | null;
  expires_in_secs: number | null;
  /** What a year of it costs now, in coins. */
  price: string;
};

export type Names = {
  names: NameView[];
  /** Registrations under way, in the order they were started. */
  registering: { name: string; step: "reserved" | "registering"; blocks_left: number }[];
  note: string | null;
  open: boolean;
  opens_at: number | null;
};

export type Recipient = { address: string; name: string | null };

export interface MessageCheck {
  address: string;
  message: string;
  scheme: string;
  /** Whether the message shows that its signer holds the address. */
  good: boolean;
  /** Whether the chain was asked which key the address answers to now. */
  checked_chain: boolean;
  verdict: string;
}
