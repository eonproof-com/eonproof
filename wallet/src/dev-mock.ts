// Development only: lets the interface run in an ordinary browser (`npm run
// dev`) with made-up data, so screens can be designed without the app shell.
// It is loaded only in development builds outside the app; see main.tsx.
import { mockIPC } from "@tauri-apps/api/mocks";

// Mainnet's start, and whether the made-up wallet has been moved there to wait for it.
const MAINNET_STARTS = Date.UTC(2027, 0, 3, 18, 15, 0) / 1000;
let awaiting = false;

const address = "ep7e247687124bcb5716653ecb3e9ebd309eca146fec7ab7ebab3775946d197b35deeb3fc9";
const friend = "epa6e88fad1968dee8870a8a0d5629b0200c07ecaa5d15584fcde185d30bdfbbc5de7b30b0";
let open = false;
let replaced: "speed" | "cancel" | null = null;
let mining: { cpu: boolean; gpu: boolean; threads: number; pool: string; since: number } | null = null;
let lastPool = "";
let myNames: string[] = [];
let registeringNames: { name: string; looks: number }[] = [];
const holder = (i: number, signed: number) => ({ position: i + 1, scheme: "hybrid-ed25519-ml-dsa-65", digest: `${"abcdef"[i] ?? "9"}4`.repeat(32), mine: i === 1, signed: i < signed });
const sharedAccount = { name: "Treasury", address: "ep" + "5c".repeat(36), threshold: 2, holders: [0, 1, 2].map((i) => holder(i, 0)), keys: ["a", "b", "c"].map((k) => `hybrid-ed25519-ml-dsa-65:${k.repeat(40)}`), mine: true };
let shared = [sharedAccount];
const request = (signed: number, to: string, amount: string, memo: string) => ({
  text: JSON.stringify({ format: "eonproof-transaction-to-sign-1", signed, to, amount, memo }),
  kind: "payment", from: sharedAccount.address, own: false, from_name: "Treasury", to, amount, memo: memo || null, new_key: null,
  fee: "0.00014102", opens_account: null, number: 0, needed: 2, signed, holders: [1, 0, 2].map((i, n) => ({ ...holder(i, 0), position: n + 1, signed: n < signed })),
  proofs_missing: 0, can_sign: signed < 2 && signed !== 1 ? true : signed === 0, complete: signed >= 2,
});
const session = { name: "Main", address, scheme: "hybrid-ed25519-ml-dsa-65", has_phrase: true, locks_in_secs: 600 };
const phrase =
  "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold";
const now = Math.floor(Date.now() / 1000);

const removed = new Set<string>();
let contacts: { name: string; address: string }[] = [];
mockIPC(async (command, args) => {
  const a = args as Record<string, string>;
  switch (command) {
    case "schemes":
      return [
        { name: "hybrid-ed25519-ml-dsa-65", note: "Recommended. Two signatures on every payment; safe unless both kinds of mathematics are broken.", recommended: true },
        { name: "ml-dsa-65", note: "Lattice-based, NIST security category 3.", recommended: false },
        { name: "slh-dsa-shake-192s", note: "Hash-based: it relies on no lattices. Larger fees and slower to sign, and the software behind it has had less review than the others.", recommended: false },
      ];
    case "list_wallets":
      return [{ name: "Main", address, scheme: session.scheme }];
    case "wallet_folder":
      return "/Users/you/Library/Application Support/org.eonproof.wallet/wallets";
    case "unlock":
      if (a.password !== "demo") throw "That password does not open this wallet.";
      open = true;
      return session;
    case "create_wallet":
      open = true;
      return session;
    case "lock_wallet":
      open = false;
      return null;
    case "accounts":
      return [
        { name: session.name, address, scheme: session.scheme, account: 0, current: true, same_phrase: true },
        ...Array.from({ length: 11 }, (_, i) => ({ name: `Account ${i + 2}`, address: address.slice(0, 5) + String(i).repeat(4) + address.slice(9), scheme: session.scheme, account: i + 1, current: false, same_phrase: true })),
      ].filter((e) => !removed.has(e.name));
    case "add_account":
      // Slow on purpose, to show what the dialog looks like while the wallet works.
      await new Promise((r) => setTimeout(r, 2500));
      if (a.password !== "demo") throw "That password does not open this wallet.";
      return session;
    case "remove_wallet":
      if (a.password !== "demo") throw "That password does not open this wallet. Nothing was removed.";
      if (a.name) {
        removed.add(String(a.name));
        return null;
      }
      open = false;
      return null;
    case "my_public_key":
      return "hybrid-ed25519-ml-dsa-65:" + "3f9a".repeat(990);
    case "shared_preview":
    case "shared_add": {
      const keys = (args as { keys: string[] }).keys;
      if (keys.length < 2) throw `A shared account has 2 to 8 keys; this has ${keys.length}.`;
      const made = { ...sharedAccount, name: a.name ?? "", threshold: Number((args as { threshold: number }).threshold), holders: keys.map((_, i) => holder(i, 0)) };
      if (command === "shared_add") shared = [made];
      return made;
    }
    case "contacts":
      return contacts;
    case "contact_save": {
      const at = String(a.address).trim();
      if (!/^ep[0-9a-f]{72}$/.test(at)) throw "This is not a valid address. One wrong character is enough; compare it with the original.";
      contacts = [...contacts.filter((c) => c.address !== at), { name: String(a.name).trim(), address: at }].sort((x, y) => x.name.localeCompare(y.name));
      return contacts;
    }
    case "contact_remove":
      contacts = contacts.filter((c) => c.address !== a.address);
      return contacts;
    case "shared_list":
      return shared;
    case "shared_remove":
      shared = [];
      return null;
    case "shared_status":
      return { balance: "420.5", pending: 0, opens_at: 5000, height: 48211 };
    case "shared_prepare":
      return request(0, a.to, a.amount, a.memo);
    case "request_view":
      if (!a.text.trim().startsWith("{")) throw "This is not a transaction to sign. Paste the whole text, from the first { to the last }.";
      return request(1, friend, "25", "rent");
    case "sign_message":
      if (a.password !== "demo") throw "That password does not open this wallet. Nothing was signed.";
      return JSON.stringify({ format: "eonproof-signed-message-1", address_prefix: "tep", address: "tep5aa1d2b9e1f8fc01c6f1a1ada7af4ccb88dafa90172d840a06c6780ba03293daaf748512", message: a.message, key: "hybrid-ed25519-ml-dsa-65:" + "ab".repeat(120) + "…", signature: "cd".repeat(160) + "…" }, null, 2);
    case "verify_message": {
      if (!a.text.trim().startsWith("{")) throw "This is not a signed message. It starts with { and ends with }; paste all of it.";
      const signed = JSON.parse(a.text) as { address: string; message: string };
      return { address: signed.address, message: signed.message, scheme: "hybrid-ed25519-ml-dsa-65", good: true, checked_chain: true, verdict: "Signed by the key this address answers to now." };
    }
    case "resolve_recipient": {
      const text = a.text.trim().toLowerCase();
      if (text.startsWith("ep") && text.length > 40) return { address: a.text.trim(), name: null };
      if (text === "glibx") return { address: friend, name: "glibx" };
      throw `Nobody holds the name ${text}. Check the spelling, or ask for the address.`;
    }
    case "lookup_name": {
      const name = a.name.trim().toLowerCase();
      const taken = name === "glibx" || myNames.includes(name);
      return { name, state: taken ? "held" : "free", owner: taken ? (myNames.includes(name) ? address : friend) : null, mine: myNames.includes(name), expires_height: taken ? 310000 : null, expires_in_secs: taken ? 300 * 86400 : null, price: name.length <= 3 ? "100" : name.length === 4 ? "10" : "1" };
    }
    case "names": {
      // Each look moves a registration one step on, as the real wallet does when it is time.
      for (const one of registeringNames) if (++one.looks >= 3) myNames.push(one.name);
      registeringNames = registeringNames.filter((one) => one.looks < 3);
      return {
        names: myNames.map((name) => ({ name, state: "held", owner: address, mine: true, expires_height: 310000, expires_in_secs: 364 * 86400, price: name.length <= 3 ? "100" : name.length === 4 ? "10" : "1" })),
        registering: registeringNames.map((one) => ({ name: one.name, step: one.looks >= 2 ? "registering" : "reserved", blocks_left: 3 - one.looks })),
        note: null,
        open: true,
        opens_at: 0,
      };
    }
    case "register_name":
      registeringNames.push({ name: a.name, looks: 0 });
      return {
        names: myNames.map((name) => ({ name, state: "held", owner: address, mine: true, expires_height: 310000, expires_in_secs: 364 * 86400, price: "1" })),
        registering: registeringNames.map((one) => ({ name: one.name, step: "reserved", blocks_left: 3 - one.looks })),
        note: null,
        open: true,
        opens_at: 0,
      };
    case "renew_name":
      return { outcome: "sent", id: "e7".repeat(32), message: null };
    case "give_name":
      if (a.password !== "demo") throw "That password does not open this wallet. Nothing was sent.";
      myNames = myNames.filter((name) => name !== a.name);
      return { outcome: "sent", id: "e8".repeat(32), message: null };
    case "request_sign": {
      if (a.password !== "demo") throw "That password does not open this wallet. Nothing was signed.";
      const before = JSON.parse(a.text) as { signed: number; to: string; amount: string; memo: string };
      return request(before.signed + 1, before.to, before.amount, before.memo);
    }
    case "request_send":
      return { outcome: "sent", id: "c7".repeat(32), message: null };
    case "session":
      return open ? session : null;
    case "activity":
      return null;
    case "list_networks":
      return [
        { name: "testnet", title: "Testnet", test: true, current: !awaiting, starts: null },
        { name: "mainnet", title: "Eonproof", test: false, current: awaiting, starts: MAINNET_STARTS },
      ];
    case "switch_network":
      awaiting = (args as { name: string }).name === "mainnet";
      return { node: "127.0.0.1:8645", explorer: "127.0.0.1:8646", builtin_node: true, light: false, light_servers: [], network: null };
    case "get_settings":
    case "set_settings":
    case "forget_network":
      return { node: "127.0.0.1:8645", explorer: "127.0.0.1:8646", builtin_node: true, light: false, light_servers: [], network: { genesis: "5e97806f55486abe09a441561d70948b4d818c7d4992ff619cb19057c32fea7e", chain_id: 2005440426 } };
    case "start_mining":
      mining = { cpu: Boolean(args && (args as Record<string, unknown>).cpu), gpu: Boolean(args && (args as Record<string, unknown>).gpu), threads: Number((args as Record<string, unknown>).threads), pool: String((args as Record<string, unknown>).pool ?? "").trim(), since: Date.now() };
      lastPool = mining.pool;
      return null;
    case "open_explorer":
      return null;
    case "stop_mining":
      mining = null;
      return null;
    case "mining_status": {
      const warm = mining !== null && Date.now() - mining.since > 3000;
      const cpuRate = mining?.cpu && warm ? 3.1e6 * mining.threads : 0;
      const gpuRate = mining?.gpu && warm ? 178.4e6 : 0;
      return {
        node: "running", node_problem: null, height: 48211, peers: 6, behind: false, mining: mining !== null, phase: mining && !warm ? "sync" : mining ? "mining" : "idle",
        cpu: mining?.cpu ?? true, gpu: mining?.gpu ?? false, threads: mining?.threads ?? 5, cores: 10, cpu_rate: cpuRate, gpu_rate: gpuRate,
        gpu_name: mining?.gpu && warm ? "Apple M4 (Metal)" : null, gpu_problem: null, gpu_found: mining?.gpu && warm ? 2 : 0, address: mining ? address : null,
        block_secs: warm && !mining?.pool && cpuRate + gpuRate > 0 ? 21.6e9 / (cpuRate + gpuRate) : null,
        pool: mining?.pool ?? lastPool, pool_name: mining?.pool && warm ? "Example Pool" : null, pool_fee_percent: mining?.pool && warm ? 1 : null,
        pool_problem: mining?.pool.startsWith("down") ? `the pool at ${mining.pool} is not answering` : null,
        shares: mining?.pool && warm ? Math.floor((Date.now() - mining.since) / 9000) : 0, pool_found: 0,
      };
    }
    case "check_address":
      return /^t?ep[0-9a-f]{72}$/.test(a.address.trim());
    case "overview":
      if (awaiting) return { connected: false, problem: "Eonproof has not started yet. The wallet is waiting and will connect by itself when it does.", starting: true, awaiting: { title: "Eonproof", starts: MAINNET_STARTS } };
      return {
        awaiting: null,
        starting: false,
        connected: true, problem: null, found_accounts: [], balance: "1284.49994543", pending: new URLSearchParams(window.location.search).get("waiting") === "more" ? 3 : 2, network: "Testnet", network_test: true, chain_tag: "EPT1", explorer_site: "explorer.testnet.eonproof.com", maturing: "3120", maturing_rewards: 312, unlock_in_blocks: 188, block_time_secs: 120, height: 48211, peers: 6, chain_id: 2005440426, light: false, behind: false,
        genesis: "5e97806f55486abe", chain_scheme: session.scheme, key_missing: false, key_change: "none", new_scheme: null,
        history: [
          { id: "a1".repeat(32), type: "transfer", from: friend, to: address, amount_coins: "250", new_scheme: null, fee_coins: "0.00003541", block_height: 48190, timestamp: now - 2400 },
          { id: "b2".repeat(32), type: "transfer", from: address, to: friend, amount_coins: "12.5", new_scheme: null, fee_coins: "0.00005457", block_height: 47112, timestamp: now - 90000 },
          { id: "c3".repeat(32), type: "rotate_key", from: address, to: null, amount_coins: null, new_scheme: "hybrid-ed25519-ml-dsa-65", fee_coins: "0.00019709", block_height: 40021, timestamp: now - 900000 },
          // A long history, as a miner in a pool has: one payout after another, up to the 50 a node gives.
          // Open the preview with ?history=long.
          ...(new URLSearchParams(window.location.search).get("history") === "long"
            ? [
                { id: "0a".repeat(32), type: "name_register" as const, name: "harbour", from: address, to: null, amount_coins: null, new_scheme: null, fee_coins: "0.00004102", block_height: 39960, timestamp: now - 950000 },
                { id: "0b".repeat(32), type: "name_commit" as const, name: null, from: address, to: null, amount_coins: null, new_scheme: null, fee_coins: "0.00003980", block_height: 39950, timestamp: now - 951000 },
                { id: "0c".repeat(32), type: "name_transfer" as const, name: "lantern", from: friend, to: address, amount_coins: null, new_scheme: null, fee_coins: "0.00004102", block_height: 39940, timestamp: now - 952000 },
              ]
            : []),
          ...(new URLSearchParams(window.location.search).get("history") === "long"
            ? Array.from({ length: 44 }, (_, i) => ({
                id: (i + 16).toString(16).padStart(2, "0").repeat(32), type: "transfer" as const, from: i % 9 === 4 ? address : friend, to: i % 9 === 4 ? friend : address,
                amount_coins: (0.4 + (i % 7) * 0.13).toFixed(2), new_scheme: null, fee_coins: "0.00003541", block_height: 39900 - i * 31, timestamp: now - 960000 - i * 3700,
              }))
            : []),
        ],
      };
    case "quote_payment":
      return { to: a.to.trim(), memo: a.memo ?? "", amount: a.amount, fee: "0.00003541", total: (Number(a.amount) + 0.00003541).toFixed(8), balance: "1284.49994543", balance_after: (1284.49994543 - Number(a.amount) - 0.00003541).toFixed(8), size_bytes: 3541, first_payment: false, opens_account: null };
    case "reveal_phrase":
      if (a.password !== "demo" && a.password.length < 10) throw "That password does not open this wallet.";
      return phrase;
    case "recovery_candidates":
      if (a.phrase.trim().split(/\s+/).length !== 24) throw "A recovery phrase has 24 words; this has " + a.phrase.trim().split(/\s+/).length + ".";
      return [
        { scheme: "hybrid-ed25519-ml-dsa-65", address, balance: "1284.49994543", used: true, recommended: true },
        { scheme: "ml-dsa-65", address: friend, balance: "0", used: false, recommended: false },
        { scheme: "slh-dsa-shake-192s", address: friend.replace("a6", "b7"), balance: "0", used: false, recommended: false },
      ];
    case "recover_wallet":
      open = true;
      return session;
    case "quote_key_change":
      return { from_scheme: session.scheme, to_scheme: a.scheme, fee: "0.00019709", balance: "1284.49994543", balance_after: "1284.49974834", resumes: false };
    case "change_key":
      if (a.password !== "demo") throw "That password does not open this wallet. Nothing was changed.";
      return { outcome: "sent", id: "e5".repeat(32), message: null };
    case "send_payment":
      return { outcome: "sent", id: "d4".repeat(32), message: null };
    case "waiting":
      return replaced === "cancel"
        ? [{ id: "f7".repeat(32), to: address, amount: "0.00000001", memo: "", fee: "0.00007082", valid_until: 48931, blocks_left: 720, cancels: true }]
        : [
            { id: (replaced ? "f6" : "d4").repeat(32), to: friend, amount: "40", memo: "order 1042", fee: replaced ? "0.00017705" : "0.00003541", valid_until: 48931, blocks_left: 720, cancels: false },
            { id: "d5".repeat(32), to: friend, amount: "0.00005", memo: "", fee: "0.00003541", valid_until: 48931, blocks_left: 720, cancels: false },
          ];
    case "replace_quote":
      return {
        id: a.id, cancel: a.cancel, to: a.cancel ? address : friend, amount: a.cancel ? "0.00000001" : "40", memo: a.cancel ? "" : "order 1042",
        old_fee: "0.00003541", fee: a.fee || "0.00007082", choices: ["0.00007082", "0.00017705", "0.0003541"],
      };
    case "replace_send":
      replaced = a.cancel ? "cancel" : "speed";
      return { outcome: "sent", id: (a.cancel ? "f7" : "f6").repeat(32), message: null };
  }
  throw `unknown command ${command}`;
}, { shouldMockEvents: true });
