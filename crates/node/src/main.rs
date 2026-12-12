//! `eonproof` command-line tool: run a node, manage wallets, send coins.

use eonproof::client::{self, CallError, Context, call, submit};
use eonproof::explorer;
use eonproof::networks;
use eonproof::node::{self, NodeConfig, PeerAddr, unix_now};
use eonproof::message::{SignedMessage, Verdict};
use eonproof::offline::{self, Request};
use eonproof::rpc::{self, format_coins, parse_coins};
use eonproof::spec::ChainSpec;
use eonproof::wallet::{DEFAULT_KDF_ITERATIONS, Wallet, read_password};
use eonproof_core::hash::Hash32;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::codec::{Reader, from_hex};
use eonproof_core::sig::{AccountKey, Address, MultiKey, PublicKey, Scheme};
use eonproof_core::tx::{MAX_MEMO_BYTES, Tx, TxAction, TxBody};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const DEFAULT_RPC: &str = "127.0.0.1:8645";
const DEFAULT_LISTEN: &str = "0.0.0.0:8644";

const USAGE: &str = "\
eonproof: a quantum-resistant proof-of-work blockchain

USAGE
  eonproof <command> [options]

NETWORK SETUP
  init --out FILE [--name NAME] [--chain-id N] [--message TEXT]
       [--initial-difficulty HASHES]
       [--dev [--alloc ADDRESS=COINS]... [--reward-maturity BLOCKS]]
      Create a chain specification for a new network. Every node on the
      network must use an identical copy of this file. The default economics
      are a block every 2 minutes paying 10 EPROOF, halving every 1,050,000
      blocks, for at most 21 million EPROOF, with no coins at genesis and
      mining rewards spendable after 500 blocks. --dev makes a fast local
      test network instead (a block every 10 seconds, rewards spendable at
      once), where --alloc may create test balances at genesis and
      --reward-maturity sets a waiting period to test with.
      --message puts up to 256 bytes of text into the first block. Something
      nobody could have known earlier, such as the day's headline or the hash
      of the newest Bitcoin block, shows that no block was mined before then.
      --initial-difficulty is the hashes the first blocks take on average:
      the hash rate expected at the start, times the seconds between blocks.

RUNNING A NODE
  node --network testnet | --chain FILE
       [--data DIR] [--listen ADDR] [--peer ADDR[@NODEID]]...
       [--seed HOST:PORT]... [--no-discovery] [--allow-private-peers]
       [--rpc ADDR] [--explorer ADDR] [--mine ADDRESS] [--threads N] [--prune] [--quiet]
      Run a node. --network joins a public network by name; --chain uses a
      chain file, for a private network. --listen defaults to 0.0.0.0:8644, --rpc to 127.0.0.1:8645.
      With --explorer the node also serves a read-only block explorer for
      web browsers at that address, e.g. --explorer 127.0.0.1:8646.
      With --mine the node mines and pays rewards to ADDRESS.
      With --prune the node discards the signatures of blocks older than
      about three days, which are most of the chain's size; balances and
      history are kept. Such a node cannot help a new node catch up on old
      blocks, so leave it off on a node meant to serve others.
      Give a peer as ADDR@NODEID to accept only that identity at that address
      (the node id is printed when a node starts, and by `eonproof status`).

WALLETS
  keygen --out FILE [--scheme NAME]   Create a new password-encrypted wallet.
  address --wallet FILE [--verify]    Show a wallet's address. With --verify the password is
                                      asked and the file is checked; do this before sharing it.
      Both take --network testnet to show the address the way that network
      writes it (testnet addresses start with tep, mainnet ones with ep).
      The wallet file and the key are the same on every network.
  schemes                             List the available signature schemes.

USING THE CHAIN  (these talk to a running node; --rpc ADDR to choose which)
  status                              Chain height, peers, network parameters.
  balance ADDRESS                     Balance of an address.
  block HEIGHT|HASH                   Show a block.
  send --wallet FILE --to ADDRESS --amount COINS [--memo TEXT] [--fee COINS]
      Send coins. The fee defaults to the network minimum. A memo is up to
      80 bytes of text the receiver sees, such as an order number or the
      tag an exchange asks for; anyone can read it.
  stamp --wallet FILE --file DOCUMENT [--fee COINS]
      Put a document's SHA-256 fingerprint on the chain, to show later that
      it existed by now. Costs a fee; the document itself goes nowhere.
  check-stamp --file DOCUMENT [--explorer ADDR]
      Say whether, when and by which address a document was stamped. Asks a
      node's --explorer interface (default 127.0.0.1:8646).
  name NAME                           Who holds a name, or what it costs.
  names ADDRESS                       The names an address holds.
  register-name --wallet FILE --name NAME [--fee COINS]
      Register a name to the wallet's address for a year. A name is 3 to 32
      lowercase letters, digits and hyphens. Its price follows the block
      reward (a tenth of it for 5 characters or more, all of it for 4, ten
      times it for 3) and is destroyed. Takes a few blocks: the name is
      reserved first, unseen, so that nobody can take it on seeing it.
  renew-name --wallet FILE --name NAME [--fee COINS]
      Add a year to a name, your own or anyone's, at the same price.
  give-name --wallet FILE --name NAME --to ADDRESS [--fee COINS]
      Hand a name you hold to another address.
  rotate --wallet FILE --out NEWFILE [--scheme NAME] [--fee COINS]
      Move the account to a new key (optionally a different signature
      scheme) without changing its address. Writes the new wallet file first.
  Both accept --chain FILE to check the node is on the network you expect,
  and --max-fee COINS (default 1) as a ceiling on the fee they will sign.

SIGNING AWAY FROM THE NETWORK, AND ACCOUNTS WITH SEVERAL KEYS
  prepare --from ADDRESS --to ADDRESS --amount COINS [--memo TEXT] --out FILE
          [--signer KEY]... [--threshold N] [--fee COINS] [--max-fee COINS]
          [--valid-for BLOCKS]
      Write a payment to FILE for signing elsewhere. Needs a node, and no
      wallet. --signer is only needed for an account's first transaction.
      The payment can go through for about a week of blocks and then no
      longer; --valid-for sets another number of blocks.
  sign --wallet FILE --file FILE [--network NAME]
      Show what FILE would do and add this wallet's signature to it. Needs no
      node and no connection: run it on the machine where the key is kept.
  submit --file FILE
      Send a prepared transaction once it has the signatures it needs.
  sign-message --wallet FILE --message TEXT [--out FILE] [--network NAME]
      Sign TEXT to show that the wallet's address is held, as an exchange
      does to show its reserves. Moves nothing and needs no node. For an
      account moved to this wallet's key from another, add --address.
  verify-message --file FILE [--address ADDRESS] [--message TEXT] [--rpc ADDR]
      Check a signed message. With --rpc a node is asked which key the
      account answers to now, which matters if it ever changed its key.
  pubkey --wallet FILE [--out FILE]
      Show a wallet's public key, to give to the others in a shared account.
  multisig --threshold N --signer KEY --signer KEY [--signer KEY]...
      Show the address of the account that any N of the given keys control
      (2 to 8 keys). Nothing is created: coins sent to the address can be
      spent with `prepare`, `sign` (by N holders, in any order) and `submit`.
  prepare --from ADDRESS --new-signer KEY... [--new-threshold N] --out FILE
      Move an account to a new key or set of keys; its address stays. Both
      the present holders and enough of the new ones must `sign`.
  A KEY is a file written by `pubkey --out`, a wallet file, or scheme:hex.

RUNNING A TEST NETWORK
  faucet --wallet FILE [--listen ADDR] [--amount COINS] [--wait-hours N] [--per-hour N]
      Give COINS (default 5) from the wallet to any address that asks, once
      per address and per visitor every N hours (default 24), and at most
      N payments an hour (default 60). Listens on 127.0.0.1:8647 for a
      website to call. Refuses to run on a network whose coins have value.

The wallet password is read from the terminal, or from EONPROOF_PASSWORD.
";

struct Args {
    positional: Vec<String>,
    options: HashMap<String, Vec<String>>,
}

/// Options that are flags and take no value.
const FLAGS: &[&str] = &["quiet", "help", "verify", "dev", "no-discovery", "allow-private-peers", "prune"];

impl Args {
    fn parse(raw: &[String]) -> Result<Args, String> {
        let mut positional = Vec::new();
        let mut options: HashMap<String, Vec<String>> = HashMap::new();
        let mut it = raw.iter();
        while let Some(arg) = it.next() {
            if let Some(name) = arg.strip_prefix("--") {
                if FLAGS.contains(&name) {
                    options.entry(name.to_string()).or_default();
                } else {
                    let value = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                    options.entry(name.to_string()).or_default().push(value.clone());
                }
            } else {
                positional.push(arg.clone());
            }
        }
        Ok(Args { positional, options })
    }

    fn all(&self, name: &str) -> &[String] {
        self.options.get(name).map_or(&[], |v| v.as_slice())
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.all(name).last().map(|s| s.as_str())
    }

    fn require(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or_else(|| format!("missing --{name}"))
    }

    fn flag(&self, name: &str) -> bool {
        self.options.contains_key(name)
    }

    /// Rejects options the command does not understand, so a typo is an error
    /// rather than a silently ignored setting.
    fn allow(&self, allowed: &[&str]) -> Result<(), String> {
        match self.options.keys().find(|k| !allowed.contains(&k.as_str())) {
            Some(unknown) => Err(format!("unknown option --{unknown}")),
            None => Ok(()),
        }
    }
}

fn parse_addr(text: &str, what: &str) -> Result<SocketAddr, String> {
    text.parse().map_err(|_| format!("{what} '{text}' is not a valid IP:PORT address"))
}

// ------------------------------------------------------------- node client

fn rpc_addr(args: &Args) -> Result<SocketAddr, String> {
    parse_addr(args.get("rpc").unwrap_or(DEFAULT_RPC), "--rpc")
}

/// For commands that talk to a node: finds out how its network writes
/// addresses, so that they are read and shown the same way here.
fn online_network(args: &Args) -> Result<SocketAddr, String> {
    let rpc = rpc_addr(args)?;
    let status = call(rpc, "GET", "/status", "")?;
    if let Some(prefix) = status["address_prefix"].as_str() {
        eonproof_core::sig::set_address_prefix(prefix).map_err(|e| format!("the node reports an address prefix that cannot be used: {e}"))?;
    }
    Ok(rpc)
}

/// For commands that work without a node: --network says whose addresses to show.
fn offline_network(args: &Args) -> Result<(), String> {
    match args.get("network") {
        None => Ok(()),
        Some(name) => networks::by_name(name)?.spec().announce(),
    }
}

// -------------------------------------------------------------------- commands

fn cmd_schemes() -> Result<(), String> {
    println!("{:<28} {:>10} {:>10}  notes", "scheme", "public key", "signature");
    for scheme in Scheme::ALL {
        let note = match scheme {
            Scheme::HybridEd25519MlDsa65 => "default; secure unless BOTH parts are broken",
            Scheme::MlDsa65 => "lattice-based, NIST category 3",
            Scheme::MlDsa87 => "lattice-based, NIST category 5",
            Scheme::SlhDsaShake192s => "hash-based, most conservative; large and slow to sign",
            Scheme::SlhDsaShake256s => "hash-based, category 5; very large",
        };
        println!("{:<28} {:>10} {:>10}  {note}", scheme.name(), scheme.public_key_len(), scheme.signature_len());
    }
    Ok(())
}

fn scheme_arg(args: &Args) -> Result<Scheme, String> {
    match args.get("scheme") {
        None => Ok(Scheme::DEFAULT),
        Some(name) => Scheme::from_name(name).ok_or_else(|| format!("unknown scheme '{name}'; run `eonproof schemes`")),
    }
}

fn cmd_init(args: &Args) -> Result<(), String> {
    args.allow(&["out", "name", "chain-id", "alloc", "dev", "reward-maturity", "message", "initial-difficulty"])?;
    let out = PathBuf::from(args.require("out")?);
    if out.exists() {
        return Err(format!("{} already exists", out.display()));
    }
    // Standard economics unless a fast local test network is asked for.
    let dev = args.flag("dev");
    let mut params = if dev { ChainParams::dev(unix_now()) } else { ChainParams::standard(unix_now()) };
    params.chain_id = match args.get("chain-id") {
        Some(text) => text.parse().map_err(|_| "--chain-id must be a number below 4294967296".to_string())?,
        None => {
            // A random id, so that transactions from this network can never be
            // replayed on another one that happens to share a default.
            let mut bytes = [0u8; 4];
            aws_lc_rs::rand::fill(&mut bytes).map_err(|_| "random number generator failed".to_string())?;
            u32::from_be_bytes(bytes)
        }
    };
    if let Some(text) = args.get("reward-maturity") {
        if !dev {
            return Err("--reward-maturity is only for test networks (add --dev); a standard network uses 500 blocks".into());
        }
        params.reward_maturity = text.parse().map_err(|_| "--reward-maturity must be a number of blocks".to_string())?;
    }
    // A network meant to carry value starts with nothing: every coin is mined.
    if !dev && !args.all("alloc").is_empty() {
        return Err("--alloc is only for test networks (add --dev). A standard network has no genesis \
                    allocation: every coin is mined."
            .into());
    }
    for entry in args.all("alloc") {
        let (address, coins) = entry.split_once('=').ok_or("--alloc expects ADDRESS=COINS")?;
        let address = Address::parse(address).map_err(|e| format!("--alloc address: {e}"))?;
        params.alloc.push((address, parse_coins(coins)?));
    }
    // How hard the first blocks are: the hashes a block takes on average. Set from the
    // hash power there at the start, or the first blocks come in a rush.
    if let Some(text) = args.get("initial-difficulty") {
        params.initial_difficulty = text.parse().map_err(|_| "--initial-difficulty must be a whole number of hashes".to_string())?;
    }
    // Text for the first block, which every later block then rests on.
    if let Some(message) = args.get("message") {
        params.genesis_message = message.to_string();
    }
    params.validate().map_err(|e| e.to_string())?;
    ChainSpec::from_params(args.get("name").unwrap_or("devnet"), &params).save(&out)?;
    let genesis = eonproof_core::chain::genesis_block(&params).0.hash();
    println!("wrote {}", out.display());
    println!("chain id {}   genesis {genesis}", params.chain_id);
    println!(
        "block every {} s, reward {} EPROOF, halving every {} blocks",
        params.block_time,
        format_coins(params.initial_subsidy),
        params.halving_interval
    );
    let allocated: u128 = params.alloc.iter().map(|(_, amount)| u128::from(*amount)).sum();
    let supply = u64::try_from(params.max_supply()).map_err(|_| "supply does not fit in 64 bits".to_string())?;
    println!("maximum supply {} EPROOF, of which {} allocated at genesis", format_coins(supply), format_coins(allocated as u64));
    if params.reward_maturity > 0 {
        println!("mining rewards can be spent {} blocks after they are mined", params.reward_maturity);
    }
    if dev {
        println!("This is a development network (--dev): fast blocks, test economics. Not for real value.");
    }
    println!("Start the first node soon: difficulty follows a schedule that began when this file was created.");
    Ok(())
}

fn cmd_keygen(args: &Args) -> Result<(), String> {
    args.allow(&["out", "scheme", "network"])?;
    offline_network(args)?;
    let out = PathBuf::from(args.require("out")?);
    if out.exists() {
        return Err(format!("{} already exists; refusing to overwrite a wallet", out.display()));
    }
    let scheme = scheme_arg(args)?;
    let wallet = Wallet::generate(scheme)?;
    let password = read_password("Choose a wallet password: ")?;
    if std::env::var("EONPROOF_PASSWORD").is_err() && *read_password("Repeat the password: ")? != *password {
        return Err("passwords do not match".into());
    }
    wallet.save_new(&out, &password, DEFAULT_KDF_ITERATIONS)?;
    println!("address  {}", wallet.address);
    println!("scheme   {}", scheme.name());
    println!("saved to {}", out.display());
    println!("Back this file up. Without it and its password the coins cannot be recovered.");
    Ok(())
}

fn cmd_address(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "verify", "network"])?;
    offline_network(args)?;
    let path = PathBuf::from(args.require("wallet")?);
    if args.flag("verify") {
        // Opening the wallet authenticates every field of the file, the address included.
        let wallet = Wallet::load(&path, &read_password("Wallet password: ")?)?;
        println!("{}", wallet.address);
        return Ok(());
    }
    let info = Wallet::info(&path)?;
    println!("{}", info.address);
    // Without the password nothing in the file is authenticated: someone able
    // to edit it could substitute their own address (and a matching key).
    eprintln!("note: read from the file without checking it. Before giving this address out to receive");
    eprintln!("      funds, confirm it with `eonproof address --wallet FILE --verify` (asks for the password).");
    if !info.address_matches_key {
        eprintln!("note: the address is not derived from the key in the file, as is normal after a key rotation.");
    }
    Ok(())
}

fn cmd_node(args: &Args) -> Result<(), String> {
    args.allow(&[
        "chain", "network", "data", "listen", "peer", "seed", "no-discovery", "allow-private-peers", "rpc", "explorer", "mine", "threads", "quiet", "prune",
    ])?;
    let spec = match (args.get("chain"), args.get("network")) {
        (Some(_), Some(_)) => return Err("give --network or --chain, not both".into()),
        (Some(path), None) => ChainSpec::load(&PathBuf::from(path))?,
        (None, Some(name)) => networks::by_name(name)?.spec(),
        (None, None) => return Err("say which network to join: --network testnet, or --chain FILE for a private one".into()),
    };
    let params = spec.to_params()?;
    // From here on addresses are read and shown the way this network writes them.
    spec.announce()?;
    let mut config = NodeConfig::new(params);
    config.data_dir = Some(PathBuf::from(args.get("data").unwrap_or("data")));
    config.listen = Some(parse_addr(args.get("listen").unwrap_or(DEFAULT_LISTEN), "--listen")?);
    for peer in args.all("peer") {
        let (addr, node_id) = match peer.split_once('@') {
            None => (parse_addr(peer, "--peer")?, None),
            Some((addr, id)) => {
                let id = Hash32::from_hex(id).map_err(|_| format!("--peer {peer}: the part after @ must be a 64-digit node id"))?;
                (parse_addr(addr, "--peer")?, Some(id))
            }
        };
        if node_id.is_none() {
            eprintln!("note: --peer {addr} is not pinned to a node id; use ADDR@NODEID to make sure it is the node you expect");
        }
        config.peers.push(PeerAddr { addr, node_id });
    }
    // Discovery: find other nodes from the network's bootstrap list, plus any given here.
    if args.flag("prune") {
        config.keep_signatures = Some(eonproof::node::DEFAULT_KEEP_SIGNATURES);
    }
    config.discover = !args.flag("no-discovery");
    config.allow_private_peers = args.flag("allow-private-peers");
    config.seeds = spec.seeds.clone();
    config.seeds.extend(args.all("seed").iter().cloned());
    if config.allow_private_peers {
        eprintln!("note: --allow-private-peers is for local test networks; do not use it on a public network");
    }
    if let Some(addr) = args.get("mine") {
        config.mine_to = Some(Address::parse(addr).map_err(|e| format!("--mine: {e}"))?);
    }
    if let Some(n) = args.get("threads") {
        config.mining_threads = n.parse().map_err(|_| "--threads must be a number".to_string())?;
    }
    config.log = !args.flag("quiet");
    let rpc = rpc_addr(args)?;
    if !rpc.ip().is_loopback() {
        eprintln!("WARNING: --rpc {rpc} is not a loopback address. The HTTP interface has no authentication;");
        eprintln!("         anyone who can reach it can use this node. Put it behind a firewall or proxy.");
    }

    let handle = node::start(config).map_err(|e| format!("cannot start node: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let (rpc_bound, _server) =
        rpc::serve(rpc, handle.client(), stop.clone()).map_err(|e| format!("cannot start HTTP interface on {rpc}: {e}"))?;
    let explorer_bound = match args.get("explorer") {
        None => None,
        Some(text) => {
            let addr = parse_addr(text, "--explorer")?;
            let (bound, _thread) = explorer::serve(addr, handle.client(), spec.name.clone(), stop)
                .map_err(|e| format!("cannot start the explorer on {addr}: {e}"))?;
            Some(bound)
        }
    };
    let status = handle.status()?;
    match spec.chain_tag() {
        Some(tag) => eprintln!("network  {} ({tag}, chain id {})", spec.name, handle.params.chain_id),
        None => eprintln!("network  {} (chain id {})", spec.name, handle.params.chain_id),
    }
    eprintln!("genesis  {}", status.genesis);
    eprintln!("node id  {}", status.node_id);
    if let Some(addr) = handle.p2p_addr {
        eprintln!("peers    listening on {addr}");
    }
    eprintln!("http     listening on {rpc_bound}");
    if let Some(addr) = explorer_bound {
        eprintln!("explorer http://{addr}/");
    }
    eprintln!("height   {}", status.height);
    // Runs until the process is terminated. Blocks are flushed to disk as they
    // are accepted, so stopping abruptly loses nothing that was confirmed.
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn cmd_status(args: &Args) -> Result<(), String> {
    args.allow(&["rpc"])?;
    let s = call(rpc_addr(args)?, "GET", "/status", "")?;
    if let Some(name) = s["network"].as_str().filter(|n| !n.is_empty()) {
        println!("network           {name}{}", s["chain_tag"].as_str().map(|tag| format!(" ({tag})")).unwrap_or_default());
    }
    println!("height            {}", s["height"]);
    println!("tip               {}", s["tip"].as_str().unwrap_or("?"));
    println!("next difficulty   {}", s["next_difficulty"]);
    println!("total work        {}", s["total_work"].as_str().unwrap_or("?"));
    println!("peers             {} ({} outbound)", s["peers"], s["outbound_peers"]);
    println!("known addresses   {}", s["known_addresses"]);
    if let Some(bytes) = s["store_bytes"].as_u64() {
        let from = s["signatures_from"].as_u64().unwrap_or(1);
        let which = if from > 1 { format!(", signatures from block {from}") } else { String::new() };
        println!("blocks on disk    {:.1} MB{which}", bytes as f64 / 1e6);
    }
    println!("pending txs       {}", s["mempool_transactions"]);
    println!("chain id          {}", s["chain_id"]);
    println!("genesis           {}", s["genesis"].as_str().unwrap_or("?"));
    println!("node id           {}", s["node_id"].as_str().unwrap_or("?"));
    Ok(())
}

fn cmd_balance(args: &Args) -> Result<(), String> {
    args.allow(&["rpc"])?;
    let address = args.positional.get(1).ok_or("usage: eonproof balance ADDRESS")?;
    let rpc = online_network(args)?;
    Address::parse(address).map_err(|e| e.to_string())?;
    let a = call(rpc, "GET", &format!("/account/{address}"), "")?;
    println!("{} EPROOF", a["balance_coins"].as_str().unwrap_or("?"));
    if a["maturing_rewards"].as_u64().unwrap_or(0) > 0 {
        println!(
            "plus {} EPROOF in {} mining reward(s) not yet spendable; the first unlocks at block {}",
            a["maturing_coins"].as_str().unwrap_or("?"),
            a["maturing_rewards"],
            a["next_unlock_height"]
        );
    }
    Ok(())
}

fn cmd_block(args: &Args) -> Result<(), String> {
    args.allow(&["rpc"])?;
    let which = args.positional.get(1).ok_or("usage: eonproof block HEIGHT|HASH")?;
    let block = call(rpc_addr(args)?, "GET", &format!("/block/{which}"), "")?;
    println!("{}", serde_json::to_string_pretty(&block).map_err(|e| e.to_string())?);
    Ok(())
}

/// Asks the node what the wallet needs before signing. With --chain the
/// node's network is checked against a chain file the user trusts.
/// The network the user said they mean, as genesis hash and chain id.
fn expected_network(args: &Args) -> Result<Option<(String, u32)>, String> {
    Ok(match (args.get("chain"), args.get("network")) {
        (None, None) => None,
        (Some(path), _) => {
            let params = ChainSpec::load(&PathBuf::from(path))?.to_params()?;
            Some((eonproof_core::chain::genesis_block(&params).0.hash().to_hex(), params.chain_id))
        }
        (None, Some(name)) => {
            let known = networks::by_name(name)?;
            Some((known.genesis(), known.spec().chain_id))
        }
    })
}

fn fetch_context(args: &Args, rpc: SocketAddr, wallet: &Wallet) -> Result<Context, String> {
    let expected = expected_network(args)?;
    client::fetch_context(rpc, wallet, expected.as_ref().map(|(genesis, id)| (genesis.as_str(), *id)))
}

/// Chooses the fee from --fee and --max-fee, defaulting to the network minimum
/// under a ceiling of one coin.
fn with_fee(args: &Args, ctx: &Context, build: impl Fn(u64) -> Result<Tx, String>) -> Result<Tx, String> {
    let ceiling = match args.get("max-fee") {
        Some(text) => parse_coins(text)?,
        None => COIN,
    };
    let explicit = match args.get("fee") {
        Some(text) => Some(parse_coins(text)?),
        None => None,
    };
    client::choose_fee(ctx, ceiling, explicit, build)
}

/// Stamps a file: sends the smallest payment to the wallet's own address with the file's fingerprint as its memo.
fn cmd_stamp(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "file", "fee", "max-fee", "chain", "network", "rpc"])?;
    let rpc = online_network(args)?;
    let file = PathBuf::from(args.require("file")?);
    let fingerprint = eonproof::stamp::fingerprint_of(&file)?;
    let memo = eonproof::stamp::memo_for(&fingerprint).into_bytes();
    let path = PathBuf::from(args.require("wallet")?);
    Wallet::info(&path)?;
    println!("file         {}", file.display());
    println!("fingerprint  {} (SHA-256)", &eonproof::stamp::memo_for(&fingerprint)[6..]);
    println!("Only the fingerprint is published. The file stays here: keep it unchanged, or the stamp no longer matches it.");
    let wallet = Wallet::load(&path, &read_password("Wallet password: ")?)?;
    let ctx = fetch_context(args, rpc, &wallet)?;
    // The payment goes back to the sender, so a stamp costs the fee and one base unit moves nowhere.
    let tx = with_fee(args, &ctx, |fee| ctx.pay(&wallet.key, wallet.address, fee, wallet.address, 1, memo.clone()).map_err(|e| e.to_string()))?;
    if u128::from(tx.body.fee) + 1 > u128::from(ctx.balance) {
        return Err(format!("insufficient funds: a stamp costs its fee, {} EPROOF, and the balance is {} EPROOF", format_coins(tx.body.fee), format_coins(ctx.balance)));
    }
    let id = submit(rpc, &tx).map_err(|e| match e {
        CallError::Unknown(m) => format!("{m}\nIt is not known whether the stamp was accepted. Check with `eonproof check-stamp` before trying again. Transaction id: {}", tx.id()),
        other => other.message(),
    })?;
    println!("stamped by   {}", wallet.address);
    println!("fee          {} EPROOF", format_coins(tx.body.fee));
    println!("transaction  {id}");
    println!("It counts from the block that takes it, usually within a few minutes. Check with:  eonproof check-stamp --file {}", file.display());
    Ok(())
}

/// Looks a file's fingerprint up on a node's explorer interface.
fn cmd_check_stamp(args: &Args) -> Result<(), String> {
    args.allow(&["file", "explorer"])?;
    let file = PathBuf::from(args.require("file")?);
    let explorer: SocketAddr = args.get("explorer").unwrap_or("127.0.0.1:8646").parse().map_err(|_| "--explorer takes the address of a node's explorer interface, such as 127.0.0.1:8646")?;
    let hex = eonproof::stamp::memo_for(&eonproof::stamp::fingerprint_of(&file)?)[6..].to_string();
    println!("file         {}", file.display());
    println!("fingerprint  {hex} (SHA-256)");
    let found = match call(explorer, "GET", &format!("/api/stamp/{hex}"), "") {
        Ok(found) => found,
        Err(e) if e.contains("no confirmed payment") => return Err("NOT STAMPED: no confirmed payment on this network stamps this exact file. One changed byte makes a different fingerprint.".into()),
        Err(e) => return Err(e),
    };
    let stamps = found["stamps"].as_array().cloned().unwrap_or_default();
    for (i, stamp) in stamps.iter().enumerate() {
        println!("{}  {}, block {}, by {}", if i == 0 { "first stamp " } else { "also        " }, explorer::utc(stamp["timestamp"].as_u64().unwrap_or(0)), stamp["block_height"], stamp["by"].as_str().unwrap_or("?"));
        println!("             transaction {}, {} confirmations", stamp["id"].as_str().unwrap_or("?"), stamp["confirmations"]);
    }
    println!("STAMPED: this exact file existed when the first block above was made.");
    Ok(())
}

/// How long a name's time is, in words, from a number of seconds.
fn span(secs: u64) -> String {
    match secs {
        s if s >= 2 * 86_400 => format!("about {} days", s / 86_400),
        s if s >= 2 * 3_600 => format!("about {} hours", s / 3_600),
        s => format!("about {} minutes", (s / 60).max(1)),
    }
}

fn name_arg(text: &str) -> Result<String, String> {
    if !eonproof_core::names::valid_name(text) {
        return Err(format!("'{text}' cannot be a name: a name is 3 to 32 lowercase letters, digits and hyphens, with no hyphen first, last or doubled"));
    }
    Ok(text.to_string())
}

/// Says who holds a name, or that it is free and what it costs.
fn cmd_name(args: &Args) -> Result<(), String> {
    args.allow(&["rpc"])?;
    let name = name_arg(args.positional.get(1).ok_or("usage: eonproof name NAME")?)?;
    let rpc = online_network(args)?;
    let found = call(rpc, "GET", &format!("/name/{name}"), "")?;
    let price = found["price_per_year_coins"].as_str().unwrap_or("?");
    match found["state"].as_str() {
        Some("held") => {
            println!("{name} belongs to {}", found["owner"].as_str().unwrap_or("?"));
            println!("until block {} ({} from now); a year more costs {price} EPROOF", found["expires_height"], span(found["expires_in_secs"].as_u64().unwrap_or(0)));
        }
        Some("lapsed") => {
            println!("{name} ran out at block {}. It was {}'s.", found["expires_height"], found["owner"].as_str().unwrap_or("?"));
            println!("It can still be renewed, for {price} EPROOF. After block {} anyone may register it.", found["free_after_height"]);
        }
        _ => {
            println!("{name} is free. A year of it costs {price} EPROOF.");
            if found["names_open"] != true {
                println!("This network does not register names yet.");
            }
        }
    }
    Ok(())
}

/// Lists the names an address holds.
fn cmd_names(args: &Args) -> Result<(), String> {
    args.allow(&["rpc"])?;
    let address = args.positional.get(1).ok_or("usage: eonproof names ADDRESS")?;
    let rpc = online_network(args)?;
    Address::parse(address).map_err(|e| e.to_string())?;
    let found = call(rpc, "GET", &format!("/names/{address}"), "")?;
    let names = found["names"].as_array().cloned().unwrap_or_default();
    if names.is_empty() {
        println!("no names");
    }
    for name in names {
        let state = if name["state"] == "lapsed" { "  RAN OUT, can still be renewed" } else { "" };
        println!("{:<32}  until block {}{state}", name["name"].as_str().unwrap_or("?"), name["expires_height"]);
    }
    Ok(())
}

/// Sends one transaction about a name and returns its id.
fn send_name(args: &Args, rpc: SocketAddr, wallet: &Wallet, action: eonproof_core::names::NameAction, price: u64) -> Result<(String, u64), String> {
    let ctx = fetch_context(args, rpc, wallet)?;
    let tx = with_fee(args, &ctx, |fee| ctx.name(&wallet.key, wallet.address, fee, action.clone()).map_err(|e| e.to_string()))?;
    let needed = u128::from(price) + u128::from(tx.body.fee);
    if needed > u128::from(ctx.balance) {
        return Err(format!("insufficient funds: balance is {} EPROOF, this needs {} EPROOF with the fee", format_coins(ctx.balance), format_coins(needed as u64)));
    }
    let id = submit(rpc, &tx).map_err(|e| match e {
        CallError::Unknown(m) => format!("{m}\nIt is not known whether this was accepted. Check with `eonproof name` before trying again. Transaction id: {}", tx.id()),
        other => other.message(),
    })?;
    Ok((id, tx.body.fee))
}

/// Registers a name to the wallet's address. Two transactions, some blocks
/// apart: the first reserves the name without saying what it is, so that
/// nobody who sees the second can take the name first.
fn cmd_register_name(args: &Args) -> Result<(), String> {
    use eonproof_core::names::{NameAction, commitment};
    args.allow(&["wallet", "name", "fee", "max-fee", "chain", "network", "rpc"])?;
    let rpc = online_network(args)?;
    let name = name_arg(args.require("name")?)?;
    let path = PathBuf::from(args.require("wallet")?);
    Wallet::info(&path)?;
    let found = call(rpc, "GET", &format!("/name/{name}"), "")?;
    if found["names_open"] != true {
        return Err("this network does not register names yet".into());
    }
    if found["state"] != "free" {
        return Err(format!("{name} is taken: it belongs to {}", found["owner"].as_str().unwrap_or("another address")));
    }
    let price = client::field_u64(&found, "price_per_year")?;
    println!("{name} is free. A year of it costs {} EPROOF, which is destroyed, plus two small fees.", format_coins(price));
    let wallet = Wallet::load(&path, &read_password("Wallet password: ")?)?;
    let balance = client::field_u64(&call(rpc, "GET", &format!("/account/{}", wallet.address), "")?, "balance")?;
    if balance <= price {
        return Err(format!("insufficient funds: balance is {} EPROOF, the name costs {} EPROOF and the fees", format_coins(balance), format_coins(price)));
    }
    let mut salt = [0u8; 32];
    aws_lc_rs::rand::fill(&mut salt).map_err(|_| "random number generator failed".to_string())?;
    let reserve = NameAction::Commit { commitment: commitment(&name, &wallet.address, &salt) };
    let before = client::field_u64(&call(rpc, "GET", &format!("/account/{}", wallet.address), "")?, "nonce")?;
    // Reserving pays a deposit where opening an account is charged for. It comes off the price below.
    let next = client::field_u64(&call(rpc, "GET", "/status", "")?, "height")? + 1;
    let (id, _) = send_name(args, rpc, &wallet, reserve, client::reservation_deposit(rpc, next)?)?;
    println!("reserved     transaction {id}");
    println!("Waiting for the reservation to be {} blocks deep. Leave this running; it takes a few blocks.", eonproof_core::names::COMMIT_MIN_AGE);
    println!("If it is stopped now, what is lost is the small fee and the deposit for reserving: run the command again.");
    // The reservation is in a block once the account's count of transactions has moved on.
    // It was in the tip seen then at the latest, so that tip's height stands in for its own.
    let mut seen_at = None;
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let (Ok(status), Ok(account)) = (call(rpc, "GET", "/status", ""), call(rpc, "GET", &format!("/account/{}", wallet.address), "")) else { continue };
        let Ok(height) = client::field_u64(&status, "height") else { continue };
        if seen_at.is_none() && account["nonce"].as_u64().is_some_and(|nonce| nonce > before) {
            seen_at = Some(height);
        }
        // The registration goes in the block after the tip.
        if seen_at.is_some_and(|at| height + 1 >= at + eonproof_core::names::COMMIT_MIN_AGE) {
            break;
        }
    }
    // What is still owed: the price less what the reservation paid.
    let deposit = client::reservation_deposit(rpc, seen_at.unwrap_or(0))?;
    let (id, fee) = send_name(args, rpc, &wallet, NameAction::Register { name: name.clone(), salt }, price.saturating_sub(deposit))?;
    println!("registered   transaction {id}");
    println!("paid         {} EPROOF for the name in all, and {} EPROOF fee", format_coins(price.max(deposit)), format_coins(fee));
    println!("{name} is {}'s for a year from the block that takes this. Check with:  eonproof name {name}", wallet.address);
    Ok(())
}

/// Adds a year to a name. Anyone may pay for this; the owner does not change.
fn cmd_renew_name(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "name", "fee", "max-fee", "chain", "network", "rpc"])?;
    let rpc = online_network(args)?;
    let name = name_arg(args.require("name")?)?;
    let path = PathBuf::from(args.require("wallet")?);
    Wallet::info(&path)?;
    let found = call(rpc, "GET", &format!("/name/{name}"), "")?;
    if found["state"] == "free" {
        return Err(format!("nobody holds {name} now, so there is nothing to renew; register it with `eonproof register-name`"));
    }
    let price = client::field_u64(&found, "price_per_year")?;
    println!("{name} belongs to {} until block {}. A year more costs {} EPROOF, which is destroyed.", found["owner"].as_str().unwrap_or("?"), found["expires_height"], format_coins(price));
    let wallet = Wallet::load(&path, &read_password("Wallet password: ")?)?;
    let (id, fee) = send_name(args, rpc, &wallet, eonproof_core::names::NameAction::Renew { name: name.clone() }, price)?;
    println!("renewed      transaction {id}");
    println!("paid         {} EPROOF for the year and {} EPROOF fee", format_coins(price), format_coins(fee));
    Ok(())
}

/// Hands a name to another address. Only its owner can, and it cannot be taken back.
fn cmd_give_name(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "name", "to", "fee", "max-fee", "chain", "network", "rpc"])?;
    let rpc = online_network(args)?;
    let name = name_arg(args.require("name")?)?;
    let to = Address::parse(args.require("to")?).map_err(|e| format!("--to: {e}"))?;
    let path = PathBuf::from(args.require("wallet")?);
    let info = Wallet::info(&path)?;
    let found = call(rpc, "GET", &format!("/name/{name}"), "")?;
    if found["state"] != "held" {
        return Err(format!("{name} is not held by anyone now, so it cannot be handed on"));
    }
    if found["owner"].as_str() != Some(info.address.to_string().as_str()) {
        return Err(format!("{name} belongs to {}, not to this wallet", found["owner"].as_str().unwrap_or("another address")));
    }
    println!("{name} will belong to {to}. Only that address can hand it back.");
    let wallet = Wallet::load(&path, &read_password("Wallet password: ")?)?;
    let (id, fee) = send_name(args, rpc, &wallet, eonproof_core::names::NameAction::Transfer { name: name.clone(), to }, 0)?;
    println!("handed on    transaction {id}");
    println!("fee          {} EPROOF", format_coins(fee));
    Ok(())
}

fn cmd_send(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "to", "amount", "memo", "fee", "max-fee", "chain", "network", "rpc"])?;
    let rpc = online_network(args)?;
    let memo = memo_arg(args)?;
    let path = PathBuf::from(args.require("wallet")?);
    let to = Address::parse(args.require("to")?).map_err(|e| format!("--to: {e}"))?;
    let amount = parse_coins(args.require("amount")?)?;
    if amount == 0 {
        return Err("--amount must be greater than zero".into());
    }
    Wallet::info(&path)?; // fail on a bad path before asking for the password
    let wallet = Wallet::load(&path, &read_password("Wallet password: ")?)?;
    let ctx = fetch_context(args, rpc, &wallet)?;
    let tx = with_fee(args, &ctx, |fee| {
        ctx.pay(&wallet.key, wallet.address, fee, to, amount, memo.clone())
            .map_err(|e| e.to_string())
    })?;
    // Paying an address that has never held coins also opens its account, which costs extra this once.
    let charge = eonproof::client::opening_charge(rpc, &wallet.address, &to)?;
    let total = u128::from(amount) + u128::from(tx.body.fee) + u128::from(charge);
    if total > u128::from(ctx.balance) {
        return Err(format!(
            "insufficient funds: balance is {} EPROOF, this needs {} + {} fee{}",
            format_coins(ctx.balance),
            format_coins(amount),
            format_coins(tx.body.fee),
            if charge > 0 { format!(" + {} to open the recipient's account", format_coins(charge)) } else { String::new() }
        ));
    }
    let id = submit(rpc, &tx).map_err(|e| match e {
        CallError::Unknown(m) => format!(
            "{m}\nIt is not known whether the payment was accepted. Do NOT simply retry: check the balance first\n(`eonproof balance {}`). Transaction id: {}",
            wallet.address,
            tx.id()
        ),
        other => other.message(),
    })?;
    println!("sent {} EPROOF to {to}", format_coins(amount));
    println!("fee  {} EPROOF ({} bytes)", format_coins(tx.body.fee), tx.encoded_len());
    if charge > 0 {
        println!("plus {} EPROOF to open the recipient's account, which had never held coins (destroyed, not paid to anyone)", format_coins(charge));
    }
    println!("transaction {id}");
    Ok(())
}

fn memo_arg(args: &Args) -> Result<Vec<u8>, String> {
    let memo = args.get("memo").unwrap_or("").as_bytes().to_vec();
    if memo.len() > MAX_MEMO_BYTES {
        return Err(format!("--memo is {} bytes; the most a payment can carry is {MAX_MEMO_BYTES}", memo.len()));
    }
    Ok(memo)
}

/// A public key given on the command line: `scheme:hex`, or a file holding
/// that (from `eonproof pubkey --out`), or a wallet file.
fn signer_arg(text: &str) -> Result<PublicKey, String> {
    let path = PathBuf::from(text);
    if !path.is_file() {
        return offline::parse_public_key(text).map_err(|e| format!("'{}': {e}", &text[..text.len().min(40)]));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {text}: {e}"))?;
    match offline::parse_public_key(&content) {
        Ok(key) => Ok(key),
        Err(_) => Ok(Wallet::info(&path).map_err(|_| format!("{text} is neither a public key file nor a wallet file"))?.public_key),
    }
}

/// The key made of the given signers: one alone, or several with a threshold.
fn key_arg(signers: &[String], threshold: Option<&str>, option: &str) -> Result<Option<AccountKey>, String> {
    let mut keys = signers.iter().map(|text| signer_arg(text)).collect::<Result<Vec<_>, _>>()?;
    Ok(match (keys.len(), threshold) {
        (0, None) => None,
        (0, Some(_)) => return Err(format!("--{option}threshold needs the keys too: give --{option}signer for each")),
        (1, None) => Some(keys.remove(0).into()),
        (_, None) => return Err(format!("with several keys, say how many must sign: --{option}threshold N")),
        (_, Some(n)) => {
            let n: usize = n.parse().map_err(|_| format!("--{option}threshold must be a number"))?;
            Some(MultiKey::new(n, keys).map_err(|e| e.to_string())?.into())
        }
    })
}

fn cmd_pubkey(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "out"])?;
    let info = Wallet::info(&PathBuf::from(args.require("wallet")?))?;
    let text = offline::public_key_text(&info.public_key);
    match args.get("out") {
        Some(out) => {
            std::fs::write(out, &text).map_err(|e| format!("cannot write {out}: {e}"))?;
            println!("wrote the public key ({}) to {out}", info.scheme.name());
            println!("It is safe to share: it lets others make a multi-signature account with you, and nothing else.");
        }
        None => println!("{text}"),
    }
    Ok(())
}

fn cmd_multisig(args: &Args) -> Result<(), String> {
    args.allow(&["signer", "threshold", "network"])?;
    offline_network(args)?;
    let key = key_arg(args.all("signer"), Some(args.require("threshold")?), "")?.ok_or("give --signer for each key")?;
    let multi = key.as_multi().ok_or("a multi-signature account needs at least two keys")?;
    println!("{}", key.address());
    eprintln!("{}: any {} of these {} keys can spend from it", key.describe(), multi.threshold(), multi.keys().len());
    for (i, holder) in multi.keys().iter().enumerate() {
        eprintln!("  key {}: {} {}", i + 1, holder.scheme().name(), holder.digest());
    }
    eprintln!("Every holder should run this command themselves and compare the address before any coins are sent to it.");
    eprintln!("Keep the public keys: all of them are needed to spend, not only those of the holders who sign.");
    Ok(())
}

/// Prepares a transaction for signing elsewhere. Needs a node, holds no keys.
fn cmd_prepare(args: &Args) -> Result<(), String> {
    args.allow(&[
        "from", "to", "amount", "memo", "signer", "threshold", "new-signer", "new-threshold", "fee", "max-fee", "valid-for", "out", "chain", "network", "rpc",
    ])?;
    let rpc = online_network(args)?;
    let out = PathBuf::from(args.require("out")?);
    let from = Address::parse(args.require("from")?).map_err(|e| format!("--from: {e}"))?;
    let status = call(rpc, "GET", "/status", "")?;
    let genesis = status["genesis"].as_str().ok_or("node response is missing 'genesis'")?.to_string();
    let chain_id = u32::try_from(client::field_u64(&status, "chain_id")?).map_err(|_| "bad chain id from node")?;
    if expected_network(args)?.is_some_and(|(g, id)| g != genesis || id != chain_id) {
        return Err(format!("the node at {rpc} is not on the expected network; nothing was prepared"));
    }
    let prefix = status["address_prefix"].as_str().unwrap_or("ep").to_string();
    let min_fee_per_byte = client::field_u64(&status, "min_fee_per_byte")?;
    let account = call(rpc, "GET", &format!("/account/{from}"), "")?;

    // Who signs: the key the chain has for the account, or for a new account the key given here.
    let given = key_arg(args.all("signer"), args.get("threshold"), "")?;
    let registered = match account["key_hex"].as_str() {
        None => None,
        Some(hex) => {
            let bytes = from_hex(hex).map_err(|_| "the node sent a key that cannot be read")?;
            Some(AccountKey::decode(&mut Reader::new(&bytes)).map_err(|_| "the node sent a key that cannot be read")?)
        }
    };
    let key = match (registered, given) {
        (Some(registered), Some(given)) if registered != given => {
            return Err(format!("this account answers to a different key ({}) from the one given with --signer", registered.describe()));
        }
        (Some(registered), _) => registered,
        (None, Some(given)) if given.address() == from => given,
        (None, Some(_)) => return Err("the keys given with --signer are not the keys of the --from address".into()),
        (None, None) => return Err("this account has not sent a transaction yet, so the node does not know its key: give --signer (and --threshold for several)".into()),
    };
    let reveal = !account["key_known"].as_bool().unwrap_or(false);

    let action = match (args.get("to"), key_arg(args.all("new-signer"), args.get("new-threshold"), "new-")?) {
        (Some(to), None) => {
            let amount = parse_coins(args.require("amount")?)?;
            if amount == 0 {
                return Err("--amount must be greater than zero".into());
            }
            TxAction::Transfer { to: Address::parse(to).map_err(|e| format!("--to: {e}"))?, amount, memo: memo_arg(args)? }
        }
        (None, Some(new_key)) if new_key == key => return Err("the new key is the key the account already has".into()),
        (None, Some(new_key)) => TxAction::RotateKey { new_key },
        _ => return Err("give either --to and --amount for a payment, or --new-signer for a change of key".into()),
    };
    let usual = client::valid_until_after(&status, client::VALID_FOR_SECS_PREPARED);
    let valid_until = match args.get("valid-for") {
        None => usual,
        Some(text) => {
            let blocks = text.parse::<u64>().ok().filter(|n| *n >= 1).ok_or("--valid-for takes a number of blocks, at least 1")?;
            if usual.is_none() {
                return Err("this network does not take payments that expire yet, so --valid-for cannot be kept".into());
            }
            Some(client::field_u64(&status, "height")?.saturating_add(blocks))
        }
    };
    let mut body = TxBody { chain_id, from, nonce: client::field_u64(&account, "next_nonce")?, fee: 0, valid_until, action };
    let minimum = min_fee_per_byte.saturating_mul(offline::signed_len(&body, &key, reveal) as u64);
    let ceiling = args.get("max-fee").map_or(Ok(COIN), parse_coins)?;
    if minimum > ceiling {
        return Err(format!("the minimum fee is {} EPROOF, above the limit of {} EPROOF; pass --max-fee to allow it", format_coins(minimum), format_coins(ceiling)));
    }
    body.fee = match args.get("fee").map(parse_coins).transpose()? {
        None => minimum,
        Some(fee) if fee < minimum => return Err(format!("--fee is below the network minimum of {} EPROOF for this transaction", format_coins(minimum))),
        Some(fee) => fee,
    };
    let spends = match &body.action {
        TxAction::Transfer { amount, .. } => u128::from(*amount),
        TxAction::RotateKey { .. } | TxAction::Name(_) => 0,
    } + u128::from(body.fee);
    let balance = client::field_u64(&account, "balance")?;
    if spends > u128::from(balance) {
        return Err(format!("insufficient funds: balance is {} EPROOF, this needs {} EPROOF with the fee", format_coins(balance), format_coins(spends as u64)));
    }
    let request = Request::new(&genesis, &prefix, &body, &key, reveal);
    request.save(&out)?;
    println!("{}", request.describe()?);
    println!("\nwrote {}", out.display());
    println!("Take it to where each key is kept and run:  eonproof sign --wallet WALLET --file {}", out.display());
    println!("When it has the signatures it needs, send it with:  eonproof submit --file {}", out.display());
    println!("It must be sent before the account sends anything else, or it will no longer be valid.");
    Ok(())
}

/// Adds a wallet's signature to a prepared transaction. Needs no node and no network connection.
fn cmd_sign(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "file", "chain", "network"])?;
    let file = PathBuf::from(args.require("file")?);
    let wallet_path = PathBuf::from(args.require("wallet")?);
    let mut request = Request::load(&file)?;
    if !eonproof_core::sig::valid_address_prefix(&request.address_prefix) {
        return Err("this file names an address prefix that cannot be used".into());
    }
    eonproof_core::sig::set_address_prefix(&request.address_prefix).map_err(|e| e.to_string())?;
    match expected_network(args)? {
        Some((genesis, chain_id)) if genesis != request.genesis || chain_id != request.chain_id => {
            return Err("this transaction is for a different network from the one named; nothing was signed".into());
        }
        Some(_) => {}
        None => eprintln!("note: pass --network NAME (or --chain FILE) to have the network checked for you."),
    }
    println!("{}\n", request.describe()?);
    println!("Check every line above. Signing approves exactly this and cannot be taken back once it is sent.");
    Wallet::info(&wallet_path)?;
    let wallet = Wallet::load(&wallet_path, &read_password("Wallet password (leave empty to cancel): ")?)?;
    let roles = request.sign(&wallet.key)?;
    request.save(&file)?;
    println!("signed as {}", roles.join(" and "));
    match request.finish() {
        Ok(_) => println!("It has every signature it needs. Send it from a machine with a node:  eonproof submit --file {}", file.display()),
        Err(progress) => println!("{progress}. Pass {} to the next holder.", file.display()),
    }
    Ok(())
}

/// Signs text with a wallet's key, to show its address is held. Needs no node.
fn cmd_sign_message(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "message", "address", "out", "network"])?;
    offline_network(args)?;
    let wallet_path = PathBuf::from(args.require("wallet")?);
    let message = args.require("message")?;
    let info = Wallet::info(&wallet_path)?;
    // The wallet's own address, unless it now holds the key of an account that was moved to it.
    let address = match args.get("address") {
        Some(text) => Address::parse(text).map_err(|e| format!("--address: {e}"))?,
        None => info.public_key.address(),
    };
    eprintln!("address   {address}");
    eprintln!("message   {}", message.replace('\n', "\n          "));
    eprintln!("Signing says that the holder of this address wrote this message. It moves no coins and cannot be made to.");
    let wallet = Wallet::load(&wallet_path, &read_password("Wallet password (leave empty to cancel): ")?)?;
    let signed = SignedMessage::sign(&wallet.key, address, &eonproof_core::sig::address_prefix(), message)?;
    match args.get("out") {
        Some(out) => {
            signed.save(&PathBuf::from(out))?;
            println!("wrote {out}. Anyone can check it with:  eonproof verify-message --file {out}");
        }
        None => println!("{}", serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?),
    }
    Ok(())
}

/// Checks a signed message. With --rpc it also asks a node which key the account answers to now.
fn cmd_verify_message(args: &Args) -> Result<(), String> {
    args.allow(&["file", "address", "message", "rpc", "chain", "network"])?;
    let signed = SignedMessage::load(&PathBuf::from(args.require("file")?))?;
    if !eonproof_core::sig::valid_address_prefix(&signed.address_prefix) {
        return Err("this file names an address prefix that cannot be used".into());
    }
    let standing = signed.verify()?;
    if let Some(expected) = args.get("address")
        && expected != signed.address
    {
        return Err(format!("the message is signed for {}, not for the address you gave", signed.address));
    }
    if let Some(expected) = args.get("message")
        && expected != signed.message
    {
        return Err("the signed message is not the message you gave".into());
    }
    let key = signed.public_key()?;
    // What the chain says, if asked: an account that changed its key no longer answers to the old one.
    let on_chain = match args.get("rpc") {
        None => None,
        Some(_) => {
            let rpc = online_network(args)?;
            let account = call(rpc, "GET", &format!("/account/{}", signed.address), "")?;
            Some(account["key_digest"].as_str().map(str::to_string))
        }
    };
    let mine = key.digest().to_string();
    let verdict = match signed.judge(&standing, on_chain.as_ref().map(|digest| digest.as_deref()))? {
        Verdict::HoldsItNow => "the key that signed is the key this account answers to now (checked with the node)",
        Verdict::NoLongerHolds => return Err("the signature is sound, but this account now answers to a different key: whoever signed no longer controls it".into()),
        Verdict::HoldsItUnused => "the key that signed is the one this address was made from; the account has never sent anything (checked with the node)",
        Verdict::HeldItAtFirst => "the key that signed is the one this address was made from. If the account has changed its key since, this no longer shows control: add --rpc to ask a node",
        Verdict::NotItsKey => return Err("the signature is sound, but the key is not this address's own, and nothing shows the account was moved to it. Add --rpc to ask a node".into()),
    };
    println!("address   {}", signed.address);
    println!("message   {}", signed.message.replace('\n', "\n          "));
    println!("signed    {} ({})", key.scheme().name(), mine);
    println!("GOOD: {verdict}.");
    Ok(())
}

fn cmd_submit(args: &Args) -> Result<(), String> {
    args.allow(&["file", "rpc"])?;
    let rpc = online_network(args)?;
    let request = Request::load(&PathBuf::from(args.require("file")?))?;
    let status = call(rpc, "GET", "/status", "")?;
    if status["genesis"].as_str() != Some(request.genesis.as_str()) || status["chain_id"].as_u64() != Some(u64::from(request.chain_id)) {
        return Err(format!("the node at {rpc} is on a different network from this transaction; nothing was sent"));
    }
    let tx = request.finish()?;
    let id = submit(rpc, &tx).map_err(|e| match e {
        CallError::Unknown(m) => format!(
            "{m}\nIt is not known whether the transaction was accepted. Check before preparing another:\n`eonproof balance {}`. Transaction id: {}",
            tx.body.from,
            tx.id()
        ),
        other => other.message(),
    })?;
    println!("sent: fee {} EPROOF ({} bytes)", format_coins(tx.body.fee), tx.encoded_len());
    println!("transaction {id}");
    Ok(())
}

fn cmd_faucet(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "listen", "amount", "wait-hours", "per-hour", "rpc"])?;
    let rpc = online_network(args)?;
    let status = call(rpc, "GET", "/status", "")?;
    let genesis = status["genesis"].as_str().ok_or("the node did not say which network it is on")?.to_string();
    let chain_id = status["chain_id"].as_u64().and_then(|id| u32::try_from(id).ok()).ok_or("the node did not say which network it is on")?;
    // Giving coins away is for networks where they are worth nothing.
    if networks::by_identity(&genesis, chain_id).is_some_and(|known| !known.test) {
        return Err("this network's coins have value; a faucet only runs on a test network".into());
    }
    let number = |name: &str, default: u64| -> Result<u64, String> {
        match args.get(name) {
            None => Ok(default),
            Some(text) => text.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| format!("--{name} must be a whole number above zero")),
        }
    };
    let amount = parse_coins(args.get("amount").unwrap_or("5"))?;
    if amount == 0 {
        return Err("--amount must be greater than zero".into());
    }
    let listen = parse_addr(args.get("listen").unwrap_or("127.0.0.1:8647"), "--listen")?;
    let path = PathBuf::from(args.require("wallet")?);
    Wallet::info(&path)?;
    let wallet = Wallet::load(&path, &read_password("Wallet password: ")?)?;
    let address = wallet.address;
    let config = eonproof::faucet::FaucetConfig {
        rpc,
        wallet,
        network: (genesis, chain_id),
        amount,
        wait: Duration::from_secs(number("wait-hours", 24)?.saturating_mul(3600)),
        max_per_hour: number("per-hour", 60)? as usize,
    };
    let (bound, _server) = eonproof::faucet::serve(listen, config, Arc::new(AtomicBool::new(false))).map_err(|e| format!("cannot start the faucet on {listen}: {e}"))?;
    eprintln!("faucet   listening on {bound}");
    eprintln!("paying   {} EPROOF a request from {address}", format_coins(amount));
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn cmd_rotate(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "out", "scheme", "fee", "max-fee", "chain", "network", "rpc"])?;
    let rpc = online_network(args)?;
    let path = PathBuf::from(args.require("wallet")?);
    let out = PathBuf::from(args.require("out")?);
    if out.exists() {
        return Err(format!("{} already exists; refusing to overwrite a wallet", out.display()));
    }
    let scheme = scheme_arg(args)?;
    Wallet::info(&path)?;
    let password = read_password("Wallet password: ")?;
    let wallet = Wallet::load(&path, &password)?;
    let ctx = fetch_context(args, rpc, &wallet)?;

    // The new key controls the same account, so the new wallet keeps the old address.
    let mut replacement = Wallet::generate(scheme)?;
    replacement.address = wallet.address;
    let tx = with_fee(args, &ctx, |fee| {
        ctx.change_key(&wallet.key, wallet.address, fee, &replacement.key)
            .map_err(|e| e.to_string())
    })?;
    if tx.body.fee > ctx.balance {
        return Err(format!("insufficient funds for the fee of {} EPROOF", format_coins(tx.body.fee)));
    }
    // Save the new key before announcing the rotation: if the order were
    // reversed, a crash in between would leave the account controlled by a key
    // that exists nowhere.
    replacement.save_new(&out, &password, DEFAULT_KDF_ITERATIONS)?;
    println!("new wallet saved to {} (same password)", out.display());
    let id = submit(rpc, &tx).map_err(|e| match e {
        // Only when the node definitely did not take the transaction is the new file known to be unused.
        CallError::NotSent(m) | CallError::Rejected(m) => {
            format!("{m}\nThe rotation was not submitted. {} is unused; the old wallet still controls the account.", out.display())
        }
        CallError::Unknown(m) => format!(
            "{m}\nIt is NOT known whether the rotation was accepted. KEEP BOTH wallet files: if it was, only\n{} can sign for the account from now on. Check later with `eonproof send` from each file.",
            out.display()
        ),
    })?;
    println!("rotating {} to a new {} key", wallet.address, scheme.name());
    println!("fee  {} EPROOF ({} bytes)", format_coins(tx.body.fee), tx.encoded_len());
    println!("transaction {id}");
    println!("Keep BOTH wallet files until the rotation is confirmed in a block; after that only the new one works.");
    Ok(())
}

fn run() -> Result<(), String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = Args::parse(&raw)?;
    if args.flag("help") {
        print!("{USAGE}");
        return Ok(());
    }
    match args.positional.first().map(|s| s.as_str()) {
        None | Some("help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some("schemes") => cmd_schemes(),
        Some("init") => cmd_init(&args),
        Some("keygen") => cmd_keygen(&args),
        Some("address") => cmd_address(&args),
        Some("node") => cmd_node(&args),
        Some("status") => cmd_status(&args),
        Some("balance") => cmd_balance(&args),
        Some("block") => cmd_block(&args),
        Some("send") => cmd_send(&args),
        Some("faucet") => cmd_faucet(&args),
        Some("rotate") => cmd_rotate(&args),
        Some("pubkey") => cmd_pubkey(&args),
        Some("multisig") => cmd_multisig(&args),
        Some("prepare") => cmd_prepare(&args),
        Some("sign") => cmd_sign(&args),
        Some("stamp") => cmd_stamp(&args),
        Some("check-stamp") => cmd_check_stamp(&args),
        Some("name") => cmd_name(&args),
        Some("names") => cmd_names(&args),
        Some("register-name") => cmd_register_name(&args),
        Some("renew-name") => cmd_renew_name(&args),
        Some("give-name") => cmd_give_name(&args),
        Some("sign-message") => cmd_sign_message(&args),
        Some("verify-message") => cmd_verify_message(&args),
        Some("submit") => cmd_submit(&args),
        Some(other) => Err(format!("unknown command '{other}'; run `eonproof help`")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}
