//! `eonproof` command-line tool: run a node, manage wallets, send coins.

use eonproof::client::{self, CallError, Context, call, submit};
use eonproof::explorer;
use eonproof::networks;
use eonproof::node::{self, NodeConfig, PeerAddr, unix_now};
use eonproof::rpc::{self, format_coins, parse_coins};
use eonproof::spec::ChainSpec;
use eonproof::wallet::{DEFAULT_KDF_ITERATIONS, Wallet, read_password};
use eonproof_core::hash::Hash32;
use eonproof_core::params::{COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme};
use eonproof_core::tx::Tx;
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
  init --out FILE [--name NAME] [--chain-id N]
       [--dev [--alloc ADDRESS=COINS]... [--reward-maturity BLOCKS]]
      Create a chain specification for a new network. Every node on the
      network must use an identical copy of this file. The default economics
      are a block every 2 minutes paying 10 EPROOF, halving every 1,050,000
      blocks, for at most 21 million EPROOF, with no coins at genesis and
      mining rewards spendable after 500 blocks. --dev makes a fast local
      test network instead (a block every 10 seconds, rewards spendable at
      once), where --alloc may create test balances at genesis and
      --reward-maturity sets a waiting period to test with.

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
  send --wallet FILE --to ADDRESS --amount COINS [--fee COINS]
      Send coins. The fee defaults to the network minimum.
  rotate --wallet FILE --out NEWFILE [--scheme NAME] [--fee COINS]
      Move the account to a new key (optionally a different signature
      scheme) without changing its address. Writes the new wallet file first.
  Both accept --chain FILE to check the node is on the network you expect,
  and --max-fee COINS (default 1) as a ceiling on the fee they will sign.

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
    args.allow(&["out", "name", "chain-id", "alloc", "dev", "reward-maturity"])?;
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
fn fetch_context(args: &Args, rpc: SocketAddr, wallet: &Wallet) -> Result<Context, String> {
    let expected = match (args.get("chain"), args.get("network")) {
        (None, None) => None,
        (Some(path), _) => {
            let params = ChainSpec::load(&PathBuf::from(path))?.to_params()?;
            Some((eonproof_core::chain::genesis_block(&params).0.hash().to_hex(), params.chain_id))
        }
        (None, Some(name)) => {
            let known = networks::by_name(name)?;
            Some((known.genesis(), known.spec().chain_id))
        }
    };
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

fn cmd_send(args: &Args) -> Result<(), String> {
    args.allow(&["wallet", "to", "amount", "fee", "max-fee", "chain", "network", "rpc"])?;
    let rpc = online_network(args)?;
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
        Tx::transfer(ctx.chain_id, &wallet.key, wallet.address, ctx.next_nonce, fee, to, amount, ctx.reveal_key)
            .map_err(|e| e.to_string())
    })?;
    let total = u128::from(amount) + u128::from(tx.body.fee);
    if total > u128::from(ctx.balance) {
        return Err(format!(
            "insufficient funds: balance is {} EPROOF, this needs {} + {} fee",
            format_coins(ctx.balance),
            format_coins(amount),
            format_coins(tx.body.fee)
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
        Tx::rotate_key(ctx.chain_id, &wallet.key, wallet.address, ctx.next_nonce, fee, &replacement.key, ctx.reveal_key)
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
