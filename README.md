# Eonproof

A proof-of-work blockchain in which every cryptographic component is chosen to
withstand an attacker with a large quantum computer.

| Component | What it uses | Why it survives a quantum computer |
|---|---|---|
| Transaction signatures | ML-DSA (FIPS 204) and SLH-DSA (FIPS 205); default is a hybrid of Ed25519 and ML-DSA-65 | NIST-standardized post-quantum signatures. The hybrid stays secure unless *both* halves are broken. |
| Key agility | Each account names its scheme and can rotate to another without changing address | If a scheme is weakened, accounts migrate; the chain is not tied to one algorithm. |
| Hashing, addresses, Merkle trees | SHA3-256, full 32-byte addresses, domain-separated | Grover's algorithm leaves about 128 bits of preimage security. |
| Consensus | Proof of work over SHA3-256 | Security rests only on the hash function. |
| Peer connections | X25519 + ML-KEM-768 (FIPS 203) hybrid key exchange, ChaCha20-Poly1305, peers authenticated with post-quantum signatures | Recorded traffic cannot be decrypted later by a quantum computer. |
| Wallet files | AES-256-GCM, key derived with Argon2id and PBKDF2-HMAC-SHA512 together | 256-bit symmetric cryptography. |

The currency's ticker is **EPROOF**. One EPROOF divides into 100,000,000
base units. Supply is capped at 21 million: a block every 2 minutes pays
10 EPROOF, and the reward halves every 1,050,000 blocks (about four years).
Every coin is mined: a standard network has no premine and no developer
share, and a mining reward can be spent 500 blocks (about 17 hours) after it
is mined. There are no smart contracts; the chain does payments and key
changes only.

**Status: experimental, not production.** It has an extensive test suite and
has been through internal adversarial review, and its public test network is
new. Do not put real value on it until it has had time under attack and
review by people outside the project. That review is open to anyone: run it,
read the code, try to break it, and open an issue or a pull request. See
[docs/SECURITY.md](docs/SECURITY.md) for exactly what has and has not been
verified.

## Build

Requires Rust 1.90 or newer and a C compiler (for the AWS-LC cryptography library).

```sh
cargo build --release      # binary at target/release/eonproof
cargo test --workspace     # full test suite
```

## Quick start: a two-node network on one machine

```sh
alias eonproof=target/release/eonproof

# 1. Wallets. You are asked for a password; the file is encrypted with it.
eonproof keygen --out alice.wallet.json
eonproof keygen --out miner.wallet.json

# 2. A new local test network (--dev: a block every 10 seconds, test
#    economics), giving Alice 1000 EPROOF at genesis. Without --dev, `init`
#    uses the real economics: 2-minute blocks and the 21 million cap.
eonproof init --out chain.json --name mynet --dev \
    --alloc "$(eonproof address --wallet alice.wallet.json)=1000"

# 3. A mining node, and a second node that connects to it.
eonproof node --chain chain.json --data node1 --listen 127.0.0.1:8644 \
    --mine "$(eonproof address --wallet miner.wallet.json)" \
    --explorer 127.0.0.1:8646       # then open http://127.0.0.1:8646/
eonproof node --chain chain.json --data node2 --listen 127.0.0.1:8654 \
    --rpc 127.0.0.1:8655 --peer 127.0.0.1:8644          # in another terminal
    # better: --peer 127.0.0.1:8644@<node id printed by the first node>

# 4. Use it.
eonproof status
eonproof send --wallet alice.wallet.json --amount 12.5 \
    --to "$(eonproof address --wallet miner.wallet.json)"
eonproof balance "$(eonproof address --wallet alice.wallet.json)"
```

Every node on a network must use an identical `chain.json`. Nodes whose files
differ in any consensus parameter have different genesis blocks and refuse to
connect to each other.

### Moving an account to a different signature scheme

```sh
eonproof schemes
eonproof rotate --wallet alice.wallet.json --out alice2.wallet.json \
    --scheme slh-dsa-shake-192s
```

The address stays the same. Once the rotation is confirmed in a block, only the
new wallet file can sign for the account. This is the mechanism that lets the
chain outlive any single signature algorithm.

## The public testnet

```sh
eonproof node --network testnet --data testnet-data     # add --mine ADDRESS to mine
eonproof address --wallet miner.wallet.json --network testnet
```

The testnet's definition is built in. It follows the mainnet rules, its coins
have no value, and its addresses start with `tep` so that they cannot be
mistaken for mainnet (`ep`) addresses. Watch it at
<https://explorer.testnet.eonproof.com>.

## Mining on a GPU

`eonproof node --mine ADDRESS` mines on the processor. [`miner/`](miner/) is a
separate program that mines on a graphics card through a running node, many
times faster. See [`miner/README.md`](miner/README.md).

## Block explorer

The explorer is a separate web application in [`explorer/`](explorer/)
(Next.js, TypeScript, Tailwind). It shows the network summary and block
arrival rhythm, recent blocks, any block by height or hash, any confirmed
transaction, and the balance and history of any address.

```sh
# 1. Start a node with the read-only explorer API switched on.
eonproof node --chain chain.json --data node1 --explorer 127.0.0.1:8646

# 2. Start the web application, pointed at that API.
cd explorer && npm install
EXPLORER_API_URL=http://127.0.0.1:8646 npm run dev      # http://localhost:3000
```

The node side is read-only: it accepts only `GET`, cannot submit transactions,
and is a separate listener from the wallet interface (`--rpc`), which must stay
private. Browsers talk only to the web application; the web application talks
to the node. The same listener also serves a plain, script-free HTML explorer
at its root, useful when you just want to look at a node without running
anything else. See [`explorer/README.md`](explorer/README.md) for deployment.


## Desktop wallet

[`wallet/`](wallet/) is a desktop application (Tauri: a Rust core with a
TypeScript interface) for creating a wallet, checking its balance, sending and
receiving EPROOF, and moving the account to a different signature scheme.
It runs a node inside itself, so nothing else needs installing, and can mine
to the open wallet on the processor, the graphics card, or both.
A 24-word recovery phrase restores a wallet on any computer. It
builds for macOS, Windows and Linux. Keys stay in the Rust side, encrypted on disk; the
interface never sees them. It reads the same wallet files as the command line.
See [`wallet/README.md`](wallet/README.md).

```sh
cd wallet && npm install && npm run tauri dev
```

## Commands

Run `eonproof help` for the full list. In brief:

| Command | Purpose |
|---|---|
| `init` | Create a chain specification for a new network |
| `node` | Run a node, optionally mining |
| `keygen`, `address`, `schemes` | Create and inspect wallets |
| `status`, `balance`, `block` | Query a running node |
| `send`, `rotate` | Send coins; move an account to a new key |

The wallet password is read from the terminal, or from the `EONPROOF_PASSWORD`
environment variable for scripting.

## Layout

```
crates/core   Consensus rules. No I/O, no threads, no clocks; deterministic.
              codec, hash, sig, tx, state, block, chain, mempool, miner, params
crates/node   Networking, storage, wallet files, HTTP interface, CLI.
              transport, protocol, node, store, wallet, client, rpc, explorer,
              spec, main
docs/         RESEARCH.md   why these algorithms; state of the field
              DESIGN.md     the protocol, precisely
              SECURITY.md   threat model, review findings, known limits,
                            and what remains before real use
wallet/       The desktop wallet (Tauri). Its own Cargo workspace.
miner/        The GPU miner. Its own Cargo workspace; works through a node.
explorer/     The block explorer web application (Next.js, TypeScript,
              Tailwind). Talks to a node's read-only explorer API.
tools/vectors Scripts that regenerate the signature test vectors from
              OpenSSL and from NIST's published ACVP files.
```

Both crates forbid `unsafe` code. Arithmetic overflow checks stay on in release
builds.

## Operating notes

- **The HTTP interface has no authentication.** It binds to `127.0.0.1` by
  default. Do not expose it to a network you do not fully trust.
- **Nodes find each other.** A node starts from the bootstrap addresses in
  the chain spec (`seeds`) or given with `--seed HOST:PORT`, asks its peers
  for more, and keeps about eight outbound connections spread across
  different networks. It remembers good addresses in `peers.json`. Turn this
  off with `--no-discovery`; on a local test network add
  `--allow-private-peers`, since private addresses are refused otherwise.
- **Fixed peers still work** (`--peer`), and are kept connected regardless
  of discovery. Pin one to its identity with `--peer ADDR@NODEID` (a node
  prints its id at start-up, and `eonproof status` shows it); without the
  pin, anyone able to intercept the connection could answer in its place.
- **Back up wallet files.** A lost file or forgotten password means lost coins;
  there is no recovery mechanism.
- **Keep node clocks accurate** (NTP). Blocks dated more than two minutes ahead
  of a node's clock are rejected.
- Blocks are flushed to disk as they are accepted, so stopping a node abruptly
  does not lose confirmed data.

## License

MIT or Apache-2.0, at your option.
