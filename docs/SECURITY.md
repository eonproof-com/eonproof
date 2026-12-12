# Security: threat model, review record, and what remains

## Read this first

eonproof is **experimental software**. It is not safe to hold real value yet.

What has been done: the design uses standardized post-quantum cryptography
throughout; the code has an extensive automated test suite; and it has been
through several rounds of adversarial review arranged by the project itself
(consensus audit, cryptography audit, fuzzing, node audit, hostile-peer
testing), whose findings are listed below with their resolutions. None of
that is an audit by an outside firm, and none of it should be read as one.

What has **not** been done, and must be before real funds depend on it:

1. **Review by people outside the project**, especially those who know
   consensus protocols and cryptographic engineering. The project's own
   reviews share blind spots with the author; they are a filter, not a
   certificate.
   The code is open so that anyone can do this: read it, run it, try to
   break it, and open an issue or a pull request.
2. **A public test network** run for months under real, adversarial conditions.
3. **Economic design**: block time, initial difficulty, issuance and fee
   policy are development placeholders. A new proof-of-work chain with little
   hash power can be overpowered by anyone renting more (a "51% attack"). No
   amount of cryptography prevents that; it is addressed by launch strategy.
4. **Coverage-guided fuzzing and continuous integration** on every change.
5. A decision on the unaudited SLH-DSA dependency (see "Dependencies").

No system can be guaranteed unhackable. What can be said is which attacks the
design rules out, which it mitigates, and which remain open; that is the
purpose of this document.

## Threat model

**Attackers considered**

- A future attacker with a cryptographically relevant quantum computer, who
  also holds recordings of today's network traffic.
- Network attackers who can connect to a node, send arbitrary bytes, and
  observe or tamper with traffic between nodes.
- Malicious miners, up to but not including a majority of hash power.
- Someone who obtains a wallet file without its password.

**Out of scope**

- An attacker with a majority of hash power (inherent to proof of work).
- Compromise of the machine a wallet or node runs on. Malware that reads
  memory or keystrokes defeats any software wallet.
- Side-channel attacks requiring physical access or co-located code.
- Weak wallet passwords. The file encryption is only as strong as the password.

## Quantum security of each component

| Component | Relies on | Best known quantum attack | Level |
|---|---|---|---|
| Address, ids, Merkle and state roots | SHA3-256 second-preimage resistance | Grover, about 2^128 | NIST category 5 |
| Transaction authorisation | the signature scheme, over the full body | see below | that of the scheme |
| ML-DSA-65 / hybrid default | module-lattice problems | no efficient attack known | category 3 |
| ML-DSA-87 | module-lattice problems | no efficient attack known | category 5 |
| SLH-DSA-SHAKE-192s | hash functions only | Grover, about 2^96 | category 3 |
| SLH-DSA-SHAKE-256s | hash functions only | Grover, about 2^128 | category 5 |
| Ed25519 half of the hybrid | elliptic-curve discrete log | **broken by Shor** | none, by design |
| Proof of work | SHA3-256 | quadratic speed-up for the miner | an advantage, not a break |
| Peer key exchange | X25519 **and** ML-KEM-768 | must break both | category 3 |
| Peer and wallet encryption | ChaCha20-Poly1305, AES-256-GCM | Grover, about 2^128 | category 5 |

Breaking the Ed25519 half of a hybrid key gains an attacker nothing: the
ML-DSA-65 half must also verify, over a message bound to the hybrid scheme.
This is tested directly.

Block and state commitments rely on collision resistance when a *miner* is the
adversary (2^128 classically; lower in theory for a quantum attacker, though
the known algorithm needs an impractical amount of quantum memory). A
collision would let a miner present two blocks with the same id; it would not
let anyone spend another account's funds.

## What the tests establish

`cargo test --workspace` runs the following. Counts are of test functions;
many loop over thousands of cases.

- **Cryptography cross-checks.** ML-DSA key generation matches NIST's official
  vectors and two independent implementations (OpenSSL 3.5 and RustCrypto).
  SLH-DSA key generation, signing and verification match NIST's vectors, and
  its deterministic signatures match OpenSSL's byte for byte. OpenSSL verifies
  signatures made by this code and vice versa, for every scheme.
- **Signature misuse.** Signatures are rejected under another key, message,
  purpose, scheme or account, when truncated, extended or bit-flipped, and the
  hybrid is rejected when either half is invalid.
- **Encoding.** Every decoder rejects truncated, padded and corrupted input,
  and never accepts two encodings of one object.
- **State.** The state root is independent of insertion order, including for
  adversarial key patterns; snapshots are isolated; every rejected transaction
  leaves the state untouched.
- **Consensus.** Every class of invalid block is rejected and not stored;
  reorganisations restore state exactly; total supply always equals genesis
  balances plus issued rewards; a replica fed the same blocks reaches the same
  state; randomised activity matches a reference model.
- **Network.** Tampering with the key exchange is detected by both sides;
  tampered, replayed, reordered and oversized records are rejected; nodes on
  different networks refuse each other; three nodes sync and relay a payment;
  a node adopts a heavier chain that forks below its finality depth only after
  verifying it.
- **Storage and wallets.** Torn and corrupted block files recover; wallet
  files reject wrong passwords, edited addresses, flipped ciphertext bits and a
  weakened work factor.

## Review record

Each review was a separate pass, arranged by the project and given the code
and a scope, not the author's conclusions. Bug demonstrations they wrote were converted
into regression tests once fixed.

### Consensus and state-transition audit

Found nothing that creates or destroys coins and no way to take over an account.

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | High | A side branch whose ancestors had been pruned could still be extended; if it later out-worked the main chain the node crashed. | **Fixed.** Pruning now removes descendants with their ancestor, and fork choice no longer assumes ancestors exist. Regression test. |
| 2 | Medium | A branch forking far below the tip with a far-future first timestamp made later blocks almost free to mine, and these were validated and stored without limit. | **Fixed.** A block that does not become the tip is tracked only if its branch is within 16 blocks of work of the tip; a genuinely heavier chain is adopted through header verification instead. Regression test. |
| 3 | Low | A transaction rejected because the mempool was full could still evict others. | **Fixed.** Eviction is all-or-nothing. Regression test. |
| 4 | Low | Difficulty jumped to its maximum at 46 half-lives ahead of schedule regardless of starting value. | **Fixed.** It saturates only when the value truly exceeds 64 bits. Regression test. |
| 5 | Low | Transaction selection re-hashed transactions on ties. | **Fixed** (uses stored ids). Selection is still linear in the number of senders per pick; acceptable at current scale, noted below. |
| 6 | Low | Rejected data could be resubmitted to consume CPU. | **Mitigated** in the node: peers sending invalid blocks or bad-signature transactions are disconnected. |
| 7 | Info | Some parameters were unbounded (zero minimum fee, huge block times, bad checkpoints). | **Fixed** in parameter validation. |
| 8 | Info | Transactions replay across networks that share a chain id. | **Accepted, documented.** Same model as Ethereum. `eonproof init` picks a random id. |
| 9 | Info | A template could, in an unreachable overflow case, include a state change without its transaction. | **Fixed.** |

### Cryptography audit

No critical or high findings. Every primitive call was confirmed correct
against library source and independent implementations.

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | Medium | Signatures covered a 32-byte hash of the transaction, capping message binding at the hash's collision resistance (category 2) whatever the scheme. | **Fixed.** Signatures now cover the full transaction body. |
| 2 | Low | An SLH-DSA secret whose embedded public half was corrupt loaded without error, yielding an unspendable address. | **Fixed.** The public half is re-derived and compared on load. Regression test. |
| 3 | Low | Cross-network replay protection is the 32-bit chain id only. | **Accepted, documented** (as above). |
| 4 | Low | The cryptography library version floated. | **Fixed.** `aws-lc-rs` is pinned exactly. See "Dependencies" for SLH-DSA. |
| 5 | Low | A stack copy of an SLH-DSA key was not wiped. | **Fixed** for the copy in this code. Temporary values inside the `slh-dsa` crate during signing are outside its control. |
| 6 | Info | AWS-LC accepts small-order Ed25519 public keys. | **Accepted.** No effect on third parties: the ML-DSA half is still required. Recorded as a consensus rule a second implementation must match. |
| 7 | Info | Ed25519 signing used a panicking call. | **Fixed.** |
| 8-10 | Info | Parameter passing and comment accuracy. | **Fixed.** |

### Fuzzing of the consensus core

About 1.6 million random and mutated inputs through every decoder, 138,000
mutated transactions across all five schemes, 48,000 state-tree states against
a reference model, 25,000 block deliveries across competing branches, and
2.2 million difficulty evaluations. No decoder panicked or accepted a second
encoding of anything, and no mutated transaction ever moved funds. It
independently rediscovered consensus findings 1, 3 and 7 above, and found:

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | Medium | A branch with more work but fewer blocks than a checkpoint's height could reorganise the node off the checkpointed block. | **Fixed.** A reorganisation may not fork below a checkpoint the main chain has passed. Regression test. |
| 2 | Low | Parameter validation overflowed (and so aborted) on an absurd reward schedule instead of returning an error. | **Fixed.** Regression test. |

### Hostile-peer penetration test

A custom attacking peer was run against live nodes: garbage and stalled
handshakes, 64 simultaneous half-open connections, undecodable and oversized
messages, floods, blocks with real proof of work but bad state roots, forged
signatures, double spends, wrong difficulty and bad timestamps, false claims
of work, withheld blocks, eclipse by a silent peer, a peer that never reads,
and raw-HTTP abuse of the local interface.

The node was not broken: no crash, hang, accepted invalid data, changed
balance, adopted worse chain, or relay of invalid data to a second node.
Three hardening notes:

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | Low | No cap on connections that have not yet authenticated. | **Fixed.** Capped in total and per source, with an absolute handshake deadline. |
| 2 | Low | A slow HTTP request body held a server thread. | **Fixed** by the HTTP server rewrite (see below). |
| 3 | Info | A web page could make the user's browser submit a pre-signed transaction to the local node. | **Fixed.** Browser-originated requests are refused. |

### Node audit

The transport cryptography was found sound: the hybrid key combination,
transcript binding, forward secrecy, rejection of degenerate key shares, and
record protection. The serious findings were in peer management and chain
synchronisation. None allowed theft of funds or installing an invalid chain;
they were ways to isolate, stall or crash a node.

| # | Severity | Finding | Resolution |
|---|---|---|---|
| H1 | High | Inbound connections could take every peer slot and stop the node dialling its own peers, isolating it. | **Fixed.** Inbound peers have a separate budget with a per-source limit; configured peers are always dialled. |
| H2 | High | The chain-replacement path could discard a checkpoint the node had passed. | **Fixed.** Checked after header verification and again before switching. |
| H3 | High | The replacement download accepted unlimited unrelated blocks to disk and could be kept alive indefinitely. | **Fixed.** Only the next block of the verified header list is accepted; progress is counted only for those; stalls end the attempt. |
| H4 | High | A routine new-block announcement aborted a legitimate replacement and disconnected the honest peer. | **Fixed.** Announcements from that peer are deferred, and unexpected blocks carry no penalty. |
| H5 | High | A reorganisation needing more than one batch of blocks never completed. | **Fixed.** Sync continues from the newest block received on the branch. |
| M1 | Medium | One HTTP request with an absurd `Content-Length` killed the HTTP thread (the whole node in release builds). | **Fixed.** The third-party HTTP server was replaced with a small strict one that rejects oversized bodies before reading them. |
| M2 | Medium | One client withholding its request body stalled the HTTP interface for everyone. | **Fixed.** One thread per connection, with a deadline. |
| M3 | Medium | Honest nodes disconnected each other when their mempools differed. | **Fixed.** A peer is disconnected only for a transaction that is invalid in every possible state. |
| M4 | Medium | A syncing node re-announced every historical block and was dropped for flooding. | **Fixed.** History is not announced block by block. |
| M5 | Medium | The handshake timeout applied per read, not overall; an unauthenticated peer could make the node buffer 8 MiB; idle connections could hold every handshake slot. | **Fixed.** Absolute deadline; 48 KiB limit before authentication; the initiator authenticates first; the oldest unfinished handshake is evicted when slots run out; new connections are rate-limited per source. |
| M6 | Medium | `rotate` could tell the user a new wallet file was unused when the outcome was in fact unknown. | **Fixed.** The tools distinguish "not sent", "refused" and "unknown", and say to keep both files when unknown. |
| M7 | Medium | Switching block files was two unchecked renames, not crash-safe. | **Fixed.** Hard link, one atomic rename, directory flush; the switch is abandoned on any error. |
| L1 | Low | A transaction that verified and was then rejected could be replayed to burn CPU. | **Fixed.** Rejections (including "pool full") are remembered until the tip changes, and a pointless rotation is refused before any signature is checked. |
| L2 | Low | Other event-loop load (large replies on request, queue memory bounded by count not bytes). | **Partly mitigated** by a smaller event queue. See limitations. |
| L3 | Low | `eonproof address` shows the file's address field, which only the password authenticates. | **Fixed at the command.** The output is labelled unverified, and `--verify` asks for the password and checks the file. |
| L4 | Low | The wallet trusted the node for the network id and the fee. | **Mitigated.** `--chain` verifies the node's network, and the fee has a ceiling (`--max-fee`). |
| L5 | Low | Peers could not be pinned to an identity. | **Fixed.** `--peer ADDR@NODEID`. |
| L6 | Low | Start-up replay assumed parents are stored before children. | **Fixed** (retries until no progress). Reading the whole file into memory at start-up remains; see limitations. |
| L7 | Low | Password prompt and key-file details. | **Partly fixed**: iteration ceiling, warning when typing cannot be hidden, node key flushed to disk. |
| L8 | Low | Blocks larger than a network record could be configured. | **Fixed.** Block size is capped at 4 MiB. |

### Verification of the node fixes

A further reviewer re-examined every node-audit fix against the code over three
rounds, attacked each with stronger variants, and converted the audit's bug
demonstrations into regression tests. The high-severity fixes held, including
under out-of-order blocks, invalid bodies behind valid headers, branches longer
than one batch in both size and count, and floods from one address. This
process also caught problems *introduced by the fixes*, which were then fixed
in turn:

| Round | Problem introduced or left by a fix | Resolution |
|---|---|---|
| 1 | Handshake slots could still be held by reconnecting as they expired. | Evict the oldest unfinished handshake instead of refusing newcomers. |
| 1 | The HTTP interface reported "no answer" as a refusal, so `rotate` could still mislabel an unknown outcome. | Distinct error, mapped to 503 and to "outcome unknown" in the tools. Tested through the real binary. |
| 1 | The rejection memory could be bypassed by varying bytes that were never checked. | The check that made those bytes irrelevant now runs before any signature work. |
| 1 | One slow peer could hold the single chain-replacement slot indefinitely. | Minimum download rate; a peer that falls below it is dropped, and the next attempt goes to a configured peer first. |
| 1 | Bad signatures that could not be blamed on the sender were checked without limit. | A budget (see below). |
| 1 | After syncing in batches, a node's neighbour waited up to 20 s for the next status. | The node announces its status as soon as it catches up. |
| 1 | 32 idle HTTP connections locked out other clients. | The oldest connection is evicted. |
| 2 | The first budget *disconnected* the peer, which let 21 funded accounts make honest nodes drop each other again. | Never disconnect for these; stop checking instead. |
| 2 | Evicting handshakes let a high connection rate push out slow honest ones. | Per-source connection rate limit. Measured: a flood from one address cannot evict a handshake from another, at any rate. |
| 3 | A spent per-source budget made a node ignore that source's ordinary transactions, including third parties'. | The budget is now per source *and* sending account, with a much higher ceiling per source. |

The last fix (round 3) is covered by a regression test written by the author
but was not itself re-examined in that review.

### Stress test of the public testnet (December 2026)

The earlier work attacked nodes started inside test programs. This attacked
the testnet's real servers over the internet, from one address, with a
purpose-built tool: silent connections, handshake floods, repeated requests
for data, requests whose answers are never read, and a flood of valid
payments that kept every block full (2 MB, about 615 payments) for 16 blocks.

What held:

- 640 silent connections: the node kept 8 and closed them at its handshake
  deadline. A handshake flood from 32 threads completed 8 handshakes per ten
  seconds; the rest were refused at once. Blocks kept arriving throughout.
- Full blocks reached a server in the same region 0.25 s after the miner
  accepted them and a server on another continent 1.9 s after. The interval
  between blocks did not change.
- The public explorer answered 300 uncached requests, 30 at a time, without
  errors (2 s on average, 5 s at worst).

What broke, and was fixed:

1. **A burst of payments disconnected the network's nodes from each other.**
   About 1,700 payments handed to one node within seconds overflowed the send
   queues between nodes; they dropped their connections, reconnected seconds
   later, and the payments that had not crossed yet were never sent again.
   Transactions are now passed on from a queue per peer, a few at a time and
   only while the peer has room, and a newly connected peer is told about
   everything pending. Tests: `a_burst_of_payments_reaches_every_node`,
   `a_payment_made_while_alone_reaches_a_node_that_connects_later`.
2. **A peer that asked for blocks and never read the answers made the node
   hold every answer in memory.** Six such connections cost a server 460 MB;
   a node's 32 inbound slots would have exhausted a 2 GB server. A peer with
   a full answer still unread now gets no further answers until it reads; the
   same attack afterwards cost about 80 MB and did not grow. Test:
   `regression_a_peer_that_never_reads_cannot_make_the_node_hold_many_answers`.
3. **The faucet counted every IPv6 address as a different visitor.** One
   connection has billions of them. A /64 now counts as one visitor.

What it showed, and what was done afterwards:

- **Filling every block was cheap.** At a minimum fee of one base unit per
  byte, a full block cost its sender 0.021 EPROOF while the block pays 10: a
  smaller share than on Bitcoin. The standard minimum for new networks is now
  2, which makes it a larger share (the comparison is in DESIGN.md). The
  testnet keeps the rules it was created with. Sustained, full blocks grow the
  chain by about 1.4 GB a day at most. A node may now discard the signatures
  of old blocks (`--prune`, on by default in the wallet), which leaves about
  a twentieth; nodes that others catch up from must still keep everything.
- **One address could download the same data without limit** (about 2 MB/s
  in the test), at the operator's expense. Each source now has an allowance
  for blocks and headers it asks for: 64 MB at once, then 1 MB a second, and
  eight times that for the node as a whole. Beyond it answers come late, not
  never, so a node catching up is slowed and not refused. Test:
  `regression_downloads_beyond_the_allowance_are_slowed_not_refused`.
- **Pending transactions were held in memory only**, so a node that restarted
  forgot them. They are now written to disk and checked again at start. Test:
  `regression_pending_transactions_survive_a_restart`.
- Deep reorganisations were not attempted on the live network; they are
  covered by the tests above, on private networks.

### Review of the 0.5.0 release (December 2026)

A read of the whole repository at the 0.5.0 release found no way to take
coins, to mint past the cap, or to forge a signature, and these:

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | Medium | A name reservation that was never used stayed in the names tree for ever and cost only a fee, so the tree every node keeps could be filled cheaply. This went around the charge for opening an account. | **Fixed.** From the block where that charge starts, a reservation pays the same amount as a deposit, which comes off the price if the name is registered (DESIGN.md, names). Test: `a_reservation_pays_a_deposit_that_comes_off_the_price`. |
| 2 | Low | Under the faster difficulty rule a miner gains a little by dating a block ahead of the clock. | **Accepted, and bounded.** See "Known limitations". |
| 3 | Low | Wallet files are protected with PBKDF2, which is not memory-hard. | **Fixed for new files.** They are protected by Argon2id and PBKDF2 together (DESIGN.md, wallet files). Tests: `argon2id_agrees_with_openssl`, `a_new_file_uses_both_derivations_and_an_old_one_still_opens`. |

It also noted, rightly, that the history is short and the work of one
account, that releases are not signed, that there is no bounty, and that
mining on the testnet is concentrated in a few addresses.

### Open risks in the node, as assessed by that reviewer

In order of severity:

1. **An inbound-only node can be kept off the best chain during a deep fork
   (medium).** A node with no configured peers, whose peers are all inbound,
   can be prevented from adopting a heavier chain that forks below its finality
   depth: an attacker can fill the inbound budget, or repeatedly win the single
   chain-replacement slot by claiming the most work. *Mitigation: always
   configure at least one trusted peer with `--peer ADDR@NODEID`.* Configured
   peers always have a slot and are asked first.
2. **The chain-replacement slot can be held for a bounded time per identity
   (medium).** One peer can occupy it for roughly 30 seconds plus an allowance
   for data actually delivered before it is dropped for being too slow, and the
   verified headers are discarded when an attempt is abandoned. With an honest
   configured peer this delays a deep-fork resolution by about one such hold;
   without one it compounds (risk 1). The remedy is to track more than one
   candidate and hand verified headers to the next peer.
3. **Targeted transaction delay (low to medium).** Signature failures that
   cannot be blamed on the relaying peer are budgeted per source and account;
   an account over budget has its transactions from that source ignored for up
   to a minute, and transactions are not re-announced on a link. An attacker
   who controls an account can thereby delay that account's own transactions on
   chosen links, and with enough funded accounts (about 200 failures a minute
   per link) other accounts' too. Nothing is forged and nodes stay connected.
4. **Peers sharing an address with a flooder (low, accepted).** New inbound
   handshakes from an address are refused while another party at that address
   (a shared NAT or host) floods connections. Other addresses, outbound
   connections and established peers are unaffected.
5. **Mempool pressure (low, economic).** Keeping the pool full costs only fees;
   under sustained spam, low-fee transactions are refused until fees rise.
6. **An untested error path (low).** If the block file cannot be reopened right
   after a chain replacement, the node carries on with the new chain in memory
   but cannot serve blocks until restarted. Verified by reading only.

## Known limitations

These are understood properties of the current design, not undiscovered bugs.

- **Deep reorganisations are slow, not impossible.** Like Bitcoin, the node
  follows the most-work chain at any depth. Forks deeper than
  `max_reorg_depth` take the header-verified path, which rebuilds the chain
  from genesis.
- **Peer discovery is simple, and has had no review from outside the project.** It
  was added after every review round recorded here. A node whose peers are
  all malicious can be kept from seeing the best chain (an "eclipse"); it
  cannot be made to accept invalid data. What limits an attacker: a node
  passes on only addresses it has itself connected to; one source network can
  add at most 32 unchecked addresses and the book is bounded; private
  addresses are refused on a public network; a peer can advertise only its own
  address; addresses are accepted only in answer to a request; and outbound
  connections go to different networks (/16). What it lacks compared with
  Bitcoin's: bucketed address tables keyed by a secret, anchor connections
  kept across restarts, and feeler connections. Nodes behind NAT are found
  only if their listening port is reachable as advertised. Operators who need
  more should keep pinned peers (`--peer ADDR@NODEID`) as well.
- **One chain replacement at a time.** See open risks 1 and 2 above.
- **Request handling is not rate-limited by cost.** A peer may ask for up to
  4 MiB of blocks per message within the general message limit, and the event
  queue is bounded by message count rather than bytes.
- **Account state is in memory and rebuilt at start-up.** Blocks are kept on
  disk and read one at a time, but the header index and every account are
  held in memory, and a node replays the chain each time it starts. An
  account that has only received coins takes about 225 bytes (227 MB per
  million, measured). The charge for opening an account (DESIGN.md, "Opening
  an account") bounds how fast that can be made to grow; it does not remove
  the limit. A state database on disk, with snapshots, is still to be built.
  It changes no rule, so it can come in a later release.
- **A block dated ahead is slightly easier to find.** Under the faster
  difficulty rule the target follows a block's own timestamp, and a node
  accepts one up to `max_future_drift` (120 seconds) ahead of its clock. A
  miner who always stamps the limit works against a difficulty about 2.3%
  lower (2^(120/3600), with a half-life of an hour). The gain does not compound, since the chain as a
  whole is held to its schedule, and every miner can do the same.
- **Reward maturity was added after the main review rounds.** Mining rewards
  wait `reward_maturity` blocks (500 on a standard network) before they can
  be spent. The rule had its own separate review: a randomised test built
  about 77,000 blocks across random block trees (about 1,400 reorganisations)
  and compared every balance with a separate model of the rule, at maturities
  from 0 to 20 and several pruning depths. It found no way to create or lose
  coins, pay the wrong miner, or make an honest miner produce an invalid
  block; that test is kept in `crates/core/tests/review_maturity.rs`. Its one
  actionable finding (a chain file without the maturity field loaded silently
  as "no maturity") is fixed: the field is now required. Not covered: the
  rule at its real value of 500, and reorganisations between live nodes with
  maturity on. A reorganisation deeper than the maturity period can still
  undo spent rewards, as in Bitcoin.
- **The desktop wallet has had no review from outside the project.** It was built
  after every review round recorded here. Its trusted side has tests against
  real nodes (wallet lifecycle, idle lock, a full payment, and refusal to sign
  for a node on another network), and its interface has no file, shell or
  network permissions, but nobody independent has attacked it, and it brings
  the Tauri dependency tree with it. Test networks only for now.
- **The fair launch is a policy of `init`, not a consensus rule.** `init`
  refuses a genesis allocation on a standard network, but a hand-written
  chain file with one is a valid (different) network. Anyone can check a
  network's file: its `alloc` list must be empty.
- **Large signatures.** A first transaction is about 5.4 KB and later ones
  about 3.5 KB with the default scheme; hash-based ones are 16 to 30 KB.
  Throughput is correspondingly lower than on classical chains.
- **Secrets in memory** are wiped on drop where this code controls them, but
  memory is not locked and can reach swap or crash dumps.
- **A wallet file is as strong as its password.** New files stretch it with
  Argon2id (64 MiB, 3 passes) and PBKDF2 together, which makes guessing slow
  and costly on graphics cards, not impossible. A file written before node
  0.5.1 and wallet 0.11.1 is still protected by PBKDF2 alone until the wallet
  is recovered from its phrase or its key is replaced. Use a long password.
- **The HTTP interface is unauthenticated** and must stay on loopback.
- **The block explorer has not been through the review rounds above.** Both
  the node's explorer API and the web application in `explorer/` were added
  afterwards. The web application brings the npm dependency tree of Next.js
  with it; it holds no keys and cannot move coins. The node side is read-only by construction (it holds a query handle,
  accepts only `GET`, escapes everything it prints, sends a
  `Content-Security-Policy` that forbids scripts, and has tests for injection
  through the search box and the network name), but nobody independent has
  attacked it. It serves plain HTTP with a 32-connection limit, and each page
  costs the node a few block reads, so a public explorer belongs behind a
  reverse proxy with TLS and rate limiting, on a node that holds no funds. Its
  transaction and address index lives in memory and is rebuilt at start-up.

## Dependencies

| Crate | Used for | Review status |
|---|---|---|
| `aws-lc-rs` (AWS-LC), pinned | ML-DSA, ML-KEM, Ed25519, X25519, SHA-3, HKDF, PBKDF2, AEAD, randomness | FIPS-validated; widely deployed; parts formally verified |
| `slh-dsa` 0.2.0, pinned | SLH-DSA | **Never independently audited.** Cross-checked here against NIST vectors and OpenSSL, and its verification is tested against arbitrary and altered input (`audit_fuzz.rs`). A flaw that let a signature be forged would reach only accounts that chose schemes 4 or 5, since an address is bound to its scheme; one that made verification panic would stop nodes, which are built to stop on a panic. The wallet says of these two schemes that their software has had less review. |
| `argon2` 0.6.0, pinned | Argon2id for wallet files, added to PBKDF2 and never in its place | widely used; not formally audited. Checked here against OpenSSL's output |
| `zeroize` | wiping secrets | widely used |
| `serde`, `serde_json` | JSON files and replies (node only, not consensus) | widely used |
| `ml-dsa`, `sha3` | tests only, as independent implementations | not in the shipped binary |

`Cargo.lock` is committed; build with `--locked` so every node runs identical
dependency versions. A change in a signature library's accept/reject behaviour
is a consensus change.

## Before a real network

- [ ] Review of `crates/core` and `crates/node` by developers outside the project.
- [x] SLH-DSA dependency: on the stable release, with its reach and its limits
      stated under Dependencies. An independent audit of it is still wanted.
- [ ] Coverage-guided fuzzing (`cargo fuzz`) of every decoder and of block and
      transaction validation, run continuously.
- [x] Continuous integration running the full suite on every push
      (`.github/workflows/ci.yml`).
- [ ] Continuous integration also running the test that checks signatures
      against a live OpenSSL (`--include-ignored`; needs Node.js with OpenSSL 3.5).
- [ ] Outside review of the block explorer.
- [ ] Outside review of the desktop wallet, and signed release builds.
- [ ] Outside review of the recovery-phrase key derivation (`crates/node/src/seed.rs`). It is this
      chain's own construction; once wallets exist it can never change.
- [x] A charge for opening an account, so that state cannot be filled for the
      price of a fee (0.01 EPROOF on a standard network).
- [ ] Persistent state database and snapshots (not a rule change; may follow launch).
- [x] Peer discovery (basic; see known limitations).
- [ ] Outside review of peer discovery; bucketed address tables and anchor connections.
- [ ] Cost-based rate limiting of peer requests.
- [x] Reward maturity period (500 blocks on a standard network).
- [x] Economic parameters: 21 million cap, 2-minute blocks, 10 EPROOF reward
      halving every 1,050,000 blocks, fair launch with no genesis allocation.
- [ ] Launch plan: initial difficulty, announced start time, how to bootstrap
      hash power.
- [ ] Months of public test network operation.
- [ ] A vulnerability disclosure process and a bug bounty.

## Reporting a vulnerability

Do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting on this repository (Security tab, "Report a
vulnerability"), which reaches only the maintainers. Include what you found,
how to reproduce it, and what an attacker gains. There is no bug bounty yet.
