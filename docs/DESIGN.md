# eonproof protocol design

This is the specification the code implements. Where the two disagree, treat it
as a bug and check both. File references are to `crates/core/src` unless noted.

## 1. Conventions

- **Encoding** (`codec.rs`). Integers are big-endian and fixed width. A
  variable-length field carries a `u32` length prefix. Decoders reject trailing
  bytes, so every object has exactly one encoding.
- **Hashing** (`hash.rs`). One function throughout:
  `H(tag, data) = SHA3-256(len(tag) || tag || data)`. Each use has its own tag,
  so a hash made for one purpose cannot be reinterpreted for another.
- **Amounts** are unsigned 64-bit integers in base units; 1 coin = 100,000,000
  base units. All arithmetic is checked. The chain parameters are rejected at
  start-up unless total possible supply fits in 64 bits, so no balance can
  overflow.
- **Merkle root.** Leaves are `H("eonproof/merkle-leaf", item)`, inner nodes
  `H("eonproof/merkle-node", left || right)`, the empty tree
  `H("eonproof/merkle-empty")`. An odd node is promoted unchanged, never paired
  with itself.

## 2. Keys, signatures, addresses (`sig.rs`)

| id | Scheme | Public key | Signature |
|---:|---|---:|---:|
| 1 | Ed25519 + ML-DSA-65 (default) | 1,984 | 3,373 |
| 2 | ML-DSA-65 | 1,952 | 3,309 |
| 3 | ML-DSA-87 | 2,592 | 4,627 |
| 4 | SLH-DSA-SHAKE-192s | 48 | 16,224 |
| 5 | SLH-DSA-SHAKE-256s | 64 | 29,792 |

**Signed message.** Every signature is over

```
"eonproof-sig-v1" || scheme id (1 byte) || domain (1 byte) || payload
```

with domains `1` transaction, `2` rotation proof, `3` peer authentication. The
payload is signed in full, not hashed first. ML-DSA and SLH-DSA are used in
pure mode with an empty context string; signing is hedged (randomised).

**Hybrid scheme.** The public key is the Ed25519 key followed by the ML-DSA-65
key; the signature is the Ed25519 signature followed by the ML-DSA-65
signature, both over the same message. Verification requires both. Because the
scheme id is inside the message, neither half can be lifted out and used as a
signature under scheme 2. (This is a simple concatenation, not the IETF
composite-signature format.)

**Address.** `H("eonproof/address", scheme id || public key)`, the full 32
bytes. Text form: `ep`, 64 lowercase hex digits, then 8 hex digits of
`H("eonproof/address-checksum", address)`.

The prefix belongs to the network: `ep` on mainnet, `tep` on the testnet, and
whatever a chain file's `address_prefix` says elsewhere (1 to 8 lowercase
letters, default `ep`). It is presentation only. The 32 bytes are the same
on every network, the checksum does not cover the prefix, and files always
store the `ep` form. Software refuses an address written with another
network's prefix, so a testnet address cannot be pasted into a mainnet
payment.

**Secret keys** are stored as seeds: 32 bytes for ML-DSA, 32 + 32 for the
hybrid, and the 4n-byte FIPS 205 private key for SLH-DSA (whose public half is
re-derived and checked on load).

## 3. Accounts and state (`state.rs`)

An account is `(balance, nonce, key)`. `key` is empty until the account sends
its first transaction. Accounts are created by receiving funds and are never
deleted.

State is a map from address to account held in a persistent crit-bit tree. Its
root is:

```
empty   H("eonproof/state-empty")
leaf    H("eonproof/state-leaf", address || balance || nonce || has_key || key digest or zeros)
branch  H("eonproof/state-node", bit index (u16) || left || right)
```

where a branch records the first bit at which its subtrees differ. The tree's
shape is a function of the key set alone, so the root is canonical. Updates
share structure with the previous version, which makes per-block snapshots
cheap.

## 4. Transactions (`tx.rs`, `state.rs`)

```
body     version (1) | chain_id (u32) | from (32) | nonce (u64) | fee (u64) | action
action   0 | to (32) | amount (u64)                  transfer
         1 | scheme id | new public key             rotate key
witness  key flag (0 or 1) [| scheme id | public key] | signature (var)
         [| rotation proof (var)]                    rotate key only
```

- **Transaction id** = `H("eonproof/txid", body)`. The witness is excluded, so
  re-signing cannot change the id.
- **Witness hash** = `H("eonproof/wtxid", body || witness)`. Blocks commit to
  these, pinning the exact signatures.

A transaction is valid against a state when, in this order:

1. `chain_id` matches the network.
2. Its encoded size is at most `max_tx_bytes`.
3. `fee >= min_fee_per_byte * size`.
4. `nonce` equals the sender's account nonce.
5. A transfer has `amount > 0` and no rotation proof.
6. The sender's balance covers `fee + amount`.
7. The authorising key is determined: if the account has a key, the
   transaction must not carry one; if it has none, the transaction must carry
   one whose address equals `from`.
8. The signature verifies under that key over the body (domain 1).
9. For a rotation: the new key differs from the current one, and the rotation
   proof verifies under the *new* key over the body (domain 2).
10. The recipient's balance does not overflow.

Applying it: the sender pays `fee + amount`, its nonce increases by one, its
key becomes the authorising key (or the new key for a rotation), and the
recipient is credited. All checks precede all changes.

### Opening an account

An account is kept by every node for ever, and an account is made by paying
an address for the first time. With nothing else, that costs the fee of one
payment: filling every block with payments to new addresses would cost about
0.42% of the blocks' rewards and add some 440,000 accounts a day, about a
hundred megabytes of state on every node.

So a network can name a block (`account_charge_height`) and an amount
(`account_charge`, 0.01 EPROOF on a standard network) from which a transfer
to an address that has no account pays that amount on top of `fee + amount`.
Whether the address has an account is judged against the state the
transaction is applied to, so of two payments to the same new address in one
block only the first pays. A payment to the sender's own address never does,
and nor does the reward of a block. The amount goes to the address
`H("eonproof/opened-accounts")`, to which no key hashes: it is out of
circulation and still counted in the sum of all balances. The same flood
then costs about 4,400 EPROOF a day, some 60% of everything mined that day.

The charge is not in the transaction: the sender signs `fee` and `amount`,
and pays the charge if the account turns out not to exist when the block is
made. A wallet shows it beforehand by asking whether the address has ever
held coins.

### Memos

```
action   2 | to (32) | amount (u64) | length (1..80) | memo
```

A transfer may carry up to 80 bytes that the chain attaches no meaning to:
an order number, or the tag by which an exchange tells its customers'
deposits apart. It is part of the body, so it is signed, it is part of the
transaction id, and it pays the fee like every other byte. A transfer
without a memo is encoded with action `0`, exactly as before memos existed;
action `2` with length zero is invalid, so each transfer has one encoding.
Anyone can read a memo. It is kept when old signatures are discarded.

### A last block

```
body     version (2) | chain_id (u32) | from (32) | nonce (u64) | fee (u64) | valid_until (u64) | action
```

A transaction may name the last block it can be in. In any later block it is
invalid, and it always will be: a payment that did not go through by then
never will, and its sender can be told so for certain. Without this, a
signed transaction that no block has taken stays good for as long as its
nonce is unused, and anyone who kept a copy can send it again months later.

The height is part of the body, so it is signed and is part of the
transaction id; nobody can extend another's transaction. A transaction that
names no last block is written with version `1`, exactly as before this
existed. Whether a network still takes those is a parameter
(`expiry_required`): a network that has had this from its first block
requires every transaction to name one, so that nothing on it can wait
forever. A network that gained it at a later height (`expiry_height`)
takes both kinds from then on. The check comes before all others below:
at height `h`, a transaction with `valid_until < h` is invalid.

Wallets set it to about a day of blocks past the tip, and to a week for a
transaction that several holders must sign in turn. The pool drops a
waiting transaction, and whatever its sender sent after it, with the first
block past its limit; the nonce is then free again.

Eighty bytes is enough for an identifier and too little to make the chain a
place to store data; and since signatures dominate a transaction's size
(about 3,300 bytes), a memo adds at most a few percent.

### Accounts with several keys

Wherever a transaction or an account holds a key, it may hold a
multi-signature key instead:

```
key        16 | threshold (1) | count (1) | count x (scheme id | public key)
signature  threshold (1) | threshold x (position (1) | signature)
```

- 2 to 8 keys, `1 <= threshold <= count`. Schemes may be mixed.
- The keys are in ascending order of `(scheme id, key bytes)` and none
  repeats; any other order is invalid. So a given set of keys and threshold
  has one encoding, and one address: `H("eonproof/address", 16 || threshold
  || count || keys)`. A single key's address is unchanged.
- The signature field holds exactly `threshold` signatures, each by the key
  at the stated position, positions strictly rising, nothing after them.
  Each is an ordinary signature by that key over the same message as for a
  single key (the body, which names the sending account, under domain 1).
  Fewer, more, a repeated signer, or any invalid one makes the whole invalid.
- Rule 7 above applies unchanged: the first transaction from the address
  carries the whole key, which must hash to `from`; later ones do not.
- An account moves to, from, or between multi-signature keys with the
  ordinary key rotation. The rotation proof for a multi-signature key is
  `threshold` signatures by its holders under domain 2: enough of them to
  spend must show they hold their keys before the account depends on them.

Requiring exactly `threshold` signatures, in order, means the same approval
cannot be written two ways and a transaction cannot be padded with
signatures it does not need. Which holders signed is visible on the chain.

There is no script language. A threshold of keys covers shared custody,
cold storage with a spare key, and recovery from a lost key, and is small
enough to be checked exhaustively.

### Names (`names.rs`)

A name is 3 to 32 of `a`–`z`, `0`–`9` and `-`, with no hyphen first, last or
doubled: one alphabet and one case, so no two names differ only in how they
are drawn. A name belongs to one address for a time. Nothing else in the
chain depends on it: a payment is always to an address, and a name is a way
to find one.

Action `3` carries one of four name actions:

| Tag | Action | Fields | Costs beyond the fee |
|---|---|---|---|
| 0 | reserve | commitment (32) | a deposit: the charge for opening an account |
| 1 | register | name (1-byte length, bytes), salt (32) | the price, less the deposit |
| 2 | renew | name | the price |
| 3 | hand on | name, new owner (32) | nothing |

Registering takes two transactions so that nobody who sees the request can
take the name first. The first records
`tagged("eonproof/name-commitment", len ‖ name ‖ owner ‖ salt)`. The second
shows the name and the salt, and is valid only if that commitment, for the
sending address, is in a block at least 3 blocks and at most a day of blocks
earlier. Someone who sees the second would have to reserve and wait in turn.
A used commitment is removed.

A commitment that is never used is not removed: it stays in the names tree,
which every node keeps, as an account does. So from the block where opening
an account is charged for (see "Opening an account"), reserving pays the same
amount, to the names address, and registering pays the price less what the
reservation paid in the block it was in. A name that is registered costs its
price in all (or the deposit, should a price ever fall below it, which on a
standard network is seven halvings away); a reservation left unused costs
the deposit, which bounds how
fast the tree can be made to grow exactly as the charge bounds accounts.

A registration lasts a year of blocks (`365 days / block_time`). A renewal
adds a year to the old end, whoever pays for it, up to five years ahead of
the block that pays. After its last block a name can no longer be handed on,
but for thirty days of blocks it can still be renewed and nobody else can
register it; after that anyone can.

The price of a year follows the block reward at the paying block's height:
a tenth of it for five characters or more, all of it for four, ten times it
for three; never less than one base unit. It halves when the reward does. It
is not paid to the miner, who could then register names for nothing: it is
credited to one fixed address, `tagged("eonproof/names-account")`, that no
key hashes to. The sum of all balances therefore still equals everything
issued, and that address's balance is everything ever paid for names.

Names and commitments are kept in a second tree of the same shape as the
accounts tree, keyed by `tagged("eonproof/name", name)` and
`tagged("eonproof/name-commitment-key", commitment)`. While that tree is not
empty, the leaf of the names account in the accounts tree is hashed with the
names tree's root where an account's key digest goes. So the state root in
every header commits to every name, and the proof a headers-only wallet
already checks for an account gives it the root to check a name against.

Names exist from `names_height`, which like the upgrade height is the same
in every node's software and not part of a network's identity. A network
that names none has none.

### The upgrade height

A network that began before memos and multi-signature keys existed cannot
accept them at once: nodes not yet updated would reject the block and the
network would split. Such a network's software names a height
(`upgrade_height`, block 5,000 on the first testnet) from which they are
valid. Before it, a transaction using either is invalid in a block and is
not admitted to, or relayed from, the pending pool. A network created
afterwards has them from its first block. The height is not part of the
genesis hash, which was fixed before it was chosen; it is fixed in every
node's software, as activation heights are in Bitcoin.

**Replay protection.** The nonce prevents replay within a chain. `chain_id`
prevents replay across networks, provided networks use distinct ids;
`eonproof init` picks one at random.

## 5. Blocks and proof of work (`block.rs`)

```
header (168 bytes)
  version (u32) | chain_id (u32) | height (u64) | prev_hash (32) | tx_root (32)
  | state_root (32) | timestamp (u64, seconds) | difficulty (u64) | miner (32) | nonce (u64)
block   header | tx count (u32) | transactions
```

- **Block id** = `H("eonproof/block", header)`; it is also the proof-of-work hash.
- **Proof of work.** Read the first 16 bytes of the id as a big-endian integer
  `h`. The block is valid if `h <= (2^128 - 1) / difficulty`. A random hash
  passes with probability `1/difficulty`, so difficulty is expected work in
  hashes and a chain's total work is the sum of its difficulties.
- **Rewards.** There is no coinbase transaction. Executing a block credits
  `subsidy(height) + fees` to `miner`. The subsidy halves every
  `halving_interval` blocks.

**Difficulty** follows ASERT (as in Bitcoin Cash's aserti3-2d), expressed in
difficulty rather than target. With `T = block_time`, the ideal schedule puts
height `h` at `genesis_time + h*T`. For a parent at height `h` and time `t`:

```
exponent = ((h + 1) * T - (t - genesis_time)) / half_life
next     = initial_difficulty * 2^exponent,   clamped to [min_difficulty, 2^64 - 1]
```

computed in 16-bit fixed point with integer arithmetic only. Every half-life
ahead of schedule doubles the difficulty and every half-life behind halves it.
The result depends only on height and timestamp, not on the path taken, so
oscillating timestamps cannot game it.

**The faster rule.** That schedule has two weaknesses, both seen on the first
testnet when one graphics card met a network of one processor thread: it found
584 blocks in five and a half minutes, because at a 12-hour half-life each
block raises the difficulty by a fifth of a percent; and because the
requirement for the next block is fixed until that block is found, mining
power that leaves strands the chain behind a difficulty the rest cannot meet.
A network can therefore name a height (`retarget`) from which the difficulty
of a block follows its parent's and its *own* timestamp `t`:

```
exponent   = (T - (t - parent time)) / retarget half-life
difficulty = parent difficulty * 2^exponent,   clamped as above
```

A block that comes exactly `T` after its parent needs what its parent
needed; sooner needs more, later needs less. Because the block's own time is
read, the requirement falls while a block is awaited, so the chain cannot
stall; and the half-life can be short (one hour on the first testnet, from
block 9,000), so power that arrives is priced in within a few dozen blocks.
Along a chain the steps multiply out to the first difficulty times two to the
power of how far the whole chain is ahead of its pace, so this too is
independent of the path, up to rounding of one part in 65,536 a block, which
shifts the average block time by a fraction of a second and cannot build up.
The rule changes at the named height without a jump: the first block under it
follows the last block under the old one.

A miner can make its own block easier only by stamping it later than it is,
which rule 4 below bounds at `max_future_drift`: two minutes against a
one-hour half-life is 2.3%, open to every miner alike. In simulation of a
miner 380 times the rest of the network, against the 12-hour schedule: the
blocks it takes in five and a half minutes fall from 575 to 140; staying a
day yields 977 blocks instead of 3,656 (720 is the pace); and after it leaves
the longest wait for a block falls from 13.7 hours to 3.2, with the pace back
to normal in 9 hours instead of 96.

## 6. Chain rules (`chain.rs`)

**Genesis** is constructed from the parameters, not mined. Its `prev_hash`
slot holds a digest of every consensus parameter and the initial balances, so
the genesis hash identifies the network.

A block is accepted when, in this order (cheapest checks first):

1. Version and `chain_id` are correct, the parent is known, and
   `height = parent height + 1`.
2. `difficulty` equals the value computed from the parent (and, under the
   faster rule, from the block's own timestamp).
3. The proof of work holds.
4. `timestamp` is greater than the median of the previous 11 block timestamps,
   and not more than `max_future_drift` ahead of the local clock.
5. It does not contradict a configured checkpoint.
6. Its parent's state is available: the parent is not below the finality
   depth.
7. Its size is at most `max_block_bytes`.
8. `tx_root` matches its transactions.
9. Every transaction is valid in order (section 4), and the resulting state
   root equals `state_root`.
10. If it does not become the tip, its branch has at least as much total work
    as the main chain had 16 blocks before the tip.

**Fork choice.** The tip is the block with the most total work; on a tie, the
one seen first.

**Finality depth.** State snapshots are kept for the last `max_reorg_depth`
blocks, and reorganisations within that depth are immediate. Blocks that fork
below it, or branches too far behind (rule 10), are not tracked block by
block. A node still converges on the most-work chain through the slower path
in section 8.

## 7. Mempool and mining (`mempool.rs`, `miner.rs`)

The pool holds only transactions that are fully valid against the tip, with
each sender's transactions forming an unbroken run of nonces (at most 64).
When the pool is full, a newcomer may displace strictly
lower-fee-rate transactions, always from the end of a sender's run, and only
if that frees enough room; otherwise nothing is evicted. After every tip
change the pool is rebuilt against the new state, and transactions from blocks
that left the main chain are returned to it. Signatures are the costly part
of that check and depend only on the key they are held to, so the pool
remembers which key each was verified under and verifies again only when the
account holds another.

**Replacing a waiting transaction.** A second transaction for a nonce that is
already waiting takes the first one's place if it pays enough; this is how a
fee set too low is raised, and how a payment is withdrawn (by paying oneself
instead). It is the pool's policy, not a rule of the chain: a block holds one
transaction per nonce whichever it is. The sender's later transactions are
checked again on top of the newcomer, and from the first that no longer
stands they are dropped. The newcomer must pay a higher fee per byte than
the transaction it replaces, and in all at least the fees of everything it
removes from the pool plus the minimum fee for its own size. Nodes passed
the removed transactions on for nothing, and this makes the replacement pay
for that, so each one costs more than the last and replacing cannot be used
to have the network carry transactions that never pay. A replacement never
pushes out another sender's transaction to make room. Until a block confirms
it, a waiting payment can be replaced by its sender: nobody should treat one
as received.

Block templates take the highest fee-rate transactions first while respecting
nonce order, and re-execute each one, so a template's state root is exactly
what validators compute.

## 8. Networking (`crates/node`)

**Handshake** (`transport.rs`).

```
initiator -> responder   "PQC1" | genesis hash | X25519 public | ML-KEM-768 encapsulation key
responder -> initiator   X25519 public | ML-KEM-768 ciphertext
transcript = H("eonproof/p2p-transcript", both messages)
keys       = HKDF-SHA512(salt = transcript, ikm = X25519 secret || ML-KEM secret),
             one key per direction
then, encrypted, initiator first:
             node public key | signature over H("eonproof/p2p-auth", role || transcript)
```

All exchange keys are ephemeral. Records are
`length (u32) | ChaCha20-Poly1305(plaintext)` with the length as associated
data and a per-direction counter nonce; a tampered, replayed, reordered or
dropped record fails authentication and ends the connection. The initiator
authenticates first, so a responder signs nothing for a caller that has not
proved it holds a key. Until a peer has authenticated, the whole handshake has
a 10-second deadline and records are limited to 48 KiB.

A node's identity is the hash of its long-term public key. A peer given as
`ADDR@NODEID` is pinned: the connection is kept only if the peer proves that
identity. An unpinned peer is authenticated only in the sense that it holds
*some* key and the handshake was not tampered with; an attacker able to
intercept the connection could answer in its place.

**Messages** (`protocol.rs`): `Status`, `GetBlocks`/`Blocks`, `NewBlock`,
`NewTx`, `GetHeaders`/`Headers`, `Ping`/`Pong`.

**Sync** (`node.rs`). Peers exchange `Status` on connecting and periodically.
A node that sees more claimed work sends `GetBlocks` with a locator (recent
hashes, exponentially sparser going back); the peer replies with up to 32
consecutive main-chain blocks (at most about 4 MiB) after the newest one it
recognises. The locator starts from the newest block already received from
that peer, even if that block is still on a side branch, so a branch longer
than one reply is fetched batch by batch. Blocks received while catching up
are not announced one by one; the node announces its tip once it has caught
up. Newly mined and newly announced tips are flooded as `NewBlock`, new
transactions as `NewTx`.

**Adopting a chain an ordinary reorganisation cannot reach.** If a peer offers
a block that forks below the finality depth, or whose branch is too far behind
to track (section 6, rule 10), and the peer claims more total work:

1. The node downloads the peer's headers from genesis and verifies them with
   constant memory per header (`HeaderVerifier`): linkage, difficulty, proof
   of work, timestamps, checkpoints. It records each verified header's hash.
2. Only if the headers prove more total work than the node's own chain, and
   the chain reaches every checkpoint the node has already passed, does it go
   on to download blocks.
3. Blocks are accepted strictly in the verified order: only the block whose
   hash is next in the list. Each is fully validated into a second chain
   beside the active one, which keeps running. Anything else the peer sends is
   ignored.
4. When every listed block is validated, the node compares again and, if the
   second chain still has more work, switches to it. The old block file is
   kept under a new name and the switch is one atomic rename.

At no step does the node act on an unverified claim, write more than the
verified headers allow, or hold less than its best fully validated chain. An
attempt that stalls for 30 seconds is abandoned and the peer dropped.

**Peer limits and hygiene.**

- Inbound peers have their own budget (32 by default, 8 per IPv4 address or
  IPv6 /64). Configured peers are dialled regardless of it, so strangers
  cannot crowd them out.
- At most 64 inbound connections may be mid-handshake at once (8 per source).
  When there is no room the oldest unfinished handshake is closed. A source
  may open at most 20 new connections per 10 seconds.
- Each peer has its own bounded send queue and writer thread, so a slow peer
  cannot stall the node; one that falls behind is dropped.
- A peer is dropped for flooding (over 200 messages a second), an undecodable
  message, an invalid block, or a transaction that is invalid in every
  possible state (for example one carrying a key and a signature that does not
  verify under it).
- Rejections that depend on state the peer may legitimately see differently
  (nonce, balance, which key is registered) are never grounds for
  disconnection. A signature that fails against the key the node has on record
  is counted per source and sending account; after 3 in a minute (or 200 from
  one source across all accounts) further such transactions for that account
  from that source are ignored, unchecked, until the minute ends.
- Transactions already rejected are remembered until the tip changes and are
  not examined again.
- A chain replacement must sustain a minimum download rate; a peer that stalls
  it is dropped and the next attempt is offered to a configured peer first.

## 9. Storage and the local interface

**Blocks** (`store.rs`) go in one append-only file. A record is
`"PQBK" | length | block | checksum` and is flushed to disk before the node
acts on the block. On start-up every stored block is re-validated from
genesis; a torn or corrupt tail is cut off. A damaged file can therefore cost
a re-download but cannot change state.

**HTTP interface** (`rpc.rs`). A deliberately small server: one request per
connection, each on its own thread (at most 32), a 10-second deadline per
request, an 8 KiB header limit, and a body limit checked against
`Content-Length` before anything is read. It has no authentication and is
meant for the loopback address only. Requests carrying an `Origin` header, or
a `Host` that is a domain name other than `localhost`, are refused, so a web
page in the user's browser cannot drive the node.

**Block explorer** (`explorer.rs`, off unless `--explorer ADDR` is given). A
second listener on the same small HTTP server, serving HTML to browsers. It
holds only a query handle to the node, accepts only `GET`, and its pages carry
no scripts (`Content-Security-Policy: default-src 'none'`). Pages: overview and
recent blocks, a block by height or hash, a confirmed transaction, an address,
and a search that redirects to one of those. To find transactions and
addresses it keeps an in-memory index built by reading main-chain blocks; a
background thread follows the tip and unwinds on reorganisation. The index is
only a hint: each page re-reads the blocks it shows from the node and checks
them against the index entry, so a stale entry yields "not found", never wrong
data. Unlike the wallet interface it does not refuse browser requests, because
everything it serves is public. The same data is served as JSON under `/api`
for the separate web application in `explorer/`, which renders on its own
server so that browsers never contact a node.

### Discarding old signatures (`--prune`)

A payment is about 3,400 bytes, of which about 3,300 are its signature. The
signature proves the sender authorised the payment. A node checks it when the
block arrives. Once the block is buried too deep to be reorganised away,
that node will never check it again.

A node run with `--prune` therefore keeps old blocks *stripped*: for each
transaction the body (who, to whom, how much, the fee, the nonce), the public
key if that transaction registered one, the hash of the full transaction, and
the full transaction's size. That is everything that affects balances, plus
what is needed to show that the block is still the one its header describes:

- the transaction root in the header is built from the hashes of the full
  transactions, which are kept, so it can still be recomputed;
- the header commits to the state after the block, so applying the stripped
  transactions must reproduce exactly that state. A stripped transaction
  that had been altered in any way that changes a balance, a nonce or a key
  fails this check;
- the header's proof of work is checked as always.

On start-up a node replays its stored blocks. A stripped block goes through
every rule a full block does except the signature checks themselves.

Signatures are kept for the newest 2,000 blocks (about three days), and never
for fewer than twice the depth at which a reorganisation is still allowed.
Every 200 blocks the block file is written out again, with the newly old
blocks stripped and blocks that belong to no surviving branch left out. The
new file replaces the old one only when it is complete and on disk.

What this costs. A node catching up must check every signature itself, so a
stripped block is of no use to it, and a pruning node answers requests for
such blocks with nothing; the other node asks elsewhere. The network
therefore needs some nodes that keep everything, as Bitcoin's does. Nodes
meant to serve others (the seed nodes, anything behind a public explorer)
should not prune. The desktop wallet's own node accepts no connections, so
it prunes. What a pruning node shows of an old transaction comes without the
signature, and the sizes it reports for it are of what it kept.

Compared with Bitcoin: a pruning Bitcoin node deletes old blocks entirely and
can no longer show old transactions. Here the history stays, in about a
twentieth of the space. A year of completely full blocks is about 525 GB
whole and about 25 GB stripped.

Not done: letting a new node catch up from stripped blocks alone, trusting
the accumulated proof of work for the signatures it cannot see. That is a
change to what a new node verifies, and needs its own design.

### Wallets that keep only headers (`light.rs`)

A header is 168 bytes: about 44 MB for a year of blocks. Its difficulty
follows from its parent's height and timestamp alone, so a chain of headers
can be checked in full (parent, height, difficulty, proof of work,
timestamps) without any block contents. A light wallet does that, keeps the
chain with the most work, and refuses a fork below `max_reorg_depth` as full
nodes do.

Each header commits to the whole state (`state_root`) and to its
transactions (`tx_root`), so a full node can prove things to such a wallet:

- **A balance.** The state is a binary radix tree. The proof is the search
  for the address written down: for each branch from the root, the bit
  tested and the hash of the side not taken, then the leaf arrived at. The
  wallet recomputes the root from it and compares with the header. If the
  leaf is another address, the proof shows the address has no account,
  because a search for a key that is present always ends at that key. The
  wallet checks that every step went the way its own address's bits say, so
  a proof for one address proves nothing about another. About a kilobyte
  for a million accounts.
- **That a transaction is in a block.** A Merkle branch from the
  transaction's witness hash to `tx_root`. This needs the transaction with
  its signatures, so only a node that has not discarded them can give it.

A node serves these from its explorer interface, under `/api/light/`:

| Request | Answer |
| --- | --- |
| `GET headers?from=H&limit=N` | Up to 2,000 headers from height `H`, in hex. |
| `GET account/ADDRESS?height=H` | The proof for the address at that block, for heights whose state the node still holds (the newest `max_reorg_depth`); and the account's registered key, which the wallet compares with the digest the proof gives. |
| `GET history/ADDRESS` | The address's recent transactions, each in full with its Merkle branch. |
| `GET tx/ID` | One transaction with its Merkle branch. |
| `POST submit` | Takes a signed transaction in hex and hands it to the node, as a peer would. The node looks at only so many a second from this interface. |

Nothing in the block rules changed for this.

`lightnode.rs` is the wallet's side. It follows the headers of one or more
such nodes and answers, on a local port, the questions a wallet puts to a
full node (`/status`, `/account/ADDRESS`, `POST /tx`, past payments), so the
same wallet code runs against either. It always asks a node for headers
starting at its own newest one: an answer that begins with a different
header means that node is on another branch, which is followed back to
where the two part and adopted only if it is valid and has more work. A
balance is given out only with a proof against a header it holds; a past
payment only with its Merkle branch, and if one entry of a node's answer
fails, none of that answer is used. Payments it has passed on are offered
again until they are in a block. Headers are kept on disk and checked again
at every start. The desktop wallet uses this as its light mode, reaching
the network's public explorer over HTTPS.

Two things it does not see: mining rewards that are still maturing, which
are not part of the state the header commits to, and payments that are
still pending other than its own. And one thing it gives away: the node it
asks learns which addresses it asks about and from what network address,
which a full node reveals to nobody.

What such a wallet cannot check is that the chain with the most work obeys
the rules, since it never sees other accounts' transactions. A node cannot
give it a false balance or invent a payment; a node can fail to answer or
show a stale chain, which asking several nodes defeats. This is the trade
Bitcoin's header-only wallets make, with one difference in the wallet's
favour: because the header commits to balances, the wallet learns its
balance directly and does not depend on a node listing every payment to it.

## 10. Wallet files (`crates/node/src/wallet.rs`)

A wallet file is JSON holding the address, scheme, public key, and the secret
encrypted with AES-256-GCM. The cipher key comes from the password by two
derivations whose results are hashed together: Argon2id (64 MiB and 3 passes
by default; files claiming less than 19 MiB are refused) and
PBKDF2-HMAC-SHA512 (1,000,000 iterations by default; files claiming fewer
than 100,000 are refused). Argon2id makes each guess need its own block of
memory, which is what graphics cards are short of; PBKDF2 comes from the
audited library, so a flaw in the Argon2 code could not make a password
cheaper to guess than it was before. Files written before node 0.5.1 used
PBKDF2 alone, say so, and still open. The
address and scheme are bound into the encryption, so editing them makes
decryption fail. Files are created owner-readable only and are never
overwritten.

## 11. Parameters (`params.rs`)

| Parameter | Standard (`init`) | Development (`init --dev`) |
|---|---|---|
| `block_time` | 120 s | 10 s |
| `difficulty_half_life` | 12 h | 600 s |
| `initial_difficulty` / `min_difficulty` | 2^24 / 2^16 hashes | 2^18 / 2^12 hashes |
| `initial_subsidy` | 10 EPROOF | 50 |
| `halving_interval` | 1,050,000 blocks (about 4 years) | 2,100,000 blocks |
| Most that mining can ever issue | 20,999,989.8635 EPROOF | about 210 million |
| `max_block_bytes` / `max_tx_bytes` | 2 MiB / 100 KiB | same |
| `min_fee_per_byte` | 2 base units | 1 base unit |
| `max_future_drift` | 120 s | same |
| `max_reorg_depth` | 1,000 blocks | same |
| `reward_maturity` | 500 blocks (about 16 h 40 min) | 0 (paid at once) |

**Why the minimum fee is 2 base units a byte.** The minimum fee is what stops
someone filling every block with junk, which costs every node disk space for
ever. The measure used is what a full block costs its sender as a share of
what the block pays its miner, compared with Bitcoin at its long-standing
minimum of 1 satoshi per virtual byte:

| | Bitcoin | Eonproof at 1 | Eonproof at 2 |
|---|---|---|---|
| Cost to fill one block | 0.01 BTC | 0.021 EPROOF | 0.042 EPROOF |
| As a share of the block reward | 0.32% | 0.21% | 0.42% |
| Cost to add 1 GB to the chain, in block rewards | 0.8 | 1 | 2 |
| Cost to fill every block for a day, as a share of that day's rewards | 0.32% | 0.21% | 0.42% |

At 1 a full block was cheaper here than there; at 2 it is dearer on every
line. The price of that is paid by ordinary payments: a payment is about
3,400 bytes because its post-quantum signature is, so its minimum fee is
about 0.00007 EPROOF, where a Bitcoin payment of about 140 virtual bytes pays
0.0000014 BTC. Coin for coin an Eonproof payment therefore costs more than a
Bitcoin one, at any fee that keeps junk out; that is the cost of signatures
twenty-five times the size, and no setting removes it. The minimum is a floor,
not the price: when blocks are full, miners take the best-paying transactions
first, as on Bitcoin. The reward halves and the fee does not, so the share
rises with time.

The public testnet was created at 1 and stays there: a network's rules are
part of its identity.
| Genesis allocation | none, and `init` refuses one | allowed, for test balances |

**Supply.** The standard schedule is Bitcoin's shape at a different block
time: the reward halves every four years and reaches zero after 30 halvings,
so issuance is a finite sum, `ChainParams::max_issuance`, which is computed
exactly and tested to be at most `MAX_SUPPLY` (21,000,000 EPROOF). It falls
about 10.14 EPROOF short of the round number because the genesis block mints
nothing and each halving rounds down to a whole base unit. There is no other
way to create coins: a block's state root commits to balances after crediting
exactly `subsidy(height)` plus the fees paid in that block. After the last
halving, miners are paid by fees alone.

**Fair launch.** A standard network has no genesis allocation and no
developer share of block rewards: every coin is mined, by whoever mines it.
`init` refuses `--alloc` without `--dev`. (The consensus code still supports
`alloc`, because test networks need balances to exist at genesis; it counts
towards `max_supply`, which `init` prints.)

**Reward maturity.** A block's reward (new coins plus the fees it collected)
cannot be spent for `reward_maturity` blocks, so that coins minted by a block
which is reorganised away within that many blocks have not already been spent
onward. A deeper reorganisation can still undo rewards that were spent; as in
Bitcoin, maturity makes that expensive, not impossible. The rule
is implemented without a new kind of state: there are `reward_maturity`
*slot* accounts, `reward_slot(i)`, whose addresses are hashes under the tag
`eonproof/reward-slot` (no public key hashes to them, so nothing can be spent
from them). The block at height `h`:

1. if `h > reward_maturity`, pays the whole balance of slot `h mod
   reward_maturity` to the miner of its ancestor at height `h -
   reward_maturity` (`Chain::matured_miner`), which empties the slot;
2. credits its own reward to that same slot.

Because the state root commits to every balance, a block that pays the wrong
miner, pays early, or pays a different amount has a wrong state root and is
rejected. Coins sent to a slot by mistake are paid out with the reward they
sit beside; nothing is created or destroyed. A miner's visible balance
therefore trails its mining by `reward_maturity` blocks.

Still open for a real network: the initial difficulty (set it from the hash
power expected at launch: graphics cards, not a processor thread, or the
first minutes repeat the testnet's burst) and the launch plan. A new network
should use the faster difficulty rule from its first block.

## 11b. Proving when a network started

A chain spec may carry a `genesis_message`: up to 256 bytes of plain text that
is hashed into the parameter digest, and so into the genesis hash. A launch
puts something there that nobody could have known beforehand, by convention
the height and hash of a Bitcoin block mined shortly before:

    "genesis_message": "Bitcoin block 930000 0000...c0a"

Every block of the network builds on the genesis hash, so none can have been
mined before that Bitcoin block existed, by the people launching it or by
anyone else. Anyone can check the claim against Bitcoin's chain. A network
with no message (the testnet) has the same identity as before the field
existed: the message is hashed in only when present.

## 11a. Finding peers

A node keeps an address book (`crates/node/src/addrbook.rs`) with two kinds
of entry: *tried* addresses, which it has itself connected to and completed
the handshake with, and *new* ones a peer told it about.

- It starts from the chain spec's `seeds` (names are looked up in the DNS)
  and its saved `peers.json`.
- After the handshake a listening node sends `Listening { port }`. The
  receiver pairs the port with the address the connection came from, so a
  node can advertise only itself, and dials it once to confirm before
  treating it as tried.
- `GetPeers` is answered with up to 64 tried addresses, at most once every
  15 seconds per peer. `Peers` is accepted only in answer to a request.
- Each tick, while it has fewer than `target_outbound` (8) outbound peers, it
  dials one address from the book, at most one per /16 (IPv4) or /32 (IPv6).
- Failures back off exponentially; an address is forgotten after 3 failures
  if new, 12 in a row if tried.

Seeds are starting points only. Nothing a seed says is trusted more than
what any other peer says, and every block is validated in full.

## 12. Not in this version

Smart contracts, light-client proofs, multi-signature accounts, hardware-wallet support, and a
mainnet parameter set.
