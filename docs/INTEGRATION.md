# Integrating Eonproof: exchanges, custodians, merchants

How to accept deposits, send withdrawals and keep keys safe, using a node you
run yourself. Everything here works on the testnet today.

Eonproof is experimental software. Test on the testnet first.

A working example of both halves, with tests, is in
[examples/exchange](../examples/exchange): a deposit watcher and a
withdrawal sender that never pays twice.

## At a glance

| | |
| --- | --- |
| Ticker, decimals | EPROOF, 8 (1 EPROOF = 100,000,000 units) |
| Model | Accounts with a nonce; no smart contracts or tokens |
| Block time | 2 minutes on average |
| Supply | At most 21 million, all mined; none created at the start |
| Mining reward | 10 EPROOF, halving every 1,050,000 blocks, spendable after 500 blocks |
| Addresses | `ep` + 72 hex characters (testnet `tep`), with a checksum |
| Deposit tags | A memo of up to 80 bytes on each payment |
| Cannot be reorganised | Anything 1,000 blocks deep |
| Signatures | Post-quantum (NIST standards); by default Ed25519 together with ML-DSA-65, and both must verify |
| Cold storage | Offline signing, and accounts needing several keys (up to 8) |

## The model in one paragraph

Eonproof keeps **accounts**, like Ethereum, not coins-in-outputs like
Bitcoin. An address has a balance and a counter (the *nonce*) of how many
transactions it has sent. Each transaction carries the sender's next nonce,
so an account's transactions are applied in order and none can be replayed.
There are no smart contracts. Amounts are whole numbers of base units:
1 EPROOF = 100,000,000 units. Blocks come every two minutes on average.

## Run a node

```
eonproof node --network testnet --data /var/lib/eonproof --rpc 127.0.0.1:8645 --explorer 127.0.0.1:8646
```

Do **not** use `--prune` on a node you read history from if you need
signatures; balances and payments are kept either way. The interface on
`--rpc` can submit transactions and has no password: keep it on
`127.0.0.1` or a private network, never on the internet. All replies are
JSON. A reply with an `error` field and a 4xx status means the request was
refused; 503 means the node could not answer just now, try again.

| Request | Gives |
| --- | --- |
| `GET /status` | `height`, `tip`, `peers`, `chain_id`, `genesis`, `min_fee_per_byte`, `final_after_blocks`, `upgrade_height`, `expiry_height`, `expiry_required`, `retarget_height` |
| `GET /account/ADDRESS` | `balance` (units), `balance_coins`, `nonce`, `next_nonce`, `key_kind`, `multisig`, rewards still maturing |
| `GET /block/HEIGHT` or `/block/HASH` | header fields and `transactions` |
| `POST /tx` (body: the signed transaction in hex) | `id` |

A transaction in a block looks like this:

```json
{ "id": "eba1…de40", "from": "ep0694…e582", "nonce": 0, "fee": 12593, "size_bytes": 12593,
  "action": { "type": "transfer", "to": "epe088…f548", "amount": 1250000000,
              "amount_coins": "12.5", "memo": "order 1042", "memo_hex": "6f726465722031303432" } }
```

`action.type` is `transfer` or `rotate_key` (the account changed its key;
no coins moved). Use `amount`, the integer, for accounting.

The explorer interface on `--explorer` is read-only and safe to expose. It
adds lookups the other one lacks: `GET /api/tx/ID` (with `confirmations`)
and `GET /api/address/ADDRESS` (its confirmed transactions). For a
transaction that registers or renews a name, `price_coins` in
`GET /api/tx/ID` is what the name cost, which left the sender's account
besides the fee; it is null for any other.

`GET /api/tx/ID` also answers for a transaction no block holds yet, with
`"pending": true` and `"confirmations": 0`; `next_block_position` is its
place in the block a miner would make now, or null if that block has no room
for it. `GET /api/mempool` says what is waiting and what the next block
would take: counts, bytes, the fees per byte being paid (`fee_per_byte`, in
base units) and up to 200 of the transactions. All of this is one node's
view and none of it is final: credit a deposit on confirmations, never on
`pending`.

## Deposits

**One address and a memo per customer** is the simplest arrangement: publish
one deposit address, give each customer a short tag, and have them put it in
the payment's memo. A memo is up to 80 bytes; `memo` is its text, or `null`
if it is not plain text, and `memo_hex` is always the exact bytes. Compare
tags exactly. A deposit with a missing or unknown tag needs a manual
process, as on any chain with memos. The alternative, an address per
customer, needs no memo but one key each.

To find deposits, follow the chain block by block:

1. Remember the height and hash of the last block you processed.
2. Ask for the next height. If its `prev_hash` is not the hash you
   remembered, the chain was reorganised: step back until the hashes agree,
   undo what you had recorded from the blocks that are gone, and go on.
3. For every transaction with `action.type == "transfer"` and `action.to`
   equal to your address, record a pending deposit of `action.amount`.
4. Credit it when it is deep enough.

**Confirmations.** A payment in the newest block has 1. With two-minute
blocks, 30 confirmations is about an hour. For a young network with little
mining power, be conservative: we suggest at least 60 for ordinary amounts
and more for large ones, until the network's hash rate is established. A
block `final_after_blocks` (1,000) below the tip can never be replaced:
nodes refuse any chain that forks below it.

Mining rewards are not transactions and do not appear in `transactions`.
They are paid to the miner's balance 500 blocks after the block is mined.
If you only credit transfers, you never need to handle them.

## Withdrawals

Build, sign and submit; then watch for the transaction in a block as you do
for deposits.

- **Nonce.** Take `next_nonce` from `/account`. It already counts your
  transactions waiting to be mined, so several withdrawals can be sent one
  after another. A transaction whose nonce is not the next one is refused.
- **Fee.** At least `min_fee_per_byte` × the transaction's size in bytes.
  Signatures are large: an ordinary payment is about 3,400 bytes, so about
  0.00007 EPROOF at the standard minimum of 2. The tools compute it.
- **Valid until.** A transaction can name the last block it may be in
  (`valid_until`); the tools set it to about a day of blocks ahead. Once the
  chain is past that height and the transaction is in no block, it can
  never be mined, and the withdrawal can be marked failed and made again
  without any risk of paying twice. `/status` gives `expiry_height`, the
  first block that takes such transactions, and `expiry_required`, whether
  the network takes no others.
- **Never resend blindly.** If submitting fails with no clear answer, the
  transaction may still have been accepted. Its id is known before it is
  sent (it depends only on the transaction's content, not its signature);
  look for it, or check `nonce` on the account, before building another.
  A second transaction with the *same nonce* is safe to send: at most one
  of the two can ever be mined. While the first is still waiting, nodes take
  the second in its place only if it pays a higher fee per byte and at
  least the first one's fee plus the minimum for its own size; that is how
  a fee set too low is raised.
- **An account's first transaction** also carries its public key (about
  2,000 bytes more). After that the key is on the chain.
- **A withdrawal to a new address costs more.** Paying an address that has
  never held coins opens its account, and from the block `/status` gives as
  `account_charge_height` that costs `account_charge_coins` (0.01 EPROOF on
  a standard network) on top of the amount and the fee, once per address.
  It is destroyed, not paid to anyone. The charge is not a field of the
  transaction: the hot wallet simply needs the balance for it. To know
  beforehand, ask `/account/ADDRESS`: an address with `balance` 0 and
  `nonce` 0 has no account. Deposits to your own addresses are charged to
  whoever sends them, in the same way.

From the command line, with the key on the same machine:

```
eonproof send --wallet hot.json --to ADDRESS --amount 12.5 --memo "withdrawal 881"
```

## Keeping keys offline

A machine that sees the network prepares the transaction; a machine that
holds the key and is never connected signs it; the first machine sends it.

```
online$   eonproof prepare --from ADDRESS --to ADDRESS --amount 500 --out pay.json
offline$  eonproof sign --wallet cold.json --file pay.json --network testnet
online$   eonproof submit --file pay.json
```

`sign` shows the network, sender, recipient, amount, memo and fee, read out
of the very bytes it is about to sign, and asks for the wallet password.
`prepare` and `sign` also show the transaction's `id`, so it can be recorded
before anything is sent.
The file is small JSON; carry it on removable media or as a QR code. For an
account that has never sent anything, `prepare` also needs
`--signer cold.pub`, the public key written by
`eonproof pubkey --wallet cold.json --out cold.pub`.

A prepared transaction is valid only while its nonce is the account's next
one, so sign and send it before preparing another from the same account.

## Accounts with several keys

"Any 2 of these 3 keys" (up to 8 keys; any threshold; the keys may use
different signature schemes). Each holder makes a wallet and shares its
public key:

```
eonproof keygen --out alice.json
eonproof pubkey --wallet alice.json --out alice.pub
```

Anyone with the public keys can compute the account's address. Every holder
should do so themselves and compare:

```
eonproof multisig --threshold 2 --signer alice.pub --signer bob.pub --signer carol.pub
```

Nothing has to be registered: coins can be sent to that address at once.
Keep all the public keys with the account's records; the first spend needs
every one of them, not only the signers'. To spend:

```
online$  eonproof prepare --from MULTISIG_ADDRESS --to ADDRESS --amount 500 --out pay.json \
             --threshold 2 --signer alice.pub --signer bob.pub --signer carol.pub
alice$   eonproof sign --wallet alice.json --file pay.json
carol$   eonproof sign --wallet carol.json --file pay.json
online$  eonproof submit --file pay.json
```

After the first spend the keys are on the chain and `--signer` and
`--threshold` can be left out. Holders may sign in any order.

An existing account can be moved to a set of keys, or a set of keys changed
(a holder leaves, a key is lost while enough remain), without changing its
address:

```
eonproof prepare --from ADDRESS --new-threshold 2 --new-signer a.pub --new-signer b.pub --new-signer d.pub --out change.json
```

The present holders sign it, and enough of the new holders sign it too,
which proves the new keys are really held before the account depends on
them.

What a multi-signature payment costs: each signature is about 3,300 bytes,
so a 2-of-3 payment is about 6,700 bytes (0.00013 EPROOF), and the first one
about 12,600 because it carries the three public keys.

## Showing that an address is yours

To show customers or an auditor that you hold an address, without moving
anything, sign a message with its key:

```
eonproof sign-message --wallet cold.json --message "Reserves of Example Exchange, 2027-01-31" --out proof.json
eonproof verify-message --file proof.json --rpc 127.0.0.1:8645
```

Anyone can run the second command. It checks the signature and, with
`--rpc`, that the account still answers to the key that signed. Put a date
and your name in the message so that it cannot be reused for something
else. A signed message is made under its own purpose and can never be
turned into a payment. It works for accounts with one key; an account
needing several keys cannot sign a message yet.

## Checking a signed message

`eonproof sign-message` and the wallet's Signed messages screen produce a
block of JSON that shows its signer holds an address. To check one, send it
as the body of `POST /api/verify-message` on the explorer interface. The
answer has `good` (whether it shows control of the address), `verdict`
(`holds_it_now`, `holds_it_unused`, `no_longer_holds` or `not_its_key`), a
one-line `summary`, the `address`, the `message`, the `scheme` and, when
good, the `names` the address holds. A signature that does not match is
answered with 422. The explorer's Messages page does the same for a message
pasted into the browser.

## Timestamping a document

A payment whose memo is `stamp:` followed by a file's SHA-256 fingerprint
(64 hex digits, lower case) is a timestamp: once it is in a block, the chain
shows that the file existed by that block's time, and the payment's
signature shows which address said so. Only the fingerprint is published.

```
eonproof stamp --wallet my.json --file contract.pdf
eonproof check-stamp --file contract.pdf --explorer 127.0.0.1:8646
```

`stamp` pays one base unit from the wallet to itself, so it costs the fee
alone. The explorer interface answers `GET /api/stamp/FINGERPRINT` with the
confirmed payments that stamp it, oldest first (`id`, `by`, `block_height`,
`timestamp`, `confirmations`), or 404. The explorer's Timestamps page does
the same for a file chosen in the browser, without uploading it.

## Names

On a network that has them, an address can hold a name such as `glibx`:
3 to 32 lowercase letters, digits and hyphens. A name is a way to find an
address and nothing more. **Credit and pay by address.** If a customer gives
a name, look it up, show them the address it leads to, and store the
address: a name can be handed on or run out, an address cannot.

```
eonproof name glibx
eonproof names ADDRESS
eonproof register-name --wallet my.json --name glibx
eonproof renew-name --wallet my.json --name glibx
eonproof give-name --wallet my.json --name glibx --to ADDRESS
```

`GET /name/NAME` on the node's interface answers with `state` (`held`,
`lapsed` or `free`), `owner`, `expires_height` and `price_per_year`;
`GET /names/ADDRESS` lists what an address holds. The explorer interface has
the same at `/api/name/NAME`, lists `names` in `/api/address/ADDRESS`, and
its search takes a name. A registration lasts a year and costs a price that
follows the block reward and is destroyed. `names_height` in `/status` is
the first block that takes them, or null.

## Addresses

`ep` followed by 72 hexadecimal characters on the main network, `tep` on
the testnet. The last 8 characters are a checksum, so a mistyped address is
rejected instead of paid. An address is the hash of a key (or of a set of
keys and a threshold) and does not change when the account's key does.
`eonproof address --wallet FILE --verify` prints a wallet's address.

## What does not exist yet

- Libraries for other languages. Until then, call the `eonproof` program,
  or use the Rust crates in this repository directly.
- A wallet for phones, and hardware-wallet support.
- Payment channels.
