# Eonproof Wallet

A desktop wallet for Eonproof: create a wallet, see its balance, send and
receive EPROOF.

It is a Tauri application. The interface (React, TypeScript, Tailwind) runs in
a web view; everything that touches a key runs in the Rust side, which
reuses the node's own wallet-file and transaction code.

The Rust side is two crates. `src-tauri/core` (`eonproof-wallet-core`) is
the wallet without a window: keys, payments, light mode, mining. It depends
on nothing of the desktop shell, builds for iOS and Android with
`--no-default-features` (which leaves mining out), and is what another
wallet would be built on. `src-tauri/src/lib.rs` is the desktop window: the
list of commands the interface may call, each a call into the core.

## What the design protects against

- **The interface never holds a key.** It can only call the commands in
  `src-tauri/src/lib.rs`. It has no file, shell or network access (see
  `src-tauri/capabilities/default.json`), and a content security policy that
  allows no remote content.
- **Keys are encrypted at rest** in the same password-protected format the
  command-line tool uses (AES-256-GCM, key derived from the password). A file
  made by either opens in the other.
- **The wallet locks itself** after 10 minutes without activity, which wipes
  the key from memory. The timer is enforced by the Rust side.
- **Every payment is reviewed before it is signed for sending**: recipient,
  amount, fee and resulting balance. If the fee changes between review and
  sending, nothing is sent.
- **The wallet remembers its network.** The first node it reaches defines the
  network (genesis hash and chain id); a node on any other network is refused,
  so it cannot get a transaction signed for the wrong chain. Changing network
  takes a deliberate reset in Settings.
- **Changing the signing key asks for the password again**, and the new key
  is saved and read back before the change is announced.
- **The recovery phrase is shown only for the password**, has no copy button,
  and is never written to disk unencrypted.
- **A fee ceiling of 1 EPROOF**, whatever a node claims the minimum is.

## What it does not protect against

- Malware on the computer that can read the app's memory or record the
  password as it is typed.
- A weak password, if someone obtains the wallet files.
- Anyone who reads the recovery phrase. It is the wallet.
- A dishonest node can show a wrong balance or withhold a payment. It cannot
  move coins or change where a payment goes.

This wallet is experimental. It has automated tests, and few people outside
the project have read its code yet: reviews, bug reports and pull requests
are welcome. Use it with test networks only for now.

## Recovery phrase

A new wallet is made from 24 words (the standard BIP-39 English list: 256
random bits and a checksum). The wallet shows them once at creation, checks
that you wrote them down, and can show them again from Settings for the
password.

The phrase alone restores the wallet on any computer, under a new name and
password: "Restore a wallet from its recovery phrase" on the first screen.
Because the address depends on the signature scheme the wallet was created
with, restoring lists one account per scheme and asks the node which has been
used.

Every key is derived from the phrase (see `crates/node/src/seed.rs` for the
construction, which is this chain's own, not BIP-32). That includes the keys
made by a change of signature scheme, so nothing new needs writing down after
one. The derivation is pinned by fixed test values.

### Accounts

One phrase stands behind any number of accounts, each with its own address
and its own keys. The first is account 0; "add an account" takes the next
number. They share the phrase and the password, so a new account needs
nothing written down, and with one of them open the others are opened without
the password: their keys come from the phrase already in memory. A wallet
from a different phrase is never opened that way.

Restoring a phrase looks for its accounts on the chain: it tries them in
order and stops after five unused ones in a row. A node that is still
starting or still downloading the chain cannot answer yet, so the wallet
keeps looking in the background until the node has caught up, and says
what it found. An account past such a gap
is not lost; adding accounts until its number is reached brings it back. On
disk each account is a wallet of its own, and its seed file records which
account of the phrase it is; that number is bound into the file's encryption.

The wallet's name in the top bar opens the list of accounts: switch, add
one, look for accounts made elsewhere, rename the open one, or remove any of
them from this computer (for the password; the phrase brings it back, and
removing one that is not open leaves the open one as it is). On the lock screen each
account is listed as a wallet and opens with the password.

On disk a wallet is `<name>.wallet.json` (the first key), `<name>.seed.json`
(the phrase's secret) and one `<name>.keyN.wallet.json` per change of key, all
encrypted with the password.

There is no extra passphrase ("25th word"), and a wallet made from a bare key
file (for example with the command-line tool) has no phrase: for those, a copy
of the wallet folder is the only backup.

## Changing the signature scheme

Settings has "Change signature scheme". It moves the account to a new key and
the address and balance do not change. The new key is the next one the
recovery phrase gives, so the phrase still restores the wallet. The wallet
keeps every key and asks the node which one the account answers to, so it
keeps working while the change waits for a block, and a change that never
reached the network can be finished later with the key already saved. A copy
of the wallet on another computer follows the change by itself.

## Shared accounts

The Shared screen is for an account that any k of n keys control (2 to 8
keys): no one holder can move its coins alone, and losing one key does not
lose the account. Nothing about it is secret and no server is involved.

- Each holder gives the others this wallet's public key, shown on that
  screen. It can make a shared account and do nothing else.
- Each enters the same keys and the same number in their own wallet. The
  keys and the number alone give the address, in whatever order they were
  entered, so every holder sees the same one and should compare it before
  any coins are sent there.
- A payment is prepared by one holder as a block of text and passed to the
  others by any means. A holder pastes it in, sees what it does (read out of
  the bytes that will be signed, never from a description beside them), and
  signs for the wallet's password. Whoever holds it once enough have signed
  sends it.

The text is the same format the command-line tool reads and writes
(`eonproof prepare`, `sign`, `submit`), so a holder can use either, or keep
a key on a machine that is never connected. A prepared transaction carries
the account's next number: it stops being valid if the account sends
anything else first. The wallet keeps only the list of shared accounts
(`shared.json`: names, keys and numbers); a wallet moved to another computer
sets them up again from the keys. Moving an existing account to shared keys
is done with the command-line tool for now; this screen will sign such a
change if a holder is handed one.

## Names

On a network that has them, an address can hold a name registered on the
chain, such as `glibx`. Send takes a name where it takes an address: the
wallet looks up the address the name leads to now, shows that address whole
in the review, and pays the address. A name can change hands, so the review
says so.

Names, under Settings, registers one for the open account. The wallet first
reserves the name without showing it, then registers it a few blocks later,
so nobody who sees the request can take the name first; the page follows
this through, and picks it up again if the wallet was closed in between.
Several names can be on their way at once. A
name lasts a year and costs a price that follows the block reward and is
destroyed. The same page adds a year to a name or hands it to another
address, which asks for the password.

In light mode the wallet believes only what is proved against the block
headers it holds: a server can fail to mention a name, but cannot make one
lead somewhere it does not.

## Signed messages

Signed messages, under Settings, sign a piece of text with the account's key, to show
that the address is yours without sending anything: for a proof of reserves,
or to someone who asks "is this address really you?". Signing asks for the
password. The result is a block of text to copy to whoever asked; they paste
it into the same screen of their own wallet (or `eonproof verify-message`),
which checks the signature and asks the network which key the address
answers to now. A signed message is made under its own purpose and can
never be turned into a payment. Shared accounts cannot sign messages yet.

## Stamp a file

Stamp a file, under Settings, timestamps a document. Choose the file; the
wallet works out its SHA-256 fingerprint on this computer and shows the fee.
Stamping sends the smallest payment from the address to itself with the memo
`stamp:` and the fingerprint, exactly as `eonproof stamp` does. Once a block
takes it, the chain shows that the file existed by then and that this
address said so; anyone holding the same file can check it on the explorer's
Timestamps page or with `eonproof check-stamp`. The file is never sent
anywhere, and it must be kept unchanged: an edited copy has a different
fingerprint. A stamp shows who had the file and when, not who made it.

## A payment that is waiting

A payment is final only when a block includes it. Until then the balance
screen lists it under **Waiting for a block**, with two things that can
still be done:

- **Raise fee** sends the same payment again at a higher fee, so that miners
  take it sooner. It is never paid twice: both carry the same number, and a
  block can hold only one of them.
- **Cancel payment** sends a payment of almost nothing to your own account
  in its place. If a block takes that one first, the original never goes
  through. Cancelling costs a fee, and it cannot be promised: a block may
  already have picked up the original.

Neither is possible once the payment is confirmed. A payment also names the
last block that may include it, about a day ahead; after that it can never
go through, and the list says how long is left.

The wallet can replace only payments sent from this device, because it
builds the replacement from a note it keeps of each one (`waiting.json`,
next to the settings; it holds nothing that is not public on the chain).

## Address book

The Send screen keeps names for addresses you pay: save one there or after
sending a payment, then pick it from the list instead of pasting. The
wallet's other accounts are offered in the same list, and Activity shows a
saved name in place of the address.

The book is a convenience and is not protected: it is a plain file
(`contacts.json` in the wallet folder, shared by every wallet on the
computer), and anything able to write there could change an address in it.
So a name never stands in for an address. The review of a payment shows the
whole address, as it does without the book, and that is what is signed.
An entry whose address does not check out is not shown.

## Platforms

One codebase builds for macOS, Windows and Linux; CI builds and tests all
three. Only macOS has been run by hand so far. Tauri can also target iOS and
Android from the same code; that is not set up yet.

## Not built yet

Importing a wallet file through the interface (copy it into the wallet folder
shown in Settings instead), hardware-key support, and signed installers.

## Run and build

Requires Rust, Node.js, and the Tauri system prerequisites for your platform.

```sh
npm install
npm run tauri dev          # the app, with live reload
npm run tauri build        # a release bundle under src-tauri/target/release/bundle
npm run dev                # interface only, in a browser, with made-up data
(cd src-tauri && cargo test)   # the trusted side, against real in-process nodes
```

## The built-in node

By default the wallet runs a node inside itself (`src-tauri/core/src/mining.rs`):
it joins the network, keeps its own copy of the chain under the app's data
folder and checks every block, so nothing else has to be installed. It makes
outbound connections only and opens no port to the network; its wallet and
explorer interfaces listen on this computer alone, on ports chosen at start.

The built-in node can be turned off in Settings, to use a node run
separately: the node address is then that node's `--rpc` address, and the
optional explorer address its `--explorer` address, used only to list past
payments.

## Light mode

With light mode on (Settings, under Connection) the wallet keeps only block
headers instead of the chain (`src-tauri/core/src/light.rs`, and
`crates/node/src/lightnode.rs` for the work). It checks each header's proof
of work itself and asks the network's public explorer, over HTTPS, for a
proof of its balance and of each past payment against those headers; an
answer that does not check out is not shown. It is ready in moments and
takes about 44 MB of disk a year. It does not check other accounts'
transactions as the built-in node does, it cannot mine, and it does not
show mining rewards that are still maturing. The server it asks learns
which addresses the wallet is interested in, and from where. Settings
takes servers of your choice to ask instead (up to eight; the explorer
interface of any full node, over HTTPS): a node of your own tells nobody,
and with several the wallet keeps working while any one of them answers. docs/DESIGN.md, "Wallets that
keep only headers", says exactly what is and is not verified.

## Mining

The Mine screen mines to the open wallet through the built-in node, with two
separate switches:

- **Processor**, on a chosen number of threads (half of them by default).
- **Graphics card**, off by default because it makes a computer run hot. It
  uses the GPU miner in [`../miner`](../miner), which must pass a self-test
  against the consensus hash before it mines; if the card cannot be used the
  screen says why and the processor carries on.

Mining waits until the node is connected and has caught up with the chain. It
needs only the address, not the key, so it continues while the wallet is
locked (the lock screen says so and offers to stop it) and ends when the
wallet is closed.

**With a pool.** The screen can mine for a pool instead: choose "With a
pool" and give its address (a name and a port). Nothing is filled in: which
pool to trust is the owner's choice, and the wallet names none. The pool
hands out the work, so no built-in node is needed and this works in light
mode too; the processor and the graphics card each ask for work of their
own. The screen shows the shares the pool has accepted and the fee the pool
says it keeps. What the pool pays arrives as ordinary payments. The pool
learns the wallet's address and the computer's internet address. How a pool
is spoken to is in [`../miner/README.md`](../miner/README.md).
