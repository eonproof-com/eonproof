# Eonproof Wallet

A desktop wallet for Eonproof: create a wallet, see its balance, send and
receive EPROOF.

It is a Tauri application. The interface (React, TypeScript, Tailwind) runs in
a web view; everything that touches a key runs in the Rust side,
`src-tauri/src/lib.rs`, which reuses the node's own wallet-file and
transaction code.

## What the design protects against

- **The interface never holds a key.** It can only call the commands at the
  bottom of `lib.rs`. It has no file, shell or network access (see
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

This wallet has automated tests but has **not been independently reviewed**.
Use it with test networks only for now.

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

## Platforms

One codebase builds for macOS, Windows and Linux; CI builds and tests all
three. Only macOS has been run by hand so far. Tauri can also target iOS and
Android from the same code; that is not set up yet.

## Not built yet

Importing a wallet file through the interface (copy it into the wallet folder
shown in Settings instead), an address book, hardware-key support, signed
installers, and a mobile build.

## Run and build

Requires Rust, Node.js, and the Tauri system prerequisites for your platform.

```sh
npm install
npm run tauri dev          # the app, with live reload
npm run tauri build        # a release bundle under src-tauri/target/release/bundle
npm run dev                # interface only, in a browser, with made-up data
(cd src-tauri && cargo test)   # the trusted side, against real in-process nodes
```

The wallet needs a node to talk to. In Settings, the node address is that
node's `--rpc` address; the optional explorer address is its `--explorer`
address and is used only to list past payments.
