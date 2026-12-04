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
- **A fee ceiling of 1 EPROOF**, whatever a node claims the minimum is.

## What it does not protect against

- Malware on the computer that can read the app's memory or record the
  password as it is typed.
- A weak password, if someone obtains the wallet file.
- A dishonest node can show a wrong balance or withhold a payment. It cannot
  move coins or change where a payment goes.

This wallet has automated tests but has **not been independently reviewed**.
Use it with test networks only for now.

## Changing the signature scheme

Settings has "Change signature scheme". It creates a new key, saves it in the
wallet folder as `<name>.key2.wallet.json` (then `key3`, and so on) under the
same password, and sends a transaction that moves the account to it. The
address and balance do not change. The wallet keeps every key and asks the node
which one the account answers to, so it keeps working while the change waits
for a block, and a change that never reached the network can be finished later
with the key already saved.

**Back the wallet folder up again after a change.** An older backup does not
contain the new key.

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
