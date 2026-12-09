Eonproof node and GPU miner

Experimental software. Not independently audited. Use at your own risk.

  eonproof         the node and command-line wallet
  eonproof-miner   mines on a graphics card, through a running node or for a pool

Join the testnet:

  ./eonproof node --network testnet --data testnet-data

Mine on the processor: add  --mine YOUR_ADDRESS  to that command.
Mine on a graphics card: leave the node running and, in another terminal,

  ./eonproof-miner --mine YOUR_ADDRESS

Mine for a pool instead, which needs no node of your own:

  ./eonproof-miner --mine YOUR_ADDRESS --pool HOST:PORT

A testnet address starts with "tep". Make one with

  ./eonproof keygen --out my.wallet.json
  ./eonproof address --wallet my.wallet.json --network testnet

macOS: a downloaded program is blocked until you allow it. In Terminal, in
this folder:  xattr -d com.apple.quarantine eonproof eonproof-miner

Documentation: https://eonproof.com/docs
Source code:   https://github.com/eonproof-com/eonproof
