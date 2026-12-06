# Eonproof GPU miner

Mines Eonproof on a graphics card. Experimental, like the rest of the project.

It works with a node: the node builds each block and checks the answer, and
the miner only searches for the nonce. It runs on macOS (Apple silicon and
Intel, through Metal), Windows (DirectX 12 or Vulkan) and Linux (Vulkan), on
any GPU whose driver offers 64-bit integers in shaders, which current Apple,
NVIDIA and AMD ones do.

```sh
cd miner && cargo build --release          # target/release/eonproof-miner

eonproof node --network testnet --data testnet-data        # in one terminal
eonproof-miner --mine tep...                               # in another
```

`eonproof-miner --benchmark` measures a GPU without a node. On an Apple M4 it
reports about 180 MH/s, roughly the work of 60 processor cores.

## How it works

The block hash is SHA3-256 over 183 bytes: two blocks of the sponge, with the
nonce in the second. The CPU absorbs the first block once per job
(`src/work.rs`); the GPU then runs one Keccak-f permutation per nonce
(`src/keccak.wgsl`, written out by `gen_shader.py`) and compares the first 16
bytes of the digest with the target.

## What stops it mining nonsense

- At start-up the GPU must solve sample work and its answers are checked with
  the consensus code. A GPU or driver that computes the hash wrongly is
  refused before it mines anything.
- Every answer is checked on the CPU with the consensus code before it is
  sent, and the node validates the whole block again.

## Fairness

This is published so that mining on a GPU is not a private advantage. It is a
straightforward implementation, not a tuned one: a vendor-specific miner, or
an FPGA or ASIC, would be faster. Nothing in Eonproof's design prevents that.
