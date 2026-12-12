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

`eonproof-miner --benchmark` measures a GPU without a node. An Apple M4 reports
about 180 MH/s, roughly the work of 60 processor cores.

| Graphics processor | Machine | Hash rate |
|---|---|---:|
| Apple M3 Pro | MacBook Pro 14-inch (2023) | about 224 MH/s |
| Apple M4 | Mac mini (2024) | about 180 MH/s |

Measured something else? Run `--benchmark` and open an issue or a pull request
with the card, the driver and the figure, and it will be added here.

## Mining for a pool

Alone, a miner is paid only when it finds a whole block, which for one
graphics card can be a long wait. A pool has many miners look for the same
blocks and shares each one out by the work every miner did.

```
eonproof-miner --mine tep... --pool HOST:PORT --worker rig-1
```

No node is needed. The address is where the pool pays you; `--worker` is a
name of your choosing that tells your machines apart in the pool's figures.
The pool's terms (its fee, when it pays) are the pool's own: read them
before you point a machine at it.

A computer without a capable graphics card can mine for a pool on its
processor, much more slowly:

```
eonproof-miner --mine tep... --pool HOST:PORT --cpu 4
```

The desktop wallet's Mine screen does both without a command line.

What passes between the miner and a pool, over HTTP with JSON replies:

| Request | Reply |
|---|---|
| `GET /status` | `pool`, `network`, `fee_percent` |
| `GET /work/ADDRESS?worker=NAME` | `header` (hexadecimal, paying the pool), `share_difficulty`, `nonce_prefix` (a number, as text) |
| `POST /share` with the header in hexadecimal, its nonce filled in | `block`: the block's hash if the share was a block, otherwise null |

The miner tries only nonces whose top 24 bits are `nonce_prefix`, so no two
of a pool's miners search the same ground, and hands back every header whose
hash meets `share_difficulty`. The pool cannot be given work it did not ask
for: the header pays the pool's address, so a miner that finds a block has
nothing to gain by keeping it.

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
