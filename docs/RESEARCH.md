# Research: building a blockchain that resists quantum computers

This document records what was researched before and during the build
(December 2026), the choices that followed, and the alternatives that were
rejected. Claims taken from news coverage rather than primary sources are
marked as reported.

## 1. What a quantum computer actually breaks

Two quantum algorithms matter.

**Shor's algorithm** solves integer factoring and discrete logarithms
efficiently. It breaks, outright, every signature and key-exchange scheme in
mainstream blockchain use today: ECDSA and Schnorr over secp256k1 (Bitcoin,
Ethereum accounts), Ed25519 (Solana, Cosmos validators), BLS12-381 (Ethereum
validators), and the pairing-based and elliptic-curve commitments behind many
zero-knowledge proof systems. Given a public key, an attacker with a large
enough machine derives the private key.

**Grover's algorithm** speeds up unstructured search quadratically. It weakens
hash functions and symmetric ciphers but does not break them: a 256-bit hash
keeps about 128 bits of preimage resistance, and AES-256 keeps about 128 bits
of key strength. The speed-up also parallelises poorly, so in practice the
margin is larger than the headline number.

So the job is: **replace everything built on factoring or discrete logs; keep
hashes and symmetric ciphers, at 256-bit sizes.**

Three exposure patterns follow for a blockchain:

1. **Signature forgery.** Any account whose public key is visible can be
   drained. On Bitcoin, public keys are exposed for old pay-to-public-key
   outputs, reused addresses, Taproot outputs, and every transaction sitting in
   the mempool.
2. **Harvest now, decrypt later.** Encrypted traffic recorded today can be
   decrypted once a quantum computer exists. This matters for anything
   confidential on the wire.
3. **Consensus takeover.** In proof-of-stake systems, validator signatures are
   the consensus mechanism; forging them forges finality.

## 2. The standards landscape

NIST finalized its first post-quantum standards on 13 August 2024:

| Standard | Algorithm | Kind | Basis |
|---|---|---|---|
| FIPS 203 | ML-KEM (from CRYSTALS-Kyber) | key encapsulation | module lattices |
| FIPS 204 | ML-DSA (from CRYSTALS-Dilithium) | signature | module lattices |
| FIPS 205 | SLH-DSA (from SPHINCS+) | signature | hash functions only |

Still in progress at the time of writing, per NIST's project pages: FIPS 206
(FN-DSA, from Falcon) is listed as in development; HQC, a code-based key
encapsulation mechanism, was selected in March 2025 as a backup to ML-KEM; and
a further round of additional signature candidates is under evaluation. NIST
has said it intends to deprecate quantum-vulnerable algorithms and remove them
from its standards by 2035.

Sizes are the practical cost. Compared with a 64-byte Ed25519 signature and a
32-byte public key:

| Scheme | Public key | Signature | Notes |
|---|---:|---:|---|
| Ed25519 | 32 | 64 | broken by Shor |
| ML-DSA-65 | 1,952 | 3,309 | NIST category 3 |
| ML-DSA-87 | 2,592 | 4,627 | NIST category 5 |
| FN-DSA-512 (draft) | 897 | ~666 | small, but needs careful floating-point-free signing; not yet final |
| SLH-DSA-SHAKE-192s | 48 | 16,224 | hash-only; slow signing |
| SLH-DSA-SHAKE-256s | 64 | 29,792 | hash-only; category 5 |

## 3. What existing chains are doing

- **Bitcoin.** BIP-360 proposes a new output type that removes Taproot's
  key-path spend, as a base on which post-quantum signature opcodes could later
  be added; a companion proposal, BIP-361, would phase out legacy signatures.
  Both are reported as drafts with no activation date, and the frozen-versus-stolen
  question for coins that never migrate is unresolved. One co-author is reported
  as estimating about seven years for a full migration once consensus forms.
- **Ethereum.** The Ethereum Foundation runs a post-quantum programme
  (pq.ethereum.org). For consensus it is pursuing hash-based signatures
  (leanSig, a tuned XMSS) because nothing post-quantum aggregates the way BLS
  does; many signatures are instead proven valid inside a hash-based proof
  system and the proof is what gets published. This is active research with
  parameters still changing. Initial protocol upgrades are reported as targeted
  for around 2029.
- **Chains built post-quantum from the start** (for example QRL, using XMSS)
  exist but are small.

The lesson for a new chain: retrofitting is slow and politically hard because
of coins locked to old keys. Starting post-quantum avoids the migration
problem entirely, and designing in *algorithm agility* avoids repeating it if
a post-quantum scheme is later weakened.

## 4. Design decisions and why

### Signatures: ML-DSA by default, hybrid with Ed25519, SLH-DSA as fallback

- **ML-DSA** is the general-purpose NIST standard: fast to sign and verify,
  with the most deployment and analysis of the post-quantum signature schemes.
- **Hybrid by default.** Lattice schemes are young compared with elliptic
  curves. The default scheme concatenates an Ed25519 signature and an
  ML-DSA-65 signature and requires both. A quantum attacker breaks only
  Ed25519; an unexpected classical break of lattices breaks only ML-DSA. This
  is the same reasoning behind hybrid key exchange in TLS, and it costs 96
  bytes on top of about 5,300.
- **SLH-DSA as the conservative option.** Its security rests only on hash
  functions, the best-understood assumption available. Signatures are large
  (16 to 30 KB) and signing is slow, so it is not the default, but it is there
  for high-value cold storage and as the escape hatch if lattices fall.
- **FN-DSA (Falcon) was left out.** It is not yet a final standard, and its
  signing procedure is notoriously hard to implement without side channels.
  The scheme registry has room to add it.
- **Stateful hash-based signatures (XMSS, LMS) were rejected** for user
  accounts. Reusing a one-time key leaks the private key, and wallets get
  restored from backups; that failure mode loses funds.

### Key agility

An address is the hash of an account's *first* public key and its scheme. The
account's *current* key lives in chain state and can be replaced by a
`RotateKey` transaction signed by the current key and counter-signed by the
new one. The address never changes. Migrating the whole chain off a weakened
algorithm is therefore an ordinary transaction per account, not a hard fork
with stranded coins.

### Addresses hide public keys until first use

An unused address reveals only a hash. Public keys appear on chain when an
account first spends. This costs nothing with post-quantum keys, and it means
that even a future break of a signature scheme cannot touch funds in accounts
that have never spent, giving those holders time to rotate.

### Hashing: SHA3-256 everywhere, never truncated

One hash function, always with a domain-separation tag. Addresses are a full
32 bytes: Ethereum's 20-byte addresses have only 80 bits of collision
resistance classically and less against a quantum attacker.

Signatures cover the full transaction body rather than its 32-byte hash. A
signature over a hash is only as strong as the hash's collision resistance
(about 128 bits classically for a 256-bit hash, and less in theory for a
quantum attacker). Signing the data itself lets each scheme use its own
stronger message binding. This was a finding of the cryptography review.

### Consensus: proof of work over SHA3-256

The choice was between proof of work and proof of stake with post-quantum
validator signatures.

- Proof of stake needs many validator signatures per block. Classical chains
  compress these with BLS aggregation, which Shor breaks, and no post-quantum
  scheme aggregates natively. The workable approach (hash-based signatures
  proven valid inside a succinct proof) is still research, with large proofs
  and shifting parameters.
- Proof of work needs no signatures in consensus at all. Its security reduces
  to the hash function. The protocol is far simpler, which matters more than
  anything else for getting consensus code right.

The costs are energy use and probabilistic rather than instant finality. A
quantum miner would gain at most a quadratic speed-up per search; this is an
advantage for that miner, like better hardware, not a break of the chain.

### Transport: hybrid X25519 + ML-KEM-768

Chain data is public, so confidentiality matters less than on the web, but
peer authentication and integrity do matter, and an encrypted transport hides
which transactions originate where. The key exchange runs X25519 and
ML-KEM-768 together and derives keys from both secrets, the construction now
standard in TLS. Keys are ephemeral (forward secrecy), and each side signs the
handshake transcript with a post-quantum node key.

### Implementation: Rust, audited primitives, cross-checked

- **Rust**, with `unsafe` forbidden in this project's own code and overflow
  checks kept on in release builds.
- **AWS-LC** (via `aws-lc-rs`) for ML-DSA, ML-KEM, Ed25519, X25519, SHA-3,
  HKDF, PBKDF2 and the ciphers. It is the most heavily reviewed library
  offering the new NIST algorithms: FIPS-validated, with parts formally
  verified. The pure-Rust `ml-dsa` crate states that it has never been
  independently audited, so it is used only in tests, as a second
  implementation to compare against.
- **SLH-DSA** is not exposed by `aws-lc-rs`, so it comes from the RustCrypto
  `slh-dsa` crate, which is a release candidate and unaudited. To compensate,
  the test suite checks it against NIST's official known-answer vectors and
  against OpenSSL 3.5 in both directions (each verifies what the other signs,
  and deterministic signatures match byte for byte).

## 5. What "quantum resistant" does and does not mean here

It means every primitive is one that the best known quantum algorithms do not
break, at parameter sizes giving at least NIST category 3, with a hash-only
fallback and a way to change algorithms.

It does not mean proven secure. The lattice assumptions behind ML-DSA and
ML-KEM are believed hard but are far younger than factoring. New cryptanalysis
is possible; that is the reason for the hybrid default, the hash-based
fallback and key rotation. And cryptography is rarely where systems fail:
implementation bugs, consensus logic errors, key management and operational
mistakes are the usual causes of loss. Those are addressed by testing and
review, described in [SECURITY.md](SECURITY.md).

## Sources

- NIST Post-Quantum Cryptography project: <https://csrc.nist.gov/projects/post-quantum-cryptography>
- NIST PQC standardization: <https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization>
- NIST additional digital signature schemes: <https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization/additional-digital-signature-schemes>
- Ethereum Foundation, "Introducing leanSig": <https://pq.ethereum.org/blog/introducing-leansig/>
- Ethereum Foundation, SNARK aggregation: <https://pq.ethereum.org/blog/snark-aggregation/>
- Drake, Khovratovich, Kudinov, Wagner, hash-based multi-signatures for post-quantum Ethereum: <https://eprint.iacr.org/2025/055>
- CoinDesk, Ethereum Foundation post-quantum roadmap (March 2026): <https://www.coindesk.com/tech/2026/03/25/ethereum-foundation-prepares-for-quantum-threat-with-new-cryptography-roadmap>
- CryptoSlate, Bitcoin's quantum migration plan: <https://cryptoslate.com/bitcoins-quantum-migration-plan-forces-the-community-to-choose-between-frozen-and-stolen-coins/>
- Cointelegraph, Bitcoin and Ethereum quantum strategies: <https://cointelegraph.com/explained/bitcoin-and-ethereum-quantum-threat-strategy>
- PostQuantum.com, Bitcoin PQC migration: <https://postquantum.com/quantum-threat-crypto/fixing-bitcoin-pqc-migration/>

