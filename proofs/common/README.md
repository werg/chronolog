# Shared transparent proof infrastructure

The sequence guests share one bounded resumable producer (`producer.rs` and
`parallel.rs`), pinned STARK verification profile (`profile.rs`), portable verifier
(`verifier.rs`), reproducible compiler wrapper and qualified Keccak adapter.
There is no device-specific prover route.

Install the pinned tools with `tools/install-proof-toolchain.sh <absolute-cache>
all`, then source the generated `env.sh`. RISC Zero/r0vm are 3.1.0 and the host
compiler is Rust 1.93.1. Preserve `RISC0_HOME` and `RISC0_SERVER_PATH` when using
an isolated installation. Native and guest dependency graphs have separate
committed Cargo lockfiles.

The recursion control root is
`e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d`;
the Keccak root is
`abd93866a6878528f29ffc6ea6d9e428cc9ad020a540dd11f1d45e5e9bb6db71`.
Recursion proofs use po2=18 and Keccak batches po2=16. The public format is one
resolved succinct STARK: the verifier rejects fake/dev, composite and Groth16
receipts before recursive decoding, checks the exact image and journal, and
requires successful exit and no unresolved assumptions. Poseidon2 is the only
supported proof hash suite. Every cached intermediate proof is reverified.

The [upstream security model](https://dev.risczero.com/api/security-model) states
96-bit execution and 99-bit recursion soundness targets under its Random Oracle
Model and Toy Problem conjecture. These are separate from ML-DSA-65 security;
they do not imply category-3 proof security or a measured quantum attack cost.
Upstream qualifies the mathematical status of its zero-knowledge argument.

The vendored RustCrypto Keccak 0.2.2 adapter routes only full 24-round f1600
permutations in the zkVM through RISC Zero's high-level batcher. It preserves
native backends and does not change ML-DSA or SHAKE source. It is project-maintained,
not an upstream-audited patch. [Keccak qualification](keccak-qualification/README.md)
checks upstream file provenance, independent SHAKE vectors and native/guest
streaming parity. The guest SDK and prover use the patched 3.1.0 release; no
upstream fix is assumed to qualify a locally changed image without fresh proofs.
