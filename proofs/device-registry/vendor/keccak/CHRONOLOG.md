# Chronolog's Keccak guest adapter

This directory vendors the published RustCrypto `keccak` 0.2.2 crate. Its
crates.io archive SHA-256 is
`d8f198d1db720e4940b5a493201d199d9f24f568f8f746bd13706243a2f71598`.
The upstream commit is
[`ae480398120a0e753048dcf03dfeb2f6882c15aa`](https://github.com/RustCrypto/sponges/tree/ae480398120a0e753048dcf03dfeb2f6882c15aa/keccak).
The original license files and normalized/original manifests are retained.
`UPSTREAM.json` records every original source-file hash and the two changed files.
The verification suite reconstructs those two original files before checking
their hashes, so unrelated changes to the cryptographic implementation fail the
provenance gate.

## The exact change

`Cargo.toml` adds a target-specific dependency on `risc0-zkvm = 3.1.0`.
`Keccak::with_p1600` selects the SDK's public high-level
`risc0_zkvm::guest::env::risc0_keccak_update` only on `target_os = "zkvm"` and only
for the complete 24-round permutation. The existing native backends,
reduced-round permutations, state layout and other widths are unchanged.
RustCrypto `shake = 0.1.0` and `ml-dsa = 0.1.2` are not patched. SHAKE retains its
original padding, domain separation, streaming and squeeze logic; ML-DSA retains
its original verifier, including canonical-hint validation.

The high-level SDK batcher commits each permutation's input and output and adds
deferred Keccak STARK obligations. Calling the raw host permutation syscall alone
would not constrain its result and is forbidden here. Successful execution is
therefore conditional until every actual obligation is proved and resolved and
the final receipt passes normal image/journal verification. An execution parity
check cannot enable proof authorization.

This is a Chronolog-owned adapter to an official SDK API. It is not an upstream
RustCrypto release or a claim that RISC Zero audited this integration. The
[official precompile list](https://dev.risczero.com/api/zkvm/precompiles) names a
`tiny-keccak` patch; substituting that unrelated high-level hashing library would
not preserve the pinned ML-DSA/SHAKE implementation.

## Qualification

Run the [native/guest SHAKE qualification gate](../../keccak-qualification/README.md)
and the signed-replay differential gate described there. The reproducible rustc
wrapper normalizes this local crate's metadata and its two exact guest-side
reverse dependencies (`shake` and `ml-dsa`) as well as source paths, so moving the
checkout does not silently change the guest image. The final proof profile
also requires exact circuit roots, complete receipt verification, bounded
portable execution, and the negative acceptance checks in the proof README.
