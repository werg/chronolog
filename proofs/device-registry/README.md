# Experimental ML-DSA device registry proofs

## Current status: proof backend disabled

The optional private-witness proof backend is **not qualified and cannot authorize
anything**. Public verifier construction, CAS proof publication/verification,
observation normalization and observation verification all fail with
`DEVICE_PROOF_PROFILE_UNSUPPORTED`. Supplying WASM bytes, a statically compiled
module, an asserted journal or a receipt cannot enable it.

Ordinary `chronolog-device-registry/v2` authorization remains available through
independently verified ML-DSA-65 signed-history replay. That path checks the
selected source, exact target and complete signing/wrapping keys, accumulates
coverage, enforces permanent removals, and applies the target's local admission
policy. Source revocation retracts dependent membership and writes. Replay
reveals its public verification closure; do not use it to disclose a sensitive
witness merely because private proofs are unavailable.

The Rust source below is an experimental ML-DSA-65 replacement, with working
native and actual guest execution. No complete v2 receipt was generated during
this cutover. The previous receipt/journal fixtures and active WASM package assets
have been removed. There is no old verifier, migration or mixed-format acceptance.
Experimental builds write WASM into ignored `proofs/device-registry/artifacts/`;
build metadata does not enable the runtime backend.

## Exact statement and supported program

`packages/materializer/src/std/device-registry.ts` defines the ordinary QuickJS
module and genesis factory. The guest binds every genesis field to the committed
`fixtures/template-genesis.cbor`, except its 16-byte salt and administrator key.
The template pins the complete module CAS reference, runtime, limits, topic
bindings and empty initial registry. It contains no branch or inherited execution
root. Source identity is the domain-separated hash of the actual genesis.

The immutable governance permits only its genesis administrator to write.
`devices` accepts `add { target, publicKey, wrapKey }` and
`remove { target, publicKey }`. Entries are scoped to a target log. An add fixes
the target/device wrapping key; changing that key in place is rejected. Removal
writes a permanent tombstone, including for a not-yet-seen pair. Re-enrollment
uses a fresh signing identity. This is a deliberately bounded specialization,
not a proof of arbitrary QuickJS execution or a finality claim about an incomplete
operation set.

The prototype accepts at most 128 signed public operations, one update per
operation, 1–256 ASCII bytes per operation handle, and 64 ever-issued scoped
entries including tombstones. Genesis and operation cores have a 16 KiB CBOR
limit: a full-size device-add operation exceeds the former 8 KiB bound.
Signing public keys are 1,952 bytes, signatures 3,309 bytes, and X-Wing public keys
1,216 bytes. Log and operation hashes remain 32 bytes.

Canonical order is `(authorTimestampMs, author, opId)`. Idempotency consumes the
first `(author, operationId)` even when that operation is rejected. Every supplied
operation is signature-checked and must have the supported shape. Imports,
history inclusions, attestations, assumptions, encrypted updates and governance
changes are unsupported. Every contributing author must be the fixed source
administrator; outsiders cannot expand required coverage. An independently
learned eligible operation outside this subset requires full replay or a broader
qualified proof profile. An authorized contributor can exhaust a finite work
budget; this prototype does not guarantee availability against unsupported input.

The candidate public journal is `chronolog-device-registry-projection/v2` with
`source`, `target`, `publicKey`, `wrapKey`, sorted exact `coverage` operation IDs,
and `valid`. A proved false predicate must still teach the receiver its coverage.
The target must require accumulated coverage, so old or incomparable evidence
cannot erase newer revocation knowledge. The source, target, queried device,
wrapping key, operation IDs/count and computation-size information are public.
Zero knowledge would hide witness bytes from a proof recipient; it cannot erase
facts already disclosed or make a publicly retrievable source log private.

## Signature verification and dependencies

The native reference and guest pin RustCrypto `ml-dsa = 0.1.2`. They verify the
external FIPS 204 ML-DSA-65 interface with context
`chronolog/ML-DSA-65/v1`. The message is `chronolog/op/v1`, a NUL separator, and
the exact canonical operation-core bytes. The decoder rejects incorrect lengths,
noncanonical hints and out-of-range responses. Tests reject a changed context or
purpose, malformed sizes and repeated hint indices. JavaScript independently
produces the signatures checked by Rust.

RISC Zero and `r0vm` are pinned to 3.1.0; the complete dependency graphs are
locked. The prototype uses transparent composite ZK-STARK receipts, without a
Groth16 wrapper or trusted setup. Its native verifier rejects fake/dev receipts,
succinct/wrapper forms, unexpected journals and unfinished assumptions through
`Receipt::verify` against the compiled-in image. Dev mode is disabled at compile
time. This construction still requires an independent proof-system parameter,
soundness and zero-knowledge review; using ML-DSA inside a guest does not assign
its security category to the proof system.

The guest uses the official commit-pinned RISC Zero SHA-2 precompile patch for
Chronolog hashes. ML-DSA uses the pinned RustCrypto implementation. No curve25519
or crypto-bigint patch remains. The native reference uses ordinary SHA-2 for
comparison. The rustc wrapper normalizes source/cache paths and local-crate
metadata; builds use an isolated `target/reproducible` directory.

## Reproduce the experimental work

Native tooling is optional and adds no npm runtime dependency. Use Rust 1.93.1
with `wasm32-unknown-unknown`, RISC Zero Rust 1.97.0 and `r0vm` 3.1.0. Select the
RISC Zero versions with `rzup default rust 1.97.0` and
`rzup default r0vm 3.1.0`. The repository's toolchain installer can prepare an
isolated developer toolchain; it does not qualify or enable proof support.

```sh
node tools/build-device-registry-proof.mjs
cargo +1.93.1 test --locked --manifest-path proofs/device-registry/Cargo.toml -p chronolog-device-registry-core -p chronolog-device-registry-verifier
cargo +1.93.1 build --locked --manifest-path proofs/device-registry/Cargo.toml -p chronolog-device-registry-core --bin replay
node --import tsx packages/verify/src/device-registry-replay-differential.ts
CHRONOLOG_ZK_EXECUTOR=proofs/device-registry/target/reproducible/release/chronolog-device-registry-prover node --import tsx packages/verify/src/device-registry-replay-differential.ts
RAYON_NUM_THREADS=1 RISC0_PROVER=ipc proofs/device-registry/target/reproducible/release/chronolog-device-registry-prover proofs/device-registry/fixtures/witness.json proofs/device-registry/artifacts/receipt.bin proofs/device-registry/artifacts/journal.json
node tools/test-device-registry-proof-browser.mjs
```

The differential command's optional executor must find `r0vm` through the selected
toolchain. The browser command tests **disabled-profile rejection only**. It does
not verify a receipt or qualify proof acceptance.

`tools/device-registry-zk-fixture.ts` generates the signed witness, expected replay
statement and pinned template. `tools/device-registry-admission-fixture.ts`
generates a separate witness and real target genesis/signed operations. Re-running
those generators creates fresh signing identities and signatures; it requires new
receipts and, if the template changes, a new guest image. Existing fixture bytes
are retained for reproducible comparison. No fixture asserts a completed proof.

The build generates import-free raw and instrumented WASM only under `artifacts/`
and records its image/hashes in `device-registry-proof-artifact.ts`. The prototype
has a 64 MiB declared memory maximum, a 32 MiB receipt input cap and a 32 KiB
journal cap. Verification fuel and memory must be measured with complete new
receipts before any runtime budget is selected. The 128-operation witness cap is
not a promise that every history fits those separate limits.

## Completed checks and measured blocker

During the December 2026 cutover:

- Eight native core tests passed, including full QuickJS fixture parity,
  mutations, source/query substitution, omitted coverage, duplicate operations,
  unsupported genesis, exact signature widths, context separation and canonical
  ML-DSA hints.
- Four fixed plus twenty seeded histories agreed between native Rust, actual
  RISC Zero guest execution and full QuickJS replay. Cases cover backdating,
  equal timestamps, duplicate handles, removals, unauthorized authors and reversed
  delivery.
- Both current fixture generators ran. Guest execution of the single-add witness
  used 64 segments and 13,678,040 user cycles with a 2^18-cycle segment bound.
- The raw verifier built at 1,585,745 bytes and the metered verifier at 1,700,539
  bytes. Their recorded hashes identify experimental builds, not qualified assets.
- Concurrent four-thread and three-thread proving attempts lost the prover IPC
  channel after approximately 195 and 353 seconds. The cause was not established;
  those failures are not reported as proof verification failures or confirmed OOM.
- A sequential one-thread retry completed its first segment after about 431
  seconds, then entered the second. It was stopped with SIGINT (exit 130) because
  the 64-segment fixture and second admission fixture require substantial further
  CPU work. No complete receipt or measured full-verifier fuel result exists.

The ordinary test suite checks fail-closed proof boundaries, the candidate
source/template relationship, actual strict replay, cold observation contexts,
conditional admission, blind-host parity and revocation without private proofs.
The `PrivateProjectionCoverage` TLA model separates cryptographic validity,
predicate truth and accumulated coverage, with a mutation check that refutes
forgetting verified coverage. Cryptographic soundness is an assumption of that
model, not a theorem proved by its finite state exploration.

## Required before enabling proof authorization

Complete both real receipts and independently verify their exact journals,
image IDs, query binding, coverage and tamper rejection. Qualify reproducibility,
proof-system parameters, worst-case resource bounds, metered fuel, native/browser
execution and static Worker imports. Restore an active adapter only after those
checks, with a locally pinned verifier and the target's normal disclosure,
coverage and grant policy. Preserve negative tests for fake/dev receipts,
substituted queries, stale coverage and revoked authority. Until then all proof
entrypoints remain explicitly unsupported; strict signed-history replay is the
working authorization path.
