# ML-DSA device registry proofs

## Supported profile

`risc0-device-registry/v2` proves the fixed ML-DSA-65 device-registry predicate
with a single succinct STARK from RISC Zero 3.1.0. The receiver pins the program
image, verifier bytes and proof-system parameters locally. A publisher cannot
choose a verifier, change the query, or supply an asserted journal in place of a
valid receipt. The public verifier, CAS and observation APIs share this one
implementation.

The same `chronolog-device-registry/v2` authorization is also available through
independently verified ML-DSA-65 signed-history replay. That path checks the
selected source, exact target and complete signing/wrapping keys, accumulates
coverage, enforces permanent removals, and applies the target's local admission
policy. Source revocation retracts dependent membership and writes. Replay
reveals its public verification closure; the proof path publishes the statement
and receipt without that signed replay witness.

The two committed synthetic fixtures exercise a projection and a complete target
admission. Each has a real positive receipt, its exact journal, and a genuine
cryptographically valid conditional receipt which must fail authorization until
its Keccak assumption is resolved. Fresh builds and native, Node, Chromium and
workerd verification are required in CI. The package ships the pinned raw and
metered verifier assets; rebuilding into `proofs/device-registry/artifacts/`
does not replace those assets automatically.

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

The profile accepts at most 128 signed public operations, one update per
operation, 1–256 ASCII bytes per operation handle, and 64 ever-issued scoped
entries including tombstones. Genesis and operation cores have a 16 KiB CBOR
limit: a full-size device-add operation exceeds the former 8 KiB bound.
Signing public keys are 1,952 bytes, signatures 3,309 bytes, and X-Wing public keys
1,216 bytes. Log and operation hashes remain 32 bytes.

Canonical order is `(authorTimestampMs, author, opId)`. Idempotency consumes the
first `(author, operationId)` even when that operation is rejected. Every supplied
operation is signature-checked and must have the supported shape. Imports,
history inclusions, log-level attestations or assumptions, encrypted updates and
governance changes are unsupported. The guest's internal Keccak proof obligations
are separately captured and cryptographically resolved by the producer. Every contributing author must be the fixed source
administrator; outsiders cannot expand required coverage. An independently
learned eligible operation outside this subset requires full replay or a broader
qualified proof profile. An authorized contributor can exhaust a finite work
budget; this profile does not guarantee availability against unsupported input.

The public journal is `chronolog-device-registry-projection/v2` with
`source`, `target`, `publicKey`, `wrapKey`, sorted exact `coverage` operation IDs,
and `valid`. A proved false predicate must still teach the receiver its coverage.
The target must require accumulated coverage, so old or incomparable evidence
cannot erase newer revocation knowledge. The source, target, queried device,
wrapping key and operation IDs/count are public. Succinct receipts hide the raw
segment count, but cannot hide that already disclosed coverage. Zero knowledge
would hide witness bytes from a proof recipient; it cannot erase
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
locked. The final public format is a single transparent **succinct ZK-STARK**,
with no Groth16 wrapper or trusted setup. The portable verifier rejects raw
composites, fake/dev receipts, unsupported hash suites, malformed proof bounds,
unexpected journals and unresolved assumptions. `Receipt::verify` binds the
compiled-in image and successful exit. Dev mode is disabled at compile time.

The recursion control root is
`e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d`.
The Keccak control root is
`abd93866a6878528f29ffc6ea6d9e428cc9ad020a540dd11f1d45e5e9bb6db71`.
The producer uses RV32 segments up to po2=18, Keccak batches at po2=16, and
recursion proofs at exactly po2=18. It verifies every proof against its exact
root before reuse. Only the completely resolved succinct receipt becomes public;
no nested receipt type can bypass the final format check.

The pinned [RISC Zero 3.1 security model](https://dev.risczero.com/api/security-model)
states 96-bit RISC-V and 99-bit recursion soundness targets under the Random
Oracle Model and Toy Problem conjecture. These hash-based STARK assumptions are
independent of ML-DSA-65: this profile does not claim 192-bit or category-3 proof
security. Prover diagnostics report a separate conservative proven bound and a
conjectured estimate; neither is a measured quantum attack cost. Groth16's
pairing-based wrapper is outside this profile. Upstream also qualifies its
zero-knowledge argument; using succinct receipts removes raw execution-length
disclosure without turning that qualification into a completed mathematical proof.

[Version 3.1.0 fixes soundness and zero-knowledge issues across receipt formats](https://github.com/risc0/risc0/releases/tag/v3.1.0).
Both the guest SDK and native prover must use that patched release, with its
locked circuit versions and newly generated receipts. The generic hash-selection
API does not make other suites supported: the pinned RISC-V proof path accepts
Poseidon2 only.

The guest uses the official commit-pinned RISC Zero SHA-2 precompile patch for
Chronolog hashes. A project-owned adapter for RustCrypto `keccak = 0.2.2` routes
only the zkVM's full 24-round f1600 permutation through the official high-level
Keccak batcher. ML-DSA 0.1.2 and SHAKE 0.1.0 are unchanged, as are native and other
Keccak backends. This adapter is **not an upstream-audited crate patch**. The
[upstream precompile documentation](https://dev.risczero.com/api/zkvm/precompiles)
currently lists the older tiny-keccak patch and cautions that precompile timing
is not necessarily constant. The permanent qualification gate checks vendor
provenance and 144 SHAKE stream/clone comparisons in native and actual guest code.

No curve25519 or crypto-bigint patch remains. The native reference uses ordinary
SHA-2 for comparison. The rustc wrapper normalizes source/cache paths and the
metadata of local crates and the vendored Keccak crate; builds use an isolated
`target/reproducible` directory.

## Build, prove and verify

Native tooling is optional and adds no npm runtime dependency. Use Rust 1.93.1
with `wasm32-unknown-unknown`, RISC Zero Rust 1.97.0 and `r0vm` 3.1.0. Select the
RISC Zero versions with `rzup default rust 1.97.0` and
`rzup default r0vm 3.1.0`. The repository's toolchain installer can prepare an
isolated developer toolchain. Generated artifacts still have to match the
committed pins and pass the qualification checks.

```sh
node tools/build-device-registry-proof.mjs
cargo +1.93.1 test --locked --manifest-path proofs/device-registry/Cargo.toml -p chronolog-device-registry-core -p chronolog-device-registry-verifier
cargo +1.93.1 build --locked --manifest-path proofs/device-registry/Cargo.toml -p chronolog-device-registry-core --bin replay
node --import tsx packages/verify/src/device-registry-replay-differential.ts
CHRONOLOG_ZK_EXECUTOR=proofs/device-registry/target/reproducible/release/chronolog-device-registry-prover node --import tsx packages/verify/src/device-registry-replay-differential.ts
RAYON_NUM_THREADS=8 RISC0_PROVER=ipc proofs/device-registry/target/reproducible/release/chronolog-device-registry-prover proofs/device-registry/fixtures/witness.json proofs/device-registry/artifacts/receipt.bin proofs/device-registry/artifacts/journal.json proofs/device-registry/artifacts/succinct-registry-checkpoints
node tools/test-device-registry-proof-browser.mjs
node tools/test-device-registry-proof-platforms.mjs --workerd-package /path/to/node_modules/workerd
```

The differential command's optional executor must find `r0vm` through the selected
toolchain. The browser command requires both committed real receipts and checks
dynamic and statically supplied modules in Chromium. The platform command adds
Node and actual workerd, requires identical verdicts and deterministic fuel across
runtimes, and writes a report under `artifacts/device-registry-proof-platforms/`.
Both commands fail when the required assets or receipts are missing.

The producer checkpoints every independently verified RV32 segment, Keccak
receipt, lift, join, union and final resolution through the official SDK APIs.
Re-run the same command with the same checkpoint directory to resume. Its
manifest binds the exact witness, guest ELF, image, proof roots/options and
original execution assets, including every Keccak transcript. RISC Zero
randomizes memory for privacy, so resume preserves that original execution
instead of mixing segments from another run. Protect the checkpoint directory:
its execution and Keccak assets contain the private witness and are never package
assets. The all-in-one producer needs exclusive access to its directory. The
parallel commands below require one writer per segment or Keccak index, with
assembly after every worker finishes. A different witness/image needs a new
directory.

### Parallel fixture qualification

The [real-proof CI workflow](../../.github/workflows/device-registry-proof.yml)
builds the same guest and verifier in two independent paths on every PR, executes
the standalone SHAKE and signed-history differential checks, and compares both
builds with the committed image and verifier assets. Before building, an independent QuickJS
replay must admit the committed target write and retract it after the signed
source removal. This catches stale embedded target reducers before expensive
proving. Existing committed receipts undergo fresh native and portable verification.
If any fixture file is absent, or a manual dispatch selects `regenerate: true`,
CI prepares each witness once and distributes its proof obligations across
independent workers. A new source checkpoint cancels superseded qualification;
completed stage artifacts remain available for diagnosis. The producer commands are:

```sh
prover prepare witness.json work
prover segment work 0
prover keccak work 0
prover assemble work receipt.bin journal.json
prover verify receipt.bin journal.json
prover verify-conditional work/unresolved.receipt journal.json
```

Run `segment` for every zero-based entry in `manifest.segments` and `keccak`
for every entry in `manifest.keccak`. The workers use the same checked execution
assets and proof profile as the all-in-one command. Each segment cache also binds
the manifest, execution asset and receipt hashes; assembly requires these
bindings. CI uses isolated copies of the prepared directory and collects only
the verified result files before assembly. The exact `r0vm` patch version is
checked independently of the SDK's broader IPC version negotiation.

Assembly retains a real, cryptographically valid but unresolved receipt and
requires its rejection before resolving Keccak. The `verify-conditional` command
independently requires the exact opened execution claim, journal and single
nonzero assumption, verifies the original seal under the pinned root, and then
requires public authorization to reject it. Corrupted bytes cannot satisfy this
negative-fixture gate merely by failing verification. The final receipts and that
negative fixture then run through the same pinned, metered verification
implementation in Node, Chromium and workerd. The gate checks query/coverage
substitution, altered proof/journal bytes, unwanted receipt forms, deterministic
fuel, bounded memory and static Worker imports. Required public API tests also
exercise CAS transfer, cold observation restoration, hosted admission and
revocation; no fabricated receipt or mocked successful verifier is used.

Prepared directories contain private witness and execution data. The CI artifact
uploads are appropriate only for the already-public committed synthetic fixtures;
never supply a real user's private witness to this workflow.

The producer rejects more than 4,096 RV32 segments or 128 Keccak batches before
proving. Each execution asset is at most 32 MiB, total retained execution assets
at most 8 GiB, and the witness JSON at most 8 MiB. These finite work/storage limits
are independent of the guest's operation parser bound and practical CPU time.
The manifest is at most 1 MiB and cannot select filesystem paths. Each batch is
proven under the exact Keccak root; multiple batches use the SDK guest's
height-merging Merkle mountain structure, with verified union receipts and a
final commitment comparison. Merely producing or recording a coprocessor request
never discharges the guest's assumption.

Every cached proof is byte-bounded and cryptographically verified before reuse.
Succinct caches additionally match the expected claim and pinned root; parallel
segment caches bind the manifest, execution asset and receipt bytes. Corrupt
cached proofs are re-proved; modified execution assets or input manifests fail
closed. Every compression step is verified and saved atomically. Final
verification binds continuation, the exact image, successful exit, journal and
absence of assumptions before writing the public receipt. A cache or a prepared
execution is never proof evidence. The
`prepare <witness.json> <checkpoint-directory>` command checks or creates only
original execution assets and explicitly asserts no proof.

`tools/device-registry-zk-fixture.ts` generates the signed witness, expected replay
statement and pinned template. `tools/device-registry-admission-fixture.ts`
generates a separate witness and real target genesis/signed operations. Re-running
those generators creates fresh signing identities and signatures; it requires new
receipts and, if the template changes, a new guest image. Existing fixture bytes
are retained for reproducible comparison. The admission generator verifies both
source replay states and target admission/retraction before writing any output.
The expected statements are replay expectations, not proof evidence. Only a
cryptographically verified receipt establishes a proof.

The build generates import-free raw and instrumented WASM only under `artifacts/`
and records its image/hashes in `device-registry-proof-artifact.ts`. The verifier
has a 16 MiB declared linear-memory maximum, a 1 MiB receipt input cap and a
32 KiB journal cap. Direct and CAS verification default to 2,000,000 deterministic
fuel units. A target invocation can supply its shared meter; exhaustion traps
inside WASM and remains latched after the trap. An 8 MiB caller memory limit is
rejected before execution. These are enforced bounds, not a promise that every
128-operation history will fit them, and linear-memory measurements do not
represent the host process's entire memory or a wall-clock deadline.

Dynamic verification checks the raw SHA-256 pin, instruments the bytes and checks
the metered SHA-256 pin before compiling. Workers import the packaged metered
WASM statically and pass it in `observationProofModules`, keyed by
`DEVICE_REGISTRY_METERED_VERIFIER_SHA256`. This is a trusted host-build input,
never a map populated from a publisher's observation or transport message.
Every verification gets a fresh bounded WASM instance. See
[the asset exports](../../packages/materializer/assets/README.md).

## Qualification evidence and limits

The permanent gates cover distinct claims:

| Gate | What it establishes |
| --- | --- |
| Native core, signed-history and actual guest differential checks | The bounded guest follows the same ML-DSA context, source template, ordering, key binding and removal rules as independent QuickJS replay. |
| SHAKE vector and streaming checks | The project-owned Keccak adapter agrees with the unmodified implementation and independent vectors, in native code and in the actual guest at two batch sizes. |
| Two independent build paths | Guest image, raw and metered WASM, and committed descriptors agree byte for byte. |
| Complete native receipt verification | Both genuine receipts bind the pinned successful execution and exact journal with no unresolved assumption. |
| Native conditional-fixture verification | Both negative fixtures retain a valid original proof seal and the expected opened unresolved claim. |
| Node, Chromium and workerd probes | Actual positive acceptance and rejection of altered receipts/journals, substituted queries/coverage, unsupported receipt forms, insufficient fuel and memory; identical deterministic fuel. |
| Public observation and admission tests | Real proof publication, authenticated CAS transfer, cold verification, hosted static modules, and permanent source removal retracting membership and dependent writes. |

Four fixed and twenty seeded histories cover backdating, equal timestamps,
duplicate handles, removals, unauthorized authors and reversed delivery. The
144 SHAKE comparisons cover stream/clone behavior and exact Keccak assumption
commitments. With the adapter, the projection fixture uses 31 segments and
6,241,552 user cycles; admission uses 31 segments and 6,222,892 cycles. Each has
one Keccak batch at po2=16. Neither the guest statement nor proof security
parameters are reduced to achieve those costs.

The committed raw verifier is 1,576,536 bytes; the metered verifier is 1,689,302
bytes. Their exact SHA-256 values and guest image are in
[`device-registry-proof-artifact.ts`](../../packages/materializer/src/device-registry-proof-artifact.ts).
The [qualified proof run](https://github.com/werg/chronolog/actions/runs/47076529618)
rebuilt and verified the two fixtures at source `9f43d0e6`, reusing the checked
original execution from `b4e280e7`. The exact historical
[portable qualification report](qualification.json) and
[fixture/artifact provenance](fixture-provenance.json) identify the committed
bytes; they do not relabel later application changes as part of that earlier run.
Every PR verifies the receipts again against fresh builds and the current adapters.

| Fixture | Receipt bytes | Journal bytes | Adapter fuel | Peak raw WASM linear bytes |
| --- | ---: | ---: | ---: | ---: |
| Projection | 236,537 | 6,661 | 51,645 | 2,490,368 |
| Admission | 236,537 | 6,661 | 51,644 | 2,490,368 |

The verdicts and fuel agree across Node 24.22.3, Chromium 158.0.8127.18 and
workerd 2026-11-10. Node and Chromium pass both dynamic and static verification;
workerd uses its trusted static import. These measurements describe the two
committed fixtures, not worst-case bounds for every permitted input. The
separately enforced parser, memory, fuel and native producer limits continue
to apply.

The `PrivateProjectionCoverage` TLA model separates cryptographic validity,
predicate truth and accumulated coverage, with a mutation check that refutes
forgetting verified coverage. A false proved predicate still contributes source
knowledge; an older true predicate cannot erase learned revocation. Cryptographic
soundness is an assumption of that finite-state model, not a theorem proved by it.
The implementation tests likewise do not replace independent expert review of the
proof system, circuit parameters, compiler or project-owned precompile adapter.
