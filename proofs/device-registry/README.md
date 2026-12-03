# ML-DSA device registry proofs

## Qualified pinned proof profile

The private-witness device-registry backend verifies ML-DSA-65 signed histories
inside the pinned guest and authenticates a fully resolved **succinct ZK-STARK**.
The two committed fixtures contain newly generated real receipts, independently
checked by the native verifier, the public observation APIs, Node, Chromium and
workerd. Public tests require the profile to remain enabled: disabling it cannot
turn the positive checks into skipped tests.

The standard registry also supports independently verified ML-DSA-65
signed-history replay. Both paths bind the selected source, exact target and
complete signing/wrapping keys, accumulate coverage, enforce permanent removals,
and apply the target's local admission policy. Source revocation retracts
dependent membership and writes. Replay reveals its public verification closure;
private proofs omit that witness while retaining the public statement below.

The only proof profile is `risc0-device-registry/v2`. The public format never
accepts a legacy verifier, mixed signing scheme, fake/dev proof, raw composite or
Groth16 wrapper. A publisher cannot choose another guest image, control root,
verifier program, hash suite or proof budget. Static Worker imports are trusted
host configuration, keyed by the exact packaged metered verifier hash.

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

The guest accepts at most 128 signed public operations, one update per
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
hides witness bytes from a proof recipient subject to the upstream qualifications below; it cannot erase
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

## Reproduce and qualify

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
RAYON_NUM_THREADS=8 RISC0_PROVER=ipc proofs/device-registry/target/reproducible/release/chronolog-device-registry-prover proofs/device-registry/fixtures/witness.json proofs/device-registry/artifacts/succinct-registry-receipt.bin proofs/device-registry/artifacts/succinct-registry-journal.json proofs/device-registry/artifacts/registry-work
RAYON_NUM_THREADS=8 RISC0_PROVER=ipc proofs/device-registry/target/reproducible/release/chronolog-device-registry-prover proofs/device-registry/fixtures/admission/witness.json proofs/device-registry/artifacts/succinct-admission-receipt.bin proofs/device-registry/artifacts/succinct-admission-journal.json proofs/device-registry/artifacts/admission-work
node tools/qualify-device-registry-proof.mjs --fuel 2000000
node tools/test-device-registry-proof-browser.mjs
```

The differential command's optional executor must find `r0vm` through the selected
toolchain. The ABI qualification command requires both distinct positive receipts and their
independently replayed statements in all three runtimes. The browser command
checks the committed public assets through the enabled public API, with both
dynamic and static loading. Set `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` when using a
specific Chromium installation. Native verifier-only tests and public fixture
checks run without rebuilding a guest or generating another proof.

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
builds the same guest and verifier in two independent paths, executes the
standalone SHAKE and signed-history differential checks, and prepares the two
committed synthetic witnesses once. Before building, an independent QuickJS
replay must admit the committed target write and retract it after the signed
source removal. This catches stale embedded target reducers before expensive
proving. Qualification runs retain completed stages and do not automatically cancel an
in-progress proof when another source checkpoint is published. Artifact reuse
requires the exact original prepared execution, matching guest and statement,
and independent cryptographic verification; stages from independently randomized
executions cannot be mixed. Separate workers then run:

```sh
prover prepare witness.json work
prover segment work 0
prover keccak work 0
prover assemble work receipt.bin journal.json
prover verify receipt.bin journal.json
```

Run `segment` for every zero-based entry in `manifest.segments` and `keccak`
for every entry in `manifest.keccak`. The workers use the same checked execution
assets and proof profile as the all-in-one command. Each segment cache also binds
the manifest, execution asset and receipt hashes; assembly requires these
bindings. CI uses isolated copies of the prepared directory and collects only
the verified result files before assembly. The exact `r0vm` patch version is
checked independently of the SDK's broader IPC version negotiation.

Assembly retains a real, cryptographically valid but unresolved receipt and
requires its rejection before resolving Keccak. The final receipts and that
negative fixture then run through the same pinned, metered verification
implementation in Node, Chromium and workerd. The gate checks query/coverage
substitution, altered proof/journal bytes, unwanted receipt forms, deterministic
fuel, bounded memory and static Worker imports. Public tests separately require
successful observation verification, cold restoration, application admission,
blind-host parity and revocation. A build or execution result alone never
constitutes proof evidence.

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

Every cached proof is byte-bounded and cryptographically verified against its
expected claim/root before reuse. Corrupt cached proofs are re-proved; modified
execution assets or input manifests fail closed. Every compression step is
verified and saved atomically. Final verification binds continuation, the exact
image, successful exit, journal and absence of assumptions before writing the
public receipt. A cache or a prepared execution is never proof evidence. The
`prepare <witness.json> <checkpoint-directory>` command checks or creates only
original execution assets and explicitly asserts no proof.

`tools/device-registry-zk-fixture.ts` generates the signed witness, expected replay
statement and pinned template. `tools/device-registry-admission-fixture.ts`
generates a separate witness and real target genesis/signed operations. Re-running
those generators creates fresh signing identities and signatures; it requires new
receipts and, if the template changes, a new guest image. Existing fixture bytes
are retained for reproducible comparison. The admission generator verifies both
source replay states and target admission/retraction before writing any output.
The committed `receipt.bin` and `journal.json` files separately carry the
qualified real proofs. Freshly generated witness/expected files do not themselves
assert that proving succeeded.

The build generates import-free raw and instrumented WASM under ignored
`artifacts/` and records its image/hashes in `device-registry-proof-artifact.ts`.
The qualified public copies live in `packages/materializer/assets/`. The
verifier declares a hard **16 MiB** linear-memory maximum, accepts at most a
**1 MiB** receipt and **32 KiB** journal, and has a **2,000,000-unit** default and
observation verification fuel ceiling. A caller's 8 MiB limit is rejected before
verification; 16 MiB is sufficient for the qualified receipts. A bounded trap or
failed check cannot poison the next fresh verifier instance.

These verification bounds are separate from producer cost. The 128-operation
parser cap is not a claim that every supported history fits the segment/storage
limits or completes within a practical latency. Full-capacity proving has not
been benchmarked. Succinct proof verification does not require the recipient to
replay the private history or traverse a raw execution-segment list.

## Qualification record

The compact checked-in [qualification record](qualification.json) pins both
receipt/journal pairs, raw and metered verifiers, the exact guest ELF/image,
runtime versions, positive verification fuel and peak linear memory. It records
measurements from the actual real receipts; it is not a replacement for the
maintained tests or an independent cryptographic audit.

| Fixture | Receipt bytes | Journal bytes | Adapter fuel | Metered ABI fuel | Peak WASM bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Registry | 236,537 | 6,661 | 51,645 | 51,637 | 2,490,368 |
| Admission | 236,537 | 6,661 | 51,644 | 51,636 | 2,490,368 |

Positive results, deterministic fuel and memory agree in Node `v24.22.3`, Chromium `158.0.8127.0` and workerd `2026-11-10`.
Adapter fuel includes its input copying and metered WASM execution; the direct
ABI measurement includes allocation, verification and free. CAS reads and
target policy checks are separately charged within the public observation budget.

The implementation checks include:

- Eight native core tests for source/query binding, canonical ML-DSA hints,
  signature lengths, context separation, coverage, duplicate operations and
  unsupported genesis shapes; three bounded verifier tests and a fake-receipt
  rejection test in the native producer.
- Four fixed and twenty seeded histories agree between native Rust, the exact
  normalized RISC Zero guest and full QuickJS replay. They include backdating,
  equal timestamps, duplicate handles, removals, unauthorized authors and reversed
  delivery. Conditional Keccak claims and multi-batch Merkle mountain roots are
  checked against the actual guest output.
- All 144 SHAKE stream/clone comparisons pass natively and inside the guest at
  Keccak po2=16 and 17, exercising three and two batches respectively. Independent
  clean build locations reproduce the same complete guest ELF and image.
- Both full receipts pass native verification, the metered WASM ABI checks and
  the shared public-runtime adapter in Node, Chromium and workerd. Tests reject
  unresolved Keccak assumptions, altered image/control/seal/journal data, fake,
  Groth16 and composite tags, malformed/trailing data, query-key suffix changes,
  incomplete coverage, insufficient memory and exhausted verification fuel.
  Static Worker verification forbids runtime WASM compilation.
- Public observations survive cold CAS restoration, preserve authenticated
  source-wide coverage, and reject malformed bounded DAGs and alternate
  certificate encodings. Real application admission and blind-host replay agree;
  signed source revocation retracts dependent membership and writes, including
  after an older genuine proof is redelivered.

The `PrivateProjectionCoverage` TLA model separates cryptographic validity,
predicate truth and accumulated coverage, with a mutation check that refutes
forgetting verified coverage. Cryptographic soundness is an assumption of that
model, not a theorem proved by its finite state exploration.

### Generation cost and operational limits

The original single-add witness used 64 unaccelerated RV32 segments and
13,678,040 user cycles. The qualified Keccak adapter reduces the registry fixture
to 31 segments and 6,241,552 user cycles; the admission fixture uses 31 segments and
6,222,892 cycles. Each fixture has one Keccak batch at po2=16. Neither the signed
workload nor proof security parameters were reduced to obtain those measurements.

On the local CPU environment, registry generation's successful saved raw stages
totaled 2,378 seconds and its 63 compression/Keccak stages totaled 1,840 seconds:
approximately 70 minutes of recorded stage time under varying CPU contention.
The resource log's 103 successful native processes, including resume/rechecks,
used 23,431 CPU-seconds and peaked at 2,421,888 KiB RSS. This is diagnostic evidence
from the implementation session, not a clean hardware benchmark or a promised
service latency. Two concurrent four-thread admission workers each completed an
initial raw stage in about 116 seconds plus 39 seconds for its lift, with about
2.30 GiB peak RSS per process; the extra parallelism did not remove the CPU cost.

The private checkpoint driver survived an interrupted run and a disk-space
failure by revalidating and reusing complete saved stages. The final resolver
retains the initial SystemState opening from the verified continuation chain,
only after checking its whole claim digest against the canonical image,
statement and obligations. This supplies the official recursion API's required
preimage without changing the statement or re-proving the execution.

The parser's 128-operation maximum and the producer's 4,096-segment/128-batch caps
have not been benchmarked at full capacity. A deployment must budget generation
CPU, private checkpoint storage and queue capacity separately from
bounded verification. Protect private witness checkpoints, keep current source
coverage, and preserve the target's disclosure/grant policy. A valid proof
cannot assert that withheld newer operations do not exist.
