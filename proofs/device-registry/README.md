# Retired device registry proof qualification

## Current status: unsupported classical profile

The optional `risc0-device-registry/v1` backend is **inactive**. Its committed
Rust guest, verifier WASM, image pins and receipt fixtures verify the old
Ed25519 signatures and X25519 recipient predicates. They are retained solely
as historical qualification references and negative test inputs. They do not
prove the current ML-DSA-65/X-Wing protocol.

The active public verifier, CAS publisher/verifier, observation normalization
and observation verification paths reject this profile with
`DEVICE_PROOF_PROFILE_UNSUPPORTED`. Supplying the historical WASM, a statically
compiled module or a genuine historical receipt cannot enable it. Session
packages exclude both historical verifier WASM assets. The old build,
instrumentation, fixture-generation, differential and browser-qualification
entrypoints fail explicitly rather than regenerating classical trust anchors.

Current device authorization uses `chronolog-device-registry/v2` and independent
full replay from signed genesis/history, including strict ancestry, exact target
and complete ML-DSA/X-Wing key binding, accumulated operation coverage, permanent
tombstones and target-local admission policy. Source revocation retracts dependent
membership and writes. The active tests exercise this path and prove that old
receipts cannot grant or resurrect authority.

## Work required for a new post-quantum proof backend

A new backend requires a new profile and an independently qualified guest. It
must implement final FIPS 204 ML-DSA-65 verification with the exact external
context `chronolog/ML-DSA-65/v1` and existing operation purpose bytes, validate
1,952-byte signing keys and 3,309-byte signatures, and bind the complete
1,216-byte X-Wing public key. Ordinary 32-byte log IDs and operation digests
remain separate. RustCrypto's
[`verify_with_context`](https://docs.rs/ml-dsa/latest/ml_dsa/struct.VerifyingKey.html)
is one possible implementation API to evaluate; its presence does not establish
compatibility, security review or RISC Zero qualification.

Revisit input, journal, memory, cycle, proof-size and fuel limits: a PQ device-add
operation already exceeds the old guest's 8 KiB CBOR limit. Rebuild and pin a new
guest image, raw and metered verifier WASM, and fresh receipt fixtures. Compare
valid and adversarial inputs against Chronolog's current strict replay and an
independent ML-DSA implementation; execute the actual guest/prover and real
browser/Workers verifier paths, including coverage, revocation and static-module
loading. Re-establish reproducibility and publish measured limits. Do not reuse
the old image, receipts or qualification measurements as evidence for the new
semantics. No post-quantum RISC Zero backend is claimed in this cutover.

## Historical implementation and measurements (inactive)

Everything below records the previous classical profile. Its commands and
measurements are preserved for review; the current entrypoints deliberately
reject the retired profile.


This is an actual private-witness proof implementation for the bounded
`chronolog-device-registry/v1` profile. A RISC Zero 3.1.0 guest verifies canonical
Chronolog genesis and Ed25519-signed operation bytes, replays the fixed registry,
and proves one target-scoped device predicate. A locally pinned, import-free WASM
verifier checks the transparent composite ZK-STARK receipt in browsers and Workers.
No author, relay, checkpoint signer or quorum attests to computation correctness.
The administrator remains the ordinary on-log authority to add/remove devices;
knowing that key does not permit forging a proof of a different replay result.

## Exact statement and supported program

`packages/materializer/src/std/device-registry.ts` defines the ordinary QuickJS
module and genesis factory. The guest binds every genesis field to the committed
`fixtures/template-genesis.cbor`, except its 16-byte salt and administrator key.
The source identity is the actual Chronolog domain-separated genesis hash. The
recipient must already select that source identity. The template pins the entire
module CAS reference, runtime, limits, topic bindings and empty device state.
It contains no initial state assertion, branch or inherited execution root.

The immutable `$admission` module permits only its genesis administrator to write.
The `devices` reducer accepts `add { target, publicKey, wrapKey }` and
`remove { target, publicKey }`. Entries are deliberately scoped to a target log:
an add authorizes disclosure of this device predicate to that target. The target
still decides what local authority a verified predicate grants. The query checks
an exact signing and X25519 wrapping key pair. PQ wrapping keys, key rotations,
threshold governance and encrypted source operations need distinct future profiles.

The first profile accepts at most 128 unique signed public operations, each with
one device update and an ASCII operation handle of 1–256 bytes. It supports at
most 64 ever-issued scoped entries, including permanent tombstones. An add fixes
the target/device wrapping key; changing it in place is rejected. Removal writes
a permanent tombstone even for a not-yet-seen pair. Re-adding that same target and
signing key is rejected after an accepted removal, so ordinary re-enrollment cannot
resurrect past dependent operations. To enroll again, use a fresh device signing
key. The general native replay grant profile supports fresh grant generations;
this narrow proof profile deliberately uses one-shot device keys. As with all
open Chronolog replay, newly learned earlier operations can still revise which
operations were valid (including idempotency conflicts); this is not a finality
claim about an incomplete operation set. Every supplied operation must have the exact
supported shape. Unsupported operations make this profile unavailable; they are
never silently excluded. This includes imports, history inclusions, attestations,
assumptions, encrypted updates, topic changes and governance upgrades. Every contributing author must have membership witnessed in the source replay.
Because this profile has immutable singleton membership, every witness operation
must be signed by its genesis administrator. Outsider signatures cannot expand
required coverage. The general replay profile can include former members and all
rejected/backdated operations of eligible contributors; rejecting a formerly
admitted author would lose revocation and idempotency evidence. This does not
prevent an authorized contributor from flooding the finite work budget, and fully
open source governance cannot provide sybil resistance by itself.
An independently learned eligible operation outside this subset requires the
full-replay profile (or a later broader proof profile), even when ordinary replay
would reject that operation. This intentionally narrow proof profile does not
guarantee availability against adversarial unsupported input.
Canonical order is `(authorTimestampMs, author, opId)`. Idempotency consumes the
first `(author, operationId)` even when that operation is rejected, as in Chronolog.

The public journal contains only `format`, `source`, `target`, `publicKey`,
`wrapKey`, sorted exact `coverage` operation IDs, and `valid`. `valid: false` is a
proved negative predicate, never a successful admission. The recipient checks
both the exact query and that coverage contains its accumulated required IDs.
A newly learned removal makes an older proof incomplete; no real-time clock is
needed. Concurrent incomparable sets need a new proof over their union. Withheld
witnesses or unavailable proving capacity can prevent progress; neither permits
accepting an old result as covering new evidence.

ZK hides witness bytes from the proof recipient; it does not make a publicly
retrievable source log private. The source, target, queried device, wrapping key,
operation IDs/count, proof size and computation-size information are disclosed.
No access control can erase already disclosed information. Public genesis and
source history may independently reveal everything in the private witness.

## Backend choice

[RISC Zero](https://dev.risczero.com/proof-system/) explicitly specifies composite
receipts as vectors of ZK-STARKs. This profile uses those directly, without the
Groth16 wrapper or a trusted setup. The verifier rejects fake/dev receipts,
succinct/wrapper receipt types, unexpected journals, and unfinished assumptions
through `Receipt::verify` against a compiled-in guest image ID. Dev mode is disabled
at compile time. Version [3.1.0](https://github.com/risc0/risc0/releases/tag/v3.1.0)
is mandatory: that release fixes soundness and zero-knowledge issues affecting
earlier receipt formats. Both Cargo lockfiles pin the complete dependency graph.

[SP1's maintained browser verifier example](https://github.com/succinctlabs/example-sp1-wasm-verifier)
was the other candidate. It offers browser verification of multiple proof forms;
using it here would require separately fixing the exact compressed-proof privacy
and setup configuration. RISC Zero's explicitly documented transparent ZK receipt
was the narrower implementation choice. Neither backend proves arbitrary
Chronolog QuickJS execution in this change: the registry is a reviewed semantic
specialization with independent full-replay fixtures and adversarial tests.

## Build and prove

Ordinary TypeScript consumers need only the committed WASM artifact. Native Rust
and the proving toolchain are optional developer/prover tools; they add no npm
runtime dependencies. Install `rustup`, Rust 1.93.1 with `wasm32-unknown-unknown`,
RISC Zero Rust toolchain 1.97.0 and `r0vm` 3.1.0 (`rzup install rust 1.97.0`,
`rzup install r0vm 3.1.0`, then select these versions with
`rzup default rust 1.97.0` and `rzup default r0vm 3.1.0`). Builds use the committed witness fixture; regenerating
it deliberately changes the fixture source identity and requires a fresh proof.

```sh
node tools/build-device-registry-proof.mjs
cargo test --locked --manifest-path proofs/device-registry/Cargo.toml -p chronolog-device-registry-core
RISC0_PROVER=ipc proofs/device-registry/target/reproducible/release/chronolog-device-registry-prover proofs/device-registry/fixtures/witness.json proofs/device-registry/fixtures/receipt.bin proofs/device-registry/fixtures/journal.json
cargo build --locked --manifest-path proofs/device-registry/Cargo.toml -p chronolog-device-registry-core --bin replay
pnpm exec tsx packages/verify/src/device-registry-replay-differential.ts
pnpm exec vitest run packages/verify/src/device-registry-proof.test.ts
node tools/test-device-registry-proof-browser.mjs
```

The build script pins the guest image in the WASM verifier and its SHA-256 in the
TypeScript adapter. Publishers never supply either trust anchor. The WASM has no
ambient imports, a declared 64 MiB memory maximum, and a 32 MiB receipt input cap.
Chronolog instruments it with the existing deterministic instruction fuel and
weighted call-depth guards. Supply the target invocation's `FuelMeter` and memory
limit as the third `verify` argument; the default is 2,000,000 fuel units.
Use `createDeviceRegistryProofVerifier(wasmBytes)`, then
`verify({ receipt, journal }, { source, target, publicKey, wrapKey, coverage })`.
The returned projection has cryptographic assurance but still requires the
recipient's normal disclosure, coverage and local grant policy.

The receipt binary is randomized; rebuilds need not reproduce its bytes. The
pinned guest image and verifier WASM must reproduce for the pinned toolchains and
lockfiles. Changing code, dependencies or the template requires a new profile
review, artifact pin and regenerated proof fixture. Do not retain the old profile
identifier for an incompatible semantic change.

## Kernel and static Worker integration

`createDeviceRegistryCasProofVerifier` loads bounded public CAS blob DAGs and
charges their reads and the instrumented verifier against one `FuelMeter`.
`putDeviceRegistryProjectionProof` stores only the receipt and journal as ordinary
chunked blobs. The adapter returns a verified `DeviceRegistryProjection`; it never
installs membership by itself. The target's observation evidence context and local
grant reducer must consume that result with a locally selected source and query.

The build emits both `device-registry-verifier.wasm` and
`device-registry-verifier-metered.wasm` into `packages/materializer/assets`.
Ship these as optional public package assets; ordinary replay consumers do not need
to load either. Browsers may compile the locally hash-pinned bytes on demand.
Cloudflare Workers must import the **metered** artifact at build time and pass
`precompiledModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: importedModule }`
with no `wasm` argument. This is trusted host implementation configuration, like
`WasiCasRunner`'s module map; never construct it from received evidence. A JS
`WebAssembly.Module` cannot expose its original bytes for rehashing, so a host build
must enforce that import-to-hash association. No runtime compilation or ambient
WASM imports are needed on that path. The static-module test forbids
`WebAssembly.compile` while verifying through CAS.

Verification tests include an actual cryptographic receipt, journal tampering,
source/query substitution, exact coverage checks, proof truncation, memory/fuel
limits, CAS transport, static Worker loading, and Chromium execution. The abstract
`PrivateProjectionCoverage` TLA model keeps proof validity distinct from predicate
truth and coverage: learning a new operation invalidates an insufficient old
coverage set. Cryptographic soundness is explicitly an assumption of that model,
not something a small state-machine model claims to establish.

The native prover uses 2^18-cycle segments to bound working memory; set
`RAYON_NUM_THREADS=4` on machines shared with application work. The original
2^20-segment CPU run consumed approximately 9 GiB and exited before returning a
receipt on this machine. Smaller segments trade larger receipts and more verifier
work for lower prover memory. The 128-operation witness cap is not a promise that
every such history fits the separate 32 MiB receipt or target fuel limits; over-limit
proofs fail closed and need a later recursively composed or specialized profile.

The guest uses the official, commit-pinned RISC Zero curve25519, crypto-bigint and
SHA-2 [precompile patches](https://dev.risczero.com/api/3.0/zkvm/precompiles). These
accelerate the same strict signature and hash algorithms; the native reference
retains ordinary Rust libraries for differential comparison. The patches reduce
the initial single-signature fixture from roughly 4 million to 1.3 million user
cycles. The checked-in rustc wrapper normalizes crate paths in panic strings, so
source checkout and Cargo cache locations do not become guest/verifier identity.
It also replaces Cargo’s path-derived metadata for local crates, which otherwise
changes crate disambiguators even after source-path normalization.
Builds use the isolated `target/reproducible` directory to avoid mixing objects
compiled without that wrapper.

## Measured qualification

The committed fixture proves one real administrator-signed Chronolog add under
runtime `quickjs-ng@0.32.0-chronolog.2`. The final contributor-gated guest produced
seven transparent segments (1,703,936 total cycles), a 1,780,572-byte receipt, and
a 453-byte public journal. On this shared development machine, local CPU proving
with eight threads took 6 minutes 45 seconds and approximately 2.31 GiB peak RSS.
Chromium compiled the instrumented verifier path in 180 ms and verified the proof
in 346 ms, charging 401,485 deterministic fuel units. These are measurements of
this small fixture, not promises for larger histories or slower devices.

Qualification passed eight proof tests plus common certificate/`ctx.observe`
consumption, cold-context parity, CAS/static-module verification with runtime
compilation forbidden, and real Chromium execution. Eight native core tests and
four fixed plus twenty randomized differential cases compare the Rust reference,
actual RISC Zero guest, and full QuickJS replay. The native verifier also rejects
fake/dev receipts carrying an authentic claim. Separate checkout and build
directories reproduced both the guest image and byte-identical verifier WASM.

The original fixture uses fixed query keys for standalone verifier qualification.
A second fixture in `fixtures/admission/` names a real target genesis and real device
signing key. Its test admits that device through the ordinary conditional admission
reducer, accepts its signed write, checks blind-host parity, verifies the identical
predicate by replay, and retracts the write after a replay-backed source revocation.
Redelivering the original genuine proof does not resurrect authorization. This
second receipt has seven segments (1,835,008 cycles); CPU proving took 7 minutes
34 seconds with approximately 2.31 GiB peak RSS on the same development machine.
Regenerate it with `pnpm exec tsx tools/device-registry-admission-fixture.ts`, then
run the native prover with the `fixtures/admission/` paths.
