# Chronolog Unified CAS, Packages, Derivations & Registry

Chronolog keeps all content-addressed data (code packages, build derivations, SQLite-CAS pages, `$publications` release trees, TreeKEM key trees, and public or encrypted blobs) in one Merkle-DAG hash space:

```text
cas:sha256-<64-hex>  =  hashDomain('cas', canonicalCbor([bytes, sortedUniqueLinks]))
```

**Core principle:** verification is permissionless; trust only buys latency and compute.

---

## 1. Canonical CAS DAG Objects (`@chronolog/records`)

Every structured node is canonical CBOR (or canonical JSON for nodes reducers parse inside QuickJS) stored in `ContentAddressedStore`, with child hashes listed explicitly in `CasNode.links`. Each node lives in the `public` or the `private` partition.

| Format | Purpose |
| --- | --- |
| `chronolog-blob/v1` | Files up to 64 KiB are a single raw leaf (`links: []`); larger files form a 64-way fanout tree of 64 KiB leaves (`putBlobDag`, `readBlobDag`, `statBlobDag`, `blobDagIndex`). Used by `session.content.put(bytes, { visibility: 'public' })` and `publishRelease()`. |
| `chronolog-enc-blob/v1` | Manifest of 64 KiB chunks encrypted under a key-group epoch key. The manifest and ciphertext chunks may live in public CAS; plaintext stays private. `ContentReference.id` is the manifest CAS root, enabling exact closure transfer; readers decrypt lazily using the original application scope and epoch key. |
| `chronolog-pkg/v1` | Executable package (`putPackageDag`): `runtime` (`'esm-quickjs' \| 'wasm-pure' \| 'hybrid'`), `files` (POSIX path to blob ref), subpath `exports`, package-scoped `dependencies`, a per-package `builtins` allowlist (`chronolog:crypto`, `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`), optional `wasm` (`{ entry, abi: 'chronolog-wasm/v1' }`). Provenance lives outside the package: a `$reducers` binding names its `derivation`. |
| `chronolog-tree/v1` | Canonical sorted directory tree: source trees, npm/JSR tarball ingestion, and `$publications` release roots (`treeRoot`). A release names each file twice, each for one job: `files[].hash` is the SHA-256 of the bytes (what a host stores and HTTP readers verify), and `treeRoot` maps each path to its `chronolog-blob/v1` ref (how peers and CAS mirrors address it). Every release carries a `treeRoot` (`publication_tree_root_required`): without it no peer could address, retain or recover the files once a host drops them; `publishRelease` computes it from bytes and requires the signed one for files given by hash only. |
| `chronolog-history/v3` | 256-bucket binary manifest of exact signed operations (each body stored as raw `[tag, coreBytes, signature]`) plus explicit links to payload resources, nested histories and attachment roots. Extending a history shares untouched buckets without fetching old signed bodies; explicit links retain the dependency closure for transfer and GC. |
| `chronolog-exec/v2` | Per-partition execution-state descriptor with inline `topicHeads`, `authorHeads`, and `epochCounts` registers plus two lazy 256-bucket binary CBOR maps (`ops` for receipts/effects/coverage, `handles` for idempotency/effects). Live replay buffers changes in memory (`LiveExecutionPartition`) and stages only dirty buckets at commit points; guards fault only the single accessed bucket. |
| `chronolog-drv/v2` | Derivation: `profile` (`'quickjs-inline' \| 'wasi-cas-v1' \| 'chronolog-replay-v1' \| 'external'`), pinned `fn`, `inputs[]` (private inputs salted; see [Derivations](DERIVATIONS.md#salted-private-inputs)), canonical `params`, memory/fuel `limits`, and `verifiable`. |
| `chronolog-attestation/v1` | The claim envelope: Ed25519-signed `drvRef -> outputRef` for `kind` `build`, `publication`, `state`, `control` or `checkpoint`, or an `audit` verdict on an `outputRef`. See [Derivations](DERIVATIONS.md#claims). |
| `chronolog-keytree-dag/v1` | TreeKEM epoch root, with `chronolog-keytree-subtree/v1` and `chronolog-keytree-leaves/v1` children ([group rotation](SUBLINEAR_GROUP_ROTATION.md)). |

### Execution state and replay history

Both execution state (`chronolog-exec/v2`) and replay history (`chronolog-history/v3`) use deterministic 256-bucket binary CBOR maps keyed by 32-byte digests, omitting empty buckets so roots are canonical and independent of insertion order:

- **Execution state (`chronolog-exec/v2`):** Each partition commits one descriptor node containing inline `topicHeads`, `authorHeads`, and `epochCounts` registers plus links to two 256-bucket roots (`ops` and `handles`). During replay, `TopicKernel` mutates an in-memory `LiveExecutionPartition` with O(1) `mark()`/`rewind()` undo logs (zero CAS writes, CBOR encodes, or SHA-256 calls per operation) and stages only dirty buckets at snapshot intervals and commit points. Warm opens read zero execution-state nodes until an operation or guard faults on a specific bucket (`ExecutionMissingDependencyError`), loading only that bucket without prefetching siblings.
- **Replay history (`chronolog-history/v3`):** Each bucket stores compact binary headers `(opId, bodyHash, authorTimestampMs, author, logId)` pointing to separate raw signed-operation body nodes (`coreBytes` + `signature`). `extendReplayHistory(base, suffix)` shares untouched buckets and never loads earlier bodies; `readReplayHistoryHeaders` inspects coverage without reading bodies.
- **Wire snapshots vs. replay derivations:** Ordinary `exportMaterializedSnapshot()` and `exportControlSnapshot()` bundles are O(state) and ship only state and execution descriptors (`derivation: null`, no replay, no signed history). Attested checkpoints and explicit `{ includeDerivation: true }` / `session.checkpoint()` / `session.fork()` calls compile or attach a `chronolog-drv/v2` replay derivation (`chronolog-replay-v1`). See [Branching and merging](BRANCHING.md#a-checkpoint-is-a-replay-derivation).

---

## 2. Scoped Execution, Fuel & Pure WASM (`@chronolog/materializer`)

- **Scoped QuickJS-NG loader:** two-argument `(base, specifier)` resolution. Relative imports stay inside `pkg:<pkgHash>/<path>`, bare imports resolve through the importing package's `dependencies` (so two packages can depend on incompatible versions of a library), and direct `cas:sha256-...` imports are allowed. A package can import only `chronolog:*` builtins named in both `$reducers.runtime.builtins` and its own `builtins`.
- **Decode cache and GC pinning:** modules and manifests are cached per hash, and `TopicKernel.gcRoots()` pins every package active in the replay window so late operations and `materializeAt()` survive GC.
- **One fuel budget:** `GenesisLimits.maxFuel` is part of the signed genesis and is the default budget; a `$reducers` binding may set its own (`fuel`, see [the CRDT contract §3](CRDT_CONTRACT.md)). A single `FuelMeter` per top-level reducer call is charged by QuickJS interrupt ticks, nested `ctx.query()` calls, host bridges (per byte), the JSON transfer meter (bytes of lazily materialized input views and exported results, plus 64 bytes per container, at 32 KiB per unit), metered WASM instructions, and SQLite VM steps and page I/O. Exhaustion is `vm:fuel_exhausted` on every replica at the same point. Exhaustion is uncatchable and atomic. Once the meter is empty it stays empty: the next interrupt tick aborts the VM, catch and finally blocks never run, every host bridge charges before it acts and so cannot act, promise jobs never run, and the sandbox reports `vm:fuel_exhausted` whatever the reducer would have returned. The kernel then rejects the whole operation: no topic state, event or SQL page of any of its updates survives, including updates that had already succeeded. (When the meter empties inside a host bridge, the VM sees an ordinary exception and may run pure bytecode until the next tick, but it can neither act nor change the outcome.) Tests: `quickjs-sandbox.test.ts` "makes fuel exhaustion uncatchable" and `sqlite-cas.test.ts` "keeps an invocation atomic". QuickJS also has a deterministic stack budget (`vm:stack_exhausted`). Only local reads (`local: true`) get a wall-clock watchdog; consensus calls run in a fresh runtime bounded by fuel alone.
- **Pure deterministic WASM (`WasmSandbox`, `chronolog:wasm`):** every module is rewritten once per hash with injected fuel metering, a call-depth cap of 1024, NaN canonicalization, and a required memory maximum (no larger than genesis `maxMemoryBytes`). SIMD, threads, shared or 64-bit memory, exceptions, tail calls, GC and start functions are rejected (`vm:module_rejected`), and imports are limited to `chronolog.{sha256, cas_put, cas_get}`. Modules run as standalone `runtime: 'wasm-pure'` topic reducers or through `invoke()` / `invokeJson()` from JS reducers.
- **Sealing freezes the import map:** a `$seals.reducers` pin covers the topic's binding tag, which includes the full import map. Once any reducer is sealed, upgrade unsealed topics by binding direct `cas:sha256-...` module references in `$reducers.topics`.
- **Derivations (`evaluateDerivation`, `verifyDerivationOutput`):** `quickjs-inline` derivations run inside `QuickJsSandbox` with durable `drvHash -> outputHash` memoization (`createBytesStoreDerivationMemo`); `wasi-cas-v1` derivations run through `createWasiCasRunner`; `chronolog-replay-v1` replays exact signed histories into topic and execution-state checkpoints with a semantic `chronolog-replay-engine/v1` builder descriptor pinning protocol/runtime versions. Every derivation kind shares one claim model (`signClaim`, `verifyClaim`, `ClaimVerifier`), challenges and sanctions; see [Derivations, claims, challenges and sanctions](DERIVATIONS.md).

---

## 3. Transport, Mirrors & Composition (`@chronolog/peer-session`)

- **One-round-trip subgraph pull (`cas-want`):** a missing package or key-tree root pulls its whole `CasNode.links` subgraph from peers (`cas.collectSubgraph()`). `session.missingCasDependencies()` lists what replay is waiting for.
- **Untrusted HTTP CAS mirrors (`casMirrors`):** missing public nodes can be fetched from read-only mirrors (`GET <mirror>/cas/sha256-<hex>`, or `?subgraph=1` for a CBOR bundle) and are verified on arrival (`putManyVerified()`).
- **Mirror server (`@chronolog/peer-session/mirror`):** `createCasMirrorHandler({ store, ... })` serves `/cas/:hash`, `/derivations/:drvHash`, `/audits/:outputHash` and `/trees/:treeHash/*path` on any WinterCG runtime. A mirror exposes only the public partition (`createCasAdapterMirrorStore` reads `public` CAS only). Tree files render as web content only for trees allowed by `isServableTree(hash, request)`; any other tree file is an inert sandboxed attachment. Writes need `allowWrites` or `authorizeWrite`, and attestations per subject are bounded (`maxAttestationsPerSubject`, default 64, `MIRROR_ATTESTATION_LIMIT` beyond).
- **Trusted build outputs:** `resolveTrustedBuildOutput()` accepts a mirror's output only when at least the `$builders` threshold of trusted builder signatures agree, so a replica can skip a local build and still verify every byte it pulls.
- **Private application packages:** on `privateLog: true`, `$*` control topics reference only `public` CAS (keeping blind-host parity), while application packages may live in `private` CAS (`privateImports`, `partition: 'private'`).
- **Verified cross-log mounts (`$mounts`, `chronolog/mounts`):** `session.mountLog(name, otherSession)` signs `chronolog/mount/v2` over `{ logId, privateLog, stateRoot, topics, executionState }` and transfers its reachable public CAS. A private source is projected to its public controls and public execution root. `ctx.mountQuery` uses the mounted log's identity, topics and execution state, never the caller's receipts or private CAS. A public source can expose public application topics as well as controls.
- **Attested governance (`$builders`, `chronolog/builders`):** `attestedReducers` gates reducer upgrades on M-of-N build claims from unsanctioned builders, auditor approval, or approval in a mounted registry (`requireMountApproval`); `requireVerifiable` demands verifiable derivations. `attestedBuilders` also holds challenges and sanctions ([Derivations](DERIVATIONS.md#challenges)).

---

## 4. Developer Tooling & Registry (`@chronolog/pack`)

- **`packReducers()` and `packNpmTarball()`:** deterministic esbuild bundling of TypeScript/JS and npm/JSR packages (ESM, tree-shaken), the static determinism linter (`lintDeterminism`), minimal `builtins` detection (`detectRequiredBuiltins`), `chronolog-pkg/v1` + `chronolog-drv/v2` output, and `chronolog.lock.json` lockfiles. The result plugs into `createLogGenesis({ bundle })` or `session.installPackage(...)`. See the [package README](../packages/pack/README.md).
- **Registry log (`createRegistryGenesis` + `RegistryClient`):** an ordinary Chronolog log running `chronolog/registry` (SQLite + FTS5 search, releases, signed build and audit attestations) for public or organization-private package discovery and verified installation.
