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
| `chronolog-pkg/v1` | Executable package (`putPackageDag`): `runtime` (`'esm-quickjs' \| 'wasm-pure' \| 'hybrid'`), `files` (POSIX path to blob ref), subpath `exports`, package-scoped `dependencies`, a per-package `builtins` allowlist (`chronolog:crypto`, `chronolog:cas`, `chronolog:sqlite`, `chronolog:wasm`), optional `wasm` (`{ entry, abi: 'chronolog-wasm/v1' }`), and optional `derivation` provenance. The provenance link is kept in the manifest bytes only, not in `CasNode.links`, so replay never forces a device to pull build sources. |
| `chronolog-tree/v1` | Canonical sorted directory tree: source trees, npm/JSR tarball ingestion, and `$publications` release roots (`treeRoot`). |
| `chronolog-shared/v2` | Complete logical JSON values with explicit typed subtree references, canonical compressed map tries and chunked strings. Inline and referenced forms share one root; persistent updates rewrite only changed paths. |
| `chronolog-history/v2` | Typed root directly linking a persistent signed-operation map and its count to payload resources: nested history roots, CAS references and typed attachment manifests. Exact history extension shares unchanged paths without fetching old signed bodies; explicit links retain the dependency closure for transfer and GC. |
| `chronolog-execution/v1` | Per-partition state descriptor with explicit links to persistent maps for outcome receipts, idempotency handles, applied effects, topic revisions, author heads, epoch counters and source-prefix coverage. Guards perform lazy state lookups without consulting signed history. |
| `chronolog-drv/v1` | Computation derivation: `profile` (`'quickjs-inline' \| 'wasi-cas-v1' \| 'chronolog-replay-v1'`), `builder`, named `inputs`, canonical `args`, and memory/fuel `limits`. |
| `chronolog-attestation/v1` | Ed25519-signed claim: `kind: 'build'` or `'checkpoint'` binds `drvRef -> outputRef` with purpose-specific context; `kind: 'audit'` marks a `pkgRef` `approved` or `revoked`. |
| `chronolog-keytree-dag/v1` | TreeKEM epoch root, with `chronolog-keytree-subtree/v1` and `chronolog-keytree-leaves/v1` children ([group rotation](SUBLINEAR_GROUP_ROTATION.md)). |

### Local retention and publication

Logs sharing a device store also share CAS bytes. Garbage collection uses the store's durable ownership catalogue, including closed logs, retained content, pending publications and captured reads. Content eviction retires only that cache generation; it cannot delete another log's resources. A stale download cannot republish into a discarded generation.

Session package installation, reducer updates and releases hold intermediate CAS nodes through signed submission. `session.evaluateDerivation()` publishes its memo pointer and the exact derivation/output roots atomically, keeps an already captured memo readable across concurrent changes, and leaves unrelated build intermediates collectible. Direct low-level CAS writes create unrooted values: producers must use a scoped publication and transfer its final roots to durable ownership before releasing it. The [records package](../packages/records/README.md) documents that API; [session producer tests](../packages/peer-session/src/session-content-retention.test.ts) cover close, concurrent collection and cold memo reuse.

### Shared structured inputs

A reference inside a logical JSON value is explicit and typed:

```ts
import { putSharedValue, readSharedValue, sharedRef } from '@chronolog/records'

const pageRef = await putSharedValue(cas, { title: 'Overview', rows: [1, 2] }, 'public')
const root = await putSharedValue(cas, {
  current: sharedRef(pageRef),
  proposed: { title: 'Overview', rows: [1, 2] },
}, 'public')
const value = await readSharedValue(cas, root, 'public')
```

The two page subtrees have identical storage roots. Replacing either inline subtree with its typed reference leaves `root` unchanged. A JSON string such as `"cas:sha256-…"`, or a normal object with a `ref` field, is always data. `sharedRef` is an opaque in-process object; serialization uses dedicated canonical CBOR node tags and explicit CAS links, so storage references cannot collide with JSON objects.

Objects and arrays use compressed binary tries whose paths come from SHA-256 key digests. Canonical leaves hold up to 16 sorted key/reference pairs; larger subtrees split at their first differing digest bit and collapse when deletion brings them back to at most 16 entries. Exact digest collisions remain terminal buckets within the existing resource limits. Small immutable receipt objects therefore need one index page. A map is logically one object even when most entries are represented by shared subtrees. `putSharedMap`, `readSharedMap`, `lookupSharedMap` and `updateSharedMap` expose that representation directly. Adding a signed operation to a history map copies its key's trie path and shares the rest; it does not shift the entries of a paginated array. Insertion order and deletion history do not affect the resulting root. `lookupSharedPath` reads a selected object/array path without fetching unrelated values, including other values referenced by the same leaf.

Derivation inputs can name these roots. Replay checkpoints use a shared history object with an `operations` map keyed by operation hash; original signed bytes and transport metadata remain ordinary logical fields. Their canonical replay order is derived from verified `(authorTimestampMs, author, opId)`, so no separately stored ordering array is needed. See [Branching and merging](BRANCHING.md#a-checkpoint-is-a-replay-derivation).

Execution state uses the same persistent maps for small receipt and revision lookups. Synchronous `lookupSharedMapSync` / `lookupSharedPathSync` and `readSharedValueSync` share the async decoder and throw a typed dependency error when a selected path is cold. VM and SQL callbacks suspend while that path loads; they do not hydrate unrelated receipts or turn missing data into an absent key.

Public roots can reuse public typed subtrees; private computations can reuse public or private values. Reads still obey the requested CAS partition. Missing data raises `SharedValueMissingDependencyError` carrying the missing hash, and limits bound nesting, bytes, node visits and container sizes. Full reads and `validateSharedValue` check the complete logical graph; path reads and persistent updates validate only accessed paths. This codec supplies shared storage for logical values; it does not change the kernel's separate state-root and topic-hash definitions.

---

## 2. Scoped Execution, Fuel & Pure WASM (`@chronolog/materializer`)

- **Scoped QuickJS-NG loader:** two-argument `(base, specifier)` resolution. Relative imports stay inside `pkg:<pkgHash>/<path>`, bare imports resolve through the importing package's `dependencies` (so two packages can depend on incompatible versions of a library), and direct `cas:sha256-...` imports are allowed. A package can import only `chronolog:*` builtins named in both `$reducers.runtime.builtins` and its own `builtins`.
- **Decode cache and GC pinning:** modules and manifests are cached per hash, and `TopicKernel.gcRoots()` pins every package active in the replay window so late operations and `materializeAt()` survive GC.
- **One fuel budget:** `GenesisLimits.maxFuel` is part of the signed genesis and is the default budget; a `$reducers` binding may set its own (`fuel`, see [the CRDT contract §3](CRDT_CONTRACT.md)). A single `FuelMeter` per top-level reducer call is charged by QuickJS interrupt ticks, nested `ctx.query()` calls, host bridges (per byte), the JSON transfer meter (bytes of lazily materialized input views and exported results, plus 64 bytes per container, at 32 KiB per unit), metered WASM instructions, and SQLite VM steps and page I/O. Exhaustion is `vm:fuel_exhausted` on every replica at the same point. Exhaustion is uncatchable and atomic. Once the meter is empty it stays empty: the next interrupt tick aborts the VM, catch and finally blocks never run, every host bridge charges before it acts and so cannot act, promise jobs never run, and the sandbox reports `vm:fuel_exhausted` whatever the reducer would have returned. The kernel then rejects the whole operation: no topic state, event or SQL page of any of its updates survives, including updates that had already succeeded. (When the meter empties inside a host bridge, the VM sees an ordinary exception and may run pure bytecode until the next tick, but it can neither act nor change the outcome.) Tests: `quickjs-sandbox.test.ts` "makes fuel exhaustion uncatchable" and `sqlite-cas.test.ts` "keeps an invocation atomic". QuickJS also has a deterministic stack budget (`vm:stack_exhausted`). Only local reads (`local: true`) get a wall-clock watchdog; consensus calls run in a fresh runtime bounded by fuel alone.
- **Pure deterministic WASM (`WasmSandbox`, `chronolog:wasm`):** every module is rewritten once per hash with injected fuel metering, a call-depth cap of 1024, NaN canonicalization, and a required memory maximum (no larger than genesis `maxMemoryBytes`). SIMD, threads, shared or 64-bit memory, exceptions, tail calls, GC and start functions are rejected (`vm:module_rejected`), and imports are limited to `chronolog.{sha256, cas_put, cas_get}`. Modules run as standalone `runtime: 'wasm-pure'` topic reducers or through `invoke()` / `invokeJson()` from JS reducers.
- **Sealing freezes the import map:** a `$seals.reducers` pin covers the topic's binding tag, which includes the full import map. Once any reducer is sealed, upgrade unsealed topics by binding direct `cas:sha256-...` module references in `$reducers.topics`.
- **Derivations (`evaluateDerivation`, `verifyDerivationOutput`):** `quickjs-inline` derivations run inside `QuickJsSandbox` with durable `drvHash -> outputHash` memoization (`createBytesStoreDerivationMemo`); `wasi-cas-v1` derivations run through `createWasiCasRunner`; `chronolog-replay-v1` replays exact signed histories into topic and execution-state checkpoints. Its engine identity binds the generated source/dependency/WASM fingerprint, so changing replay code invalidates old computation memo keys. Builds and checkpoints share computation attestations but retain separate `$builders` and `$admission` trust policies. Builders and auditors publish `chronolog-attestation/v1` receipts (`signBuildAttestation`, `signAuditAttestation`).

---

## 3. Transport, Mirrors & Composition (`@chronolog/peer-session`)

- **One-round-trip subgraph pull (`cas-want`):** a missing package or key-tree root pulls its whole `CasNode.links` subgraph from peers (`cas.collectSubgraph()`). `session.missingCasDependencies()` lists what replay is waiting for.
- **Untrusted HTTP CAS mirrors (`casMirrors`):** missing public nodes can be fetched from read-only mirrors (`GET <mirror>/cas/sha256-<hex>`, or `?subgraph=1` for a CBOR bundle) and are verified on arrival (`putManyVerified()`).
- **Mirror server (`@chronolog/peer-session/mirror`):** `createCasMirrorHandler({ store, ... })` serves `/cas/:hash`, `/derivations/:drvHash`, `/audits/:pkgHash` and `/trees/:treeHash/*path` on any WinterCG runtime. A mirror exposes only the public partition (`createCasAdapterMirrorStore` reads `public` CAS only). Tree files render as web content only for trees allowed by `isServableTree(hash, request)`; any other tree file is an inert sandboxed attachment. Writes need `allowWrites` or `authorizeWrite`, and attestations per subject are bounded (`maxAttestationsPerSubject`, default 64, `MIRROR_ATTESTATION_LIMIT` beyond).
- **Trusted build outputs:** `resolveTrustedBuildOutput()` accepts a mirror's output only when at least the `$builders` threshold of trusted builder signatures agree, so a replica can skip a local build and still verify every byte it pulls.
- **Private application packages:** on `privateLog: true`, `$*` control topics reference only `public` CAS (keeping blind-host parity), while application packages may live in `private` CAS (`privateImports`, `partition: 'private'`).
- **Verified cross-log mounts (`$mounts`, `chronolog/mounts`):** `session.mountLog(name, otherSession)` signs `chronolog/mount/v2` over `{ logId, privateLog, stateRoot, topics, executionState }` and transfers its reachable public CAS. A private source is projected to its public controls and public execution root. `ctx.mountQuery` uses the mounted log's identity, topics and execution state, never the caller's receipts or private CAS. A public source can expose public application topics as well as controls.
- **Attested governance (`$builders`, `chronolog/builders`):** `attestedReducers` gates reducer upgrades on M-of-N reproducible-build attestations, auditor approval, or approval in a mounted registry (`requireMountApproval`).

---

## 4. Developer Tooling & Registry (`@chronolog/pack`)

- **`packReducers()` and `packNpmTarball()`:** deterministic esbuild bundling of TypeScript/JS and npm/JSR packages (ESM, tree-shaken), the static determinism linter (`lintDeterminism`), minimal `builtins` detection (`detectRequiredBuiltins`), `chronolog-pkg/v1` + `chronolog-drv/v1` output, and `chronolog.lock.json` lockfiles. The result plugs into `createLogGenesis({ bundle })` or `session.installPackage(...)`. See the [package README](../packages/pack/README.md).
- **Registry log (`createRegistryGenesis` + `RegistryClient`):** an ordinary Chronolog log running `chronolog/registry` (SQLite + FTS5 search, releases, signed build and audit attestations) for public or organization-private package discovery and verified installation.
