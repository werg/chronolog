# Building on Chronolog (External Developer Guide)

This guide covers building applications, reducers, blind hosts, and custom sovereign-log stacks **outside** the Chronolog monorepo using published npm packages—no native C/C++ builds (`node-gyp`), Node.js >= 22.15, browsers, and Cloudflare Workers.

---

## 1. Quickstart with the `chronolog` CLI

Install the runtime and developer CLI (or scaffold a new project directly):

```sh
npm install @chronolog/peer-session
npm install -D @chronolog/pack
npx chronolog init my-app --template counter   # or --template sql | --template private | --template worker
cd my-app
npm install
npm run check
npm test
```

What `chronolog init` generates:
- `tsconfig.json` pre-wired with `"types": ["@chronolog/pack/reducer-env"]` so TypeScript recognizes `chronolog:sqlite`, `chronolog:crypto`, `chronolog:cas`, `chronolog:wasm`, and every pinned `chronolog/*` standard module.
- `chronolog.config.json` declaring reducer entries, lockfile (`chronolog.lock.json`), and the generated bundle path (`src/generated/reducers.bundle.mjs`).
- `src/reducers/main.ts` — a typed deterministic reducer.
- `test/app.test.mjs` — offline multi-peer convergence and replay-determinism tests using `@chronolog/peer-session/testing`.

### CLI commands (`@chronolog/pack`)

| Command | Purpose |
| --- | --- |
| `chronolog init [dir] [--template counter\|sql\|private\|worker]` | Scaffold a standalone TypeScript Chronolog app (or WinterCG / Cloudflare Worker blind-host CAS mirror with `--template worker`). |
| `chronolog pack [alias=path ...] [--out file.mjs\|file.json] [--lockfile chronolog.lock.json] [--watch]` | Deterministically bundle TS/JS reducers + npm dependencies with hash-pinned `esbuild-wasm`, lint for non-determinism, detect minimal `chronolog:*` capabilities, emit `chronolog-pkg/v1` + `chronolog-drv/v2` + matching `.d.ts`. Pass `--watch` for live rebuilds. |
| `chronolog check [alias=path ...]` | CI-friendly determinism lint, capability check, and build/property verification without writing files. |
| `chronolog verify [alias=path ...] [--lockfile chronolog.lock.json]` | Independently re-derive every `chronolog-drv/v2` build via `createPinnedBuildRunner()`, assert lockfile parity, and run Tier-0 property checks. |
| `chronolog plan-upgrade --current reducers.json [--bundle bundle.json] [--seals seals.json] [--include-std]` | Compute a minimal `$reducers` upgrade plan via `planReducerSync()`, reporting changed imports/topics and seal blockers. |
| `chronolog pack-npm <tarball.tgz> [--integrity sri] [--out file.mjs]` | Ingest an npm or JSR tarball directly into CAS as a deterministic `chronolog-pkg/v1` package. |
| `chronolog inspect <file> [--log-id <hex>] [--op <opId>] [--json]` | Inspect a `chronolog.lock.json`, `chronolog-bundle/v1` JSON, snapshot header, encoded `LogGenesis`, or local Node SQLite device file. |

---

## 2. Writing typed reducers in TypeScript

Both `@chronolog/pack` and `@chronolog/peer-session` ship ambient module declarations (`./reducer-env`) and portable reducer types (`./reducer-types`).

Add to `tsconfig.json`:

```json
{
  "compilerOptions": {
    "types": ["@chronolog/pack/reducer-env"]
  }
}
```

Or add a triple-slash reference at the top of a reducer file:

```ts
/// <reference types="@chronolog/pack/reducer-env" />
import { sha256 } from 'chronolog:crypto'
import { typedReducer } from '@chronolog/peer-session/reducer-types'

interface NoteState {
  readonly items: readonly { readonly id: string; readonly text: string }[]
}

export default typedReducer<NoteState, { readonly text: string }>({
  reduce(state, tx, ctx) {
    if (!ctx.can('writer')) ctx.reject('writer_required')
    const items = state?.items ?? []
    const id = sha256(`${tx.opId}:${tx.authorTimestampMs}`).slice(0, 16)
    return { ok: true, state: { items: [...items, { id, text: tx.payload.text }] } }
  },
  query(state) {
    return state?.items ?? []
  },
})
```

When you run `chronolog pack`, it emits a universal (Node / Browser / Cloudflare Workers) ES module (`reducers.bundle.mjs` + `reducers.bundle.d.ts`) that you pass directly to `createLogGenesis`:

```ts
import { createLogGenesis } from '@chronolog/peer-session'
import { bundle } from './generated/reducers.bundle.mjs'

const created = await createLogGenesis({
  creator,
  bundle,
  topics: { notes: { module: 'app/notes' } },
})
```

---

## 3. Bringing in npm packages

- **Host application (UI, server, worker):** Use any normal npm package. `@chronolog/peer-session/browser` stays passive (no QuickJS/SQLite/storage eagerly loaded), and `@chronolog/peer-session/workerd-plugin` wires WASM modules for Cloudflare Workers.
- **Inside deterministic reducers:** Import pure functional ESM/TS packages from `node_modules` directly inside your reducer files and run `chronolog pack` (or `packReducers()`).
  - `packReducers()` tree-shakes dependencies with hash-pinned `esbuild-wasm@0.28.2` over a virtual file system, producing byte-identical `chronolog-pkg/v1` + `chronolog-drv/v2` outputs on every machine.
  - The static determinism linter rejects wall-clock `Date`, `Math.random`, `crypto.getRandomValues`, `Intl`, `performance.now`, timers, `fetch`, `node:*`, and `async reduce`. Libraries that do pure math, parsing, schema validation, or state transitions work cleanly; libraries that touch ambient host I/O or clocks do not.
  - For pinning an external package tarball directly into CAS with SRI verification, use `chronolog pack-npm <tarball.tgz> --integrity sha512-...` or `packNpmTarball()`.

---

## 4. Testing reducers and multi-peer convergence

`@chronolog/peer-session/testing` provides a zero-boilerplate, browser- and Node-compatible harness for testing reducers, SQL topics, private logs, offline edits, and late-arrival rewinds:

```ts
import assert from 'node:assert/strict'
import { createReducerTest, testReplayDeterminism } from '@chronolog/peer-session/testing'
import { bundle } from '../src/generated/reducers.bundle.mjs'

const t = await createReducerTest({
  bundle,
  peers: ['alice', 'bob'],
  privateLog: true,
})
try {
  await t.command('increment', { delta: 10 }, { as: 'alice', timestampMs: 10 })
  await t.command('decrement', { delta: 4 }, { as: 'bob', timestampMs: 20 })
  await t.syncAll()
  const converged = await t.assertConverged({ query: 'summary', arguments: {} })
  assert.equal(converged.value.count, 6)
} finally {
  await t.close()
}

// Verify forward vs reversed arrival orders yield the exact same stateRoot
await testReplayDeterminism({
  bundle,
  steps: [
    { peer: 'alice', input: { command: 'increment', arguments: { delta: 5 } }, timestampMs: 100 },
    { peer: 'bob', input: { command: 'decrement', arguments: { delta: 2 } }, timestampMs: 200 },
  ],
})
```

For multi-topic logs, use `createTestLog({ peers, bundle, topics })` with `submit()`, `sync(from, to)`, `syncAll()`, and `assertConverged()`. For the unified `LogService` / `LogSession` API (Datalog authority presets, Prolly proofs, encrypted private domains, ML-KEM-768 lockboxes), use `createLogSessionTest({ peers, programs, bindings })`.

---

## 5. Package catalog: umbrella vs à la carte

Every package below is built as a standalone, zero-native-build ESM package with self-contained TypeScript declarations and provenance attestations. Install `@chronolog/peer-session` for the full runtime, or cherry-pick individual sovereign building blocks when adapting Chronolog à la carte:

| Package | Portable (Browser / Edge) | Role |
| --- | --- | --- |
| `@chronolog/peer-session` | Yes (subpaths split Node vs Browser/Workers) | Full session runtime, key groups, HTTP/WebRTC/WebSocket/Iroh sync, browser tab owners, blind-host kernel (`./kernel`), CAS mirror (`./mirror`), consumer test harness (`./testing`), reducer types (`./reducer-types`, `./reducer-env`). |
| `@chronolog/pack` | Node >= 22.15 | `chronolog` CLI, deterministic `esbuild-wasm` reducer packer, determinism linter, npm/JSR tarball ingester, bundle emitters, ambient reducer TS types (`./reducer-env`). |
| `@chronolog/authority` | Yes | Signed records, application descriptions, admission-evidence verification, Datalog authority, Prolly trees, and kernel codecs without QuickJS or SQLite. |
| `@chronolog/signals` | Yes | Standalone signed, expiring live messages with zero database or finality coupling. |
| `@chronolog/protocol` | Yes | Deterministic CBOR, ML-DSA-65 signing/verification, wire codecs for genesis, operations, encrypted envelopes, and claims. |
| `@chronolog/crypto` | Yes | Pure post-quantum ML-KEM-768 HPKE, epoch AEAD, Key-Tagged TreeKEM, Shamir secret sharing, and outbox sealing. |
| `@chronolog/records` | Yes (`./native` is Node) | Merkle-DAG `ContentAddressedStore`, `MemoryBytesStore`, `NativeBytesStore` (`node:sqlite`), `IndexedDbBytesStore`, CAS maps/blobs/trees/packages, framed channels. |
| `@chronolog/prolly` | Yes | History-independent Prolly Merkle search trees with O(Δ) diffs and compact inclusion/absence proofs (`./proof`). |
| `@chronolog/datalog` | Yes | Biscuit-style stratifiable Datalog authority, SQL/DBSP evaluator, all 7 presets, and zero-import `authority-jet.wasm`. |
| `@chronolog/kernel` | Yes | Height-stratified settlement clocks, sovereign 3-layer fuel, content-intrinsic Negentropy reconciliation, PQ-MLS, and `rich-doc.wasm`. |
| `chronolog-db` | Yes | Deterministic Merkle-paged SQLite + FTS5 + `sqlite-vec` WebAssembly database over CAS. |
| `@chronolog/materializer` | Yes | Standalone `TopicKernel`, `QuickJsSandbox`, `WasmSandbox`, standard modules, and derivation evaluator for custom runtimes. |
| `@chronolog/derivations` | Yes | Verifiable derivation claims, challenges, sanctions, and clean-fork SQLite-CAS reconstruction. |
| `@chronolog/consensus-engines` | WASM (WASI) | Optional pinned Rust Raft (`raft-rs`) and BFT (`Malachite`) step-engine WebAssembly binaries and manifests. |

---

## 6. Adapting core functionality à la carte

- **Custom storage:** Implement `BytesStore` (`@chronolog/records`) and pass it into `openApplicationDevice({ store })` or `new ContentAddressedStore({ store })`.
- **Custom transport:** Implement `FramedPeerConnection` or exchange facts directly with `session.exportFacts()` / `session.mergeFacts()`, or back an HTTP sync server with `createHttpSyncHandler({ store })` over any `BlindSyncStore`.
- **Custom governance & admission:** Standard control modules (`chronolog/admission`, `chronolog/seals`, `chronolog/groups`, `chronolog/builders`) are pinned on-log modules, not hardcoded rules. Override them at genesis, seal selected rules permanently with `$seals`, or plug in custom `order-key` / `append-only` / `derive` interpretation programs.
- **Zero-key blind hosting & mirrors:** Use `@chronolog/peer-session/kernel` (`openBlindHostControl`) and `@chronolog/peer-session/mirror` (`createCasMirrorHandler`) on Cloudflare Workers, Deno, Bun, or Node without ever touching application decryption keys.
- **Custom runtime without `ApplicationSession`:** Install `@chronolog/materializer`, `@chronolog/records`, and `chronolog-db` (or `@chronolog/prolly` + `@chronolog/datalog` + `@chronolog/kernel`) directly and wire your own session shell over `TopicKernel` or `LogService`.
