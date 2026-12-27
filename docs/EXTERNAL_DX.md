# Building on Chronolog (External Developer Guide)

This guide covers building applications, reducers, blind hosts, and custom sovereign-log stacks **outside** the Chronolog monorepo using published npm packages—no native C/C++ builds (`node-gyp`), Node.js >= 24.5, browsers, and Cloudflare Workers.

---

## 1. Quickstart with the `chronolog` CLI

Use matching builds of `@chronolog/pack` and `@chronolog/peer-session`. The
commands below assume the registry supplies the unified log API. For a
checkout using pinned tarballs, use its matching CLI and runtime instead
of replacing the pins with registry versions.

```sh
npx --package @chronolog/pack chronolog init my-app --template counter
cd my-app
npm install
npm run check
npm test
npm start
```

What `chronolog init` generates:
- `tsconfig.json` pre-wired with `"types": ["@chronolog/pack/reducer-env"]` so TypeScript recognizes `chronolog:sqlite`, `chronolog:crypto`, `chronolog:cas`, `chronolog:wasm`, and every pinned `chronolog/*` standard module.
- `chronolog.config.json` declaring reducer entries, lockfile (`chronolog.lock.json`), and the generated bundle path (`src/generated/reducers.bundle.mjs`).
- `src/reducers/main.ts` — a typed deterministic reducer.
- `test/app.test.mjs` checks offline submission and retry with the same operation ID. The separate multi-peer harness is shown below.

### CLI commands (`@chronolog/pack`)

| Command | Purpose |
| --- | --- |
| `chronolog init [dir] [--template counter\|sql\|private\|worker]` | Scaffold a standalone TypeScript Chronolog app (or WinterCG / Cloudflare Worker blind-host CAS mirror with `--template worker`). |
| `chronolog pack [alias=path ...] [--out file.mjs\|file.json] [--lockfile chronolog.lock.json] [--watch]` | Deterministically bundle TS/JS reducers + npm dependencies with hash-pinned `esbuild-wasm`, lint for non-determinism, detect minimal `chronolog:*` capabilities, emit `chronolog-pkg/v1` + `chronolog-drv/v2` + matching `.d.ts`. Pass `--watch` for live rebuilds. |
| `chronolog check [alias=path ...]` | CI-friendly determinism lint, capability check, and build/property verification without writing files. |
| `chronolog verify [alias=path ...] [--lockfile chronolog.lock.json]` | Independently re-derive every `chronolog-drv/v2` build via `createPinnedBuildRunner()`, assert lockfile parity, and run Tier-0 property checks. |
| `chronolog plan-upgrade --current bindings.json [--bundle bundle.json] [--include-std]` | Compare a log's binding pins (an exported `app.session.bindings()` array) with the packed bundle, reporting changed imports and affected topics. |
| `chronolog pack-npm <tarball.tgz> [--integrity sri] [--out file.mjs]` | Ingest an npm or JSR tarball directly into CAS as a deterministic `chronolog-pkg/v1` package. |
| `chronolog inspect <file> [--log-id <hex>] [--op <opId>] [--json]` | Inspect a `chronolog.lock.json`, `chronolog-bundle/v1` JSON, snapshot header, encoded `LogGenesis`, or local Node SQLite device file. |

---

## 2. Writing typed reducers in TypeScript

The counter template supplies the reducer type declarations through
`@chronolog/pack/reducer-env`. In `src/reducers/main.ts`, use
`defineReducer` from `chronolog/reducer`. Its command handlers return
the next state. For example, the increment handler converts the validated
`args.delta` to a number, adds it to `state.count` and records `tx.author`.
Keep the command and query names aligned with `defineApplication` in
`src/app.mjs`.

`npm run pack` produces the lockfile and the module under `src/generated/`.
The scaffold creates an in-memory log, stores the verified bundle nodes,
seeds the standard modules, binds `app/main` to topic `app` and returns
a bound application. Save this consumer as `src/example.mjs` and run
`node src/example.mjs` after packing.

```js
import assert from 'node:assert/strict'
import { createApp } from './app.mjs'

const app = await createApp()
try {
  const operation = await app.command('increment', { delta: 3 }, { operationId: 'count.1' })
  const receipt = await operation.materialized()
  assert.equal(receipt.outcome, 'accepted', receipt.rejectionCode)
  const { value } = await app.query('summary', {})
  assert.equal(value.count, 3)
} finally {
  await app.close()
}
```

For a durable app, keep the identity, log ID and store across opens.
After opening an existing log, await `caughtUp()` on the underlying
`LogApplicationSession` before making decisions that depend on remote
history. A page that shows what is there at once reads `status.arriving`: in a view
the domains it names are empty until their data is here. A `query`, a `simulate` and a
write's `materialized()` wait for the checkpoint that is bringing it. See [log templates](TEMPLATES.md) for installing and updating bindings.

---

## 3. Bringing in npm packages

- **Host application (UI, server, worker):** Use any normal npm package. `@chronolog/peer-session/browser` stays passive (no QuickJS/SQLite/storage eagerly loaded), and `@chronolog/peer-session/workerd-plugin` wires WASM modules for Cloudflare Workers.
- **Inside deterministic reducers:** Import pure functional ESM/TS packages from `node_modules` directly inside your reducer files and run `chronolog pack` (or `packReducers()`).
  - `packReducers()` tree-shakes dependencies with hash-pinned `esbuild-wasm@0.28.2` over a virtual file system, producing byte-identical `chronolog-pkg/v1` + `chronolog-drv/v2` outputs on every machine.
  - The static determinism linter rejects wall-clock `Date`, `Math.random`, `crypto.getRandomValues`, `Intl`, `performance.now`, timers, `fetch`, `node:*`, and `async reduce`. Libraries that do pure math, parsing, schema validation, or state transitions work cleanly; libraries that touch ambient host I/O or clocks do not.
  - For pinning an external package tarball directly into CAS with SRI verification, use `chronolog pack-npm <tarball.tgz> --integrity sha512-...` or `packNpmTarball()`.

---

## 4. Testing reducers and multi-peer convergence

Use `createLogSessionTest` to check a domain program on two peers. This
fixture supplies the function directly. The generated counter test above
exercises the packed reducer separately.

```js
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createLogSessionTest } from '@chronolog/peer-session/testing'

const hash = createHash('sha256').update('test/counter/v1').digest('hex')
const counter = {
  hash,
  reduce(state, command, input) {
    if (command !== 'add') throw new Error('unknown command')
    return { state: state + input }
  },
}
const t = await createLogSessionTest({
  peers: ['alice', 'bob'],
  programs: [counter],
  bindings: [{ topic: 'counter', programHash: hash, initialState: 0 }],
})
await t.command({ topic: 'counter', command: 'add', input: 3, as: 'alice' })
await t.syncAll()
assert.equal(t.assertConverged('counter'), 3)
```

---

## 5. Package catalog: umbrella vs à la carte

Every package below is built as a standalone, zero-native-build ESM package with self-contained TypeScript declarations and provenance attestations. Install `@chronolog/peer-session` for the full runtime, or cherry-pick individual sovereign building blocks when adapting Chronolog à la carte:

| Package | Portable (Browser / Edge) | Role |
| --- | --- | --- |
| `@chronolog/peer-session` | Yes (subpaths split Node vs Browser/Workers) | Full session runtime, key groups, HTTP/WebRTC sync, browser tab owners, blind-host kernel (`./kernel`), CAS mirror (`./mirror`), consumer test harness (`./testing`), reducer types (`./reducer-types`, `./reducer-env`). |
| `@chronolog/pack` | Node >= 24.5 | `chronolog` CLI, deterministic `esbuild-wasm` reducer packer, determinism linter, npm/JSR tarball ingester, bundle emitters, ambient reducer TS types (`./reducer-env`). |
| `@chronolog/protocol` | Yes | Deterministic CBOR, ML-DSA-65 signing/verification, canonical JSON, claims, and effect identities. |
| `@chronolog/crypto` | Yes | Pure post-quantum ML-KEM-768 HPKE, epoch AEAD, and Shamir secret sharing (`./shamir`). |
| `@chronolog/records` | Yes (`./native` is Node) | Merkle-DAG `ContentAddressedStore`, `MemoryBytesStore`, `NativeBytesStore` (`node:sqlite`), `IndexedDbBytesStore`, CAS maps/blobs/trees/packages, framed channels. |
| `@chronolog/prolly` | Yes | History-independent Prolly Merkle search trees with O(Δ) diffs and compact inclusion/absence proofs (`./proof`). |
| `@chronolog/datalog` | Yes | The [rule language](DATALOG_SPEC.md) that rights are written in, and its incremental engine. |
| `@chronolog/kernel` | Yes | The page-log domain fold (`DomainFoldEngine`), sovereign 3-layer fuel, compute pool, and content-intrinsic Negentropy reconciliation. |
| `chronolog-db` | Yes | Deterministic Merkle-paged SQLite + FTS5 + `sqlite-vec` WebAssembly database over CAS. |
| `@chronolog/materializer` | Yes | `QuickJsSandbox`, `WasmSandbox`, reducer hosts, `DerivationTable`, standard modules, and derivation evaluator for custom runtimes. Ships the Raft (`raft-rs`) and BFT (Malachite) step reactor as `./engine.wasm`, read and compiled only by `createWasiProtocolEngine` (`./protocol-wasi`). |
| `@chronolog/derivations` | Yes | Verifiable derivation claims, challenges, sanctions, and clean-fork SQLite-CAS reconstruction. |

---

## 6. Adapting core functionality à la carte

- **Storage** — Pass a `BytesStore` to `LogApplicationSession.open`. A `MemoryBytesStore` only lasts for this process.
- **Transport** — Expose a `LogService` with `createLogServiceHandler` and use `connectLogService` from `@chronolog/peer-session/mirror` for the remote host. See the [session guide](../packages/peer-session/README.md).
- **Custom governance:** a page log's permissions are a Datalog rule set (`authority_rules`) it may replace, and standard programs (`chronolog/builders`, `chronolog/publications`, ...) are pinned on-log modules, not hardcoded rules. Bind your own, and freeze selected rules permanently with `seal` facts ([templates](TEMPLATES.md#freeze-a-binding)). Who decides about the log, by what rule and with what notice is its `quorum`, and a program of its own can count ([How a proposal is decided](AUTHORITY_MODEL.md#how-a-proposal-is-decided)).
- **Mirrors** — Use `createCasMirrorHandler` from `@chronolog/peer-session/mirror` for public content. Restrict which release trees it can serve. Keep private group keys on authorized devices.
- **Custom runtime without `LogApplicationSession`:** Install `@chronolog/materializer`, `@chronolog/records`, and `chronolog-db` (or `@chronolog/prolly` + `@chronolog/datalog` + `@chronolog/kernel`) directly and wire your own session shell over `DomainFoldEngine` (`@chronolog/kernel`) or `LogService`.
