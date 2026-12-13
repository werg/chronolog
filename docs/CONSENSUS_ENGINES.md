# Optional synchronous consensus engines

`@chronolog/consensus-engines` contains one pinned Rust WebAssembly reactor with the actual
`raft-rs` and Malachite cores. It is an asset-only package. Ordinary eventual-consistency sessions
load no engine, driver or consensus journal.

The core ABI is a synchronous step machine. A command returns a result or an explicit numbered
effect; the host resolves that effect and resumes the same machine. Persistence, authentication,
proposal availability and checkpoint acceptance are explicit effects. The machine cannot consume
a new command while an effect remains unresolved. Native JSONL is a thin process adapter around
the same machine. The WASI reactor has no stdin loop, Asyncify transform or continuation stack.
It retains only the small explicit WASI imports declared by its platform adapter.

## Files and identity

The package exports `./engine.wasm`, `./raft.manifest.json` and `./bft.manifest.json`. Both manifests
name the same reactor bytes and their own protocol profile/core. The manifest commits the step
wire version and permitted native/portable artifact hashes. A new artifact set changes engine
identity and must be selected by an on-log contract; a host resolver cannot silently substitute it.

The factory verifies selected bytes before compilation. Driver safety storage is independent of
rewindable application state. Its strict journal appends structural state deltas, checkpoints at a
bounded interval and batches completed signatures. It does not fsync once per outbound recipient
or rewrite cumulative application history on each vote. Ownership fences reject obsolete writers.

## Attach to an ordinary session

```js
import { readFile } from 'node:fs/promises'
import { createWasiProtocolEngine, attachConsensusDriver } from '@chronolog/peer-session/consensus'

const bytes = await readFile(new URL(import.meta.resolve('@chronolog/consensus-engines/engine.wasm')))
const manifest = JSON.parse(await readFile(
  new URL(import.meta.resolve('@chronolog/consensus-engines/raft.manifest.json')), 'utf8'))
const engine = createWasiProtocolEngine({ bytes, manifest })

// The session's authenticated contract already names engine.id and this committee.
const driver = await attachConsensusDriver(session, {
  engine, signingKey, store: safetyStore, owner: 'validator-process',
  expectedFence: 0, create: true,
})
```

`create: true` and fence zero are for first creation. Reopening claims the observed durable fence;
stale processes cannot continue signing. Hosts provide scheduling and message transport using
the driver's explicit transport operations. Ordinary Chronolog replication carries the resulting
admission evidence and public CAS deltas. The driver has no separate application storage or query
executor. Session closure also closes its attached driver.

A browser serves the same engine/manifests at deployment-controlled URLs. The reactor works with
asynchronous IndexedDB persistence through its explicit effects and requires no SharedArrayBuffer.
The native entrypoint provides `createNativeProtocolEngine` for the same driver. A volatile store
is useful for tests; recovery guarantees require a genuinely durable atomic storage backend.

## Authority, recovery and reads

The active on-log contract owns committee, threshold, fault assumptions, profile and exact engine
identity. The generic settlement verifier remains protocol-agnostic. A committee member obtains
and validates receipt inputs through `session.admission.validateSettlement`; blind members can
order encrypted envelopes without decrypting application state.

Completed core decisions produce signature shares over the same normal settlement statement.
The assembled evidence is submitted through `session.admission.submitEvidence`. Epoch readiness,
old-signing closure and terminal delivery use the driver's durable journal, while the certified
successor remains an ordinary on-log settlement transition.

Fresh Raft reads use ReadIndex and the applied settlement watermark. Fresh BFT reads use an
ordered invocation-bound challenge. Both return a retained session prefix capture; unavailable
inputs, unsupported prefix semantics or absent quorum stay explicit. `session.readView()` remains
the independent local read API. See [settlement semantics](FINALITY.md#input-settlement-in-applicationsession).

## Build and qualification

Run `node tools/build-protocol-wasm.mjs` with the pinned Rust toolchain, WASI target and locked
Binaryen dependency. The reactor is built for size and optimized without Asyncify. Generated
manifests record actual native and portable artifact hashes. `pnpm test:protocols` exercises the
Rust safety cores, step ABI and attached session integration. `pnpm test:browser-consensus` runs
actual browser/IndexedDB creation and restart qualification and records exact bundled input hashes.

`pnpm package:consensus-engines` packages a committed checkpoint with source/tree identities,
input/artifact hashes and locked Cargo dependency notices. A diagnostic `--allow-dirty` archive
is labeled dirty and is not a downstream release input. The asset archive remains separate from
the SDK so ordinary eventual installations do not acquire optional engine binaries.

Stateright explores production adapter behavior and persistence/event schedules. It is a
verification tool, not the consensus implementation. The actual agreement cores remain
`raft-rs` and Malachite. [Protocol details and model scope](../protocols/README.md).
