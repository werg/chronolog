# Deterministic WASI processes

`createWasiProcessRunner()` runs a bounded Wasm command as a standard `chronolog-drv/v2` derivation. It returns content-addressed artifacts that another peer can independently reproduce through `evaluateDerivation()` or `verifyDerivationOutput()`. A reducer can run the same command through `chronolog:derive`, using the log's existing execution claims and committing its result as part of the invoking fact. The runner itself does not create an operating-system process or dispatch effects.

## Commands inside reducers

`putWasiProcessDescriptor()` stores a `chronolog-wasi-process-descriptor/v1` grant:
one exact program and its fixed limits. Bind its reference in the topic's
`config.derive.descriptors`, just as for a machine descriptor. There is one
`DerivationTable`, claim policy and verification boundary for both profiles.

```ts
import { casRef, putBlobDag } from '@chronolog/records'
import { putWasiProcessDescriptor } from '@chronolog/materializer'

const code = await putBlobDag(cas, wasmBytes, 'public')
const descriptor = await putWasiProcessDescriptor(cas, {
  format: 'chronolog-wasi-process-descriptor/v1',
  profile: 'wasi-proc-v2',
  program: casRef(code.hash),
  maxMemoryBytes: 64 * 1024 * 1024,
  maxFuel: 10_000_000,
})
// Binding config: { derive: { descriptors: [descriptor] } }
```

The reducer captures its invocation and uses the returned result directly:

```js
import { derive } from 'chronolog:derive'
import { put } from 'chronolog:cas'

export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.text)
    const result = derive({
      fn: ctx.config.derive.descriptors[0],
      inputs: {
        inputs: { stdin },
        params: {
          args: ['tool'], env: {}, intentId: tx.opId,
          authorTimestampMs: tx.authorTimestampMs, pageRoots: [],
        },
      },
      context: null,
    })
    if (result.rejected) return { ok: false, code: result.rejected }
    return { ok: true, state: { result } }
  },
  query(state) { return state }
}
```

`inputs` contains exactly `inputs` (a named CAS-reference map) and `params`
(the complete parameters specified below). A program, fuel ceiling, memory
limit, native jet or metering override cannot be supplied by the invocation.
The descriptor's program reference is an exact graph link, so keeping the
descriptor keeps its code. Inputs created with `chronolog:cas.put` remain
available when the sandbox suspends to resolve the derivation and retries.

The answer has the result-node fields below, plus `resultRef` and
`derivationRef`: the ordinary process result and its independently executable
`chronolog-drv/v2` computation. Streams and files remain standard CAS artifacts;
the bridge does not add another file encoding. Reading the answer grants the
reducer access to its referenced output graph under the existing content rule.

Reducer requests require canonical UTF-8 text in the arguments, environment,
intent ID, input names and page slots. An isolated UTF-16 surrogate produces
`wasi:invalid_input` before the invocation is stored. The complete reducer
answer, including both references and every committed page handle, must fit
the bridge's 65,536-byte canonical JSON limit. An oversized answer produces
`wasi:output_limit` before any guest artifacts are published. Standalone
derivations return a result reference and retain their existing CAS bounds.

This profile conservatively records the complete supplied `context` as its
read set. A claim is reusable only when that context is canonically equal; use
`null` when the entire input cut already appears in `inputs`. The actual
execution runtime, `wasi-proc-v2`, is recorded on the execution claim. A claim
tagged for another runtime is ineligible, and so is a claim that names no
runtime (as Chronolog wrote before b8781dde).

The recorded context wrapper has its own bounded allowance, so every context
accepted by the request boundary can also be stored and claimed. Oversized or
overly deep claimed read sets are ineligible evidence; an executing replica
falls back to the canonical runner. `DerivationTable.verifyRequest(request)`
independently verifies one granted request without executing unrelated cached
claims, which lets a finite continuation consumer bound its verification work.

Attested authoring decodes the canonical fact before preflight and keeps that
preflight and the final local fold under one domain lock. Different domains can
still progress concurrently: their claim collectors and cached program instances
are separate, even when they bind identical code and configuration. Private
bindings retain their own refusal boundary in either binding order.

Use `tx.opId` for derivation inputs that identify an attested write. Adding an
execution claim changes `tx.factId`. The author checks the requests again on the
final signed bytes, using memoized answers for unchanged requests. If an input,
read set or output changes, submission fails with `ATTESTATION_REQUEST_CHANGED`
before the write enters local state or the outbox. Its operation ID remains
available. Concurrent simulations cannot contribute claims to the write.
An attesting replica retains independently executed answers for ordinary
publication if preflight fails. A matching same-fact claim suppresses duplicates.

The reducer bridge checks the complete return value, including page handles and
both result references, against its 65,536-byte canonical JSON limit before it
publishes guest artifacts. It rejects unpaired UTF-16 surrogates in invocation
text as `wasi:invalid_input`. A single valid CAS node can travel alone even if
it exceeds the 2 MiB multi-node batch target. The default HTTP body limit for
`putContent` is 6 MiB to allow for base64 and the signed envelope. An explicit
deployment limit still applies.

Execution uses the canonical runner with its bounded compilation cache and a
fresh instance per call. Stable guest failures return `{ rejected }`, including
`wasi:fuel_exhausted`, `wasi:stack_exhausted`, `wasi:trap`,
`wasi:module_rejected`, `wasi:invalid_input`, `wasi:input_limit`,
`wasi:output_limit` and `wasi:host_limit`. They produce no process result and
publish no guest page writes. Missing input content, failed storage, unavailable
execution support and a host's refusal to grow memory below its bound interrupt
the fold; they never become successful output or deterministic guest refusal.
Malformed canonical blob, file-tree and page-graph inputs return `wasi:invalid_input`.
Invalid source Wasm, unsupported imports and mismatched parameter or result
types return `wasi:module_rejected`. Each occurrence of a function import is
checked against the profile, including unused imports. A host supplying only
a precompiled module must validate its source with `compileWasiProcessModule`
at build time and bind the module to that source's hash.

A guest trap while initializing an active segment returns `wasi:trap`, as does
an out-of-bounds guest buffer. Both `fd_read` and `fd_pread` snapshot the
vector table before copying data, so a read that overwrites a later descriptor
still uses its original destination and length. Engine failures while compiling
or linking validated code and host allocation failures leave the request
available for retry.

The existing execute, trust and claims-only policies apply unchanged. Before a
final read (`queryFinal`, so an effect) leaves a trusting replica, it runs the
claimed answers itself by default; a checkpoint takes them as claimed unless
`modules.derive.verify` says otherwise ([lazy replicas](#lazy-replicas)).
Private-domain derivations are refused until their outputs can be
sealed. This integration is a bounded WASI command as a native reducer operation;
it does not admit the experimental native Linux continuation profile.

## Lazy replicas

A trusting replica (`modules.derive.policy.mode: 'trust'`) pays for what its user looks at or
acts on:

- `deferUnclaimedMs` is the grace for a late claim. A step of another device's fact that nobody
  has claimed yet stays unexecuted that long. Meanwhile the domain's fold stops before that fact:
  `interruptedFolds` reports it with reason `derivation-pending` and the derivation hash, and
  `pendingDerivations(domain)` lists it. The reducer never sees it, the fact has no outcome yet and
  the domain shows what came before it. The fold goes on from that fact, never again from the
  start, when a claim for the step arrives, when the grace passes (checked on sync), when this
  device writes to or simulates on the domain (its own write runs the pending steps first and
  claims nothing computed on a fold that still waits), on `resolvePending(domain)`, or before a
  release. Omitted, a step runs at once; `Infinity` runs it only on need. It never applies to this
  device's own facts, to continuations or to a `claims-only` replica.
- `verify` picks the claimed answers a replica runs itself before a final read or a checkpoint
  leaves it: `'never'`, `'always'` or `{ sample: n, seed? }` (about one in `n`, a fixed pick per
  seed, by default the replica's key, and derivation), or `{ default, domains, topics }` with the
  most specific winning; topics bound to one program share the strictest of their policies.
  Unset, a final read runs every claimed answer (an effect is irreversible) and a checkpoint none.
  A contradicted answer is reported and folds the domain again. Display never waits on it.
- A query that reaches for a content node the replica lacks (a public checkpoint carries
  references only) fetches that node and a bounded window of its siblings, then reads again.
  Every content request of a session goes through one path that asks for each node once, however
  many folds, queries and reads want it at the same time (`requestContent`).

A resumed process still loads its whole memory image before it runs. Wasm has no page faults, so
hydrating pages as a run touches them needs a compiled residency check; [lazy process
memory](LAZY_MEMORY.md) compares the ways to do it and recommends one. The fetch itself is shared
and bounded as above.

## Descriptor and execution

```ts
import { utf8 } from '@chronolog/canonical'
import { casRef, putBlobDag, putDerivationNode, putTreeDag } from '@chronolog/records'
import {
  createWasiProcessRunner,
  evaluateDerivation,
  readWasiProcessResultNode,
  verifyDerivationOutput,
} from '@chronolog/materializer'

// cas and wasmBytes belong to the caller's captured input/publication scope.
const code = await putBlobDag(cas, wasmBytes, 'public')
const files = await putTreeDag(cas, { 'work/input.txt': 'hello' }, 'public')
const stdin = await putBlobDag(cas, utf8('input stream'), 'public')
const derivation = await putDerivationNode(cas, {
  format: 'chronolog-drv/v2',
  profile: 'wasi-proc-v2',
  fn: casRef(code.hash),
  inputs: [
    { name: 'files', ref: files.ref },
    { name: 'stdin', ref: casRef(stdin.hash) },
  ],
  params: {
    args: ['tool', 'work/input.txt'],
    env: { LANG: 'C' },
    intentId: 'logical-request-42',
    authorTimestampMs: 1_700_000_000_000,
    pageRoots: [],
  },
  limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000 },
  verifiable: true,
}, 'public')

// Reuse this runner instance to reuse its bounded compiled-module cache.
const runners = { 'wasi-proc-v2': { '*': createWasiProcessRunner() } }
const evaluation = await evaluateDerivation({
  cas, drvRefOrHash: derivation.ref, runners,
})
const result = await readWasiProcessResultNode(cas, evaluation.outputRef)

// A peer checks a claimed output through independent canonical execution.
const check = await verifyDerivationOutput({
  cas, drvRefOrHash: derivation.ref,
  expectedOutputRef: evaluation.outputRef, runners,
})
if (!check.valid) throw new Error('process result mismatch')
```

The direct evaluator needs no QuickJS sandbox for this profile. Supply the profile-scoped `runners` registry to the evaluator. A profile’s registrations never execute another profile’s descriptor.

## Complete inputs

`fn` is a raw Wasm leaf or a `putBlobDag()` Wasm blob reference. This adapter does not infer a package entry or read host paths. The module must satisfy the existing deterministic Wasm restrictions and export `memory` and `_start`.

The five `params` fields are mandatory. Unknown keys are rejected, including attempted metering, jet, precompiled-module or watchdog overrides.

| Parameter | Meaning |
| --- | --- |
| `args` | The complete argv string array, including argv[0] when wanted. No implicit program name. |
| `env` | The complete string-valued environment. Entries reach WASI in code-point key order; there is no inherited environment. Empty keys, `=` in keys and NUL bytes in keys/values are rejected. |
| `intentId` | Nonempty string that seeds deterministic `random_get`. It identifies the semantic invocation, not its signature or worker attempt. |
| `authorTimestampMs` | Nonnegative safe integer exposed by `clock_time_get`, converted to nanoseconds. It never advances with host elapsed time. |
| `pageRoots` | Array of input names or `null`, defining `chronolog_pages.open(slot, pageSize)` roots. Empty arrays are valid. An entry cannot name `files` or `stdin`. |

Argv and intent strings cannot contain NUL. Parameters are copied before asynchronous input loading; execution never reads a later mutable caller parameter object.

An environment map containing only the literal name `$f` is stored as key/value
pairs by the descriptor adapter, avoiding the generic derivation codec's numeric
marker. Independent replay accepts those pairs and checks their string keys,
values and uniqueness. Ordinary environment maps retain their existing parameter
encoding; changing the execution profile still changes invocation identity.
Direct derivation authors may also supply `env` as an array
of key/value pairs when a literal name could collide with that numeric marker.

Named inputs are the optional `files` tree, optional `stdin` blob, and inputs named in `pageRoots`. Every input must be consumed by one of these roles. Omitting `files` means an empty file map; omitting `stdin` means an empty byte stream. A tree is a canonical `chronolog-tree/v1` with normalized relative paths and exact graph links. Both initial files and guest-created files named `__proto__`, `constructor` or `toString` remain ordinary own entries through CAS encoding and decoding.

Page roots are ordinary input links, so the derivation commits them and CAS collection sees their ancestry. `readMerklePageGraph()` validates the exact manifest, interior and leaf links before the runner stages them in a private execution overlay. A different named root cannot supply omitted dependencies through a warm cache. Synchronous page reads therefore behave identically with a warm or cold caller cache. A missing input is an unavailable computation; it is never replaced with an empty file or an empty page root. Private inputs and outputs use the requested CAS partition and its access scope. Public derivations still obey the existing salted-input rules.

## Profile version, fuel and memory

`wasi-proc-v2` is the versioned canonical contract. It fixes the bytecode instrumentation, NaN handling, instruction accounting, host fuel weights, stack cap, clock/RNG rules, input-image accounting and result format of this implementation. A change that affects accepted computations, observable output or usage requires a new profile version. Applications may additionally pin the exact Chronolog source version they deploy.

### Execution bounds

The adapter always uses sovereign bytecode metering and the canonical executor. It admits no caller-supplied native jet or precompiled module. Internally it keeps at most eight compiled modules and at most 16 MiB of source bytes represented by those entries. Entries are keyed by raw program hash and memory limit under this fixed profile; failed compilations are removed. A fresh WebAssembly instance executes every call. This cache saves validation/compilation work and cannot reuse a process result or skip replay.

`limits.maxMemoryBytes` must be at least one 64 KiB Wasm page. It independently limits guest linear memory and the hydrated input image. The latter counts program bytes, stdin and file content, file-tree metadata and paths, intent bytes, argv/environment bytes and pointer/terminator overhead, and each distinct page root's validated graph including links and per-node overhead. A strict bounded blob reader validates branch sizes, topology and explicit links before allocating output. Oversized input images fail with `WASI_PROCESS_INPUT_LIMIT`.

The profile also derives a cumulative host-work ceiling (`runWasiProcess.maxHostBytes`) and a prepared-output-image ceiling from the same memory limit. Host work counts initial buffers, data copies, file resizing, paths/descriptors/page metadata, stream chunks and eight bytes per iovec scanned; it is checked before work or allocation. Empty writes do not allocate stream chunks, and streams are assembled without variadic argument limits. Exhaustion throws `WASI_HOST_LIMIT_EXCEEDED`. Complete output streams/files/page graphs, names and serialization reserves are checked before artifact preparation (`WASI_PROCESS_OUTPUT_LIMIT`). These conservative deterministic ceilings bound work and images, not total engine RSS: code compilation, temporary copies and the host's runtime have their own memory overhead. Repeated I/O can consume the cumulative ceiling even when little data remains live. Raising a descriptor's memory limit changes its derivation identity.

The final files tree and process-result metadata each fit the normal 4 MiB CAS payload bound, independently of the aggregate image allowance. The runner also counts the full canonical CAS envelope, including every distinct blob link, against the cold-read limit of 4 MiB plus 64 KiB. It checks the payload before serializing and the complete envelope before publishing any artifacts. Thousands of long names or distinct contents therefore produce a stable `wasi:output_limit` refusal instead of publishing a result that a cold reader cannot open. A backend with a smaller local storage limit can still fail as a host interruption; its exceptions are never relabeled as guest outcomes.

`limits.maxFuel` is a positive safe integer. Wasm instruction usage and weighted host usage each obey the existing `wasi-proc-v2` fuel limits. The result records the complete deterministic `UsageVector`. Host storage or compilation failures leave evaluation unavailable; they do not establish a different valid process output.

### The compile budget

A host compiles a program before any of it runs, so fuel and the memory limit cannot bound what
compiling costs. An engine's baseline compiler (V8's Liftoff, and its optimizing tier too) keeps
the state of every local at each open or merged block, loop, `if`, `try` and `try_table`, and
frees it only when the whole function is compiled. Its memory grows with locals × control
constructs of one function, at about 17 to 25 bytes for each pair. A continuation build of CPython
made without local coalescing had an eval loop of 39,246 locals and 18,509 blocks: compiling it
took 12 to 15 GB of host memory, after which the engine's stack ran out.

So no function of a program may have more than 2^24 pairs (`WASM_COMPILE_BUDGET`, 16,777,216:
a few hundred MB to compile). The count includes parameters and, for a one-shot run, the module as
instrumented (fuel charges add blocks). Programs built as usual stay far below it: the largest
function measured, a coalesced bison continuation, has 2.7 million pairs, LLVM's 0.3 million, a
Qt application's 1.3 million. A build that leaves locals uncoalesced (no `-O`, no
`--coalesce-locals`) can exceed it.

The host reads the counts from the bytes before any engine compiles them, once a program (the
compiled-module caches still hold what passed). A program over the budget is refused as
`wasi:module_too_complex:function_<index>:locals_<n>:blocks_<n>`: the first function over it in
index order, and its counts. The refusal is a pure function of the bytes, so Node, every browser
and a native jet (which compiles the module that admission produced) refuse alike, and every
replica records the same outcome. A replica that adopts an attested outcome compiles nothing.
One-shot runs, proc-tree processes, side modules, `wasi-proc-v2` runs and Wasm reducers
(`vm:module_rejected`, detail `compile_cost`) are all checked.

### What every engine refuses

The WebAssembly JavaScript Interface fixes [limits](https://webassembly.github.io/spec/js-api/#limits)
that every engine enforces when it compiles: the size of a function and its locals, the numbers of
types, functions, imports, exports, globals and segments. What a host compiles is the program as
lowered, metered or transformed, which is larger than its source, so a program can pass admission
and be over a limit only then. The host checks the module it is about to compile against the same
numbers (`packages/materializer/src/wasm-engine-limits.ts`) wherever it checks the compile budget,
and refuses it as `wasi:module_rejected` (`vm:module_rejected`, detail `wasm_limit_<name>`, for a
Wasm reducer; a library fails its `dlopen`).

One limit is Chronolog's own: the tables a module defines start with at most 524,288 entries
together (`WASM_TABLE_ENTRIES`). An engine allocates them when it instantiates the module, before
any fuel is spent. LLVM, the largest program measured, has 41,417.

A crash is an outcome too. A program that executes `unreachable`, divides by zero or leaves its
memory ends a one-shot run as `wasi:trapped`, with or without `exceptions`. Memory the host could
not give, or an engine's own stack running out, is the device's failure and is never recorded.

Not everything mounted under `/pkg` is a program: a package may have no command, or name a file it
does not have, and a file tree or a text file can be mounted too. As the command itself such a
reference ends a one-shot run as `wasi:module_rejected`. A process that starts it goes on: its
`posix_spawn` returns `ENOEXEC`, and `chronolog_proc.spawn` answers
`{"ok":false,"code":"proc:not_executable"}`. A resident process that starts one ends its step as
`wasi:run_failed`. The bytes decide this, so it is recorded only once they are held: while the
package's node, or a chunk of the module it names, is missing, the run waits for it. A package's
command whose file is held and is not Wasm ends the run as `wasi:module_rejected`, also as a child.
A later package format therefore needs a new execution profile, since this one records it as no
program.

Content can be held and still contradict itself: a chunk that is not as long as its file says, a page
tree with a node that is none, a drive entry that gives its file another size or names no blob. So
does a node that names a child it does not link, since the child would not come with it; that holds
for blobs, page trees, packages, file trees, drives and checkpoints. As a program such content is
none, as above. A program that opens, reads, changes or starts such a file gets `EIO` from that call,
in a one-shot run and in a resident process, pays for the bytes as if it had read them, and goes on;
`dlopen` fails. Renaming the file does not read it. Every device reads the same parts in the same
order, so a part that is missing before the contradiction is met is waited for. A process is not
resumed from such a checkpoint (`wasi:invalid_checkpoint`).

## Results, failures and retention

`readWasiProcessResultNode(cas, refOrHash, partition)` checks the canonical metadata and its exact CAS graph links. It does not verify computation. The node has these fields:

| Field | Content |
| --- | --- |
| `format` | `chronolog-wasi-process-result/v1` |
| `exitCode` | WASI exit code, including nonzero exits. |
| `stdoutRef`, `stderrRef` | Standard blob references. |
| `filesRef` | A complete final file tree, including unchanged initial files. |
| `committedPageRoots` | Handle-string to committed Merkle page-file reference. |
| `usage` | Deterministic instruction and host-resource counters. |

Use the standard bounded `readBlobDag(..., { canonical: true, maxBytes })` reader for untrusted claimed stdout/stderr or files, and `decodeTreeNode()` to inspect the file tree. File contents, streams and page roots are real graph edges; retaining the result retains the artifacts. The caller must keep an appropriate publication/retention owner until adopting or discarding them. A raw CAS put alone does not establish durable application ownership.

A nonzero `proc_exit` produces a normal result with captured files and streams. Whether to adopt those outputs is application policy. A trap, stack exhaustion or fuel exhaustion produces no result node and publishes none of the guest's staged page writes to the caller CAS. The runner executes against a private overlay and copies only a completed result graph outward. If storage fails while publishing artifacts, a partial unrooted graph may remain; no application state or release authority is created.

Fuel exhaustion is an atomic failed computation. It does not expose a recoverable Wasm stack, a successful partial result or a continuation. A resumable quantum requires a separately specified execution profile with serializable continuations, deterministic safe points and an explicit distinction between yield budget and hard failure limits. A checkpoint that an application writes explicitly can already be an input of another bounded process; it carries no proof of its own ancestry without verification of the producing computation.

## Views, authoritative state and effects

Use a captured `readView()` to select coherent input files and state, then derive a bounded process result. A local projection or `createLiveView()` may present that result at the captured revision. This requires no fact for every internal work unit. Live views can contain provisional state and may publish a completed derive while a newer input cut already exists; their values are not settlement certificates. A supervisor is responsible for liveness, retries and scheduling when no subscriber is watching.

When a decision selects an input cut, changes authoritative state or releases an external action, it belongs in the application's log protocol. To adopt a newly claimed output as an independently verified process result, verify its derivation and check the captured read set, process ownership and current state fences. Claims identify who asserted a result; signatures alone never prove its computation. Only the settled effect-release API and durable delivery supervisor may dispatch an accepted external effect. Their durable attempts and receipts survive guest rollback.

The authority of a command's starting state is a separate application policy. Page-log readers (`LogSession` / `LogApplicationSession`) start from acceptable owner/admin-trusted checkpoints by default and process the needed tail; they do not replay all earlier jobs or facts merely to restore that accepted seed. Full genesis replay is opt-in through `checkpoints: { trust: 'none' }` (including Paranoid pages), or a fallback when no acceptable checkpoint exists. A subsequent process derivation binds that seed as an explicit input and can prove its output relative to it; this does not assert independent proof of the seed's history. See [the page-log checkpoint contract](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them).

This profile supplies the current WASI Preview 1 file/process subset and `chronolog_pages`. It does not supply Linux syscalls, fork, shared-memory threads or arbitrary stack snapshots; processes, pipes, local sockets, terminal modes and signals come from `wasi_ext` below. Empty directories are not persisted as independent objects: directory creation/removal calls currently return success without recording directory objects. A batch `poll_oneoff` answers ready descriptors and lets a lone timeout elapse at once, since nothing else can happen while the process waits; waiting on descriptors that no one can make ready returns `DEADLK` (16). Applications need a compatible WASI port or remain on their existing execution path.

## Reusing a local process preview

A session may reuse a completed `wasi-proc-v3` quantum from its own derivation table
when a later request differs only in values the guest never observed. The table
matches the descriptor, context, checkpoint, packages, fuel limits, terminal mode
and delivery bytes. Only string stdin deliveries discard their operation ID and
timestamp in this local comparison. Other inbox records can persist in a checkpoint.
A clock read or stored monotonic clock requires the same operation time. Random
bytes and generated HTTP request IDs require the same intent. A topic query or
audit forces a fresh run for a changed request.

The reducer still runs and checks the current state and permissions. Each claim uses
the complete new request. The output, read set and fuel charge are identical to
replay. Session counters for guest starts and local CPU work can be lower.

## Sending input to an observed process

For a prompt-sensitive action, first check that the bound `chronolog/proc-tree`
answers `{ query: 'describe', arguments: {} }` with `supportsExpectedProcess: true`.
Older reducers can ignore unfamiliar fields. Read the addressed PID with
`{ query: 'get', arguments: { pid } }`. Keep that observation with the prompt.

```js
const expectedProcess = { stateRoot: proc.stateRoot, incarnation: proc.incarnation }
const input = {
  command: 'deliver',
  arguments: { pid: proc.pid, kind: 'stdin', data: 'y', step: true,
    expectedProcess, inputAfter: proc.lastInput ?? null },
}
```

The optional `expectedProcess` argument also applies to message deliveries,
signals, resizes and steps, a step's `fence` as well where it names one. Of two
devices that send the same step, one is accepted. Both fields must match the addressed process before
forwarding input, changing its inbox or executing a step. Malformed values
give `proc:invalid_process_expectation`. A changed version gives
`proc:state_moved`. Show the current prompt and let the user decide again.
An unrelated PID can advance without invalidating the action.

The root covers progress such as step, checkpoint, status and inbox length.
It excludes terminal dimensions and the last input identity. A resize without
a signal or step can leave it unchanged. For stdin and messages,
`inputAfter` independently checks the typed input stream, including interrupts.
Omit both checks for ordinary append-only typing. HTTP responses retain their
own continuation and receipt checks.

## Local POSIX imports in wasi-proc-v3

The v3 process host and its WASI continuations provide `wasi_ext` by default. Each call returns an `i32` WASI errno (zero on success). Arguments are `i32` except the `i64` file offset. Pointers address little-endian guest memory. There is no host process, filesystem or network access.

- `pipe(fds)` writes two descriptors, read end first. Use Preview 1 `fd_read`, `fd_write` and `fd_close` for pipes and sockets. `dup2(old, new)` aliases an open description, including its cursor. A full stream or empty live pipe returns `AGAIN`; closing the last writer permits EOF, and closing the last reader makes writes fail with `PIPE`.
- `posix_spawn(path, pathLen, argv, argvLen, actions, count, pidOut)` runs a program synchronously against the remaining fuel and inherited descriptors. Pass an absolute UTF-8 path (up to 4096 bytes; the caller resolves a relative one against its own directory, and a relative path is `NOENT`) and a NUL-separated argv byte span. `/pkg/<name>` runs the package's command `<name>`; a package name or command is 1 to 64 of `A-Z a-z 0-9 . _ + -`, so `c++` and `clang++` are names. Any other path runs the Wasm file there, such as a program a compiler just linked under `/mnt` or a package file by its path. Starting it needs what reading it needs: the whole drive in a one-shot run, the process's `vfsAllow` in a resident process (else `NOTCAPABLE`). WASI has no execute bit, so none is checked. A missing file is `NOENT`, a directory or link `ACCES`, a file that is not Wasm `NOEXEC`. Reading the file is charged and recorded as a drive read of its content, so a trusting replica refuses the answer on a drive where that path holds another program. A `posix/v1` process proof runs packages only: spawning a file is not provable (`Unsupported`). Each ordered action occupies three words: `[1, old, new]` (dup2), `[2, fd, 0]` (close), `[3, ptr, len]` (replace the environment with NUL-terminated `KEY=VALUE` entries, at most 64 KiB) or `[4, ptr, len]` (start in an absolute working directory); anything else is `INVAL`. `waitpid(pid, statusOut, options)` reaps once and stores `(exitCode & 255) << 8`, or the signal number for a child stopped by one (`SIGXCPU`, 24, for a program that used its fuel budget: see [Program limits](#program-limits)); options are zero or `WNOHANG` (1). In a job compiled with `polls: 'io+fuel'`, a package command with a stoppable build runs as a [child process](#child-processes) instead: `waitpid` then waits for it, and with `WNOHANG` answers `EAGAIN` while it runs. `proc_ids(out)` stores this process's PID and its parent's: the first process of a namespace is PID 1 with parent 0, and children count up from 2. A process with 128 children it has not reaped gets `EAGAIN` from `posix_spawn`.
- `fd_stat(fd, out)` and `path_stat(dirfd, flags, path, length, out)` return a 64-byte Preview 1 filestat followed by the low nine permission bits in a little-endian u32. Both use the same path rules as the corresponding Preview 1 queries. The path flags accept only the lookup-follow bit. An invalid buffer returns EFAULT. The mode describes the node, independent of how the caller opened it. Read-only mounts remove write bits. This metadata grants no access.
- `tty_get(fd, record)` and `tty_set(fd, action, record)` read and set the mode of the process's terminal as a 52-byte `chronolog-tty/v1` record: `iflag`, `oflag`, `cflag`, `lflag` (u32), `cc[32]`, then `cols` and `rows` (u16), with Linux flag and `V*` numbering. The size is the terminal's and `tty_set` ignores it. Actions are 0 (now), 1 (after output drains, which it always has) and 2 (also discard unread input). A descriptor that is not the terminal answers `NOTTY` (59), a closed one `BADF`. Only proc-tree processes with a `tty` have a terminal: their standard descriptors and `/dev/tty` (`NXIO` without one). The host applies the mode to input as it arrives: canonical lines with `VERASE`, `VWERASE`, `VKILL` and `VEOF`, `ICRNL`/`INLCR`/`IGNCR`/`ISTRIP`, echo with `ECHOCTL`/`ECHOE`/`ECHOK`/`ECHOKE`, and `ISIG` characters that discard unread input (unless `NOFLSH`) and queue `SIGINT`, `SIGQUIT` or `SIGTSTP`. Output gets `OPOST`/`ONLCR`/`OCRNL`. Descriptors 1 and 2 both write to the terminal, as on a POSIX tty: a process with a `tty` records what it writes to stderr in `stdout`, in the order of the writes, and so does a child's stderr delivered to it (`stderr` stays empty). CPython's banner, prompts and tracebacks therefore show in the terminal. A process without a terminal keeps the two streams apart. `VTIME`, `VLNEXT`, `VREPRINT`, flow control and baud rates have no effect. Terminal descriptors lack the seek and tell rights, which is how Preview 1 libcs recognize a tty. A read with nothing readable answers `AGAIN` and suspends the process at its next poll point (unless `O_NONBLOCK` is set, or raw mode has `VMIN` 0); retrying after the resume makes the read block. A proc-tree process starts in raw mode when spawned with `tty.raw`, otherwise cooked, and its record shows the mode as `tty.raw` (no `ICANON`) and `tty.echo`.
- `sig_next(out)` takes the oldest pending signal number from the process's inbox (terminal `ISIG` characters and proc-tree `signal`/`resize` deliveries), or stores 0. Taking one cancels the wait of a read or poll that has just answered `AGAIN`, so the guest can run its handler first.
- In a proc-tree quantum, `poll_oneoff` answers what is ready now; otherwise it answers `AGAIN` and suspends the process until input arrives or its earliest clock deadline (`waitReason` `input` with `waitTimeoutMs`, or `stdin` without a clock). Relative clocks restart on each call, so a libc that retries should convert them to absolute ones. Waiting only on descriptors that no delivery can make ready is `DEADLK`.
- A proc-tree quantum also answers `fd_pread` on files (`SPIPE` on stdio, pipes and sockets) and `path_readlink` on drive links. It keeps no times a process can set: `fd_filestat_set_times` and `path_filestat_set_times` answer `NOTSUP`.
- A proc-tree process mounts packages read-only at `/pkg/<name>`, through the same package view as a one-shot run: the descriptor's `packages` with the process's `spawn` `packages` over them. They are step inputs and part of the process's `stateRoot`, so a replay and a fork read the same bytes, and a narrowed `vfsAllow` does not hide them. Reading them records no drive read. A package file open across a suspension is reopened from the package on resume and never copied into the checkpoint. Creating or truncating under `/pkg` answers `ROFS`, writing to a package file `BADF`. Outside `/mnt` and `/pkg` only the root directory exists: a missing path there is `NOENT` (a program probing a search path such as `/usr/lib/python3.13` moves on), and creating one is `ROFS` (`INVAL` in a one-shot run, whose namespaces are its own).
- In a proc-tree quantum `CLOCK_REALTIME` (0) is the operation's time, like a one-shot run's, and the CPU clocks (2, 3) count the fuel the process has used across all its steps, one microsecond a unit. `CLOCK_MONOTONIC` (1) is the later of the operation's time and every earlier operation time the process read it at, plus the CPU clock: a loop polling it sees it advance with the work it does, a wait sees it advance by the time between the operations that resume it, and a fork continues from its parent's checkpoint. Replays read the same values.
- `mmap(hint, length, prot, flags, fd, offset, addrOut)` ignores the hint. Reserve space at the **top of existing linear memory**, outside the guest allocator. Regions descend in 4 KiB pages. Use Linux `MAP_PRIVATE | MAP_ANONYMOUS` (34), file `MAP_PRIVATE` (2) or `MAP_SHARED` (1) with a 4 KiB-aligned offset. `mprotect(addr, length, prot)` and `munmap(addr, length)` operate on whole mappings. Protection cannot intercept direct Wasm loads or stores. `msync(addr, length, flags)` requires `PROT_WRITE` (2) for shared writeback, does not extend files and never writes private pages. Sync before unmapping.
- `sock_open(domain, type, fdOut)` accepts `AF_UNIX` (1) or `AF_INET` (2) and `SOCK_STREAM` (1) or `SOCK_DGRAM` (2). `sock_bind(fd, addr, len)` and `sock_connect(fd, addr, len)` use absolute Unix paths or literal `127.0.0.1:port` UTF-8 strings. Stream servers call `sock_listen(fd, backlog)` then `sock_accept(fd, fdOut)`. `sock_poll(fds, count, readyOut)` checks `{i32 fd, i16 events, i16 revents}` records without blocking; masks are `POLLIN` (1), `POLLOUT` (4), `POLLERR` (8), `POLLHUP` (16) and `POLLNVAL` (32).

The local namespace is bounded to 128 endpoints with 64 KiB socket receive rings, pipes that grow to 4 MiB (a child that runs to completion inside `posix_spawn` leaves its whole output in the pipe) and at most 256 queued datagrams per endpoint. Pipes and sockets report Preview 1 `fdstat` (`O_NONBLOCK` always set) and `filestat` (bytes queued), and take part in `poll_oneoff`. Descriptor numbers are below 1024. A process can hold 128 mappings of up to 16 MiB each, subject to its linear memory limit.

## Processes as POSIX programs expect

A one-shot descriptor with `processes: 'posix-processes-v1'` runs shells, `make` and `configure`
scripts. A run without the field has 128 processes 16 levels deep, no `fork`, no modes or times. The field is part of the descriptor, so every replica runs the same rules. Such a run
cannot be proved (`WASI_PROCESS_NOT_PROVABLE:processes`). Resident programs do not have it yet:
there `fork`, `path_chmod` and `fd_chmod` answer `ENOSYS`.

- **Bounds.** Nothing counts the processes a run starts. Each start (`posix_spawn`, `spawn`, `fork`)
  charges 1,000,000 fuel (`WASI_PROC_V3_PROCESS_START_FUEL`) as `wasmOps`, and a `fork` also one per
  byte of the memory pages it copies, so `maxFuel` ends a program that never stops starting them. A
  child that is undone and run again is charged each time. A process may have 4096 children it has
  not reaped. A start takes up to 2 MiB of arguments (65,536) and 2 MiB of environment.
- **What a run holds at one time.** The host's memory and stack are bounded by the run's own state, so
  every replica refuses the same call:
  - 1024 processes that run (each but the innermost waits for its child) or wait to run again, 64
    levels, and 1024 units of call depth below a new process, where each process counts 8 besides its
    frames (`EAGAIN`). They share one host stack: with the new process's own 1024 units this fits the
    smallest measured, a Chromium worker's.
  - The descriptor's `maxMemoryBytes` and 1 GiB for everything together: the processes' memories, the
    copies and argument lists waiting children start from, files in `/tmp` and changes to the drive
    (kept until the run ends), files that are open though unlinked, pipes, output, writes staged for
    topics (`topic_write`, `sql_exec` and `source_push` answer -4), and what undoing a child needs. A start past it gets `ENOMEM`, as does a write to a pipe and opening a file to read
    it; a write to a file or to the output gets `ENOSPC`. What a program closes, unlinks or cuts is
    free again, and a hole in a file takes nothing. A process that runs may still grow its own memory
    to its maximum.
  - A waiting child that no longer fits when it is to run again ends with `SIGKILL`.
- **Fork.** `wasi_ext.fork(control, pidOut)` copies the process: its memory, its globals and the
  frames between `_start` and the call. A program cannot see its own frames, so it needs a build that
  saves them: `compileWasmFork` (Binaryen's Asyncify) after the link. `control` names
  `{ u32 next, u32 end }`, the memory the frames go to. Another build gets `ENOSYS`.
- **Children that wait.** A child runs to its end inside the call that starts it. When it would wait
  for bytes that only a process above it can write to a pipe, everything it did is undone (files,
  pipes, output, staged writes), and it runs again from its start when its parent waits for it, waits
  for a pipe itself, or ends, once that pipe has changed. Until then `waitpid` with `WNOHANG` answers
  `EAGAIN`. The fuel of an undone attempt stays used. A parent that waits for a child which waits for
  it gets `EDEADLK`. Two processes that answer each other over open pipes are not supported: the one
  above gets `EAGAIN`. A descriptor set `O_NONBLOCK` never waits. A writer never waits either: a pipe
  holds 64 MiB, since the first process of a pipeline writes everything before the next one reads,
  and a write past that is `EAGAIN`.
- **Faults.** A trap ends the process that made it with `SIGILL`, and an exhausted call stack with
  `SIGSEGV`: its parent reads the signal from `waitpid`. In the run's first process they end the run.
- **Programs that cannot start.** Starting a file or package that would be refused as a run's own
  program, whose segments lie outside its memory or tables, or that has no `_start` is `ENOEXEC`
  (`proc:not_executable` from `chronolog_proc.spawn`). That is decided before any of it runs: what a
  child does once it runs is never the errno of its start. Without the field the first ends the run.
- **Shared fuel budgets.** When the children of a program with its own `maxFuel` use it up, the
  program stops with `SIGXCPU` and what they wrote stays. A child still waiting when that program ends
  stops alone.
- **First uses.** What a host has loaded, built or compiled never shows in a run, only in its time.
  To wait for one of them a run stops and starts again, which does all it did so far again. So a
  program of up to 16 MiB is compiled where it is started, and when a second child is not at hand
  the programs of all packages the run names are loaded from the store together, with their kept
  builds. A larger one (a compiler) stops the run once.
- **Questions to the log.** What a run may ask is bounded as for any other
  ([refusals](#what-a-run-refuses)): the work its questions repeat counts. A program that
  needs many answers should ask first and compute afterwards.
- **Choosing `maxFuel`.** A device that folds a run cannot stop it, so the limit is what a run may cost
  each of them, more so when it asks the log late. Measured in Node on a busy 16-core machine: a loop
  of plain arithmetic runs about 5.5 G fuel a second. Real programs spend their fuel more slowly:
  `./configure && make` of GNU hello took 130 s for 84 G, and configuring and
  compiling jq with its regular expression library 237 s for 199 G. So count on
  0.2 to 2 s for each G. A log that runs programs supplied by others should set a lower `maxFuel` for
  them than for its own.
- **Commands as files.** `/bin` and `/usr/bin` hold the run's commands as read-only executable files,
  so a `PATH` search and `test -x` find them. Spawning `/bin/<name>` is spawning `/pkg/<name>`.
- **`/nix`.** A directory like `/tmp`: what a run writes there is its own and gone when it ends. The
  results of Nix derivations name each other by paths in `/nix/store`, so a run that builds one can
  put them where they belong.
- **Symbolic links.** `path_symlink` makes one in `/tmp`, `/nix` or on the drive, where it is staged as
  the `symlink` command. Every call follows them on the way to a name, and at the name itself unless
  it asks not to; `..` after a link is what is above where it leads. More than 40 for one path are
  `ELOOP`. (Without the field `path_symlink` is `ENOSYS`, and a drive's link is not followed.)
- **`/dev/fd/<n>`**, `/dev/stdin`, `/dev/stdout` and `/dev/stderr` open the process's own descriptor again,
  pipes included, as a shell's `<(command)` needs.
- **Descriptor numbers.** A new descriptor gets the lowest number that is free, as POSIX has it. 3 stays the
  root directory's, also when a program closed it. In the other runs `path_open` counts upwards.
- **Hard links.** `path_link` is `ENOTSUP`. A drive keeps a file under its path, so a second name
  would be a second file, and a write to one would not show in the other. Git then renames, and an
  archiver has to copy. (Without the field it is `ENOSYS`.)
- **Modes and times.** `path_chmod(dirfd, path, len, mode)` and `fd_chmod(fd, mode)` set a mode, and
  `fd_filestat_set_times` and `path_filestat_set_times` a modification time (an access time reads as
  the modification time). A linked program (a module that exports `_start`) is executable until its
  mode is set. The run's real-time clock is the operation's time, moved on one nanosecond by each
  change to a file, so `make` sees which file of a run is newer. The drive records the operation's
  time for a run's files. It keeps another (`utimes`) for a time a program set, for a renamed entry,
  and for a file changed after the run read it: what the run built from it before stays older.
  Setting the mode of a directory the drive held before the run is `ENOSYS`.

## Host calls through /dev/chronolog

A one-shot run and a proc-tree process can make the `chronolog_proc` calls `sql_query`, `sql_exec`, `log_query` and (proc-tree only) `await_http` with plain reads and writes, so any program that can open a file can use them (a shell: `exec 3<>/dev/chronolog`). The device gives a program no call it could not make through the import, at no lower price.

- Open `/dev/chronolog` read-write. Every open is its own descriptor state; `O_DIRECTORY` answers `NOTDIR`, `O_CREAT|O_EXCL` answers `EXIST`, and other open flags are ignored.
- Write one request, in as many writes as you like: a JSON object `{"call": "sql_query" | "sql_exec" | "log_query" | "http" | "link", "topic": …, "request": …}` that ends at a newline, or as soon as the bytes written form one whole object. SQL calls default `topic` to `db`; `log_query` needs one. `sql_query` takes `{"sql", "params"}` and asks the topic `{"query": "sql", "arguments": {"sql", "params"}}`, as the import does; `sql_exec` stages `{"command": "exec", "arguments": request}`; `log_query` asks the topic `request`. A request holds at most 64 KiB. Blank space between requests is ignored; a second request after the newline in the same bytes makes neither run.
- The host makes the call before the write that completes the request returns. Read the answer: one JSON object and a newline, `{"value": …}` (`null` for `sql_exec`) or `{"error": "<code>"}`. Reads past it return 0 (end of file). Then write the next request to the same descriptor; a new request discards whatever is left of the last answer.
- Codes: `chronolog:unauthorized` for a query by a descriptor without `queriesLog`, or a SQL write to a topic outside the run's `writes` (one-shot) or `topicWrites` (proc-tree); `chronolog:invalid_request`, `chronolog:unknown_call`, `db:invalid_topic`, `vm:read_after_write` (a query of a topic the run has written), `chronolog:too_many_writes` (proc-tree, when [the step has no room](#drive-files-in-wasi-proc-v3) for it), and a topic's own query error. A refused call asks nothing and records no read.
- Each request costs what the matching one-shot import costs: one host call plus its bytes (`HOST_CALL_FUEL + hostBytesFuel(request bytes)`), refused or not. Bytes that make no request cost only the write. In a proc-tree process a `sql_exec` request keeps the import's bounds (128-byte topic, 8 KiB request).
- `http` is `await_http` ([process HTTP](PROC_HTTP.md)): `request` holds the import's fields without `format`: `method`, `url`, optional `also`, `accept`, `body` or `bodyRef`, `secret`, and `id`. Without an `id` the host makes one from the operation that writes the request and the request itself, so a replay asks under the same id. The host checks the request as the import does (`chronolog:invalid_request` otherwise). A read before the owner's `chronolog-http-response/v2` receipt is delivered answers `AGAIN` and suspends the process at its next poll point with the import's wait: `httpRequest` is the import's request and `waitReason` is `http:<id>`, so the OS sees and serves it as any other wait. Retry the read after the resume. Once the receipt is in the inbox, the read takes it and the descriptor holds the answer: a JSON line `{"value": {"status", "headers", "sha256", "length"}}` followed by exactly `length` raw response bytes, then end of file. An inline receipt (`base64`) and a stored one (`bodyRef`, a content-addressed blob of up to 8 MiB that the host reads from the store by its hash) read the same way; a stream reader needs no base64 and no second call. A receipt that refused or failed the request answers `{"error": "http:<receipt error>"}` (`http:denied`, `http:network`, …), and bytes that do not hash to the receipt's `sha256` answer `http:body_mismatch`. The wait and its receipt are the process's inputs, so a trusting replica and a replay read the same bytes. A one-shot run has no `await_http` and answers `chronolog:unavailable`. With `also` the value holds `parts` (each `status`, `headers` and `length`, or `error`), and the bodies follow one after the other. A checkpoint made while a stored body is being read names it and copies nothing.
- `link` (proc-tree only) takes `{"from": "/pkg/<package>/<dir>", "to": "/mnt/<dir>"}` and answers `{"value": {"files": n}}`. Every file below `from` is at once a file below `to` for the process, read through its blob, and the step stages them as one `writeTree` ([drive files](#drive-files-in-wasi-proc-v3)); a later write, delete or link of the same path wins. The call costs one host call and the bytes of each file's path. Codes: `link:no_source` when `from` is no package directory, `chronolog:unauthorized` when `to` is outside the process's scope, `link:not_a_directory` when `to` or a directory above it is a file, `link:too_many_files` past 65,536, and `chronolog:unavailable` in a one-shot run (whose output names each file it writes) or a process without a drive tree.
- An answer is part of the step's reads exactly as an import's is: `reads.log` lists each topic query with the digest of its answer, so a trusting replica checks it against its own view and a replay asks the same. Neither host suspends on a query: when a run has no answer yet, the host fetches it in the view of the step and runs the attempt again, so the call completes within the step. An answer not yet read stays in the descriptor, and a proc-tree checkpoint keeps it (and a request written in part); a resumed process reads the answer its own step recorded, whatever its later view would say.

## Exceptions

C++ programs that throw and catch, and C programs that use `setjmp`/`longjmp`, run in both hosts. Build them with wasi-sdk 34 (clang 23) and `-fwasm-exceptions`: `clang++ --target=wasm32-wasip1 -fwasm-exceptions … -lunwind` for C++, `clang --target=wasm32-wasip1 -fwasm-exceptions -mllvm -wasm-enable-sjlj … -lsetjmp` for `setjmp`. Such a binary has both forms of Wasm exception handling: the standard one (`try_table`, `throw`, `throw_ref`, `exnref`) from the compiler, and the legacy one (`try`, `catch`, `catch_all`, `rethrow`, `delegate`) from the sysroot's prebuilt C++ runtime. Both forms are accepted. A one-shot run needs `"exceptions": "wasm-eh-v1"` in its descriptor and refuses exception instructions without it (`wasi:module_rejected`). A proc-tree process is compiled from the same bytes and needs no field.

Neither host executes exception instructions. Before metering, `lowerWasmExceptions` (exported by `@chronolog/materializer` and `@chronolog/peer-session/kernel`) rewrites them as ordinary Wasm. The exception in flight is one mutable `i64` global, holding the tag and its payload. A caught exception (`exnref`) becomes an `i64` local. A `throw` sets the global and branches to the innermost handler, or returns. After each call that may throw, the code checks the global and keeps unwinding. A handler tests its clauses in order and clears the global when one matches. The continuation compiler lowers every program before it instruments it. The one-shot host lowers every program of a `wasm-eh-v1` descriptor, including the programs it spawns.

- A program can stop anywhere: at a wait for input, at the end of a quantum, in a destructor that runs while an exception unwinds, or in a handler. A checkpoint keeps the in-flight exception and the caught ones, so a resume, a fork and a replay continue the same exception.
- An exception that escapes an exported function traps: `wasi:trapped` in a one-shot run, `wasi:wasm_continuation_guest_trap` in a proc-tree process, whose step is then refused (`proc:wasi:wasm_continuation_guest_trap`). Guest code never sees a host failure, fuel exhaustion or the depth limit as an exception: each one is a trap, which no handler catches.
- Fuel is charged on the lowered code. A throw, a handler and the check after a call cost what their instructions cost.
- Refused (`WASM_MODULE_REJECTED:<reason>` when compiling, `wasi:module_rejected` in a run): an imported tag (`exception_tag_import`), a tag whose payload is neither empty nor one `i32` (`exception_tag_type`; C++ and `setjmp` use one `i32`), a `try` or `try_table` block with parameters (`exception_block_params`) and tail calls.

The fixture `packages/materializer/src/fixtures/cxx-exceptions` holds a C++ program, its build script and its binary. Tests: `wasm-exception-lowering.test.ts` compares the lowering with the engine's own exception handling. `wasi-proc-v3-quantum.test.ts` runs the fixture in one quantum, in quanta of 150 fuel and as a one-shot run. `proc-tree-http.test.ts` forks it while an exception unwinds and replays it on executing and trusting replicas.

A process can also load shared libraries with `dlopen`; see [dynamic linking](WASI_DYNAMIC_LINKING.md) for the build flags of a dynamic main and its side modules.

## What a run refuses

What a run records must be the same on every device, so what a program does wrongly has an outcome
of its own:

- **A call with wrong arguments fails, and the run goes on.** A pointer, length or
  list of buffers outside the program's memory answers `FAULT` (21), a path or name that is no UTF-8
  `ILSEQ` (25). A `chronolog_proc` call answers -2 for either, and for a request that is no JSON, no
  base64, or that no log can record. The call costs what a call costs, with the bytes it read.
- **A program no device can run is refused.** One that imports a call its kind of run does not have,
  or has with another type, ends with `wasi:module_rejected`, whether or not it makes the call. So
  does one that exports no memory for its calls to use or a `_start` that takes arguments, and a run
  whose image is none. One with a data or element segment outside its memory or table ends with
  `wasi:trapped`, a resident process with `wasi:wasm_continuation_guest_trap`. Calls and segments are
  read from the module before an engine compiles it. The calls are in
  [`wasm-call-types.ts`](../packages/materializer/src/wasm-call-types.ts); a dynamic main may import
  any WASI call, and one nobody has answers `NOSYS`. After that, a program an engine cannot
  instantiate is the device's failure; a run whose arguments, environment or standard
  input have no bytes (half a surrogate pair, no base64) with `wasi:invalid_input`. An entry of a
  resident process called with arguments it does not take answers `wasi:run_failed`.
- **A run that asks the log too often is refused.** The first 255 different questions are free.
  After that the fuel a run had used at each new question, which is what starting again costs, may
  add up to 4 times its fuel limit and 100,000,000,000 more; then it ends with
  `wasi:too_many_queries`. The same holds for a resident process's step. Sealed content that `/src`
  of a private domain reads counts once for each directory in a directory, and for many files of one
  a few times more: tens of thousands of files, or directories 1,000 deep, are no question of it.
- **Source that contradicts itself cannot be read.** A directory in `/src` that is no source tree or
  names content its [list](#content-lists) does not link, or content that is not what its reference
  says, answers `IO` (29); `rmdir` removes such a directory.
  Content that is not on the device yet is no such thing: the run waits for it.
- **JSON deeper than the log takes (32 levels in a value) is no JSON,** wherever a program passes it.

An error of the device (a store that fails, an engine without memory) is never an outcome: the run
is tried again later. A release that changes what a run records changes the descriptor's format, so
that no result of the older one is taken for a result of the newer. A new host call does so too: an
older device would refuse the program, so it must not know the descriptor, and waits for an update.

### How a one-shot run asks the log

A one-shot run cannot wait where it is. At a question without an answer it stops, the host gets the
answer, and it starts again. So that many questions do not repeat it as many times, the host lets
such an attempt go on with a likely answer, only to see what is asked next, gets those answers in
one round, and starts the run again with all of them. Nothing of such an attempt is kept: no write,
fuel, failure or read, and no program is loaded for it. The output, the read set and the fuel are
those of a run that had every answer from the start, so a device may do without it.

What is asked ahead goes the way of the run's own questions, with their rights, and its answers are
shown to the program only if it asks. In vain, a run asks at most 32 questions and as many as it did
need, and waits for them at most a second in each round, or as long as the one under way takes. An
attempt goes on for at most as much fuel as it had used and 200,000,000 more; after three rounds
that brought nothing, only every 16th tries. A run whose reads are recorded for a proof never asks ahead, nor does a
resident process.

## Drive files in wasi-proc-v3

A `wasi-proc-v3` run sees the drive (`chronolog-vfs/v2`) under `/mnt` and stages what it changes
there as drive commands in its output. A file it writes is recorded inline
(`writeFile { path, base64, mode }`) while, in path order, it fits in what remains of
`WASI_PROC_V3_INLINE_WRITE_BYTES` (16 KiB). A run that writes more than 64 files records none inline:
they go by reference, as one `writeTree`, however small they are. Any other file of up to 16 MiB is stored as a `chronolog-blob/v1`
blob and recorded by reference (`writeFile { path, casRef, mode }`). The output links the blob,
so it travels with the answer to trusting replicas, and the drive applies it as a file stored by
reference. A run reads such a file (an entry with a `ref` and no `pageRoot`) through the blob,
exactly as it reads one stored in pages (below); its read set binds the blob, so a trusting replica
refuses the answer on a drive where the same path and size name other bytes. An entry whose size
differs from its blob faults the run (`WASI_PROC_V3_REF_FILE_SIZE_MISMATCH`). A proc-tree process
stages each step's files the same way.

A command for each file would bound how many files a run can write, so files recorded by reference
(of mode 0o644) go together: those within one scope of the process (`vfsAllow`; without one, all of
them) become one `writeTree { path, tree }` of the deepest directory above them all, the root
included, and no `mkdir` is staged for a directory it makes. A run that unpacks a thousand files
stages one command. Where an output does not fit with small files inline, every file goes by
reference. A proc-tree process can also put a whole package directory on the drive without copying
it: the `/dev/chronolog` call `link` (below) makes every file below a `/pkg` directory a file below
a drive directory, holding the same blob, and the step stages them as a `writeTree` too. `tree` is a
[content list](#content-lists) whose text is a `chronolog-file-list/v1` blob, ASCII JSON `{"format", "files": [[path, ref, size], …]}` with the
paths relative, normalized and strictly increasing, and no file also another's directory, at most
65,536 files and 8 MiB (a run splits a longer one); the output links it. The drive writes each file as `writeFile { ref, size }`
would, makes the directories they need, and replaces what stands at their paths: a file where a
directory goes, a directory and everything below it where a file goes. Each path must pass the
drive's policy, and under a size bound each blob is checked against it. A list that is none, or that
does not link a file it names, answers `vfs:invalid_tree`; nothing is written unless every file is.
`path` may be `/`, the drive's root. The rules for admins, locks and homes then hold for each file, as
for a single write, and the first one refused gives the command its code. A process may stage it only
where all of the drive is allowed: without `vfsAllow`, or with `/mnt` itself in it.

**A file may be far larger than what a run holds.** A run keeps a file in pages of 64 KiB, and a page
never written, or written with zeros only, takes no room: `truncate -s 10G disk.img`, a few MB written
somewhere inside it and a copy of it work on every device. What counts is what the run has written: up
to `maxMemoryBytes` in each file. A write past that fails with `FBIG` and writes nothing. A file on
the drive in pages is changed in place whatever its size; one stored as a blob counts with all its
bytes as soon as it is changed. Files of `/src` and the control files are written whole, so there
the size itself is held to `maxMemoryBytes`.

**What a run changes in `/src` lands as one commit when it ends.** A resident process keeps its changes
in its checkpoint until then: each step sees what the earlier ones wrote, on any device, and the
branch has none of it before the process has ended. The changes are those since the head the first of them
was made on. When the branch has moved since, they are compared with it, file by file, and go on top of
it; what both sides changed alike is committed once. If both changed a file differently (its content or
its mode, or one deleted it, or has a directory there), the whole commit is kept under
`refs/conflicts/<branch>/`, on the head it was made on, and the branch stays as it is. The step that ends
the process reads the branch where the log has it, so every device decides the same.
A fork sees what was changed before it. It makes a commit of all it sees only when it goes on changing
`/src`; the process it is a fork of commits its own. A process that is killed commits nothing.

**A process and its fork start from the files they had in common.** Whichever ends first, the version of the
side that changed a file after the fork is the branch's; if both changed it, that is a conflict. A side
that changed such a file makes two commits: the files as they were at the fork, then its own changes. Both
land, or both are kept under `refs/conflicts/`. The other side finds in the branch's commits since its own
start which version it goes on from, forks of forks alike. What cannot be told from them stays a conflict.
That is so for a file the process changed or deleted between an earlier step and the fork of that step
(`fromStep`), and where a branch has moved by more than 4,096 commits, which the commit's message then says.

**A `git push` onto a branch that has moved is not refused.** Unlike the commit of a run, what a client or a
program pushes itself is never compared file by file: its commits are kept under
`refs/conflicts/<branch>/<start of the operation's ID>`, the branch stays as it is, and the push answers with
`outcome: 'conflict'` and that name as `conflictRef`. To bring them in, fetch that name, merge it and push again.
`non_fast_forward` is the answer only to commits that leave out some of a branch that has not moved.

**A control file sends what is written to it once.** Commands written to `/db/<topic>/exec` or
`/sys/topics/<topic>/ctl` are sent when the program syncs or closes the file or ends, which empties
it: what is written afterwards is sent next. The commands of one sync are sent all or none. Those
that are not text or that no log can record get `INVAL` and are not sent. A resident process that
waits in between keeps what it has not sent yet, and sends it once: a fork of it does not.

**A resident process sends what it writes with the step that wrote it**, its drive files and its
commands to topics alike. The step's fact names none of them: `chronolog/proc-tree` names its drive when
a process wrote files, and each topic one wrote to, and the fold runs their `applyFrom` right after the
step, as its author ([derived applies](PARALLEL_FOLDS.md#derived-applies)). A fact with an `applyFrom` of
its own from the tree after it is refused (`proc:applies_itself`): it would apply the writes twice. A
topic that refuses a write (its reason, then the topic's name), one the log does not have
(`UNKNOWN_TOPIC_IN_DOMAIN:<topic>`) or has bound to nothing yet (`TOPIC_UNBOUND_AT_TIME:<topic>`), and one the author may not write to (`UNAUTHORIZED_WRITE:<topic>`)
refuse the whole step: the process stands where it was before it, so it
never goes on as if it had written, and the refusal is the caller's to see, not the program's. The
commands of one sync are one transaction, also when they were written over several steps: a process
killed before it syncs sends none of them. A SQL topic takes no `BEGIN` or `COMMIT`, which would leave
a transaction open between two commands: it refuses the step.

Within that step the topic then answers `vm:read_after_write`, and from the next on it answers with
the write. There is no limit on the number of commands. Those of one step hold at most 56 KiB of JSON
(7,168 values). A process that wrote 16 KiB (2,048 values) goes on in a next step at the next place it
can stop: a loop or a call under `polls: 'io+fuel'`, where it waits under `'io'`. A call there is no
room for says so: `NOSPC` for a control file, which keeps the commands for its next sync, `-4` or
`chronolog:too_many_writes` for a call. Commands of one sync that alone hold more get `FBIG`. What a
process sends as it ends is not refused, though the step is, as any whose output does not fit.

A process that changed 800 paths of the drive (files written or removed, directories made, renames)
goes on in a next step the same way, so unpacking a large archive is several steps. The fold applies a
step's changes in one call, whose fuel (the domain's `factFuel`) takes some 1,300 files by default.

A file of more than 16 MiB that a run writes is recorded as `writeFile { path, pageRoot, mode }`: the page tree
the drive keeps files in, of which only new pages are stored. Its root depends only on the bytes and
the page size (64 KiB; a file over 16 MiB that is in pages already keeps its own). The drive must be bound to a
`chronolog/vfs` that takes `pageRoot` (any since Chronolog 0.2.2); an older one writes an empty file.
A file moved or written again unchanged keeps the content it is recorded by.

Beside what a call costs, a read and a write cost one unit for every 32 KiB, a hole the same as any
other content, in a one-shot run and in a resident process alike. Making a file larger (`fd_filestat_set_size`,
`fd_allocate`) costs what writing the added bytes would, so 10 GiB cost 327,680 units. Writing to a
file of `/src` costs its whole size. The first change of a file costs what reading all that stays of it
would, unless that is more than 16 MiB and in pages. The first 16 buffers of a read or write,
descriptors of a `poll_oneoff` or blocks of 32 random bytes are part of the call's own cost; each one
after them costs 100 units, about what computing for as long costs. A call is paid for before it does anything, from what the program passed. Of a resident
process a call may cost more than is left of its step (`quantumFuel`): it is carried out and counted in
full, and the step ends after it.

A file's size is only what its author says, and nothing makes room for it on that word. A program or
library larger than an engine's module may be is refused without being read: starting it fails with
`ENOEXEC`, `dlopen` with `file too large`.

A run's output must fit
`WASI_PROC_V3_OUTPUT_LIMITS` (64 KiB of canonical JSON, the bound its answer is stored under). An
output that fits is recorded as it is. One that does not records stdout, then stderr, as a blob
(`stdoutRef`, `stderrRef`, the stream itself then empty) until it fits, so a 300 KB `cat` works.
A stream that is not UTF-8 text is recorded the same way whatever its size: the blob holds its bytes.
A resident process's `stdout` and `stderr` are always text: bytes that are none appear as U+FFFD, as
on a terminal. A character split between two steps is in the `stdoutDelta` of the step that
completes it; until then `stdout` ends in one U+FFFD. Its files and pipes carry the bytes.
The bytes held back belong to the process and are in its checkpoint: a fork has them too, and each of
the two completes the character in its own output. `stderr` shows such a character once it is complete
or the process has ended by itself; of a process that is killed, it is missing.
`stdout` and `stderr` hold all the process printed since it began, `stdoutDelta` what the step added.
Where a step's output does not fit, the files it writes first go by reference, as one `writeTree`
where they share a directory. If that is not enough, `stdout`, then `stderr`, then `stdoutDelta` keep
their last 32,768 UTF-16 units, then half as many, and so on until it fits, cut at a character.
Beside each one cut is its whole length in bytes (`stdoutBytes`, `stderrBytes`, `stdoutDeltaBytes`),
and beside a cut `stdoutDelta` the blob of the bytes the step wrote (`stdoutDeltaRef`; of more than
4 MiB, the last 4 MiB). None of these fields is there otherwise. A checkpoint keeps the last 64 KiB
of each stream. A step that still does not fit is refused as below, and the process stays at the
step before; the same step would be refused again. `chronolog/proc-tree` keeps the four fields in the
process's record beside the texts (of several steps in one fact, the blob of the last one cut), and
shows a child's in the processes above it. What a child writes to the standard output or error it
shares with its parent joins the parent's streams at the parent's next step; of a cut text, its end.
This is for people to read: no program can read it. What one program reads of another goes
through a pipe or a file, which lose nothing. At most the last 64 KiB of it wait in the parent's
inbox. `childBytesSkipped` in the parent's record is how many bytes its streams lack.

A step takes from the inbox, in order, what its inputs hold beside the rest (64 KiB of canonical
JSON); the rest waits for the next step. Children's output is taken in parts, input
whole. A `deliver` that would not fit in one step with the input that waits is refused
(`proc:inbox_full`), as is one past 128 deliveries. 16 KiB of a step's inputs stay free of it, so
that it still fits once the process holds more pipes. Signals and new window sizes are never
refused and drop no input; one that still waits is not queued twice.
The step history keeps the last 8,192 units of `stdout` and, where that is not all, `stdoutBytes`,
so a fork of an earlier step says that it shows the end.
A stream past `WASI_PROC_V3_MAX_STDIO_BYTES` (4 MiB), or an output that still does not fit, refuses
the run as `{ rejected: 'wasi:output_too_large' }`, a deterministic answer that keeps its read
set, instead of a host fault on every replica. Storing a blob costs no fuel: usage is fixed before
the output is recorded, so it is the same however a file or stream is recorded.

A `posix/v1` process proof records every write and stream inline, so a run whose output names a
blob is not provable (`WASI_PROCESS_NOT_PROVABLE:large_output`), and a proof whose output the
runtime would record otherwise is not adopted (`WASI_PROCESS_PROOF_OUTPUT_NOT_INLINE`).

### Content lists

A directory of a source repository and the file list of a `writeTree` are texts that name other
content. What stores or moves content follows the links of CAS nodes and reads no text, so each such
text stands behind a node that links it and all it names (`contentListNodes` and `openContentList` in
`@chronolog/records`, exported by `@chronolog/peer-session`). The service takes a write that names the node only when it holds everything
the node links, at any depth.

- **The root node.** Its bytes are the JSON `{"format":"chronolog-content-list/v1","text":…}`, with
  `text` the reference of the text: a `cas:` reference, a public blob reference or a sealed one. It
  links the text (a blob's root, a sealed content's `id`) and each content the text names, without
  repeats, in ascending order.
- **Groups.** When the text names more than 64 different contents, the node does not link them itself
  but groups of them: one for each value of the first hex digit of their hashes. `groups`, the third
  field, lists the groups' hashes in ascending order, and the node links those and the text. A group
  is a node with the bytes `{"format":"chronolog-content-list/v1"}` that links its contents, or, if it
  has more than 64, has `groups` by the next digit. A list may name any number of contents.
- **A source tree.** The text of a directory is the JSON `{"format":"chronolog-source-tree/v2","entries":[[name, mode, sha, ref], …]}`
  in Git's order. `ref` is the content reference of a file, the root node of a directory
  (`"cas:sha256-…"`) or null for a submodule. In a commit pushed to `chronolog/source`, `treeRef` is
  the root node of its root directory (`"cas:sha256-…"`).
- **In a private domain** the text and the files are sealed and the nodes are in clear. They show how
  many pieces there are and which ids belong together, and no names. The root node holds the sealed
  text's reference, so the size, media type, group and epoch of the text are in clear too. A sealed
  write declares the root node of its commit by name (`submit({ updates, content: [root] })`).

Store the files, the texts and the nodes first, then submit. What is refused:

| What | Answer |
| --- | --- |
| A write that names a list of which the service lacks a part | `CONTENT_UNAVAILABLE` |
| A sealed write that does not declare the root node | `content:undeclared` |
| A commit whose `treeRef` is a content reference and no node | `source:tree_not_a_list`: update the tool that pushed it, then push again |
| Any other `treeRef` that is no `cas:` reference | `source:invalid_tree_ref` |
| Reading a directory whose node is no list, or that names content its list does not link | `IO` (29) in `/src` |
| A `writeTree` with such a list | `vfs:invalid_tree` |

A `chronolog/source` topic whose state has another format than `chronolog-source/v3` is an empty
repository, without branches, protection of `main` or a mirror.

The last two answers are the same on every device: a reader compares all names with all links at once, and
asks the store for no name.

### A resident process's /tmp

A one-shot run has a private `/tmp` that ends with it. A resident (proc-tree) process has one too.
It lives as long as the process, listed at the root beside `/mnt` and `/pkg`. It is the
process's own: never on the drive or in its history, never staged as a command, and outside
`vfsAllow`. A program it runs inside its step (`posix_spawn`) shares it, as in a one-shot run; a
child that runs as a process of its own starts with an empty one, and a fork with a copy, as with
memory. A process opens, creates, writes, reads, lists, stats, removes and makes directories
in it with the same calls as on the drive, and can run or load a program from it.

Its bytes are kept in the process's checkpoint, so a step that resumes it sees what the last
step left, on whichever replica resumes it: one that ran the last step, one that restored the
checkpoint cold, or a fork. A checkpoint links a `chronolog-proc-tmp/v2` node (canonical JSON
`{ format, nextIno, dirs: [[path, ino]], files: [[path, ino, ref, size, stored]] }`, paths below
`/tmp` and strictly increasing, linking each file's content: a blob, or a page tree for more than
16 MiB). `stored` is what the file counts toward the cap, its holes apart. A file a step did not
change keeps its content, and one restored is read only when the process reads it. Reading it back costs no fuel, so a
process cut into slices is charged what it would be charged in one step. A checkpoint whose node
is not one, names a file outside its directories, does not link its content or holds more than the
cap is refused (`wasi:invalid_checkpoint`). Open files, and drive files not staged yet, are linked by
the checkpoint the same way, as `{ size, stored, ref }` or `{ size, stored, pageRoot }`.

The separate canonical directory manifest is limited to 1 MiB and 65,536 JSON nodes.
A larger manifest cannot be checkpointed (`wasi:run_failed`).

Build tools can touch existing temporary paths with `path_filestat_set_times`.
Temporary timestamps remain fixed at zero. Missing paths and invalid flags are refused.
The call does not mutate drive or package metadata.

All of `/tmp` together may hold at most the descriptor's `maxMemoryBytes`, holes not counted: a write that would take
it past that answers `NOSPC` and writes nothing. A process whose environment names no `HOME` gets
`HOME=/tmp`, so a program that keeps files under `~` (IPython's profile directory, pip's cache)
finds a writable home that never reaches the drive.

### Renaming and removing directories in a resident process

A resident process renames (`path_rename`) and removes empty directories (`path_remove_directory`)
as POSIX does, so pip's atomic installs (a temporary file renamed over `RECORD`) and its temporary
directories' cleanup work:

- In `/tmp`, a rename moves a file over a missing path or a file, and a directory, with
  everything below it and their inodes, over a missing path or an empty directory. A directory
  moved below itself answers `INVAL`, and the `/tmp` root never moves or goes (`ACCES`).
- On the drive, a directory, or a file the drive already holds, moves by reference. A file the
  drive holds is committed, or written before an earlier rename in the step. The step stages the
  commands for what it did so far, then `move { from, to }`, with `overwrite` when the rename
  replaces a file or an empty directory. It then goes on from the drive those commands leave.
  - The drive moves the entries with their pages and blob refs. The step never reads or copies the
    bytes, so a pip upgrade that stashes a package directory moves it whole.
  - Later lookups in the step find a moved entry where the moves left it. Its read set names the
    path where the entry stood in the committed tree.
  - A directory may not replace a non-empty directory (`NOTEMPTY`) or a file (`NOTDIR`), and may
    not move below itself (`INVAL`). A run without a drive tree answers `NOSYS` for a directory.
  - A file written since the step's last rename moves with its bytes, as a `delete` of the old
    path (when the drive held it) and a write of the new one. So does a file linked since, which
    then leaves its link's `writeTree`.
  - A one-shot run moves the same way: its staged commands are sealed at each such rename, then
    the `move`, and its lookups and listings translate through its moves. Its directories in
    `/tmp` move with everything below them, and the refusals are the resident host's. The
    `posix/v1` proof host (`proofs/wasi/core/src/vfs.rs`) mirrors it; both answer the shared
    vector in `proofs/wasi/fixtures/vfs-moves.json` alike, and they change together.
  - A proc-tree process may stage a `move` only with both ends within its `vfsAllow`.
- A rename never crosses between `/tmp` and the drive. It answers `XDEV`, and `shutil.move` copies
  the file instead.
- A descriptor open on a renamed file, or on one below a renamed directory, follows it. One open
  on the file a rename replaces keeps its bytes but no longer writes to the tree.
- `rmdir` answers `NOTEMPTY` for a directory that lists anything: committed entries, files
  written or linked in the step, and entries outside a narrowed `vfsAllow` all count. On the
  drive it stages a `delete` of a directory the drive held. Within the commands between two
  renames, deletes are staged deepest first, as in a one-shot run, so a directory's files go before
  it. A `link` or `mkdir` into a directory removed earlier in the step makes it again.

## Images: packages many descriptors share

A descriptor may name an **image** (`image: casRef`, stored with `putWasiImage`): one node
(`chronolog-wasi-image/v1`) naming up to 4096 packages and linking each, so the image is one
content root. A run mounts the image's packages at `/pkg`, and the descriptor's own `packages` over
them (`wasiProcV3Packages`); everything after that (spawning, limits, read sets, proofs) sees the
same package map an inline descriptor would give.

The descriptor names the image without linking it. A descriptor and what it links stay small, so a
replica that faults a descriptor in fetches its program, not the image. Before it runs or adopts a
proof, the derivation table fetches the image node by itself (`fetchClaimNodes`), and before it
runs, the image node and every package's root alone, with the program and the drive files the
descriptor's latest answer read ([run prefetch](LAZY_MEMORY.md#run-prefetch)); the run then loads
only the packages it reads, each as a tree (below). Where the table can fetch none of these first
(a table without `prefetchRun`), the run's read of the image faults on that node alone
(`MissingContentNodesError` from `readWasiImage`), so the fold fetches it by itself, never with
every package it links. Whoever binds such a descriptor declares
the image as content (in the binding's config), so the log, or a host's shared store
([shared content](PERFORMANCE.md#shared-content-one-copy-per-host)), holds it.
`wasi-proc-v3.test.ts` runs an image descriptor on a store without an unused package and matches
the inline run; `log-shared-content.test.ts` checks that a cold executing device fetches the image
node and the one package its run reads, and of another package only its root, alone.
`wasi-package-faults.test.ts` checks the same of a cold scratchpad's run: the image node alone, a
library it reads whole in one closure answer, all of it in the scratchpad's overlay and none in the
replica's store, and a package root still fetched alone when the request for its fellow roots
fails.

## Loading packages and drive files

A run reads its store synchronously and restarts on a node the store does not hold yet. A fault
inside a content tree the run reads whole (a package's library, a package file it reads, a drive
file's pages or blob, the program, an HTTP response body) loads that whole tree breadth first, 128 nodes at a time, before the run
starts again, so a cold run restarts about once per tree instead of once per node; a resident
process does the same for each step. A lookup of a package file outside its `/lib` (a `stat`, or
an open for its size: CPython resolving `sys.executable`) loads only the file's root node, with the
roots of the files beside it, each alone; a read of the file then loads that file, never the rest of
the package (`wasi-proc-v3-pkg-lookup.test.ts`). The loaded nodes are retained for the run (beyond the
store's LRU cache) up to the store's `maxRetainedBytes` (`DEFAULT_CAS_RETAINED_BYTES`, 512 MiB),
and released when the run ends. Size it for the largest toolchain a device runs: clang with
libc++ headers and CPython with its standard library are 150 to 300 MB. A tree past the bound is
not held whole: each fault in it loads the node with read-ahead, which may fill at most half the
bound, so the nodes the run reads stay held. A run that keeps faulting (many small files, one after
another) also reads ahead: from its fifth stop on, each loads twice as much as the one before (256 KiB
first) of the drive's index and of the files after the one it faulted on, or of the rest of its package
or tree. 600 files of a cold drive are some ten stops (`wasi-proc-v3-repeated-work.test.ts`; for a
resident process's step, `wasi-proc-v3-read-ahead.test.ts`). A run whose reads alone exceed the bound (and the
cache) cannot finish and fails with `WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED`, on every device with that
bound. Loading only changes what is in memory: output, reads and fuel are the same however warm
the store is (`wasi-proc-v3-run-io.test.ts` compares a run through a 256 KiB cache with a warm
one). A resident process's program is read from the store once and reused across steps. A side
module whose file the store has not loaded interrupts the step like any other fault; it never
fails the `dlopen`, so a cold device records what a warm one does.

A run never loads a mounted package whole. Its root node (the package
and its file list) and its library's index are read alone, without what they link: a `stat` of
`/pkg/<name>/lib` needs the root alone, and a listing of it the index alone. A fault on a root
names every mounted package root the store does not hold, and a fault on a library's index names
the index of every library whose `/lib` the run looked at (a search path lists each in turn, as
Python's path finder does on an import). All of them come in one request, each alone, through the
requests already in flight, so an idle prefetch of one is joined rather than repeated
(`MissingContentNodesError`, `FoldInterruptedError.nodes`). A run that stats N packages restarts
once, not N times, and fetches none of their files. A file below `/lib` loads its library's tree.
Any other file, the program among them, loads alone: a command that reads nothing of its library
fetches none of it. Which nodes are fetched never changes what
a run reads: `wasi-package-faults.test.ts` (peer-session) checks that a cold replica gets the
output and fuel of a warm one, asks once for all the roots, and fetches no file of a package it
only stats, and no file of another library when it reads one.

In a resident process, an engine stack overflow (the host's own stack, below the program's
metered depth limit) is a host fault: it depends on the engine and the thread, so it is never
recorded as the process's outcome, and the step stays unavailable on that device.

A recorded refusal never carries an engine's words. V8, SpiderMonkey and JavaScriptCore word a
trap, a link failure or a host error differently, and an outcome is hashed into the history. So a
step that throws is named by what it threw (`continuationRejection`):

- The runner's own refusals (`WasmContinuationFailure`) keep their code:
  `wasi:wasm_continuation_<reason>`.
- A module the engine will not compile or link is `wasi:module_rejected`.
- A module over the compile budget (below) is `wasi:module_too_complex:function_<index>:locals_<n>:blocks_<n>`.
- A trap outside the runner's watch is `wasi:wasm_continuation_guest_trap`.
- Anything else is `wasi:run_failed`.

The engine's text is kept only as an unhashed `diagnostic`. A pure Wasm reducer's crash is
recorded the same way: `reducer:crash` with detail `trap` or `host_error`. A QuickJS limit code
(`vm:limit`, `vm:stack_exhausted`) comes only from QuickJS's own error class and the pinned
engine's exact message, never from a pattern a program's own error could match.
`packages/materializer/src/engine-neutral-failures.test.ts` throws each failure in each engine's
words and requires one outcome and digest.

## Program limits

A `wasi-proc-v3` package may set limits for every run of its commands in `tool.limits`:
`maxMemoryBytes` (a whole number of 64 KiB pages, at most 4 GiB) and `maxFuel` (a positive safe
integer). They are part of the package node, so a package reference pins them with the code.
They apply wherever the command starts: as a run's program, and when any process at any depth
spawns it as `/pkg/<name>` (the path `posix_spawnp`, `exec` and `system()` resolve a command to)
or through `chronolog_proc.spawn`. `make` calling `cc` and `pip` calling a compiler give the
compiler its own limits. A program file run by its path (a drive file, or a file inside a
package) and a raw Wasm blob have no limits of their own.

A resident process's program carries its memory maximum from compilation
(`compileWasmContinuation`'s `maxMemoryBytes`), so it cannot be clamped. A descriptor admits it
only when that maximum is at most the descriptor's `maxMemoryBytes`: `putWasiProcV3Descriptor`
refuses a larger one when it binds (`WASI_PROC_V3_PROGRAM_MEMORY_EXCEEDS_DESCRIPTOR`), and an
executor checks again before the process's first step and refuses to run it. It is a
configuration error, so no replica records an outcome for it. Compile the program for the memory
the descriptor gives it.

The descriptor's `maxMemoryBytes` and `maxFuel` stay the tree's caps; a package cannot exceed
them:

- **Memory.** A program's maximum is its package's `maxMemoryBytes`, clamped to the
  descriptor's `maxMemoryBytes`; without one it is the descriptor's. The maximum is compiled into
  the program's metered module (the compiled-module cache keys on it) and into each library it
  `dlopen`s, which shares the process's memory and counts toward it. A program that asks to grow
  past its maximum sees `memory.grow` fail (`malloc` returns `NULL`), on every host. Files stay
  bounded by the descriptor's cap.
- **Fuel.** A process runs within a budget taken from what the process that starts it has left:
  its package's `maxFuel` when that is less, otherwise the rest of its parent's. A run's first
  program takes its budget from the run's fuel. Its own children run within its budget, so a
  child without a budget of its own shares its parent's. A process that uses its own budget stops
  as `RLIMIT_CPU` stops a Linux process: its parent's `waitpid` reports `SIGXCPU` (24), and
  `chronolog_proc.spawn` answers exit code 152 with `"signal": 24` and the output so far. The
  parent pays exactly the budget and goes on. A run whose first program uses its own budget
  ends as `wasi:fuel_exhausted`, as when the run's fuel runs out.

**Clamped, not refused.** A package's limits say what its program may need; the descriptor says
what this tree admits. A package is shared across trees, and a memory maximum is a ceiling the
program grows into, not a reservation: refusing a package that asks for more than a tree's cap
would make the same `cc` unusable in that tree even for inputs that fit. Clamping keeps both
pins deterministic: the effective limits are a function of the package node and the descriptor,
which the run's derivation names by content. Fuel already works this way: a run's `maxFuel`
input is clamped to the descriptor's, and a budget is clamped to what its parent has left.

Limits are part of what every replica runs: an executing replica, a replay and a trusting
replica's checks derive them from the same package and descriptor, and a limit hit is a recorded
outcome (a failed `memory.grow`, a `SIGXCPU` status). A host that cannot grow a program's memory
below the program's maximum (it is out of memory itself) raises a host fault in both hosts, and
the run stays unavailable on that device. A `posix/v1` process proof commits each package's
limits in its pre-state and the reference engine applies them as the runtime does, so a proven
run is proven under its limits; adoption requires them to be the packages' own
([process proofs](WASI_PROCESS_PROOFS.md)).

## Stopping a runaway program

Every runaway program must be stoppable, so no page waits on a run it cannot stop.

- **Jobs run in slices.** A resident process (a job) compiled with `polls: 'io+fuel'`
  ([continuations](WASM_CONTINUATIONS.md)) stops where it waits and also at the first slice stop
  (the top of a loop iteration, or entry to a function that calls into the program) once its
  step's `quantumFuel` is used. A program that never waits (`while True: pass`, a C
  infinite loop) then runs as a series of short steps, each a fact of its own. Give a job a slice
  well below its `maxFuel` (`halt.quantumFuel`, for instance 500 M fuel with `fuelPolicy:
  'per-transition'`). Resuming slice after slice gives the same output, fuel and memory as one
  long step. The stop is a fuel count, never a clock, so every replica stops at the same point.
- **Budgets a spawn does not set.** Without `halt.maxFuel` a process in quanta has 1,000,000,000 fuel
  for its life, 50,000 of it in each step unless `halt.quantumFuel` says otherwise; with
  `mode: 'runToCompletion'` it has 1,000,000. An endless loop can therefore take 20,000 steps, each a
  fact with a checkpoint in the log's history. Whoever steps processes automatically sets a limit of
  their own: how many steps in a row without output or a wait. `capabilities.fuelBudget` sets a firm
  ceiling for a process.
- **Signals land at the next boundary.** A boundary is where a step resumes the program and where
  it stops. A queued signal (a proc-tree `signal`, or Ctrl-C at the terminal) takes effect at the
  next one: a program that exports `raise` runs its handler there (CPython raises
  KeyboardInterrupt), even if its libc also imports `sig_next` for blocking calls. At a blocking call, libc still handles its own signals. A program without `raise` that takes signals itself through `sig_next` (or
  `chronolog_proc.poll_event`, which hands it every queued delivery) keeps them queued until it
  asks, and any other program gets the default action: SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2 and every other signal whose default ends a process end it with exit
  status `128 + n` (the step's output names `signal: n`); SIGCHLD, SIGCONT, SIGURG, SIGWINCH and
  the stop signals stay queued and change nothing. SIGKILL always ends the process at once. The
  signal is a recorded input of the step and the boundary is a fuel count, so the executing
  replica, a trusting one and a reopened one agree on where it landed. A signal to a process that
  has ended is refused (`proc:already_terminated`). Under `polls: 'fuel'` and `'io'` the same
  default actions apply at their stops.
- **A sliced job's children are processes.** See [child processes](#child-processes). A child
  that runs inside the step instead (no stoppable build, a pipe, a one-shot run) cannot stop at a
  slice: a signal queued for the job reaches it only when the step ends, and its own budget
  (`tool.limits.maxFuel`, [program limits](#program-limits)) bounds it.
- **A run this device prepares can be aborted.** `LogApplicationSession.submit` and `simulate`
  (also through a page's owner port) take an `AbortSignal`. An abort while the device prepares
  the write, including running its derivations before signing (`attest: true`), rejects with the
  signal's reason and leaves no fact and no claim: nothing it computed is recorded, so nothing
  needs to be deterministic about it. Once the write is stored the abort has no effect.
- **A one-shot run stops at once on a run lane.** Wasm cannot be interrupted on its own thread,
  and compiling a large program (CPython) to stop at slices just to make it abortable costs more
  than it saves. So a session given a run lane (`derive.runLane`: `createNodeWasiRunLane`,
  `createBrowserWasiRunLane`) runs each one-shot derivation of a write or preview prepared with
  a signal on a worker of its own, the same code on the same content. An abort terminates that
  worker: the write rejects at once, and the run leaves nothing behind, since the worker writes
  to the session's store only when the run ends. The next run starts on a new worker. A run that
  ends gives its worker back, and the lane keeps one idle worker warm, its compiled programs
  cached and the content its runs loaded held and checked (up to the store's `maxCacheBytes`)
  while the session's store is the same one and has deleted nothing: the next run fetches none
  of it again (`materializer/src/wasi-run-lane.test.ts`). A branch's `submit` and `simulate` (`LogBranch`, also through a page's owner port)
  take a signal the same way: an aborted batch rejects with the signal's reason, and the branch
  keeps nothing of it (no pending entry, no state change). Without a lane, or without a signal, a
  one-shot run runs on the session's thread and an abort takes effect when it ends. A sliced job step runs on the session's thread too: its slice
  bounds it. `tools/bench-stoppable-runs.ts` measures a program's one-shot run on the thread and
  on a lane, and its sliced build run to its end.
- **Proofs.** A `posix/v1` [process proof](WASI_PROCESS_PROOFS.md) proves a whole one-shot run
  and refuses a step (`WASI_PROCESS_QUANTUM_UNSUPPORTED`), so no proof can place a signal at
  another point. Proving a sliced job means proving each step from its checkpoint and recorded
  inputs; the boundaries are fuel counts, so such proofs would agree with every replica.

The bounded model [QuantumSignals](../specs/tla/QuantumSignals.tla) checks that a step does at
most one slice of work, that a signal lands only at a boundary, that no signal waits behind
running code unless the program takes its signals itself, that an ignored signal ends nothing
and that a finished process takes no signals. Tests:
`wasm-continuation-slices.test.ts`, `proc-tree-interrupt.test.ts` and `wasi-run-lane.test.ts`.

### Child processes

A job compiled with `polls: 'io+fuel'` runs a package command it spawns (`posix_spawn` of
`/pkg/<name>`) as a process of its own when the package has a stoppable build of that command:
`tool.continuation` maps a command name to a stored continuation program compiled with
`polls: 'io+fuel'` from its `bin` file. Nothing is compiled when the job runs. The child is the
proc-tree process `<job pid>.<child pid>` (`command` names what it runs), runs under the job's
descriptor, packages and capabilities, in slices of the job's `quantumFuel`, and starts in the
fact where the job spawned it.

- **Waiting.** `posix_spawn` returns at once. Under `polls: 'io+fuel'`, `waitpid` is a wait
  point: a job waiting for a running child stops (`waitReason: 'child'`, `waitPid`), and in the
  fact where the child ends the job learns its wait status (the exit code, or the signal that
  stopped it) and goes on. A short child is then a single fact. With `WNOHANG`, `waitpid`
  answers `EAGAIN` while the child runs. One fact runs at most 8 such chained quanta; the rest
  wait for the next step.
- **Fuel.** At the spawn the child's budget is its package's `tool.limits.maxFuel` when that is
  less than what the job has left, else the rest, as for a child inside the step. A job with a
  lifetime budget (`capabilities.fuelBudget`, or `fuelPolicy: 'lifetime'`) sets that much aside
  (`reserved`) while the child runs and pays what the child used when it ends. A job whose
  budget renews each step (`per-transition`) sets nothing aside: each step of its child may use the
  job's `maxFuel`, and the child has a budget for its life only where its package has one, so a long
  build runs to its end and Ctrl-C stops an endless one. A child that
  uses its own budget ends with SIGXCPU and the job's `waitpid` reports it; one that uses a
  budget it shared with the job leaves the job none, and both end with SIGXCPU.
- **Process IDs.** A job's tree numbers its processes from one counter: the job is PID 1 with
  parent 0, a child process sees the PID its parent's `posix_spawn` returned and its parent's
  PID (`proc_ids`), and a process's children, as processes or inside its step, get PIDs no other
  process of the tree has had. The job's record keeps the next one (`nextGuestPid`).
- **Terminal and signals.** Input to a job (`deliver`) reaches its foreground process: the child
  it waits for, down the chain. A signal to a job is queued for every process in that chain, each
  taking it at its next boundary, and `step: true` runs the one in front. Ctrl-C typed at a
  child's terminal reaches the processes waiting for it too. SIGKILL ends a job and the child
  processes it started. A job that ends on its own leaves its children running.
- **Output.** A child writes to the standard output and error it shares with the job: what it
  writes shows in the job's `stdoutDelta` in the same fact and joins the job's streams when the
  job next runs.
- **Pipes.** A child's descriptors 0 to 2 may be pipe ends, as `subprocess.run(capture_output=True)`,
  `Popen` and a shell pipeline give them, and so may descriptors from 4 on that its spawn passes
  it explicitly: a file action `dup2(old, fd)` with `fd` above 2, `dup2(fd, fd)` included, keeps
  `fd` open in the child, as `pass_fds` does (at most 16). Such a pipe becomes a pipe between processes, kept by
  the process tree (`pipes` query): it holds up to 64 KiB, stored as content between steps, and
  knows which processes hold its read and write ends. A blocking read of an empty pipe, a write
  to a full one and a `poll` on such ends wait (`waitReason: 'pipe'`) while another process holds
  the other end; a read once no writer is left is end of file, and a write once no reader is left
  fails with `EPIPE`. In the fact where a step changes a pipe (its bytes or who holds it), the
  processes waiting on it go on (up to the fact's 8 chained quanta; others are left ready to step).
  A process that ends, by exiting or a signal, lets go of its ends. A fork (the `fork` command)
  holds the ends its process holds when it forks and gets a PID of its own; a fork of an earlier
  step holds none, and the ends its checkpoint has read end of file. A descriptor set `O_NONBLOCK`
  answers `EAGAIN` instead of waiting. Under `polls: 'io+fuel'`, `fd_write` is a wait point like
  `fd_read`.
- **A child inside the step that would wait on a pipe.** A child running inside its parent's
  step cannot stop there. When it would wait on a pipe between processes that was there when
  the step began, and another process can still add bytes (a read) or make room (a write), the
  step is given up: the process stays as it was before it, its input kept, pays the fuel the
  step used, and waits (`waitReason: 'pipe'`); once the pipe changes the step runs again from
  its start. A pipe made in that step, or one that cannot change in its favor (a read of a full
  pipe, a write that filled an empty one), answers `EAGAIN` as before: such a child gets no more
  than one pipe's 64 KiB from another process.
- **What stays inside the step.** A command without a stoppable build, a program file, a child
  whose descriptor 0 to 2 is a socket, one passed a socket, a file or descriptor 3 (its
  preopened root), the children of a child inside the step (it cannot wait for them), and every
  child of a one-shot run. A child process gets its descriptors 0 to 2 and those passed to it:
  its other descriptors close, as if close-on-exec.
- **Proofs and replicas.** Each child step is an ordinary proc-tree step: replicas that execute,
  trust a claim or fold lazily treat it as any other. Process proofs do not cover steps.

The bounded model [ChildProcesses](../specs/tla/ChildProcesses.tla) checks that a job and its
child never use more than the job's budget and that the job's ledger counts the child's fuel,
that the reservation covers a running child and is released when it ends, that a job never
waits for a child that ended, that Ctrl-C while the job waits reaches the child and that a child
that used a shared budget ends the job. The bounded model [ProcessPipes](../specs/tla/ProcessPipes.tla)
checks that a pipe between processes loses and makes up no byte and holds no more than its
capacity, that no process waits on a pipe that cannot change for it (a reader on a pipe no writer
holds or none can add to, a writer on room or on its reader's end), a step given up included, that a process that ended holds no end,
and that end of file comes only once every writer, a fork of one included, let go and every
byte was read. Tests:
`proc-tree-children.test.ts` and `proc-tree-pipes.test.ts`.

### Who may use a process

Each proc-tree process has four permissions, set at `spawn`: `compute` (step it, default
`writers`), `deliver` (type into it or send it messages, default `owner`), `signal` (default
`owner`) and `fork` (default `owner`). Each is one of `owner` (the account or key that spawned
it), `writers` (whoever may write the topic: members with the writer role and, where the log
takes guest writes, guests), `members` (members with the writer role only, never a guest),
`admins`, `anyone`, or `{ principals: [...] }`. An administrator may always. A child process
takes its job's permissions when it starts.

`setPermissions { pid, permissions }` changes some of them on a process that has not ended: only
its owner or an administrator may (`proc:permissions_denied`), only with those four names and
rules (`proc:invalid_permissions`), and the change reaches the child processes it runs. So a
shared terminal spawned with `deliver: 'writers'` becomes read-only for guests with
`setPermissions { pid, permissions: { deliver: 'members', signal: 'members' } }`, while members go
on typing. Test: `proc-tree-history.test.ts`.

## Optional execution engines for wasi-proc-v3

An explicitly registered program jet can call `await input.runWithEngine(instantiate)`. Its synchronous `instantiate(meteredBytes, imports, wasmHash)` returns an object with WebAssembly-compatible exports for memory, the mutable fuel and depth globals, and `_start`. The hash is SHA-256 over the *instrumented* bytes. Changes to the memory cap or instrumentation therefore select a new artifact. The engine must also segregate machine code by engine version, target and compiler flags.

The host supplies the WASI and Chronolog imports, VFS, log queries, child spawns and accounting. Engines receive a copy of the instrumented program. Throw an error with `code: 'WASI_JET_UNSUPPORTED'` to retry the invocation from scratch using JavaScript WebAssembly. Audits use that independent executor and quarantine divergent jets. A fresh run with `auditMode: true` bypasses the jet and the result cache. The runtime loads no native dependencies by default. Resumable Asyncify quanta use the portable executor and support [fenced HTTP waits and timers](PROC_HTTP.md).
