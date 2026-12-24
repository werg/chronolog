# Portable Wasm continuation experiments

These experiments test the difficult execution questions behind a direct Wasm OS:
automatic suspension inside ordinary guest control flow, followed by real compiled Linux bootstrap
and userspace boundaries.
Each result applies only to its declared input and state inventory. The separate
[experimental Linux step profile](DERIVATIONS.md) requires local execution and an exact
descriptor registration. Its availability does not qualify arbitrary Wasm modules.

The production bounded-command contract remains [WASI processes](WASI_PROCESSES.md). These
experiments do not change its fuel-exhaustion or atomic-failure semantics.

## Run the evidence

From the repository root, with the pinned dependencies installed:

```sh
corepack pnpm exec vitest run \
  packages/materializer/src/wasm-continuation-prototype.test.ts \
  packages/verify/src/wasm-continuation-prototype.test.ts \
  packages/verify/src/native-wasm-metering.test.ts \
  packages/verify/src/tla-specs.test.ts \
  packages/verify/src/wasm-metering-vectors.test.ts

corepack pnpm test:verify-determinism
```

The last command executes the same prepared automatic-continuation module in two independent
Node processes and, when available, Chromium. `--require-browser` makes an unavailable browser
fail the gate. The probe compares final observations and the digest of the complete checkpoint
sequence. A local Node pass with a browser skip does not establish browser equivalence.

## Automatic control-stack suspension

The [compiler](../packages/materializer/src/wasm-continuation-compiler.ts),
`compileWasmContinuation(bytes, options)` (exported from `@chronolog/peer-session/kernel`),
accepts ordinary Wasm without guest yield calls. It lowers exceptions, applies the existing
deterministic metering, NaN and weighted call-depth instrumentation, adds the stop points, then
runs the pinned Binaryen 123 Asyncify transformation. Asyncify's `asyncify-in-secondary-memory`
mode puts its serialized control stack in a separate memory, so it cannot collide with the guest's
heap, C stack, `memory.size` or `memory.grow`. Binaryen loads on first use.

Options:

- `maxMemoryBytes`; `stackMemoryBytes`, the most memory for the frames of calls nested deeper than
  the engine's stack holds (default 16 MiB, [below](#calls-nested-deeply)). A program that needs
  more ends with `WASM_CONTINUATION_DEPTH_EXHAUSTED`. What is not used costs nothing; `allowWasi`.
- `polls`: `fuel` (default) stops after any fuel check, so a process runs in bounded quanta. `io`
  stops only where the program waits: a `fd_read` or `poll_oneoff` that would block (`EAGAIN`) or an
  `await_input` that finds nothing stops, then calls again once resumed. After a `sched_yield` it
  stops only if the quantum's fuel is used or the host asks for it. A quantum then runs until the program waits or exits, and Asyncify instruments
  only the functions that can reach such a call. `io+fuel` stops where the program waits, as
  `io` does, and also at the first slice stop once its quantum's fuel is used, so a program that
  never waits still runs in bounded quanta. A slice stop sits at the top of every loop iteration
  and on entry to every function that calls into the program (directly, through the table, or
  into another module), the only other way to run long. A function with neither (a leaf, or
  one that calls only the host) gets none, and Asyncify leaves it as it was unless it calls one
  that may stop. The fuel checks themselves are unchanged, so a run is charged the same fuel
  under `io` and `io+fuel`; only where it may pause differs. The program tests its fuel against
  a slice mark the host sets each quantum (`__chronolog_continuation_slice`, never in a
  checkpoint), so only a quantum's last stop calls the host. Past the mark, a quantum runs at
  most until the next stop: the rest of each frame on the stack run forward without a loop or a
  call into the program, so at most the static fuel of each such function and of the host-only
  or leaf functions it calls, for the frames on the engine's stack (at most `WASM_MAX_CALL_DEPTH`,
  1024) and those that come back to it meanwhile, plus the length
  charge of a bulk memory operation and the work of a host call. Use it for jobs
  ([stopping a runaway program](WASI_PROCESSES.md#stopping-a-runaway-program)).
- Under `io` and `io+fuel`, a program that exports its libc `raise(signo)` (and does not take
  signals itself through `wasi_ext.sig_next`) gets its signals where it waits: a wait that would
  block first raises each queued signal (CPython's handler raises KeyboardInterrupt on SIGINT) and
  answers `EINTR`. Under `io+fuel` it also raises them where it resumes after a slice stop (one
  call per stop, to a routine that stops and then raises). The export is removed.
- A program that takes no signals (neither `raise` nor `sig_next`) gets each signal's default
  action from the host at a quantum boundary, under every `polls`: see
  [stopping a runaway program](WASI_PROCESSES.md#stopping-a-runaway-program).
- `optimize`: `fast` (and `auto`) runs Asyncify at optimization level 1, which merges each
  function's temporaries before Asyncify adds the code that saves every local, and then cleans each
  function on its own, so memory stays bounded by the largest function. Without it a function
  with thousands of call sites keeps a local per site, and the engine's frame for it can exceed its
  stack. `size` also folds code and merges duplicate functions. `none` skips both.
- `side`: compile a side module (docs/WASI_DYNAMIC_LINKING.md).

The program records its `profile` (the compiler, `polls` and `optimize`), from which a process
builds the side modules it loads, and which its checkpoints commit to.

The [runtime](../packages/materializer/src/wasm-continuation-prototype.ts) creates a fresh
`WebAssembly.Instance` for every quantum. It transfers the memory, the call frames and every mutable
numeric global, including the original metering globals. Asyncify's own globals are left out: a resume
sets them, and what a stop leaves in them would tell where quanta ended. Floating-point globals
use Wasm integer-bit accessors so signed zero and NaN payloads do not depend on JS number
conversion. The original guest memory can be unexported or initially zero pages.

The supported subset is deliberately explicit:

| State or feature | Current automatic prototype |
|---|---|
| Numeric Wasm32 locals, operands and nested direct calls | Serialized by Asyncify and tested across fresh instances |
| Indirect calls through static function tables | Supported; identical pinned code reconstructs immutable tables |
| Mutable numeric globals, including unexported globals | Captured as exact bits |
| Guest memory, growth and active data segments | Captured; active initialization is overwritten by the restored image |
| Bulk `memory.copy` and `memory.fill` | Metered with the existing dynamic byte debit |
| Guest host imports, imported memory and shared memory | Rejected before execution |
| Mutable tables, reference values and external-reference tables | Rejected before execution |
| Passive data/element segments, `memory.init` and `data.drop` | Rejected before execution |
| Exceptions, standard and legacy | Lowered to ordinary Wasm before instrumentation; the in-flight exception is a mutable global ([exceptions](WASI_PROCESSES.md#exceptions)) |
| Wasm start functions, SIMD, threads, tail calls and memory64 | Rejected by the admitted subset or existing instrumenter |

Both memories require an engine with Wasm MultiMemory support. A guest
trap, depth exhaustion or hard-fuel failure returns no continuation. The caller's supplied
checkpoint remains unchanged. This failure boundary currently covers pure guest state; a future
host adapter must stage its own changes before this guarantee can cover host resources.

The [unit tests](../packages/materializer/src/wasm-continuation-prototype.test.ts) exercise
automatic tight-loop suspension, memory separation, deterministic compiler settings and the end of
the memory for frames. The [independent Layer 3 tests](../packages/verify/src/wasm-continuation-prototype.test.ts)
compare against the original instrumented execution and cover live operands, nested indirect
calls, active data, memory growth, hidden i64 values above JS's exact-number range, f32/f64 signed
zero and NaN bits, different quantum schedules, malformed checkpoints and explicit unsupported
features. Repeated suspension cannot get a program past the memory for its frames.

### Calls nested deeply

An engine's stack holds a number of calls that differs between engines, so the metering ends a
one-shot program at a counted depth. A program that can be stopped goes on: its frames can be written
to memory anyway ([`ContinuationFrames`](../packages/materializer/src/wasm-continuation-frames.ts)).

1. The program's calls run in chunks of at most 336 units of depth (`WASM_CONTINUATION_CHUNK_DEPTH`).
   Every function that calls into the program, or has more than 256 locals, already compares its depth
   with a limit on entry. The limit is now the chunk's. A call past it leaves its arguments in the frame
   memory and calls the host, which runs it as the first of a new chunk.
2. Two chunks fit on the engine's stack. When both are full, Asyncify writes their frames out as for a
   stop, the host keeps them, and the call starts on an empty stack.
3. When it returns, the innermost chunk kept comes back and takes the result. A program that goes up
   and down by less than a chunk moves nothing.

A stop writes out the chunks on the stack as they are, and a resume rebuilds exactly those. All depths
are counted in the program. So where frames move, what that costs and which call is one too many do not
depend on the engine or on where quanta end. A checkpoint holds the frames in use and nothing else,
outermost first, each chunk with its module, function and depth; the pages of the outer calls stay
the same from stop to stop, and forks share them.

- Moving costs 256 fuel for each unit of depth, charged when a chunk leaves the stack. A stop or a
  resume charges nothing for frames.
- `stackMemoryBytes` counts what is kept off the engine's stack. One call more than it holds ends the
  program (`wasi:wasm_continuation_depth_exhausted`), and the last checkpoint stays as it was.
- What the host calls while the program waits for it (a library's constructor in `dlopen`) has what
  the program's chunks leave of the stack, at least 336 units. Its frames cannot move, because the
  host's own lie between them. Past that it ends the program in the same way.
- One frame of more than 1,024 units (about 16,000 locals) ends the program, as in a one-shot run.
- A chunk's frames have to fit into 4 MiB while they are written, or the quantum fails with
  `WASM_CONTINUATION_STACK_EXHAUSTED`. The largest chunk seen in CPython took 14 KB, 43 bytes a unit.

[Tests](../packages/materializer/src/wasm-continuation-deep-calls.test.ts) compare with the plain
program at the edges of chunks, in random programs stopped anywhere, across a loaded library, and on
a replica that has only the checkpoint. This is a second way to nest deeply besides
[`compileDeepCalls`](WASM_DEEP_CALLS.md), which makes one-shot programs that need no host for it.

## Source-pinned native metering experiment

The separate [native offline compiler](../tools/prototypes/compile-native-wasm-continuation.ts)
prepares explicitly audited native kernel/user fixtures. It uses the same
[bytecode meter](../packages/materializer/src/wasm-instrumentation.ts) through an internal
admission policy. Production `instrumentWasmModule` keeps its previous admission, return shape
and exact emitted bytecode. Independent [vectors](../packages/verify/src/wasm-metering-vectors.test.ts)
pin those bytes, successful fuel/depth/results and one-unit-short failures, including WASI and
page imports. They also retain the production rejection classes under every allowed option set.

The native compiler handles audited fixtures. Its caller supplies the
exact hash of the normalized source, a deterministic host adapter and the state audit. The original
bytes are validated before synthetic controls are added. Admission is limited to Wasm32, one
bounded memory (including imported shared memory), numeric values, static tables, a fixed list of
integer/bitvector SIMD instructions and nonblocking atomic operations. Reference values, table
mutation, vector floating-point arithmetic, exceptions, tail calls and memory64 remain rejected.
Raw `memory.atomic.wait32`, `wait64` and `notify` are rejected too: a prior pinned transformation
must replace them with the adapter's explicit logical wait/notification protocol.

The compiler applies the existing hard-fuel, weighted-depth and scalar-NaN rules, inserts automatic
soft polls, imports the synthetic ledgers, then runs Binaryen 123 Asyncify followed by
`simplify-locals`, `reorder-locals` and `coalesce-locals`. These passes remove unused temporaries and
reuse disjoint temporary-local lifetimes after Asyncify's flattening; they do not
change the pre-Asyncify debit schedule. Native cost units are canonical charges on normalized guest
bytecode, after the separately pinned wait/import normalization and Binaryen round-trip; they are
not a claim that the original kernel artifact's instruction layout is unchanged. A v128 local or
parameter counts as four scalar slots in the
native depth weight. Polls follow successful hard checks, so a failed hard debit cannot become a
successful soft checkpoint. Metering, compiler settings, transformed bytes and normalizer must all
be pinned as part of the consuming experiment's identity.

Preparation is trusted offline build work, outside guest fuel. Binaryen optimization can use
nonlinear work in the number of transformed locals; simplifying and removing unused locals before
coalescing avoids an observed resource explosion in the selected kernel. A source hash establishes
identity, not a bound on compiler work. The native experiment consumes fixed audited artifacts and
uses separate host limits for preparation; this API supplies no general untrusted compiler budget.

Every module of a machine receives the same mutable i64 fuel global. Kernel and user instances
belonging to one logical task also receive the same mutable i32 depth global. Different tasks retain
their own depth ledger. Entering a foreign module, creating an instance or changing the CPU owner
must not reset either applicable budget. The [native Layer 3 tests](../packages/verify/src/native-wasm-metering.test.ts)
generate instance-switch schedules, recurse across alternating imports and resume live vector
operands/locals in fresh shared-memory instances. Different quantum schedules preserve successful
guest observations and cumulative fuel; repeating one schedule reproduces its checkpoint bytes.

Original construction and checkpoint reconstruction have different accounting:

- Creating a **new guest instance** spends the current transition's real fuel, additionally bounded
  by `constructorFuelLimit`. Its original initialization is not free renewed credit.
- Recreating an **existing checkpoint's instance** uses separately bounded normalization credit,
  then restores the saved semantic fuel/depth, memories and globals. It must not add guest time,
  output, notifications or other semantic effects during this verification overhead.

Automatic polls remain disabled until an instance is registered. If the compiler proves the start
function has no post-start entry through exports, direct calls or element references, it omits that
function's impossible soft polls. All original hard/depth checks and imports remain. The proof
depends on the native rejection of other function-reference paths; an exported, directly callable
or table-referenced constructor keeps ordinary guarded polls. The result reports the normalized
`unpolledStartFunctionIndex`, or `null`. This avoids thousands of suspension sites in linker memory
initialization without exempting its work. Original constructor imports still undergo Asyncify;
the adapter must reject any actual constructor blocking or unsupported host behavior.

The prepared descriptor exports every original mutable global with an explicit semantic alias,
all per-instance continuation globals, the private Asyncify memory and the ledger/import names.
This native fixture codec currently requires i32 mutable globals; it does not silently serialize
arbitrary float or reference state as JSON. Normalizers can supply existing exported aliases for
original globals so semantic names such as `current_task` do not depend on debug sections. The
compiler includes those names in its emitted export aliases and therefore its transformed hash.

The native compiler returns two complementary inventories. `program.inventory` is the
independent [emitted-byte audit](#checking-prepared-native-state-before-instantiation).
`program.reconstructionInventory` is the compiler's
[`chronolog-native-continuation-inventory/v1` inventory](../tools/prototypes/native-continuation-inventory.ts).
It enumerates the guest and control memories, their sharing and bounds, every global and its
separate-ledger or saved-image role, fixed tables, data and element segments, function exports,
and host imports. It identifies the saved Asyncify-state and poll-enabled globals explicitly, so
an adapter can refuse a received rewinding or polling-disabled image before creating an instance.
The compiler compares the Asyncify state and polling control aliases from both inspections and
rejects disagreement. The adapter must pin the reconstruction metadata alongside the code and
compiler. Older experimental compilers that returned reconstruction metadata in `inventory`
remain pinned to their original revisions. The two formats cannot be substituted for one another.

This inventory makes unresolved obligations explicit. Passive data is labelled
`audited-constructor-normalization` even after the emitted-byte check has proved that segment
operations occur only in an unreachable-after-start constructor. The adapter still needs to
establish that constructor normalization is safe and deterministic. Mutable
tables, references and exceptions remain refused. The adapter must supply its complete host-frame,
executable-generation and resource inventory; independent execution still establishes ancestry.
The compiler rejects source inputs above 64 MiB before copying, hashing or decoding them, but this
size ceiling is not a general bound on Binaryen's nonlinear transformation cost. Frozen earlier
fixture compilers retain their original metadata and are not silently upgraded.

The OS adapter checks the
bounded received snapshot graph before allocating Wasm memories or running normalization imports.

Memory maxima are clamped in the actual memory declaration, including imported shared memories.
The existing production cost of `memory.grow` remains one opcode; the native adapter must check
aggregate guest and private-stack capacity before allocation or restoration. Per-memory maxima
are not a complete host-RAM or snapshot-copy bound. Host imports, passive segment normalization,
runtime clocks/entropy, buffered effects and every active host frame still need the exact adapter's
state codec and independent restoration checks. Shared memory here assumes one deterministic
executor; it makes no claim about concurrent workers.

### Checking prepared native state before instantiation

The [source-only inventory reader](../tools/prototypes/native-program-inventory.mjs) inspects
the **emitted bytes**, independently of Binaryen's symbol tables. The native compiler runs
this check before returning a descriptor. A loader can call
`validateNativeContinuationInventory(metadata, bytes)` after authenticating its pinned code
and before allocating memories or running any constructor. It returns the reconstructed
`chronolog-native-program-inventory/v1`, comparing the complete `program.inventory` when
present. Older pinned descriptors without this field can be checked using the same function.
Use the returned inventory for byte-level controls. The byte reader cannot independently
verify the compiler's separate reconstruction obligations or authorize a checkpoint.

The reader checks the guest and private memory declarations, the three shared-ledger/poll
imports, control signatures, and one saved i32 slot per mutable global except the shared
fuel/depth pair. It resolves semantic aliases and Asyncify state/data, poll-enabled and
growth-refusal controls by their actual global indices. The numeric suffix of a saved
export is **not** its Wasm global index. The module must import or export its guest memory.
Static function tables and active element segments are reconstructible from the same
pinned code. Table mutation, passive elements and unhandled instruction forms are refused.
The reader admits `memory.init` and `data.drop` only inside a start function with no
post-start path via direct calls, exports, or table elements. Thus no subsequently runnable
code can observe a changed segment lifecycle; this is not a generic codec for dropped data.

The parser takes at most 64 MiB of unshared Wasm32 bytes, with bounded section, vector,
name, and aggregate ABI sizes. It neither constructs an instance nor calls guest code.
This structural check does not authenticate the transform or prove its semantic costs:
separately pin the code hash, normalization, compiler and approved host-import policy.
Validate the enclosing snapshot and its resource limits before allocating or restoring it.
Never infer an accepted derivation profile or verified ancestry from a valid inventory.

## Soft quanta and hard fuel

The unpublished API makes the policy mandatory:

```ts
const program = await compileWasmContinuation(wasmBytes, {
  maxMemoryBytes: 16 * 1024 * 1024,
  maxCounterBytes: 32,
})

const step = await runWasmContinuationQuantum(program, {
  entry: 'run',
  args: [12],
  fuelPolicy: 'per-transition',
  maxFuel: 100_000,
  quantumFuel: 1_000,
}, previousCheckpoint)
```

`lifetime` retains one remaining hard-fuel counter across the entire execution. Its cumulative
fuel and final observations match uninterrupted execution. `per-transition` explicitly reloads
the bound hard cap before each transition; it preserves guest state and live call depth and records
the work of the complete prefix separately. This permits a process to keep advancing through
finite bounded transitions without one predetermined lifetime work allowance. It does not turn
hard exhaustion into a successful yield. The policy and hard cap cannot change on resume.

`quantumFuel` is an explicit input to the current transition and may differ on the next one.
Checkpoints record the previous allowance. The same ordered allowances produce identical
checkpoint bytes; successful executions under different schedules reproduce the same guest
observations and cumulative work, but need not produce the same checkpoints. Tests include a renewable prefix whose total work exceeds one
transition's cap, hard failure within one transition, and both directions of attempted policy
substitution.

Fuel here uses the existing instrumenter's raw debit units. Segments are charged before their
instructions execute. Polling occurs after the hard check, and Asyncify skips those already
charged instructions while rebuilding control flow. Thus unwind/rewind does not bill the guest
segment twice. A resumed transition can begin by executing work prepaid at its preceding
checkpoint. The production `standardFuel` cost schedule has not been changed by this experiment.

Soft suspension occurs at a metering site, with a deterministic bound on debit overshoot:
`quantumFuelUsed <= quantumFuel + maxFuelDebit - 1`. The compiler records the largest static
debit. For bulk-memory operations, the conservative maximum also includes the existing unsigned
32-bit length divided by 64: 67,108,863 units. This bound describes debit accounting, not an
instruction-perfect interruption or a wall-clock deadline. Reconstructing frames, copying memory
and compiling code have separate costs. The current snapshot copies full memory images; it is
not yet an incremental Merkle-page checkpoint implementation.

A per-transition scheduler must leave room for debit overshoot. An allowance too close to the hard
cap can fail before the next soft checkpoint. That transition produces no continuation; its prior
checkpoint can be retried with a smaller soft allowance under the same bound policy.

The transition index and cumulative work are BigInts. `maxCounterBytes` binds their unsigned
size, defaults to 32 bytes, and accepts 8 through 1,024 bytes. Counter exhaustion fails atomically.
This is an explicit resource bound; the prototype does not claim a mathematical infinity of
representable prefixes.

For a machine spanning multiple kernel/user instances, the source-only
[shared work meter](WASM_SHARED_WORK.md) supplies one transition cap, a separate
soft machine allowance and persistent per-task user slices. It charges restoration
and snapshot work to the hard cap without letting that overhead force zero-work
soft yields. This helper is not a new accepted profile or a replacement for the
single-module experiment above; its adapter must supply complete state and pinned
safe-point, host-work and failure semantics.

For nested user callbacks, the [interrupt work meter](NATIVE_INTERRUPT_WORK.md)
reserves each interrupted slice separately. A kernel return acknowledges only its
own reservation; work already done in a signal handler survives the return.

## Checkpoint identity and trust

A compiled program is a build with a key (`continuationBuildKey`): devices keep, claim and take builds instead of compiling them again, under the rules in [Dynamic linking](WASI_DYNAMIC_LINKING.md) (builds as claimed derivations).

The canonical checkpoint array commits to its format, prepared program, entry and exact argument
bits, fuel policy and cap, previous quantum allowance, transition index and cumulative work. It
contains the guest memory image, private Asyncify memory and complete mutable-global bit image.
The prepared program commits to raw source and transformed byte hashes, transform version,
memory/counter bounds, entry signatures and the compiler's state inventory.

The offline compiler is trusted in this experiment. The runtime checks the transformed byte hash
and metadata commitment; it does not independently reconstruct that inventory from an untrusted
program descriptor. Neither hashing nor a valid checkpoint codec proves that the asserted state
was reached. Resuming supplied bytes is a **conditional transition**, not verified ancestry,
initial task authorization, permission to adopt state or permission to release an external effect.

Production integration must declare the authority of its starting state and the computation it
claims to verify. Page-log readers (`LogSession` / `LogApplicationSession`) start from an acceptable
owner/admin-trusted checkpoint by default, after checking the votes that give its root, authority cut,
content and root. They fetch and fold the needed tail. Full genesis replay is
opt-in (`checkpoints: { trust: 'none' }`, including Paranoid pages), or the fallback when no
acceptable checkpoint exists. Continuation work must preserve that policy: accepting an explicitly
authorized trusted seed does not require independently reconstructing the history before it.

Pin the compiler and execution semantics, bind the accepted seed and exact authorized inputs,
then bind and verify each needed tail step's predecessor and selected budget. A computation proof
from that seed proves the conditional tail, not the seed's entire history. A local verified-prefix
capability may cache completed tail verification, with its seed and trust policy in the identity;
deserializing a checkpoint alone must not mint such evidence. Independently verified ancestry
remains a separate claim with its existing verification requirements. Resource closure and
retention remain explicit through fetch, verification and adoption. See the
[page-log checkpoint policy](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them)
and [derivations](DERIVATIONS.md).

Such internal quanta can be off-log view computations. They need no new fact merely because a
local supervisor computed another deterministic step. External inputs, chosen authoritative
state, scheduling choices that affect meaning, and effect releases still require their existing
application protocol. A live-view cache supplies neither settlement nor effect-delivery authority.

## Real Linux bootstrap boundary

The companion `werg/chronolog-os`
[bootstrap experiment](https://github.com/werg/chronolog-os/blob/codex/wasm-jobs-log-plan/experiments/linux-wasm/kernel-bootstrap-continuation.mjs)
also applies Asyncify to a real locally built Linux Wasm module. Its checked input kernel artifact has
SHA-256 `eb32452d41c9c4389fcfdebe7dc1f8abc397e0cf8153f0f3c80c4b64d8bd77a2`.
The experiment suspends after completed bootstrap host calls and restores the entire 1.5 MiB
shared memory, all five original mutable globals, private control stack, pending host result,
host trace and queued worker-spawn intention into fresh memory and an entirely fresh instance.

Schedules `[1]`, `[2]`, `[3]` and `[1, 3, 2]` complete in 10, 5, 4 and 5 transitions. They reproduce
the original untransformed bootstrap's observations and repeat the same checkpoint bytes for the
same schedule. Omitting the pending host result is rejected. The probe takes `--work` for the OS
experiment's prepared source/build workspace, `--binaryen` for the pinned Binaryen JS module,
and an optional `--kernel` overriding the built artifact.

This boundary is **before the queued kernel worker starts**. It proves preservation across the
actual module's bootstrap imports; it does not demonstrate a running task scheduler, userspace
syscalls, automatic fuel checks in that kernel, or live user/kernel control-stack suspension.
The separate task and userspace experiment below crosses that boundary.

## Real Linux task and userspace boundary

The companion [userspace experiment](https://github.com/werg/chronolog-os/blob/codex/wasm-jobs-log-plan/experiments/linux-wasm/kernel-user-continuation.mjs)
runs a pinned native C `/init` through the real Linux kernel under one executor. It performs a file
round trip, an explicit callback clone into a separate user memory, and a real `wait4`. At the wait
boundary, the captured invocation includes kernel → user → kernel frames and their deferred host
postludes. Fresh kernel/user instances, memories, globals, control stacks, wait queues and host
frames reproduce the retained-instance continuation through child exit and kernel termination.

The [recorded result](https://github.com/werg/chronolog-os/blob/codex/wasm-jobs-log-plan/experiments/linux-wasm/user-continuation-observed-result.json)
reaches `wait4` after 1,326 dispatches and terminates after 1,330, with child PID 26 and wait status
1,792. Repeated inputs reproduce the checkpoint and final snapshot; no wait result is delivered
prematurely, and syscall/clone postludes complete exactly once. Removing the saved wait host frame
causes restoration to fail. This is a fixed callback-clone fixture, not arbitrary POSIX fork,
general signal/exec replacement, untrusted checkpoint admission or automatic instruction fuel.

## Qualification beyond the original userspace gate

The companion [native Linux work](https://github.com/werg/chronolog-os/pull/2) extends the
original userspace gate with automatic kernel/user checkpoints, deterministic logical preemption,
bounded received-state admission, nested signal/exec qualification and paged CAS persistence.
Those source-pinned conformance fixtures retain their own compiler and host identities. Their
acceptance tests destroy participating instances at selected boundaries and compare complete
successors with the retained execution. They do not automatically qualify arbitrary executables.

In particular, the direct-Wasm Linux candidates' worker parking and atomic waits require a real
deterministic logical scheduler with serialized wait/wake state; replacing waits with no-ops is
not a scheduler. Mutable table identity, passive-segment drop state, supported exception/SJLJ and
SIMD behavior, shared-memory ownership, descriptors and cursors, page handles, buffered I/O,
randomness and clocks must each have a codec or an explicit admission rule. The transformed
kernel and application code must share one fixed instrumentation/cost contract.

Only after that gate can a complete bounded step become a new standard derivation profile, with
seed-bound tail verification under the application's checkpoint policy, optional off-log caching
and the existing explicit adoption/effect protocol. These experiments narrow the execution uncertainty; they do not mark
the full arbitrary-WASI or direct-Linux milestones complete.

[Verified finite computation prefixes](CONTINUATION_CHAINS.md) now supply the generic bounded
tail contract through the existing derivation table. The executable evidence uses an ordinary
QuickJS descriptor. A native adapter must separately bind its exact canonical step allowance,
actual accumulated work, logical clock, input cut, complete state and failure classifications;
its soft polling allowance cannot be assumed to equal exact guest instruction consumption.

The transformation mechanics are documented in the pinned upstream
[Binaryen 123 Asyncify implementation](https://github.com/WebAssembly/binaryen/blob/version_123/src/passes/Asyncify.cpp).
