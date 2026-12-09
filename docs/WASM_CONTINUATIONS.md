# Portable Wasm continuation experiments

Three runnable experiments test the difficult execution questions behind a direct Wasm OS:
automatic suspension inside ordinary guest control flow, and suspension across a reentrant
kernel/user module boundary, followed by a real compiled Linux module's bootstrap export. They
are isolated prototypes. They introduce no accepted derivation profile or public package export,
and do not yet resume real Linux tasks or userspace syscalls.

The production bounded-command contract remains [WASI processes](WASI_PROCESSES.md). These
experiments do not change its fuel-exhaustion or atomic-failure semantics.

## Run the evidence

From the repository root, with the pinned dependencies installed:

```sh
corepack pnpm exec vitest run \
  packages/materializer/src/wasm-continuation-prototype.test.ts \
  packages/verify/src/wasm-continuation-prototype.test.ts \
  packages/verify/src/cross-module-continuation.test.ts

node tools/prototypes/cross-module-continuation.mjs
corepack pnpm test:verify-determinism
```

The last command executes the same prepared automatic-continuation module in two independent
Node processes and, when available, Chromium. `--require-browser` makes an unavailable browser
fail the gate. The probe compares final observations and the digest of the complete checkpoint
sequence. A local Node pass with a browser skip does not establish browser equivalence.

## Automatic control-stack suspension

The [offline compiler](../tools/prototypes/compile-wasm-continuation.ts) accepts ordinary Wasm
without guest yield calls. It applies the existing deterministic metering, NaN and weighted
call-depth instrumentation, adds a polling import after each hard-fuel check, then runs the pinned
Binaryen 123 Asyncify transformation. Asyncify's `asyncify-in-secondary-memory` mode puts its
serialized control stack in a separate memory, so it cannot collide with the guest's heap, C
stack, `memory.size` or `memory.grow`.

The [runtime](../packages/materializer/src/wasm-continuation-prototype.ts) creates a fresh
`WebAssembly.Instance` for every quantum. It transfers both memories and every mutable numeric
global, including the original metering globals and Asyncify's bookkeeping. Floating-point globals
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
| Wasm start functions, SIMD, threads, exceptions, tail calls and memory64 | Rejected by the admitted subset or existing instrumenter |

Both memories require an engine with Wasm MultiMemory support. A private-stack overflow, guest
trap, depth exhaustion or hard-fuel failure returns no continuation. The caller's supplied
checkpoint remains unchanged. This failure boundary currently covers pure guest state; a future
host adapter must stage its own changes before this guarantee can cover host resources.

The [unit tests](../packages/materializer/src/wasm-continuation-prototype.test.ts) exercise
automatic tight-loop suspension, memory separation, deterministic compiler settings and private
stack exhaustion. The [independent Layer 3 tests](../packages/verify/src/wasm-continuation-prototype.test.ts)
compare against the original instrumented execution and cover live operands, nested indirect
calls, active data, memory growth, hidden i64 values above JS's exact-number range, f32/f64 signed
zero and NaN bits, different quantum schedules, malformed checkpoints and explicit unsupported
features. Repeated suspension cannot reset the original weighted call-depth counter.

## Soft quanta and hard fuel

The unpublished API makes the policy mandatory:

```ts
const program = await compileWasmContinuationPrototype(wasmBytes, {
  maxMemoryBytes: 16 * 1024 * 1024,
  stackMemoryBytes: 256 * 1024,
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

## Checkpoint identity and trust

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
owner/admin-trusted checkpoint by default, after checking its statement chain, authority root,
claimer, content and claimed root. They fetch and fold the needed tail. Full genesis replay is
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
[page-log checkpoint policy](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them), the
separate [TopicKernel snapshot contract](CRDT_CONTRACT.md),
and [derivations](DERIVATIONS.md).

Such internal quanta can be off-log view computations. They need no new fact merely because a
local supervisor computed another deterministic step. External inputs, chosen authoritative
state, scheduling choices that affect meaning, and effect releases still require their existing
application protocol. A live-view cache supplies neither settlement nor effect-delivery authority.

## Reentrant kernel/user experiment

The [separate cross-module probe](../tools/prototypes/cross-module-continuation.mjs) exercises a
kernel → user → the same kernel call chain. It marks foreign calls that can unwind, tracks the
active instance chain in host wrappers, starts unwind for each unique active instance and stops
rewind together at the resumed leaf. Each quantum recreates both instances and shared kernel
memory, restores both private control-stack memories, and restores the host's entropy cursor and
buffered event list.

Sixteen fixed-fixture cases use different and changing schedules. Final values, guest-memory
hashes, host entropy and completed host events match uninterrupted execution; repeated schedules
produce the same serialized checkpoints. A negative control that omits host state fails the
comparison. The [Layer 3 wrapper](../packages/verify/src/cross-module-continuation.test.ts) checks
the runnable probe's reported obligations.

This is one deterministic executor, with shared memory used by a fixed fixture. It has explicit
fixture poll calls, integer globals and a small known host contract. It does not establish
automatic coverage across arbitrary modules, concurrent worker scheduling, a complete WASI host
snapshot, futex/wait queues or Linux execution. Its JSON fixture serialization is not an accepted
portable continuation format.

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
The task-scheduler gate below remains open.

## Next real-kernel gate

The next integration must run the real kernel worker and userspace, with automatic checkpoints
through their foreign-call graph and serialized host resources. Its acceptance test must destroy
the participating instances at quantum boundaries and reproduce uninterrupted process state and
observable syscall results from the restored prefix.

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

The transformation mechanics are documented in the pinned upstream
[Binaryen 123 Asyncify implementation](https://github.com/WebAssembly/binaryen/blob/version_123/src/passes/Asyncify.cpp).
