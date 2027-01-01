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
accepts ordinary Wasm without guest yield calls. It lowers exceptions, then one pass of our own
([OWN_PAUSING.md](OWN_PAUSING.md)) adds the deterministic metering, NaN and weighted call-depth rules, the
stops and, if asked, the page checks. A stopped program writes the frames of its calls to a memory
apart from the guest's, so they cannot collide with its heap, C stack, `memory.size` or `memory.grow`.
A function that goes on from a frame has a second form, made when it is first needed.

Options:

- `maxMemoryBytes`; `maxCounterBytes`; `allowWasi`; `stackMemoryBytes`, the most memory for the
  frames of nested calls (default 16 MiB, [below](#calls-nested-deeply)). A program that needs
  more ends with `WASM_CONTINUATION_DEPTH_EXHAUSTED`. What is not used costs nothing.
- `residency`: check that a page is there before an access ([lazy memory](LAZY_MEMORY.md)). Off by default.
- `polls`: `io+fuel` (default) or `io`. `io`
  stops only where the program waits: a `fd_read` or `poll_oneoff` that would block (`EAGAIN`) or an
  `await_input` that finds nothing stops, then calls again once resumed. After a `sched_yield` it
  stops only if the quantum's fuel is used or the host asks for it. A quantum then runs until the program waits or exits.
  `io+fuel` stops where the program waits, as
  `io` does, and also at the first slice stop once its quantum's fuel is used, so a program that
  never waits still runs in bounded quanta. A slice stop sits at the head of every loop and at
  the entry of every function that can run long, in functions that may stop
  ([which](OWN_PAUSING.md#3-a-stop-is-an-exception)). Both profiles build the same code and
  charge the same fuel; only where a run may pause differs. The program tests its fuel against
  a slice mark the host sets each quantum (`__chronolog_pause_slice`, never in a
  checkpoint), so only a quantum's last stop calls the host. Past the mark, a quantum runs at
  most until the next stop: the rest of each frame on the stack run forward without a loop or a
  call that may stop, so at most the static fuel of each such function and of the functions that
  run to their end that it calls, for the frames on the engine's stack (at most `WASM_MAX_CALL_DEPTH`,
  1024) and those that come back to it meanwhile, plus the length
  charge of a bulk memory operation and the work of a host call. Use it for jobs
  ([stopping a runaway program](WASI_PROCESSES.md#stopping-a-runaway-program)).
- Under `io` and `io+fuel`, a program that exports its libc `raise(signo)` (and does not take
  signals itself through `wasi_ext.sig_next`) gets its signals where it waits: a wait that would
  block first raises each queued signal (CPython's handler raises KeyboardInterrupt on SIGINT) and
  answers `EINTR`. It also raises them where it goes on from a stop between two instructions (at a
  loop's head or a function's entry). The export is removed from the entries.
- A program that takes no signals (neither `raise` nor `sig_next`) gets each signal's default
  action from the host at a quantum boundary, under every `polls`: see
  [stopping a runaway program](WASI_PROCESSES.md#stopping-a-runaway-program).
- `side`: compile a side module (docs/WASI_DYNAMIC_LINKING.md).

The program records its `profile` (the compiler and `polls`), from which a process
builds the side modules it loads, and which its checkpoints commit to.

The [runtime](../packages/materializer/src/wasm-continuation-prototype.ts) goes on from a checkpoint
in a fresh `WebAssembly.Instance`, or in the instance that stopped while that is kept. It transfers
the memory, the call frames and every mutable numeric global, including the metering globals.
Floating-point globals use Wasm integer-bit accessors so signed zero and NaN payloads do not depend
on JS number conversion. The original guest memory can be unexported or initially zero pages.

The supported subset is deliberately explicit:

| State or feature | Current automatic prototype |
|---|---|
| Numeric Wasm32 locals, operands and nested direct calls | Kept in frames and tested across fresh instances |
| Indirect calls through static function tables | Supported; identical pinned code reconstructs immutable tables |
| Mutable numeric globals, including unexported globals | Captured as exact bits |
| Guest memory, growth and active data segments | Captured; active initialization is overwritten by the restored image |
| Bulk `memory.copy` and `memory.fill` | Metered with the existing dynamic byte debit |
| Guest host imports, imported memory and shared memory | Rejected before execution |
| Mutable tables, reference values and external-reference tables | Rejected before execution |
| Passive data/element segments, `memory.init` and `data.drop` | Rejected before execution |
| Exceptions, standard and legacy | Lowered to ordinary Wasm before instrumentation; the in-flight exception is a mutable global ([exceptions](WASI_PROCESSES.md#exceptions)) |
| Wasm start functions, relaxed SIMD, threads, tail calls and memory64 | Rejected by the admitted subset or existing instrumenter |

The frames lie in their own memory, so the engine needs Wasm MultiMemory support. A guest
trap, depth exhaustion or hard-fuel failure returns no continuation. The caller's supplied
checkpoint remains unchanged. This failure boundary currently covers pure guest state; a future
host adapter must stage its own changes before this guarantee can cover host resources.

The [unit tests](../packages/materializer/src/wasm-continuation-prototype.test.ts) exercise
automatic tight-loop suspension, memory separation and the end of the memory for frames. The [independent Layer 3 tests](../packages/verify/src/wasm-continuation-prototype.test.ts)
compare against the original instrumented execution and cover live operands, nested indirect
calls, active data, memory growth, hidden i64 values above JS's exact-number range, f32/f64 signed
zero and NaN bits, different quantum schedules, malformed checkpoints and explicit unsupported
features. Repeated suspension cannot get a program past the memory for its frames.

### Calls nested deeply

An engine's stack holds a number of calls that differs between engines, so the metering ends a
one-shot program at a counted depth. A program that can be stopped goes on: its frames can be written
to memory anyway ([how](OWN_PAUSING.md#7-calls-nested-deeper-than-the-engines-stack)).

1. A function that can recurse compares its depth on entry with a limit that the host sets. A call
   past it stops there, as at the end of a slice.
2. The host sets the frames aside and goes on with that call and the frames around it that fill half
   a stack.
3. When the outermost of these returns, the next half stack comes back and takes the result.

All depths are counted in the program. So which call is one too many does not depend on the engine or
on where quanta end. Moving frames costs no fuel.

- `stackMemoryBytes` sets the depth at which the program ends: where its frames might need more, but
  not before 1,024 units (`wasi:wasm_continuation_depth_exhausted`). The last checkpoint stays as it was.
- What the host calls while the program waits for it (a library's constructor in `dlopen`) has half a
  stack, 504 units. Its frames cannot move, because the host's own lie between them. Past that it ends
  the program in the same way.
- One frame of more than 1,024 units (about 16,000 locals) ends the program, as in a one-shot run.
  A function of more than 504 units is called only as deep as a one-shot run goes.
- A module whose full stack of frames might need more than 64 MiB is refused.

[Tests](../packages/materializer/src/wasm-continuation-deep-calls.test.ts) compare with the plain
program at many depths, in random programs stopped anywhere, across a loaded library, and on a
replica that has only the checkpoint. This is a second way to nest deeply besides
[`compileDeepCalls`](WASM_DEEP_CALLS.md), which makes one-shot programs that need no host for it.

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
instructions execute. A resume goes on after the charges already made, so a stop does not bill a
segment twice. A resumed transition can begin by executing work prepaid at its preceding
checkpoint. The production `standardFuel` cost schedule has not been changed by this experiment.

A soft stop is taken at a loop's head, a function's entry or a wait, so `quantumFuelUsed` can
exceed `quantumFuel` by what runs up to the next such place (see `polls` above). This bounds debit
accounting, not an instruction-perfect interruption or a wall-clock deadline. Reconstructing frames,
copying memory and compiling code have separate costs. The current snapshot copies full memory
images; it is not yet an incremental Merkle-page checkpoint implementation.

A per-transition scheduler must leave room for debit overshoot. An allowance too close to the hard
cap can fail before the next soft checkpoint. That transition produces no continuation; its prior
checkpoint can be retried with a smaller soft allowance under the same bound policy.

The transition index and cumulative work are BigInts. `maxCounterBytes` binds their unsigned
size, defaults to 32 bytes, and accepts 8 through 1,024 bytes. Counter exhaustion fails atomically.
This is an explicit resource bound; the prototype does not claim a mathematical infinity of
representable prefixes.

## Checkpoint identity and trust

A compiled program is a build with a key (`continuationBuildKey`): devices keep, claim and take builds instead of compiling them again, under the rules in [Dynamic linking](WASI_DYNAMIC_LINKING.md) (builds as claimed derivations).

The canonical checkpoint array commits to its format, prepared program, entry and exact argument
bits, fuel policy and cap, previous quantum allowance, transition index and cumulative work. It
contains the guest memory image, the frames of its calls and the complete mutable-global bit image,
and for a dynamic main the loaded libraries. The commitment covers the program's format, the hashes
of its source, module and prepared source, memory, stack and counter limits, globals, entry
signatures and profile.

The compiler is trusted. The runtime checks the module and prepared-source hashes and the metadata
commitment; it does not check that the module was built from the source. Neither hashing nor a valid checkpoint codec proves that the asserted state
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

The native and Linux experiments use the pinned upstream
[Binaryen 123 Asyncify implementation](https://github.com/WebAssembly/binaryen/blob/version_123/src/passes/Asyncify.cpp).
