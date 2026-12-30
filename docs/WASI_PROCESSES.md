# Deterministic WASI processes

A program built for WASI Preview 1 runs in Chronolog so that every device comes to the same output, byte for byte. A reducer runs one through `chronolog:derive` and records its result in the same write; outside a log the same run is a `chronolog-drv/v2` derivation that anybody can repeat ([outside a log](#a-run-outside-a-log)). A run creates no operating-system process and causes no effects.

## Commands inside reducers

`putWasiProcV3Descriptor()` stores a grant: one exact program and its fixed limits. Bind its
reference in the topic's `config.derive.descriptors`, just as for any derivation descriptor.

```ts
import { casRef, putBlobDag } from '@chronolog/records'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'

const code = await putBlobDag(cas, wasmBytes, 'public')
const descriptor = await putWasiProcV3Descriptor(cas, {
  format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
  profile: WASI_PROC_V3_PROFILE,
  program: casRef(code.hash),
  maxMemoryBytes: 64 * 1024 * 1024,
  maxFuel: 10_000_000,
})
// Binding config: { derive: { descriptors: [descriptor] } }
```

The reducer passes the invocation and uses the output directly:

```js
import { derive } from 'chronolog:derive'

export default {
  reduce(state, tx, ctx) {
    const result = derive({
      fn: ctx.config.derive.descriptors[0],
      inputs: { args: ['tool'], env: {}, stdin: tx.payload.text, intentId: tx.opId, timeMs: tx.clockMs },
      context: null,
    })
    if (result.rejected) return { ok: false, code: result.rejected }
    return { ok: true, state: { text: result.stdout } }
  },
  query(state) { return state }
}
```

An invocation cannot choose another program, raise the descriptor's limits, or name a native jet.
The descriptor links its program, so whoever keeps the descriptor keeps the code.

| Input | Meaning |
| --- | --- |
| `args` | The complete argv, including argv[0]. |
| `env` | The complete environment. Nothing is inherited, except what a package sets for its program. A run begins [in the directory `/`](#what-a-process-has-of-its-own), and `PWD` is a variable like any other. |
| `stdin`, `stdinBase64` or `stdinRef` | Standard input: text, bytes, or a blob in the content store (`cas:sha256-…`, for example `chronolog:cas.put`'s or an earlier run's `stdoutRef`), at most 4 MiB. `stdinRef` goes before `stdinBase64`, and that before `stdin`. |
| `timeMs` | What the clock shows, 0 if left out: `tx.clockMs`, see [below](#a-run-that-takes-long). |
| `intentId` | What `random_get` is seeded with. |
| `maxFuel` | A lower fuel limit than the descriptor's. |
| `packages`, `writes` | More packages under `/pkg`, and the topics the run may write to. |

`context` is the drive the run sees at `/mnt` and its accounts (`ctx.views`), or `null`.

#### A run that takes long

An entry goes out, with its date, before its programs run, so a run may take as long as it likes. Where it ran before that, in a simulation that is then submitted or in a write that waited
offline and is dated anew, the clock that the run saw (`tx.clockMs`) stands beside the date, and may be as much older as the topic's
binding allows: `config: { clockBehindMs: 86_400_000 }` for a day. **Give each topic that runs programs this, and the drives they write to.** One without it is given the date as its clock, and
doesn't hold up the others in the same write. Only if it runs something itself that goes by the time does it run once more.

- With it such a run is made once, however long the person looked at the simulation (`submit({ ...asked, operationId: trial.operationId })`) or the write waited. It runs again only if somebody changed what it read.
- **A run that perhaps only reads** is asked for with `app.submit({ updates, mayOnlyRead: true })`. It begins at once. If it ends within a moment (`HEAD_START_MS`) and each command answered
  with `keep: true`, its `result` comes back (`stored: false`) and nobody is sent anything. Otherwise the write goes out while the same run goes on. A `signal` stops it until then. Nothing
  takes back what went out: to know before anything does, `app.simulate` it and then submit that (`onlyRead` says that there is no need to). What may take long and be stopped is a [process](#stopping-a-runaway-program).
- `timeMs: tx.authorTimestampMs` makes the date part of what the run asks for, and each new date another run. Take `tx.clockMs`.
- **Rules go by the date**, never by the clock, since the author picks the clock: `ctx.before(until)`, not `tx.clockMs < until`. A topic whose binding allows nothing gets the date as its
  `tx.clockMs`, also from a program that has an older one.

The output is `{ exitCode, stdout, stderr, commands, writes, usage }`: `commands` are the changes to
the drive, `writes` those to other topics, and nothing of either has happened until the reducer
applies them. A long stream, or one that is no text, is in `stdoutRef` or `stderrRef` instead (see
[drive files](#drive-files-in-wasi-proc-v3)). A nonzero exit is an ordinary output. A run that came
to no end is `{ rejected }`, recorded like any output, and nothing it wrote is kept:

| `rejected` | What happened |
| --- | --- |
| `wasi:invalid_input` | Text without UTF-8 in the arguments, environment or directory; or a standard input that is too long, no reference, or content that contradicts itself. |
| `wasi:module_rejected`, `wasi:module_too_complex:…` | No program that may run here ([limits](#fuel-and-memory)). |
| `wasi:fuel_exhausted`, `wasi:stack_exhausted`, `wasi:trapped` | The program used its fuel, or its stack, or crashed. |
| `wasi:output_too_large`, `wasi:too_many_queries` | It wrote or asked for more than an output or a run holds. |

Missing content, a store that fails, and a host that has no memory left are no outcome. They
interrupt the fold, which goes on when they are gone.

A run records what it read of its context. Its claim holds wherever that is the same, and a run that
read nothing of it holds everywhere. The execution claim names the runtime, `wasi-proc-v3`; a claim
for another is not used, and one whose recorded reads are too large or too deep is not either: an
executing replica then runs the program. `DerivationTable.verifyRequest(request)` checks one request
without running anything for the others.

A write goes out before its programs run here, to the service and to whoever is linked. It is folded at its place as on every other device, and
what its runs came to is claimed in an entry of its own afterwards ([who waits for that](DERIVATIONS.md#where-derivations-appear)). Different
domains progress concurrently: their cached program instances are separate, even when they bind identical code and configuration. Private
bindings retain their own refusal boundary in either binding order.

Use `tx.opId` for derivation inputs that identify a write: it is made from the command, its author and its request, so a simulation, the write
made from it and one that is written again at a later date ask for the same run. `tx.factId` changes with each.

A single valid CAS node can travel alone even if
it exceeds the 2 MiB multi-node batch target. The default HTTP body limit for
`putContent` is 6 MiB to allow for base64 and the signed envelope. An explicit
deployment limit still applies.

The existing execute, trust and claims-only policies apply unchanged. Before a
final read (`queryFinal`, so an effect) leaves a trusting replica, it runs the
claimed answers itself by default; a checkpoint takes them as claimed unless
`modules.derive.verify` says otherwise ([lazy replicas](#lazy-replicas)).
In a private domain a run works in the same way and comes to the same. What it writes is sealed
for the readers of the domain when a write or a state names it ([copies of content](STATE_TREE.md)).
A long input, or an answer from the web for a program that waits for one, goes in as private content of the write:
`const { hash } = await putBlobDag(app.cas, bytes, 'private')`, then `submit({ updates, content: [hash] })` with `casRef(hash)` where the command names it
(a run's `stdinRef`, say). Every member's device can read it then.

## Lazy replicas

A trusting replica (`modules.derive.policy.mode: 'trust'`) pays for what its user looks at or
acts on:

- A step of another device's fact that nobody has claimed yet is waited for only while its author is online and may spare this device the run
  ([who waits](DERIVATIONS.md#where-derivations-appear)), for a time that goes by what the run would take here. Meanwhile the domain's fold stops before that fact:
  `interruptedFolds` reports it with reason `derivation-pending` and the derivation hash, and
  `pendingDerivations(domain)` lists it. The reducer never sees it, the fact has no outcome yet and
  the domain shows what came before it. The fold goes on from that fact, never again from the
  start, when a claim for the step arrives, when the time is over, when this
  device writes to or simulates on the domain (its own write is out by then, and the pending steps run before it folds), on `resolvePending(domain)`, or before a
  release. This never applies to this
  device's own facts, to continuations or to a `claims-only` replica, which waits for a claim however long it takes, and asks for it.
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

## A run outside a log

A builder, a test or a peer that checks somebody's claim runs the same program without a log.
`putWasiProcV3Derivation()` stores what a reducer would pass to `derive` as a derivation node:

```ts
import { casRef, putBlobDag } from '@chronolog/records'
import { evaluateDerivation, putWasiProcV3Derivation, verifyDerivationOutput, wasiProcV3Stdout } from '@chronolog/materializer'

// cas and descriptor as above
const stdin = await putBlobDag(cas, inputBytes, 'public')
const run = await putWasiProcV3Derivation(cas, {
  fn: descriptor,
  inputs: { args: ['tool'], env: { LANG: 'C' }, stdinRef: casRef(stdin.hash), intentId: 'logical-request-42', timeMs: 1_700_000_000_000 },
})
const { outputRef, outputHash } = await evaluateDerivation({ cas, drvRefOrHash: run.ref })
const output = JSON.parse(new TextDecoder().decode((await cas.get(outputHash))!.bytes))
const bytes = await wasiProcV3Stdout(cas, output, 'public')   // from stdout, or from the blob stdoutRef names

// A peer checks a claimed output by running it itself
const check = await verifyDerivationOutput({ cas, drvRefOrHash: run.ref, expectedOutputRef: outputRef })
if (!check.valid) throw new Error('another output')
```

`outputRef` is the one the log records for the same request. The node links the descriptor and all
content its inputs name, so `cas.collectSubgraph([run.hash])` is what a peer needs. Such a run always
uses the canonical engine, needs no sandbox, and takes no `runners` entry: nothing a host registers
stands in for it.

A refused run has no output to evaluate to. `evaluateDerivation` throws `DerivationRefusedError`,
which carries the reason (`rejected`) and the reference of the recorded refusal (`refusalRef`).
Missing content is a `MissingDependencyError`, as in a log. A program whose descriptor may ask the
log (`queriesLog`) is refused with `DERIVATION_NEEDS_LOG`.

Input files are a drive in `context`, or packages under `/pkg`. A builder that takes a file tree and
gives one back uses the profile `wasi-cas-v1` (`createWasiCasRunner()`, see
[builder packages](PACKAGES_AND_DERIVATIONS.md)).

## Fuel and memory

The profile `wasi-proc-v3` fixes the instrumentation, NaN handling, what an instruction and a host
call cost, the stack limit, clock and random numbers, and the form of the output. A run's `usage` is
part of its output, so it is the same on every device. A change to what a program sees or what it
costs needs a new profile.

`maxMemoryBytes` is at least one 64 KiB Wasm page. `maxFuel` is a positive safe integer; computing and
host calls are paid from it alike. A run that is out of fuel is refused as a whole. Work that should
go on later belongs in a [resident process](#sending-input-to-an-observed-process).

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
One-shot runs, proc-tree processes, side modules and Wasm reducers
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
memory ends a one-shot run as `wasi:trapped`. Memory the host could not give, or an engine's own
stack running out, is the device's failure and is never recorded.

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

## Views, authoritative state and effects

Use a captured `readView()` to select coherent input files and state, then derive a bounded process result. A local projection or `createLiveView()` may present that result at the captured revision. This requires no fact for every internal work unit. Live views can contain provisional state and may publish a completed derive while a newer input cut already exists; their values are not settlement certificates. A supervisor is responsible for liveness, retries and scheduling when no subscriber is watching.

When a decision selects an input cut, changes authoritative state or releases an external action, it belongs in the application's log protocol. To adopt a newly claimed output as an independently verified process result, verify its derivation and check the captured read set, process ownership and current state fences. Claims identify who asserted a result; signatures alone never prove its computation. Only the settled effect-release API and durable delivery supervisor may dispatch an accepted external effect. Their durable attempts and receipts survive guest rollback.

The authority of a command's starting state is a separate application policy. Page-log readers (`LogSession` / `LogApplicationSession`) start from acceptable owner/admin-trusted checkpoints by default and process the needed tail; they do not replay all earlier jobs or facts merely to restore that accepted seed. Full genesis replay is opt-in through `checkpoints: { trust: 'none' }` (including Paranoid pages), or a fallback when no acceptable checkpoint exists. A subsequent process derivation binds that seed as an explicit input and can prove its output relative to it; this does not assert independent proof of the seed's history. See [the page-log checkpoint contract](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them).

A program gets the files and process calls of WASI Preview 1 and the [local POSIX imports](#local-posix-imports-in-wasi-proc-v3). There are no Linux system calls and no threads. A batch `poll_oneoff` answers ready descriptors and lets a lone timeout elapse at once, since nothing else can happen while the process waits; waiting on descriptors that no one can make ready returns `DEADLK` (16).

## The time of a run

A run's clocks begin at `timeMs` (`CLOCK_REALTIME`) and 0 (`CLOCK_MONOTONIC`) and go on with the run (`RunTime`, `process-schedule.ts`): a second for
each 1,500,000,000 fuel it uses (`PROCESS_WORK_PER_SECOND`), about what a computer does in one. Where all its processes wait for a time and nobody has work, the clocks are set to
when the first is due, so `sleep 3600` costs nothing and an hour has gone by after it. The CPU clocks count the work alone. A change to a file is dated by the same clock, each later
than the one before. Every replica and the proof count the same, so time limits, `time.monotonic()` and timestamps agree with each other and
are the same in every run of it. After some 34 days of sleep (2^52 fuel) further sleep ends without moving the clocks.

In a proc-tree quantum the rate is the same, and what a process waits for is the time between operations.

## A start that everybody shares

A resident process's first step is asked for without the operation's time and id (`quantum.shared`), so everybody who starts the same program with the
same arguments, environment, packages and files asks for the same run. Who has it takes it: from this device's
store, or from a claim. A program that looks at either (the real-time clock, random numbers, the time of a file it made, the id
of a request) ends that run with `wasi:needs_time_and_id`, and the reducer asks again with both. The program is never given
a made-up time or made-up random numbers: they would be the same for everybody, and could be guessed.

To start fast, a program draws its random numbers and reads the date when it first needs them, not while it starts.
What counts from the start needs neither: `CLOCK_MONOTONIC`, and waits with a time limit. Later steps get `elapsedMs` for that, the time since the
process's `startedMs`, which a fork keeps. A `spawn` from the checkpoint of another job says how long that one had run (`initialElapsedMs`).

## Reusing a local process preview

A session may reuse a completed `wasi-proc-v3` quantum from its own derivation table
when a later request differs only in values the guest never observed. The table
matches the descriptor, checkpoint, packages, fuel limits, terminal mode
and delivery bytes. In another context, such as a drive with a file saved since, the
answer holds if everything the run read there is the same. Only string stdin deliveries discard their operation ID and
timestamp in this local comparison. Other inbox records can persist in a checkpoint.
A later step that reads a clock or waits with a time limit requires the same operation time. Random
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

- `pipe(fds, flags)` writes two descriptors, read end first. Use Preview 1 `fd_read`, `fd_write` and `fd_close` for pipes and sockets. `dup2(old, new, flags)` aliases an open description, including its cursor. The flags are 0 or `0x80000`, for descriptors that [close with another program](#what-a-process-has-of-its-own). A full stream or empty live pipe returns `AGAIN`; closing the last writer permits EOF, and closing the last reader makes writes fail with `PIPE`.
- `posix_spawn(path, pathLen, argv, argvLen, actions, count, pidOut)` starts a program beside the one that calls ([who runs](#processes-as-posix-programs-expect)), on the same fuel and with a copy of its descriptors. Pass a UTF-8 path (up to 4096 bytes; a relative one counts from the directory that the child starts in) and a NUL-separated argv byte span. `/pkg/<name>`, and with `posix-processes-v1` `/bin/<name>` and `/usr/bin/<name>` too, runs the package's command `<name>`; a package name or command is 1 to 64 of `A-Z a-z 0-9 . _ + -`, so `c++` and `clang++` are names. Any other path runs the Wasm file there, such as a program a compiler just linked under `/mnt` or a package file by its path. Starting it needs what reading it needs: the whole drive in a one-shot run, the process's `vfsAllow` in a resident process (else `NOTCAPABLE`). A Wasm file needs no execute right, a [script](#scripts) does. A missing file is `NOENT`, a directory or FIFO `ACCES`, a file that is neither Wasm nor a script `NOEXEC`. Reading the file is charged and recorded as a drive read of its content, so a trusting replica refuses the answer on a drive where that path holds another program. A `posix/v1` process proof runs packages only: spawning a file is not provable (`Unsupported`). Each ordered action occupies three words: `[1, old, new]` (dup2), `[2, fd, 0]` (close), `[3, ptr, len]` (replace the environment with NUL-terminated `KEY=VALUE` entries, at most 64 KiB), `[4, ptr, len]` (start in this directory), `[7, lo, hi]` (the signals that it begins with blocked), `[8, lo, hi]` (signals that it no longer ignores; both with `posix-processes-v1` only), `[6, group, 0]` (its process group) or `[5, lo, hi]` (the most fuel the child may use, a positive safe integer in two u32 words: see [Program limits](#program-limits)); anything else is `INVAL`. `waitpid(pid, statusOut, options)` reaps once and stores `(exitCode & 255) << 8`, or the signal number for a child that one ended (`SIGXCPU`, 24, for a program that used its fuel budget: see [Program limits](#program-limits)); options are zero or `WNOHANG` (1), and those by which it hears of [stopped children](#job-control). `waitpid` waits for the child; with `WNOHANG` it answers at once. A `pid` of -1 is any child: of those that have ended the one that did first, in the order of turns, and `statusOut` then holds 8 bytes, the status and that child's PID; without children it is `ECHILD`. `proc_ids(out)` stores this process's PID and its parent's: the first process of a namespace is PID 1 with parent 0, and children count up from 2. A process with 128 children it has not reaped (4,096 with `posix-processes-v1`) gets `EAGAIN` from `posix_spawn`.
- `proc_exec(path, pathLen, argv, argvLen, actions, count)` puts that program in the place of the one that calls. Paths, arguments, actions, errnos and fuel are `posix_spawn`'s; what is found before the start (`NOENT`, `NOEXEC`, `ACCES`, `INVAL`, a failed action) is the answer, and the caller goes on as it was. Otherwise the call does not return: the process keeps its PID, parent, children and unreaped children, its descriptors with their `O_NONBLOCK`, except those that close with another program, its file locks, its umask, the signals that the calling thread blocks, those that it ignores and those queued for it, and the directory and environment unless actions 3 and 4 give others. The old program's memory is dropped and it takes no signal itself: one that is queued and not blocked does then what it does by itself. `waitpid` sees only the new program's end; in the first process the run or job ends as the new program does. A control file that an action closes is sent. A program that cannot stop may call it.
- `fd_stat(fd, out)` and `path_stat(dirfd, flags, path, length, out)` return a 64-byte Preview 1 filestat followed by the low nine permission bits in a little-endian u32. Both use the same path rules as the corresponding Preview 1 queries. The path flags accept only the lookup-follow bit. An invalid buffer returns EFAULT. The mode describes the node, independent of how the caller opened it. Read-only mounts remove write bits. This metadata grants no access.
- `tty_get(fd, record)` and `tty_set(fd, action, record)` read and set the mode of the process's terminal as a 52-byte `chronolog-tty/v1` record: `iflag`, `oflag`, `cflag`, `lflag` (u32), `cc[32]`, then `cols` and `rows` (u16), with Linux flag and `V*` numbering. The size is the terminal's and `tty_set` ignores it. Actions are 0 (now), 1 (after output drains, which it always has) and 2 (also discard unread input). A descriptor that is not a terminal answers `NOTTY` (59), a closed one `BADF`. A terminal is that of a proc-tree process with a `tty` (its standard descriptors and `/dev/tty`), or a [pseudo-terminal](#pseudo-terminals), which behaves the same. A process with a `tty` has `TERM=xterm-256color` and `COLORTERM=truecolor` in its environment unless its own says otherwise. The host applies the mode to input as it arrives: canonical lines with `VERASE`, `VWERASE`, `VKILL`, `VEOF`, `VLNEXT` (^V: the next character stands for itself) and `VREPRINT` (^R: shows the line again), `ICRNL`/`INLCR`/`IGNCR`/`ISTRIP`, echo with `ECHOCTL`/`ECHOE`/`ECHOK`/`ECHOKE`, and `ISIG` characters that discard unread input (unless `NOFLSH`) and queue `SIGINT`, `SIGQUIT` or `SIGTSTP`. Output gets `OPOST`/`ONLCR`/`OCRNL`. Descriptors 1 and 2 both write to the terminal, as on a POSIX tty: a process with a `tty` records what it writes to stderr in `stdout`, in the order of the writes, and so does a child's stderr delivered to it (`stderr` stays empty). CPython's banner, prompts and tracebacks therefore show in the terminal. A process without a terminal keeps the two streams apart. `VTIME`, `VDISCARD`, flow control and baud rates have no effect. Terminal descriptors lack the seek and tell rights, which is how Preview 1 libcs recognize a tty. A read with nothing readable answers `AGAIN` and suspends the process at its next poll point (unless `O_NONBLOCK` is set, or raw mode has `VMIN` 0); retrying after the resume makes the read block. A proc-tree process starts in raw mode when spawned with `tty.raw`, otherwise cooked, and its record shows the mode as `tty.raw` (no `ICANON`) and `tty.echo`.
- `proc_group(pid, out)` writes the process group and the session of a process (0: the caller; `SRCH` where there is none). `setpgid(pid, group)` puts the caller (0) or a child of it into a group of its session, or into one that begins there (0): `SRCH` for another process, `PERM` for one that leads a session or is in another, and for a group that its session does not have. `setsid(out)` begins a session, and answers one that leads its session already with that. Children are born into the group and session of their parent. `tty_group(fd, out)` and `tty_set_group(fd, group)` read and set the group at the terminal, which takes its signals; a process of another session than the first hears `NOTTY`. On a pseudo-terminal's master `tty_group` gives the group at its other side (0: none). Who may read and set a terminal from the background is under [job control](#job-control).
- `proc_chdir`, `proc_getcwd`, `proc_umask`, `sig_mask`, `sig_state` and `fd_flags` read and set [what a process has of its own](#what-a-process-has-of-its-own).
- `proc_kill(pid, signal)` and `sig_catch(low, high, ignoredLow, ignoredHigh)` send signals between the processes of a one-shot run with `posix-processes-v1` and of a long-running job ([signals](#signals-between-processes)); in other one-shot runs they are `ENOSYS`. A proof does what the run it proves does.
- `thread_start(arg)` starts a thread ([threads](THREADS.md)) and answers its ID, or an errno below zero: `-AGAIN` for a program that
  does not export `wasi_thread_start` or beyond 4,096 threads and processes. `futex_wait(at, nanoseconds)` waits at a word of the memory until
  `futex_wake(at, count)` wakes the thread or a signal comes (0), or until the time is over (2); below zero it has no limit. It does not
  look at the word: the program does before, and no other thread runs in between. `futex_wake` answers how many it woke, those first that have
  waited for longest. A program built for `wasm32-wasip1-threads` has these calls where it has atomic waits and `wasi.thread-spawn`.
- `fd_lock(fd, operation)` takes or gives up an advisory lock on the whole file (or directory) `fd` is open on,
  without waiting: 1 shared, 2 exclusive, 8 unlock (`flock`'s numbers); 17 and 18 only ask whether 1 or 2 could be
  taken. `AGAIN` when another open description holds what excludes it, `BADF` for no descriptor, `INVAL` for another
  operation, a pipe, a socket or a standard stream. A libc waits by asking again after a turn of the others. The lock
  belongs to the open description: `dup` and `fork` share it, a second `open` of the file does not, also in the same
  process (unlike `fcntl`'s record locks, which a libc has to build on this), and it goes when the last descriptor is
  closed or its processes end. There are no byte ranges and no owner to read back. The file is the one of that name:
  removing the name or renaming another file onto it leaves what comes there unlocked. Locks are between the processes
  of one job, never between runs, and a checkpoint keeps them.
- `sig_next(out)` takes the oldest pending signal number from the process's inbox (terminal `ISIG` characters, proc-tree `signal`/`resize` deliveries and `proc_kill`), or stores 0. Taking one cancels the wait of a read or poll that has just answered `AGAIN`, so the guest can run its handler first.
- In a proc-tree quantum, `poll_oneoff` answers what is ready now; otherwise it answers `AGAIN` and suspends the process until input arrives or its earliest clock deadline (`waitReason` `input` with `waitTimeoutMs`, or `stdin` without a clock). A wait without a clock keeps no time, so it is the same checkpoint whenever it began. Relative clocks restart on each call, so a libc that retries should convert them to absolute ones. Waiting only on descriptors that no delivery can make ready is `DEADLK`.
- `fd_pread` and `fd_pwrite` work on files and on `/dev/null` and its like. Pipes, sockets, terminals and standard streams have no positions (`SPIPE`); a directory is `ISDIR` to read and `BADF` to write.
- A proc-tree quantum also answers `path_readlink` on drive links.
- A proc-tree process mounts packages read-only at `/pkg/<name>`, through the same package view as a one-shot run: the descriptor's `packages` with the process's `spawn` `packages` over them. They are step inputs and part of the process's `stateRoot`, so a replay and a fork read the same bytes, and a narrowed `vfsAllow` does not hide them. Reading them records no drive read. A package file open across a suspension is reopened from the package on resume and never copied into the checkpoint. Creating or truncating under `/pkg` answers `ROFS`, writing to a package file `BADF`. Outside `/mnt` and `/pkg` only the root directory exists: a missing path there is `NOENT` (a program probing a search path such as `/usr/lib/python3.13` moves on), and creating one is `ROFS` (`INVAL` in a one-shot run, whose namespaces are its own).
- In a proc-tree quantum `CLOCK_REALTIME` (0) is `tx.clockMs`, like a one-shot run's, but never earlier than at the process's last step, since two people's clocks may differ. A sleeping process wakes by that clock. The CPU clocks (2, 3) count the work the process has done across all its steps, at [the rate of a one-shot run](#the-time-of-a-run). `CLOCK_MONOTONIC` (1) is the time since the job started, which is 0 in its first step, plus the CPU clock: a loop polling it sees it advance with the work it does, a wait sees it advance by the time between the operations that resume it, and a fork goes on from its parent's. Replays read the same values.
- `map_shared(addr, length, prot, fd, offset)` shares the program's memory from `addr` on with the open file at `offset`, both whole 4 KiB blocks, or for `fd` -1 with the processes it forks ([shared memory](#shared-memory)). Where the process already shows this part of the file, and may do there what it asks for, the answer is `EXIST` and the word at `addr` says where, so that it uses the same memory again. `map_move(addr, to, length)` puts a map elsewhere and gives it another length. `munmap`, `mprotect(addr, length, prot)` and `msync(addr, length, flags)` take any whole blocks, also a part of a map or several. The program gives the memory and keeps it afterwards. Private maps are the C library's own business: it reads the file into memory.
- Sockets reach the processes of the same job and nothing else. `sock_open(domain, type, fdOut)` takes `AF_UNIX` (1) or `AF_INET` (2) and `SOCK_STREAM` (1) or `SOCK_DGRAM` (2), with `0x80000` added for one that closes with another program; `sock_pair(type, fdsOut)` gives two that are connected. An address (`sock_bind`, `sock_connect(fd, addr, len)`) is up to 256 bytes of UTF-8: for `AF_INET` `127.0.0.1:port` or `0.0.0.0:port`, which is the same place and reads back as it was bound, where port 0 is the next free one from 49152 on, and for `AF_UNIX` whatever name the program chooses (the C library has files for them). `sock_listen(fd, backlog)`, `sock_accept(fd, fdOut, flags)`, `sock_shutdown(fd, how)` (1 reading, 2 writing, and [how it breaks off](#a-connection-that-breaks-off)), and `sock_name(fd, peer, addr, cap, out)`, which answers the address's length and the domain.
- A connected stream is two pipes of the job's schedule, so whoever reads, writes or accepts waits, wakes, finds an end or `EPIPE`, and is in a checkpoint as with a pipe. (Over `AF_INET` the first write after the other side closed still succeeds, as over TCP.) It is connected before it is accepted; what was sent waits there. A datagram goes whole into the pipe of the socket it is for and waits for room there. It is `CONNREFUSED` where nobody has the address, and where who has it is connected to another (for `AF_UNIX`, `PERM`). An `AF_INET` datagram socket can connect to an address that nobody has yet. `sock_send(fd, ptr, len, flags, addr, addrLen, out)` and `sock_recv(fd, ptr, len, flags, addr, cap, out)` take flag 2 for a call that does not wait and 1 to leave what is read; `sock_recv` answers three words: the bytes, the length of the sender's address, and that of the whole datagram. `fd_read`, `fd_write` and `poll_oneoff` work on sockets too.
- <a id="a-connection-that-breaks-off"></a>The last close of a stream breaks the connection off where something came that nobody has read, where nobody had accepted it, and over `AF_INET` after `sock_shutdown(fd, 4)`, which is `SO_LINGER` of no time (0 takes it back; an accepted socket has it from the one that listens). The other side still reads what had come; then it gets `CONNRESET` once, and after that the end. Over `AF_INET` a write gets it too, then `PIPE`; over `AF_UNIX` a write gets `PIPE` and leaves it for a read. `sock_shutdown(fd, 8)` answers with it, or 0 (`SO_ERROR`). Until it was told, `poll_oneoff` has it as the event's error, and an epoll says `ERR`.
- `poll_oneoff` says that a stream hangs up, as an epoll says `HUP`, where Linux does: once nothing comes any more and nothing goes, either. That the other side has only shut its own way down is no hang-up, nor, over `AF_INET`, that it closed, until a write has shown it. A stream socket without a connection hangs up too, with the error `NOTCONN` in `poll_oneoff`; one that listens does not. The master of a terminal does once nobody has it open.
- Descriptors go to other processes over Unix sockets, as with `SCM_RIGHTS` on Linux. `sock_send_fds(fd, ptr, len, flags, addr, addrLen, fds, count, out)` is `sock_send` with up to 253 of them (`INVAL` above, `BADF` for one that is not open, `OPNOTSUPP` over `AF_INET`), and `sock_recv_fds(fd, ptr, len, flags, addr, cap, fds, fdsCap, out)` is `sock_recv` with room for some, and answers a fourth word: how many it got, with the highest bit set if others came that found no room. They come with the first byte that they were sent with, so on a stream none go with an empty message, and one read brings those of one message and ends where its bytes do. The receiver gets new descriptors of the same open files, pipes and sockets, the lowest free ones. Those without room are lost, as are all that a plain read passes. With flag 1 the receiver gets them and they come again. What is on its way stays open: its files keep their locks and cursors, its pipes have no end yet, and a checkpoint has it. When nobody can receive it any more it is closed. At most 8,192 are on their way in a job (`MFILE`).

A FIFO is a file that a job's processes open to get the two ends of one pipe. `path_mkfifo(dirfd, path, len, mode)` makes one (`EXIST` where the name is taken, `INVAL` for a mode above 0777). Its file type is 0 (unknown) in `filestat` and `readdir`, as Preview 1 has none for it, and it stays on the drive, empty, when the run ends. What is written to it lies in the pipe, never in the file, and is gone with the last descriptor. `path_open` does not wait: it gives the end, and `fifo_opened(fd)` waits until the other side was open, which a libc's `open` ends with (`AGAIN` when a signal came first, `BADF` for anything that is no pipe or socket). A program that does not ask waits with its first read or write. Opened to write with `NONBLOCK` while nobody reads, it is `NXIO`; opened to read and write it waits for nobody. A renamed FIFO keeps its pipe, and one made under a name that was removed has another. FIFOs join the processes of one job, never two runs.

A pipe holds 64 KiB, as does each way of a socket. A job has at most 8,192 pipe ends and sockets, and up to 4,096 connections wait at one. A `poll_oneoff` that asks to read a pipe's end for writing, or to write one for reading, hears `EPIPE` with a hang-up once nobody has the other end, and nothing before. Pipes and sockets report Preview 1 `fdstat` (`O_NONBLOCK` where it was set) and `filestat` (bytes queued), and take part in `poll_oneoff`. Descriptor numbers are below 1024. A process can hold 65,530 shared maps.

**Paths**, in every run, mean what they do in Linux. `..` steps out of a directory that is there
(`missing/..` is `ENOENT`, `file/..` `ENOTDIR`). A path that ends in `/` or `/.` names a directory:
a file there is `ENOTDIR`, and `path_open` with `O_CREAT` makes nothing (`EISDIR`). So is every path with a
file on its way (`file/x`, `file/x/y`), for every call. A run that finds nothing at a path therefore also read what is
above it, up to the nearest name that is there (but not the root of `/mnt`, which always is one). The empty path is
`ENOENT`. `fd_sync` and `fd_datasync` of a descriptor that is not open are `EBADF`.

A file whose mode lacks its owner's write bit (`chmod 444`; a drive can hold one from an earlier run) is
opened to read only: asking for the write right or for `O_TRUNC` is `EACCES`, in every run, long-running
program and proof. A descriptor opened before the mode changed still writes, as does the one that made the
file, whatever mode it asked for. A run or job whose first process was started with `UID=0` in its
environment (how the OS marks `sudo`) is not refused; what a program sets for itself or a child later does
not count. Of running, only [scripts](#scripts) and their interpreters go by modes. Directories, reading, removing and renaming don't.

## What a process has of its own

Beside its memory and descriptors a process has a directory, a umask, signals that its threads block, signals that it ignores, and of each
descriptor whether it closes with another program. The kernel keeps them, so a C library and a program without one see the same. **Every run
begins the same way:** in the directory `/`, with the umask 022, nothing blocked or ignored, and the descriptors 0 to 2 open (and 3, the root
directory for a WASI libc). Whoever wants a run to work elsewhere starts a program that goes there first, as a shell does.

- `proc_chdir(dirfd, path, length)` goes to a directory: `NOENT`, or `NOTDIR` for anything else. Without a path (length 0) it goes to the directory that `dirfd` is
  open on (`BADF`, `NOTDIR`). The process is then *in that directory*, whatever it is called: after a rename it is still there under the new name, and once the
  directory is removed nothing is found from it (`NOENT`), not even `..`.
- `proc_getcwd(out, room, lengthOut)` writes its path, without a zero after it, and the length: `RANGE` where the room is too small, with the length that it takes, and `NOENT`
  if the directory is gone. **Only this says where a process is.** `PWD` is a variable that programs set for each other: the kernel neither makes, changes nor reads it, so a
  child that is started in another directory sees its parent's `PWD`, as on Linux.
- The output of a one-shot run says in `cwd` where its first process was when it ended, for a shell session that goes on there. Without `cwd` it was in `/`, or in a directory that is gone.
- `-100` (`AT_FDCWD`) in place of a directory's descriptor is that directory, in every call that takes a path.
- `proc_umask(mask, beforeOut)` sets the umask (0 to 0777, else `INVAL`) and gives the one before; -1 only asks. Files, directories and FIFOs that the process makes lose those rights.
- `sig_mask(how, low, high, beforeOut)` blocks more signals for the calling thread (0), lets some through (1) or sets all (2), and gives the 8 bytes of the mask before. One that waits and is let
  through reaches its handler by `sig_next`, or does what it does by itself before the call returns.
- `sig_state(out)` tells which signals of the process wait and which it ignores, 8 bytes each (`sigpending`, and a program that was started with an ignored signal).
- `fd_flags(fd, flags, beforeOut)` sets whether a descriptor closes with another program (1) or not (0), and gives what it was; -1 only asks. `pipe`, `dup2`, `sock_open`, `sock_pair`, `sock_accept`,
  `sock_recv_fds`, `watch_open` and `path_open` (in `fdflags`) take `0x80000` for new descriptors that do.

| | `fork` | `posix_spawn` | `proc_exec` |
| --- | --- | --- | --- |
| directory, umask, ignored signals | kept | kept | kept |
| blocked signals | the calling thread's | the calling thread's | the calling thread's |
| handled signals | kept | none | none |
| signals that wait | none | none | kept |
| descriptors that close with another program | kept | closed after the actions | closed after the actions |

`chronolog_proc.spawn` starts a job of its own, which begins as every run does.

`proc_umask`, `sig_mask` and `sig_state` need `posix-processes-v1` in a one-shot run, as signals do, and are `NOSYS` without. A path costs its bytes, as in other calls, `proc_getcwd` the bytes that it
writes, and the others the price of a call.

### Scripts

A file that begins with `#!` starts the program that its first line names, by Linux's rules (`fs/binfmt_script.c`): in `posix_spawn`, in `proc_exec`, and for a run's own command.

- The interpreter gets its name as it is written, then the rest of the line as **one** argument if there is any (without the blanks at both ends), then the script's path as it was called, then the
  caller's arguments from the second on.
- Only the first 256 bytes count. An argument that goes on beyond them is cut off; an interpreter's name that does is `NOEXEC`, as are a line without a name and any file that is neither a script nor a
  program. (To run a file without `#!` as its own script is a shell's affair.) A carriage return belongs to the name, so a script with Windows line ends is mostly `NOENT`.
- A script and its interpreter need the execute right (`ACCES`): the owner's, or anybody's for a run that began with `UID=0`. A missing interpreter is `NOENT`, a directory `ACCES`. A relative name counts
  from the process's directory. The interpreter may be a script too: five in a row start, the sixth is `LOOP`.
- **An ELF file** starts the command `/bin/ld.so`, as `/bin/ld.so --argv0 <first argument> <path> <the caller's other arguments>`, which is how glibc's is called. It is an ordinary program of a package by that name, and
  what it does with the file is its own affair: the kernel runs no machine code. All else is as for a script. Without the command it is `NOEXEC`, as for a file of another machine.
- A package's command may be a script or an ELF file. Its interpreter finds it as `/bin/<command>`, unless it was called by another path of that directory.
- The start reads the beginning of the file and pays for a call and these bytes. It counts as a read of the file.
- **A run whose own command is a script is a run of the interpreter.** That is settled before the run has its name, so its statement names the interpreter's module and its arguments, with the script's
  path among them. The interpreter has to be a command of the run's packages. `wasiRunCommand` (`@chronolog/materializer`) says what a descriptor and its inputs come to; whoever starts a long-running job by a
  command's name asks it which program to take.

### /proc

With `posix-processes-v1`, and in every long-running job, `/proc` shows a process its own job, in Linux's format (`proc-fs.ts`; the names and texts are in `rust/kernel-parts`).

- **Of each process** `/proc/<pid>` has `account` ([whose writes it sends](#whose-writes-a-step-sends), which Linux has not), `cmdline`, `comm`, `cwd`, `environ`, `exe`, `fd`, `fdinfo`, `maps`, `mountinfo`, `mounts`, `stat`, `statm`, `status`, `task` and what containers ask for (`cgroup`, `gid_map`, `ns`, `setgroups`,
  `uid_map`). `self` and `thread-self` lead to who looks. One that has ended and that nobody has waited for is a zombie without arguments, descriptors or a directory.
- **Of the job** there are `cpuinfo`, `loadavg`, `meminfo`, `stat`, `uptime`, `version` and `sys/…`, whose limits are those that the kernel holds to. It is Linux 6.8 on `wasm32` with one processor. A job is a boot: `boot_id` is
  made of the operation that first asked, and stays.
- **A link in `fd`** says what Linux's does (`pipe:[3]`, `socket:[4]`, `anon_inode:[eventfd]`). To open one's own is a new description of a file by its path, and for all that has none the same description, as `/dev/fd/<n>` is.
- **A text is made when its file is opened**, and that open reads the same from then on. Nobody writes here (`ACCES`). What a process has used is not kept for each, and reads as 0.
- **What is looked at counts as seen**: `uptime` and `stat` tell the time, and `boot_id` the operation, so a start that everybody shares does not read them. The others tell nothing that is not in the job.
- No run that looks at `/proc` is proved yet (`WASI_PROCESS_NOT_PROVABLE`).

The processes of the OS, each of which is a job of its own, are in `/sys/procs/<number>`, with `status.json`, `cmdline` and `stdout`.

## Shared memory

Each process has a memory of its own, and one runs at a time (`wasi-shared-maps.ts`). What processes share is therefore the content of a file, which memory without a file (`fd` -1) has too, under no path, and a map is a copy of it in the memory of a process:

- When a process stops while others live, or ends, what it wrote to its maps goes to the content. Which 4 KiB blocks it wrote is found by comparing them, which costs what a write of the maps' length costs.
- When its next turn begins, the parts that others have changed since are copied into its memory. A map nobody else writes to costs nothing there.
- Its own calls on the file (`fd_read`, `fd_write`, a new size) see what it wrote to the maps before, and the maps show what the calls wrote. Two maps of one content in one process agree at its next stop or `msync`.

So a process sees everything that was written before its turn, and atomic instructions work across processes: a lock taken in one turn is taken in the next one. `futex_wait` and `futex_wake` in shared memory name the place in the content, so they reach every process that maps it. A process whose shared memory finds no room in its file ends with `SIGBUS`. A map does not make its file longer, and bytes past the file's end read as zeros. A run that shares memory cannot be proven, and a process that does is not computed on another thread of the host.

## Processes as POSIX programs expect

A one-shot descriptor with `processes: 'posix-processes-v1'` runs shells, `make` and `configure`
scripts. A run without the field has the same processes, `fork` and pipes, but no modes or times, a start costs nothing, and a trap in any process ends the run. The field is part of the descriptor, so every replica runs the same rules. A run
can be proved with the field and without it ([WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md)). Long-running programs have the same processes ([a long-running job](#a-long-running-job)),
and files with modes and times.

- **Who runs.** One process at a time, in an order that every replica finds the same way (`process-schedule.ts`;
  `specs/tla/ProcessSchedule.tla`). A child runs first and its parent next. A process runs until it waits, ends, calls
  `sched_yield` or has used 100,000,000 fuel while others are ready; then it goes behind them. Whoever gets what it waited for
  does too, by PID if several do. The run goes on after its first process, until nobody can, and ends with that
  process's code. If the first process waits and nobody can go on, the run ends with `wasi:deadlock`.
- **At the same time.** In a one-shot run a process that computes for more than a turn may do so in a worker while others run
  (`process-workers.ts`; [how](FASTER_PROGRAMS.md#at-the-same-time-with-the-same-result)). Its calls are answered in the order above, so nothing in the result shows it.
- **Waiting.** `waitpid`, a read of an empty pipe, a write to a full one and `poll_oneoff` on pipes stop the process
  there; with `WNOHANG` or `O_NONBLOCK` they answer `EAGAIN`. A `poll` with a time limit, as each
  sleep is, ends when the run's [time](#the-time-of-a-run) comes there, so `sleep 1; kill` gets its turn beside a
  process that never stops. It is decided between turns, in their fixed order: limits that come at one boundary go by
  when they are due, then by PID. While one waits so, a process that computes gives up its turn as to one that is ready.
  A pipe holds 64 KiB. A write of up to 4,096 bytes goes in
  whole or waits; a longer one goes in as room comes and answers with all of it, or with `O_NONBLOCK` with what fitted.
- **Bounds.** Nothing counts the processes a run starts, nor how deep. Each start (`posix_spawn`, `spawn`, `fork`)
  charges 1,000,000 fuel (`WASI_PROC_V3_PROCESS_START_FUEL`) as `wasmOps`, so `maxFuel` ends a program that never stops
  starting them. A `fork` also charges one per byte of the program's memory. A start takes up to 2 MiB of
  arguments (65,536) and 2 MiB of environment. `chronolog_proc.spawn`, which answers with all that its program wrote, runs a
  job inside the call: 64 levels of these, 16 and 128 in all without the field.
- **What a run holds at one time.** The host's memory is bounded by the run's own state, so every replica does the same:
  - 4,096 processes that live; a start past them is `EAGAIN`.
  - 4 GiB for the memories of the processes of a job. A `fork` past it gets `ENOMEM`; when processes grow past it, the youngest
    ends with `SIGKILL`. A host has the instances of 32 of them. Of others that have stopped it keeps the pages that hold
    something (`MAX_LIVE_INSTANCES`), which no run shows.
  - The descriptor's `maxMemoryBytes` and 1 GiB for everything else: files in `/tmp` and changes to the drive
    (kept until the run ends), files that are open though unlinked, pipes, output, and writes staged for
    topics (`topic_write`, `sql_exec` and `source_push` answer -4). Past it a write to a pipe and opening a file to read
    it get `ENOMEM`, a write to a file or to the output `ENOSPC`. What a program closes, unlinks or cuts is
    free again, and a hole in a file takes nothing.
- **Fork.** `wasi_ext.fork(0, pidOut)` copies the process: its memory, its globals and the frames between
  `_start` and the call. A program needs no build of its own for it: one that another started, or that has a call to start or
  wait for another, runs in the form that stops ([OWN_PAUSING.md](OWN_PAUSING.md)), kept like other builds (`lowering: 'stopping'`).
  A package that pins that build (`tool.builds`) needs no `static` one: it serves a first program and a resident step too.
  Of a program that cannot stop it is the plain form.
- **Programs that cannot stop.** One that changes its table or has passive segments runs whole. (One that opens libraries stops like any other, except [in a constructor](WASI_DYNAMIC_LINKING.md#process-state).) `fork` answers
  it `ENOSYS`. That is by its bytes, so alike on every device; a program that has a form that stops runs in it whenever it is in a job with others.
  Where one that cannot stop waits, the others go on from inside its call; the child it starts runs after those that are ready. A reader inside a write
  that waits could never get the rest, so where such a program would wait to write, and another process holds the reading end, the pipe takes 64 MiB. `waitpid` with `WNOHANG` lets the others go on first. Such calls lie on one another in the host's stack, so at 1,024 units of depth (each process 8
  besides its frames) a start is `EAGAIN`. A run in which one waits or starts another is not provable.
- <a id="signals-between-processes"></a>**Signals.** `proc_kill(pid, signal)` of a process of the run, 0 to 64: 0 only
  asks whether it is there; `ESRCH` for a PID that is none (one that ended and is not waited for is still there, and takes
  nothing). `pid` is a process, 0 for the caller's process group, `-group`, or -1 for all but the caller and the first. A signal that the target takes itself is queued
  for its `sig_next`, once however often it is sent, and ends a wait of the target: its `fd_read`, `fd_write`,
  `waitpid` or `poll` answers `EAGAIN`, whatever came in since, so that a libc runs the handler and then asks again or
  answers `EINTR` (a write that had put something in says how much instead). While one is queued none of these waits:
  what there is to give is given, else it is `EAGAIN`. Any other ends the target at once, and `waitpid` reads the signal, except SIGCHLD, SIGURG and SIGWINCH,
  which change nothing, and those that [stop and continue](#job-control). A process that ends itself this way does not return from the call; the run's
  first process then ends the run with exit code `128 + n` and `signal: n` in its output. A signal takes effect at the
  sender's call, which has its place in the order of turns, also when the target computes in a worker.
  The host does not see a libc's handlers: `sig_catch(low, high, ignoredLow, ignoredHigh)` names, as two masks of 64 bits (bit `n - 1` for signal
  `n`), the signals that the process handles and those that it ignores. It replaces both; one in both is handled, and SIGKILL and SIGSTOP are never in
  them. An ignored signal does nothing and ends no wait, and one that waited is dropped once it is ignored. A signal that is no longer handled, and
  waits, does at once what it does by itself, also to the caller. Blocked signals are [each thread's](#what-a-process-has-of-its-own): one that all threads block
  waits, also if it is ignored, and `sig_next` gives a thread only those that it doesn't block. A signal ends the wait of one thread that doesn't block it: the first
  of the process if that waits, else the one that has waited for longest. The end of a child, and that it is stopped or goes on, sends its parent SIGCHLD if that is in the
  parent's mask; a parent that waits for the child gets it from `waitpid` first. In a long-running job the calls are the same, without the
  field: the checkpoint keeps each process's mask and the signals queued for it, and a signal ends a wait in the same way. What the job's inbox delivers (`ISIG`, proc-tree `signal`) goes by its
  own [rules](#a-long-running-job), not by the mask.
- <a id="job-control"></a>**Job control.** SIGSTOP stops a process, and so do SIGTSTP (Ctrl-Z), SIGTTIN and SIGTTOU where the target does not take
  them itself (`sig_catch`). None of its threads runs until SIGCONT, which goes on where they were, also when the process takes SIGCONT itself.
  A signal that would end a stopped process does so when it goes on; SIGKILL at once. A stop signal drops a SIGCONT that is queued, and SIGCONT the
  stop signals. A process that stops itself by a call gets the call's answer first, and stops where its program may next: at a loop, a
  function's beginning, or a call that may wait, which it then makes after it goes on. Only what it does between those, such as `proc_exit`
  as the very next thing, comes before.
  `waitpid` with 2 (`WUNTRACED`) hears that a child was stopped (status `signal << 8 | 0x7f`), and with 8 (`WCONTINUED`) that it goes on
  (`0xffff`), each once and only the latest. `pid` may be a child, -1 for any, 0 for any of the caller's process group, or `-group`; but for one child the
  answer is the status and the PID (8 bytes). Other options than 1, 2 and 8 are `INVAL`.
  Only the process group in the foreground of a terminal (`tty_group`) may read it: in another group of its session a read sends that group SIGTTIN, and
  is made again when the process goes on. `tty_set` and `tty_set_group` send SIGTTOU, and answer `INTR` (27) after that: a libc makes them again. A
  write does so only with `TOSTOP`, and is made again by itself. A process that ignores or blocks SIGTTIN gets `IO` (29) from the read; one that ignores or blocks
  SIGTTOU may set and write. One that handles the signal gets it: a read or write then answers `AGAIN`, the other two `INTR`. In an orphaned process group, of which nobody has a parent in another group of the session, nobody would continue
  the process: these calls answer `IO`, and SIGTSTP, SIGTTIN and SIGTTOU stop nobody. So Ctrl-Z does nothing to the only program of a job.
  When a process's end leaves a group orphaned in which one is stopped, the group gets SIGHUP and SIGCONT. When the leader of a session ends, the
  foreground group of its terminal gets SIGHUP, and the terminal is nobody's. A one-shot run in which only stopped processes are left ends with
  `wasi:deadlock`; a long-running job waits, since a signal may still come.
- <a id="pseudo-terminals"></a>**Pseudo-terminals.** One-shot runs with `posix-processes-v1` and long-running jobs have them. `path_open` of `/dev/ptmx` makes a terminal and
  answers its master, and `/dev/pts/<n>` (the lowest number that is free; `/dev/pts` lists them) opens its other side, the slave. `tty_info(fd, out)`
  writes the number (0xffffffff for the terminal that the job itself is at) and 1 for a master, else 0 (two u32): so `ptsname`. What is
  written to the master is typed at the terminal: it goes through its mode, and its echo and what is written to the slave are read from the master.
  Each way holds 64 KiB; a write waits for room, and an echo that finds none is lost. A read of the master waits until somebody has
  opened the slave, and answers `IO` once nobody has it any more and all is read. When the master is closed, the leader of the terminal's session and the
  foreground group get SIGHUP and SIGCONT, reads of the slave are at the end of the file, and its other calls answer `IO`. Both sides are character
  devices, work with `poll`, `dup2`, `fork`, spawn actions and `SCM_RIGHTS`, and do not wait if opened with `NONBLOCK` (fdflags 4).
  `tty_size_set(fd, cols, rows)` sets the size from either side, and another than before sends the foreground group SIGWINCH. The size of the
  terminal that the job is at is its host's: `PERM`.
  Opening a terminal does not make it that of the process's session. `tty_control(fd, 1)` does so for a process that leads a session without one, if the
  terminal is nobody's (else `PERM`; 0 again where it is that already), with the process's group in the foreground. A libc calls it after an open without
  `O_NOCTTY`, and ignores `PERM`. `tty_control(fd, 0)` by the leader gives it up, and the foreground group gets SIGHUP and SIGCONT; by another process of the session
  it is `PERM`, and `NOTTY` where the terminal is not the session's. `/dev/tty` is the terminal of the session, which a `setsid` leaves: without one it is
  `NXIO` (in a one-shot run `NOENT`). `/dev/tty` and `/dev/pts/<n>` of one terminal have inodes of their own.
  A run that opens or lists a terminal, stops a process or calls `waitpid` with 2, 8 or a group cannot be proved (`WASI_PROCESS_NOT_PROVABLE`).
- **HTTP.** `/dev/http`, where there are pseudo-terminals, is an [exchange with the outside](PROC_HTTP.md#exchanges-through-devhttp): a program writes a request to it and
  reads the answer as it comes, as from a socket. One-shot runs reach nobody, and proofs refuse it.
- <a id="watching-files"></a>**Watching files.** inotify, where there are pseudo-terminals (elsewhere `NOSYS`), for files on the drive and in `/tmp`.
  `watch_open(flags, out fd)` makes the descriptor; flag 4 is `NONBLOCK`, others are `INVAL`. `watch_add(fd, dirfd, path, len, mask, out wd)` watches a file or directory, which it finds as
  `path_open` does, with Linux's `IN_*` bits, `IN_ONLYDIR`, `IN_DONT_FOLLOW`, `IN_MASK_ADD`, `IN_MASK_CREATE` and `IN_ONESHOT`. A path watched already keeps its `wd`; none is used again. `watch_remove(fd, wd)` ends
  a watch with `IN_IGNORED`. A `read` gives as many whole records as fit: `i32 wd`, `u32 mask`, `u32 cookie`, `u32 len` and the name, padded with zeros to a multiple of 16. If the first does not fit it is `INVAL`. The descriptor
  works with `poll`, `dup2`, `fork`, spawn actions and `SCM_RIGHTS`; a write is `BADF`.
  What the job's programs do is told at once, in the order of their turns; an event equal to the last unread one is dropped, as on Linux. One descriptor holds 16,384 events, and after them one
  `IN_Q_OVERFLOW` with `wd` -1. A job has 20,000 watches (`NOSPC`).
  What others do to the drive a long-running job [hears of in its steps](#a-long-running-job). A new file of theirs is `IN_CREATE` and `IN_CLOSE_WRITE`, new content
  `IN_MODIFY` and `IN_CLOSE_WRITE`, another mode or time `IN_ATTRIB`, a rename `IN_MOVED_FROM` and `IN_MOVED_TO` with one cookie, and one from or to a place that nobody watches
  `IN_DELETE` or `IN_CREATE`. Several changes between two looks are told as one.
  Otherwise than on Linux, `IN_DELETE_SELF` and `IN_IGNORED` come when the name goes, also while the file is open, and nothing is told of a file without a name (as with `IN_EXCL_UNLINK`).
  A run that watches cannot be proved (`WASI_PROCESS_NOT_PROVABLE`).
- <a id="waiting-for-many"></a>**Waiting for many descriptors.** Linux's eventfd, signalfd and epoll. Each `*_open` takes `0x80000` to close the new descriptor at `exec`; other unknown flags are `INVAL`.
  The descriptors work with `poll`, `dup2`, `fork`, spawn actions and `SCM_RIGHTS`.
  `event_open(initial, flags, out fd)` makes a count of 64 bits. A write of 8 bytes adds to it and a read of 8 takes all of it, or one with flag 1; a read waits while it is 0, and a write while
  it would pass 2^64 - 2. Flag 4 is `NONBLOCK`.
  `sig_open(fd, low, high, flags, out fd)` makes a descriptor that reads the signals of a set, in records of 128 bytes (`struct signalfd_siginfo`), out of those that wait for the process that reads:
  they have to be caught or blocked, else they do what they do. `fd` is -1, or one of these descriptors, which then gets this set. Only jobs with signals have it (else `NOSYS`).
  `epoll_open(flags, out fd)`, `epoll_ctl(epfd, op, fd, events, low, high)` and `epoll_wait(epfd, out, most, i64 nanoseconds, out count)` have Linux's numbers: 1 adds, 2 deletes, 3 changes; `events` are
  `EPOLL*` bits with `EPOLLET`, `EPOLLONESHOT` and `EPOLLEXCLUSIVE`; `low` and `high` are the user's 8 bytes. A `struct epoll_event` has 16 bytes, the bits at 0 and the user's at 8. Below 0
  nanoseconds it waits without an end. What is due comes before a signal (`INTR`) and before the end of the time. One watches pipes, sockets, terminals, watched files, counts, signals, other epolls (5 deep; a circle is
  `LOOP`) and the run's standard streams, and has 65,536 entries (`NOSPC`); a file or directory is `PERM`. An entry goes when the last descriptor of what it watches does.
  Those ready take turns: one that was given goes behind the others. The order is the same on every replica, and in a checkpoint.
  A run that opens one of them cannot be proved (`WASI_PROCESS_NOT_PROVABLE`).
- <a id="holding-a-place"></a>**Holding a place.** `path_hold(dir fd, flags, path, length, out fd)` is Linux's `O_PATH`: a descriptor that stands for what is at a path without opening it, so it asks for no right to the file and tells
  nobody of a read of its content. Flag 1 follows a link at the end of the path, 2 takes only a directory (`NOTDIR`), `0x80000` closes the descriptor at `exec`; others are `INVAL`.
  Of the calls on descriptors it answers `fd_stat`, `fd_filestat_get`, `fd_fdstat_get` (no rights), `fd_flags`, `dup2` and `fd_close`, and goes to a child or through a socket. All others, and `epoll_ctl`, are `BADF`.
  A directory that is held is one to go on from in every call with a path, and for `proc_chdir`. A link that is held is read by `path_readlink` with an empty path. A file is opened from it as `/proc/self/fd/<n>`, where
  its mode is asked. It follows what it holds when that is renamed, and holds nothing at that path once it is removed.
  A run that calls it cannot be proved (`WASI_PROCESS_NOT_PROVABLE`).
- **Faults.** A trap ends the process that made it with `SIGILL`, and an exhausted call stack with
  `SIGSEGV`: its parent reads the signal from `waitpid`. In the run's first process they end the run.
- **Deep calls.** A program's calls nest up to 65,536 units of depth ([the rules](WASM_RULES.md#3-weighted-call-depth)), about as many as in
  the 8 MiB of stack it has on Linux. The fastest form of a program has 1,024 of them on the engine's stack. A run in which one needs
  more begins again with that program in the form that keeps its frames in memory, and this device remembers it. One that has no such form (the
  programs that cannot stop) ends at 1,024.
- **Fuel after a crash.** The others go on with exactly the fuel that was left when a process crashed. The fast form does not know it
  ([why](OWN_PAUSING.md#1-fuel-in-a-register)), so the run begins again with that program in the form that does. A program that the run itself wrote, such as
  the ones `configure` tries, has that form from the start.
- **Programs that cannot start.** Starting a file or package that would be refused as a run's own
  program, whose segments lie outside its memory or tables, or that has no `_start` is `ENOEXEC`
  (`proc:not_executable` from `chronolog_proc.spawn`). That is decided before any of it runs: what a
  child does once it runs is never the errno of its start. Without the field the first ends the run.
- **Shared fuel budgets.** When a program with its own `maxFuel` and what it started use it up, all of them end with `SIGXCPU`,
  the last started first, and what they wrote stays.
- **First uses.** What a host has loaded, built or compiled never shows in a run, only in its time.
  A process waits for one of them where it starts or loads it; a run that cannot ([which](#a-step-pauses-where-it-lacks-content))
  starts again, which does all it did so far again. So a
  program of up to 16 MiB is compiled where it is started, and when a second child is not at hand
  the programs of all packages the run names are loaded from the store together, with their kept
  builds. A larger one (a compiler) stops such a run once.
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
  so a `PATH` search and `test -x` find them. Spawning `/bin/<name>` is spawning `/pkg/<name>`. A resident process
  sees them as a one-shot run does, and `/usr` as below.
- **Headers and libraries in one place.** `/usr/include`, `/usr/lib` and `/usr/share` show what the run's packages have in the
  directory of that name, all in one, read-only. Of two files at one path, that of the package whose name comes first is shown. A package's
  library tree (`tool.libRoot`), which can be large and is a program's own, is not shown.
- **`/nix`.** A directory like `/tmp`: what a run writes there is its own and gone when it ends. The
  results of Nix derivations name each other by paths in `/nix/store`, so a run that builds one can
  put them where they belong.
- **Symbolic links.** `path_symlink` makes one in `/tmp`, `/nix` or on the drive, where it is staged as
  the `symlink` command. Every call follows them on the way to a name, and at the name itself unless
  it asks not to; `..` after a link is what is above where it leads. More than 40 for one path are
  `ELOOP`. A resident process has links in `/tmp` and on the drive by the same rules. A link never widens what it may reach
  (`vfsAllow`): that is asked of where the link leads. (A one-shot run without the field has `ENOSYS` for `path_symlink`, and does not follow a drive's link.)
- **`/dev/fd/<n>`**, `/dev/stdin`, `/dev/stdout` and `/dev/stderr` open the process's own descriptor again,
  pipes included, as a shell's `<(command)` needs.
- **`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom`** are in every run, also a long-running one, which
  adds `/dev/tty`. The random ones draw from the run's own bytes, as `random_get` does.
- **Descriptor numbers.** A new descriptor gets the lowest number that is free, as POSIX has it, also in a long-running job. 3 stays the
  root directory's, also when a program closed it. In a one-shot run without the field `path_open` counts upwards.
- **Hard links.** There are none, on the drive or in `/tmp`, in any run: `path_link` is `EPERM`, as on a file system
  without them. A drive keeps a file under its path, so a second name would be a second file, and a write to one would
  not show in the other. A program falls back on a rename or a copy.
- **Modes and times.** `path_chmod(dirfd, path, len, mode)` and `fd_chmod(fd, mode)` set a mode, and
  `fd_filestat_set_times` and `path_filestat_set_times` a modification time (an access time reads as
  the modification time). A linked program (a module that exports `_start`) is executable until its
  mode is set. Each change to a file moves the run's [real-time clock](#the-time-of-a-run) on by a
  nanosecond at least, so `make` sees which file of a run is newer. The drive records the operation's
  time for a run's files. It keeps another (`utimes`) for a time a program set, for a renamed entry,
  and for a file changed after the run read it: what the run built from it before stays older. Each step of a
  long-running job is such a run.
  The mode of what the run did not write is staged alone (`chmod`), so a write to the file by another run stays.

## Content by hash

`cas_get` gives a program the content of a hash or a `cas:sha256-…` reference, `cas_put` keeps some, with links to other content, and `spawn { program }` starts a
program by its reference. All three take only content that the run has heard of (else -3, and `proc:unknown_package`). That is what these name:

- its arguments, the values of its environment, and its packages. A reference counts where it is the whole argument or value;
- an answer to a query of the log, also inside of objects and lists;
- the links of content that it got by `cas_get`;
- itself: what it kept by `cas_put`.

Nothing else counts that the device knows. A program that is to read the drive's root, its input by reference (`stdinRef`) or something from another input by hash
has to be given the hash as an argument. So what a run could get follows from what a statement of it says, and a proof can show it.

## Host calls of a resident process

A resident process has every call of `chronolog_proc` that a one-shot run has, with the same answers at the same price
([`wasi-chronolog-calls.ts`](../packages/materializer/src/wasi-chronolog-calls.ts) is both hosts' code), so one program, such as a shell, runs either way. Two things
differ:

- `cas_get` and `cas_put` take [content](#content-by-hash) that an answer to one of its queries named, what that content links, and what the process made itself, and not
  what its arguments name. That holds in any later step: a checkpoint lists it, and links what the process made.
- `spawn`, which runs a program to its end within the call, answers `{"ok":false,"code":"proc:spawn_unavailable"}`: no step could be stopped in it. `posix_spawn` starts one.

A topic write that has no room left in the step answers -4 ([drive files](#drive-files-in-wasi-proc-v3)).

## Host calls through /dev/chronolog

A one-shot run and a proc-tree process can make the `chronolog_proc` calls `sql_query`, `sql_exec`, `log_query` and (proc-tree only) `await_http` with plain reads and writes, so any program that can open a file can use them (a shell: `exec 3<>/dev/chronolog`). The device gives a program no call it could not make through the import, at no lower price.

- Open `/dev/chronolog` read-write. Every open is its own descriptor state; `O_DIRECTORY` answers `NOTDIR`, `O_CREAT|O_EXCL` answers `EXIST`, and other open flags are ignored.
- Write one request, in as many writes as you like: a JSON object `{"call": "sql_query" | "sql_exec" | "log_query" | "http" | "link", "topic": …, "request": …}` that ends at a newline, or as soon as the bytes written form one whole object. SQL calls default `topic` to `db`; `log_query` needs one. `sql_query` takes `{"sql", "params"}` and asks the topic `{"query": "sql", "arguments": {"sql", "params"}}`, as the import does; `sql_exec` stages `{"command": "exec", "arguments": request}`; `log_query` asks the topic `request`. A request holds at most 64 KiB. Blank space between requests is ignored; a second request after the newline in the same bytes makes neither run.
- The host makes the call before the write that completes the request returns. Read the answer: one JSON object and a newline, `{"value": …}` (`null` for `sql_exec`) or `{"error": "<code>"}`. Reads past it return 0 (end of file). Then write the next request to the same descriptor; a new request discards whatever is left of the last answer.
- Codes: `chronolog:unauthorized` for a query by a descriptor without `queriesLog`, or a SQL write to a topic outside the run's `writes` (one-shot) or `topicWrites` (proc-tree); `chronolog:invalid_request`, `chronolog:unknown_call`, `db:invalid_topic`, `vm:read_after_write` (a query of a topic the run has written), `chronolog:too_many_writes` (proc-tree, when [the step has no room](#drive-files-in-wasi-proc-v3) for it), and a topic's own query error. A refused call asks nothing and records no read.
- Each request costs what the matching one-shot import costs: one host call plus its bytes (`HOST_CALL_FUEL + hostBytesFuel(request bytes)`), refused or not. Bytes that make no request cost only the write. In a proc-tree process a `sql_exec` request keeps the import's bounds (128-byte topic, 8 KiB request).
- `http` is `await_http` ([process HTTP](PROC_HTTP.md)): `request` holds the import's fields without `format`: `method`, `url`, optional `also`, `accept`, `body` or `bodyRef`, `secret`, and `id`. Without an `id` the host makes one from the operation that writes the request and the request itself, so a replay asks under the same id. The host checks the request as the import does (`chronolog:invalid_request` otherwise). A read before the owner's `chronolog-http-response/v2` receipt is delivered answers `AGAIN` and suspends the process at its next poll point with the import's wait: `httpRequest` is the import's request and `waitReason` is `http:<id>`, so the OS sees and serves it as any other wait. Retry the read after the resume. Once the receipt is in the inbox, the read takes it and the descriptor holds the answer: a JSON line `{"value": {"status", "headers", "sha256", "length"}}` followed by exactly `length` raw response bytes, then end of file. An inline receipt (`base64`) and a stored one (`bodyRef`, a content-addressed blob of up to 8 MiB that the host reads from the store by its hash) read the same way; a stream reader needs no base64 and no second call. A receipt that refused or failed the request answers `{"error": "http:<receipt error>"}` (`http:denied`, `http:network`, …), and bytes that do not hash to the receipt's `sha256` answer `http:body_mismatch`. The wait and its receipt are the process's inputs, so a trusting replica and a replay read the same bytes. A one-shot run has no `await_http` and answers `chronolog:unavailable`. With `also` the value holds `parts` (each `status`, `headers` and `length`, or `error`), and the bodies follow one after the other. A checkpoint made while a stored body is being read names it and copies nothing.
- `link` (proc-tree only) takes `{"from": "/pkg/<package>/<dir>", "to": "/mnt/<dir>", "skip"?: n}` and answers `{"value": {"files": n, "left"?: n}}`. With `left`, the step had no room for the others: ask again with `skip` raised by `files`, until it is gone. Every file below `from` is at once a file below `to` for the process, read through its blob, and the step stages them as one `writeTree` ([drive files](#drive-files-in-wasi-proc-v3)); a later write, delete or link of the same path wins. The call costs one host call and the bytes of each file's path. Codes: `link:no_source` when `from` is no package directory, `chronolog:unauthorized` when `to` is outside the process's scope, `link:not_a_directory` when `to` or a directory above it is a file, `link:too_many_files` past 65,536, and `chronolog:unavailable` in a one-shot run (whose output names each file it writes) or a process without a drive tree.
- An answer is part of the step's reads exactly as an import's is: `reads.log` lists each topic query with the digest of its answer, so a trusting replica checks it against its own view and a replay asks the same. Neither host suspends on a query: when a run has no answer yet, the host fetches it in the view of the step and runs the attempt again, so the call completes within the step. An answer not yet read stays in the descriptor, and a proc-tree checkpoint keeps it (and a request written in part); a resumed process reads the answer its own step recorded, whatever its later view would say.

## Exceptions

C++ programs that throw and catch, and C programs that use `setjmp`/`longjmp`, run in both hosts. Build them with wasi-sdk 34 (clang 23) and `-fwasm-exceptions`: `clang++ --target=wasm32-wasip1 -fwasm-exceptions … -lunwind` for C++, `clang --target=wasm32-wasip1 -fwasm-exceptions -mllvm -wasm-enable-sjlj … -lsetjmp` for `setjmp`. Such a binary has both forms of Wasm exception handling: the standard one (`try_table`, `throw`, `throw_ref`, `exnref`) from the compiler, and the legacy one (`try`, `catch`, `catch_all`, `rethrow`, `delegate`) from the sysroot's prebuilt C++ runtime. Both forms are accepted, in a one-shot run and in a proc-tree process alike.

Neither host executes exception instructions. Before metering, `lowerWasmExceptions` (exported by `@chronolog/materializer` and `@chronolog/peer-session/kernel`) rewrites them as ordinary Wasm. The exception in flight is one mutable `i64` global, holding the tag and its payload. A caught exception (`exnref`) becomes an `i64` local. A `throw` sets the global and branches to the innermost handler, or returns. After each call that may throw, the code checks the global and keeps unwinding. A handler tests its clauses in order and clears the global when one matches. The continuation compiler lowers every program before it instruments it. So does the one-shot host, for the programs a run spawns too. A program without exceptions is not changed by it. Whoever checks a program before it is installed looks at what both lowerings make of it: `lowerWasmThreads(lowerWasmExceptions(bytes))`. `offersCall('wasi_ext.fork')` tells whether this runtime has a call.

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
go together: those within one scope of the process (`vfsAllow`; without one, all of
them) become one `writeTree { path, tree }` of the deepest directory above them all, the root
included, and no `mkdir` is staged for a directory it makes. A run that unpacks a thousand files
stages one command. Where an output does not fit with small files inline, every file goes by
reference. A proc-tree process can also put a whole package directory on the drive without copying
it: the `/dev/chronolog` call `link` (below) makes every file below a `/pkg` directory a file below
a drive directory, holding the same blob, and the step stages them as a `writeTree` too. `tree` is a
[content list](#content-lists) whose text is a `chronolog-file-list/v1` blob, ASCII JSON `{"format", "files": [[path, ref, size, mode?, mtimeNs?, ino?], …]}` (null for what is left out before another) with the
paths relative, normalized and strictly increasing, and no file also another's directory, at most
65,536 files and 8 MiB (a run splits a longer one); the output links it. The drive writes each file as `writeFile { ref, size }`
would, with the mode and the modification time the list gives it, makes the directories they need, and replaces what stands at their paths: a file where a
directory goes, a directory and everything below it where a file goes. Each path must pass the
drive's policy, and under a size bound each blob is checked against it. A list that is none, or that
does not link a file it names, answers `vfs:invalid_tree`; nothing is written unless every file is.

What a run removes is a `delete { path }` for each file and directory. Where the output does not fit so,
only the outermost are named, and more than 64 of them go as one `delete { path, paths }`: `path` is
the deepest directory above them, which stays, and `paths` a `chronolog-blob/v1` blob, ASCII JSON
`{"format": "chronolog-path-list/v1", "paths": [path, …]}`, relative, normalized and strictly increasing,
at most 4 MiB. Each path must pass the drive's policy. A blob that is no such list answers
`vfs:invalid_list`, a path that is not there `vfs:not_found`; nothing is removed unless all of it is.
`path` may be `/`, the drive's root. The rules for admins, locks and homes then hold for each file, as
for a single write, and the first one refused gives the command its code. A process may stage it only
where all of the drive is allowed: without `vfsAllow`, or with `/mnt` itself in it.

Modification times that no `writeTree` carries are one `utimes { times: { path: mtimeNs } }`, and more than 64 of them
one `utimes { path, list }`: `list` is such a blob, `{"format": "chronolog-time-list/v1", "times": [[path, mtimeNs], …]}`,
under the same rules.

**A file may be far larger than what a run holds.** A run keeps a file in pages of 64 KiB, and a page
never written, or written with zeros only, takes no room: `truncate -s 10G disk.img`, a few MB written
somewhere inside it and a copy of it work on every device. What counts is what the run has written: up
to `maxMemoryBytes` in each file. A write past that fails with `FBIG` and writes nothing. A file on
the drive in pages is changed in place whatever its size; one stored as a blob counts with all its
bytes as soon as it is changed. Files of `/src` and the control files are written whole, so there
the size itself is held to `maxMemoryBytes`.

**Descriptor 3 is the root directory for a libc**, which reaches every path by it. A program doesn't know that, so
paths are found from 3 also after it closed the number or put a file or a pipe there, in the programs it starts too, and
`fd_prestat_get` goes on naming it. Only a directory of the program's own at 3 is what paths from 3 begin in. A program that
`posix_spawn` or `proc_exec` starts has the root open at 3 again where its parent had closed the number, since a libc asks for its rights too.

**What a step makes on the drive has its inode at once, and keeps it.** The step chooses the inode as soon as the
program asks for it, from the operation's id, above all that the drive counts up to, and the command that makes the
file, directory or link carries it (`ino`). So two new files are never taken for one, as `cp` and `find` would, and a
program that has a file open finds the same one at its path in the next step, as SQLite asks. A file renamed over
another keeps its own inode. The drive counts on for what a command names no inode for, and refuses one that is none
with `vfs:invalid_inode`. An open file that has no name any more shows inode 10.

**A file open more than once is one file**, as on Linux: what is written through one descriptor shows
in all others at once, in every process of the run and after a checkpoint, and an `O_TRUNC` empties it for
all. A rename takes it along. Once it is removed, or another file is renamed over it, those who have it
open go on with it, and what they write shows in no path. A descriptor opened without the right to write
(`O_RDONLY`) answers `EBADF` to a write, and `fcntl(F_GETFL)` says so. If somebody else puts another file at the
path between two steps, a resident process keeps the one it has open, and an `open` from then on gets the new one.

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
commands to topics alike. The step's fact names none of them: `chronolog/proc-tree` sends them on in its
`applies`, and the fold hands them to the drive and the topics right after the
step, as its author ([derived applies](PARALLEL_FOLDS.md#derived-applies)). None of them is left in the tree's state. The
drive and each such topic name the tree in their binding (`config: { takesFrom: ['procs'] }`), or the step is refused
with `APPLY_NOT_TAKEN:<topic>`. A
topic that refuses a write (its reason, then the topic's name), one that
nothing is bound to at that time (`TOPIC_UNBOUND_AT_TIME:<topic>`), and one the author may not write to (`UNAUTHORIZED_WRITE:<topic>`)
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

A process that changed as many paths of the drive as one fact can pay for goes on in a next step the
same way, so unpacking a large archive is several steps. The fold applies a step's changes in one call
with the fuel of its domain (`limits.fuel`), and the process tree allows a path for each 200 of it: 5,000
by default, which is also the most. What counts is each file written, linked or removed, each directory made, and
two for each entry a rename moves. A directory that holds more than one step may move is not renamed:
`path_rename` answers `EXDEV`, as between two file systems, and `mv` copies it file by file.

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

A process proof says the same output ([WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md)); a run that is refused for its output is
not provable (`WASI_PROCESS_NOT_PROVABLE:large_output`).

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
  That is for what a person's device pushes. Files and lists that a program writes to `/src` are plain
  nodes there, as those in `/mnt` are, and the service gets sealed copies of them.

Store the files, the texts and the nodes first, then submit. What is refused:

| What | Answer |
| --- | --- |
| A write that names a list of which the service lacks a part | `CONTENT_UNAVAILABLE` |
| A sealed write that does not declare the root node | `content:undeclared` |
| A commit whose `treeRef` is a content reference and no node | `source:tree_not_a_list`: update the tool that pushed it, then push again |
| Any other `treeRef` that is no `cas:` reference | `source:invalid_tree_ref` |
| Reading a directory whose node is no list, or that names content its list does not link | `IO` (29) in `/src` |
| A `writeTree` with such a list | `vfs:invalid_tree` |

A `chronolog/source` topic whose state has another format than `chronolog-source/v4` is an empty
repository, without branches, protection of `main` or a mirror.

The last two answers are the same on every device: a reader compares all names with all links at once, and
asks the store for no name.

### A resident process's /tmp

A one-shot run has a private `/tmp` that ends with it. A resident (proc-tree) process has one too.
It lives as long as the process, listed at the root beside `/mnt` and `/pkg`. It is the
process's own: never on the drive or in its history, never staged as a command, and outside
`vfsAllow`. All processes of a job share it, as in a one-shot run; a fork of the job (the
process tree's `fork`) has a copy, as with memory. A process opens, creates, writes, reads, lists, stats, removes and makes directories
in it with the same calls as on the drive, and can run or load a program from it.

Its bytes are kept in the process's checkpoint, so a step that resumes it sees what the last
step left, on whichever replica resumes it: one that ran the last step, one that restored the
checkpoint cold, or a fork. A checkpoint links a `chronolog-proc-tmp/v4` node (canonical JSON
`{ format, nextIno, dirs: [[path, ino, mode, mtime]], files: [[path, ino, ref, size, stored, mode, mtime]], symlinks: [[path, ino, target, mtime]] }`, paths below
`/tmp` and strictly increasing, linking each file's content: a blob, or a page tree for more than
16 MiB). `mtime` is in nanoseconds, in decimal, and a file's `mode` is null until one is set. `stored` is what the file counts toward the cap, its holes apart. A file a step did not
change keeps its content, and one restored is read only when the process reads it. Reading it back costs no fuel, so a
process cut into slices is charged what it would be charged in one step. A checkpoint whose node
is not one, names a file outside its directories, does not link its content or holds more than the
cap is refused (`wasi:invalid_checkpoint`). Open files, and drive files not staged yet, are linked by
the checkpoint the same way, as `{ size, stored, ref }` or `{ size, stored, pageRoot }`.

The separate canonical directory manifest is limited to 1 MiB and 65,536 JSON nodes.
A larger manifest cannot be checkpointed (`wasi:run_failed`).

All of `/tmp` together may hold at most the descriptor's `maxMemoryBytes`, holes not counted: a write that would take
it past that answers `NOSPC` and writes nothing. A process whose environment names no `HOME` gets
`HOME=/tmp`, so a program that keeps files under `~` (IPython's profile directory, pip's cache)
finds a writable home that never reaches the drive.

### What a process sees of the files

A process of a resident job can have a **view**: a table from names to places (`rust/file-view`, called by
`packages/materializer/src/file-view.ts`). A name is a path as the process says it, a place where the job has it:
on the drive, in `/pkg`, `/dev`, `/tmp`, or in a private file system of the view. `..` and symbolic links are followed
by name, and only the result is looked up, so neither they nor a call that a program makes itself lead to a place that the table
has no name for. It is not there (`NOENT`), and never in the step's reads. No process has a view yet but in
tests: the calls that mount (`unshare`, `mount`, `chroot`) are still to come. Without one, paths, answers and fuel are as they were.

- A new table is made of what the old one has, so it only narrows. Forked and started processes and `proc_exec` have the same view, and so
  has a restored checkpoint: the job's host state has `views`, and each process the number of its own.
- Where a mount is read-only, whatever would change something by that name is `ROFS`: opening to write, creating, truncating,
  `path_create_directory`, `path_symlink`, `path_mkfifo`, removing, a rename from or to it, times and modes. `EXIST` and
  `NOENT` come first. Times and modes by a descriptor are `ROFS` if it was opened where a mount is read-only, whatever other names the
  file has, as on Linux; its process's children and a checkpoint keep that. Stat calls show no write bits. Devices and FIFOs can be written.
- What is mounted needs something at its name to be mounted on, which is a read of the step like any other. In a private file system it is made.
- What is mounted, and a directory above it, is not removed or renamed (`BUSY`).
- An open file stays open. An open directory is a place: paths from it are looked up by the name that the view has for it. If that is
  no more the name it was opened by, the view is searched for another, which costs 100 fuel per row after the first 16. So does each
  mount in a directory that `fd_readdir` lists.
- What each call of the table costs is said with it in `rust/file-view/src/lib.rs`. But for that search, and making and storing a table, none goes through all rows.
  Its WebAssembly has the same bytes wherever it is built: `node tools/build-file-view.ts --check` builds it and compares.
- A private file system is kept beside `/tmp` in the checkpoint (paths `tmpfsN/...`), counts toward the same limit,
  and goes when the last process that sees it ends.
- `vfsAllow` is a table too, of the whole job: `/mnt` is closed but for its paths. What a process sees has to be in both.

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
    `posix/v1` proof host (`proofs/system/core/src/vfs.rs`) mirrors it; both answer the shared
    vector in `proofs/system/fixtures/vfs-moves.json` alike, and they change together.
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

`wasiProcV3Needs(descriptor)` says what a program needs to run: `linked` by the descriptor's node, and
`named` in it (the image). Who keeps a copy of a program or says that they hold it takes both.

## Loading packages and drive files

A run reads its store synchronously and stops at a node the store does not hold yet. A fault
inside a content tree the run reads whole (a package's library, a package file it reads, a drive
file's pages or blob, the program, an HTTP response body) loads that whole tree breadth first, 128 nodes at a time, before the run
goes on, so a cold run stops about once per tree instead of once per node. A resident
process's step and the processes of a job go on where they are ([below](#a-step-pauses-where-it-lacks-content)); any other run starts again. A lookup of a package file outside its `/lib` (a `stat`, or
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

### A step pauses where it lacks content

A step of a resident process that opens, looks at, lists or reads what this device has in its store
but not in memory pauses in that call, and the call is made again once the content is loaded
(`wasm-paused-reads.ts`). So a step that
walks many files repeats none of its work for them. The same holds for the processes of a one-shot
run, where nobody else runs meanwhile: only a program in a form that cannot stop, one run by `chronolog_proc.spawn`,
and a run that is observed for a proof start again. The engine keeps the stack
(`WebAssembly.Suspending` and `promising`: Chrome 137, Firefox 153, Safari 27, Node 24), so programs
need no other build. The step starts again from its checkpoint, as before:

- in an engine without these;
- for a miss in any other call (a write into a stored file, `mmap`);
- where a function of the host lies below the call on the stack: in a constructor that `dlopen` runs;
- for content that nobody gives. What is not in this device's store the session asks the log for while
  the step waits (`fetchMissing`, on a reducer worker a host read; `wasi-proc-v3.fault-fetch` counts
  these). If it doesn't come, the step ends for it, the session asks once more, and the process stays
  before the step until somebody gives it.

A program that starts another pauses in that call to find its file. What the new process's program lacks after that is
loaded between two turns, while no process runs.

A question to the log from one of these calls (a file of `/sys` or `/src`) is waited for in the same way: the call is made
again with the answer, is counted as one question, and gives back what it charged. `wasi-proc-v3.query-pause` counts these,
and `wasi-proc-v3.query-restart` the steps that start again for one, as for a request written to `/dev/chronolog`.

A `dlopen` pauses likewise for each library whose build is not loaded or not compiled yet
(`wasi-proc-v3.compile-pause` counts these), so a program that imports many libraries runs once.

A one-shot run always starts again, but it waits for the log's content likewise, so the reducer that asked for it does not.

Nothing tells which of these happened: output, fuel, reads and checkpoints are the same. For that a call that may
pause changes nothing of the host's before it has read all it reads, and what it charged is given back
before it is made again (`wasi-proc-v3-paused-reads.test.ts`, between devices
`paused-reads-replicas.test.ts`, and between browsers `pnpm test:paused-reads`).

### Packages

A run never loads a mounted package whole. Its root node (the package
and its file list) and its library's index are read alone, without what they link: a `stat` of
`/pkg/<name>/lib` needs the root alone, and a listing of it the index alone. A fault on a root
names every mounted package root the store does not hold, and a fault on a library's index names
the index of every library whose `/lib` the run looked at (a search path lists each in turn, as
Python's path finder does on an import). All of them come in one request, each alone, through the
requests already in flight, so an idle prefetch of one is joined rather than repeated
(`MissingContentNodesError`, `FoldInterruptedError.nodes`). A run that stats N packages restarts
once, not N times, and fetches none of their files. A file below `/lib` loads its library's tree.
A package can say what its programs read of the library when they start: its file `start-files` names those, a line each
(`START_FILES`). A run that lacks one of them loads those together and nothing else, and the whole library only at the first
file that is not among them. The list is advice: a wrong one costs time, and no run answers anything else for it.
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
  the least of that, its package's `maxFuel` and the one it is started with (`maxFuel` in the request
  of `chronolog_proc.spawn`, file action 5 of `posix_spawn`), so a program such as `timeout` can end
  what it starts. A `maxFuel` that is no positive safe integer is a malformed request. A run's first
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
  default actions apply at their stops. A `proc_kill` from another process of the job does not wait for a boundary:
  it acts at the call, by the target's [mask](#signals-between-processes).
- **All processes of a job stop.** What it starts runs in the same slices and takes signals at the same
  boundaries ([a long-running job](#a-long-running-job)).
- **A run can be aborted before it is written.** `simulate` (also a branch's, and through a page's owner
  port) takes an `AbortSignal`: an abort rejects with the signal's reason and leaves no fact and no
  claim, so nothing needs to be deterministic about it. For a command that a person may stop, simulate
  it with a signal and submit it `from` that: it runs once. `submit` takes a signal too, which counts
  until the write is stored. After that it is out, and others may be running it.
- **A one-shot run stops at once on a run lane.** Wasm cannot be interrupted on its own thread,
  and compiling a large program (CPython) to stop at slices just to make it abortable costs more
  than it saves. So a session given a run lane (`derive.runLane`: `createNodeWasiRunLane`,
  `createBrowserWasiRunLane`) runs each one-shot derivation of a simulation with
  a signal on a worker of its own, the same code on the same content. An abort terminates that
  worker: the simulation rejects at once, and the run leaves nothing behind, since the worker writes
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

### A program between its steps

A device keeps the instance a step left, so the next step goes on in it and loads nothing. That is a cache: a
device without it goes on from the checkpoint with the same result. The step goes to the worker that keeps the
instance if that worker is free, and to any other if not. All workers of a page together keep at most
`keptProgramBytes()`: a sixteenth of `navigator.deviceMemory` (160 MB to 1 GB), 512 MB where the browser doesn't
say, 160 MB on a phone. What ran longest ago goes first. An instance nobody uses goes after 15 minutes, after 30
seconds while the page is hidden, and on a phone as soon as it is hidden.

### What a step saves

Saving a step's memory costs more than most steps: each page it changed is compared, compressed and hashed. So a step that
ends only because its fuel ran out (`waitReason: 'quantum'`), and a small waiting step of one process, is noted instead.
Its checkpoint (`chronolog-wasm-replay-checkpoint/v1`,
[`wasm-replay-checkpoint.ts`](../packages/materializer/src/wasm-replay-checkpoint.ts)) names the last checkpoint that was
saved (`base`, or `null` when the job began fresh), and what each step since then was given, with a hash of the drive
commands and topic writes it gave. The output then has a `checkpointRoot` and no `memoryRoot`, and its usage counts no
written pages.

- **On the device that keeps the instances** the next step goes on in them: one instance for each process that has run
  since `base`. Their memory is nowhere else, so where one is gone when the step comes to it (another program took its
  room, the device needed the memory, nobody used it for long), the step begins again as on any other device. It never
  goes on from a saved image, which is older, and its loss is never a recorded result.
- **On any other** the noted steps are made again from `base`, keeping the instances between them where it can, and the
  last has to give the very checkpoint it is made for. If it does not (also where the fuel or the commands differ), the
  checkpoint is refused (`wasi:invalid_checkpoint`). What came out is remembered, so a device repeats a step once.

**Written pages.** The step that next saves counts each page that a process has changed, against the image that process
is counted against: the one saved of it at `base`; for a copy (`fork`), its forker's; none for a program started since,
also by `proc_exec`, so that all its pages count. This follows from `base` and the noted steps alone, so a device that
kept the instances and one that made the steps again count the same. A process that has had no turn in the saving step is
saved from its instance, and counted too.

A step is noted only if all of this holds. It depends on the step alone, never on what a device has or can hold, so each
device gives the same checkpoint:

- every program that runs loads its pages one by one (`residency`), and each process that has run since `base` has one
  thread (a job with more saves, until only processes with one thread run);
- at most 8 processes have run since `base` and are alive (`REPLAY_MAX_PROCESSES`), with at most 128 MiB of memory
  between them (`REPLAY_MAX_MEMORY_BYTES`), which every device can keep. Those that have had no turn since `base` are not
  counted: they stay where they are saved;
- **ran out of fuel:** the process tree asks for it (`quantum.noted`, `chronolog/proc-tree` since release 21). What a step gives is in the
  steps after it, so in a log with an older release of the program each such step saves, as it did when it was written;
- it read nothing of the log or the accounts, was given no answer over HTTP (whose body its note would not name), made no
  source fork, asks for no HTTP exchange, holds no process back for another account's step, and `quantum.save` is not set;
- where it leaves one process by itself (with no pipes, its usual descriptors and no `proc_exec` behind it), it went on
  from such a one or from nothing, ran it alone and started none: the step after which a job is such a process again saves;
- **ran out of fuel:** the steps since `base`, with it, are at most 32 and used at most 4,000,000,000 fuel, and the note is at
  most 64 KiB;
- **waits:** the job is one process by itself, which ran alone and started none, and was none other at `base`. It goes on
  from a saved checkpoint with no step that ran out of fuel since, read nothing of the drive, gave no commands and wrote
  no topic, its `/tmp`, libraries and the contents of its open files are those of the saved checkpoint, and the steps
  since `base`, with it, are at most 32 and used at most 500,000,000 fuel.

Any other step saves. `quantum.save: true` asks for it, for a checkpoint that others are to start from, such as a
template.

### A long-running job

A resident program and all it starts are one job: one row of the process tree, one checkpoint, and one fact for each step,
whatever its processes did in it. They run by the schedule of a one-shot run ([who runs](#processes-as-posix-programs-expect)), which goes on
from step to step: where a step ends within a turn, the same process goes on with the rest of it in the next. So the
processes take the same turns, and the job gives the same output and fuel, however it is cut into steps.

- **What can be a process.** `fork`, `posix_spawn` and `proc_exec` of a package command, of a file in `/tmp` or on the drive, and what those
  start, at any depth. The program is made to stop where it waits when it is first needed, unless its package has that build
  ready (`tool.continuation`, or a kept build). One of which no such form can be made (several tables or memories) is `ENOEXEC`.
- **Waiting.** `waitpid`, a read of an empty pipe, a write to a full one, `poll`, a sleep, a read of the terminal and of an HTTP request's answer
  stop the process that makes them. The others go on. A step ends when its `quantumFuel` is used or when nobody can go on before
  something comes from outside. `waitReason` says what the job as a whole waits for: `quantum` (one can go on), `stdin`,
  `input` (input, a time or a signal, with `waitTimeoutMs` for the first time) or `http:<id>` when there is nothing but answers to wait for. A
  request that waits beside a prompt is in `httpRequest` all the same, so the host can send it while the prompt takes input.
- **The first process.** When it ends while others can still go on, `leader` has its exit code. The job goes on as long as one of
  them is ready, sleeps or waits for an answer, and one that has a session of its own (`setsid`) also while it waits for input or a signal. Then the job ends
  with the code of the first.
- **HTTP exchanges.** `exchanges` in the process's record has the requests made through [`/dev/http`](PROC_HTTP.md#exchanges-through-devhttp) that wait for their answers, whatever the job waits for. A checkpoint
  names the blobs of an answer that are not read yet, and copies none.
- **Changes by others.** A job in which a process waits to hear of [files that it watches](#watching-files) says so in its record: `watching: { drive, paths }`, with the root of the
  drive that its last step saw, and up to 64 paths. `/mnt/a/` stands for all below it, `/mnt/a` for itself and what is in it. Whoever sees that the drive has another root than `drive`, and something else at one of the
  paths, sends `step { pid, wake: 'drive' }`. The command needs no fence: it may come late, twice or from several devices, and changes nothing once the job has seen that drive.
  Each step looks at the drive as it begins, woken or not. It has the leaves of the drive's tree that it saw last, and reads only those with
  another hash: among thousands of watched directories a changed file costs one leaf. What the job wrote itself is known by the step's operation ID (`opId`) in the entries and is not told twice. The root
  changes with it, though, so a device that does not compare the paths may make one step for nothing. The drive compares them for it: the query `changed { since, paths, limit }` of
  `chronolog/vfs`, with `watching.drive` and the paths without their `/mnt`, answers `{ treeRoot, changed, more }`. `changed` has up to `limit` paths (64 if it is left out) that differ between the two trees, and is
  empty where nothing does. It reads only nodes that differ. It is `null` where the device has nodes of the older tree no more: then wake the job, which looks for itself. A read set names what was compared by a digest for each part of the drive (`trees`).
- **Terminal and signals.** The processes share the job's terminal. A signal to the job, and Ctrl-C typed at the terminal, go to the
  process group in its foreground: that of the first process, with all that is born into it, until `tty_set_group` puts another there. Each
  takes it at its next boundary. One that [stops or continues](#job-control) does so when it comes, between two steps. The first process leads the terminal's
  session: with its end those in the foreground get SIGHUP, as on Linux, and those in process groups of their own go on. SIGKILL ends the job with all in it.
- **Faults.** A child that traps ends with SIGILL, SIGSEGV where its stack was used up, and its parent goes on. The first process's trap ends the job.
- **Fuel.** The job pays for all its processes, and 1,000,000 for each start. A child has the lesser of its package's `tool.limits.maxFuel` and the
  fuel it is started with, within what the process that started it has. Where that is used up it ends with SIGXCPU, with all it started, and its parent hears of
  it. Where the job's own is, the job ends.
- **Limits.** Those of a one-shot run: 4,096 processes, 4 GiB of memories, 64 KiB in a pipe. A device keeps the instances of 24 processes of a
  job, or 1 GiB of them, and saves the others in the middle of a step. No result shows that.
- **The checkpoint.** A job of one process has the checkpoint it always had. One of several names an image for each process
  (`chronolog-wasm-process/v2`: its memory, frames, libraries and program), and has the queue, the pipes, `/tmp` and the open files once for all.
  A program that a package has is named by its command or file and its SHA-256 beside the converted form, which is not linked. A device that has no such
  form makes it, and goes on only if it is the one named. (That of a C++ compiler has 250 MB: making it takes seconds, sending it longer.) The form of
  another program, such as one just compiled, comes with the checkpoint.
  A process that did not run keeps its image. A copy that has not written shares the memory of the one it was made from.
- **What is shown.** `processes` lists up to 64 that live, with their PID, parent, name, state (`ready`, `waiting` or `stopped`) and fuel, where there is more than the first.
- **Proofs.** Process proofs do not cover steps.

The bounded model [ProcessSchedule](../specs/tla/ProcessSchedule.tla) checks that no byte of a pipe is lost or made up, that
nobody waits for what is there already, that a stopped process does not run and its parent hears of it, that a process that ended holds nothing, that fuel limits end the right ones, and that a
step's end within a turn lets no other process go first. Tests: `wasi-proc-v3-jobs.test.ts`, `wasi-proc-v3-pty.test.ts`, `process-schedule.test.ts`, `proc-tree-children.test.ts` and
`proc-tree-pipes.test.ts`. [ProcWatch](../specs/tla/ProcWatch.tla) checks that a job hears of each change by others once and of none of its own as theirs, and that none is lost
between a look at the drive and the wait after it, whenever and however often it is woken. Tests: `wasi-watch.test.ts`, `wasi-watch-drive.test.ts` and `proc-tree-http.test.ts`.

### Who may use a process

Each proc-tree process has four permissions, set at `spawn`: `compute` (step it, default
`writers`), `deliver` (type into it or send it messages, default `owner`), `signal` (default
`owner`) and `fork` (default `owner`). Each is one of `owner` (the account or key that spawned
it), `writers` (whoever may write the topic: members with the writer role and, where the log
takes guest writes, guests), `members` (members with the writer role only, never a guest),
`admins`, `anyone`, or `{ principals: [...] }`. An administrator may always.

`setPermissions { pid, permissions }` changes some of them on a process that has not ended: only
its owner or an administrator may (`proc:permissions_denied`), only with those four names and
rules (`proc:invalid_permissions`). So a
shared terminal spawned with `deliver: 'writers'` becomes read-only for guests with
`setPermissions { pid, permissions: { deliver: 'members', signal: 'members' } }`, while members go
on typing. Test: `proc-tree-history.test.ts`.

### Whose writes a step sends

A step's writes go out as its author's, with that member's rights. So a process of a proc-tree job writes only in steps that a
device of its **account** signs: the account of whoever spawned the job, and from when the process reads what another typed
(`deliver { kind: 'stdin' }`) or takes another's message, that one's. `fork`, `posix_spawn` and `proc_exec` keep it; a `fork` of
the whole job is its forker's. Signals do not change it. Permissions say who may act on a process; they lend nobody's rights.

Anybody who may `compute` computes the job as far as that goes. Where a process comes to write for another account than the
step's, the step is made again from where it began without that process (without its parent, where the step itself started it),
and it waits for that account: `waitsFor` in the record names the accounts that processes wait for, and `waitReason` is
`writer` where nothing else goes on. A `step` of such an account moves it, with no input needed; one by anybody else is
`proc:input_pending` where nothing else waits. A step that nothing of the job has a saved place to stop at, a first step, is
refused as `proc:wasi:another_writer`. What a killed or left-over process of another account had not sent is dropped.

A program learns its account from `/proc/self/account`: the account's id and a newline, of the input or message it took last,
or else of the starter (of the forker, in a fork of the whole job). `/proc/<pid>/account` is that of another process of the job.
The file is empty where accounts are not told apart (a one-shot run) and of a process that has ended. Every read of typed input
has one account's bytes, so who typed them is what the file says when opened next. A line editor that does its own lines looks
after each read, and drops what it holds when the account is another. A program that keeps anything per person (`HOME`,
`PATH`, aliases) looks before it acts on a line. A first step that looks is not the one that everybody shares.

What is typed keeps who typed it: a read has one account's input, and a line that one account began is dropped when another
types. What `/src` was changed lands when the job ends, so only the starter's account changes it (`EACCES` for others), and only
a step of the starter commits it.

Accounts go with processes, not with what passes between them: whatever one process takes from another through a pipe, a
socket, a terminal of the job's own, shared memory or `/tmp`, it writes as its own account. A job that types another's input
on to a shell of its own runs it as itself, and a program that shows a member a prompt has that member's rights for what they
type at it. What a process asks of the outside (`/dev/http`) is answered
by a device of its account too: the exchange names the account where that is not the job's owner. The older `await_http` waits for the owner's.

Model: [ProcessAccounts](../specs/tla/ProcessAccounts.tla). Tests: `proc-tree-accounts.test.ts`.

## Waits of resident programs

Quanta of resident programs support [fenced HTTP waits and timers](PROC_HTTP.md).
