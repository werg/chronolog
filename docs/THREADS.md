# Threads

Status, 2026-12-25: one-shot runs and long-running jobs have it (`wasi-proc-v3-threads.test.ts`; `specs/tla/ThreadSchedule.tla` is the
model), and proofs of one-shot runs cover it (`threads-*` in `proofs/wasi/fixtures/cases.json`). One that loads libraries has them too, but no proof yet.
The steps at the end say what comes next.

A program that uses threads runs as its toolchain builds it for `wasm32-wasip1-threads`: C and C++ with pthreads, Rust with
`std::thread`, CPython with `threading`. The threads of a process take turns in one memory, in an order that belongs to the
result, as processes do ([FASTER_PROGRAMS.md](FASTER_PROGRAMS.md), E). A run with threads is repeated, checkpointed, forked and
proven like any other.

## What they are for, and what not

Threads let a program wait in several places at once and let code run that is written with them. They do not make it compute
faster: one runs at a time. Threads that share a memory on several cores see each other's writes in an order that no
rule fixes, so two devices could end with two results and neither could be checked. Work goes to several cores as processes, whose memories are
their own.

## What the program is

The module is the standard one: it imports a shared memory and `wasi.thread-spawn`, exports `wasi_thread_start`, and uses atomic instructions.
It is lowered before admission, as exceptions are and after them, to a module that the rules know (`chronolog-wasm-threads-lowering/v1`). The engines and
the proof guests see only that, so none of them learns a new instruction.

| In the source | Lowered |
|---|---|
| imported shared memory | its own memory, not shared, with the declared maximum, exported |
| `i32.atomic.load`, `store`, `rmw`, `cmpxchg` and the others | the plain load, operation and store, in place. An address that is not aligned works, where the instruction would trap |
| `atomic.fence` | nothing |
| `memory.atomic.wait32`, `wait64` | `wasi_ext.futex_wait`, after comparing the value |
| `memory.atomic.notify` | `wasi_ext.futex_wake` |
| `wasi.thread-spawn` | `wasi_ext.thread_start` |
| the start function (`__wasm_init_memory`) | the first thing `_start` calls |
| `data.drop` | nothing: the segment stays. What the linker writes never asks for it again |

That is right because no other thread runs between two instructions, only at the places named below; the lowered sequences
contain none. The data of such a program lies in passive segments, which are in the program's own module and not in those its functions go
on in. So `memory.init` becomes a call of a function that does nothing else, and the pausing form refuses it anywhere it could stop.

## A thread

| Of the thread | Of the process |
|---|---|
| the calls it is in (frames) | memory, table, loaded libraries |
| every mutable global (`__stack_pointer`, `__tls_base`, the exception in flight) | descriptors, PID, working directory, `/tmp` |
| what it waits for | fuel, signals and their dispositions |

A thread is what the host keeps of a stopped program anyway (`StoppableCalls`: an entry or packed frames, and the globals). Switching is
a stop, an exchange of the globals and a resume in the same instance. Memory is not copied.

- **Start.** `thread_start(arg) -> tid` makes a thread whose globals are a copy of the caller's and whose entry is
  `wasi_thread_start(tid, arg)`; that sets its stack and thread-local storage. The new one goes to the end of the queue and the caller goes on.
  A negative number is the error: 4,096 threads and processes live in a job at a time.
- **End.** A thread ends when its entry returns, or anywhere in its calls with `thread_exit()`, which the first one may call too: the process
  ends with status 0 when its last thread has. `proc_exit` in any thread, and the return of `_start`, end the process.
- **`thread_interrupt(tid)`** ends the wait another thread is in: its call answers `EAGAIN`, `futex_wait` 0. The C library makes `pthread_kill`
  and `pthread_cancel` of it, with the flag that says why in memory.
- **`fork`** copies the calling thread only, `proc_exec` ends the others, as POSIX has it.
- **Signals** go to the process: its first thread takes one if it waits, as Linux prefers it, else the one that waits longest. Masks are the
  C library's: a thread that blocks the signal passes it on.

## The order

The scheduler's entries become threads; a process with one is what it is now.

1. A thread runs until it waits (`futex_wait`, a read, `waitpid`, a sleep), yields, ends or has used a turn of 100,000,000 fuel.
2. `futex_wake` puts those it wakes at the end of the queue, in the order in which they began to wait. It does not stop the caller.
3. A wait with a time ends by the job's clock, as `poll` does.
4. If nobody can go on it is a deadlock, as with processes.

In a long-running job a process that is alone has no turns. With its first `thread_start` they begin, at its next stop, so the order is the
same however the job is cut into steps.

A turn's end is needed for programs that spin without waiting. The proof guest does not know it and refuses such a run, as for processes.

## Where it goes

- **Lowering:** `wasm-threads-lowering.ts`. A proof names the plain module and the lowering, and whoever checks it makes that module again
  ([WASI_PROCESS_PROOFS.md](WASI_PROCESS_PROOFS.md)).
- **One-shot and long-running jobs:** a process has a list of threads. A checkpoint has the globals and frames of each. A process with
  several threads stays off the workers at first.
- **Proof core:** the reference engine (wasmi) keeps a suspended call for each thread over the same store and exchanges the globals. The
  compiled engines refuse `wasi_ext.thread_start` by name.
- **C library:** wasi-sdk's `wasm32-wasip1-threads` libc with libchronolog-posix built for it. What waits there waits in the host.
- **Libraries loaded with `dlopen`** are built from the same objects as programs and linked without a shared memory. Their atomic instructions
  are lowered like the program's; one that waits or wakes by itself, not through the C library, is refused. Each thread has its own
  thread-local variables of a library. The linker cannot do it: without a shared memory, wasm-ld (LLVM 23) takes their address as a fixed one, and a
  write goes to the first bytes of memory. So Chronolog OS's toolchain ends a library's link with a step of its own
  (`packages/nix-autoport/clang/library.c` there): each place that takes `__tls_base` calls a function that finds the calling thread's block, or makes
  it on its first use, by a pthread key. The runtime has no part in it. Another toolchain needs the same, or a library without such variables.
- **CPython** is built with threads. The adapters for asyncio, `multiprocessing.Queue` and `run_in_executor` go.

## Steps

1. *Done.* The lowering, with a corpus of C programs compared with what the engine's own atomics give for one thread.
2. *Done.* Threads in one-shot runs and in long-running jobs. A checkpoint has the frames of each in a blob of its own.
3. *Done.* The proof core, with cases for start, join, mutex, condition variable, time limits, sleep, a deadlock, a trap and a fork.
4. *Done.* The libc and `cc` in Chronolog OS, C++'s and Rust's `std::thread`, and libraries.
5. *Under way.* CPython works with threads, `asyncio` and process pools. Its own tests `test_queue`, `test_thread` and
   `test_threadsignals` pass. `test_asyncio`, and what uses `multiprocessing.Manager`, need the job's sockets.
