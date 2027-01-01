# Pausing, metering and page checks in one pass

Status: programs that can be stopped, the libraries they load and programs that fork are compiled with this pass
(`proofs/system/core/src/pausing.rs`, built as `wasm-passes.wasm` and called by `packages/materializer/src/wasm-pausing.ts`,
[WASM_CONTINUATIONS.md](WASM_CONTINUATIONS.md)). Only `compileDeepCalls`, a build tool, still uses Binaryen's Asyncify.

## Why

With Asyncify a program went through metering, Binaryen, the page checks, Asyncify and a cleanup. Each step saw
only what the one before left, so the program paid for all of them everywhere:

| ms, Node 24 (V8 13.6) | plain | metered only | page checks and Asyncify | the pass | the pass without page checks |
|---|---|---|---|---|---|
| nested calls (`fib(32)`) | 9 | 42–48 | 43 | 17–21 | 18–20 |
| loop of loads and stores | 31 | 31 | 103–110 | 49 | 32 |
| tight loop | 56–69 | 62–69 | 93–115 | 65–69 | 60–67 |
| loop with a call through the table | 60–64 | 81–100 | 183–188 | 126–130 | 101–117 |
| CPython: JSON, `re`, sorting, `fib(27)` | | 1,430 | 3,330–3,560 (without page checks) | 2,220–2,330 | 1,440–1,510 |

Emitted code, from `npx tsx bench/pausing/pass.ts`; ranges are the best of several runs each, on a machine that did other
work. In the loop with a call through the table the pass is slower than metering alone. It is not the handler and not the
depth check (without either it takes as long); the cause is not known.

The same programs in the browsers (`npx tsx bench/pausing/browsers.ts`), in ms, the best of eight runs, all on one rented
machine. The results and the fuel are the same in all forms, also when a program is stopped nine times and goes on in a fresh
instance each time:

| | | metered only | Asyncify, page checks | the pass, page checks | the pass without | in ten slices, without |
|---|---|---|---|---|---|---|
| Chromium 158 | nested calls | 44 | 150 | 32 | 25 | 31 |
| | loads and stores | 55 | 268 | 137 | 78 | 98 |
| | tight loop | 72 | 191 | 73 | 72 | 94 |
| | table call | 182 | 486 | 343 | 153 | 338 |
| Firefox 159 | nested calls | 46 | 191 | 66 | 66 | 75 |
| | loads and stores | 62 | 270 | 190 | 86 | 153 |
| | tight loop | 164 | 691 | 181 | 145 | 188 |
| | table call | 372 | 619 | 424 | 279 | 359 |
| WebKit 27.2 | nested calls | 49 | 224 | 52 | 30 | 75 |
| | loads and stores | 45 | 136 | 66 | 37 | 78 |
| | tight loop | 72 | 215 | 138 | 72 | 152 |
| | table call | 105 | 247 | 163 | 100 | 243 |

CPython again, all three forms on one rented machine that was busy with other jobs, so only the relations count:

| | metered | Asyncify, `io+fuel` | the pass |
|---|---|---|---|
| to make it | 0.6 s | 698 s | 3 s |
| size (KiB) | 13,164 | 22,793 | 14,604 |
| to run, without page checks (ms) | 2,443–2,864 | 5,272–5,836 | 2,618–3,071 |
| the same with page checks | | Binaryen fails | 5,052–5,292 |
| stopped 217 times, each time a fresh instance (s) | | 34.1, with a checkpoint each time | 17.5, with a copy of the memory |
| stopped 217 times in its instance (s) | | | 4.0 |
| largest frames of a stop (bytes) | | 3,949 | 1,628 |

Output, memory and fuel (21,714,781,674) are the same in all of them. With page checks Binaryen 123 ends with an
exception after 21 s.

Sizes in KiB (`pass.ts file.wasm`), and the largest function of each form:

| | source | metered | Asyncify | the pass | with page checks | all second forms, with page checks |
|---|---|---|---|---|---|---|
| SQLite | 1,925 | 2,917 | 5,383 | 3,361 | 4,196 | 6,015 |
| bison | 641 | 892 | | 1,022 | 1,253 | 1,561 |
| CPython | 9,245 | 13,164 | 22,793 | 14,604 | 16,625 | 17,985 |
| Biome | 5,885 | 8,073 | | 9,729 | 11,270 | 15,558 |
| Ruff | 8,867 | 11,966 | | 14,176 | 16,348 | 20,281 |
| Typst | 20,364 | 26,903 | | 30,770 | 35,047 | 40,503 |
| LLVM | 72,722 | 100,931 | | 125,095 | 149,235 | 222,883 |
| its largest function | 311 | 412 | | 480 | 623 | 872 |

Asyncify took 414 s for SQLite and the pass 1.4 s. Asyncify with page checks was not done with SQLite after 18 minutes.
Not measured with Asyncify: bison, Biome, Ruff, Typst, LLVM. The first four and LLVM's 140,000 functions load in every
form of the pass, which takes 23 to 46 s for LLVM on that machine.

## What stays as it is

- **The rules.** [WASM_RULES.md](WASM_RULES.md) defines what a program is charged, where it runs out, its call depth and
  its NaN bits. `instrumentWasmModule` is the plainest way to run by them, the one the proof guest has too. What this
  pass emits is another.
- **Every observable**: results, memory, globals, `fuel.used`, the outcome, the order of host calls. Also
  when the program traps: a proof's journal has the fuel of a run that trapped.
- **No engine decides anything.** Depths are counted, frames are written by the program.

## The five changes

### 1. Fuel in a register

A function gets the fuel as its last parameter, counts in it, and gives it back as its last result. So it stays in a register from
function to function. It is written to its global before anything that can observe it: a call of the host, a stop, `memory.grow`, a bulk operation,
`unreachable`. Through the global, as it was at first, each call and each return waited for the write before: `fib(30)` took 14.5 ms, against 10.7 ms now and
9.3 ms without any checks (Node 22 on a desktop computer). Not before a load or store, a division or a truncation. If one of these traps, the count is lost, and the step is run again
in a form that writes it there too (`exactTrap`), once for each stretch of code that is charged as one
([FASTER_PROGRAMS.md](FASTER_PROGRAMS.md), B).

What that form costs, against the one without (Node 24 on a DGX
Spark, 2026-12-24; the least of two runs of nine rounds each, on a machine with other work, so single figures are rough; fuel
and output were the same in both builds):

| Program | Without the write |
|---|---|
| Loop of loads and stores (`bench/pausing/programs.ts`, `memory`) | 14 % less time |
| Loops of calls, of numbers, of indirect calls | within 3 % either way |
| CPython: zlib compress, SHA-256 of 300 kB | 15 to 38 % less |
| CPython: zlib decompress | 18 % less without page checks, 15 % more with them |
| CPython: SQLite insert and group by, 20,000 rows | 6 % less |
| CPython: `re.findall` | 5 to 8 % less |
| CPython: `json.loads` | 1 to 4 % less |

Not measured: browsers.

Whether the fuel has run out is asked only where it matters: at the top of a loop and at the entry of a function that can
run long (there one comparison covers the end of the slice too: `fuel <= slice` leads to a cold path that tells them
apart), before an imported function, `memory.grow` and a bulk operation, and when an export returns. Elsewhere the
program goes on for a short stretch with less than nothing. It cannot be told: a program whose fuel is below zero at its
end has run out, whatever else has happened to it since, and its instance is dropped. So of a program that has run out,
the amount below zero is not the canonical one; `fuel.used` is the limit in both.

**A loop asks outside itself.** An engine keeps the values of a loop in registers only if no call is in it. So the question
whether to stop lies around the loop: at its head it compares the fuel with a mark and leaves when it is there. Outside, the host is asked, and if the program
goes on, the loop is entered again with its charge taken back and the mark set below the fuel there was. The mark is a local, read from the slice's global
where that may have changed: at the entry, after a call, and after a page that was missing. A NaN is made canonical on the way to the frame, for the locals of that stop only,
and no longer in the loop. With both, OpenBLAS's `dgemm` takes 6.4 ms, against 5.8 ms as it is and 40 ms before (n2-standard-16, Node 24).

**A loop whose rounds are known on entry pays for them at once** (`counted_loop` in `proofs/system/core/src/pausing.rs`). That is one straight piece of code, ending with its only
`br_if`, which compares a local that each round adds a power of two to with a value the loop does not change. If the fuel for all
rounds leaves the program above the mark, it is taken before the loop, which then runs as the source has it. Otherwise the ordinary loop runs. A loop has no such copy
where a page may be missing in it, in the form that begins at a frame, or in the exact form. The fuel a program uses is the same.

### 2. Depth as a parameter

Each function of the program gets an `i32` parameter before the fuel, the depth its caller has reached. It compares
on entry and passes the sum on. Nothing is written and nothing is taken back at a return. Functions in the
table have both parameters too, and so do those of side modules, so an indirect call needs no wrapper.
Exports and imported functions in a table get one. The global is written before an imported function is called, which
may call back into the program.

### 3. A stop is an exception

Each call that may stop lies in a `try` of its own. The handler puts down the number of the place (the site) and goes to
where the frame is written and the tag thrown on: behind the innermost block or loop that has 32 sites to itself, else at the
end of the function. In ordinary running the engine does nothing for it. One `try` around the body and a local with the number, as first planned, cost up to a fifth of a loop's time:
the local takes a register around the loop. At a loop's head or an entry no exception is needed: the function that asks
the host answers -1.

A function may stop if it loops, calls through the table, is recursive or calls one that may stop, or if it and all it
calls come to more than 2,048 instructions. The others run to their end.

The operand stack does not outlive a throw, so what lies under a call that may stop goes to locals first.

The legacy instructions (`try`, `catch`) are in every engine we run on. The newer `try_table` is
not in Node 24. A trap is not caught by a tagged handler, so it ends the program as before.

### 4. Resuming has modules of its own

For each function that may be stopped there is a second form, which reads a frame and enters the body at
the site. A module with such forms imports what these functions use of the program and enters them in a table by the
number of the function. A form resumes the frame inside its own through that table, then goes on after its call.

`resumeModule` makes one for any set of functions. One for each function serves best: the engine keeps what it has made
of it for every later stop. A form for one function of CPython takes 2 to 3 ms. A program that is never stopped loads none.

Entering in the middle: each block that contains a site begins with a search for the part after the call that the site
lies in. A loop does so only on its first round. What such a place needs of the operand stack is in locals. A jump table
in each block would need an entry for every site in it, at every level: LLVM has a function of 311 KiB with 6,598 sites
under 4,322 blocks, one in the other, whose tables came to 16 MB. An engine takes no function over 7.6 MB.

A program is refused, for the same reason on every device, if one of its functions is over a limit of the engines or over
the compile budget in either form. Whether the second form can be is told from an upper bound of its size, and only a
function above that has its second form made when the program is admitted.

A stopped program can go on in its instance, or in a fresh one from its memory, its globals and its frames. CPython
stopped 298 times in its instance spent 62 ms on stops, and 763 ms on the 367 functions that got a second form. The four
programs above, stopped after a third and resumed in a fresh instance, take as long as those never stopped, or up to a
tenth more.

### 5. A page checked once stays checked

Within an instance a page that is resident stays so. So a check holds until the function returns, as
long as the address is the same value: also across calls. Only a resume begins without that knowledge,
and it has its own form of the function.

The pass numbers the values of `i32` locals and keeps, for each, the range of offsets already checked. A check
at `p + a` covers all of `[p + a, p + a + 4096)`, because the map marks a page also when the one after it is
absent. So the fields of a struct, the slots of a stack frame and the second half of `x += y` need one check. In a
straight stretch of code a check moves down to the lowest address that needs it. An address may wrap round the end of
the address space, so the host marks the last page while the first one is absent.
At a join what holds on all ways in goes on holding; at a loop's head, what holds before it for locals that
the loop does not set.

Of the checks of CPython 57 in 100 are left out, of SQLite's 60. What remains costs CPython half as much time again.
A program whose pages are all there needs none: `openPausing` without `pages` emits it, with the same frames.

### 6. Waits and signals are functions

The pass adds a few functions to the program, written as ordinary bodies. They go through the same walk, stop and go on like
all others, but nothing is charged for them and they take no depth.

- In place of each import where the program may wait (`fd_read`, `fd_write`, `poll_oneoff`, `waitpid`, `await_input`,
  `sched_yield`) it calls a function that asks the host, stops if the answer is that it would have to wait, and
  then asks once more. This holds for calls through the table too.
- A program that exports `raise` takes its signals through it. Where it waits, a signal that is there ends the wait with
  `EINTR`. For a stop between two instructions the host puts one more frame on top (`withSignals`), of a function that
  raises all queued signals, and the program goes on below it when that is done. So a signal costs a program nothing until
  it comes.

The program then stops at waits also when a slice's fuel is not what the host is after. There is one form for `io` and
`io+fuel`: under `io` the slice's mark stays at -1. A program that asks the host at a stop and is told to go on does not
look for signals there.

### 7. Calls nested deeper than the engine's stack

A function that can recurse compares its depth on entry with a limit that the host sets (`PAUSE_LIMIT`). Above it the call
stops there, like at the end of a slice. The host sets the frames aside and goes on with that call and the frames around it
that fill half a stack. When the outermost of these returns, its results are left as one more frame, of a function
that gives them to the frame below, and the next half stack comes back. No value passes through the host.

A program cannot tell. It is asked to stop at the same places, its frames at a stop are the same bytes, and nothing is
charged for moving them: between two moves lie as many calls or returns as a fixed share of the frames moved. So how much of its
stack an engine gives is its own affair and can differ from device to device. What is the same everywhere is `maxDepth`, the
depth at which a program ends, counted in it as before. At 1,024, the default, it is the canonical program's.

A function may take more than half a stack by itself, up to the 1,024 units the canonical program has for all calls (about
16,000 locals). When its frame comes back, calls still have half a stack of room above it, so the engine's stack then holds up
to 1,528 units. A heavier function ends the program where it is called, as in the canonical one. The memory for frames is
as large as those of a full stack can be, which is known from the module.

### 8. A fork is a stop that goes on twice

In a one-shot run (docs/WASI_PROCESSES.md, "Who runs") a program that others started, that can start or wait for others, or that opens libraries is compiled
with `forks`, and so are its libraries. It stops where it waits, when the host answers `CALL_STOPS`, and after it started a child or gave way. `EAGAIN` is an
answer like any other there, so a call that does not wait is made once. The host keeps the frames, runs who is next, and goes on
with the first one where it stopped. It makes the call again then, as often as the host says to stop. For a `fork` the host keeps memory
and globals too and runs the copy from them in an instance of its own; each asks `fork` once more and gets its own answer.
All of it happens within the run (`StoppableCalls.runNow`).
What is run, stored and hashed as the program is its source: the build (`wasm-fork-build.ts`) is one more thing made of it, and names it
without holding it.

## A frame

`live values…, site, function` for each call under way, innermost first. Live means: read later on some way
from the site, found by a backward pass over the body. Values lie in the order of their locals, then the operands from the
bottom of the stack; `i64` and `f64` on 8 bytes, the others on 4, floats as bits. The site is last, so that a reader starts
at the end, with the outermost call. In a process with libraries the functions of all modules are numbered one after
the other, in load order.

The numbers of functions and sites and the liveness are those of the canonical program, not of the emitted
one. So a frame names a point in the canonical program and all it needs to go on, does not depend on where the
program was stopped before, and does not change when the emitted code gets better. An interpreter could go on from it, a
proof guest too.

The code itself does not write that. Each place where frames are written writes every value that any of the sites that go there
needs, and `packFrames` leaves what the site at hand needs. A handler for each set of live values came to 1.3 MB for SQLite, a
third of its module.

One place for the whole function is too few. Thousands of ways then meet in one block, with every local: each of them stays
in a register or on the stack up to every call, and V8's optimizer took gigabytes. V8 13.6 and 14.1 ended the process on
the shell of the OS, 14.6 did not. With a place for each neighbourhood of 32 sites the modules stay as large as they were:

| V8 13.6 (Node 24), one function | sites | one place | | several | |
| --- | --- | --- | --- | --- | --- |
| the OS's shell | 5,535 | crash | | 481 MB | 3.3 MB of code |
| | 3,730 | crash | | 257 MB | 1.9 MB |
| | 1,175 | 308 MB | | 63 MB | 0.5 MB |
| bison | | 1,160 MB | 1.2 MB of code | 177 MB | 1.1 MB |
| SQLite | | 584 MB | 0.8 MB | 66 MB | 0.5 MB |
| CPython's largest | 3,700 | 2,025 MB | 0.8 MB | 1,159 MB | 0.8 MB |

CPython's makes its 3,700 calls in one straight line, where there is only one place. `unpackFrames` refuses frames whose functions, sites and sizes do not fit the calls between them.

## One pass

Emitting needs, for each function, the operand types at each site and the liveness of locals. Both come from
one walk over the bytes with a stack of blocks, and a second walk back over the list of blocks. No tree of
expressions is built and nothing is optimized: the engine does that. Cost is linear in the size of the body, but for the
live sets, which are bit sets per block. The walk's arrays are the same for all functions of a program, and what is known of
pages at a branch is copied only where it then changes.

### A large program in parts

Each function is emitted by itself once the whole program has told which may stop (`findHeights`). So a program with more than 1 MiB
of code is cut into parts of that size, and up to six workers of the run emit them, with the run's own thread
(`compilePausingElsewhere`, `ProcessWorkers.emit`). A worker gets the program without its code and data, and the bodies of its part.

The result is byte for byte that of one thread. One thing depends on the order of the functions: the numbers of the types that the pass adds,
which go by first use. A part numbers its own and says where they stand, and the program puts its numbers there. As
those may be longer, a part checks its limits with the longest there are. If any part is refused, one thread does it all again,
so a program is refused for the same reason everywhere, or not at all.

| ms, Clang and LLD in one program (88 MB), dgx, Node 24 | |
| --- | --- |
| before | 28,300 |
| one thread | 20,700 |
| and three workers | 8,200 to 8,800 |
| and seven | 5,800 to 7,200 |

It is plain TypeScript without Binaryen, whose 10 MB need not load where a program that can be stopped is built.

## Tests

`wasm-pausing-parts.test.ts` compares a program emitted in parts with one that is not, and `process-workers.test.ts` does it on threads, also when some
of them die. `wasm-pausing.test.ts` compares the first few random programs. `npx tsx bench/pausing/search.ts first count` compares as
many as wanted (in every second one the host's function may have to wait): at 20 fuel limits, stopped at the places they pass, with all pages absent, with room for hardly a call on the engine's stack, and frame by
frame.

## What still uses Binaryen

`compileDeepCalls` ([WASM_DEEP_CALLS.md](WASM_DEEP_CALLS.md)) writes a program that is then metered, hashed and proven like any
other, so it can't be replaced by a pass that runs after that. Only a build script of the OS calls it (for QuickJS). No run
loads Binaryen. The tests use its text parser.

## Open

- CPython in Firefox and Safari: only the small programs are measured there.
- The table call loop, where the pass is a fifth slower than metering alone (105 ms against 84 for 30 million rounds).
- The cost of the fuel store before a load or store. It is there only for the exact fuel of a program that traps.
