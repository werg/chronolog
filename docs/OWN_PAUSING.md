# Pausing, metering and page checks in one pass

Status: steps 1 to 4 of the order of work are built (`packages/materializer/src/wasm-pausing.ts`, the walk in
`wasm-body-walk.ts`) and compared with the canonical module. Nothing uses the pass yet. It is to replace Binaryen's
Asyncify and the three separate instrumentation steps around it ([WASM_CONTINUATIONS.md](WASM_CONTINUATIONS.md)) in the
version after 0.4.0.

## Why

A job's program goes through metering, Binaryen, the page checks, Asyncify and a cleanup. Each step sees
only what the one before left, so the program pays for all of them everywhere:

| ms, Node 24 (V8 13.6) | plain | metered only | today: page checks and Asyncify | the pass | the pass without page checks |
|---|---|---|---|---|---|
| nested calls (`fib(32)`) | 9 | 42–48 | 43 | 17–21 | 18–20 |
| loop of loads and stores | 31 | 31 | 103–110 | 49 | 32 |
| tight loop | 56–69 | 62–69 | 93–115 | 65–69 | 60–67 |
| loop with a call through the table | 60–64 | 81–100 | 183–188 | 126–130 | 101–117 |
| CPython: JSON, `re`, sorting, `fib(27)` | | 1,430 | 3,330–3,560 (without page checks) | 2,220–2,330 | 1,440–1,510 |

Emitted code, from `npx tsx bench/pausing/pass.ts`; ranges are the best of several runs each, on a machine that did other
work. In the loop with a call through the table the pass is slower than metering alone, and it is not known why.

| | source | metered | today | the pass | without page checks | all resumed forms |
|---|---|---|---|---|---|---|
| CPython (MB) | 9.5 | 13.5 | 21.6 (without page checks) | 17.0 | 15.0 | 18.4 |
| SQLite (MB) | 1.5 | 2.2 | | 3.1 | 2.4 | 4.3 |

The pass takes 1.4 s for CPython, metering included, and as long again for all its resumed forms.

## What stays as it is

- **The canonical program.** `instrumentWasmModule` goes on defining what a program is charged, where it
  runs out, its call depth and its NaN bits. The proof guest runs that module and a receipt names its hash
  (`metered`). What this pass emits is another way to run the same program.
- **Every observable**: results, memory, globals, `fuel.used`, the outcome, the order of host calls. Also
  when the program traps: a proof's journal has the fuel of a run that trapped.
- **No engine decides anything.** Depths are counted, frames are written by the program.

## The five changes

### 1. Fuel in a local

A function reads the fuel global once, on entry and after each call, and counts in a local. It writes
the global back before anything that can observe it: a call, a return, a stop, and an instruction that can
trap (a load or store, a division, a truncation, `unreachable`). That is needed once for each stretch of code that is
charged as one. In the loop of loads and stores it costs about a quarter of the time.

Whether the fuel has run out is asked only where it matters: at the top of a loop and at the entry of a function that can
run long (there one comparison covers the end of the slice too: `fuel <= slice` leads to a cold path that tells them
apart), before an imported function, `memory.grow` and a bulk operation, and when an export returns. Elsewhere the
program goes on for a short stretch with less than nothing. It cannot be told: a program whose fuel is below zero at its
end has run out, whatever else has happened to it since, and its instance is dropped. So of a program that has run out,
the amount below zero is not the canonical one; `fuel.used` is the limit in both.

### 2. Depth as a parameter

Each function of the program gets one more `i32` parameter, the depth its caller has reached. It compares
on entry and passes the sum on. Nothing is written and nothing is taken back at a return. Functions in the
table have the parameter too, and so do those of side modules, so an indirect call needs no wrapper.
Exports and imported functions in a table get one. The global is written before an imported function is called, which
may call back into the program.

### 3. A stop is an exception

Each call that may stop lies in a `try` of its own. The handler puts down the number of the place (the site) and goes to
the end of the function, where the frame is written and the tag thrown on. In ordinary running the engine does nothing
for it. One `try` around the body and a local with the number, as first planned, cost up to a fifth of a loop's time:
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

## A frame

`live values…, site, function` for each call under way, innermost first. Live means: read later on some way
from the site, found by a backward pass over the body. Values lie in the order of their locals, then the operands from the
bottom of the stack; `i64` and `f64` on 8 bytes, the others on 4, floats as bits. The site is last, so that a reader starts
at the end, with the outermost call.

The numbers of functions and sites and the liveness are those of the canonical program, not of the emitted
one. So a frame names a point in the canonical program and all it needs to go on, does not depend on where the
program was stopped before, and does not change when the emitted code gets better. An interpreter could go on from it, a
proof guest too.

The code itself does not write that. It writes, at one place each, every value that any of its sites needs, and
`packFrames` leaves what the site at hand needs. A handler for each set of live values came to 1.3 MB for SQLite, a third
of its module. `unpackFrames` refuses frames whose functions, sites and sizes do not fit the calls between them.

## One pass

Emitting needs, for each function, the operand types at each site and the liveness of locals. Both come from
one walk over the bytes with a stack of blocks, and a second walk back over the list of blocks. No tree of
expressions is built and nothing is optimized: the engine does that. Cost is linear in the size of the body, but for the
live sets, which are bit sets per block.

It is plain TypeScript without Binaryen, whose 10 MB no longer have to load where a program is built.

## Order of work

1. Built. The walk: operand types, sites, liveness.
2. Built. The ordinary form with changes 1 and 2. Compared with the canonical module on random programs: results,
   memory, host calls, fuel and outcome, with fuel limits from nothing to enough.
3. Built. Stops and the resumed forms. Programs are stopped at places they pass, once or everywhere, resumed in a fresh
   instance, and have to end as the canonical one. Frames have to be the same whatever was stopped before.
4. Built. Page checks with what is known. In the tests every page is absent and garbage until the program asks for it, and
   a build that proves its checks tells the host of each access that it does not check.
5. Deep calls, side modules, signals, waits and `fork`, which use the same frames: see "The switch".
6. CPython, the C compiler and the libraries of the OS image under both, then Asyncify goes. CPython ran once by hand so
   far: all pages absent, stopped 44 times, with the memory, output and fuel of the canonical module.

## Tests

`wasm-pausing.test.ts` compares the first few random programs. `npx tsx bench/pausing/search.ts first count` compares as
many as wanted: at 20 fuel limits, stopped at the places they pass, with all pages absent, and frame by frame.

## The switch

What has to be there before Asyncify can go:

- **Waits.** A read or poll that would block has to be a stop: the call is made again after the resume. The site of an
  import that may wait is a stop like that of a loop, with its operands in the frame.
- **Deep calls.** Today a function whose chunk is full asks the host to run it on an empty stack
  ([WASM_CONTINUATIONS.md](WASM_CONTINUATIONS.md)). Here the same can be a stop on entry: the frames below move to
  the host's memory, the function begins with its arguments on an empty stack, and its caller goes on through its second
  form. The depths at which this happens and what it costs have to stay those of today.
- **Side modules.** Their functions need numbers of their own in a frame, and calls between modules take the depth
  parameter along.
- **Fork.** A fork is a stop whose frames are resumed twice.
- **Signals, page misses, warm instances, checkpoints.** The host's half (`wasm-continuation-prototype.ts`) has to write and
  read these frames in place of Asyncify's memory. A warm instance can go on where it stopped, so a wait costs no
  snapshot. The format of a checkpoint and the transform's name change.
- **The programs of the OS image** are built again, which then takes seconds, or not built ahead at all.

What goes then: Binaryen in `wasm-continuation-compiler.ts`, `wasm-deep-calls.ts` and `wasm-fork-compiler.ts` (about 1,500
lines), the stripped copies (`wasm-strip-residency.ts`), the patches in `tools/binaryen`, and Binaryen as a dependency of
what runs. The tests use its text parser and can go on doing so.

## Open

- Safari and Firefox: measured only in V8 so far.
- The table call loop, where the pass is a fifth slower than metering alone.
- The cost of the fuel store before a load or store. It is there only for the exact fuel of a program that traps.
- A program whose pages are all there needs no page checks. Asyncify's programs have a stripped copy for that; here it
  is the same pass without `pages`, with the same frames.
