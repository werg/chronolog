# Pausing, metering and page checks in one pass

Status: design, with measurements. Not built. It is to replace Binaryen's Asyncify and the three
separate instrumentation steps around it ([WASM_CONTINUATIONS.md](WASM_CONTINUATIONS.md)) in the version
after 0.4.0.

## Why

A job's program goes through metering, Binaryen, the page checks, Asyncify and a cleanup. Each step sees
only what the one before left, so the program pays for all of them everywhere:

| | plain | checks today | checks today and Asyncify | this design |
|---|---|---|---|---|
| nested calls (`fib(32)`) | 8 | 28 | 44 | 15–17 |
| loop of loads and stores | 31 | 70 | 120 | 38–48 |
| tight loop | 54 | 68 | 102 | 62–68 |

Milliseconds, Node 24 (V8 13.6), hand-written variants. The third column comes from another run of
similar programs, so compare it only roughly. Asyncify also makes the module 1.7 times as large.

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
trap (a load or store, a division, a truncation, `unreachable`). The store costs about a cycle; what
it saves is the load that waits for the store before it.

At the top of a loop one comparison covers both the end of the fuel and the end of the slice, since the slice
mark is never below zero: `fuel <= slice` leads to a cold path that tells them apart.

### 2. Depth as a parameter

Each function of the program gets one more `i32` parameter, the depth its caller has reached. It compares
on entry and passes the sum on. Nothing is written and nothing is taken back at a return. Functions in the
table have the parameter too, and so do those of side modules, so an indirect call needs no wrapper.
Exports and imported functions in a table get one.

### 3. A stop is an exception

Where a function may be on the stack at a stop, its body lies in one `try`. A stop throws a tag of ours. The
handler writes the frame and throws on. In ordinary running the engine does nothing for it: no state is
tested after a call. A call that may stop is preceded by setting a local to its number (the site), which
the engine keeps in no register across the call.

The operand stack does not outlive a throw, so what lies under a call that may stop goes to locals first.

The legacy instructions (`try`, `catch`, `rethrow`) are in every engine we run on. The newer `try_table` is
not in Node 24. A trap is not caught by a tagged handler, so it ends the program as before.

### 4. Resuming has a module of its own

For each function that may be stopped there is a second form, which reads a frame and enters the body at
the site. All of them lie in a second module, which imports the memories, globals, table and functions of
the first and is compiled when a checkpoint is first resumed. A program that is never stopped does not load it.

Entering in the middle: each block that contains a site begins with a branch on the site to the part
after the call. A loop does so only on its first round.

Measured: a loop with an indirect call, a load and two stores takes 79 ms with these checks (63 ms plain).
Stopped after a third and resumed in a fresh instance it takes 79 ms too, whether the resumed form lies in
the same module or in its own. Result and fuel are the same.

### 5. A page checked once stays checked

Within an instance a page that is resident stays so. So a check holds until the function returns, as
long as the address is the same value: also across calls. Only a resume begins without that knowledge,
and it has its own form of the function.

The pass numbers the values of `i32` locals and keeps, for each, the range of offsets already checked. A check
at `p + a` covers all of `[p + a, p + a + 4096)`, because the map marks a page also when the one after it is
absent. So the fields of a struct, the slots of a stack frame and the second half of `x += y` need one check.
At a join what holds on all ways in goes on holding; at a loop's head, what holds before it for locals that
the loop does not set.

## A frame

`[function, site, live values…]`, innermost first, in the frame memory. Live means: read later on some way
from the site, found by a backward pass over the body. Values lie in the order of their locals, `i64` and
`f64` on 8 bytes, floats as bits.

The numbers of functions and sites and the liveness are those of the canonical program, not of the emitted
one. So a frame names a point in the canonical program and all it needs to go on, and does not change
when the emitted code gets better. An interpreter could go on from it, a proof guest too.

## One pass

Emitting needs, for each function, the operand types at each site and the liveness of locals. Both come from
one walk over the bytes with a stack of blocks, and a second walk back over the list of blocks. No tree of
expressions is built and nothing is optimized: the engine does that. Cost is linear in the size of the body, but for the
live sets, which are bit sets per block.

It is plain TypeScript without Binaryen, whose 10 MB no longer have to load where a program is built.

## Order of work

1. The walk: operand types, sites, liveness. Checked against the engine's own validation.
2. The ordinary form with changes 1 and 2. Compared with the canonical module on random programs: results,
   memory, fuel and outcome, with every fuel limit from nothing to enough.
3. Stops and the second module. Each program is stopped at every site it passes, resumed in a fresh instance,
   and has to end as the one that was never stopped.
4. Page checks with what is known. Each access is also checked the old way in the test build, which has to
   find the page resident.
5. Deep calls (`ContinuationFrames`), side modules, signals, and `fork`, which use the same frames.
6. CPython, the C compiler and the libraries of the OS image under both, then Asyncify goes.

## Open

- The size of the handler that writes frames: one per function that writes all that is live at any site, or one
  per live set. To be measured on CPython.
- Safari and Firefox: measured only in V8 so far.
- A function of more than a few thousand sites: the branch table into the middle, and its locals.
