# Programs whose calls nest deeply

An engine's stack holds about a megabyte, and how many calls that is differs between engines. So Chronolog ends a program at a counted depth (`WASM_MAX_CALL_DEPTH`), long before. Compilers and proof checkers need more. `compileDeepCalls` (`packages/materializer/src/wasm-deep-calls.ts`) gives them as much as their memory holds.

**It is a build step.** It takes a finished module and returns another, with a hash of its own. Nothing about running it is special.

```ts
const { bytes, deepFunctions } = await compileDeepCalls(module, { frameMemoryBytes: 64 << 20 })
```

## How it works

1. Exceptions become plain code (`lowerWasmExceptions`), as for programs that can be stopped.
2. Every function that can call itself, directly or by way of others, is there twice. Calls through the table count by their signature. A module in which nothing calls itself comes back as it was.
3. The first copy runs for the first `shallowDepth` units (200) and only counts how deep it is.
4. Past that the second copy runs, in chunks of `chunkDepth` units (350). Two chunks fit on the engine's stack. When both are full, Asyncify (Binaryen 123) writes their frames to a second memory, and the next call starts on an empty stack.
5. When that call returns, only the innermost chunk comes back. A program that goes up and down by less than a chunk moves nothing.

A frame saves only locals that are read again. All depths are counted in the program, so frames move at the same call on every device.

**Metering comes last.** What moves frames is code of the module and is paid for like the rest. So the fuel a program uses depends on this compiler's version, which is part of the build.

## What it promises

A run of the new module does one of two things:

- what the old one does on a stack without end: the same calls to the host in the same order, the same result, trap or exit, the same globals and the same first memory. If it does not end, neither would the old one;
- it stops because the memory for frames is full. Then the export `chronolog_out_of_frames` is 1. A derivation fails with `WasmStackExhaustedError`, a pinned program ends as at any other trap.

This is tested, not proved: random programs, chunks that end after every few calls, crashes far down, half a million nested calls.

## What it costs

| | |
|---|---|
| Size | The functions that can call themselves three times over or more, since the second copy also has the code that saves it |
| Calls within the first 200 units | One comparison and two additions each |
| Deeper calls, nothing moved | About twice the time |
| Frames that move | About 0.3 microseconds each, there and back |
| Building | Two to three minutes for a checker of 1.3 or 7.2 MB |

Measured with the AnTT proof checker:

| | Before | After |
|---|---|---|
| Its standard library, 6,063 items | 0.51 s | 0.66 s |
| Another archive of the same size | 0.51 s | 0.80 s |
| The module (7,897 functions twice) | 7.2 MB | 16.8 MB |
| A term nested 100 deep (small checker, busy machine) | | no measurable difference |
| A term nested 1,000 deep (the same) | 1.6 s | 9.8 s |

One run each. Verdict and text were the same in every case, also for two damaged archives. Building the large module took 161 s and 870 MB.

## In which engines it was run

Node 22, Chromium 158, Firefox 159, WebKit 27.2 on Linux and workerd, each with the same modules and the same results: half a million nested calls, a crash 5,000 calls down, frames that run out and a run after that, and a small proof checker with terms nested 100 and 300 deep (23 to 230 ms and 370 to 510 ms, one run each on a busy machine). Not on a phone.

## Limits

- It is for derivations and pinned programs. Processes refuse a second memory: one that is stopped and resumed saves the first only. They have their own stack in memory (`WASM_CONTINUATIONS.md`).
- Tail calls, tables that change while running, and functions of more than one result among those that call themselves are refused (`WASM_DEEP_CALLS_UNSUPPORTED`), as are functions with more than several hundred locals.
- The memory for frames has a fixed size and counts towards the program's limit, whether it is used or not.
