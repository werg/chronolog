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

**What others send goes only into a metered build.** Without the engine's stack as a limit, an input decides how long a program runs and how much memory it fills. `instrumentWasmModule` with a limit on fuel and `memoryMaxBytes` bounds both, and the status alone is the verdict: a run may still end after it has printed something.

## What it promises

A run of the new module does one of two things:

- what the old one does on a stack without end: the same calls to the host in the same order, the same result, trap or exit, the same globals and the same first memory. If it does not end, neither would the old one;
- it stops because the memory for frames is full. Then the export `chronolog_out_of_frames` is 1, and runners report `stack_exhausted`.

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

**With metering on top** (the same checker as an image with its library loaded, 24.9 MB, Node 22, the shortest of five and two runs on a busy machine):

| | Not metered | Metered | Fuel |
|---|---|---|---|
| A constant nested 3,000 deep | 24 ms | 27 ms | 91,730,025 |
| The same, 10,000 deep | 82 ms | 76 ms | 243,144,269 |
| 40,000 ordinary names | 0.6 s | 0.9 s | 2,141,391,451 |
| 40,000 names made to collide in the checker's table | 1.6 s | 2.0 s | 13,076,659,218 |

Each used the same fuel in every run, passed with exactly that much and was stopped with one unit less. So an input made to be slow costs more, and a limit of three thousand million stops the last one after 0.7 s. The archives with 40,000 names filled 145 MiB, too much for a host that allows 128 MB.

## In which engines it was run

Node 22, Chromium 158, Firefox 159, WebKit 27.2 on Linux and workerd, each with the same modules and the same results: half a million nested calls, a crash 5,000 calls down, frames that run out and a run after that, and a small proof checker with terms nested 100 and 300 deep (23 to 230 ms and 370 to 510 ms, one run each on a busy machine). Not on a phone.

## Limits

- A command (`wasi-proc-v3`) runs such a program from start to end, also as another program's child. Programs that are stopped and resumed refuse a second memory, and need none: `compileWasmContinuation` lets every program nest its calls deeply ([how](WASM_CONTINUATIONS.md#calls-nested-deeply)), so give it the original module. Programs that fork refuse one too: what is copied is the first memory.
- Tail calls, tables that change while running, and functions of more than one result among those that call themselves are refused (`WASM_DEEP_CALLS_UNSUPPORTED`), as are functions with more than several hundred locals.
- The memory for frames has a fixed size and counts towards the program's limit, whether it is used or not.
